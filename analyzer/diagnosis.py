"""崩溃归因：优先使用直接转储证据，栈帧和日志作为佐证"""
from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from analyzer.models import (
    CATEGORY_AUDIO_DRIVER,
    CATEGORY_GPU_DRIVER,
    CATEGORY_LIVE_APP,
    CATEGORY_MAX,
    CATEGORY_PLUGIN_VST2,
    CATEGORY_PLUGIN_VST3,
    CATEGORY_THIRD_PARTY,
    CATEGORY_UNKNOWN,
    CATEGORY_WINDOWS_SYSTEM,
    Diagnosis,
    Evidence,
)
from analyzer.module_analyzer import classify_module
from analyzer.plugin_detector import PluginIdentity, lookup_plugin, normalize_name
from rules import match_context, match_exception
from rules.base import (
    CATEGORY_HEAP_CORRUPTION,
    CATEGORY_MODULE_LOAD_FAILURE,
    CATEGORY_STACK_OVERFLOW,
)

W_FAULTING = 40
W_STACK_TOP = {1: 8, 2: 14}
W_STACK_TOP_MANY = 20
_PLUGIN_FORMATS = {"VST3": CATEGORY_PLUGIN_VST3, "VST2": CATEGORY_PLUGIN_VST2}
_PLUGIN_KINDS = set(_PLUGIN_FORMATS.values())
_LOAD_EVENTS = {"restore", "restore_failed", "loaded", "created", "restored"}

# 评分
_KIND_PRIORITY = [
    CATEGORY_PLUGIN_VST3, CATEGORY_PLUGIN_VST2,
    CATEGORY_AUDIO_DRIVER, CATEGORY_GPU_DRIVER,
    "live_self", CATEGORY_MAX,
    CATEGORY_THIRD_PARTY, CATEGORY_WINDOWS_SYSTEM, CATEGORY_UNKNOWN,
]

_LOAD_FAILURE_CODES = {0xC0000135, 0xC000007B, 0xC0000142}

CATEGORY_EXPLANATIONS = {
    "Access Violation": "内存访问违规：尝试{access}无效地址。",
    "Heap Corruption": "检测到堆内存损坏。",
    "Stack Overflow": "调用栈溢出。",
    "Illegal Instruction": "执行了非法 CPU 指令。",
    "Stack Buffer Overrun": "检测到栈缓冲区越界。",
    "C++ Exception": "未处理的 C++ 异常。",
    "Module Load Failure": "模块加载失败。",
    "Out of Memory": "可用内存不足。",
    "Plugin Initialization Failure": "插件加载或初始化失败。",
    "Audio Driver Failure": "崩溃涉及音频驱动或设备调用。",
    "Graphics Driver Failure": "崩溃涉及显卡驱动调用。",
    "Other": "异常类型未识别。",
}

TAG_SENTENCES = {
    "VST3 Initialization": "涉及 VST3 初始化路径。",
    "VST2 Initialization": "涉及 VST2 初始化路径。",
    "Plugin Scan": "涉及插件扫描或加载。",
    "Plugin Load": "涉及插件模块加载。",
    "Audio Processing": "涉及音频处理。",
    "Driver Call": "涉及驱动调用。",
    "GUI": "涉及图形界面。",
    "Max for Live": "涉及 Max for Live。",
    "Live Internal": "发生在 Live 内部。",
}


@dataclass
class Candidate:
    key: str
    display: str
    kind: str
    score: float = 0.0
    reasons: List[str] = field(default_factory=list)


def diagnose(evidence: Evidence,
             plugin_index: Optional[Dict[str, PluginIdentity]] = None) -> Diagnosis:
    plugin_index = plugin_index or {}

    candidates: Dict[str, Candidate] = {}

    def add_candidate(key: str, display: str, kind: str, score: float = 0.0,
                      reason: str = "") -> Candidate:
        if key in candidates:
            c = candidates[key]
            c.score += score
            if reason:
                c.reasons.append(reason)
            return c
        c = Candidate(key=key, display=display, kind=kind, score=score,
                      reasons=[reason] if reason else [])
        candidates[key] = c
        return c

    live_version = evidence.live_version or ""
    live_display = f"Ableton Live {live_version}".strip()
    if evidence.process_name and "ableton" in evidence.process_name.lower():
        live_display = evidence.process_name

    modules = {normalize_name(name): info for name, info in evidence.modules.items()}
    for info in evidence.modules.values():
        if info.image_name:
            modules.setdefault(normalize_name(info.image_name), info)

    def module_candidate(name: str) -> Candidate:
        stem = normalize_name(name)
        info = modules.get(stem)
        path = info.image_path if info else None
        image = info.image_name if info else None
        kind = classify_module(name, path or image)
        if kind == CATEGORY_LIVE_APP:
            return Candidate("live_self", live_display, "live_self")
        index = plugin_index if kind in _PLUGIN_KINDS or kind == CATEGORY_THIRD_PARTY else {}
        ident = lookup_plugin(name, path or image, index)
        if not ident.recognized and image:
            ident = lookup_plugin(image, path, index)
        if kind == CATEGORY_THIRD_PARTY:
            kind = _PLUGIN_FORMATS.get(ident.format, kind)
        if kind in _PLUGIN_KINDS:
            key = normalize_name(ident.display_name) if ident.recognized else stem
            return Candidate(f"{kind}:{key}", ident.display_name, kind)
        return Candidate(stem, ident.display_name if not ident.recognized else name, kind)

    fault = module_candidate(evidence.faulting_module) if evidence.faulting_module else None
    if fault:
        score = 25 if evidence.faulting_from_wer else W_FAULTING
        if fault.kind == CATEGORY_WINDOWS_SYSTEM:
            score = 0  # 系统模块只作故障位置证据
        origin = "WER" if evidence.faulting_from_wer else "转储"
        add_candidate(fault.key, fault.display, fault.kind, score, f"{origin}故障模块（+{score}）")

    stack = [module_candidate(f.module) for f in evidence.stack_frames]
    top = {}
    for module in stack[:8]:
        if module.kind != CATEGORY_WINDOWS_SYSTEM:
            top.setdefault(module.key, module)
    top = dict(list(top.items())[:3])
    for i, module in enumerate(top.values()):
        leading = _leading_count(stack, module.key) if i == 0 else 1
        score = W_STACK_TOP.get(leading, W_STACK_TOP_MANY)
        if module.kind == "live_self" and (not fault or fault.key != module.key):
            score = 0
        add_candidate(module.key, module.display, module.kind, score, f"栈帧（+{score}）")

    # 日志候选
    latest = {}
    log_hints = {}
    if evidence.log_run is not None:
        for event in sorted(evidence.log_context, key=lambda e: e.line_no):
            kind = _PLUGIN_FORMATS.get(event.format)
            if event.name and kind and event.verb in _LOAD_EVENTS:
                latest[f"{kind}:{normalize_name(event.name)}"] = (kind, event)
        for key, (kind, event) in latest.items():
            if event.verb not in ("restore", "restore_failed"):
                continue
            distance = evidence.log_run.end_line - event.line_no
            score = (15 if distance <= 5 else 10 if distance <= 10 else 5)
            if event.verb == "restore":
                score = min(score, 8)
            add_candidate(key, event.name, kind, score,
                          f"日志 {event.verb}（距末尾 {distance} 行，+{score}）")
            log_hints[key] = event.verb

    category, tag, notes, conf_delta, rule_key = _apply_special_cases(
        evidence, candidates, stack)

    culprit = _pick_culprit(candidates)
    stack_init = culprit.kind in _PLUGIN_KINDS and any(
        module.key == culprit.key and re.search(
            r"(?:^|::)(GetPluginFactory|VSTPluginMain|CreateInstance|Initialize|InitModule)(?:$|\()",
            frame.symbol, re.I)
        for frame, module in zip(evidence.stack_frames, stack)
    )

    ctx = {
        "culprit_kind": culprit.kind,
        "stack_init": stack_init,
        "log_plugin_near": culprit.key in log_hints,
        "log_restore_failed": log_hints.get(culprit.key) == "restore_failed",
        "log_scan_near": any(e.verb == "scan_start" for e in evidence.log_context),
    }

    if category is None:
        base_match = match_exception(evidence, ctx)
        category = base_match.category
        tag = base_match.context_tag
        notes = list(base_match.notes)
        conf_delta = base_match.confidence_delta
        rule_key = base_match.rule_key
        context_match = match_context(evidence, ctx, base_match)
        if context_match is not None:
            if context_match.category != category:
                category = context_match.category
                notes = context_match.notes
                conf_delta = context_match.confidence_delta
                rule_key += "+" + (context_match.category)
            if context_match.context_tag:
                tag = context_match.context_tag
            if context_match.confidence_delta:
                conf_delta = context_match.confidence_delta

    related = _pick_related(candidates, culprit)
    direct = fault is not None and fault.key == culprit.key and not evidence.faulting_from_wer
    on_stack = culprit.key in top
    confidence = _compute_confidence(evidence, culprit, direct, on_stack, conf_delta)
    explanation = _build_explanation(category, tag, culprit, evidence, notes)

    scoring = [
        {"候选": c.display, "类别": c.kind, "分数": c.score, "理由": c.reasons}
        for c in sorted(candidates.values(), key=lambda x: -x.score)
    ]
    return Diagnosis(
        culprit=culprit.display,
        culprit_kind=culprit.kind,
        category=category,
        context_tag=tag,
        explanation=explanation,
        related_factors=related,
        confidence=confidence,
        scoring=scoring,
        rule_key=rule_key,
    )


def _leading_count(stack: List[Candidate], key: str) -> int:
    """从候选首次出现起，统计连续帧数"""
    count = 0
    started = False
    for module in stack:
        if module.key == key:
            count += 1
            started = True
        elif started:
            break
    return count


def _apply_special_cases(evidence: Evidence, candidates: Dict[str, Candidate],
                          stack: List[Candidate]) -> Tuple[Optional[str], Optional[str],
                                                      List[str], int, str]:
    code = evidence.exception_code

    if code == 0xC0000374:
        return CATEGORY_HEAP_CORRUPTION, None, [
            "堆损坏可能早于检测点，由其他模块造成。"
        ], 0, "heap_corruption"

    if code == 0xC00000FD:
        counter = Counter(m.key for m in stack if m.key in candidates and
                          m.kind != CATEGORY_WINDOWS_SYSTEM)
        if counter:
            most, count = counter.most_common(1)[0]
            if count > 1:
                candidates[most].score += 30
                candidates[most].reasons.append(f"栈溢出：重复帧 {count} 次（+30）")
        return CATEGORY_STACK_OVERFLOW, None, [], 0, "stack_overflow"

    if code in _LOAD_FAILURE_CODES:
        return CATEGORY_MODULE_LOAD_FAILURE, None, [
            "Windows 加载器通常只报告失败，不是加载失败的模块。"
        ], 0, "module_load_failure"

    return None, None, [], 0, ""


def _pick_culprit(candidates: Dict[str, Candidate]) -> Candidate:
    best = None
    for c in candidates.values():
        if c.score <= 0:
            continue
        if best is None:
            best = c
            continue
        if c.score > best.score:
            best = c
        elif c.score == best.score:
            if _KIND_PRIORITY.index(c.kind if c.kind in _KIND_PRIORITY else CATEGORY_UNKNOWN) < \
                    _KIND_PRIORITY.index(best.kind if best.kind in _KIND_PRIORITY else CATEGORY_UNKNOWN):
                best = c
    return best or Candidate(key="unknown", display="未知（证据不足）", kind=CATEGORY_UNKNOWN)


def _pick_related(candidates: Dict[str, Candidate], culprit: Candidate) -> List[str]:
    """相关因素：栈中出现的 Live 和次高分非系统候选"""
    related: List[str] = []
    live_c = candidates.get("live_self")
    if live_c is not None and culprit.key != "live_self":
        related.append(live_c.display)
    rest = [c for c in sorted(candidates.values(), key=lambda x: -x.score)
            if c.key != culprit.key and c.key != "live_self"
            and c.display != culprit.display
            and c.kind not in (CATEGORY_WINDOWS_SYSTEM,)]
    for c in rest:
        if len(related) >= 3:
            break
        if c.display not in related:
            related.append(c.display)
    return related


def _compute_confidence(evidence: Evidence, culprit: Candidate, direct: bool,
                        on_stack: bool, conf_delta: int) -> str:
    level = 0
    if evidence.cdb_ok and (direct or on_stack):
        level = 1
    if (evidence.cdb_ok and direct and (on_stack or evidence.exception_symbol) and
            culprit.kind != "live_self" and
            evidence.exception_code not in (None, 0xC0000374, *_LOAD_FAILURE_CODES)):
        level = 2
    level = max(0, level + min(0, conf_delta))
    return {2: "高", 1: "中", 0: "低"}[level]


def _build_explanation(category: str, tag: Optional[str], culprit: Candidate,
                       evidence: Evidence, notes: List[str]) -> str:
    access_text = "访问"
    if evidence.access_type:
        access_map = {"read": "读取", "write": "写入", "execute": "执行"}
        access_text = access_map.get(evidence.access_type, "访问")

    base = CATEGORY_EXPLANATIONS.get(category, CATEGORY_EXPLANATIONS["Other"])
    try:
        base = base.format(access=access_text)
    except (KeyError, ValueError):
        base = CATEGORY_EXPLANATIONS[category]

    parts = [base]

    if tag and tag in TAG_SENTENCES:
        parts.append(TAG_SENTENCES[tag])

    if evidence.faulting_module:
        origin = "WER" if evidence.faulting_from_wer else "转储"
        parts.append(f"故障模块（{origin}）：{evidence.faulting_module}")

    for note in notes:
        if note and note not in parts:
            parts.append(note)

    if evidence.cdb_ok is False and evidence.source == "log":
        parts.append("证据来源：仅基于 Live 日志。")

    return "\n".join(parts)
