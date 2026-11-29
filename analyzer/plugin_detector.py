"""优先用 .vst3 包路径识别插件，其次匹配日志名称，最后清理模块名"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Optional

from analyzer.models import LogPluginEvent, LogRun

_SUFFIX_STRIPS = (
    "_x64", "x64", "_64", "64", "_win", "_win64", "win64", "_vst3", "vst3",
    "_vst2", "vst2", "_demo", "_aax", "_au",
)


@dataclass
class PluginIdentity:
    display_name: str
    format: str = ""
    vendor: Optional[str] = None
    version: Optional[str] = None
    source: str = ""
    recognized: bool = False    # 清理后的模块名不算已识别


def normalize_name(raw: str) -> str:
    """归一化名字：小写、去扩展名、空格/连字符/下划线折叠为单个下划线"""
    s = raw.strip().lower()
    s = re.sub(r"\.(dll|vst3|exe|sys|drv|ocx)$", "", s)
    s = re.sub(r"[\\/]", "_", s)
    s = re.sub(r"[\s\-]+", "_", s)
    s = re.sub(r"_+", "_", s)
    return s.strip("_")


def cleanup_module_name(raw: str) -> str:
    base = raw.rsplit("\\", 1)[-1].rsplit("/", 1)[-1]
    base = re.sub(r"\.[^.]+$", "", base)
    # Ableton 可用三连下划线分隔 VST3 包名和内部模块名
    base = base.split("___", 1)[0]
    lowered = base.lower()
    for suffix in _SUFFIX_STRIPS:
        if lowered.endswith(suffix) and len(base) - len(suffix) >= 3:
            base = base[: -len(suffix)]
            break
    return base.strip("_ -")


def vst3_bundle_name(image_path: Optional[str], image_name: Optional[str]) -> Optional[str]:
    """从路径/镜像名提取 .vst3 包名（去 .vst3 后缀）"""
    for candidate in (image_path, image_name):
        if not candidate:
            continue
        m = re.search(r"([^\\/]+)\.vst3(?:[\\/]|$)", candidate, re.I)
        if m:
            return m.group(1).strip()
    return None


def build_plugin_index(log_runs: List[LogRun],
                       scan_db_texts: Optional[List[str]] = None) -> Dict[str, PluginIdentity]:
    """以归一化名称为键，合并 Live 和扫描器日志中的插件身份"""
    index: Dict[str, PluginIdentity] = {}
    best_priority: Dict[str, int] = {}
    events: List[LogPluginEvent] = []
    for run in log_runs:
        events.extend(run.plugin_events)

    priority_map = {"loaded": 3, "restore": 2, "created": 2, "restored": 2,
                    "restore_failed": 1, "file_version": 0}

    for event in events:
        if not event.name:
            continue
        key = normalize_name(event.name)
        if not key:
            continue
        new_priority = priority_map.get(event.verb, 1)
        existing = index.get(key)
        if event.verb == "file_version":
            if existing is not None and not existing.version and event.version:
                existing.version = event.version
            continue
        if existing is not None and new_priority < best_priority.get(key, -1):
            continue
        best_priority[key] = new_priority
        index[key] = PluginIdentity(
            display_name=event.name,
            format=event.format,
            vendor=event.vendor,
            version=event.version,
            source="log",
            recognized=True,
        )

    for event in events:
        if event.verb == "path" and event.path:
            bundle = vst3_bundle_name(event.path, None)
            if bundle:
                key = normalize_name(bundle)
                index.setdefault(key, PluginIdentity(
                    display_name=bundle, format="VST3",
                    source="path", recognized=True))
    return index


def lookup_plugin(module_name: str, image_path: Optional[str],
                  index: Dict[str, PluginIdentity]) -> PluginIdentity:
    bundle = vst3_bundle_name(image_path, module_name)
    if bundle:
        identity = index.get(normalize_name(bundle))
        if identity and identity.format == "VST3":
            return identity
        return PluginIdentity(display_name=bundle, format="VST3",
                              source="path", recognized=True)

    key = normalize_name(module_name)
    identity = index.get(key)
    if identity:
        return identity
    # 仅去除明确的架构后缀，不做子串匹配
    for suffix in ("_x64", "_win64"):
        if key.endswith(suffix) and key[:-len(suffix)] in index:
            return index[key[:-len(suffix)]]
    cleaned = cleanup_module_name(module_name)
    return PluginIdentity(display_name=cleaned, format="",
                          source="name_cleanup", recognized=False)
