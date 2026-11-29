"""Access Violation（0xC0000005）及其上下文标签"""
from __future__ import annotations

from typing import Optional

from analyzer.models import Evidence
from rules.base import (
    CATEGORY_ACCESS_VIOLATION,
    Rule,
    RuleMatch,
    TAG_AUDIO_PROCESSING,
    TAG_PLUGIN_SCAN,
    TAG_VST2_INIT,
    TAG_VST3_INIT,
)

_AUDIO_PROCESS_SYMBOLS = (
    "process", "processreplacing", "processdouble", "audiothread",
    "render", "getoutputlatency",
)


def _stack_has(stack_frames, keywords) -> bool:
    for frame in stack_frames:
        sym = (frame.symbol or "").lower()
        if any(k in sym for k in keywords):
            return True
    return False


class AccessViolationRule(Rule):
    key = "access_violation"

    def match(self, evidence: Evidence, ctx: Optional[dict] = None) -> Optional[RuleMatch]:
        if evidence.exception_code != 0xC0000005:
            return None
        ctx = ctx or {}
        tag = None
        if ctx.get("stack_init"):
            tag = TAG_VST2_INIT if ctx["culprit_kind"] == "plugin_vst2" else TAG_VST3_INIT
        elif ctx.get("log_plugin_near") and ctx.get("log_scan_near"):
            tag = TAG_PLUGIN_SCAN
        elif _stack_has(evidence.stack_frames, _AUDIO_PROCESS_SYMBOLS):
            tag = TAG_AUDIO_PROCESSING
        return RuleMatch(category=CATEGORY_ACCESS_VIOLATION, context_tag=tag)
