"""Out of Memory 规则（0xC0000017 / 0x8007000E，或日志 Fatal Error: Out of memory）"""
from __future__ import annotations

from typing import Optional

from analyzer.models import Evidence
from rules.base import CATEGORY_OUT_OF_MEMORY, Rule, RuleMatch

_OOM_CODES = {0xC0000017, 0x8007000E}


class OutOfMemoryRule(Rule):
    key = "out_of_memory"

    def match(self, evidence: Evidence, ctx: Optional[dict] = None) -> Optional[RuleMatch]:
        if evidence.exception_code in _OOM_CODES:
            return RuleMatch(category=CATEGORY_OUT_OF_MEMORY)
        run = evidence.log_run
        if run is not None and run.crash_signal and "Out of memory" in run.crash_signal:
            return RuleMatch(category=CATEGORY_OUT_OF_MEMORY)
        return None
