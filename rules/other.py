"""兜底规则：无异常码 / 未知异常码"""
from __future__ import annotations

from typing import Optional

from analyzer.models import Evidence
from rules.base import CATEGORY_OTHER, EXCEPTION_CODE_MAP, Rule, RuleMatch


class OtherRule(Rule):
    key = "other"

    def match(self, evidence: Evidence, ctx: Optional[dict] = None) -> Optional[RuleMatch]:
        if evidence.exception_code is None:
            run = evidence.log_run
            if run is not None and run.crash_signal:
                return RuleMatch(
                    category=CATEGORY_OTHER,
                    notes=["Live 日志记录了异常，未提供异常码。"]
                )
            return RuleMatch(category=CATEGORY_OTHER)
        if evidence.exception_code not in EXCEPTION_CODE_MAP:
            return RuleMatch(
                category=CATEGORY_OTHER,
                notes=[f"未识别的异常码：0x{evidence.exception_code:08X}。"]
            )
        return None
