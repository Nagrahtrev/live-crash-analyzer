"""Stack Buffer Overrun 规则（0xC0000409，/GS 栈保护检测）"""
from __future__ import annotations

from typing import Optional

from analyzer.models import Evidence
from rules.base import CATEGORY_STACK_BUFFER_OVERRUN, Rule, RuleMatch


class StackBufferOverrunRule(Rule):
    key = "stack_buffer_overrun"

    def match(self, evidence: Evidence, ctx: Optional[dict] = None) -> Optional[RuleMatch]:
        if evidence.exception_code != 0xC0000409:
            return None
        return RuleMatch(category=CATEGORY_STACK_BUFFER_OVERRUN)
