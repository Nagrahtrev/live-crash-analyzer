"""Stack Overflow 规则（0xC00000FD）"""
from __future__ import annotations

from typing import Optional

from analyzer.models import Evidence
from rules.base import CATEGORY_STACK_OVERFLOW, Rule, RuleMatch


class StackOverflowRule(Rule):
    key = "stack_overflow"

    def match(self, evidence: Evidence, ctx: Optional[dict] = None) -> Optional[RuleMatch]:
        if evidence.exception_code != 0xC00000FD:
            return None
        return RuleMatch(category=CATEGORY_STACK_OVERFLOW)
