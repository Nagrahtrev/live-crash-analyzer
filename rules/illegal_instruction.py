"""Illegal Instruction 规则（0xC000001D）"""
from __future__ import annotations

from typing import Optional

from analyzer.models import Evidence
from rules.base import CATEGORY_ILLEGAL_INSTRUCTION, Rule, RuleMatch


class IllegalInstructionRule(Rule):
    key = "illegal_instruction"

    def match(self, evidence: Evidence, ctx: Optional[dict] = None) -> Optional[RuleMatch]:
        if evidence.exception_code != 0xC000001D:
            return None
        return RuleMatch(category=CATEGORY_ILLEGAL_INSTRUCTION)
