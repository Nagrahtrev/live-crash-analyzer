"""Heap Corruption（0xC0000374）。检测点不等于损坏位置"""
from __future__ import annotations

from typing import Optional

from analyzer.models import Evidence
from rules.base import CATEGORY_HEAP_CORRUPTION, Rule, RuleMatch


class HeapCorruptionRule(Rule):
    key = "heap_corruption"

    def match(self, evidence: Evidence, ctx: Optional[dict] = None) -> Optional[RuleMatch]:
        if evidence.exception_code != 0xC0000374:
            return None
        return RuleMatch(
            category=CATEGORY_HEAP_CORRUPTION,
            notes=[
                "堆损坏可能早于检测点，由其他模块造成。"
            ],
        )
