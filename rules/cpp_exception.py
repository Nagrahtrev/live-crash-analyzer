"""C++ Exception 规则（0xE06D7363，MSVC 抛出未处理异常）"""
from __future__ import annotations

from typing import Optional

from analyzer.models import Evidence
from rules.base import CATEGORY_CPP_EXCEPTION, Rule, RuleMatch


class CppExceptionRule(Rule):
    key = "cpp_exception"

    def match(self, evidence: Evidence, ctx: Optional[dict] = None) -> Optional[RuleMatch]:
        if evidence.exception_code != 0xE06D7363:
            return None
        return RuleMatch(category=CATEGORY_CPP_EXCEPTION)
