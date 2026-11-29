"""Module Load Failure：DLL 缺失、镜像格式无效或初始化失败"""
from __future__ import annotations

from typing import Optional

from analyzer.models import Evidence
from rules.base import CATEGORY_MODULE_LOAD_FAILURE, Rule, RuleMatch

_LOAD_FAILURE_CODES = {0xC0000135, 0xC000007B, 0xC0000142}


class ModuleLoadFailureRule(Rule):
    key = "module_load_failure"

    def match(self, evidence: Evidence, ctx: Optional[dict] = None) -> Optional[RuleMatch]:
        if evidence.exception_code not in _LOAD_FAILURE_CODES:
            return None
        return RuleMatch(
            category=CATEGORY_MODULE_LOAD_FAILURE,
            notes=[
                "Windows 加载器通常只报告失败，不是加载失败的模块。"
            ],
        )
