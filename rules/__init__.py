"""先匹配异常分类，再用首个上下文规则补充标签或覆盖分类"""
from __future__ import annotations

from typing import List, Optional

from analyzer.models import Evidence
from rules.access_violation import AccessViolationRule
from rules.audio_driver import AudioDriverRule
from rules.base import CATEGORY_OTHER, Rule, RuleMatch
from rules.cpp_exception import CppExceptionRule
from rules.graphics_driver import GraphicsDriverRule
from rules.heap_corruption import HeapCorruptionRule
from rules.illegal_instruction import IllegalInstructionRule
from rules.module_load_failure import ModuleLoadFailureRule
from rules.other import OtherRule
from rules.out_of_memory import OutOfMemoryRule
from rules.plugin_initialization import PluginInitializationRule
from rules.stack_buffer_overrun import StackBufferOverrunRule
from rules.stack_overflow import StackOverflowRule

EXCEPTION_RULES: List[Rule] = [
    AccessViolationRule(),
    HeapCorruptionRule(),
    StackOverflowRule(),
    IllegalInstructionRule(),
    StackBufferOverrunRule(),
    CppExceptionRule(),
    ModuleLoadFailureRule(),
    OutOfMemoryRule(),
    OtherRule(),
]

CONTEXT_RULES: List[Rule] = [
    PluginInitializationRule(),
    AudioDriverRule(),
    GraphicsDriverRule(),
]


def match_exception(evidence: Evidence, ctx: Optional[dict] = None) -> RuleMatch:
    """无匹配异常时使用 OtherRule"""
    for rule in EXCEPTION_RULES:
        result = rule.match(evidence, ctx)
        if result is not None:
            result.rule_key = rule.key
            return result
    return RuleMatch(category=CATEGORY_OTHER, rule_key="fallback")


def match_context(evidence: Evidence, ctx: Optional[dict] = None,
                  base: Optional[RuleMatch] = None) -> Optional[RuleMatch]:
    for rule in CONTEXT_RULES:
        result = rule.match(evidence, ctx, base)
        if result is not None:
            result.rule_key = rule.key
            return result
    return None
