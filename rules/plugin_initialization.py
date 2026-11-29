"""插件加载与初始化规则。VST2 恢复失败只在崩溃邻近窗口内作为证据"""
from __future__ import annotations

from typing import Optional

from analyzer.models import (
    CATEGORY_PLUGIN_VST2,
    CATEGORY_PLUGIN_VST3,
    Evidence,
)
from rules.base import (
    CATEGORY_MODULE_LOAD_FAILURE,
    CATEGORY_PLUGIN_INIT_FAILURE,
    Rule,
    RuleMatch,
    TAG_PLUGIN_LOAD,
    TAG_PLUGIN_SCAN,
    TAG_VST2_INIT,
    TAG_VST3_INIT,
)

_PLUGIN_KINDS = {CATEGORY_PLUGIN_VST2, CATEGORY_PLUGIN_VST3}


class PluginInitializationRule(Rule):
    key = "plugin_initialization"

    def match(self, evidence: Evidence, ctx: Optional[dict] = None,
              base: Optional[RuleMatch] = None) -> Optional[RuleMatch]:
        ctx = ctx or {}
        culprit_kind = ctx.get("culprit_kind", "")
        plugin_context = (
            culprit_kind in _PLUGIN_KINDS and
            (ctx.get("stack_init") or ctx.get("log_plugin_near"))
        )

        if not plugin_context:
            return None

        if base is not None and base.category == CATEGORY_MODULE_LOAD_FAILURE:
            return RuleMatch(category=CATEGORY_MODULE_LOAD_FAILURE,
                             context_tag=TAG_PLUGIN_LOAD)
        if evidence.exception_code is None and (ctx.get("stack_init") or ctx.get("log_restore_failed")):
            tag = TAG_VST2_INIT if culprit_kind == CATEGORY_PLUGIN_VST2 else TAG_VST3_INIT
            if ctx.get("log_scan_near"):
                tag = TAG_PLUGIN_SCAN
            return RuleMatch(category=CATEGORY_PLUGIN_INIT_FAILURE,
                             context_tag=tag)
        return None
