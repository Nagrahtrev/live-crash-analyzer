"""显卡驱动归因覆盖基础异常分类"""
from __future__ import annotations

from typing import Optional

from analyzer.models import CATEGORY_GPU_DRIVER, Evidence
from rules.base import (
    CATEGORY_GRAPHICS_DRIVER_FAILURE,
    Rule,
    RuleMatch,
    TAG_DRIVER_CALL,
    TAG_GUI,
)


class GraphicsDriverRule(Rule):
    key = "graphics_driver"

    def match(self, evidence: Evidence, ctx: Optional[dict] = None,
              base: Optional[RuleMatch] = None) -> Optional[RuleMatch]:
        if (ctx or {}).get("culprit_kind") != CATEGORY_GPU_DRIVER:
            return None
        tag = TAG_GUI if (ctx or {}).get("gui_context") else TAG_DRIVER_CALL
        return RuleMatch(category=CATEGORY_GRAPHICS_DRIVER_FAILURE, context_tag=tag)
