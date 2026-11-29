"""音频驱动归因覆盖基础异常分类"""
from __future__ import annotations

from typing import Optional

from analyzer.models import CATEGORY_AUDIO_DRIVER, Evidence
from rules.base import (
    CATEGORY_AUDIO_DRIVER_FAILURE,
    Rule,
    RuleMatch,
    TAG_AUDIO_PROCESSING,
    TAG_DRIVER_CALL,
)


class AudioDriverRule(Rule):
    key = "audio_driver"

    def match(self, evidence: Evidence, ctx: Optional[dict] = None,
              base: Optional[RuleMatch] = None) -> Optional[RuleMatch]:
        if (ctx or {}).get("culprit_kind") != CATEGORY_AUDIO_DRIVER:
            return None
        tag = TAG_AUDIO_PROCESSING if (ctx or {}).get("stack_audio_process") else TAG_DRIVER_CALL
        return RuleMatch(category=CATEGORY_AUDIO_DRIVER_FAILURE, context_tag=tag)
