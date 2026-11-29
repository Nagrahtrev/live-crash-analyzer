"""固定分类、异常码映射和规则基类。报告格式：分类 / 可选上下文"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from analyzer.models import Evidence

CATEGORY_ACCESS_VIOLATION = "Access Violation"
CATEGORY_HEAP_CORRUPTION = "Heap Corruption"
CATEGORY_STACK_OVERFLOW = "Stack Overflow"
CATEGORY_ILLEGAL_INSTRUCTION = "Illegal Instruction"
CATEGORY_STACK_BUFFER_OVERRUN = "Stack Buffer Overrun"
CATEGORY_CPP_EXCEPTION = "C++ Exception"
CATEGORY_MODULE_LOAD_FAILURE = "Module Load Failure"
CATEGORY_OUT_OF_MEMORY = "Out of Memory"
CATEGORY_PLUGIN_INIT_FAILURE = "Plugin Initialization Failure"
CATEGORY_AUDIO_DRIVER_FAILURE = "Audio Driver Failure"
CATEGORY_GRAPHICS_DRIVER_FAILURE = "Graphics Driver Failure"
CATEGORY_OTHER = "Other"

TAG_VST3_INIT = "VST3 Initialization"
TAG_VST2_INIT = "VST2 Initialization"
TAG_PLUGIN_SCAN = "Plugin Scan"
TAG_PLUGIN_LOAD = "Plugin Load"
TAG_AUDIO_PROCESSING = "Audio Processing"
TAG_DRIVER_CALL = "Driver Call"
TAG_GUI = "GUI"
TAG_MAX = "Max for Live"
TAG_LIVE_INTERNAL = "Live Internal"
TAG_STARTUP = "Startup"
TAG_SHUTDOWN = "Shutdown"

# 异常码 → 分类、英文名称
EXCEPTION_CODE_MAP: Dict[int, Tuple[str, str]] = {
    0xC0000005: (CATEGORY_ACCESS_VIOLATION, "Access violation"),
    0xC0000374: (CATEGORY_HEAP_CORRUPTION, "Heap corruption"),
    0xC00000FD: (CATEGORY_STACK_OVERFLOW, "Stack overflow"),
    0xC000001D: (CATEGORY_ILLEGAL_INSTRUCTION, "Illegal instruction"),
    0xC0000409: (CATEGORY_STACK_BUFFER_OVERRUN, "Stack buffer overrun"),
    0xE06D7363: (CATEGORY_CPP_EXCEPTION, "C++ exception"),
    0xC0000135: (CATEGORY_MODULE_LOAD_FAILURE, "DLL not found"),
    0xC000007B: (CATEGORY_MODULE_LOAD_FAILURE, "Bad image format"),
    0xC0000142: (CATEGORY_MODULE_LOAD_FAILURE, "DLL initialization failed"),
    0xC0000017: (CATEGORY_OUT_OF_MEMORY, "Not enough quota"),
    0x8007000E: (CATEGORY_OUT_OF_MEMORY, "Out of memory"),
    0x80000003: (CATEGORY_OTHER, "Breakpoint"),
}


@dataclass
class RuleMatch:
    category: str
    context_tag: Optional[str] = None
    notes: List[str] = field(default_factory=list)
    confidence_delta: int = 0
    rule_key: str = ""


class Rule(ABC):
    key: str = "base"

    @abstractmethod
    def match(self, evidence: Evidence) -> Optional[RuleMatch]:
        ...
