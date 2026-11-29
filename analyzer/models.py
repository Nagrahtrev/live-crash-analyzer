"""崩溃记录、证据与诊断。时间戳统一为不带时区的本地时间"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple

CATEGORY_PLUGIN_VST3 = "plugin_vst3"
CATEGORY_PLUGIN_VST2 = "plugin_vst2"
CATEGORY_LIVE_APP = "live_app"
CATEGORY_MAX = "max_for_live"
CATEGORY_AUDIO_DRIVER = "audio_driver"
CATEGORY_GPU_DRIVER = "gpu_driver"
CATEGORY_WINDOWS_SYSTEM = "windows_system"
CATEGORY_THIRD_PARTY = "third_party"
CATEGORY_UNKNOWN = "unknown"

CATEGORY_CN = {
    CATEGORY_PLUGIN_VST3: "VST3 插件",
    CATEGORY_PLUGIN_VST2: "VST2 插件",
    CATEGORY_LIVE_APP: "Ableton Live 主程序",
    CATEGORY_MAX: "Max for Live",
    CATEGORY_AUDIO_DRIVER: "音频驱动",
    CATEGORY_GPU_DRIVER: "显卡驱动",
    CATEGORY_WINDOWS_SYSTEM: "Windows 系统组件",
    CATEGORY_THIRD_PARTY: "第三方组件",
    CATEGORY_UNKNOWN: "未知模块",
}


@dataclass
class StackFrame:
    index: int
    module: str
    symbol: str = ""
    offset: Optional[int] = None
    address: Optional[str] = None
    raw: str = ""


@dataclass
class ModuleInfo:
    """lmv / lmvm 中的已加载模块"""
    name: str
    base: Optional[str] = None
    image_path: Optional[str] = None
    image_name: Optional[str] = None
    file_version: Optional[str] = None
    product_version: Optional[str] = None
    company: Optional[str] = None
    product_name: Optional[str] = None
    pe_timestamp: Optional[int] = None
    category: str = CATEGORY_UNKNOWN
    category_confidence: str = "低"


@dataclass
class LogPluginEvent:
    line_no: int
    format: str
    verb: str
    name: Optional[str] = None
    vendor: Optional[str] = None
    version: Optional[str] = None
    path: Optional[str] = None
    raw: str = ""


@dataclass
class LogRun:
    """Log.txt 中的一次 Live 运行"""
    index: int
    lines: List[str] = field(default_factory=list)
    start_line: int = 0                                     # 全局行号，从 0 起
    end_line: int = 0
    start_time: Optional[datetime] = None
    end_time: Optional[datetime] = None
    is_crash: bool = False
    crash_signal: Optional[str] = None
    crash_signal_time: Optional[datetime] = None
    is_report_generation: bool = False
    live_version: Optional[str] = None
    build: Optional[str] = None
    plugin_events: List[LogPluginEvent] = field(default_factory=list)
    audio_device: Optional[str] = None
    gpu_adapter: Optional[str] = None


@dataclass
class Evidence:
    """一次崩溃收集到的全部证据（来自 dump / 日志 / WER）"""
    source: str = ""                        # "dump" | "log" | "wer" | "dump+log" 等
    crash_time: Optional[datetime] = None
    timestamp_source: str = ""              # "minidump_header" | "dump_filename" | "log_run" | "wer_eventtime" | "zip_entry"
    timestamp_confidence: str = ""
    process_start_time: Optional[datetime] = None  # 来自 dump 文件名的进程启动时间
    live_version: Optional[str] = None
    build: Optional[str] = None
    exception_code: Optional[int] = None
    exception_name: Optional[str] = None
    exception_address: Optional[str] = None
    exception_symbol: Optional[str] = None
    access_type: Optional[str] = None
    access_address: Optional[str] = None
    faulting_module: Optional[str] = None
    image_name: Optional[str] = None
    process_name: Optional[str] = None
    thread_id: Optional[int] = None
    stack_frames: List[StackFrame] = field(default_factory=list)
    modules: Dict[str, ModuleInfo] = field(default_factory=dict)  # key = 小写模块名
    log_run: Optional[LogRun] = None
    log_context: List[LogPluginEvent] = field(default_factory=list)
    wer_fields: Dict[str, str] = field(default_factory=dict)
    cdb_ok: bool = False
    cdb_partial: bool = False               # cdb 未完整完成，但有可用转储证据
    faulting_from_wer: bool = False         # 故障模块不是 cdb 的直接证据
    warnings: List[str] = field(default_factory=list)


@dataclass
class Diagnosis:
    """最终诊断结论"""
    culprit: str
    culprit_kind: str
    category: str
    context_tag: Optional[str] = None
    explanation: str = ""
    related_factors: List[str] = field(default_factory=list)
    confidence: str = "中"
    scoring: List[Dict] = field(default_factory=list)
    rule_key: str = ""


@dataclass
class CrashRecord:
    """一次崩溃的完整记录"""
    crash_id: int
    crash_time: Optional[datetime] = None
    timestamp_source: str = ""
    timestamp_confidence: str = ""
    process_start_time: Optional[datetime] = None
    dump_name: Optional[str] = None
    dump_extracted_path: Optional[Path] = None
    evidence: Evidence = field(default_factory=Evidence)
    diagnosis: Optional[Diagnosis] = None
    errors: List[str] = field(default_factory=list)
