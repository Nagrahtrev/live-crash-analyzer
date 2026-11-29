"""解析 Log.txt 的运行分段、崩溃信号和插件事件"""
from __future__ import annotations

import re
from datetime import datetime
from typing import List, Optional, Tuple

from analyzer.models import LogPluginEvent, LogRun

LINE_RE = re.compile(
    r"^(?:(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?):\s*)?"
    r"(?:(?P<sev>info|warning|error):\s*)?(?P<msg>.*)$"
)

_HASHMARK_RE = re.compile(r"^#{5,}\s*$")

# 普通 Exception 行可能来自 Max 或 RemoteScript，不作为崩溃信号
_CRASH_SIGNALS = [
    (re.compile(r"^Exception:\s*Windows Exception\s*$"), "Windows Exception"),
    (re.compile(r"^Exception:\s*Fatal Error:\s*(.+)$"), "Fatal Error: {detail}"),
    (re.compile(r"^Aborting with crashdump\s*$"), "Aborting with crashdump"),
    (re.compile(r"^Aborting with error code:\s*\S.*$"), "Aborting with error code"),
]

_PACKAGING_MARKERS = [
    "BugReporter: Creating crash report pack",
    "WebConnectStarter: Found crash file",
    "WebConnectStarter: copied crash file",
    "Default App: Detected a prior crash",
    "ReportBug (Reason = KPriorCrash",
]

_EXIT_MARKERS = ("Exit: End", "Live App: GlobalExit(): End", "Live App: GlobalExit( ): End")

PROXIMITY_WINDOW = 20

def parse_line(line: str) -> Tuple[Optional[datetime], Optional[str], str]:
    """返回时间戳、级别和消息；前缀字段可缺省"""
    m = LINE_RE.match(line)
    if not m:
        return None, None, line
    ts = None
    if m.group("ts"):
        try:
            ts = datetime.strptime(m.group("ts"), "%Y-%m-%dT%H:%M:%S.%f")
        except ValueError:
            try:
                ts = datetime.strptime(m.group("ts"), "%Y-%m-%dT%H:%M:%S")
            except ValueError:
                ts = None
    return ts, m.group("sev"), m.group("msg")


def extract_timestamp(line: str) -> Optional[datetime]:
    return parse_line(line)[0]


def _is_separator(msg: str) -> bool:
    return bool(_HASHMARK_RE.match(msg))


def split_runs(lines: List[str]) -> List[Tuple[int, int]]:
    """返回各次运行的行号范围（含首尾）。

    以 ##### / Started: / ##### 中的 Started 行分段，避免合并正文只有一行的运行。
    无 Started 行的旧格式按分隔行间距分组
    """
    sep_idx = {i for i, line in enumerate(lines) if _is_separator(parse_line(line)[2])}
    if not sep_idx:
        return [(0, len(lines) - 1)] if lines else []

    started_idx = [i for i, line in enumerate(lines) if parse_line(line)[2].startswith("Started:")]

    if not started_idx:
        ordered = sorted(sep_idx)
        groups: List[List[int]] = []
        current = [ordered[0]]
        for i in ordered[1:]:
            if i - current[-1] <= 2:
                current.append(i)
            else:
                groups.append(current)
                current = [i]
        groups.append(current)
        starts = [g[0] for g in groups]
    else:
        starts = []
        for s in started_idx:
            group = [i for i in sep_idx if s - 2 <= i <= s + 2]
            starts.append(min(group + [s]))

    runs: List[Tuple[int, int]] = []
    if starts[0] > 0:
        runs.append((0, starts[0] - 1))
    for gi in range(len(starts)):
        start = starts[gi]
        end = starts[gi + 1] - 1 if gi + 1 < len(starts) else len(lines) - 1
        runs.append((start, max(start, end)))
    return runs


def extract_live_version_from_started(msg: str) -> Optional[Tuple[str, str]]:
    """从 'Started: Live 12.4.3 Build: 2026-07-07_e3d8be4d07' 提取 (版本, 构建)"""
    m = re.match(r"^Started:\s*Live\s+([0-9][0-9a-zA-Z.]*)\s+Build:\s*(\S+)\s*$", msg)
    if m:
        return m.group(1), m.group(2)
    return None


def extract_live_version_from_init(msg: str) -> Optional[Tuple[str, str]]:
    """从 "Init: Version: 'Live 12.4.3 Build: ...' N" 提取 (版本, 构建)"""
    m = re.match(r"^Init:\s*Version:\s*'Live\s+([0-9][0-9a-zA-Z.]*)\s+Build:\s*(\S+)'", msg)
    if m:
        return m.group(1), m.group(2)
    return None


def extract_crash_signal(msg: str) -> Optional[str]:
    for pattern, template in _CRASH_SIGNALS:
        m = pattern.match(msg)
        if m:
            if m.groups():
                return template.format(detail=m.group(1).strip())
            return template
    return None


def _has_exit_marker(msg: str) -> bool:
    return any(marker in msg for marker in _EXIT_MARKERS)


def _is_packaging_marker(msg: str) -> bool:
    return any(marker in msg for marker in _PACKAGING_MARKERS)


def extract_plugin_event(line_no: int, msg: str) -> Optional[LogPluginEvent]:
    m = re.match(r"^(VST2|VST3|AU):\s*(.*)$", msg)
    if m:
        fmt, rest = m.group(1), m.group(2)
        m2 = re.match(r"^DLL File Version:\s*(\S+)", rest)
        if m2:
            return LogPluginEvent(line_no, fmt, "file_version", version=m2.group(1), raw=msg)
        m2 = re.match(r"^Going to restore:\s*(.+)$", rest)
        if m2:
            return LogPluginEvent(line_no, fmt, "restore", name=m2.group(1).strip(), raw=msg)
        m2 = re.match(r"^plugin processor successfully loaded:\s*(.*?)\s*'([^']+)'\s*v([^\s]+)", rest)
        if m2:
            return LogPluginEvent(line_no, fmt, "loaded",
                                  name=m2.group(2).strip(), vendor=m2.group(1).strip(),
                                  version=m2.group(3), raw=msg)
        m2 = re.match(r"^Restored:\s*(.+)$", rest)
        if m2:
            return LogPluginEvent(line_no, fmt, "restored", name=m2.group(1).strip(), raw=msg)
        m2 = re.match(r"^Created:\s*(.+)$", rest)
        if m2:
            return LogPluginEvent(line_no, fmt, "created", name=m2.group(1).strip(), raw=msg)
        m2 = re.match(r"^Restore\s+\d+\s+failed:\s*(.+)$", rest)
        if m2:
            return LogPluginEvent(line_no, fmt, "restore_failed", name=m2.group(1).strip(), raw=msg)
        return None

    m = re.match(r"^PluginManager:\s*Scan\s*(start|end)", msg)
    if m:
        return LogPluginEvent(line_no, "", "scan_" + m.group(1).lower(), raw=msg)
    if re.match(r"^Plugins:\s*start scanner process", msg):
        return LogPluginEvent(line_no, "", "scan_start", raw=msg)
    m = re.match(r'^Splice:\s*Use plugin at:\s*"([^"]+)"', msg)
    if m:
        return LogPluginEvent(line_no, "", "path", path=m.group(1), raw=msg)
    return None


_AUDIO_DEVICE_RE = re.compile(r"^DirectSound:\s*\d+\.\s*DirectSound device:\s*(.+)$")
_GPU_ADAPTER_RES = [
    re.compile(r"^Init:\s*GraphicsDevice:\s*'([^']+)'"),
    re.compile(r"^TD3dSurface:\s*Adapter:\s*'([^']+)'"),
]


def extract_audio_device(msg: str) -> Optional[str]:
    m = _AUDIO_DEVICE_RE.match(msg)
    return m.group(1).strip() if m else None


def extract_gpu_adapter(msg: str) -> Optional[str]:
    for pattern in _GPU_ADAPTER_RES:
        m = pattern.match(msg)
        if m:
            return m.group(1).strip()
    return None


def parse_run(lines: List[str], start_line: int, end_line: int, index: int, is_last: bool) -> LogRun:
    run = LogRun(index=index, lines=list(lines), start_line=start_line, end_line=end_line)

    has_exit = False
    has_packaging = False
    for i, line in enumerate(lines):
        ts, _, msg = parse_line(line)
        if ts is not None:
            if run.start_time is None:
                run.start_time = ts
            run.end_time = ts

        if not msg.strip():
            continue

        if run.live_version is None:
            ver = extract_live_version_from_started(msg) or extract_live_version_from_init(msg)
            if ver:
                run.live_version, run.build = ver

        signal = extract_crash_signal(msg)
        if signal and run.crash_signal is None:
            run.crash_signal = signal
            run.crash_signal_time = ts
        if _has_exit_marker(msg):
            has_exit = True
        if _is_packaging_marker(msg):
            has_packaging = True

        event = extract_plugin_event(start_line + i, msg)
        if event:
            # DLL File Version 不含插件名，沿用同格式最近的 restore 名称
            if event.verb == "file_version" and event.name is None:
                for prev in reversed(run.plugin_events):
                    if prev.format == event.format and prev.verb == "restore" and prev.name:
                        event.name = prev.name
                        break
            run.plugin_events.append(event)

        if run.audio_device is None:
            run.audio_device = extract_audio_device(msg)
        if run.gpu_adapter is None:
            run.gpu_adapter = extract_gpu_adapter(msg)

    if run.crash_signal is not None:
        run.is_crash = True
    if has_packaging:
        run.is_report_generation = True
    if not run.is_crash and not has_exit and not has_packaging and not is_last \
            and run.live_version is not None:
        run.is_crash = True  # 末段可能被截断，扫描器日志也可能没有 Exit

    return run


def parse_log(data) -> List[LogRun]:
    """按日志顺序返回各次运行"""
    if isinstance(data, str):
        text = data
    else:
        from analyzer.report_loader import decode_text
        text, _ = decode_text(data)
    lines = text.splitlines()
    spans = split_runs(lines)
    runs = []
    for idx, (start, end) in enumerate(spans):
        run = parse_run(lines[start:end + 1], start, end, idx, is_last=(idx == len(spans) - 1))
        runs.append(run)
    return runs


def proximity_events(run: LogRun, window: int = PROXIMITY_WINDOW) -> List[LogPluginEvent]:
    """返回运行末尾窗口内的插件事件"""
    threshold = run.end_line - window
    return [e for e in run.plugin_events if e.line_no >= threshold]
