"""中文报告与调试输出。原始栈仅在调试模式显示"""
from __future__ import annotations

import sys
from datetime import datetime
from typing import List, Optional

from analyzer.models import CATEGORY_CN, CrashRecord, Diagnosis

LINE = "=" * 60
SEP = "-" * 60

_CONFIDENCE_TEXT = {"高": "高", "中": "中", "低": "低（证据有限）"}

_TIMESTAMP_SOURCE_TEXT = {
    "minidump_header": "崩溃转储",
    "dump_filename": "转储文件名，记录的是进程启动时间",
    "log_run": "Live 日志",
    "wer_eventtime": "Windows 错误报告",
    "zip_entry": "ZIP 条目时间，近似值",
}


def setup_console_encoding() -> None:
    """控制台使用当前 Windows 代码页，重定向时使用 UTF-8"""
    try:
        if sys.stdout.isatty():
            import ctypes
            cp = ctypes.windll.kernel32.GetConsoleOutputCP()
            sys.stdout.reconfigure(encoding=f"cp{cp}", errors="replace")
            sys.stderr.reconfigure(encoding=f"cp{cp}", errors="replace")
        else:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass


def _fmt_time(t: Optional[datetime]) -> str:
    return t.strftime("%Y-%m-%d %H:%M:%S") if t else "未知"


def _culprit_line(d: Diagnosis) -> str:
    kind_cn = CATEGORY_CN.get(d.culprit_kind)
    if kind_cn and d.culprit_kind != "unknown":
        return f"可能的触发者：{d.culprit}（{kind_cn}）"
    return f"可能的触发者：{d.culprit}"


def format_record(record: CrashRecord, index: int, total: int) -> str:
    d = record.diagnosis
    lines: List[str] = []
    lines.append(f"Crash #{index}")
    time_text = _fmt_time(record.crash_time)
    if record.timestamp_confidence == "低" and record.timestamp_source in _TIMESTAMP_SOURCE_TEXT:
        time_text += f"（来源：{_TIMESTAMP_SOURCE_TEXT[record.timestamp_source]}）"
    lines.append(f"时间：{time_text}")
    if record.evidence.live_version:
        lines.append(f"Live 版本：{record.evidence.live_version}")
    lines.append("")

    if d is None:
        lines.append("无法完成诊断：")
        for err in record.errors:
            lines.append(f"  - {err}")
        return "\n".join(lines)

    lines.append(_culprit_line(d))
    lines.append("")

    category_line = d.category + (f" / {d.context_tag}" if d.context_tag else "")
    lines.append(category_line)
    lines.append("")

    lines.append(d.explanation)
    if d.related_factors:
        lines.append("")
        lines.append("相关因素：" + "、".join(d.related_factors))

    lines.append("")
    lines.append(f"置信度：{_CONFIDENCE_TEXT.get(d.confidence, d.confidence)}")

    warnings = record.errors + record.evidence.warnings
    if warnings:
        lines.append("")
        lines.append("分析警告：")
        for err in warnings:
            lines.append(f"  - {err}")
    return "\n".join(lines)


def format_report(records: List[CrashRecord], zip_path: str,
                  stats: Optional[dict] = None,
                  global_warnings: Optional[List[str]] = None) -> str:
    stats = stats or {}
    lines: List[str] = []
    lines.append("Ableton Live Crash Analysis")
    lines.append(LINE)
    lines.append(f"输入：{zip_path}")
    total = len(records)
    if total == 0:
        lines.append("未识别到崩溃记录。")
        return "\n".join(lines)
    summary_parts = [f"共发现 {total} 次崩溃"]
    if stats.get("dump_analyzed"):
        summary_parts.append(f"{stats['dump_analyzed']} 次完成转储分析")
    if stats.get("dump_partial"):
        summary_parts.append(f"{stats['dump_partial']} 次部分转储分析")
    if stats.get("wer"):
        summary_parts.append(f"{stats['wer']} 次使用 WER（无可用转储分析）")
    if stats.get("log_only"):
        summary_parts.append(f"{stats['log_only']} 次仅基于日志")
    if stats.get("no_evidence"):
        summary_parts.append(f"{stats['no_evidence']} 次缺少可用诊断证据")
    lines.append("，".join(summary_parts))
    if global_warnings:
        lines.append("")
        lines.append("提示：")
        for w in global_warnings:
            lines.append(f"  - {w}")
    lines.append(LINE)

    for i, record in enumerate(records, 1):
        lines.append("")
        lines.append(format_record(record, i, total))
        lines.append("")
        lines.append(SEP)
    return "\n".join(lines)


def format_debug_info(debug: dict) -> str:
    lines: List[str] = []
    lines.append("")
    lines.append(LINE)
    lines.append("调试信息（--debug）")
    lines.append(LINE)

    if debug.get("cdb_path"):
        lines.append(f"cdb 路径：{debug['cdb_path']}")
    if debug.get("temp_dir"):
        lines.append(f"临时目录（已保留）：{debug['temp_dir']}")

    for item in debug.get("steps", []):
        lines.append(f"[步骤] {item}")

    for record_dbg in debug.get("records", []):
        lines.append("")
        lines.append(f"--- Crash #{record_dbg['id']}：诊断证据 ---")
        for key in ("dump_name", "crash_time", "timestamp_source", "exception_code",
                    "exception_address", "exception_symbol", "access_type",
                    "faulting_module", "process_name", "thread_id", "live_version"):
            if record_dbg.get(key) is not None:
                lines.append(f"  {key}: {record_dbg[key]}")
        for f in record_dbg.get("stack_frames", []):
            lines.append(f"  栈帧: {f}")
        if record_dbg.get("log_context"):
            lines.append("  崩溃前的插件事件：")
            for e in record_dbg["log_context"]:
                lines.append(f"    {e}")
        if record_dbg.get("scoring"):
            lines.append("  评分明细：")
            for row in record_dbg["scoring"]:
                lines.append(f"    {row['候选']:35s} {row['类别']:20s} {row['分数']:5.0f}  "
                             f"{', '.join(row['理由'])}")
        if record_dbg.get("rule_key"):
            lines.append(f"  诊断规则：{record_dbg['rule_key']}")
        if record_dbg.get("cdb_log_path"):
            lines.append(f"  cdb 异常分析日志：{record_dbg['cdb_log_path']}")
        if record_dbg.get("cdb_module_log_path"):
            lines.append(f"  cdb 模块详情日志：{record_dbg['cdb_module_log_path']}")
        if record_dbg.get("encoding"):
            lines.append(f"  Log.txt 编码：{record_dbg['encoding']}")
    return "\n".join(lines)
