"""每个转储单独成记录，关联 Live 日志与 WER"""
from __future__ import annotations

import re
import struct
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Tuple

from analyzer.log_parser import proximity_events
from analyzer.models import CrashRecord, Evidence, LogRun
from analyzer.report_loader import ReportZip, ZipOpenError

# Live_<版本>_<构建日期>_<构建哈希>_<年>_<月>_<日>__<时>_<分>_<秒>.dmp
_DUMP_FILENAME_RE = re.compile(
    r"^Live_([0-9][0-9a-zA-Z.]*)_(\d{4}-\d{2}-\d{2})_([0-9a-fA-F]+)"
    r"_(\d{4})_(\d{2})_(\d{2})__(\d{2})_(\d{2})_(\d{2})\.dmp$"
)

_DUMP_FILENAME_FALLBACK_RE = re.compile(
    r"(\d{4})[_-](\d{2})[_-](\d{2})[_-]+(\d{2})[_-](\d{2})[_-](\d{2})"
)

STRONG_MATCH_MINUTES = 5
START_MATCH_SECONDS = 60

# minidump 头：签名 'MDMP'，TimeDateStamp 在偏移 0x14
_MDMP_SIGNATURE = b"MDMP"
_TIMEDATESTAMP_OFFSET = 0x14

# WER EventTime 是 FILETIME（1601-01-01 UTC 起，100ns 单位）
_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)


def parse_dump_filename(name: str) -> Optional[Tuple[datetime, Optional[str], Optional[str]]]:
    """返回进程启动时间（本地）、Live 版本和构建标识"""
    base = name.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
    m = _DUMP_FILENAME_RE.match(base)
    if m:
        version, _build_date, build_hash = m.group(1), m.group(2), m.group(3)
        y, mo, d, h, mi, s = (int(x) for x in m.groups()[3:])
        try:
            ts = datetime(y, mo, d, h, mi, s)
        except ValueError:
            ts = None
        if ts is not None:
            build = f"{_build_date}_{build_hash}"
            return ts, version, build
        return None
    m = _DUMP_FILENAME_FALLBACK_RE.search(base)
    if m:
        try:
            ts = datetime(*(int(x) for x in m.groups()))
            return ts, None, None
        except ValueError:
            return None
    return None


def read_minidump_header(entry_name: str, read_bytes) -> Tuple[Optional[datetime], Optional[str]]:
    """将 minidump 头的 UTC 崩溃时间转为本地时间"""
    data = read_bytes(entry_name, 32)
    if len(data) < 32:
        return None, "转储文件太小（不足 32 字节）"
    signature = data[:4]
    if signature != _MDMP_SIGNATURE:
        return None, f"minidump 签名无效：{signature!r}"
    (time_t,) = struct.unpack_from("<I", data, _TIMEDATESTAMP_OFFSET)
    if time_t == 0:
        return None, "时间戳为 0"
    try:
        return datetime.fromtimestamp(time_t), None
    except (OverflowError, OSError, ValueError):
        return None, f"时间戳无效：{time_t}"


def parse_wer_fields(text: str) -> Tuple[Dict[str, str], Optional[datetime]]:
    """展开 Sig[i].Name/Value 键值对，将 EventTime 转为本地时间"""
    fields: Dict[str, str] = {}
    sig_pairs: Dict[int, List[str]] = {}
    event_time = None
    for line in text.splitlines():
        line = line.strip()
        if "=" not in line:
            continue
        key, _, value = line.partition("=")
        key, value = key.strip(), value.strip()
        m = re.match(r"^Sig\[(\d+)\]\.Name$", key)
        if m:
            idx = int(m.group(1))
            pair = sig_pairs.setdefault(idx, ["", ""])
            pair[0] = value
            continue
        m = re.match(r"^Sig\[(\d+)\]\.Value$", key)
        if m:
            idx = int(m.group(1))
            pair = sig_pairs.setdefault(idx, ["", ""])
            pair[1] = value
            continue
        fields[key] = value
    for name, value in sig_pairs.values():
        if name:
            fields.setdefault(name, value)
    if "EventTime" in fields:
        try:
            ft = int(fields["EventTime"])
            event_time = (_FILETIME_EPOCH + timedelta(microseconds=ft // 10)).astimezone().replace(tzinfo=None)
        except (ValueError, OverflowError, OSError):
            event_time = None
    return fields, event_time


def read_wer(rz: ReportZip, entry: str) -> Tuple[Dict[str, str], Optional[datetime]]:
    """WER 文件通常使用带 BOM 的 UTF-16LE"""
    data = rz.read_bytes(entry)
    if data.startswith(b"\xff\xfe"):
        text = data.decode("utf-16", errors="replace")
    elif data.startswith(b"\xfe\xff"):
        text = data.decode("utf-16-be", errors="replace")
    else:
        text = data.decode("utf-8-sig", errors="replace")
    return parse_wer_fields(text)


def detect_crashes(rz: ReportZip, log_runs: List[LogRun]) -> List[CrashRecord]:
    """未关联的日志崩溃和 WER 各自成记录。按时间排序，未知时间置后"""
    layout = rz.layout
    records: List[CrashRecord] = []

    wer_entries = []
    for entry in layout.wer_entries:
        try:
            wer_fields, wer_time = read_wer(rz, entry)
            wer_entries.append((entry, wer_fields, wer_time))
        except (ZipOpenError, OSError):
            wer_entries.append((entry, {}, None))

    for entry in layout.dump_entries:
        record = CrashRecord(crash_id=len(records) + 1, dump_name=entry)
        evidence = record.evidence
        evidence.source = "dump"

        header_time, header_err = None, None
        try:
            header_time, header_err = read_minidump_header(entry, rz.read_bytes)
        except (ZipOpenError, OSError) as e:
            header_err = str(e)
        if header_time is not None:
            evidence.crash_time = header_time
            evidence.timestamp_source = "minidump_header"
            evidence.timestamp_confidence = "高"
        parsed = parse_dump_filename(entry)
        if parsed:
            start_ts, version, build = parsed
            evidence.process_start_time = start_ts
            evidence.live_version = version
            evidence.build = build
            if header_time is None:
                evidence.crash_time = start_ts
                evidence.timestamp_source = "dump_filename"
                evidence.timestamp_confidence = "低"
        if header_err and header_time is None:
            evidence.warnings.append(f"转储头时间戳不可用：{header_err}")
        if evidence.crash_time is None:
            entry_dt = rz.get_entry_datetime(entry)
            if entry_dt is not None:
                evidence.crash_time = entry_dt
                evidence.timestamp_source = "zip_entry"
                evidence.timestamp_confidence = "低"
            else:
                evidence.warnings.append("无法确定崩溃时间")

        matched = _match_log_run(evidence, header_time, log_runs)
        if matched is not None:
            evidence.log_run = matched
            evidence.source = "dump+log"
            evidence.log_context = proximity_events(matched)
            evidence.live_version = evidence.live_version or matched.live_version
            evidence.build = evidence.build or matched.build

        records.append(record)

    # WER 按实际崩溃时间关联，不使用启动时间或 ZIP 条目时间
    attached_wer_entries = set()
    for entry, fields, wer_time in wer_entries:
        if wer_time is None or not (fields.get("Fault Module Name") or fields.get("Exception Code")):
            continue
        nearby = []
        for record in records:
            ev = record.evidence
            actual = (ev.crash_time if ev.timestamp_source == "minidump_header" else
                      ev.log_run.crash_signal_time if ev.log_run else None)
            if actual is not None:
                delta = abs((wer_time - actual).total_seconds())
                if delta <= STRONG_MATCH_MINUTES * 60:
                    nearby.append((delta, ev))
        nearby.sort(key=lambda item: item[0])
        if nearby and (len(nearby) == 1 or nearby[0][0] < nearby[1][0]):
            ev = nearby[0][1]
            if not ev.wer_fields:
                ev.wer_fields = fields
                ev.source += "+wer"
                attached_wer_entries.add(entry)

    matched_runs = {id(r.evidence.log_run) for r in records if r.evidence.log_run is not None}
    for run in log_runs:
        if not run.is_crash or id(run) in matched_runs:
            continue
        record = CrashRecord(crash_id=len(records) + 1)
        evidence = record.evidence
        evidence.source = "log"
        evidence.log_run = run
        evidence.log_context = proximity_events(run)
        evidence.live_version = run.live_version
        evidence.build = run.build
        evidence.crash_time = run.crash_signal_time or run.end_time or run.start_time
        evidence.timestamp_source = "log_run"
        evidence.timestamp_confidence = "低" if run.crash_signal is None else "中"
        record.crash_time = evidence.crash_time
        records.append(record)

    for entry_w, wer_fields, wer_time in wer_entries:
        if entry_w in attached_wer_entries:
            continue
        if not any(k in wer_fields for k in ("Fault Module Name", "Exception Code")):
            continue
        record = CrashRecord(crash_id=len(records) + 1)
        evidence = record.evidence
        evidence.source = "wer"
        evidence.wer_fields = wer_fields
        evidence.crash_time = wer_time
        evidence.timestamp_source = "wer_eventtime"
        evidence.timestamp_confidence = "高" if wer_time is not None else "低"
        records.append(record)

    for i, r in enumerate(records, 1):
        fields = r.evidence.wer_fields
        module = fields.get("Fault Module Name", "")
        if module.lower() not in ("", "unknown"):
            r.evidence.faulting_module = module
            r.evidence.faulting_from_wer = True
        code = fields.get("Exception Code", "")
        if re.fullmatch(r"(?:0x)?[0-9a-f]{8}", code, re.I):
            r.evidence.exception_code = int(code, 16)
        r.crash_id = i
        r.crash_time = r.evidence.crash_time
        r.timestamp_source = r.evidence.timestamp_source
        r.timestamp_confidence = r.evidence.timestamp_confidence
    records.sort(key=lambda r: (r.crash_time is None, r.crash_time or datetime.min))
    for i, r in enumerate(records, 1):
        r.crash_id = i
    return records


def _match_log_run(evidence: Evidence, crash_time: Optional[datetime],
                   log_runs: List[LogRun]) -> Optional[LogRun]:
    """排除冲突的运行；证据无法区分候选时不关联"""
    matches = []
    for run in log_runs:
        if not run.is_crash or run.is_report_generation:
            continue
        version_match = bool(evidence.live_version and run.live_version)
        build_match = bool(evidence.build and run.build)
        if version_match and evidence.live_version.lower() != run.live_version.lower():
            continue
        if build_match and evidence.build.lower() != run.build.lower():
            continue
        start = evidence.process_start_time
        start_delta = (abs((start - run.start_time).total_seconds())
                       if start and run.start_time else None)
        if start_delta is not None and start_delta > START_MATCH_SECONDS:
            continue
        run_time = run.crash_signal_time or run.end_time
        if crash_time and run_time:
            if abs((run_time - crash_time).total_seconds()) > STRONG_MATCH_MINUTES * 60:
                continue
        elif start_delta is None or not run.crash_signal:
            continue
        if start_delta is None and not run.crash_signal_time:
            continue
        rank = (start_delta is not None, build_match, version_match, -round(start_delta or 0))
        matches.append((rank, run))
    matches.sort(key=lambda pair: pair[0], reverse=True)
    if matches and (len(matches) == 1 or matches[0][0] > matches[1][0]):
        return matches[0][1]
    return None
