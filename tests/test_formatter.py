"""formatter 的单元测试"""
from __future__ import annotations

import unittest
from datetime import datetime

from analyzer.formatter import format_record, format_report
from analyzer.models import (
    CATEGORY_PLUGIN_VST3,
    CrashRecord,
    Diagnosis,
    Evidence,
    StackFrame,
)


def make_record(crash_id=1, confidence="高", category="Access Violation",
                context_tag="VST3 Initialization", culprit="MiniMeters - Audio-Server",
                culprit_kind=CATEGORY_PLUGIN_VST3, explanation="测试解释内容。",
                related=("Ableton Live 12 Suite.exe",), crash_time=None,
                errors=None):
    ev = Evidence()
    ev.live_version = "12.4.3"
    rec = CrashRecord(crash_id=crash_id, crash_time=crash_time or datetime(2026, 8, 3, 22, 35, 55),
                      timestamp_source="minidump_header", timestamp_confidence="高",
                      evidence=ev, errors=errors or [])
    rec.diagnosis = Diagnosis(
        culprit=culprit, culprit_kind=culprit_kind, category=category,
        context_tag=context_tag, explanation=explanation,
        related_factors=list(related), confidence=confidence,
        scoring=[], rule_key="access_violation")
    return rec


class TestFormatRecord(unittest.TestCase):

    def test_output_contains_required_sections(self):
        text = format_record(make_record(), 1, 1)
        for required in ("Crash #1", "时间：2026-08-03 22:35:55", "Live 版本：12.4.3",
                         "可能的触发者：MiniMeters - Audio-Server（VST3 插件）",
                         "Access Violation / VST3 Initialization",
                         "测试解释内容。", "相关因素：Ableton Live 12 Suite.exe"):
            self.assertIn(required, text)

    def test_normal_output_hides_registers_and_stacks(self):
        text = format_report([make_record()], "test.zip")
        for forbidden in ("rax=", "rip=", "STACK_TEXT", "0x00007ffd", "rsi=",
                          "kv", "lmv", "Parameter[0]"):
            self.assertNotIn(forbidden, text)

    def test_low_confidence_has_evidence_label(self):
        text = format_record(make_record(confidence="低"), 1, 1)
        self.assertIn("置信度：低（证据有限）", text)
        text_high = format_record(make_record(confidence="高"), 1, 1)
        self.assertNotIn("证据有限", text_high)

    def test_record_errors_listed(self):
        text = format_record(make_record(errors=["无法读取 dump"]), 1, 1)
        self.assertIn("无法读取 dump", text)

    def test_low_confidence_timestamp_source_annotation(self):
        rec = make_record()
        rec.timestamp_confidence = "低"
        rec.timestamp_source = "dump_filename"
        text = format_record(rec, 1, 1)
        self.assertIn("进程启动时间", text)

    def test_report_with_multiple_records_keeps_all(self):
        records = [make_record(1), make_record(2), make_record(3)]
        text = format_report(records, "test.zip")
        self.assertEqual(text.count("Crash #"), 3)
        self.assertIn("共发现 3 次崩溃", text)

    def test_report_no_records(self):
        text = format_report([], "empty.zip")
        self.assertIn("未识别到崩溃记录", text)

    def test_global_warnings_shown(self):
        text = format_report([make_record()], "t.zip",
                             global_warnings=["未找到 WinDbg"])
        self.assertIn("未找到 WinDbg", text)


if __name__ == "__main__":
    unittest.main()
