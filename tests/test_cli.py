"""CLI 测试"""
from __future__ import annotations

import os
from contextlib import redirect_stdout
from io import StringIO
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from analyzer.debugger import CdbResult
from analyzer.models import CrashRecord, Diagnosis, Evidence
from main import choose_zip_interactive, main

from tests.fixtures import make_dump_bytes, make_zip
from tests.test_dump_analyzer import make_lmvm_output


def _fake_pipeline_result(records=None, degraded=False):
    records = records or []
    return _FakeResult(records, degraded, {"cdb_path": None, "temp_dir": None,
                                           "steps": [], "records": []})


class _FakeResult:
    def __init__(self, records, degraded, debug):
        self.records = records
        self.global_warnings = []
        self.degraded = degraded
        self.debug = debug


def _make_record():
    ev = Evidence()
    ev.cdb_ok = True
    ev.live_version = "12.4.3"
    rec = CrashRecord(crash_id=1, evidence=ev)
    rec.diagnosis = Diagnosis(culprit="MiniMeters", culprit_kind="plugin_vst3",
                              category="Access Violation", context_tag="VST3 Initialization",
                              explanation="测试解释。", related_factors=["Ableton Live"],
                              confidence="高", scoring=[], rule_key="x")
    return rec


class TestCli(unittest.TestCase):

    def test_no_args_interactive_filedialog_mocked(self):
        with tempfile.TemporaryDirectory() as tmp:
            zip_file = os.path.join(tmp, "崩溃报告 测试.zip")
            with open(zip_file, "wb") as f:
                f.write(make_zip({"Preferences/Log.txt": b"log"}))
            with mock.patch("main.choose_zip_interactive", return_value=Path(zip_file)):
                with mock.patch("pipeline.Pipeline.run",
                                return_value=_fake_pipeline_result([_make_record()])):
                    code = main([])
            self.assertEqual(code, 0)

    def test_positional_zip_runs_pipeline(self):
        with tempfile.TemporaryDirectory() as tmp:
            zip_file = os.path.join(tmp, "crash.zip")
            with open(zip_file, "wb") as f:
                f.write(make_zip({"Preferences/Log.txt": b"log"}))
            with mock.patch("pipeline.Pipeline.run",
                            return_value=_fake_pipeline_result([_make_record()])):
                code = main([zip_file])
            self.assertEqual(code, 0)

    def test_bad_zip_exit_code_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = os.path.join(tmp, "bad.zip")
            with open(bad, "wb") as f:
                f.write(b"not a zip")
            with mock.patch("analyzer.report_loader.ReportZip"):
                code = main([bad])
            self.assertEqual(code, 2)

    def test_missing_file_exit_code_2(self):
        code = main(["Z:/no_such_file_9f8e7d.zip"])
        self.assertEqual(code, 2)

    def test_no_crashes_found_exit_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            zip_file = os.path.join(tmp, "empty_crash.zip")
            with open(zip_file, "wb") as f:
                f.write(make_zip({"Preferences/Log.txt": b"no crash here"}))
            with mock.patch("pipeline.Pipeline.run",
                            return_value=_fake_pipeline_result([])):
                code = main([zip_file])
            self.assertEqual(code, 2)

    def test_degraded_report_exit_1(self):
        with tempfile.TemporaryDirectory() as tmp:
            zip_file = os.path.join(tmp, "crash.zip")
            with open(zip_file, "wb") as f:
                f.write(make_zip({"Preferences/Log.txt": b"log"}))
            with mock.patch("pipeline.Pipeline.run",
                            return_value=_fake_pipeline_result([_make_record()], degraded=True)):
                code = main([zip_file])
            self.assertEqual(code, 1)

    def test_output_file_utf8_sig(self):
        with tempfile.TemporaryDirectory() as tmp:
            zip_file = os.path.join(tmp, "crash.zip")
            out_file = os.path.join(tmp, "报告.txt")
            with open(zip_file, "wb") as f:
                f.write(make_zip({"Preferences/Log.txt": b"log"}))
            with mock.patch("pipeline.Pipeline.run",
                            return_value=_fake_pipeline_result([_make_record()])):
                code = main([zip_file, "-o", out_file])
            self.assertEqual(code, 0)
            with open(out_file, "rb") as f:
                data = f.read()
            self.assertTrue(data.startswith(b"\xef\xbb\xbf"))
            self.assertIn("Access Violation".encode("utf-8"), data)

    def test_output_cannot_overwrite_input_via_hard_link(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "crash.zip"
            data = make_zip({"Crash/test.dmp": make_dump_bytes(1700000000)})
            archive.write_bytes(data)
            alias = Path(tmp) / "alias.txt"
            os.link(archive, alias)
            self.assertEqual(main([str(archive), "--no-cdb", "-o", str(alias)]), 2)
            self.assertEqual(archive.read_bytes(), data)

    def test_cdb_status_and_wer_evidence_are_reflected_in_report(self):
        stamp = 1700000000
        wer = (f"EventTime={(stamp + 11644473600) * 10000000}\n"
               "Fault Module Name=WerSynth.vst3\nException Code=c0000005\n")
        valid = "ExceptionCode: c000001d (Illegal instruction)\nMODULE_NAME: DumpSynth.vst3\n"
        cases = (
            (None, "使用 WER", "WerSynth", "Access Violation", 1),
            (CdbResult(returncode=1, log_text=valid), "使用 WER", "WerSynth", "Access Violation", 1),
            (CdbResult(returncode=0, log_text="cdb banner"), "使用 WER", "WerSynth", "Access Violation", 1),
            (CdbResult(timed_out=True, log_text=valid, warnings=["cdb 超时"]),
             "部分转储分析", "DumpSynth", "Illegal Instruction", 1),
            (CdbResult(returncode=0, log_text=valid), "次完成转储分析", "DumpSynth", "Illegal Instruction", 0),
        )
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "crash.zip"
            archive.write_bytes(make_zip({"Crash/test.dmp": make_dump_bytes(stamp),
                                          "Report.wer": wer.encode("utf-16")}))
            for cdb, summary, culprit, category, exit_code in cases:
                with self.subTest(cdb=cdb), redirect_stdout(StringIO()) as stdout, \
                        mock.patch("pipeline.discover_cdb", return_value=Path("cdb.exe") if cdb else None), \
                        mock.patch("pipeline.CdbRunner.analyze", return_value=cdb), \
                        mock.patch("pipeline.CdbRunner.get_module_info", return_value=
                                   CdbResult(returncode=0, log_text=make_lmvm_output())):
                    self.assertEqual(main([str(archive)]), exit_code)
                    report = stdout.getvalue()
                    self.assertIn(summary, report)
                    self.assertIn(f"可能的触发者：{culprit}", report)
                    self.assertIn(category, report)
                    self.assertNotIn("次仅基于日志", report)

    def test_interactive_input_fallback_quotes_stripped(self):
        with tempfile.TemporaryDirectory() as tmp:
            zip_file = os.path.join(tmp, "crash.zip")
            with open(zip_file, "wb") as f:
                f.write(make_zip({"Preferences/Log.txt": b"log"}))
            with mock.patch("builtins.input", return_value=f'"{zip_file}"'):
                with mock.patch.dict("sys.modules", {"tkinter": None}):
                    chosen = choose_zip_interactive()
            self.assertEqual(str(chosen), zip_file)

    def test_debug_flag_included(self):
        with tempfile.TemporaryDirectory() as tmp:
            zip_file = os.path.join(tmp, "crash.zip")
            with open(zip_file, "wb") as f:
                f.write(make_zip({"Preferences/Log.txt": b"log"}))
            with mock.patch("pipeline.Pipeline.run",
                            return_value=_fake_pipeline_result([_make_record()])) as m:
                code = main([zip_file, "--debug"])
            self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
