"""crash_detector 的单元测试"""
from __future__ import annotations

import calendar
import os
import tempfile
import unittest
from datetime import datetime, timedelta
from unittest.mock import Mock

from analyzer.crash_detector import (
    detect_crashes,
    parse_dump_filename,
    parse_wer_fields,
    read_minidump_header,
)
from analyzer.log_parser import parse_log
from analyzer.report_loader import ReportZip

from tests.fixtures import make_dump_bytes, make_log_line, make_minidump_header, make_started_run, make_zip

CRASH_TIME_T = calendar.timegm(datetime(2026, 8, 3, 14, 35, 55).timetuple())

TS = "2026-08-02T16:15:51.349008"


def _open_detector_zip(testcase, files, filename="crash.zip"):
    tmp = tempfile.TemporaryDirectory()
    path = os.path.join(tmp.name, filename)
    with open(path, "wb") as f:
        f.write(make_zip(files))
    rz = ReportZip(path)
    testcase.addCleanup(tmp.cleanup)
    rz.open()
    testcase.addCleanup(rz.close)
    return rz


LOCAL_CRASH = datetime.fromtimestamp(CRASH_TIME_T)
LOCAL_START = LOCAL_CRASH - timedelta(hours=5)
DUMP_NAME = f"Crash/Live_12.4.3_2026-07-07_e3d8be4d07_{LOCAL_START:%Y_%m_%d__%H_%M_%S}.dmp"


def _crash_run_text(end_ts: str = LOCAL_CRASH.isoformat(timespec="microseconds"),
                    version: str = "12.4.3", start: datetime = LOCAL_START,
                    build: str = "2026-07-07_e3d8be4d07") -> str:
    body = (f"{end_ts}: info: Exception: Fatal Error: Unhandled exception\n"
            f"{end_ts}: info: Aborting with crashdump\n")
    return make_started_run(body, version=version, build=build, ts=start.isoformat(timespec="microseconds"))


def _normal_run_text() -> str:
    return make_started_run(
        f"{TS}: info: Live App: GlobalExit(): End (0)\n", ts=TS)


class TestDumpFilename(unittest.TestCase):

    def test_dump_filename_standard_format(self):
        ts, version, build = parse_dump_filename(
            "Crash/Live_12.4.3_2026-07-07_e3d8be4d07_2026_08_03__17_13_00.dmp")
        self.assertEqual(ts, datetime(2026, 8, 3, 17, 13, 0))
        self.assertEqual(version, "12.4.3")
        self.assertEqual(build, "2026-07-07_e3d8be4d07")

    def test_dump_filename_variant_fallback_regex(self):
        ts, version, build = parse_dump_filename("Ableton_Crash_2026-08-03_17-13-00.dmp")
        self.assertEqual(ts, datetime(2026, 8, 3, 17, 13, 0))
        self.assertIsNone(version)

    def test_dump_filename_garbage_returns_none(self):
        self.assertIsNone(parse_dump_filename("random_name.dmp"))


class TestMinidumpHeader(unittest.TestCase):

    def test_minidump_header_timestamp_valid(self):
        data = make_minidump_header(CRASH_TIME_T)
        reader = Mock(return_value=data)
        ts, err = read_minidump_header("x.dmp", reader)
        reader.assert_called_once_with("x.dmp", 32)
        self.assertIsNone(err)
        self.assertEqual(ts, datetime.fromtimestamp(CRASH_TIME_T))

    def test_minidump_header_bad_signature(self):
        ts, err = read_minidump_header("x.dmp", lambda name, size: b"NOTADUMP" + b"\x00" * 24)
        self.assertIsNone(ts)
        self.assertIn("签名", err)

    def test_minidump_header_truncated(self):
        ts, err = read_minidump_header("x.dmp", lambda name, size: b"MDMP")
        self.assertIsNone(ts)
        self.assertIn("太小", err)

    def test_minidump_header_zero_timestamp(self):
        ts, err = read_minidump_header("x.dmp", lambda name, size: make_minidump_header(0))
        self.assertIsNone(ts)
        self.assertIn("0", err)


class TestDetectCrashes(unittest.TestCase):

    def _detect(self, files):
        rz = _open_detector_zip(self, files)
        log_text = files.get("Preferences/Log.txt", b"").decode("utf-8", errors="replace")
        runs = parse_log(files["Preferences/Log.txt"]) if "Preferences/Log.txt" in files else []
        return detect_crashes(rz, runs)

    def test_multi_dump_records_not_merged(self):
        files = {
            "Crash/Live_12.4.3_2026-07-07_e3d8be4d07_2026_08_03__17_13_00.dmp": make_dump_bytes(CRASH_TIME_T),
            "Crash/Live_12.4.3_2026-07-07_e3d8be4d07_2026_08_04__16_13_21.dmp": make_dump_bytes(CRASH_TIME_T + 3600),
        }
        records = self._detect(files)
        self.assertEqual(len(records), 2)
        self.assertNotEqual(records[0].dump_name, records[1].dump_name)
        self.assertEqual([r.crash_id for r in records], [1, 2])

    def test_duplicate_timestamp_dumps_still_separate_records(self):
        files = {
            "Crash/a.dmp": make_dump_bytes(CRASH_TIME_T),
            "Crash/b.dmp": make_dump_bytes(CRASH_TIME_T),
        }
        records = self._detect(files)
        self.assertEqual(len(records), 2)

    def test_header_timestamp_primary_filename_secondary(self):
        files = {
            "Crash/Live_12.4.3_2026-07-07_e3d8be4d07_2026_08_03__17_13_00.dmp": make_dump_bytes(CRASH_TIME_T),
        }
        records = self._detect(files)
        self.assertEqual(records[0].evidence.crash_time, datetime.fromtimestamp(CRASH_TIME_T))
        self.assertEqual(records[0].evidence.timestamp_source, "minidump_header")
        self.assertEqual(records[0].evidence.timestamp_confidence, "高")
        self.assertEqual(records[0].evidence.process_start_time, datetime(2026, 8, 3, 17, 13, 0))

    def test_filename_fallback_when_header_bad(self):
        files = {
            "Crash/Live_12.4.3_2026-07-07_e3d8be4d07_2026_08_03__17_13_00.dmp": b"NOTADUMP" + b"\x00" * 64,
        }
        records = self._detect(files)
        self.assertEqual(records[0].evidence.timestamp_source, "dump_filename")
        self.assertEqual(records[0].evidence.timestamp_confidence, "低")
        self.assertTrue(any("签名" in w for w in records[0].evidence.warnings))

    def test_records_sorted_by_time_null_last(self):
        files = {
            "Crash/new.dmp": make_dump_bytes(CRASH_TIME_T),
            "Crash/old.dmp": make_dump_bytes(CRASH_TIME_T - 86400),
            "Crash/no_ts.dmp": b"garbage-bytes-not-a-dump",
        }
        records = self._detect(files)
        times = [r.crash_time for r in records]
        self.assertEqual(times[0], datetime.fromtimestamp(CRASH_TIME_T - 86400))
        self.assertEqual(times[1], datetime.fromtimestamp(CRASH_TIME_T))
        self.assertEqual(records[2].evidence.timestamp_source, "zip_entry")
        self.assertEqual(records[2].evidence.timestamp_confidence, "低")
        self.assertEqual([r.crash_id for r in records], [1, 2, 3])

    def test_record_with_no_timestamp_at_all_sorted_last(self):
        import zipfile as zf
        import io
        buf = io.BytesIO()
        with zf.ZipFile(buf, "w") as z:
            info = zf.ZipInfo("Crash/no_time.dmp", date_time=(1980, 1, 1, 0, 0, 0))
            z.writestr(info, b"garbage-bytes")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = os.path.join(tmp.name, "t.zip")
        with open(path, "wb") as f:
            f.write(buf.getvalue())
        rz = ReportZip(path)
        rz.open()
        self.addCleanup(rz.close)
        records = detect_crashes(rz, [])
        self.assertEqual(len(records), 1)
        self.assertIsNone(records[0].crash_time)
        self.assertTrue(any("无法确定" in w for w in records[0].evidence.warnings))

    def test_dump_log_correlation_strong_window(self):
        files = {
            DUMP_NAME: make_dump_bytes(CRASH_TIME_T),
            "Preferences/Log.txt": _crash_run_text().encode("utf-8"),
        }
        records = self._detect(files)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].evidence.source, "dump+log")
        self.assertEqual(records[0].evidence.log_run.live_version, "12.4.3")

    def test_start_and_build_reject_incompatible_runs_without_header(self):
        valid = _crash_run_text()
        other_build = _crash_run_text(build="2026-07-07_abcd")
        other_start = _crash_run_text(start=LOCAL_START + timedelta(minutes=20))
        records = self._detect({DUMP_NAME: b"bad dump",
                                "Preferences/Log.txt": (other_build + other_start + valid).encode()})
        dump = next(r for r in records if r.dump_name)
        self.assertEqual(dump.evidence.log_run.index, 2)

    def test_equally_supported_log_runs_are_not_guessed(self):
        records = self._detect({DUMP_NAME: make_dump_bytes(CRASH_TIME_T),
                                "Preferences/Log.txt": (_crash_run_text() * 2).encode()})
        self.assertEqual(len(records), 3)
        self.assertIsNone(next(r for r in records if r.dump_name).evidence.log_run)

    def test_log_only_records_when_dump_unmatched(self):
        files = {
            "Crash/Live_12.4.3_2026-07-07_e3d8be4d07_2026_08_03__17_13_00.dmp": make_dump_bytes(CRASH_TIME_T),
            "Preferences/Log.txt": _crash_run_text(end_ts="2026-07-01T10:00:00.000000").encode("utf-8"),
        }
        records = self._detect(files)
        self.assertEqual(len(records), 2)
        sources = sorted(r.evidence.source for r in records)
        self.assertEqual(sources, ["dump", "log"])
        log_record = next(r for r in records if r.evidence.source == "log")
        self.assertEqual(log_record.evidence.timestamp_source, "log_run")

    def test_all_log_records_when_no_dumps(self):
        files = {
            "Preferences/Log.txt": (_normal_run_text() + _crash_run_text()).encode("utf-8"),
        }
        records = self._detect(files)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].evidence.source, "log")
        self.assertEqual(records[0].evidence.live_version, "12.4.3")

    def test_packaging_session_run_ignored(self):
        body = (f"{TS}: info: Default App: Detected a prior crash\n"
                f"{TS}: info: BugReporter: Creating crash report pack\n")
        files = {"Preferences/Log.txt": make_started_run(body, ts=TS).encode("utf-8")}
        records = self._detect(files)
        self.assertEqual(records, [])


class TestWer(unittest.TestCase):

    def test_wer_eventtime_filedatetime_conversion(self):
        ft = 133581665912345678
        fields, event_time = parse_wer_fields(f"EventType=APPCRASH\nEventTime={ft}\n")
        self.assertEqual(fields["EventType"], "APPCRASH")
        from analyzer.crash_detector import _FILETIME_EPOCH
        from datetime import timedelta
        expected = (_FILETIME_EPOCH + timedelta(microseconds=ft // 10)).astimezone().replace(tzinfo=None)
        self.assertEqual(event_time, expected)

    def test_wer_sig_pairs_expanded(self):
        text = ("Version=1\n"
                "EventType=APPCRASH\n"
                "Sig[0].Name=Application Name\n"
                "Sig[0].Value=Ableton Live 12 Suite.exe\n"
                "Sig[3].Name=Fault Module Name\n"
                "Sig[3].Value=MiniMeters___Audio_Server.dll\n"
                "Sig[5].Name=Exception Code\n"
                "Sig[5].Value=c0000005\n")
        fields, _ = parse_wer_fields(text)
        self.assertEqual(fields["Fault Module Name"], "MiniMeters___Audio_Server.dll")
        self.assertEqual(fields["Exception Code"], "c0000005")
        self.assertEqual(fields["Application Name"], "Ableton Live 12 Suite.exe")

    def test_wer_standalone_degraded_record(self):
        from analyzer.crash_detector import _FILETIME_EPOCH
        from datetime import timedelta, timezone
        old_utc = datetime(2020, 1, 1, tzinfo=timezone.utc)
        ft = int((old_utc - _FILETIME_EPOCH).total_seconds() * 10_000_000)
        wer_text = (f"EventType=APPCRASH\nEventTime={ft}\n"
                    "Sig[0].Name=Fault Module Name\n"
                    "Sig[0].Value=OldPlugin.dll\n")
        files = {
            "Crash/Live_12.4.3_2026-07-07_e3d8be4d07_2026_08_03__17_13_00.dmp": make_dump_bytes(CRASH_TIME_T),
            "Report.wer": wer_text.encode("utf-16"),
        }
        rz = _open_detector_zip(self, files)
        records = detect_crashes(rz, [])
        self.assertEqual(len(records), 2)
        wer_record = next(r for r in records if "wer" in r.evidence.source)
        self.assertEqual(wer_record.evidence.wer_fields.get("Fault Module Name"), "OldPlugin.dll")

    def test_dump_log_correlation_version_tiebreak(self):
        run_same_ver = _crash_run_text(end_ts=(LOCAL_CRASH + timedelta(seconds=4)).isoformat(), version="12.4.3")
        run_other_ver = _crash_run_text(version="11.9.9")
        files = {
            DUMP_NAME: make_dump_bytes(CRASH_TIME_T),
            "Preferences/Log.txt": (run_same_ver + run_other_ver).encode("utf-8"),
        }
        rz = _open_detector_zip(self, files)
        runs = parse_log(files["Preferences/Log.txt"])
        records = detect_crashes(rz, runs)
        dump_record = next(r for r in records if r.dump_name)
        self.assertEqual(dump_record.evidence.log_run.live_version, "12.4.3")

    def test_wer_attached_to_matching_dump(self):
        from analyzer.crash_detector import _FILETIME_EPOCH
        from datetime import timedelta, timezone
        crash_utc = datetime.fromtimestamp(CRASH_TIME_T, tz=timezone.utc)
        ft = int((crash_utc - _FILETIME_EPOCH).total_seconds() * 10_000_000)
        wer_text = (f"EventType=APPCRASH\nEventTime={ft}\n"
                    "Sig[0].Name=Fault Module Name\n"
                    "Sig[0].Value=SomePlugin.dll\n")
        files = {
            "Crash/earlier.dmp": make_dump_bytes(CRASH_TIME_T - 60),
            "Crash/Live_12.4.3_2026-07-07_e3d8be4d07_2026_08_03__17_13_00.dmp": make_dump_bytes(CRASH_TIME_T),
            "Report.wer": wer_text.encode("utf-16"),
        }
        rz = _open_detector_zip(self, files)
        records = detect_crashes(rz, [])
        self.assertEqual(len(records), 2)
        self.assertFalse(records[0].evidence.wer_fields)
        self.assertEqual(records[1].evidence.faulting_module, "SomePlugin.dll")
        self.assertIn("wer", records[1].evidence.source)


if __name__ == "__main__":
    unittest.main()
