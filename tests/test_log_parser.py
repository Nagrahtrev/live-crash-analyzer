"""log_parser 的单元测试"""
from __future__ import annotations

import unittest

from analyzer.log_parser import (
    extract_crash_signal,
    extract_live_version_from_init,
    extract_live_version_from_started,
    extract_plugin_event,
    parse_line,
    parse_log,
    proximity_events,
    split_runs,
)
from analyzer.models import LogRun

from tests.fixtures import make_crash_tail, make_log_line, make_normal_exit, make_started_run

TS = "2026-08-02T16:15:51.349008"
TS2 = "2026-08-03T22:35:55.000000"


def two_run_log(body2: str, first_exit: bool = True, second_is_last: bool = True) -> str:
    if first_exit:
        run1 = make_started_run(make_normal_exit(TS), ts=TS)
    else:
        run1 = make_started_run(make_log_line(TS, "info", "some activity"), ts=TS)
    run2 = make_started_run(body2, ts=TS2)
    return run1 + run2


class TestParseLine(unittest.TestCase):

    def test_timestamp_microsecond_parse(self):
        ts, sev, msg = parse_line(f"{TS}: info: Started: Live 12.4.3 Build: 2026-07-07_e3d8be4d07")
        self.assertEqual(ts.strftime("%Y-%m-%d %H:%M:%S"), "2026-08-02 16:15:51")
        self.assertAlmostEqual(ts.microsecond, 349008, delta=1000)
        self.assertEqual(sev, "info")

    def test_timestamp_without_microseconds(self):
        ts, sev, msg = parse_line("2026-08-02T16:15:51: info: x")
        self.assertIsNotNone(ts)
        self.assertEqual(sev, "info")

    def test_line_without_timestamp_prefix(self):
        ts, sev, msg = parse_line("info: old style line")
        self.assertIsNone(ts)
        self.assertEqual(sev, "info")
        self.assertEqual(msg, "old style line")

    def test_line_without_severity(self):
        ts, sev, msg = parse_line(f"{TS}: raw message")
        self.assertIsNotNone(ts)
        self.assertIsNone(sev)
        self.assertEqual(msg, "raw message")


class TestRunSegmentation(unittest.TestCase):

    def test_run_segmentation_info_prefixed_hashmarks(self):
        log = (two_run_log("body2\n") + make_started_run("body3\n", ts="2026-08-04T00:00:00.000000"))
        lines = log.splitlines()
        spans = split_runs(lines)
        self.assertEqual(len(spans), 3)

    def test_run_segmentation_bare_hashmarks(self):
        log = "########################\nstarted old\nbody\n########################\nstarted again\n"
        spans = split_runs(log.splitlines())
        self.assertEqual(len(spans), 2)

    def test_trailing_run_without_separator(self):
        log = "#########\ninfo: body\n"
        spans = split_runs(log.splitlines())
        self.assertEqual(len(spans), 1)

    def test_consecutive_hashmarks_one_run_start(self):
        log = "#########\n#########\ninfo: Started: Live 12.0 Build: b\ninfo: body\n"
        spans = split_runs(log.splitlines())
        self.assertEqual(len(spans), 1)


class TestCrashDetection(unittest.TestCase):

    def test_normal_run_exit_end(self):
        runs = parse_log(make_started_run(make_normal_exit(TS), ts=TS).encode("utf-8"))
        self.assertEqual(len(runs), 1)
        self.assertFalse(runs[0].is_crash)

    def test_normal_run_global_exit_variant(self):
        body = f"{TS}: info: Live App: GlobalExit(): End (0)\n"
        runs = parse_log(make_started_run(body, ts=TS).encode("utf-8"))
        self.assertFalse(runs[0].is_crash)

    def test_windows_exception_signal(self):
        runs = parse_log(make_started_run(make_crash_tail("Windows Exception", ts=TS2), ts=TS).encode("utf-8"))
        self.assertTrue(runs[0].is_crash)
        self.assertEqual(runs[0].crash_signal, "Windows Exception")

    def test_fatal_error_unhandled_exception_signal(self):
        runs = parse_log(make_started_run(make_crash_tail("Unhandled exception", ts=TS2), ts=TS).encode("utf-8"))
        self.assertTrue(runs[0].is_crash)
        self.assertEqual(runs[0].crash_signal, "Fatal Error: Unhandled exception")

    def test_aborting_with_crashdump_signal(self):
        body = f"{TS2}: info: Aborting with crashdump\n"
        runs = parse_log(make_started_run(body, ts=TS).encode("utf-8"))
        self.assertTrue(runs[0].is_crash)

    def test_out_of_memory_signal(self):
        runs = parse_log(make_started_run(make_crash_tail("Out of memory", ts=TS2), ts=TS).encode("utf-8"))
        self.assertTrue(runs[0].is_crash)
        self.assertIn("Out of memory", runs[0].crash_signal)

    def test_max_script_exception_not_a_crash_signal(self):
        msg = 'info: Exception: The Max function "SendMessage" returned with error 2: Bad parameter value.'
        self.assertIsNone(extract_crash_signal(msg))
        body = (f"{TS}: {msg}\n" + make_normal_exit(TS))
        runs = parse_log(make_started_run(body, ts=TS).encode("utf-8"))
        self.assertFalse(runs[0].is_crash)
        self.assertIsNone(runs[0].crash_signal)

    def test_crash_run_missing_exit_marker_weak_signal(self):
        log = two_run_log(make_normal_exit(TS2), first_exit=False)
        runs = parse_log(log.encode("utf-8"))
        self.assertEqual(len(runs), 2)
        self.assertTrue(runs[0].is_crash)
        self.assertIsNone(runs[0].crash_signal)

    def test_final_truncated_run_not_crash(self):
        runs = parse_log(make_started_run(f"{TS}: info: still running...\n", ts=TS).encode("utf-8"))
        self.assertFalse(runs[0].is_crash)

    def test_final_run_with_signal_is_crash(self):
        runs = parse_log(make_started_run(make_crash_tail("Windows Exception", ts=TS2), ts=TS).encode("utf-8"))
        self.assertTrue(runs[0].is_crash)

    def test_report_generation_run_excluded_from_crash_runs(self):
        body = (f"{TS}: info: Default App: Detected a prior crash\n"
                f"{TS}: info: BugReporter: Creating crash report pack\n")
        runs = parse_log(make_started_run(body, ts=TS).encode("utf-8"))
        self.assertTrue(runs[0].is_report_generation)
        self.assertFalse(runs[0].is_crash)


class TestVersionExtraction(unittest.TestCase):

    def test_live_version_from_started_line(self):
        ver = extract_live_version_from_started("Started: Live 12.4.3 Build: 2026-07-07_e3d8be4d07")
        self.assertEqual(ver, ("12.4.3", "2026-07-07_e3d8be4d07"))

    def test_live_version_from_init_line(self):
        ver = extract_live_version_from_init("Init: Version: 'Live 11.0.10b2 Build: 2021-08-18_a74c5a3c21' 1180675")
        self.assertEqual(ver, ("11.0.10b2", "2021-08-18_a74c5a3c21"))

    def test_run_gets_version(self):
        runs = parse_log(make_started_run(make_normal_exit(TS), ts=TS).encode("utf-8"))
        self.assertEqual(runs[0].live_version, "12.4.3")
        self.assertEqual(runs[0].build, "2026-07-07_e3d8be4d07")


class TestPluginEvents(unittest.TestCase):

    def test_plugin_event_restore_vst3(self):
        ev = extract_plugin_event(10, "VST3: Going to restore: MiniMeters - Audio-Server")
        self.assertIsNotNone(ev)
        self.assertEqual((ev.format, ev.verb, ev.name), ("VST3", "restore", "MiniMeters - Audio-Server"))

    def test_plugin_event_loaded_with_vendor_and_version(self):
        ev = extract_plugin_event(11, "VST3: plugin processor successfully loaded: Direct 'MiniMeters - Audio-Server' v1.0.17 (cid: {ABCD})")
        self.assertEqual((ev.format, ev.verb, ev.name, ev.vendor, ev.version),
                         ("VST3", "loaded", "MiniMeters - Audio-Server", "Direct", "1.0.17"))

    def test_plugin_event_loaded_multiword_vendor(self):
        ev = extract_plugin_event(12, "VST3: plugin processor successfully loaded: Native Instruments 'Kontakt 7' v7.10.9 (cid: {5653})")
        self.assertEqual(ev.vendor, "Native Instruments")
        self.assertEqual(ev.name, "Kontakt 7")

    def test_plugin_event_restore_failed_error_severity(self):
        ev = extract_plugin_event(13, "VST2: Restore 1 failed: Slice EQ")
        self.assertEqual((ev.format, ev.verb, ev.name), ("VST2", "restore_failed", "Slice EQ"))

    def test_plugin_event_restored_created(self):
        self.assertEqual(extract_plugin_event(0, "VST3: Restored: Raum").verb, "restored")
        self.assertEqual(extract_plugin_event(0, "VST3: Created: Raum").verb, "created")

    def test_plugin_event_scan_markers(self):
        ev = extract_plugin_event(0, "PluginManager: Scan start ------------------")
        self.assertEqual(ev.verb, "scan_start")
        self.assertIsNone(extract_plugin_event(0, "VST3: parameter count is 24"))

    def test_plugin_event_splice_path(self):
        ev = extract_plugin_event(0, 'Splice: Use plugin at: "C:\\Users\\x\\SpliceAbletonLive.vst3"')
        self.assertEqual(ev.verb, "path")
        self.assertIn("SpliceAbletonLive.vst3", ev.path)

    def test_run_collects_plugin_events(self):
        body = (f"{TS}: info: VST3: Going to restore: MiniMeters - Audio-Server\n"
                f"{TS}: info: VST3: Restored: MiniMeters - Audio-Server\n"
                + make_normal_exit(TS))
        runs = parse_log(make_started_run(body, ts=TS).encode("utf-8"))
        self.assertEqual(len(runs[0].plugin_events), 2)


class TestContextExtraction(unittest.TestCase):

    def test_audio_device_and_gpu_adapter_extraction(self):
        body = (f"{TS}: info: DirectSound: 1. DirectSound device: Analog Out 1/2 (Revolution 2x2)\n"
                f"{TS}: info: Init: GraphicsDevice: 'AMD Radeon RX 7800 XT'\n"
                + make_normal_exit(TS))
        runs = parse_log(make_started_run(body, ts=TS).encode("utf-8"))
        self.assertEqual(runs[0].audio_device, "Analog Out 1/2 (Revolution 2x2)")
        self.assertEqual(runs[0].gpu_adapter, "AMD Radeon RX 7800 XT")

    def test_proximity_window(self):
        filler = f"{TS}: info: filler\n"
        body = filler * 10 + f"{TS}: info: VST3: Going to restore: Far\n" + filler * 20 + \
               f"{TS}: info: VST3: Going to restore: Near\n" + make_crash_tail("Windows Exception", ts=TS2)
        runs = parse_log(make_started_run(body, ts=TS).encode("utf-8"))
        run = runs[0]
        nearby = proximity_events(run)
        names = [e.name for e in nearby]
        self.assertIn("Near", names)
        self.assertNotIn("Far", names)

    def test_proximity_window_custom_size(self):
        run = LogRun(index=0, lines=[], start_line=0, end_line=50)
        from analyzer.models import LogPluginEvent
        run.plugin_events = [
            LogPluginEvent(49, "VST3", "restore", name="In"),
            LogPluginEvent(10, "VST3", "restore", name="Out"),
        ]
        self.assertEqual([e.name for e in proximity_events(run, window=5)], ["In"])


class TestEncodings(unittest.TestCase):

    def test_log_encoding_gbk(self):
        runs = parse_log(make_started_run(make_normal_exit(TS), ts=TS).encode("gbk"))
        self.assertEqual(len(runs), 1)

    def test_log_encoding_cp1252_replace(self):
        runs = parse_log(b"\xff\xfe garbage \x81 bytes")
        self.assertTrue(all(not r.is_crash for r in runs))


if __name__ == "__main__":
    unittest.main()
