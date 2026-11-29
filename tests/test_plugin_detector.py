"""plugin_detector 的单元测试"""
from __future__ import annotations

import unittest

from analyzer.log_parser import parse_log
from analyzer.plugin_detector import (
    PluginIdentity,
    build_plugin_index,
    cleanup_module_name,
    lookup_plugin,
    normalize_name,
    vst3_bundle_name,
)
from analyzer.models import LogRun

from tests.fixtures import make_log_line, make_normal_exit, make_started_run

TS = "2026-08-02T16:15:51.349008"


def make_runs_with_events(lines: str) -> list:
    body = lines + make_normal_exit(TS)
    return parse_log(make_started_run(body, ts=TS).encode("utf-8"))


class TestNameHelpers(unittest.TestCase):

    def test_normalize_name(self):
        self.assertEqual(normalize_name("MiniMeters___Audio_Server.dll"),
                         "minimeters_audio_server")
        self.assertEqual(normalize_name("MiniMeters - Audio-Server"),
                         "minimeters_audio_server")

    def test_cleanup_module_name(self):
        self.assertEqual(cleanup_module_name("MiniMeters___Audio_Server.dll"), "MiniMeters")
        self.assertEqual(cleanup_module_name("Serum_x64.dll"), "Serum")
        self.assertEqual(cleanup_module_name("plain.dll"), "plain")

    def test_vst3_bundle_name(self):
        path = r"C:\Program Files\Common Files\VST3\MiniMeters\MiniMeters - Audio-Server.vst3"
        self.assertEqual(vst3_bundle_name(path, None), "MiniMeters - Audio-Server")
        self.assertEqual(vst3_bundle_name(None, "Foo.vst3"), "Foo")


class TestPluginIndex(unittest.TestCase):

    def test_module_maps_to_display_name_via_loaded_line(self):
        lines = (
            f"{TS}: info: VST3: Going to restore: MiniMeters - Audio-Server\n"
            f"{TS}: info: VST3: plugin processor successfully loaded: Direct 'MiniMeters - Audio-Server' v1.0.17 (cid: {{AB}})\n"
        )
        runs = make_runs_with_events(lines)
        index = build_plugin_index(runs)
        identity = lookup_plugin("MiniMeters___Audio_Server.dll", None, index)
        self.assertEqual(identity.display_name, "MiniMeters - Audio-Server")
        self.assertEqual(identity.vendor, "Direct")
        self.assertEqual(identity.version, "1.0.17")
        self.assertEqual(identity.format, "VST3")
        self.assertTrue(identity.recognized)

    def test_loaded_event_has_priority_over_restore(self):
        lines = (
            f"{TS}: info: VST3: Going to restore: Kontakt 7\n"
            f"{TS}: info: VST3: plugin processor successfully loaded: Native Instruments 'Kontakt 7' v7.10.9 (cid: {{AB}})\n"
        )
        runs = make_runs_with_events(lines)
        index = build_plugin_index(runs)
        identity = index[normalize_name("Kontakt 7")]
        self.assertEqual(identity.vendor, "Native Instruments")
        self.assertEqual(identity.version, "7.10.9")

    def test_vst2_file_version_fills_version(self):
        lines = (
            f"{TS}: info: VST2: Going to restore: ValhallaVintageVerb_x64\n"
            f"{TS}: info: VST2: DLL File Version: 4.0.5.0\n"
        )
        runs = make_runs_with_events(lines)
        index = build_plugin_index(runs)
        identity = index[normalize_name("ValhallaVintageVerb_x64")]
        self.assertEqual(identity.version, "4.0.5.0")
        found = lookup_plugin("ValhallaVintageVerb_x64.dll", None, index)
        self.assertEqual(found.display_name, "ValhallaVintageVerb_x64")
        self.assertEqual(found.version, "4.0.5.0")

    def test_splice_path_line_mapping(self):
        lines = f'{TS}: info: Splice: Use plugin at: "C:\\\\Users\\\\x\\\\SpliceAbletonLive.vst3"\n'
        runs = make_runs_with_events(lines)
        index = build_plugin_index(runs)
        identity = lookup_plugin("SpliceAbletonLive.dll", None, index)
        self.assertTrue(identity.recognized)
        self.assertEqual(identity.display_name, "SpliceAbletonLive")

    def test_vst3_bundle_from_path_fallback(self):
        index = build_plugin_index([])
        identity = lookup_plugin("WeirdModuleName.dll",
                                 r"C:\VST3\MyPlugin.vst3\Contents\x86_64-win\WeirdModuleName.dll",
                                 index)
        self.assertEqual(identity.display_name, "MyPlugin")
        self.assertEqual(identity.format, "VST3")
        self.assertTrue(identity.recognized)

    def test_unidentifiable_plugin_returns_raw_name_with_flag(self):
        index = build_plugin_index([])
        identity = lookup_plugin("MysteryPlugin.dll", None, index)
        self.assertEqual(identity.display_name, "MysteryPlugin")
        self.assertFalse(identity.recognized)

    def test_bundle_path_wins_over_unrelated_module_name_and_substrings(self):
        index = {"shared": PluginIdentity("Shared", "VST3", recognized=True),
                 "shared_extended": PluginIdentity("Shared Extended", "VST3", recognized=True)}
        self.assertEqual(lookup_plugin("Shared.dll", r"C:\VST3\Actual.vst3\Shared.dll", index).display_name,
                         "Actual")
        self.assertFalse(lookup_plugin("Shared_Extended_Helper.dll", None, index).recognized)
        self.assertEqual(lookup_plugin("Shared_x64.dll", None, index).display_name, "Shared")


if __name__ == "__main__":
    unittest.main()
