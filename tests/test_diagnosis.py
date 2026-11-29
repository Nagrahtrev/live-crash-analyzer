"""diagnosis 归因引擎的单元测试"""
from __future__ import annotations

import unittest
from datetime import datetime

from analyzer.diagnosis import diagnose
from analyzer.models import (
    CATEGORY_GPU_DRIVER,
    CATEGORY_PLUGIN_VST3,
    Evidence,
    LogPluginEvent,
    LogRun,
    ModuleInfo,
    StackFrame,
)
from analyzer.plugin_detector import build_plugin_index, PluginIdentity, normalize_name


def make_evidence(exception_code=None, faulting_module=None, stack=None,
                  log_run=None, log_context=None, cdb_ok=True,
                  process_name="Ableton Live 12 Suite.exe",
                  live_version="12.4.3", exception_name=None):
    ev = Evidence()
    ev.exception_code = exception_code
    ev.exception_name = exception_name
    ev.faulting_module = faulting_module
    ev.stack_frames = stack or []
    ev.log_run = log_run
    ev.log_context = log_context or []
    ev.cdb_ok = cdb_ok
    ev.process_name = process_name
    ev.live_version = live_version
    ev.source = "dump" if cdb_ok else "log"
    return ev


def frame(module, symbol=""):
    return StackFrame(index=0, module=module, symbol=symbol, raw="")


def make_log_run_with_events(events, end_line=100):
    run = LogRun(index=0, lines=[], start_line=0, end_line=end_line)
    run.is_crash = True
    run.plugin_events = events
    return run


class TestScoring(unittest.TestCase):

    def test_faulting_plugin_wins(self):
        ev = make_evidence(exception_code=0xC0000005, faulting_module="MiniMeters___Audio_Server.dll",
                           stack=[frame("MiniMeters___Audio_Server", "GetPluginFactory"),
                                  frame("MiniMeters___Audio_Server", "unw_getcontext"),
                                  frame("Ableton_Live_12_Suite")])
        d = diagnose(ev)
        self.assertEqual(d.culprit, "MiniMeters")
        self.assertEqual(d.culprit_kind, CATEGORY_PLUGIN_VST3)
        self.assertEqual(d.category, "Access Violation")
        self.assertEqual(d.context_tag, "VST3 Initialization")
        self.assertEqual(d.confidence, "高")
        self.assertTrue(any("Ableton Live" in f for f in d.related_factors))

    def test_faulting_live_plugin_related_factor(self):
        ev = make_evidence(exception_code=0xC0000005, faulting_module="Ableton_Live_12_Suite",
                           stack=[frame("Ableton_Live_12_Suite"),
                                  frame("Serum_x64", "processReplacing")])
        d = diagnose(ev)
        self.assertIn("Ableton Live", d.culprit)
        self.assertTrue(any("Serum" in f for f in d.related_factors))

    def test_heap_corruption_overrides_faulting_ntdll(self):
        ev = make_evidence(exception_code=0xC0000374, faulting_module="ntdll.dll",
                           stack=[frame("ntdll", "RtlReportCriticalFailure"),
                                  frame("SomePlugin_x64", "render"),
                                  frame("SomePlugin_x64", "process")])
        d = diagnose(ev)
        self.assertEqual(d.category, "Heap Corruption")
        self.assertNotIn("ntdll", d.culprit.lower())
        self.assertIn("SomePlugin", d.culprit)
        self.assertIn("堆损坏可能早于检测点，由其他模块造成", d.explanation)

    def test_heap_corruption_all_system_stack_leaves_culprit_unknown(self):
        ev = make_evidence(exception_code=0xC0000374, faulting_module="ntdll.dll",
                           stack=[frame("ntdll"), frame("kernelbase")])
        d = diagnose(ev)
        self.assertEqual(d.culprit, "未知（证据不足）")
        self.assertIn("ntdll.dll", d.explanation)
        self.assertEqual(d.confidence, "低")

    def test_stack_overflow_most_repeated_module(self):
        stack = [frame("ReverbPlugin_x64", "process")] * 10 + [frame("Ableton_Live_12_Suite")]
        ev = make_evidence(exception_code=0xC00000FD, faulting_module="ReverbPlugin_x64.dll",
                           stack=stack)
        d = diagnose(ev)
        self.assertEqual(d.category, "Stack Overflow")
        self.assertIn("ReverbPlugin", d.culprit)

    def test_dll_not_found_names_missing_dll(self):
        events = [LogPluginEvent(95, "VST3", "restore", name="MissingPlugin")]
        run = make_log_run_with_events(events)
        ev = make_evidence(exception_code=0xC0000135, faulting_module="ntdll.dll",
                           stack=[frame("ntdll", "LdrpReportFailure")],
                           log_run=run, log_context=events)
        d = diagnose(ev)
        self.assertEqual(d.category, "Module Load Failure")
        self.assertNotIn("ntdll", d.culprit.lower())
        self.assertIn("MissingPlugin", d.culprit)
        self.assertIn("加载器", d.explanation)

    def test_log_only_plugin_loading_before_crash(self):
        events = [LogPluginEvent(98, "VST3", "restore", name="MiniMeters - Audio-Server"),
                  LogPluginEvent(99, "VST3", "restore_failed", name="MiniMeters - Audio-Server")]
        run = make_log_run_with_events(events)
        ev = make_evidence(exception_code=None, faulting_module=None, cdb_ok=False,
                           log_run=run, log_context=events)
        d = diagnose(ev)
        self.assertEqual(d.category, "Plugin Initialization Failure")
        self.assertIn("MiniMeters", d.culprit)
        self.assertEqual(d.confidence, "低")
        self.assertIn("仅基于", d.explanation)

    def test_log_only_no_evidence_leaves_culprit_unknown(self):
        ev = make_evidence(exception_code=None, faulting_module=None, cdb_ok=False)
        d = diagnose(ev)
        self.assertEqual(d.culprit, "未知（证据不足）")
        self.assertEqual(d.confidence, "低")

    def test_consecutive_third_party_stack_bonus(self):
        ev = make_evidence(exception_code=0xC0000005, faulting_module="ntdll.dll",
                           stack=[frame("DriverThing.dll", "process"),
                                  frame("DriverThing.dll", "process"),
                                  frame("DriverThing.dll", "process"),
                                  frame("Ableton_Live_12_Suite")])
        d = diagnose(ev)
        self.assertIn("DriverThing", d.culprit)

    def test_audio_driver_culprit_category(self):
        ev = make_evidence(exception_code=0xC0000005, faulting_module="RMEASIO.sys",
                           stack=[frame("RMEASIO.sys", "process")])
        d = diagnose(ev)
        self.assertEqual(d.category, "Audio Driver Failure")
        self.assertIn("音频驱动", d.explanation)

    def test_gpu_driver_culprit_category(self):
        ev = make_evidence(exception_code=0xC0000005, faulting_module="amdxc64.dll",
                           stack=[frame("amdxc64.dll")])
        d = diagnose(ev)
        self.assertEqual(d.category, "Graphics Driver Failure")

    def test_exactly_one_culprit_always(self):
        for code in (0xC0000005, 0xC0000374, 0xC00000FD, 0xC000001D, 0xC0000409,
                     0xE06D7363, 0xC0000135, None, 0x12345678):
            ev = make_evidence(exception_code=code, faulting_module="ntdll.dll",
                               stack=[frame("ntdll")])
            d = diagnose(ev)
            self.assertTrue(d.culprit, f"code {code} 必须给出最可能对象")
            self.assertNotIn("无法确定", d.culprit)

    def test_category_mapping_all_exception_codes(self):
        expected = {
            0xC0000005: "Access Violation",
            0xC0000374: "Heap Corruption",
            0xC00000FD: "Stack Overflow",
            0xC000001D: "Illegal Instruction",
            0xC0000409: "Stack Buffer Overrun",
            0xE06D7363: "C++ Exception",
            0xC0000135: "Module Load Failure",
            0xC0000017: "Out of Memory",
            0x12345678: "Other",
        }
        for code, category in expected.items():
            ev = make_evidence(exception_code=code, faulting_module="ntdll.dll",
                               stack=[frame("ntdll")])
            self.assertEqual(diagnose(ev).category, category, hex(code))

    def test_access_violation_access_type_in_explanation(self):
        ev = make_evidence(exception_code=0xC0000005, faulting_module="MiniMeters___Audio_Server.dll",
                           stack=[frame("MiniMeters___Audio_Server", "GetPluginFactory")])
        ev.access_type = "read"
        d = diagnose(ev)
        self.assertIn("读取", d.explanation)

    def test_plugin_identity_used_for_display_name(self):
        index = build_plugin_index([])
        index[normalize_name("MiniMeters - Audio-Server")] = PluginIdentity(
            display_name="MiniMeters - Audio-Server", format="VST3",
            vendor="Direct", version="1.0.17", source="log", recognized=True)
        ev = make_evidence(exception_code=0xC0000005, faulting_module="MiniMeters___Audio_Server.dll",
                           stack=[frame("MiniMeters___Audio_Server", "GetPluginFactory")])
        d = diagnose(ev, plugin_index=index)
        self.assertEqual(d.culprit, "MiniMeters - Audio-Server")

    def test_path_identity_merges_fault_stack_and_bounded_log_score(self):
        events = [LogPluginEvent(n, "VST3", "restore_failed", name="Actual Synth")
                  for n in range(91, 100)]
        events += [LogPluginEvent(n, "VST3", "restore_failed", name="Other Synth")
                   for n in range(92, 101)]
        run = make_log_run_with_events(events)
        ev = make_evidence(exception_code=0xC0000005, faulting_module="Shared.dll",
                           stack=[frame("Shared")], log_run=run, log_context=events)
        ev.modules["shared"] = ModuleInfo("Shared", image_path=r"C:\VST3\Actual Synth.vst3\Shared.dll")
        d = diagnose(ev, build_plugin_index([run]))
        self.assertEqual(d.culprit, "Actual Synth")
        self.assertEqual([r["候选"] for r in d.scoring], ["Actual Synth", "Other Synth"])
        self.assertEqual(len(d.scoring[0]["理由"]), 3)
        self.assertEqual(d.scoring[1]["分数"], 15)

    def test_successful_load_clears_earlier_failure(self):
        events = [LogPluginEvent(98, "VST2", "restore_failed", name="Synth"),
                  LogPluginEvent(99, "VST2", "loaded", name="Synth")]
        ev = make_evidence(cdb_ok=False, log_run=make_log_run_with_events(events), log_context=events)
        d = diagnose(ev)
        self.assertEqual(d.culprit, "未知（证据不足）")
        self.assertIsNone(d.context_tag)

    def test_unrelated_initialize_does_not_set_plugin_context(self):
        ev = make_evidence(exception_code=0xC0000005, faulting_module="Ableton_Live_12_Suite",
                           stack=[frame("Ableton_Live_12_Suite", "Initialize")])
        self.assertIsNone(diagnose(ev).context_tag)

    def test_log_candidate_does_not_inherit_confidence_from_system_fault(self):
        events = [LogPluginEvent(99, "VST3", "restore_failed", name="Synth")]
        ev = make_evidence(exception_code=0xC0000005, faulting_module="ntdll.dll",
                           stack=[frame("ntdll")], log_run=make_log_run_with_events(events),
                           log_context=events)
        d = diagnose(ev)
        self.assertEqual(d.culprit, "Synth")
        self.assertEqual(d.confidence, "低")

    def test_confidence_levels(self):
        d1 = diagnose(make_evidence(exception_code=0xC0000005,
                                    faulting_module="SomePlugin.dll",
                                    stack=[frame("SomePlugin.dll")]))
        self.assertEqual(d1.confidence, "高")
        d2 = diagnose(make_evidence(exception_code=0xC0000005, faulting_module="ntdll.dll",
                                    stack=[frame("ntdll")]))
        self.assertEqual(d2.confidence, "低")
        d3 = diagnose(make_evidence(exception_code=None, faulting_module=None, cdb_ok=False))
        self.assertEqual(d3.confidence, "低")


if __name__ == "__main__":
    unittest.main()
