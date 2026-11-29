"""module_analyzer 的单元测试"""
from __future__ import annotations

import unittest

from analyzer.module_analyzer import classify_module
from analyzer.models import (
    CATEGORY_AUDIO_DRIVER,
    CATEGORY_GPU_DRIVER,
    CATEGORY_LIVE_APP,
    CATEGORY_MAX,
    CATEGORY_PLUGIN_VST2,
    CATEGORY_PLUGIN_VST3,
    CATEGORY_THIRD_PARTY,
    CATEGORY_WINDOWS_SYSTEM,
)


class TestClassifyModule(unittest.TestCase):

    def test_classify_vst3_bundle_path(self):
        path = r"C:\Program Files\Common Files\VST3\MiniMeters\MiniMeters - Audio-Server.vst3"
        self.assertEqual(classify_module("MiniMeters___Audio_Server.dll", path), CATEGORY_PLUGIN_VST3)

    def test_classify_vst3_underscore_name(self):
        self.assertEqual(classify_module("MiniMeters___Audio_Server.dll"), CATEGORY_PLUGIN_VST3)

    def test_classify_vst3_contents_path(self):
        path = r"C:\VST3\Kontakt.vst3\Contents\x86_64-win\Kontakt.dll"
        self.assertEqual(classify_module("Kontakt.dll", path), CATEGORY_PLUGIN_VST3)

    def test_classify_vst2_path(self):
        self.assertEqual(
            classify_module("TDR Nova.dll", r"C:\VSTPlugins\TDR Nova.dll"),
            CATEGORY_PLUGIN_VST2)
        self.assertEqual(
            classify_module("x.dll", r"C:\Program Files\Steinberg\VstPlugins\x.dll"),
            CATEGORY_PLUGIN_VST2)

    def test_classify_live_exe(self):
        self.assertEqual(classify_module("Ableton_Live_12_Suite"), CATEGORY_LIVE_APP)
        self.assertEqual(classify_module("Ableton Live 12 Suite.exe"), CATEGORY_LIVE_APP)

    def test_classify_max(self):
        self.assertEqual(classify_module("Max.exe"), CATEGORY_MAX)
        self.assertEqual(classify_module("MaxAudio.dll"), CATEGORY_MAX)

    def test_classify_audio_driver_sys_vendor(self):
        self.assertEqual(classify_module("RMEASIO.sys"), CATEGORY_AUDIO_DRIVER)
        self.assertEqual(classify_module("focusriteusbasio.sys"), CATEGORY_AUDIO_DRIVER)

    def test_classify_asio_dll(self):
        self.assertEqual(classify_module("asio4all.dll"), CATEGORY_AUDIO_DRIVER)
        self.assertEqual(classify_module("RMEASIO.dll"), CATEGORY_AUDIO_DRIVER)

    def test_classify_unrelated_sys_as_third_party(self):
        self.assertEqual(classify_module("SomeGameDriver.sys"), CATEGORY_THIRD_PARTY)

    def test_classify_gpu_driver_amd(self):
        self.assertEqual(classify_module("amdxc64.dll"), CATEGORY_GPU_DRIVER)
        self.assertEqual(classify_module("atig6txx.dll"), CATEGORY_GPU_DRIVER)

    def test_classify_gpu_driver_nvidia(self):
        self.assertEqual(classify_module("nvd3dum.dll"), CATEGORY_GPU_DRIVER)
        self.assertEqual(classify_module("nvwgf2um.dll"), CATEGORY_GPU_DRIVER)
        self.assertEqual(classify_module("nvoglv64.dll"), CATEGORY_GPU_DRIVER)

    def test_classify_gpu_driver_intel(self):
        self.assertEqual(classify_module("igd10iumd64.dll"), CATEGORY_GPU_DRIVER)

    def test_classify_dxgkrnl_is_windows_system(self):
        self.assertEqual(classify_module("dxgkrnl.sys"), CATEGORY_WINDOWS_SYSTEM)
        self.assertEqual(classify_module("d3d11.dll"), CATEGORY_WINDOWS_SYSTEM)
        self.assertEqual(classify_module("dxgi.dll"), CATEGORY_WINDOWS_SYSTEM)

    def test_classify_windows_system_set(self):
        for name in ("ntdll.dll", "kernel32.dll", "kernelbase.dll", "ucrtbase.dll",
                     "msvcp140.dll", "user32.dll", "combase.dll"):
            self.assertEqual(classify_module(name), CATEGORY_WINDOWS_SYSTEM, name)

    def test_classify_os_audio_stack_is_windows_system(self):
        self.assertEqual(classify_module("wdmaud.drv"), CATEGORY_WINDOWS_SYSTEM)
        self.assertEqual(classify_module("ksuser.dll"), CATEGORY_WINDOWS_SYSTEM)

    def test_classify_third_party_fallback(self):
        self.assertEqual(classify_module("SomeRandomApp.dll"), CATEGORY_THIRD_PARTY)
        self.assertEqual(classify_module("unknown.dll"), CATEGORY_THIRD_PARTY)


if __name__ == "__main__":
    unittest.main()
