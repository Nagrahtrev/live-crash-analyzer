"""使用合成 cdb 输出测试转储解析"""
from __future__ import annotations

import unittest

from analyzer.dump_analyzer import parse_cdb_log


def make_analyze_output(exception_code: str = "c0000005",
                        exception_name: str = "Access violation",
                        exception_addr: str = "00007ffd852017c9",
                        exception_symbol: str = "MiniMeters___Audio_Server!GetPluginFactory+0x7c9",
                        param0: str = "0000000000000000",
                        attempt_line: str = "Attempt to read from address 0000000056883c58",
                        process_name: str = "Ableton Live 12 Suite.exe",
                        module_name: str = "MiniMeters___Audio_Server",
                        image_name: str = "MiniMeters - Audio-Server.vst3",
                        stack_extra: str = "",
                        bucket: str = "INVALID_POINTER_READ_c0000005_MiniMeters.vst3!GetPluginFactory") -> str:
    return f"""KEY_VALUES_STRING: 1

    Key  : AV.Type
    Value: Read

    Key  : Failure.Bucket
    Value: {bucket}

FILE_IN_CAB:  crash.dmp

CONTEXT:  (.ecxr)
MiniMeters___Audio_Server!GetPluginFactory+0x7c9:
00007ffd`852017c9 488bb6f8000000  mov     rsi,qword ptr [rsi+0F8h]

EXCEPTION_RECORD:  (.exr -1)
ExceptionAddress: {exception_addr} ({exception_symbol})
   ExceptionCode: {exception_code} ({exception_name})
  ExceptionFlags: 00000000
NumberParameters: 2
   Parameter[0]: {param0}
   Parameter[1]: 0000000056883c58
{attempt_line}

PROCESS_NAME:  {process_name}

ERROR_CODE: (NTSTATUS) 0x{exception_code}

MODULE_NAME: {module_name}

IMAGE_NAME:  {image_name}

FAILURE_BUCKET_ID:  {bucket}

.  0  Id: 8898.26cc Suspend: 0 Teb: 00000000`00269000 Unfrozen "MainThread"

STACK_TEXT:
00000000`0014ced0 00007ffd`855605c5     : 00000000`00000022 00000001`42ebff03 00000000`0014cf10 00000000`00000002 : MiniMeters___Audio_Server!GetPluginFactory+0x7c9
00000000`0014cf10 00007ffd`8549588b     : 00000000`0014cfd0 00007ffe`ab63a600 00000000`00000001 00000001`4880409a : MiniMeters___Audio_Server!unw_getcontext+0x144c9
00000000`0014cf90 00000000`0014cfd0     : 00000000`0014cfd0 00000000`0014cfd0 00000000`0014cfd0 00000000`00000022 : Ableton_Live_12_Suite+0x12b2874
00000000`0014cfa0 00000000`0014cfd0     : 00000000`0014cfd0 00000000`0014cfd0 00000000`00000022 00000001`4339a001 : 0x14cfd0
{stack_extra}

start             end                 module name
00007ffd`85200000 00007ffd`85580000   MiniMeters___Audio_Server   (export symbols)       MiniMeters___Audio_Server.dll
    Image path: C:\\Program Files\\Common Files\\VST3\\MiniMeters.vst3\\Contents\\x86_64-win\\MiniMeters___Audio_Server.dll
    Image name: MiniMeters___Audio_Server.dll
    Timestamp:        Sun Jul 21 12:34:56 2024 (66A1B234)
00007ffe`ae300000 00007ffe`ae5c0000   ntdll      (pdb symbols)          ntdll.dll
    Image path: C:\\Windows\\System32\\ntdll.dll
"""


def make_lmvm_output() -> str:
    return """start             end                 module name
00007ffd`85200000 00007ffd`85580000   MiniMeters___Audio_Server   (export symbols)       MiniMeters___Audio_Server.dll
    Loaded symbol image file: MiniMeters___Audio_Server.dll
    Image path: C:\\Program Files\\Common Files\\VST3\\MiniMeters.vst3\\Contents\\x86_64-win\\MiniMeters___Audio_Server.dll
    Image name: MiniMeters___Audio_Server.dll
    Timestamp:        Sun Jul 21 12:34:56 2024 (66A1B234)
    File version:     1.0.17
    Product version:  1.0.17
    Information from resource tables:
        CompanyName:      Direct
        ProductName:      MiniMeters
"""


class TestExceptionParsing(unittest.TestCase):

    def test_parse_analyze_access_violation(self):
        p = parse_cdb_log(make_analyze_output())
        self.assertEqual(p.exception_code, 0xC0000005)
        self.assertEqual(p.exception_name, "Access violation")
        self.assertEqual(p.exception_symbol, "MiniMeters___Audio_Server!GetPluginFactory+0x7c9")
        self.assertEqual(p.faulting_module, "MiniMeters___Audio_Server")
        self.assertEqual(p.access_type, "read")
        self.assertEqual(p.access_address, "0000000056883c58")
        self.assertEqual(p.image_name, "MiniMeters - Audio-Server.vst3")
        self.assertEqual(p.process_name, "Ableton Live 12 Suite.exe")
        self.assertEqual(p.thread_id, 0x26CC)
        self.assertIn("FAILURE_BUCKET_ID", p.buckets)
        self.assertEqual(p.kv.get("AV.Type"), "Read")

    def test_parse_analyze_heap_corruption(self):
        p = parse_cdb_log(make_analyze_output(
            exception_code="c0000374", exception_name="Heap corruption",
            exception_symbol="ntdll!RtlReportCriticalFailure+0x62",
            module_name="ntdll", image_name="ntdll.dll",
            param0="0000000000000000",
            attempt_line="Attempt to read from address 0000000000000000",
            bucket="HEAP_CORRUPTION_c0000374_ntdll.dll"))
        self.assertEqual(p.exception_code, 0xC0000374)
        self.assertEqual(p.exception_name, "Heap corruption")

    def test_parse_analyze_stack_overflow(self):
        p = parse_cdb_log(make_analyze_output(
            exception_code="c00000fd", exception_name="Stack overflow",
            exception_symbol="Serum_x64!SomeFunc+0x10",
            module_name="Serum_x64", image_name="Serum_x64.dll",
            bucket="STACK_OVERFLOW_c00000fd_Serum_x64.dll"))
        self.assertEqual(p.exception_code, 0xC00000FD)

    def test_parse_analyze_dll_not_found(self):
        p = parse_cdb_log(make_analyze_output(
            exception_code="c0000135", exception_name="Dll not found",
            exception_symbol="ntdll!LdrpReportFailure+0x10",
            module_name="ntdll", image_name="ntdll.dll",
            param0="0000000000000000",
            attempt_line="",
            bucket="DLL_NOT_FOUND_c0000135_SomePlugin.dll"))
        self.assertEqual(p.exception_code, 0xC0000135)

    def test_parse_exr_access_type_write(self):
        p = parse_cdb_log(make_analyze_output(
            param0="0000000000000001",
            attempt_line="Attempt to write to address 00000000deadbeef"))
        self.assertEqual(p.access_type, "write")
        self.assertEqual(p.access_address, "00000000deadbeef")

    def test_parse_exr_access_type_dep_execute(self):
        p = parse_cdb_log(make_analyze_output(
            param0="0000000000000008",
            attempt_line="Attempt to execute non-executable address 00000000deadbeef"))
        self.assertEqual(p.access_type, "execute")

    def test_parse_exr_no_exception_record(self):
        text = ("This dump file has an exception of interest stored in it.\n"
                ".exr -1\n"
                "There is no exception record available for this dump\n"
                "PROCESS_NAME:  Ableton Live 12 Suite.exe\n")
        p = parse_cdb_log(text)
        self.assertTrue(p.no_exception_record)
        self.assertIsNone(p.exception_code)
        self.assertTrue(any("没有异常记录" in w for w in p.warnings))


class TestStackFrames(unittest.TestCase):

    def test_parse_stack_text_frames(self):
        p = parse_cdb_log(make_analyze_output())
        modules = [f.module for f in p.stack_frames]
        self.assertEqual(modules, ["MiniMeters___Audio_Server", "MiniMeters___Audio_Server",
                                   "Ableton_Live_12_Suite"])
        self.assertEqual(p.stack_frames[0].symbol, "GetPluginFactory")
        self.assertEqual(p.stack_frames[0].offset, 0x7C9)

    def test_parse_last_control_transfer_legacy_format(self):
        text = """LAST_CONTROL_TRANSFER:  from 00007ffd`855605c5 to 00007ffd`852017c9

STACK_COMMAND:  kb

SYMBOL_STACK_INDEX:  0

MODULE_NAME: MiniMeters___Audio_Server

STACK_TEXT:
00000000`0014ced0 00007ffd`855605c5     : 00000000`00000022 00000000`00000000 00000000`0014cf10 00000000`00000002 : MiniMeters___Audio_Server!GetPluginFactory+0x7c9
00000000`0014cf10 00007ffd`8549588b     : 00000000`0014cfd0 00007ffe`ab63a600 00000000`00000001 00000001`4880409a : ucrtbase!fesetenv+0x40
"""
        p = parse_cdb_log(text)
        self.assertEqual([f.module for f in p.stack_frames],
                         ["MiniMeters___Audio_Server", "ucrtbase"])

    def test_parse_inline_function_suffix_tolerated(self):
        p = parse_cdb_log(make_analyze_output(stack_extra=(
            "00000000`0014d018 00000001`4339a001     : 00000000`00000002 00000000`0769dff8 00000000`00000010 00000001`43399e94 : "
            "Ableton_Live_12_Suite!SomeInlineFunc+0x10 (inline)\n")))
        inline = [f for f in p.stack_frames if f.symbol == "SomeInlineFunc"]
        self.assertEqual(len(inline), 1)
        self.assertEqual(inline[0].offset, 0x10)

    def test_frames_omitted_lines_skipped(self):
        text = make_analyze_output(stack_extra=(
            "00000000`0014d018 00000001`4339a001     : 00000000`00000002 00000000`0769dff8 00000000`00000010 00000001`43399e94 : "
            "WARNING: Frame IP not in any known module. Following frames may be wrong.\n"))
        p = parse_cdb_log(text)
        self.assertEqual(len(p.stack_frames), 3)


class TestModuleParsing(unittest.TestCase):

    def test_parse_lmv_module_list(self):
        p = parse_cdb_log(make_analyze_output())
        self.assertIn("minimeters___audio_server", p.modules)
        mm = p.modules["minimeters___audio_server"]
        self.assertIn("MiniMeters.vst3", mm.image_path)
        self.assertEqual(mm.pe_timestamp, 0x66A1B234)
        ntdll = p.modules["ntdll"]
        self.assertIn("System32", ntdll.image_path)

    def test_parse_lmvm_file_version(self):
        p = parse_cdb_log(make_analyze_output(), pass2_text=make_lmvm_output())
        mm = p.modules["minimeters___audio_server"]
        self.assertEqual(mm.file_version, "1.0.17")
        self.assertEqual(mm.product_version, "1.0.17")
        self.assertEqual(mm.company, "Direct")
        self.assertEqual(mm.product_name, "MiniMeters")

    def test_parse_module_header_with_spaces_in_image_name(self):
        text = """start             end                 module name
00000001`40000000 00000001`50e00000   Ableton_Live_12_Suite   (deferred)
    Image path: C:\\Program Files\\Ableton\\Live 12 Suite\\Program\\Ableton Live 12 Suite.exe
    Image name: Ableton Live 12 Suite.exe
"""
        p = parse_cdb_log(text)
        self.assertIn("ableton_live_12_suite", p.modules)
        live = p.modules["ableton_live_12_suite"]
        self.assertEqual(live.image_name, "Ableton Live 12 Suite.exe")

    def test_empty_input_no_crash(self):
        p = parse_cdb_log("")
        self.assertIsNone(p.exception_code)
        self.assertEqual(p.stack_frames, [])
        self.assertEqual(p.modules, {})


if __name__ == "__main__":
    unittest.main()
