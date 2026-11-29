"""report_loader 的单元测试"""
from __future__ import annotations

import os
import tempfile
import unittest

from analyzer.report_loader import ReportZip, ZipOpenError, decode_text

from tests.fixtures import make_zip, make_zip_with_raw_entries


def _open_zip_in_tmp(testcase, files, filename="crash.zip"):
    tmp = tempfile.TemporaryDirectory()
    path = os.path.join(tmp.name, filename)
    with open(path, "wb") as f:
        f.write(make_zip(files))
    rz = ReportZip(os.path.join(tmp.name, filename))
    testcase.addCleanup(tmp.cleanup)
    rz.open()
    testcase.addCleanup(rz.close)
    return rz


class TestZipProbe(unittest.TestCase):

    def test_zip_probe_standard_layout(self):
        rz = _open_zip_in_tmp(self, {
            "mimetype": b"application/vnd.ableton.bug-reporting-pack+zip",
            "Crash/Live_12.4.3_2026-07-07_e3d8be4d07_2026_08_03__17_13_00.dmp": b"MDMP",
            "Preferences/Log.txt": b"log",
            "Preferences/PluginScanDb.txt": b"db",
        })
        self.assertEqual(len(rz.layout.dump_entries), 1)
        self.assertEqual(len(rz.layout.log_entries), 1)
        self.assertEqual(rz.layout.dump_entries[0].lower(), "crash/live_12.4.3_2026-07-07_e3d8be4d07_2026_08_03__17_13_00.dmp")
        self.assertEqual(rz.layout.log_entries[0].lower(), "preferences/log.txt")
        self.assertEqual(rz.layout.plugin_scan_db_entries[0].lower(), "preferences/pluginscandb.txt")

    def test_zip_probe_variant_layout(self):
        rz = _open_zip_in_tmp(self, {
            "Live_11.0.10_2021-08-18_a74c5a3c21_2021_09_01__10_00_00.dmp": b"MDMP",
            "Log.txt": b"log",
        })
        self.assertEqual(len(rz.layout.dump_entries), 1)
        self.assertEqual(len(rz.layout.log_entries), 1)

    def test_zip_probe_no_log(self):
        rz = _open_zip_in_tmp(self, {
            "Crash/some.dmp": b"MDMP",
        })
        self.assertFalse(rz.layout.has_log())
        self.assertTrue(rz.layout.has_dumps())

    def test_zip_probe_no_dumps(self):
        rz = _open_zip_in_tmp(self, {
            "Preferences/Log.txt": b"log",
        })
        self.assertFalse(rz.layout.has_dumps())
        self.assertTrue(rz.layout.has_log())

    def test_zip_probe_wer_and_crashlog(self):
        rz = _open_zip_in_tmp(self, {
            "Report.wer": b"wer",
            "UsageData/20260803T091301_34968.crashlog": b"x",
        })
        self.assertEqual(len(rz.layout.wer_entries), 1)
        self.assertEqual(len(rz.layout.crashlog_entries), 1)

    def test_zip_probe_backslash_entries_normalized(self):
        rz = _open_zip_in_tmp(self, {
            "Crash\\old.dmp": b"MDMP",
            "Preferences\\Log.txt": b"log",
        })
        self.assertEqual(rz.layout.dump_entries[0].lower(), "crash/old.dmp")
        self.assertEqual(rz.layout.log_entries[0].lower(), "preferences/log.txt")
        self.assertEqual(rz.read_bytes(rz.layout.dump_entries[0], 2),
                         rz.read_bytes(rz.layout.dump_entries[0])[:2])
        self.assertEqual(rz.read_text(rz.layout.log_entries[0]), rz.read_text(r"Preferences\Log.txt"))

    def test_chinese_path_in_zip_entry_name(self):
        rz = _open_zip_in_tmp(self, {
            "崩溃报告/Crash/测试.dmp": b"MDMP",
        })
        self.assertEqual(len(rz.layout.dump_entries), 1)
        self.assertIn("测试.dmp", rz.layout.dump_entries[0])


class TestZipErrors(unittest.TestCase):

    def test_missing_file_raises_friendly_error(self):
        rz = ReportZip(os.path.join(tempfile.gettempdir(), "not_exist_9f8e7d.zip"))
        with self.assertRaises(ZipOpenError) as ctx:
            rz.open()
        self.assertIn("找不到文件", str(ctx.exception))

    def test_corrupt_zip_raises_friendly_error(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = os.path.join(tmp.name, "bad.zip")
        with open(path, "wb") as f:
            f.write(b"this is not a zip file at all")
        rz = ReportZip(path)
        with self.assertRaises(ZipOpenError) as ctx:
            rz.open()
        self.assertIn("损坏", str(ctx.exception))

    def test_empty_zip_raises_friendly_error(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = os.path.join(tmp.name, "empty.zip")
        with open(path, "wb") as f:
            f.write(make_zip({}))
        rz = ReportZip(path)
        with self.assertRaises(ZipOpenError) as ctx:
            rz.open()
        self.assertIn("空", str(ctx.exception))


class TestReadText(unittest.TestCase):

    def test_read_text_encoding_utf8(self):
        rz = _open_zip_in_tmp(self, {"Log.txt": "信息：正常 utf-8 内容".encode("utf-8")})
        text, enc = rz.read_text("Log.txt")
        self.assertEqual(text, "信息：正常 utf-8 内容")
        self.assertEqual(enc, "utf-8")

    def test_read_text_encoding_utf8_bom(self):
        import codecs
        data = codecs.BOM_UTF8 + "有 BOM 的内容".encode("utf-8")
        rz = _open_zip_in_tmp(self, {"Log.txt": data})
        text, enc = rz.read_text("Log.txt")
        self.assertEqual(text, "有 BOM 的内容")
        self.assertEqual(enc, "utf-8-sig")

    def test_read_text_encoding_gbk(self):
        rz = _open_zip_in_tmp(self, {"Log.txt": "中文插件日志".encode("gbk")})
        text, enc = rz.read_text("Log.txt")
        self.assertEqual(text, "中文插件日志")
        self.assertEqual(enc, "gbk")

    def test_read_text_fallback_never_raises(self):
        rz = _open_zip_in_tmp(self, {"Log.txt": b"\x81\x8d\xff\xfe\x00 binary garbage"})
        text, enc = rz.read_text("Log.txt")
        self.assertIsInstance(text, str)
        self.assertEqual(enc, "cp1252")

    def test_decode_text_direct(self):
        text, enc = decode_text("hello".encode("utf-8"))
        self.assertEqual((text, enc), ("hello", "utf-8"))


class TestInfoCfg(unittest.TestCase):

    def test_info_cfg_lenient_parse(self):
        rz = _open_zip_in_tmp(self, {"info.cfg": b'{ "info-version", "1.0" }'})
        result = rz.parse_info_cfg()
        self.assertEqual(result.get("info-version"), "1.0")

    def test_info_cfg_json_dict(self):
        rz = _open_zip_in_tmp(self, {"info.cfg": b'{"info-version": "2.0"}'})
        result = rz.parse_info_cfg()
        self.assertEqual(result.get("info-version"), "2.0")

    def test_info_cfg_missing_returns_empty(self):
        rz = _open_zip_in_tmp(self, {"Log.txt": b"x"})
        self.assertEqual(rz.parse_info_cfg(), {})

    def test_info_cfg_garbage_returns_empty_not_raise(self):
        rz = _open_zip_in_tmp(self, {"info.cfg": b"\xff\xfe\x00\x01 garbage"})
        self.assertEqual(rz.parse_info_cfg(), {})


class TestExtractSafe(unittest.TestCase):

    def test_extract_safe_normal(self):
        rz = _open_zip_in_tmp(self, {"Crash/a.dmp": b"DUMPDATA"})
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        target = rz.extract_safe("Crash/a.dmp", tmp.name)
        with open(target, "rb") as f:
            self.assertEqual(f.read(), b"DUMPDATA")

    def test_extract_safe_rejects_zip_slip_dotdot(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = os.path.join(tmp.name, "evil.zip")
        with open(path, "wb") as f:
            f.write(make_zip_with_raw_entries({"../evil.txt": b"x"}))
        rz = ReportZip(path)
        rz.open()
        self.addCleanup(rz.close)
        with self.assertRaises(ZipOpenError):
            rz.extract_safe("../evil.txt", tmp.name)
        self.assertFalse(os.path.exists(os.path.join(tmp.name, "..", "evil.txt")))

    def test_extract_safe_rejects_absolute_path(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = os.path.join(tmp.name, "abs.zip")
        with open(path, "wb") as f:
            f.write(make_zip_with_raw_entries({"C:/evil.txt": b"x"}))
        rz = ReportZip(path)
        rz.open()
        self.addCleanup(rz.close)
        with self.assertRaises(ZipOpenError):
            rz.extract_safe("C:/evil.txt", tmp.name)

    def test_extract_safe_missing_entry_raises(self):
        rz = _open_zip_in_tmp(self, {"Crash/a.dmp": b"x"})
        with self.assertRaises(FileNotFoundError):
            rz.extract_safe("Crash/not_there.dmp", tempfile.gettempdir())


if __name__ == "__main__":
    unittest.main()
