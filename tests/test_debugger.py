"""cdb 查找与调用测试，子进程使用模拟输出"""
from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from analyzer.debugger import (
    CdbRunner,
    PASS1_COMMANDS,
    SYMPATH_LOCAL_ONLY,
    discover_cdb,
    read_cdb_log,
)


def _fake_run_factory(log_content: str = "fake log"):
    """模拟 cdb 将日志写入 .logopen 指定的路径"""
    def fake_run(cmd, **kwargs):
        import re
        m = re.search(r'\.logopen /u "([^"]+)"', cmd[4])
        if m:
            (Path(kwargs["cwd"]) / m.group(1)).write_bytes(log_content.encode("utf-16"))
        return subprocess.CompletedProcess(cmd, 0, stdout=b"", stderr=b"")
    return fake_run


class TestDiscoverCdb(unittest.TestCase):

    def test_discovery_order_cli_arg_wins(self):
        with tempfile.TemporaryDirectory() as tmp:
            cli = Path(tmp) / "cli_cdb.exe"
            cli.touch()
            other = Path(tmp) / "other_cdb.exe"
            other.touch()
            with mock.patch.dict(os.environ, {"CDB_PATH": str(other)}):
                found = discover_cdb(cli_arg=str(cli))
            self.assertEqual(found, cli)

    def test_discovery_env_var(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "env_cdb.exe"
            p.touch()
            with mock.patch.dict(os.environ, {"CDB_PATH": str(p)}):
                found = discover_cdb()
            self.assertEqual(found, p)

    def test_discovery_config_ini(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "cfg_cdb.exe"
            p.touch()
            cfg = Path(tmp) / "config.ini"
            cfg.write_text(f"[debugger]\ncdb_path = {p}\n", encoding="utf-8")
            found = discover_cdb(config_path=cfg)
            self.assertEqual(found, p)

    def test_discovery_shutil_which(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "which_cdb.exe"
            p.touch()
            with mock.patch("analyzer.debugger.shutil.which", return_value=str(p)):
                found = discover_cdb()
            self.assertEqual(found, p)

    def test_discovery_windowsapps_glob_newest(self):
        fake_base = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(fake_base, ignore_errors=True))
        old_dir = fake_base / "WindowsApps" / "Microsoft.WinDbg_1.2000.1.0_x64__8wekyb3d8bbwe"
        new_dir = fake_base / "WindowsApps" / "Microsoft.WinDbg_1.2606.22001.0_x64__8wekyb3d8bbwe"
        (old_dir / "amd64").mkdir(parents=True)
        (new_dir / "amd64").mkdir(parents=True)
        (old_dir / "amd64" / "cdb.exe").touch()
        (new_dir / "amd64" / "cdb.exe").touch()
        with mock.patch.dict(os.environ, {"ProgramFiles": str(fake_base)}):
            with mock.patch("analyzer.debugger.shutil.which", return_value=None):
                with mock.patch.dict(os.environ, {"ProgramFiles(x86)": "Z:/no_such"}):
                    found = discover_cdb()
        self.assertEqual(found, new_dir / "amd64" / "cdb.exe")

    def test_discovery_windowsapps_permission_error_continues(self):
        with mock.patch.dict(os.environ, {"ProgramFiles": "Z:/no_such_drive"}):
            with mock.patch("analyzer.debugger.shutil.which", return_value=None):
                found = discover_cdb()
        self.assertIsNone(found)

    def test_discovery_not_found_returns_none(self):
        with mock.patch.dict(os.environ, {"ProgramFiles": "Z:/no_such_drive", "ProgramFiles(x86)": "Z:/no_such"}):
            with mock.patch("analyzer.debugger.shutil.which", return_value=None):
                found = discover_cdb()
        self.assertIsNone(found)

    def test_discovery_ignores_nonexistent_candidates(self):
        with mock.patch("analyzer.debugger.shutil.which", return_value="Z:/ghost/cdb.exe"):
            with mock.patch.dict(os.environ, {"ProgramFiles": "Z:/no_such_drive",
                                              "ProgramFiles(x86)": "Z:/no_such_drive"}):
                found = discover_cdb()
        self.assertIsNone(found)


class TestCdbRunner(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dump = Path(self.tmp.name) / "fake.dmp"
        self.dump.write_bytes(b"MDMP" + b"\x00" * 64)

    def test_exact_cdb_command_line(self):
        runner = CdbRunner(Path(r"C:\cdb.exe"), workdir=self.tmp.name)
        captured = {}

        def fake_run(cmd, **kwargs):
            captured["cmd"] = cmd
            captured["kwargs"] = kwargs
            m = __import__("re").search(r'\.logopen /u "([^"]+)"', cmd[4])
            (Path(kwargs["cwd"]) / m.group(1)).write_bytes("ok".encode("utf-16"))
            return subprocess.CompletedProcess(cmd, 0, stdout=b"", stderr=b"")

        with mock.patch("analyzer.debugger.subprocess.run", side_effect=fake_run):
            result = runner.analyze(self.dump)
        cmd = captured["cmd"]
        self.assertEqual(cmd[0], r"C:\cdb.exe")
        self.assertNotIn("-Q", cmd)
        self.assertEqual(cmd[1], "-z")
        self.assertEqual(cmd[2], str(self.dump))
        c = cmd[4]
        self.assertIn(".logopen /u", c)
        self.assertIn("!analyze -v", c)
        self.assertIn(".exr -1", c)
        self.assertIn(".ecxr", c)
        self.assertIn("~.", c)
        self.assertIn("kv", c)
        self.assertIn("lmv", c)
        self.assertIn(".logclose", c)
        self.assertTrue(c.rstrip().endswith("q"))
        self.assertIn('.sympath ""', c)
        self.assertNotIn("msdl.microsoft.com", c)
        self.assertEqual(captured["kwargs"]["timeout"], 300)
        self.assertNotEqual(captured["kwargs"].get("creationflags", 0) & 0x08000000, 0)
        self.assertEqual(result.log_text, "ok")

    def test_symbols_flag_uses_symbol_server(self):
        runner = CdbRunner(Path(r"C:\cdb.exe"), symbols=True, workdir=self.tmp.name)
        captured = {}

        def fake_run(cmd, **kwargs):
            captured["cmd"] = cmd
            m = __import__("re").search(r'\.logopen /u "([^"]+)"', cmd[4])
            (Path(kwargs["cwd"]) / m.group(1)).write_bytes("ok".encode("utf-16"))
            return subprocess.CompletedProcess(cmd, 0, stdout=b"", stderr=b"")

        with mock.patch("analyzer.debugger.subprocess.run", side_effect=fake_run):
            runner.analyze(self.dump)
        c = captured["cmd"][4]
        self.assertIn("https://msdl.microsoft.com/download/symbols", c)
        self.assertIn("srv*", c)

    def test_pass2_lmvm_commands(self):
        runner = CdbRunner(Path(r"C:\cdb.exe"), workdir=self.tmp.name)
        captured = {}

        def fake_run(cmd, **kwargs):
            captured["cmd"] = cmd
            captured["kwargs"] = kwargs
            m = __import__("re").search(r'\.logopen /u "([^"]+)"', cmd[4])
            (Path(kwargs["cwd"]) / m.group(1)).write_bytes("ok".encode("utf-16"))
            return subprocess.CompletedProcess(cmd, 0, stdout=b"", stderr=b"")

        with mock.patch("analyzer.debugger.subprocess.run", side_effect=fake_run):
            result = runner.get_module_info(self.dump, ["MiniMeters___Audio_Server", "ntdll"])
        self.assertIn("lmvm MiniMeters___Audio_Server", captured["cmd"][4])
        self.assertIn("lmvm ntdll", captured["cmd"][4])
        self.assertEqual(captured["kwargs"]["timeout"], 120)
        self.assertEqual(result.log_text, "ok")

    def test_timeout_returns_partial_result(self):
        runner = CdbRunner(Path(r"C:\cdb.exe"), workdir=self.tmp.name)

        def fake_run(cmd, **kwargs):
            m = __import__("re").search(r'\.logopen /u "([^"]+)"', cmd[4])
            (Path(kwargs["cwd"]) / m.group(1)).write_bytes("partial content".encode("utf-16"))
            raise subprocess.TimeoutExpired(cmd, 300)

        with mock.patch("analyzer.debugger.subprocess.run", side_effect=fake_run):
            result = runner.analyze(self.dump)
        self.assertTrue(result.timed_out)
        self.assertEqual(result.log_text, "partial content")
        self.assertTrue(any("超时" in w for w in result.warnings))

    def test_launch_failure_returns_warning(self):
        runner = CdbRunner(Path(r"C:\no_such_cdb.exe"), workdir=self.tmp.name)
        with mock.patch("analyzer.debugger.subprocess.run",
                        side_effect=OSError("cannot execute")):
            result = runner.analyze(self.dump)
        self.assertTrue(any("启动失败" in w for w in result.warnings))
        self.assertEqual(result.log_text, "")

    def test_second_dump_without_output_cannot_read_first_log(self):
        runner = CdbRunner(Path(r"C:\cdb.exe"), workdir=self.tmp.name)
        with mock.patch("analyzer.debugger.subprocess.run", side_effect=_fake_run_factory("first")):
            first = runner.analyze(self.dump)
        with mock.patch("analyzer.debugger.subprocess.run", return_value=
                        subprocess.CompletedProcess([], 1, stdout=b"", stderr=b"")) as run:
            second = runner.analyze(self.dump.with_name("second.dmp"))
        run.assert_called_once()
        self.assertNotEqual(first.log_path, second.log_path)
        self.assertTrue(first.log_path.is_file())
        self.assertEqual(second.log_text, "")
        self.assertTrue(any("退出码 1" in w for w in second.warnings))


class TestReadCdbLog(unittest.TestCase):

    def _write(self, data: bytes) -> Path:
        p = Path(self.tmp.name) / "cdb.log"
        p.write_bytes(data)
        return p

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def test_utf16_log_reader_with_bom(self):
        p = self._write(b"\xff\xfe" + "hello 中文".encode("utf-16-le"))
        self.assertEqual(read_cdb_log(p), "hello 中文")

    def test_utf16_log_reader_without_bom(self):
        p = self._write("no bom".encode("utf-16-le"))
        self.assertEqual(read_cdb_log(p), "no bom")

    def test_utf8_log_fallback(self):
        p = self._write("plain utf8".encode("utf-8"))
        self.assertEqual(read_cdb_log(p), "plain utf8")

    def test_missing_file_returns_empty(self):
        self.assertEqual(read_cdb_log(Path(self.tmp.name) / "nope.log"), "")


if __name__ == "__main__":
    unittest.main()
