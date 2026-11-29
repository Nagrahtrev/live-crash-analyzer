"""cdb 查找与调用。用 .logopen /u 写入 UTF-16，避免依赖控制台代码页"""
from __future__ import annotations

import configparser
import os
import re
import shutil
import subprocess
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional, Tuple

# 覆盖 cdb 默认的 srv* 符号路径，避免自动联网
SYMPATH_LOCAL_ONLY = ""

SYMPATH_SYMBOLS_TEMPLATE = "srv*{cache}*https://msdl.microsoft.com/download/symbols"

DEFAULT_TIMEOUT_PASS1 = 300
DEFAULT_TIMEOUT_PASS2 = 120

PASS1_COMMANDS = "!analyze -v; .exr -1; .ecxr; ~.; kv; lmv"


class CdbNotFound(Exception):
    """没有找到可用的 cdb.exe"""
    pass


@dataclass
class CdbResult:
    returncode: int = -1
    log_text: str = ""
    log_path: Optional[Path] = None
    timed_out: bool = False
    stderr_text: str = ""
    warnings: List[str] = field(default_factory=list)


def default_config_path() -> Path:
    return Path(os.environ.get("APPDATA", str(Path.home()))) / "live-crash-analyzer" / "config.ini"


def load_config(config_path: Optional[Path] = None) -> configparser.ConfigParser:
    """读取配置文件（不存在则返回空配置）"""
    parser = configparser.ConfigParser()
    path = config_path or default_config_path()
    try:
        if path.exists():
            parser.read(str(path), encoding="utf-8")
    except Exception:
        pass
    return parser


def _windowsapps_candidates() -> List[Path]:
    """Store 版 WinDbg 里的 cdb.exe（按版本从新到旧）"""
    candidates: List[Tuple[Tuple[int, ...], Path]] = []
    base = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "WindowsApps"
    patterns = [
        "Microsoft.WinDbg_*_x64__8wekyb3d8bbwe/amd64/cdb.exe",
        "Microsoft.WinDbg_*_x86__8wekyb3d8bbwe/x86/cdb.exe",
    ]
    for pattern in patterns:
        try:
            for p in base.glob(pattern):
                m = re.search(r"Microsoft\.WinDbg_([0-9][0-9.]*)_", p.parent.parent.name)
                version = ()
                if m:
                    version = tuple(int(x) if x.isdigit() else 0 for x in m.group(1).split("."))
                candidates.append((version, p))
        except (OSError, PermissionError):
            continue
    candidates.sort(key=lambda t: t[0], reverse=True)
    return [p for _, p in candidates]


def _windows_kits_candidates() -> List[Path]:
    roots = [
        Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Windows Kits" / "10" / "Debuggers",
    ]
    out = []
    for root in roots:
        for arch in ("x64", "x86"):
            p = root / arch / "cdb.exe"
            if p.exists():
                out.append(p)
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            r"SOFTWARE\Microsoft\Windows Kits\Installed Roots") as key:
            kits_root, _ = winreg.QueryValueEx(key, "KitsRoot10")
        if kits_root:
            for arch in ("x64", "x86"):
                p = Path(kits_root) / "Debuggers" / arch / "cdb.exe"
                if p.exists():
                    out.append(p)
    except Exception:
        pass
    return out


def discover_cdb(cli_arg: Optional[str] = None,
                 config_path: Optional[Path] = None) -> Optional[Path]:
    """查找顺序：--cdb、CDB_PATH、配置、PATH、WindowsApps、Windows Kits、注册表"""
    candidates: List[Path] = []
    if cli_arg:
        candidates.append(Path(cli_arg))
    env = os.environ.get("CDB_PATH")
    if env:
        candidates.append(Path(env))
    config = load_config(config_path)
    cfg_path = config.get("debugger", "cdb_path", fallback="").strip()
    if cfg_path:
        candidates.append(Path(cfg_path))
    which = shutil.which("cdb")
    if which:
        candidates.append(Path(which))
    candidates.extend(_windowsapps_candidates())
    candidates.extend(_windows_kits_candidates())

    seen = set()
    for p in candidates:
        key = str(p).lower()
        if key in seen:
            continue
        seen.add(key)
        try:
            if p.is_file():
                return p
        except OSError:
            continue
    return None


def read_cdb_log(log_path: Path) -> str:
    """解码 cdb 日志，兼容无 BOM 的 UTF-16LE"""
    try:
        data = log_path.read_bytes()
    except OSError:
        return ""
    if data.startswith(b"\xff\xfe"):
        return data[2:].decode("utf-16", errors="replace")
    if data.startswith(b"\xfe\xff"):
        return data[2:].decode("utf-16-be", errors="replace")
    if len(data) > 8 and data[1] == 0:
        return data.decode("utf-16-le", errors="replace")
    return data.decode("utf-8", errors="replace")


class CdbRunner:

    def __init__(self, cdb_path: Path, timeout_pass1: int = DEFAULT_TIMEOUT_PASS1,
                 timeout_pass2: int = DEFAULT_TIMEOUT_PASS2,
                 symbols: bool = False, workdir: Optional[Path] = None):
        self.cdb_path = Path(cdb_path)
        self.timeout_pass1 = timeout_pass1
        self.timeout_pass2 = timeout_pass2
        self.symbols = symbols
        self.symbol_cache = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / \
            "live-crash-analyzer" / "symbols"
        self.workdir = Path(workdir) if workdir else Path(tempfile_dir())
        self.workdir.mkdir(parents=True, exist_ok=True)

    def _sympath_command(self) -> str:
        if self.symbols:
            return ".sympath " + SYMPATH_SYMBOLS_TEMPLATE.format(cache=str(self.symbol_cache))
        return f'.sympath "{SYMPATH_LOCAL_ONLY}"'

    def run_commands(self, dump_path: Path, commands: str, label: str = "pass",
                     timeout: Optional[int] = None) -> CdbResult:
        """执行 cdb 命令；超时仍读取已写入的日志。cdb 不支持 -Q"""
        result = CdbResult()
        if timeout is None:
            timeout = self.timeout_pass1 if label == "pass1" else self.timeout_pass2
        log_path = self.workdir / f"cdb_{label}_{uuid.uuid4().hex}.log"
        # 使用相对路径，避免 .logopen 解析临时目录中的非 ASCII 字符
        full_commands = (
            f".logopen /u \"{log_path.name}\"; "
            f"{self._sympath_command()}; "
            f"{commands}; .logclose; q"
        )
        cmd = [str(self.cdb_path), "-z", str(dump_path), "-c", full_commands]
        result.log_path = log_path
        try:
            proc = subprocess.run(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=timeout,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                cwd=str(self.workdir),
            )
            result.returncode = proc.returncode
            result.stderr_text = proc.stderr.decode("utf-8", errors="replace")
            if proc.returncode != 0:
                result.warnings.append(f"cdb 异常退出（退出码 {proc.returncode}）")
        except subprocess.TimeoutExpired:
            result.timed_out = True
            result.warnings.append(f"cdb 超时（{timeout} 秒）")
        except OSError as e:
            result.warnings.append(f"cdb 启动失败：{e}")
            return result
        result.log_text = read_cdb_log(log_path)
        if not result.log_text:
            result.warnings.append("cdb 未生成可读日志")
        return result

    def analyze(self, dump_path: Path) -> CdbResult:
        return self.run_commands(dump_path, PASS1_COMMANDS, label="pass1",
                                 timeout=self.timeout_pass1)

    def get_module_info(self, dump_path: Path, module_names: List[str]) -> CdbResult:
        commands = "; ".join(f"lmvm {name}" for name in module_names)
        return self.run_commands(dump_path, commands, label="pass2",
                                 timeout=self.timeout_pass2)


def tempfile_dir() -> str:
    return os.environ.get("TEMP") or os.environ.get("TMP") or r"C:\Windows\Temp"
