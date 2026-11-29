"""合成 ZIP、转储和 Live 日志"""
from __future__ import annotations

import io
import struct
import zipfile
from typing import Dict, Optional

# 合成 ZIP

def make_zip(files: Dict[str, bytes]) -> bytes:
    """生成内存 ZIP。key 为条目名（可用 / 或 \\ 分隔），value 为字节内容"""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            z.writestr(name, data)
    return buf.getvalue()


def make_zip_with_raw_entries(files: Dict[str, bytes]) -> bytes:
    """保留原始条目名，用于测试路径检查"""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            info = zipfile.ZipInfo(name)
            z.writestr(info, data)
    return buf.getvalue()


def write_zip_to_temp(tmpdir, files: Dict[str, bytes], filename: str = "crash.zip"):
    import os
    path = os.path.join(tmpdir, filename)
    with open(path, "wb") as f:
        f.write(make_zip(files))
    return path


# minidump 文件头

def make_minidump_header(time_t: Optional[int] = None) -> bytes:
    """构造 32 字节 MINIDUMP_HEADER。

    布局：Signature('MDMP') + Version + NumberOfStreams + StreamDirectoryRva
          + CheckSum + TimeDateStamp(偏移 0x14, uint32 LE, UTC time_t) + Flags
    """
    buf = bytearray(32)
    struct.pack_into("<4s", buf, 0, b"MDMP")
    struct.pack_into("<I", buf, 4, 0xA793)
    struct.pack_into("<I", buf, 8, 0)
    struct.pack_into("<I", buf, 12, 0)
    struct.pack_into("<I", buf, 16, 0)
    if time_t is not None:
        struct.pack_into("<I", buf, 20, time_t & 0xFFFFFFFF)
    struct.pack_into("<I", buf, 24, 0)
    return bytes(buf)


def make_dump_bytes(time_t: Optional[int] = None, extra: int = 512) -> bytes:
    return make_minidump_header(time_t) + b"\x00" * extra


# 合成 Log.txt

HASHMARK = "#######################################"


def make_log_line(ts: str, severity: str, message: str) -> str:
    return f"{ts}: {severity}: {message}"


def make_started_run(lines_text: str, version: str = "12.4.3", build: str = "2026-07-07_e3d8be4d07",
                     ts: str = "2026-08-02T16:15:51.349000") -> str:
    return (
        f"{ts}: info: {HASHMARK}\n"
        f"{ts}: info: Started: Live {version} Build: {build}\n"
        f"{ts}: info: {HASHMARK}\n"
        f"{lines_text}"
    )


def make_normal_exit(ts: str) -> str:
    return f"{ts}: info: Live App: GlobalExit( ): End\n{ts}: info: MemoryUsage: V: 60 GB, R: 1 GB, P: 1 GB\n"


def make_crash_tail(signal: str = "Windows Exception", ts: str = "2026-08-03T22:35:55.000000") -> str:
    if signal == "Windows Exception":
        return (f"{ts}: info: Exception: Windows Exception\n"
                f"{ts}: info: Aborting with crashdump\n"
                f"{ts}: info: Aborting with error code: 1\n")
    if signal == "Unhandled exception":
        return (f"{ts}: info: Exception: Fatal Error: Unhandled exception\n"
                f"{ts}: info: Aborting with crashdump\n")
    if signal == "Out of memory":
        return (f"{ts}: info: MemoryUsage: V: 11.8 GB, R: 5.8 GB, P: 5.9 GB\n"
                f"{ts}: info: Exception: Fatal Error: Out of memory\n"
                f"{ts}: info: Aborting with crashdump\n")
    raise ValueError(f"unknown signal: {signal}")
