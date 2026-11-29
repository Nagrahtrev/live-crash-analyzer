"""探测并读取 Crash Report ZIP。仅供 cdb 使用的转储需要解压到磁盘"""
from __future__ import annotations

import json
import re
import zipfile
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple

# 先处理 UTF-8 BOM，避免它进入解码结果
_ENCODING_CHAIN = ["utf-8-sig", "utf-8", "gbk"]
_FALLBACK_ENCODING = "cp1252"

_CHUNK = 1024 * 1024


class ZipOpenError(Exception):
    """无法打开或读取 ZIP"""
    pass


@dataclass
class ZipLayout:
    """条目名统一使用 /，保留大小写"""
    zip_path: Path
    dump_entries: List[str] = field(default_factory=list)
    log_entries: List[str] = field(default_factory=list)
    wer_entries: List[str] = field(default_factory=list)
    info_cfg_entry: Optional[str] = None
    plugin_scan_db_entries: List[str] = field(default_factory=list)
    crashlog_entries: List[str] = field(default_factory=list)
    other: List[str] = field(default_factory=list)

    def has_dumps(self) -> bool:
        return bool(self.dump_entries)

    def has_log(self) -> bool:
        return bool(self.log_entries)


def _norm_entry_name(name: str) -> str:
    return name.replace("\\", "/")


class ReportZip:
    """一个 Crash Report ZIP 的只读视图"""

    def __init__(self, zip_path: Path):
        self.zip_path = Path(zip_path)
        self._zip: Optional[zipfile.ZipFile] = None
        self.layout: Optional[ZipLayout] = None

    def open(self) -> None:
        if not self.zip_path.exists():
            raise ZipOpenError(f"找不到文件：{self.zip_path}")
        if not self.zip_path.is_file():
            raise ZipOpenError(f"不是文件：{self.zip_path}")
        try:
            self._zip = zipfile.ZipFile(str(self.zip_path))
        except zipfile.BadZipFile:
            raise ZipOpenError(
                f"ZIP 已损坏或格式无效：{self.zip_path}"
            )
        except OSError as e:
            raise ZipOpenError(f"无法读取文件：{self.zip_path}\n{e}")
        try:
            names = self._zip.namelist()
        except Exception as e:
            raise ZipOpenError(f"无法读取 ZIP 内容列表：{e}")
        if not names:
            raise ZipOpenError(f"ZIP 为空：{self.zip_path}")
        self._entry_names = {_norm_entry_name(name): name for name in names}
        self.layout = self._probe(names)
        self.layout.zip_path = self.zip_path

    def close(self) -> None:
        if self._zip is not None:
            try:
                self._zip.close()
            except Exception:
                pass
            self._zip = None

    def __enter__(self) -> "ReportZip":
        self.open()
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    @staticmethod
    def _probe(names: List[str]) -> ZipLayout:
        dumps, logs, wers, scan_dbs, crashlogs, other = [], [], [], [], [], []
        info_cfg = None
        for raw in names:
            name = _norm_entry_name(raw)
            base = name.rsplit("/", 1)[-1].lower()
            if base.endswith(".dmp"):
                dumps.append(name)
            elif base == "log.txt":
                logs.append(name)
            elif base.endswith(".wer"):
                wers.append(name)
            elif base == "info.cfg":
                info_cfg = name
            elif base in ("pluginscandb.txt", "pluginscanner.txt"):
                scan_dbs.append(name)
            elif base.endswith(".crashlog"):
                crashlogs.append(name)
            else:
                other.append(name)

        def _prefer(entries: List[str], prefix: str) -> List[str]:
            return sorted(entries, key=lambda e: (0 if e.lower().startswith(prefix) else 1, e.lower()))

        return ZipLayout(
            zip_path=Path(),
            dump_entries=_prefer(dumps, "crash/"),
            log_entries=_prefer(logs, "preferences/"),
            wer_entries=wers,
            info_cfg_entry=info_cfg,
            plugin_scan_db_entries=scan_dbs,
            crashlog_entries=crashlogs,
            other=other,
        )

    def _original_name(self, entry_name: str) -> str:
        try:
            return self._entry_names[_norm_entry_name(entry_name)]
        except KeyError:
            raise FileNotFoundError(f"ZIP 中没有条目：{entry_name}") from None

    def read_bytes(self, entry_name: str, size: int = -1) -> bytes:
        self._require_open()
        try:
            with self._zip.open(self._original_name(entry_name)) as f:
                return f.read(size)
        except (RuntimeError, zipfile.BadZipFile) as e:
            raise ZipOpenError(f"无法读取条目 {entry_name}：{e}")

    def read_text(self, entry_name: str) -> Tuple[str, str]:
        data = self.read_bytes(entry_name)
        return decode_text(data)

    def parse_info_cfg(self) -> Dict[str, str]:
        """支持 JSON 和旧式键值对，如 { "info-version", "1.0" }"""
        if not self.layout or not self.layout.info_cfg_entry:
            return {}
        text, _ = self.read_text(self.layout.info_cfg_entry)
        result: Dict[str, str] = {}
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                return {str(k): str(v) for k, v in parsed.items()}
        except Exception:
            pass
        for m in re.finditer(r'["\']([^"\']+)["\']\s*[,:=]\s*["\']([^"\']*)["\']', text):
            result[m.group(1)] = m.group(2).strip()
        for m in re.finditer(r'([\w\-\.]+)\s*=\s*["\']?([^"\',}\s]+)', text):
            result.setdefault(m.group(1), m.group(2).strip())
        return result

    def extract_safe(self, entry_name: str, dest_dir: Path) -> Path:
        """解压单个条目；拒绝绝对路径、盘符和 '..'"""
        self._require_open()
        entry_name = self._original_name(entry_name)

        rel = Path(_norm_entry_name(entry_name))
        if rel.is_absolute() or rel.drive or ".." in rel.parts:
            raise ZipOpenError(f"拒绝解压不安全路径：{entry_name}")

        target = dest_dir / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        try:
            with self._zip.open(entry_name) as src, open(target, "wb") as dst:
                while True:
                    chunk = src.read(_CHUNK)
                    if not chunk:
                        break
                    dst.write(chunk)
        except (RuntimeError, zipfile.BadZipFile, OSError) as e:
            raise ZipOpenError(f"解压失败 {entry_name}：{e}")
        return target

    def get_entry_datetime(self, entry_name: str) -> Optional[datetime]:
        """忽略 2000 年前的条目时间，包括 ZIP 占位值 1980-01-01"""
        self._require_open()
        try:
            info = self._zip.getinfo(self._original_name(entry_name))
            dt = datetime(*info.date_time)
        except (FileNotFoundError, ValueError):
            return None
        return dt if dt.year >= 2000 else None

    def _require_open(self) -> None:
        if self._zip is None:
            raise RuntimeError("ZIP 未打开")


def decode_text(data: bytes) -> Tuple[str, str]:
    """返回文本及编码；无法解码的字节用替代字符表示"""
    import codecs
    for enc in _ENCODING_CHAIN:
        try:
            if enc == "utf-8-sig" and not data.startswith(codecs.BOM_UTF8):
                return data.decode("utf-8"), "utf-8"
            return data.decode(enc), enc
        except (UnicodeDecodeError, LookupError):
            continue
    return data.decode(_FALLBACK_ENCODING, errors="replace"), _FALLBACK_ENCODING
