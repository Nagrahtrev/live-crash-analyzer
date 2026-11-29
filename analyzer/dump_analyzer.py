"""解析 cdb 输出，兼容无符号帧和旧版栈格式"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from analyzer.models import ModuleInfo, StackFrame

# 异常记录块
_EXCEPTION_CODE_RE = re.compile(
    r"^\s*ExceptionCode:\s*([0-9A-Fa-f]{8})\s*(?:\(([^)]*)\))?", re.M)
_EXCEPTION_ADDRESS_RE = re.compile(
    r"^\s*ExceptionAddress:\s*([0-9A-Fa-f`]+)\s*(?:\(([^)]*)\))?", re.M)
# Parameter[0] 对 AV 是访问类型：0=读 1=写 8=执行(DEP)
_PARAMETER0_RE = re.compile(r"^\s*Parameter\[0\]:\s*([0-9A-Fa-f]+)", re.M)
_ATTEMPT_RE = re.compile(r"^\s*Attempt to (read|write|execute) (?:from|to) address ([0-9A-Fa-f`]+)", re.M)
_NO_EXCEPTION_RE = re.compile(r"There is no exception record", re.I)

_MODULE_NAME_RE = re.compile(r"^\s*MODULE_NAME:\s*(.+?)\s*$", re.M)
_IMAGE_NAME_RE = re.compile(r"^\s*IMAGE_NAME:\s*(.+?)\s*$", re.M)
_PROCESS_NAME_RE = re.compile(r"^\s*PROCESS_NAME:\s*(.+?)\s*$", re.M)
_FAULTING_MODULE_RE = re.compile(r"^\s*FAULTING_MODULE:\s*[0-9A-Fa-f`]+\s+(.+?)\s*$", re.M)
_KV_KEY_RE = re.compile(r"^\s*Key\s*:\s*(.+)$", re.M)
_KV_VALUE_RE = re.compile(r"^\s*Value:\s*(.*)$", re.M)
_BUCKET_RE = re.compile(
    r"^\s*(DEFAULT_BUCKET_ID|PRIMARY_PROBLEM_CLASS|FAILURE_BUCKET_ID"
    r"|FAILURE_PROBLEM_CLASS|FAILURE_ID_HASH_STRING):\s*(.+)$", re.M)
# ~. 线程 Id（".  0  Id: 8898.26cc ..."，格式为 进程Id.线程Id）
_THREAD_ID_RE = re.compile(r"^\s*[.#]?\s*\d+\s+Id:\s*[0-9A-Fa-f]+\.([0-9A-Fa-f]+)", re.M)

# 栈帧格式
_SYMBOL_RE = re.compile(
    r"^(?P<mod>[^!\s]+)!(?P<sym>\S+?)(?:\+0x(?P<off>[0-9A-Fa-f]+))?(?:\s*\([^)]*\))?\s*$")
_MODULE_ONLY_SYMBOL_RE = re.compile(
    r"^(?P<mod>[\w.$~-]+)\+0x(?P<off>[0-9A-Fa-f]+)\s*$")
_PURE_ADDRESS_RE = re.compile(r"^[0-9A-Fa-f`]+$")

_STACK_TEXT_FRAME_RE = re.compile(
    r"^\s*[0-9A-Fa-f`]+\s+[0-9A-Fa-f`]+\s*:.*?:\s*(.+)$")
_LCT_FRAME_RE = re.compile(r"^\s*[0-9A-Fa-f`]+\s+(.+)$")

# lmv / lmvm 模块块头部：`start end   module   (flags)   image_name`
_MODULE_HEADER_RE = re.compile(r"^\s*([0-9A-Fa-f`]+)\s+([0-9A-Fa-f`]+)\s+(.+)$")
_MODULE_FIELD_RES = {
    "image_path": re.compile(r"^\s*Image path:\s*(.+)$"),
    "image_name": re.compile(r"^\s*Image name:\s*(.+)$"),
    "loaded_symbol": re.compile(r"^\s*Loaded symbol image file:\s*(.+)$"),
    "file_version": re.compile(r"^\s*File version:\s*(.+)$"),
    "product_version": re.compile(r"^\s*Product version:\s*(.+)$"),
    "company": re.compile(r"^\s*CompanyName:\s*(.+)$"),
    "product_name": re.compile(r"^\s*ProductName:\s*(.+)$"),
    "timestamp": re.compile(r"^\s*Timestamp:\s*.+\(([0-9A-Fa-f]+)\)"),
}
_MODULE_FLAGS_RE = re.compile(r"\s*\([^)]*\)")


@dataclass
class ParsedDump:
    exception_code: Optional[int] = None
    exception_name: Optional[str] = None
    exception_address: Optional[str] = None
    exception_symbol: Optional[str] = None
    access_type: Optional[str] = None
    access_address: Optional[str] = None
    faulting_module: Optional[str] = None
    image_name: Optional[str] = None
    process_name: Optional[str] = None
    thread_id: Optional[int] = None
    stack_frames: List[StackFrame] = field(default_factory=list)
    modules: Dict[str, ModuleInfo] = field(default_factory=dict)  # key = 小写模块名
    buckets: Dict[str, str] = field(default_factory=dict)
    kv: Dict[str, str] = field(default_factory=dict)
    no_exception_record: bool = False
    warnings: List[str] = field(default_factory=list)


def _parse_symbol(sym_text: str) -> Optional[dict]:
    """解析 module!func+0xoff 或 module+0xoff（无符号时的模块+偏移）"""
    text = sym_text.strip()
    m = _SYMBOL_RE.match(text)
    if m:
        off = None
        if m.group("off"):
            try:
                off = int(m.group("off"), 16)
            except ValueError:
                off = None
        return {"module": m.group("mod"), "symbol": m.group("sym"), "offset": off}
    m = _MODULE_ONLY_SYMBOL_RE.match(text)
    if m:
        try:
            off = int(m.group("off"), 16)
        except ValueError:
            off = None
        return {"module": m.group("mod"), "symbol": "", "offset": off}
    return None


def parse_cdb_log(pass1_text: str, pass2_text: Optional[str] = None) -> ParsedDump:
    result = ParsedDump()

    m = _EXCEPTION_CODE_RE.search(pass1_text)
    if m:
        try:
            result.exception_code = int(m.group(1), 16)
        except ValueError:
            pass
        if m.group(2):
            result.exception_name = m.group(2).strip()

    for m in _EXCEPTION_ADDRESS_RE.finditer(pass1_text):
        result.exception_address = m.group(1)
        if m.group(2):
            result.exception_symbol = m.group(2).strip()
            break

    m = _PARAMETER0_RE.search(pass1_text)
    if m:
        try:
            p0 = int(m.group(1), 16)
            result.access_type = {0: "read", 1: "write", 8: "execute"}.get(p0)
        except ValueError:
            pass
    m = _ATTEMPT_RE.search(pass1_text)
    if m:
        if result.access_type is None:
            result.access_type = m.group(1)
        result.access_address = m.group(2)

    m = _MODULE_NAME_RE.search(pass1_text)
    if m and m.group(1).lower() not in ("unknown",):
        result.faulting_module = m.group(1)
    if result.faulting_module is None:
        m = _FAULTING_MODULE_RE.search(pass1_text)
        if m and m.group(1).lower() not in ("unknown",):
            result.faulting_module = m.group(1)
    m = _IMAGE_NAME_RE.search(pass1_text)
    if m and m.group(1).lower() not in ("unknown",):
        result.image_name = m.group(1)
    m = _PROCESS_NAME_RE.search(pass1_text)
    if m:
        result.process_name = m.group(1)
    # 异常地址的符号比 MODULE_NAME 更直接
    if result.exception_symbol:
        parsed = _parse_symbol(result.exception_symbol)
        if parsed:
            result.faulting_module = parsed["module"]

    m = _THREAD_ID_RE.search(pass1_text)
    if m:
        try:
            result.thread_id = int(m.group(1), 16)
        except ValueError:
            pass

    _collect_kv(pass1_text, result.kv)
    if result.access_type is None:
        av_type = result.kv.get("AV.Type", "").strip().lower()
        if av_type in ("read", "write", "execute"):
            result.access_type = av_type

    for m in _BUCKET_RE.finditer(pass1_text):
        result.buckets[m.group(1)] = m.group(2).strip()

    _collect_stack_frames(pass1_text, result.stack_frames)

    merge_module_info(pass1_text, result.modules)
    if pass2_text:
        merge_module_info(pass2_text, result.modules)

    if _NO_EXCEPTION_RE.search(pass1_text):
        result.no_exception_record = True
        result.warnings.append("转储中没有异常记录。")

    return result


def _collect_kv(text: str, kv: Dict[str, str]) -> None:
    """把 KEY_VALUES_STRING 块里 'Key : X' / 'Value: Y' 对收集成字典"""
    pending_key = None
    for line in text.splitlines():
        m = _KV_KEY_RE.match(line)
        if m:
            pending_key = m.group(1).strip()
            continue
        m = _KV_VALUE_RE.match(line)
        if m and pending_key:
            kv[pending_key] = m.group(1).strip()
            pending_key = None


def _collect_stack_frames(text: str, frames: List[StackFrame]) -> None:
    """收集栈帧。兼容 STACK_TEXT 与老式 LAST_CONTROL_TRANSFER 两种格式"""
    lines = text.splitlines()
    in_stack = False
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("STACK_TEXT:"):
            in_stack = True
            continue
        if stripped.startswith("LAST_CONTROL_TRANSFER:"):
            in_stack = True
            continue
        if not in_stack:
            continue
        if not line.strip():
            continue
        if re.match(r"^[A-Z_]+:\s*$", stripped) or re.match(r"^[A-Z_]{4,}: ", stripped):
            in_stack = False
            continue
        if "Frame IP not in any known module" in line or "[frames omitted]" in line:
            continue

        m = _STACK_TEXT_FRAME_RE.match(line)
        sym_text = None
        if m:
            sym_text = m.group(1).strip()
        else:
            m = _LCT_FRAME_RE.match(line)
            if m:
                sym_text = m.group(1).strip()
        if not sym_text:
            continue
        if _PURE_ADDRESS_RE.match(sym_text):
            continue
        parsed = _parse_symbol(sym_text)
        if not parsed:
            continue
        frames.append(StackFrame(
            index=len(frames),
            module=parsed["module"],
            symbol=parsed["symbol"],
            offset=parsed["offset"],
            raw=line.strip(),
        ))


def merge_module_info(text: str, modules: Dict[str, ModuleInfo]) -> bool:
    """合并 lmv / lmvm 的模块块，返回是否解析到模块"""
    lines = text.splitlines()
    i = 0
    current: Optional[ModuleInfo] = None
    while i < len(lines):
        line = lines[i]
        m = _MODULE_HEADER_RE.match(line)
        if m and _looks_like_module_header(line, m):
            _finish_module(current, modules)
            current = _parse_module_header(m)
            i += 1
            continue
        if current is not None and line.strip():
            for field, pattern in _MODULE_FIELD_RES.items():
                fm = pattern.match(line)
                if fm:
                    value = fm.group(1).strip()
                    if field == "timestamp":
                        try:
                            current.pe_timestamp = int(fm.group(1), 16)
                        except ValueError:
                            pass
                    elif field == "image_path":
                        current.image_path = value
                    elif field == "image_name":
                        current.image_name = value
                    elif field == "loaded_symbol" and not current.image_name:
                        current.image_name = value
                    elif field == "file_version":
                        current.file_version = value
                    elif field == "product_version":
                        current.product_version = value
                    elif field == "company":
                        current.company = value
                    elif field == "product_name":
                        current.product_name = value
                    break
        i += 1
    _finish_module(current, modules)
    return current is not None


def _looks_like_module_header(line: str, m) -> bool:
    """模块头部行形如 '00007ffd`85200000 00007ffd`85580000   name   (flags)   img'。

    排除普通内容行（如异常地址行也以两个十六进制数开头）
    """
    start, end, rest = m.group(1), m.group(2), m.group(3).strip()
    if not re.fullmatch(r"[0-9A-Fa-f`]+", start) or not re.fullmatch(r"[0-9A-Fa-f`]+", end):
        return False
    if len(start.replace("`", "")) < 8:
        return False
    return bool(rest)


def _parse_module_header(m) -> ModuleInfo:
    start, rest = m.group(1), m.group(3).strip()
    rest = _MODULE_FLAGS_RE.sub(" ", rest).strip()
    parts = rest.split(None, 1)
    name = parts[0] if parts else rest
    image_name = parts[1].strip() if len(parts) > 1 else None
    return ModuleInfo(name=name, base=start, image_name=image_name)


def _finish_module(current: Optional[ModuleInfo], modules: Dict[str, ModuleInfo]) -> None:
    if current is None:
        return
    key = current.name.lower()
    if key not in modules:
        modules[key] = current
    else:
        existing = modules[key]
        for attr in ("image_path", "file_version", "product_version",
                     "company", "product_name", "pe_timestamp", "image_name"):
            value = getattr(current, attr)
            if value and not getattr(existing, attr):
                setattr(existing, attr, value)
