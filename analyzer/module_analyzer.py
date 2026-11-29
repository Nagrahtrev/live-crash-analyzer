"""按路径和模块名分类，路径优先于插件命名特征"""
from __future__ import annotations

import re
from typing import Optional

from analyzer.models import (
    CATEGORY_AUDIO_DRIVER,
    CATEGORY_GPU_DRIVER,
    CATEGORY_LIVE_APP,
    CATEGORY_MAX,
    CATEGORY_PLUGIN_VST2,
    CATEGORY_PLUGIN_VST3,
    CATEGORY_THIRD_PARTY,
    CATEGORY_UNKNOWN,
    CATEGORY_WINDOWS_SYSTEM,
    ModuleInfo,
)

# 音频硬件厂商（.sys 驱动 / ASIO DLL 常见命名片段）
_AUDIO_VENDORS = (
    "rme", "focusrite", "motu", "universal audio", "ua_", "presonus", "audient",
    "behringer", "native instruments", "apogee", "roland", "zoom", "echo",
    "lynx", "m-audio", "steinberg", "yamaha", "asio4all", "antelope",
    "arturia", "ssl", "tascam", "topping", "rmeasio", "ni_", "komplete",
    "scarlett", "clarett", "revolution", "babyface", "fireface", "madi",
    "digiface", "hdspe", "hdsp", "ufx", "raydat",
)

# Windows 系统模块白名单（小写、不含扩展名）
_WINDOWS_SYSTEM_MODULES = frozenset({
    "ntdll", "kernel32", "kernelbase", "user32", "gdi32", "gdiplus",
    "combase", "ole32", "oleaut32", "ucrtbase", "msvcp140", "msvcp120",
    "msvcp110", "msvcp100", "msvcr120", "msvcr110", "msvcr100", "msvcr90",
    "msvcrt", "vcruntime140", "vcruntime140_1", "advapi32", "shell32",
    "ws2_32", "winmm", "imm32", "d3d9", "d3d11", "d3d12", "dxgi",
    "dxgkrnl", "dxgmms1", "dxgmms2", "bcrypt", "crypt32", "sechost",
    "rpcrt4", "setupapi", "devobj", "wdmaud", "ksuser", "portcls", "drmk",
    "ksthunk", "mswsock", "wininet", "urlmon", "msctf", "uiautomationcore",
    "windows.storage", "shcore", "powrprof", "version", "wintrust",
    "imagehlp", "dbghelp", "dbgcore", "wer", "werfault", "apphelp",
    "clr", "mscoree", "mscoreei", "audioeng", "audioses", "mmdevapi",
    "wintypes", "cfgmgr32", "psapi", "wsock32", "netapi32", "dnsapi",
    "dwmapi", "dcomp", "uxtheme", "win32u", "win32u_full", "win32base",
    "ntmarta", "srvcli", "profapi", "fltlib", "wldp", "gdi32full",
    "cryptbase", "sspicli", "kernel.appcore", "bcryptprimitives",
    "msasn1", "nsi", "dhcpcsvc", "iphlpapi", "dnsrslvr",
})


def _base_name(name: str) -> str:
    base = name.rsplit("\\", 1)[-1].rsplit("/", 1)[-1]
    return re.sub(r"\.[^.]+$", "", base).lower()


def _extension(name: str) -> str:
    base = name.rsplit("\\", 1)[-1].rsplit("/", 1)[-1]
    m = re.search(r"(\.[^.]+)$", base)
    return m.group(1).lower() if m else ""


def classify_module(name: str, image_path: Optional[str] = None,
                    stack_role: str = "") -> str:
    base_lower = _base_name(name)
    ext = _extension(name)
    path_lower = (image_path or "").lower().replace("/", "\\")

    if ".vst3\\" in path_lower or path_lower.endswith(".vst3") or ext == ".vst3":
        return CATEGORY_PLUGIN_VST3
    if any(seg in path_lower for seg in (
            "vstplugins", "steinberg\\vst", "common files\\vst2",
            "\\vst2\\", "vst 2")):
        return CATEGORY_PLUGIN_VST2
    if "___" in base_lower:
        return CATEGORY_PLUGIN_VST3
    if re.match(r"^ableton_live_\d", base_lower) or \
            re.match(r"^ableton\s+live(?:\s+\d+(?:\.\d+)*)?(\s+suite)?$", base_lower):
        return CATEGORY_LIVE_APP
    if base_lower == "max" or base_lower.startswith(("maxaudio", "maxmsp", "maxapi")) or \
            "max for live" in path_lower or "\\max\\" in path_lower:
        return CATEGORY_MAX
    # 系统模块优先于驱动规则，例如 dxgkrnl.sys、ksuser.dll
    if base_lower in _WINDOWS_SYSTEM_MODULES:
        return CATEGORY_WINDOWS_SYSTEM
    if ext == ".sys":
        if any(v in base_lower for v in _AUDIO_VENDORS):
            return CATEGORY_AUDIO_DRIVER
        return CATEGORY_THIRD_PARTY
    if "asio" in base_lower:
        return CATEGORY_AUDIO_DRIVER
    if base_lower.startswith(("nv", "ati", "amd", "ig")) and \
            any(k in base_lower for k in ("d3d", "gl", "vulkan", "vk", "cuda",
                                          "dx", "umd", "gfx", "ocl", "wgf",
                                          "g6t", "cfx")):
        return CATEGORY_GPU_DRIVER
    return CATEGORY_THIRD_PARTY


def classify_module_info(info: ModuleInfo) -> ModuleInfo:
    info.category = classify_module(info.name, info.image_path)
    if info.image_path:
        info.category_confidence = "高" if info.category in (
            CATEGORY_PLUGIN_VST3, CATEGORY_PLUGIN_VST2,
            CATEGORY_AUDIO_DRIVER, CATEGORY_GPU_DRIVER) else "中"
    return info
