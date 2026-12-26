"""Native Win32 file/folder dialogs & Explorer reveal helper (zero external dependencies).

Uses ``comdlg32.GetOpenFileNameW`` with ``OFN_NOCHANGEDIR`` so the user selects local
``.exe`` / ``image.bin`` / ``.dmp`` files directly on disk without uploading multi-megabyte
binaries through browser memory.
"""

from __future__ import annotations

import ctypes
from pathlib import Path
import subprocess
import sys
from typing import Any


OFN_READONLY = 0x00000001
OFN_HIDEREADONLY = 0x00000004
OFN_NOCHANGEDIR = 0x00000008
OFN_ALLOWMULTISELECT = 0x00000200
OFN_PATHMUSTEXIST = 0x00000800
OFN_FILEMUSTEXIST = 0x00001000
OFN_EXPLORER = 0x00080000
OFN_DONTADDTORECENT = 0x02000000

_KIND_FILTERS: dict[str, tuple[str, str]] = {
    "pe": (
        "Select Target PE Binary (.exe / .dll / .sys)",
        "PE Binaries (*.exe;*.dll;*.sys;*.ocx)\0*.exe;*.dll;*.sys;*.ocx\0All Files (*.*)\0*.*\0\0",
    ),
    "module": (
        "Add Project Dependency (.sys Driver / .dll / .exe / .run TTD Trace)",
        "Drivers, PE Modules & TTD Traces (*.sys;*.dll;*.exe;*.ocx;*.drv;*.run)\0*.sys;*.dll;*.exe;*.ocx;*.drv;*.run\0Kernel Drivers (*.sys)\0*.sys\0TTD Traces (*.run)\0*.run\0All Files (*.*)\0*.*\0\0",
    ),
    "attachment": (
        "Add Auxiliary Reference File (.run TTD / .bin / .reg / .log / .json / .txt)",
        "TTD Traces & Auxiliary Files (*.run;*.bin;*.reg;*.log;*.txt;*.json;*.jsonl;*.py;*.js;*.idc;*.h;*.c)\0*.run;*.bin;*.reg;*.log;*.txt;*.json;*.jsonl;*.py;*.js;*.idc;*.h;*.c\0TTD Traces (*.run)\0*.run\0All Files (*.*)\0*.*\0\0",
    ),
    "image": (
        "Select Unpacked Runtime Image Dump (image.bin / .dmp)",
        "Runtime Image Dumps (*.bin;*.raw;*.img;*.exe;*.dll)\0*.bin;*.raw;*.img;*.exe;*.dll\0All Files (*.*)\0*.*\0\0",
    ),
    "minidump": (
        "Select Windows Minidump (context.dmp)",
        "Minidump Files (*.dmp;*.mdmp)\0*.dmp;*.mdmp\0All Files (*.*)\0*.*\0\0",
    ),
    "trace": (
        "Select Runtime API Callstack Trace (.txt / .json / .jsonl / .log)",
        "Trace Files (*.json;*.jsonl;*.txt;*.log)\0*.json;*.jsonl;*.txt;*.log\0All Files (*.*)\0*.*\0\0",
    ),
    "any": (
        "Select File",
        "All Files (*.*)\0*.*\0\0",
    ),
}


if sys.platform == "win32":
    from ctypes import wintypes

    class _OPENFILENAMEW(ctypes.Structure):
        _fields_ = [
            ("lStructSize", wintypes.DWORD),
            ("hwndOwner", wintypes.HWND),
            ("hInstance", wintypes.HINSTANCE),
            ("lpstrFilter", wintypes.LPCWSTR),
            ("lpstrCustomFilter", wintypes.LPWSTR),
            ("nMaxCustFilter", wintypes.DWORD),
            ("nFilterIndex", wintypes.DWORD),
            ("lpstrFile", wintypes.LPWSTR),
            ("nMaxFile", wintypes.DWORD),
            ("lpstrFileTitle", wintypes.LPWSTR),
            ("nMaxFileTitle", wintypes.DWORD),
            ("lpstrInitialDir", wintypes.LPCWSTR),
            ("lpstrTitle", wintypes.LPCWSTR),
            ("Flags", wintypes.DWORD),
            ("nFileOffset", wintypes.WORD),
            ("nFileExtension", wintypes.WORD),
            ("lpstrDefExt", wintypes.LPCWSTR),
            ("lCustData", wintypes.LPARAM),
            ("lpfnHook", ctypes.c_void_p),
            ("lpTemplateName", wintypes.LPCWSTR),
            ("pvReserved", ctypes.c_void_p),
            ("dwReserved", wintypes.DWORD),
            ("FlagsEx", wintypes.DWORD),
        ]


def open_native_file_dialog(
    kind: str = "pe",
    initial_dir: str | Path | None = None,
    *,
    multi: bool = False,
) -> dict[str, Any]:
    """Open a native Win32 ``GetOpenFileNameW`` dialog and return the chosen local path(s)."""
    if sys.platform != "win32":
        return {
            "supported": False,
            "cancelled": True,
            "path": None,
            "paths": [],
            "reason": "Native Win32 file picker requires Windows; paste a local path directly.",
        }

    title, flt = _KIND_FILTERS.get(kind, _KIND_FILTERS["any"])
    buf = ctypes.create_unicode_buffer(32768 if multi else 4096)

    init_dir_str: str | None = None
    if initial_dir:
        p_init = Path(initial_dir)
        if p_init.is_file():
            p_init = p_init.parent
        if p_init.is_dir():
            init_dir_str = str(p_init)

    user32 = ctypes.WinDLL("user32", use_last_error=True)
    comdlg32 = ctypes.WinDLL("comdlg32", use_last_error=True)
    comdlg32.GetOpenFileNameW.argtypes = [ctypes.POINTER(_OPENFILENAMEW)]
    comdlg32.GetOpenFileNameW.restype = wintypes.BOOL

    hwnd_fg = user32.GetForegroundWindow()

    ofn = _OPENFILENAMEW()
    ofn.lStructSize = ctypes.sizeof(_OPENFILENAMEW)
    ofn.hwndOwner = hwnd_fg
    ofn.lpstrFilter = flt
    ofn.nFilterIndex = 1
    ofn.lpstrFile = ctypes.cast(buf, wintypes.LPWSTR)
    ofn.nMaxFile = len(buf)
    ofn.lpstrInitialDir = init_dir_str
    ofn.lpstrTitle = title
    flags = (
        OFN_EXPLORER
        | OFN_FILEMUSTEXIST
        | OFN_PATHMUSTEXIST
        | OFN_NOCHANGEDIR
        | OFN_HIDEREADONLY
        | OFN_DONTADDTORECENT
    )
    if multi:
        flags |= OFN_ALLOWMULTISELECT
    ofn.Flags = flags

    ok = bool(comdlg32.GetOpenFileNameW(ctypes.byref(ofn)))
    if not ok or not buf.value:
        return {"supported": True, "cancelled": True, "path": None, "paths": []}

    if multi:
        raw_parts = buf[:].split("\x00")
        non_empty: list[str] = []
        for part in raw_parts:
            if part == "":
                break
            non_empty.append(part)
        if len(non_empty) >= 2:
            base_dir = Path(non_empty[0])
            paths = [str((base_dir / nm).resolve()) for nm in non_empty[1:] if nm]
        elif non_empty:
            paths = [str(Path(non_empty[0]).resolve())]
        else:
            paths = []
        return {
            "supported": True,
            "cancelled": not bool(paths),
            "path": paths[0] if paths else None,
            "paths": paths,
        }

    chosen = str(Path(buf.value).resolve())
    return {"supported": True, "cancelled": False, "path": chosen, "paths": [chosen]}


def reveal_in_explorer(target_path: str | Path) -> dict[str, Any]:
    """Highlight ``target_path`` in Windows Explorer using ``SHOpenFolderAndSelectItems``
    (immune to ``explorer.exe /select,`` comma argument injection and UNC NTLM triggers)."""
    raw_s = str(target_path or "").strip()
    if not raw_s:
        raise ValueError("Path is required")
    if sys.platform == "win32":
        norm_bs = raw_s.replace("/", "\\")
        if norm_bs.startswith("\\\\") and not norm_bs.startswith("\\\\?\\"):
            raise ValueError("Refusing to reveal UNC network path in Explorer")
        if norm_bs.startswith("\\\\?\\UNC\\") or norm_bs.startswith("\\\\.\\"):
            raise ValueError("Refusing to reveal UNC/device path in Explorer")
    p = Path(raw_s).expanduser().resolve()
    if sys.platform == "win32" and str(p).startswith("\\\\"):
        raise ValueError("Refusing to reveal UNC network path in Explorer")
    if not p.exists():
        raise FileNotFoundError(f"Path does not exist: {p}")

    if sys.platform == "win32":
        shell32 = ctypes.windll.shell32
        ole32 = ctypes.windll.ole32
        shell32.ILCreateFromPathW.argtypes = [ctypes.c_wchar_p]
        shell32.ILCreateFromPathW.restype = ctypes.c_void_p
        shell32.ILFree.argtypes = [ctypes.c_void_p]
        shell32.SHOpenFolderAndSelectItems.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint,
            ctypes.c_void_p,
            ctypes.c_ulong,
        ]
        shell32.SHOpenFolderAndSelectItems.restype = ctypes.c_long
        ole32.CoInitialize(None)
        pidl = shell32.ILCreateFromPathW(str(p))
        if not pidl:
            raise OSError(f"ILCreateFromPathW failed for {p}")
        try:
            hr = shell32.SHOpenFolderAndSelectItems(pidl, 0, None, 0)
            if hr != 0:
                raise OSError(f"SHOpenFolderAndSelectItems failed (HRESULT=0x{hr & 0xFFFFFFFF:08X})")
        finally:
            shell32.ILFree(pidl)
        return {"ok": True, "path": str(p)}

    return {"ok": False, "path": str(p), "reason": "Explorer reveal is Windows-only"}
