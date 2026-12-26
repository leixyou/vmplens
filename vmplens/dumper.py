"""Zero-invasion Windows user-mode runtime memory & module table dumper (v1.3).

Captures an unpacked in-memory PE image (``image.bin``), an ASLR module base table
(``modules.json``, directly consumed by ``namer.SymbolAuthority``), and an optional
Windows Minidump (``context.dmp``, consumed by ``emulate.load_minidump``) using
standard read-only Win32 diagnostic APIs:

  * **Zero debugger / zero injection / zero mutation**: Opens the target with
    ``PROCESS_QUERY_INFORMATION | PROCESS_VM_READ`` only — never calls
    ``DebugActiveProcess``, never creates remote threads, and never alters target
    memory or hardware debug registers (``DR0..DR7``).
  * **Guard-page safe**: Queries ``VirtualQueryEx`` before every read and strictly
    skips ``PAGE_GUARD`` and ``PAGE_NOACCESS`` pages so one-shot guard pages (such
    as M10 lazy-decryption traps) are never stripped in the live process.
  * **Anti-dump header reconstruction & ASLR calibration**: Restores erased ``MZ`` /
    ``PE`` headers from the on-disk PE when anti-dump wiping is active, and stamps
    ``OptionalHeader.ImageBase`` with the exact runtime ``mod_base`` so downstream
    ``core.effective_image_base`` resolves ASLR VAs without drift.
  * **Explicit ``--spawn`` unpacking readiness loop**: When ``spawn=True`` is
    explicitly requested, launches the binary, polls section entropy via
    ``core.validate_runtime_dump`` until unpacking completes, captures the clean
    snapshot, and terminates the spawned child process by default.
"""

from __future__ import annotations

import ctypes
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import time
from typing import Any

from . import core


# Win32 constants
PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000

TH32CS_SNAPPROCESS = 0x00000002
TH32CS_SNAPMODULE = 0x00000008
TH32CS_SNAPMODULE32 = 0x00000010

MEM_COMMIT = 0x00001000
PAGE_NOACCESS = 0x00000001
PAGE_GUARD = 0x00000100

ERROR_ACCESS_DENIED = 5
ERROR_BAD_LENGTH = 24
ERROR_PARTIAL_COPY = 299

GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
CREATE_ALWAYS = 2
FILE_ATTRIBUTE_NORMAL = 0x80

MINIDUMP_NORMAL = 0x00000000
MINIDUMP_WITH_DATA_SEGS = 0x00000001
MINIDUMP_WITH_FULL_MEMORY = 0x00000002
MINIDUMP_WITH_INDIRECTLY_REFERENCED_MEMORY = 0x00000040
MINIDUMP_WITH_THREAD_INFO = 0x00001000


def is_windows_host() -> bool:
    return sys.platform == "win32"


# ---------------------------------------------------------------------------
# Pure Cross-Platform Helpers (Header Repair & WOW64 Module Filtering)
# ---------------------------------------------------------------------------
def _has_valid_pe_header(buf: bytes | bytearray) -> bool:
    if len(buf) < 0x100 or buf[:2] != b"MZ":
        return False
    e_lfanew = struct.unpack_from("<I", buf, 0x3C)[0]
    if not (0x40 <= e_lfanew <= min(len(buf) - 0x60, 0x4000)):
        return False
    if bytes(buf[e_lfanew : e_lfanew + 4]) != b"PE\x00\x00":
        return False
    num_secs = struct.unpack_from("<H", buf, e_lfanew + 6)[0]
    opt_size = struct.unpack_from("<H", buf, e_lfanew + 20)[0]
    if num_secs == 0 or opt_size < 0x60:
        return False
    opt_off = e_lfanew + 24
    magic = struct.unpack_from("<H", buf, opt_off)[0]
    if magic not in (0x10B, 0x20B):
        return False
    if opt_off + 64 <= len(buf):
        size_of_img = struct.unpack_from("<I", buf, opt_off + 56)[0]
        if size_of_img == 0:
            return False
    return True


def repair_and_rebase_pe_header(
    dump_buf: bytearray,
    mod_base: int,
    disk_pe_bytes: bytes | None = None,
) -> dict[str, Any]:
    """Repair an anti-dump wiped PE header from ``disk_pe_bytes`` and stamp ``ImageBase = mod_base``."""
    header_repaired = False
    imagebase_updated = False
    prev_imagebase: int | None = None

    if not _has_valid_pe_header(dump_buf) and disk_pe_bytes and _has_valid_pe_header(disk_pe_bytes):
        e_lfanew = struct.unpack_from("<I", disk_pe_bytes, 0x3C)[0]
        coff_off = e_lfanew + 4
        num_secs = struct.unpack_from("<H", disk_pe_bytes, coff_off + 2)[0]
        opt_size = struct.unpack_from("<H", disk_pe_bytes, coff_off + 16)[0]
        opt_off = coff_off + 20
        size_of_headers = struct.unpack_from("<I", disk_pe_bytes, opt_off + 60)[0] or 0x400
        sec_table_off = opt_off + opt_size

        first_sec_va: int | None = None
        for idx in range(num_secs):
            sh_off = sec_table_off + idx * 40
            if sh_off + 40 <= len(disk_pe_bytes):
                s_va = struct.unpack_from("<I", disk_pe_bytes, sh_off + 12)[0]
                if s_va > 0:
                    first_sec_va = s_va if first_sec_va is None else min(first_sec_va, s_va)

        max_hdr_cap = first_sec_va if first_sec_va is not None else size_of_headers
        copy_len = min(size_of_headers, max_hdr_cap, len(disk_pe_bytes), len(dump_buf))
        if copy_len >= 0x100:
            dump_buf[:copy_len] = disk_pe_bytes[:copy_len]
            header_repaired = True

    if _has_valid_pe_header(dump_buf) and mod_base > 0:
        e_lfanew = struct.unpack_from("<I", dump_buf, 0x3C)[0]
        opt_off = e_lfanew + 24
        magic = struct.unpack_from("<H", dump_buf, opt_off)[0]
        if magic == 0x10B and mod_base <= 0xFFFFFFFF and opt_off + 32 <= len(dump_buf):
            prev_imagebase = struct.unpack_from("<I", dump_buf, opt_off + 28)[0]
            if prev_imagebase != (mod_base & 0xFFFFFFFF):
                struct.pack_into("<I", dump_buf, opt_off + 28, mod_base & 0xFFFFFFFF)
                imagebase_updated = True
        elif magic == 0x20B and opt_off + 32 <= len(dump_buf):
            prev_imagebase = struct.unpack_from("<Q", dump_buf, opt_off + 24)[0]
            if prev_imagebase != (mod_base & 0xFFFFFFFFFFFFFFFF):
                struct.pack_into("<Q", dump_buf, opt_off + 24, mod_base & 0xFFFFFFFFFFFFFFFF)
                imagebase_updated = True

    return {
        "header_repaired": header_repaired,
        "imagebase_updated": imagebase_updated,
        "previous_imagebase": f"0x{prev_imagebase:X}" if prev_imagebase is not None else None,
        "effective_imagebase": f"0x{mod_base:X}",
    }


def partition_modules_by_arch(
    raw_modules: list[dict[str, Any]],
    target_arch: core.Arch | None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Separate target-bitness modules from 64-bit WOW64 host-layer DLLs on ``Arch.X86``.

    In a 32-bit WOW64 process, ``TH32CS_SNAPMODULE32`` enumerates both 32-bit DLLs
    (``base < 4 GiB``) and 64-bit WOW64 subsystem DLLs (``ntdll.dll``, ``wow64*.dll`` at
    ``base >= 4 GiB``). Isolating ``>= 4 GiB`` host modules prevents duplicate
    ``ntdll.dll`` names from shadowing 32-bit exports in ``namer.SymbolAuthority``.
    """
    if target_arch is not core.Arch.X86:
        return list(raw_modules), []

    primary: list[dict[str, Any]] = []
    wow64_layer: list[dict[str, Any]] = []
    for m in raw_modules:
        b_int = int(str(m["base"]), 0) if isinstance(m["base"], str) else int(m["base"])
        if b_int >= 0x1_0000_0000:
            wow64_layer.append(m)
        else:
            primary.append(m)
    return primary, wow64_layer


# ---------------------------------------------------------------------------
# Win32 Structures & Bindings (Lazy-Initialized on Windows)
# ---------------------------------------------------------------------------
if sys.platform == "win32":
    from ctypes import wintypes

    _PTR_SIZE = ctypes.sizeof(ctypes.c_void_p)
    _INVALID_HANDLE = ctypes.c_void_p(-1).value

    class _PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.c_size_t),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", wintypes.LONG),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", wintypes.WCHAR * 260),
        ]

    class _MODULEENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("th32ModuleID", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("GlblcntUsage", wintypes.DWORD),
            ("ProccntUsage", wintypes.DWORD),
            ("modBaseAddr", ctypes.c_void_p),
            ("modBaseSize", wintypes.DWORD),
            ("hModule", wintypes.HMODULE),
            ("szModule", wintypes.WCHAR * 256),
            ("szExePath", wintypes.WCHAR * 260),
        ]

    if _PTR_SIZE == 8:
        class _MEMORY_BASIC_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("BaseAddress", ctypes.c_void_p),
                ("AllocationBase", ctypes.c_void_p),
                ("AllocationProtect", wintypes.DWORD),
                ("PartitionId", wintypes.WORD),
                ("RegionSize", ctypes.c_size_t),
                ("State", wintypes.DWORD),
                ("Protect", wintypes.DWORD),
                ("Type", wintypes.DWORD),
            ]
    else:
        class _MEMORY_BASIC_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("BaseAddress", ctypes.c_void_p),
                ("AllocationBase", ctypes.c_void_p),
                ("AllocationProtect", wintypes.DWORD),
                ("RegionSize", ctypes.c_size_t),
                ("State", wintypes.DWORD),
                ("Protect", wintypes.DWORD),
                ("Type", wintypes.DWORD),
            ]

    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _k32.OpenProcess.restype = wintypes.HANDLE
    _k32.CloseHandle.argtypes = [wintypes.HANDLE]
    _k32.CloseHandle.restype = wintypes.BOOL
    _k32.IsWow64Process.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.BOOL)]
    _k32.IsWow64Process.restype = wintypes.BOOL
    _k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    _k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    _k32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    _k32.Process32FirstW.restype = wintypes.BOOL
    _k32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    _k32.Process32NextW.restype = wintypes.BOOL
    _k32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_MODULEENTRY32W)]
    _k32.Module32FirstW.restype = wintypes.BOOL
    _k32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_MODULEENTRY32W)]
    _k32.Module32NextW.restype = wintypes.BOOL
    _k32.VirtualQueryEx.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        ctypes.POINTER(_MEMORY_BASIC_INFORMATION),
        ctypes.c_size_t,
    ]
    _k32.VirtualQueryEx.restype = ctypes.c_size_t
    _k32.ReadProcessMemory.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    _k32.ReadProcessMemory.restype = wintypes.BOOL
    _k32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    _k32.CreateFileW.restype = wintypes.HANDLE


def find_processes_by_name(process_name: str) -> list[dict[str, Any]]:
    """Find running Windows processes matching ``process_name`` (case-insensitive, with or without ``.exe``)."""
    if not is_windows_host():
        raise RuntimeError("Live process enumeration requires Windows (win32)")

    target = Path(process_name).name.strip().lower()
    target_stem = target[:-4] if target.endswith(".exe") else target

    h_snap = _k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if not h_snap or h_snap == _INVALID_HANDLE:
        err = ctypes.get_last_error()
        raise OSError(err, f"CreateToolhelp32Snapshot(SNAPPROCESS) failed (WinError {err})")

    matches: list[dict[str, Any]] = []
    try:
        pe32 = _PROCESSENTRY32W()
        pe32.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
        ok = _k32.Process32FirstW(h_snap, ctypes.byref(pe32))
        while ok:
            exe = pe32.szExeFile
            exe_low = exe.lower()
            exe_stem = exe_low[:-4] if exe_low.endswith(".exe") else exe_low
            if exe_low == target or exe_stem == target_stem:
                matches.append({
                    "pid": int(pe32.th32ProcessID),
                    "name": exe,
                    "threads": int(pe32.cntThreads),
                    "parent_pid": int(pe32.th32ParentProcessID),
                })
            ok = _k32.Process32NextW(h_snap, ctypes.byref(pe32))
    finally:
        _k32.CloseHandle(h_snap)

    return matches


def list_processes(
    query: str | None = None,
    prefer_name: str | None = None,
    limit: int = 300,
) -> list[dict[str, Any]]:
    """Enumerate running Windows processes (read-only ``TH32CS_SNAPPROCESS``) for UI selection."""
    if not is_windows_host():
        return []

    h_snap = _k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if not h_snap or h_snap == _INVALID_HANDLE:
        err = ctypes.get_last_error()
        raise OSError(err, f"CreateToolhelp32Snapshot(SNAPPROCESS) failed (WinError {err})")

    q_low = (query or "").strip().lower()
    pref_low = Path(prefer_name).name.strip().lower() if prefer_name else ""
    pref_stem = pref_low[:-4] if pref_low.endswith(".exe") else pref_low
    self_pid = os.getpid()

    items: list[dict[str, Any]] = []
    try:
        pe32 = _PROCESSENTRY32W()
        pe32.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
        ok = _k32.Process32FirstW(h_snap, ctypes.byref(pe32))
        while ok:
            pid = int(pe32.th32ProcessID)
            exe = pe32.szExeFile or ""
            if pid > 4 and pid != self_pid and exe:
                exe_low = exe.lower()
                exe_stem = exe_low[:-4] if exe_low.endswith(".exe") else exe_low
                is_match = bool(pref_low and (exe_low == pref_low or exe_stem == pref_stem))
                if not q_low or q_low in exe_low or q_low in str(pid):
                    items.append({
                        "pid": pid,
                        "name": exe,
                        "threads": int(pe32.cntThreads),
                        "parent_pid": int(pe32.th32ParentProcessID),
                        "matches_target": is_match,
                    })
            ok = _k32.Process32NextW(h_snap, ctypes.byref(pe32))
    finally:
        _k32.CloseHandle(h_snap)

    items.sort(key=lambda x: (0 if x["matches_target"] else 1, x["name"].lower(), x["pid"]))
    return items[: max(1, int(limit))]


def enumerate_process_modules(pid: int, retries: int = 8) -> list[dict[str, Any]]:
    """Enumerate loaded modules in ``pid`` via ``TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32``."""
    if not is_windows_host():
        raise RuntimeError("Live module enumeration requires Windows (win32)")

    last_err = 0
    h_snap = None
    for attempt in range(max(1, retries)):
        h_snap = _k32.CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, int(pid))
        if h_snap and h_snap != _INVALID_HANDLE:
            break
        last_err = ctypes.get_last_error()
        h_snap = None
        if last_err in (ERROR_PARTIAL_COPY, ERROR_BAD_LENGTH) and attempt + 1 < retries:
            time.sleep(0.05)
            continue
        break

    if not h_snap:
        if last_err == ERROR_ACCESS_DENIED:
            raise PermissionError(
                f"Access denied enumerating modules for PID {pid} (WinError 5). "
                "If the target is elevated, run the terminal as Administrator."
            )
        raise OSError(
            last_err,
            f"CreateToolhelp32Snapshot(SNAPMODULE, pid={pid}) failed (WinError {last_err})",
        )

    mods: list[dict[str, Any]] = []
    seen_bases: set[int] = set()
    try:
        me = _MODULEENTRY32W()
        me.dwSize = ctypes.sizeof(_MODULEENTRY32W)
        ok = _k32.Module32FirstW(h_snap, ctypes.byref(me))
        while ok:
            base_int = int(me.modBaseAddr or 0)
            size_int = int(me.modBaseSize or 0)
            if base_int > 0 and base_int not in seen_bases:
                seen_bases.add(base_int)
                mods.append({
                    "name": me.szModule,
                    "base": f"0x{base_int:X}",
                    "size": size_int,
                    "path": me.szExePath,
                    "bitness": 32 if base_int < 0x1_0000_0000 else 64,
                })
            ok = _k32.Module32NextW(h_snap, ctypes.byref(me))
    finally:
        _k32.CloseHandle(h_snap)

    return mods


def _open_readonly_process(pid: int) -> Any:
    """Open ``pid`` strictly with read-only VM & query permissions."""
    h = _k32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, int(pid))
    if not h:
        err1 = ctypes.get_last_error()
        if err1 == ERROR_ACCESS_DENIED:
            h = _k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, False, int(pid))
        if not h:
            err = ctypes.get_last_error()
            if err == ERROR_ACCESS_DENIED:
                raise PermissionError(
                    f"OpenProcess(PROCESS_VM_READ, pid={pid}) denied (WinError 5). "
                    "Target may be running elevated or protected; run terminal as Administrator."
                )
            raise OSError(err, f"OpenProcess(pid={pid}) failed (WinError {err})")

    # Detect 32-bit Python attempting to read a native 64-bit process on WOW64
    if ctypes.sizeof(ctypes.c_void_p) == 4:
        self_wow = wintypes.BOOL(False)
        tgt_wow = wintypes.BOOL(False)
        _k32.IsWow64Process(_k32.GetCurrentProcess(), ctypes.byref(self_wow))
        _k32.IsWow64Process(h, ctypes.byref(tgt_wow))
        if self_wow.value and not tgt_wow.value:
            _k32.CloseHandle(h)
            raise RuntimeError(
                f"32-bit Python cannot dump native 64-bit process PID {pid}; use a 64-bit Python environment."
            )
    return h


def read_module_memory(
    h_proc: Any,
    mod_base: int,
    size_of_image: int,
) -> tuple[bytearray, dict[str, int]]:
    """Fault-tolerantly copy ``[mod_base, mod_base + size_of_image)`` while skipping ``PAGE_GUARD``."""
    out = bytearray(size_of_image)
    end_va = mod_base + size_of_image
    cur_va = mod_base

    copied_pages = 0
    skipped_guard_pages = 0
    noaccess_pages = 0
    uncommitted_pages = 0
    partial_read_errors = 0

    mbi = _MEMORY_BASIC_INFORMATION()
    mbi_sz = ctypes.sizeof(_MEMORY_BASIC_INFORMATION)
    bytes_read = ctypes.c_size_t(0)
    page_buf = ctypes.create_string_buffer(0x1000)

    while cur_va < end_va:
        q_ret = _k32.VirtualQueryEx(h_proc, ctypes.c_void_p(cur_va), ctypes.byref(mbi), mbi_sz)
        if q_ret == 0:
            noaccess_pages += 1
            cur_va += 0x1000
            continue

        reg_base = int(mbi.BaseAddress or cur_va)
        reg_size = int(mbi.RegionSize or 0x1000)
        seg_lo = max(cur_va, reg_base)
        seg_hi = min(end_va, reg_base + reg_size)
        if seg_hi <= cur_va:
            seg_hi = min(end_va, cur_va + 0x1000)

        n_pages = max(1, (seg_hi - seg_lo + 0xFFF) // 0x1000)
        state = int(mbi.State)
        prot = int(mbi.Protect)

        if state != MEM_COMMIT:
            uncommitted_pages += n_pages
            cur_va = seg_hi
            continue

        # Never read PAGE_GUARD pages: ReadProcessMemory strips the one-shot guard attribute!
        if (prot & PAGE_GUARD) != 0:
            skipped_guard_pages += n_pages
            cur_va = seg_hi
            continue

        if (prot & PAGE_NOACCESS) != 0 or (prot & 0xFF) == 0:
            noaccess_pages += n_pages
            cur_va = seg_hi
            continue

        chunk_len = seg_hi - seg_lo
        chunk_buf = ctypes.create_string_buffer(chunk_len)
        bytes_read.value = 0
        ok = _k32.ReadProcessMemory(
            h_proc,
            ctypes.c_void_p(seg_lo),
            chunk_buf,
            chunk_len,
            ctypes.byref(bytes_read),
        )
        if ok and bytes_read.value == chunk_len:
            rva_lo = seg_lo - mod_base
            out[rva_lo : rva_lo + chunk_len] = chunk_buf.raw
            copied_pages += n_pages
        else:
            # Fallback to 4 KB page-by-page reads across this region
            for p_va in range(seg_lo, seg_hi, 0x1000):
                p_len = min(0x1000, seg_hi - p_va)
                bytes_read.value = 0
                ok_p = _k32.ReadProcessMemory(
                    h_proc,
                    ctypes.c_void_p(p_va),
                    page_buf,
                    p_len,
                    ctypes.byref(bytes_read),
                )
                if ok_p and bytes_read.value > 0:
                    n_got = min(p_len, int(bytes_read.value))
                    rva_p = p_va - mod_base
                    out[rva_p : rva_p + n_got] = page_buf.raw[:n_got]
                    copied_pages += 1
                else:
                    partial_read_errors += 1

        cur_va = seg_hi

    stats = {
        "total_image_bytes": size_of_image,
        "copied_pages": copied_pages,
        "skipped_guard_pages": skipped_guard_pages,
        "noaccess_pages": noaccess_pages,
        "uncommitted_pages": uncommitted_pages,
        "partial_read_errors": partial_read_errors,
    }
    return out, stats


def write_process_minidump(
    h_proc: Any,
    pid: int,
    out_dmp_path: str | Path,
    full_memory: bool = False,
) -> dict[str, Any]:
    """Write a companion Windows ``MDMP`` Minidump via ``dbghelp.dll!MiniDumpWriteDump``."""
    if not is_windows_host():
        raise RuntimeError("Minidump capture requires Windows (win32)")

    dst = Path(out_dmp_path)
    dst.parent.mkdir(parents=True, exist_ok=True)

    dbghelp = ctypes.WinDLL("dbghelp", use_last_error=True)
    dbghelp.MiniDumpWriteDump.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    dbghelp.MiniDumpWriteDump.restype = wintypes.BOOL

    h_file = _k32.CreateFileW(
        str(dst),
        GENERIC_READ | GENERIC_WRITE,
        0,
        None,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        None,
    )
    if not h_file or h_file == _INVALID_HANDLE:
        err = ctypes.get_last_error()
        return {"ok": False, "error": f"CreateFileW({dst}) failed (WinError {err})"}

    try:
        if full_memory:
            candidates = [("full_memory", MINIDUMP_WITH_FULL_MEMORY)]
        else:
            # `MINIDUMP_WITH_INDIRECTLY_REFERENCED_MEMORY` captures stack + heap/VMT pages
            # pointed to by registers/stack while requiring only `PROCESS_VM_READ`!
            candidates = [
                (
                    "data_threads_indirect_heap",
                    MINIDUMP_WITH_DATA_SEGS
                    | MINIDUMP_WITH_THREAD_INFO
                    | MINIDUMP_WITH_INDIRECTLY_REFERENCED_MEMORY,
                ),
                ("normal_threads", MINIDUMP_NORMAL | MINIDUMP_WITH_THREAD_INFO),
                ("normal", MINIDUMP_NORMAL),
            ]

        last_err = 0
        succeeded = False
        _k32.SetFilePointerEx.argtypes = [wintypes.HANDLE, ctypes.c_int64, ctypes.POINTER(ctypes.c_int64), wintypes.DWORD]
        _k32.SetFilePointerEx.restype = wintypes.BOOL
        _k32.SetEndOfFile.argtypes = [wintypes.HANDLE]
        _k32.SetEndOfFile.restype = wintypes.BOOL
        for attempt_i, (mode_label, dtype) in enumerate(candidates):
            if attempt_i > 0:
                # Rewind and truncate partial data from a failed attempt so fallback never produces a corrupt dump!
                _k32.SetFilePointerEx(h_file, 0, None, 0)
                _k32.SetEndOfFile(h_file)
            ok = dbghelp.MiniDumpWriteDump(h_proc, int(pid), h_file, dtype, None, None, None)
            if ok:
                succeeded = True
                return {
                    "ok": True,
                    "minidump_path": str(dst),
                    "mode": mode_label,
                    "dump_type_flags": f"0x{dtype:X}",
                }
            last_err = ctypes.get_last_error()
        return {"ok": False, "error": f"MiniDumpWriteDump failed (WinError {last_err})"}
    finally:
        _k32.CloseHandle(h_file)
        if not succeeded:
            try:
                dst.unlink(missing_ok=True)
            except OSError:
                pass


def _match_module_in_list(
    modules: list[dict[str, Any]],
    pe_path: Path | None = None,
    module_name: str | Path | None = None,
) -> dict[str, Any] | None:
    """Find a specific module inside ``modules`` by resolved path or case-insensitive filename."""
    if not modules:
        return None
    want_name = (
        Path(str(module_name)).name.strip().lower()
        if module_name is not None and str(module_name).strip()
        else (pe_path.name.strip().lower() if pe_path is not None else "")
    )
    if not want_name:
        return modules[0]

    want_resolved: Path | None = None
    if pe_path is not None and pe_path.name.strip().lower() == want_name:
        try:
            want_resolved = pe_path.resolve()
        except Exception:
            want_resolved = None

    if want_resolved is not None:
        for m in modules:
            mp = m.get("path")
            if mp:
                try:
                    if Path(mp).resolve() == want_resolved:
                        return m
                except Exception:
                    pass

    for m in modules:
        if str(m.get("name") or "").strip().lower() == want_name:
            return m

    want_stem = want_name[:-4] if want_name.endswith((".dll", ".exe")) else want_name
    for m in modules:
        m_low = str(m.get("name") or "").strip().lower()
        m_stem = m_low[:-4] if m_low.endswith((".dll", ".exe")) else m_low
        if m_stem and m_stem == want_stem:
            return m
    return None


def _select_primary_module(
    modules: list[dict[str, Any]],
    pe_path: Path | None,
    *,
    module_name: str | Path | None = None,
    strict: bool = False,
) -> dict[str, Any]:
    """Select the target module inside ``modules`` matching ``module_name`` / ``pe_path``
    (or main `.exe` at index 0 unless ``strict=True``)."""
    if not modules:
        raise RuntimeError("No readable modules enumerated in target process")
    if pe_path is None and not (module_name and str(module_name).strip()):
        return modules[0]

    hit = _match_module_in_list(modules, pe_path=pe_path, module_name=module_name)
    if hit is not None:
        return hit

    if strict or (module_name is not None and str(module_name).strip()):
        want = Path(str(module_name)).name if (module_name and str(module_name).strip()) else (pe_path.name if pe_path else "?")
        host_mod = str(modules[0].get("name") or "target process")
        raise LookupError(
            f"模块 '{want}' 当前尚未加载到进程 {host_mod} 中（已枚举 {len(modules)} 个模块）。"
            "请确保主程序已运行到使用该 DLL 的界面/功能后再重试。"
        )
    return modules[0]


def find_process_hosting_module(
    module_name_or_path: str | Path,
    *,
    preferred_process_names: list[str] | None = None,
    pid: int | None = None,
    process_name: str | Path | None = None,
    scan_all_processes: bool = True,
) -> dict[str, Any]:
    """Locate a running Windows process that currently has ``module_name_or_path`` loaded
    using read-only Toolhelp snapshots (never spawns or injects into any process)."""
    if not is_windows_host():
        raise RuntimeError("Live process module discovery requires Windows (win32)")

    raw_s = str(module_name_or_path or "").strip()
    if not raw_s:
        raise ValueError("module_name_or_path is required")
    p_mod = Path(raw_s)
    want_pe = p_mod if p_mod.is_file() else None
    want_name = p_mod.name

    denied_hosts: list[str] = []
    checked_pids: set[int] = set()
    pref_running_without_mod: list[str] = []

    def _probe_pid(cand_pid: int, cand_name: str) -> dict[str, Any] | None:
        if cand_pid in checked_pids:
            return None
        checked_pids.add(cand_pid)
        try:
            mods = enumerate_process_modules(cand_pid, retries=3)
        except PermissionError:
            denied_hosts.append(f"{cand_name or 'PID'}({cand_pid})")
            return None
        except OSError:
            return None
        hit = _match_module_in_list(mods, pe_path=want_pe, module_name=want_name)
        if hit is not None:
            host_nm = cand_name or (str(mods[0].get("name") or "") if mods else f"pid_{cand_pid}")
            return {
                "pid": int(cand_pid),
                "process_name": host_nm,
                "module": hit,
                "module_count": len(mods),
            }
        return None

    # 1. Explicit PID
    if pid is not None:
        res = _probe_pid(int(pid), str(process_name or ""))
        if res is not None:
            res["matched_by"] = "explicit_pid"
            return res
        if denied_hosts:
            raise PermissionError(
                f"无法读取进程 PID {pid} 的模块列表（WinError 5 权限不足）。若目标以管理员运行，请以管理员身份启动 VMPLens。"
            )
        raise LookupError(
            f"在指定进程 PID {pid} 中未找到已加载的模块 '{want_name}'。请确认该 DLL 已被加载。"
        )

    # 2. Explicit process name
    if process_name and str(process_name).strip():
        cands = find_processes_by_name(str(process_name))
        if not cands:
            raise LookupError(f"未找到正在运行的进程 '{process_name}'。")
        for c in cands:
            res = _probe_pid(int(c["pid"]), str(c["name"]))
            if res is not None:
                res["matched_by"] = "explicit_process_name"
                return res
        if denied_hosts:
            raise PermissionError(
                f"无法读取进程 {', '.join(denied_hosts[:4])} 的模块列表（WinError 5 权限不足）。请以管理员身份运行 VMPLens。"
            )
        pids_s = ", ".join(str(c["pid"]) for c in cands[:4])
        raise LookupError(
            f"进程 '{process_name}' (PID {pids_s}) 正在运行，但尚未加载模块 '{want_name}'。请先在程序中触发使用该模块的功能后再重试。"
        )

    # 3. Project preferred processes (e.g. primary EXE & companion EXEs)
    pref_clean: list[str] = []
    seen_pref: set[str] = set()
    for nm in preferred_process_names or []:
        s = Path(str(nm)).name.strip()
        if s and s.lower() not in seen_pref:
            seen_pref.add(s.lower())
            pref_clean.append(s)

    for pnm in pref_clean:
        try:
            cands = find_processes_by_name(pnm)
        except OSError:
            cands = []
        for c in cands:
            res = _probe_pid(int(c["pid"]), str(c["name"]))
            if res is not None:
                res["matched_by"] = "preferred_process"
                return res
            if int(c["pid"]) not in {int(x.split("(")[-1].rstrip(")")) for x in denied_hosts if "(" in x}:
                pref_running_without_mod.append(f"{c['name']}(PID {c['pid']})")

    # 4. Optional read-only sweep across readable running user processes
    if scan_all_processes:
        try:
            all_procs = list_processes(limit=250)
        except OSError:
            all_procs = []
        for pr in all_procs:
            res = _probe_pid(int(pr["pid"]), str(pr["name"]))
            if res is not None:
                res["matched_by"] = "live_process_scan"
                return res

    # Build an informative, actionable error message
    hints: list[str] = []
    if pref_running_without_mod:
        hints.append(f"宿主进程 {', '.join(pref_running_without_mod[:3])} 正在运行，但尚未加载 '{want_name}'（可能为按需 LoadLibrary 插件，请先在目标程序打开对应界面）")
    elif pref_clean:
        hints.append(f"未检测到正在运行的宿主进程（期望: {', '.join(pref_clean[:3])}），请先启动目标程序")
    if denied_hosts:
        hints.append(f"另有 {len(denied_hosts)} 个进程因权限不足被跳过（如 {', '.join(denied_hosts[:3])}；若主程序为管理员权限运行，请以管理员重启 VMPLens）")
    detail = "；".join(hints) or f"当前所有可读运行中进程均未加载 '{want_name}'"
    raise LookupError(f"未能自动抓取 '{want_name}'：{detail}。")


# ---------------------------------------------------------------------------
# Public Entrypoint: `dump_process`
# ---------------------------------------------------------------------------
def dump_process(
    pe_path: str | Path | None = None,
    out_dir: str | Path | None = None,
    *,
    pid: int | None = None,
    process_name: str | Path | None = None,
    module_name: str | Path | None = None,
    strict_module_match: bool = False,
    preferred_process_names: list[str] | None = None,
    auto_find_host: bool = False,
    spawn: bool = False,
    spawn_args: list[str] | None = None,
    timeout_sec: float = 15.0,
    poll_interval_sec: float = 0.2,
    settle_delay_sec: float = 0.4,
    keep_alive: bool = False,
    with_minidump: bool = False,
    full_minidump: bool = False,
) -> dict[str, Any]:
    """Capture a zero-invasion runtime memory dump (`image.bin`), `modules.json`, and optional `context.dmp`.

    Supports dumping either the main executable OR any specific loaded DLL/module inside a running host
    process via ``module_name`` / ``strict_module_match`` / ``auto_find_host``.

    Safety contract:
      * Never executes ``pe_path`` unless ``spawn=True`` is explicitly passed.
      * Rejects kernel drivers (``.sys``) and DLLs (``.dll``) from ``--spawn``.
    """
    if not is_windows_host():
        raise RuntimeError("Live process memory dumping requires Windows (win32)")

    p_pe = Path(pe_path) if pe_path is not None else None
    sample: core.SampleIdentity | None = None
    disk_pe_bytes: bytes | None = None
    if p_pe is not None:
        if not p_pe.is_file():
            raise FileNotFoundError(f"PE file not found: {p_pe}")
        if spawn and p_pe.suffix.lower() == ".sys":
            raise ValueError(
                f"Cannot --spawn kernel driver {p_pe.name} as a user-mode process. "
                "Protected kernel drivers typically keep materialised VM sections on disk; "
                "run `vmplens auto <driver.sys>` directly without `--spawn`."
            )
        if spawn and p_pe.suffix.lower() == ".dll":
            raise ValueError(
                f"Cannot --spawn DLL {p_pe.name} directly; attach to the running host process instead."
            )
        sample = core.load_sample(p_pe)
        disk_pe_bytes = p_pe.read_bytes()

    eff_module_name = (
        Path(str(module_name)).name.strip()
        if module_name is not None and str(module_name).strip()
        else None
    )
    strict_match = bool(strict_module_match or eff_module_name is not None)

    if pid is None and not process_name and not spawn and not auto_find_host:
        raise ValueError(
            "Specify --pid <PID>, --process-name <exe>, auto_find_host=True, or explicit --spawn to capture a runtime dump"
        )

    stem = (
        Path(eff_module_name).stem
        if eff_module_name
        else (
            p_pe.stem
            if p_pe is not None
            else (Path(str(process_name)).stem if process_name else f"pid_{pid}")
        )
    )
    dst_dir = Path(out_dir) if out_dir is not None else (Path.cwd() / f"vmplens_dump_{stem}")

    spawned_proc: subprocess.Popen[bytes] | None = None
    acquisition_mode = "pid_attach"
    host_process_name: str | None = str(process_name) if process_name else None
    matched_candidates: list[dict[str, Any]] = []
    poll_attempts = 0
    materialised_ready = False
    early_exit_code: int | None = None

    try:
        if spawn:
            if p_pe is None:
                raise ValueError("pe_path is required when spawn=True")
            acquisition_mode = "spawn"
            si = subprocess.STARTUPINFO()
            si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            si.wShowWindow = 7  # SW_SHOWMINNOACTIVE: allows GUI loop init without stealing focus
            creation_flags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
            cmd_list = [str(p_pe.resolve()), *(spawn_args or [])]
            spawned_proc = subprocess.Popen(
                cmd_list,
                cwd=str(p_pe.resolve().parent),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                startupinfo=si,
                creationflags=creation_flags,
            )
            target_pid = int(spawned_proc.pid)
            host_process_name = p_pe.name
        elif pid is not None:
            target_pid = int(pid)
            acquisition_mode = "pid_attach"
        elif process_name:
            acquisition_mode = "process_name_attach"
            matched_candidates = find_processes_by_name(str(process_name))
            if not matched_candidates:
                raise LookupError(f"No running process found matching '{process_name}'")
            # When targeting a specific module inside multiple instances of `process_name`,
            # pick the instance that actually has the module loaded!
            if strict_match and len(matched_candidates) > 1 and (eff_module_name or p_pe is not None):
                host_hit = find_process_hosting_module(
                    p_pe if p_pe is not None else str(eff_module_name),
                    process_name=str(process_name),
                    scan_all_processes=False,
                )
                target_pid = int(host_hit["pid"])
                host_process_name = str(host_hit.get("process_name") or process_name)
            else:
                target_pid = int(matched_candidates[0]["pid"])
                host_process_name = str(matched_candidates[0]["name"])
        else:
            # auto_find_host=True: locate a running process hosting `module_name` / `pe_path`
            lookup_target = p_pe if (p_pe is not None and (not eff_module_name or eff_module_name.lower() == p_pe.name.lower())) else eff_module_name
            if not lookup_target:
                raise ValueError("pe_path or module_name is required when auto_find_host=True")
            host_hit = find_process_hosting_module(
                lookup_target,
                preferred_process_names=preferred_process_names,
                scan_all_processes=True,
            )
            acquisition_mode = f"auto_module_attach ({host_hit.get('matched_by', 'host')})"
            target_pid = int(host_hit["pid"])
            host_process_name = str(host_hit.get("process_name") or "")

        deadline = time.monotonic() + max(0.5, float(timeout_sec))
        raw_modules: list[dict[str, Any]] = []
        primary_mod: dict[str, Any] | None = None
        dump_buf = bytearray()
        mem_stats: dict[str, int] = {}
        header_info: dict[str, Any] = {}
        validation_problems: list[str] = []
        h_proc = _open_readonly_process(target_pid)

        try:
            while True:
                poll_attempts += 1
                try:
                    raw_modules = enumerate_process_modules(target_pid, retries=6)
                except OSError:
                    if spawn and time.monotonic() < deadline and (spawned_proc is None or spawned_proc.poll() is None):
                        time.sleep(max(0.05, poll_interval_sec))
                        continue
                    raise

                # Freshly spawned processes (especially 32-bit WOW64) can briefly report an empty
                # PEB_LDR_DATA list or only 64-bit WOW64 host DLLs before the target image finishes mapping!
                target_mod_present = bool(raw_modules) and (
                    (p_pe is None and not eff_module_name)
                    or _match_module_in_list(raw_modules, pe_path=p_pe, module_name=eff_module_name) is not None
                )
                if not target_mod_present:
                    if spawn and time.monotonic() < deadline and (spawned_proc is None or spawned_proc.poll() is None):
                        time.sleep(max(0.05, poll_interval_sec))
                        continue
                    if not raw_modules:
                        if spawned_proc is not None and spawned_proc.poll() is not None:
                            early_exit_code = spawned_proc.returncode
                            raise RuntimeError(
                                f"Spawned process PID {target_pid} exited early (code 0x{early_exit_code & 0xFFFFFFFF:X}) "
                                "before its modules could be enumerated"
                            )
                        raise RuntimeError(f"No readable modules enumerated in target process PID {target_pid}")

                primary_mod = _select_primary_module(
                    raw_modules,
                    p_pe,
                    module_name=eff_module_name,
                    strict=strict_match,
                )
                if not host_process_name and raw_modules:
                    host_process_name = str(raw_modules[0].get("name") or "")
                mod_base = int(str(primary_mod["base"]), 0)
                mod_size = int(primary_mod["size"]) or (sample.size_of_image if sample is not None else 0)
                if mod_size <= 0:
                    raise RuntimeError(f"Module {primary_mod.get('name')} reported zero SizeOfImage")

                dump_buf, mem_stats = read_module_memory(h_proc, mod_base, mod_size)
                header_info = repair_and_rebase_pe_header(dump_buf, mod_base, disk_pe_bytes)

                if sample is not None:
                    img_view = core.BytesImage(bytes(dump_buf), core.Convention.IMAGE_RELATIVE)
                    validation_problems = core.validate_runtime_dump(img_view, sample)
                else:
                    validation_problems = []

                if not validation_problems:
                    materialised_ready = True
                    # In --spawn mode, wait a short settle delay so post-decompression IAT stub
                    # tables finish filling, then re-snapshot once if process is still alive!
                    if spawn and settle_delay_sec > 0 and (spawned_proc is None or spawned_proc.poll() is None):
                        time.sleep(min(float(settle_delay_sec), max(0.0, deadline - time.monotonic())))
                        if spawned_proc is None or spawned_proc.poll() is None:
                            try:
                                raw_modules = enumerate_process_modules(target_pid, retries=4)
                                primary_mod = _select_primary_module(
                                    raw_modules,
                                    p_pe,
                                    module_name=eff_module_name,
                                    strict=strict_match,
                                )
                                mod_base = int(str(primary_mod["base"]), 0)
                                buf2, stats2 = read_module_memory(h_proc, mod_base, mod_size)
                                hdr2 = repair_and_rebase_pe_header(buf2, mod_base, disk_pe_bytes)
                                probs2 = (
                                    core.validate_runtime_dump(
                                        core.BytesImage(bytes(buf2), core.Convention.IMAGE_RELATIVE),
                                        sample,
                                    )
                                    if sample is not None
                                    else []
                                )
                                if not probs2:
                                    dump_buf, mem_stats, header_info = buf2, stats2, hdr2
                            except Exception:
                                pass
                    break

                if not spawn:
                    # Attached to an existing PID: take immediate snapshot and report any problems honestly
                    break

                if spawned_proc is not None and spawned_proc.poll() is not None:
                    early_exit_code = spawned_proc.returncode
                    break

                if time.monotonic() >= deadline:
                    break

                time.sleep(max(0.05, float(poll_interval_sec)))

            minidump_info: dict[str, Any] | None = None
            if with_minidump or full_minidump:
                dst_dir.mkdir(parents=True, exist_ok=True)
                dmp_path = dst_dir / "context.dmp"
                minidump_info = write_process_minidump(
                    h_proc,
                    target_pid,
                    dmp_path,
                    full_memory=bool(full_minidump),
                )
        finally:
            _k32.CloseHandle(h_proc)
    except Exception as exc:
        if dst_dir.is_dir():
            try:
                err_doc = {
                    "ok": False,
                    "error": f"{type(exc).__name__}: {exc}",
                    "acquisition_mode": acquisition_mode,
                    "pe_path": str(p_pe) if p_pe else None,
                    "pid": pid,
                    "process_name": str(process_name) if process_name else None,
                    "timestamp": time.time(),
                }
                (dst_dir / "dump_error.json").write_text(json.dumps(err_doc, indent=2), encoding="utf-8")
            except Exception:
                pass
        raise

    finally:
        terminated_spawned = False
        if spawned_proc is not None and not keep_alive:
            if spawned_proc.poll() is None:
                try:
                    spawned_proc.terminate()
                    spawned_proc.wait(timeout=3.0)
                    terminated_spawned = True
                except Exception:
                    try:
                        spawned_proc.kill()
                        terminated_spawned = True
                    except Exception:
                        pass

    assert primary_mod is not None
    if sample is not None:
        target_arch = sample.arch
    elif _has_valid_pe_header(dump_buf):
        _elf = struct.unpack_from("<I", dump_buf, 0x3C)[0]
        _mag = struct.unpack_from("<H", dump_buf, _elf + 24)[0]
        target_arch = core.Arch.X64 if _mag == 0x20B else core.Arch.X86
    else:
        target_arch = core.Arch.X86 if int(primary_mod.get("bitness", 64)) == 32 else core.Arch.X64
    filtered_mods, wow64_mods = partition_modules_by_arch(raw_modules, target_arch)

    dst_dir.mkdir(parents=True, exist_ok=True)
    image_out_path = dst_dir / "image.bin"
    modules_out_path = dst_dir / "modules.json"
    meta_out_path = dst_dir / "dump_meta.json"

    image_out_path.write_bytes(bytes(dump_buf))
    modules_out_path.write_text(json.dumps(filtered_mods, indent=2), encoding="utf-8")

    report: dict[str, Any] = {
        "ok": len(validation_problems) == 0,
        "acquisition_mode": acquisition_mode,
        "pid": target_pid,
        "host_process_name": host_process_name,
        "dumped_module_name": str(primary_mod.get("name") or ""),
        "arch": target_arch.value,
        "primary_module": primary_mod,
        "image_path": str(image_out_path),
        "modules_json_path": str(modules_out_path),
        "minidump": minidump_info,
        "module_count": len(filtered_mods),
        "wow64_layer_module_count": len(wow64_mods),
        "wow64_layer_modules": wow64_mods,
        "matched_processes": matched_candidates if matched_candidates else None,
        "poll_attempts": poll_attempts,
        "materialised_ready": materialised_ready,
        "early_exit_code": early_exit_code,
        "spawned_terminated": terminated_spawned if spawn else None,
        "memory_stats": mem_stats,
        "header_fixup": header_info,
        "validation_problems": validation_problems,
    }
    meta_out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    report["dump_meta_path"] = str(meta_out_path)
    return report
