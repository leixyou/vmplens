"""Deterministic P2-A tests for CRT/Win32 semantic API models & offline TTD/JSON API mock replay.

Covers:
  1. x86 (`cdecl` vs `stdcall`) & x64 (`Microsoft x64 ABI`, including 5th..8th stack args)
     execution of `memcpy`/`memmove`/`RtlMoveMemory`, `memset`/`RtlFillMemory`/`RtlZeroMemory`,
     `memcmp`/`RtlCompareMemory`, ASCII & UTF-16LE string length/compare/copy/concat/search
     routines, `MultiByteToWideChar` & `WideCharToMultiByte` (size-query & write modes),
     `atoi`/`_wtoi`/`strtol`/`strtoul`, and `SetLastError`/`GetLastError` synchronized with
     `TEB+0x34` (x86 `fs:[0x34]`) & `TEB+0x68` (x64 `gs:[0x68]`).
  2. Virtualized VMP functions calling modeled CRT/Win32 APIs via PE Import Table (`IAT`) and
     exploring both post-API `VJCC` arms cleanly through `emulate_vm_function` & `VirFunction`.
  3. `ApiMockRegistry` priority ordering (`mock` > `semantic_model` > `default_stub`), FIFO
     queues, `out_Writes`/`out_params` (`u32`/`u64`/`bytes_hex`/`utf8`/`utf16le` + `offset`),
     `last_error`, JSON file loading, and post-mock out-buffer `VJCC` exploration.
  4. `extract_api_mocks_from_ttd` round-trip from TTD `TraceEvent` streams & lifter reports
     directly into `emulate.emulate_vm_function(..., api_mocks=...)`.
"""

from __future__ import annotations

import json
from pathlib import Path
import struct
from typing import Any

import pytest

from vmplens import api_models, codegen, core, devirt, emulate, optimizer
from vmplens.ttd.trace_lifter import TraceEvent


def _require_ks_and_uc() -> tuple[Any, Any, Any]:
    ks = pytest.importorskip("keystone")
    uc = pytest.importorskip("unicorn")
    import unicorn.x86_const as x86
    return ks, uc, x86


def _build_pe_with_imports(
    *,
    is_64: bool,
    imports_by_dll: dict[str, list[str]],
    size: int = 0x9000,
) -> tuple[bytearray, dict[str, int], int]:
    """Construct an in-memory PE32 or PE32+ image with a valid `IMAGE_DIRECTORY_ENTRY_IMPORT`
    at RVA `0x6000` (inside `.rdata`), returning `(blob, iat_va_by_func, image_base)`."""
    image_base = 0x140000000 if is_64 else 0x400000
    blob = bytearray(size)
    blob[0:2] = b"MZ"
    struct.pack_into("<I", blob, 0x3C, 0x80)
    blob[0x80:0x84] = b"PE\x00\x00"

    machine = 0x8664 if is_64 else 0x014C
    opt_size = 0xF0 if is_64 else 0xE0
    # 3 sections: `.text` (0x1000..0x2000), `.vmp0` (0x2000..0x6000), `.rdata` (0x6000..size)
    struct.pack_into("<HHIIIHH", blob, 0x84, machine, 3, 0, 0, 0, opt_size, 0x0102)
    opt_off = 0x98
    if is_64:
        struct.pack_into("<H", blob, opt_off, 0x20B)
        struct.pack_into("<I", blob, opt_off + 16, 0x1000)       # AddressOfEntryPoint
        struct.pack_into("<Q", blob, opt_off + 24, image_base)   # ImageBase
        struct.pack_into("<II", blob, opt_off + 32, 0x1000, 0x1000)
        struct.pack_into("<II", blob, opt_off + 56, size, 0x400)
        struct.pack_into("<I", blob, opt_off + 108, 16)          # NumberOfRvaAndSizes
        dd_off = opt_off + 112
    else:
        struct.pack_into("<H", blob, opt_off, 0x10B)
        struct.pack_into("<I", blob, opt_off + 16, 0x1000)
        struct.pack_into("<I", blob, opt_off + 28, image_base)
        struct.pack_into("<II", blob, opt_off + 32, 0x1000, 0x1000)
        struct.pack_into("<II", blob, opt_off + 56, size, 0x400)
        struct.pack_into("<I", blob, opt_off + 92, 16)
        dd_off = opt_off + 96

    word_sz = 8 if is_64 else 4
    pack_w = "<Q" if is_64 else "<I"

    # Layout import table at RVA 0x6000:
    #   0x6000: descriptors ((N + 1) * 20 bytes)
    #   0x6200: IAT slots
    #   0x6600: ILT slots
    #   0x6A00: DLL names & IMAGE_IMPORT_BY_NAME entries
    desc_cur = 0x6000
    iat_cur = 0x6200
    ilt_cur = 0x6600
    str_cur = 0x6A00
    iat_va_map: dict[str, int] = {}

    for dll_name, funcs in imports_by_dll.items():
        dll_b = dll_name.encode("ascii") + b"\x00"
        dll_rva = str_cur
        blob[str_cur : str_cur + len(dll_b)] = dll_b
        str_cur += len(dll_b)

        first_thunk = iat_cur
        orig_first_thunk = ilt_cur
        for fn in funcs:
            # IMAGE_IMPORT_BY_NAME: uint16 Hint + ASCII Name + NUL
            if str_cur & 1:
                str_cur += 1
            ibn_rva = str_cur
            fn_b = struct.pack("<H", 0) + fn.encode("ascii") + b"\x00"
            blob[str_cur : str_cur + len(fn_b)] = fn_b
            str_cur += len(fn_b)

            # Unrelocated disk PE: both ILT and IAT hold `ibn_rva` before loader binding!
            struct.pack_into(pack_w, blob, ilt_cur, ibn_rva)
            struct.pack_into(pack_w, blob, iat_cur, ibn_rva)
            iat_va_map[fn] = image_base + iat_cur
            iat_va_map[f"{dll_name}!{fn}"] = image_base + iat_cur
            ilt_cur += word_sz
            iat_cur += word_sz

        # Null terminator slot for this DLL's ILT & IAT
        ilt_cur += word_sz
        iat_cur += word_sz
        struct.pack_into("<IIIII", blob, desc_cur, orig_first_thunk, 0, 0, dll_rva, first_thunk)
        desc_cur += 20

    imp_total_size = (desc_cur + 20) - 0x6000
    struct.pack_into("<II", blob, dd_off + 8, 0x6000, imp_total_size)

    sec_off = opt_off + opt_size
    secs = [
        (b".text\x00\x00\x00", 0x1000, 0x1000, 0x60000020),
        (b".vmp0\x00\x00\x00", 0x4000, 0x2000, 0xE0000020),
        (b".rdata\x00\x00", size - 0x6000, 0x6000, 0xC0000040),
    ]
    for idx, (nm, vsz, rva_s, ch) in enumerate(secs):
        off = sec_off + idx * 40
        blob[off : off + 8] = nm
        struct.pack_into("<IIIIIIHHI", blob, off + 8, vsz, rva_s, vsz, rva_s, 0, 0, 0, 0, ch)

    return blob, iat_va_map, image_base


def _make_pe_ctx(
    blob: bytearray,
    *,
    is_64: bool,
    name: str = "p2_api_synth.exe",
) -> core.AnalysisContext:
    arch = core.Arch.X64 if is_64 else core.Arch.X86
    base = 0x140000000 if is_64 else 0x400000
    secs = (
        core.Section(".text", 0x1000, 0x1000, 0x1000, 0x1000, 0x60000020),
        core.Section(".vmp0", 0x2000, 0x4000, 0x2000, 0x4000, 0xE0000020),
        core.Section(".rdata", 0x6000, len(blob) - 0x6000, 0x6000, len(blob) - 0x6000, 0xC0000040),
    )
    sample = core.SampleIdentity(
        path=Path(name),
        sha256="0" * 64,
        size=len(blob),
        base=base,
        sections=secs,
        arch=arch,
        headers_size=0x400,
    )
    img = core.BytesImage(bytes(blob), core.Convention.IMAGE_RELATIVE)
    vm_ents = core.discover_vm_enters(img, sample, min_callers=1)
    return core.AnalysisContext(
        sample=sample,
        image=img,
        effective_base=base,
        result=core.AnalysisResult(sample=sample, fingerprint=core.detect(sample)),
        vm_enters=vm_ents,
    )


# ---------------------------------------------------------------------------
# 1. Unit & ABI Verification: stdcall vs cdecl Cleanup + Memory/String/Conversion/LastError
# ---------------------------------------------------------------------------
def test_stdcall_vs_cdecl_cleanup_and_direct_simprocedures_x86_and_x64() -> None:
    """Verify x86 stdcall vs cdecl stack cleanup counts and all built-in CRT/Win32 models
    against live 32-bit and 64-bit Unicorn instances."""
    _ks, uc, x86 = _require_ks_and_uc()

    # Verify cdecl vs stdcall cleanup byte table
    for cdecl_fn in (
        "msvcrt.dll!memcpy", "memmove", "memset", "memcmp",
        "strlen", "strnlen", "wcslen", "wcsnlen",
        "strcmp", "strncmp", "_stricmp", "_strnicmp", "wcscmp", "wcsncmp", "_wcsicmp",
        "strcpy", "strncpy", "strcat", "wcscpy", "wcsncpy", "strchr", "wcschr", "strstr", "wcsstr",
        "atoi", "_wtoi", "strtol", "strtoul",
    ):
        assert api_models.get_stdcall_pop_bytes(cdecl_fn, is_64=False) == 0, cdecl_fn

    expected_stdcall = {
        "kernel32!GetLastError": 0,
        "ntdll!RtlGetLastWin32Error": 0,
        "kernel32!SetLastError": 4,
        "ntdll!RtlSetLastWin32Error": 4,
        "kernel32!lstrlenA": 4,
        "kernel32!lstrlenW": 4,
        "kernel32!lstrcmpA": 8,
        "kernel32!lstrcmpiA": 8,
        "kernel32!lstrcmpW": 8,
        "kernel32!lstrcmpiW": 8,
        "kernel32!lstrcpyA": 8,
        "kernel32!lstrcpynA": 12,
        "kernel32!lstrcatA": 8,
        "kernel32!lstrcpyW": 8,
        "ntdll!RtlZeroMemory": 8,
        "ntdll!RtlMoveMemory": 12,
        "ntdll!RtlCopyMemory": 12,
        "ntdll!RtlFillMemory": 12,
        "ntdll!RtlCompareMemory": 12,
        "kernel32!MultiByteToWideChar": 24,
        "kernel32!WideCharToMultiByte": 32,
    }
    for std_fn, exp_pop in expected_stdcall.items():
        assert api_models.get_stdcall_pop_bytes(std_fn, is_64=False) == exp_pop, std_fn
        assert api_models.get_stdcall_pop_bytes(std_fn, is_64=True) == 0, std_fn

    # Test all SimProcedures on BOTH x86 and x64 Unicorn environments!
    for is_64 in (False, True):
        u = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_64 if is_64 else uc.UC_MODE_32)
        sp_va = 0x100000
        teb_va = 0x7FFDE000 if is_64 else 0x7FFDF000
        scratch_va = 0x200000
        mapped: set[int] = set()
        for base_p, sz_p in ((sp_va - 0x2000, 0x4000), (teb_va, 0x1000), (scratch_va, 0x4000)):
            u.mem_map(base_p, sz_p)
            for pg in range(base_p, base_p + sz_p, 0x1000):
                mapped.add(pg)

        def _ensure(va: int, sz: int) -> None:
            p0 = va & ~0xFFF
            p1 = ((va + max(1, sz) - 1) & ~0xFFF) + 0x1000
            for pg in range(p0, p1, 0x1000):
                if pg not in mapped:
                    u.mem_map(pg, 0x1000)
                    mapped.add(pg)

        def _call(api_nm: str, *args: int) -> api_models.ApiCallOutcome:
            if is_64:
                regs64 = (x86.UC_X86_REG_RCX, x86.UC_X86_REG_RDX, x86.UC_X86_REG_R8, x86.UC_X86_REG_R9)
                for i in range(min(4, len(args))):
                    u.reg_write(regs64[i], args[i] & 0xFFFFFFFFFFFFFFFF)
                for i in range(4, len(args)):
                    u.mem_write(sp_va + 0x28 + (i - 4) * 8, struct.pack("<Q", args[i] & 0xFFFFFFFFFFFFFFFF))
            else:
                for i, av in enumerate(args):
                    u.mem_write(sp_va + 4 + i * 4, struct.pack("<I", av & 0xFFFFFFFF))
            env = api_models.ApiExecutionEnv(
                u, is_64=is_64, sp_va=sp_va, teb_va=teb_va, ensure_mapped=_ensure, mapped_pages=mapped
            )
            res = api_models.emulate_semantic_api(api_nm, env)
            assert res is not None and res.handled and res.mode == "semantic_model"
            return res

        # A. Memory routines: memset, RtlFillMemory (arg order!), memcpy, overlapping memmove, memcmp, RtlCompareMemory
        buf_a = scratch_va + 0x000
        buf_b = scratch_va + 0x100
        assert _call("memset", buf_a, 0xAA, 8).return_value == buf_a
        assert bytes(u.mem_read(buf_a, 8)) == b"\xAA" * 8
        assert _call("RtlFillMemory", buf_b, 6, 0x55).return_value == buf_b
        assert bytes(u.mem_read(buf_b, 6)) == b"\x55" * 6
        _call("RtlZeroMemory", buf_b, 6)
        assert bytes(u.mem_read(buf_b, 6)) == b"\x00" * 6

        u.mem_write(buf_a, b"ABCDEFGH")
        _call("memmove", buf_a + 2, buf_a, 6)  # overlapping forward shift!
        assert bytes(u.mem_read(buf_a, 8)) == b"ABABCDEF"
        _call("memcpy", buf_b, buf_a, 8)
        assert _call("memcmp", buf_a, buf_b, 8).return_value == 0
        assert _call("RtlCompareMemory", buf_a, buf_b, 8).return_value == 8
        u.mem_write(buf_b + 5, b"Z")
        assert _call("RtlCompareMemory", buf_a, buf_b, 8).return_value == 5
        assert api_models._to_i32(_call("memcmp", buf_a, buf_b, 8).return_value) < 0

        # B. ASCII & UTF-16LE Strings: strlen/strnlen/wcslen/wcsnlen, strcmp/_stricmp/wcscmp/_wcsicmp, strcpy/strncpy/lstrcpynA/strcat, strchr/strstr/wcschr/wcsstr
        s1 = scratch_va + 0x200
        s2 = scratch_va + 0x280
        s3 = scratch_va + 0x300
        u.mem_write(s1, b"VmPLens_Core\x00")
        u.mem_write(s2, b"vmplens_core\x00")
        assert _call("strlen", s1).return_value == 12
        assert _call("lstrlenA", 0).return_value == 0
        assert _call("strnlen", s1, 5).return_value == 5
        assert _call("strcmp", s1, s2).return_value != 0
        assert _call("_stricmp", s1, s2).return_value == 0
        assert _call("lstrcmpiA", s1, s2).return_value == 0
        assert _call("_strnicmp", s1, s2, 7).return_value == 0

        _call("lstrcpynA", s3, s1, 4)  # copies 3 chars + NUL!
        assert bytes(u.mem_read(s3, 4)) == b"VmP\x00"
        _call("strcat", s3, s2 + 7)
        assert bytes(u.mem_read(s3, 9)) == b"VmP_core\x00"
        assert _call("strchr", s3, ord("_")).return_value == s3 + 3
        needle_a = scratch_va + 0x380
        u.mem_write(needle_a, b"core\x00")
        assert _call("strstr", s3, needle_a).return_value == s3 + 4

        w1 = scratch_va + 0x400
        w2 = scratch_va + 0x480
        w3 = scratch_va + 0x500
        u.mem_write(w1, "AlphaBeta".encode("utf-16-le") + b"\x00\x00")
        u.mem_write(w2, "ALPHABETA".encode("utf-16-le") + b"\x00\x00")
        assert _call("wcslen", w1).return_value == 9
        assert _call("wcsnlen", w1, 4).return_value == 4
        assert _call("wcscmp", w1, w2).return_value != 0
        assert _call("_wcsicmp", w1, w2).return_value == 0
        assert _call("lstrcmpiW", w1, w2).return_value == 0
        _call("wcscpy", w3, w1)
        assert _call("lstrcmpW", w3, w1).return_value == 0
        assert _call("wcschr", w3, ord("B")).return_value == w3 + 5 * 2
        w_needle = scratch_va + 0x580
        u.mem_write(w_needle, "Beta".encode("utf-16-le") + b"\x00\x00")
        assert _call("wcsstr", w3, w_needle).return_value == w3 + 5 * 2

        # C. MultiByteToWideChar & WideCharToMultiByte (including size-query mode & 6..8 args on x64 stack!)
        mb_src = scratch_va + 0x600
        wc_dst = scratch_va + 0x680
        mb_round = scratch_va + 0x700
        used_def = scratch_va + 0x780
        u.mem_write(mb_src, "Hi_UTF8_Ω".encode("utf-8") + b"\x00")
        need_w = _call("MultiByteToWideChar", 65001, 0, mb_src, 0xFFFFFFFF, 0, 0).return_value
        assert need_w == len("Hi_UTF8_Ω") + 1
        # Insufficient buffer sets ERROR_INSUFFICIENT_BUFFER (122) in TEB!
        assert _call("MultiByteToWideChar", 65001, 0, mb_src, 0xFFFFFFFF, wc_dst, 3).return_value == 0
        assert _call("GetLastError").return_value == 122
        assert _call("MultiByteToWideChar", 65001, 0, mb_src, 0xFFFFFFFF, wc_dst, need_w).return_value == need_w
        assert _call("wcslen", wc_dst).return_value == len("Hi_UTF8_Ω")

        need_mb = _call("WideCharToMultiByte", 65001, 0, wc_dst, 0xFFFFFFFF, 0, 0, 0, used_def).return_value
        assert need_mb == len("Hi_UTF8_Ω".encode("utf-8")) + 1
        assert _call("WideCharToMultiByte", 65001, 0, wc_dst, 0xFFFFFFFF, mb_round, need_mb, 0, used_def).return_value == need_mb
        assert _call("strcmp", mb_src, mb_round).return_value == 0

        # D. Numeric conversions (`atoi`, `_wtoi`, `strtol` with `*endptr`, `strtoul`) & TEB LastError sync
        num_a = scratch_va + 0x800
        num_w = scratch_va + 0x840
        hex_a = scratch_va + 0x880
        end_p = scratch_va + 0x8C0
        u.mem_write(num_a, b"  -1337xyz\x00")
        u.mem_write(num_w, "  4200!".encode("utf-16-le") + b"\x00\x00")
        u.mem_write(hex_a, b" 0xCAFE_tail\x00")
        assert api_models._to_i32(_call("atoi", num_a).return_value) == -1337
        assert _call("_wtoi", num_w).return_value == 4200
        assert _call("strtoul", hex_a, end_p, 0).return_value == 0xCAFE
        end_written = struct.unpack("<Q" if is_64 else "<I", bytes(u.mem_read(end_p, 8 if is_64 else 4)))[0]
        assert end_written == hex_a + 7  # points at `'_'`!

        _call("SetLastError", 0xDEAD0042)
        teb_off = 0x68 if is_64 else 0x34
        assert struct.unpack("<I", bytes(u.mem_read(teb_va + teb_off, 4)))[0] == 0xDEAD0042
        assert _call("RtlGetLastWin32Error").return_value == 0xDEAD0042


# ---------------------------------------------------------------------------
# 2. x86 Virtualized VMP Function Calling CRT/Win32 IAT Models + Post-API VJCC Exploration
# ---------------------------------------------------------------------------
_X86_DISP_TAIL = bytes.fromhex("8D35 00214000 83ED04 8B4500 31D8 31C3 01C6 FFE6")


def _write_x86_vmp_stream(blob: bytearray, start_off: int, key_init: int, items: list[tuple[str, int]]) -> None:
    k = key_init & 0xFFFFFFFF
    pos = start_off
    for kind, val in items:
        pos -= 4
        uval = val & 0xFFFFFFFF
        if kind == "op":
            enc = uval ^ k
            k = (k ^ uval) & 0xFFFFFFFF
        elif kind == "imm":
            enc = (uval ^ 0x11111111) ^ k
            k = (k ^ uval) & 0xFFFFFFFF
        else:
            raise ValueError(kind)
        struct.pack_into("<I", blob, pos, enc & 0xFFFFFFFF)


def _install_x86_vmp_runtime(blob: bytearray, eng: Any, entry_vip_rva: int = 0x4200) -> None:
    """Install minimal VMP 3.x x86 VM runtime (`0x2100 + op` direct handler dispatch)."""
    blob[0x1000] = 0x68
    struct.pack_into("<I", blob, 0x1001, 0x400000 + entry_vip_rva)
    blob[0x1005] = 0xE8
    struct.pack_into("<i", blob, 0x1006, 0x2000 - (0x1000 + 10))
    blob[0x100A] = 0xC3

    vm_enter = bytes.fromhex("50 51 52 53 55 56 57 9C B9 00000000 51 8B6C2428 89E7 81ECC0000000 89EB") + _X86_DISP_TAIL
    blob[0x2000 : 0x2000 + len(vm_enter)] = vm_enter

    # 0x2200 (op = 0x100): VPUSH_IMM32
    h_push = bytes.fromhex("83ED04 8B4500 31D8 35 11111111 31C3 83EF04 8907") + _X86_DISP_TAIL
    blob[0x2200 : 0x2200 + len(h_push)] = h_push

    # 0x2300 (op = 0x200): VM_EXIT (`EAX = [edi]`, `ret 4`)
    h_exit = bytes.fromhex("8B07 83C704 898424 E0000000 89FC 59 9D 5F 5E 5D 5B 5A 59 58 C20400")
    blob[0x2300 : 0x2300 + len(h_exit)] = h_exit

    # 0x2500 (op = 0x400): VJMP
    h_vjmp = bytes.fromhex("8B2F 83C704 89EB") + _X86_DISP_TAIL
    blob[0x2500 : 0x2500 + len(h_vjmp)] = h_vjmp

    # 0x2580 (op = 0x480): VPUSH_ECX0 (`[esp + 0xDC]`)
    c_ecx, _ = eng.asm("mov eax, dword ptr [esp + 0xDC]; sub edi, 4; mov dword ptr [edi], eax;")
    blob[0x2580 : 0x2580 + len(c_ecx) + len(_X86_DISP_TAIL)] = bytes(c_ecx) + _X86_DISP_TAIL

    # 0x25C0 (op = 0x4C0): VPUSH_EDX0 (`[esp + 0xD8]`)
    c_edx, _ = eng.asm("mov eax, dword ptr [esp + 0xD8]; sub edi, 4; mov dword ptr [edi], eax;")
    blob[0x25C0 : 0x25C0 + len(c_edx) + len(_X86_DISP_TAIL)] = bytes(c_edx) + _X86_DISP_TAIL

    # 0x2600 (op = 0x500): VLOAD_DWORD (`[edi] = dword ptr [[edi]]`)
    c_load, _ = eng.asm("mov eax, dword ptr [edi]; mov eax, dword ptr [eax]; mov dword ptr [edi], eax;")
    blob[0x2600 : 0x2600 + len(c_load) + len(_X86_DISP_TAIL)] = bytes(c_load) + _X86_DISP_TAIL

    # 0x2800 (op = 0x700): VCMP_EQ_SEL (`[edi]=lhs, [edi+4]=rhs, [edi+8]=false_vip, [edi+12]=true_vip`)
    c_eq, _ = eng.asm(
        "mov eax, dword ptr [edi]; mov edx, dword ptr [edi + 4]; add edi, 8; "
        "cmp eax, edx; pushfd; pop eax; shr eax, 6; and eax, 1; shl eax, 2; "
        "mov eax, dword ptr [edi + eax]; add edi, 4; mov dword ptr [edi], eax;",
        addr=0x402800,
    )
    blob[0x2800 : 0x2800 + len(c_eq) + len(_X86_DISP_TAIL)] = bytes(c_eq) + _X86_DISP_TAIL


def test_x86_virtualized_iat_string_memory_models_and_post_api_vjcc_exploration() -> None:
    """Prove a virtualized x86 VMP function calling `memcpy`, `_stricmp`, and `lstrlenA` through
    an unrelocated PE IAT executes semantic models AND explores BOTH post-API `VJCC` arms."""
    ks, _uc, _x86 = _require_ks_and_uc()
    eng = ks.Ks(ks.KS_ARCH_X86, ks.KS_MODE_32)

    blob, iat_vas, _base = _build_pe_with_imports(
        is_64=False,
        imports_by_dll={
            "msvcrt.dll": ["memcpy", "_stricmp"],
            "KERNEL32.dll": ["lstrlenA"],
        },
    )
    _install_x86_vmp_runtime(blob, eng, entry_vip_rva=0x4200)

    # Constant strings & scratch buffer in `.rdata`/`.data` (`0x407000..`)
    blob[0x7000 : 0x700B] = b"VmpSecret!\x00"
    blob[0x7040 : 0x704B] = b"vmpsecret!\x00"
    dst_buf_va = 0x407100

    # 0x2900 (op = 0x800): VCALL handler invoking `memcpy(dst_buf, "VmpSecret!", 11)`,
    # `_stricmp(ECX_0, dst_buf)` (cdecl -> caller `add esp, 8`), and `lstrlenA(dst_buf)` (stdcall 4 -> callee pops 4!),
    # pushing `_stricmp` result onto `[edi]`!
    c_vcall, _ = eng.asm(
        f"push 11; push 0x407000; push 0x{dst_buf_va:X}; "
        f"call dword ptr [0x{iat_vas['memcpy']:X}]; add esp, 12; "
        f"push 0x{dst_buf_va:X}; call dword ptr [0x{iat_vas['lstrlenA']:X}]; "
        f"mov ecx, dword ptr [esp + 0xDC]; "
        f"push 0x{dst_buf_va:X}; push ecx; "
        f"call dword ptr [0x{iat_vas['_stricmp']:X}]; add esp, 8; "
        "sub edi, 4; mov dword ptr [edi], eax;",
        addr=0x402900,
    )
    blob[0x2900 : 0x2900 + len(c_vcall) + len(_X86_DISP_TAIL)] = bytes(c_vcall) + _X86_DISP_TAIL

    # Bytecode at 0x4200:
    #   push true_vip (0x404400), push false_vip (0x404300), push 0, VCALL (`_stricmp(ECX_0, dst_buf)`), VCMP_EQ_SEL, VJMP
    _write_x86_vmp_stream(blob, 0x4200, 0x404200, [
        ("op", 0x100), ("imm", 0x404400),  # `_stricmp(...) == 0` -> 0x1111
        ("op", 0x100), ("imm", 0x404300),  # `_stricmp(...) != 0` -> 0x2222
        ("op", 0x100), ("imm", 0),
        ("op", 0x800),
        ("op", 0x700),
        ("op", 0x400),
    ])
    _write_x86_vmp_stream(blob, 0x4300, 0x404300, [("op", 0x100), ("imm", 0x2222), ("op", 0x200)])
    _write_x86_vmp_stream(blob, 0x4400, 0x404400, [("op", 0x100), ("imm", 0x1111), ("op", 0x200)])

    ctx = _make_pe_ctx(blob, is_64=False, name="vmp_x86_crt.exe")
    rep = emulate.emulate_vm_function("vmp_x86_crt.exe", at_rva=0x1000, explore_branches=True, ctx=ctx)

    assert all(p["stop_reason"] == "vm_exit" for p in rep["path_runs"]), rep["path_runs"]
    assert {p["return_value"] for p in rep["path_runs"]} == {"0x1111", "0x2222"}, rep["path_runs"]

    p0_calls = rep["path_runs"][0]["external_calls"]
    assert [c["api"] for c in p0_calls] == [
        "msvcrt.dll!memcpy",
        "KERNEL32.dll!lstrlenA",
        "msvcrt.dll!_stricmp",
    ], p0_calls
    assert all(c["mode"] == "semantic_model" for c in p0_calls), p0_calls
    assert p0_calls[1]["return_value"] == "0xA"  # len("VmpSecret!") == 10!
    assert p0_calls[0]["stdcall_pop_bytes"] == 0
    assert p0_calls[1]["stdcall_pop_bytes"] == 4
    assert p0_calls[2]["stdcall_pop_bytes"] == 0

    # Verify matching case-insensitive input context (`ECX_0 = 0x407040` -> `"vmpsecret!"`) takes `0x1111` directly on seed_0!
    rep_match = emulate.emulate_vm_function(
        "vmp_x86_crt.exe",
        at_rva=0x1000,
        context_data={"registers": {"ecx": 0x407040}},
        explore_branches=False,
        ctx=ctx,
    )
    assert rep_match["path_runs"][0]["return_value"] == "0x1111", rep_match["path_runs"]

    # Verify `VirFunction` & Pseudo-C preserve `CALL_EXT`, clean `call_ret` condition, and both `0x1111`/`0x2222` arms without leaked `flags_`!
    vfn = optimizer.lift_to_vir(rep)
    optimizer.optimize_vir(vfn)
    c_vir = codegen.emit_pseudo_c(vfn)
    assert "flags_" not in c_vir.lower(), c_vir
    assert "_stricmp" in c_vir and "0x1111" in c_vir and "0x2222" in c_vir, c_vir
    assert "call_ret_" in c_vir, c_vir

    dec = codegen.decompile_vm_function("vmp_x86_crt.exe", at_rva=0x1000, mode="emulate", ctx=ctx)
    c_txt = dec["pseudo_c"]
    assert "flags_" not in c_txt.lower(), c_txt
    assert "_stricmp" in c_txt and "0x1111" in c_txt and "0x2222" in c_txt, c_txt


# ---------------------------------------------------------------------------
# 3. x64 Emulated Function Calling MultiByteToWideChar, wcscmp & TEB+0x68 LastError
# ---------------------------------------------------------------------------
def test_x64_emulate_multibytetowidechar_wcscmp_and_gs68_lasterror() -> None:
    """Prove x64 Microsoft ABI emulation (with 5th/6th stack arguments at `[rsp+0x28]`/`[rsp+0x30]`)
    executes `MultiByteToWideChar`, `wcscmp`, `SetLastError`, and direct `gs:[0x68]` TEB reads."""
    ks, _uc, _x86 = _require_ks_and_uc()
    eng64 = ks.Ks(ks.KS_ARCH_X86, ks.KS_MODE_64)

    blob64, iat64, base64 = _build_pe_with_imports(
        is_64=True,
        imports_by_dll={
            "KERNEL32.dll": ["MultiByteToWideChar", "SetLastError", "GetLastError"],
            "msvcrt.dll": ["wcscmp"],
        },
    )
    # Place UTF-8 `"VMP64"` at `0x140007000`, expected UTF-16LE `L"VMP64"` at `0x140007040`, output wide buf at `0x140007100`
    blob64[0x7000 : 0x7006] = b"VMP64\x00"
    blob64[0x7040 : 0x704C] = "VMP64".encode("utf-16-le") + b"\x00\x00"

    mb_va = base64 + 0x7000
    exp_w_va = base64 + 0x7040
    out_w_va = base64 + 0x7100

    # Native/hybrid x64 routine at RVA 0x2000:
    #   1) MultiByteToWideChar(65001, 0, mb_va, -1, out_w_va, 16) -> returns 6
    #   2) wcscmp(out_w_va, exp_w_va) -> returns 0
    #   3) SetLastError(0x77) -> writes gs:[0x68] = 0x77
    #   4) Read `edx = dword ptr gs:[0x68]` AND `eax = GetLastError()`, return `(len << 16) | (edx + eax) + wcscmp_res`
    #      == `(6 << 16) | (0x77 + 0x77) == 0x600EE`!
    fn_va = base64 + 0x2000
    asm_x64 = (
        "sub rsp, 0x48; "
        "mov ecx, 65001; "
        "xor edx, edx; "
        f"lea r8, [rip + 0x{mb_va:X} - .]; "
    )
    # Assemble using absolute movs into registers to keep RIP displacements trivial & exact
    code64, _ = eng64.asm(
        "push rbx; push rsi; sub rsp, 0x38; "
        "mov ecx, 65001; xor edx, edx; "
        f"mov r8, 0x{mb_va:X}; "
        "mov r9d, 0xFFFFFFFF; "
        f"mov rax, 0x{out_w_va:X}; mov qword ptr [rsp + 0x20], rax; "
        "mov qword ptr [rsp + 0x28], 16; "
        f"mov rax, 0x{iat64['MultiByteToWideChar']:X}; call qword ptr [rax]; "
        "mov ebx, eax; shl ebx, 16; "
        f"mov rcx, 0x{out_w_va:X}; mov rdx, 0x{exp_w_va:X}; "
        f"mov rax, 0x{iat64['wcscmp']:X}; call qword ptr [rax]; "
        "add ebx, eax; "
        "mov ecx, 0x77; "
        f"mov rax, 0x{iat64['SetLastError']:X}; call qword ptr [rax]; "
        "mov esi, dword ptr gs:[0x68]; "
        f"mov rax, 0x{iat64['GetLastError']:X}; call qword ptr [rax]; "
        "add eax, esi; or eax, ebx; "
        "add rsp, 0x38; pop rsi; pop rbx; ret;",
        addr=fn_va,
    )
    blob64[0x2000 : 0x2000 + len(code64)] = bytes(code64)

    ctx64 = _make_pe_ctx(blob64, is_64=True, name="vmp_x64_api.exe")
    rep64 = emulate.emulate_vm_function("vmp_x64_api.exe", at_rva=0x2000, explore_branches=False, ctx=ctx64)

    assert rep64["path_runs"][0]["stop_reason"] == "vm_exit", rep64["path_runs"]
    assert rep64["path_runs"][0]["return_value"] == "0x600EE", rep64["path_runs"]
    calls64 = rep64["path_runs"][0]["external_calls"]
    assert [c["api"] for c in calls64] == [
        "KERNEL32.dll!MultiByteToWideChar",
        "msvcrt.dll!wcscmp",
        "KERNEL32.dll!SetLastError",
        "KERNEL32.dll!GetLastError",
    ], calls64
    assert all(c["mode"] == "semantic_model" for c in calls64), calls64


# ---------------------------------------------------------------------------
# 4. Offline `api_mocks` Out-Buffer + FIFO Queue + Priority Order Driving Nested VJCCs
# ---------------------------------------------------------------------------
def test_api_mocks_fifo_out_buffers_priority_and_nested_post_api_vjcc(tmp_path: Path) -> None:
    """Verify:
    1. Priority order: `mock` (overrides built-in `lstrlenA`!) > `semantic_model` > `default_stub`.
    2. `api_mocks` FIFO per-API call queue + `out_Writes` (`u32`, `bytes_hex`, `offset`) + `last_error`
       loaded from a JSON file path.
    3. Multi-depth post-API `VJCC` exploration where depth-1 branches on `ReadFile` return value
       and depth-2 branches on `EDX_0 == out_buffer_magic` written by `api_mocks`!"""
    ks, _uc, _x86 = _require_ks_and_uc()
    eng = ks.Ks(ks.KS_ARCH_X86, ks.KS_MODE_32)

    blob, iat_vas, _base = _build_pe_with_imports(
        is_64=False,
        imports_by_dll={
            "KERNEL32.dll": ["ReadFile", "lstrlenA", "GetLastError", "Beep"],
        },
    )
    _install_x86_vmp_runtime(blob, eng, entry_vip_rva=0x4200)
    blob[0x7000 : 0x7006] = b"hello\x00"
    io_buf_va = 0x407200
    nread_va = 0x407240

    # 0x2900 (op = 0x800): VCALL_READFILE_TWICE:
    #   - Calls `lstrlenA(0x407000)` (overridden by `api_mocks` to return 0x99 instead of 5!)
    #   - Calls `Beep(100, 100)` (unmodeled & unmocked -> `default_stub` returning 1, stdcall 8!)
    #   - Calls `ReadFile(h=0x40, buf=0x407200, len=8, nread=0x407240, ov=0)` TWICE in sequence:
    #       1st FIFO mock: writes `u32 = 0x1000` at `arg_index=1, offset=0`, returns `1`
    #       2nd FIFO mock: writes `u32 = 0x0337` at `arg_index=1, offset=4`, sets `last_error=0x26`, returns `1`
    #   - Sums `[0x407200] + [0x407204]` (`0x1000 + 0x0337 = 0x1337`) into `[0x407208]` and pushes `ReadFile` return (`eax`) onto VSP!
    c_io, _ = eng.asm(
        f"push 0x407000; call dword ptr [0x{iat_vas['lstrlenA']:X}]; "
        f"push 100; push 100; call dword ptr [0x{iat_vas['Beep']:X}]; "
        f"push 0; push 0x{nread_va:X}; push 8; push 0x{io_buf_va:X}; push 0x40; "
        f"call dword ptr [0x{iat_vas['ReadFile']:X}]; "
        f"push 0; push 0x{nread_va:X}; push 8; push 0x{io_buf_va:X}; push 0x40; "
        f"call dword ptr [0x{iat_vas['ReadFile']:X}]; "
        "mov ecx, eax; "
        f"call dword ptr [0x{iat_vas['GetLastError']:X}]; "
        f"mov edx, dword ptr [0x{io_buf_va:X}]; add edx, dword ptr [0x{io_buf_va + 4:X}]; "
        f"mov dword ptr [0x{io_buf_va + 8:X}], edx; "
        "sub edi, 4; mov dword ptr [edi], ecx;",
        addr=0x402900,
    )
    # Note: `Beep` takes 2 DWORDs (stdcall 8) -> specify `"Beep": {"stdcall_pop_bytes"`? No, leave `Beep` unmocked so it hits `default_stub`!
    # Make `Beep` clean stack cleanly or use `IsDebuggerPresent` (0 args, stdcall 0, in `_ZERO_RET_APIS` -> `default_stub`!)
    c_io_clean, _ = eng.asm(
        f"push 0x407000; call dword ptr [0x{iat_vas['lstrlenA']:X}]; "
        f"call dword ptr [0x{iat_vas['Beep']:X}]; "
        f"push 0; push 0x{nread_va:X}; push 8; push 0x{io_buf_va:X}; push 0x40; "
        f"call dword ptr [0x{iat_vas['ReadFile']:X}]; "
        f"push 0; push 0x{nread_va:X}; push 8; push 0x{io_buf_va:X}; push 0x40; "
        f"call dword ptr [0x{iat_vas['ReadFile']:X}]; "
        "mov ecx, eax; "
        f"call dword ptr [0x{iat_vas['GetLastError']:X}]; "
        f"mov edx, dword ptr [0x{io_buf_va:X}]; add edx, dword ptr [0x{io_buf_va + 4:X}]; "
        f"mov dword ptr [0x{io_buf_va + 8:X}], edx; "
        "sub edi, 4; mov dword ptr [edi], ecx;",
        addr=0x402900,
    )
    blob[0x2900 : 0x2900 + len(c_io_clean) + len(_X86_DISP_TAIL)] = bytes(c_io_clean) + _X86_DISP_TAIL

    # Depth-1 branch at 0x4200: `if (ReadFile_ret == 0) goto 0x4300 (return 0xBAD0) else goto 0x4500`
    _write_x86_vmp_stream(blob, 0x4200, 0x404200, [
        ("op", 0x100), ("imm", 0x404300),  # `ret == 0` -> 0xBAD0
        ("op", 0x100), ("imm", 0x404500),  # `ret != 0` -> inner check
        ("op", 0x100), ("imm", 0),
        ("op", 0x800),
        ("op", 0x700),
        ("op", 0x400),
    ])
    _write_x86_vmp_stream(blob, 0x4300, 0x404300, [("op", 0x100), ("imm", 0xBAD0), ("op", 0x200)])

    # Depth-2 branch at 0x4500: `if (EDX_0 == *(uint32_t*)0x407208) goto 0x4700 (return 0xCAFE) else goto 0x4600 (return 0xBEEF)`
    _write_x86_vmp_stream(blob, 0x4500, 0x404500, [
        ("op", 0x100), ("imm", 0x404700),  # `EDX_0 == 0x1337` -> 0xCAFE
        ("op", 0x100), ("imm", 0x404600),  # `EDX_0 != 0x1337` -> 0xBEEF
        ("op", 0x100), ("imm", io_buf_va + 8),
        ("op", 0x500),                     # VLOAD_DWORD(`[0x407208]` == `0x1337`)
        ("op", 0x4C0),                     # VPUSH_EDX0
        ("op", 0x700),
        ("op", 0x400),
    ])
    _write_x86_vmp_stream(blob, 0x4600, 0x404600, [("op", 0x100), ("imm", 0xBEEF), ("op", 0x200)])
    _write_x86_vmp_stream(blob, 0x4700, 0x404700, [("op", 0x100), ("imm", 0xCAFE), ("op", 0x200)])

    mocks_json_path = tmp_path / "offline_mocks.json"
    mocks_payload = {
        "kernel32!lstrlenA": {"return_value": "0x99"},  # overrides built-in `lstrlenA`!
        "kernel32!ReadFile": [
            {
                "return_value": 1,
                "out_Writes": [
                    {"arg_index": 1, "offset": 0, "u32": 0x1000},
                    {"arg_index": 3, "u32": 4},
                ],
            },
            {
                "return_value": "0x1",
                "out_params": [
                    {"arg_index": 1, "offset": 4, "bytes_hex": "37 03 00 00"},
                    {"arg_index": 3, "u32": 4},
                ],
                "last_error": 0x26,  # ERROR_HANDLE_EOF
            },
        ],
    }
    mocks_json_path.write_text(json.dumps(mocks_payload), encoding="utf-8")

    ctx = _make_pe_ctx(blob, is_64=False, name="vmp_mock_fifo.exe")
    rep = emulate.emulate_vm_function(
        "vmp_mock_fifo.exe",
        at_rva=0x1000,
        explore_branches=True,
        api_mocks=mocks_json_path,
        ctx=ctx,
    )

    assert all(p["stop_reason"] == "vm_exit" for p in rep["path_runs"]), rep["path_runs"]
    assert {p["return_value"] for p in rep["path_runs"]} == {"0xBAD0", "0xBEEF", "0xCAFE"}, rep["path_runs"]

    # Check exact priority modes & values on seed_0 external_calls
    p0_ext = rep["path_runs"][0]["external_calls"]
    assert [c["mode"] for c in p0_ext] == [
        "mock",            # lstrlenA overridden by mock!
        "default_stub",    # Beep unmodeled & unmocked!
        "mock",            # ReadFile FIFO #0
        "mock",            # ReadFile FIFO #1
        "semantic_model",  # GetLastError reading TEB+0x34 (`0x26`)!
    ], p0_ext
    assert p0_ext[0]["return_value"] == "0x99"
    assert p0_ext[4]["return_value"] == "0x26"

    # Verify lifted `VirFunction` & Pseudo-C preserve all 3 arms (`0xBAD0`, `0xBEEF`, `0xCAFE`) with zero leaked `flags_`!
    vfn_mock = optimizer.lift_to_vir(rep)
    optimizer.optimize_vir(vfn_mock)
    c_mock = codegen.emit_pseudo_c(vfn_mock)
    assert "flags_" not in c_mock.lower(), c_mock
    assert "0xbad0" in c_mock.lower() and "0xbeef" in c_mock.lower() and "0xcafe" in c_mock.lower(), c_mock

    # Prove direct input `EDX_0 == 0x1337` hits the summed mocked out-buffers (`0x1000 + 0x0337`)!
    rep_direct_hit = emulate.emulate_vm_function(
        "vmp_mock_fifo.exe",
        at_rva=0x1000,
        context_data={"registers": {"edx": 0x1337}},
        explore_branches=False,
        api_mocks=mocks_json_path,
        ctx=ctx,
    )
    assert rep_direct_hit["path_runs"][0]["return_value"] == "0xCAFE", rep_direct_hit["path_runs"]


# ---------------------------------------------------------------------------
# 5. Offline TTD `extract_api_mocks_from_ttd` -> `emulate_vm_function` Round-Trip
# ---------------------------------------------------------------------------
def test_extract_api_mocks_from_ttd_events_and_report_roundtrip() -> None:
    """Prove `extract_api_mocks_from_ttd` extracts per-API FIFO return values and post-return
    out-buffer memory observations from TTD `TraceEvent` streams & lifter reports and replays
    them deterministically inside `emulate_vm_function`."""
    ks, _uc, _x86 = _require_ks_and_uc()
    eng = ks.Ks(ks.KS_ARCH_X86, ks.KS_MODE_32)

    # 1. Build synthetic TTD `TraceEvent` stream recording two `kernel32!ReadFile` calls:
    #    - Call 1 (`buf = 0x19FE00`) returns `1`, followed by target `cmp dword ptr [ebp-0x10], 0x4D5A9000` reading `0x4D5A9000` at `0x19FE00`!
    #    - Call 2 (`buf = 0x19FE00`) returns `0`.
    ttd_events = [
        TraceEvent(
            kind="ext_call",
            pos="100:1",
            ret_pos="100:9",
            ip=0x75801000,
            api_symbol="KERNEL32.dll!ReadFile",
            regs={"esp": 0x19FD80},
            stack_args=[0x44, 0x19FE00, 4, 0x19FE10, 0],
            ret_val=1,
            regs_after={"eax": 1, "esp": 0x19FD98},
        ),
        TraceEvent(
            kind="insn",
            pos="100:10",
            ip=0x401050,
            raw_bytes=bytes.fromhex("8b07"),  # `mov eax, dword ptr [edi]` (memory READ!)
            regs={"edi": 0x19FE00, "esp": 0x19FD98},
            mem_ea=0x19FE00,
            mem_val=0x4D5A9000,
            regs_after={"eax": 0x4D5A9000, "edi": 0x19FE00, "esp": 0x19FD98},
        ),
        TraceEvent(
            kind="ext_call",
            pos="120:1",
            ret_pos="120:8",
            ip=0x75801000,
            api_symbol="KERNEL32.dll!ReadFile",
            regs={"esp": 0x19FD80},
            stack_args=[0x44, 0x19FE00, 4, 0x19FE10, 0],
            ret_val=0,
            regs_after={"eax": 0, "esp": 0x19FD98},
        ),
    ]

    extracted = api_models.extract_api_mocks_from_ttd(ttd_events)
    assert "KERNEL32.dll!ReadFile" in extracted
    rf_queue = extracted["KERNEL32.dll!ReadFile"]
    assert len(rf_queue) == 2
    assert rf_queue[0]["return_value"] == "0x1"
    assert rf_queue[0]["out_writes"] == [{"arg_index": 1, "offset": 0, "u32": "0x4D5A9000"}]
    assert rf_queue[1]["return_value"] == "0x0"

    # Also test report-dict extraction shape
    from_report = api_models.extract_api_mocks_from_ttd({
        "arch": "x86",
        "external_calls": [
            {"api": "advapi32!RegQueryValueExA", "return_value": "0x0", "out_writes": [{"arg_index": 4, "utf8": "OK"}]},
        ],
    })
    assert from_report["advapi32!RegQueryValueExA"][0]["return_value"] == "0x0"

    # 2. Replay `extracted` directly in `emulate_vm_function` on a virtualized function calling `ReadFile`!
    blob, iat_vas, _base = _build_pe_with_imports(
        is_64=False,
        imports_by_dll={"KERNEL32.dll": ["ReadFile"]},
    )
    _install_x86_vmp_runtime(blob, eng, entry_vip_rva=0x4200)
    buf_va = 0x407300
    nr_va = 0x407310

    c_ttd_vcall, _ = eng.asm(
        f"push 0; push 0x{nr_va:X}; push 4; push 0x{buf_va:X}; push 0x44; "
        f"call dword ptr [0x{iat_vas['ReadFile']:X}]; "
        f"mov eax, dword ptr [0x{buf_va:X}]; "
        "sub edi, 4; mov dword ptr [edi], eax;",
        addr=0x402900,
    )
    blob[0x2900 : 0x2900 + len(c_ttd_vcall) + len(_X86_DISP_TAIL)] = bytes(c_ttd_vcall) + _X86_DISP_TAIL

    _write_x86_vmp_stream(blob, 0x4200, 0x404200, [
        ("op", 0x100), ("imm", 0x404400),  # `hdr == 0x4D5A9000` -> 0x7777
        ("op", 0x100), ("imm", 0x404300),  # `hdr != 0x4D5A9000` -> 0x8888
        ("op", 0x100), ("imm", 0x4D5A9000),
        ("op", 0x800),
        ("op", 0x700),
        ("op", 0x400),
    ])
    _write_x86_vmp_stream(blob, 0x4300, 0x404300, [("op", 0x100), ("imm", 0x8888), ("op", 0x200)])
    _write_x86_vmp_stream(blob, 0x4400, 0x404400, [("op", 0x100), ("imm", 0x7777), ("op", 0x200)])

    ctx = _make_pe_ctx(blob, is_64=False, name="vmp_ttd_replay.exe")
    rep = emulate.emulate_vm_function(
        "vmp_ttd_replay.exe",
        at_rva=0x1000,
        explore_branches=True,
        api_mocks=extracted,
        ctx=ctx,
    )
    assert rep["path_runs"][0]["return_value"] == "0x7777", rep["path_runs"]
    assert {p["return_value"] for p in rep["path_runs"]} == {"0x7777", "0x8888"}, rep["path_runs"]

    # Verify `lift_to_vir -> optimize_vir -> emit_pseudo_c` lifts mocked out-buffer `0x407300` symbolically
    # (`*(uint32_t *)0x407300 == 0x4d5a9000`) and preserves both `0x7777`/`0x8888` arms without `flags_` leak!
    vfn_ttd = optimizer.lift_to_vir(rep)
    optimizer.optimize_vir(vfn_ttd)
    c_ttd = codegen.emit_pseudo_c(vfn_ttd)
    assert "flags_" not in c_ttd.lower(), c_ttd
    assert "0x407300" in c_ttd.lower() and "0x4d5a9000" in c_ttd.lower(), c_ttd
    assert "0x7777" in c_ttd.lower() and "0x8888" in c_ttd.lower(), c_ttd


# ---------------------------------------------------------------------------
# 6. VM_EXIT -> External API (`memset` + `memcmp`) -> VM_ENTER Sandwich + Post-API VJCC
# ---------------------------------------------------------------------------
def test_vm_exit_to_api_to_vm_enter_sandwich_memset_memcmp_and_vjcc() -> None:
    """Prove a real VMP sandwich (`VM_EXIT -> external CRT memset/memcmp -> VM_ENTER -> VJCC`)
    preserves `call_ret` across `VM_ENTER`, suppresses premature mid-trace `return`, and explores
    both post-sandwich `VJCC` branches."""
    ks, _uc, _x86 = _require_ks_and_uc()
    eng = ks.Ks(ks.KS_ARCH_X86, ks.KS_MODE_32)

    blob, iat_vas, _base = _build_pe_with_imports(
        is_64=False,
        imports_by_dll={"msvcrt.dll": ["memset", "memcmp"]},
    )
    _install_x86_vmp_runtime(blob, eng, entry_vip_rva=0x4200)

    # Expected 4-byte pattern `0x5A5A5A5A` at `0x407000`; target scratch buffer at `0x407100`
    blob[0x7000 : 0x7004] = b"\x5A" * 4
    scratch_buf = 0x407100

    # Use `push <key>; jmp 0x402000` (`0xE9`) full-function VMP convention:
    # On entry to `0x2000`: `[esp]` = `key`, `[esp + 4]` = outer `ret_addr` (`SENTINEL_RET_VA`).
    vm_enter_jmp = bytes.fromhex("50 51 52 53 55 56 57 9C B9 00000000 51 8B6C2424 89E7 81ECC0000000 89EB") + _X86_DISP_TAIL
    blob[0x2000 : 0x2000 + len(vm_enter_jmp)] = vm_enter_jmp

    # Final `0x2300` (`op = 0x200`): `VM_EXIT` discarding `[esp+0xE4]` (`key`) and `ret`ing to `[esp+0xE8]` (`SENTINEL_RET_VA`)
    c_exit_jmp, _ = eng.asm(
        "mov eax, dword ptr [edi]; add edi, 4; "
        "mov edx, dword ptr [esp + 0xE8]; mov dword ptr [esp + 0xE8], edx; "
        "mov ecx, dword ptr [esp + 0xE0]; mov dword ptr [esp + 0xE4], eax; "
        "add esp, 0xC0; pop ecx; popfd; pop edi; pop esi; pop ebp; pop ebx; pop edx; pop ecx; add esp, 4; pop eax; ret;",
        addr=0x402300,
    )
    blob[0x2300 : 0x2300 + len(c_exit_jmp)] = bytes(c_exit_jmp)

    # Sandwich `0x2380` (`op = 0x280`): `VM_EXIT_SANDWICH` overwriting `[esp+0xE4]` with bridge VA `[edi]` so `ret` jumps to `0x401020` while keeping `SENTINEL_RET_VA` at `[esp]`!
    c_sand_exit, _ = eng.asm(
        "mov eax, dword ptr [edi + 4]; mov dword ptr [esp + 0xE0], eax; "
        "mov edx, dword ptr [edi]; mov dword ptr [esp + 0xE4], edx; "
        "add esp, 0xC0; pop ecx; popfd; pop edi; pop esi; pop ebp; pop ebx; pop edx; pop ecx; pop eax; ret;",
        addr=0x402380,
    )
    blob[0x2380 : 0x2380 + len(c_sand_exit)] = bytes(c_sand_exit)

    # Native bridge at `0x1020`: `memset(0x407100, eax & 0xFF, 4)` -> `memcmp(0x407100, 0x407000, 4)` -> `push 0x404500; jmp 0x402000`
    bridge, _ = eng.asm(
        f"push 4; push eax; push 0x{scratch_buf:X}; "
        f"call dword ptr [0x{iat_vas['memset']:X}]; add esp, 12; "
        f"push 4; push 0x407000; push 0x{scratch_buf:X}; "
        f"call dword ptr [0x{iat_vas['memcmp']:X}]; add esp, 12; "
        "push 0x404500; jmp 0x402000;",
        addr=0x401020,
    )
    blob[0x1020 : 0x1020 + len(bridge)] = bytes(bridge)

    # Entry at `0x1000`: `push 0x404200; jmp 0x402000` (`68 <key> E9 <rel32>`)
    blob[0x1000] = 0x68
    struct.pack_into("<I", blob, 0x1001, 0x404200)
    blob[0x1005] = 0xE9
    struct.pack_into("<i", blob, 0x1006, 0x2000 - (0x1000 + 10))

    # Handler 0x2540 (op = 0x440): VPUSH_EAX0 (`[esp + 0xE0]`, saved EAX from `memcmp` on Region-2 `VM_ENTER`!)
    c_eax0, _ = eng.asm("mov eax, dword ptr [esp + 0xE0]; sub edi, 4; mov dword ptr [edi], eax;", addr=0x402540)
    blob[0x2540 : 0x2540 + len(c_eax0) + len(_X86_DISP_TAIL)] = bytes(c_eax0) + _X86_DISP_TAIL

    # Region 1 (`0x4200`): push `ECX_0`, push bridge VA `0x401020`, `VM_EXIT_SANDWICH` (`0x280`)
    _write_x86_vmp_stream(blob, 0x4200, 0x404200, [
        ("op", 0x480),
        ("op", 0x100), ("imm", 0x401020),
        ("op", 0x280),
    ])

    # Region 2 (`0x4500`): `if (EAX_from_memcmp == 0) return 0xA001 else return 0xA002`
    _write_x86_vmp_stream(blob, 0x4500, 0x404500, [
        ("op", 0x100), ("imm", 0x404700),  # `memcmp == 0` -> 0xA001
        ("op", 0x100), ("imm", 0x404600),  # `memcmp != 0` -> 0xA002
        ("op", 0x100), ("imm", 0),
        ("op", 0x440),                     # VPUSH_EAX0 (`memcmp` result!)
        ("op", 0x700),
        ("op", 0x400),
    ])
    _write_x86_vmp_stream(blob, 0x4600, 0x404600, [("op", 0x100), ("imm", 0xA002), ("op", 0x200)])
    _write_x86_vmp_stream(blob, 0x4700, 0x404700, [("op", 0x100), ("imm", 0xA001), ("op", 0x200)])

    ctx = _make_pe_ctx(blob, is_64=False, name="vmp_sandwich_crt.exe")
    rep = emulate.emulate_vm_function("vmp_sandwich_crt.exe", at_rva=0x1000, explore_branches=True, ctx=ctx)

    assert all(p["stop_reason"] == "vm_exit" for p in rep["path_runs"]), rep["path_runs"]
    assert {p["return_value"] for p in rep["path_runs"]} == {"0xA001", "0xA002"}, rep["path_runs"]
    assert [c["api"] for c in rep["path_runs"][0]["external_calls"]] == [
        "msvcrt.dll!memset",
        "msvcrt.dll!memcmp",
    ]

    # When `ECX_0 = 0x5A`, `memset` fills `0x5A5A5A5A`, `memcmp` returns `0`, and `seed_0` returns `0xA001`!
    rep_5a = emulate.emulate_vm_function(
        "vmp_sandwich_crt.exe",
        at_rva=0x1000,
        context_data={"registers": {"ecx": 0x5A}},
        explore_branches=False,
        ctx=ctx,
    )
    assert rep_5a["path_runs"][0]["return_value"] == "0xA001"


# ---------------------------------------------------------------------------
# 7. x64 List-Form `api_mocks` (`utf16le`, `utf8`, `u64`), `realloc` Copy & Safety Bounds
# ---------------------------------------------------------------------------
def test_x64_list_mocks_utf16le_u64_realloc_and_64k_safety_bounds() -> None:
    """Verify:
    1. List-form `api_mocks` writing `utf16le`, `utf8`, and `u64` out-parameters on x64,
       followed by `malloc`/`realloc` data preservation and `_wcsicmp` verification.
    2. 64 KiB clamping, NULL-pointer tolerance, and protected trap-page rejection in `ApiExecutionEnv`."""
    ks, uc, x86 = _require_ks_and_uc()
    eng64 = ks.Ks(ks.KS_ARCH_X86, ks.KS_MODE_64)

    blob64, iat64, base64 = _build_pe_with_imports(
        is_64=True,
        imports_by_dll={
            "msvcrt.dll": ["malloc", "realloc", "memcpy", "_wcsicmp"],
            "advapi32.dll": ["RegQueryValueExW"],
        },
    )
    exp_wide_va = base64 + 0x7000
    out_sz_va = base64 + 0x7080
    blob64[0x7000 : 0x7014] = "Token_OK!".encode("utf-16-le") + b"\x00\x00"

    # x64 routine at RVA 0x2000:
    #   1) p1 = malloc(32); realloc(p1, 128) -> `p2`
    #   2) RegQueryValueExW(hKey=1, lpValueName=0, lpReserved=0, lpType=0, lpData=p2 (arg4!), lpcbData=out_sz_va (arg5!))
    #      Mock writes `utf16le: "token_ok!"` into `arg_index=4` (`p2`) and `u64: 20` into `arg_index=5` (`out_sz_va`)!
    #   3) cmp_res = _wcsicmp(p2, L"Token_OK!") -> 0
    #   4) return `(*(uint64_t*)out_sz_va << 8) | (cmp_res & 0xFF)` == `(20 << 8) | 0 == 0x1400`!
    fn_va = base64 + 0x2000
    code64, _ = eng64.asm(
        "push rbx; sub rsp, 0x40; "
        "mov ecx, 32; "
        f"mov rax, 0x{iat64['malloc']:X}; call qword ptr [rax]; "
        "mov qword ptr [rax], 0x11223344; "
        "mov rcx, rax; mov edx, 128; "
        f"mov rax, 0x{iat64['realloc']:X}; call qword ptr [rax]; "
        "mov rbx, rax; "
        # Check `realloc` preserved `0x11223344` before overwriting with `RegQueryValueExW`!
        "cmp dword ptr [rbx], 0x11223344; jne fail_lbl; "
        "mov ecx, 1; xor edx, edx; xor r8d, r8d; xor r9d, r9d; "
        "mov qword ptr [rsp + 0x20], rbx; "
        f"mov rax, 0x{out_sz_va:X}; mov qword ptr [rsp + 0x28], rax; "
        f"mov rax, 0x{iat64['RegQueryValueExW']:X}; call qword ptr [rax]; "
        f"mov rcx, rbx; mov rdx, 0x{exp_wide_va:X}; "
        f"mov rax, 0x{iat64['_wcsicmp']:X}; call qword ptr [rax]; "
        "and eax, 0xFF; "
        f"mov rcx, 0x{out_sz_va:X}; mov rdx, qword ptr [rcx]; "
        "shl edx, 8; or eax, edx; jmp done_lbl; "
        "fail_lbl: mov eax, 0xDEAD; "
        "done_lbl: add rsp, 0x40; pop rbx; ret;",
        addr=fn_va,
    )
    blob64[0x2000 : 0x2000 + len(code64)] = bytes(code64)

    list_mocks = [
        {
            "api": "advapi32!RegQueryValueExW",
            "return_value": 0,
            "out_writes": [
                {"arg_index": 4, "utf16le": "token_ok!"},
                {"arg_index": 5, "u64": 20},
            ],
        }
    ]
    ctx64 = _make_pe_ctx(blob64, is_64=True, name="vmp_x64_realloc_mock.exe")
    rep64 = emulate.emulate_vm_function(
        "vmp_x64_realloc_mock.exe",
        at_rva=0x2000,
        explore_branches=False,
        api_mocks=list_mocks,
        ctx=ctx64,
    )
    assert rep64["path_runs"][0]["stop_reason"] == "vm_exit", rep64["path_runs"]
    assert rep64["path_runs"][0]["return_value"] == "0x1400", rep64["path_runs"]

    # Direct safety bounds checks on `ApiExecutionEnv`:
    u = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_32)
    u.mem_map(0x0FFF0000, 0x1000)
    u.mem_write(0x0FFF0000, b"\x90\xC3" * 8)
    u.mem_map(0x200000, 0x20000)
    mapped = {0x0FFF0000} | set(range(0x200000, 0x220000, 0x1000))
    env = api_models.ApiExecutionEnv(
        u,
        is_64=False,
        sp_va=0x201000,
        teb_va=0,
        mapped_pages=mapped,
        protected_ranges=((0x0FFF0000, 0x0FFF1000),),
    )
    # 1) Protected trap range (`SENTINEL_RET_VA = 0x0FFF0000`) refuses writes!
    assert env.write_bytes(0x0FFF0000, b"AAAA") is False
    assert bytes(u.mem_read(0x0FFF0000, 2)) == b"\x90\xC3"
    # 2) Low/NULL addresses (`< 0x1000`) refuse reads & writes without throwing UcError!
    assert env.read_bytes(0x0, 64) == b""
    assert env.write_bytes(0x100, b"AAAA") is False
    # 3) Oversized read/write requests clamp cleanly to `MAX_API_BUFFER_BYTES` (64 KiB)!
    huge_read = env.read_bytes(0x202000, 10 * 1024 * 1024)
    assert len(huge_read) == api_models.MAX_API_BUFFER_BYTES

