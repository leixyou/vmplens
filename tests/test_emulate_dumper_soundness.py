"""Wave 3b Soundness Regression Tests: Emulate, Minidump, WOW64, Heaven's Gate & Dumper (v1.16)."""

from __future__ import annotations

import struct
import tempfile
from pathlib import Path

from vmplens import core, dumper, emulate, namer


def _build_mdmp_bytes(
    *,
    proc_arch: int = 9,
    ctx_blob: bytes,
    teb_va: int = 0,
    mem_ranges: list[tuple[int, bytes]] | None = None,
) -> bytes:
    """Construct a minimal valid Windows `MDMP` minidump buffer."""
    mem_ranges = list(mem_ranges or [])
    # Header (32B) + 3 directory entries (36B) = 68B
    buf = bytearray(0x80)
    # SystemInfoStream (7)
    sys_rva = len(buf)
    sys_stream = bytearray(56)
    struct.pack_into("<H", sys_stream, 0, proc_arch)
    buf.extend(sys_stream)

    # Thread context blob
    ctx_rva = len(buf)
    buf.extend(ctx_blob)

    # ThreadListStream (3): 4B count + 48B MINIDUMP_THREAD
    thr_rva = len(buf)
    thr_stream = bytearray(4 + 48)
    struct.pack_into("<I", thr_stream, 0, 1)
    # tid, susp, prio_c, prio, teb, stack_start, stack_sz, stack_rva, ctx_sz, ctx_rva
    struct.pack_into(
        "<IIIIQQIIII",
        thr_stream,
        4,
        0x1234,
        0,
        0,
        0,
        teb_va,
        0,
        0,
        0,
        len(ctx_blob),
        ctx_rva,
    )
    buf.extend(thr_stream)

    # MemoryListStream (5)
    data_rvas: list[int] = []
    for _va, blob in mem_ranges:
        data_rvas.append(len(buf))
        buf.extend(blob)
    mem_rva = len(buf)
    mem_stream = bytearray(4 + 16 * len(mem_ranges))
    struct.pack_into("<I", mem_stream, 0, len(mem_ranges))
    for i, ((va, blob), drva) in enumerate(zip(mem_ranges, data_rvas)):
        struct.pack_into("<QII", mem_stream, 4 + i * 16, va, len(blob), drva)
    buf.extend(mem_stream)

    # Fill header & directory at 0x20
    struct.pack_into("<4sIII", buf, 0, b"MDMP", 0xA793, 3, 0x20)
    struct.pack_into("<III", buf, 0x20, 7, len(sys_stream), sys_rva)
    struct.pack_into("<III", buf, 0x2C, 3, len(thr_stream), thr_rva)
    struct.pack_into("<III", buf, 0x38, 5, len(mem_stream), mem_rva)
    return bytes(buf)


def test_emulate_f13_context_amd64_flags_at_offset_0x30_and_mmap_load() -> None:
    # Real Windows CONTEXT_AMD64 has P1Home=0 at offset 0x00 and ContextFlags=0x0010001F at offset 0x30!
    ctx64 = bytearray(0x4D0)
    struct.pack_into("<I", ctx64, 0x30, 0x0010001F)  # CONTEXT_AMD64 | CONTEXT_FULL
    struct.pack_into("<Q", ctx64, 0x78, 0x1122334455667788)  # RAX
    struct.pack_into("<Q", ctx64, 0x98, 0x000000A000100000)  # RSP
    struct.pack_into("<Q", ctx64, 0xF8, 0x00007FF700001234)  # RIP
    struct.pack_into("<H", ctx64, 0x38, 0x33)  # CS

    arch, regs = emulate._parse_context_blob(bytes(ctx64[:0x110]), core.Arch.X86)
    assert arch is core.Arch.X64, arch
    assert regs["rax"] == 0x1122334455667788
    assert regs["rip"] == 0x00007FF700001234
    assert regs["cs"] == 0x33

    # Also test mmap-based `load_minidump_context` from an on-disk `.dmp` file!
    dmp_bytes = _build_mdmp_bytes(proc_arch=9, ctx_blob=bytes(ctx64))
    with tempfile.TemporaryDirectory(prefix="vmplens_dmp_") as td:
        dp = Path(td) / "crash.dmp"
        dp.write_bytes(dmp_bytes)
        mdmp = emulate.load_minidump_context(dp)
        assert mdmp.arch is core.Arch.X64
        assert mdmp.registers["rax"] == 0x1122334455667788
        assert mdmp.registers["rip"] == 0x00007FF700001234


def test_emulate_f14_wow64_64bit_tls1_and_high_page_filter_and_trap_protection() -> None:
    # 1. WOW64 `TEB64.TlsSlots[1]` pointing above 4 GiB (`0x00000001_20000000`) MUST recover 32-bit guest context!
    teb64_va = 0x00000000_00300000
    wow_ptr = 0x00000001_20000000
    teb_page = bytearray(0x2000)
    struct.pack_into("<Q", teb_page, 0x1488, wow_ptr)

    wow_blob = bytearray(0x300)
    struct.pack_into("<I", wow_blob, 4 + 0x00, 0x0001003F)  # CONTEXT_i386 | CONTEXT_FULL
    struct.pack_into("<I", wow_blob, 4 + 0xB0, 0xCAFEBABE)  # EAX
    struct.pack_into("<I", wow_blob, 4 + 0xB8, 0x00401234)  # EIP
    struct.pack_into("<I", wow_blob, 4 + 0xC4, 0x0019FF00)  # ESP

    ctx64 = bytearray(0x4D0)
    struct.pack_into("<I", ctx64, 0x30, 0x0010001F)
    struct.pack_into("<Q", ctx64, 0xF8, 0x00007FF800001000)

    dmp = _build_mdmp_bytes(
        proc_arch=9,
        ctx_blob=bytes(ctx64),
        teb_va=teb64_va,
        mem_ranges=[(teb64_va, bytes(teb_page)), (wow_ptr, bytes(wow_blob))],
    )
    mdmp = emulate.load_minidump_context(dmp)
    assert mdmp.arch is core.Arch.X86, mdmp
    assert mdmp.registers["eax"] == 0xCAFEBABE
    assert mdmp.registers["eip"] == 0x00401234

    # 2. `_filter_minidump_ranges_for_sandbox`: drops >=4GiB ranges in 32-bit mode & carves around `GDT_VA` / `SENTINEL_RET_VA`!
    raw_ranges = [
        (0x00007FF8_00000000, b"\xAA" * 0x1000),              # 64-bit host page -> must be dropped for x86!
        (emulate.GDT_VA - 0x1000, b"\x11" * 0x1000 + b"\x22" * 0x1000 + b"\x33" * 0x1000),  # spans GDT_VA!
        (emulate.SENTINEL_RET_VA, b"\x44" * 0x1000),          # exact sentinel page -> must be dropped!
        (0x00500000, b"\x55" * 0x1000),                       # normal 32-bit heap page -> kept!
    ]
    safe32 = emulate._filter_minidump_ranges_for_sandbox(raw_ranges, is_64=False)
    for va, blob in safe32:
        assert va + len(blob) <= 0xFFFFF000, f"64-bit range leaked into 32-bit sandbox: 0x{va:X}"
        assert not (va < emulate.GDT_VA + 0x1000 and emulate.GDT_VA < va + len(blob)), "GDT_VA overwritten!"
        assert not (va < emulate.SENTINEL_RET_VA + 0x1000 and emulate.SENTINEL_RET_VA < va + len(blob)), "SENTINEL overwritten!"
    # Left and right slices around GDT_VA plus normal 0x500000 page survive
    va_map = {va: blob for va, blob in safe32}
    assert va_map[emulate.GDT_VA - 0x1000] == b"\x11" * 0x1000
    assert va_map[emulate.GDT_VA + 0x1000] == b"\x33" * 0x1000
    assert va_map[0x00500000] == b"\x55" * 0x1000


def test_emulate_f15_f16_code_fetch_guard_range_check_and_retfq_16b_decode() -> None:
    # F15: NULL / low-page / non-canonical code fetch MUST be rejected (never turned into `ext_0x0`!)
    assert emulate._is_valid_code_fetch_va(0x0, is_64=False) is False
    assert emulate._is_valid_code_fetch_va(0x1234, is_64=False) is False
    assert emulate._is_valid_code_fetch_va(0x76123456, is_64=False) is True
    assert emulate._is_valid_code_fetch_va(0x00008000_00000000, is_64=True) is False  # non-canonical hole!
    assert emulate._is_valid_code_fetch_va(0x00007FF8_12345678, is_64=True) is True

    # Cross-page mapped check catches partial boundary overlaps
    mapped = {0x50000000}
    assert emulate._is_range_mapped(mapped, 0x50000FFE, 4) is False
    mapped.add(0x50001000)
    assert emulate._is_range_mapped(mapped, 0x50000FFE, 4) is True

    # F17: Heaven's Gate `48 CB` (`retfq`) pops 16 bytes `<QQ`, `48 CA 08 00` advances RSP by 24, `CA 04 00` by 12!
    stk16 = struct.pack("<QQ", 0x00401234, 0x23)
    assert emulate._decode_retf64_frame(b"\x48\xcb\x90\x90", stk16) == (0x00401234, 0x23, 16)
    assert emulate._decode_retf64_frame(b"\x48\xca\x08\x00", stk16) == (0x00401234, 0x23, 24)
    stk8 = struct.pack("<II", 0x00405678, 0x23)
    assert emulate._decode_retf64_frame(b"\xcb\x90\x90\x90", stk8) == (0x00405678, 0x23, 8)
    assert emulate._decode_retf64_frame(b"\xca\x04\x00\x90", stk8) == (0x00405678, 0x23, 12)


def test_emulate_f18_f19_model_to_overrides_inplace_patch_and_ssn_cache_isolation() -> None:
    # F18: Patching `Mem32[(ECX_0 + 0x10)] = 0x12345678` inside an existing 8KB page MUST patch in-place!
    base_page = bytearray(b"\xAA" * 0x2000)
    base_mem = {emulate.ARG_ARENA_BASE: bytes(base_page)}
    r_ov, m_ov = emulate._apply_model_to_overrides(
        {"Mem32[(ECX_0 + 0x10)]": "0x12345678", "EDX_0": "0x99"},
        {},
        base_mem,
        core.Arch.X86,
    )
    assert r_ov["edx_0"] == 0x99
    # Still ONE 8KB page entry, NOT a separate conflicting small key!
    assert list(m_ov.keys()) == [emulate.ARG_ARENA_BASE]
    patched_page = m_ov[emulate.ARG_ARENA_BASE]
    assert len(patched_page) == 0x2000
    assert struct.unpack_from("<I", patched_page, 0x10)[0] == 0x12345678
    assert patched_page[0:0x10] == b"\xAA" * 0x10
    assert patched_page[0x14:0x20] == b"\xAA" * 0x0C

    # F19: `_SSN_CACHE` keys include `(arch, ntdll_path, mtime)` instead of just `arch`
    auth = namer.SymbolAuthority(arch=core.Arch.X86)
    ssn1 = emulate._get_ntdll_ssn_map(auth, core.Arch.X86)
    assert ssn1.get(0x0019) == "NtQueryInformationProcess"
    assert all(isinstance(k, tuple) and len(k) == 3 for k in emulate._SSN_CACHE.keys())


def test_dumper_pe_header_repair_handles_headers_over_4kb() -> None:
    # Verify `_has_valid_pe_header` rejects truncated/zeroed headers and repairs headers > 0x1000
    from tests.test_smoke import _build_minimal_pe_bytes

    disk_pe = _build_minimal_pe_bytes(arch_x64=True, text_code=b"\x90" * 32)
    assert dumper._has_valid_pe_header(disk_pe) is True
    assert dumper._has_valid_pe_header(b"\x00" * 0x200) is False

    # Wiped runtime buffer -> `repair_and_rebase_pe_header` restores header and updates 64-bit ImageBase!
    rt_buf = bytearray(0x4000)
    rt_buf[0x1000:0x1020] = b"\x90" * 32
    res = dumper.repair_and_rebase_pe_header(rt_buf, 0x00007FF7_12340000, disk_pe)
    assert res["header_repaired"] is True and res["imagebase_updated"] is True
    assert dumper._has_valid_pe_header(bytes(rt_buf)) is True
    e_lfanew = struct.unpack_from("<I", rt_buf, 0x3C)[0]
    assert struct.unpack_from("<Q", rt_buf, e_lfanew + 24 + 24)[0] == 0x00007FF7_12340000
