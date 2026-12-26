"""Version-isolated non-regression test matrix for VMPLens v1.4+.

Ensures every supported VMProtect generation (1.x/2.x Classic, 3.0–3.3 Advanced,
3.5–3.7 Hardened x86/x64, 3.8–3.11+ TableRel x86/x64, and Generic/Synthetic)
remains cleanly isolated via ``vmplens.profiles.VmpVersionProfile`` so adding or
tuning heuristics for newer versions never regresses older versions.
"""

from __future__ import annotations

import dataclasses
import struct
import sys
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from vmplens import codegen, core, correlate, devirt, optimizer, profiles, semantics, vmt


def _sec(name: str, va: int, vsize: int, rawsize: int, characteristics: int) -> core.Section:
    return core.Section(name=name, va=va, vsize=vsize, rawptr=0, rawsize=rawsize, characteristics=characteristics)


def _make_sample(
    sections: list[core.Section],
    *,
    arch: core.Arch = core.Arch.X86,
    base: int | None = None,
    name: str = "synthetic.exe",
) -> core.SampleIdentity:
    if base is None:
        base = 0x140000000 if arch is core.Arch.X64 else 0x400000
    return core.SampleIdentity(
        path=Path(name),
        sha256="0" * 64,
        size=sum(s.raw_size for s in sections) + 0x400,
        base=base,
        sections=tuple(sections),
        arch=arch,
        headers_size=0x400,
    )


def _put(buf: bytearray, rva: int, data: bytes) -> None:
    buf[rva : rva + len(data)] = data


def test_profiles_are_frozen_and_isolated() -> None:
    gens = list(profiles.VmpGeneration)
    assert len(gens) == 5, f"Expected 5 generations, got {gens}"
    for g in gens:
        p = profiles.get_profile(g)
        assert dataclasses.is_dataclass(p)
        try:
            setattr(p, "display_name", "mutated")
            raise AssertionError(f"Profile {p.generation} must be frozen")
        except dataclasses.FrozenInstanceError:
            pass
    # Only VMP 3.8+ allows non-NOP callsite trailers (`E8 <rel32> C3`) by default
    assert profiles.get_profile(profiles.VmpGeneration.VMP_38_PLUS_TABLE_REL).allow_non_nop_callsite_trailer is True
    assert profiles.get_profile(profiles.VmpGeneration.VMP_1X_2X_CLASSIC).allow_non_nop_callsite_trailer is False
    assert profiles.get_profile(profiles.VmpGeneration.VMP_30_33_ADVANCED).allow_non_nop_callsite_trailer is False
    assert profiles.get_profile(profiles.VmpGeneration.VMP_35_37_HARDENED).allow_non_nop_callsite_trailer is False


def test_profile_vmp2x_classic_unpacked() -> None:
    secs = [
        _sec(".text", 0x1000, 0x4000, 0x4000, 0x60000020),
        _sec(".rdata", 0x5000, 0x2000, 0x2000, 0x40000040),
        _sec(".vmp0", 0x10000, 0x1000, 0x200, 0x60000020),
        _sec(".vmp1", 0x11000, 0x1000, 0x200, 0x60000020),
        _sec(".vmp2", 0x12000, 0x60000, 0x60000, 0xE0000060),
    ]
    sample = _make_sample(secs, arch=core.Arch.X86)
    fp = core.detect(sample)
    assert fp.is_vmp is True, f"VMP 2.x unpacked binary must be detected: {fp}"
    assert "vmp_named_raw_body" in fp.signals
    prof, ev = profiles.classify_vmp_version(
        sample,
        mechanisms={"M2_vm_architecture": {"dominant_type": "vtClassic", "vtClassic_count": 1, "vtAdvanced_count": 0}},
    )
    assert prof.generation == profiles.VmpGeneration.VMP_1X_2X_CLASSIC, f"Expected 2.x classic, got {prof} ({ev})"


def test_profile_vmp30_33_advanced_x86() -> None:
    secs = [
        _sec(".text", 0x1000, 0x10000, 0, 0x60000020),
        _sec(".rdata", 0x11000, 0x4000, 0, 0x40000040),
        _sec(".vmp0", 0x20000, 0x200000, 0, 0xE0000060),
        _sec(".vmp1", 0x220000, 0x500000, 0x500000, 0xE0000060),
    ]
    sample = _make_sample(secs, arch=core.Arch.X86)
    prof, ev = profiles.classify_vmp_version(
        sample,
        mechanisms={
            "M2_vm_architecture": {"dominant_type": "vtAdvanced", "vtAdvanced_count": 2},
            "M9_syscall_and_heavens_gate": {"syscall_count": 0, "heavens_gate_0x33_count": 0},
        },
    )
    assert prof.generation == profiles.VmpGeneration.VMP_30_33_ADVANCED, f"Expected 3.0-3.3 advanced, got {prof} ({ev})"


def test_profile_vmp35_37_hardened_x64_movabs_and_riz() -> None:
    secs = [
        _sec(".text", 0x1000, 0x10000, 0, 0x60000020),
        _sec(".vmp0", 0x20000, 0x40000, 0, 0xE0000060),
        _sec(".vmp1", 0x60000, 0x200000, 0x200000, 0xE0000060),
    ]
    base = 0x140000000
    sample = _make_sample(secs, arch=core.Arch.X64, base=base)
    prof, _ = profiles.classify_vmp_version(
        sample,
        mechanisms={
            "M2_vm_architecture": {"dominant_type": "vtAdvanced", "vtAdvanced_count": 2},
            "M9_syscall_and_heavens_gate": {"syscall_count": 2, "heavens_gate_0x33_count": 0},
        },
    )
    assert prof.generation == profiles.VmpGeneration.VMP_35_37_HARDENED

    # Synthetic x64 VM_ENTER using `movabs` + `mov r9d, dword ptr [rbp + riz]` (`44 8B 4C 25 00`)
    buf = bytearray(0x70000)
    enter_rva = 0x21000
    vip_rva = 0x24000
    h1_rva = 0x22000
    # Place 4-byte displacement at `vip_rva - 4`: `delta = h1_rva - (enter_rva + offset_after_lea)`
    code = bytearray()
    code += b"\x53\x51\x52\x56\x57\x55\x41\x50"                      # push regs
    code += b"\x48\xb8" + struct.pack("<Q", 0)                        # movabs rax, 0 (aslr_delta=0)
    code += b"\x50"                                                   # push rax
    code += b"\x48\x8b\x6c\x24\x48"                                   # mov rbp, [rsp+0x48] (key after 8 pushes + retaddr)
    code += b"\x48\x89\xe7"                                           # mov rdi, rsp (vsp=rdi)
    code += b"\x48\x81\xec\x40\x01\x00\x00"                           # sub rsp, 0x140
    code += b"\x48\x8b\x75\x00" if False else b""
    code += b"\x48\x89\xee"                                           # mov rsi, rbp (crypt=rsi)
    code += b"\x48\x8d\x1d\xf9\xff\xff\xff"                           # lea rbx, [rip-7] -> va of lea itself!
    lea_offset = len(code) - 7
    lea_va = base + enter_rva + lea_offset
    code += b"\x48\x83\xed\x04"                                       # sub rbp, 4 (backward VIP)
    code += b"\x44\x8b\x4c\x25\x00"                                   # mov r9d, dword ptr [rbp + riz]
    code += b"\x4d\x63\xc9"                                           # movsxd r9, r9d
    code += b"\x4c\x01\xcb"                                           # add rbx, r9
    code += b"\xff\xe3"                                               # jmp rbx
    _put(buf, enter_rva, bytes(code))
    delta = (base + h1_rva) - lea_va
    _put(buf, vip_rva - 4, struct.pack("<i", delta))
    _put(buf, h1_rva, b"\x90\xc3")

    img = core.BytesImage(bytes(buf), base)
    # Key pushed on stack = `base + vip_rva`? `push imm32` holds `vip_rva`, add `movabs rbp, base`?
    # Simpler: put `base` at key_val -> Wait: x64 key is sign-extended 32-bit, so test with low base `0x400000`!
    sample_low = _make_sample(secs, arch=core.Arch.X64, base=0x400000)
    lea_va_low = 0x400000 + enter_rva + lea_offset
    delta_low = (0x400000 + h1_rva) - lea_va_low
    _put(buf, vip_rva - 4, struct.pack("<i", delta_low))
    img_low = core.BytesImage(bytes(buf), 0x400000)

    info = semantics.analyze_vm_entry(
        img_low, sample_low, enter_rva, pushed_key=0x400000 + vip_rva, arch_override=core.Arch.X64, transfer="call"
    )
    assert info["vm_architecture"] == "vtAdvanced", info
    assert info["backward_direction"] is True, info
    assert info["initial_vip_rva"] == f"0x{vip_rva:X}", info
    assert info["first_handler_rva"] == f"0x{h1_rva:X}", info


def test_profile_vmp38_plus_tablerel_x86_x64_and_stub() -> None:
    # 1. Version classification (3-section layout: `.vmp0` raw=0, tiny `.vmp1`, packed `.vmp2`)
    secs_x86 = [
        _sec(".text", 0x1000, 0x8000, 0, 0x60000020),
        _sec(".vmp0", 0x20000, 0x40000, 0, 0xE0000060),
        _sec(".vmp1", 0x60000, 0x48, 0x200, 0x60000020),
        _sec(".vmp2", 0x61000, 0x40000, 0x40000, 0xE0000060),
    ]
    base32 = 0x400000
    sample32 = _make_sample(secs_x86, arch=core.Arch.X86, base=base32)
    prof32, _ = profiles.classify_vmp_version(sample32)
    assert prof32.generation == profiles.VmpGeneration.VMP_38_PLUS_TABLE_REL

    # 2. Synthetic VMP 3.11 x86 `vtTableRel` VM_ENTER (`lea ebp, [esp-4]; add esi, eax; lea edx, [table]; add edx, [edx+ecx*4]; push edx; ret`)
    buf = bytearray(0xA5000)
    enter_rva = 0x22000
    vip_rva = 0x25000
    table_rva = 0x26000
    h1_rva = 0x27000
    opcode_idx = 0x12
    buf[vip_rva] = opcode_idx
    struct.pack_into("<i", buf, table_rva + opcode_idx * 4, h1_rva - table_rva)
    _put(buf, h1_rva, b"\x90\xc3")

    code = bytearray()
    code += b"\x50\x53\x51\x52"                                       # push eax, ebx, ecx, edx
    code += b"\x8b\x74\x24\x14"                                       # mov esi, [esp+0x14] (pushed_key)
    code += b"\xb8" + struct.pack("<I", base32)                       # mov eax, 0x400000
    code += b"\x8d\x6c\x24\xfc"                                       # lea ebp, [esp-4] (vsp=ebp)
    code += b"\x01\xc6"                                               # add esi, eax (esi = 0x400000 + vip_rva)
    code += b"\x8d\x95\x40\xff\xff\xff"                               # lea edx, [ebp-0xC0]
    code += b"\x89\xd4"                                               # mov esp, edx
    code += b"\x0f\xb6\x0e"                                           # movzx ecx, byte ptr [esi]
    code += b"\x83\xc6\x01"                                           # add esi, 1
    code += b"\x8d\x15" + struct.pack("<I", base32 + table_rva)       # lea edx, [table_va]
    code += b"\x03\x14\x8a"                                           # add edx, dword ptr [edx + ecx*4]
    code += b"\x52\xc3"                                               # push edx; ret
    _put(buf, enter_rva, bytes(code))

    img32 = core.BytesImage(bytes(buf), base32)
    info32 = semantics.analyze_vm_entry(
        img32, sample32, enter_rva, pushed_key=vip_rva, arch_override=core.Arch.X86, transfer="call"
    )
    assert info32["vm_architecture"] == "vtTableRel", info32
    assert info32["pcode_reg"] == "esi", info32
    assert info32["vsp_reg"] == "ebp", info32
    assert info32["backward_direction"] is False, info32
    assert info32["initial_vip_rva"] == f"0x{vip_rva:X}", info32
    assert info32["first_handler_rva"] == f"0x{h1_rva:X}", info32

    # 3. Synthetic VMP 3.11 x86 import stub (`E8 <rel32> C3` + registerless `lea eax, [slot_va]`)
    stub_rva = 0x28000
    slot_rva = 0x29000
    api_target = 0x76543210
    key_add = 0x11223344
    struct.pack_into("<I", buf, slot_rva, (api_target - key_add) & 0xFFFFFFFF)
    stub = bytearray()
    stub += b"\x50"                                                   # push eax
    stub += b"\x8b\x44\x24\x04"                                       # mov eax, [esp+4] (retaddr)
    stub += b"\x8d\x40\x01"                                           # lea eax, [eax+1] (skip trailing C3!)
    stub += b"\x89\x44\x24\x04"                                       # mov [esp+4], eax
    stub += b"\x8d\x05" + struct.pack("<I", base32 + slot_rva)        # lea eax, [slot_va]
    stub += b"\x8b\x00"                                               # mov eax, [eax]
    stub += b"\x8d\x80" + struct.pack("<I", key_add)                  # lea eax, [eax + key_add]
    stub += b"\x87\x04\x24"                                           # xchg [esp], eax
    stub += b"\xc3"                                                   # ret
    _put(buf, stub_rva, bytes(stub))
    img32_s = core.BytesImage(bytes(buf), base32)
    res_stub = semantics.resolve_stub_chain(img32_s, sample32, stub_rva)
    assert res_stub.resolved is True, res_stub
    assert res_stub.stub_type == "CALL_STUB", res_stub
    assert res_stub.target_va == api_target, res_stub
    assert res_stub.retaddr_delta == 1, res_stub

    # 4. Synthetic VMP 3.10/3.11 x64 `vtTableRel` VM_ENTER (`movsxd r10, [r11+rdx*4]; add r10, r11; jmp r10`)
    base64 = 0x400000
    sample64 = _make_sample(secs_x86, arch=core.Arch.X64, base=base64)
    buf64 = bytearray(0xA5000)
    buf64[vip_rva] = opcode_idx
    struct.pack_into("<i", buf64, table_rva + opcode_idx * 4, h1_rva - table_rva)
    _put(buf64, h1_rva, b"\x90\xc3")
    c64 = bytearray()
    c64 += b"\x50\x53\x51\x52"                                        # push rax, rbx, rcx, rdx
    c64 += b"\x48\x8b\x74\x24\x28"                                    # mov rsi, [rsp+0x28] (key)
    c64 += b"\x48\x89\xe5"                                            # mov rbp, rsp
    c64 += b"\x48\x8d\x95\x00\xfe\xff\xff"                            # lea rdx, [rbp-0x200]
    c64 += b"\x80\xe2\xf0"                                            # and dl, 0xf0
    c64 += b"\x48\x89\xd4"                                            # mov rsp, rdx
    lea_pos = len(c64)
    rip_after_lea = enter_rva + lea_pos + 7
    c64 += b"\x4c\x8d\x1d" + struct.pack("<i", table_rva - rip_after_lea)  # lea r11, [rip + disp]
    c64 += b"\x0f\xb6\x16"                                            # movzx edx, byte ptr [rsi]
    c64 += b"\x48\x83\xc6\x01"                                        # add rsi, 1
    c64 += b"\x4d\x63\x14\x93"                                        # movsxd r10, dword ptr [r11 + rdx*4]
    c64 += b"\x4d\x01\xda"                                            # add r10, r11
    c64 += b"\x41\xff\xe2"                                            # jmp r10
    _put(buf64, enter_rva, bytes(c64))
    img64 = core.BytesImage(bytes(buf64), base64)
    info64 = semantics.analyze_vm_entry(
        img64, sample64, enter_rva, pushed_key=base64 + vip_rva, arch_override=core.Arch.X64, transfer="call"
    )
    assert info64["vm_architecture"] == "vtTableRel", info64
    assert info64["initial_vip_rva"] == f"0x{vip_rva:X}", info64
    assert info64["first_handler_rva"] == f"0x{h1_rva:X}", info64


def test_entry_trampoline_resolution_multi_hop() -> None:
    secs = [
        _sec(".text", 0x1000, 0x4000, 0x4000, 0x60000020),
        _sec(".vmp0", 0x20000, 0x10000, 0x10000, 0xE0000060),
    ]
    sample = _make_sample(secs, arch=core.Arch.X86)
    buf = bytearray(0x30000)
    fn_rva = 0x14FB
    tramp_rva = 0x21000
    enter_rva = 0x22000
    key_val = 0xCAFEBABE
    # `.text:0x14FB`: `jmp 0x21000`
    _put(buf, fn_rva, b"\xe9" + struct.pack("<i", tramp_rva - (fn_rva + 5)))
    # `.vmp0:0x21000`: `push 0xCAFEBABE; call 0x22000`
    _put(buf, tramp_rva, b"\x68" + struct.pack("<I", key_val) + b"\xe8" + struct.pack("<i", enter_rva - (tramp_rva + 10)))
    img = core.BytesImage(bytes(buf), sample.base)

    res = core.resolve_entry_trampoline(img, sample, fn_rva)
    assert res == (tramp_rva, enter_rva, key_val, "call"), f"Unexpected trampoline result: {res}"


def test_vnor_demorgan_and_32bit_concat_width_guard() -> None:
    a = semantics.SymVar("A", 32)
    b = semantics.SymVar("B", 32)
    vnor = semantics.SymBin("&", semantics.SymUnary("~", a, 32), semantics.SymUnary("~", b, 32), 32)
    simp = semantics.simplify_sym(vnor)
    assert simp.render() == "(~(A | B))", f"VNOR De Morgan failed: {simp.render()}"

    # Guard against `<< 0x20` on 32-bit `SymConcat(hi, lo_32, 32)` in optimizer
    bldr = optimizer._BlockBuilder(word_bits=32, temp_counter=[0])
    bad_concat = semantics.SymConcat(semantics.SymVar("HI", 32), semantics.SymVar("LO", 32), 32)
    op_res = bldr.lower_sym(bad_concat)
    assert op_res == "lo", f"Expected lo passthrough, got {op_res}"
    for ins in bldr.insns:
        assert not (ins.op == "BINOP" and ins.subop == "<<" and 32 in ins.args), f"Illegal 32-bit shift: {ins}"


def test_ast_depth_cap_prevents_exponential_blowup() -> None:
    expr: semantics.SymExpr = semantics.SymVar("X", 32)
    for i in range(24):
        expr = semantics.SymBin("^", expr, semantics.SymBin("+", expr, semantics.SymConst(i + 1, 32), 32), 32)
    t0 = time.perf_counter()
    capped = devirt._cap_sym_expr(expr, max_depth=8, max_nodes=64)
    rendered = capped.render()
    dt = time.perf_counter() - t0
    assert dt < 0.1, f"AST capping too slow: {dt:.3f}s"
    assert len(rendered) < 2000, f"Capped AST too large: {len(rendered)} chars"


def test_vmt_msvc_rtti_ranking_and_small_5slot_vtable() -> None:
    secs = [
        _sec(".text", 0x1000, 0x2000, 0x2000, 0x60000020),
        _sec(".rdata", 0x4000, 0x2000, 0x2000, 0x40000040),
    ]
    base = 0x400000
    sample = _make_sample(secs, arch=core.Arch.X86, base=base)
    buf = bytearray(0x6000)

    # 5 valid x86 virtual method prologues in `.text`
    m_rvas = [0x1100 + i * 0x20 for i in range(5)]
    for mr in m_rvas:
        _put(buf, mr, b"\x55\x8b\xec\x33\xc0\x5d\xc3")

    # Put a 4-slot jump table in `.text` (must NOT beat the `.rdata` RTTI VMT!)
    jt_rva = 0x1800
    for i in range(4):
        struct.pack_into("<I", buf, jt_rva + i * 4, base + m_rvas[i])

    # Put a 5-slot MSVC C++ VMT in `.rdata` with valid RTTI `CompleteObjectLocator` at `[vmt - 4]`
    col_rva = 0x4100
    td_rva = 0x4140
    vmt_rva = 0x4200
    struct.pack_into("<IIII", buf, col_rva, 0, 0, 0, base + td_rva)  # x86 COL signature=0, pTypeDescriptor
    struct.pack_into("<I", buf, vmt_rva - 4, base + col_rva)
    for i, mr in enumerate(m_rvas):
        struct.pack_into("<I", buf, vmt_rva + i * 4, base + mr)

    img = core.BytesImage(bytes(buf), base)
    found = vmt.discover_vmts(img, sample, min_entries=4, max_tables=10)
    assert len(found) >= 1, "No VMT discovered"
    assert found[0].table_rva == vmt_rva, f"Expected .rdata RTTI VMT 0x{vmt_rva:X} first, got 0x{found[0].table_rva:X}"
    assert len(found[0].entry_rvas) == 5


def test_correlate_guid_filter_rejects_ascii_and_pointer_tables() -> None:
    real_guid = uuid.UUID("a4b8c2d1-9e7f-4a5b-8c1d-2e3f4a5b6c7d").bytes_le
    # Craft an ASCII string whose bytes accidentally match v4/variant bits (`0x4x`, `0x8x`? Use mixed ASCII/nul)
    ascii_slice = b"ABCDEFGH\x80IJKL\x41MN"
    # Pointer table slice inside `[0x400000, 0x500000)`
    ptr_slice = struct.pack("<IIII", 0x401234, 0x405678, 0x80419A2B, 0x409ABC)

    buf = bytearray(0x80)
    _put(buf, 0x00, ascii_slice)
    _put(buf, 0x20, ptr_slice)
    _put(buf, 0x40, real_guid)
    hits = correlate._scan_rfc4122_guids(bytes(buf), 0x15000, b"", eff_base=0x400000, size_of_image=0x100000)
    rvas = [h["rva"] for h in hits]
    assert "0x15040" in rvas, f"Real GUID missed: {hits}"
    assert "0x15000" not in rvas, f"ASCII string falsely matched GUID: {hits}"
    assert "0x15020" not in rvas, f"Pointer table falsely matched GUID: {hits}"


def test_l4_closed_form_synthesizer_with_holdout_verification() -> None:
    # 1-arg `(x ^ 0x55AA) + 0x100`
    r1 = codegen.synthesize_closed_form_l4(lambda x: ((x ^ 0x55AA) + 0x100) & 0xFFFFFFFF, arity=1, bits=32)
    assert r1 is not None and r1["verified"] is True, r1
    assert "0x55AA" in r1["expression"] and "0x100" in r1["expression"], r1

    # 2-arg `3*x + 5*y + 7`
    r2 = codegen.synthesize_closed_form_l4(lambda x, y: (3 * x + 5 * y + 7) & 0xFFFFFFFF, arity=2, bits=32)
    assert r2 is not None and r2["verified"] is True, r2

    # Nonlinear function MUST be rejected (zero false positives!)
    r_bad = codegen.synthesize_closed_form_l4(lambda x: (x * x + 17) & 0xFFFFFFFF, arity=1, bits=32)
    assert r_bad is None, f"Nonlinear function should not falsely fit: {r_bad}"


def test_profile_switches_physically_gate_heuristics() -> None:
    """Verify that disabling switches on a VmpVersionProfile physically gates the corresponding
    heuristics in core.py and semantics.py (proving genuine version isolation)."""
    secs = [
        _sec(".text", 0x1000, 0x8000, 0, 0x60000020),
        _sec(".vmp0", 0x20000, 0x40000, 0, 0xE0000060),
    ]
    base32 = 0x400000
    sample32 = _make_sample(secs, arch=core.Arch.X86, base=base32)
    buf = bytearray(0x65000)

    # 1. Registerless `lea eax, [slot_va]` stub: MUST resolve under 3.11+ profile, MUST NOT resolve under 2.x profile
    stub_rva = 0x28000
    slot_rva = 0x29000
    api_target = 0x76543210
    struct.pack_into("<I", buf, slot_rva, api_target)
    stub = b"\x50\x8d\x05" + struct.pack("<I", base32 + slot_rva) + b"\x8b\x00\x87\x04\x24\xc3"
    _put(buf, stub_rva, stub)
    img32 = core.BytesImage(bytes(buf), base32)

    p_classic = profiles.get_profile(profiles.VmpGeneration.VMP_1X_2X_CLASSIC)
    p_311 = profiles.get_profile(profiles.VmpGeneration.VMP_38_PLUS_TABLE_REL)
    r_off = semantics.resolve_stub_chain(img32, sample32, stub_rva, profile=p_classic)
    r_on = semantics.resolve_stub_chain(img32, sample32, stub_rva, profile=p_311)
    assert r_off.resolved is False, f"Classic 2.x profile must NOT activate registerless LEA: {r_off}"
    assert r_on.resolved is True and r_on.target_va == api_target, r_on

    # 2. `vtTableRel` VM_ENTER: MUST classify `vtTableRel` under 3.11+ profile, MUST NOT under 2.x profile
    enter_rva = 0x22000
    vip_rva = 0x25000
    table_rva = 0x26000
    h1_rva = 0x27000
    buf[vip_rva] = 3
    struct.pack_into("<i", buf, table_rva + 3 * 4, h1_rva - table_rva)
    _put(buf, h1_rva, b"\x90\xc3")
    code = (
        b"\x50\x53\x51\x52"
        b"\x8b\x74\x24\x14"
        b"\xb8" + struct.pack("<I", base32)
        + b"\x8d\x6c\x24\xfc"
        b"\x01\xc6"
        b"\x0f\xb6\x0e\x83\xc6\x01"
        b"\x8d\x15" + struct.pack("<I", base32 + table_rva)
        + b"\x03\x14\x8a\x52\xc3"
    )
    _put(buf, enter_rva, code)
    img32b = core.BytesImage(bytes(buf), base32)
    info_off = semantics.analyze_vm_entry(img32b, sample32, enter_rva, pushed_key=vip_rva, profile=p_classic)
    info_on = semantics.analyze_vm_entry(img32b, sample32, enter_rva, pushed_key=vip_rva, profile=p_311)
    assert info_off["vm_architecture"] != "vtTableRel", f"Classic profile leaked vtTableRel: {info_off}"
    assert info_off["vsp_reg"] is None, f"Classic profile leaked lea-vsp: {info_off}"
    assert info_on["vm_architecture"] == "vtTableRel" and info_on["first_handler_rva"] == f"0x{h1_rva:X}", info_on


def test_vmp387_obfuscated_key_trampoline_and_call_pop_lea_jmp() -> None:
    """Verify VMP 3.8.7 Ultimate idioms:
    1) 3-section layout + observed `vtAdvanced` classifies as `VMP_35_37_HARDENED` (NOT `vtTableRel`).
    2) Obfuscated stack-key trampoline `call -> mov [rsp+0x10], key; lea rsp, [rsp+0x10]; call VM_ENTER` resolves.
    3) `call callee -> pop rbp; lea rbp, [rbp + riz + disp]; jmp rbp` folds accurately in `trace_stub_blocks`.
    """
    secs = [
        _sec(".text", 0x1000, 0x8000, 0, 0x60000020),
        _sec(".kX90", 0x20000, 0x80000, 0, 0xE0000060),
        _sec(".kX91", 0xA0000, 0x70, 0x200, 0x60000020),
        _sec(".kX92", 0xA1000, 0x80000, 0x80000, 0xE0000060),
    ]
    sample = _make_sample(secs, arch=core.Arch.X64, base=0x140000000)

    # 1. Version classification must respect observed `vtAdvanced` even on 3-section layout!
    prof, ev = profiles.classify_vmp_version(
        sample,
        mechanisms={
            "M2_vm_architecture": {"dominant_type": "vtAdvanced", "vtAdvanced_count": 4, "vtTableRel_count": 0},
            "M9_syscall_and_heavens_gate": {"syscall_count": 4, "heavens_gate_0x33_count": 0},
        },
    )
    assert prof.generation == profiles.VmpGeneration.VMP_35_37_HARDENED, f"3.8.7 misclassified: {prof} ({ev})"

    # 2. Obfuscated stack-key trampoline `.text:0x148F -> .kX90:0x21000 -> .kX90:0x22000 (VM_ENTER)`
    buf = bytearray(0x125000)
    fn_rva = 0x148F
    tr_rva = 0x21000
    enter_rva = 0x22000
    callee_rva = 0x23000
    cont_rva = 0x24000
    key_val = 0xA696C7A3

    # `.text:0x148F`: `call 0x21000`
    _put(buf, fn_rva, b"\xe8" + struct.pack("<i", tr_rva - (fn_rva + 5)))
    # `.kX90:0x21000`: `mov qword ptr [rsp+0x10], 0xffffffffa696c7a3; lea rsp, [rsp+0x10]; call 0x22000`
    tr_code = bytearray()
    tr_code += b"\x48\xc7\x44\x24\x10" + struct.pack("<I", key_val)  # mov qword ptr [rsp+0x10], imm32
    tr_code += b"\x48\x8d\x64\x24\x10"                               # lea rsp, [rsp+0x10]
    call_off = tr_rva + len(tr_code)
    tr_code += b"\xe8" + struct.pack("<i", enter_rva - (call_off + 5))
    _put(buf, tr_rva, bytes(tr_code))

    # `.kX90:0x22000`: `push 0x1234; mov [rsp], rbp; call 0x23000; <dead junk>`
    ent_code = bytearray()
    ent_code += b"\x68\x34\x12\x00\x00"                              # push 0x1234
    ent_code += b"\x48\x89\x2c\x24"                                  # mov [rsp], rbp
    c_pos = enter_rva + len(ent_code)
    ent_code += b"\xe8" + struct.pack("<i", callee_rva - (c_pos + 5))
    ret_after_call = c_pos + 5
    ent_code += b"\x90\x90\xc3"                                      # dead tail after pseudo-call
    _put(buf, enter_rva, bytes(ent_code))

    # `.kX90:0x23000`: `pop rbp; lea rbp, [rbp + riz + disp]; jmp rbp` -> lands on `0x24000`!
    disp = cont_rva - ret_after_call
    _put(buf, callee_rva, b"\x5d\x48\x8d\xac\x25" + struct.pack("<i", disp) + b"\xff\xe5")
    _put(buf, cont_rva, b"\x41\x57\x50\xc3")                         # push r15; push rax; ret

    img = core.BytesImage(bytes(buf), sample.base)
    tr_res = core.resolve_entry_trampoline(img, sample, fn_rva, profile=prof)
    assert tr_res == (tr_rva, enter_rva, key_val, "call"), f"3.8.7 trampoline failed: {tr_res}"
    # Disabled under Classic 2.x profile!
    tr_off = core.resolve_entry_trampoline(
        img, sample, fn_rva, profile=profiles.get_profile(profiles.VmpGeneration.VMP_1X_2X_CLASSIC)
    )
    assert tr_off is None, f"Classic profile must NOT follow 3.8.7 obfuscated key trampoline: {tr_off}"

    # Verify `trace_stub_blocks` folds `call 0x23000` -> `0x24000` and truncates dead bytes!
    blks = semantics.trace_stub_blocks(img, sample, enter_rva, max_hops=8, profile=prof)
    assert [b.start_rva for b in blks] == [enter_rva, cont_rva], [hex(b.start_rva) for b in blks]


def test_correlate_guid_filter_rejects_64bit_ptrs_and_ciphertext_blobs() -> None:
    real_guid = uuid.UUID("a7e1c490-3b2f-4d8e-91a4-5c627d8810f3").bytes_le
    ptr64_slice = struct.pack("<QQ", 0x00007FF772B31040, 0x91A44D8E3B2FA7E1)
    # 48-byte uniform random high-entropy ciphertext blob with a GUID-like 16B middle
    pre16 = bytes([0x91, 0xA2, 0xB3, 0xC4, 0xD5, 0xE6, 0xF7, 0x81, 0x72, 0x63, 0x54, 0x45, 0x36, 0x27, 0x18, 0x09])
    post16 = bytes([0x19, 0x28, 0x37, 0x46, 0x55, 0x64, 0x73, 0x82, 0x91, 0xA0, 0xB9, 0xC8, 0xD7, 0xE6, 0xF5, 0x04])
    buf = bytearray(0x100)
    _put(buf, 0x00, ptr64_slice)
    _put(buf, 0x30, pre16 + real_guid + post16)  # buried inside random ciphertext -> must be rejected!
    _put(buf, 0x80, real_guid)                   # discrete GUID surrounded by zero padding -> must be KEPT!

    hits = correlate._scan_rfc4122_guids(
        bytes(buf), 0x17000, b"", eff_base=0x7FF772B30000, size_of_image=0x200000
    )
    rvas = [h["rva"] for h in hits]
    assert "0x17080" in rvas, f"Discrete real GUID missed: {hits}"
    assert "0x17000" not in rvas, f"64-bit pointer falsely matched GUID: {hits}"
    assert "0x17040" not in rvas, f"Ciphertext-embedded slice falsely matched GUID: {hits}"


def main() -> int:
    tests = [
        test_profiles_are_frozen_and_isolated,
        test_profile_vmp2x_classic_unpacked,
        test_profile_vmp30_33_advanced_x86,
        test_profile_vmp35_37_hardened_x64_movabs_and_riz,
        test_profile_vmp38_plus_tablerel_x86_x64_and_stub,
        test_entry_trampoline_resolution_multi_hop,
        test_vnor_demorgan_and_32bit_concat_width_guard,
        test_ast_depth_cap_prevents_exponential_blowup,
        test_vmt_msvc_rtti_ranking_and_small_5slot_vtable,
        test_correlate_guid_filter_rejects_ascii_and_pointer_tables,
        test_l4_closed_form_synthesizer_with_holdout_verification,
        test_profile_switches_physically_gate_heuristics,
        test_vmp387_obfuscated_key_trampoline_and_call_pop_lea_jmp,
        test_correlate_guid_filter_rejects_64bit_ptrs_and_ciphertext_blobs,
    ]
    passed = 0
    for fn in tests:
        fn()
        print(f"  PASS  {fn.__name__}")
        passed += 1
    print(f"\n{passed}/{len(tests)} passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
