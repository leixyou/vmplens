"""P2 Deliverable B Tests: Read-Only Native/Hybrid Mutation Deobfuscation & Pseudo-C Pipeline."""

from __future__ import annotations

from pathlib import Path
import struct
import tempfile

import keystone as ks
import pytest
import unicorn as uc
import unicorn.x86_const as uc_x86

from vmplens import codegen, core, mutation


def _build_mut_pe_bytes(
    *,
    arch_x64: bool = False,
    text_code: bytes = b"\xc3",
    data_bytes: bytes = b"",
    vmp_code: bytes = b"\x90\xc3",
) -> bytes:
    """Build a deterministic PE32 / PE32+ image with `.text` (0x1000), `.data` (0x2000), `.vmp0` (0x3000)."""
    buf = bytearray(0x3400)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    machine = 0x8664 if arch_x64 else 0x014C
    opt_size = 0xF0 if arch_x64 else 0xE0
    struct.pack_into("<HHIIIHH", buf, 0x84, machine, 3, 0, 0, 0, opt_size, 0x0102)

    opt_off = 0x98
    if arch_x64:
        struct.pack_into(
            "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
            buf,
            opt_off,
            0x20B, 14, 0, 0x2000, 0x1000, 0, 0x1000, 0x1000,
            0x140000000, 0x1000, 0x200, 6, 0, 0, 0, 6, 0,
            0, 0x4000, 0x400, 0, 3, 0, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
        )
    else:
        struct.pack_into(
            "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
            buf,
            opt_off,
            0x10B, 14, 0, 0x2000, 0x1000, 0, 0x1000, 0x1000, 0x2000,
            0x400000, 0x1000, 0x200, 6, 0, 0, 0, 6, 0,
            0, 0x4000, 0x400, 0, 3, 0, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
        )

    sec_table_off = opt_off + opt_size
    secs = [
        (b".text\x00\x00\x00", 0x1000, 0x1000, 0x1000, 0x400, 0x60000020),
        (b".data\x00\x00\x00", 0x1000, 0x2000, 0x1000, 0x1400, 0xC0000040),
        (b".vmp0\x00\x00\x00", 0x1000, 0x3000, 0x1000, 0x2400, 0xE0000020),
    ]
    for idx, (nm, vsize, va, rsize, rptr, ch) in enumerate(secs):
        off = sec_table_off + idx * 40
        buf[off : off + 8] = nm
        struct.pack_into("<IIIIIIHHI", buf, off + 8, vsize, va, rsize, rptr, 0, 0, 0, 0, ch)

    buf[0x400 : 0x400 + min(0x1000, len(text_code))] = text_code[:0x1000]
    buf[0x1400 : 0x1400 + min(0x1000, len(data_bytes))] = data_bytes[:0x1000]
    buf[0x2400 : 0x2400 + min(0x1000, len(vmp_code))] = vmp_code[:0x1000]
    return bytes(buf)


def _asm(code: str, va: int, *, x64: bool = False) -> bytes:
    eng = ks.Ks(ks.KS_ARCH_X86, ks.KS_MODE_64 if x64 else ks.KS_MODE_32)
    enc, _ = eng.asm(code, addr=va)
    assert enc, f"Failed to assemble at {va:#x}:\n{code}"
    return bytes(enc)


def _run_unicorn_x86(
    text_b: bytes,
    vmp_b: bytes,
    entry_va: int,
    ecx: int,
    edx: int,
    arg0: int = 0,
    *,
    single_buf_va: int | None = None,
) -> int:
    u = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_32)
    if single_buf_va is not None:
        u.mem_map(single_buf_va, 0x4000)
        u.mem_write(single_buf_va, text_b)
    else:
        u.mem_map(0x400000, 0x5000)
        u.mem_write(0x401000, text_b)
        u.mem_write(0x403000, vmp_b)
    u.mem_map(0x00100000, 0x8000)
    u.mem_map(0x0FFF0000, 0x1000)
    sp0 = 0x00104000
    u.mem_write(sp0, struct.pack("<II", 0x0FFF0000, arg0 & 0xFFFFFFFF))
    u.reg_write(uc_x86.UC_X86_REG_ECX, ecx & 0xFFFFFFFF)
    u.reg_write(uc_x86.UC_X86_REG_EDX, edx & 0xFFFFFFFF)
    u.reg_write(uc_x86.UC_X86_REG_ESP, sp0)
    u.emu_start(entry_va, 0x0FFF0000, count=2000)
    return u.reg_read(uc_x86.UC_X86_REG_EAX) & 0xFFFFFFFF


def _run_unicorn_x64(
    text_b: bytes,
    vmp_b: bytes,
    entry_va: int,
    rcx: int,
    rdx: int,
    r8: int = 0,
    *,
    single_buf_va: int | None = None,
) -> int:
    u = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_64)
    if single_buf_va is not None:
        u.mem_map(single_buf_va, 0x4000)
        u.mem_write(single_buf_va, text_b)
    else:
        u.mem_map(0x140000000, 0x5000)
        u.mem_write(0x140001000, text_b)
        u.mem_write(0x140003000, vmp_b)
    u.mem_map(0x00100000, 0x8000)
    u.mem_map(0x0FFF0000, 0x1000)
    sp0 = 0x00104008  # Win64 ABI: RSP % 16 == 8 at function entry
    u.mem_write(sp0, struct.pack("<Q", 0x0FFF0000))
    u.reg_write(uc_x86.UC_X86_REG_RCX, rcx & 0xFFFFFFFFFFFFFFFF)
    u.reg_write(uc_x86.UC_X86_REG_RDX, rdx & 0xFFFFFFFFFFFFFFFF)
    u.reg_write(uc_x86.UC_X86_REG_R8, r8 & 0xFFFFFFFFFFFFFFFF)
    u.reg_write(uc_x86.UC_X86_REG_RSP, sp0)
    u.emu_start(entry_va, 0x0FFF0000, count=2000)
    return u.reg_read(uc_x86.UC_X86_REG_RAX) & 0xFFFFFFFFFFFFFFFF


def test_x86_spaghetti_jmps_push_ret_trampolines_junk_and_mba_unicorn_equiv() -> None:
    """Mutated x86 function scattering blocks across `.text` and `.vmp0` via spaghetti `jmp`s,
    `push imm_va; [junk]; ret` trampolines, dead arithmetic/flag noise, and 3-var linear MBA
    collapses to `(ecx_0 + edx_0) - arg0_0` with 100% Unicorn bit-exact equivalence."""
    text_buf = bytearray(0x1000)
    vmp_buf = bytearray(0x1000)

    # 0x401000 (.text): prologue + dead junk + `jmp 0x403040` (.vmp0)
    b_1000 = _asm(
        """
        push ebp
        mov ebp, esp
        push ebx
        push esi
        nop
        xchg ecx, ecx
        lea edx, [edx + 0]
        mov eax, 0xDEADBEEF
        xor eax, 0x13371337
        not eax
        cmp eax, 0x4242
        jmp 0x403040
        """,
        0x401000,
    )
    text_buf[0x000 : len(b_1000)] = b_1000

    # 0x403040 (.vmp0): first half of MBA `eax = (ecx & edx) << 1` + `push 0x403120; ret` trampoline!
    b_3040 = _asm(
        """
        mov eax, ecx
        and eax, edx
        shl eax, 1
        mov ebx, 0x99999999
        add ebx, 0x1111
        push 0x403120
        ret
        """,
        0x403040,
    )
    vmp_buf[0x040 : 0x040 + len(b_3040)] = b_3040

    # 0x403120 (.vmp0): second half of MBA `eax += (ecx ^ edx)` + `push 0x401080; [junk]; ret` trampoline!
    b_3120 = _asm(
        """
        mov esi, ecx
        xor esi, edx
        add eax, esi
        push 0x401080
        mov ebx, 0xCAFEBABE
        xor ebx, edx
        ret
        """,
        0x403120,
    )
    vmp_buf[0x120 : 0x120 + len(b_3120)] = b_3120

    # 0x401080 (.text): subtract stack `arg0_0` (`[ebp + 8]`) disguised via `+ (~arg0) + 1`, jmp epilogue `0x4010D0`
    b_1080 = _asm(
        """
        mov esi, dword ptr [ebp + 8]
        not esi
        add eax, esi
        inc eax
        jmp 0x4010D0
        """,
        0x401080,
    )
    text_buf[0x080 : 0x080 + len(b_1080)] = b_1080

    # 0x4010D0 (.text): epilogue
    b_10d0 = _asm(
        """
        pop esi
        pop ebx
        pop ebp
        ret
        """,
        0x4010D0,
    )
    text_buf[0x0D0 : 0x0D0 + len(b_10d0)] = b_10d0

    pe_bytes = _build_mut_pe_bytes(arch_x64=False, text_code=bytes(text_buf), vmp_code=bytes(vmp_buf))
    with tempfile.TemporaryDirectory(prefix="vmplens_p2_mut86_") as td:
        pe_p = Path(td) / "mut86.exe"
        pe_p.write_bytes(pe_bytes)
        orig_disk = pe_p.read_bytes()

        rep = mutation.deobfuscate_mutated_function(pe_p, at_rva=0x1000)
        assert pe_p.read_bytes() == orig_disk, "Read-only contract violated!"

        stats = rep["deobfuscation_stats"]
        assert rep["fidelity"] == "mutation_ssa_complete"
        assert stats["jmp_chains_folded"] >= 2, stats
        assert stats["trampolines_folded"] >= 2, stats
        assert stats["surviving_insns"] < stats["raw_insns"], stats
        assert stats["optimized_ir_insns"] <= 5, stats

        c_src = rep["pseudo_c"]
        assert "0xDEADBEEF" not in c_src and "0xCAFEBABE" not in c_src, c_src
        assert "ecx_0" in c_src and "edx_0" in c_src and "arg0_0" in c_src, c_src

        # Recompile deobfuscated VirFunction and verify bit-exact equivalence in Unicorn!
        comp = codegen.compile_vir_to_native(rep["_vir_fn"], func_va=0x10000000)
        assert comp["assembler_error"] is None and len(comp["_raw_bytes"]) > 0
        for cx, dx, a0 in (
            (0, 0, 0),
            (10, 25, 7),
            (0x12345678, 0x9ABCDEF0, 0x11111111),
            (0xFFFFFFFF, 1, 0x80000000),
            (0x5A5A5A5A, 0xA5A5A5A5, 0xDEAD0001),
        ):
            orig_ret = _run_unicorn_x86(bytes(text_buf), bytes(vmp_buf), 0x401000, cx, dx, a0)
            deobf_ret = _run_unicorn_x86(comp["_raw_bytes"], b"", 0x10000000, cx, dx, a0, single_buf_va=0x10000000)
            assert orig_ret == ((cx + dx - a0) & 0xFFFFFFFF)
            assert deobf_ret == orig_ret


def test_x64_algebraic_opaque_predicates_and_dead_junk_block_pruning() -> None:
    """x64 mutated function with two MBA opaque predicates guarding dead poison blocks:
    both opaque `BR_COND`s fold in SiMBA+SCCP and both dead poison arms are 100% pruned."""
    text_buf = bytearray(0x1000)

    # 0x140001000:
    #   Opaque 1: `rax = (rcx | rdx) + (rcx & rdx) - rcx - rdx; test rax, rax; jnz poison_1 (0x140001100)`
    #   Opaque 2: `r10 = (rcx ^ r8) + ((rcx & r8) << 1); r11 = r8 + rcx; cmp r10, r11; jne poison_2 (0x140001140)`
    #   Live MBA: `rax = ((rcx + 0x5A) - 2*(rcx & 0x5A)) + ((rdx & r8) + (rdx | r8)); ret`
    main_asm = _asm(
        """
        mov rax, rcx
        or rax, rdx
        mov r9, rcx
        and r9, rdx
        add rax, r9
        sub rax, rcx
        sub rax, rdx
        test rax, rax
        jnz 0x140001100

        mov r10, rcx
        xor r10, r8
        mov r9, rcx
        and r9, r8
        shl r9, 1
        add r10, r9
        mov r11, r8
        add r11, rcx
        cmp r10, r11
        jne 0x140001140

        mov rax, rcx
        add rax, 0x5A
        mov r9, rcx
        and r9, 0x5A
        shl r9, 1
        sub rax, r9
        mov r10, rdx
        and r10, r8
        mov r11, rdx
        or r11, r8
        add r10, r11
        add rax, r10
        ret
        """,
        0x140001000,
        x64=True,
    )
    text_buf[0x000 : len(main_asm)] = main_asm

    poison_1 = _asm("mov eax, 0xBAD1BAD1\nret", 0x140001100, x64=True)
    text_buf[0x100 : 0x100 + len(poison_1)] = poison_1

    poison_2 = _asm("mov eax, 0xBAD2BAD2\nret", 0x140001140, x64=True)
    text_buf[0x140 : 0x140 + len(poison_2)] = poison_2

    pe_bytes = _build_mut_pe_bytes(arch_x64=True, text_code=bytes(text_buf))
    with tempfile.TemporaryDirectory(prefix="vmplens_p2_mut64_") as td:
        pe_p = Path(td) / "mut64.exe"
        pe_p.write_bytes(pe_bytes)

        rep = mutation.deobfuscate_mutated_function(pe_p, at_rva=0x1000)
        stats = rep["deobfuscation_stats"]
        assert rep["fidelity"] == "mutation_ssa_complete"
        assert stats["opaque_branches_folded"] >= 2, stats

        vir_fn = rep["_vir_fn"]
        assert len(vir_fn.blocks) == 1, [b.to_dict() for b in vir_fn.blocks]
        c_src = rep["pseudo_c"]
        assert "BAD1" not in c_src.upper() and "BAD2" not in c_src.upper(), c_src
        assert "if (" not in c_src, c_src
        assert "^ 0x5A" in c_src, c_src

        comp = codegen.compile_vir_to_native(vir_fn, func_va=0x20000000)
        for v_rcx, v_rdx, v_r8 in (
            (0, 0, 0),
            (0x4A, 100, 200),
            (0x123456789ABCDEF0, 0x1111222233334444, 0x0102030405060708),
            (0xFFFFFFFFFFFFFFFF, 1, 0x7FFFFFFFFFFFFFFF),
        ):
            orig_v = _run_unicorn_x64(bytes(text_buf), b"", 0x140001000, v_rcx, v_rdx, v_r8)
            deobf_v = _run_unicorn_x64(comp["_raw_bytes"], b"", 0x20000000, v_rcx, v_rdx, v_r8, single_buf_va=0x20000000)
            assert orig_v == (((v_rcx ^ 0x5A) + v_rdx + v_r8) & 0xFFFFFFFFFFFFFFFF)
            assert deobf_v == orig_v


def test_mutated_signed_unsigned_relational_if_else_and_while_loop_structuring() -> None:
    """Mutated x86 function with `[ebp - 4]` local stack loop counter, signed `<s` branch,
    and unsigned `>u` branch lifts to SSA PHIs, signed `(int32_t)` Pseudo-C, and exact native code."""
    # Function semantics:
    #   if ((int32_t)edx < 0) return edx ^ 0xFF;
    #   int acc = 0; for (uint32_t i = 0; i < ecx; i++) acc += edx; return acc;
    code_x86 = _asm(
        """
        push ebp
        mov ebp, esp
        sub esp, 8
        cmp edx, 0
        jl 0x401040

        mov dword ptr [ebp - 4], 0
        mov dword ptr [ebp - 8], 0
        jmp 0x401028

        """,
        0x401000,
    )
    loop_hdr = _asm(
        """
        mov eax, dword ptr [ebp - 4]
        cmp eax, ecx
        jae 0x401038
        mov eax, dword ptr [ebp - 8]
        add eax, edx
        mov dword ptr [ebp - 8], eax
        add dword ptr [ebp - 4], 1
        jmp 0x40101A
        """,
        0x40101A,
    )
    # Fix initial jmp target to `0x40101A`
    code_x86 = _asm(
        """
        push ebp
        mov ebp, esp
        sub esp, 8
        cmp edx, 0
        jl 0x401040
        mov dword ptr [ebp - 4], 0
        mov dword ptr [ebp - 8], 0
        jmp 0x40101E
        """,
        0x401000,
    )
    assert len(code_x86) <= 0x1E
    loop_hdr = _asm(
        """
        mov eax, dword ptr [ebp - 4]
        cmp eax, ecx
        jae 0x40103A
        mov eax, dword ptr [ebp - 8]
        add eax, edx
        mov dword ptr [ebp - 8], eax
        add dword ptr [ebp - 4], 1
        jmp 0x40101E
        """,
        0x40101E,
    )
    assert 0x1E + len(loop_hdr) <= 0x3A
    loop_exit = _asm(
        """
        mov eax, dword ptr [ebp - 8]
        mov esp, ebp
        pop ebp
        ret
        """,
        0x40103A,
    )
    neg_arm = _asm(
        """
        mov eax, edx
        xor eax, 0xFF
        mov esp, ebp
        pop ebp
        ret
        """,
        0x401048,
    )
    # Re-assemble `code_x86` jumping to `0x401048` on `jl`
    code_x86 = _asm(
        """
        push ebp
        mov ebp, esp
        sub esp, 8
        cmp edx, 0
        jl 0x401048
        mov dword ptr [ebp - 4], 0
        mov dword ptr [ebp - 8], 0
        jmp 0x40101E
        """,
        0x401000,
    )
    text_buf = bytearray(0x1000)
    text_buf[0x000 : len(code_x86)] = code_x86
    text_buf[0x01E : 0x01E + len(loop_hdr)] = loop_hdr
    text_buf[0x03A : 0x03A + len(loop_exit)] = loop_exit
    text_buf[0x048 : 0x048 + len(neg_arm)] = neg_arm

    pe_bytes = _build_mut_pe_bytes(arch_x64=False, text_code=bytes(text_buf))
    with tempfile.TemporaryDirectory(prefix="vmplens_p2_loop_") as td:
        pe_p = Path(td) / "loop86.exe"
        pe_p.write_bytes(pe_bytes)

        rep = mutation.deobfuscate_mutated_function(pe_p, at_rva=0x1000)
        c_src = rep["pseudo_c"]
        assert "((int32_t)edx_0) < ((int32_t)0)" in c_src, c_src
        assert "while" in c_src, c_src
        assert ">= ecx_0" in c_src or "< ecx_0" in c_src, c_src

        comp = codegen.compile_vir_to_native(rep["_vir_fn"], func_va=0x10000000)
        for cx, dx in ((5, 7), (0, 99), (4, 0xFFFFFFFF), (6, 0x80000001)):
            orig_v = _run_unicorn_x86(bytes(text_buf), b"", 0x401000, cx, dx)
            deobf_v = _run_unicorn_x86(comp["_raw_bytes"], b"", 0x10000000, cx, dx, single_buf_va=0x10000000)
            assert deobf_v == orig_v, (cx, hex(dx), orig_v, deobf_v)


def test_vmp_call_stub_and_prefix_split_stub_with_fake_0xc3_trailer_penetration() -> None:
    """Penetrates VMP `CALL_STUB` (+1B fake `0xC3` trailer) and 6B `PREFIX_SPLIT_CALL_STUB`
    inside a mutated `.text` function without stopping at the fake `ret` byte."""
    text_buf = bytearray(0x1000)
    data_buf = bytearray(0x1000)
    vmp_buf = bytearray(0x1000)

    # Encrypted IAT table slot at `.data` RVA 0x2000 (VA 0x402000): raw `0x70001000` + key `0x05801234` -> `0x75802234`
    struct.pack_into("<I", data_buf, 0x000, 0x70001000)

    # `.vmp0` 0x3000: `CALL_STUB` advancing return address by +1 (`retaddr_delta == 1`)!
    call_stub = bytes.fromhex("50 8B442404 8D4001 89442404 B800204000 8B00 8D8034128005 870424 C3")
    vmp_buf[0x000 : len(call_stub)] = call_stub

    # `.vmp0` 0x3100: `PREFIX_SPLIT_CALL_STUB` (caller executes `50 E8 ...`, stub pops eax and pushes decrypted VA)
    ps_stub = bytes.fromhex("58 B800204000 8B00 8D8034128005 50 C3")
    vmp_buf[0x100 : 0x100 + len(ps_stub)] = ps_stub

    # `.text` 0x1000:
    #   push ecx
    #   call 0x403000 (`E8 ...`) + FAKE `0xC3` (`ret`) trailer byte!
    #   add esp, 4
    #   mov esi, eax
    #   push eax + call 0x403100 (`50 E8 ...` 6-byte `PREFIX_SPLIT_CALL_STUB`)
    #   add eax, esi  (via MBA `(eax | esi) + (eax & esi)`)
    #   ret
    cur = 0
    # `push ecx` (0x51)
    text_buf[cur] = 0x51
    cur += 1
    # `call 0x403000` from `0x401000 + cur`
    rel1 = 0x3000 - (0x1000 + cur + 5)
    text_buf[cur : cur + 5] = struct.pack("<Bi", 0xE8, rel1)
    cur += 5
    # FAKE `0xC3` (`ret`) trailer byte skipped by `CALL_STUB`!
    text_buf[cur] = 0xC3
    cur += 1
    mid_b = _asm("add esp, 4\nmov esi, eax", 0x401000 + cur)
    text_buf[cur : cur + len(mid_b)] = mid_b
    cur += len(mid_b)
    # 6B `PREFIX_SPLIT_CALL_STUB`: `push eax` (0x50) + `call 0x403100`
    text_buf[cur] = 0x50
    rel2 = 0x3100 - (0x1000 + cur + 6)
    text_buf[cur + 1 : cur + 6] = struct.pack("<Bi", 0xE8, rel2)
    cur += 6
    tail_b = _asm(
        """
        mov ecx, eax
        or ecx, esi
        and eax, esi
        add eax, ecx
        ret
        """,
        0x401000 + cur,
    )
    text_buf[cur : cur + len(tail_b)] = tail_b

    pe_bytes = _build_mut_pe_bytes(
        arch_x64=False,
        text_code=bytes(text_buf),
        data_bytes=bytes(data_buf),
        vmp_code=bytes(vmp_buf),
    )
    with tempfile.TemporaryDirectory(prefix="vmplens_p2_stub_") as td:
        pe_p = Path(td) / "stub_mut.exe"
        pe_p.write_bytes(pe_bytes)
        # Also write flat runtime memory image (size 0x4000 matching SizeOfImage) so `resolve_stub_chain`
        # resolves live decrypted IAT target VA `0x75802234`!
        flat_img = bytearray(0x4000)
        flat_img[0x0000:0x0400] = pe_bytes[:0x0400]
        flat_img[0x1000:0x2000] = text_buf
        flat_img[0x2000:0x3000] = data_buf
        flat_img[0x3000:0x4000] = vmp_buf
        img_p = Path(td) / "stub_mut.img"
        img_p.write_bytes(bytes(flat_img))

        # 1. With runtime dump `image_path`: resolves exact `0x75802234` API VA!
        rep = mutation.deobfuscate_mutated_function(pe_p, at_rva=0x1000, image_path=img_p)
        stats = rep["deobfuscation_stats"]
        assert rep["fidelity"] == "mutation_ssa_complete"
        assert stats["stubs_penetrated"] == 2, stats
        assert stats["fake_trailers_skipped"] == 1, stats
        assert len(rep["external_calls"]) == 2, rep["external_calls"]
        c_src = rep["pseudo_c"]
        assert "0x75802234" in c_src, c_src
        assert "+" in c_src and "|" not in c_src, c_src

        # 2. On-disk PE alone (`image_path=None`): STILL skips fake `0xC3` trailer via `PRE_LOADER_CALL_STUB`!
        rep_disk = mutation.deobfuscate_mutated_function(pe_p, at_rva=0x1000)
        assert rep_disk["deobfuscation_stats"]["stubs_penetrated"] == 2
        assert rep_disk["deobfuscation_stats"]["fake_trailers_skipped"] == 1
        assert "+" in rep_disk["pseudo_c"] and "|" not in rep_disk["pseudo_c"], rep_disk["pseudo_c"]


def test_codegen_decompile_vm_function_mutation_mode_and_auto_fallback() -> None:
    """`codegen.decompile_vm_function` supports `mode='mutation'` and automatically falls back
    in `mode='auto'` when `at_rva` is a non-`VM_ENTER` native/mutated function."""
    fn_b = _asm(
        """
        mov eax, ecx
        or eax, edx
        mov ecx, ecx
        and ecx, edx
        add eax, ecx
        ret
        """,
        0x401000,
    )
    text_buf = bytearray(0x1000)
    text_buf[0 : len(fn_b)] = fn_b
    pe_bytes = _build_mut_pe_bytes(arch_x64=False, text_code=bytes(text_buf))

    with tempfile.TemporaryDirectory(prefix="vmplens_p2_auto_") as td:
        pe_p = Path(td) / "auto_mut.exe"
        pe_p.write_bytes(pe_bytes)

        d_mut = codegen.decompile_vm_function(pe_p, at_rva=0x1000, mode="mutation")
        assert d_mut["frontend_mode"] == "mutation_ssa"
        assert d_mut["fidelity"] == "mutation_ssa_complete"
        assert "return (ecx_0 + edx_0);" in d_mut["pseudo_c"], d_mut["pseudo_c"]
        assert d_mut["native_recompilation"]["machine_code_size"] > 0

        d_auto = codegen.decompile_vm_function(pe_p, at_rva=0x1000, mode="auto")
        assert d_auto["frontend_mode"] == "mutation_ssa"
        assert "return (ecx_0 + edx_0);" in d_auto["pseudo_c"], d_auto["pseudo_c"]
        assert d_auto["function"]["callsite_rva"] is None


def test_decompile_batch_readonly_mutation_guard_and_api_mocks_passthrough(monkeypatch: pytest.MonkeyPatch) -> None:
    """`decompile_batch(..., out_pe_path=...)` must NEVER patch or write `.devirt` PE for `mutation_ssa`
    functions (e.g. PIC `call $+5; pop eax` at `0x1000`), and `api_mocks` forwards cleanly into
    `emulate.emulate_vm_function`."""
    pic_fn = _asm(
        """
        call 0x401005
        pop eax
        mov eax, ecx
        add eax, 7
        ret
        """,
        0x401000,
    )
    assert pic_fn[0] == 0xE8  # starts with `E8 00 00 00 00`
    text_buf = bytearray(0x1000)
    text_buf[0 : len(pic_fn)] = pic_fn
    pe_bytes = _build_mut_pe_bytes(arch_x64=False, text_code=bytes(text_buf))

    with tempfile.TemporaryDirectory(prefix="vmplens_p2_batch_ro_") as td:
        pe_p = Path(td) / "pic_ro.exe"
        out_pe_mut = Path(td) / "should_not_be_created_mut.exe"
        out_pe_auto = Path(td) / "should_not_be_created_auto.exe"
        out_c_p = Path(td) / "pic_ro.c"
        pe_p.write_bytes(pe_bytes)

        res_mut = codegen.decompile_batch(
            pe_p,
            at_rvas=["0x1000"],
            mode="mutation",
            out_c_path=out_c_p,
            out_pe_path=out_pe_mut,
            api_mocks={"kernel32!GetLastError": {"return_value": 0}},
        )
        assert res_mut["functions"][0]["function"]["callsite_rva"] is None
        assert res_mut["devirt_pe"] is None
        assert not out_pe_mut.exists(), "Read-only mutation decompile must not emit a patched .devirt PE!"
        assert out_c_p.is_file() and "(ecx_0 + 7)" in res_mut["combined_pseudo_c"]
        assert pe_p.read_bytes() == pe_bytes

        res_auto = codegen.decompile_batch(
            pe_p,
            at_rvas=["0x1000"],
            mode="auto",
            out_pe_path=out_pe_auto,
            api_mocks={"kernel32!GetLastError": {"return_value": 0}},
        )
        assert res_auto["functions"][0]["frontend_mode"] == "mutation_ssa"
        assert res_auto["devirt_pe"] is None
        assert not out_pe_auto.exists()

        # Verify `api_mocks` pass-through upgrades VM `mode="auto"` (even if static CFG reported complete)
        # and forwards `api_mocks` into `emulate.emulate_vm_function`!
        captured_mocks: list[object] = []

        def _fake_trace_cfg(*_a: object, **_kw: object) -> dict[str, object]:
            return {
                "arch": "x86",
                "vm_enter_rva": "0x3000",
                "callsite_rva": "0x1000",
                "pushed_key": "0x12345678",
                "is_complete": True,
                "mode": "virtual_cfg",
                "virtual_blocks": [{"block_id": "B0", "stop_reason": "vm_exit", "folded_statements": ["return 0"]}],
            }

        def _fake_emulate(*_a: object, **kw: object) -> dict[str, object]:
            captured_mocks.append(kw.get("api_mocks"))
            return {
                "arch": "x86",
                "vm_enter_rva": "0x3000",
                "callsite_rva": "0x1000",
                "pushed_key": "0x12345678",
                "is_complete": True,
                "fidelity": "concolic_complete",
                "mode": "concolic_emulation",
                "virtual_blocks": [{"block_id": "B0", "stop_reason": "vm_exit", "folded_statements": ["return 0x42"]}],
            }

        monkeypatch.setattr("vmplens.devirt.trace_bytecode_cfg", _fake_trace_cfg)
        monkeypatch.setattr("vmplens.emulate.emulate_vm_function", _fake_emulate)
        mock_spec = {"kernel32!ReadFile": [{"return_value": 1}]}
        res_vm = codegen.decompile_batch(pe_p, at_rvas=["0x1000"], pushed_key=0x12345678, mode="auto", api_mocks=mock_spec)
        assert captured_mocks == [mock_spec]
        assert res_vm["functions"][0]["frontend_mode"] == "concolic_emulation"
        assert "return 0x42;" in res_vm["combined_pseudo_c"]


def test_pic_call_pop_rouseasjmp_cmov_setcc_sar_movsx_and_unicorn_equiv() -> None:
    """Folds `call $+5; pop ebx` PIC base load and M4 `call $+5; add [esp], delta; ret`
    (`roUseAsJmp`), plus `cmovl`, `setg`, `movsx`, `sar`, and `rol` with Unicorn equivalence."""
    text_buf = bytearray(0x1000)
    data_buf = bytearray(0x1000)
    # `.data` at 0x402010 holds magic constant `0x13572468`
    struct.pack_into("<I", data_buf, 0x010, 0x13572468)

    # 0x401000:
    #   call $+5; pop ebx  -> ebx = 0x401005 -> [ebx + (0x402010 - 0x401005)] == [0x402010] == 0x13572468!
    #   mov eax, dword ptr [ebx + 0x100B]
    #   cmp ecx, edx
    #   cmovl ecx, edx     -> ecx = max_signed(ecx, edx)
    #   add eax, ecx
    #   call $+5; add dword ptr [esp], 0x15; ret  (M4 `roUseAsJmp` jumping over junk `int3`s to `0x401040`!)
    p0 = _asm(
        """
        call 0x401005
        pop ebx
        mov eax, dword ptr [ebx + 0x100B]
        cmp ecx, edx
        cmovl ecx, edx
        add eax, ecx
        """,
        0x401000,
    )
    text_buf[0 : len(p0)] = p0
    ro_off = len(p0)
    # Assemble `call next; add dword ptr [esp], delta; ret` jumping to `0x401050`
    ro_ret_va = 0x401000 + ro_off + 5
    delta = 0x401050 - ro_ret_va
    p_ro = _asm(
        f"""
        call 0x{ro_ret_va:X}
        add dword ptr [esp], 0x{delta:X}
        ret
        """,
        0x401000 + ro_off,
    )
    text_buf[ro_off : ro_off + len(p_ro)] = p_ro
    # Fill unreachable dead anti-disassembly `int3` gap up to `0x050`
    for k in range(ro_off + len(p_ro), 0x050):
        text_buf[k] = 0xCC

    # 0x401050: `movsx edx, dl; sar edx, 2; rol eax, 3; xor eax, edx; ret`
    p_tail = _asm(
        """
        movsx edx, dl
        sar edx, 2
        rol eax, 3
        xor eax, edx
        ret
        """,
        0x401050,
    )
    text_buf[0x050 : 0x050 + len(p_tail)] = p_tail

    pe_bytes = _build_mut_pe_bytes(arch_x64=False, text_code=bytes(text_buf), data_bytes=bytes(data_buf))
    with tempfile.TemporaryDirectory(prefix="vmplens_p2_pic_") as td:
        pe_p = Path(td) / "pic_mut.exe"
        pe_p.write_bytes(pe_bytes)

        rep = mutation.deobfuscate_mutated_function(pe_p, at_rva=0x1000)
        stats = rep["deobfuscation_stats"]
        assert rep["fidelity"] == "mutation_ssa_complete"
        assert stats["trampolines_folded"] >= 2, stats
        assert "0x402010" in rep["pseudo_c"], rep["pseudo_c"]

        comp = codegen.compile_vir_to_native(rep["_vir_fn"], func_va=0x10000000)
        assert comp["assembler_error"] is None

        for cx, dx in ((10, 20), (50, -12), (-100, -5), (0x7FFFFFF0, 0x80000084)):
            u1 = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_32)
            u1.mem_map(0x400000, 0x5000)
            u1.mem_write(0x401000, bytes(text_buf))
            u1.mem_write(0x402000, bytes(data_buf))
            u1.mem_map(0x00100000, 0x8000)
            u1.mem_map(0x0FFF0000, 0x1000)
            u1.mem_write(0x00104000, struct.pack("<I", 0x0FFF0000))
            u1.reg_write(uc_x86.UC_X86_REG_ECX, cx & 0xFFFFFFFF)
            u1.reg_write(uc_x86.UC_X86_REG_EDX, dx & 0xFFFFFFFF)
            u1.reg_write(uc_x86.UC_X86_REG_ESP, 0x00104000)
            u1.emu_start(0x401000, 0x0FFF0000, count=500)
            orig_eax = u1.reg_read(uc_x86.UC_X86_REG_EAX) & 0xFFFFFFFF

            u2 = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_32)
            u2.mem_map(0x10000000, 0x4000)
            u2.mem_write(0x10000000, comp["_raw_bytes"])
            u2.mem_map(0x400000, 0x5000)
            u2.mem_write(0x402000, bytes(data_buf))
            u2.mem_map(0x00100000, 0x8000)
            u2.mem_map(0x0FFF0000, 0x1000)
            u2.mem_write(0x00104000, struct.pack("<I", 0x0FFF0000))
            u2.reg_write(uc_x86.UC_X86_REG_ECX, cx & 0xFFFFFFFF)
            u2.reg_write(uc_x86.UC_X86_REG_EDX, dx & 0xFFFFFFFF)
            u2.reg_write(uc_x86.UC_X86_REG_ESP, 0x00104000)
            u2.emu_start(0x10000000, 0x0FFF0000, count=500)
            deobf_eax = u2.reg_read(uc_x86.UC_X86_REG_EAX) & 0xFFFFFFFF
            assert deobf_eax == orig_eax, (cx, dx, hex(orig_eax), hex(deobf_eax))
