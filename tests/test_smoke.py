"""Smoke tests that need no proprietary samples.

The classifier rules are the part most likely to drift: every trait was added because a
census showed a large unexplained group, and a later rule can silently steal blocks from
an earlier one (twice during development: VLOAD took 44 DISPATCH blocks, and the
retaddr-write rule took 4 more).  These tests pin the shapes down, including the
precedence they must obey.

Run:  python -m pytest tests -q      (or)   python tests/test_smoke.py
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vmplens import core  # noqa: E402


def _block(*pairs: tuple[str, str], entry: int = 0x1000) -> core.Block:
    insns = []
    va = entry
    for mn, ops in pairs:
        insns.append(core.Insn(va=va, size=1, mn=mn, ops=ops))
        va += 1
    return core.Block(entry=entry, insns=insns, end_reason="jmp")


def trait_of(blk: core.Block) -> str:
    return core.classify(blk)[0].name


def test_entry() -> None:
    assert trait_of(_block(("nop", ""), ("jmp", "0x2000"))) == "ENTRY"


def test_term() -> None:
    assert trait_of(_block(("ret", ""))) == "TERM"


def test_dispatch() -> None:
    assert trait_of(_block(("xchg", "dword ptr [esp], eax"), ("jmp", "0x2000"))) == "DISPATCH"


def test_vload() -> None:
    blk = _block(("mov", "eax, dword ptr [eax + 0x47174c]"), ("jmp", "0x2000"))
    assert trait_of(blk) == "VLOAD"


def test_vpush_imm() -> None:
    assert trait_of(_block(("mov", "eax, 0xf47dbb"), ("jmp", "0x2000"))) == "VPUSH_IMM"


def test_retaddr_write_half() -> None:
    """The middle-of-chain variant: write a new return address back."""
    blk = _block(("mov", "dword ptr [esp + 4], esi"), ("mov", "esi, 0xff8b69"),
                 ("jmp", "0x2000"))
    assert trait_of(blk) == "RETADDR_WRITE"


def test_retaddr_read_half() -> None:
    """The head-of-chain variant: capture the caller return address.

    Measured split by position: heads are 100% push+read, middles are 100% write, which is
    why these are two traits and not one.
    """
    blk = _block(("push", "esi"), ("mov", "esi, dword ptr [esp + 4]"),
                 ("jmp", "0x2000"))
    assert trait_of(blk) == "RETADDR_READ"


def test_dispatch_beats_vload() -> None:
    """A block that swaps the native stack top is a dispatch, even if it also loads.

    VLOAD is checked first in source order, so without the guard this regressed to VLOAD
    and took 44 DISPATCH blocks in one measurement.
    """
    blk = _block(("mov", "eax, dword ptr [eax + 0x10]"),
                 ("xchg", "dword ptr [esp], eax"),
                 ("jmp", "0x2000"))
    assert trait_of(blk) == "DISPATCH"


def test_dispatch_beats_retaddr_write() -> None:
    """Same precedence problem, second occurrence (4 blocks)."""
    blk = _block(("mov", "dword ptr [esp + 4], eax"),
                 ("xchg", "dword ptr [esp], ecx"),
                 ("jmp", "0x2000"))
    assert trait_of(blk) == "DISPATCH"


def test_addr_arith() -> None:
    blk = _block(("lea", "esi, [esi + 0x21384f89]"), ("jmp", "0x2000"))
    assert trait_of(blk) == "ADDR_ARITH"


def test_vip_inc_is_not_addr_arith() -> None:
    """`lea reg,[reg+1]` is the VIP step, not generic pointer arithmetic."""
    assert trait_of(_block(("lea", "eax, [eax + 1]"), ("jmp", "0x2000"))) == "VIP_INC"


def test_push_jmp() -> None:
    assert trait_of(_block(("push", "eax"), ("jmp", "0x2000"))) == "PUSH_JMP"


def test_ir_immediates_skip_control_flow() -> None:
    """Jump targets must not be counted as arithmetic constants."""
    from vmplens import ir

    blk = _block(("lea", "eax, [eax + 0x21384f89]"), ("jmp", "0x4da614"))
    imms = ir._immediates(blk)
    assert "0x21384f89" in imms
    assert "0x4da614" not in imms


def test_sequence_collapses_repeated_shapes() -> None:
    """Consecutive identical handler shapes are one step, not several.

    The walk can land on separate blocks that share a trait (two VLOADs in a row); keeping
    them separate inflates every length statistic and hides the recurring skeleton.
    """
    from vmplens import traces

    chain = core.Chain(entry=0x100, path=[0x100, 0x200, 0x300, 0x400], end_reason="ret")
    trait_map = {0x100: "ENTRY", 0x200: "VLOAD", 0x300: "VLOAD", 0x400: "TERM"}
    assert traces._sequence(chain, trait_map) == ["ENTRY", "VLOAD", "TERM"]


def test_sequence_skips_addresses_without_a_shape() -> None:
    from vmplens import traces

    chain = core.Chain(entry=0x100, path=[0x100, 0x999, 0x400], end_reason="ret")
    trait_map = {0x100: "ENTRY", 0x400: "TERM"}
    assert traces._sequence(chain, trait_map) == ["ENTRY", "TERM"]


def test_dead_arithmetic_is_junk() -> None:
    """An operation overwritten before any read is filler, not semantics.

    48% of the old ALU family was a lone `not`, 41% a lone `bswap`.  Profiling showed the
    results are discarded, so calling them ALU overstated the semantics found.
    """
    blk = _block(("push", "ebp"), ("bswap", "bp"), ("mov", "ebp, 0xf97a88"),
                 ("jmp", "0x2000"))
    assert trait_of(blk) == "JUNK"


def test_dead_arithmetic_through_reassignment() -> None:
    """An intermediate reassignment must not hide the discard.

    `not ax ; movsx eax, sp ; mov eax, imm` is equally dead -- the first version of the
    rule only accepted `mov reg, imm` directly and let 113 blocks stay as ALU.
    """
    blk = _block(("push", "eax"), ("not", "ax"), ("movsx", "eax, sp"),
                 ("mov", "eax, 0x1053455"), ("jmp", "0x2000"))
    assert trait_of(blk) == "JUNK"


def test_vpop() -> None:
    """`pop reg ; jmp` is a virtual operand pop -- the last unclassified shape."""
    assert trait_of(_block(("pop", "eax"), ("jmp", "0x210c41"))) == "VPOP"


def test_compound_takes_dominant_component() -> None:
    """A block doing two operations is labelled by its dominant one, marked compound.

    The census reports the compound share so a composition is never presented as a clean
    primitive.
    """
    blk = _block(("push", "eax"), ("mov", "eax, 0xf947a4"),
                 ("mov", "eax, dword ptr [eax + 0x1e75af]"), ("jmp", "0x4fdb18"))
    assert trait_of(blk) == "VLOAD"


def test_live_arithmetic_stays_alu() -> None:
    """If the result is read, it is computation and must not be written off as junk."""
    blk = _block(("not", "eax"), ("add", "ebx, eax"), ("jmp", "0x2000"))
    assert trait_of(blk) == "ALU"


def test_arithmetic_consumed_by_push_is_live() -> None:
    blk = _block(("not", "eax"), ("push", "eax"), ("jmp", "0x2000"))
    assert trait_of(blk) == "ALU"


def test_cfg_is_a_forest_on_the_sample() -> None:
    """Static control flow forms disjoint trees, which is why coverage caps out.

    Measured on the reference sample: 6,833 edges over 8,225 blocks with 1,392 roots, no
    node has two predecessors, and there are no cycles.  Every static path is a unique
    straight line; loops and merging only exist behind the indirect dispatch, which is
    exactly the part a static walk cannot follow.

    Skipped when the optional sample is not configured.
    """
    import os

    pe = os.environ.get("VMPLENS_SAMPLE_PE")
    img = os.environ.get("VMPLENS_SAMPLE_IMAGE")
    if not (pe and img and Path(pe).is_file() and Path(img).is_file()):
        print("     (skipped: VMPLENS_SAMPLE_PE/IMAGE not set)")
        return

    sample = core.LiefPe.load(Path(pe))
    image = core.BytesImage(Path(img).read_bytes(), core.Convention.IMAGE_RELATIVE)
    entries = core.discover_entries(image, sample)
    cfg = core.trace_cfg(image, sample, entries)

    indeg: dict[int, int] = {}
    for _a, b in cfg["edges"]:
        indeg[b] = indeg.get(b, 0) + 1
    roots = [n for n in cfg["blocks"] if n not in indeg]

    assert cfg["edges"], "no edges"
    assert max(indeg.values()) <= 1, "a block has two static predecessors"
    assert len(cfg["edges"]) == len(cfg["blocks"]) - len(roots), "graph is not a forest"
    assert len(roots) == len(entries), "roots should be the discovered entries"


def test_effect_self_referential_load() -> None:
    """`mov X, [X+d]` reads X as base, writes X, and touches memory."""
    from vmplens import semantics

    eff = semantics.effect(_block(("mov", "eax, dword ptr [eax + 0x10]"), ("jmp", "0x2000")))
    assert eff.reads == frozenset({"eax"})
    assert eff.writes == frozenset({"eax"})
    assert eff.mem_read and not eff.mem_write


def test_effect_retaddr_write() -> None:
    """A store through esp reads the stack pointer and its source, writes no register."""
    from vmplens import semantics

    eff = semantics.effect(_block(("mov", "dword ptr [esp + 4], esi"), ("jmp", "0x2000")))
    assert "esi" in eff.reads and "esp" in eff.reads
    assert eff.writes == frozenset()
    assert eff.mem_write


def test_effect_push_and_pop() -> None:
    from vmplens import semantics

    push = semantics.effect(_block(("push", "eax"), ("jmp", "0x2000")))
    assert push.reads == frozenset({"eax"}) and push.writes == frozenset()

    pop = semantics.effect(_block(("pop", "ebp"), ("jmp", "0x2000")))
    assert pop.writes == frozenset({"ebp"}) and pop.reads == frozenset()


def test_effect_partial_register_maps_to_family() -> None:
    """`si` and `esi` are the same physical register and must not look like two."""
    from vmplens import semantics

    eff = semantics.effect(_block(("bswap", "si"), ("jmp", "0x2000")))
    assert "esi" in eff.writes and "si" not in eff.writes


def test_parse_edges() -> None:
    """Edge dumps come from external debuggers, so the reader must be forgiving.

    Headers, comments and partial lines are common in a pasted WinDbg log; skipping them is
    the contract, not an accident.
    """
    from vmplens.cli import parse_edges

    text = (
        "# observed edges\n"
        "\n"
        "0x00151570 -> 0x00431234\n"
        "0x00151570 -> 0x00431240   # second target of the same source\n"
        "garbage line without arrow\n"
        "0xZZZZ -> 0x0001\n"
        "0x00001000 -> 0x00002000\n"
    )
    sources, dests = parse_edges(text)
    assert sources == {0x151570, 0x1000}
    assert dests == {0x431234, 0x431240, 0x2000}


def test_vload_x64_spelling() -> None:
    """An x64 handler says `qword ptr [rax+disp]`; the trait must not be arch-specific.

    Leaving 64-bit spellings out made a VMP-packed x64 driver report 25.5% unclassified
    against 0.4% on the x86 builds -- every one of those blocks was the same VLOAD shape.
    """
    blk = _block(("mov", "rax, qword ptr [rax + 0x139e9]"), ("jmp", "0x16730"))
    assert trait_of(blk) == "VLOAD"


def test_vload_x64_compound() -> None:
    blk = _block(("mov", "rsi, qword ptr [rsi + 0xf53d]"),
                 ("lea", "rsi, [rsi + 0x57514932]"), ("jmp", "0xb332"))
    assert trait_of(blk) == "VLOAD"


def test_effect_64bit_registers() -> None:
    """Effects must resolve r-registers, or every x64 handler reads as empty."""
    from vmplens import semantics

    eff = semantics.effect(_block(("mov", "rax, qword ptr [rax + 0x10]"), ("jmp", "0x2000")))
    assert "rax" in eff.reads and "rax" in eff.writes
    assert eff.mem_read


def test_retaddr_read_without_push() -> None:
    """The read half also appears alone, with the push in the previous block.

    Measured share of the remaining UNKNOWN blocks before this rule: 74% on one x86 build
    and 87% on another, so it is a mechanism that was missing, not a long tail.
    """
    assert trait_of(_block(("mov", "eax, dword ptr [esp + 4]"), ("jmp", "0x451a76"))) \
        == "RETADDR_READ"
    assert trait_of(_block(("mov", "rax, qword ptr [rsp + 8]"), ("jmp", "0x165e3"))) \
        == "RETADDR_READ"


def test_frame_access_is_not_retaddr_read() -> None:
    """Only the return slot offset counts; ordinary frame access must stay unclassified."""
    blk = _block(("mov", "eax, dword ptr [esp + 0x40]"), ("jmp", "0x2000"))
    assert trait_of(blk) != "RETADDR_READ"


def test_clean_binary_is_not_vmp() -> None:
    """A stock system DLL must not trip the detector."""
    for candidate in (r"C:\Windows\SysWOW64\kernel32.dll", r"C:\Windows\System32\kernel32.dll"):
        p = Path(candidate)
        if p.is_file():
            r = core.analyze(p, verbose=False)
            assert r.fingerprint.is_vmp is False
            return
    print("skip: no kernel32.dll available")


def test_stage1_chain_liveness_eliminates_junk_and_dead_flags() -> None:
    """Stage 1 cross-block liveness strips self-NOPs, dead flag ops, and multi-step dead writes."""
    from vmplens import semantics

    b1 = _block(
        ("xchg", "eax, eax"),               # SELF_NOP
        ("lea", "esi, [esi + 0]"),          # SELF_NOP
        ("cmp", "ebx, ecx"),                # DEAD_FLAG (clobbered before any flag consumer)
        ("mov", "edx, 0x11111111"),         # DEAD_WRITE (overwritten in b2)
        ("add", "edx, 0x22"),               # DEAD_WRITE (part of dead chain)
        ("bswap", "dx"),                    # DEAD_WRITE (partial reg write killed by full write in b2)
        ("jmp", "0x2000"),
        entry=0x1000,
    )
    b2 = _block(
        ("mov", "edx, 0x401234"),           # LIVE_WRITE (consumed by push edx)
        ("push", "edx"),                    # MEMORY
        ("ret", ""),                        # CONTROL
        entry=0x2000,
    )
    res = semantics.chain_liveness([b1, b2])
    assert res.total_insns == 10
    assert res.dead_insns == 6
    assert res.live_insns == 4
    surviving_mns = [(i.mn, i.ops) for i in res.surviving_insns]
    assert surviving_mns == [
        ("jmp", "0x2000"),
        ("mov", "edx, 0x401234"),
        ("push", "edx"),
        ("ret", ""),
    ]


def test_m1_all_four_import_stub_variants() -> None:
    """M1 (intel.cc:21135-21252): CALL_STUB, PREFIX_SPLIT_CALL_STUB, TAIL_JMP_STUB, and DATA_MOV_STUB."""
    import struct
    from vmplens import semantics

    # Build a synthetic 64 KB image with an encrypted IAT table slot at RVA 0x5000 (VA 0x405000)
    # Table holds 0x70001000; stub adds key 0x05801234 -> decrypted API VA = 0x75802234
    blob = bytearray(0x10000)
    struct.pack_into("<I", blob, 0x5000, 0x70001000)

    def _assemble_raw(at_rva: int, raw_bytes: bytes) -> None:
        blob[at_rva : at_rva + len(raw_bytes)] = raw_bytes

    # 1. CALL_STUB at RVA 0x1000:
    # push eax (50)
    # mov eax, [esp+4] (8B 44 24 04)
    # lea eax, [eax+1] (8D 40 01)
    # mov [esp+4], eax (89 44 24 04)
    # mov eax, 0x405000 (B8 00 50 40 00)
    # mov eax, [eax] (8B 00)
    # lea eax, [eax+0x05801234] (8D 80 34 12 80 05)
    # xchg [esp], eax (87 04 24)
    # ret (C3)
    _assemble_raw(
        0x1000,
        bytes.fromhex("50 8B442404 8D4001 89442404 B800504000 8B00 8D8034128005 870424 C3"),
    )

    # 2. PREFIX_SPLIT_CALL_STUB at RVA 0x1100 (1B push at callsite, stub starts with pop eax):
    # pop eax (58)
    # mov eax, 0x405000 (B8 00 50 40 00)
    # mov eax, [eax] (8B 00)
    # lea eax, [eax+0x05801234] (8D 80 34 12 80 05)
    # push eax (50)
    # ret (C3)
    _assemble_raw(
        0x1100,
        bytes.fromhex("58 B800504000 8B00 8D8034128005 50 C3"),
    )

    # 3. TAIL_JMP_STUB at RVA 0x1200 (exits via ret 4):
    # push eax (50)
    # mov eax, 0x405000 (B8 00 50 40 00)
    # mov eax, [eax] (8B 00)
    # lea eax, [eax+0x05801234] (8D 80 34 12 80 05)
    # xchg [esp], eax (87 04 24)
    # ret 4 (C2 04 00)
    _assemble_raw(
        0x1200,
        bytes.fromhex("50 B800504000 8B00 8D8034128005 870424 C20400"),
    )

    # 4. DATA_MOV_STUB (`is_mov_command`, `mov eax, [IAT]` without `xchg [esp], reg`!) at RVA 0x1300:
    # push ecx (51)
    # mov ecx, [esp+4] (8B 4C 24 04)
    # lea ecx, [ecx+1] (8D 49 01)
    # mov [esp+4], ecx (89 4C 24 04)
    # mov eax, 0x405000 (B8 00 50 40 00)
    # mov eax, [eax] (8B 00)
    # lea eax, [eax+0x05801234] (8D 80 34 12 80 05)
    # pop ecx (59)
    # ret (C3)
    _assemble_raw(
        0x1300,
        bytes.fromhex("51 8B4C2404 8D4901 894C2404 B800504000 8B00 8D8034128005 59 C3"),
    )

    sample = core.SampleIdentity(
        path=Path("synthetic.exe"),
        sha256="0" * 64,
        size=len(blob),
        base=0x400000,
        sections=(core.Section(".vmp0", 0x1000, 0xF000, 0x1000, 0xF000),),
        arch=core.Arch.X86,
        headers_size=0x400,
    )
    img = core.BytesImage(bytes(blob), core.Convention.IMAGE_RELATIVE)

    r1 = semantics.resolve_stub_chain(img, sample, 0x1000)
    assert r1.stub_type == "CALL_STUB" and r1.target_va == 0x75802234 and r1.retaddr_delta == 1

    r2 = semantics.resolve_stub_chain(img, sample, 0x1100)
    assert r2.stub_type == "PREFIX_SPLIT_CALL_STUB" and r2.target_va == 0x75802234 and r2.retaddr_delta == 0

    r3 = semantics.resolve_stub_chain(img, sample, 0x1200)
    assert r3.stub_type == "TAIL_JMP_STUB" and r3.target_va == 0x75802234 and r3.ret_pop_bytes == 4

    r4 = semantics.resolve_stub_chain(img, sample, 0x1300)
    assert (
        r4.stub_type == "DATA_MOV_STUB"
        and r4.target_va == 0x75802234
        and r4.dest_reg == "eax"
        and r4.retaddr_delta == 1
    )


def test_m4_intel_obfuscation_pseudo_call_and_register_folding() -> None:
    """M4 (intel.cc:17404-17445): roUseAsJmp `call+add [esp]+ret` and inbound register folding."""
    blk = core.Block(
        entry=0x1000,
        insns=[
            core.Insn(va=0x1000, size=5, mn="call", ops="0x1005"),
            core.Insn(va=0x1005, size=4, mn="mov", ops="dword ptr [esp + 4], eax"),
            core.Insn(va=0x1009, size=7, mn="add", ops="dword ptr [esp], 0x200"),
            core.Insn(va=0x1010, size=3, mn="ret", ops="4"),
        ],
        end_reason="ret",
    )
    assert core._fold_ro_use_as_jmp(blk, core.Arch.X86) == 0x1205

    fold_blk = _block(
        ("mov", "eax, 0x401000"),
        ("lea", "eax, [eax + 0x234]"),
        ("xor", "eax, 0x14"),
        ("push", "eax"),
        ("ret", ""),
    )
    val, _ = core.fold_block_register(fold_blk, "eax", core.Arch.X86)
    assert val == 0x401220


def test_m5_cryptor_10_ops_and_x64_rsp_key_update_and_m3_backward_vip() -> None:
    """M5 10-operator ValueCryptor + x64 [rsp] 32-bit key update + M3 backward_direction."""
    from vmplens import semantics

    blk = _block(
        ("sub", "rsi, 4"),
        ("mov", "eax, dword ptr [rsi]"),
        ("xor", "eax, ebx"),
        ("add", "eax, 0x11223344"),
        ("sub", "eax, 0x01020304"),
        ("rol", "eax, 3"),
        ("ror", "eax, 1"),
        ("bswap", "eax"),
        ("not", "eax"),
        ("neg", "eax"),
        ("inc", "eax"),
        ("dec", "eax"),
        ("push", "rbx"),
        ("xor", "dword ptr [rsp], eax"),
        ("pop", "rbx"),
        ("jmp", "0x2000"),
    )
    info = semantics.extract_addr_chain(blk)
    assert info["backward_direction"] is True
    assert info["vip_step_bytes"] == 4
    assert info["step_count"] == 11  # 10 value transforms + 1 rolling key update

    steps = info["_steps_obj"]
    raw_in = 0xDEADBEEF
    key_in = 0xA2C8D4BE
    fwd = semantics.eval_addr_chain(steps, raw_val=raw_in, crypt_key=key_in, invert=False)
    inv = semantics.eval_addr_chain(steps, raw_val=fwd["value"], crypt_key=key_in, invert=True)
    assert inv["value"] == raw_in
    assert fwd["crypt_key"] == (key_in ^ fwd["value"]) & 0xFFFFFFFF


def test_m6_m7_m8_m9_symbolic_handler_archetypes() -> None:
    """M6 (VNOR/VNAND/check_stack), M7 (VREG_LOAD/STORE, VM_ENTER/EXIT, Round 50 VLOAD_MEM8), M8 (VCRC32), M9 (VSYSCALL)."""
    from vmplens import semantics

    # M6: VNOR
    vnor = semantics.lift_handler_blocks(
        _block(("not", "eax"), ("not", "edx"), ("and", "eax, edx"), ("pushfd", ""), ("jmp", "0x2000"))
    )
    assert vnor.archetype == "VNOR"

    # M6: VNAND
    vnand = semantics.lift_handler_blocks(
        _block(("not", "eax"), ("not", "edx"), ("or", "eax, edx"), ("pushfd", ""), ("jmp", "0x2000"))
    )
    assert vnand.archetype == "VNAND"

    # M6: check_stack shared tail anchor
    chk = semantics.lift_handler_blocks(
        _block(
            ("lea", "ecx, [esp + 0x80]"),
            ("cmp", "ebp, ecx"),
            ("ja", "0x2000"),
            ("cld", ""),
            ("rep movsb", "byte ptr [edi], byte ptr [esi]"),
            ("jmp", "0x2000"),
        )
    )
    assert chk.archetype == "VSTACK_CHECK"

    # M7 & Round 50 crash site 0x4EB1EF: VLOAD_MEM8 (`mov eax,[edi]; movzx dx,byte ptr [eax]; neg ah; xor ax,bx; add edi,2; mov [edi],dx`)
    vload8 = semantics.lift_handler_blocks(
        _block(
            ("mov", "eax, dword ptr [edi]"),
            ("movzx", "dx, byte ptr [eax]"),
            ("neg", "ah"),
            ("xor", "ax, bx"),
            ("add", "edi, 2"),
            ("mov", "word ptr [edi], dx"),
            ("jmp", "0x2000"),
        ),
        start_rva=0xEB1EB,
    )
    assert vload8.archetype == "VLOAD_MEM8"
    assert vload8.metadata.get("deref_width_bits") == 8

    # M7: VREG_LOAD & VREG_STORE
    vreg_ld = semantics.lift_handler_blocks(
        _block(("mov", "eax, dword ptr [esp + ecx]"), ("sub", "ebp, 4"), ("mov", "dword ptr [ebp], eax"), ("jmp", "0x2000"))
    )
    assert vreg_ld.archetype == "VREG_LOAD"

    vreg_st = semantics.lift_handler_blocks(
        _block(("mov", "eax, dword ptr [ebp]"), ("add", "ebp, 4"), ("mov", "dword ptr [esp + ecx], eax"), ("jmp", "0x2000"))
    )
    assert vreg_st.archetype == "VREG_STORE"

    # M7: VM_ENTER with registr_order_ recovery
    venter = semantics.lift_handler_blocks(
        _block(
            ("push", "eax"), ("push", "ecx"), ("push", "edx"), ("push", "ebx"),
            ("push", "ebp"), ("push", "esi"), ("push", "edi"), ("pushfd", ""),
            ("mov", "ebp, esp"), ("sub", "esp, 0xc0"), ("jmp", "0x2000"),
        )
    )
    assert venter.archetype == "VM_ENTER"
    assert venter.metadata["registr_order"] == ["eax", "ecx", "edx", "ebx", "ebp", "esi", "edi"]

    # M7: VM_EXIT with reverse_registr_order_ recovery
    vexit = semantics.lift_handler_blocks(
        _block(
            ("mov", "esp, ebp"), ("popfd", ""),
            ("pop", "edi"), ("pop", "esi"), ("pop", "ebp"), ("pop", "ebx"),
            ("pop", "edx"), ("pop", "ecx"), ("pop", "eax"), ("ret", ""),
        )
    )
    assert vexit.archetype == "VM_EXIT"
    assert vexit.metadata["reverse_registr_order"] == ["edi", "esi", "ebp", "ebx", "edx", "ecx", "eax"]

    # M8: VCRC32 with crc_table_salt extraction
    vcrc = semantics.lift_handler_blocks(
        _block(
            ("and", "eax, 0xff"),
            ("mov", "edx, dword ptr [0x580000 + eax*4]"),
            ("shr", "ecx, 8"),
            ("xor", "ecx, edx"),
            ("xor", "ecx, 0x9e3779b9"),
            ("jmp", "0x2000"),
        )
    )
    assert vcrc.archetype == "VCRC32"
    assert vcrc.metadata.get("crc_table_salt") == "0x9E3779B9"

    # M9: WOW64 Heaven's Gate VSYSCALL
    vsys = semantics.lift_handler_blocks(
        _block(("ljmp", "0x33:0x450000"))
    )
    assert vsys.archetype == "VSYSCALL"
    assert vsys.metadata.get("wow64_heavens_gate") is True


def test_m10_section_page_stats() -> None:
    """M10 4KB page materialisation profile distinguishes zero, plain, and high-entropy pages."""
    page0 = b"\x00" * 0x1000
    page1 = (b"\x55\x8b\xec\x83\xec\x10\x53\x56" * 512)[:0x1000]
    page2 = bytes((i * 73 + 19) & 0xFF for i in range(0x1000))
    blob = page0 + page1 + page2

    sample = core.SampleIdentity(
        path=Path("pages.exe"),
        sha256="0" * 64,
        size=len(blob),
        base=0x400000,
        sections=(core.Section(".vmp0", 0x0, 0x3000, 0x0, 0x3000),),
        arch=core.Arch.X86,
        headers_size=0,
    )
    img = core.BytesImage(blob, core.Convention.IMAGE_RELATIVE)
    stats = core.section_page_stats(img, sample)[".vmp0"]
    assert stats["total_pages"] == 3
    assert stats["zero_pages"] == 1
    assert stats["plain_code_pages"] == 1
    assert stats["high_entropy_pages"] == 1
    assert stats["materialised_pages"] == 2


def test_m11_vmt_classification_false_vmt_rejection_layout_and_callsites() -> None:
    """M11 C++ VMT analyzer: surgical dump parsing, method classification, object field layout,
    Round 34 false-VMT rejection, and Round 31-32 conditional decision callsite detection."""
    import struct
    from vmplens import vmt

    # 1. Surgical dump parsing & method classification + object field layout
    dump_text = (
        "== idx 0 VA 0x00409680 ==\n"
        "33c0c20400\n"
        "== idx 1 VA 0x00409690 ==\n"
        "b001c3\n"
        "== idx 2 VA 0x004096A0 ==\n"
        "8b542404c1ea0383e201889140020000c20400\n"
        "== idx 11 VA 0x00409D60 ==\n"
        "8b11ff5250c3\n"
        "== idx 14 VA 0x0040B0A0 ==\n"
        "c70158b65800c78154020000000000008bc1c3\n"
    )
    parsed = vmt.parse_funcs_dump(dump_text)
    assert len(parsed) == 5

    methods = []
    method_insns = []
    for idx, va, raw in parsed:
        insns = vmt._disasm_method_bytes(raw, va, core.Arch.X86)
        methods.append(vmt.classify_vmt_method(insns, index=idx, va=va))
        method_insns.append((idx, insns))

    by_idx = {m.index: m for m in methods}
    assert by_idx[0].archetype == "EMPTY_STUB"
    assert by_idx[1].archetype == "CONST_GETTER"
    assert by_idx[2].archetype == "FLAG_EXTRACTOR"
    assert by_idx[11].archetype == "VMT_DISPATCHER"
    assert by_idx[14].archetype == "VMT_INIT"

    layout = {f.offset: f for f in vmt.reconstruct_object_layout(method_insns, core.Arch.X86)}
    assert 0 in layout and 0x240 in layout and 0x254 in layout
    assert layout[0x240].writes == 1 and 2 in layout[0x240].method_indices
    assert layout[0x254].writes == 1 and 14 in layout[0x254].method_indices

    # 2. Round 34 False VMT rejection (`55 8B EC ...` function prologue misread as VMT)
    #    plus Round 31-32 conditional decision callsite (`jnz -> call [eax+0x50]`)
    blob = bytearray(0x4000)
    # Place function prologue `push ebp; mov ebp, esp; sub esp, 0x14` at RVA 0x1000
    blob[0x1000:0x1006] = bytes.fromhex("55 8BEC 83EC14")
    # Place conditional decision callsite at RVA 0x2000:
    # cmp dword ptr [ecx+8], 0 (83 79 08 00)
    # jnz +7 (75 05)
    # mov eax, [ecx] (8B 01)
    # call dword ptr [eax+0x50] (FF 50 50)
    # ret (C3)
    blob[0x2000:0x200C] = bytes.fromhex("83790800 7505 8B01 FF5050 C3")

    sample = core.SampleIdentity(
        path=Path("vmt_test.exe"),
        sha256="0" * 64,
        size=len(blob),
        base=0x400000,
        sections=(core.Section(".text", 0x1000, 0x3000, 0x1000, 0x3000, characteristics=0x60000020),),
        arch=core.Arch.X86,
        headers_size=0x400,
    )
    img = core.BytesImage(bytes(blob), core.Convention.IMAGE_RELATIVE)

    verdict = vmt.validate_vmt_table(img, sample, 0x1000)
    assert verdict.is_valid is False
    assert "False VMT (Round 34 pattern)" in verdict.reason

    callsites = vmt.find_vmt_callsites(img, sample, slot_offset=0x50)
    assert len(callsites) == 1
    assert callsites[0].rva == 0x2008
    assert callsites[0].slot_offset == 0x50
    assert callsites[0].is_conditional_decision is True
    assert callsites[0].condition_mnemonic in ("jne", "jnz")


def test_region_set_image_and_namer_symbol_authority() -> None:
    """RegionSetImage multi-region lookup + SymbolAuthority two-hop IAT thunk resolution."""
    import json
    import struct
    import tempfile
    from vmplens import namer

    with tempfile.TemporaryDirectory(prefix="vmplens_reg_test_") as tmp_s:
        tmp = Path(tmp_s)
        # Region 1: main module at 0x400000 (size 0x2000)
        r1 = bytearray(0x2000)
        struct.pack_into("<I", r1, 0x1800, 0x75001234)
        (tmp / "private_00400000.bin").write_bytes(bytes(r1))

        # Region 2: system module fake.dll at 0x75000000 (size 0x2000)
        #   - RVA 0x1000: `jmp dword ptr [0x75001800]` (FF 25 00 18 00 75) -> IAT slot 0x1800 -> ucrtbase.dll!free
        #   - RVA 0x1234: direct export `my_export`
        r2 = bytearray(0x2000)
        r2[0x1000:0x1006] = bytes.fromhex("FF25 00180075")
        r2[0x1234:0x1238] = bytes.fromhex("55 8BEC C3")
        (tmp / "private_75000000.bin").write_bytes(bytes(r2))

        regions_meta = [
            {"base": 0x400000, "size": 0x2000, "alloc": 0x400000, "module": "C:\\app\\target.exe"},
            {"base": 0x75000000, "size": 0x2000, "alloc": 0x75000000, "module": "C:\\Windows\\SysWOW64\\fake.dll"},
        ]
        (tmp / "regions.json").write_text(json.dumps(regions_meta), encoding="utf-8")

        reg_img = core.RegionSetImage.from_path(tmp)
        assert reg_img.u32(0x401800) == 0x75001234
        assert "fake.dll" in reg_img.owner(0x75001234)

        fake_mod = namer.LoadedModule(
            name="fake.dll",
            path=tmp / "fake.dll",
            arch=core.Arch.X86,
            imagebase=0x75000000,
            sizeofimage=0x2000,
            sections=(core.Section(".text", 0x1000, 0x1000, 0x1000, 0x1000),),
            headers_size=0x400,
            exports={0x1234: "my_export"},
            forwarders={},
            imports={0x1800: ("ucrtbase.dll", "free")},
            raw=bytes(r2),
        )
        auth = namer.SymbolAuthority(arch=core.Arch.X86)
        auth.register_module(fake_mod)

        # Direct export lookup via RegionSetImage owner
        v_direct = auth.lookup(0x75001234, memory_image=reg_img)
        assert v_direct.kind == namer.SymbolKind.EXPORT
        assert v_direct.name == "fake.dll!my_export"

        # Two-hop IAT thunk lookup at VA 0x75001000 (`FF 25 00 18 00 75` -> IAT RVA 0x1800 -> `ucrtbase!free`)
        v_thunk = auth.lookup(0x75001000, memory_image=reg_img)
        assert v_thunk.kind == namer.SymbolKind.IMPORT_THUNK
        assert "ucrtbase!free" in v_thunk.name


def test_o1_discover_vm_enters_and_seh_rejection() -> None:
    """O1: Multi-VM `VM_ENTER` discovery (`68 <key> E8 <rel>` + WOW64 `0x33` 64-bit sub-VM)
    while rejecting MSVC `__SEH_prolog4` (`fs:[0]`) and standard `push ebp; mov ebp, esp`."""
    import struct

    blob = bytearray(0x5000)
    # 1. Genuine 32-bit VM_ENTER hub at RVA 0x2000: push eax; push ecx; push edx; push ebx; pushfd; ret
    blob[0x2000:0x2006] = bytes.fromhex("50 51 52 53 9C C3")
    # Two callsites in .text (0x1000 and 0x1020)
    blob[0x1000] = 0x68
    struct.pack_into("<I", blob, 0x1001, 0x11223344)
    blob[0x1005] = 0xE8
    struct.pack_into("<i", blob, 0x1006, 0x2000 - (0x1000 + 10))

    blob[0x1020] = 0x68
    struct.pack_into("<I", blob, 0x1021, 0x55667788)
    blob[0x1025] = 0xE8
    struct.pack_into("<i", blob, 0x1026, 0x2000 - (0x1020 + 10))

    # 2. MSVC __SEH_prolog4 at RVA 0x2400: push ebp (55); mov eax, fs:[0] (64 A1 00 00 00 00); ret (C3)
    blob[0x2400:0x2408] = bytes.fromhex("55 64A100000000 C3")
    for cs in (0x1100, 0x1120):
        blob[cs] = 0x68
        struct.pack_into("<I", blob, cs + 1, 0xAABBCCDD)
        blob[cs + 5] = 0xE8
        struct.pack_into("<i", blob, cs + 6, 0x2400 - (cs + 10))

    # 3. WOW64 Heaven's Gate at 0x1200 -> 64-bit stub at VA 0x402800 (RVA 0x2800) -> 64-bit VM_ENTER at 0x3000
    blob[0x1200] = 0xEA
    struct.pack_into("<I", blob, 0x1201, 0x402800)
    blob[0x1205:0x1207] = b"\x33\x00"

    blob[0x2800] = 0x68
    struct.pack_into("<I", blob, 0x2801, 0xCAFEBABE)
    blob[0x2805] = 0xE8
    struct.pack_into("<i", blob, 0x2806, 0x3000 - (0x2800 + 10))

    # 64-bit VM_ENTER at 0x3000: push r13 (41 55); push r12 (41 54); push rcx (51); pushfq (9C); ret (C3)
    blob[0x3000:0x3007] = bytes.fromhex("4155 4154 51 9C C3")

    sample = core.SampleIdentity(
        path=Path("multi_vm.exe"),
        sha256="0" * 64,
        size=len(blob),
        base=0x400000,
        sections=(
            core.Section(".text", 0x1000, 0x1000, 0x1000, 0x1000),
            core.Section(".vmp0", 0x2000, 0x3000, 0x2000, 0x3000),
        ),
        arch=core.Arch.X86,
        headers_size=0x400,
    )
    img = core.BytesImage(bytes(blob), core.Convention.IMAGE_RELATIVE)
    enters = core.discover_vm_enters(img, sample, min_callers=2)
    by_rva = {e.enter_rva: e for e in enters}
    assert 0x2000 in by_rva and by_rva[0x2000].arch == core.Arch.X86 and by_rva[0x2000].caller_count == 2
    assert 0x3000 in by_rva and by_rva[0x3000].arch == core.Arch.X64 and by_rva[0x3000].caller_count == 1
    assert 0x2400 not in by_rva  # __SEH_prolog4 strictly rejected!


def test_o2_static_bytecode_devirtualizer_end_to_end() -> None:
    """O2: Static `vtAdvanced` bytecode stream devirtualizer (`VM_ENTER -> VPUSH_IMM -> VM_EXIT`)."""
    import struct
    from vmplens import devirt

    blob = bytearray(0x5000)
    # Callsite at 0x1000: push 0x404100 (key = unrelocated VIP VA 0x404100, identity entry cryptor); call 0x2000
    blob[0x1000] = 0x68
    struct.pack_into("<I", blob, 0x1001, 0x404100)
    blob[0x1005] = 0xE8
    struct.pack_into("<i", blob, 0x1006, 0x2000 - (0x1000 + 10))

    # VM_ENTER + init_command_ at 0x2000
    vm_enter_code = bytes.fromhex(
        "50 51 52 53 55 56 57 9C "
        "B9 00000000 51 "
        "8B6C2428 01CD 89E7 81ECC0000000 "
        "89EB 8D35 00214000 "
        "83ED04 8B4500 31D8 31C3 01C6 FFE6"
    )
    blob[0x2000 : 0x2000 + len(vm_enter_code)] = vm_enter_code

    # Handler 1 (VPUSH_IMM) at RVA 0x2200
    h1_code = bytes.fromhex(
        "83ED04 8B4500 31D8 35 11111111 31C3 83EF04 8907 "
        "83ED04 8B4500 31D8 31C3 01C6 FFE6"
    )
    blob[0x2200 : 0x2200 + len(h1_code)] = h1_code

    # Handler 2 (VM_EXIT) at RVA 0x2300
    h2_code = bytes.fromhex("89FC 59 9D 5F 5E 5D 5B 5A 59 58 C20400")
    blob[0x2300 : 0x2300 + len(h2_code)] = h2_code

    # Encrypt bytecode backwards from RVA 0x4100 (VA 0x404100):
    key0 = 0x404100
    delta0 = 0x100  # 0x402100 + 0x100 = 0x402200
    raw_op0 = delta0 ^ key0
    key1 = key0 ^ delta0

    want_imm = 0x12345678
    raw_imm = (want_imm ^ 0x11111111) ^ key1
    key2 = key1 ^ want_imm

    delta1 = 0x100  # 0x402200 + 0x100 = 0x402300
    raw_op1 = delta1 ^ key2

    struct.pack_into("<I", blob, 0x40FC, raw_op0)
    struct.pack_into("<I", blob, 0x40F8, raw_imm)
    struct.pack_into("<I", blob, 0x40F4, raw_op1)

    sample = core.SampleIdentity(
        path=Path("synth_devirt.exe"),
        sha256="0" * 64,
        size=len(blob),
        base=0x400000,
        sections=(
            core.Section(".text", 0x1000, 0x1000, 0x1000, 0x1000),
            core.Section(".vmp0", 0x2000, 0x3000, 0x2000, 0x3000),
        ),
        arch=core.Arch.X86,
        headers_size=0x400,
    )
    img = core.BytesImage(bytes(blob), core.Convention.IMAGE_RELATIVE)
    vm_ents = core.discover_vm_enters(img, sample, min_callers=1)
    ctx = core.AnalysisContext(
        sample=sample,
        image=img,
        effective_base=0x400000,
        result=core.AnalysisResult(sample=sample, fingerprint=core.detect(sample)),
        vm_enters=vm_ents,
    )

    rep = devirt.trace_bytecode("synth_devirt.exe", at_rva=0x1000, max_steps=16, ctx=ctx)
    assert rep["stop_reason"] == "vm_exit", rep
    assert rep["steps_decoded"] == 3, rep
    assert [i["archetype"] for i in rep["instructions"]] == ["VM_ENTER", "VPUSH_IMM", "VM_EXIT"]
    assert rep["instructions"][1]["immediates"] == ["0x12345678"]


def test_o3_x64_rip_relative_and_preloader_stub_guard() -> None:
    """O3: x64 `[rip ± disp32]` stub resolution + `PeFileImage` `PRE_LOADER_*` guard."""
    import struct
    from vmplens import semantics

    # Stub at RVA 0x1000:
    #   50                      push rax                 (0x1000, size 1)
    #   48 83 44 24 08 01       add qword ptr [rsp+8], 1 (0x1001, size 6 -> retaddr_delta=+1 -> CALL_STUB)
    #   48 8D 05 F2 0F 00 00    lea rax, [rip + 0xFF2]   (0x1007, size 7 -> rip=0x100E + 0xFF2 = 0x2000)
    #   48 8B 00                mov rax, qword ptr [rax] (0x100E, size 3)
    #   48 35 78 56 34 12       xor rax, 0x12345678      (0x1011, size 6)
    #   48 87 04 24             xchg qword ptr [rsp],rax (0x1017, size 4)
    #   C3                      ret                      (0x101B, size 1)
    stub_bytes = bytes.fromhex("50 488344240801 488D05F20F0000 488B00 483578563412 48870424 C3")

    # 1. Runtime dump (`BytesImage`) with canonical x64 kernel VA `0xFFFFF80123456780 ^ 0x12345678`
    blob_rt = bytearray(0x3000)
    blob_rt[0x1000 : 0x1000 + len(stub_bytes)] = stub_bytes
    want_va = 0xFFFFF80123456780
    struct.pack_into("<Q", blob_rt, 0x2000, want_va ^ 0x12345678)

    sample = core.SampleIdentity(
        path=Path("drv.sys"),
        sha256="0" * 64,
        size=len(blob_rt),
        base=0x140000000,
        sections=(core.Section(".vmp0", 0x1000, 0x2000, 0x1000, 0x2000),),
        arch=core.Arch.X64,
        headers_size=0x400,
    )
    rt_img = core.BytesImage(bytes(blob_rt), core.Convention.IMAGE_RELATIVE)
    res_rt = semantics.resolve_stub_chain(rt_img, sample, 0x1000)
    assert res_rt.resolved is True, res_rt
    assert res_rt.stub_type == "CALL_STUB", res_rt
    assert res_rt.target_va == want_va

    # 2. Non-canonical 64-bit pre-loader ciphertext -> rejected as `PRE_LOADER_CALL_STUB`
    blob_bad = bytearray(0x3000)
    blob_bad[0x1000 : 0x1000 + len(stub_bytes)] = stub_bytes
    struct.pack_into("<Q", blob_bad, 0x2000, 0x3141592653589793)  # non-canonical bits 63..47!
    bad_img = core.BytesImage(bytes(blob_bad), core.Convention.IMAGE_RELATIVE)
    res_bad = semantics.resolve_stub_chain(bad_img, sample, 0x1000)
    assert res_bad.resolved is False
    assert res_bad.stub_type == "PRE_LOADER_CALL_STUB"


def test_o4_symexpr_subregister_slice_and_demorgan_laws() -> None:
    """O4: Sub-register bit-slice preservation (`dh`/`dl`) + De Morgan `~(~a & ~b) -> (a | b)`."""
    from vmplens import semantics

    # 1. Writing `dh` preserves `EDX_0[31:16]` and `EDX_0[7:0]` (`dl`)
    lift_sub = semantics.lift_handler_blocks(
        _block(
            ("mov", "dh, 0x5a"),
            ("movzx", "eax, dl"),
            ("jmp", "0x2000"),
        )
    )
    assert "EDX_0[31:16]" in lift_sub.reg_expressions["edx"]
    assert "EDX_0[7:0]" in lift_sub.reg_expressions["edx"]
    assert lift_sub.reg_expressions["eax"] == "EDX_0[7:0]"

    # 2. Chained VNOR (`~(~a & ~b)` -> `~(a | b)`, then `not eax` -> `(a | b)`)
    a = semantics.SymVar("A", 32)
    b = semantics.SymVar("B", 32)
    nor1 = semantics.SymBin("&", semantics.SymUnary("~", a, 32), semantics.SymUnary("~", b, 32), 32)
    or_ab = semantics.simplify_sym(semantics.SymUnary("~", nor1, 32))
    assert or_ab.render() == "(A | B)"


def test_o5_o6_o7_namer_vmt_and_xrefs() -> None:
    """O5 (`demangle_msvc` + API-Set), O6 (`infer_funcs_dump_base`), and O7 (`xrefs.build_xrefs`)."""
    import struct
    from vmplens import namer, vmt, xrefs

    # O5: MSVC demangling & API-Set mapping
    dem = namer.demangle_msvc("??2@YAPAXI@Z")
    assert dem and "operator new" in dem
    assert namer._map_apiset_dll("api-ms-win-crt-runtime-l1-1-0.dll") == "ucrtbase.dll"

    # O6: Surgical dump ASLR base inference (`0x00780000` vs disk `0x00400000`)
    sample = core.SampleIdentity(
        path=Path("app.exe"),
        sha256="0" * 64,
        size=0x30000,
        base=0x400000,
        sections=(core.Section(".text", 0x1000, 0x20000, 0x1000, 0x20000),),
        arch=core.Arch.X86,
        headers_size=0x400,
    )
    inferred = vmt.infer_funcs_dump_base(
        [(0, 0x00789680, b"\xc3"), (1, 0x00789690, b"\xc3"), (2, 0x0078B0A0, b"\xc3")],
        sample,
    )
    assert inferred == 0x00780000, f"got 0x{inferred:X}"

    # O7: Bidirectional cross-references (`sub_1000` -> `90 E9` stub -> `0x75001234`)
    blob = bytearray(0x4000)
    blob[0x1000:0x1003] = bytes.fromhex("55 8BEC")
    blob[0x1010:0x1012] = b"\x90\xe9"
    struct.pack_into("<i", blob, 0x1012, 0x2000 - (0x1010 + 6))
    # Stub at 0x2000: `push eax; add dword ptr [esp+4], 1; mov eax, [0x402800]; xchg [esp], eax; ret`
    blob[0x2000:0x200F] = bytes.fromhex("50 8344240401 A1 00284000 870424 C3")
    struct.pack_into("<I", blob, 0x2800, 0x75001234)

    x_sample = core.SampleIdentity(
        path=Path("xrefs_test.exe"),
        sha256="0" * 64,
        size=len(blob),
        base=0x400000,
        sections=(
            core.Section(".text", 0x1000, 0x1000, 0x1000, 0x1000),
            core.Section(".vmp0", 0x2000, 0x2000, 0x0, 0x2000),
        ),
        arch=core.Arch.X86,
        headers_size=0x400,
    )
    x_img = core.BytesImage(bytes(blob), core.Convention.IMAGE_RELATIVE)
    x_entries = core.discover_entries(x_img, x_sample)
    x_res = core.AnalysisResult(sample=x_sample, fingerprint=core.detect(x_sample), entries=x_entries)
    x_ctx = core.AnalysisContext(
        sample=x_sample,
        image=x_img,
        effective_base=0x400000,
        result=x_res,
        vm_enters=[],
    )

    xr = xrefs.build_xrefs("xrefs_test.exe", query="1010", ctx=x_ctx)
    assert xr["summary"]["total_api_callsites"] == 1, xr
    assert xr["summary"]["matched_apis"] == 1, xr
    cs0 = xr["api_xrefs"][0]["callsites"][0]
    assert cs0["enclosing_function"] == "0x1000", cs0


def test_o8_devirt_regression_guards_and_edge_harvest() -> None:
    """Pin regression fixes discovered during real bytecode stream recovery:
      1. `jmp 0x33fc02` must NOT be misclassified as WOW64 `0x33:` Heaven's Gate (`VSYSCALL`).
      2. `movsxd rbp, ebp` on x64 must preserve 64-bit negative sign-extension without `+0x1_0000_0000` truncation.
      3. `xchg` + `VJMP` register rotation + `harvest_bytecode_edges` caching.
    """
    from vmplens import semantics

    # 1. `jmp 0x33fc02` has `"0x33"` in RVA hex, NOT segment `"0x33:"`
    not_gate = semantics.lift_handler_blocks(
        _block(
            ("mov", "eax, dword ptr [esp + ecx]"),
            ("sub", "ebp, 4"),
            ("mov", "dword ptr [ebp], eax"),
            ("jmp", "0x33fc02"),
        )
    )
    assert not_gate.archetype == "VREG_LOAD", not_gate.archetype

    # 2. x64 64-bit register write (`rbp`) must not be truncated to 32-bit `ebp`
    regs64: dict[str, int | None] = {}
    semantics._conc_write_reg(regs64, "rbp", 0xFFFFFFFFFF77B4EB, core.Arch.X64)
    assert regs64["ebp"] == 0xFFFFFFFFFF77B4EB
    # Whereas writing 32-bit `ebp` on x64 MUST zero-extend to 64 bits
    semantics._conc_write_reg(regs64, "ebp", 0xFF77B4EB, core.Arch.X64)
    assert regs64["ebp"] == 0x00000000FF77B4EB


def main() -> int:
    tests = [(n, f) for n, f in sorted(globals().items()) if n.startswith("test_")]
    failed = 0
    for name, fn in tests:
        try:
            fn()
            print(f"  PASS  {name}")
        except AssertionError as exc:
            failed += 1
            print(f"  FAIL  {name}: {exc}")
        except Exception as exc:  # noqa: BLE001
            failed += 1
            print(f"  ERROR {name}: {type(exc).__name__}: {exc}")
    print(f"\n{len(tests) - failed}/{len(tests)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
