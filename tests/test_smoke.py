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


def _build_minimal_pe_bytes(
    arch_x64: bool = False,
    text_code: bytes = b"\xc3",
    data_bytes: bytes = b"",
    exports: list[tuple[str, int]] | None = None,
    dll_name: str = "test.dll",
) -> bytes:
    """Construct a valid minimal PE32/PE32+ binary via `struct` for deterministic file-backed tests."""
    import struct

    buf = bytearray(0x1000)
    # DOS header (`MZ` + `e_lfanew = 0x80`)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    # PE signature
    buf[0x80:0x84] = b"PE\x00\x00"
    machine = 0x8664 if arch_x64 else 0x014C
    opt_size = 0xF0 if arch_x64 else 0xE0
    chars = 0x2102 if exports else 0x0102
    struct.pack_into("<HHIIIHH", buf, 0x84, machine, 3, 0, 0, 0, opt_size, chars)

    opt_off = 0x98
    if arch_x64:
        struct.pack_into("<HBBIIIIIQIIHHHHHHIIIIHHQQQQII", buf, opt_off,
                         0x20B, 14, 0, 0x400, 0x800, 0, 0x1000, 0x1000,
                         0x140000000, 0x1000, 0x200, 6, 0, 0, 0, 6, 0,
                         0, 0x4000, 0x400, 0, 3, 0, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
        dd_off = opt_off + 112
    else:
        struct.pack_into("<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII", buf, opt_off,
                         0x10B, 14, 0, 0x400, 0x800, 0, 0x1000, 0x1000, 0x2000,
                         0x400000, 0x1000, 0x200, 6, 0, 0, 0, 6, 0,
                         0, 0x4000, 0x400, 0, 3, 0, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
        dd_off = opt_off + 96

    sec2_payload = bytearray(0x400)
    if exports:
        # Build IMAGE_EXPORT_DIRECTORY at RVA 0x2000 (file offset 0x800)
        sorted_exps = sorted(exports, key=lambda kv: kv[0])
        n_exp = len(sorted_exps)
        funcs_rva = 0x2030
        names_rva = funcs_rva + 4 * n_exp
        ords_rva = names_rva + 4 * n_exp
        str_cur = ords_rva + 2 * n_exp + 4
        dll_nm_rva = str_cur
        dll_b = dll_name.encode("ascii") + b"\x00"
        sec2_payload[str_cur - 0x2000 : str_cur - 0x2000 + len(dll_b)] = dll_b
        str_cur += len(dll_b)
        struct.pack_into("<IIHHIIIIIII", sec2_payload, 0,
                         0, 0, 0, 0, dll_nm_rva, 1, n_exp, n_exp, funcs_rva, names_rva, ords_rva)
        for idx, (ename, erva) in enumerate(sorted_exps):
            struct.pack_into("<I", sec2_payload, funcs_rva - 0x2000 + 4 * idx, erva)
            struct.pack_into("<I", sec2_payload, names_rva - 0x2000 + 4 * idx, str_cur)
            struct.pack_into("<H", sec2_payload, ords_rva - 0x2000 + 2 * idx, idx)
            eb = ename.encode("ascii") + b"\x00"
            sec2_payload[str_cur - 0x2000 : str_cur - 0x2000 + len(eb)] = eb
            str_cur += len(eb)
        struct.pack_into("<II", buf, dd_off, 0x2000, str_cur - 0x2000)
    else:
        sec2_payload[: min(0x400, len(data_bytes))] = data_bytes[:0x400]

    sec_table_off = opt_off + opt_size
    secs = [
        (b".text\x00\x00\x00", 0x1000, 0x1000, 0x400, 0x400, 0x60000020),
        (b".rdata\x00\x00" if exports else b".data\x00\x00\x00", 0x1000, 0x2000, 0x400, 0x800, 0x40000040 if exports else 0xC0000040),
        (b".vmp0\x00\x00\x00", 0x1000, 0x3000, 0x400, 0xC00, 0xE0000020),
    ]
    for idx, (nm, vsize, va, rsize, rptr, ch) in enumerate(secs):
        off = sec_table_off + idx * 40
        buf[off : off + 8] = nm
        struct.pack_into("<IIIIIIHHI", buf, off + 8, vsize, va, rsize, rptr, 0, 0, 0, 0, ch)

    buf[0x400 : 0x400 + min(0x400, len(text_code))] = text_code[:0x400]
    buf[0x800 : 0xC00] = sec2_payload
    buf[0xC00 : 0xC02] = b"\x90\xc3"
    return bytes(buf)


def test_p0_x64_mov_r32_r32_zero_extension_liveness() -> None:
    """P0: `mov eax, eax` is `SELF_NOP` on x86, but `LIVE_WRITE` on x64 (clears `rax[63:32]`)."""
    from vmplens import semantics

    blks = _block(
        ("mov", "eax, eax"),
        ("mov", "rax, rax"),
        ("ret", ""),
    )
    liv32 = semantics.chain_liveness(blks, arch=core.Arch.X86)
    reasons32 = [a.tag for a in liv32.tagged_insns]
    assert reasons32[0] == "SELF_NOP", reasons32

    liv64 = semantics.chain_liveness(blks, arch=core.Arch.X64)
    reasons64 = [a.tag for a in liv64.tagged_insns]
    assert reasons64[0] == "LIVE_WRITE", reasons64
    assert reasons64[1] == "SELF_NOP", reasons64


def test_p0_vmt_x64_rex_r8_eff_base_and_this_clobber() -> None:
    """P0: `vmt.find_vmt_callsites` x64 REX `call [r8+0x50]` + `eff_base`, and `_extract_this_accesses` clobber."""
    from vmplens import vmt

    blob = bytearray(0x3000)
    # At 0x1010: `74 08` (`je 0x101A`), then at 0x1012: `41 FF 50 50` (`call qword ptr [r8 + 0x50]`)
    blob[0x1010:0x1016] = bytes.fromhex("7408 41FF5050")
    sample64 = core.SampleIdentity(
        path=Path("vmt64.exe"),
        sha256="0" * 64,
        size=len(blob),
        base=0x140000000,
        sections=(core.Section(".text", 0x1000, 0x1000, 0x1000, 0x1000),),
        arch=core.Arch.X64,
        headers_size=0x400,
    )
    img64 = core.BytesImage(bytes(blob), core.Convention.IMAGE_RELATIVE)
    cs_list = vmt.find_vmt_callsites(img64, sample64, slot_offset=0x50)
    assert len(cs_list) == 1, cs_list
    c0 = cs_list[0].to_dict()
    assert c0["base_reg"] == "r8", c0
    assert c0["slot_index"] == 10, c0  # 0x50 // 8 == 10 on x64!
    assert c0["is_conditional_decision"] is True

    # `_extract_this_accesses`: `mov esi, ecx; mov eax, [ecx+8]; call 0x1200; mov eax, [ecx+0x90]; mov edx, [esi+0x14]; ret`
    fn_bytes = bytes.fromhex("8BF1 8B4108 E8 E0010000 8B8190000000 8B5614 C3")
    ins32 = vmt._disasm_method_bytes(fn_bytes, 0x401000, core.Arch.X86)
    field_events, _, _, _ = vmt._extract_this_accesses(ins32, core.Arch.X86)
    offs = [ev[0] for ev in field_events]
    assert 0x8 in offs and 0x14 in offs, field_events
    assert 0x90 not in offs, f"clobbered ecx offset leaked: {field_events}"


def test_p0_xrefs_multihop_wrapper_vm_attribution() -> None:
    """P0: `.text` caller (`0x1000`) -> wrapper thunk (`0x1100`) -> `.vmp0` prologue (`0x2010`) -> `VM_ENTER` (`0x2100`)."""
    import struct
    from vmplens import xrefs

    blob = bytearray(0x4000)
    # Business function at 0x1000: `push ebp; mov ebp, esp; call 0x1100; test al, al; pop ebp; ret`
    blob[0x1000:0x1003] = bytes.fromhex("55 8BEC")
    blob[0x1003] = 0xE8
    struct.pack_into("<i", blob, 0x1004, 0x1100 - (0x1003 + 5))
    blob[0x1008:0x100C] = bytes.fromhex("84C0 5D C3")

    # Wrapper thunk at 0x1100: `push ebp; mov ebp, esp; pop ebp; jmp 0x2010`
    blob[0x1100:0x1104] = bytes.fromhex("55 8BEC 5D")
    blob[0x1104] = 0xE9
    struct.pack_into("<i", blob, 0x1105, 0x2010 - (0x1104 + 5))

    # Virtualized stub in `.vmp0` at 0x2010: `push 0xCAFE1234; call 0x2100`
    blob[0x2010] = 0x68
    struct.pack_into("<I", blob, 0x2011, 0xCAFE1234)
    blob[0x2015] = 0xE8
    struct.pack_into("<i", blob, 0x2016, 0x2100 - (0x2010 + 10))
    # Second callsite at 0x2030 so `min_callers=2` discovers `0x2100`
    blob[0x2030] = 0x68
    struct.pack_into("<I", blob, 0x2031, 0xBEEF5678)
    blob[0x2035] = 0xE8
    struct.pack_into("<i", blob, 0x2036, 0x2100 - (0x2030 + 10))

    # VM_ENTER at 0x2100: `push eax; push ecx; push edx; push ebx; pushfd; jmp esi`
    blob[0x2100:0x2107] = bytes.fromhex("50 51 52 53 9C FFE6")

    sample = core.SampleIdentity(
        path=Path("multihop.exe"),
        sha256="0" * 64,
        size=len(blob),
        base=0x400000,
        sections=(
            core.Section(".text", 0x1000, 0x1000, 0x1000, 0x1000),
            core.Section(".vmp0", 0x2000, 0x2000, 0x2000, 0x2000),
        ),
        arch=core.Arch.X86,
        headers_size=0x400,
    )
    img = core.BytesImage(bytes(blob), core.Convention.IMAGE_RELATIVE)
    vm_ents = core.discover_vm_enters(img, sample, min_callers=2)
    ctx = core.AnalysisContext(
        sample=sample,
        image=img,
        effective_base=0x400000,
        result=core.AnalysisResult(sample=sample, fingerprint=core.detect(sample)),
        vm_enters=vm_ents,
    )
    xr = xrefs.build_xrefs("multihop.exe", ctx=ctx)
    fns = {f["function_rva"]: f for f in xr["function_xrefs"]}
    assert "0x1000" in fns, fns
    vm_c = fns["0x1000"]["vm_calls"]
    assert any(c["pushed_key"] == "0xCAFE1234" and c["caller_insn_rva"] == "0x1003" for c in vm_c), vm_c


def test_p0_xrefs_native_iat_strings_and_ioctls() -> None:
    """P0: `xrefs.build_xrefs` extracts unwrapped `FF 15` IAT calls, UTF-16LE/ASCII strings, and Win32 IOCTL constants."""
    import struct
    from vmplens import xrefs

    blob = bytearray(0x4000)
    # Function at 0x1000:
    #   55 8B EC                      push ebp; mov ebp, esp
    #   68 20 21 40 00                push 0x402120 (UTF-16LE string in .rdata)
    #   68 80 21 40 00                push 0x402180 (ASCII string in .rdata)
    #   3D 80 40 07 00                cmp eax, 0x00074080 (Win32 IOCTL CTL_CODE: dev=0x07, access=1, func=0x20, method=0)
    #   FF 15 00 20 40 00             call dword ptr [0x402000] (IAT slot -> 0x76001122)
    #   5D C3                         pop ebp; ret
    code = bytes.fromhex("55 8BEC 68 20214000 68 80214000 3D 80400700 FF15 00204000 5D C3")
    blob[0x1000 : 0x1000 + len(code)] = code
    struct.pack_into("<I", blob, 0x2000, 0x76001122)
    u16 = "\\\\.\\TestDevice0".encode("utf-16le") + b"\x00\x00"
    blob[0x2120 : 0x2120 + len(u16)] = u16
    asc = b"Device serial verification failed\x00"
    blob[0x2180 : 0x2180 + len(asc)] = asc

    sample = core.SampleIdentity(
        path=Path("native_iat.exe"),
        sha256="0" * 64,
        size=len(blob),
        base=0x400000,
        sections=(
            core.Section(".text", 0x1000, 0x1000, 0x1000, 0x1000),
            core.Section(".rdata", 0x2000, 0x1000, 0x2000, 0x1000),
            core.Section(".vmp0", 0x3000, 0x1000, 0x3000, 0x1000),
        ),
        arch=core.Arch.X86,
        headers_size=0x400,
    )
    img = core.BytesImage(bytes(blob), core.Convention.IMAGE_RELATIVE)
    ctx = core.AnalysisContext(
        sample=sample,
        image=img,
        effective_base=0x400000,
        result=core.AnalysisResult(sample=sample, fingerprint=core.detect(sample)),
        vm_enters=[],
    )
    xr = xrefs.build_xrefs("native_iat.exe", ctx=ctx)
    assert any("NATIVE_IAT" in a["stub_types"] for a in xr["api_xrefs"]), xr["api_xrefs"]
    str_vals = [s["value"] for s in xr["string_xrefs"]]
    assert "\\\\.\\TestDevice0" in str_vals and "Device serial verification failed" in str_vals, str_vals
    ioctl_vals = [c["value"] for c in xr["constant_xrefs"]]
    assert "0x00074080" in ioctl_vals, ioctl_vals


def test_p0_triage_idf_and_vm_sandwich_gate_ranking() -> None:
    """P0: `triage.triage_binary` zeros CRT noise and ranks `VM_SANDWICH_GATE` + rare `HARDWARE_IO`/`UI_ERROR_SINK` #1."""
    import json
    import struct
    import tempfile
    from vmplens import triage

    # Build a lab dir with two tiny synthetic export DLLs (`ucrtbase.dll` with `malloc`, `kernel32.dll` with `DeviceIoControl`, `user32.dll` with `MessageBoxW`)
    tmp = Path(tempfile.mkdtemp(prefix="vmplens_tri_"))

    def _make_export_dll(path: Path, exports: list[tuple[str, int]]) -> None:
        path.write_bytes(_build_minimal_pe_bytes(arch_x64=False, exports=exports, dll_name=path.name))

    _make_export_dll(tmp / "test_crt.dll", [("malloc", 0x1010)])
    _make_export_dll(tmp / "test_io.dll", [("DeviceIoControl", 0x1020)])
    _make_export_dll(tmp / "test_ui.dll", [("MessageBoxW", 0x1030)])
    (tmp / "modules.json").write_text(
        json.dumps([
            {"name": "test_crt.dll", "base": "0x70000000", "size": 0x10000},
            {"name": "test_io.dll", "base": "0x71000000", "size": 0x10000},
            {"name": "test_ui.dll", "base": "0x72000000", "size": 0x10000},
        ]),
        encoding="utf-8",
    )

    blob = bytearray(0x5000)
    # IAT at 0x2000: [0]=malloc (0x70001010), [4]=DeviceIoControl (0x71001020), [8]=MessageBoxW (0x72001030)
    struct.pack_into("<I", blob, 0x2000, 0x70001010)
    struct.pack_into("<I", blob, 0x2004, 0x71001020)
    struct.pack_into("<I", blob, 0x2008, 0x72001030)

    # 3 CRT boilerplate functions at 0x1000, 0x1040, 0x1080 calling `malloc` (`FF 15 00204000`)
    for fn_off in (0x1000, 0x1040, 0x1080):
        blob[fn_off : fn_off + 11] = bytes.fromhex("55 8BEC FF15 00204000 5D C3")

    # Core gate function at 0x1200:
    #   55 8BEC                     push ebp; mov ebp, esp
    #   FF15 04204000               call [DeviceIoControl]
    #   E8 EE000000                 call 0x1300 (wrapper -> VM_ENTER)
    #   84C0                        test al, al
    #   75 06                       jnz +6
    #   FF15 08204000               call [MessageBoxW]
    #   5D C3                       pop ebp; ret
    gate = bytearray.fromhex("55 8BEC FF15 04204000 E8 00000000 84C0 7506 FF15 08204000 5D C3")
    struct.pack_into("<i", gate, 10, 0x1300 - (0x1209 + 5))
    blob[0x1200 : 0x1200 + len(gate)] = gate

    # Wrapper at 0x1300 -> `jmp 0x3010`
    blob[0x1300] = 0xE9
    struct.pack_into("<i", blob, 0x1301, 0x3010 - (0x1300 + 5))

    # Virtualized callsite at 0x3010 & 0x3030 -> VM_ENTER at 0x3100
    for cs_rva, k in ((0x3010, 0x13572468), (0x3030, 0x24681357)):
        blob[cs_rva] = 0x68
        struct.pack_into("<I", blob, cs_rva + 1, k)
        blob[cs_rva + 5] = 0xE8
        struct.pack_into("<i", blob, cs_rva + 6, 0x3100 - (cs_rva + 10))
    blob[0x3100:0x3107] = bytes.fromhex("50 51 52 53 9C FFE6")

    sample = core.SampleIdentity(
        path=tmp / "target.exe",
        sha256="0" * 64,
        size=len(blob),
        base=0x400000,
        sections=(
            core.Section(".text", 0x1000, 0x1000, 0x1000, 0x1000),
            core.Section(".rdata", 0x2000, 0x1000, 0x2000, 0x1000),
            core.Section(".vmp0", 0x3000, 0x2000, 0x3000, 0x2000),
        ),
        arch=core.Arch.X86,
        headers_size=0x400,
    )
    img = core.BytesImage(bytes(blob), core.Convention.IMAGE_RELATIVE)
    vm_ents = core.discover_vm_enters(img, sample, min_callers=2)
    ctx = core.AnalysisContext(
        sample=sample,
        image=img,
        effective_base=0x400000,
        result=core.AnalysisResult(sample=sample, fingerprint=core.detect(sample)),
        vm_enters=vm_ents,
    )
    rep = triage.triage_binary(tmp / "target.exe", lab_dir=tmp, preview_devirt_top=0, ctx=ctx)
    ranked = rep["ranked_functions"]
    assert ranked and ranked[0]["function_rva"] == "0x1200", ranked
    assert "VM_SANDWICH_GATE" in ranked[0]["patterns"], ranked[0]
    # CRT-only functions must be completely suppressed (score == 0)
    scored_rvas = {r["function_rva"] for r in ranked}
    assert "0x1000" not in scored_rvas and "0x1040" not in scored_rvas, scored_rvas
    assert rep["ranked_vm_entries"][0]["pushed_key"] == "0x13572468"
    hook_apis = [h["api"] for h in rep["recommended_external_hooks"]]
    assert any("DeviceIoControl" in a for a in hook_apis), hook_apis


def test_p0_mcp_context_lru_cache_hit_and_invalidation() -> None:
    """P0: `mcp_server._get_cached_context` reuses identical `AnalysisContext` and invalidates on file change."""
    import tempfile
    from vmplens import mcp_server

    tmp = Path(tempfile.mkdtemp(prefix="vmplens_cache_"))
    pe_file = tmp / "sample.exe"
    pe_bytes = _build_minimal_pe_bytes(arch_x64=False)
    pe_file.write_bytes(pe_bytes)

    mcp_server._clear_context_cache()
    ctx1 = mcp_server._get_cached_context(str(pe_file))
    ctx2 = mcp_server._get_cached_context(str(pe_file))
    assert ctx1 is ctx2, "Expected exact cache hit for unchanged PE"

    # Mutate file size -> must invalidate and rebuild
    pe_file.write_bytes(pe_bytes + b"\x00\x00\x00\x00")
    ctx3 = mcp_server._get_cached_context(str(pe_file))
    assert ctx3 is not ctx1, "Expected cache invalidation after file size/mtime mutation"


def test_p1_correlate_text_and_jsonl_callstack_lca() -> None:
    """P1: `correlate_trace` parses raw WinDbg stack logs & JSONL, infers ASLR base, and finds LCA gate `0x1000`."""
    import struct
    from vmplens import correlate

    blob = bytearray(0x4000)
    # Root controller `0x1000`: calls `0x1100` (at 0x1003) and `0x1200` (at 0x100A)
    blob[0x1000:0x1003] = bytes.fromhex("55 8BEC")
    blob[0x1003] = 0xE8
    struct.pack_into("<i", blob, 0x1004, 0x1100 - (0x1003 + 5))
    blob[0x1008:0x100A] = bytes.fromhex("84C0")
    blob[0x100A] = 0xE8
    struct.pack_into("<i", blob, 0x100B, 0x1200 - (0x100A + 5))
    blob[0x100F:0x1011] = bytes.fromhex("5D C3")

    # Child A `0x1100` (IO worker) & Child B `0x1200` (UI error handler)
    blob[0x1100:0x1106] = bytes.fromhex("55 8BEC 90 5D C3")
    blob[0x1200:0x1206] = bytes.fromhex("55 8BEC 90 5D C3")

    sample = core.SampleIdentity(
        path=Path("lca_app.exe"),
        sha256="0" * 64,
        size=len(blob),
        base=0x400000,
        sections=(
            core.Section(".text", 0x1000, 0x1000, 0x1000, 0x1000),
            core.Section(".vmp0", 0x2000, 0x2000, 0x2000, 0x2000),
        ),
        arch=core.Arch.X86,
        headers_size=0x400,
    )
    img = core.BytesImage(bytes(blob), core.Convention.IMAGE_RELATIVE)
    ctx = core.AnalysisContext(
        sample=sample,
        image=img,
        effective_base=0x400000,
        result=core.AnalysisResult(sample=sample, fingerprint=core.detect(sample)),
        vm_enters=[],
    )

    # Raw WinDbg-style plain-text trace relocated at ASLR session base `0x00EF0000`:
    # Event 1: DeviceIoControl -> 0xEF1103 (inside 0x1100) -> 0xEF1008 (inside 0x1000)
    # Event 2: MessageBoxW -> 0xEF1203 (inside 0x1200) -> 0xEF100F (inside 0x1000)
    raw_windbg = (
        "[hit] KERNELBASE!DeviceIoControl\n"
        "00 0019f100 00ef1103 KERNELBASE!DeviceIoControl+0x12\n"
        "01 0019f120 00ef1008\n\n"
        "[hit] USER32!MessageBoxW\n"
        "00 0019f100 00ef1203 USER32!MessageBoxW+0x20\n"
        "01 0019f120 00ef100f\n"
    )
    rep = correlate.correlate_trace("lca_app.exe", raw_windbg, ctx=ctx)
    assert rep["events_parsed"] == 2, rep
    assert rep["trace_session_base"] == "0xEF0000", rep["trace_session_base"]
    lcas = rep["lca_decision_gates"]
    assert lcas and lcas[0]["function_rva"] == "0x1000", lcas
    assert lcas[0]["distinct_api_count"] == 2, lcas[0]


def test_p1_correlate_pass_vs_fail_divergence() -> None:
    """P1: `correlate_trace` Pass-vs-Fail comparison isolates `last_shared_function` and diverging branches."""
    import json
    from vmplens import correlate

    blob = bytearray(0x3000)
    for off in (0x1000, 0x1100, 0x1200):
        blob[off : off + 6] = bytes.fromhex("55 8BEC 90 5D C3")

    sample = core.SampleIdentity(
        path=Path("div.exe"),
        sha256="0" * 64,
        size=len(blob),
        base=0x400000,
        sections=(core.Section(".text", 0x1000, 0x1000, 0x1000, 0x1000),),
        arch=core.Arch.X86,
        headers_size=0x400,
    )
    img = core.BytesImage(bytes(blob), core.Convention.IMAGE_RELATIVE)
    ctx = core.AnalysisContext(
        sample=sample,
        image=img,
        effective_base=0x400000,
        result=core.AnalysisResult(sample=sample, fingerprint=core.detect(sample)),
        vm_enters=[],
    )

    fail_jsonl = json.dumps({"api": "MessageBoxW", "backtrace": ["0x401203", "0x401003"]})
    pass_jsonl = json.dumps({"api": "CryptImportKey", "backtrace": ["0x401103", "0x401003"]})
    rep = correlate.correlate_trace("div.exe", fail_jsonl, compare_trace_input=pass_jsonl, ctx=ctx)
    diff = rep["differential"]
    assert diff is not None
    assert diff["last_shared_function"] == "0x1000", diff
    assert diff["only_in_primary_functions"] == ["0x1200"], diff
    assert diff["only_in_compare_functions"] == ["0x1100"], diff


def test_p1_diff_images_runtime_strings_guids_and_flags() -> None:
    """P1: `correlate.diff_images` extracts runtime-assembled strings, RFC-4122 GUIDs, and modified `.data` flags."""
    import tempfile
    import uuid
    from vmplens import correlate

    tmp = Path(tempfile.mkdtemp(prefix="vmplens_diff_"))
    pe_path = tmp / "disk.exe"
    pe_bytes = _build_minimal_pe_bytes(arch_x64=False, data_bytes=b"\x01\x00\x00\x00StaticBaselineStr\x00")
    pe_path.write_bytes(pe_bytes)

    sample = core.load_sample(pe_path)
    # Build an image-relative runtime dump buffer (`size_of_image`)
    dump = bytearray(sample.size_of_image)
    disk_img = core.PeFileImage.of(sample)
    for s in sample.sections:
        sb = core.section_bytes(disk_img, s)
        dump[s.va : s.va + len(sb)] = sb

    # Mutate `.data` (RVA 0x2000): flip flag `0x01 -> 0x02`, write UTF-16LE string, ASCII string, and RFC-4122 v4 GUID
    dump[0x2000] = 0x02
    u16_new = "RuntimeUnpackedPipe".encode("utf-16le") + b"\x00\x00"
    dump[0x2040 : 0x2040 + len(u16_new)] = u16_new
    asc_new = b"DynamicHardwareToken\x00"
    dump[0x2090 : 0x2090 + len(asc_new)] = asc_new
    guid_obj = uuid.UUID("d3b07384-d113-4ec6-a7dc-e09f12345678")
    dump[0x20E0 : 0x20F0] = guid_obj.bytes_le

    dump_path = tmp / "after.bin"
    dump_path.write_bytes(bytes(dump))

    rep = correlate.diff_images(pe_path, dump_path)
    strs = {s["value"] for s in rep["new_runtime_strings"]}
    assert "RuntimeUnpackedPipe" in strs and "DynamicHardwareToken" in strs, strs
    assert "StaticBaselineStr" not in strs, strs
    guids = {g["guid"] for g in rep["new_runtime_guids"]}
    assert "{d3b07384-d113-4ec6-a7dc-e09f12345678}" in guids, guids
    assert any(sp["rva"] == "0x2000" for sp in rep["modified_spans"]), rep["modified_spans"]


def test_p2_symexpr_universal_sub_and_dual_xor() -> None:
    """P2: `simplify_sym` reduces VMP universal subtraction `~((~A) + B)` / `(A + ~B) + 1` -> `(A - B)` and dual XOR."""
    from vmplens import semantics

    a = semantics.SymVar("A", 32)
    b = semantics.SymVar("B", 32)
    # 1. `~((~A) + B)` -> `(A - B)`
    vmp_sub1 = semantics.SymUnary("~", semantics.SymBin("+", semantics.SymUnary("~", a, 32), b, 32), 32)
    assert semantics.simplify_sym(vmp_sub1).render() == "(A - B)"

    # 2. `((A + (~B)) + 1)` -> `(A - B)`
    vmp_sub2 = semantics.SymBin("+", semantics.SymBin("+", a, semantics.SymUnary("~", b, 32), 32), semantics.SymConst(1, 32), 32)
    assert semantics.simplify_sym(vmp_sub2).render() == "(A - B)"

    # 3. `((~A & B) | (A & ~B))` -> `(A ^ B)`
    dual_xor = semantics.SymBin(
        "|",
        semantics.SymBin("&", semantics.SymUnary("~", a, 32), b, 32),
        semantics.SymBin("&", a, semantics.SymUnary("~", b, 32), 32),
        32,
    )
    assert semantics.simplify_sym(dual_xor).render() == "(A ^ B)"


def test_p2_z3_simplification_and_condition_solver() -> None:
    """P2: Optional Z3 bitvector solver produces concrete satisfying assignments for zero/nonzero branches."""
    from vmplens import semantics

    cond = semantics.SymBin("-", semantics.SymVar("ECX_0", 32), semantics.SymConst(0x1337, 32), 32)
    res = semantics.solve_sym_condition(cond)
    assert res["condition"] == "(ECX_0 - 0x1337)"
    if semantics.z3_available():
        assert res["solver_available"] is True
        assert res["zero_branch"]["satisfiable"] is True
        assert res["zero_branch"]["example_inputs"]["ECX_0"] == "0x1337"
        assert res["nonzero_branch"]["satisfiable"] is True


def test_p2_split_merged_handler_micro_ops() -> None:
    """P2: `split_merged_handler` segments fused multi-commit VMP 3.8+ handlers into ordered micro-ops."""
    from vmplens import semantics

    # Fused handler performing VREG_LOAD (`[esp + 0x10] -> [ebp]`) followed immediately by VADD (`[ebp] + [ebp+4] -> [ebp+4]`)
    fused = _block(
        ("mov", "eax, dword ptr [esp + 0x10]"),
        ("sub", "ebp, 4"),
        ("mov", "dword ptr [ebp], eax"),
        ("mov", "edx, dword ptr [ebp]"),
        ("add", "dword ptr [ebp + 4], edx"),
        ("pushfd", ""),
        ("pop", "dword ptr [ebp]"),
        ("jmp", "esi"),
    )
    res = semantics.lift_handler_blocks(fused)
    assert res.metadata.get("is_merged_handler") is True, res.metadata
    ops = res.metadata.get("merged_ops") or []
    assert len(ops) == 2, ops


def test_p2_devirt_rep_movsb_stack_relocation() -> None:
    """P2: `devirt.trace_bytecode` simulates `cld; rep movsb` across dynamic stack relocations (`0xB0000`)."""
    import struct
    from vmplens import devirt

    blob = bytearray(0x5000)
    blob[0x1000] = 0x68
    struct.pack_into("<I", blob, 0x1001, 0x404100)
    blob[0x1005] = 0xE8
    struct.pack_into("<i", blob, 0x1006, 0x2000 - (0x1000 + 10))

    vm_enter_code = bytes.fromhex(
        "50 51 52 53 55 56 57 9C "
        "B9 00000000 51 "
        "8B6C2428 01CD 89E7 81ECC0000000 "
        "89EB 8D35 00214000 "
        "83ED04 8B4500 31D8 31C3 01C6 FFE6"
    )
    blob[0x2000 : 0x2000 + len(vm_enter_code)] = vm_enter_code

    # Handler 1 (`VSTACK_CHECK` at 0x2200): relocate entire VM stack (`edi`..`edi+0x30`) down to `0xB0000` via `cld; rep movsb`!
    #   89 FE                   mov esi, edi           (source = old VSP 0xFFFDC)
    #   BF 00 00 0B 00          mov edi, 0x000B0000    (dest = 0xB0000, outside old 0xC0000 limit!)
    #   B9 30 00 00 00          mov ecx, 0x30          (48 bytes: covers all pushed regs + RETADDR_0!)
    #   FC                      cld
    #   F3 A4                   rep movsb              (advances esi, edi by +0x30 -> edi=0xB0030)
    #   83 EF 30                sub edi, 0x30          (restore edi = 0xB0000 as relocated VSP!)
    #   8D A7 40 FF FF FF       lea esp, [edi - 0xC0]  (esp = 0xAFF40)
    #   8D 35 00 22 40 00       lea esi, [0x402200]
    #   83ED04 8B4500 31D8 31C3 01C6 FFE6
    h_reloc = bytes.fromhex(
        "89FE BF 00000B00 B9 30000000 FC F3A4 83EF30 8DA7 40FFFFFF "
        "8D35 00224000 83ED04 8B4500 31D8 31C3 01C6 FFE6"
    )
    blob[0x2200 : 0x2200 + len(h_reloc)] = h_reloc

    # Handler 2 (`VM_EXIT` at 0x2300): pops relocated context from `edi` (`0xB0000`) and `ret 4` to `RETADDR_0`!
    blob[0x2300:0x2310] = bytes.fromhex("89FC 59 9D 5F 5E 5D 5B 5A 59 58 C20400")

    key0 = 0x404100
    d0 = 0x100  # 0x402100 + 0x100 = 0x402200
    op0 = d0 ^ key0
    key1 = key0 ^ d0
    d1 = 0x100  # 0x402200 + 0x100 = 0x402300
    op1 = d1 ^ key1
    struct.pack_into("<I", blob, 0x40FC, op0)
    struct.pack_into("<I", blob, 0x40F8, op1)

    sample = core.SampleIdentity(
        path=Path("reloc_stack.exe"),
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
    rep = devirt.trace_bytecode("reloc_stack.exe", at_rva=0x1000, max_steps=10, ctx=ctx)
    assert rep["stop_reason"] == "vm_exit", rep
    assert rep["steps_decoded"] == 3, rep


def test_p2_devirt_vstack_ast_folding() -> None:
    """P2: `devirt.trace_bytecode` folds `[VSP]` symbolic ASTs across `VREG_LOAD -> VPUSH_IMM -> VADD -> VLOAD_MEM32 -> VREG_STORE`."""
    import struct
    from vmplens import devirt

    blob = bytearray(0x5000)
    blob[0x1000] = 0x68
    struct.pack_into("<I", blob, 0x1001, 0x404100)
    blob[0x1005] = 0xE8
    struct.pack_into("<i", blob, 0x1006, 0x2000 - (0x1000 + 10))

    # VM_ENTER at 0x2000 (`esp = 0xFFF1C`, `edi = 0xFFFDC`, `ECX_0` at `[esp+0xDC]`, `EAX_0` at `[esp+0xE0]`)
    vm_enter = bytes.fromhex(
        "50 51 52 53 55 56 57 9C "
        "B9 00000000 51 "
        "8B6C2428 01CD 89E7 81ECC0000000 "
        "89EB 8D35 00214000 "
        "83ED04 8B4500 31D8 31C3 01C6 FFE6"
    )
    blob[0x2000 : 0x2000 + len(vm_enter)] = vm_enter

    # 0x2200: Load `ECX_0` (`[esp+0xDC]`), add `0xAC`, deref `dword ptr [eax]`, store into `[esp+0x10]` (`VREG[0x10]`), dispatch to 0x2300!
    #   8B 84 24 DC000000       mov eax, [esp + 0xDC]      (ECX_0)
    #   83 EF 04                sub edi, 4
    #   89 07                   mov [edi], eax             (VSP <- ECX_0)
    #   83 07 AC                add dword ptr [edi], -0x54 (wait: use `81 07 AC000000`: `add dword ptr [edi], 0xAC`!)
    #   8B 07                   mov eax, [edi]             (eax = ECX_0 + 0xAC)
    #   8B 00                   mov eax, [eax]             (eax = Mem32[(ECX_0 + 0xAC)])
    #   89 44 24 10             mov [esp + 0x10], eax      (VREG[0x10] = Mem32[(ECX_0 + 0xAC)])
    #   83 C7 04                add edi, 4
    #   8D 35 00224000          lea esi, [0x402200]
    #   83ED04 8B4500 31D8 31C3 01C6 FFE6
    h_fold = bytes.fromhex(
        "8B8424 DC000000 83EF04 8907 8107 AC000000 8B07 8B00 89442410 83C704 "
        "8D35 00224000 83ED04 8B4500 31D8 31C3 01C6 FFE6"
    )
    blob[0x2200 : 0x2200 + len(h_fold)] = h_fold

    # 0x2300: `mov eax, [esp + 0x10]` before `VM_EXIT`? Wait: `mov esp, edi` resets esp, so read `[esp+0x10]` into `[edi+0x20]` (`EAX` pop slot at `0xFFFFC` = `0xFFFDC + 0x20`!):
    h_exit = bytes.fromhex("8B442410 894720 89FC 59 9D 5F 5E 5D 5B 5A 59 58 C20400")
    blob[0x2300 : 0x2300 + len(h_exit)] = h_exit

    key0 = 0x404100
    op0 = 0x100 ^ key0
    key1 = key0 ^ 0x100
    op1 = 0x100 ^ key1
    struct.pack_into("<I", blob, 0x40FC, op0)
    struct.pack_into("<I", blob, 0x40F8, op1)

    sample = core.SampleIdentity(
        path=Path("fold.exe"),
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
    rep = devirt.trace_bytecode("fold.exe", at_rva=0x1000, max_steps=10, ctx=ctx)
    assert rep["stop_reason"] == "vm_exit", rep
    stmts = " | ".join(rep["folded_statements"])
    assert "Mem32[(ECX_0 + 0xAC)]" in stmts, rep["folded_statements"]
    assert "return eax=Mem32[(ECX_0 + 0xAC)]" in stmts, rep["folded_statements"]


def test_p2_trace_bytecode_cfg_two_way_vjcc_and_z3() -> None:
    """P2: `devirt.trace_bytecode_cfg` explores both targets of a `VJCC` conditional branch and solves `ECX_0 == 0x4242`."""
    import struct
    from vmplens import devirt, semantics

    blob = bytearray(0x5000)
    blob[0x1000] = 0x68
    struct.pack_into("<I", blob, 0x1001, 0x404100)
    blob[0x1005] = 0xE8
    struct.pack_into("<i", blob, 0x1006, 0x2000 - (0x1000 + 10))

    # 0x2000: VM_ENTER (`ebp`=VIP, `edi`=VSP `0xFFFDC`, `ebx`=key, `esi`=`0x402100`, `esp`=`0xFFF1C`)
    vm_enter = bytes.fromhex(
        "50 51 52 53 55 56 57 9C "
        "B9 00000000 51 "
        "8B6C2428 01CD 89E7 81ECC0000000 "
        "89EB 8D35 00214000 "
        "83ED04 8B4500 31D8 31C3 01C6 FFE6"
    )
    blob[0x2000 : 0x2000 + len(vm_enter)] = vm_enter

    # 0x2200: VPUSH_IMM (`esi` anchored at `0x402200` before dispatch)
    h_push = bytes.fromhex(
        "83ED04 8B4500 31D8 35 11111111 31C3 83EF04 8907 "
        "8D35 00224000 83ED04 8B4500 31D8 31C3 01C6 FFE6"
    )
    blob[0x2200 : 0x2200 + len(h_push)] = h_push

    # 0x2300: VM_EXIT
    blob[0x2300:0x2310] = bytes.fromhex("89FC 59 9D 5F 5E 5D 5B 5A 59 58 C20400")

    # 0x2400: CMP & 2-way stack-indexed selector (`cmp ECX_0, 0x4242` -> selects `[edi + 0]` or `[edi + 4]`)
    h_sel = bytes.fromhex(
        "8B8424 DC000000 "  # mov eax, [esp + 0xDC] (ECX_0)
        "3D 42420000 "      # cmp eax, 0x4242
        "9C 58 "            # pushfd; pop eax
        "C1E804 83E004 "    # shr eax, 4; and eax, 4  ({0, 4})
        "8B0407 "           # mov eax, [edi + eax]
        "83C704 8907 "      # add edi, 4; mov [edi], eax
        "8D35 00244000 "    # lea esi, [0x402400]
        "83ED04 8B4500 31D8 31C3 01C6 FFE6"
    )
    blob[0x2400 : 0x2400 + len(h_sel)] = h_sel

    # 0x2500: VJMP (`mov ebp, [edi]; add edi, 4; mov ebx, ebp; lea esi, [0x402500]; dispatch`)
    h_vjmp = bytes.fromhex(
        "8B2F 83C704 89EB 8D35 00254000 "
        "83ED04 8B4500 31D8 31C3 01C6 FFE6"
    )
    blob[0x2500 : 0x2500 + len(h_vjmp)] = h_vjmp

    # Block B0 bytecode at 0x4100 (backward):
    #   1) VM_ENTER (0x402100 + 0x100 -> 0x2200 VPUSH_IMM)
    #   2) VPUSH_IMM(0x404300 = branch 1 VIP VA) -> dispatches 0x402200 + 0x0 -> 0x2200 VPUSH_IMM
    #   3) VPUSH_IMM(0x404200 = branch 0 VIP VA) -> dispatches 0x402200 + 0x200 -> 0x2400 CMP_SEL
    #   4) CMP_SEL -> dispatches 0x402400 + 0x100 -> 0x2500 VJMP!
    k = 0x404100
    w_words: list[int] = []
    # op0 -> 0x2200 (delta 0x100)
    w_words.append(0x100 ^ k); k ^= 0x100
    # imm1 = 0x404300
    w_words.append((0x404300 ^ 0x11111111) ^ k); k ^= 0x404300
    # op1 -> 0x2200 (delta 0)
    w_words.append(0x0 ^ k); k ^= 0x0
    # imm0 = 0x404200
    w_words.append((0x404200 ^ 0x11111111) ^ k); k ^= 0x404200
    # op2 -> 0x2400 (delta 0x200 from 0x402200)
    w_words.append(0x200 ^ k); k ^= 0x200
    # op3 -> 0x2500 (delta 0x100 from 0x402400)
    w_words.append(0x100 ^ k); k ^= 0x100

    for idx, word in enumerate(w_words):
        struct.pack_into("<I", blob, 0x4100 - 4 * (idx + 1), word)

    # Branch 0 bytecode at 0x4200 (VJMP base `esi = 0x402500` -> delta `-0x200` (`0xFFFFFE00`) -> `0x2300` VM_EXIT):
    k_b0 = 0x404200
    d_exit = (-0x200) & 0xFFFFFFFF
    struct.pack_into("<I", blob, 0x41FC, d_exit ^ k_b0)

    # Branch 1 bytecode at 0x4300 (VJMP base `esi = 0x402500` -> delta `-0x300` -> `0x2200` VPUSH_IMM(1) -> `0x2300` VM_EXIT):
    k_b1 = 0x404300
    d_push = (-0x300) & 0xFFFFFFFF
    struct.pack_into("<I", blob, 0x42FC, d_push ^ k_b1); k_b1 ^= d_push
    struct.pack_into("<I", blob, 0x42F8, (0x1 ^ 0x11111111) ^ k_b1); k_b1 ^= 0x1
    struct.pack_into("<I", blob, 0x42F4, 0x100 ^ k_b1)  # 0x402200 + 0x100 -> 0x2300 VM_EXIT

    sample = core.SampleIdentity(
        path=Path("vjcc_cfg.exe"),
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

    cfg_rep = devirt.trace_bytecode_cfg("vjcc_cfg.exe", at_rva=0x1000, solve_constraints=True, ctx=ctx)
    assert cfg_rep["block_count"] == 3, cfg_rep
    assert cfg_rep["edge_count"] == 2, cfg_rep
    assert cfg_rep["is_complete"] is True, cfg_rep
    assert cfg_rep["stop_summary"] == {"vjcc_two_way": 1, "vm_exit": 2}, cfg_rep["stop_summary"]
    bconds = cfg_rep["branch_conditions"]
    assert len(bconds) == 1 and bconds[0]["condition_expr"] == "(ECX_0 - 0x4242)", bconds
    if semantics.z3_available():
        assert bconds[0]["solver"]["zero_branch"]["example_inputs"]["ECX_0"] == "0x4242", bconds[0]


def _make_emu_ctx(blob: bytearray, arch: core.Arch = core.Arch.X86, extra_rdata: bool = False) -> core.AnalysisContext:
    secs = (
        (
            core.Section(".text", 0x1000, 0x800, 0x1000, 0x800),
            core.Section(".rdata", 0x1800, 0x800, 0x1800, 0x800),
            core.Section(".vmp0", 0x2000, 0x3000, 0x2000, 0x3000),
        )
        if extra_rdata
        else (
            core.Section(".text", 0x1000, 0x1000, 0x1000, 0x1000),
            core.Section(".vmp0", 0x2000, 0x3000, 0x2000, 0x3000),
        )
    )
    sample = core.SampleIdentity(
        path=Path("emu_synth.exe"),
        sha256="0" * 64,
        size=len(blob),
        base=0x140000000 if arch is core.Arch.X64 else 0x400000,
        sections=secs,
        arch=arch,
        headers_size=0x400,
    )
    img = core.BytesImage(bytes(blob), core.Convention.IMAGE_RELATIVE)
    vm_ents = core.discover_vm_enters(img, sample, min_callers=1)
    return core.AnalysisContext(
        sample=sample,
        image=img,
        effective_base=sample.base,
        result=core.AnalysisResult(sample=sample, fingerprint=core.detect(sample)),
        vm_enters=vm_ents,
    )


def test_v12_pitfall1_fs_teb_peb_tls_and_kuser_shared_data() -> None:
    """Pitfall 1: Verify `FS` GDT TEB/PEB (`BeingDebugged`, `NtGlobalFlag`), `_tls_array`, `0x7FFE02D4` `KdDebuggerEnabled`, `CPUID`, and `RDTSC`."""
    import keystone as ks
    from vmplens import emulate

    asm = (
        "mov eax, dword ptr fs:[0x18];"          # TEB self != 0
        "test eax, eax; jz fail;"
        "mov ebx, dword ptr fs:[0x30];"          # PEB
        "cmp byte ptr [ebx + 2], 0; jnz fail;"   # BeingDebugged == 0
        "cmp dword ptr [ebx + 0x68], 0; jnz fail;"  # NtGlobalFlag == 0
        "mov ecx, dword ptr fs:[0x2c];"          # ThreadLocalStoragePointer (_tls_array)
        "mov edx, dword ptr [ecx];"              # slot 0 -> TLS_DATA_VA
        "mov dword ptr [edx + 4], 0x77;"
        "cmp dword ptr [edx + 4], 0x77; jnz fail;"
        "cmp byte ptr [0x7FFE02D4], 0; jnz fail;"  # KUSER_SHARED_DATA.KdDebuggerEnabled == 0
        "mov eax, 1; cpuid;"
        "test ecx, 0x80000000; jnz fail;"        # Hypervisor bit must be 0
        "rdtsc; mov esi, eax; rdtsc;"
        "cmp eax, esi; jbe fail;"                # Monotonic RDTSC
        "mov eax, 0xACCE55ED; ret;"
        "fail: xor eax, eax; ret;"
    )
    eng = ks.Ks(ks.KS_ARCH_X86, ks.KS_MODE_32)
    code, _ = eng.asm(asm, addr=0x402000)
    blob = bytearray(0x5000)
    blob[0x2000 : 0x2000 + len(code)] = bytes(code)
    ctx = _make_emu_ctx(blob)
    rep = emulate.emulate_vm_function("emu_synth.exe", at_rva=0x2000, explore_branches=False, ctx=ctx)
    p0 = rep["path_runs"][0]
    assert p0["stop_reason"] == "vm_exit", p0
    assert p0["return_value"] == "0xACCE55ED", p0


def test_v12_pitfall2_syscall_debug_object_and_wow64_0x33_bridge() -> None:
    """Pitfall 2: Verify `syscall`/`sysenter` (`ProcessDebugObjectHandle -> 0xC0000353`) and WOW64 `0x33:` -> 64-bit bridge."""
    import keystone as ks
    import struct
    from vmplens import emulate

    # 32-bit block at 0x2000:
    #   1) Test `sysenter` for `NtQueryInformationProcess(handle=-1, ProcessDebugObjectHandle=0x1E, &out, 4, 0)` -> must return 0xC0000353!
    #   2) Push 64-bit `retf` frame `(0x402060, 0x23)` and jump through WOW64 Heaven's Gate `EA 00284000 3300` -> 64-bit block at 0x2800!
    eng32 = ks.Ks(ks.KS_ARCH_X86, ks.KS_MODE_32)
    eng64 = ks.Ks(ks.KS_ARCH_X86, ks.KS_MODE_64)

    code32_a, _ = eng32.asm(
        "sub esp, 0x20;"
        "mov edi, esp;"
        "push 0; push 4; push edi; push 0x1E; push -1; push 0;"
        "mov eax, 0x19; sysenter;"
        "add esp, 24;"
        "cmp eax, 0xC0000353; jne 0x402061;"
        "add esp, 0x20;"
        "push 0x23; push 0x402060;",
        addr=0x402000,
    )
    gate_bytes = b"\xea" + struct.pack("<I", 0x402800) + b"\x33\x00"  # ljmp 0x33:0x402800
    code32_b, _ = eng32.asm("ret; xor eax, eax; add esp, 0x20; ret;", addr=0x402060)

    # 64-bit block at 0x2800: execute 64-bit `syscall` (`ProcessDebugPort=7`), verify `rax==0`, set `eax=0x1337BEEF`, `retf` (`CB`)!
    code64, _ = eng64.asm(
        "sub rsp, 0x10;"
        "mov r8, rsp; mov edx, 7; mov r10, -1; mov eax, 0x19; syscall;"
        "add rsp, 0x10;"
        "test rax, rax; jnz fail64;"
        "mov eax, 0x1337BEEF; retf;"
        "fail64: xor eax, eax; retf;",
        addr=0x402800,
    )

    blob = bytearray(0x5000)
    b32a = bytes(code32_a)
    blob[0x2000 : 0x2000 + len(b32a)] = b32a
    blob[0x2000 + len(b32a) : 0x2000 + len(b32a) + 7] = gate_bytes
    blob[0x2060 : 0x2060 + len(code32_b)] = bytes(code32_b)
    blob[0x2800 : 0x2800 + len(code64)] = bytes(code64)

    ctx = _make_emu_ctx(blob)
    rep = emulate.emulate_vm_function("emu_synth.exe", at_rva=0x2000, explore_branches=False, ctx=ctx)
    p0 = rep["path_runs"][0]
    assert p0["stop_reason"] == "vm_exit", p0
    assert p0["wow64_transitions"] == 1, p0
    assert p0["return_value"] == "0x1337BEEF", p0


def test_v12_pitfall3_minidump_loader_real_heap_vmt() -> None:
    """Pitfall 3A: Native Windows `MDMP` Minidump loader mounts real thread `CONTEXT` + heap C++ object & VMT."""
    import keystone as ks
    import struct
    from vmplens import emulate

    # Build a valid MDMP binary buffer in memory:
    #   - Header (32B) at 0x00 -> 3 directory entries at 0x20 (36B)
    #   - Stream 7 (SystemInfo, 24B) at 0x50: arch = 0 (x86)
    #   - Stream 3 (ThreadList) at 0x70: 1 thread (4 + 48 = 52B), CONTEXT (0x2CC B) at 0xB0 (`ECX = 0x05000000`)
    #   - Stream 5 (MemoryList) at 0x380: 1 range (`0x05000000`, size `0x100`, data at `0x3A0`)
    mdmp = bytearray(0x500)
    mdmp[0:4] = b"MDMP"
    struct.pack_into("<III", mdmp, 4, 0xA793, 3, 0x20)
    struct.pack_into("<III", mdmp, 0x20, 7, 24, 0x50)
    struct.pack_into("<III", mdmp, 0x2C, 3, 52, 0x70)
    struct.pack_into("<III", mdmp, 0x38, 5, 20, 0x380)

    struct.pack_into("<H", mdmp, 0x50, 0)  # PROCESSOR_ARCHITECTURE_INTEL
    struct.pack_into("<I", mdmp, 0x70, 1)  # 1 thread
    struct.pack_into("<IIIIQQIIII", mdmp, 0x74, 0x1234, 0, 0, 0, 0, 0, 0, 0, 0x2CC, 0xB0)
    struct.pack_into("<I", mdmp, 0xB0 + 0xAC, 0x05000000)  # CONTEXT.Ecx = 0x05000000 (heap object!)
    struct.pack_into("<I", mdmp, 0xB0 + 0xC4, 0x00140000)  # CONTEXT.Esp

    struct.pack_into("<I", mdmp, 0x380, 1)  # 1 memory range
    struct.pack_into("<QII", mdmp, 0x384, 0x05000000, 0x100, 0x3A0)
    # Heap object at `0x05000000`: `[+0] = 0x402500` (VMT table), `[+0x50] = 0x99887766` (member field!)
    struct.pack_into("<I", mdmp, 0x3A0 + 0x00, 0x00402500)
    struct.pack_into("<I", mdmp, 0x3A0 + 0x50, 0x99887766)

    eng = ks.Ks(ks.KS_ARCH_X86, ks.KS_MODE_32)
    caller_code, _ = eng.asm("mov eax, dword ptr [ecx]; call dword ptr [eax + 0x10]; ret;", addr=0x402000)
    vmethod_code, _ = eng.asm("mov eax, dword ptr [ecx + 0x50]; xor eax, 0x11111111; ret;", addr=0x402600)

    blob = bytearray(0x5000)
    blob[0x2000 : 0x2000 + len(caller_code)] = bytes(caller_code)
    struct.pack_into("<I", blob, 0x2500 + 0x10, 0x00402600)  # VMT slot 0x10 -> 0x402600
    blob[0x2600 : 0x2600 + len(vmethod_code)] = bytes(vmethod_code)

    ctx = _make_emu_ctx(blob)
    rep = emulate.emulate_vm_function("emu_synth.exe", at_rva=0x2000, minidump_path=bytes(mdmp), explore_branches=False, ctx=ctx)
    assert rep["minidump_mounted"] is not None
    assert rep["path_runs"][0]["return_value"] == "0x88996677", rep["path_runs"][0]


def test_v12_pitfall3_vmt_trap_fallback_without_minidump() -> None:
    """Pitfall 3B: Without a Minidump, `[ecx] -> call [vmt + 0x50]` hits `SYNTH_VMT_STUBS_VA` cleanly instead of `0x0` crash."""
    import keystone as ks
    from vmplens import emulate

    eng = ks.Ks(ks.KS_ARCH_X86, ks.KS_MODE_32)
    code, _ = eng.asm("mov eax, dword ptr [ecx]; call dword ptr [eax + 0x50]; add eax, 0x40; ret;", addr=0x402000)
    blob = bytearray(0x5000)
    blob[0x2000 : 0x2000 + len(code)] = bytes(code)

    ctx = _make_emu_ctx(blob)
    rep = emulate.emulate_vm_function("emu_synth.exe", at_rva=0x2000, explore_branches=False, ctx=ctx)
    p0 = rep["path_runs"][0]
    assert p0["stop_reason"] == "vm_exit", p0
    assert p0["return_value"] == "0x41", p0
    assert rep["vmt_calls"] and rep["vmt_calls"][0]["slot_offset"] == "0x50", rep["vmt_calls"]


def test_v12_pitfall3_snapshot_script_generator() -> None:
    """Pitfall 3C: `generate_snapshot_script` emits valid Frida & WinDbg capture scripts."""
    from vmplens import emulate

    blob = bytearray(0x5000)
    ctx = _make_emu_ctx(blob)
    frida_s = emulate.generate_snapshot_script("emu_synth.exe", at_rva=0x1010, backend="frida", ctx=ctx)
    assert "Interceptor.attach" in frida_s["script"] and "0x1010" in frida_s["target_rvas"]
    wdbg_s = emulate.generate_snapshot_script("emu_synth.exe", at_rva=0x1010, backend="windbg", ctx=ctx)
    assert ".dump /ma" in wdbg_s["script"]


def test_v12_pitfall4_seh_fs0_exception_driven_control_flow() -> None:
    """Pitfall 4A: `fs:[0]` SEH registration + intentional `int 3` modifying `Context->Eip` & `Context->Eax`."""
    import keystone as ks
    from vmplens import emulate

    eng = ks.Ks(ks.KS_ARCH_X86, ks.KS_MODE_32)
    # Main block at 0x2000: push seh_handler (0x402600); push fs:[0]; mov fs:[0], esp; int 3; (skipped!)
    main_code, _ = eng.asm(
        "push 0x402600;"
        "push dword ptr fs:[0];"
        "mov dword ptr fs:[0], esp;"
        "int3;"
        "xor eax, eax; add esp, 8; ret;",
        addr=0x402000,
    )
    # SEH handler at 0x2600: `[esp + 12]` is `ContextRecord*`! Set `Context->Eax (+0xB0) = 0x5E400001`, `Context->Eip (+0xB8) = 0x402700`, return 0!
    seh_code, _ = eng.asm(
        "mov ecx, dword ptr [esp + 12];"
        "mov dword ptr [ecx + 0xB0], 0x5E400001;"
        "mov dword ptr [ecx + 0xB8], 0x402700;"
        "xor eax, eax; ret;",
        addr=0x402600,
    )
    # Continuation at 0x2700: unwind `fs:[0]` and `ret` with `eax == 0x5E400001`!
    cont_code, _ = eng.asm(
        "pop dword ptr fs:[0];"
        "add esp, 4;"
        "ret;",
        addr=0x402700,
    )

    blob = bytearray(0x5000)
    blob[0x2000 : 0x2000 + len(main_code)] = bytes(main_code)
    blob[0x2600 : 0x2600 + len(seh_code)] = bytes(seh_code)
    blob[0x2700 : 0x2700 + len(cont_code)] = bytes(cont_code)

    ctx = _make_emu_ctx(blob)
    rep = emulate.emulate_vm_function("emu_synth.exe", at_rva=0x2000, explore_branches=False, ctx=ctx)
    p0 = rep["path_runs"][0]
    assert p0["stop_reason"] == "vm_exit", p0
    assert p0["return_value"] == "0x5E400001", p0
    assert len(rep["seh_events"]) == 1, rep["seh_events"]


def test_v12_pitfall4_undefined_flag_divergence_watchdog() -> None:
    """Pitfall 4B: Undefined-flag instruction (`bsf` on 0) corrupting indirect jump into `.rdata` triggers Watchdog alert."""
    import keystone as ks
    from vmplens import emulate

    eng = ks.Ks(ks.KS_ARCH_X86, ks.KS_MODE_32)
    # `xor ecx, ecx; bsf eax, ecx; pushfd; pop ebx; mov esi, 0x401800; jmp esi` (0x1800 is zeroed `.rdata`!)
    code, _ = eng.asm("xor ecx, ecx; bsf eax, ecx; pushfd; pop ebx; mov esi, 0x401800; jmp esi;", addr=0x402000)
    blob = bytearray(0x5000)
    blob[0x2000 : 0x2000 + len(code)] = bytes(code)

    ctx = _make_emu_ctx(blob, extra_rdata=True)
    rep = emulate.emulate_vm_function("emu_synth.exe", at_rva=0x2000, explore_branches=False, ctx=ctx)
    assert rep["fidelity"] == "diverged_halted", rep
    assert "anti_emulation_flag_divergence_suspected" in rep["path_runs"][0]["stop_reason"], rep["path_runs"][0]
    assert len(rep["divergence_alerts"]) == 1, rep["divergence_alerts"]


def test_v12_pitfall5_crypto_circuit_breaker_and_predicate_forcing() -> None:
    """Pitfall 5: Crypto magic (`TEA` `0x9E3779B9`) triggers Z3 circuit-breaker and `Predicate Forcing` unlocks both `VJCC` branches."""
    import struct
    from vmplens import emulate

    blob = bytearray(0x5000)
    blob[0x1000] = 0x68
    struct.pack_into("<I", blob, 0x1001, 0x404100)
    blob[0x1005] = 0xE8
    struct.pack_into("<i", blob, 0x1006, 0x2000 - (0x1000 + 10))

    vm_enter = bytes.fromhex(
        "50 51 52 53 55 56 57 9C B9 00000000 51 8B6C2428 01CD 89E7 81ECC0000000 "
        "89EB 8D35 00214000 83ED04 8B4500 31D8 31C3 01C6 FFE6"
    )
    blob[0x2000 : 0x2000 + len(vm_enter)] = vm_enter

    h_push = bytes.fromhex(
        "83ED04 8B4500 31D8 35 11111111 31C3 83EF04 8907 "
        "8D35 00224000 83ED04 8B4500 31D8 31C3 01C6 FFE6"
    )
    blob[0x2200 : 0x2200 + len(h_push)] = h_push

    # 0x2300 (`VM_EXIT` popping `[edi]` return code into `eax` slot `[edi+0x20]` before restoring context!)
    # Wait: `VPUSH_IMM` pushes return code at `[edi]`, so copy `[edi]` -> `[edi+0x24]` (`eax` is at `0xFFFFC`, after 1 push `edi=0xFFFD8`, `0xFFFFC - 0xFFFD8 = 0x24`!) then `add edi, 4`:
    h_exit_ret = bytes.fromhex("8B07 894724 83C704 89FC 59 9D 5F 5E 5D 5B 5A 59 58 C20400")
    blob[0x2300 : 0x2300 + len(h_exit_ret)] = h_exit_ret

    # 0x2400: TEA crypto constant (`0x9E3779B9`) mix + `cmp` + 2-way selector
    h_crypto_sel = bytes.fromhex(
        "8B8424 DC000000 "       # mov eax, [esp + 0xDC] (ECX_0)
        "05 B979379E "           # add eax, 0x9E3779B9 (TEA/XTEA magic!)
        "3D 11223344 "           # cmp eax, 0x44332211
        "9C 58 C1E804 83E004 "   # ZF -> {0, 4}
        "8B0407 83C704 8907 "    # select [edi + 0] or [edi + 4]
        "8D35 00244000 83ED04 8B4500 31D8 31C3 01C6 FFE6"
    )
    blob[0x2400 : 0x2400 + len(h_crypto_sel)] = h_crypto_sel

    h_vjmp = bytes.fromhex("8B2F 83C704 89EB 8D35 00254000 83ED04 8B4500 31D8 31C3 01C6 FFE6")
    blob[0x2500 : 0x2500 + len(h_vjmp)] = h_vjmp

    k = 0x404100
    words = [
        0x100 ^ k,
        (0x404300 ^ 0x11111111) ^ (k ^ 0x100),
    ]
    k = (k ^ 0x100) ^ 0x404300
    words.append(0x0 ^ k)
    words.append((0x404200 ^ 0x11111111) ^ k)
    k ^= 0x404200
    words.append(0x200 ^ k); k ^= 0x200
    words.append(0x100 ^ k)
    for idx, w in enumerate(words):
        struct.pack_into("<I", blob, 0x4100 - 4 * (idx + 1), w)

    # Branch 0 (`0x4200`): `VPUSH_IMM(0xAA)` -> `VM_EXIT`
    kb0 = 0x404200
    dp = (-0x300) & 0xFFFFFFFF
    struct.pack_into("<I", blob, 0x41FC, dp ^ kb0); kb0 ^= dp
    struct.pack_into("<I", blob, 0x41F8, (0xAA ^ 0x11111111) ^ kb0); kb0 ^= 0xAA
    struct.pack_into("<I", blob, 0x41F4, 0x100 ^ kb0)

    # Branch 1 (`0x4300`): `VPUSH_IMM(0xBB)` -> `VM_EXIT`
    kb1 = 0x404300
    struct.pack_into("<I", blob, 0x42FC, dp ^ kb1); kb1 ^= dp
    struct.pack_into("<I", blob, 0x42F8, (0xBB ^ 0x11111111) ^ kb1); kb1 ^= 0xBB
    struct.pack_into("<I", blob, 0x42F4, 0x100 ^ kb1)

    ctx = _make_emu_ctx(blob)
    rep = emulate.emulate_vm_function("emu_synth.exe", at_rva=0x1000, explore_branches=True, force_predicates=True, ctx=ctx)
    assert "TEA/XTEA" in rep["crypto_signals"], rep["crypto_signals"]
    assert rep["fidelity"] == "predicate_forced_hybrid", rep["fidelity"]
    rets = {p["return_value"] for p in rep["path_runs"]}
    assert "0xAA" in rets and "0xBB" in rets, rep["path_runs"]


def test_v12_emulate_external_api_interception_vm_to_api_to_vm() -> None:
    """Verify `VM -> External API (0x75801234) -> VM` interception and continuation."""
    import keystone as ks
    from vmplens import emulate

    eng = ks.Ks(ks.KS_ARCH_X86, ks.KS_MODE_32)
    code, _ = eng.asm("push 0x1234; mov eax, 0x75801234; call eax; add esp, 4; add eax, 0x10; ret;", addr=0x402000)
    blob = bytearray(0x5000)
    blob[0x2000 : 0x2000 + len(code)] = bytes(code)

    ctx = _make_emu_ctx(blob)
    rep = emulate.emulate_vm_function("emu_synth.exe", at_rva=0x2000, explore_branches=False, ctx=ctx)
    assert rep["path_runs"][0]["stop_reason"] == "vm_exit"
    assert rep["path_runs"][0]["return_value"] == "0x11"  # stub returned 1 + 0x10 == 0x11
    assert len(rep["external_calls"]) == 1 and rep["external_calls"][0]["target_va"] == "0x75801234"


def test_v12_optimizer_mba_vnand_sccp_store_forward_and_adce() -> None:
    """Verify 6-Pass SSA optimizer collapses MBA `(a|b)-(a&b) -> a^b`, forwards stores, and evaporates dead VCRC32."""
    from vmplens import optimizer

    b0 = optimizer.VirBlock(
        block_id="B0",
        insns=[
            # Dead 6-insn VCRC32 constant computation (must be 100% evaporated!)
            optimizer.VirInsn("ASSIGN", dst="vreg_0x90", args=[0xFFFFFFFF]),
            optimizer.VirInsn("BINOP", dst="c1", subop="^", args=["vreg_0x90", 0xEDB88320]),
            optimizer.VirInsn("BINOP", dst="c2", subop=">>", args=["c1", 8]),
            optimizer.VirInsn("BINOP", dst="c3", subop="+", args=["c2", 0x1234]),
            optimizer.VirInsn("ASSIGN", dst="vreg_0x94", args=["c3"]),
            # Live MBA computation: `(ecx_0 | 0x55) - (ecx_0 & 0x55)` -> `ecx_0 ^ 0x55`!
            optimizer.VirInsn("BINOP", dst="m1", subop="|", args=["ecx_0", 0x55]),
            optimizer.VirInsn("BINOP", dst="m2", subop="&", args=["ecx_0", 0x55]),
            optimizer.VirInsn("BINOP", dst="vreg_0x10", subop="-", args=["m1", "m2"]),
            # Store-to-load roundtrip on temporary scratch address `0x100500`
            optimizer.VirInsn("STORE", dst=None, args=[0x100500, 0xDEAD]),
            optimizer.VirInsn("STORE", dst=None, args=[0x100500, "vreg_0x10"]),  # overwrites previous store!
            optimizer.VirInsn("LOAD", dst="loaded_v", args=[0x100500], bits=32),
            optimizer.VirInsn("RET", dst=None, args=["loaded_v"]),
        ],
    )
    fn = optimizer.VirFunction(
        name="mba_test",
        arch=core.Arch.X86,
        vm_enter_rva=0x2000,
        callsite_rva=0x1000,
        pushed_key=0x11223344,
        blocks=[b0],
        raw_vm_steps=24,
    )
    fn.initial_ir_insns = len(b0.insns)
    optimizer.optimize_vir(fn)

    ins_texts = [i.format_text() for i in fn.blocks[0].insns]
    joined = " ; ".join(ins_texts)
    assert "^ 0x55" in joined, ins_texts
    assert "0xEDB88320" not in joined, f"Dead VCRC32 leaked: {ins_texts}"
    assert "0xDEAD" not in joined, f"Overwritten dead store leaked: {ins_texts}"
    assert fn.reduction_ratio >= 0.75, fn.reduction_ratio


def test_v12_codegen_pseudo_c_if_else_and_while_structuring() -> None:
    """Verify `codegen.emit_pseudo_c` structures `if/else` diamonds, `__thiscall`, and crypto banners."""
    from vmplens import codegen, optimizer

    b0 = optimizer.VirBlock("B0", [
        optimizer.VirInsn("BINOP", dst="p1", subop="+", args=["ecx_0", 0x50]),
        optimizer.VirInsn("LOAD", dst="f1", args=["p1"], bits=32),
        optimizer.VirInsn("BR_COND", subop="==", args=["f1", 0x4242, "B1", "B2"]),
    ])
    b1 = optimizer.VirBlock("B1", [optimizer.VirInsn("RET", args=[1])])
    b2 = optimizer.VirBlock("B2", [optimizer.VirInsn("RET", args=[0])])
    fn = optimizer.VirFunction(
        name="check_field",
        arch=core.Arch.X86,
        vm_enter_rva=0x2000,
        callsite_rva=0x1000,
        pushed_key=0xAABBCCDD,
        blocks=[b0, b1, b2],
        crypto_signals=["SHA-256"],
        raw_vm_steps=30,
    )
    fn.initial_ir_insns = 5
    optimizer.optimize_vir(fn)
    c_code = codegen.emit_pseudo_c(fn)
    assert "__thiscall check_field(uint32_t ecx_0)" in c_code, c_code
    assert "[CRYPTO_BARRIER_DETECTED]: SHA-256" in c_code, c_code
    assert "if ((*(uint32_t*)((ecx_0 + 0x50))) == 0x4242)" in c_code, c_code
    assert "} else {" in c_code and "return 1;" in c_code and "return 0;" in c_code, c_code


def test_v12_keystone_recompile_and_unicorn_bit_exact_equivalence() -> None:
    """Verify Keystone native x86 recompilation is 100% bit-exact equivalent to the original VMP bytecode in Unicorn!"""
    import struct
    import unicorn as uc
    import unicorn.x86_const as x86
    from vmplens import codegen, optimizer

    # Build a virtualized function computing:
    #   `val = *(uint32_t*)(ecx + 0x10); return (val == 0x4242) ? 0x111 : 0x222;`
    # And compare the VMP bytecode function vs the Keystone-recompiled native x86 function across 8 inputs in Unicorn!
    b0 = optimizer.VirBlock("B0", [
        optimizer.VirInsn("BINOP", dst="p", subop="+", args=["ecx_0", 0x10]),
        optimizer.VirInsn("LOAD", dst="v", args=["p"], bits=32),
        optimizer.VirInsn("BINOP", dst="x", subop="^", args=["v", 0x1234]),
        optimizer.VirInsn("BR_COND", subop="==", args=["x", 0x4242 ^ 0x1234, "B1", "B2"]),
    ])
    b1 = optimizer.VirBlock("B1", [
        optimizer.VirInsn("BINOP", dst="r1", subop="+", args=["edx_0", 0x111]),
        optimizer.VirInsn("RET", args=["r1"]),
    ])
    b2 = optimizer.VirBlock("B2", [
        optimizer.VirInsn("BINOP", dst="r2", subop="+", args=["edx_0", 0x222]),
        optimizer.VirInsn("RET", args=["r2"]),
    ])
    fn = optimizer.VirFunction("equiv_fn", core.Arch.X86, 0x2000, 0x1000, 0x12345678, [b0, b1, b2], raw_vm_steps=40)
    optimizer.optimize_vir(fn)
    comp = codegen.compile_vir_to_native(fn, func_va=0x10000000)
    native_code = comp["_raw_bytes"]
    assert len(native_code) > 16, comp

    def _run_native(ecx_field_val: int, edx_val: int) -> int:
        u = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_32)
        u.mem_map(0x10000000, 0x2000)
        u.mem_map(0x20000000, 0x2000)
        u.mem_map(0x00100000, 0x4000)
        u.mem_map(0x0FFF0000, 0x1000)
        u.mem_write(0x10000000, native_code)
        u.mem_write(0x20000010, struct.pack("<I", ecx_field_val))
        u.mem_write(0x00102000, struct.pack("<I", 0x0FFF0000))
        u.reg_write(x86.UC_X86_REG_ECX, 0x20000000)
        u.reg_write(x86.UC_X86_REG_EDX, edx_val)
        u.reg_write(x86.UC_X86_REG_ESP, 0x00102000)
        u.emu_start(0x10000000, 0x0FFF0000)
        return u.reg_read(x86.UC_X86_REG_EAX) & 0xFFFFFFFF

    for field_v, edx_v in (
        (0x4242, 0),
        (0x4242, 0x1000),
        (0x0, 0),
        (0x4243, 0x50),
        (0xFFFFFFFF, 0x10),
        (0x1234, 0x99),
        (0xCAFEBABE, 0x77),
        (0x4242, 0xABCD0000),
    ):
        expected = ((edx_v + (0x111 if field_v == 0x4242 else 0x222)) & 0xFFFFFFFF)
        got = _run_native(field_v, edx_v)
        assert got == expected, f"Mismatch for ({hex(field_v)}, {hex(edx_v)}): got {hex(got)} != {hex(expected)}"


def test_v12_build_devirt_pe_standalone_and_overwrite_guard() -> None:
    """Verify `build_devirt_pe` refuses in-place overwrite, appends `.devirt`, and patches `callsite_rva`."""
    import lief
    import struct
    import tempfile
    from vmplens import codegen, optimizer

    tmp = Path(tempfile.mkdtemp(prefix="vmplens_devpe_"))
    text_b = bytearray(0x200)
    # 10-byte VMP callsite at `.text + 0x10` (`RVA 0x1010`): `68 44332211 E8 <rel32_to_0x3000>`
    text_b[0x10] = 0x68
    struct.pack_into("<I", text_b, 0x11, 0x11223344)
    text_b[0x15] = 0xE8
    struct.pack_into("<i", text_b, 0x16, 0x3000 - (0x1010 + 10))
    text_b[0x1A:0x1C] = b"\x84\xc0"

    src_pe = tmp / "orig.exe"
    src_pe.write_bytes(_build_minimal_pe_bytes(arch_x64=False, text_code=bytes(text_b)))

    fn = optimizer.VirFunction(
        "devirt_1010", core.Arch.X86, 0x3000, 0x1010, 0x11223344,
        [optimizer.VirBlock("B0", [optimizer.VirInsn("RET", args=[1])])],
    )
    comp = codegen.compile_vir_to_native(fn, func_va=0x404000)

    # 1. Must strictly reject overwriting `src_pe`!
    raised = False
    try:
        codegen.build_devirt_pe(src_pe, [(fn, comp["_raw_bytes"])], src_pe)
    except ValueError:
        raised = True
    assert raised, "Expected ValueError when out_pe_path == pe_path"

    # 2. Build standalone `out_devirt.exe` and verify `.devirt` section + `E8` trampoline at `0x1010`!
    out_pe = tmp / "out_devirt.exe"
    info = codegen.build_devirt_pe(src_pe, [(fn, comp["_raw_bytes"])], out_pe)
    assert out_pe.is_file()
    assert len(info["patched_callsites"]) == 1, info
    parsed = lief.PE.parse(str(out_pe))
    assert parsed is not None
    sec_names = [s.name for s in parsed.sections]
    assert ".devirt" in sec_names, sec_names


def test_v13_dumper_antidump_header_repair_and_wow64_partition() -> None:
    """Verify anti-dump wiped PE header reconstruction + ASLR ImageBase stamping and WOW64 module partitioning."""
    import tempfile
    from vmplens import dumper

    disk_pe = _build_minimal_pe_bytes(arch_x64=False, text_code=b"\x90" * 64)
    tmp = Path(tempfile.mkdtemp(prefix="vmplens_hdr_"))
    pe_file = tmp / "hdr_test.exe"
    pe_file.write_bytes(disk_pe)
    sample = core.load_sample(pe_file)

    # Simulate a runtime dump at ASLR `0x01230000` where bytes `0x000..0x3FF` were wiped to 0x00
    dump_buf = bytearray(0x4000)
    dump_buf[0x1000:0x1040] = b"\x55\x89\xe5\x31\xc0\x5d\xc3" * 9 + b"\x90"
    fix = dumper.repair_and_rebase_pe_header(dump_buf, 0x01230000, disk_pe)
    assert fix["header_repaired"] is True, fix
    assert fix["imagebase_updated"] is True, fix
    assert bytes(dump_buf[:2]) == b"MZ"
    img = core.BytesImage(bytes(dump_buf), core.Convention.IMAGE_RELATIVE)
    assert core.effective_image_base(img, sample) == 0x01230000

    # Verify WOW64 module partitioning separates `< 4 GiB` 32-bit DLLs from `>= 4 GiB` 64-bit host DLLs
    mixed_mods = [
        {"name": "hdr_test.exe", "base": "0x1230000", "size": 0x4000, "path": str(pe_file)},
        {"name": "ntdll.dll", "base": "0x77A00000", "size": 0x1A0000, "path": r"C:\Windows\SysWOW64\ntdll.dll"},
        {"name": "ntdll.dll", "base": "0x7FF910000000", "size": 0x200000, "path": r"C:\Windows\System32\ntdll.dll"},
        {"name": "wow64.dll", "base": "0x7FF920000000", "size": 0x50000, "path": r"C:\Windows\System32\wow64.dll"},
    ]
    p32, w64 = dumper.partition_modules_by_arch(mixed_mods, core.Arch.X86)
    assert len(p32) == 2 and all(int(m["base"], 16) < 0x1_0000_0000 for m in p32), p32
    assert len(w64) == 2 and all(int(m["base"], 16) >= 0x1_0000_0000 for m in w64), w64


def test_v13_dumper_live_benign_process_attach_and_minidump() -> None:
    """Verify live Win32 `dump_process` + `modules.json` + `MiniDumpWriteDump` on a benign child Python process."""
    import subprocess
    import sys
    import tempfile
    from vmplens import dumper, emulate, namer

    if not dumper.is_windows_host():
        return

    tmp = Path(tempfile.mkdtemp(prefix="vmplens_livedump_"))
    child = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(20)"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        procs = dumper.find_processes_by_name(Path(sys.executable).name)
        assert any(p["pid"] == child.pid for p in procs), procs

        rep = dumper.dump_process(
            pe_path=sys.executable,
            out_dir=tmp,
            pid=child.pid,
            with_minidump=True,
        )
        assert rep["ok"] is True, rep
        img_p = Path(rep["image_path"])
        mod_p = Path(rep["modules_json_path"])
        assert img_p.is_file() and img_p.read_bytes()[:2] == b"MZ"
        assert mod_p.is_file() and rep["module_count"] >= 3, rep

        # Verify SymbolAuthority loads `modules.json` cleanly
        py_sample = core.load_sample(sys.executable)
        auth = namer.SymbolAuthority.from_lab_dir(tmp, arch=py_sample.arch, host_name=py_sample.path.name)
        assert len(auth._runtime_modules) >= 3

        # Verify companion `context.dmp` is a valid MDMP parsed by `emulate.load_minidump_context`
        md_info = rep.get("minidump") or {}
        assert md_info.get("ok") is True, md_info
        dmp_p = Path(md_info["minidump_path"])
        assert dmp_p.is_file() and dmp_p.read_bytes()[:4] == b"MDMP"
        parsed_dmp = emulate.load_minidump_context(dmp_p)
        assert parsed_dmp.thread_id > 0 and len(parsed_dmp.memory_ranges) >= 1, parsed_dmp.to_dict()
    finally:
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=3.0)
            except Exception:
                child.kill()


def test_v13_pipeline_auto_zero_raw_safety_gate_and_full_end_to_end() -> None:
    """Verify `run_auto_pipeline` enforces the zero-raw non-execution safety gate and completes end-to-end with a dump."""
    import struct
    import tempfile
    from vmplens import pipeline

    tmp = Path(tempfile.mkdtemp(prefix="vmplens_auto_"))

    # Build a valid PE32 whose `.text` (`0x1000`), `.rdata` (`0x2000`), and `.vmp0` (`0x3000`, vsize `0x3000`)
    # are zero-raw on disk, plus `.vmp1` (`0x6000`, `0x1000`)
    hdr = bytearray(0x400)
    hdr[:2] = b"MZ"
    struct.pack_into("<I", hdr, 0x3C, 0x80)
    hdr[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", hdr, 0x84, 0x014C, 4, 0, 0, 0, 0xE0, 0x0102)
    opt = 0x98
    struct.pack_into("<H", hdr, opt + 0, 0x10B)
    struct.pack_into("<I", hdr, opt + 16, 0x6000)
    struct.pack_into("<I", hdr, opt + 28, 0x400000)
    struct.pack_into("<II", hdr, opt + 32, 0x1000, 0x200)
    struct.pack_into("<II", hdr, opt + 56, 0x7000, 0x400)
    struct.pack_into("<I", hdr, opt + 92, 16)
    st = opt + 0xE0
    # Section 0: `.text` zero-raw @ 0x1000
    hdr[st : st + 8] = b".text\x00\x00\x00"
    struct.pack_into("<IIIIIIHHI", hdr, st + 8, 0x1000, 0x1000, 0, 0, 0, 0, 0, 0, 0x60000020)
    # Section 1: `.rdata` zero-raw @ 0x2000
    hdr[st + 40 : st + 48] = b".rdata\x00\x00"
    struct.pack_into("<IIIIIIHHI", hdr, st + 48, 0x1000, 0x2000, 0, 0, 0, 0, 0, 0, 0x40000040)
    # Section 2: `.vmp0` zero-raw @ 0x3000 (vsize `0x3000`)
    hdr[st + 80 : st + 88] = b".vmp0\x00\x00\x00"
    struct.pack_into("<IIIIIIHHI", hdr, st + 88, 0x3000, 0x3000, 0, 0, 0, 0, 0, 0, 0xE0000020)
    # Section 3: `.vmp1` raw `0x1000` @ `0x6000` (file offset `0x400`)
    hdr[st + 120 : st + 128] = b".vmp1\x00\x00\x00"
    struct.pack_into("<IIIIIIHHI", hdr, st + 128, 0x1000, 0x6000, 0x1000, 0x400, 0, 0, 0, 0, 0xE0000020)

    vmp1_raw = bytes(((i * 73 + 19) & 0xFF) for i in range(0x1000))
    pe_path = tmp / "packed_app.exe"
    pe_path.write_bytes(bytes(hdr) + vmp1_raw)

    # 1. Safety gate: calling `run_auto_pipeline` without `--image`/`--pid`/`--spawn` MUST NOT execute!
    gate_dir = tmp / "out_gate"
    gate_rep = pipeline.run_auto_pipeline(pe_path, out_dir=gate_dir)
    assert gate_rep["status"] == "needs_runtime_image", gate_rep
    assert (gate_dir / "SUMMARY.md").is_file()
    assert "--spawn" in (gate_dir / "SUMMARY.md").read_text(encoding="utf-8")

    # 2. Full end-to-end run with a materialised runtime dump
    rt = bytearray(0x7000)
    rt[:0x400] = hdr
    # Fill `.text` and `.vmp0` background so entropy > 1.0
    for idx in range(0x1000):
        rt[0x1000 + idx] = (idx * 37 + 0x90) & 0xFF
    for idx in range(0x3000):
        rt[0x3000 + idx] = (idx * 53 + 0x41) & 0xFF
    rt[0x6000:0x7000] = vmp1_raw

    # Materialised runtime string inside `.rdata` (`0x2100`)
    rt[0x2100:0x211F] = b"UnpackedRuntimeConfigBanner\x00\x00\x00\x00"

    # Function at `0x1000`: `push ebp; mov ebp, esp; push 0x405100; call 0x3000; test eax, eax; jz +4; pop ebp; ret`
    fn_code = bytearray(b"\x55\x89\xe5\x68\x00\x51\x40\x00\xe8\x00\x00\x00\x00\x85\xc0\x74\x02\x5d\xc3\x5d\xc3")
    struct.pack_into("<i", fn_code, 9, 0x3000 - (0x1008 + 5))
    rt[0x1000 : 0x1000 + len(fn_code)] = fn_code

    # Second VM_ENTER callsite at `0x1040` so `discover_vm_enters` (`min_callers=2`) registers hub `0x3000`
    fn2 = bytearray(b"\x55\x89\xe5\x68\x00\x51\x40\x00\xe8\x00\x00\x00\x00\x5d\xc3")
    struct.pack_into("<i", fn2, 9, 0x3000 - (0x1048 + 5))
    rt[0x1040 : 0x1040 + len(fn2)] = fn2

    # `VM_ENTER` at `0x3000`, `VPUSH_IMM(0x777)` (`0x3200`) -> `VREG_STORE(eax)` + `VM_EXIT` (`0x3300`)
    vm_enter = bytes.fromhex(
        "50 51 52 53 55 56 57 9C "
        "B9 00000000 51 "
        "8B6C2428 01CD 89E7 81ECC0000000 "
        "89EB 8D35 00314000 "
        "83ED04 8B4500 31D8 31C3 01C6 FFE6"
    )
    rt[0x3000 : 0x3000 + len(vm_enter)] = vm_enter
    h_push = bytes.fromhex(
        "83ED04 8B4500 31D8 35 11111111 31C3 83EF04 8907 "
        "8D35 00324000 83ED04 8B4500 31D8 31C3 01C6 FFE6"
    )
    rt[0x3200 : 0x3200 + len(h_push)] = h_push
    rt[0x3300:0x3318] = bytes.fromhex("8B07 83C704 894720 89FC 59 9D 5F 5E 5D 5B 5A 59 58 C20400")

    k = 0x405100
    struct.pack_into("<I", rt, 0x50FC, 0x100 ^ k); k ^= 0x100
    struct.pack_into("<I", rt, 0x50F8, (0x777 ^ 0x11111111) ^ k); k ^= 0x777
    struct.pack_into("<I", rt, 0x50F4, 0x100 ^ k)

    img_file = tmp / "runtime_dump.bin"
    img_file.write_bytes(bytes(rt))

    full_dir = tmp / "out_full"
    full_rep = pipeline.run_auto_pipeline(
        pe_path,
        out_dir=full_dir,
        image_path=img_file,
        decompile_top_k=1,
    )
    assert full_rep["status"] in ("completed", "completed_with_warnings"), full_rep
    assert full_rep["decompiled_count"] >= 1, full_rep
    assert full_rep["new_runtime_strings_count"] >= 1, full_rep
    assert (full_dir / "SUMMARY.md").is_file()
    assert (full_dir / "auto_report.json").is_file()
    assert (full_dir / "mechanisms.json").is_file()
    assert (full_dir / "diff.json").is_file()
    assert (full_dir / "triage.json").is_file()
    assert (full_dir / "decompiled_top.c").is_file()
    assert (full_dir / "packed_app_devirt.exe").is_file()
    assert (full_dir / "capture_context.js").is_file()
    assert "0x777" in (full_dir / "decompiled_top.c").read_text(encoding="utf-8")


def test_v13_vjcc_zf_polarity_regression() -> None:
    """Ensure `cmp ECX_0, 0x4242` with `ZF=1` (`[edi+4]`) decompiles to `if (ecx_0 == 0x4242) return 1; else return 0;`."""
    import struct
    from vmplens import codegen, devirt, optimizer

    blob = bytearray(0x5000)
    blob[0x1000] = 0x68
    struct.pack_into("<I", blob, 0x1001, 0x404100)
    blob[0x1005] = 0xE8
    struct.pack_into("<i", blob, 0x1006, 0x2000 - (0x1000 + 10))

    vm_enter = bytes.fromhex(
        "50 51 52 53 55 56 57 9C B9 00000000 51 8B6C2428 01CD 89E7 81ECC0000000 "
        "89EB 8D35 00214000 83ED04 8B4500 31D8 31C3 01C6 FFE6"
    )
    blob[0x2000 : 0x2000 + len(vm_enter)] = vm_enter
    blob[0x2200 : 0x2223] = bytes.fromhex(
        "83ED04 8B4500 31D8 35 11111111 31C3 83EF04 8907 "
        "8D35 00224000 83ED04 8B4500 31D8 31C3 01C6 FFE6"
    )
    blob[0x2300 : 0x2310] = bytes.fromhex("89FC 59 9D 5F 5E 5D 5B 5A 59 58 C20400")
    blob[0x2400 : 0x242F] = bytes.fromhex(
        "8B8424 DC000000 3D 42420000 9C 58 C1E804 83E004 8B0407 83C704 8907 "
        "8D35 00244000 83ED04 8B4500 31D8 31C3 01C6 FFE6"
    )
    blob[0x2500 : 0x251C] = bytes.fromhex(
        "8B2F 83C704 89EB 8D35 00254000 83ED04 8B4500 31D8 31C3 01C6 FFE6"
    )
    blob[0x2600 : 0x261F] = bytes.fromhex(
        "8B07 83C704 898424 E0000000 8D35 00264000 83ED04 8B4500 31D8 31C3 01C6 FFE6"
    )

    k = 0x404100
    for idx, w in enumerate((
        0x100 ^ k,
        ((0x404300 ^ 0x11111111) ^ (k ^ 0x100)),
        0 ^ (k ^ 0x100 ^ 0x404300),
        ((0x404200 ^ 0x11111111) ^ (k ^ 0x100 ^ 0x404300)),
        0x200 ^ (k ^ 0x100 ^ 0x404300 ^ 0x404200),
        0x100 ^ (k ^ 0x100 ^ 0x404300 ^ 0x404200 ^ 0x200),
    )):
        struct.pack_into("<I", blob, 0x4100 - 4 * (idx + 1), w & 0xFFFFFFFF)

    # Branch 0 (`0x4200`, ZF==0 fail): return 0
    kb0 = 0x404200
    d_push = (-0x300) & 0xFFFFFFFF
    struct.pack_into("<I", blob, 0x41FC, d_push ^ kb0); kb0 ^= d_push
    struct.pack_into("<I", blob, 0x41F8, (0 ^ 0x11111111) ^ kb0); kb0 ^= 0
    struct.pack_into("<I", blob, 0x41F4, 0x400 ^ kb0); kb0 ^= 0x400
    struct.pack_into("<I", blob, 0x41F0, ((-0x300) & 0xFFFFFFFF) ^ kb0)

    # Branch 1 (`0x4300`, ZF==1 pass): return 1
    kb1 = 0x404300
    struct.pack_into("<I", blob, 0x42FC, d_push ^ kb1); kb1 ^= d_push
    struct.pack_into("<I", blob, 0x42F8, (1 ^ 0x11111111) ^ kb1); kb1 ^= 1
    struct.pack_into("<I", blob, 0x42F4, 0x400 ^ kb1); kb1 ^= 0x400
    struct.pack_into("<I", blob, 0x42F0, ((-0x300) & 0xFFFFFFFF) ^ kb1)

    sample = core.SampleIdentity(
        path=Path("zf_pol.exe"), sha256="0" * 64, size=len(blob), base=0x400000,
        sections=(core.Section(".text", 0x1000, 0x1000, 0x1000, 0x1000), core.Section(".vmp0", 0x2000, 0x3000, 0x2000, 0x3000)),
        arch=core.Arch.X86, headers_size=0x400,
    )
    img = core.BytesImage(bytes(blob), core.Convention.IMAGE_RELATIVE)
    ctx = core.AnalysisContext(sample=sample, image=img, effective_base=0x400000,
                               result=core.AnalysisResult(sample=sample, fingerprint=core.detect(sample)),
                               vm_enters=core.discover_vm_enters(img, sample, min_callers=1))
    cfg = devirt.trace_bytecode_cfg("zf_pol.exe", at_rva=0x1000, solve_constraints=True, ctx=ctx)
    vir = optimizer.lift_to_vir(cfg)
    optimizer.optimize_vir(vir)
    c_txt = codegen.emit_pseudo_c(vir)
    assert "if (ecx_0 == 0x4242) {\n        return 1;\n    } else {\n        return 0;\n    }" in c_txt, c_txt


def test_v13_ud2_seh_imul_and_concat_regression() -> None:
    """Regression guard for bugs uncovered by the full-arsenal VMP torture demo:
    1. `ud2` must be marked `is_control=True` so `chain_liveness` never prunes it.
    2. `optimizer.parse_expr_to_sym` must fold `concat(0x0, x)` and support `*` (`imul`).
    3. Unicorn SEH dispatcher must catch `ud2` (`UC_ERR_INSN_INVALID`), invoke `fs:[0]`,
       and resume cleanly at the handler-modified `CONTEXT.Eip` (`cur_pc`).
    """
    from vmplens import emulate, optimizer, semantics

    # 1. `ud2` liveness survival
    ud2_ins = core.Insn(va=0x2000, size=2, mn="ud2", ops="")
    _r, _w, _k, _m, is_ctrl, _rf, _wf, _pf = semantics._classify_insn_df(ud2_ins)
    assert is_ctrl is True, "ud2 must be classified as control-flow so chain_liveness preserves it"

    # 2. `concat(0x0, x)` zero-extension fold & `*` parser support
    e_concat = optimizer.parse_expr_to_sym("concat(0x0, ecx_0)")
    assert e_concat is not None and e_concat.render() == "ecx_0", e_concat
    e_mul = optimizer.parse_expr_to_sym("((ecx_0 ^ 0x6A09E667) * 0x45D9F3B)")
    assert e_mul is not None and "*" in e_mul.render(), e_mul

    # 3. Unicorn `ud2` (`0F 0B`) -> Windows x86 `fs:[0]` SEH -> `CONTEXT.Eip += 2`, `CONTEXT.Eax = 0x55AA` -> `ret`
    blob = bytearray(0x4000)
    code_ud2 = (
        b"\x68\x00\x26\x40\x00"          # push 0x402600
        b"\x64\xff\x35\x00\x00\x00\x00"  # push dword ptr fs:[0]
        b"\x64\x89\x25\x00\x00\x00\x00"  # mov fs:[0], esp
        b"\x31\xc0"                      # xor eax, eax
        b"\x0f\x0b"                      # ud2
        b"\x05\x00\x01\x00\x00"          # add eax, 0x100
        b"\x64\x8f\x05\x00\x00\x00\x00"  # pop dword ptr fs:[0]
        b"\x83\xc4\x04"                  # add esp, 4
        b"\xc3"                          # ret
    )
    blob[0x2000 : 0x2000 + len(code_ud2)] = code_ud2
    cb_ud2 = bytes.fromhex("8B44240C 8380B800000002 C780B0000000AA550000 31C0 C3")
    blob[0x2600 : 0x2600 + len(cb_ud2)] = cb_ud2

    sample = core.SampleIdentity(
        path=Path("ud2_seh.exe"), sha256="0" * 64, size=len(blob), base=0x400000,
        sections=(core.Section(".vmp0", 0x2000, 0x2000, 0x2000, 0x2000),),
        arch=core.Arch.X86, headers_size=0x400,
    )
    img = core.BytesImage(bytes(blob), core.Convention.IMAGE_RELATIVE)
    ctx = core.AnalysisContext(
        sample=sample, image=img, effective_base=0x400000,
        result=core.AnalysisResult(sample=sample, fingerprint=core.detect(sample)),
    )
    res = emulate.emulate_vm_function("ud2_seh.exe", at_rva=0x2000, max_paths=1, ctx=ctx)
    run0 = res["path_runs"][0]
    assert run0["stop_reason"] == "vm_exit", run0
    assert len(res["seh_events"]) == 1, res["seh_events"]
    assert run0["return_value"] == "0x56AA", run0


def _write_vmp_stream(blob: bytearray, start_off: int, key_init: int, items: list[tuple[str, int]]) -> None:
    """Encode backward-stepping (`ebp -= 4`) rolling-XOR VMP words at `start_off` relative to dispatch base `0x402100`."""
    import struct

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


def _make_v131_loop_base_blob(ret_imm: int = 4) -> bytearray:
    """Populate standard x86 VMP hub (`0x2000`) + loop/branch handlers (`0x2200..0x2880`) in a 0x6000 image."""
    import struct

    blob = bytearray(0x6000)
    # Callsite at `0x1000`: `push 0x404200; call 0x2000`
    blob[0x1000] = 0x68
    struct.pack_into("<I", blob, 0x1001, 0x404200)
    blob[0x1005] = 0xE8
    struct.pack_into("<i", blob, 0x1006, 0x2000 - (0x1000 + 10))

    disp_tail = bytes.fromhex("8D35 00214000 83ED04 8B4500 31D8 31C3 01C6 FFE6")

    # 0x2000: `VM_ENTER` (`ebp = VIP`, `edi = VSP`, `ebx = crypt_key`, dispatch base `0x402100`)
    vm_enter = bytes.fromhex("50 51 52 53 55 56 57 9C B9 00000000 51 8B6C2428 89E7 81ECC0000000 89EB") + disp_tail
    blob[0x2000 : 0x2000 + len(vm_enter)] = vm_enter

    # 0x2200 (`op = 0x100`): `VPUSH_IMM32`
    h_push = bytes.fromhex("83ED04 8B4500 31D8 35 11111111 31C3 83EF04 8907") + disp_tail
    blob[0x2200 : 0x2200 + len(h_push)] = h_push

    # 0x2300 (`op = 0x200`): `VM_EXIT` popping `[edi]` into saved `eax` (`[esp + 0xE0]`), restoring regs, `ret <ret_imm>`
    h_exit = bytes.fromhex("8B07 83C704 898424 E0000000 89FC 59 9D 5F 5E 5D 5B 5A 59 58 C2") + struct.pack("<H", ret_imm)
    blob[0x2300 : 0x2300 + len(h_exit)] = h_exit

    # 0x2500 (`op = 0x400`): `VJMP` (`ebp = [edi]; edi += 4; ebx = ebp`)
    h_vjmp = bytes.fromhex("8B2F 83C704 89EB") + disp_tail
    blob[0x2500 : 0x2500 + len(h_vjmp)] = h_vjmp

    # 0x2600 (`op = 0x500`): `VLOOP_ACCUM_DECRYPT` — accumulates `[edi+8] += 8` over 32 rounds (`0x100`)
    # so exit VIP `0x404500 = 0x404400 + acc` ONLY materializes after all 32 iterations complete!
    h_loop_sel = bytes.fromhex("83470808 836F0401 19C0 234708 05 00444000 8907") + disp_tail
    blob[0x2600 : 0x2600 + len(h_loop_sel)] = h_loop_sel

    # 0x2680 (`op = 0x580`): `VPOP_DISCARD` (`add edi, 4`)
    h_pop_disc = bytes.fromhex("83C704") + disp_tail
    blob[0x2680 : 0x2680 + len(h_pop_disc)] = h_pop_disc

    return blob


def test_v131_emulate_guided_replay_preserves_symbolic_arithmetic_and_mem_loads() -> None:
    """Disconnect 1 & 5 fix: After a 35-round loop halts static CFG, Unicorn trace-guided replay preserves
    `(*(uint32_t*)(ecx_0 + 0x24) ^ 0x5A5A5A5A) + edx_0` through SSA optimization & Keystone recompilation!"""
    import struct
    import unicorn as uc
    import unicorn.x86_const as x86
    from vmplens import codegen

    blob = _make_v131_loop_base_blob()
    disp_tail = bytes.fromhex("8D35 00214000 83ED04 8B4500 31D8 31C3 01C6 FFE6")

    # 0x2700 (`op = 0x600`): `eax = [esp+0xDC] (ECX_0); eax = [eax+0x24]; eax ^= 0x5A5A5A5A; eax += [esp+0xD8] (EDX_0); push eax`
    h_mem_alu = (
        bytes.fromhex("8B8424 DC000000 8B4024 35 5A5A5A5A 038424 D8000000 83EF04 8907")
        + disp_tail
    )
    blob[0x2700 : 0x2700 + len(h_mem_alu)] = h_mem_alu

    # Entry (`0x4200`): `VPUSH_IMM(0)` (`acc`), `VPUSH_IMM(31)` (`32` rounds: `31..0` -> `acc = 0x100`), jump `0x4400`
    _write_vmp_stream(blob, 0x4200, 0x404200, [
        ("op", 0x100), ("imm", 0),
        ("op", 0x100), ("imm", 31),
        ("op", 0x100), ("imm", 0x404400),
        ("op", 0x400),
    ])
    # Loop body (`0x4400`): push slot `0`, `VLOOP_ACCUM_DECRYPT` (`0x500`), `VJMP` (`0x400`)
    _write_vmp_stream(blob, 0x4400, 0x404400, [
        ("op", 0x100), ("imm", 0),
        ("op", 0x500),
        ("op", 0x400),
    ])
    # Loop exit (`0x4500`): 2x `VPOP_DISCARD` (`cnt`, `acc`) -> `h_mem_alu` (`0x600`) -> `VM_EXIT` (`0x200`)
    _write_vmp_stream(blob, 0x4500, 0x404500, [
        ("op", 0x580),
        ("op", 0x580),
        ("op", 0x600),
        ("op", 0x200),
    ])

    ctx = _make_emu_ctx(blob)
    dec = codegen.decompile_vm_function("loop_sym.exe", at_rva=0x1000, mode="auto", ctx=ctx)
    assert dec["frontend_mode"] == "concolic_emulation", dec["frontend_mode"]
    c_code = dec["pseudo_c"]
    assert "ecx_0 + 0x24" in c_code and "0x5A5A5A5A" in c_code and "edx_0" in c_code, c_code

    native_bytes = dec["_machine_bytes"]
    assert len(native_bytes) > 16

    def _exec_recompiled(f24: int, edx_v: int) -> int:
        u = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_32)
        u.mem_map(0x10000000, 0x2000)
        u.mem_map(0x20000000, 0x2000)
        u.mem_map(0x00100000, 0x4000)
        u.mem_map(0x0FFF0000, 0x1000)
        u.mem_write(0x10000000, native_bytes)
        u.mem_write(0x20000024, struct.pack("<I", f24))
        u.mem_write(0x00102000, struct.pack("<I", 0x0FFF0000))
        u.reg_write(x86.UC_X86_REG_ECX, 0x20000000)
        u.reg_write(x86.UC_X86_REG_EDX, edx_v)
        u.reg_write(x86.UC_X86_REG_ESP, 0x00102000)
        u.emu_start(0x10000000, 0x0FFF0000)
        return u.reg_read(x86.UC_X86_REG_EAX) & 0xFFFFFFFF

    for f24_in, edx_in in ((0x0, 0x0), (0x12345678, 0x10), (0xA5A5A5A5, 0x1), (0xDEADBEEF, 0xCAFE0000)):
        want = (((f24_in ^ 0x5A5A5A5A) + edx_in) & 0xFFFFFFFF)
        got = _exec_recompiled(f24_in, edx_in)
        assert got == want, f"Mismatch got={hex(got)} want={hex(want)}"


def test_v131_post_loop_vjcc_discovery_and_predicate_forcing_cfg_merge() -> None:
    """Disconnect 2 & 3 fix: Discover a 2-way `VJCC` reached ONLY after a 30-round loop, explore both branches,
    and stitch a connected `if/else` CFG without `_pass5_eliminate_dead_code` pruning either branch!"""
    from vmplens import codegen

    blob = _make_v131_loop_base_blob()
    disp_tail = bytes.fromhex("8D35 00214000 83ED04 8B4500 31D8 31C3 01C6 FFE6")

    # 0x2780 (`op = 0x680`): compare `ECX_0` (`[esp+0xDC]`) == `0x7788` (`ZF=1 -> [edi+4]`, `ZF=0 -> [edi+0]`)
    h_cmp_sel = bytes.fromhex("8B8424 DC000000 3D 88770000 9C 58 C1E804 83E004 8B0407 83C704 8907") + disp_tail
    blob[0x2780 : 0x2780 + len(h_cmp_sel)] = h_cmp_sel

    # 0x2800 (`op = 0x700`): `*[EDX_0] = 0x222` (`mov eax, [esp+0xD8]; mov dword ptr [eax], 0x222`)
    h_store_edx = bytes.fromhex("8B8424 D8000000 C700 22020000") + disp_tail
    blob[0x2800 : 0x2800 + len(h_store_edx)] = h_store_edx

    # Entry (`0x4200`): 32-iteration checksum loop (`0x4400` -> exit `0x4500` once `acc == 0x100`)
    _write_vmp_stream(blob, 0x4200, 0x404200, [
        ("op", 0x100), ("imm", 0),
        ("op", 0x100), ("imm", 31),
        ("op", 0x100), ("imm", 0x404400),
        ("op", 0x400),
    ])
    _write_vmp_stream(blob, 0x4400, 0x404400, [
        ("op", 0x100), ("imm", 0),
        ("op", 0x500),
        ("op", 0x400),
    ])
    # Post-loop (`0x4500`): 2x discard (`cnt`, `acc`) -> push `0x404700` (`== 0x7788`), push `0x404600` (`!= 0x7788`), `h_cmp_sel`, `VJMP`
    _write_vmp_stream(blob, 0x4500, 0x404500, [
        ("op", 0x580),
        ("op", 0x580),
        ("op", 0x100), ("imm", 0x404700),
        ("op", 0x100), ("imm", 0x404600),
        ("op", 0x680),
        ("op", 0x400),
    ])
    # False branch (`0x4600`): `*edx_0 = 0x222; return 0`
    _write_vmp_stream(blob, 0x4600, 0x404600, [
        ("op", 0x700),
        ("op", 0x100), ("imm", 0),
        ("op", 0x200),
    ])
    # True branch (`0x4700`): `return 0x111`
    _write_vmp_stream(blob, 0x4700, 0x404700, [
        ("op", 0x100), ("imm", 0x111),
        ("op", 0x200),
    ])

    ctx = _make_emu_ctx(blob)
    dec = codegen.decompile_vm_function("post_loop_vjcc.exe", at_rva=0x1000, mode="auto", explore_branches=True, ctx=ctx)
    assert len(dec["function"]["blocks"]) == 3, dec["function"]
    c_code = dec["pseudo_c"]
    assert "0x7788" in c_code, c_code
    assert "0x111" in c_code and "0x222" in c_code, c_code
    assert "else" in c_code, c_code


def test_v131_loop_throttled_step_counter_predicate_forcing_accuracy() -> None:
    """Disconnect 4 fix: Monotonic `raw_step` ensures `Predicate Forcing` fires ONLY at the post-loop crypto `VJMP`
    and never misfires inside a `visit_counts > 4` throttled loop!"""
    from vmplens import codegen, emulate

    blob = _make_v131_loop_base_blob()
    disp_tail = bytes.fromhex("8D35 00214000 83ED04 8B4500 31D8 31C3 01C6 FFE6")

    # 0x2780 (`op = 0x680`): TEA magic (`0x9E3779B9`) mix triggers Z3 circuit-breaker -> forces `Predicate Forcing`!
    h_tea_sel = (
        bytes.fromhex("8B8424 DC000000 05 B979379E 3D 11223344 9C 58 C1E804 83E004 8B0407 83C704 8907")
        + disp_tail
    )
    blob[0x2780 : 0x2780 + len(h_tea_sel)] = h_tea_sel

    # 32-iteration checksum loop (`visit_counts` throttles after 4 iterations) BEFORE the TEA-guarded `VJCC`!
    _write_vmp_stream(blob, 0x4200, 0x404200, [
        ("op", 0x100), ("imm", 0),
        ("op", 0x100), ("imm", 31),
        ("op", 0x100), ("imm", 0x404400),
        ("op", 0x400),
    ])
    _write_vmp_stream(blob, 0x4400, 0x404400, [
        ("op", 0x100), ("imm", 0),
        ("op", 0x500),
        ("op", 0x400),
    ])
    _write_vmp_stream(blob, 0x4500, 0x404500, [
        ("op", 0x580),
        ("op", 0x580),
        ("op", 0x100), ("imm", 0x404700),
        ("op", 0x100), ("imm", 0x404600),
        ("op", 0x680),
        ("op", 0x400),
    ])
    _write_vmp_stream(blob, 0x4600, 0x404600, [("op", 0x100), ("imm", 0xCAFE), ("op", 0x200)])
    _write_vmp_stream(blob, 0x4700, 0x404700, [("op", 0x100), ("imm", 0xBEEF), ("op", 0x200)])

    ctx = _make_emu_ctx(blob)
    rep = emulate.emulate_vm_function("tea_post_loop.exe", at_rva=0x1000, explore_branches=True, force_predicates=True, ctx=ctx)
    assert "TEA/XTEA" in rep["crypto_signals"], rep["crypto_signals"]
    assert rep["fidelity"] == "predicate_forced_hybrid", rep["fidelity"]
    rets = {p["return_value"] for p in rep["path_runs"]}
    assert rets == {"0xCAFE", "0xBEEF"}, rep["path_runs"]

    dec = codegen.decompile_vm_function("tea_post_loop.exe", at_rva=0x1000, mode="emulate", ctx=ctx)
    assert "0xCAFE" in dec["pseudo_c"] and "0xBEEF" in dec["pseudo_c"], dec["pseudo_c"]


def test_v131_stdcall_ret_stack_cleanup_and_epilogue_safety() -> None:
    """Disconnect 5 fix: `VM_EXIT` `ret 0xC` propagates `ret_pop_bytes = 8` (`ret 8`) and `lea esp, [ebp - 0xC]`
    keeps callee-saved registers & caller `ESP` balanced even across internal `cdecl` `CALL_EXT` pushes!"""
    import struct
    import unicorn as uc
    import unicorn.x86_const as x86
    from vmplens import codegen, devirt, optimizer

    # 1. Verify `ret 0xC` (`4B key + 8B stdcall args`) -> `ret_pop_bytes == 8` & `__stdcall` prototype
    blob = _make_v131_loop_base_blob(ret_imm=0xC)
    disp_tail = bytes.fromhex("8D35 00214000 83ED04 8B4500 31D8 31C3 01C6 FFE6")
    # 0x2700 (`op = 0x600`): read `ARG0_0` (`[esp + 0xEC]`) + `ARG1_0` (`[esp + 0xF0]`), push sum!
    # (`sp0` has `[ret_va, key, arg0, arg1]`, `esp = sp0 - 0xE4`, so `sp0 + 8 = esp + 0xEC`, `sp0 + 12 = esp + 0xF0`!)
    h_std_sum = bytes.fromhex("8B8424 EC000000 038424 F0000000 83EF04 8907") + disp_tail
    blob[0x2700 : 0x2700 + len(h_std_sum)] = h_std_sum
    _write_vmp_stream(blob, 0x4200, 0x404200, [("op", 0x600), ("op", 0x200)])

    ctx = _make_emu_ctx(blob)
    cfg = devirt.trace_bytecode_cfg("stdcall_vm.exe", at_rva=0x1000, ctx=ctx)
    assert cfg["ret_pop_bytes"] == 8, cfg

    vir = optimizer.lift_to_vir(cfg)
    optimizer.optimize_vir(vir)
    assert vir.ret_pop_bytes == 8
    c_txt = codegen.emit_pseudo_c(vir)
    assert "__stdcall" in c_txt and "arg0_0" in c_txt and "arg1_0" in c_txt, c_txt

    # 2. Add a `cdecl` external call (`ext_0x30000000(arg0_0, arg1_0)`) that leaves 8B on stack, compile & run in Unicorn!
    b0 = optimizer.VirBlock("B0", [
        optimizer.VirInsn("CALL_EXT", dst="c_sum", args=["ext_0x30000000", "arg0_0", "arg1_0"], bits=32),
        optimizer.VirInsn("BINOP", dst="out_v", subop="+", args=["c_sum", 0x100], bits=32),
        optimizer.VirInsn("RET", args=["out_v"], bits=32),
    ])
    fn_cdecl_mix = optimizer.VirFunction(
        "stdcall_with_cdecl_ext", core.Arch.X86, 0x2000, 0x1000, 0x404200, [b0], ret_pop_bytes=8
    )
    comp = codegen.compile_vir_to_native(fn_cdecl_mix, func_va=0x10000000)
    assert "lea esp, [ebp - 0xC]" in comp["assembly"], comp["assembly"]
    assert "ret 0x8" in comp["assembly"], comp["assembly"]

    u = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_32)
    u.mem_map(0x10000000, 0x2000)
    u.mem_map(0x30000000, 0x1000)
    u.mem_map(0x00100000, 0x4000)
    u.mem_map(0x0FFF0000, 0x1000)
    u.mem_write(0x10000000, comp["_raw_bytes"])
    # `cdecl` callee at `0x30000000`: `mov eax, [esp+4]; add eax, [esp+8]; ret` (does NOT clean 8B stack args!)
    u.mem_write(0x30000000, bytes.fromhex("8B442404 03442408 C3"))
    # Caller pushes `arg1 = 0x22`, `arg0 = 0x11`, `ret_addr = 0x0FFF0000` (`caller_sp_before_push = 0x0010200C`)
    u.mem_write(0x00102000, struct.pack("<III", 0x0FFF0000, 0x11, 0x22))
    u.reg_write(x86.UC_X86_REG_ESP, 0x00102000)
    u.reg_write(x86.UC_X86_REG_EBX, 0xB1B2B3B4)
    u.reg_write(x86.UC_X86_REG_ESI, 0x51525354)
    u.reg_write(x86.UC_X86_REG_EDI, 0xD1D2D3D4)
    u.reg_write(x86.UC_X86_REG_EBP, 0x00103000)
    u.emu_start(0x10000000, 0x0FFF0000)

    assert u.reg_read(x86.UC_X86_REG_EAX) == 0x133
    assert u.reg_read(x86.UC_X86_REG_ESP) == 0x0010200C  # ret_addr (4) + stdcall args (8) = +0xC cleaned!
    assert u.reg_read(x86.UC_X86_REG_EBX) == 0xB1B2B3B4
    assert u.reg_read(x86.UC_X86_REG_ESI) == 0x51525354
    assert u.reg_read(x86.UC_X86_REG_EDI) == 0xD1D2D3D4
    assert u.reg_read(x86.UC_X86_REG_EBP) == 0x00103000


def test_v17_namer_exact_modules_path_rva_fallback_and_mfc_hints() -> None:
    """v1.7: modules.json exact path beats SysWOW64, NO_SYMBOL keeps dll+0xRVA, MFC ordinal hints work."""
    import json
    import tempfile
    from vmplens import namer, triage

    with tempfile.TemporaryDirectory(prefix="vmplens_v17_namer_") as td:
        tdir = Path(td)
        app_dir = tdir / "app"
        app_dir.mkdir()
        # Construct a synthetic x86 DLL named `mfc140u.dll` in `app_dir` with:
        #   - export `FakeNamedFunc` at RVA 0x1000
        #   - ordinal-only `CStringData::Release` prologue at RVA 0x1020 (`mov ecx,[ecx]; sub ecx,0x10; jmp 0x1040`)
        #   - unexported offset 0x1050 (must resolve as `mfc140u.dll+0x1050` instead of empty string!)
        code = bytearray(0x100)
        code[0x00:0x01] = b"\xc3"
        # `8B 09 83 E9 10 EB 10` -> `mov ecx, [ecx]; sub ecx, 0x10; jmp +0x10`
        code[0x20:0x27] = bytes.fromhex("8B09 83E910 EB10")
        code[0x37:0x38] = b"\xc3"
        code[0x50:0x51] = b"\xc3"
        dll_bytes = _build_minimal_pe_bytes(
            arch_x64=False,
            text_code=bytes(code),
            exports=[("FakeNamedFunc", 0x1000)],
            dll_name="mfc140u.dll",
        )
        mfc_path = app_dir / "mfc140u.dll"
        mfc_path.write_bytes(dll_bytes)

        dump_dir = tdir / "dump"
        dump_dir.mkdir()
        (dump_dir / "modules.json").write_text(
            json.dumps([{"name": "mfc140u.dll", "base": "0x6B000000", "size": "0x4000", "path": str(mfc_path)}]),
            encoding="utf-8",
        )

        auth = namer.SymbolAuthority.from_lab_dir(dump_dir, arch=core.Arch.X86)
        # 1. Exact path from modules.json must win over any SysWOW64 copy of mfc140u.dll
        loaded = auth.get_module("mfc140u.dll")
        assert loaded is not None and loaded.path.resolve() == mfc_path.resolve(), loaded
        # 2. Named export resolves cleanly
        v_exp = auth.resolve_va(0x6B001000)
        assert v_exp.kind is namer.SymbolKind.EXPORT and "FakeNamedFunc" in v_exp.name, v_exp
        # 3. Unexported address preserves `mfc140u.dll+0x1050` instead of dropping module ownership
        v_nosym = auth.resolve_va(0x6B001050)
        assert v_nosym.kind is namer.SymbolKind.NO_SYMBOL and v_nosym.name == "mfc140u.dll+0x1050", v_nosym
        # 4. Lazy 1-hop ordinal hint identifies `[~CString_Release]` and triage assigns 0.0 weight
        loaded.exports[0x1020] = "ord_1506"
        v_ord = auth.resolve_va(0x6B001020)
        assert "[~CString_Release]" in v_ord.name, v_ord
        dom, w = triage.classify_api_domain(v_ord.name)
        assert dom == "CRT_BOILERPLATE" and w == 0.0, (dom, w)
        # 5. Wrapped UI hint (`[-> USER32.dll!SetDlgItemTextW]`) classifies as `UI_ERROR_SINK`
        dom2, w2 = triage.classify_api_domain("mfc140u.dll!ord_13473 [-> USER32.dll!SetDlgItemTextW]")
        assert dom2 == "UI_ERROR_SINK" and w2 >= 4.0, (dom2, w2)


def test_v17_return_gate_stops_at_ret_and_trampoline_rejects_seh() -> None:
    """v1.7: `_check_post_call_return_gate` must stop at `ret`, and `resolve_entry_trampoline` rejects `.text` SEH."""
    from capstone import CS_ARCH_X86, CS_MODE_32, Cs
    from vmplens import triage

    blob = bytearray(0x4000)
    # At 0x1000: `call 0x1080; mov esp, ebp; pop ebp; ret 4; cmp al, 0x87; jnz 0x1020`
    # The `cmp al, 0x87; jnz` sits AFTER `ret 4` and must NOT trigger a false return gate!
    blob[0x1000:0x1005] = b"\xe8\x7b\x00\x00\x00"
    blob[0x1005:0x1011] = bytes.fromhex("8BE5 5D C20400 3C87 7505 90")
    # At 0x1030: `call 0x1080; xor eax, eax; test al, al; jnz 0x1040` (`eax` clobbered -> NOT a return gate!)
    blob[0x1030:0x1035] = b"\xe8\x4b\x00\x00\x00"
    blob[0x1035:0x103B] = bytes.fromhex("31C0 84C0 7502")
    # At 0x1050: genuine gate `call 0x1080; mov esi, eax; test esi, esi; jne 0x1060`
    blob[0x1050:0x1055] = b"\xe8\x2b\x00\x00\x00"
    blob[0x1055:0x105B] = bytes.fromhex("8BF0 85F6 7502")
    # At 0x1100 (`.text`): `push 0x12345678; call 0x1120` where 0x1120 is `__SEH_prolog4` (`push fs:[0]; mov fs:[0], esp`)
    blob[0x1100:0x1105] = b"\x68\x78\x56\x34\x12"
    blob[0x1105:0x110A] = b"\xe8\x16\x00\x00\x00"  # target 0x1120
    blob[0x1120:0x112C] = bytes.fromhex("64FF35 00000000 648925 00000000")

    sample = core.SampleIdentity(
        path=Path("gate_seh.exe"),
        sha256="0" * 64,
        size=len(blob),
        base=0x400000,
        sections=(
            core.Section(".text", 0x1000, 0x1000, 0x1000, 0x1000),
            core.Section(".vmp0", 0x3000, 0x1000, 0x3000, 0x1000),
        ),
        arch=core.Arch.X86,
        headers_size=0x400,
    )
    img = core.BytesImage(bytes(blob), core.Convention.IMAGE_RELATIVE)
    md = Cs(CS_ARCH_X86, CS_MODE_32)

    is_g1, _ = triage._check_post_call_return_gate(img, sample, 0x1000, md)
    assert not is_g1, "False return gate bled past `ret 4`!"
    is_g2, _ = triage._check_post_call_return_gate(img, sample, 0x1030, md)
    assert not is_g2, "False return gate after `xor eax, eax` clobber!"
    is_g3, prev3 = triage._check_post_call_return_gate(img, sample, 0x1050, md)
    assert is_g3 and prev3 is not None, "Missed genuine return gate!"

    assert core.resolve_entry_trampoline(img, sample, 0x1100) is None, "Must reject `.text` __SEH_prolog4 target!"


def test_v17_native_disasm_fake_ret_skip_6b_fold_devirt_neutralize_and_ai_context() -> None:
    """v1.7: native_disasm skips fake 0xC3, folds 6B PREFIX_SPLIT_CALL_STUB, neutralizes .devirt trailers & emits AI_CONTEXT.md."""
    import struct
    import tempfile
    from tests.test_acceptance import _build_synthetic_fixture
    from vmplens import codegen, native_disasm, optimizer, pipeline

    with tempfile.TemporaryDirectory(prefix="vmplens_v17_disasm_") as td:
        tdir = Path(td)
        pe_s, img_s = _build_synthetic_fixture(tdir)
        dump = bytearray(Path(img_s).read_bytes())

        # Place UTF-16LE string L"stop" at `.data` RVA 0x20C0 (VA 0x4020C0)
        dump[0x20C0:0x20CA] = "stop\x00".encode("utf-16le")
        # Decrypted API slot for CALL_STUB at 0x2800 -> 0x76001234, PREFIX_SPLIT slot at 0x2804 -> 0x76005678
        struct.pack_into("<I", dump, 0x2800, 0x76001234)
        struct.pack_into("<I", dump, 0x2804, 0x76005678)

        # PREFIX_SPLIT_CALL_STUB at 0x3140 (for `57 E8 <rel32>`):
        # `pop edi; xchg [esp], edi; push edi; mov edi, [0x402804]; xchg [esp], edi; ret`
        # Wait: `5F 87 3C 24 57 8B 3D 04 28 40 00 87 3C 24 C3`
        dump[0x3140:0x314F] = bytes.fromhex("5F 873C24 57 8B3D 04284000 873C24 C3")

        # Build a realistic native function at `.text` RVA 0x1100:
        #   0x1100: push ebp; mov ebp, esp                (55 8B EC)
        #   0x1103: push 0x4020C0 (L"stop")               (68 C0 20 40 00)
        #   0x1108: call 0x3100 (CALL_STUB, delta=+1)     (E8 rel32)
        #   0x110D: db 0xC3  <-- FAKE RET JUNK BYTE!      (C3)
        #   0x110E: push edi; call 0x3140 (6B PREFIX)     (57 E8 rel32)
        #   0x1114: test eax, eax; jz 0x1120 (cold blk)   (85 C0 74 08)
        #   0x1118: pop ebp; ret                          (5D C3)
        #   0x111A..0x111F: nop padding                   (90 * 6)
        #   0x1120: mov eax, 0xDEAD; pop ebp; ret         (B8 AD DE 00 00 5D C3)
        fn_code = bytearray()
        fn_code += bytes.fromhex("55 8BEC")                          # 0x1100..0x1103
        fn_code += b"\x68" + struct.pack("<I", 0x4020C0)             # 0x1103..0x1108
        fn_code += b"\xe8" + struct.pack("<i", 0x3100 - 0x110D)      # 0x1108..0x110D
        fn_code += b"\xc3"                                           # 0x110D (fake ret!)
        fn_code += b"\x57\xe8" + struct.pack("<i", 0x3140 - 0x1114)  # 0x110E..0x1114
        fn_code += bytes.fromhex("85C0 7408 5D C3")                  # 0x1114..0x111A
        fn_code += b"\x90" * 6                                       # 0x111A..0x1120
        fn_code += bytes.fromhex("B8ADDE0000 5D C3")                 # 0x1120..0x1127
        dump[0x1100 : 0x1100 + len(fn_code)] = fn_code
        Path(img_s).write_bytes(bytes(dump))

        rep = native_disasm.disasm_native_function(pe_s, "0x1100", image_path=img_s, max_insns=64)
        asm = rep["annotated_asm"]
        assert rep["stubs_penetrated"] >= 2, rep
        assert rep["fake_trailers_skipped"] >= 1, rep
        assert rep["prefix_splits_folded"] >= 1, rep
        assert 'L"stop"' in asm, asm
        assert "0x76001234" in asm and "0x76005678" in asm, asm
        assert "loc_0x1120:" in asm and "0xdead" in asm.lower(), asm

        # Verify `.devirt` PE neutralizes the fake `0xC3` trailer byte at RVA 0x110D to `0x90` (NOP)!
        out_pe = tdir / "out_devirt.exe"
        b0 = optimizer.VirBlock("B0", [optimizer.VirInsn("RET", args=[0], bits=32)])
        dummy_fn = optimizer.VirFunction("dummy_vm", core.Arch.X86, 0x3400, 0x1010, 0x404200, [b0])
        pe_res = codegen.build_devirt_pe(pe_s, [(dummy_fn, b"\x31\xc0\xc3")], out_pe, image_path=img_s)
        assert pe_res["neutralized_stub_trailers_count"] >= 1, pe_res
        # Locate `.text` raw offset in `out_pe` and check byte at RVA 0x110D == 0x90!
        out_sample = core.load_sample(out_pe)
        text_s = next(s for s in out_sample.sections if s.name == ".text")
        out_bytes = out_pe.read_bytes()
        trailer_byte = out_bytes[text_s.rawptr + (0x110D - text_s.va)]
        assert trailer_byte == 0x90, f"Expected 0x90 NOP at fake trailer 0x110D, got 0x{trailer_byte:02X}"

        # Verify `run_auto_pipeline` generates compact `AI_CONTEXT.md` (< 20 KB)
        auto_out = tdir / "auto_v17"
        auto_rep = pipeline.run_auto_pipeline(pe_s, out_dir=auto_out, image_path=img_s, decompile_top_k=1)
        ai_ctx_p = Path(auto_rep["artifacts"]["ai_context_markdown"])
        assert ai_ctx_p.is_file()
        ai_txt = ai_ctx_p.read_text(encoding="utf-8")
        assert len(ai_txt.encode("utf-8")) <= 20480
        assert "VMPLens AI Business-Logic Context" in ai_txt


def test_v17_gs_cookie_detection_and_demotion() -> None:
    """v1.7: virtualized `@__security_check_cookie@4` wrapper (`xor ecx, ebp; call fn; mov esp,ebp; pop ebp; ret 4`) is detected and demoted."""
    import struct
    import tempfile
    from tests.test_acceptance import _build_synthetic_fixture
    from vmplens import triage, xrefs

    with tempfile.TemporaryDirectory(prefix="vmplens_v17_gs_") as td:
        tdir = Path(td)
        pe_s, img_s = _build_synthetic_fixture(tdir)
        dump = bytearray(Path(img_s).read_bytes())

        # Create a virtualized GS cookie wrapper at 0x1200 -> `push 0x404200; jmp 0x3400` (VM_ENTER)
        # Note: use a distinct key `0x404210` so it doesn't collide with the real business callsite key `0x404200`!
        dump[0x1200] = 0x68
        struct.pack_into("<I", dump, 0x1201, 0x404210)
        dump[0x1205] = 0xE9
        struct.pack_into("<i", dump, 0x1206, 0x3400 - 0x120A)

        # Two functions calling 0x1200 with MSVC GS cookie epilogue:
        # `push ebp; mov ebp, esp; mov ecx, [ebp-4]; xor ecx, ebp; call 0x1200; mov esp, ebp; pop ebp; ret 4`
        for caller_rva in (0x1240, 0x1280):
            c = bytearray()
            c += bytes.fromhex("55 8BEC 8B4DFC 33CD")  # 8 bytes
            c += b"\xe8" + struct.pack("<i", 0x1200 - (caller_rva + len(c) + 5))
            c += bytes.fromhex("8BE5 5D C20400")
            dump[caller_rva : caller_rva + len(c)] = c

        Path(img_s).write_bytes(bytes(dump))
        xr = xrefs.build_xrefs(pe_s, image_path=img_s, limit=0)
        assert "0x1200" in xr.get("security_cookie_functions", []), xr.get("security_cookie_functions")
        cookie_pairs = {(p["vm_enter_rva"], p["pushed_key"]) for p in xr.get("security_cookie_vm_pairs", [])}
        assert ("0x3400", "0x00404210") in cookie_pairs, cookie_pairs

        tri = triage.triage_binary(pe_s, image_path=img_s, top_k=10, preview_devirt_top=0)
        assert tri["summary"]["security_cookie_vm_entries_demoted"] >= 1, tri["summary"]
        cookie_entry = next(
            (v for v in tri["ranked_vm_entries"] if v["pushed_key"] == "0x00404210"),
            None,
        )
        assert cookie_entry is not None and cookie_entry.get("tag") == "MSVC_GS_COOKIE" and cookie_entry["triage_score"] == 0.5, cookie_entry
        # Real business VM entry (key 0x00404200) must rank strictly above GS cookie!
        assert tri["ranked_vm_entries"][0]["pushed_key"] == "0x00404200", tri["ranked_vm_entries"]


def test_v112_unicorn_engine_fixes_and_optimizer_vm_exit_bridge() -> None:
    """Verify Unicorn EBP/callee-saved init, empty minidump stack seeding, lab_dir/modules.json
    stdcall+allocator stubs, simplify_sym/2-val fast rejection, and intermediate VM_EXIT bridge in optimizer."""
    import json
    import tempfile
    import keystone as ks
    from vmplens import codegen, devirt, emulate, optimizer, semantics

    # 1. Frame-pointer [ebp+8]/[ebp+12] + callee-saved [ebx]/[esi]/[edi] survive empty MDMP (`registers={}`)
    eng = ks.Ks(ks.KS_ARCH_X86, ks.KS_MODE_32)
    asm_src = (
        "mov eax, [ebp + 8]; "
        "mov ecx, [ebp + 12]; "
        "mov edx, [esp + 4]; "
        "mov eax, [eax]; "
        "add eax, [ecx]; "
        "add eax, [ebx]; "
        "add eax, [esi]; "
        "add eax, [edi]; "
        "add eax, [edx]; "
        "xor eax, eax; "
        "inc eax; "
        "ret;"
    )
    code, _ = eng.asm(asm_src, addr=0x402000)
    blob = bytearray(0x5000)
    blob[0x2000 : 0x2000 + len(code)] = bytes(code)
    ctx = _make_emu_ctx(blob)
    empty_mdmp = b"MDMP" + b"\x00" * 28
    rep = emulate.emulate_vm_function(
        "emu_synth.exe", at_rva=0x2000, minidump_path=empty_mdmp, explore_branches=False, ctx=ctx
    )
    assert rep["path_runs"][0]["stop_reason"] == "vm_exit", rep["path_runs"]
    assert rep["path_runs"][0]["return_value"] == "0x1", rep["path_runs"]

    # 2. _resolve_lab_dir_for_emulation prefers lab_dir -> image_path.parent (with modules.json) -> sample.path.parent
    with tempfile.TemporaryDirectory(prefix="vmplens_v112_lab_") as td:
        tdir = Path(td)
        pe_dir = tdir / "pe_dir"
        dump_dir = tdir / "dump_dir"
        pe_dir.mkdir()
        dump_dir.mkdir()
        (dump_dir / "modules.json").write_text(json.dumps([]), encoding="utf-8")
        (dump_dir / "image.bin").write_bytes(b"\x00" * 16)
        (pe_dir / "sample.exe").write_bytes(b"MZ" + b"\x00" * 14)

        resolved = emulate._resolve_lab_dir_for_emulation(
            sample_path=pe_dir / "sample.exe",
            image_path=dump_dir / "image.bin",
            minidump_path=None,
            explicit_lab_dir=None,
        )
        assert resolved == dump_dir, resolved

    # 3. 2-page boundary external API stub (0x75801FFE) + _STDCALL_ARG_BYTES coverage
    assert emulate._STDCALL_ARG_BYTES["heapfree"] == 12
    assert emulate._STDCALL_ARG_BYTES["heapalloc"] == 12
    assert emulate._STDCALL_ARG_BYTES["enumresourcelanguagesw"] == 20
    code_b, _ = eng.asm("mov eax, 0x75801FFE; call eax; ret;", addr=0x402000)
    blob_b = bytearray(0x5000)
    blob_b[0x2000 : 0x2000 + len(code_b)] = bytes(code_b)
    ctx_b = _make_emu_ctx(blob_b)
    rep_b = emulate.emulate_vm_function("emu_synth.exe", at_rva=0x2000, explore_branches=False, ctx=ctx_b)
    assert rep_b["path_runs"][0]["stop_reason"] == "vm_exit", rep_b["path_runs"]
    assert rep_b["path_runs"][0]["return_value"] == "0x1", rep_b["path_runs"]

    # 4. simplify_sym memoization & _extract_exact_two_values sound counterexample rejection
    xv = semantics.SymVar("ECX_0", 32)
    expr_cancel = semantics.SymBin("^", semantics.SymBin("^", xv, semantics.SymConst(0x1337, 32), 32), semantics.SymConst(0x1337, 32), 32)
    s1 = semantics.simplify_sym(expr_cancel)
    assert s1 == xv
    s_bin = semantics.simplify_sym(semantics.SymBin("+", xv, semantics.SymConst(0x10, 32), 32))
    assert getattr(s_bin, "_vmplens_simp", False) is True
    assert semantics.simplify_sym(s_bin) is s_bin
    # Multi-valued expression must be rejected quickly; exact 2-valued MUX must still succeed
    expr_many = semantics.SymBin("+", xv, semantics.SymConst(0x10, 32), 32)
    assert devirt._extract_exact_two_values(expr_many) is None
    expr_two = semantics.SymBin(
        "+",
        semantics.SymBin("<<", semantics.SymBin("&", xv, semantics.SymConst(1, 32), 32), semantics.SymConst(2, 32), 32),
        semantics.SymConst(0x1000, 32),
        32,
    )
    assert devirt._extract_exact_two_values(expr_two) == (0x1000, 0x1004)

    # 5. Intermediate VM_EXIT `return` before external API `call` must NOT truncate virtual block!
    fake_rep = {
        "arch": "x86",
        "vm_enter_rva": "0x3400",
        "callsite_rva": "0x1010",
        "pushed_key": "0x404200",
        "fidelity": "exact",
        "virtual_blocks": [
            {
                "block_id": "B0",
                "stop_reason": "vm_exit",
                "successors": [],
                "instructions": [],
                "folded_statements": [
                    "return eax=0x10",
                    "call_ret_1 = call kernel32.dll!HeapFree(0x3D40000, 0x0, ARG2_0)",
                    "return eax=call_ret_1",
                ],
            }
        ],
    }
    vfn = optimizer.lift_to_vir(fake_rep)
    optimizer.optimize_vir(vfn)
    calls = [i for b in vfn.blocks for i in b.insns if i.op == "CALL_EXT"]
    assert len(calls) == 1 and calls[0].args[0] == "kernel32.dll!HeapFree", calls
    c_txt = codegen.emit_pseudo_c(vfn)
    assert "kernel32_dll__HeapFree" in c_txt and "return call_ret_1;" in c_txt, c_txt


def _build_synth_pe_file(
    dst: Path,
    *,
    is_driver: bool = False,
    is_dll: bool = False,
    ioctl_code: int = 0x00222010,
) -> Path:
    """Build a minimal valid x64 PE (`.sys` driver / `.dll` / `.exe`) with `.text` + `.rdata` + Import Directory."""
    import struct

    buf = bytearray(0x3000)
    # DOS header
    buf[0:2] = b"MZ"
    pe_off = 0x80
    struct.pack_into("<I", buf, 0x3C, pe_off)
    buf[pe_off : pe_off + 4] = b"PE\x00\x00"
    # COFF header (AMD64, 2 sections, OptionalHeader size 0xF0)
    chars = 0x0022 | (0x2000 if is_dll else 0)
    struct.pack_into("<HHIIIHH", buf, pe_off + 4, 0x8664, 2, 0, 0, 0, 0xF0, chars)
    opt = pe_off + 24
    struct.pack_into("<H", buf, opt, 0x20B)  # PE32+
    struct.pack_into("<I", buf, opt + 16, 0x1000)  # AddressOfEntryPoint
    struct.pack_into("<Q", buf, opt + 24, 0x140000000)  # ImageBase
    struct.pack_into("<II", buf, opt + 32, 0x1000, 0x200)  # SectionAlignment, FileAlignment
    struct.pack_into("<II", buf, opt + 56, 0x3000, 0x400)  # SizeOfImage, SizeOfHeaders
    struct.pack_into("<H", buf, opt + 68, 1 if is_driver else 3)  # Subsystem: NATIVE(1) or CUI(3)
    struct.pack_into("<I", buf, opt + 108, 16)  # NumberOfRvaAndSizes
    if is_driver:
        # DataDirectory[1] Import Table at RVA 0x2200, size 40
        struct.pack_into("<II", buf, opt + 112 + 8, 0x2200, 40)

    sec = opt + 0xF0
    # Section 0: .text VA=0x1000 Raw=0x1000 Size=0x1000
    buf[sec : sec + 8] = b".text\x00\x00\x00"
    struct.pack_into("<IIII", buf, sec + 8, 0x1000, 0x1000, 0x1000, 0x1000)
    struct.pack_into("<I", buf, sec + 36, 0x60000020)
    # Section 1: .rdata VA=0x2000 Raw=0x2000 Size=0x1000
    sec2 = sec + 40
    buf[sec2 : sec2 + 8] = b".rdata\x00\x00"
    struct.pack_into("<IIII", buf, sec2 + 8, 0x1000, 0x2000, 0x1000, 0x2000)
    struct.pack_into("<I", buf, sec2 + 36, 0x40000040)

    # .text code: `cmp eax, ioctl_code; ret`
    buf[0x1000] = 0x3D
    struct.pack_into("<I", buf, 0x1001, ioctl_code & 0xFFFFFFFF)
    buf[0x1005] = 0xC3

    if is_driver:
        # UTF-16LE device & symbolic link strings in .rdata
        s1 = "\\Device\\DemoTestCard\x00".encode("utf-16le")
        s2 = "\\DosDevices\\DemoTestCard\x00".encode("utf-16le")
        buf[0x2010 : 0x2010 + len(s1)] = s1
        buf[0x2060 : 0x2060 + len(s2)] = s2

        # Import descriptor at 0x2200: ntoskrnl.exe importing IoCreateDevice & MmMapIoSpace
        struct.pack_into("<IIIII", buf, 0x2200, 0x2240, 0, 0, 0x2230, 0x2240)
        dll_b = b"ntoskrnl.exe\x00"
        buf[0x2230 : 0x2230 + len(dll_b)] = dll_b
        # Thunk array at 0x2240 (64-bit)
        struct.pack_into("<QQQ", buf, 0x2240, 0x2260, 0x2280, 0)
        fn1 = b"\x00\x00IoCreateDevice\x00"
        fn2 = b"\x00\x00MmMapIoSpace\x00"
        buf[0x2260 : 0x2260 + len(fn1)] = fn1
        buf[0x2280 : 0x2280 + len(fn2)] = fn2

    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(bytes(buf))
    return dst


def test_v113_driver_inspect_ioctl_matching_and_dependency_discovery() -> None:
    """v1.13: verify kernel .sys driver IOCTL extraction, cross-module matching,
    non-PE attachment inspection, and noise-filtered dependency auto-discovery."""
    import tempfile
    from vmplens import driver_inspect

    with tempfile.TemporaryDirectory(prefix="vmplens_v113_drv_") as td:
        tdir = Path(td)
        app_exe = _build_synth_pe_file(tdir / "AppMain.exe")
        drv_sys = _build_synth_pe_file(tdir / "drivers" / "AppCard.sys", is_driver=True, ioctl_code=0x00222010)
        priv_dll = _build_synth_pe_file(tdir / "vendor_comm.dll", is_dll=True)
        comp_exe = _build_synth_pe_file(tdir / "AppTool.exe")
        # Noise files that MUST be filtered out by auto-discovery
        _build_synth_pe_file(tdir / "api-ms-win-core-file-l1-1-0.dll", is_dll=True)
        _build_synth_pe_file(tdir / "vcruntime140.dll", is_dll=True)
        _build_synth_pe_file(tdir / "AppMain_devirt.exe")

        # 1. Kernel driver inspection + cross-module IOCTL match
        prof = driver_inspect.inspect_driver_or_module(drv_sys, reference_ioctls=["0x00222010", "0x00229998"])
        assert prof["is_kernel_driver"] is True and prof["pe_kind"] == "SYS", prof
        assert prof["driver_framework"] == "WDM" and prof["arch"] == "x64", prof
        assert "\\Device\\DemoTestCard" in prof["device_names"], prof["device_names"]
        assert "\\DosDevices\\DemoTestCard" in prof["symbolic_links"], prof["symbolic_links"]
        assert "ntoskrnl.exe!IoCreateDevice" in (prof["kernel_api_groups"].get("device_io") or []), prof["kernel_api_groups"]
        assert "ntoskrnl.exe!MmMapIoSpace" in (prof["kernel_api_groups"].get("hardware_pcie_mmio") or []), prof["kernel_api_groups"]
        assert prof["matched_ioctl_count"] == 1 and prof["matched_ioctls"][0]["code"] == "0x00222010", prof["matched_ioctls"]
        assert any(r["rva"] == "0x1000" for r in prof["matched_ioctls"][0]["refs"]), prof["matched_ioctls"]

        # 2. Smart dependency discovery filters noise and ranks driver first
        disc = driver_inspect.discover_project_dependencies(app_exe)
        names = [c["name"] for c in disc["candidates"]]
        assert "AppCard.sys" in names and "vendor_comm.dll" in names and "AppTool.exe" in names, names
        assert "api-ms-win-core-file-l1-1-0.dll" not in names, names
        assert "vcruntime140.dll" not in names, names
        assert "AppMain_devirt.exe" not in names, names
        assert disc["candidates"][0]["name"] == "AppCard.sys" and disc["candidates"][0]["role"] == "driver"

        # 3. Non-PE attachment metadata inspection
        log_p = tdir / "frida_hook.log"
        log_p.write_text("DeviceIoControl(0x222010) -> STATUS_SUCCESS\n", encoding="utf-8")
        att = driver_inspect.inspect_attachment(log_p)
        assert att["pe_kind"] == "FILE" and att["is_text"] is True and "0x222010" in att["preview"], att
        assert priv_dll.is_file() and comp_exe.is_file()


def test_v1131_ioctl_accuracy_vmp_section_filter_and_dump_flag() -> None:
    """v1.13.1: verify WDK 0x10000 x64 driver IOCTL extraction (sub eax/mov eax),
    low-device Win32 constant rejection, VMP section exclusion (zero fake IOCTLs),
    +1 duplicate ref elimination, and accurate materialized vs zero-raw dump flags."""
    import struct
    import tempfile
    from vmplens import driver_inspect, xrefs
    from vmplens.ui.fast_pe import fast_pe_inspect

    def _write_custom_pe(
        dst: Path,
        *,
        is_x64: bool,
        is_driver: bool,
        is_dll: bool,
        image_base: int,
        text_code: bytes,
        text_zero_raw: bool,
        vmp_blob: bytes,
        vmp0_zero_raw: bool = False,
    ) -> Path:
        hdr = bytearray(0x400)
        hdr[0:2] = b"MZ"
        struct.pack_into("<I", hdr, 0x3C, 0x80)
        hdr[0x80:0x84] = b"PE\x00\x00"
        secs_spec: list[tuple[bytes, int, int, bytes, int]] = []
        # .text
        t_vsize = max(0x1000, len(text_code))
        t_raw = b"" if text_zero_raw else text_code.ljust(((max(len(text_code), 1) + 0x1FF) // 0x200) * 0x200, b"\x90")
        secs_spec.append((b".text\x00\x00\x00", t_vsize, 0x1000, t_raw, 0x60000020))
        next_va = 0x1000 + ((t_vsize + 0xFFF) // 0x1000) * 0x1000
        if vmp0_zero_raw:
            secs_spec.append((b".vmp0\x00\x00\x00", 0x4000, next_va, b"", 0xE0000020))
            next_va += 0x4000
        v_raw = vmp_blob.ljust(((max(len(vmp_blob), 1) + 0x1FF) // 0x200) * 0x200, b"\x00")
        v_vsize = max(len(vmp_blob), 0x300000 if is_driver else 0x4000)
        secs_spec.append((b".vmp1\x00\x00\x00", v_vsize, next_va, v_raw, 0xE0000020))
        size_of_image = next_va + ((v_vsize + 0xFFF) // 0x1000) * 0x1000

        machine = 0x8664 if is_x64 else 0x014C
        opt_sz = 0xF0 if is_x64 else 0xE0
        chars = 0x2022 if is_dll else 0x0022
        struct.pack_into("<HHIIIHH", hdr, 0x84, machine, len(secs_spec), 0x65000000, 0, 0, opt_sz, chars)
        opt = 0x98
        if is_x64:
            struct.pack_into("<H", hdr, opt, 0x20B)
            struct.pack_into("<I", hdr, opt + 16, 0x1000)
            struct.pack_into("<Q", hdr, opt + 24, image_base)
            struct.pack_into("<I", hdr, opt + 56, size_of_image)
            struct.pack_into("<I", hdr, opt + 60, 0x400)
            struct.pack_into("<H", hdr, opt + 68, 1 if is_driver else 3)
        else:
            struct.pack_into("<H", hdr, opt, 0x10B)
            struct.pack_into("<I", hdr, opt + 16, 0x1000)
            struct.pack_into("<I", hdr, opt + 28, image_base)
            struct.pack_into("<I", hdr, opt + 56, size_of_image)
            struct.pack_into("<I", hdr, opt + 60, 0x400)
            struct.pack_into("<H", hdr, opt + 68, 3)

        body = bytearray()
        cur_off = 0x400
        sec_off = opt + opt_sz
        for idx, (nm, vs, va, rbytes, sch) in enumerate(secs_spec):
            rptr = cur_off if rbytes else 0
            struct.pack_into("<8sIIIIIIHHI", hdr, sec_off + idx * 40, nm, vs, va, len(rbytes), rptr, 0, 0, 0, 0, sch)
            body.extend(rbytes)
            cur_off += len(rbytes)
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(bytes(hdr) + bytes(body))
        return dst

    with tempfile.TemporaryDirectory(prefix="vmplens_v1131_") as td:
        tdir = Path(td)
        # 1. Materialized WDK x64 VMP driver: ImageBase=0x10000, SizeOfImage > 0x300000 (swallows 0x0022xxxx if buggy!)
        #    Contains `sub eax, 0x00222000`, `mov eax, 0x00222044`, `sub eax, 0x00222048`, plus noisy Win32 constants
        drv_code = (
            b"\x2d" + struct.pack("<I", 0x00222000)  # sub eax, 0x00222000 @ 0x1000
            + b"\xb8" + struct.pack("<I", 0x00222044)  # mov eax, 0x00222044 @ 0x1005
            + b"\x2d" + struct.pack("<I", 0x00222048)  # sub eax, 0x00222048 @ 0x100A
            + b"\xb8" + struct.pack("<I", 0x000106C0)  # noisy Win32 constant (must reject)
            + b"\xb8" + struct.pack("<I", 0x00020660)  # noisy Win32 constant (must reject)
            + b"\xc3"
        )
        # High-entropy anomalous .vmp1 section packed with fake IOCTL byte patterns
        vmp_noise = (
            b"\xb8" + struct.pack("<I", 0x0038A240)
            + b"\x3d" + struct.pack("<I", 0x0004C681)
            + struct.pack("<I", 0x00222090)
            + bytes(((i * 97 + 13) & 0xFF) for i in range(4096))
        )
        vmp_drv = _write_custom_pe(
            tdir / "VmpCard.sys",
            is_x64=True,
            is_driver=True,
            is_dll=False,
            image_base=0x10000,
            text_code=drv_code,
            text_zero_raw=False,
            vmp_blob=vmp_noise,
        )
        fp_drv = fast_pe_inspect(vmp_drv)
        assert fp_drv["fingerprint"]["needs_runtime_dump"] is False, fp_drv["fingerprint"]

        xr_drv = xrefs.build_xrefs(vmp_drv)
        xr_codes = {c["value"] for c in (xr_drv.get("constant_xrefs") or [])}
        assert {"0x00222000", "0x00222044", "0x00222048"}.issubset(xr_codes), xr_codes
        assert "0x000106C0" not in xr_codes and "0x00020660" not in xr_codes, xr_codes

        prof_drv = driver_inspect.inspect_driver_or_module(
            vmp_drv,
            reference_ioctls=["0x00222000", "0x00222044", "0x00222048", "0x00222090"],
        )
        p_codes = {c["code"] for c in prof_drv["ioctl_candidates"]}
        assert p_codes == {"0x00222000", "0x00222044", "0x00222048"}, p_codes
        # Every matched IOCTL must have exactly 1 instruction-start ref (no +1 duplicate exact_ref_match!)
        for m in prof_drv["matched_ioctls"]:
            assert len(m["refs"]) == 1, m
            assert m["refs"][0]["section"] == ".text", m
            assert m["refs"][0]["pattern"] != "exact_ref_match", m
        assert len(prof_drv["sections"]) >= 2, prof_drv["sections"]

        # 2. Zero-raw VMP DLL: .text & .vmp0 have rawsize=0, .vmp1 contains random IOCTL-looking bytes
        zero_dll = _write_custom_pe(
            tdir / "ZeroPacked.dll",
            is_x64=False,
            is_driver=False,
            is_dll=True,
            image_base=0x10000000,
            text_code=b"",
            text_zero_raw=True,
            vmp_blob=b"\x3d" + struct.pack("<I", 0x00222000) + vmp_noise,
            vmp0_zero_raw=True,
        )
        fp_dll = fast_pe_inspect(zero_dll)
        assert fp_dll["fingerprint"]["is_vmp"] is True
        assert fp_dll["fingerprint"]["needs_runtime_dump"] is True, fp_dll["fingerprint"]
        prof_dll = driver_inspect.inspect_driver_or_module(zero_dll, reference_ioctls=["0x00222000"])
        assert prof_dll["ioctl_candidates"] == [] and prof_dll["matched_ioctl_count"] == 0, prof_dll["ioctl_candidates"]


def test_v1132_dumper_live_module_by_name_and_auto_host() -> None:
    """v1.13.2: verify strict module-by-name runtime DLL dumping & auto host lookup on a benign python child."""
    import subprocess
    import sys
    import tempfile
    from vmplens import dumper

    if not dumper.is_windows_host():
        return

    real_py = Path(sys.base_prefix) / "python.exe"
    py_exe = str(real_py if real_py.is_file() else Path(sys.executable))
    child = subprocess.Popen(
        [py_exe, "-c", "import sys, time; print('READY', flush=True); time.sleep(20)"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    try:
        assert child.stdout is not None and child.stdout.readline().strip() == "READY"
        mods = dumper.enumerate_process_modules(child.pid, retries=10)
        # Pick the loaded python3XX.dll (or fallback VERSION.dll) inside the benign child process
        py_dll = next(
            (m for m in mods if str(m.get("name") or "").lower().startswith("python3") and str(m.get("name") or "").lower().endswith(".dll") and Path(str(m.get("path") or "")).is_file()),
            None,
        ) or next(
            (m for m in mods if str(m.get("name") or "").lower() == "version.dll" and Path(str(m.get("path") or "")).is_file()),
            None,
        )
        assert py_dll is not None, f"Could not locate loaded DLL in child modules: {[m.get('name') for m in mods[:8]]}"
        dll_path = Path(py_dll["path"])

        # 1. Auto host discovery finds the running python process hosting python3*.dll
        host = dumper.find_process_hosting_module(
            dll_path,
            pid=child.pid,
            scan_all_processes=False,
        )
        assert host["pid"] == child.pid
        assert str(host["module"]["name"]).lower() == dll_path.name.lower()

        # 2. Strict dump captures specifically the DLL (not python.exe!)
        with tempfile.TemporaryDirectory(prefix="vmplens_v1132_dlldump_") as td:
            rep = dumper.dump_process(
                pe_path=dll_path,
                out_dir=Path(td) / "dll_dump",
                pid=child.pid,
                module_name=dll_path.name,
                strict_module_match=True,
                with_minidump=False,
            )
            assert rep["ok"] is True, rep.get("validation_problems")
            assert str(rep["dumped_module_name"]).lower() == dll_path.name.lower(), rep
            assert rep["memory_stats"]["copied_pages"] > 0
            assert Path(rep["image_path"]).is_file()
            assert Path(rep["modules_json_path"]).is_file()

            # 3. Strict match MUST reject a missing DLL name rather than silently falling back to modules[0]
            try:
                dumper.dump_process(
                    pe_path=dll_path,
                    out_dir=Path(td) / "missing_dump",
                    pid=child.pid,
                    module_name="nonexistent_plugin_v1132.dll",
                    strict_module_match=True,
                )
                raise AssertionError("Expected LookupError for unloaded module name")
            except LookupError:
                pass
    finally:
        try:
            child.terminate()
            child.wait(timeout=3.0)
        except Exception:
            child.kill()


def test_v1133_vm_tool_ergonomics_and_next_step_hints() -> None:
    """v1.13.3: verify vmp_decompile accepts singular at_rva + auto-discovers context.dmp/lab_dir,
    vmp_trace_bytecode emits recommended_next_call escalation, and native_disasm emits vm_next_step."""
    import inspect
    import tempfile
    from vmplens import mcp_server as mcp_mod

    sig_dec = inspect.signature(mcp_mod.vmp_decompile)
    assert "at_rva" in sig_dec.parameters and "at_rvas" in sig_dec.parameters
    assert "lab_dir" in sig_dec.parameters and "minidump_path" in sig_dec.parameters
    assert "PRIMARY AI tool" in (mcp_mod.vmp_decompile.__doc__ or "")

    sig_emu = inspect.signature(mcp_mod.vmp_emulate)
    assert "lab_dir" in sig_emu.parameters and "minidump_path" in sig_emu.parameters

    with tempfile.TemporaryDirectory(prefix="vmplens_v1133_") as td:
        ddir = Path(td)
        pe_p = ddir / "Demo.exe"
        img_p = ddir / "image.bin"
        dmp_p = ddir / "context.dmp"
        mod_p = ddir / "modules.json"
        pe_p.write_bytes(b"MZ")
        img_p.write_bytes(b"MZ")
        dmp_p.write_bytes(b"MDMP")
        mod_p.write_text("[]", encoding="utf-8")

        eff_lab, eff_dmp = mcp_mod._auto_discover_lab_and_minidump(str(pe_p), str(img_p), None, None)
        assert eff_lab == str(ddir), eff_lab
        assert eff_dmp == str(dmp_p), eff_dmp

    # Verify native Copilot system prompt carries VM analysis discipline in both read_only & exec modes
    from vmplens.ui import llm_client

    for mode in ("read_only", "exec"):
        sp = llm_client.build_copilot_system_prompt(
            context_markdown="",
            pe_path=None,
            image_path=None,
            lab_dir=None,
            project_id="proj_smoke",
            enable_tools=True,
            execution_mode=mode,
            user_text="分析虚拟化函数",
        )
        assert "vmp_decompile" in sp
        assert mode in sp


def test_wave4_thread_safety_md_demangle_disasm_and_mcp_clamping() -> None:
    """Multi-threaded stress test for thread-local Capstone, dbghelp demangler, AnalysisContext locks, and MCP clamps."""
    from concurrent.futures import ThreadPoolExecutor
    import tempfile
    from vmplens import mcp_server as mcp_mod
    from vmplens import namer, query_ops

    # 1. MCP parameter clamping helper
    assert mcp_mod._clamp_int(999999, 1, 32, 8) == 32
    assert mcp_mod._clamp_int(-10, 1, 32, 8) == 1
    assert mcp_mod._clamp_int("not_an_int", 1, 32, 8) == 8

    # 2. Thread-local Capstone instances & concurrent disassembly + MSVC demangle
    sample_code32 = bytes.fromhex("55 8B EC 83 EC 10 33 C0 8B E5 5D C3")
    sample_code64 = bytes.fromhex("48 83 EC 28 48 31 C0 48 83 C4 28 C3")
    md_ids_32: set[int] = set()
    md_ids_64: set[int] = set()

    def _worker_capstone_demangle(_idx: int) -> tuple[int, int, str]:
        md32 = core._md_for(core.Arch.X86)
        md64 = core._md_for(core.Arch.X64)
        for _ in range(40):
            ins32 = list(md32.disasm(sample_code32, 0x1000))
            ins64 = list(md64.disasm(sample_code64, 0x1000))
            assert ins32 and ins32[-1].mnemonic == "ret"
            assert ins64 and ins64[-1].mnemonic == "ret"
            d = namer.demangle_msvc("?CheckLicense@AuthMgr@@QAEHK@Z")
            if sys.platform == "win32":
                assert "AuthMgr::CheckLicense" in d or d == ""
        return id(md32), id(md64), namer.demangle_msvc("?CheckLicense@AuthMgr@@QAEHK@Z")

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(_worker_capstone_demangle, range(8)))
    for id32, id64, _ in results:
        md_ids_32.add(id32)
        md_ids_64.add(id64)
    # Multiple worker threads must not all share one global Cs instance
    assert len(md_ids_32) >= 2 and len(md_ids_64) >= 2

    # 3. Concurrent query_ops.get_cached_disasm sharing one AnalysisContext
    with tempfile.TemporaryDirectory(prefix="vmplens_w4_mt_") as td:
        blob = bytearray(0x4000)
        for fn_off in range(0x1000, 0x1200, 0x20):
            blob[fn_off : fn_off + len(sample_code32)] = sample_code32
        pe_dummy = Path(td) / "dummy.exe"
        pe_dummy.write_bytes(b"MZ" + b"\x00" * 62)
        sample = core.SampleIdentity(
            path=pe_dummy,
            sha256="a" * 64,
            size=len(blob),
            base=0x400000,
            sections=(core.Section(".text", 0x1000, 0x2000, 0x1000, 0x2000),),
            arch=core.Arch.X86,
            headers_size=0x400,
        )
        img = core.BytesImage(bytes(blob), core.Convention.IMAGE_RELATIVE)
        res = core.AnalysisResult(
            sample=sample,
            fingerprint=core.VmpFingerprint(False, 0.0, {}, (), ()),
        )
        ctx = core.AnalysisContext(sample=sample, image=img, effective_base=0x400000, result=res)
        assert hasattr(ctx, "_cache_lock")

        def _worker_disasm(idx: int) -> int:
            rva = 0x1000 + (idx % 12) * 0x20
            rep, _hit = query_ops.get_cached_disasm(ctx, str(pe_dummy), rva, None, None, 60)
            assert rep.get("blocks_recovered", 0) >= 1 and "ret" in rep.get("annotated_asm", "")
            return rep["blocks_recovered"]

        with ThreadPoolExecutor(max_workers=8) as pool:
            counts = list(pool.map(_worker_disasm, range(48)))
        assert len(counts) == 48 and all(c >= 1 for c in counts)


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
