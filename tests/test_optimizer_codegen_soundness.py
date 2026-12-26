"""Wave 3a Soundness Regression Tests: Static Semantics, SSA Optimizer, and Codegen (v1.16)."""

from __future__ import annotations

import struct
import tempfile
import time
from pathlib import Path

from vmplens import codegen, core, devirt, optimizer, semantics


def _mk_insn(mn: str, ops: str = "", rva: int = 0x1000, size: int = 2) -> core.Insn:
    return core.Insn(va=rva, size=size, mn=mn, ops=ops)


def test_core_dead_arith_respects_rmw_memory_and_flags() -> None:
    # 1. Read-modify-write `add eax, 1` consumes `eax` -> earlier `xor eax, 0x1234` is LIVE!
    insns_rmw = [
        _mk_insn("xor", "eax, 0x1234", 0x1000),
        _mk_insn("add", "eax, 1", 0x1005),
    ]
    assert core._dead_arith(insns_rmw) is None

    # 2. Memory dereference `[eax + 4]` reads `eax` -> earlier `add eax, 8` is LIVE!
    insns_mem = [
        _mk_insn("add", "eax, 8", 0x1000),
        _mk_insn("mov", "dword ptr [eax + 4], ecx", 0x1003),
        _mk_insn("mov", "eax, 0", 0x1006),
    ]
    assert core._dead_arith(insns_mem) is None

    # 3. Flag consumer `adc` reads CF from earlier `add` -> LIVE!
    insns_flag = [
        _mk_insn("add", "eax, ebx", 0x1000),
        _mk_insn("adc", "edx, 0", 0x1002),
        _mk_insn("mov", "eax, 0", 0x1005),
    ]
    assert core._dead_arith(insns_flag) is None

    # 4. Partial register overwrite `mov al, 1` does NOT kill upper bits of `eax` -> LIVE!
    insns_partial = [
        _mk_insn("not", "eax", 0x1000),
        _mk_insn("mov", "al, 1", 0x1002),
    ]
    assert core._dead_arith(insns_partial) is None

    # 5. True blind full-register overwrite `not eax; mov eax, 0x55` -> provably DEAD!
    insns_dead = [
        _mk_insn("not", "eax", 0x1000),
        _mk_insn("mov", "eax, 0x55", 0x1002),
    ]
    assert core._dead_arith(insns_dead) == "not"


def test_semantics_liveness_preserves_flags_strings_fpu_simd_and_x64_zeroext() -> None:
    insns = [
        _mk_insn("std", "", 0x1000, 1),
        _mk_insn("rep movsw", "", 0x1001, 3),
        _mk_insn("cld", "", 0x1004, 1),
        _mk_insn("stc", "", 0x1005, 1),
        _mk_insn("cdq", "", 0x1006, 1),
        _mk_insn("fld", "dword ptr [ecx]", 0x1007, 2),
        _mk_insn("pxor", "xmm0, xmm1", 0x1009, 4),
        _mk_insn("mov", "dr0, eax", 0x100D, 3),
        _mk_insn("mov", "eax, eax", 0x1010, 2),  # x64 32-bit zero-extension!
    ]
    liv64 = semantics.chain_liveness(insns, arch=core.Arch.X64)
    surv_mns = [i.mn for i in liv64.surviving_insns]
    for must_keep in ("std", "rep movsw", "cld", "stc", "cdq", "fld", "pxor", "mov"):
        assert must_keep in surv_mns, surv_mns
    # Ensure `mov eax, eax` survived on x64 (last instruction)
    assert any(i.mn == "mov" and i.ops == "eax, eax" for i in liv64.surviving_insns)

    # Verify x64 32-bit zero-extension in `_write_sym_reg` / `_read_sym_reg`
    sym_ast: dict[str, semantics.SymExpr] = {"eax": semantics.SymVar("RAX_0", 64)}
    semantics._write_sym_reg(sym_ast, "eax", semantics.SymVar("V32", 32), full_bits=64)
    assert isinstance(sym_ast["eax"], semantics.SymConcat)
    assert isinstance(sym_ast["eax"].hi_expr, semantics.SymConst) and sym_ast["eax"].hi_expr.val == 0
    r32 = semantics._read_sym_reg(sym_ast, "eax", full_bits=64)
    assert r32.bits == 32


def test_symexpr_30_layer_dag_circuit_breaker_and_mul_shift_semantics() -> None:
    # Build a 32-layer diamond DAG (`x = x + x` repeated 32 times -> 2^32 tree nodes!)
    e: semantics.SymExpr = semantics.SymVar("ECX_0", 32)
    for _ in range(32):
        e = semantics.SymBin("+", e, e, 32)

    t0 = time.perf_counter()
    dag_n, dag_d = semantics._sym_dag_size(e, limit=256)
    rendered = e.render()
    res = semantics.solve_sym_condition(e)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    assert elapsed_ms < 500.0, f"32-layer diamond DAG took {elapsed_ms:.1f}ms!"
    assert dag_n <= 64 and dag_d >= 32
    assert "<expr_truncated>" in rendered or len(rendered) < 8192
    assert res.get("crypto_barrier") is True and res.get("solver_available") is False, res

    # Verify `*` simplification & 32-bit shift mask (`<< 33` == `<< 1` on 32-bit!)
    mul_c = semantics.simplify_sym(semantics.SymBin("*", semantics.SymConst(7, 32), semantics.SymConst(6, 32), 32))
    assert isinstance(mul_c, semantics.SymConst) and mul_c.val == 42
    sh32 = semantics.simplify_sym(semantics.SymBin("<<", semantics.SymConst(1, 32), semantics.SymConst(33, 32), 32))
    assert isinstance(sh32, semantics.SymConst) and sh32.val == 2
    assert devirt._eval_sym_with_env(semantics.SymBin("*", semantics.SymVar("x", 32), semantics.SymConst(5, 32), 32), {"x": 9}) == 45
    assert devirt._eval_sym_with_env(semantics.SymBin("<<", semantics.SymVar("x", 32), semantics.SymConst(33, 32), 32), {"x": 1}) == 2


def test_static_stack_base_relocates_when_pe_overlaps_default_stack() -> None:
    sp_ok, rng_ok = semantics.pick_static_stack_base(0x400000, 0x20000, core.Arch.X86)
    assert sp_ok == 0x100000 and rng_ok == (0x60000, 0x180000)

    # Low-base driver PE occupying `0x10000 .. 0x200000` overlaps `0x60000..0x180000`!
    sp_reloc, rng_reloc = semantics.pick_static_stack_base(0x10000, 0x1F0000, core.Arch.X86)
    assert sp_reloc != 0x100000
    assert not (0x10000 < rng_reloc[1] and rng_reloc[0] < 0x200000)

    sp_reloc64, rng_reloc64 = semantics.pick_static_stack_base(0x10000, 0x1F0000, core.Arch.X64)
    assert sp_reloc64 > 0x100000000
    assert not (0x10000 < rng_reloc64[1] and rng_reloc64[0] < 0x200000)


def test_optimizer_f1_f2_self_loop_induction_and_entry_loop_ssa() -> None:
    # F1 + F5: Entry-block self-loop (`B0` updates `vreg_0x0 = vreg_0x0 + 1; if (vreg_0x0 != 10) goto B0 else B1`)
    b0 = optimizer.VirBlock("B0", [
        optimizer.VirInsn("BINOP", dst="t1", subop="+", args=["vreg_0x0", 1], bits=32),
        optimizer.VirInsn("ASSIGN", dst="vreg_0x0", args=["t1"], bits=32),
        optimizer.VirInsn("BR_COND", subop="!=", args=["vreg_0x0", 10, "B0", "B1"], bits=32),
    ])
    b1 = optimizer.VirBlock("B1", [
        optimizer.VirInsn("RET", args=["vreg_0x0"], bits=32),
    ])
    fn = optimizer.VirFunction("entry_loop", core.Arch.X86, 0x2000, 0x1000, None, [b0, b1])
    optimizer.optimize_vir(fn)

    # B0 MUST retain a PHI merging `__entry__` and `B0` AND retain the live `+ 1` update!
    b0_after = fn.block_map()["B0"]
    phis = [i for i in b0_after.insns if i.op == "PHI"]
    assert len(phis) == 1, [i.format_text() for i in b0_after.insns]
    phi_preds = {p for p, _v in phis[0].args}
    assert "__entry__" in phi_preds and "B0" in phi_preds, phis[0].args
    # The backedge value must be defined inside B0 (not erased by Pass 2!)
    backedge_val = dict(phis[0].args)["B0"]
    defined_b0 = {i.dst for i in b0_after.insns if i.dst}
    assert backedge_val in defined_b0, f"Backedge induction var {backedge_val} erased! B0={b0_after.to_dict()}"

    # Pseudo-C must structure self-loop as `do { ... } while (... != 0xA);` (not empty `while`!)
    c_code = codegen.emit_pseudo_c(fn)
    assert "do {" in c_code and "!= 0xA" in c_code, c_code


def test_optimizer_f2_const_branch_and_block_coalesce_keep_phis_valid() -> None:
    # F2a: Pass 3 folds `BR_COND(1 == 1, B1, B2)` -> `JMP B1` and prunes `B0` from `B2` PHI!
    # F2b: Pass 6 coalesces `B1 -> B1_tail` and rewrites `B3`'s PHI pred `B1_tail` -> `B1`!
    b0 = optimizer.VirBlock("B0", [
        optimizer.VirInsn("BR_COND", subop="==", args=["ecx_0", 0, "B1", "B2"], bits=32),
    ])
    b1 = optimizer.VirBlock("B1", [
        optimizer.VirInsn("ASSIGN", dst="vreg_0x0", args=[111], bits=32),
        optimizer.VirInsn("JMP", args=["B1_tail"], bits=32),
    ])
    b1_tail = optimizer.VirBlock("B1_tail", [
        optimizer.VirInsn("JMP", args=["B3"], bits=32),
    ])
    b2 = optimizer.VirBlock("B2", [
        optimizer.VirInsn("ASSIGN", dst="vreg_0x0", args=[222], bits=32),
        optimizer.VirInsn("JMP", args=["B3"], bits=32),
    ])
    b3 = optimizer.VirBlock("B3", [
        optimizer.VirInsn("RET", args=["vreg_0x0"], bits=32),
    ])
    fn = optimizer.VirFunction("coalesce_phi", core.Arch.X86, 0x2000, 0x1000, None, [b0, b1, b1_tail, b2, b3])
    optimizer.optimize_vir(fn)

    bmap = fn.block_map()
    assert "B1_tail" not in bmap  # coalesced into B1
    b3_phis = [i for i in bmap["B3"].insns if i.op == "PHI"]
    assert len(b3_phis) == 1
    phi_preds = [p for p, _v in b3_phis[0].args]
    assert set(phi_preds) == {"B1", "B2"}, b3_phis[0].args


def test_optimizer_f3_f4_alias_memory_and_heap_ptr_plus_stack_offset() -> None:
    # F3a: Aliasing pointers `ecx_0` and `edx_0` — `STORE(ecx_0, 1); STORE(edx_0, 2); LOAD(ecx_0)` MUST NOT forward `1`!
    b0 = optimizer.VirBlock("B0", [
        optimizer.VirInsn("STORE", args=["ecx_0", 1], bits=32),
        optimizer.VirInsn("STORE", args=["edx_0", 2], bits=32),
        optimizer.VirInsn("LOAD", dst="r1", args=["ecx_0"], bits=32),
        optimizer.VirInsn("RET", args=["r1"], bits=32),
    ])
    fn_alias = optimizer.VirFunction("alias_chk", core.Arch.X86, 0x2000, 0x1000, None, [b0])
    optimizer.optimize_vir(fn_alias)
    assert any(i.op == "LOAD" for i in fn_alias.blocks[0].insns), fn_alias.blocks[0].to_dict()

    # F3b: Cross-width `STORE32(p, 0x11223344); LOAD8(p); STORE32(p, 0)` MUST NOT delete first STORE32!
    b_cw = optimizer.VirBlock("B0", [
        optimizer.VirInsn("STORE", args=["ecx_0", 0x11223344], bits=32),
        optimizer.VirInsn("LOAD", dst="b_lo", args=["ecx_0"], bits=8),
        optimizer.VirInsn("STORE", args=["ecx_0", 0], bits=32),
        optimizer.VirInsn("RET", args=["b_lo"], bits=32),
    ])
    fn_cw = optimizer.VirFunction("cross_width", core.Arch.X86, 0x2000, 0x1000, None, [b_cw])
    optimizer.optimize_vir(fn_cw)
    stores_cw = [i for i in fn_cw.blocks[0].insns if i.op == "STORE"]
    assert len(stores_cw) == 2, [i.format_text() for i in fn_cw.blocks[0].insns]

    # F4: Heap store `*(uint32_t*)(ecx_0 + 0x80000) = 0xCAFE` MUST NOT be classified as dead local stack!
    b_heap = optimizer.VirBlock("B0", [
        optimizer.VirInsn("BINOP", dst="h_ptr", subop="+", args=["ecx_0", 0x80000], bits=32),
        optimizer.VirInsn("STORE", args=["h_ptr", 0xCAFE], bits=32),
        optimizer.VirInsn("RET", args=[0], bits=32),
    ])
    fn_heap = optimizer.VirFunction("heap_store", core.Arch.X86, 0x2000, 0x1000, None, [b_heap])
    optimizer.optimize_vir(fn_heap)
    assert any(i.op == "STORE" for i in fn_heap.blocks[0].insns), "Heap store ecx_0 + 0x80000 was wrongly deleted!"


def test_optimizer_f5_f6_non_topo_ssa_and_multi_assigned_eax_and_concat_args() -> None:
    # F5: Non-topological block order (`B2` placed BEFORE `B1` in `blocks`) still inherits `B1`'s def!
    b0 = optimizer.VirBlock("B0", [optimizer.VirInsn("JMP", args=["B1"], bits=32)])
    b2 = optimizer.VirBlock("B2", [optimizer.VirInsn("RET", args=["vreg_0x0"], bits=32)])
    b1 = optimizer.VirBlock("B1", [
        optimizer.VirInsn("ASSIGN", dst="vreg_0x0", args=[0x777], bits=32),
        optimizer.VirInsn("JMP", args=["B2"], bits=32),
    ])
    fn_nt = optimizer.VirFunction("non_topo", core.Arch.X86, 0x2000, 0x1000, None, [b0, b2, b1])
    optimizer.optimize_vir(fn_nt)
    ret_ins = [i for b in fn_nt.blocks for i in b.insns if i.op == "RET"][0]
    assert ret_ins.args == [0x777], [b.to_dict() for b in fn_nt.blocks]

    # F6: Multi-assigned non-vreg `eax` across two `CALL_EXT`s MUST NOT clobber first call arg with second value!
    b_eax = optimizer.VirBlock("B0", [
        optimizer.VirInsn("ASSIGN", dst="eax", args=[10], bits=32),
        optimizer.VirInsn("CALL_EXT", dst="r1", args=["ext_0x10000", "eax"], bits=32),
        optimizer.VirInsn("ASSIGN", dst="eax", args=[20], bits=32),
        optimizer.VirInsn("CALL_EXT", dst="r2", args=["ext_0x20000", "eax"], bits=32),
        optimizer.VirInsn("RET", args=["r2"], bits=32),
    ])
    fn_eax = optimizer.VirFunction("multi_eax", core.Arch.X86, 0x2000, 0x1000, None, [b_eax])
    optimizer.optimize_vir(fn_eax)
    calls = [i for i in fn_eax.blocks[0].insns if i.op == "CALL_EXT"]
    assert len(calls) == 2 and calls[0].args[1] == 10 and calls[1].args[1] == 20, [c.format_text() for c in calls]

    # Bracket-aware `lift_to_vir` splitter preserves `Concat(0x0, ecx_0)` as a single argument!
    rep = {
        "arch": "x64",
        "vm_enter_rva": "0x2000",
        "external_calls": [{"api": "kernel32.dll!VirtualAlloc", "target_va": "0x7FF800012340"}],
        "virtual_blocks": [{
            "block_id": "B0",
            "stop_reason": "vm_exit",
            "folded_statements": [
                "call_ret_1 = call kernel32.dll!VirtualAlloc(Concat(0x0, rcx_0), 0x1000)",
                "return rax=call_ret_1",
            ],
            "successors": [],
        }],
    }
    vfn = optimizer.lift_to_vir(rep)
    ext_calls = [i for b in vfn.blocks for i in b.insns if i.op == "CALL_EXT"]
    assert len(ext_calls) == 1
    assert len(ext_calls[0].args) == 3, ext_calls[0].args  # [api, rcx_0, 0x1000]
    assert "va=0x7FF800012340" in ext_calls[0].comment


def test_codegen_f7_f8_pseudo_c_load_barrier_inverted_while_and_goto_labels() -> None:
    # F8: `t1 = LOAD(ecx_0); STORE(ecx_0, 0); return t1;` MUST NOT inline `t1` across `STORE`!
    b0 = optimizer.VirBlock("B0", [
        optimizer.VirInsn("LOAD", dst="t1", args=["ecx_0"], bits=32),
        optimizer.VirInsn("STORE", args=["ecx_0", 0], bits=32),
        optimizer.VirInsn("RET", args=["t1"], bits=32),
    ])
    fn_ord = optimizer.VirFunction("load_store_ord", core.Arch.X86, 0x2000, 0x1000, None, [b0])
    fn_ord.structured_ast = [{"kind": "block", "block_id": "B0"}]
    c_ord = codegen.emit_pseudo_c(fn_ord)
    load_pos = c_ord.find("t1 = *(uint32_t*)(ecx_0)")
    store_pos = c_ord.find("*(uint32_t*)(ecx_0) = 0")
    ret_pos = c_ord.find("return t1;")
    assert 0 < load_pos < store_pos < ret_pos, c_ord

    # F7a: Inverted `while` loop (`if (ecx_0 == 0) goto exit else goto body`) emits `!=`, NOT `==`!
    b_hdr = optimizer.VirBlock("B0", [
        optimizer.VirInsn("BR_COND", subop="==", args=["vreg_0x0", 0, "B2", "B1"], bits=32),
    ])
    b_body = optimizer.VirBlock("B1", [
        optimizer.VirInsn("BINOP", dst="vreg_0x0", subop="-", args=["vreg_0x0", 1], bits=32),
        optimizer.VirInsn("JMP", args=["B0"], bits=32),
    ])
    b_exit = optimizer.VirBlock("B2", [
        optimizer.VirInsn("RET", args=[0], bits=32),
    ])
    fn_loop = optimizer.VirFunction("inv_while", core.Arch.X86, 0x2000, 0x1000, None, [b_hdr, b_body, b_exit])
    optimizer.optimize_vir(fn_loop)
    c_loop = codegen.emit_pseudo_c(fn_loop)
    assert "while (" in c_loop and "!= 0" in c_loop or "if (" in c_loop and "== 0) break;" in c_loop, c_loop

    # F7b: Irreducible / shared tail `goto L_B3;` ALWAYS emits a matching `L_B3:` label!
    fn_goto = optimizer.VirFunction("goto_lbl", core.Arch.X86, 0x2000, 0x1000, None, [
        optimizer.VirBlock("B0", [optimizer.VirInsn("BR_COND", subop="==", args=["ecx_0", 1, "B1", "B2"], bits=32)]),
        optimizer.VirBlock("B1", [optimizer.VirInsn("JMP", args=["B3"], bits=32)]),
        optimizer.VirBlock("B2", [optimizer.VirInsn("JMP", args=["B3"], bits=32)]),
        optimizer.VirBlock("B3", [optimizer.VirInsn("RET", args=[42], bits=32)]),
    ])
    fn_goto.structured_ast = [
        {
            "kind": "if",
            "lhs": "ecx_0",
            "op": "==",
            "rhs": 1,
            "then": [{"kind": "block", "block_id": "B3"}],
            "else": [{"kind": "goto", "target": "B3"}],
        }
    ]
    c_goto = codegen.emit_pseudo_c(fn_goto)
    assert "goto L_B3;" in c_goto and "L_B3:" in c_goto, c_goto


def test_codegen_f9_f10_f11_parallel_phi_x64_abi_and_named_call_va() -> None:
    # F9: Parallel cyclic PHI swap (`a, b = b, a`) + critical-edge splitting on `BR_COND`!
    b0 = optimizer.VirBlock("B0", [
        optimizer.VirInsn("PHI", dst="a", args=[("__entry__", "rcx_0"), ("B0", "b")], bits=64),
        optimizer.VirInsn("PHI", dst="b", args=[("__entry__", "rdx_0"), ("B0", "a")], bits=64),
        optimizer.VirInsn("BR_COND", subop="!=", args=["a", 0, "B0", "B1"], bits=64),
    ])
    b1 = optimizer.VirBlock("B1", [
        optimizer.VirInsn("CALL_VMT", dst="vret", args=["rcx_0", 0x10], bits=64),
        optimizer.VirInsn(
            "CALL_EXT",
            dst="eret",
            args=["kernel32.dll!VirtualAlloc", "rcx_0", "rdx_0", "r8_0", "r9_0", 0x40],
            bits=64,
            comment="va=0x7FF812345678",
        ),
        optimizer.VirInsn("RET", args=["eret"], bits=64),
    ])
    fn = optimizer.VirFunction("x64_abi_phi", core.Arch.X64, 0x2000, 0x1000, None, [b0, b1])
    comp = codegen.compile_vir_to_native(fn, func_va=0x140001000)
    asm = comp["assembly"]

    # 1. Critical edge split block created (`L_edge_B0_to_B0_...`) with temporary staging slots (no swap clobber!)
    assert "L_edge_B0_to_B0_" in asm, asm
    assert "je L_B1" in asm or "jne L_edge_B0_to_B0_" in asm, asm

    # 2. Win64 16-byte stack alignment: 3 saved regs (24B) + frame_alloc MUST satisfy `(24 + frame_alloc) % 16 == 0`!
    import re
    m_sub = re.search(r"push rdi\nsub rsp, (0x[0-9A-Fa-f]+)", asm)
    assert m_sub is not None, asm
    frame_alloc = int(m_sub.group(1), 16)
    assert (24 + frame_alloc) % 16 == 0, f"Misaligned Win64 stack: 24 + 0x{frame_alloc:X}"

    # 3. `CALL_VMT` on x64 allocates 32B shadow space around `call qword ptr [rax + 0x10]`!
    assert "sub rsp, 0x20\ncall qword ptr [rax + 0x10]\nadd rsp, 0x20" in asm, asm

    # 4. Named `CALL_EXT` with `va=0x7FF812345678` emits real call (NOT `mov eax, 1`) AND pushes 5th stack arg at `[rsp + 0x20]`!
    assert "movabs rax, 0x7FF812345678\ncall rax" in asm, asm
    assert "mov qword ptr [rsp + 0x20], rax" in asm, asm
    assert comp["unresolved_ext_calls"] == []


def test_codegen_f12_l4_64bit_high_bits_and_devirt_pe_hardening() -> None:
    # F12: 64-bit L4 synthesis MUST NOT falsely accept `x + 0` for `x ^ (0x1 << 40)`!
    def _high_bit_xor(x: int) -> int:
        return (x ^ (1 << 40)) & 0xFFFFFFFFFFFFFFFF

    fit = codegen.synthesize_closed_form_l4(_high_bit_xor, arity=1, bits=64, arg_names=("rcx_0",))
    assert fit is not None and fit["verified"] is True
    assert "^ 0x10000000000" in fit["expression"], fit

    # 2-arg 64-bit check catches high-bit mismatch
    def _bad_high_mul(x: int, y: int) -> int:
        return ((x + y) ^ ((x >> 32) & 1)) & 0xFFFFFFFFFFFFFFFF

    assert codegen.synthesize_closed_form_l4(_bad_high_mul, arity=2, bits=64) is None

    # `.devirt` PE: clears DYNAMIC_BASE, preserves `push reg` in prefixed trampoline, uses `E9` for whole-fn stdcall!
    from tests.test_smoke import _build_minimal_pe_bytes

    text_code = bytearray(b"\x90" * 0x40)
    # 0x1010: whole-function `68 <key> E8 <rel>` followed by `0xCC` (int3) -> must patch to `E9`!
    text_code[0x10:0x1B] = b"\x68\x78\x56\x34\x12\xe8\x00\x00\x00\x00\xcc"
    # 0x1020: prefixed `push eax; call rel32` (`50 E8 ...`) -> must preserve `0x50` and patch ONLY `[0x21:0x26]`!
    text_code[0x20:0x26] = b"\x50\xe8\x00\x00\x00\x00"

    pe_bytes = bytearray(_build_minimal_pe_bytes(arch_x64=False, text_code=bytes(text_code)))
    e_lfanew = struct.unpack_from("<I", pe_bytes, 0x3C)[0]
    opt_off = e_lfanew + 24
    # Set DYNAMIC_BASE (0x0040) on input PE
    dll_chars = struct.unpack_from("<H", pe_bytes, opt_off + 70)[0]
    struct.pack_into("<H", pe_bytes, opt_off + 70, dll_chars | 0x0040)

    with tempfile.TemporaryDirectory(prefix="vmplens_w3_pe_") as td:
        src_pe = Path(td) / "in.exe"
        out_pe = Path(td) / "out.exe"
        src_pe.write_bytes(bytes(pe_bytes))

        fn1 = optimizer.VirFunction("f1", core.Arch.X86, 0x2000, 0x1010, 0x12345678, [optimizer.VirBlock("B0", [optimizer.VirInsn("RET", args=[1])])], ret_pop_bytes=4)
        fn2 = optimizer.VirFunction("f2", core.Arch.X86, 0x2000, 0x1020, None, [optimizer.VirBlock("B0", [optimizer.VirInsn("RET", args=[2])])])
        info = codegen.build_devirt_pe(src_pe, [(fn1, b"\x31\xc0\xc2\x04\x00"), (fn2, b"\x31\xc0\xc3")], out_pe, neutralize_stub_trailers=False)

        out_bytes = out_pe.read_bytes()
        # DYNAMIC_BASE cleared
        out_dll_chars = struct.unpack_from("<H", out_bytes, opt_off + 70)[0]
        assert (out_dll_chars & 0x0040) == 0, hex(out_dll_chars)

        # Find `.text` raw offset
        sec_table = opt_off + struct.unpack_from("<H", out_bytes, e_lfanew + 4 + 16)[0]
        text_rptr = struct.unpack_from("<I", out_bytes, sec_table + 20)[0]
        # 0x1010 patched to `0xE9` (jmp_trampoline)
        assert out_bytes[text_rptr + 0x10] == 0xE9, info["patched_callsites"]
        # 0x1020 preserved `0x50` (`push eax`) and patched `0xE8` at `0x1021`!
        assert out_bytes[text_rptr + 0x20] == 0x50 and out_bytes[text_rptr + 0x21] == 0xE8
