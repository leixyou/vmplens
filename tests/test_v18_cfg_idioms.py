"""v1.18.0 Track A Tests: Dominator/Post-Dominator CFG Structurer, Known-Bits, Idioms & Static Jump Tables."""

from __future__ import annotations

from pathlib import Path
import struct
import tempfile
from typing import Any

import keystone as ks
import pytest
import unicorn as uc
import unicorn.x86_const as uc_x86

from vmplens import core, mutation, optimizer


# ---------------------------------------------------------------------------
# Minimal Synthetic PE32 / PE32+ Builder, Assembler, Unicorn & VirFunction Oracle
# ---------------------------------------------------------------------------
def _build_pe_bytes(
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
    assert enc, f"Keystone failed at {va:#x}:\n{code}"
    return bytes(enc)


def _emu_x86_pe(text_b: bytes, data_b: bytes, entry_va: int, *, ecx: int = 0, edx: int = 0, arg0: int = 0) -> int:
    u = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_32)
    u.mem_map(0x400000, 0x5000)
    u.mem_write(0x401000, text_b)
    u.mem_write(0x402000, data_b)
    u.mem_map(0x00100000, 0x8000)
    u.mem_map(0x0FFF0000, 0x1000)
    sp0 = 0x00104000
    u.mem_write(sp0, struct.pack("<II", 0x0FFF0000, arg0 & 0xFFFFFFFF))
    u.reg_write(uc_x86.UC_X86_REG_ECX, ecx & 0xFFFFFFFF)
    u.reg_write(uc_x86.UC_X86_REG_EDX, edx & 0xFFFFFFFF)
    u.reg_write(uc_x86.UC_X86_REG_ESP, sp0)
    u.emu_start(entry_va, 0x0FFF0000, count=2000)
    return u.reg_read(uc_x86.UC_X86_REG_EAX) & 0xFFFFFFFF


def _emu_x64_pe(text_b: bytes, data_b: bytes, entry_va: int, *, rcx: int = 0, rdx: int = 0) -> int:
    u = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_64)
    u.mem_map(0x140000000, 0x5000)
    u.mem_write(0x140001000, text_b)
    u.mem_write(0x140002000, data_b)
    u.mem_map(0x00100000, 0x8000)
    u.mem_map(0x0FFF0000, 0x1000)
    sp0 = 0x00104000
    u.mem_write(sp0, struct.pack("<Q", 0x0FFF0000))
    u.reg_write(uc_x86.UC_X86_REG_RCX, rcx & 0xFFFFFFFFFFFFFFFF)
    u.reg_write(uc_x86.UC_X86_REG_RDX, rdx & 0xFFFFFFFFFFFFFFFF)
    u.reg_write(uc_x86.UC_X86_REG_RSP, sp0)
    u.emu_start(entry_va, 0x0FFF0000, count=2000)
    return u.reg_read(uc_x86.UC_X86_REG_RAX) & 0xFFFFFFFFFFFFFFFF


def _eval_vir_fn(fn: optimizer.VirFunction, init_env: dict[str, int]) -> int:
    """Concrete SSA interpreter for `VirFunction` (supports `SWITCH`, `INTRINSIC`, `PHI`, `BR_COND`)."""
    bmap = fn.block_map()
    env = dict(init_env)
    prev_bid = "__entry__"
    cur_bid = fn.blocks[0].block_id

    def _val(x: Any, bits: int) -> int:
        m = (1 << bits) - 1
        if isinstance(x, int):
            return x & m
        return int(env.get(str(x), 0)) & m

    for _step in range(500):
        blk = bmap[cur_bid]
        phi_updates: dict[str, int] = {}
        for ins in blk.insns:
            if ins.op == "PHI" and ins.dst:
                chosen_v: Any = ins.args[0][1] if ins.args else 0
                for p_b, p_v in ins.args:
                    if p_b == prev_bid:
                        chosen_v = p_v
                        break
                phi_updates[ins.dst] = _val(chosen_v, ins.bits)
        env.update(phi_updates)

        next_bid: str | None = None
        for ins in blk.insns:
            w = ins.bits
            m = (1 << w) - 1
            if ins.op == "PHI":
                continue
            if ins.op == "ASSIGN" and ins.dst:
                env[ins.dst] = _val(ins.args[0], w)
            elif ins.op == "UNOP" and ins.dst:
                v0 = _val(ins.args[0], w)
                env[ins.dst] = ((-v0) & m) if ins.subop == "neg" else ((~v0) & m)
            elif ins.op == "BINOP" and ins.dst:
                lv, rv = _val(ins.args[0], w), _val(ins.args[1], w)
                sh_m = 63 if w > 32 else 31
                if ins.subop == "+":
                    env[ins.dst] = (lv + rv) & m
                elif ins.subop == "-":
                    env[ins.dst] = (lv - rv) & m
                elif ins.subop == "*":
                    env[ins.dst] = (lv * rv) & m
                elif ins.subop == "^":
                    env[ins.dst] = (lv ^ rv) & m
                elif ins.subop == "&":
                    env[ins.dst] = (lv & rv) & m
                elif ins.subop == "|":
                    env[ins.dst] = (lv | rv) & m
                elif ins.subop == "<<":
                    env[ins.dst] = (lv << (rv & sh_m)) & m
                elif ins.subop == ">>":
                    env[ins.dst] = (lv >> (rv & sh_m)) & m
            elif ins.op == "INTRINSIC" and ins.dst:
                i_vals = [_val(a, max(w, fn.word_bits)) for a in ins.args]
                res_i = optimizer._eval_intrinsic_const(ins.subop, i_vals, w)
                assert res_i is not None
                env[ins.dst] = res_i & m
            elif ins.op == "JMP":
                next_bid = str(ins.args[0])
                break
            elif ins.op == "BR_COND":
                lv, rv = _val(ins.args[0], w), _val(ins.args[1], w)
                ok = optimizer.eval_rel_op_const(ins.subop, lv, rv, w)
                next_bid = str(ins.args[2] if ok else ins.args[3])
                break
            elif ins.op == "SWITCH":
                sv = _val(ins.args[0], w)
                next_bid = str(ins.args[1])
                for cv, tb in ins.args[2:]:
                    if (int(cv) & m) == sv:
                        next_bid = str(tb)
                        break
                break
            elif ins.op == "RET":
                return _val(ins.args[0], fn.word_bits) if ins.args else 0
        assert next_bid is not None, f"Block {cur_bid} missing terminator"
        prev_bid, cur_bid = cur_bid, next_bid
    raise AssertionError("Exceeded step budget in _eval_vir_fn")


def _collect_ast_kinds(nodes: list[dict[str, Any]]) -> list[str]:
    out: list[str] = []
    for nd in nodes:
        k = str(nd.get("kind"))
        out.append(k)
        if k in ("while", "do_while"):
            out.extend(_collect_ast_kinds(nd.get("body") or []))
        elif k == "if":
            out.extend(_collect_ast_kinds(nd.get("then") or []))
            out.extend(_collect_ast_kinds(nd.get("else") or []))
        elif k == "switch":
            for c in nd.get("cases") or []:
                out.extend(_collect_ast_kinds(c.get("body") or []))
            out.extend(_collect_ast_kinds(nd.get("default") or []))
    return out


# ---------------------------------------------------------------------------
# 1. Non-Topological Nested Natural Loops + `break` & `continue`
# ---------------------------------------------------------------------------
def test_v18_non_topological_nested_loops_break_and_continue() -> None:
    # Blocks deliberately placed in scrambled non-RPO order (exit and latches BEFORE headers!)
    blocks = [
        optimizer.VirBlock("B0", [
            optimizer.VirInsn("ASSIGN", dst="vreg_acc", args=[0], bits=32),
            optimizer.VirInsn("ASSIGN", dst="vreg_i", args=[0], bits=32),
            optimizer.VirInsn("JMP", args=["B_outer_hdr"], bits=32),
        ]),
        optimizer.VirBlock("B_exit", [
            optimizer.VirInsn("RET", args=["vreg_acc"], bits=32),
        ]),
        optimizer.VirBlock("B_inner_latch", [
            optimizer.VirInsn("BINOP", dst="vreg_acc", subop="+", args=["vreg_acc", "vreg_j"], bits=32),
            optimizer.VirInsn("BINOP", dst="vreg_j", subop="+", args=["vreg_j", 1], bits=32),
            optimizer.VirInsn("JMP", args=["B_inner_hdr"], bits=32),
        ]),
        optimizer.VirBlock("B_outer_tail", [
            optimizer.VirInsn("BINOP", dst="vreg_acc", subop="+", args=["vreg_acc", 1], bits=32),
            optimizer.VirInsn("JMP", args=["B_outer_hdr"], bits=32),
        ]),
        optimizer.VirBlock("B_outer_hdr", [
            optimizer.VirInsn("BR_COND", subop="<u", args=["vreg_i", "n_0"], bits=32),
        ]),
        optimizer.VirBlock("B_outer_body", [
            optimizer.VirInsn("BINOP", dst="vreg_i", subop="+", args=["vreg_i", 1], bits=32),
            # `if (vreg_i == skip_0) continue;`
            optimizer.VirInsn("BR_COND", subop="==", args=["vreg_i", "skip_0", "B_outer_hdr", "B_inner_init"], bits=32),
        ]),
        optimizer.VirBlock("B_inner_init", [
            optimizer.VirInsn("ASSIGN", dst="vreg_j", args=[0], bits=32),
            optimizer.VirInsn("JMP", args=["B_inner_hdr"], bits=32),
        ]),
        optimizer.VirBlock("B_inner_hdr", [
            optimizer.VirInsn("BR_COND", subop="<u", args=["vreg_j", "m_0", "B_inner_body", "B_outer_tail"], bits=32),
        ]),
        optimizer.VirBlock("B_inner_body", [
            optimizer.VirInsn("BINOP", dst="vreg_acc", subop="+", args=["vreg_acc", 2], bits=32),
            # Mid-loop `if (vreg_j == stop_0) break;` -> jumps directly to inner loop exit `B_outer_tail`!
            optimizer.VirInsn("BR_COND", subop="==", args=["vreg_j", "stop_0", "B_outer_tail", "B_inner_latch"], bits=32),
        ]),
    ]
    # Patch `B_outer_hdr` args cleanly
    blocks[4].insns[0].args = ["vreg_i", "n_0", "B_outer_body", "B_exit"]

    fn = optimizer.VirFunction("nested_non_topo", core.Arch.X86, 0x1000, None, None, blocks)
    fn.recompute_cfg_links()

    idom = optimizer._compute_dominators(fn)
    ipdom = optimizer._compute_post_dominators(fn)
    loops = optimizer._find_natural_loops(fn, idom)

    assert idom["B_outer_hdr"] == "B0"
    assert idom["B_inner_hdr"] == "B_inner_init"
    assert ipdom["B_outer_hdr"] == "B_exit"
    assert "B_outer_hdr" in loops and "B_inner_hdr" in loops
    assert {"B_inner_hdr", "B_inner_body", "B_inner_latch"} <= loops["B_inner_hdr"]
    assert loops["B_inner_hdr"] < loops["B_outer_hdr"]

    optimizer.optimize_vir(fn)
    kinds = _collect_ast_kinds(fn.structured_ast)
    assert kinds.count("while") == 2
    assert "continue" in kinds
    assert "break" in kinds
    assert "goto" not in kinds


# ---------------------------------------------------------------------------
# 2. Post-Dominator `if` (No Empty `else`), Early-Return Guards & `else if`
# ---------------------------------------------------------------------------
def test_v18_ipdom_asymmetric_if_early_return_guards_and_else_if() -> None:
    blocks = [
        # Guard 1: `if (ptr_0 == 0) return 0xFFFFFFFF;`
        optimizer.VirBlock("B0", [
            optimizer.VirInsn("BR_COND", subop="==", args=["ptr_0", 0, "B_err1", "B_g2"], bits=32),
        ]),
        optimizer.VirBlock("B_err1", [
            optimizer.VirInsn("RET", args=[0xFFFFFFFF], bits=32),
        ]),
        # Guard 2 (inverted branch `t_id` continues, `f_id` returns): `if (!(len_0 <=u 64)) return 0xFFFFFFFE;`
        optimizer.VirBlock("B_g2", [
            optimizer.VirInsn("BR_COND", subop="<=u", args=["len_0", 64, "B_asym", "B_err2"], bits=32),
        ]),
        optimizer.VirBlock("B_err2", [
            optimizer.VirInsn("RET", args=[0xFFFFFFFE], bits=32),
        ]),
        # Asymmetric `if` where `t_id == B_chain` (merge point!), `f_id == B_side` -> must invert & have `else == []`
        optimizer.VirBlock("B_asym", [
            optimizer.VirInsn("BR_COND", subop="==", args=["flag_0", 0, "B_chain", "B_side"], bits=32),
        ]),
        optimizer.VirBlock("B_side", [
            optimizer.VirInsn("CALL_EXT", dst=None, args=["notify_flag", "ptr_0"], bits=32),
            optimizer.VirInsn("JMP", args=["B_chain"], bits=32),
        ]),
        # `else if` chain converging at `B_merge`
        optimizer.VirBlock("B_chain", [
            optimizer.VirInsn("BR_COND", subop="<s", args=["mode_0", 0, "B_arm_neg", "B_elif"], bits=32),
        ]),
        optimizer.VirBlock("B_arm_neg", [
            optimizer.VirInsn("CALL_EXT", dst=None, args=["handle_neg"], bits=32),
            optimizer.VirInsn("JMP", args=["B_merge"], bits=32),
        ]),
        optimizer.VirBlock("B_elif", [
            optimizer.VirInsn("BR_COND", subop="== ", args=["mode_0", 0, "B_arm_zero", "B_arm_pos"], bits=32),
        ]),
        optimizer.VirBlock("B_arm_zero", [
            optimizer.VirInsn("CALL_EXT", dst=None, args=["handle_zero"], bits=32),
            optimizer.VirInsn("JMP", args=["B_merge"], bits=32),
        ]),
        optimizer.VirBlock("B_arm_pos", [
            optimizer.VirInsn("CALL_EXT", dst=None, args=["handle_pos"], bits=32),
            optimizer.VirInsn("JMP", args=["B_merge"], bits=32),
        ]),
        optimizer.VirBlock("B_merge", [
            optimizer.VirInsn("RET", args=["len_0"], bits=32),
        ]),
    ]
    fn = optimizer.VirFunction("guards_and_elif", core.Arch.X86, 0x1000, None, None, blocks)
    optimizer.optimize_vir(fn)

    ast = fn.structured_ast
    # Top-level sequence must be flat (un-indented after both early-return guards!):
    # [if_guard1, if_guard2, if_asym, if_elif_chain, block(B_merge)]
    top_ifs = [nd for nd in ast if nd["kind"] == "if"]
    assert len(top_ifs) == 4
    # Guard 1, Guard 2, and Asymmetric If all have empty `else == []` and non-empty `then`!
    for g_nd in top_ifs[:3]:
        assert g_nd["then"], f"Expected non-empty then in {g_nd}"
        assert g_nd["else"] == [], f"Expected empty else in {g_nd}"
    # Guard 2 was negated from `<=u` to `>u`
    assert top_ifs[1]["op"] == ">u"
    # Asymmetric If was negated from `==` to `!=`
    assert top_ifs[2]["op"] == "!="
    # 4th top-level `if` is an `else if` chain: `else` has a single nested `"if"` node!
    elif_outer = top_ifs[3]
    assert len(elif_outer["else"]) == 1 and elif_outer["else"][0]["kind"] == "if"


# ---------------------------------------------------------------------------
# 3. Short-Circuit `&&` / `||` Compound Condition Recovery (`cond_expr`)
# ---------------------------------------------------------------------------
def test_v18_short_circuit_and_or_compound_cond_expr() -> None:
    # `(a != 0 && b <u 10) || c == 0x77`
    blocks = [
        optimizer.VirBlock("B0", [
            optimizer.VirInsn("BR_COND", subop="!=", args=["a_0", 0, "B_check_b", "B_check_c"], bits=32),
        ]),
        optimizer.VirBlock("B_check_b", [
            optimizer.VirInsn("BR_COND", subop="<u", args=["b_0", 10, "B_then", "B_check_c"], bits=32),
        ]),
        optimizer.VirBlock("B_check_c", [
            optimizer.VirInsn("BR_COND", subop="==", args=["c_0", 0x77, "B_then", "B_join"], bits=32),
        ]),
        optimizer.VirBlock("B_then", [
            optimizer.VirInsn("CALL_EXT", dst=None, args=["on_match", "a_0"], bits=32),
            optimizer.VirInsn("JMP", args=["B_join"], bits=32),
        ]),
        optimizer.VirBlock("B_join", [
            optimizer.VirInsn("RET", args=[1], bits=32),
        ]),
    ]
    fn = optimizer.VirFunction("short_circuit_fn", core.Arch.X86, 0x1000, None, None, blocks)
    optimizer.optimize_vir(fn)

    if_nodes = [nd for nd in fn.structured_ast if nd["kind"] == "if"]
    assert len(if_nodes) == 1
    ce = if_nodes[0]["cond_expr"]
    assert ce["kind"] == "logic" and ce["op"] == "||"
    assert ce["left"]["kind"] == "logic" and ce["left"]["op"] == "&&"
    assert ce["left"]["left"]["lhs"] == "a_0" and ce["left"]["left"]["op"] == "!="
    assert ce["left"]["right"]["lhs"] == "b_0" and ce["left"]["right"]["op"] == "<u"
    assert ce["right"]["lhs"] == "c_0" and ce["right"]["op"] == "=="
    assert if_nodes[0]["else"] == []

    # Also test compiler-emitted jump-on-zero `if (x == 0) goto join; if (y == 0) goto join; body;`
    # -> De Morgan must invert `((x == 0) || (y == 0))` into `((x != 0) && (y != 0))` with `else == []`!
    blocks_jz = [
        optimizer.VirBlock("B0", [
            optimizer.VirInsn("BR_COND", subop="==", args=["x_0", 0, "B_join", "B1"], bits=32),
        ]),
        optimizer.VirBlock("B1", [
            optimizer.VirInsn("BR_COND", subop="==", args=["y_0", 0, "B_join", "B_do"], bits=32),
        ]),
        optimizer.VirBlock("B_do", [
            optimizer.VirInsn("CALL_EXT", dst=None, args=["work_xy", "x_0", "y_0"], bits=32),
            optimizer.VirInsn("JMP", args=["B_join"], bits=32),
        ]),
        optimizer.VirBlock("B_join", [
            optimizer.VirInsn("RET", args=[0], bits=32),
        ]),
    ]
    fn2 = optimizer.VirFunction("jz_demorgan", core.Arch.X86, 0x1000, None, None, blocks_jz)
    optimizer.optimize_vir(fn2)
    if2 = [nd for nd in fn2.structured_ast if nd["kind"] == "if"]
    assert len(if2) == 1
    ce2 = if2[0]["cond_expr"]
    assert ce2["kind"] == "logic" and ce2["op"] == "&&"
    assert ce2["left"]["op"] == "!=" and ce2["right"]["op"] == "!="
    assert if2[0]["else"] == []


# ---------------------------------------------------------------------------
# 4. Known-Bits Propagation, Redundant Masks & Bitmask Opaque-Predicate Pruning
# ---------------------------------------------------------------------------
def test_v18_known_bits_redundant_masks_and_opaque_predicates() -> None:
    blocks = [
        optimizer.VirBlock("B0", [
            optimizer.VirInsn("BINOP", dst="m8", subop="&", args=["x_0", 0xFF], bits=32),
            # Redundant outer mask `(x & 0xFF) & 0xFFFF` -> `m8`
            optimizer.VirInsn("BINOP", dst="m16", subop="&", args=["m8", 0xFFFF], bits=32),
            # Opaque True: `(x & 0xFF) <u 0x100`
            optimizer.VirInsn("BR_COND", subop="<u", args=["m16", 0x100, "B1", "B_dead1"], bits=32),
        ]),
        optimizer.VirBlock("B_dead1", [
            optimizer.VirInsn("CALL_EXT", dst=None, args=["dead_trap_1"], bits=32),
            optimizer.VirInsn("RET", args=[999], bits=32),
        ]),
        optimizer.VirBlock("B1", [
            optimizer.VirInsn("BINOP", dst="b0", subop="&", args=["y_0", 1], bits=32),
            # Opaque False (bit conflict): `(y & 1) == 2`
            optimizer.VirInsn("BR_COND", subop="==", args=["b0", 2, "B_dead2", "B2"], bits=32),
        ]),
        optimizer.VirBlock("B_dead2", [
            optimizer.VirInsn("CALL_EXT", dst=None, args=["dead_trap_2"], bits=32),
            optimizer.VirInsn("RET", args=[888], bits=32),
        ]),
        optimizer.VirBlock("B2", [
            optimizer.VirInsn("BINOP", dst="nz", subop="|", args=["z_0", 4], bits=32),
            # Opaque False (known-one bit 2): `(z | 4) == 0`
            optimizer.VirInsn("BR_COND", subop="==", args=["nz", 0, "B_dead3", "B3"], bits=32),
        ]),
        optimizer.VirBlock("B_dead3", [
            optimizer.VirInsn("CALL_EXT", dst=None, args=["dead_trap_3"], bits=32),
            optimizer.VirInsn("RET", args=[777], bits=32),
        ]),
        optimizer.VirBlock("B3", [
            # Signed Known-Bits: `(x & 0xFF)` has sign bit known 0 -> `<s 0` is provably False!
            optimizer.VirInsn("BR_COND", subop="<s", args=["m16", 0, "B_dead4", "B_live"], bits=32),
        ]),
        optimizer.VirBlock("B_dead4", [
            optimizer.VirInsn("CALL_EXT", dst=None, args=["dead_trap_4"], bits=32),
            optimizer.VirInsn("RET", args=[666], bits=32),
        ]),
        optimizer.VirBlock("B_live", [
            optimizer.VirInsn("RET", args=["m16"], bits=32),
        ]),
    ]
    fn = optimizer.VirFunction("known_bits_opaque", core.Arch.X86, 0x1000, None, None, blocks)
    optimizer.optimize_vir(fn)

    # All 4 bitmask opaque predicates folded & coalesced into 1 straight-line block with zero `0xFFFF` mask!
    assert len(fn.blocks) == 1
    txt = "\n".join(i.format_text() for i in fn.blocks[0].insns)
    assert "dead_trap" not in txt
    assert "0xFFFF" not in txt
    assert "0xFF" in txt
    assert not any(i.op == "BR_COND" for i in fn.blocks[0].insns)


# ---------------------------------------------------------------------------
# 5. Compiler / Crypto Idioms: `rol`, `ror`, `bswap16`, `bswap32` & SCCP Fold
# ---------------------------------------------------------------------------
def test_v18_compiler_crypto_idioms_rol_ror_bswap_and_sccp() -> None:
    blocks = [
        optimizer.VirBlock("B0", [
            # rol32(a_0, 7)
            optimizer.VirInsn("BINOP", dst="rl_l", subop="<<", args=["a_0", 7], bits=32),
            optimizer.VirInsn("BINOP", dst="rl_r", subop=">>", args=["a_0", 25], bits=32),
            optimizer.VirInsn("BINOP", dst="rot_l", subop="|", args=["rl_l", "rl_r"], bits=32),
            # ror32(b_0, 11)
            optimizer.VirInsn("BINOP", dst="rr_r", subop=">>", args=["b_0", 11], bits=32),
            optimizer.VirInsn("BINOP", dst="rr_l", subop="<<", args=["b_0", 21], bits=32),
            optimizer.VirInsn("BINOP", dst="rot_r", subop="|", args=["rr_r", "rr_l"], bits=32),
            # bswap16(c_0)
            optimizer.VirInsn("BINOP", dst="bs16_lo", subop="&", args=["c_0", 0xFF], bits=32),
            optimizer.VirInsn("BINOP", dst="bs16_hi", subop="<<", args=["bs16_lo", 8], bits=32),
            optimizer.VirInsn("BINOP", dst="bs16_s", subop=">>", args=["c_0", 8], bits=32),
            optimizer.VirInsn("BINOP", dst="bs16_m", subop="&", args=["bs16_s", 0xFF], bits=32),
            optimizer.VirInsn("BINOP", dst="sw16", subop="|", args=["bs16_hi", "bs16_m"], bits=32),
            # bswap32(d_0) via `(d << 24) | ((d & 0xFF00) << 8) | ((d >> 8) & 0xFF00) | (d >> 24)`
            optimizer.VirInsn("BINOP", dst="q0", subop="<<", args=["d_0", 24], bits=32),
            optimizer.VirInsn("BINOP", dst="q1a", subop="&", args=["d_0", 0xFF00], bits=32),
            optimizer.VirInsn("BINOP", dst="q1", subop="<<", args=["q1a", 8], bits=32),
            optimizer.VirInsn("BINOP", dst="q2a", subop=">>", args=["d_0", 8], bits=32),
            optimizer.VirInsn("BINOP", dst="q2", subop="&", args=["q2a", 0xFF00], bits=32),
            optimizer.VirInsn("BINOP", dst="q3", subop=">>", args=["d_0", 24], bits=32),
            optimizer.VirInsn("BINOP", dst="q01", subop="|", args=["q0", "q1"], bits=32),
            optimizer.VirInsn("BINOP", dst="q23", subop="|", args=["q2", "q3"], bits=32),
            optimizer.VirInsn("BINOP", dst="sw32", subop="|", args=["q01", "q23"], bits=32),
            # Constant bswap32(0x12345678) -> must SCCP fold to `0x78563412`!
            optimizer.VirInsn("INTRINSIC", dst="c_bs", subop="bswap", args=[0x12345678], bits=32),
            optimizer.VirInsn("CALL_EXT", dst=None, args=["sink", "rot_l", "rot_r", "sw16", "sw32", "c_bs"], bits=32),
            optimizer.VirInsn("RET", args=[0], bits=32),
        ]),
    ]
    fn = optimizer.VirFunction("crypto_idioms", core.Arch.X86, 0x1000, None, None, blocks)
    optimizer.optimize_vir(fn)

    intrinsics = [(i.subop, i.bits, tuple(i.args)) for i in fn.blocks[0].insns if i.op == "INTRINSIC"]
    assert ("rol", 32, ("a_0", 7)) in intrinsics
    assert ("ror", 32, ("b_0", 11)) in intrinsics
    assert ("bswap", 16, ("c_0",)) in intrinsics
    assert ("bswap", 32, ("d_0",)) in intrinsics
    call_ins = next(i for i in fn.blocks[0].insns if i.op == "CALL_EXT")
    assert call_ins.args[-1] == 0x78563412


# ---------------------------------------------------------------------------
# 6. Magic-Multiplier `udiv_const` (3, 5, 7, 10, 100) + Width Soundness Guard
# ---------------------------------------------------------------------------
def test_v18_magic_multiplier_udiv_const_and_width_soundness() -> None:
    blocks = [
        optimizer.VirBlock("B0", [
            optimizer.VirInsn("BINOP", dst="u", subop="&", args=["rcx_0", 0xFFFFFFFF], bits=64),
            # u / 3: `(u * 0xAAAAAAAB) >> 33`
            optimizer.VirInsn("BINOP", dst="m3", subop="*", args=["u", 0xAAAAAAAB], bits=64),
            optimizer.VirInsn("BINOP", dst="d3", subop=">>", args=["m3", 33], bits=64),
            # u / 5: `(u * 0xCCCCCCCD) >> 34`
            optimizer.VirInsn("BINOP", dst="m5", subop="*", args=["u", 0xCCCCCCCD], bits=64),
            optimizer.VirInsn("BINOP", dst="d5", subop=">>", args=["m5", 34], bits=64),
            # u / 7 (Granlund-Montgomery 32-bit overflow add-fixup): `t = (u * 0x24924925) >> 32; (t + ((u - t) >> 1)) >> 2`
            optimizer.VirInsn("BINOP", dst="m7", subop="*", args=["u", 0x24924925], bits=64),
            optimizer.VirInsn("BINOP", dst="t7", subop=">>", args=["m7", 32], bits=64),
            optimizer.VirInsn("BINOP", dst="s7", subop="-", args=["u", "t7"], bits=64),
            optimizer.VirInsn("BINOP", dst="h7", subop=">>", args=["s7", 1], bits=64),
            optimizer.VirInsn("BINOP", dst="a7", subop="+", args=["t7", "h7"], bits=64),
            optimizer.VirInsn("BINOP", dst="d7", subop=">>", args=["a7", 2], bits=64),
            # u / 10: `(u * 0xCCCCCCCD) >> 35`
            optimizer.VirInsn("BINOP", dst="m10", subop="*", args=["u", 0xCCCCCCCD], bits=64),
            optimizer.VirInsn("BINOP", dst="d10", subop=">>", args=["m10", 35], bits=64),
            # u / 100: `(u * 0x51EB851F) >> 37`
            optimizer.VirInsn("BINOP", dst="m100", subop="*", args=["u", 0x51EB851F], bits=64),
            optimizer.VirInsn("BINOP", dst="d100", subop=">>", args=["m100", 37], bits=64),
            # NEGATIVE SOUNDNESS TRAP: unmasked 64-bit `(rdx_0 * 0xAAAAAAAB) >> 33` overflows 2^64 and is NOT `rdx_0 / 3`!
            optimizer.VirInsn("BINOP", dst="bad_m", subop="*", args=["rdx_0", 0xAAAAAAAB], bits=64),
            optimizer.VirInsn("BINOP", dst="bad_d", subop=">>", args=["bad_m", 33], bits=64),
            optimizer.VirInsn("CALL_EXT", dst=None, args=["consume", "d3", "d5", "d7", "d10", "d100", "bad_d"], bits=64),
            optimizer.VirInsn("RET", args=[0], bits=64),
        ]),
    ]
    fn = optimizer.VirFunction("magic_divs", core.Arch.X64, 0x1000, None, None, blocks)
    optimizer.optimize_vir(fn)

    udivs = [i for i in fn.blocks[0].insns if i.op == "INTRINSIC" and i.subop == "udiv_const"]
    divisors = [int(i.args[1]) for i in udivs]
    assert divisors == [3, 5, 7, 10, 100]
    # Unmasked 64-bit `rdx_0 * 0xAAAAAAAB` MUST NOT be mis-recognized as `udiv_const`!
    assert not any(i.args[0] == "rdx_0" for i in udivs)


# ---------------------------------------------------------------------------
# 7. Cascaded `==`/`!=` Chain -> `switch` AST + Constant `SWITCH` SCCP Folding
# ---------------------------------------------------------------------------
def test_v18_cascaded_eq_chain_to_switch_and_const_switch_sccp() -> None:
    blocks = [
        optimizer.VirBlock("B0", [
            optimizer.VirInsn("BR_COND", subop="==", args=["cmd_0", 10, "B_c10", "B_k1"], bits=32),
        ]),
        optimizer.VirBlock("B_k1", [
            # `!=` inverted comparison!
            optimizer.VirInsn("BR_COND", subop="!=", args=["cmd_0", 20, "B_k2", "B_c20_21"], bits=32),
        ]),
        optimizer.VirBlock("B_k2", [
            optimizer.VirInsn("BR_COND", subop="==", args=["cmd_0", 21, "B_c20_21", "B_k3"], bits=32),
        ]),
        optimizer.VirBlock("B_k3", [
            optimizer.VirInsn("BR_COND", subop="==", args=["cmd_0", 30, "B_c30", "B_def"], bits=32),
        ]),
        optimizer.VirBlock("B_c10", [
            optimizer.VirInsn("CALL_EXT", dst=None, args=["do_10"], bits=32),
            optimizer.VirInsn("JMP", args=["B_merge"], bits=32),
        ]),
        optimizer.VirBlock("B_c20_21", [
            optimizer.VirInsn("CALL_EXT", dst=None, args=["do_20_21"], bits=32),
            optimizer.VirInsn("JMP", args=["B_merge"], bits=32),
        ]),
        optimizer.VirBlock("B_c30", [
            optimizer.VirInsn("CALL_EXT", dst=None, args=["do_30"], bits=32),
            optimizer.VirInsn("JMP", args=["B_merge"], bits=32),
        ]),
        optimizer.VirBlock("B_def", [
            optimizer.VirInsn("CALL_EXT", dst=None, args=["do_default"], bits=32),
            optimizer.VirInsn("JMP", args=["B_merge"], bits=32),
        ]),
        optimizer.VirBlock("B_merge", [
            optimizer.VirInsn("RET", args=[0], bits=32),
        ]),
    ]
    fn = optimizer.VirFunction("cascaded_switch", core.Arch.X86, 0x1000, None, None, blocks)
    optimizer.optimize_vir(fn)

    sw_nodes = [nd for nd in fn.structured_ast if nd["kind"] == "switch"]
    assert len(sw_nodes) == 1
    sw = sw_nodes[0]
    assert sw["expr"] == "cmd_0"
    case_val_groups = [c["values"] for c in sw["cases"]]
    assert [10] in case_val_groups
    assert [20, 21] in case_val_groups
    assert [30] in case_val_groups
    assert sw["default"] and sw["default"][-1]["kind"] == "break"

    # Constant `SWITCH` SCCP folding test
    sw_const_blocks = [
        optimizer.VirBlock("B0", [
            optimizer.VirInsn("ASSIGN", dst="k", args=[2], bits=32),
            optimizer.VirInsn("SWITCH", args=["k", "B_d", (1, "B_1"), (2, "B_2"), (3, "B_3")], bits=32),
        ]),
        optimizer.VirBlock("B_1", [optimizer.VirInsn("RET", args=[111], bits=32)]),
        optimizer.VirBlock("B_2", [optimizer.VirInsn("RET", args=[222], bits=32)]),
        optimizer.VirBlock("B_3", [optimizer.VirInsn("RET", args=[333], bits=32)]),
        optimizer.VirBlock("B_d", [optimizer.VirInsn("RET", args=[999], bits=32)]),
    ]
    fn_c = optimizer.VirFunction("const_sw", core.Arch.X86, 0x1000, None, None, sw_const_blocks)
    optimizer.optimize_vir(fn_c)
    assert len(fn_c.blocks) == 1
    assert fn_c.blocks[0].insns[-1].op == "RET" and fn_c.blocks[0].insns[-1].args == [222]


# ---------------------------------------------------------------------------
# 8. End-to-End Keystone + Unicorn x86 32-Bit Jump-Table `switch` Recovery
# ---------------------------------------------------------------------------
def test_v18_keystone_unicorn_x86_jump_table_switch_end_to_end() -> None:
    # Function at 0x401000 (`arg0` at `[esp+4]`, `ecx` = extra param):
    # `switch (arg0)` for `base_case = 100`, 5 cases `100..104` (101 & 103 share target!), jump table at `0x402000`
    c0_rva, c13_rva, c2_rva, c4_rva, def_rva = 0x1040, 0x1060, 0x1080, 0x10A0, 0x10C0
    head_asm = f"""
        mov eax, dword ptr [esp + 4]
        sub eax, 100
        cmp eax, 4
        ja 0x40{def_rva:04X}
        jmp dword ptr [eax * 4 + 0x402000]
    """
    # Include an MBA expression `(ecx | 0x11) + (ecx & 0x11)` (= `ecx + 0x11`) inside case 100!
    c0_asm = """
        mov eax, ecx
        mov edx, ecx
        or eax, 0x11
        and edx, 0x11
        add eax, edx
        ret
    """
    c13_asm = "lea eax, [ecx * 2 + 7]; ret"
    c2_asm = "mov eax, ecx; xor eax, 0x5A5A; ret"
    c4_asm = "mov eax, 0xCAFE; sub eax, ecx; ret"
    def_asm = "mov eax, 0xDEAD; ret"

    text_buf = bytearray(0x200)
    for rva_off, src in (
        (0x1000, head_asm),
        (c0_rva, c0_asm),
        (c13_rva, c13_asm),
        (c2_rva, c2_asm),
        (c4_rva, c4_asm),
        (def_rva, def_asm),
    ):
        enc = _asm(src, 0x400000 + rva_off, x64=False)
        text_buf[rva_off - 0x1000 : rva_off - 0x1000 + len(enc)] = enc

    # Jump table in `.data` at VA `0x402000` (5 entries for cases 100, 101, 102, 103, 104)
    jt_bytes = struct.pack(
        "<5I",
        0x400000 + c0_rva,
        0x400000 + c13_rva,
        0x400000 + c2_rva,
        0x400000 + c13_rva,
        0x400000 + c4_rva,
    )
    pe_bytes = _build_pe_bytes(arch_x64=False, text_code=bytes(text_buf), data_bytes=jt_bytes)

    with tempfile.TemporaryDirectory() as td:
        pe_p = Path(td) / "x86_switch.exe"
        pe_p.write_bytes(pe_bytes)
        rep = mutation.deobfuscate_mutated_function(pe_p, 0x1000, func_name="x86_jt_switch")
        # Also verify `typed_c=True, de_ssa=True` kwargs run cleanly
        rep_typed = mutation.deobfuscate_mutated_function(pe_p, 0x1000, typed_c=True, de_ssa=True)
        assert "typed_pseudo_c" in rep_typed and "reconstructed_structs" in rep_typed

    assert rep["fidelity"] == "mutation_ssa_complete"
    stats = rep["deobfuscation_stats"]
    assert stats["jump_tables_recovered"] == 1
    assert stats["switch_cases_recovered"] == 5

    vir_fn: optimizer.VirFunction = rep["_vir_fn"]
    assert any(i.op == "SWITCH" for b in vir_fn.blocks for i in b.insns)
    sw_nodes = [nd for nd in vir_fn.structured_ast if nd["kind"] == "switch"]
    assert len(sw_nodes) == 1
    grouped_vals = [sorted(c["values"]) for c in sw_nodes[0]["cases"]]
    assert [100] in grouped_vals and [101, 103] in grouped_vals and [102] in grouped_vals and [104] in grouped_vals

    # Bit-exact semantic equivalence across 16 test vectors against Unicorn x86 CPU execution!
    for arg0 in (0, 1, 99, 100, 101, 102, 103, 104, 105, 255, 0x80000000, 0xFFFFFFFF):
        for ecx_v in (0x1234, 0x7F):
            uc_ret = _emu_x86_pe(bytes(text_buf), jt_bytes, 0x401000, ecx=ecx_v, arg0=arg0)
            ir_ret = _eval_vir_fn(vir_fn, {"arg0_0": arg0, "ecx_0": ecx_v, "ecx": ecx_v})
            assert ir_ret == uc_ret, f"Mismatch at arg0={arg0:#x}, ecx={ecx_v:#x}: IR={ir_ret:#x} vs UC={uc_ret:#x}"


# ---------------------------------------------------------------------------
# 9. End-to-End Keystone + Unicorn x64 RIP-Relative Jump-Table `switch` Recovery
# ---------------------------------------------------------------------------
def test_v18_keystone_unicorn_x64_rip_relative_jump_table_switch_end_to_end() -> None:
    # MSVC x64 style: ImageBase = `0x140000000`, `rcx` (32-bit `ecx`) = switch key (`base_case = 10`, cases `10..13`),
    # `rdx` = second operand; `.data` at RVA `0x2000` stores 32-bit RVAs!
    # Notice `movsxd rax, dword ptr [r8 + rcx*4 + 0x2000]` + `add rax, r8` + `jmp rax`
    c10_rva, c11_rva, c12_rva, c13_rva, def_rva = 0x1050, 0x1070, 0x1090, 0x10B0, 0x10D0
    head_asm = f"""
        sub ecx, 10
        cmp ecx, 3
        ja 0x14000{def_rva:04X}
        lea r8, [rip - 0x1013]
        movsxd rax, dword ptr [r8 + rcx * 4 + 0x2000]
        add rax, r8
        jmp rax
    """
    # Verify exact RIP displacement of `lea r8, [rip - ...]` so `r8 == 0x140000000` (ImageBase)!
    probe_prefix = _asm(f"sub ecx, 10; cmp ecx, 3; ja 0x14000{def_rva:04X}", 0x140001000, x64=True)
    lea_end_rva = 0x1000 + len(probe_prefix) + 7  # `lea r8, [rip + disp32]` is 7 bytes (`4C 8D 05 <disp32>`)
    head_asm = f"""
        sub ecx, 10
        cmp ecx, 3
        ja 0x14000{def_rva:04X}
        lea r8, [rip - 0x{lea_end_rva:X}]
        movsxd rax, dword ptr [r8 + rcx * 4 + 0x2000]
        add rax, r8
        jmp rax
    """
    c10_asm = "lea rax, [rdx + 0x100]; ret"
    c11_asm = "mov rax, rdx; shl rax, 2; xor rax, 0x33; ret"
    c12_asm = "mov rax, rdx; imul rax, rax, 3; ret"
    c13_asm = "mov rax, 0x9999; sub rax, rdx; ret"
    def_asm = "mov rax, 0xBEEF; ret"

    text_buf = bytearray(0x200)
    for rva_off, src in (
        (0x1000, head_asm),
        (c10_rva, c10_asm),
        (c11_rva, c11_asm),
        (c12_rva, c12_asm),
        (c13_rva, c13_asm),
        (def_rva, def_asm),
    ):
        enc = _asm(src, 0x140000000 + rva_off, x64=True)
        text_buf[rva_off - 0x1000 : rva_off - 0x1000 + len(enc)] = enc

    # 4-entry 32-bit RVA table at `.data` RVA `0x2000`
    jt_bytes = struct.pack("<4i", c10_rva, c11_rva, c12_rva, c13_rva)
    pe_bytes = _build_pe_bytes(arch_x64=True, text_code=bytes(text_buf), data_bytes=jt_bytes)

    with tempfile.TemporaryDirectory() as td:
        pe_p = Path(td) / "x64_switch.exe"
        pe_p.write_bytes(pe_bytes)
        rep = mutation.deobfuscate_mutated_function(pe_p, 0x1000, func_name="x64_jt_switch")

    assert rep["fidelity"] == "mutation_ssa_complete"
    stats = rep["deobfuscation_stats"]
    assert stats["jump_tables_recovered"] == 1
    assert stats["switch_cases_recovered"] == 4

    vir_fn: optimizer.VirFunction = rep["_vir_fn"]
    assert any(i.op == "SWITCH" for b in vir_fn.blocks for i in b.insns)
    sw_nodes = [nd for nd in vir_fn.structured_ast if nd["kind"] == "switch"]
    assert len(sw_nodes) == 1
    case_vals = sorted(v for c in sw_nodes[0]["cases"] for v in c["values"])
    assert case_vals == [10, 11, 12, 13]

    # Bit-exact 64-bit semantic equivalence across 16 `(rcx, rdx)` inputs against Unicorn x64 CPU execution!
    for rcx_v in (0, 5, 9, 10, 11, 12, 13, 14, 100, 0xFFFFFFFF):
        for rdx_v in (0x25, 0x1004):
            uc_ret = _emu_x64_pe(bytes(text_buf), jt_bytes, 0x140001000, rcx=rcx_v, rdx=rdx_v)
            ir_ret = _eval_vir_fn(vir_fn, {"rcx_0": rcx_v, "rcx": rcx_v, "rdx_0": rdx_v, "rdx": rdx_v})
            assert ir_ret == uc_ret, f"Mismatch at rcx={rcx_v:#x}, rdx={rdx_v:#x}: IR={ir_ret:#x} vs UC={uc_ret:#x}"
