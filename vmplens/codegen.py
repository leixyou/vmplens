"""Dual-Backend Decompiler: Structured Pseudo-C & Keystone Native x86/x64 Recompiler (v1.2 — Module E3).

Lowers an SSA-optimized ``optimizer.VirFunction`` to two complementary outputs:

  1. **Backend A — Structured Pseudo-C (`emit_pseudo_c`)**: Performs single-use
     expression inlining, infers function prototypes (``__thiscall`` / ``__fastcall``),
     annotates cryptographic barriers and fidelity metrics, and emits clean C code.
  2. **Backend B — Native x86/x64 Recompiler & `.devirt` PE Builder
     (`compile_vir_to_native` + `build_devirt_pe`)**: Eliminates SSA ``PHI`` nodes,
     lowers ``VirFunction`` to frame-pointer Intel x86/x64 assembly, assembles machine
     code via ``keystone-engine``, and writes a standalone ``.devirt`` PE copy (never
     mutating the input PE) with ``callsite_rva`` trampolines ready for IDA / Ghidra F5.
"""

from __future__ import annotations

from collections import Counter
from pathlib import Path
import re
import struct
import time
from typing import Any

from . import core, devirt, emulate, namer, optimizer, semantics


def keystone_available() -> bool:
    try:
        import keystone  # noqa: F401
        return True
    except Exception:
        return False


_BR_COND_JCC_MAP: dict[str, str] = {
    "==": "je",
    "!=": "jne",
    "<u": "jb",
    "<=u": "jbe",
    ">u": "ja",
    ">=u": "jae",
    "<s": "jl",
    "<=s": "jle",
    ">s": "jg",
    ">=s": "jge",
}


# ---------------------------------------------------------------------------
# Backend A: Structured Pseudo-C Emitter
# ---------------------------------------------------------------------------
def _collect_entry_params(fn: optimizer.VirFunction) -> list[tuple[str, str]]:
    """Infer ordered `(c_type, var_name)` parameters from live `*_0` entry variables."""
    used: set[str] = set()
    for b in fn.blocks:
        for ins in b.insns:
            for u in ins.uses():
                if u.endswith("_0"):
                    used.add(u)
    ptr_t = "uint64_t" if fn.arch is core.Arch.X64 else "uint32_t"
    canon_order = (
        ["rcx_0", "rdx_0", "r8_0", "r9_0", "rax_0", "rbx_0", "rsi_0", "rdi_0"]
        if fn.arch is core.Arch.X64
        else ["ecx_0", "edx_0", "arg0_0", "arg1_0", "eax_0", "ebx_0", "esi_0", "edi_0"]
    )
    params: list[tuple[str, str]] = []
    for cand in canon_order:
        if cand in used:
            params.append((ptr_t, cand))
            used.discard(cand)
    for extra in sorted(used):
        params.append((ptr_t, extra))
    return params


def emit_pseudo_c(fn: optimizer.VirFunction) -> str:
    """Render an optimized ``VirFunction`` as human-readable structured C pseudocode."""
    bmap = fn.block_map()
    ret_t = "uint64_t" if fn.arch is core.Arch.X64 else "uint32_t"
    params = _collect_entry_params(fn)
    param_names = {nm for _, nm in params}

    cc = (
        "__fastcall"
        if fn.arch is core.Arch.X64
        else ("__thiscall" if any(nm == "ecx_0" for _, nm in params) else ("__stdcall" if fn.ret_pop_bytes > 0 else "__cdecl"))
    )
    sig_args = ", ".join(f"{t} {n}" for t, n in params) if params else "void"

    # Count uses across the entire function for safe single-use expression inlining
    use_counts: Counter[str] = Counter()
    for b in fn.blocks:
        for ins in b.insns:
            for u in ins.uses():
                use_counts[u] += 1

    # Map inlineable single-use pure instructions per block
    inline_expr: dict[str, str] = {}
    declared_locals: list[str] = []
    seen_locals: set[str] = set()

    sp_base_lbl = "rsp_0" if fn.arch is core.Arch.X64 else "esp_0"
    synth_sp_lo = emulate.INITIAL_SP_VA - 0x4000
    synth_sp_hi = emulate.INITIAL_SP_VA + 0x0400
    saw_synth_vsp = False

    def _fmt_op(x: Any, *, in_addr: bool = False) -> str:
        nonlocal saw_synth_vsp
        if isinstance(x, int):
            if in_addr and synth_sp_lo <= x < synth_sp_hi:
                saw_synth_vsp = True
                delta = x - emulate.INITIAL_SP_VA
                if delta == 0:
                    return sp_base_lbl
                return f"({sp_base_lbl} + 0x{delta:X})" if delta > 0 else f"({sp_base_lbl} - 0x{-delta:X})"
            return f"0x{x:X}" if x > 9 or x < 0 else str(x)
        s = str(x)
        return inline_expr.get(s, s)

    # Collect variables that transitively feed a LOAD/STORE memory pointer
    addr_vars: set[str] = set()
    for b in fn.blocks:
        for ins in b.insns:
            if ins.op in ("LOAD", "STORE") and ins.args and isinstance(ins.args[0], str):
                addr_vars.add(ins.args[0])
    for _ in range(4):
        added = False
        for b in fn.blocks:
            for ins in b.insns:
                if ins.dst and ins.dst in addr_vars and ins.op in ("ASSIGN", "BINOP", "UNOP"):
                    for u in ins.uses():
                        if u not in addr_vars:
                            addr_vars.add(u)
                            added = True
        if not added:
            break

    # Precompute exact `(block_id, insn_idx)` use sites so we ONLY inline a `LOAD` when its
    # unique use is in the SAME basic block with ZERO intervening `STORE`/`CALL_EXT`/`CALL_VMT`!
    use_sites: dict[str, list[tuple[str, int]]] = {}
    for b in fn.blocks:
        for i_idx, ins in enumerate(b.insns):
            for u in ins.uses():
                use_sites.setdefault(u, []).append((b.block_id, i_idx))

    for b in fn.blocks:
        for i_idx, ins in enumerate(b.insns):
            if not ins.dst:
                continue
            can_inline = (
                use_counts[ins.dst] == 1
                and ins.op in ("ASSIGN", "UNOP", "BINOP", "LOAD")
            )
            if can_inline and ins.op == "LOAD":
                sites = use_sites.get(ins.dst) or []
                if len(sites) != 1 or sites[0][0] != b.block_id or sites[0][1] <= i_idx:
                    can_inline = False
                else:
                    u_idx = sites[0][1]
                    if any(
                        mid.op in ("STORE", "CALL_EXT", "CALL_VMT")
                        for mid in b.insns[i_idx + 1 : u_idx]
                    ):
                        can_inline = False
            is_addr_def = ins.dst in addr_vars
            if can_inline:
                if ins.op == "ASSIGN":
                    inline_expr[ins.dst] = _fmt_op(ins.args[0], in_addr=is_addr_def)
                elif ins.op == "UNOP":
                    op_s = "-" if ins.subop == "neg" else "~"
                    inline_expr[ins.dst] = f"({op_s}{_fmt_op(ins.args[0], in_addr=is_addr_def)})"
                elif ins.op == "BINOP":
                    inline_expr[ins.dst] = f"({_fmt_op(ins.args[0], in_addr=is_addr_def)} {ins.subop} {_fmt_op(ins.args[1], in_addr=is_addr_def)})"
                elif ins.op == "LOAD":
                    inline_expr[ins.dst] = f"(*(uint{ins.bits}_t*)({_fmt_op(ins.args[0], in_addr=True)}))"
            else:
                if ins.dst not in param_names and ins.dst not in seen_locals:
                    seen_locals.add(ins.dst)
                    declared_locals.append(ins.dst)

    lines: list[str] = [
        f"// VMPLens Decompiled Function: {fn.name}",
        f"// VM_ENTER: 0x{fn.vm_enter_rva:X}"
        + (f"  Callsite: 0x{fn.callsite_rva:X}" if fn.callsite_rva is not None else "")
        + (f"  Key: 0x{fn.pushed_key:08X}" if fn.pushed_key is not None else ""),
        f"// Fidelity: {fn.fidelity}  IR Reduction: {fn.initial_ir_insns} -> {fn.optimized_ir_insns} insns ({fn.reduction_ratio * 100:.1f}% removed)",
    ]
    if fn.crypto_signals:
        lines.append(f"// [CRYPTO_BARRIER_DETECTED]: {', '.join(fn.crypto_signals)}")
    if fn.divergence_alerts:
        lines.append(f"// [WARNING] Anti-emulation divergence alerts: {fn.divergence_alerts}")
    if saw_synth_vsp:
        lines.append(f"// [NOTE] {sp_base_lbl}-relative accesses denote VM virtual-stack / VReg spills (not image RVA or SMC)")

    lines.append(f"{ret_t} {cc} {fn.name}({sig_args}) {{")
    if declared_locals:
        lines.append(f"    {ret_t} {', '.join(declared_locals)};")

    def _emit_block_insns(bid: str, indent: int) -> None:
        pad = "    " * indent
        blk = bmap.get(bid)
        if blk is None:
            return
        if blk.exploration_mode == "forced_predicate":
            lines.append(f"{pad}/* [forced_predicate branch] */")
        for ins in blk.insns:
            if ins.op in ("JMP", "BR_COND"):
                continue
            if ins.dst and ins.dst in inline_expr:
                continue
            if ins.op == "PHI" and ins.dst:
                pairs = ", ".join(f"{p}:{_fmt_op(v)}" for p, v in ins.args)
                lines.append(f"{pad}{ins.dst} = /* phi({pairs}) */ {_fmt_op(ins.args[0][1]) if ins.args else 0};")
            elif ins.op == "ASSIGN" and ins.dst:
                lines.append(f"{pad}{ins.dst} = {_fmt_op(ins.args[0], in_addr=(ins.dst in addr_vars))};")
            elif ins.op == "UNOP" and ins.dst:
                op_s = "-" if ins.subop == "neg" else "~"
                lines.append(f"{pad}{ins.dst} = {op_s}{_fmt_op(ins.args[0], in_addr=(ins.dst in addr_vars))};")
            elif ins.op == "BINOP" and ins.dst:
                in_a = ins.dst in addr_vars
                lines.append(f"{pad}{ins.dst} = {_fmt_op(ins.args[0], in_addr=in_a)} {ins.subop} {_fmt_op(ins.args[1], in_addr=in_a)};")
            elif ins.op == "LOAD" and ins.dst:
                lines.append(f"{pad}{ins.dst} = *(uint{ins.bits}_t*)({_fmt_op(ins.args[0], in_addr=True)});")
            elif ins.op == "STORE":
                lines.append(f"{pad}*(uint{ins.bits}_t*)({_fmt_op(ins.args[0], in_addr=True)}) = {_fmt_op(ins.args[1])};")
            elif ins.op == "CALL_EXT":
                api_s = str(ins.args[0]).replace("!", "__").replace(".", "_")
                c_args = ", ".join(_fmt_op(a) for a in ins.args[1:])
                lhs = f"{ins.dst} = " if (ins.dst and use_counts[ins.dst] > 0) else ""
                lines.append(f"{pad}{lhs}{api_s}({c_args}); // {ins.args[0]}")
            elif ins.op == "CALL_VMT":
                lhs = f"{ins.dst} = " if (ins.dst and use_counts[ins.dst] > 0) else ""
                lines.append(f"{pad}{lhs}vmt_call({_fmt_op(ins.args[0])}, {_fmt_op(ins.args[1])});")
            elif ins.op == "RET":
                rv = _fmt_op(ins.args[0]) if ins.args else "0"
                lines.append(f"{pad}return {rv};")

    # Collect every `goto` target inside `structured_ast` so we emit matching `L_<bid>:` labels!
    goto_targets: set[str] = set()

    def _scan_gotos(nodes: list[dict[str, Any]]) -> None:
        for nd in nodes:
            k = nd.get("kind")
            if k == "goto" and nd.get("target"):
                goto_targets.add(str(nd["target"]))
            elif k in ("while", "do_while"):
                _scan_gotos(nd.get("body") or [])
            elif k == "if":
                _scan_gotos(nd.get("then") or [])
                _scan_gotos(nd.get("else") or [])

    if fn.structured_ast:
        _scan_gotos(fn.structured_ast)
    emitted_labels: set[str] = set()

    def _maybe_label(bid: str | None) -> None:
        if bid and bid in goto_targets and bid not in emitted_labels:
            emitted_labels.add(bid)
            lines.append(f"L_{bid}:")

    def _block_has_emitted_insns(bid: str | None) -> bool:
        if not bid or bid not in bmap:
            return False
        for ins in bmap[bid].insns:
            if ins.op in ("JMP", "BR_COND"):
                continue
            if ins.dst and ins.dst in inline_expr:
                continue
            return True
        return False

    def _fmt_cond(lhs_v: Any, op_raw: str, rhs_v: Any, cond_bits: int | None = None) -> str:
        op = optimizer.normalize_rel_op(op_raw)
        lhs_s = _fmt_op(lhs_v)
        rhs_s = _fmt_op(rhs_v)
        if op in ("<s", "<=s", ">s", ">=s"):
            w = cond_bits if cond_bits in (8, 16, 32, 64) else fn.word_bits
            return f"((int{w}_t){lhs_s}) {op[:-1]} ((int{w}_t){rhs_s})"
        if op in ("<u", "<=u", ">u", ">=u"):
            return f"{lhs_s} {op[:-1]} {rhs_s}"
        return f"{lhs_s} {op} {rhs_s}"

    def _emit_ast(nodes: list[dict[str, Any]], indent: int) -> None:
        pad = "    " * indent
        for nd in nodes:
            kind = nd["kind"]
            c_bits = int(nd.get("bits") or fn.word_bits)
            if kind == "block":
                _maybe_label(nd.get("block_id"))
                _emit_block_insns(nd["block_id"], indent)
            elif kind == "goto":
                lines.append(f"{pad}goto L_{nd['target']};")
            elif kind == "do_while":
                _maybe_label(nd.get("block_id"))
                cond_s = _fmt_cond(nd["lhs"], nd["op"], nd["rhs"], c_bits)
                lines.append(f"{pad}do {{")
                _emit_ast(nd.get("body") or [], indent + 1)
                lines.append(f"{pad}}} while ({cond_s});")
            elif kind == "while":
                _maybe_label(nd.get("block_id"))
                cond_s = _fmt_cond(nd["lhs"], nd["op"], nd["rhs"], c_bits)
                hdr_bid = nd.get("header_block_id")
                if hdr_bid and _block_has_emitted_insns(hdr_bid):
                    inv_op = optimizer.negate_rel_op(nd["op"])
                    break_cond = _fmt_cond(nd["lhs"], inv_op, nd["rhs"], c_bits)
                    lines.append(f"{pad}while (1) {{")
                    _emit_block_insns(hdr_bid, indent + 1)
                    lines.append(f"{pad}    if ({break_cond}) break;")
                    _emit_ast(nd.get("body") or [], indent + 1)
                    lines.append(f"{pad}}}")
                else:
                    lines.append(f"{pad}while ({cond_s}) {{")
                    _emit_ast(nd.get("body") or [], indent + 1)
                    lines.append(f"{pad}}}")
            elif kind == "if":
                _maybe_label(nd.get("block_id"))
                cond_s = _fmt_cond(nd["lhs"], nd["op"], nd["rhs"], c_bits)
                lines.append(f"{pad}if ({cond_s}) {{")
                _emit_ast(nd["then"], indent + 1)
                if nd["else"]:
                    lines.append(f"{pad}}} else {{")
                    _emit_ast(nd["else"], indent + 1)
                lines.append(f"{pad}}}")

    if fn.structured_ast:
        _emit_ast(fn.structured_ast, 1)
        for missing_lbl in sorted(goto_targets - emitted_labels):
            lines.append(f"L_{missing_lbl}:")
            _emit_block_insns(missing_lbl, 1)
    else:
        for b in fn.blocks:
            lines.append(f"L_{b.block_id}:")
            _emit_block_insns(b.block_id, 1)
            if b.insns:
                last_raw = b.insns[-1]
                if last_raw.op == "BR_COND" and len(last_raw.args) >= 4:
                    c_s = _fmt_cond(last_raw.args[0], last_raw.subop, last_raw.args[1], last_raw.bits)
                    lines.append(f"    if ({c_s}) goto L_{last_raw.args[2]}; else goto L_{last_raw.args[3]};")
                elif last_raw.op == "JMP" and last_raw.args:
                    lines.append(f"    goto L_{last_raw.args[0]};")

    lines.append("}")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Backend B: Keystone Native x86/x64 Recompiler & `.devirt` PE Builder
# ---------------------------------------------------------------------------
def compile_vir_to_native(
    fn: optimizer.VirFunction,
    func_va: int = 0x10000000,
) -> dict[str, Any]:
    """Lower ``fn`` into clean frame-pointer x86/x64 assembly and assemble via ``keystone``."""
    is_64 = fn.arch is core.Arch.X64
    word_bytes = 8 if is_64 else 4
    ptr_kw = "qword ptr" if is_64 else "dword ptr"
    bp = "rbp" if is_64 else "ebp"
    sp = "rsp" if is_64 else "esp"
    acc = "rax" if is_64 else "eax"
    tmp = "rdx" if is_64 else "edx"
    cnt = "rcx" if is_64 else "ecx"

    # Clone block instructions and perform parallel PHI elimination with critical-edge splitting
    block_order: list[str] = [b.block_id for b in fn.blocks]
    block_insns: dict[str, list[optimizer.VirInsn]] = {
        b.block_id: [
            optimizer.VirInsn(i.op, i.dst, i.subop, list(i.args), i.bits, i.comment)
            for i in b.insns
        ]
        for b in fn.blocks
    }
    entry_phi_inits: list[tuple[str, Any, int]] = []
    # edge_copies[(pred_bid, succ_bid)] = [(phi_dst, val_p, phi_bits), ...]
    edge_copies: dict[tuple[str, str], list[tuple[str, Any, int]]] = {}
    for b in fn.blocks:
        cur_list = block_insns[b.block_id]
        phis = [i for i in cur_list if i.op == "PHI"]
        if not phis:
            continue
        block_insns[b.block_id] = [i for i in cur_list if i.op != "PHI"]
        for phi in phis:
            if not phi.dst:
                continue
            for pred_bid, val_p in phi.args:
                if pred_bid == "__entry__":
                    entry_phi_inits.append((phi.dst, val_p, phi.bits))
                elif pred_bid in block_insns:
                    edge_copies.setdefault((pred_bid, b.block_id), []).append((phi.dst, val_p, phi.bits))

    def _make_parallel_copy_insns(copies: list[tuple[str, Any, int]]) -> list[optimizer.VirInsn]:
        """Lower parallel `(dst, src)` assignments without clobbering cyclic swaps (`a, b = b, a`)."""
        non_self = [(d, s, bits) for d, s, bits in copies if d != s]
        if not non_self:
            return []
        if len(non_self) == 1:
            d, s, bits = non_self[0]
            return [optimizer.VirInsn("ASSIGN", dst=d, args=[s], bits=bits)]
        # Stage through dedicated temporary scratch slots so every parallel copy reads pre-edge values!
        staged: list[optimizer.VirInsn] = []
        commit: list[optimizer.VirInsn] = []
        for idx_c, (d, s, bits) in enumerate(non_self):
            tmp_v = f"__phi_tmp_{idx_c}"
            staged.append(optimizer.VirInsn("ASSIGN", dst=tmp_v, args=[s], bits=bits))
            commit.append(optimizer.VirInsn("ASSIGN", dst=d, args=[tmp_v], bits=bits))
        return staged + commit

    edge_split_seq = 0
    for (pred_bid, succ_bid), copies in edge_copies.items():
        copy_insns = _make_parallel_copy_insns(copies)
        if not copy_insns:
            continue
        p_list = block_insns[pred_bid]
        last_p = p_list[-1] if p_list else None
        if last_p is not None and last_p.op == "BR_COND":
            # Split critical edge: route the matching BR_COND arm(s) through a dedicated trampoline block!
            edge_split_seq += 1
            split_bid = f"edge_{pred_bid}_to_{succ_bid}_{edge_split_seq}"
            block_insns[split_bid] = [
                *copy_insns,
                optimizer.VirInsn("JMP", dst=None, args=[succ_bid], bits=fn.word_bits),
            ]
            block_order.append(split_bid)
            if str(last_p.args[2]) == succ_bid:
                last_p.args[2] = split_bid
            if str(last_p.args[3]) == succ_bid:
                last_p.args[3] = split_bid
        elif last_p is not None and last_p.op in ("JMP", "RET"):
            p_list[-1:-1] = copy_insns
        else:
            p_list.extend(copy_insns)

    # Collect all variables needing stack frame slots (`[ebp/rbp - off]`)
    all_vars: set[str] = set()
    for dst_e, val_e, _bits_e in entry_phi_inits:
        all_vars.add(dst_e)
        if isinstance(val_e, str):
            all_vars.add(val_e)
    for ins_list in block_insns.values():
        for ins in ins_list:
            if ins.dst:
                all_vars.add(ins.dst)
            all_vars |= ins.uses()

    # Saved callee-saved registers occupy `[bp - word_bytes .. bp - 3*word_bytes]`
    saved_regs = ["rbx", "rsi", "rdi"] if is_64 else ["ebx", "esi", "edi"]
    base_off = len(saved_regs) * word_bytes
    slot_off: dict[str, int] = {}
    for idx, v_nm in enumerate(sorted(all_vars)):
        slot_off[v_nm] = base_off + (idx + 1) * word_bytes

    local_bytes = len(slot_off) * word_bytes
    if is_64:
        # Win64 ABI: at entry RSP % 16 == 8; `push rbp` makes RSP % 16 == 0.
        # Ensure `(base_off + frame_alloc) % 16 == 0` so RSP % 16 == 0 at every `call`!
        total_after_rbp = ((base_off + local_bytes + 15) // 16) * 16
        frame_alloc = total_after_rbp - base_off
    else:
        frame_alloc = ((local_bytes + 15) // 16) * 16

    asm_lines: list[str] = [
        f"push {bp}",
        f"mov {bp}, {sp}",
    ]
    for sr in saved_regs:
        asm_lines.append(f"push {sr}")
    if frame_alloc > 0:
        asm_lines.append(f"sub {sp}, 0x{frame_alloc:X}")

    # Spill live entry registers (`ecx_0`, `edx_0`, `arg0_0`, etc.) into their dedicated frame slots!
    entry_reg_map = (
        {
            "rax_0": "rax", "rbx_0": "rbx", "rcx_0": "rcx", "rdx_0": "rdx",
            "rsi_0": "rsi", "rdi_0": "rdi", "r8_0": "r8", "r9_0": "r9",
            "r10_0": "r10", "r11_0": "r11",
        }
        if is_64
        else {
            "eax_0": "eax", "ebx_0": "ebx", "ecx_0": "ecx", "edx_0": "edx",
            "esi_0": "esi", "edi_0": "edi",
        }
    )
    for v_nm, phys_r in entry_reg_map.items():
        if v_nm in slot_off:
            asm_lines.append(f"mov {ptr_kw} [{bp} - 0x{slot_off[v_nm]:X}], {phys_r}")
    if not is_64:
        for arg_idx, arg_nm in enumerate(("arg0_0", "arg1_0", "arg2_0", "arg3_0")):
            if arg_nm in slot_off:
                caller_disp = 8 + arg_idx * 4
                asm_lines.append(f"mov eax, dword ptr [ebp + 0x{caller_disp:X}]")
                asm_lines.append(f"mov dword ptr [ebp - 0x{slot_off[arg_nm]:X}], eax")

    def _emit_load_op(reg: str, op_v: Any) -> None:
        if isinstance(op_v, int):
            mask = 0xFFFFFFFFFFFFFFFF if is_64 else 0xFFFFFFFF
            uv = op_v & mask
            if is_64 and uv > 0x7FFFFFFF:
                asm_lines.append(f"movabs {reg}, 0x{uv:X}")
            else:
                asm_lines.append(f"mov {reg}, 0x{uv:X}")
        else:
            off_v = slot_off.get(str(op_v))
            if off_v is not None:
                asm_lines.append(f"mov {reg}, {ptr_kw} [{bp} - 0x{off_v:X}]")
            else:
                asm_lines.append(f"xor {reg}, {reg}")

    def _emit_store_var(var_nm: str, reg: str) -> None:
        off_v = slot_off[var_nm]
        asm_lines.append(f"mov {ptr_kw} [{bp} - 0x{off_v:X}], {reg}")

    # Initialize entry-block loop PHIs before entering `L_B0`
    for init_ins in _make_parallel_copy_insns(entry_phi_inits):
        if init_ins.dst:
            _emit_load_op(acc, init_ins.args[0])
            _emit_store_var(init_ins.dst, acc)

    va_comment_re = re.compile(r"\bva=(0x[0-9a-fA-F]+)\b")
    unresolved_ext_calls: list[str] = []

    for bid in block_order:
        asm_lines.append(f"L_{bid}:")
        for ins in block_insns[bid]:
            if ins.op == "ASSIGN" and ins.dst:
                _emit_load_op(acc, ins.args[0])
                _emit_store_var(ins.dst, acc)
            elif ins.op == "UNOP" and ins.dst:
                _emit_load_op(acc, ins.args[0])
                r_op = "eax" if (is_64 and ins.bits <= 32) else acc
                asm_lines.append(f"{'neg' if ins.subop == 'neg' else 'not'} {r_op}")
                if ins.bits == 8:
                    asm_lines.append("and eax, 0xFF")
                elif ins.bits == 16:
                    asm_lines.append("and eax, 0xFFFF")
                _emit_store_var(ins.dst, acc)
            elif ins.op == "BINOP" and ins.dst:
                _emit_load_op(acc, ins.args[0])
                use_32 = is_64 and ins.bits <= 32
                ra = "eax" if use_32 else acc
                rt = "edx" if use_32 else tmp
                if ins.subop in ("<<", ">>"):
                    mn_s = "shl" if ins.subop == "<<" else "shr"
                    if isinstance(ins.args[1], int):
                        asm_lines.append(f"{mn_s} {ra}, {ins.args[1] & 31 if not is_64 or use_32 else ins.args[1] & 63}")
                    else:
                        _emit_load_op(cnt, ins.args[1])
                        asm_lines.append(f"{mn_s} {ra}, cl")
                else:
                    mn_map = {"+": "add", "-": "sub", "*": "imul", "^": "xor", "&": "and", "|": "or"}
                    mn_b = mn_map.get(ins.subop, "add")
                    _emit_load_op(tmp, ins.args[1])
                    asm_lines.append(f"{mn_b} {ra}, {rt}")
                if ins.bits == 8:
                    asm_lines.append("and eax, 0xFF")
                elif ins.bits == 16:
                    asm_lines.append("and eax, 0xFFFF")
                _emit_store_var(ins.dst, acc)
            elif ins.op == "LOAD" and ins.dst:
                _emit_load_op(cnt, ins.args[0])
                if ins.bits == 8:
                    asm_lines.append(f"movzx {'eax' if is_64 else acc}, byte ptr [{cnt}]")
                elif ins.bits == 16:
                    asm_lines.append(f"movzx {'eax' if is_64 else acc}, word ptr [{cnt}]")
                elif ins.bits == 32:
                    asm_lines.append(f"mov eax, dword ptr [{cnt}]")
                else:
                    asm_lines.append(f"mov rax, qword ptr [{cnt}]")
                _emit_store_var(ins.dst, acc)
            elif ins.op == "STORE":
                _emit_load_op(cnt, ins.args[0])
                _emit_load_op(acc, ins.args[1])
                if ins.bits == 8:
                    asm_lines.append(f"mov byte ptr [{cnt}], al")
                elif ins.bits == 16:
                    asm_lines.append(f"mov word ptr [{cnt}], ax")
                elif ins.bits == 32:
                    asm_lines.append(f"mov dword ptr [{cnt}], eax")
                else:
                    asm_lines.append(f"mov qword ptr [{cnt}], rax")
            elif ins.op == "CALL_VMT":
                _emit_load_op(cnt, ins.args[0])
                asm_lines.append(f"mov {acc}, {ptr_kw} [{cnt}]")
                if isinstance(ins.args[1], int):
                    if is_64:
                        asm_lines.append("sub rsp, 0x20")
                    asm_lines.append(f"call {ptr_kw} [{acc} + 0x{ins.args[1]:X}]")
                    if is_64:
                        asm_lines.append("add rsp, 0x20")
                else:
                    _emit_load_op(tmp, ins.args[1])
                    asm_lines.append(f"add {acc}, {tmp}")
                    if is_64:
                        asm_lines.append("sub rsp, 0x20")
                    asm_lines.append(f"call {ptr_kw} [{acc}]")
                    if is_64:
                        asm_lines.append("add rsp, 0x20")
                if ins.dst:
                    _emit_store_var(ins.dst, acc)
            elif ins.op == "CALL_EXT":
                api_str = str(ins.args[0])
                c_args = ins.args[1:]
                ext_va: int | None = None
                if api_str.startswith("ext_0x"):
                    ext_va = int(api_str[4:], 16)
                elif api_str.startswith("0x"):
                    ext_va = int(api_str, 16)
                else:
                    m_va = va_comment_re.search(ins.comment or "")
                    if m_va:
                        ext_va = int(m_va.group(1), 16)
                if ext_va is not None:
                    if is_64:
                        extra_args = c_args[4:]
                        call_stack = ((32 + len(extra_args) * 8 + 15) // 16) * 16
                        asm_lines.append(f"sub rsp, 0x{call_stack:X}")
                        for ex_i, ex_op in enumerate(extra_args):
                            _emit_load_op("rax", ex_op)
                            asm_lines.append(f"mov qword ptr [rsp + 0x{0x20 + ex_i * 8:X}], rax")
                        abi_regs = ["rcx", "rdx", "r8", "r9"]
                        for r_abi, a_op in zip(abi_regs, c_args[:4]):
                            _emit_load_op(r_abi, a_op)
                        asm_lines.append(f"movabs rax, 0x{ext_va:X}")
                        asm_lines.append("call rax")
                        asm_lines.append(f"add rsp, 0x{call_stack:X}")
                    else:
                        for a_op in reversed(c_args):
                            _emit_load_op("eax", a_op)
                            asm_lines.append("push eax")
                        asm_lines.append(f"mov eax, 0x{ext_va:X}")
                        asm_lines.append("call eax")
                else:
                    unresolved_ext_calls.append(api_str)
                    asm_lines.append("nop")
                    asm_lines.append("mov eax, 1")
                if ins.dst:
                    _emit_store_var(ins.dst, acc)
            elif ins.op == "JMP":
                asm_lines.append(f"jmp L_{ins.args[0]}")
            elif ins.op == "BR_COND":
                _emit_load_op(acc, ins.args[0])
                _emit_load_op(tmp, ins.args[1])
                if ins.bits == 8:
                    cmp_l, cmp_r = "al", "dl"
                elif ins.bits == 16:
                    cmp_l, cmp_r = "ax", "dx"
                elif ins.bits <= 32:
                    cmp_l, cmp_r = "eax", "edx"
                else:
                    cmp_l, cmp_r = acc, tmp
                asm_lines.append(f"cmp {cmp_l}, {cmp_r}")
                j_mn = _BR_COND_JCC_MAP.get(optimizer.normalize_rel_op(ins.subop), "jne")
                asm_lines.append(f"{j_mn} L_{ins.args[2]}")
                asm_lines.append(f"jmp L_{ins.args[3]}")
            elif ins.op == "RET":
                if ins.args:
                    _emit_load_op(acc, ins.args[0])
                asm_lines.append("jmp L_epilogue")

    asm_lines.append("L_epilogue:")
    asm_lines.append(f"lea {sp}, [{bp} - 0x{base_off:X}]")
    for sr in reversed(saved_regs):
        asm_lines.append(f"pop {sr}")
    asm_lines.append(f"pop {bp}")
    if not is_64 and fn.ret_pop_bytes > 0:
        asm_lines.append(f"ret 0x{fn.ret_pop_bytes:X}")
    else:
        asm_lines.append("ret")

    asm_text = "\n".join(asm_lines)
    machine_bytes = b""
    asm_error: str | None = None
    if keystone_available():
        try:
            import keystone as ks

            engine = ks.Ks(ks.KS_ARCH_X86, ks.KS_MODE_64 if is_64 else ks.KS_MODE_32)
            enc, _cnt = engine.asm(asm_text, addr=func_va)
            if enc:
                machine_bytes = bytes(enc)
        except Exception as exc:
            asm_error = str(exc)

    return {
        "func_name": fn.name,
        "arch": fn.arch.value,
        "func_va": f"0x{func_va:X}",
        "assembly": asm_text,
        "machine_code_hex": machine_bytes.hex(),
        "machine_code_size": len(machine_bytes),
        "assembler_available": keystone_available(),
        "assembler_error": asm_error,
        "unresolved_ext_calls": unresolved_ext_calls,
        "_raw_bytes": machine_bytes,
    }


def build_devirt_pe(
    pe_path: str | Path,
    compiled_functions: list[tuple[optimizer.VirFunction, bytes]],
    out_pe_path: str | Path,
    image_path: str | Path | None = None,
    *,
    ctx: core.AnalysisContext | None = None,
    neutralize_stub_trailers: bool = True,
) -> dict[str, Any]:
    """Write a standalone PE copy with an appended ``.devirt`` executable section,
    ``callsite_rva`` trampolines, and neutralized fake ``CALL_STUB`` trailer bytes
    (``0xC3`` -> ``0x90``) so IDA Pro / Ghidra ``F5`` decompiles directly.

    Strictly refuses to overwrite ``pe_path`` in place.
    """
    src_p = Path(pe_path).resolve()
    dst_p = Path(out_pe_path).resolve()
    if src_p == dst_p:
        raise ValueError("Refusing to overwrite input PE in-place; specify a distinct out_pe_path")

    sample = ctx.sample if ctx is not None else core.load_sample(src_p)
    out_buf = bytearray(src_p.read_bytes())
    if len(out_buf) < 0x100 or out_buf[:2] != b"MZ":
        raise ValueError("Input file is not a valid MZ/PE image")

    e_lfanew = struct.unpack_from("<I", out_buf, 0x3C)[0]
    if e_lfanew + 24 > len(out_buf) or out_buf[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        raise ValueError("Invalid PE signature")

    coff_off = e_lfanew + 4
    num_secs = struct.unpack_from("<H", out_buf, coff_off + 2)[0]
    opt_size = struct.unpack_from("<H", out_buf, coff_off + 16)[0]
    opt_off = coff_off + 20
    if opt_off + opt_size > len(out_buf) or opt_size < 96:
        raise ValueError("Truncated PE OptionalHeader")
    magic = struct.unpack_from("<H", out_buf, opt_off)[0]
    is_64 = magic == 0x20B
    dd_off = opt_off + (112 if is_64 else 96)
    num_dd = struct.unpack_from("<I", out_buf, dd_off - 4)[0] if dd_off <= opt_off + opt_size else 0

    sec_align = struct.unpack_from("<I", out_buf, opt_off + 32)[0] or 0x1000
    file_align = struct.unpack_from("<I", out_buf, opt_off + 36)[0] or 0x200
    size_of_image = struct.unpack_from("<I", out_buf, opt_off + 56)[0]
    size_of_headers = struct.unpack_from("<I", out_buf, opt_off + 60)[0]
    sec_table_off = opt_off + opt_size

    def _align(v: int, a: int) -> int:
        return (max(0, v) + a - 1) & ~(a - 1)

    # Optional: materialize zero-raw `.text`/`.rdata`/`.data` AND any zero-raw section hosting a target `callsite_rva`!
    needed_cs_rvas = {
        fn_obj.callsite_rva for fn_obj, _ in compiled_functions if fn_obj.callsite_rva is not None
    }
    materialized_secs: list[str] = []
    if image_path is not None:
        img = core.resolve_image(sample, image_path)
        for s_idx in range(num_secs):
            sh_off = sec_table_off + s_idx * 40
            raw_nm = bytes(out_buf[sh_off : sh_off + 8]).rstrip(b"\x00").decode("ascii", errors="ignore")
            vsize, va, rsize, _rptr = struct.unpack_from("<IIII", out_buf, sh_off + 8)
            hosts_cs = any(va <= cs_r < va + vsize for cs_r in needed_cs_rvas)
            if (
                rsize == 0
                and 0 < vsize <= 32 * 1024 * 1024
                and (raw_nm.lower() in (".text", "code", ".rdata", ".data") or hosts_cs)
            ):
                sec_obj = sample.section_of(va)
                if sec_obj is not None:
                    sb = core.section_bytes(img, sec_obj)
                    if sb:
                        pad_off = _align(len(out_buf), file_align)
                        if pad_off > len(out_buf):
                            out_buf.extend(b"\x00" * (pad_off - len(out_buf)))
                        aligned_sb = sb + b"\x00" * (_align(len(sb), file_align) - len(sb))
                        out_buf.extend(aligned_sb)
                        struct.pack_into("<II", out_buf, sh_off + 16, len(aligned_sb), pad_off)
                        materialized_secs.append(raw_nm)

    # Check header room for `.devirt` section header (verify slot is empty or overlaps only clearable BOUND_IMPORT)
    new_sh_off = sec_table_off + num_secs * 40
    if new_sh_off + 40 > size_of_headers or new_sh_off + 40 > len(out_buf):
        raise ValueError("PE section header table has no free 40-byte slot before SizeOfHeaders")
    if any(out_buf[new_sh_off : new_sh_off + 40]):
        bi_cleared = False
        if num_dd > 11 and dd_off + 12 * 8 <= opt_off + opt_size:
            bi_rva, bi_sz = struct.unpack_from("<II", out_buf, dd_off + 11 * 8)
            if bi_rva and bi_sz and bi_rva < new_sh_off + 40 and bi_rva + bi_sz > new_sh_off:
                struct.pack_into("<II", out_buf, dd_off + 11 * 8, 0, 0)
                out_buf[new_sh_off : new_sh_off + 40] = b"\x00" * 40
                bi_cleared = True
        if not bi_cleared:
            raise ValueError("PE section header table slot is non-zero and cannot safely host .devirt")

    # Clear invalid Authenticode SECURITY directory (DataDirectory[4]) and ASLR DYNAMIC_BASE flag
    # when embedding absolute-VA recompiled code so Windows loads `.devirt` at ImageBase.
    if num_dd > 4 and dd_off + 5 * 8 <= opt_off + opt_size:
        struct.pack_into("<II", out_buf, dd_off + 4 * 8, 0, 0)
    if opt_off + 72 <= len(out_buf):
        dll_chars = struct.unpack_from("<H", out_buf, opt_off + 70)[0]
        struct.pack_into("<H", out_buf, opt_off + 70, dll_chars & ~0x0040)

    devirt_rva = _align(size_of_image, sec_align)
    # Re-assemble each function at its exact target VA (`sample.base + devirt_rva + offset`) so labels/calls match!
    sec_blob = bytearray()
    func_placements: list[dict[str, Any]] = []
    for fn_obj, pre_bytes in compiled_functions:
        cur_off = _align(len(sec_blob), 16)
        if cur_off > len(sec_blob):
            sec_blob.extend(b"\xcc" * (cur_off - len(sec_blob)))
        fn_rva = devirt_rva + cur_off
        fn_va = sample.base + fn_rva
        if keystone_available():
            re_comp = compile_vir_to_native(fn_obj, func_va=fn_va)
            code_b = re_comp["_raw_bytes"] or pre_bytes
        else:
            code_b = pre_bytes
        if not code_b:
            code_b = b"\x31\xc0\xc3"  # `xor eax, eax; ret` placeholder when keystone absent
        sec_blob.extend(code_b)
        func_placements.append({
            "name": fn_obj.name,
            "devirt_rva": f"0x{fn_rva:X}",
            "devirt_va": f"0x{fn_va:X}",
            "size": len(code_b),
            "callsite_rva": f"0x{fn_obj.callsite_rva:X}" if fn_obj.callsite_rva is not None else None,
            "_fn_rva_int": fn_rva,
            "_cs_rva_int": fn_obj.callsite_rva,
            "_ret_pop_bytes": int(fn_obj.ret_pop_bytes or 0),
        })

    if not sec_blob:
        sec_blob.extend(b"\xc3")

    raw_ptr = _align(len(out_buf), file_align)
    if raw_ptr > len(out_buf):
        out_buf.extend(b"\x00" * (raw_ptr - len(out_buf)))
    raw_sz = _align(len(sec_blob), file_align)
    out_buf.extend(sec_blob)
    if raw_sz > len(sec_blob):
        out_buf.extend(b"\x00" * (raw_sz - len(sec_blob)))

    vsize_devirt = max(len(sec_blob), 0x1000)
    out_buf[new_sh_off : new_sh_off + 8] = b".devirt\x00"
    struct.pack_into("<IIIIIIHHI", out_buf, new_sh_off + 8, vsize_devirt, devirt_rva, raw_sz, raw_ptr, 0, 0, 0, 0, 0x60000020)

    # Update `NumberOfSections` and `SizeOfImage`
    struct.pack_into("<H", out_buf, coff_off + 2, num_secs + 1)
    new_size_of_image = _align(devirt_rva + vsize_devirt, sec_align)
    struct.pack_into("<I", out_buf, opt_off + 56, new_size_of_image)

    # Patch `callsite_rva` trampolines (`68 <key> E8/E9 <rel>` -> `E8/E9 <to_.devirt> + 5x NOP`)
    def _rva_to_out_file_off(target_rva: int, n_bytes: int) -> int | None:
        for s_idx in range(num_secs + 1):
            sh_o = sec_table_off + s_idx * 40
            vs, va, rs, rp = struct.unpack_from("<IIII", out_buf, sh_o + 8)
            if va <= target_rva < va + max(vs, rs) and (target_rva - va) + n_bytes <= rs:
                return rp + (target_rva - va)
        return None

    patched_callsites: list[dict[str, str]] = []
    unpatched_callsites: list[dict[str, str]] = []
    patched_rva_ranges: list[tuple[int, int]] = []
    for fp in func_placements:
        cs_rva_i = fp.pop("_cs_rva_int")
        fn_rva_i = fp.pop("_fn_rva_int")
        fn_ret_pop = fp.pop("_ret_pop_bytes")
        if cs_rva_i is None:
            continue
        f_off = _rva_to_out_file_off(cs_rva_i, 5)
        if f_off is None or f_off + 5 > len(out_buf):
            unpatched_callsites.append({
                "callsite_rva": f"0x{cs_rva_i:X}",
                "reason": "section_not_materialized_on_disk",
            })
            continue
        avail = min(10, len(out_buf) - f_off)
        orig = bytes(out_buf[f_off : f_off + avail])
        if len(orig) >= 10 and orig[0] == 0x68 and orig[5] in (0xE8, 0xE9):
            # Whole-function `push key; call vm_enter` (or stdcall / non-continuing tail) must tail-jump (`E9`)
            # so `.devirt` returns directly to the original caller without an extra return address on stack!
            tail_b = out_buf[f_off + 10] if f_off + 10 < len(out_buf) else 0xCC
            is_whole_fn = (orig[5] == 0xE9) or (fn_ret_pop > 0) or (tail_b in (0xCC, 0x00))
            op_tr = 0xE9 if is_whole_fn else 0xE8
            rel32 = fn_rva_i - (cs_rva_i + 5)
            if not (-0x80000000 <= rel32 <= 0x7FFFFFFF):
                unpatched_callsites.append({"callsite_rva": f"0x{cs_rva_i:X}", "reason": "rel32_out_of_range"})
                continue
            patch = struct.pack("<Bi", op_tr, rel32) + (b"\x90" * 5)
            out_buf[f_off : f_off + 10] = patch
            patched_rva_ranges.append((cs_rva_i, cs_rva_i + 10))
            patched_callsites.append({
                "callsite_rva": f"0x{cs_rva_i:X}",
                "target_devirt_rva": f"0x{fn_rva_i:X}",
                "kind": "call_trampoline" if op_tr == 0xE8 else "jmp_trampoline",
            })
        elif orig[0] in (0xE8, 0xE9):
            op_tr = orig[0]
            rel32 = fn_rva_i - (cs_rva_i + 5)
            if not (-0x80000000 <= rel32 <= 0x7FFFFFFF):
                unpatched_callsites.append({"callsite_rva": f"0x{cs_rva_i:X}", "reason": "rel32_out_of_range"})
                continue
            out_buf[f_off : f_off + 5] = struct.pack("<Bi", op_tr, rel32)
            patched_rva_ranges.append((cs_rva_i, cs_rva_i + 5))
            patched_callsites.append({
                "callsite_rva": f"0x{cs_rva_i:X}",
                "target_devirt_rva": f"0x{fn_rva_i:X}",
                "kind": "direct_call_bridge" if op_tr == 0xE8 else "direct_jmp_bridge",
            })
        elif len(orig) >= 6 and (0x50 <= orig[0] <= 0x57 or orig[0] == 0x90) and orig[1] in (0xE8, 0xE9):
            # Preserve prefix byte (`push reg` / `nop`) at `orig[0]` and patch ONLY `orig[1:6]`!
            op_tr = orig[1]
            rel32 = fn_rva_i - (cs_rva_i + 6)
            if not (-0x80000000 <= rel32 <= 0x7FFFFFFF):
                unpatched_callsites.append({"callsite_rva": f"0x{cs_rva_i:X}", "reason": "rel32_out_of_range"})
                continue
            out_buf[f_off + 1 : f_off + 6] = struct.pack("<Bi", op_tr, rel32)
            patched_rva_ranges.append((cs_rva_i + 1, cs_rva_i + 6))
            patched_callsites.append({
                "callsite_rva": f"0x{cs_rva_i:X}",
                "target_devirt_rva": f"0x{fn_rva_i:X}",
                "kind": "prefixed_trampoline",
            })
        else:
            unpatched_callsites.append({
                "callsite_rva": f"0x{cs_rva_i:X}",
                "reason": "unrecognized_callsite_prologue",
                "orig_hex": orig.hex(),
            })

    # Neutralize any base relocation entries overlapping patched callsite bytes so loader doesn't corrupt them!
    if patched_rva_ranges and num_dd > 5 and dd_off + 6 * 8 <= opt_off + opt_size:
        rel_rva, rel_sz = struct.unpack_from("<II", out_buf, dd_off + 5 * 8)
        if rel_rva and rel_sz >= 8:
            rel_off = _rva_to_out_file_off(rel_rva, rel_sz)
            if rel_off is not None and rel_off + rel_sz <= len(out_buf):
                cur_r = rel_off
                end_r = rel_off + rel_sz
                while cur_r + 8 <= end_r:
                    pg_rva, blk_sz = struct.unpack_from("<II", out_buf, cur_r)
                    if blk_sz < 8 or cur_r + blk_sz > end_r:
                        break
                    for e_off in range(cur_r + 8, cur_r + blk_sz, 2):
                        ent = struct.unpack_from("<H", out_buf, e_off)[0]
                        r_type = ent >> 12
                        if r_type == 0:
                            continue
                        fix_rva = pg_rva + (ent & 0xFFF)
                        fix_w = 8 if r_type == 10 else 4
                        if any(fix_rva < hi_p and lo_p < fix_rva + fix_w for lo_p, hi_p in patched_rva_ranges):
                            struct.pack_into("<H", out_buf, e_off, 0)  # IMAGE_REL_BASED_ABSOLUTE (no-op)
                    cur_r += blk_sz

    # Neutralize proven unreachable junk trailer bytes (e.g. fake `0xC3` ret) following `.text -> .vmp*`
    # `CALL_STUB` calls where `resolve_stub_chain()` proves `1 <= retaddr_delta <= 4` (`add [esp/rsp], delta`).
    neutralized_stub_trailers_count = 0
    if neutralize_stub_trailers and any(s.name_is_anomalous for s in sample.sections):
        try:
            from . import profiles as _profiles, semantics as _semantics

            img_chk = ctx.image if ctx is not None else core.resolve_image(sample, image_path)
            _prof_d, _ = _profiles.classify_vmp_version(sample, image=img_chk)
            vm_enter_set = {ve.enter_rva for ve in (ctx.vm_enters if ctx is not None else ())}
            mask_d = 0xFFFFFFFFFFFFFFFF if is_64 else 0xFFFFFFFF
            code_secs = [
                s for s in sample.sections
                if not s.name_is_anomalous
                and s.name.lower() not in (".rdata", ".data", ".rsrc", ".reloc", ".pdata", ".idata", ".edata", ".tls", ".bss")
            ]
            e8_targets: dict[int, list[int]] = {}
            for sec in code_secs:
                raw_sec = core.section_bytes(img_chk, sec)
                n_s = len(raw_sec)
                pos = 0
                lim = n_s - 5
                while pos < lim:
                    i = raw_sec.find(b"\xe8", pos)
                    if i < 0 or i >= lim:
                        break
                    pos = i + 1
                    cs_rva_e = sec.va + i
                    rel_e = struct.unpack_from("<i", raw_sec, i + 1)[0]
                    tgt_e = (cs_rva_e + 5 + rel_e) & mask_d
                    if tgt_e in vm_enter_set or not (0 < tgt_e < sample.size_of_image):
                        continue
                    t_sec = sample.section_of(tgt_e)
                    if t_sec is not None and t_sec.name_is_anomalous:
                        e8_targets.setdefault(tgt_e, []).append(cs_rva_e)

            for tgt_e, cs_list in e8_targets.items():
                head_t = img_chk.read(tgt_e, 10) or b""
                if len(head_t) >= 10 and head_t[0] == 0x68 and head_t[5] in (0xE8, 0xE9):
                    continue
                if core.resolve_entry_trampoline(img_chk, sample, tgt_e, max_hops=4, profile=_prof_d) is not None:
                    continue
                res_s = _semantics.resolve_stub_chain(
                    img_chk, sample, tgt_e, authority=None, callsite_rva=cs_list[0], profile=_prof_d
                )
                if res_s.resolved and res_s.stub_type == "CALL_STUB" and 1 <= res_s.retaddr_delta <= 4:
                    delta_b = res_s.retaddr_delta
                    for cs_rva_e in cs_list:
                        cs_off = _rva_to_out_file_off(cs_rva_e, 5 + delta_b)
                        if cs_off is None:
                            continue
                        # Verify the bytes in `out_buf` still match the exact `E8 <rel32>` callsite
                        if out_buf[cs_off] != 0xE8:
                            continue
                        rel_chk = struct.unpack_from("<i", out_buf, cs_off + 1)[0]
                        if ((cs_rva_e + 5 + rel_chk) & mask_d) != tgt_e:
                            continue
                        tr_off = cs_off + 5
                        out_buf[tr_off : tr_off + delta_b] = b"\x90" * delta_b
                        neutralized_stub_trailers_count += 1
        except Exception:
            pass

    dst_p.parent.mkdir(parents=True, exist_ok=True)
    dst_p.write_bytes(bytes(out_buf))
    return {
        "out_pe_path": str(dst_p),
        "arch": "x64" if is_64 else "x86",
        "devirt_section_rva": f"0x{devirt_rva:X}",
        "devirt_section_size": len(sec_blob),
        "materialized_sections": materialized_secs,
        "neutralized_stub_trailers_count": neutralized_stub_trailers_count,
        "functions": func_placements,
        "patched_callsites": patched_callsites,
        "unpatched_callsites": unpatched_callsites,
    }


# ---------------------------------------------------------------------------
# High-Level End-to-End Facade (`decompile_vm_function` & `decompile_batch`)
# ---------------------------------------------------------------------------
def decompile_vm_function(
    pe_path: str | Path,
    image_path: str | Path | None = None,
    at_rva: int | str = 0,
    pushed_key: int | str | None = None,
    mode: str = "auto",  # "auto" | "emulate" | "static" | "mutation"
    minidump_path: str | Path | bytes | None = None,
    context_data: dict[str, Any] | str | Path | None = None,
    explore_branches: bool = True,
    force_predicates: bool = True,
    l4_fallback: bool = True,
    ctx: core.AnalysisContext | None = None,
    lab_dir: str | Path | None = None,
    api_mocks: dict[str, Any] | list[dict[str, Any]] | str | Path | None = None,
) -> dict[str, Any]:
    """End-to-end single-function devirtualization, SSA optimization, Pseudo-C & native recompilation.

    When ``l4_fallback=True`` and symbolic/concolic recovery degrades (empty body, ``partial_paths``,
    or ``opaque_*`` placeholders without external side-effects), probes the function in Unicorn via
    ``synthesize_closed_form_l4()`` and upgrades to verified closed-form C only if all 6 hold-out
    checks pass bit-for-bit.
    """
    if ctx is None:
        ctx = core.build_context(pe_path, image_path, verbose=False)

    t_front0 = time.perf_counter()
    m_low = mode.lower().strip()
    if m_low == "mutation":
        from . import mutation

        mut_rep = mutation.deobfuscate_mutated_function(
            pe_path,
            at_rva=at_rva,
            image_path=image_path,
            lab_dir=lab_dir,
            ctx=ctx,
        )
        frontend_ms = round((time.perf_counter() - t_front0) * 1000.0, 2)
        vir_fn = mut_rep["_vir_fn"]
        pseudo_c = mut_rep["pseudo_c"]
        t_cg0 = time.perf_counter()
        native_info = compile_vir_to_native(vir_fn, func_va=ctx.sample.base + 0x100000)
        codegen_ms = round((time.perf_counter() - t_cg0) * 1000.0, 2)
        return {
            "function": vir_fn.to_dict(),
            "pseudo_c": pseudo_c,
            "native_recompilation": {k: v for k, v in native_info.items() if not k.startswith("_")},
            "frontend_mode": "mutation_ssa",
            "fidelity": mut_rep["fidelity"],
            "cleaned_blocks": mut_rep["cleaned_blocks"],
            "deobfuscation_stats": mut_rep["deobfuscation_stats"],
            "frontend_telemetry": {
                "frontend_ms": frontend_ms,
                "optimize_ms": mut_rep.get("optimize_ms", 0.0),
                "codegen_ms": codegen_ms,
                "paths_explored": len(mut_rep["cleaned_blocks"]),
                "stop_summary": {"mutation_cfg": len(mut_rep["cleaned_blocks"])},
                "path_runs": [],
                "syscalls": [],
                "seh_events": [],
                "external_calls": (mut_rep.get("external_calls") or [])[:16],
                "vm_calls": (mut_rep.get("vm_calls") or [])[:16],
                "deobfuscation_stats": mut_rep["deobfuscation_stats"],
            },
            "_vir_fn": vir_fn,
            "_machine_bytes": native_info["_raw_bytes"],
        }

    use_emu = (
        m_low == "emulate"
        or (m_low == "auto" and emulate.unicorn_available() and (minidump_path is not None or context_data is not None))
    )
    if not use_emu:
        front_rep = devirt.trace_bytecode_cfg(
            pe_path,
            image_path=image_path,
            at_rva=at_rva,
            pushed_key=pushed_key,
            max_blocks=32,
            max_steps_per_block=96,
            solve_constraints=explore_branches,
            ctx=ctx,
        )
        # In `auto` mode, detect non-VM native/mutated functions (`missing_pushed_key` or
        # `unresolved_entry_dispatch` with 0 decoded VM handlers and no VM_ENTER/trampoline/key)
        # and route directly to the read-only mutation SSA deobfuscator!
        if m_low == "auto" and not front_rep.get("is_complete") and pushed_key is None:
            stop_sum = front_rep.get("stop_summary") or {}
            vbs = front_rep.get("virtual_blocks") or []
            decoded_vm_steps = sum(int(vb.get("steps_decoded") or len(vb.get("instructions") or ())) for vb in vbs)
            only_non_vm_stops = bool(stop_sum) and set(stop_sum.keys()) <= {
                "missing_pushed_key",
                "unresolved_entry_dispatch",
            }
            if decoded_vm_steps == 0 and only_non_vm_stops:
                norm_at_chk = devirt._normalize_rva(at_rva, ctx.effective_base, ctx.sample)
                vm_enter_rvas = {ve.enter_rva for ve in ctx.vm_enters}
                cs_chk, _ent_chk, key_chk, _tr_chk, _arch_chk = devirt._resolve_target_rva_and_key(
                    ctx.image, ctx.sample, ctx.effective_base, norm_at_chk, None, ctx.vm_enters
                )
                if norm_at_chk not in vm_enter_rvas and cs_chk is None and key_chk is None:
                    return decompile_vm_function(
                        pe_path,
                        image_path=image_path,
                        at_rva=at_rva,
                        pushed_key=None,
                        mode="mutation",
                        minidump_path=minidump_path,
                        context_data=context_data,
                        explore_branches=explore_branches,
                        force_predicates=force_predicates,
                        l4_fallback=False,
                        ctx=ctx,
                        lab_dir=lab_dir,
                    )

        # In `auto` mode, if static CFG was incomplete (`unresolved_dynamic_branch` or loop budget)
        # or `api_mocks` were supplied and Unicorn is available, upgrade to `emulate_vm_function`!
        if (
            m_low == "auto"
            and (not front_rep.get("is_complete") or api_mocks is not None)
            and emulate.unicorn_available()
        ):
            front_rep = emulate.emulate_vm_function(
                pe_path,
                image_path=image_path,
                at_rva=at_rva,
                pushed_key=pushed_key,
                minidump_path=minidump_path,
                context_data=context_data,
                explore_branches=explore_branches,
                force_predicates=force_predicates,
                ctx=ctx,
                lab_dir=lab_dir,
                api_mocks=api_mocks,
            )
    else:
        front_rep = emulate.emulate_vm_function(
            pe_path,
            image_path=image_path,
            at_rva=at_rva,
            pushed_key=pushed_key,
            minidump_path=minidump_path,
            context_data=context_data,
            explore_branches=explore_branches,
            force_predicates=force_predicates,
            ctx=ctx,
            lab_dir=lab_dir,
            api_mocks=api_mocks,
        )
    frontend_ms = round((time.perf_counter() - t_front0) * 1000.0, 2)

    t_opt0 = time.perf_counter()
    vir_fn = optimizer.lift_to_vir(front_rep)
    optimizer.optimize_vir(vir_fn)
    pseudo_c = emit_pseudo_c(vir_fn)
    optimize_ms = round((time.perf_counter() - t_opt0) * 1000.0, 2)

    # Optional L4 black-box closed-form fallback when symbolic recovery degraded on a pure integer VM function
    l4_info: dict[str, Any] | None = None
    has_ext_side_effects = bool(front_rep.get("external_calls") or front_rep.get("vmt_calls"))
    degraded = (
        vir_fn.optimized_ir_insns == 0
        or vir_fn.fidelity in ("partial_paths", "diverged_halted")
        or ("opaque_" in pseudo_c)
    )
    if l4_fallback and degraded and not has_ext_side_effects and emulate.unicorn_available():
        l4_info = _try_unicorn_l4_fallback(
            ctx=ctx,
            at_rva=at_rva,
            pushed_key=pushed_key,
            vir_fn=vir_fn,
        )
        if l4_info is not None and l4_info.get("verified"):
            # Rebuild clean single-block VirFunction from the verified L4 expression so native
            # Keystone recompilation & Pseudo-C stay 100% consistent!
            l4_expr = str(l4_info["expression"])
            l4_cfg = {
                "arch": vir_fn.arch.value,
                "vm_enter_rva": f"0x{vir_fn.vm_enter_rva:X}",
                "callsite_rva": f"0x{vir_fn.callsite_rva:X}" if vir_fn.callsite_rva is not None else None,
                "pushed_key": f"0x{vir_fn.pushed_key:08X}" if vir_fn.pushed_key is not None else None,
                "fidelity": "l4_probe_verified",
                "virtual_blocks": [{
                    "block_id": "B0",
                    "steps_decoded": max(vir_fn.raw_vm_steps, 1),
                    "stop_reason": "vm_exit",
                    "folded_statements": [f"return {l4_expr}"],
                    "successors": [],
                }],
                "virtual_edges": [],
                "ret_pop_bytes": vir_fn.ret_pop_bytes,
            }
            vir_fn = optimizer.lift_to_vir(l4_cfg)
            optimizer.optimize_vir(vir_fn)
            pseudo_c = emit_pseudo_c(vir_fn)

    t_cg0 = time.perf_counter()
    native_info = compile_vir_to_native(vir_fn, func_va=ctx.sample.base + 0x100000)
    codegen_ms = round((time.perf_counter() - t_cg0) * 1000.0, 2)

    raw_runs = front_rep.get("path_runs") or []
    compact_runs = [
        {
            "path_id": r.get("path_id"),
            "exploration_mode": r.get("exploration_mode"),
            "stop_reason": r.get("stop_reason"),
            "return_value": r.get("return_value"),
            "handlers_visited": r.get("handlers_visited"),
            "instructions_executed": r.get("instructions_executed"),
            "last_handler_rva": r.get("last_handler_rva"),
            "last_vip_rva": r.get("last_vip_rva"),
            "wow64_transitions": r.get("wow64_transitions", 0),
            "syscall_count": len(r.get("syscalls") or []),
            "seh_event_count": len(r.get("seh_events") or []),
            "external_call_count": len(r.get("external_calls") or []),
        }
        for r in raw_runs
    ]

    out_d: dict[str, Any] = {
        "function": vir_fn.to_dict(),
        "pseudo_c": pseudo_c,
        "native_recompilation": {k: v for k, v in native_info.items() if not k.startswith("_")},
        "frontend_mode": front_rep.get("mode", "virtual_cfg"),
        "frontend_telemetry": {
            "frontend_ms": frontend_ms,
            "optimize_ms": optimize_ms,
            "codegen_ms": codegen_ms,
            "paths_explored": front_rep.get("paths_explored", len(compact_runs)),
            "stop_summary": front_rep.get("stop_summary"),
            "path_runs": compact_runs,
            "syscalls": (front_rep.get("syscalls") or [])[:16],
            "seh_events": (front_rep.get("seh_events") or [])[:16],
            "external_calls": (front_rep.get("external_calls") or [])[:16],
        },
        "_vir_fn": vir_fn,
        "_machine_bytes": native_info["_raw_bytes"],
    }
    if l4_info is not None:
        out_d["l4_synthesis"] = l4_info
    return out_d


def _try_unicorn_l4_fallback(
    *,
    ctx: core.AnalysisContext,
    at_rva: int | str,
    pushed_key: int | str | None,
    vir_fn: optimizer.VirFunction,
    max_insns: int = 12_000,
) -> dict[str, Any] | None:
    """Run bounded concrete Unicorn probes on 1-arg (`ecx`/`rcx`) and 2-arg (`ecx,edx`/`rcx,rdx`)
    conventions and verify any fitted closed-form expression against 6 independent hold-out inputs."""
    sample = ctx.sample
    image = ctx.image
    eff_base = ctx.effective_base
    norm_at = devirt._normalize_rva(at_rva, eff_base, sample)
    parsed_key = (int(str(pushed_key), 0) if isinstance(pushed_key, str) else int(pushed_key)) if pushed_key is not None else None
    cs_rva, enter_rva, key_val, transfer, t_arch = devirt._resolve_target_rva_and_key(
        image, sample, eff_base, norm_at, parsed_key, ctx.vm_enters
    )
    start_rva = cs_rva if cs_rva is not None else enter_rva
    entry_prof = semantics.analyze_vm_entry(
        image, sample, enter_rva, pushed_key=key_val, arch_override=t_arch, transfer=transfer
    )
    authority = namer.SymbolAuthority.from_lab_dir(sample.path.parent, arch=sample.arch, host_name=sample.path.name)
    ssn_map = emulate._get_ntdll_ssn_map(authority, t_arch)
    pdata_scopes = emulate._extract_pdata_handlers(image, sample)
    bits = 64 if t_arch is core.Arch.X64 else 32
    arg1_reg = "rcx" if t_arch is core.Arch.X64 else "ecx"
    arg2_reg = "rdx" if t_arch is core.Arch.X64 else "edx"

    def _probe1(x: int) -> int | None:
        r = emulate._run_unicorn_path(
            sample, image, eff_base, start_rva, key_val, transfer, t_arch, entry_prof,
            authority, ssn_map, pdata_scopes,
            reg_overrides={arg1_reg: x},
            max_insns=max_insns,
            enter_rva=enter_rva,
        )
        if r.stop_reason != "vm_exit" or r.external_calls or r.vmt_calls:
            return None
        return r.return_value

    # Quick preflight on x=0 before investing in full probe set
    if _probe1(0) is None:
        return None
    fit1 = synthesize_closed_form_l4(_probe1, arity=1, bits=bits, arg_names=(f"{arg1_reg}_0",))
    if fit1 is not None:
        return fit1

    def _probe2(x: int, y: int) -> int | None:
        r = emulate._run_unicorn_path(
            sample, image, eff_base, start_rva, key_val, transfer, t_arch, entry_prof,
            authority, ssn_map, pdata_scopes,
            reg_overrides={arg1_reg: x, arg2_reg: y},
            max_insns=max_insns,
            enter_rva=enter_rva,
        )
        if r.stop_reason != "vm_exit" or r.external_calls or r.vmt_calls:
            return None
        return r.return_value

    return synthesize_closed_form_l4(_probe2, arity=2, bits=bits, arg_names=(f"{arg1_reg}_0", f"{arg2_reg}_0"))


def decompile_batch(
    pe_path: str | Path,
    image_path: str | Path | None = None,
    at_rvas: list[int | str] | None = None,
    pushed_key: int | str | None = None,
    top_triage_k: int = 0,
    mode: str = "auto",
    minidump_path: str | Path | bytes | None = None,
    context_data: dict[str, Any] | str | Path | None = None,
    explore_branches: bool = True,
    force_predicates: bool = True,
    out_c_path: str | Path | None = None,
    out_pe_path: str | Path | None = None,
    ctx: core.AnalysisContext | None = None,
    lab_dir: str | Path | None = None,
    triage_rep: dict[str, Any] | None = None,
    api_mocks: dict[str, Any] | list[dict[str, Any]] | str | Path | None = None,
) -> dict[str, Any]:
    """Decompile one or more virtualized functions (explicit ``at_rvas`` or ``top_triage_k``)
    and optionally write combined Pseudo-C (``out_c_path``) and a ``.devirt`` PE (``out_pe_path``)."""
    if ctx is None:
        ctx = core.build_context(pe_path, image_path, verbose=False)

    targets: list[tuple[int | str, int | str | None]] = []
    if at_rvas:
        for r in at_rvas:
            targets.append((r, pushed_key if len(at_rvas) == 1 else None))
    elif top_triage_k > 0:
        if triage_rep is not None:
            tri = triage_rep
        else:
            from . import triage as triage_mod

            tri = triage_mod.triage_binary(
                pe_path,
                image_path=image_path,
                lab_dir=lab_dir,
                top_k=max(top_triage_k * 2, 10),
                preview_devirt_top=0,
                ctx=ctx,
            )
        ranked_vms = tri.get("ranked_vm_entries") or []
        non_cookie_vms = [vc for vc in ranked_vms if vc.get("tag") != "MSVC_GS_COOKIE"]
        chosen_vms = non_cookie_vms if non_cookie_vms else ranked_vms
        for vc in chosen_vms[:top_triage_k]:
            targets.append((vc["callsite_rva"], vc["pushed_key"]))
        if not targets and ctx.vm_enters:
            for vi in ctx.vm_enters[:top_triage_k]:
                targets.append((vi.enter_rva, None))

    if not targets:
        raise ValueError("Specify at_rvas or top_triage_k > 0")

    items_out: list[dict[str, Any]] = []
    c_chunks: list[str] = ["#include <stdint.h>\n"]
    pe_pairs: list[tuple[optimizer.VirFunction, bytes]] = []

    for r_target, k_target in targets:
        d_item = decompile_vm_function(
            pe_path,
            image_path=image_path,
            at_rva=r_target,
            pushed_key=k_target,
            mode=mode,
            minidump_path=minidump_path,
            context_data=context_data,
            explore_branches=explore_branches,
            force_predicates=force_predicates,
            ctx=ctx,
            lab_dir=lab_dir,
            api_mocks=api_mocks,
        )
        v_fn: optimizer.VirFunction = d_item.pop("_vir_fn")
        m_bytes: bytes = d_item.pop("_machine_bytes")
        items_out.append(d_item)
        c_chunks.append(d_item["pseudo_c"])
        # Read-only guard: never embed or trampoline-patch non-VM `mutation_ssa` functions into a `.devirt` PE!
        if d_item.get("frontend_mode") != "mutation_ssa":
            pe_pairs.append((v_fn, m_bytes))

    combined_c = "\n".join(c_chunks)
    if out_c_path:
        cp = Path(out_c_path)
        cp.parent.mkdir(parents=True, exist_ok=True)
        cp.write_text(combined_c, encoding="utf-8")

    devirt_pe_info: dict[str, Any] | None = None
    if out_pe_path and pe_pairs:
        devirt_pe_info = build_devirt_pe(pe_path, pe_pairs, out_pe_path, image_path=image_path, ctx=ctx)

    return {
        "sample": str(ctx.sample.path),
        "arch": ctx.sample.arch.value,
        "decompiled_count": len(items_out),
        "out_c_path": str(out_c_path) if out_c_path else None,
        "devirt_pe": devirt_pe_info,
        "combined_pseudo_c": combined_c,
        "functions": items_out,
    }


def synthesize_closed_form_l4(
    eval_fn: Any,
    *,
    arity: int = 1,
    bits: int = 32,
    arg_names: tuple[str, ...] = ("a0", "a1"),
) -> dict[str, Any] | None:
    """Optional L4 black-box multi-seed probe synthesizer (inspired by VMPLift ``l4_recover``).

    Probes a pure integer oracle ``eval_fn(*args) -> int | None`` across structured training
    points to fit exact modular closed-form templates (constant, affine ``a*x + b``,
    XOR-add ``(x ^ k) + c``, add-XOR ``(x + c) ^ k``, and 2-arg linear/XOR combinations),
    and **strictly verifies** any candidate against 6 independent hold-out inputs before
    returning a verified expression and C body.
    """
    mask = (1 << bits) - 1
    if arity not in (1, 2):
        return None

    def _safe_eval(xs: tuple[int, ...]) -> int | None:
        try:
            v = eval_fn(*xs)
            return (int(v) & mask) if isinstance(v, int) else None
        except Exception:
            return None

    if arity == 1:
        x_nm = arg_names[0]
        if bits > 32:
            train_x = (
                0, 1, 2, 3, 7, 0x100,
                0x1_0000_0001 & mask,
                0x55AA55AA_55AA55AA & mask,
                0xA5A51234_56789ABC & mask,
            )
            verify_x = (
                13, 0x42, 0x1337,
                0xDEAD_BEEF_1234_5678 & mask,
                0x7FFF_FFFF_FFFF_FFFF & mask,
                0x9E37_79B9_7F4A_7C15 & mask,
                0xF00D_CAFE_BABE_0001 & mask,
            )
        else:
            train_x = (0, 1, 2, 3, 7, 0x100, 0x55AA55AA & mask, 0xA5A51234 & mask)
            verify_x = (13, 0x42, 0x1337, 0xDEADBEEF & mask, 0x7FFFFFFF & mask, 0x9E3779B9 & mask)
        ys = [_safe_eval((x,)) for x in train_x]
        if any(y is None for y in ys):
            return None
        y0, y1, y2 = int(ys[0]), int(ys[1]), int(ys[2])  # type: ignore[arg-type]
        cands: list[tuple[str, Any]] = []

        # 1. Constant: f(x) == c
        cands.append((f"0x{y0:X}", lambda x, c=y0: c))
        # 2. Affine: f(x) == a * x + b (mod 2^bits)
        a_aff = (y1 - y0) & mask
        b_aff = y0
        if a_aff == 1 and b_aff == 0:
            cands.append((x_nm, lambda x: x & mask))
        elif a_aff == 1:
            cands.append((f"({x_nm} + 0x{b_aff:X})", lambda x, b=b_aff: (x + b) & mask))
        else:
            cands.append((f"((0x{a_aff:X} * {x_nm}) + 0x{b_aff:X})", lambda x, a=a_aff, b=b_aff: (a * x + b) & mask))
        # 3. Pure XOR: f(x) == x ^ k
        k_xor = y0
        cands.append((f"({x_nm} ^ 0x{k_xor:X})", lambda x, k=k_xor: (x ^ k) & mask))
        # 4. Affine-XOR: f(x) == (x ^ k) + c  -> test all `bits` single-bit probes (full 64-bit support)
        k_est = 0
        ok_k = True
        for bit_i in range(bits):
            vx = 1 << bit_i
            vy = _safe_eval((vx,))
            if vy is None:
                ok_k = False
                break
            d = (vy - y0) & mask
            if d == vx:
                pass
            elif d == ((-vx) & mask):
                k_est |= vx
            else:
                ok_k = False
                break
        if ok_k:
            c_est = (y0 - k_est) & mask
            cands.append((
                f"(({x_nm} ^ 0x{k_est:X}) + 0x{c_est:X})",
                lambda x, k=k_est, c=c_est: ((x ^ k) + c) & mask,
            ))

        # 5. Add-XOR: f(x) == (x + c) ^ k  -> recover all `bits` carry bits
        c_ax = 0
        for bit_i in range(bits):
            vx = 1 << bit_i
            vy = _safe_eval((vx,))
            if vy is None:
                break
            diff_bits = vy ^ y0
            if bit_i + 1 < bits and ((diff_bits >> (bit_i + 1)) & 1):
                c_ax |= vx
        k_ax = y0 ^ c_ax
        cands.append((
            f"(({x_nm} + 0x{c_ax:X}) ^ 0x{k_ax:X})",
            lambda x, c=c_ax, k=k_ax: ((x + c) ^ k) & mask,
        ))

        for expr_s, fn_c in cands:
            if all(fn_c(x) == y for x, y in zip(train_x, ys)):
                ver_ok = True
                for vx in verify_x:
                    vy = _safe_eval((vx,))
                    if vy is None or fn_c(vx) != vy:
                        ver_ok = False
                        break
                if ver_ok:
                    ty = "uint64_t" if bits == 64 else "uint32_t"
                    return {
                        "verified": True,
                        "arity": 1,
                        "bits": bits,
                        "expression": expr_s,
                        "holdout_checks_passed": len(verify_x),
                        "pseudo_c": f"{ty} l4_recovered({ty} {x_nm}) {{\n    return {expr_s};\n}}\n",
                    }
        return None

    # arity == 2: fit linear `a*x + b*y + c` or `x ^ y ^ c` with full-width hold-out vectors
    x_nm, y_nm = arg_names[0], arg_names[1]
    f00 = _safe_eval((0, 0))
    f10 = _safe_eval((1, 0))
    f01 = _safe_eval((0, 1))
    if f00 is None or f10 is None or f01 is None:
        return None
    a2 = (f10 - f00) & mask
    b2 = (f01 - f00) & mask
    cands2 = [
        (f"((0x{a2:X} * {x_nm}) + (0x{b2:X} * {y_nm}) + 0x{f00:X})", lambda x, y, a=a2, b=b2, c=f00: (a * x + b * y + c) & mask),
        (f"({x_nm} ^ {y_nm} ^ 0x{f00:X})", lambda x, y, c=f00: (x ^ y ^ c) & mask),
    ]
    verify_pairs = (
        (3, 5),
        (0x12345678 & mask, 0x9ABCDEF0 & mask),
        (0xDEAD_BEEF_1234_5678 & mask, 0xCAFE_BABE_8765_4321 & mask),
        (0x55AA55AA_55AA55AA & mask, 0xAA55AA55_AA55AA55 & mask),
        (0x1_0000_0007 & mask, 0x2_0000_0100 & mask),
        (0x7FFF_FFFF_FFFF_FFFF & mask, 0x9E37_79B9_7F4A_7C15 & mask),
    )
    for expr_s, fn_c in cands2:
        if all(_safe_eval(p) == fn_c(p[0], p[1]) for p in verify_pairs):
            ty = "uint64_t" if bits == 64 else "uint32_t"
            return {
                "verified": True,
                "arity": 2,
                "bits": bits,
                "expression": expr_s,
                "holdout_checks_passed": len(verify_pairs),
                "pseudo_c": f"{ty} l4_recovered({ty} {x_nm}, {ty} {y_nm}) {{\n    return {expr_s};\n}}\n",
            }
    return None
