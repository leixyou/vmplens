"""Typed SSA Virtual IR & 6-Pass Deobfuscation Optimizer (v1.2 — Module E2).

Transforms raw VMProtect virtual basic blocks (produced either statically by
``devirt.trace_bytecode_cfg`` or concolically by ``emulate.emulate_vm_function``)
into a compact three-address SSA Intermediate Representation (``VirFunction``) and
runs six compiler-grade deobfuscation passes:

  - **Pass 1 (`promote_vregs_to_ssa`)**: Promotes ``[VSP]`` stack temps and ``VREG``
    scratch slots into versioned SSA variables with ``PHI`` nodes at join blocks.
  - **Pass 2 (`fold_universal_and_mba`)**: Collapses ``VNOR``/``VNAND`` universal gate
    trees and Mixed Boolean-Arithmetic (MBA) identities (``(a|b)-(a&b) -> a^b``,
    ``(a+b)-((a&b)<<1) -> a^b``, ``~(~a+b) -> a-b``) into canonical ALU ops.
  - **Pass 3 (`sccp_constant_fold`)**: Sparse Conditional Constant Propagation across
    ``PHI``s and ``BR_COND``, evaporating constant ``VCRC32`` integrity loops and dead
    branches.
  - **Pass 4 (`forward_memory_stores`)**: Intra-block store-to-load forwarding and
    overwritten dead-store elimination.
  - **Pass 5 (`eliminate_dead_code`)**: Whole-function fixed-point aggressive dead
    code elimination (ADCE), stripping 80%–95% of VM stack/flag bookkeeping.
  - **Pass 6 (`structure_control_flow`)**: Linear block coalescing and high-level
    ``if / else`` / ``while`` / guard-``return`` control-flow structuring.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any

from . import core, emulate, mba, semantics


# ---------------------------------------------------------------------------
# Core SSA Virtual IR Data Model & Canonical Relational Operators
# ---------------------------------------------------------------------------
Operand = int | str  # `int` for immediate constant, `str` for SSA / entry variable name

RELATIONAL_OPS: frozenset[str] = frozenset({
    "==", "!=", "<u", "<=u", ">u", ">=u", "<s", "<=s", ">s", ">=s",
})

_REL_OP_NORMALIZE: dict[str, str] = {
    "==": "==",
    "!=": "!=",
    "<u": "<u",
    "<=u": "<=u",
    ">u": ">u",
    ">=u": ">=u",
    "<s": "<s",
    "<=s": "<=s",
    ">s": ">s",
    ">=s": ">=s",
    "<": "<u",
    "<=": "<=u",
    ">": ">u",
    ">=": ">=u",
}

RELATIONAL_NEGATE: dict[str, str] = {
    "==": "!=",
    "!=": "==",
    "<u": ">=u",
    ">=u": "<u",
    "<=u": ">u",
    ">u": "<=u",
    "<s": ">=s",
    ">=s": "<s",
    "<=s": ">s",
    ">s": "<=s",
}


def normalize_rel_op(op: str) -> str:
    """Normalize a relational comparison operator into one of the 10 canonical ``BR_COND`` subops."""
    s = op.strip()
    return _REL_OP_NORMALIZE.get(s, s)


def negate_rel_op(op: str) -> str:
    """Return the exact logical negation of a relational comparison operator."""
    norm = normalize_rel_op(op)
    return RELATIONAL_NEGATE.get(norm, "!=" if norm == "==" else "==")


def eval_rel_op_const(subop: str, lhs: int, rhs: int, bits: int) -> bool:
    """Evaluate a canonical relational operator on two ``bits``-bit integer constants."""
    op = normalize_rel_op(subop)
    w = max(1, int(bits))
    mask = (1 << w) - 1
    sign_bit = 1 << (w - 1)
    lu = lhs & mask
    ru = rhs & mask
    ls = (lu - (1 << w)) if (lu & sign_bit) else lu
    rs = (ru - (1 << w)) if (ru & sign_bit) else ru
    if op == "==":
        return lu == ru
    if op == "!=":
        return lu != ru
    if op == "<u":
        return lu < ru
    if op == "<=u":
        return lu <= ru
    if op == ">u":
        return lu > ru
    if op == ">=u":
        return lu >= ru
    if op == "<s":
        return ls < rs
    if op == "<=s":
        return ls <= rs
    if op == ">s":
        return ls > rs
    if op == ">=s":
        return ls >= rs
    return lu != ru


@dataclass
class VirInsn:
    op: str          # ASSIGN, BINOP, UNOP, LOAD, STORE, CALL_EXT, CALL_VMT, INTRINSIC, PHI, BR_COND, SWITCH, JMP, RET
    dst: str | None = None
    subop: str = ""  # +, -, *, ^, &, |, <<, >>, ==, !=, <u..>=s, ~, neg, rol, ror, bswap, udiv_const, sdiv_const, bitfield
    args: list[Any] = field(default_factory=list)
    bits: int = 32
    comment: str = ""

    def __post_init__(self) -> None:
        if self.op == "BR_COND" and self.subop in _REL_OP_NORMALIZE:
            self.subop = _REL_OP_NORMALIZE[self.subop]

    def uses(self) -> set[str]:
        out: set[str] = set()
        if self.op == "PHI":
            for _pred, val in self.args:
                if isinstance(val, str):
                    out.add(val)
            return out
        if self.op == "JMP":
            return out
        if self.op == "BR_COND":
            for a in self.args[:2]:
                if isinstance(a, str):
                    out.add(a)
            return out
        if self.op == "SWITCH":
            if self.args and isinstance(self.args[0], str):
                out.add(self.args[0])
            return out
        if self.op == "CALL_EXT":
            for a in self.args[1:]:
                if isinstance(a, str):
                    out.add(a)
            return out
        for a in self.args:
            if isinstance(a, str):
                out.add(a)
        return out

    def format_text(self) -> str:
        def _fmt(x: Any) -> str:
            if isinstance(x, int):
                return f"0x{x:X}" if x > 9 or x < 0 else str(x)
            return str(x)

        cmt = f"  /* {self.comment} */" if self.comment else ""
        if self.op == "ASSIGN":
            return f"{self.dst} = {_fmt(self.args[0])}{cmt}"
        if self.op == "UNOP":
            sym = "-" if self.subop == "neg" else self.subop
            return f"{self.dst} = {sym}{_fmt(self.args[0])}{cmt}"
        if self.op == "BINOP":
            return f"{self.dst} = {_fmt(self.args[0])} {self.subop} {_fmt(self.args[1])}{cmt}"
        if self.op == "INTRINSIC":
            i_args = ", ".join(_fmt(a) for a in self.args)
            return f"{self.dst} = {self.subop}{self.bits}({i_args}){cmt}"
        if self.op == "LOAD":
            return f"{self.dst} = *(uint{self.bits}_t*)({_fmt(self.args[0])}){cmt}"
        if self.op == "STORE":
            return f"*(uint{self.bits}_t*)({_fmt(self.args[0])}) = {_fmt(self.args[1])}{cmt}"
        if self.op == "CALL_EXT":
            api = self.args[0]
            c_args = ", ".join(_fmt(a) for a in self.args[1:])
            lhs = f"{self.dst} = " if self.dst else ""
            return f"{lhs}{api}({c_args}){cmt}"
        if self.op == "CALL_VMT":
            this_p, slot_s = _fmt(self.args[0]), _fmt(self.args[1])
            lhs = f"{self.dst} = " if self.dst else ""
            return f"{lhs}vmt_call({this_p}, {slot_s}){cmt}"
        if self.op == "PHI":
            pairs = ", ".join(f"{b}:{_fmt(v)}" for b, v in self.args)
            return f"{self.dst} = phi({pairs}){cmt}"
        if self.op == "BR_COND":
            return f"if ({_fmt(self.args[0])} {normalize_rel_op(self.subop)} {_fmt(self.args[1])}) goto {self.args[2]} else goto {self.args[3]}{cmt}"
        if self.op == "SWITCH":
            scrut = _fmt(self.args[0]) if self.args else "0"
            def_b = self.args[1] if len(self.args) > 1 else "?"
            cases_s = "; ".join(f"case {_fmt(cv)}: goto {tb}" for cv, tb in self.args[2:])
            body_s = f"{cases_s}; default: goto {def_b}" if cases_s else f"default: goto {def_b}"
            return f"switch ({scrut}) {{ {body_s} }}{cmt}"
        if self.op == "JMP":
            return f"goto {self.args[0]}{cmt}"
        if self.op == "RET":
            val_s = _fmt(self.args[0]) if self.args else "void"
            return f"return {val_s}{cmt}"
        return f"{self.op} {self.dst} {self.args}{cmt}"


@dataclass
class VirBlock:
    block_id: str
    insns: list[VirInsn] = field(default_factory=list)
    preds: list[str] = field(default_factory=list)
    succs: list[str] = field(default_factory=list)
    exploration_mode: str = "static"

    def to_dict(self) -> dict[str, Any]:
        return {
            "block_id": self.block_id,
            "preds": list(self.preds),
            "succs": list(self.succs),
            "exploration_mode": self.exploration_mode,
            "insns": [i.format_text() for i in self.insns],
        }


@dataclass
class VirFunction:
    name: str
    arch: core.Arch
    vm_enter_rva: int
    callsite_rva: int | None
    pushed_key: int | None
    blocks: list[VirBlock]
    fidelity: str = "static_complete"
    crypto_signals: list[str] = field(default_factory=list)
    divergence_alerts: list[dict[str, Any]] = field(default_factory=list)
    raw_vm_steps: int = 0
    initial_ir_insns: int = 0
    optimized_ir_insns: int = 0
    ret_pop_bytes: int = 0
    structured_ast: list[dict[str, Any]] = field(default_factory=list)
    stack_ranges: list[tuple[int, int]] = field(default_factory=lambda: [(0x60000, 0x180000)])

    @property
    def word_bits(self) -> int:
        return 64 if self.arch is core.Arch.X64 else 32

    @property
    def reduction_ratio(self) -> float:
        denom = max(self.raw_vm_steps, self.initial_ir_insns, 1)
        return round(max(0.0, 1.0 - (self.optimized_ir_insns / denom)), 4)

    def block_map(self) -> dict[str, VirBlock]:
        return {b.block_id: b for b in self.blocks}

    def recompute_cfg_links(self) -> None:
        bmap = self.block_map()
        for b in self.blocks:
            b.preds.clear()
            b.succs.clear()
        for b in self.blocks:
            if not b.insns:
                continue
            last = b.insns[-1]
            if last.op == "JMP" and last.args:
                tgt = str(last.args[0])
                if tgt in bmap:
                    b.succs.append(tgt)
                    bmap[tgt].preds.append(b.block_id)
            elif last.op == "BR_COND" and len(last.args) >= 4:
                for tgt in (str(last.args[2]), str(last.args[3])):
                    if tgt in bmap and tgt not in b.succs:
                        b.succs.append(tgt)
                        bmap[tgt].preds.append(b.block_id)
            elif last.op == "SWITCH" and len(last.args) >= 2:
                cand_tgts = [str(tb) for _cv, tb in last.args[2:]] + [str(last.args[1])]
                for tgt in cand_tgts:
                    if tgt in bmap and tgt not in b.succs:
                        b.succs.append(tgt)
                        bmap[tgt].preds.append(b.block_id)

    def prune_phi_pred(self, target_bid: str, dead_pred: str) -> bool:
        """Remove ``dead_pred`` from every ``PHI`` in ``target_bid`` and simplify trivial PHIs."""
        bmap = self.block_map()
        blk = bmap.get(target_bid)
        if blk is None:
            return False
        changed = False
        for ins in blk.insns:
            if ins.op != "PHI":
                continue
            kept = [(p, v) for p, v in ins.args if p != dead_pred]
            if len(kept) != len(ins.args):
                changed = True
                distinct = {v for _p, v in kept if v != ins.dst}
                if len(distinct) == 1:
                    ins.op = "ASSIGN"
                    ins.args = [next(iter(distinct))]
                elif not kept:
                    ins.op = "ASSIGN"
                    ins.args = [0]
                else:
                    ins.args = kept
        return changed

    def rewrite_phi_pred(self, old_bid: str, new_bid: str) -> bool:
        """Rewrite predecessor label ``old_bid -> new_bid`` in all ``PHI`` nodes across ``self``."""
        changed = False
        for blk in self.blocks:
            for ins in blk.insns:
                if ins.op != "PHI":
                    continue
                new_args: list[tuple[str, Any]] = []
                seen_pairs: set[tuple[str, Any]] = set()
                ins_changed = False
                for p, v in ins.args:
                    np = new_bid if p == old_bid else p
                    if np != p:
                        ins_changed = True
                    pair = (np, v)
                    if pair not in seen_pairs:
                        seen_pairs.add(pair)
                        new_args.append(pair)
                if ins_changed:
                    changed = True
                    distinct = {v for _p, v in new_args if v != ins.dst}
                    if len(distinct) == 1:
                        ins.op = "ASSIGN"
                        ins.args = [next(iter(distinct))]
                    else:
                        ins.args = new_args
        return changed

    def cleanup_dead_phi_preds(self) -> bool:
        """Prune any ``PHI`` incoming predecessor not present in live CFG ``preds`` (except ``__entry__`` on entry block)."""
        entry_id = self.blocks[0].block_id if self.blocks else None
        changed = False
        for blk in self.blocks:
            valid_preds = set(blk.preds)
            if blk.block_id == entry_id:
                valid_preds.add("__entry__")
            for ins in blk.insns:
                if ins.op != "PHI":
                    continue
                kept = [(p, v) for p, v in ins.args if p in valid_preds]
                if len(kept) != len(ins.args):
                    changed = True
                    distinct = {v for _p, v in kept if v != ins.dst}
                    if len(distinct) == 1:
                        ins.op = "ASSIGN"
                        ins.args = [next(iter(distinct))]
                    elif not kept:
                        ins.op = "ASSIGN"
                        ins.args = [0]
                    else:
                        ins.args = kept
        return changed

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "arch": self.arch.value,
            "vm_enter_rva": f"0x{self.vm_enter_rva:X}",
            "callsite_rva": f"0x{self.callsite_rva:X}" if self.callsite_rva is not None else None,
            "pushed_key": f"0x{self.pushed_key:08X}" if self.pushed_key is not None else None,
            "fidelity": self.fidelity,
            "crypto_signals": self.crypto_signals,
            "divergence_alerts": self.divergence_alerts,
            "raw_vm_steps": self.raw_vm_steps,
            "initial_ir_insns": self.initial_ir_insns,
            "optimized_ir_insns": self.optimized_ir_insns,
            "ir_reduction_ratio": self.reduction_ratio,
            "ret_pop_bytes": self.ret_pop_bytes,
            "blocks": [b.to_dict() for b in self.blocks],
            "structured_ast": self.structured_ast,
        }


# ---------------------------------------------------------------------------
# Expression String Parser (`SymExpr` rendered strings -> `SymExpr` AST)
# ---------------------------------------------------------------------------
_TOK_RE = re.compile(
    r"\s*(?:(Mem(?:8|16|32|64)\[)|(0x[0-9a-fA-F]+|[0-9]+)|([A-Za-z_][A-Za-z0-9_]*)|(<<|>>|==|!=)|([+\-*^&|~()\[\]:,]))"
)


def _arena_const_to_sym(val: int, bits: int, arch: core.Arch) -> semantics.SymExpr:
    """Translate synthetic `emulate.py` argument arena constants back to `ECX_0 + disp`."""
    arena_regs = (
        ("RCX_0", emulate.ARG_ARENA_BASE),
        ("RDX_0", emulate.ARG_ARENA_BASE + emulate.ARG_ARENA_STRIDE),
        ("R8_0", emulate.ARG_ARENA_BASE + 2 * emulate.ARG_ARENA_STRIDE),
        ("R9_0", emulate.ARG_ARENA_BASE + 3 * emulate.ARG_ARENA_STRIDE),
    ) if arch is core.Arch.X64 else (
        ("ECX_0", emulate.ARG_ARENA_BASE),
        ("EDX_0", emulate.ARG_ARENA_BASE + emulate.ARG_ARENA_STRIDE),
        ("ARG0_0", emulate.ARG_ARENA_BASE + 2 * emulate.ARG_ARENA_STRIDE),
        ("ARG1_0", emulate.ARG_ARENA_BASE + 3 * emulate.ARG_ARENA_STRIDE),
    )
    for r_lbl, base_va in arena_regs:
        if base_va <= val < base_va + 0x2000:
            disp = val - base_va
            v_node = semantics.SymVar(r_lbl.lower(), bits)
            return v_node if disp == 0 else semantics.SymBin("+", v_node, semantics.SymConst(disp, bits), bits)
    return semantics.SymConst(val & ((1 << bits) - 1), bits)


def parse_expr_to_sym(text: str, bits: int = 32, arch: core.Arch = core.Arch.X86) -> semantics.SymExpr:
    """Parse a rendered ``SymExpr`` string back into a ``semantics.SymExpr`` AST."""
    tokens: list[tuple[str, str]] = []
    pos = 0
    s = text.strip()
    while pos < len(s):
        m = _TOK_RE.match(s, pos)
        if not m:
            pos += 1
            continue
        pos = m.end()
        if m.group(1):
            tokens.append(("MEM", m.group(1)))
        elif m.group(2):
            tokens.append(("NUM", m.group(2)))
        elif m.group(3):
            tokens.append(("ID", m.group(3)))
        elif m.group(4):
            tokens.append(("OP", m.group(4)))
        elif m.group(5):
            tokens.append(("PUNC", m.group(5)))

    idx = 0

    def _peek() -> tuple[str, str] | None:
        return tokens[idx] if idx < len(tokens) else None

    def _eat() -> tuple[str, str]:
        nonlocal idx
        t = tokens[idx]
        idx += 1
        return t

    def _parse_primary() -> semantics.SymExpr:
        tok = _peek()
        if tok is None:
            return semantics.SymConst(0, bits)
        kind, val = tok
        if kind == "PUNC" and val in ("~", "-"):
            _eat()
            sub = _parse_primary()
            return semantics.SymUnary(val, sub, bits)
        if kind == "PUNC" and val == "(":
            _eat()
            inner = _parse_or()
            if _peek() == ("PUNC", ")"):
                _eat()
            return inner
        if kind == "MEM":
            _eat()
            m_bits = int(val[3:-1])
            addr_e = _parse_or()
            if _peek() == ("PUNC", "]"):
                _eat()
            return semantics.SymMem(addr_e, m_bits)
        if kind == "NUM":
            _eat()
            iv = int(val, 0)
            return _arena_const_to_sym(iv, bits, arch)
        if kind == "ID":
            _eat()
            if val.lower() == "concat" and _peek() == ("PUNC", "("):
                _eat()
                hi_e = _parse_or()
                if _peek() == ("PUNC", ","):
                    _eat()
                lo_e = _parse_or()
                if _peek() == ("PUNC", ")"):
                    _eat()
                # If high part is zero-extension (`concat(0x0, lo)`), preserve `lo` cleanly!
                if isinstance(hi_e, semantics.SymConst) and hi_e.val == 0:
                    return lo_e
                return semantics.simplify_sym(semantics.SymConcat(hi_e, lo_e, bits))
            node: semantics.SymExpr = semantics.SymVar(val.lower(), bits)
            # Optional `[hi:lo]` bit slice suffix
            if _peek() == ("PUNC", "["):
                _eat()
                hi_t = _eat() if _peek() and _peek()[0] == "NUM" else ("NUM", "31")  # type: ignore[index]
                if _peek() == ("PUNC", ":"):
                    _eat()
                lo_t = _eat() if _peek() and _peek()[0] == "NUM" else ("NUM", "0")  # type: ignore[index]
                if _peek() == ("PUNC", "]"):
                    _eat()
                node = semantics.SymSlice(node, int(hi_t[1], 0), int(lo_t[1], 0))
            return node
        _eat()
        return semantics.SymConst(0, bits)

    def _parse_mul() -> semantics.SymExpr:
        lhs = _parse_primary()
        while _peek() and _peek()[0] == "PUNC" and _peek()[1] == "*":  # type: ignore[index]
            _eat()
            rhs = _parse_primary()
            lhs = semantics.SymBin("*", lhs, rhs, bits)
        return lhs

    def _parse_shift() -> semantics.SymExpr:
        lhs = _parse_mul()
        while _peek() and _peek()[0] == "OP" and _peek()[1] in ("<<", ">>"):  # type: ignore[index]
            op_s = _eat()[1]
            rhs = _parse_mul()
            lhs = semantics.SymBin(op_s, lhs, rhs, bits)
        return lhs

    def _parse_add() -> semantics.SymExpr:
        lhs = _parse_shift()
        while _peek() and _peek()[0] == "PUNC" and _peek()[1] in ("+", "-"):  # type: ignore[index]
            op_s = _eat()[1]
            rhs = _parse_shift()
            lhs = semantics.SymBin(op_s, lhs, rhs, bits)
        return lhs

    def _parse_and() -> semantics.SymExpr:
        lhs = _parse_add()
        while _peek() and _peek()[0] == "PUNC" and _peek()[1] == "&":  # type: ignore[index]
            _eat()
            rhs = _parse_add()
            lhs = semantics.SymBin("&", lhs, rhs, bits)
        return lhs

    def _parse_xor() -> semantics.SymExpr:
        lhs = _parse_and()
        while _peek() and _peek()[0] == "PUNC" and _peek()[1] == "^":  # type: ignore[index]
            _eat()
            rhs = _parse_and()
            lhs = semantics.SymBin("^", lhs, rhs, bits)
        return lhs

    def _parse_or() -> semantics.SymExpr:
        lhs = _parse_xor()
        while _peek() and _peek()[0] == "PUNC" and _peek()[1] == "|":  # type: ignore[index]
            _eat()
            rhs = _parse_xor()
            lhs = semantics.SymBin("|", lhs, rhs, bits)
        return lhs

    return _parse_or()


# ---------------------------------------------------------------------------
# Pass 2 Helpers: Universal Gate (`VNOR`/`VNAND`) & Linear MBA Simplifier
# ---------------------------------------------------------------------------
def _simplify_mba_once(expr: semantics.SymExpr) -> semantics.SymExpr:
    """Single bottom-up pass of ``semantics.simplify_sym`` plus MBA identities."""
    e = semantics.simplify_sym(expr)
    if isinstance(e, semantics.SymUnary):
        sub = _simplify_mba_once(e.operand)
        return semantics.simplify_sym(semantics.SymUnary(e.op, sub, e.bits))
    if isinstance(e, semantics.SymMem):
        return semantics.SymMem(_simplify_mba_once(e.addr), e.bits)
    if not isinstance(e, semantics.SymBin):
        return e

    lhs = _simplify_mba_once(e.left)
    rhs = _simplify_mba_once(e.right)
    bits = e.bits

    # MBA 1: `(a | b) - (a & b) -> a ^ b`
    if (
        e.op == "-"
        and isinstance(lhs, semantics.SymBin) and lhs.op == "|"
        and isinstance(rhs, semantics.SymBin) and rhs.op == "&"
        and {lhs.left, lhs.right} == {rhs.left, rhs.right}
    ):
        return semantics.simplify_sym(semantics.SymBin("^", lhs.left, lhs.right, bits))

    # MBA 2: `(a + b) - ((a & b) << 1) -> a ^ b`
    if (
        e.op == "-"
        and isinstance(lhs, semantics.SymBin) and lhs.op == "+"
        and isinstance(rhs, semantics.SymBin) and rhs.op == "<<"
        and isinstance(rhs.right, semantics.SymConst) and rhs.right.val == 1
        and isinstance(rhs.left, semantics.SymBin) and rhs.left.op == "&"
        and {lhs.left, lhs.right} == {rhs.left.left, rhs.left.right}
    ):
        return semantics.simplify_sym(semantics.SymBin("^", lhs.left, lhs.right, bits))

    # MBA 3: `(a | b) + (a & b) -> a + b`
    if (
        e.op == "+"
        and isinstance(lhs, semantics.SymBin) and lhs.op == "|"
        and isinstance(rhs, semantics.SymBin) and rhs.op == "&"
        and {lhs.left, lhs.right} == {rhs.left, rhs.right}
    ):
        return semantics.simplify_sym(semantics.SymBin("+", lhs.left, lhs.right, bits))

    # MBA 4: `(a ^ b) + ((a & b) << 1) -> a + b`
    if (
        e.op == "+"
        and isinstance(lhs, semantics.SymBin) and lhs.op == "^"
        and isinstance(rhs, semantics.SymBin) and rhs.op == "<<"
        and isinstance(rhs.right, semantics.SymConst) and rhs.right.val == 1
        and isinstance(rhs.left, semantics.SymBin) and rhs.left.op == "&"
        and {lhs.left, lhs.right} == {rhs.left.left, rhs.left.right}
    ):
        return semantics.simplify_sym(semantics.SymBin("+", lhs.left, lhs.right, bits))

    # MBA 5 (VMP 3.8+ VNOR synthesis): `~(a | b)` from `(~a) & (~b)` and `(~a) | (~b) -> ~(a & b)`
    if e.op == "&" and isinstance(lhs, semantics.SymUnary) and lhs.op == "~" and isinstance(rhs, semantics.SymUnary) and rhs.op == "~":
        return semantics.simplify_sym(semantics.SymUnary("~", semantics.SymBin("|", lhs.operand, rhs.operand, bits), bits))
    if e.op == "|" and isinstance(lhs, semantics.SymUnary) and lhs.op == "~" and isinstance(rhs, semantics.SymUnary) and rhs.op == "~":
        return semantics.simplify_sym(semantics.SymUnary("~", semantics.SymBin("&", lhs.operand, rhs.operand, bits), bits))

    return semantics.simplify_sym(semantics.SymBin(e.op, lhs, rhs, bits))


def simplify_mba_and_universal(expr: semantics.SymExpr) -> semantics.SymExpr:
    """Simplify ``expr`` using ``semantics.simplify_sym`` universal gate laws and SiMBA."""
    return mba.simplify_mba(expr)


# ---------------------------------------------------------------------------
# Lifter: Virtual CFG / Emulated Trace -> `VirFunction`
# ---------------------------------------------------------------------------
def _split_top_level_args(text: str) -> list[str]:
    """Split a comma-separated argument list while respecting nested ``(...)`` and ``[...]``."""
    out: list[str] = []
    cur: list[str] = []
    depth = 0
    for ch in text:
        if ch in "([":
            depth += 1
            cur.append(ch)
        elif ch in ")]":
            depth = max(0, depth - 1)
            cur.append(ch)
        elif ch == "," and depth == 0:
            part = "".join(cur).strip()
            if part:
                out.append(part)
            cur.clear()
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        out.append(tail)
    return out


_VREG_LHS_RE = re.compile(r"^VREG\[(0x[0-9a-fA-F]+)(?:\s*\(([^)]+)\))?\]\s*=\s*(.+)$")
_MEM_LHS_RE = re.compile(r"^Mem(8|16|32|64)\[(.+)\]\s*=\s*(.+)$")
_RET_RE = re.compile(r"^return\s+(?:[er]?ax=)?(.+)$")
_IF_GOTO_RE = re.compile(
    r"^if\s+\((.+)\)\s*(<=u|>=u|<u|>u|<=s|>=s|<s|>s|==|!=|<=|>=|<|>)\s*(.+)\s+goto\s+(\S+)\s+else\s+goto\s+(\S+)$"
)
_IF_GOTO_TAIL_RE = re.compile(r"^if\s*(\(.+?)\s+goto\s+(\S+)\s+else\s+goto\s+(\S+)$")
_REL_OP_PREFIX_RE = re.compile(r"^(<=u|>=u|<u|>u|<=s|>=s|<s|>s|==|!=|<=|>=|<(?![=<])|>(?![=>]))\s*(.+)$")
_CALL_EXT_RE = re.compile(r"^(?:([A-Za-z_][A-Za-z0-9_]*)\s*=\s*)?call\s+([^\(]+)\((.*)\)$")
_CALL_VMT_RE = re.compile(r"^(?:([A-Za-z_][A-Za-z0-9_]*)\s*=\s*)?call_vmt\((.*)\)$")


def _parse_if_goto(st: str) -> tuple[str, str, str, str, str] | None:
    """Parse ``if (<lhs>) <rel_op> <rhs> goto <t_bid> else goto <f_bid>`` with balanced brackets.

    Supports arbitrary nested parentheses, ``Mem[...]``, and shift operators (``<<`` / ``>>``)
    in both ``<lhs>`` and ``<rhs>``, as well as ``if (<lhs> <rel_op> <rhs>) goto ...``.
    """
    m_tail = _IF_GOTO_TAIL_RE.match(st.strip())
    if not m_tail:
        return None
    cond_part, t_bid, f_bid = m_tail.group(1).strip(), m_tail.group(2), m_tail.group(3)
    if not cond_part.startswith("("):
        return None

    # Find matching closing `)` for the opening `(` at index 0
    depth = 0
    close_idx = -1
    for i, ch in enumerate(cond_part):
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
            if depth == 0:
                close_idx = i
                break
    if close_idx <= 0:
        return None

    lhs_inner = cond_part[1:close_idx].strip()
    rest = cond_part[close_idx + 1 :].strip()
    if rest:
        m_op = _REL_OP_PREFIX_RE.match(rest)
        if not m_op:
            return None
        op_norm = normalize_rel_op(m_op.group(1))
        rhs_txt = m_op.group(2).strip()
        if not lhs_inner or not rhs_txt:
            return None
        return (lhs_inner, op_norm, rhs_txt, t_bid, f_bid)

    # Fallback: `if (<lhs> <op> <rhs>) goto ...` — scan `lhs_inner` at top-level depth 0
    d_in = 0
    for i, ch in enumerate(lhs_inner):
        if ch in "([":
            d_in += 1
        elif ch in ")]":
            d_in = max(0, d_in - 1)
        elif d_in == 0:
            # Skip second char of `<<` or `>>`
            if ch in "<>" and i > 0 and lhs_inner[i - 1] == ch:
                continue
            m_in = _REL_OP_PREFIX_RE.match(lhs_inner[i:])
            if m_in:
                l_sub = lhs_inner[:i].strip()
                r_sub = m_in.group(2).strip()
                if l_sub and r_sub:
                    return (l_sub, normalize_rel_op(m_in.group(1)), r_sub, t_bid, f_bid)
    return None


class _BlockBuilder:
    def __init__(self, word_bits: int, temp_counter: list[int]) -> None:
        self.word_bits = word_bits
        self._cnt = temp_counter
        self.insns: list[VirInsn] = []
        self.cse: dict[tuple[Any, ...], str] = {}
        self.sym_memo: dict[int, Operand] = {}

    def new_tmp(self) -> str:
        self._cnt[0] += 1
        return f"t{self._cnt[0]}"

    def lower_sym(self, expr: semantics.SymExpr) -> Operand:
        simp = simplify_mba_and_universal(expr)
        return self._lower_simplified(simp)

    def _lower_simplified(self, expr: semantics.SymExpr) -> Operand:
        if isinstance(expr, semantics.SymConst):
            mask = (1 << expr.bits) - 1
            return expr.val & mask
        if isinstance(expr, semantics.SymVar):
            return expr.name.lower()
        eid = id(expr)
        if eid in self.sym_memo:
            return self.sym_memo[eid]
        if isinstance(expr, semantics.SymSlice):
            sub_op = self._lower_simplified(expr.expr)
            w = expr.hi - expr.lo + 1
            mask = (1 << w) - 1
            if expr.lo > 0:
                shifted = self.emit_binop(">>", sub_op, expr.lo, self.word_bits)
                res = self.emit_binop("&", shifted, mask, self.word_bits)
            else:
                res = self.emit_binop("&", sub_op, mask, self.word_bits)
            self.sym_memo[eid] = res
            return res
        if isinstance(expr, semantics.SymConcat):
            hi_op = self._lower_simplified(expr.hi_expr)
            lo_op = self._lower_simplified(expr.lo_expr)
            lo_w = expr.lo_expr.bits
            # Guard 32-bit/word-width shifts: if `lo_w >= target_bits`, `hi` shifts completely out!
            target_bits = min(expr.bits, self.word_bits)
            if lo_w >= target_bits or hi_op == 0:
                self.sym_memo[eid] = lo_op
                return lo_op
            sh_hi = self.emit_binop("<<", hi_op, lo_w, target_bits)
            lo_masked = self.emit_binop("&", lo_op, (1 << lo_w) - 1, target_bits)
            res = self.emit_binop("|", sh_hi, lo_masked, target_bits)
            self.sym_memo[eid] = res
            return res
        if isinstance(expr, semantics.SymMem):
            addr_op = self._lower_simplified(expr.addr)
            dst = self.new_tmp()
            self.insns.append(VirInsn("LOAD", dst=dst, args=[addr_op], bits=expr.bits))
            self.sym_memo[eid] = dst
            return dst
        if isinstance(expr, semantics.SymUnary):
            sub_op = self._lower_simplified(expr.operand)
            uop = "neg" if expr.op == "-" else "~"
            key = ("UNOP", uop, sub_op, expr.bits)
            if key in self.cse:
                res = self.cse[key]
                self.sym_memo[eid] = res
                return res
            dst = self.new_tmp()
            self.insns.append(VirInsn("UNOP", dst=dst, subop=uop, args=[sub_op], bits=expr.bits))
            self.cse[key] = dst
            self.sym_memo[eid] = dst
            return dst
        if isinstance(expr, semantics.SymBin):
            l_op = self._lower_simplified(expr.left)
            r_op = self._lower_simplified(expr.right)
            key = ("BINOP", expr.op, l_op, r_op, expr.bits)
            if key in self.cse:
                res = self.cse[key]
                self.sym_memo[eid] = res
                return res
            dst = self.new_tmp()
            self.insns.append(VirInsn("BINOP", dst=dst, subop=expr.op, args=[l_op, r_op], bits=expr.bits))
            self.cse[key] = dst
            self.sym_memo[eid] = dst
            return dst
        return 0

    def emit_binop(self, op: str, lhs: Operand, rhs: Operand, bits: int) -> Operand:
        if isinstance(lhs, int) and isinstance(rhs, int):
            mask = (1 << bits) - 1
            if op == "+":
                return (lhs + rhs) & mask
            if op == "-":
                return (lhs - rhs) & mask
            if op == "*":
                return (lhs * rhs) & mask
            if op == "^":
                return (lhs ^ rhs) & mask
            if op == "&":
                return (lhs & rhs) & mask
            if op == "|":
                return (lhs | rhs) & mask
            sh_m = 63 if bits > 32 else 31
            if op == "<<":
                return (lhs << (rhs & sh_m)) & mask
            if op == ">>":
                return (lhs >> (rhs & sh_m)) & mask
        key = ("BINOP", op, lhs, rhs, bits)
        if key in self.cse:
            return self.cse[key]
        dst = self.new_tmp()
        self.insns.append(VirInsn("BINOP", dst=dst, subop=op, args=[lhs, rhs], bits=bits))
        self.cse[key] = dst
        return dst


def lift_to_vir(report: dict[str, Any], func_name: str | None = None) -> VirFunction:
    """Lift a ``trace_bytecode_cfg``, ``emulate_vm_function``, or ``trace_bytecode`` report into ``VirFunction``."""
    arch = core.Arch.X64 if str(report.get("arch", "x86")).lower() == "x64" else core.Arch.X86
    word_bits = 64 if arch is core.Arch.X64 else 32
    enter_rva = int(str(report.get("vm_enter_rva") or "0x0"), 16)
    cs_raw = report.get("callsite_rva")
    cs_rva = int(str(cs_raw), 16) if cs_raw else None
    pk_raw = report.get("pushed_key")
    pushed_key = int(str(pk_raw), 16) if pk_raw else None
    fn_nm = func_name or (f"vm_sub_{cs_rva:X}" if cs_rva is not None else f"vm_hub_{enter_rva:X}")

    vblocks_raw = report.get("virtual_blocks")
    if not vblocks_raw:
        # Wrap linear `trace_bytecode` report as a single block `B0`
        vblocks_raw = [{
            "block_id": "B0",
            "folded_statements": report.get("folded_statements") or [],
            "instructions": report.get("instructions") or [],
            "stop_reason": report.get("stop_reason", "unknown"),
            "successors": [],
        }]

    temp_cnt = [0]
    vir_blocks: list[VirBlock] = []
    raw_steps_total = 0

    # Preserve resolved external API target VAs so native recompilation can emit real calls
    ext_va_by_api: dict[str, str] = {}
    for ec_item in report.get("external_calls") or []:
        if isinstance(ec_item, dict):
            api_k = str(ec_item.get("api") or "").strip()
            va_v = ec_item.get("target_va") or ec_item.get("va")
            if api_k and va_v and api_k not in ext_va_by_api:
                ext_va_by_api[api_k] = str(va_v)

    for vb in vblocks_raw:
        bid = str(vb.get("block_id") or f"B{len(vir_blocks)}")
        raw_ins_list = vb.get("instructions") or []
        raw_steps_total += len(raw_ins_list)
        bb = _BlockBuilder(word_bits, temp_cnt)

        stmts: list[str] = []
        for s_line in vb.get("folded_statements") or []:
            for part in str(s_line).split(";"):
                p = part.strip()
                if p:
                    stmts.append(p)

        # Fallback: if no `folded_statements` were present on an emulated block, extract VPUSH_IMM / VM_EXIT hints
        if not stmts and raw_ins_list:
            last_imm: str | None = None
            for r_ins in raw_ins_list:
                imms = r_ins.get("immediates") or []
                if imms:
                    last_imm = imms[-1]
                if r_ins.get("folded_ir"):
                    for p in str(r_ins["folded_ir"]).split(";"):
                        if p.strip():
                            stmts.append(p.strip())
            if not stmts and vb.get("stop_reason") == "vm_exit":
                stmts.append(f"return {last_imm or 'eax_0'}")

        has_terminator = False
        for st_idx, st in enumerate(stmts):
            m_vreg = _VREG_LHS_RE.match(st)
            if m_vreg:
                slot_hex = m_vreg.group(1).upper()
                rhs_ast = parse_expr_to_sym(m_vreg.group(3), word_bits, arch)
                val_op = bb.lower_sym(rhs_ast)
                bb.insns.append(VirInsn("ASSIGN", dst=f"vreg_{slot_hex.lower()}", args=[val_op], bits=word_bits))
                continue

            m_mem = _MEM_LHS_RE.match(st)
            if m_mem:
                w_b = int(m_mem.group(1))
                addr_op = bb.lower_sym(parse_expr_to_sym(m_mem.group(2), word_bits, arch))
                val_op = bb.lower_sym(parse_expr_to_sym(m_mem.group(3), w_b, arch))
                bb.insns.append(VirInsn("STORE", dst=None, args=[addr_op, val_op], bits=w_b))
                continue

            m_call = _CALL_EXT_RE.match(st)
            if m_call:
                lhs_nm = m_call.group(1)
                api_nm = m_call.group(2).strip()
                raw_args = _split_top_level_args(m_call.group(3))
                lowered_args = [bb.lower_sym(parse_expr_to_sym(a, word_bits, arch)) for a in raw_args]
                ret_t = lhs_nm.lower() if lhs_nm else bb.new_tmp()
                va_hint = ext_va_by_api.get(api_nm)
                cmt_s = f"va={va_hint}" if va_hint else ""
                bb.insns.append(VirInsn("CALL_EXT", dst=ret_t, args=[api_nm, *lowered_args], bits=word_bits, comment=cmt_s))
                continue

            m_vmt = _CALL_VMT_RE.match(st)
            if m_vmt:
                lhs_nm = m_vmt.group(1)
                vmt_args = _split_top_level_args(m_vmt.group(2))
                if len(vmt_args) >= 2:
                    this_op = bb.lower_sym(parse_expr_to_sym(vmt_args[0], word_bits, arch))
                    slot_op = bb.lower_sym(parse_expr_to_sym(vmt_args[1], word_bits, arch))
                    ret_t = lhs_nm.lower() if lhs_nm else bb.new_tmp()
                    bb.insns.append(VirInsn("CALL_VMT", dst=ret_t, args=[this_op, slot_op], bits=word_bits))
                    continue

            parsed_if = _parse_if_goto(st)
            if parsed_if is not None:
                lhs_txt, cmp_op, rhs_txt, t_bid, f_bid = parsed_if
                cond_sym = simplify_mba_and_universal(parse_expr_to_sym(lhs_txt, word_bits, arch))
                rhs_sym = simplify_mba_and_universal(parse_expr_to_sym(rhs_txt, word_bits, arch))
                # Canonicalize `(A - B) == 0` / `(A ^ B) == 0` -> `A == B` ONLY for equality/inequality!
                if (
                    cmp_op in ("==", "!=")
                    and isinstance(rhs_sym, semantics.SymConst)
                    and rhs_sym.val == 0
                    and isinstance(cond_sym, semantics.SymBin)
                    and cond_sym.op in ("-", "^")
                ):
                    lhs_op = bb.lower_sym(cond_sym.left)
                    rhs_op = bb.lower_sym(cond_sym.right)
                    bb.insns.append(VirInsn("BR_COND", dst=None, subop=cmp_op, args=[lhs_op, rhs_op, t_bid, f_bid], bits=word_bits))
                else:
                    lhs_op = bb.lower_sym(cond_sym)
                    rhs_op = bb.lower_sym(rhs_sym)
                    bb.insns.append(VirInsn("BR_COND", dst=None, subop=cmp_op, args=[lhs_op, rhs_op, t_bid, f_bid], bits=word_bits))
                has_terminator = True
                break

            m_ret = _RET_RE.match(st)
            if m_ret:
                ret_op = bb.lower_sym(parse_expr_to_sym(m_ret.group(1), word_bits, arch))
                # Intermediate VM_EXIT statements (VM -> external native API -> VM re-entry)
                # are followed by `call ...` and subsequent VM operations in the same block;
                # never truncate the block before the final statement!
                if st_idx < len(stmts) - 1:
                    ret_reg_nm = "rax" if arch is core.Arch.X64 else "eax"
                    bb.insns.append(VirInsn("ASSIGN", dst=ret_reg_nm, args=[ret_op], bits=word_bits))
                    continue
                bb.insns.append(VirInsn("RET", dst=None, args=[ret_op], bits=word_bits))
                has_terminator = True
                break

        if not has_terminator:
            succs = list(vb.get("successors") or [])
            if not succs:
                for edge_d in report.get("virtual_edges") or []:
                    if str(edge_d.get("src")) == bid and edge_d.get("dst"):
                        succs.append({"target_block": str(edge_d["dst"]), "condition": edge_d.get("condition")})
            if len(succs) == 1 and succs[0].get("target_block"):
                bb.insns.append(VirInsn("JMP", dst=None, args=[str(succs[0]["target_block"])], bits=word_bits))
            elif len(succs) >= 2:
                bb.insns.append(
                    VirInsn("BR_COND", dst=None, subop="==", args=["cond_0", 0, str(succs[0]["target_block"]), str(succs[1]["target_block"])], bits=word_bits)
                )
            elif vb.get("stop_reason") == "vm_exit":
                bb.insns.append(VirInsn("RET", dst=None, args=["eax_0" if arch is core.Arch.X86 else "rax_0"], bits=word_bits))
            elif bb.insns:
                salvage_ret: Operand | None = next((ins.dst for ins in reversed(bb.insns) if ins.dst), None)
                if salvage_ret is None:
                    salvage_ret = next(
                        (ins.args[1] for ins in reversed(bb.insns) if ins.op == "STORE" and len(ins.args) >= 2),
                        "eax_0" if arch is core.Arch.X86 else "rax_0",
                    )
                bb.insns.append(
                    VirInsn(
                        "RET",
                        dst=None,
                        args=[salvage_ret],
                        bits=word_bits,
                        comment=f"partial_stop:{vb.get('stop_reason', 'truncated')}",
                    )
                )

        vir_blocks.append(
            VirBlock(
                block_id=bid,
                insns=bb.insns,
                exploration_mode=str(vb.get("exploration_mode") or "static"),
            )
        )

    raw_sr = report.get("stack_ranges")
    stk_ranges: list[tuple[int, int]] = [(0x60000, 0x180000)]
    if isinstance(raw_sr, list) and raw_sr:
        stk_ranges = [(int(r[0]), int(r[1])) for r in raw_sr if isinstance(r, (list, tuple)) and len(r) == 2]

    fidelity = str(report.get("fidelity") or ("static_complete" if report.get("is_complete") else "partial_paths"))
    fn = VirFunction(
        name=fn_nm,
        arch=arch,
        vm_enter_rva=enter_rva,
        callsite_rva=cs_rva,
        pushed_key=pushed_key,
        blocks=vir_blocks,
        fidelity=fidelity,
        crypto_signals=list(report.get("crypto_signals") or []),
        divergence_alerts=list(report.get("divergence_alerts") or []),
        raw_vm_steps=raw_steps_total,
        ret_pop_bytes=int(report.get("ret_pop_bytes") or 0),
        stack_ranges=stk_ranges,
    )
    fn.recompute_cfg_links()
    fn.initial_ir_insns = sum(len(b.insns) for b in fn.blocks)
    fn.optimized_ir_insns = fn.initial_ir_insns
    return fn


# ---------------------------------------------------------------------------
# 6-Pass Compiler Optimization Pipeline
# ---------------------------------------------------------------------------
def _compute_rpo(fn: VirFunction) -> list[VirBlock]:
    """Return blocks in Reverse Post-Order starting from ``fn.blocks[0]`` (unreachable blocks appended)."""
    if not fn.blocks:
        return []
    bmap = fn.block_map()
    visited: set[str] = set()
    post: list[str] = []

    def _dfs(start_id: str) -> None:
        stack: list[tuple[str, int]] = [(start_id, 0)]
        visited.add(start_id)
        while stack:
            bid, s_idx = stack[-1]
            blk = bmap.get(bid)
            succs = blk.succs if blk is not None else []
            if s_idx < len(succs):
                stack[-1] = (bid, s_idx + 1)
                nxt = succs[s_idx]
                if nxt in bmap and nxt not in visited:
                    visited.add(nxt)
                    stack.append((nxt, 0))
            else:
                stack.pop()
                post.append(bid)

    _dfs(fn.blocks[0].block_id)
    rpo_ids = list(reversed(post))
    seen = set(rpo_ids)
    for b in fn.blocks:
        if b.block_id not in seen:
            rpo_ids.append(b.block_id)
            seen.add(b.block_id)
    return [bmap[bid] for bid in rpo_ids if bid in bmap]


def _pass1_promote_vregs_to_ssa(fn: VirFunction) -> None:
    """Promote mutable `vreg_*`/`vsp_*` slots and multi-assigned registers into strict SSA with `PHI` joins."""
    if not fn.blocks:
        return

    def_counts: dict[str, int] = {}
    slot_names: set[str] = set()
    for b in fn.blocks:
        for ins in b.insns:
            if ins.dst:
                def_counts[ins.dst] = def_counts.get(ins.dst, 0) + 1
                if ins.dst.startswith(("vreg_", "vsp_")):
                    slot_names.add(ins.dst)
            for u in ins.uses():
                if u.startswith(("vreg_", "vsp_")):
                    slot_names.add(u)
    for var_nm, cnt in def_counts.items():
        if cnt > 1:
            slot_names.add(var_nm)
    if not slot_names:
        return

    # Ensure fresh SSA names never collide with any existing `s<N>` symbol in `fn`
    max_s = 0
    s_re = re.compile(r"^s(\d+)$")
    for b in fn.blocks:
        for ins in b.insns:
            for nm in ([ins.dst] if ins.dst else []) + list(ins.uses()):
                m_s = s_re.match(nm)
                if m_s:
                    max_s = max(max_s, int(m_s.group(1)))
    ver_counter = max_s

    def _fresh(base: str) -> str:
        nonlocal ver_counter
        ver_counter += 1
        return f"s{ver_counter}"

    def _init_name(sl: str) -> str:
        return f"{sl}_init" if sl.startswith(("vreg_", "vsp_")) else f"{sl}_0"

    rpo_blocks = _compute_rpo(fn)
    entry_bid = fn.blocks[0].block_id
    out_defs: dict[str, dict[str, Operand]] = {b.block_id: {} for b in fn.blocks}
    processed: set[str] = set()
    # Maps `(bid, sl)` -> `(phi_ins, include_entry_edge)`
    phi_placeholders: dict[tuple[str, str], tuple[VirInsn, bool]] = {}

    for b in rpo_blocks:
        cur_env: dict[str, Operand] = {}
        is_entry = (b.block_id == entry_bid)
        if is_entry and not b.preds:
            for sl in sorted(slot_names):
                cur_env[sl] = _init_name(sl)
        elif is_entry and b.preds:
            # Entry block is a loop header (has backedges): merge `__entry__` with incoming preds!
            for sl in sorted(slot_names):
                p_var = _fresh(sl)
                phi_ins = VirInsn("PHI", dst=p_var, args=[], bits=fn.word_bits)
                b.insns.insert(0, phi_ins)
                phi_placeholders[(b.block_id, sl)] = (phi_ins, True)
                cur_env[sl] = p_var
        elif not b.preds:
            for sl in sorted(slot_names):
                cur_env[sl] = _init_name(sl)
        elif len(b.preds) == 1 and b.preds[0] in processed:
            cur_env.update(out_defs[b.preds[0]])
        else:
            # Join block (`len(preds) >= 2`) or loop header whose predecessor hasn't been visited in RPO yet
            for sl in sorted(slot_names):
                p_var = _fresh(sl)
                phi_ins = VirInsn("PHI", dst=p_var, args=[], bits=fn.word_bits)
                b.insns.insert(0, phi_ins)
                phi_placeholders[(b.block_id, sl)] = (phi_ins, False)
                cur_env[sl] = p_var

        for ins in b.insns:
            if ins.op == "PHI":
                # Keep pre-existing hand-built PHIs' incoming uses updated if referencing a promoted slot
                if (b.block_id, ins.dst or "") not in phi_placeholders and ins.args:
                    ins.args = [(p, cur_env.get(v, v) if isinstance(v, str) else v) for p, v in ins.args]
                continue
            # Rewrite uses
            if ins.op == "CALL_EXT":
                ins.args = [ins.args[0], *[cur_env.get(a, a) if isinstance(a, str) else a for a in ins.args[1:]]]
            elif ins.op == "BR_COND":
                ins.args = [
                    cur_env.get(ins.args[0], ins.args[0]) if isinstance(ins.args[0], str) else ins.args[0],
                    cur_env.get(ins.args[1], ins.args[1]) if isinstance(ins.args[1], str) else ins.args[1],
                    *ins.args[2:],
                ]
            elif ins.op == "SWITCH":
                if ins.args:
                    ins.args = [
                        cur_env.get(ins.args[0], ins.args[0]) if isinstance(ins.args[0], str) else ins.args[0],
                        *ins.args[1:],
                    ]
            elif ins.op != "JMP":
                ins.args = [cur_env.get(a, a) if isinstance(a, str) else a for a in ins.args]

            # Rewrite def
            if ins.dst and ins.dst in slot_names:
                new_v = _fresh(ins.dst)
                cur_env[ins.dst] = new_v
                ins.dst = new_v

        out_defs[b.block_id] = cur_env
        processed.add(b.block_id)

    # Populate PHI incoming `(pred_bid, val)` operands
    bmap = fn.block_map()
    for (bid, sl), (phi_ins, inc_entry) in phi_placeholders.items():
        blk = bmap[bid]
        incoming: list[tuple[str, Operand]] = []
        if inc_entry:
            incoming.append(("__entry__", _init_name(sl)))
        for p_bid in blk.preds:
            val_p = out_defs.get(p_bid, {}).get(sl, _init_name(sl))
            incoming.append((p_bid, val_p))
        phi_ins.args = incoming

    # Fixed-point trivial-PHI collapse (`phi(x, x)` or `phi(dst, x)` -> `ASSIGN x`)
    collapsed = True
    while collapsed:
        collapsed = False
        repl: dict[str, Operand] = {}
        for (_bid, _sl), (phi_ins, _ie) in phi_placeholders.items():
            if phi_ins.op != "PHI":
                continue
            distinct_vals = {v for _p, v in phi_ins.args if v != phi_ins.dst}
            if len(distinct_vals) == 1:
                sole = next(iter(distinct_vals))
                phi_ins.op = "ASSIGN"
                phi_ins.args = [sole]
                if phi_ins.dst:
                    repl[phi_ins.dst] = sole
                collapsed = True
            elif not distinct_vals:
                phi_ins.op = "ASSIGN"
                phi_ins.args = [0]
                if phi_ins.dst:
                    repl[phi_ins.dst] = 0
                collapsed = True
        if repl:
            def _r(x: Any) -> Any:
                seen_r: set[str] = set()
                cur = x
                while isinstance(cur, str) and cur in repl and cur not in seen_r:
                    seen_r.add(cur)
                    cur = repl[cur]
                return cur

            for (_bid, _sl), (phi_ins, _ie) in phi_placeholders.items():
                if phi_ins.op == "PHI":
                    phi_ins.args = [(p, _r(v)) for p, v in phi_ins.args]


def _pass2_fold_universal_and_mba(fn: VirFunction) -> None:
    """Rebuild intra-block expression trees, simplify universal NAND/NOR & MBA rules, and re-lower."""
    t_re = re.compile(r"^t(\d+)$")
    max_t = 4999
    for blk_scan in fn.blocks:
        for ins_scan in blk_scan.insns:
            for nm in ([ins_scan.dst] if ins_scan.dst else []) + list(ins_scan.uses()):
                m_t = t_re.match(nm)
                if m_t:
                    max_t = max(max_t, int(m_t.group(1)))
    cnt = [max_t + 1]

    for b in fn.blocks:
        env_sym: dict[str, semantics.SymExpr] = {}

        def _op_to_sym(x: Operand, bits: int) -> semantics.SymExpr:
            if isinstance(x, int):
                return semantics.SymConst(x & ((1 << bits) - 1), bits)
            if x in env_sym:
                return env_sym[x]
            return semantics.SymVar(x, bits)

        new_insns: list[VirInsn] = []
        bb = _BlockBuilder(fn.word_bits, cnt)

        def _flush_bb() -> None:
            if bb.insns:
                new_insns.extend(bb.insns)
                bb.insns.clear()

        for ins in b.insns:
            if ins.op == "PHI":
                new_insns.append(ins)
            elif ins.op == "ASSIGN" and ins.dst:
                env_sym[ins.dst] = simplify_mba_and_universal(_op_to_sym(ins.args[0], ins.bits))
            elif ins.op == "UNOP" and ins.dst:
                op_c = "-" if ins.subop == "neg" else "~"
                env_sym[ins.dst] = simplify_mba_and_universal(
                    semantics.SymUnary(op_c, _op_to_sym(ins.args[0], ins.bits), ins.bits)
                )
            elif ins.op == "BINOP" and ins.dst:
                env_sym[ins.dst] = simplify_mba_and_universal(
                    semantics.SymBin(ins.subop, _op_to_sym(ins.args[0], ins.bits), _op_to_sym(ins.args[1], ins.bits), ins.bits)
                )
            elif ins.op == "LOAD" and ins.dst:
                addr_s = simplify_mba_and_universal(_op_to_sym(ins.args[0], fn.word_bits))
                addr_op = bb.lower_sym(addr_s)
                _flush_bb()
                new_insns.append(VirInsn("LOAD", dst=ins.dst, args=[addr_op], bits=ins.bits, comment=ins.comment))
                env_sym[ins.dst] = semantics.SymVar(ins.dst, ins.bits)
            elif ins.op == "STORE":
                addr_op = bb.lower_sym(simplify_mba_and_universal(_op_to_sym(ins.args[0], fn.word_bits)))
                val_op = bb.lower_sym(simplify_mba_and_universal(_op_to_sym(ins.args[1], ins.bits)))
                _flush_bb()
                new_insns.append(VirInsn("STORE", dst=None, args=[addr_op, val_op], bits=ins.bits, comment=ins.comment))
            elif ins.op == "CALL_EXT":
                c_args = [bb.lower_sym(simplify_mba_and_universal(_op_to_sym(a, fn.word_bits))) for a in ins.args[1:]]
                _flush_bb()
                new_insns.append(VirInsn("CALL_EXT", dst=ins.dst, args=[ins.args[0], *c_args], bits=ins.bits, comment=ins.comment))
                if ins.dst:
                    env_sym[ins.dst] = semantics.SymVar(ins.dst, ins.bits)
            elif ins.op == "CALL_VMT":
                c_args = [bb.lower_sym(simplify_mba_and_universal(_op_to_sym(a, fn.word_bits))) for a in ins.args]
                _flush_bb()
                new_insns.append(VirInsn("CALL_VMT", dst=ins.dst, args=c_args, bits=ins.bits, comment=ins.comment))
                if ins.dst:
                    env_sym[ins.dst] = semantics.SymVar(ins.dst, ins.bits)
            elif ins.op == "INTRINSIC" and ins.dst:
                op_w = max(ins.bits, fn.word_bits)
                i_args = [bb.lower_sym(simplify_mba_and_universal(_op_to_sym(a, op_w))) for a in ins.args]
                _flush_bb()
                new_insns.append(VirInsn("INTRINSIC", dst=ins.dst, subop=ins.subop, args=i_args, bits=ins.bits, comment=ins.comment))
                env_sym[ins.dst] = semantics.SymVar(ins.dst, ins.bits)
            elif ins.op == "BR_COND":
                norm_op = normalize_rel_op(ins.subop)
                lhs_s = simplify_mba_and_universal(_op_to_sym(ins.args[0], ins.bits))
                rhs_s = simplify_mba_and_universal(_op_to_sym(ins.args[1], ins.bits))
                diff_s = simplify_mba_and_universal(semantics.SymBin("-", lhs_s, rhs_s, ins.bits))
                if isinstance(diff_s, semantics.SymConst) and (diff_s.val & ((1 << ins.bits) - 1)) == 0:
                    l_op: Operand = 0
                    r_op: Operand = 0
                elif norm_op in ("==", "!=") and isinstance(diff_s, semantics.SymConst):
                    l_op = diff_s.val & ((1 << ins.bits) - 1)
                    r_op = 0
                elif (
                    norm_op in ("==", "!=")
                    and isinstance(rhs_s, semantics.SymConst)
                    and rhs_s.val == 0
                    and isinstance(lhs_s, semantics.SymBin)
                    and lhs_s.op in ("-", "^")
                ):
                    l_op = bb.lower_sym(lhs_s.left)
                    r_op = bb.lower_sym(lhs_s.right)
                else:
                    l_op = bb.lower_sym(lhs_s)
                    r_op = bb.lower_sym(rhs_s)
                _flush_bb()
                new_insns.append(VirInsn("BR_COND", dst=None, subop=norm_op, args=[l_op, r_op, ins.args[2], ins.args[3]], bits=ins.bits))
            elif ins.op == "SWITCH" and len(ins.args) >= 2:
                scrut_s = simplify_mba_and_universal(_op_to_sym(ins.args[0], ins.bits))
                scrut_op = bb.lower_sym(scrut_s)
                _flush_bb()
                new_insns.append(
                    VirInsn("SWITCH", dst=None, args=[scrut_op, ins.args[1], *ins.args[2:]], bits=ins.bits, comment=ins.comment)
                )
            elif ins.op == "RET":
                r_op = bb.lower_sym(simplify_mba_and_universal(_op_to_sym(ins.args[0], ins.bits))) if ins.args else 0
                _flush_bb()
                new_insns.append(VirInsn("RET", dst=None, args=[r_op], bits=ins.bits))
            else:
                _flush_bb()
                new_insns.append(ins)

        # Materialize any variables defined in `env_sym` that are used by downstream blocks
        # OR by backedge incoming operands of `b`'s OWN `PHI` nodes (single-block self-loops)!
        used_elsewhere: set[str] = set()
        for other_b in fn.blocks:
            if other_b is b:
                for p_ins in b.insns:
                    if p_ins.op == "PHI":
                        for p_bid, val_p in p_ins.args:
                            if p_bid == b.block_id and isinstance(val_p, str):
                                used_elsewhere.add(val_p)
                continue
            for o_ins in other_b.insns:
                used_elsewhere |= o_ins.uses()
        defined_here = {i.dst for i in new_insns if i.dst}
        term_tail: list[VirInsn] = []
        if new_insns and new_insns[-1].op in ("JMP", "BR_COND", "SWITCH", "RET"):
            term_tail.append(new_insns.pop())
        for v_nm, v_sym in env_sym.items():
            if v_nm in used_elsewhere and v_nm not in defined_here:
                v_op = bb.lower_sym(v_sym)
                _flush_bb()
                new_insns.append(VirInsn("ASSIGN", dst=v_nm, args=[v_op], bits=fn.word_bits))
        new_insns.extend(term_tail)
        b.insns = new_insns


# ---------------------------------------------------------------------------
# Pass 2b: Known-Bits Abstract Domain & Compiler / Crypto Idiom Recognition
# ---------------------------------------------------------------------------
_KB_MASK64 = (1 << 64) - 1


def _kb_lookup(
    op: Any,
    bits: int,
    kb: dict[str, tuple[int, int]],
    *,
    entry_hi_zeros: int = 0,
) -> tuple[int, int]:
    w = max(1, min(64, int(bits)))
    m = (1 << w) - 1
    if isinstance(op, int):
        v = op & m
        return ((~v) & m, v)
    if isinstance(op, str):
        kz, ko = kb.get(op, (entry_hi_zeros, 0))
        kz_m = kz & m
        ko_m = (ko & m) & (~kz_m)
        return (kz_m, ko_m)
    return (0, 0)


def _kb_xor(kz1: int, ko1: int, kz2: int, ko2: int, m: int) -> tuple[int, int]:
    kz = ((kz1 & kz2) | (ko1 & ko2)) & m
    ko = ((kz1 & ko2) | (ko1 & kz2)) & m
    return (kz, ko & (~kz))


def _kb_add_core(kz1: int, ko1: int, kz2: int, ko2: int, carry_in: int, bits: int) -> tuple[int, int]:
    m = (1 << bits) - 1
    u_min1, u_max1 = ko1 & m, (~kz1) & m
    u_min2, u_max2 = ko2 & m, (~kz2) & m
    sum_min = u_min1 + u_min2 + carry_in
    sum_max = u_max1 + u_max2 + carry_in
    carry_min = (sum_min ^ u_min1 ^ u_min2) & m
    carry_max = (sum_max ^ u_max1 ^ u_max2) & m
    carry_kz = (~carry_max) & m
    carry_ko = carry_min & (~carry_kz) & m
    kz_x, ko_x = _kb_xor(kz1, ko1, kz2, ko2, m)
    return _kb_xor(kz_x, ko_x, carry_kz, carry_ko, m)


def _eval_intrinsic_const(subop: str, int_args: list[int], bits: int) -> int | None:
    w = max(1, int(bits))
    mask = (1 << w) - 1
    if subop == "rol" and len(int_args) == 2:
        v = int_args[0] & mask
        k = int_args[1] % w
        return v if k == 0 else (((v << k) | (v >> (w - k))) & mask)
    if subop == "ror" and len(int_args) == 2:
        v = int_args[0] & mask
        k = int_args[1] % w
        return v if k == 0 else (((v >> k) | (v << (w - k))) & mask)
    if subop == "bswap" and len(int_args) == 1:
        v = int_args[0] & mask
        n_b = max(2, w // 8)
        out = 0
        for i in range(n_b):
            out |= ((v >> (8 * i)) & 0xFF) << (8 * (n_b - 1 - i))
        return out & mask
    if subop == "udiv_const" and len(int_args) == 2:
        d = int_args[1] & mask
        if d == 0:
            return None
        return ((int_args[0] & mask) // d) & mask
    if subop == "sdiv_const" and len(int_args) == 2:
        sign_b = 1 << (w - 1)
        lu = int_args[0] & mask
        ru = int_args[1] & mask
        ls = (lu - (1 << w)) if (lu & sign_b) else lu
        rs = (ru - (1 << w)) if (ru & sign_b) else ru
        if rs == 0:
            return None
        q_abs = abs(ls) // abs(rs)
        q_s = -q_abs if ((ls < 0) ^ (rs < 0)) else q_abs
        return q_s & mask
    if subop == "bitfield" and len(int_args) == 3:
        v = int_args[0] & mask
        lo, width = int_args[1], int_args[2]
        if lo < 0 or width <= 0:
            return 0
        return ((v >> lo) & ((1 << width) - 1)) & mask
    return None


def _compute_known_bits(fn: VirFunction) -> dict[str, tuple[int, int]]:
    """Compute forward Known-Bits ``(known_zero, known_one)`` per strict-SSA variable with loop widening."""
    if not fn.blocks:
        return {}
    def_counts: dict[str, int] = {}
    for b in fn.blocks:
        for ins in b.insns:
            if ins.dst:
                def_counts[ins.dst] = def_counts.get(ins.dst, 0) + 1
    strict_defs = {v for v, c in def_counts.items() if c == 1}
    entry_hi_zeros = 0xFFFFFFFF00000000 if fn.word_bits == 32 else 0

    kb: dict[str, tuple[int, int]] = {}
    rpo = _compute_rpo(fn)

    def _with_width(kz_w: int, ko_w: int, w: int) -> tuple[int, int]:
        m = (1 << w) - 1
        hi_z = _KB_MASK64 ^ m
        kz_c = (kz_w & m) | hi_z
        ko_c = (ko_w & m) & (~kz_c)
        return (kz_c, ko_c)

    def _tz(kz_w: int, w: int) -> int:
        cnt_z = 0
        while cnt_z < w and ((kz_w >> cnt_z) & 1):
            cnt_z += 1
        return cnt_z

    for rnd in range(8):
        changed = False
        for b in rpo:
            for ins in b.insns:
                if not ins.dst:
                    continue
                if ins.dst not in strict_defs:
                    if kb.get(ins.dst) != (0, 0):
                        kb[ins.dst] = (0, 0)
                        changed = True
                    continue
                w = max(1, min(64, int(ins.bits)))
                m = (1 << w) - 1
                new_kb: tuple[int, int] | None = None

                if ins.op == "PHI":
                    acc_kz: int | None = None
                    acc_ko: int | None = None
                    for _p, v in ins.args:
                        if isinstance(v, str) and v in strict_defs and v not in kb:
                            continue
                        if isinstance(v, int):
                            vv = v & m
                            vkz, vko = _with_width((~vv) & m, vv, w)
                        elif isinstance(v, str):
                            vkz, vko = kb.get(v, (entry_hi_zeros, 0))
                        else:
                            vkz, vko = (0, 0)
                        if acc_kz is None:
                            acc_kz, acc_ko = vkz, vko
                        else:
                            acc_kz &= vkz
                            acc_ko = (acc_ko or 0) & vko
                    if acc_kz is None:
                        continue
                    new_kb = (acc_kz, (acc_ko or 0) & (~acc_kz))
                    if rnd >= 6 and ins.dst in kb and kb[ins.dst] != new_kb:
                        new_kb = (entry_hi_zeros if w <= 32 else 0, 0)
                elif ins.op == "ASSIGN" and ins.args:
                    a0 = ins.args[0]
                    if isinstance(a0, str) and a0 in strict_defs and a0 not in kb:
                        continue
                    kz0, ko0 = _kb_lookup(a0, w, kb, entry_hi_zeros=entry_hi_zeros)
                    new_kb = _with_width(kz0, ko0, w)
                elif ins.op == "UNOP" and ins.args:
                    a0 = ins.args[0]
                    if isinstance(a0, str) and a0 in strict_defs and a0 not in kb:
                        continue
                    kz0, ko0 = _kb_lookup(a0, w, kb, entry_hi_zeros=entry_hi_zeros)
                    if ins.subop == "~":
                        new_kb = _with_width(ko0, kz0, w)
                    else:
                        # `-x == ~x + 1`
                        kzn, kon = _kb_add_core(ko0, kz0, m, 0, 1, w)
                        new_kb = _with_width(kzn, kon, w)
                elif ins.op == "BINOP" and len(ins.args) >= 2:
                    a0, a1 = ins.args[0], ins.args[1]
                    if (isinstance(a0, str) and a0 in strict_defs and a0 not in kb) or (
                        isinstance(a1, str) and a1 in strict_defs and a1 not in kb
                    ):
                        continue
                    kz1, ko1 = _kb_lookup(a0, w, kb, entry_hi_zeros=entry_hi_zeros)
                    kz2, ko2 = _kb_lookup(a1, w, kb, entry_hi_zeros=entry_hi_zeros)
                    if ins.subop == "&":
                        new_kb = _with_width(kz1 | kz2, ko1 & ko2, w)
                    elif ins.subop == "|":
                        new_kb = _with_width(kz1 & kz2, ko1 | ko2, w)
                    elif ins.subop == "^":
                        kzx, kox = _kb_xor(kz1, ko1, kz2, ko2, m)
                        new_kb = _with_width(kzx, kox, w)
                    elif ins.subop == "<<":
                        if (kz2 | ko2) == m:
                            sh_m = 63 if w > 32 else 31
                            k = ko2 & sh_m
                            if k >= w:
                                new_kb = _with_width(m, 0, w)
                            else:
                                low_z = (1 << k) - 1
                                new_kb = _with_width(((kz1 << k) & m) | low_z, (ko1 << k) & m, w)
                        else:
                            tz1 = _tz(kz1, w)
                            new_kb = _with_width((1 << tz1) - 1, 0, w)
                    elif ins.subop == ">>":
                        if (kz2 | ko2) == m:
                            sh_m = 63 if w > 32 else 31
                            k = ko2 & sh_m
                            if k >= w:
                                new_kb = _with_width(m, 0, w)
                            else:
                                high_z = m ^ (m >> k)
                                new_kb = _with_width((kz1 >> k) | high_z, ko1 >> k, w)
                        else:
                            u_max1 = (~kz1) & m
                            bl = u_max1.bit_length()
                            high_z = m ^ ((1 << bl) - 1) if bl < w else 0
                            new_kb = _with_width(high_z, 0, w)
                    elif ins.subop == "+":
                        kza, koa = _kb_add_core(kz1, ko1, kz2, ko2, 0, w)
                        new_kb = _with_width(kza, koa, w)
                    elif ins.subop == "-":
                        kzs, kos = _kb_add_core(kz1, ko1, ko2, kz2, 1, w)
                        new_kb = _with_width(kzs, kos, w)
                    elif ins.subop == "*":
                        if (kz1 | ko1) == m and (kz2 | ko2) == m:
                            p = (ko1 * ko2) & m
                            new_kb = _with_width((~p) & m, p, w)
                        else:
                            tz_p = min(w, _tz(kz1, w) + _tz(kz2, w))
                            low_z = (1 << tz_p) - 1
                            u_max_p = ((~kz1) & m) * ((~kz2) & m)
                            high_z = (m ^ ((1 << u_max_p.bit_length()) - 1)) if u_max_p < (1 << w) else 0
                            new_kb = _with_width(low_z | high_z, 0, w)
                    else:
                        new_kb = _with_width(0, 0, w)
                elif ins.op == "LOAD":
                    new_kb = _with_width(0, 0, w)
                elif ins.op == "INTRINSIC":
                    if all(isinstance(a, int) for a in ins.args):
                        cv = _eval_intrinsic_const(ins.subop, [int(a) for a in ins.args], w)
                        if cv is not None:
                            new_kb = _with_width((~cv) & m, cv, w)
                    if new_kb is None:
                        if ins.subop == "bitfield" and len(ins.args) == 3 and isinstance(ins.args[2], int):
                            bf_w = max(0, min(w, int(ins.args[2])))
                            bf_z = m ^ ((1 << bf_w) - 1)
                            new_kb = _with_width(bf_z, 0, w)
                        elif ins.subop == "udiv_const" and len(ins.args) == 2 and isinstance(ins.args[1], int) and ins.args[1] > 0:
                            kz_n, _ = _kb_lookup(ins.args[0], w, kb, entry_hi_zeros=entry_hi_zeros)
                            q_max = ((~kz_n) & m) // int(ins.args[1])
                            q_z = m ^ ((1 << q_max.bit_length()) - 1) if q_max < (1 << w) else 0
                            new_kb = _with_width(q_z, 0, w)
                        else:
                            new_kb = _with_width(0, 0, w)
                else:
                    # CALL_EXT / CALL_VMT: do not assume narrow return zero-extension if bits defaulted to 32 on x64
                    new_kb = (entry_hi_zeros, 0)

                if new_kb is not None and kb.get(ins.dst) != new_kb:
                    kb[ins.dst] = new_kb
                    changed = True
        if not changed:
            break

    for v in strict_defs:
        if v not in kb:
            kb[v] = (entry_hi_zeros, 0)
    return kb


def _eval_rel_with_known_bits(
    op: str,
    l_op: Operand,
    r_op: Operand,
    bits: int,
    kb: dict[str, tuple[int, int]],
) -> bool | None:
    """Prove a relational ``BR_COND`` ``True`` or ``False`` from Known-Bits intervals & bit conflicts."""
    norm = normalize_rel_op(op)
    w = max(1, min(64, int(bits)))
    m = (1 << w) - 1
    sign_b = 1 << (w - 1)
    kz_l, ko_l = _kb_lookup(l_op, w, kb)
    kz_r, ko_r = _kb_lookup(r_op, w, kb)

    if (kz_l | ko_l) == m and (kz_r | ko_r) == m:
        return eval_rel_op_const(norm, ko_l, ko_r, w)

    # Provably conflicting bit positions (`1` on one side and `0` on the other)
    has_bit_conflict = ((ko_l & kz_r) | (kz_l & ko_r)) != 0
    if norm == "==":
        if has_bit_conflict:
            return False
        return None
    if norm == "!=":
        if has_bit_conflict:
            return True
        return None

    u_min_l, u_max_l = ko_l, (~kz_l) & m
    u_min_r, u_max_r = ko_r, (~kz_r) & m
    if norm == "<u":
        if u_max_l < u_min_r:
            return True
        if u_min_l >= u_max_r:
            return False
        return None
    if norm == "<=u":
        if u_max_l <= u_min_r:
            return True
        if u_min_l > u_max_r:
            return False
        return None
    if norm == ">u":
        if u_min_l > u_max_r:
            return True
        if u_max_l <= u_min_r:
            return False
        return None
    if norm == ">=u":
        if u_min_l >= u_max_r:
            return True
        if u_max_l < u_min_r:
            return False
        return None

    def _signed_bounds(kz: int, ko: int) -> tuple[int, int]:
        low_m = sign_b - 1
        if not (kz & sign_b):
            s_min = (sign_b | (ko & low_m)) - (1 << w)
        else:
            s_min = ko & low_m
        if not (ko & sign_b):
            s_max = (~kz) & low_m
        else:
            s_max = (sign_b | ((~kz) & low_m)) - (1 << w)
        return (s_min, s_max)

    s_min_l, s_max_l = _signed_bounds(kz_l, ko_l)
    s_min_r, s_max_r = _signed_bounds(kz_r, ko_r)
    if norm == "<s":
        if s_max_l < s_min_r:
            return True
        if s_min_l >= s_max_r:
            return False
    elif norm == "<=s":
        if s_max_l <= s_min_r:
            return True
        if s_min_l > s_max_r:
            return False
    elif norm == ">s":
        if s_min_l > s_max_r:
            return True
        if s_max_l <= s_min_r:
            return False
    elif norm == ">=s":
        if s_min_l >= s_max_r:
            return True
        if s_max_l < s_min_r:
            return False
    return None


def _try_match_bit_perm_idiom(
    ins: VirInsn,
    def_map: dict[str, VirInsn],
    kb: dict[str, tuple[int, int]],
    word_bits: int,
) -> VirInsn | None:
    """Recognize ``rol``, ``ror``, and ``bswap`` (16/32/64) via exact 64-lane bit-provenance tracking."""
    if ins.op != "BINOP" or ins.subop not in ("|", "^", "+") or not ins.dst:
        return None
    entry_hi_zeros = 0xFFFFFFFF00000000 if word_bits == 32 else 0
    memo: dict[str, tuple[str, tuple[int, ...], bool] | None] = {}

    def _lane_map(op: Any, depth: int = 8) -> tuple[str, tuple[int, ...], bool] | None:
        if not isinstance(op, str) or depth < 0:
            return None
        if op in memo:
            return memo[op]
        d_ins = def_map.get(op)
        if d_ins is None or d_ins.op not in ("ASSIGN", "BINOP") or depth == 0:
            kz_v, _ = kb.get(op, (entry_hi_zeros, 0))
            lanes = tuple(-1 if ((kz_v >> i) & 1) else i for i in range(64))
            res = (op, lanes, False)
            memo[op] = res
            return res

        w = max(1, min(64, int(d_ins.bits)))
        if d_ins.op == "ASSIGN" and d_ins.args:
            sub = _lane_map(d_ins.args[0], depth - 1)
            if sub is not None:
                b_var, l_sub, h_mask = sub
                lanes = tuple(l_sub[i] if i < w else -1 for i in range(64))
                memo[op] = (b_var, lanes, h_mask)
                return memo[op]

        if d_ins.op == "BINOP" and len(d_ins.args) == 2:
            a0, a1 = d_ins.args[0], d_ins.args[1]
            sop = d_ins.subop
            if sop == "&" and (isinstance(a0, int) ^ isinstance(a1, int)):
                var_part = a1 if isinstance(a0, int) else a0
                c_mask = int(a0 if isinstance(a0, int) else a1) & ((1 << w) - 1)
                # Only unwrap `& mask` into `var_part` if `var_part` is a compound shift/or node,
                # OR if `c_mask` is a byte/word width mask (`0xFF`, `0xFF00`, `0xFFFF`, `0xFFFFFFFF`, etc.)
                sub = _lane_map(var_part, depth - 1)
                if sub is not None:
                    b_var, l_sub, _ = sub
                    lanes = tuple(l_sub[i] if (i < w and ((c_mask >> i) & 1)) else -1 for i in range(64))
                    memo[op] = (b_var, lanes, True)
                    return memo[op]
            elif sop == "<<" and isinstance(a1, int):
                k = int(a1) & (63 if w > 32 else 31)
                sub = _lane_map(a0, depth - 1)
                if sub is not None and 0 <= k < w:
                    b_var, l_sub, h_m = sub
                    lanes = tuple(l_sub[i - k] if (k <= i < w) else -1 for i in range(64))
                    memo[op] = (b_var, lanes, h_m)
                    return memo[op]
            elif sop == ">>" and isinstance(a1, int):
                k = int(a1) & (63 if w > 32 else 31)
                sub = _lane_map(a0, depth - 1)
                if sub is not None and 0 <= k < w:
                    b_var, l_sub, h_m = sub
                    lanes = tuple(l_sub[i + k] if (0 <= i < w - k) else -1 for i in range(64))
                    memo[op] = (b_var, lanes, h_m)
                    return memo[op]
            elif sop in ("|", "^", "+"):
                s0 = _lane_map(a0, depth - 1)
                s1 = _lane_map(a1, depth - 1)
                if s0 is not None and s1 is not None and s0[0] == s1[0]:
                    l0, l1 = s0[1], s1[1]
                    if all(not (i < w and l0[i] != -1 and l1[i] != -1) for i in range(64)):
                        lanes = tuple((l0[i] if l0[i] != -1 else l1[i]) if i < w else -1 for i in range(64))
                        memo[op] = (s0[0], lanes, s0[2] or s1[2])
                        return memo[op]

        kz_v, _ = kb.get(op, (entry_hi_zeros, 0))
        lanes_leaf = tuple(-1 if ((kz_v >> i) & 1) else i for i in range(64))
        memo[op] = (op, lanes_leaf, False)
        return memo[op]

    top = _lane_map(ins.dst, 8)
    if top is None or top[0] == ins.dst:
        return None
    base_var, lanes, saw_mask = top

    # 1. Check `bswap` for W in (64, 32, 16)
    for w_bs in (64, 32, 16):
        if w_bs > ins.bits:
            continue
        if any(lanes[i] != -1 for i in range(w_bs, 64)):
            continue
        n_b = w_bs // 8
        expected_bs = [8 * (n_b - 1 - (i // 8)) + (i % 8) for i in range(w_bs)]
        if list(lanes[:w_bs]) == expected_bs:
            # For 16-bit `(x << 8) | (x >> 8)`, prefer `bswap16` when explicit byte masks were used or `ins.bits > 16`
            if w_bs == 16 and not saw_mask and ins.bits == 16:
                pass
            else:
                return VirInsn("INTRINSIC", dst=ins.dst, subop="bswap", args=[base_var], bits=w_bs, comment=ins.comment)

    # 2. Check `rol` / `ror` for W in (8, 16, 32, 64)
    for w_rot in (8, 16, 32, 64):
        if w_rot > ins.bits:
            continue
        if any(lanes[i] != -1 for i in range(w_rot, 64)):
            continue
        b0 = lanes[0]
        if not (0 < b0 < w_rot):
            continue
        k_rol = w_rot - b0
        if all(lanes[i] == ((i - k_rol) % w_rot) for i in range(w_rot)):
            # Preserve written shift direction (`(x << k) | (x >> (W-k))` -> rol, `(x >> r) | (x << (W-r))` -> ror)
            left_info = _lane_map(ins.args[0], 7)
            if left_info is not None and left_info[1][0] == b0:
                return VirInsn("INTRINSIC", dst=ins.dst, subop="ror", args=[base_var, b0], bits=w_rot, comment=ins.comment)
            return VirInsn("INTRINSIC", dst=ins.dst, subop="rol", args=[base_var, k_rol], bits=w_rot, comment=ins.comment)

    return None


def _try_match_magic_udiv_idiom(
    ins: VirInsn,
    def_map: dict[str, VirInsn],
    kb: dict[str, tuple[int, int]],
    word_bits: int,
) -> VirInsn | None:
    """Recognize unsigned constant division by magic multiplier with exact Granlund-Montgomery width proof."""
    if ins.op != "BINOP" or ins.subop != ">>" or not ins.dst or len(ins.args) != 2:
        return None
    if not isinstance(ins.args[1], int):
        return None
    entry_hi_zeros = 0xFFFFFFFF00000000 if word_bits == 32 else 0

    def _unwrap_u32_mask(u_op: Operand) -> Operand:
        if isinstance(u_op, str) and u_op in def_map:
            di = def_map[u_op]
            if di.op == "BINOP" and di.subop == "&" and len(di.args) == 2:
                v_p = di.args[0] if di.args[1] == 0xFFFFFFFF else (di.args[1] if di.args[0] == 0xFFFFFFFF else None)
                if isinstance(v_p, str):
                    kz_vp, _ = _kb_lookup(v_p, 64, kb, entry_hi_zeros=entry_hi_zeros)
                    if (kz_vp & 0xFFFFFFFF00000000) == 0xFFFFFFFF00000000:
                        return v_p
        return u_op

    sh = int(ins.args[1])
    src_op = ins.args[0]
    if not isinstance(src_op, str) or src_op not in def_map:
        return None
    src_ins = def_map[src_op]

    # Case 1: Direct `(u * M) >> s`
    if src_ins.op == "BINOP" and src_ins.subop == "*" and len(src_ins.args) == 2:
        a0, a1 = src_ins.args[0], src_ins.args[1]
        if isinstance(a0, int) ^ isinstance(a1, int):
            u_op = a1 if isinstance(a0, int) else a0
            magic = int(a0 if isinstance(a0, int) else a1)
            mul_w = max(1, min(64, int(src_ins.bits)))
            mul_mask = (1 << mul_w) - 1
            magic &= mul_mask
            if magic > 1 and 0 < sh < mul_w:
                kz_u, _ = _kb_lookup(u_op, mul_w, kb, entry_hi_zeros=entry_hi_zeros)
                u_max = (~kz_u) & mul_mask
                if u_max >= 2 and (u_max * magic) < (1 << mul_w):
                    cand_d = ((1 << sh) + (magic // 2)) // magic
                    for d in (cand_d - 1, cand_d, cand_d + 1):
                        if 2 <= d <= u_max:
                            e = magic * d - (1 << sh)
                            if e >= 0:
                                q_max = u_max // d
                                ok = ((u_max * magic) >> sh) == q_max and (((d - 1) * magic) >> sh) == 0
                                if ok and q_max >= 1:
                                    u2 = q_max * d - 1
                                    ok = ((u2 * magic) >> sh) == (q_max - 1)
                                if ok:
                                    out_bits = 32 if u_max <= 0xFFFFFFFF else ins.bits
                                    clean_u = _unwrap_u32_mask(u_op) if out_bits == 32 else u_op
                                    return VirInsn(
                                        "INTRINSIC",
                                        dst=ins.dst,
                                        subop="udiv_const",
                                        args=[clean_u, d],
                                        bits=out_bits,
                                        comment=ins.comment,
                                    )

    # Case 2: Granlund-Montgomery 32-bit overflow add-fixup `(((u - t) >> 1) + t) >> sh2` where `t = (u * M) >> 32`
    if src_ins.op == "BINOP" and src_ins.subop == "+" and len(src_ins.args) == 2 and 1 <= sh <= 31:
        for t_cand, half_cand in ((src_ins.args[0], src_ins.args[1]), (src_ins.args[1], src_ins.args[0])):
            if not (isinstance(t_cand, str) and isinstance(half_cand, str)):
                continue
            t_ins = def_map.get(t_cand)
            h_ins = def_map.get(half_cand)
            if t_ins is None or h_ins is None:
                continue
            if not (t_ins.op == "BINOP" and t_ins.subop == ">>" and t_ins.args[1] == 32 and isinstance(t_ins.args[0], str)):
                continue
            if not (h_ins.op == "BINOP" and h_ins.subop == ">>" and h_ins.args[1] == 1 and isinstance(h_ins.args[0], str)):
                continue
            mul_ins = def_map.get(t_ins.args[0])
            sub_ins = def_map.get(h_ins.args[0])
            if mul_ins is None or sub_ins is None:
                continue
            if not (sub_ins.op == "BINOP" and sub_ins.subop == "-" and sub_ins.args[1] == t_cand):
                continue
            u_op = sub_ins.args[0]
            if not (mul_ins.op == "BINOP" and mul_ins.subop == "*" and len(mul_ins.args) == 2):
                continue
            m0, m1 = mul_ins.args[0], mul_ins.args[1]
            if not ((m0 == u_op and isinstance(m1, int)) or (m1 == u_op and isinstance(m0, int))):
                continue
            magic = int(m1 if m0 == u_op else m0) & 0xFFFFFFFF
            mul_w = max(1, min(64, int(mul_ins.bits)))
            kz_u, _ = _kb_lookup(u_op, mul_w, kb, entry_hi_zeros=entry_hi_zeros)
            u_max = (~kz_u) & ((1 << mul_w) - 1)
            if mul_w == 64 and 2 <= u_max <= 0xFFFFFFFF and 0 < magic < (1 << 32):
                m_eff = (1 << 32) + magic
                s_eff = 33 + sh
                cand_d = ((1 << s_eff) + (m_eff // 2)) // m_eff
                for d in (cand_d - 1, cand_d, cand_d + 1):
                    if 2 <= d <= u_max:
                        e = m_eff * d - (1 << s_eff)
                        q_max = u_max // d
                        if e > 0 and (e * q_max + m_eff * (d - 1)) < (1 << s_eff):
                            def _eval_gm(uv: int) -> int:
                                tv = (uv * magic) >> 32
                                return (tv + ((uv - tv) >> 1)) >> sh

                            test_pts = {0, d - 1, d, u_max, q_max * d}
                            if q_max >= 1:
                                test_pts.add(q_max * d - 1)
                            if all(_eval_gm(pt) == (pt // d) for pt in test_pts if 0 <= pt <= u_max):
                                clean_u = _unwrap_u32_mask(u_op)
                                return VirInsn(
                                    "INTRINSIC",
                                    dst=ins.dst,
                                    subop="udiv_const",
                                    args=[clean_u, d],
                                    bits=32,
                                    comment=ins.comment,
                                )
    return None


def _pass2b_known_bits_and_idioms(fn: VirFunction) -> None:
    """Propagate Known-Bits, fold redundant bitmasks, and recognize rotate/bswap/magic-div idioms."""
    if not fn.blocks:
        return
    kb = _compute_known_bits(fn)
    entry_hi_zeros = 0xFFFFFFFF00000000 if fn.word_bits == 32 else 0

    def_counts: dict[str, int] = {}
    for b in fn.blocks:
        for ins in b.insns:
            if ins.dst:
                def_counts[ins.dst] = def_counts.get(ins.dst, 0) + 1
    def_map = {
        ins.dst: ins
        for b in fn.blocks
        for ins in b.insns
        if ins.dst and def_counts.get(ins.dst, 0) == 1
    }

    # 1. Recognize multi-instruction compiler / crypto idioms first (before sub-masks fold)
    idiom_rewritten = False
    for b in fn.blocks:
        for idx, ins in enumerate(b.insns):
            if not ins.dst or def_counts.get(ins.dst, 0) != 1:
                continue
            cand = _try_match_bit_perm_idiom(ins, def_map, kb, fn.word_bits)
            if cand is None:
                cand = _try_match_magic_udiv_idiom(ins, def_map, kb, fn.word_bits)
            if cand is not None:
                b.insns[idx] = cand
                def_map[ins.dst] = cand
                idiom_rewritten = True

    if idiom_rewritten:
        kb = _compute_known_bits(fn)

    # 2. Fold fully-determined SSA defs and redundant `&` / `|` / `^` bitmasks using `kb`
    for b in fn.blocks:
        for ins in b.insns:
            if not ins.dst or ins.op in ("LOAD", "CALL_EXT", "CALL_VMT"):
                continue
            w = max(1, min(64, int(ins.bits)))
            m = (1 << w) - 1
            if ins.dst in kb and ins.op != "ASSIGN":
                kz_d, ko_d = kb[ins.dst]
                if ((kz_d | ko_d) & m) == m:
                    ins.op = "ASSIGN"
                    ins.subop = ""
                    ins.args = [ko_d & m]
                    continue

            if ins.op == "BINOP" and len(ins.args) == 2:
                a0, a1 = ins.args[0], ins.args[1]
                if ins.subop == "&" and (isinstance(a0, int) ^ isinstance(a1, int)):
                    v_op = a1 if isinstance(a0, int) else a0
                    c_m = int(a0 if isinstance(a0, int) else a1) & m
                    kz_v, _ = _kb_lookup(v_op, w, kb, entry_hi_zeros=entry_hi_zeros)
                    # Every bit cleared by `c_m` (`~c_m & m`) is ALREADY known zero in `v_op`!
                    if (((~c_m) & m) & (~kz_v & m)) == 0:
                        ins.op = "ASSIGN"
                        ins.subop = ""
                        ins.args = [v_op]
                    elif (c_m & (~kz_v & m)) == 0:
                        ins.op = "ASSIGN"
                        ins.subop = ""
                        ins.args = [0]
                elif ins.subop == "|" and (isinstance(a0, int) ^ isinstance(a1, int)):
                    v_op = a1 if isinstance(a0, int) else a0
                    c_m = int(a0 if isinstance(a0, int) else a1) & m
                    _, ko_v = _kb_lookup(v_op, w, kb, entry_hi_zeros=entry_hi_zeros)
                    if (c_m & (~ko_v & m)) == 0:
                        ins.op = "ASSIGN"
                        ins.subop = ""
                        ins.args = [v_op]


def _pass3_sccp_constant_fold(fn: VirFunction) -> None:
    """Propagate constants & copies across blocks and fold constant `BR_COND` edges while keeping `PHI`s sound."""
    changed = True
    while changed:
        changed = False
        # Only propagate definitions that are strict SSA (defined exactly once in the entire function)
        def_counts: dict[str, int] = {}
        for b in fn.blocks:
            for ins in b.insns:
                if ins.dst:
                    def_counts[ins.dst] = def_counts.get(ins.dst, 0) + 1

        const_Or_copy: dict[str, Operand] = {}
        for b in fn.blocks:
            for ins in b.insns:
                if not ins.dst or def_counts.get(ins.dst, 0) != 1:
                    continue
                if ins.op == "ASSIGN" and ins.args[0] != ins.dst:
                    const_Or_copy[ins.dst] = ins.args[0]
                elif ins.op == "PHI":
                    vals = {v for _p, v in ins.args if v != ins.dst}
                    if len(vals) == 1:
                        const_Or_copy[ins.dst] = next(iter(vals))

        def _subst(x: Any) -> Any:
            seen: set[str] = set()
            cur = x
            while isinstance(cur, str) and cur in const_Or_copy and cur not in seen:
                seen.add(cur)
                cur = const_Or_copy[cur]
            return cur

        cfg_modified = False
        kb = _compute_known_bits(fn)
        for b in fn.blocks:
            for ins in b.insns:
                if ins.op == "PHI":
                    new_p = [(p, _subst(v)) for p, v in ins.args]
                    if new_p != ins.args:
                        ins.args = new_p
                        changed = True
                elif ins.op == "CALL_EXT":
                    na = [ins.args[0], *[_subst(a) for a in ins.args[1:]]]
                    if na != ins.args:
                        ins.args = na
                        changed = True
                elif ins.op == "BR_COND":
                    norm_op = normalize_rel_op(ins.subop)
                    if norm_op != ins.subop:
                        ins.subop = norm_op
                        changed = True
                    l_v, r_v = _subst(ins.args[0]), _subst(ins.args[1])
                    if [l_v, r_v] != ins.args[:2]:
                        ins.args[0], ins.args[1] = l_v, r_v
                        changed = True
                    cond_ok: bool | None = None
                    if isinstance(l_v, int) and isinstance(r_v, int):
                        cond_ok = eval_rel_op_const(ins.subop, l_v, r_v, ins.bits)
                    elif isinstance(l_v, str) and l_v == r_v:
                        cond_ok = ins.subop in ("==", "<=u", ">=u", "<=s", ">=s")
                    else:
                        cond_ok = _eval_rel_with_known_bits(ins.subop, l_v, r_v, ins.bits, kb)
                    if cond_ok is not None:
                        chosen = str(ins.args[2] if cond_ok else ins.args[3])
                        dropped = str(ins.args[3] if cond_ok else ins.args[2])
                        ins.op = "JMP"
                        ins.subop = ""
                        ins.args = [chosen]
                        changed = True
                        cfg_modified = True
                        if dropped != chosen:
                            fn.prune_phi_pred(dropped, b.block_id)
                elif ins.op == "SWITCH" and len(ins.args) >= 2:
                    sv = _subst(ins.args[0])
                    if sv != ins.args[0]:
                        ins.args[0] = sv
                        changed = True
                    const_sv: int | None = sv if isinstance(sv, int) else None
                    if const_sv is None and isinstance(sv, str) and sv in kb:
                        kz_s, ko_s = kb[sv]
                        mask_s = (1 << ins.bits) - 1
                        if ((kz_s | ko_s) & mask_s) == mask_s:
                            const_sv = ko_s & mask_s
                    if const_sv is not None:
                        mask_s = (1 << ins.bits) - 1
                        cv_norm = const_sv & mask_s
                        def_bid = str(ins.args[1])
                        all_tgts = {def_bid} | {str(tb) for _cv, tb in ins.args[2:]}
                        chosen = def_bid
                        for case_v, t_bid in ins.args[2:]:
                            if (int(case_v) & mask_s) == cv_norm:
                                chosen = str(t_bid)
                                break
                        ins.op = "JMP"
                        ins.subop = ""
                        ins.args = [chosen]
                        changed = True
                        cfg_modified = True
                        for dt in all_tgts:
                            if dt != chosen:
                                fn.prune_phi_pred(dt, b.block_id)
                elif ins.op != "JMP":
                    na = [_subst(a) for a in ins.args]
                    if na != ins.args:
                        ins.args = na
                        changed = True

                # Evaluate constant BINOP / UNOP / INTRINSIC
                if ins.op == "BINOP" and isinstance(ins.args[0], int) and isinstance(ins.args[1], int):
                    mask = (1 << ins.bits) - 1
                    sh_m = 63 if ins.bits > 32 else 31
                    lv, rv = ins.args[0] & mask, ins.args[1] & mask
                    res_c: int | None = None
                    if ins.subop == "+":
                        res_c = (lv + rv) & mask
                    elif ins.subop == "-":
                        res_c = (lv - rv) & mask
                    elif ins.subop == "*":
                        res_c = (lv * rv) & mask
                    elif ins.subop == "^":
                        res_c = (lv ^ rv) & mask
                    elif ins.subop == "&":
                        res_c = (lv & rv) & mask
                    elif ins.subop == "|":
                        res_c = (lv | rv) & mask
                    elif ins.subop == "<<":
                        res_c = (lv << (rv & sh_m)) & mask
                    elif ins.subop == ">>":
                        res_c = (lv >> (rv & sh_m)) & mask
                    if res_c is not None:
                        ins.op = "ASSIGN"
                        ins.subop = ""
                        ins.args = [res_c]
                        changed = True
                elif ins.op == "UNOP" and isinstance(ins.args[0], int):
                    mask = (1 << ins.bits) - 1
                    v0 = ins.args[0] & mask
                    ins.op = "ASSIGN"
                    ins.args = [((-v0) & mask) if ins.subop == "neg" else ((~v0) & mask)]
                    ins.subop = ""
                    changed = True
                elif ins.op == "INTRINSIC" and ins.args and all(isinstance(a, int) for a in ins.args):
                    ic = _eval_intrinsic_const(ins.subop, [int(a) for a in ins.args], ins.bits)
                    if ic is not None:
                        ins.op = "ASSIGN"
                        ins.subop = ""
                        ins.args = [ic]
                        changed = True

        if cfg_modified:
            fn.recompute_cfg_links()
            if fn.cleanup_dead_phi_preds():
                changed = True

    fn.recompute_cfg_links()
    fn.cleanup_dead_phi_preds()


def _addr_base_offset(
    op: Any,
    def_map: dict[str, VirInsn],
    depth: int = 4,
) -> tuple[str | None, int | None]:
    """Resolve an address operand into ``(base_symbol_or___const__, byte_offset)`` for alias analysis."""
    if isinstance(op, int):
        return ("__const__", op)
    if not isinstance(op, str):
        return (None, None)
    if depth <= 0:
        return (op, 0)
    d_ins = def_map.get(op)
    if d_ins is None:
        return (op, 0)
    if d_ins.op == "ASSIGN" and d_ins.args:
        return _addr_base_offset(d_ins.args[0], def_map, depth - 1)
    if d_ins.op == "BINOP" and d_ins.subop in ("+", "-") and len(d_ins.args) == 2:
        b_l, o_l = _addr_base_offset(d_ins.args[0], def_map, depth - 1)
        b_r, o_r = _addr_base_offset(d_ins.args[1], def_map, depth - 1)
        if b_l is not None and o_l is not None and b_r == "__const__" and o_r is not None:
            return (b_l, o_l + o_r if d_ins.subop == "+" else o_l - o_r)
        if d_ins.subop == "+" and b_r is not None and o_r is not None and b_l == "__const__" and o_l is not None:
            return (b_r, o_r + o_l)
    return (None, None)


def _may_alias(
    a1: Any,
    bits1: int,
    a2: Any,
    bits2: int,
    def_map: dict[str, VirInsn],
) -> bool:
    """Conservative memory alias check over byte intervals ``[addr, addr + width_bytes)``."""
    b1, o1 = _addr_base_offset(a1, def_map)
    b2, o2 = _addr_base_offset(a2, def_map)
    w1 = max(1, int(bits1) // 8)
    w2 = max(1, int(bits2) // 8)
    if b1 is not None and b1 == b2 and o1 is not None and o2 is not None:
        return (o1 < o2 + w2) and (o2 < o1 + w1)
    # Different symbolic bases (e.g. `p` vs `q`, or unknown vs constant) may alias!
    return True


def _pass4_forward_memory_stores(fn: VirFunction) -> None:
    """Conservative alias-safe store-to-load forwarding and overwritten dead-store elimination."""
    stk_var_re = re.compile(r"^stack_0x([0-9a-fA-F]+)$")
    def_map = {ins.dst: ins for b in fn.blocks for ins in b.insns if ins.dst}
    word_bytes = max(4, fn.word_bits // 8)

    for b in fn.blocks:
        known_mem: dict[tuple[Operand, int], Operand] = {}
        known_const_addr: dict[int, Operand] = {}
        last_store_idx: dict[tuple[Operand, int], int] = {}
        dead_indices: set[int] = set()

        def _subst_stk_var(op_v: Any) -> Any:
            if isinstance(op_v, str):
                m_sv = stk_var_re.match(op_v)
                if m_sv:
                    a_i = int(m_sv.group(1), 16)
                    if a_i in known_const_addr:
                        return known_const_addr[a_i]
            return op_v

        for idx, ins in enumerate(b.insns):
            if ins.op not in ("PHI", "JMP"):
                if ins.op == "CALL_EXT":
                    ins.args = [ins.args[0], *[_subst_stk_var(a) for a in ins.args[1:]]]
                elif ins.op == "BR_COND":
                    ins.args[0] = _subst_stk_var(ins.args[0])
                    ins.args[1] = _subst_stk_var(ins.args[1])
                elif ins.op == "SWITCH":
                    if ins.args:
                        ins.args[0] = _subst_stk_var(ins.args[0])
                else:
                    ins.args = [_subst_stk_var(a) for a in ins.args]

            if ins.op in ("CALL_EXT", "CALL_VMT"):
                known_mem.clear()
                known_const_addr.clear()
                last_store_idx.clear()
            elif ins.op == "STORE":
                s_addr, s_val, s_bits = ins.args[0], ins.args[1], ins.bits
                key = (s_addr, s_bits)
                # Only delete a previous identical `(addr, bits)` store if no intervening aliasing LOAD/STORE/CALL cleared it
                if key in last_store_idx:
                    dead_indices.add(last_store_idx[key])
                # Invalidate ALL potentially-aliasing cached loads/stores/const slots
                for k_m in [k for k in known_mem if _may_alias(s_addr, s_bits, k[0], k[1], def_map)]:
                    known_mem.pop(k_m, None)
                for c_a in [c for c in known_const_addr if _may_alias(s_addr, s_bits, c, word_bytes * 8, def_map)]:
                    known_const_addr.pop(c_a, None)
                for k_s in [k for k in last_store_idx if _may_alias(s_addr, s_bits, k[0], k[1], def_map)]:
                    last_store_idx.pop(k_s, None)

                known_mem[key] = s_val
                last_store_idx[key] = idx
                if isinstance(s_addr, int) and s_bits == fn.word_bits:
                    known_const_addr[s_addr] = s_val
            elif ins.op == "LOAD" and ins.dst:
                l_addr, l_bits = ins.args[0], ins.bits
                key = (l_addr, l_bits)
                if key in known_mem:
                    ins.op = "ASSIGN"
                    ins.args = [known_mem[key]]
                else:
                    # This LOAD reads live memory: preserve every prior store that may alias it!
                    for k_s in [k for k in last_store_idx if _may_alias(l_addr, l_bits, k[0], k[1], def_map)]:
                        last_store_idx.pop(k_s, None)
                    known_mem[key] = ins.dst

        if dead_indices:
            b.insns = [ins for idx, ins in enumerate(b.insns) if idx not in dead_indices]


_KNOWN_STACK_BASE_VARS = frozenset({"esp_0", "rsp_0", "vsp_0", "esp", "rsp"})


def _resolve_const_int(op: Any, def_map: dict[str, VirInsn], depth: int = 3) -> int | None:
    if isinstance(op, int):
        return op
    if depth <= 0 or not isinstance(op, str):
        return None
    d_ins = def_map.get(op)
    if d_ins is not None and d_ins.op == "ASSIGN" and d_ins.args:
        return _resolve_const_int(d_ins.args[0], def_map, depth - 1)
    return None


def _classify_local_stack_op(
    op: Any,
    def_map: dict[str, VirInsn],
    intervals: list[tuple[int, int]],
    depth: int = 4,
) -> tuple[int | None, bool]:
    """Return ``(interval_idx, is_exact_const)`` ONLY when ``op`` is provably a local-stack address.

    Strictly rejects arbitrary pointer expressions like ``arg_ptr + 0x80000`` where an integer
    offset happens to fall inside a stack range; only accepts exact stack constants, known stack
    base registers (`esp_0`/`rsp_0`/`vsp_0`), or `stack_base +/- small_const_offset`.
    """
    if isinstance(op, int):
        for idx_i, (lo, hi) in enumerate(intervals):
            if lo <= op < hi:
                return (idx_i, True)
        return (None, False)
    if not isinstance(op, str):
        return (None, False)
    if op in _KNOWN_STACK_BASE_VARS or op.startswith("vsp_"):
        return (0, False) if intervals else (None, False)
    if depth <= 0:
        return (None, False)
    d_ins = def_map.get(op)
    if d_ins is None:
        return (None, False)
    if d_ins.op == "ASSIGN" and d_ins.args:
        return _classify_local_stack_op(d_ins.args[0], def_map, intervals, depth - 1)
    if d_ins.op == "BINOP" and d_ins.subop in ("+", "-") and len(d_ins.args) == 2:
        c_r = _resolve_const_int(d_ins.args[1], def_map)
        c_l = _resolve_const_int(d_ins.args[0], def_map)
        # Only `stack_addr +/- small_const_offset` (or `small_const_offset + stack_addr`)
        if c_r is not None:
            l_idx, l_exact = _classify_local_stack_op(d_ins.args[0], def_map, intervals, depth - 1)
            if l_idx is not None:
                if l_exact and c_l is not None:
                    res_a = c_l + c_r if d_ins.subop == "+" else c_l - c_r
                    lo, hi = intervals[l_idx]
                    if lo <= res_a < hi:
                        return (l_idx, True)
                    return (None, False)
                if abs(c_r) <= 0x80000 or (0xFFFFFFFFFFF80000 <= c_r <= 0xFFFFFFFFFFFFFFFF) or (0xFFF80000 <= c_r <= 0xFFFFFFFF):
                    return (l_idx, False)
        if d_ins.subop == "+" and c_l is not None:
            r_idx, r_exact = _classify_local_stack_op(d_ins.args[1], def_map, intervals, depth - 1)
            if r_idx is not None and not r_exact:
                if abs(c_l) <= 0x80000 or (0xFFFFFFFFFFF80000 <= c_l <= 0xFFFFFFFFFFFFFFFF) or (0xFFF80000 <= c_l <= 0xFFFFFFFF):
                    return (r_idx, False)
    return (None, False)


def _pass5_eliminate_dead_code(fn: VirFunction) -> None:
    """Prune unreachable blocks, eliminate dead local-stack stores, and sweep unused SSA defs (`ADCE`)."""
    # 1. Reachability from entry block `blocks[0]`
    if fn.blocks:
        bmap = fn.block_map()
        reach: set[str] = set()
        q = [fn.blocks[0].block_id]
        while q:
            cur = q.pop()
            if cur in reach or cur not in bmap:
                continue
            reach.add(cur)
            for s in bmap[cur].succs:
                if s not in reach:
                    q.append(s)
        fn.blocks = [b for b in fn.blocks if b.block_id in reach]
        fn.recompute_cfg_links()
        fn.cleanup_dead_phi_preds()

    # 2. Fixed-point backward liveness of SSA defs + Dead Local-Stack Store Elimination
    side_effect_ops = {"STORE", "CALL_EXT", "CALL_VMT", "BR_COND", "SWITCH", "JMP", "RET"}
    intervals = list(fn.stack_ranges or [(0x60000, 0x180000)])
    stk_var_re = re.compile(r"^stack_0x([0-9a-fA-F]+)$")

    changed = True
    while changed:
        changed = False
        def_map = {ins.dst: ins for b in fn.blocks for ins in b.insns if ins.dst}
        used_vars: set[str] = set()
        for b in fn.blocks:
            for ins in b.insns:
                used_vars |= ins.uses()

        # Analyze surviving stack reads and pointer escapes per local-stack interval
        iv_dyn_read: dict[int, bool] = {i: False for i in range(len(intervals))}
        iv_const_bytes: dict[int, set[int]] = {i: set() for i in range(len(intervals))}

        for uv in used_vars:
            m_sv = stk_var_re.match(uv)
            if m_sv:
                sv_addr = int(m_sv.group(1), 16)
                iv_i, _ = _classify_local_stack_op(sv_addr, def_map, intervals)
                if iv_i is not None:
                    for b_off in range(8):
                        iv_const_bytes[iv_i].add(sv_addr + b_off)

        for b in fn.blocks:
            for ins in b.insns:
                if ins.op == "LOAD" and ins.args:
                    iv_i, is_c = _classify_local_stack_op(ins.args[0], def_map, intervals)
                    if iv_i is not None:
                        if is_c and isinstance(ins.args[0], int):
                            w_b = max(1, ins.bits // 8)
                            for b_off in range(w_b):
                                iv_const_bytes[iv_i].add(ins.args[0] + b_off)
                        else:
                            iv_dyn_read[iv_i] = True
                elif ins.op in ("CALL_EXT", "CALL_VMT"):
                    call_args = ins.args[1:] if ins.op == "CALL_EXT" else ins.args
                    for ca in call_args:
                        iv_i, _ = _classify_local_stack_op(ca, def_map, intervals)
                        if iv_i is not None:
                            iv_dyn_read[iv_i] = True
                elif ins.op == "STORE" and len(ins.args) >= 2:
                    # Stack pointer escaping via store-value (`*out_ptr = &local_buf`)
                    iv_esc, _ = _classify_local_stack_op(ins.args[1], def_map, intervals)
                    if iv_esc is not None:
                        iv_dyn_read[iv_esc] = True
                elif ins.op == "RET" and ins.args:
                    iv_esc, _ = _classify_local_stack_op(ins.args[0], def_map, intervals)
                    if iv_esc is not None:
                        iv_dyn_read[iv_esc] = True

        for b in fn.blocks:
            # For single-exit leaf blocks (`not b.succs`), also find the last instruction index that reads each interval
            last_read_idx_by_iv: dict[int, int] = {}
            if not b.succs:
                for idx_ins, ins in enumerate(b.insns):
                    if ins.op == "LOAD" and ins.args:
                        iv_i, _ = _classify_local_stack_op(ins.args[0], def_map, intervals)
                        if iv_i is not None:
                            last_read_idx_by_iv[iv_i] = idx_ins
                    elif ins.op in ("CALL_EXT", "CALL_VMT"):
                        for iv_all in range(len(intervals)):
                            last_read_idx_by_iv[iv_all] = idx_ins
                    elif ins.op == "STORE" and len(ins.args) >= 2:
                        iv_esc, _ = _classify_local_stack_op(ins.args[1], def_map, intervals)
                        if iv_esc is not None:
                            last_read_idx_by_iv[iv_esc] = idx_ins
                    elif ins.op == "RET" and ins.args:
                        iv_esc, _ = _classify_local_stack_op(ins.args[0], def_map, intervals)
                        if iv_esc is not None:
                            last_read_idx_by_iv[iv_esc] = idx_ins

            kept: list[VirInsn] = []
            for idx_ins, ins in enumerate(b.insns):
                if ins.op == "STORE" and len(ins.args) >= 2:
                    iv_i, is_c = _classify_local_stack_op(ins.args[0], def_map, intervals)
                    if iv_i is not None:
                        w_b = max(1, ins.bits // 8)
                        # Dead Case A: No dynamic stack reads/escapes in this interval, and none of the stored bytes are ever loaded
                        if not iv_dyn_read[iv_i] and is_c and isinstance(ins.args[0], int):
                            if not any((ins.args[0] + bo) in iv_const_bytes[iv_i] for bo in range(w_b)):
                                changed = True
                                continue
                        # Dead Case B: Leaf exit block — store happens strictly after the last read/escape of this stack interval
                        if not b.succs and not iv_dyn_read[iv_i] and idx_ins > last_read_idx_by_iv.get(iv_i, -1):
                            if not (is_c and isinstance(ins.args[0], int) and any((ins.args[0] + bo) in iv_const_bytes[iv_i] for bo in range(w_b))):
                                changed = True
                                continue

                if ins.op in side_effect_ops or (ins.dst and ins.dst in used_vars):
                    kept.append(ins)
                else:
                    changed = True
            b.insns = kept


# ---------------------------------------------------------------------------
# Pass 6: Dominators, Post-Dominators, Natural Loops & High-Level CFG Structurer
# ---------------------------------------------------------------------------
def _dominates(idom: dict[str, str | None], dom_bid: str, node_bid: str) -> bool:
    if dom_bid == node_bid:
        return True
    cur: str | None = node_bid
    seen: set[str] = set()
    while cur is not None and cur not in seen:
        seen.add(cur)
        if cur == dom_bid:
            return True
        cur = idom.get(cur)
    return False


def _compute_dominators(fn: VirFunction) -> dict[str, str | None]:
    """Compute forward immediate dominators ``idom[bid]`` via Cooper-Harvey-Kennedy iterative RPO."""
    if not fn.blocks:
        return {}
    bmap = fn.block_map()
    entry_id = fn.blocks[0].block_id
    rpo_all = _compute_rpo(fn)

    # Restrict to blocks reachable from `entry_id`
    reach: set[str] = set()
    stk = [entry_id]
    while stk:
        c = stk.pop()
        if c in reach or c not in bmap:
            continue
        reach.add(c)
        for s in bmap[c].succs:
            if s not in reach:
                stk.append(s)

    rpo = [b for b in rpo_all if b.block_id in reach]
    rpo_idx = {b.block_id: idx for idx, b in enumerate(rpo)}
    idom_int: dict[str, str] = {entry_id: entry_id}

    def _intersect(b1: str, b2: str) -> str:
        f1, f2 = b1, b2
        while f1 != f2:
            while rpo_idx[f1] > rpo_idx[f2]:
                f1 = idom_int[f1]
            while rpo_idx[f2] > rpo_idx[f1]:
                f2 = idom_int[f2]
        return f1

    changed = True
    while changed:
        changed = False
        for b in rpo[1:]:
            bid = b.block_id
            init_preds = [p for p in b.preds if p in idom_int]
            if not init_preds:
                continue
            new_idom = init_preds[0]
            for p in init_preds[1:]:
                new_idom = _intersect(p, new_idom)
            if idom_int.get(bid) != new_idom:
                idom_int[bid] = new_idom
                changed = True

    out: dict[str, str | None] = {}
    for b in fn.blocks:
        if b.block_id == entry_id or b.block_id not in idom_int:
            out[b.block_id] = None
        else:
            out[b.block_id] = idom_int[b.block_id]
    return out


def _compute_post_dominators(fn: VirFunction) -> dict[str, str | None]:
    """Compute immediate post-dominators ``ipdom[bid]`` on the reverse CFG with ``__virtual_exit__``."""
    if not fn.blocks:
        return {}
    vexit = "__virtual_exit__"
    bmap = fn.block_map()
    all_ids = [b.block_id for b in fn.blocks]

    # Forward edges + virtual exit edges from all 0-succ (`RET`) blocks
    fwd_succs: dict[str, list[str]] = {b.block_id: list(b.succs) for b in fn.blocks}
    fwd_succs[vexit] = []
    for b in fn.blocks:
        if not b.succs:
            fwd_succs[b.block_id].append(vexit)

    # Ensure infinite loops (closed SCCs with no exit) also connect to `vexit` so every node reaches `vexit`
    rpo_fwd = [b.block_id for b in _compute_rpo(fn)]
    while True:
        rev_adj_tmp: dict[str, list[str]] = {nid: [] for nid in [*all_ids, vexit]}
        for u_id, s_list in fwd_succs.items():
            for v_id in s_list:
                if v_id in rev_adj_tmp:
                    rev_adj_tmp[v_id].append(u_id)
        can_exit: set[str] = set()
        q_e = [vexit]
        while q_e:
            cur_e = q_e.pop()
            if cur_e in can_exit:
                continue
            can_exit.add(cur_e)
            for p_e in rev_adj_tmp.get(cur_e, []):
                if p_e not in can_exit:
                    q_e.append(p_e)
        missing = [bid for bid in reversed(rpo_fwd) if bid not in can_exit and bid in bmap]
        if not missing:
            rev_succs = rev_adj_tmp
            break
        fwd_succs[missing[0]].append(vexit)

    # Reverse-CFG RPO starting from `vexit` (using `rev_succs` as edges in the reverse graph)
    visited: set[str] = set()
    post: list[str] = []

    def _rev_dfs(start_id: str) -> None:
        stack: list[tuple[str, int]] = [(start_id, 0)]
        visited.add(start_id)
        while stack:
            nid, idx_s = stack[-1]
            s_list = rev_succs.get(nid, [])
            if idx_s < len(s_list):
                stack[-1] = (nid, idx_s + 1)
                nxt = s_list[idx_s]
                if nxt not in visited:
                    visited.add(nxt)
                    stack.append((nxt, 0))
            else:
                stack.pop()
                post.append(nid)

    _rev_dfs(vexit)
    rev_rpo = list(reversed(post))
    rev_idx = {nid: i for i, nid in enumerate(rev_rpo)}
    ipdom_int: dict[str, str] = {vexit: vexit}

    def _intersect(b1: str, b2: str) -> str:
        f1, f2 = b1, b2
        while f1 != f2:
            while rev_idx[f1] > rev_idx[f2]:
                f1 = ipdom_int[f1]
            while rev_idx[f2] > rev_idx[f1]:
                f2 = ipdom_int[f2]
        return f1

    # Predecessors in reverse graph == `fwd_succs[nid]` in original CFG
    changed = True
    while changed:
        changed = False
        for nid in rev_rpo[1:]:
            init_p = [s for s in fwd_succs.get(nid, []) if s in ipdom_int]
            if not init_p:
                continue
            new_pdom = init_p[0]
            for s in init_p[1:]:
                new_pdom = _intersect(s, new_pdom)
            if ipdom_int.get(nid) != new_pdom:
                ipdom_int[nid] = new_pdom
                changed = True

    return {b.block_id: ipdom_int.get(b.block_id) for b in fn.blocks}


def _find_natural_loops(fn: VirFunction, idom: dict[str, str | None]) -> dict[str, set[str]]:
    """Identify natural loops ``{header_bid: set_of_loop_body_bids}`` from dominance backedges."""
    bmap = fn.block_map()
    loops: dict[str, set[str]] = {}
    for b in fn.blocks:
        for s in b.succs:
            if s in bmap and _dominates(idom, s, b.block_id):
                body = loops.setdefault(s, {s})
                if b.block_id not in body:
                    body.add(b.block_id)
                    stk = [b.block_id]
                    while stk:
                        cur = stk.pop()
                        for p in bmap[cur].preds:
                            if p in bmap and p not in body and _dominates(idom, s, p):
                                body.add(p)
                                stk.append(p)
    return loops


def _negate_cond_expr(ce: dict[str, Any]) -> dict[str, Any]:
    if ce.get("kind") == "logic":
        return {
            "kind": "logic",
            "op": "||" if ce["op"] == "&&" else "&&",
            "left": _negate_cond_expr(ce["left"]),
            "right": _negate_cond_expr(ce["right"]),
        }
    return {
        "kind": "cmp",
        "lhs": ce["lhs"],
        "op": negate_rel_op(str(ce["op"])),
        "rhs": ce["rhs"],
        "bits": int(ce.get("bits") or 32),
    }


def _format_cond_expr_text(ce: dict[str, Any]) -> str:
    if ce.get("kind") == "logic":
        return f"({_format_cond_expr_text(ce['left'])} {ce['op']} {_format_cond_expr_text(ce['right'])})"
    return f"{ce['lhs']} {ce['op']} {ce['rhs']}"


def _primary_cmp_fields(ce: dict[str, Any], default_bits: int) -> tuple[Any, str, Any, int]:
    cur = ce
    while cur.get("kind") == "logic":
        cur = cur["left"]
    return (
        cur["lhs"],
        normalize_rel_op(str(cur["op"])),
        cur["rhs"],
        int(cur.get("bits") or default_bits),
    )


def _coalesce_switch_bounds_guards(fn: VirFunction) -> None:
    """Fold redundant compiler jump-table bounds checks (`if (x - base >u N) goto def else goto sw`) into `SWITCH`."""
    merged = True
    while merged:
        merged = False
        bmap = fn.block_map()
        entry_id = fn.blocks[0].block_id if fn.blocks else None
        def_map = {ins.dst: ins for b in fn.blocks for ins in b.insns if ins.dst}
        for b in list(fn.blocks):
            if not b.insns or b.insns[-1].op != "BR_COND":
                continue
            br = b.insns[-1]
            t_id, f_id = str(br.args[2]), str(br.args[3])
            for sw_bid, def_cand, sw_on_true in ((t_id, f_id, True), (f_id, t_id, False)):
                if sw_bid == b.block_id or sw_bid == entry_id or sw_bid not in bmap:
                    continue
                sw_b = bmap[sw_bid]
                if sw_b.preds != [b.block_id] or not sw_b.insns or sw_b.insns[-1].op != "SWITCH":
                    continue
                if not all(i.op in ("ASSIGN", "BINOP", "UNOP") for i in sw_b.insns[:-1]):
                    continue
                sw_ins = sw_b.insns[-1]
                if len(sw_ins.args) < 2 or str(sw_ins.args[1]) != def_cand:
                    continue
                scrut = sw_ins.args[0]
                lhs_br, rhs_br = br.args[0], br.args[1]
                if not isinstance(rhs_br, int):
                    continue
                # Verify `lhs_br == scrut + bias` (either `lhs_br = scrut +/- c` or `scrut = lhs_br +/- c`)
                bias: int | None = None
                if lhs_br == scrut:
                    bias = 0
                elif isinstance(lhs_br, str) and lhs_br in def_map:
                    di = def_map[lhs_br]
                    if di.op == "BINOP" and di.subop in ("-", "+") and di.args[0] == scrut and isinstance(di.args[1], int):
                        bias = -int(di.args[1]) if di.subop == "-" else int(di.args[1])
                if bias is None and isinstance(scrut, str) and scrut in def_map:
                    ds = def_map[scrut]
                    if ds.op == "BINOP" and ds.subop in ("+", "-") and ds.args[0] == lhs_br and isinstance(ds.args[1], int):
                        bias = -int(ds.args[1]) if ds.subop == "+" else int(ds.args[1])
                if bias is None:
                    continue
                # Soundness proof: every case value in `sw_ins` MUST route through `sw_bid`, never `def_cand`!
                all_cases_enter_sw = True
                for cv, _tb in sw_ins.args[2:]:
                    cond_v = eval_rel_op_const(br.subop, int(cv) + bias, int(rhs_br), br.bits)
                    if cond_v != sw_on_true:
                        all_cases_enter_sw = False
                        break
                if all_cases_enter_sw:
                    fn.rewrite_phi_pred(sw_bid, b.block_id)
                    b.insns.pop()  # drop `BR_COND`
                    b.insns.extend(sw_b.insns)
                    # Cancel `(orig - c) + c -> orig` on the merged `SWITCH` scrutinee if present
                    merged_sw = b.insns[-1]
                    sc_op = merged_sw.args[0]
                    local_defs = {i.dst: i for i in b.insns if i.dst}
                    if isinstance(sc_op, str) and sc_op in local_defs:
                        d1 = local_defs[sc_op]
                        if d1.op == "BINOP" and d1.subop in ("+", "-") and isinstance(d1.args[0], str) and isinstance(d1.args[1], int):
                            d0 = local_defs.get(d1.args[0])
                            if (
                                d0 is not None
                                and d0.op == "BINOP"
                                and d0.subop in ("+", "-")
                                and isinstance(d0.args[1], int)
                                and d0.bits == d1.bits
                            ):
                                off0 = int(d0.args[1]) if d0.subop == "+" else -int(d0.args[1])
                                off1 = int(d1.args[1]) if d1.subop == "+" else -int(d1.args[1])
                                if ((off0 + off1) & ((1 << d1.bits) - 1)) == 0:
                                    merged_sw.args[0] = d0.args[0]
                    fn.blocks = [x for x in fn.blocks if x.block_id != sw_bid]
                    fn.recompute_cfg_links()
                    # Sweep dead local temps left over from the cancelled bounds-check bias
                    used_all: set[str] = set()
                    for blk_u in fn.blocks:
                        for ins_u in blk_u.insns:
                            used_all |= ins_u.uses()
                    b.insns = [
                        ins_b
                        for ins_b in b.insns
                        if ins_b.op in ("STORE", "CALL_EXT", "CALL_VMT", "BR_COND", "SWITCH", "JMP", "RET")
                        or (ins_b.dst and ins_b.dst in used_all)
                    ]
                    merged = True
                    break
            if merged:
                break


def _pass6_structure_control_flow(fn: VirFunction) -> None:
    """Coalesce linear blocks and recover structured AST via dominators, post-dominators, and natural loops."""
    # 0. Fold compiler bounds-guard `BR_COND` + `SWITCH` pairs
    _coalesce_switch_bounds_guards(fn)

    # 1. Coalesce `A -> B` when `A` ends with `JMP B`, `B.preds == [A]`, and `B` is not entry
    merged = True
    while merged:
        merged = False
        bmap = fn.block_map()
        entry_id = fn.blocks[0].block_id if fn.blocks else None
        for b in list(fn.blocks):
            if not b.insns or b.insns[-1].op != "JMP":
                continue
            tgt_id = str(b.insns[-1].args[0])
            if tgt_id == b.block_id or tgt_id == entry_id or tgt_id not in bmap:
                continue
            tgt_b = bmap[tgt_id]
            if tgt_b.preds == [b.block_id] and not any(i.op == "PHI" for i in tgt_b.insns):
                fn.rewrite_phi_pred(tgt_id, b.block_id)
                b.insns.pop()  # drop `JMP tgt_id`
                b.insns.extend(tgt_b.insns)
                fn.blocks = [x for x in fn.blocks if x.block_id != tgt_id]
                fn.recompute_cfg_links()
                merged = True
                break

    if not fn.blocks:
        fn.structured_ast = []
        return

    # 2. Compute Dominators, Post-Dominators, and Natural Loops (order-independent!)
    bmap = fn.block_map()
    idom = _compute_dominators(fn)
    ipdom = _compute_post_dominators(fn)
    loops = _find_natural_loops(fn, idom)
    vexit = "__virtual_exit__"
    emitted: set[str] = set()

    def _succ_has_conflicting_phi(target_bid: str, pred_a: str, pred_b: str) -> bool:
        tb = bmap.get(target_bid)
        if tb is None:
            return False
        for ins in tb.insns:
            if ins.op == "PHI":
                pmap = {p: v for p, v in ins.args}
                if pred_b in pmap and pmap.get(pred_a, pmap[pred_b]) != pmap[pred_b]:
                    return True
        return False

    def _can_fold_cond_mid(mid_id: str, cond_group: set[str], owner_id: str, stop_at: str | None) -> bool:
        if mid_id in emitted or mid_id in cond_group or mid_id == stop_at or mid_id in loops:
            return False
        mb = bmap.get(mid_id)
        if mb is None or not mb.preds or not (set(mb.preds) <= cond_group):
            return False
        if len(mb.insns) != 1 or mb.insns[0].op != "BR_COND":
            return False
        br_m = mb.insns[0]
        for s_id in (str(br_m.args[2]), str(br_m.args[3])):
            for g_id in cond_group:
                if _succ_has_conflicting_phi(s_id, g_id, mid_id):
                    return False
        return True

    def _fold_short_circuit(
        owner_id: str,
        init_ce: dict[str, Any],
        t_id: str,
        f_id: str,
        stop_at: str | None,
        *,
        allowed_set: set[str] | None = None,
    ) -> tuple[dict[str, Any], str, str]:
        ce = init_ce
        cond_group: set[str] = {owner_id}
        changed = True
        while changed:
            changed = False
            if (allowed_set is None or t_id in allowed_set) and _can_fold_cond_mid(t_id, cond_group, owner_id, stop_at):
                br2 = bmap[t_id].insns[0]
                c2 = {
                    "kind": "cmp",
                    "lhs": br2.args[0],
                    "op": normalize_rel_op(br2.subop),
                    "rhs": br2.args[1],
                    "bits": br2.bits,
                }
                t2, f2 = str(br2.args[2]), str(br2.args[3])
                if f2 == f_id:
                    emitted.add(t_id)
                    cond_group.add(t_id)
                    ce = {"kind": "logic", "op": "&&", "left": ce, "right": c2}
                    t_id = t2
                    changed = True
                    continue
                if t2 == f_id:
                    emitted.add(t_id)
                    cond_group.add(t_id)
                    ce = {"kind": "logic", "op": "&&", "left": ce, "right": _negate_cond_expr(c2)}
                    t_id = f2
                    changed = True
                    continue
            if (allowed_set is None or f_id in allowed_set) and _can_fold_cond_mid(f_id, cond_group, owner_id, stop_at):
                br2 = bmap[f_id].insns[0]
                c2 = {
                    "kind": "cmp",
                    "lhs": br2.args[0],
                    "op": normalize_rel_op(br2.subop),
                    "rhs": br2.args[1],
                    "bits": br2.bits,
                }
                t2, f2 = str(br2.args[2]), str(br2.args[3])
                if t2 == t_id:
                    emitted.add(f_id)
                    cond_group.add(f_id)
                    ce = {"kind": "logic", "op": "||", "left": ce, "right": c2}
                    f_id = f2
                    changed = True
                    continue
                if f2 == t_id:
                    emitted.add(f_id)
                    cond_group.add(f_id)
                    ce = {"kind": "logic", "op": "||", "left": ce, "right": _negate_cond_expr(c2)}
                    f_id = t2
                    changed = True
                    continue
        return (ce, t_id, f_id)

    def _extract_eq_cmp(br_ins: VirInsn) -> tuple[str, int, str, str] | None:
        sop = normalize_rel_op(br_ins.subop)
        if sop not in ("==", "!="):
            return None
        a0, a1 = br_ins.args[0], br_ins.args[1]
        if isinstance(a0, str) and isinstance(a1, int):
            scrut, cv = a0, int(a1)
        elif isinstance(a1, str) and isinstance(a0, int):
            scrut, cv = a1, int(a0)
        else:
            return None
        t_b, f_b = str(br_ins.args[2]), str(br_ins.args[3])
        return (scrut, cv, t_b, f_b) if sop == "==" else (scrut, cv, f_b, t_b)

    def _try_match_cascaded_switch(
        owner_id: str,
        first_br: VirInsn,
        stop_at: str | None,
    ) -> tuple[str, int, str, list[tuple[int, str]], list[str]] | None:
        first_eq = _extract_eq_cmp(first_br)
        if first_eq is None:
            return None
        scrut, cv0, tgt0, nxt_id = first_eq
        cases: list[tuple[int, str]] = [(cv0, tgt0)]
        seen_vals: set[int] = {cv0}
        mid_bids: list[str] = []
        while nxt_id in bmap and nxt_id not in emitted and nxt_id != owner_id and nxt_id != stop_at and nxt_id not in loops:
            nb = bmap[nxt_id]
            if len(nb.preds) != 1 or len(nb.insns) != 1 or nb.insns[0].op != "BR_COND":
                break
            nxt_eq = _extract_eq_cmp(nb.insns[0])
            if nxt_eq is None or nxt_eq[0] != scrut or nxt_eq[1] in seen_vals:
                break
            seen_vals.add(nxt_eq[1])
            mid_bids.append(nxt_id)
            cases.append((nxt_eq[1], nxt_eq[2]))
            nxt_id = nxt_eq[3]
        if len(cases) >= 3 and len({tb for _, tb in cases} | {nxt_id}) >= 2:
            return (scrut, first_br.bits, nxt_id, cases, mid_bids)
        return None

    def _ends_with_transfer(ast_nodes: list[dict[str, Any]]) -> bool:
        if not ast_nodes:
            return False
        tail = ast_nodes[-1]
        k = tail.get("kind")
        if k in ("break", "continue", "goto"):
            return True
        if k == "block":
            tb = bmap.get(str(tail.get("block_id") or ""))
            if tb and tb.insns and tb.insns[-1].op == "RET":
                return True
        return False

    def _is_short_leaf_ret(bid_x: str) -> bool:
        bx = bmap.get(bid_x)
        return (
            bx is not None
            and bid_x not in emitted
            and not bx.succs
            and len(bx.preds) == 1
            and bool(bx.insns)
            and bx.insns[-1].op == "RET"
            and len(bx.insns) <= 3
        )

    def _is_nontrivial_continuation(bid_y: str) -> bool:
        by = bmap.get(bid_y)
        if by is None or not by.succs:
            return False
        # Do not un-indent a pure leaf-return `else if` dispatch node (`if (k==1) ret A; else if (k==2) ret B; else ret C;`)
        y_body = [i for i in by.insns if i.op not in ("JMP", "BR_COND", "SWITCH")]
        if not y_body and all((s in bmap and not bmap[s].succs) for s in by.succs):
            return False
        return True

    # `loop_stack` entries: `(hdr_id, loop_body_set, loop_exit_id)`
    LoopFrame = tuple[str, set[str], str | None]

    def _build_arm(
        target_id: str,
        stop_at: str | None,
        loop_stack: tuple[LoopFrame, ...],
        in_switch: bool,
        entered_hdrs: frozenset[str],
    ) -> list[dict[str, Any]]:
        if target_id == stop_at:
            return []
        if loop_stack:
            hdr_id, _bset, exit_id = loop_stack[-1]
            if target_id == hdr_id:
                return [{"kind": "continue"}]
            if exit_id is not None and target_id == exit_id and not in_switch:
                return [{"kind": "break"}]
        return _build_region(target_id, stop_at=stop_at, loop_stack=loop_stack, in_switch=in_switch, entered_hdrs=entered_hdrs)

    def _build_switch_node(
        cur_id: str,
        has_body_insns: bool,
        scrutinee: Operand,
        sw_bits: int,
        default_bid: str,
        case_pairs: list[tuple[int, str]],
        stop_at: str | None,
        loop_stack: tuple[LoopFrame, ...],
        entered_hdrs: frozenset[str],
    ) -> tuple[dict[str, Any], str | None]:
        raw_pdom = ipdom.get(cur_id)
        merge_id: str | None
        if raw_pdom is None or raw_pdom == vexit:
            merge_id = stop_at
        elif loop_stack and raw_pdom not in loop_stack[-1][1]:
            merge_id = loop_stack[-1][0] if raw_pdom == loop_stack[-1][0] else stop_at
        else:
            merge_id = raw_pdom

        grouped: dict[str, list[int]] = {}
        for cv, tb in case_pairs:
            tb_s = str(tb)
            if tb_s == default_bid:
                continue
            grouped.setdefault(tb_s, []).append(int(cv))

        cases_ast: list[dict[str, Any]] = []
        for tb_s, vals in grouped.items():
            if tb_s == merge_id:
                c_body: list[dict[str, Any]] = [{"kind": "break"}]
            elif loop_stack and tb_s == loop_stack[-1][0]:
                c_body = [{"kind": "continue"}]
            else:
                c_body = _build_region(
                    tb_s,
                    stop_at=merge_id,
                    loop_stack=loop_stack,
                    in_switch=True,
                    entered_hdrs=entered_hdrs,
                )
                if not _ends_with_transfer(c_body):
                    c_body.append({"kind": "break"})
            cases_ast.append({"values": vals, "body": c_body})

        if default_bid == merge_id or default_bid not in bmap:
            def_body: list[dict[str, Any]] = []
        elif loop_stack and default_bid == loop_stack[-1][0]:
            def_body = [{"kind": "continue"}]
        else:
            def_body = _build_region(
                default_bid,
                stop_at=merge_id,
                loop_stack=loop_stack,
                in_switch=True,
                entered_hdrs=entered_hdrs,
            )
            if def_body and not _ends_with_transfer(def_body):
                def_body.append({"kind": "break"})

        sw_node = {
            "kind": "switch",
            "block_id": cur_id if not has_body_insns else None,
            "expr": scrutinee,
            "bits": sw_bits,
            "cases": cases_ast,
            "default": def_body,
        }
        return (sw_node, merge_id)

    def _build_region(
        bid: str,
        stop_at: str | None = None,
        loop_stack: tuple[LoopFrame, ...] = (),
        in_switch: bool = False,
        entered_hdrs: frozenset[str] = frozenset(),
    ) -> list[dict[str, Any]]:
        nodes: list[dict[str, Any]] = []
        cur: str | None = bid
        active_loop = loop_stack[-1] if loop_stack else None

        while cur and cur != stop_at and cur in bmap:
            if active_loop is not None:
                hdr_id, loop_bset, loop_exit = active_loop
                if cur == hdr_id and cur in entered_hdrs and cur in emitted:
                    nodes.append({"kind": "continue"})
                    break
                if loop_exit is not None and cur == loop_exit:
                    if not in_switch:
                        nodes.append({"kind": "break"})
                    else:
                        nodes.append({"kind": "goto", "target": cur})
                    break
                # Never absorb non-loop blocks into a loop body unless it is a single-pred inline return guard
                if cur not in loop_bset and not _is_short_leaf_ret(cur):
                    nodes.append({"kind": "goto", "target": cur})
                    break

            if cur in emitted:
                nodes.append({"kind": "goto", "target": cur})
                break

            blk = bmap[cur]
            body_insns = [i for i in blk.insns if i.op not in ("JMP", "BR_COND", "SWITCH")]
            last = blk.insns[-1] if blk.insns else None

            # Natural loop header handling (dominance-based, completely independent of `fn.blocks` order!)
            if cur in loops and cur not in entered_hdrs:
                l_bset = loops[cur]
                exit_cands: list[str] = []
                for lb_id in l_bset:
                    for s_id in bmap[lb_id].succs:
                        if s_id not in l_bset and s_id not in exit_cands:
                            exit_cands.append(s_id)

                if last and last.op == "BR_COND":
                    init_ce = {
                        "kind": "cmp",
                        "lhs": last.args[0],
                        "op": normalize_rel_op(last.subop),
                        "rhs": last.args[1],
                        "bits": last.bits,
                    }
                    t_id, f_id = str(last.args[2]), str(last.args[3])

                    # 1. Single-block bottom-tested self-loop: `do { <cur> } while (cond);`
                    if l_bset == {cur} and (t_id == cur or f_id == cur):
                        emitted.add(cur)
                        body_id = cur
                        exit_id: str | None = f_id if t_id == cur else t_id
                        loop_ce = _negate_cond_expr(init_ce) if body_id == f_id else init_ce
                        p_lhs, p_op, p_rhs, p_bits = _primary_cmp_fields(loop_ce, last.bits)
                        nodes.append({
                            "kind": "do_while",
                            "block_id": cur,
                            "cond": _format_cond_expr_text(loop_ce),
                            "cond_expr": loop_ce,
                            "lhs": p_lhs,
                            "op": p_op,
                            "rhs": p_rhs,
                            "bits": p_bits,
                            "body": [{"kind": "block", "block_id": cur}] if body_insns else [],
                        })
                        cur = exit_id
                        continue

                    # 2. Header-tested `while` loop (allowing short-circuit `&&`/`||` inside header test!)
                    emitted.add(cur)
                    fold_ce, ft_id, ff_id = _fold_short_circuit(cur, init_ce, t_id, f_id, stop_at, allowed_set=l_bset)
                    if (ft_id in l_bset) ^ (ff_id in l_bset):
                        body_id = ft_id if ft_id in l_bset else ff_id
                        exit_id = ff_id if ft_id in l_bset else ft_id
                        loop_ce = _negate_cond_expr(fold_ce) if body_id == ff_id else fold_ce
                        p_lhs, p_op, p_rhs, p_bits = _primary_cmp_fields(loop_ce, last.bits)
                        next_stack = (*loop_stack, (cur, l_bset, exit_id))
                        loop_body = _build_region(
                            body_id,
                            stop_at=cur,
                            loop_stack=next_stack,
                            in_switch=False,
                            entered_hdrs=entered_hdrs | {cur},
                        )
                        nodes.append({
                            "kind": "while",
                            "block_id": cur,
                            "header_block_id": cur if body_insns else None,
                            "cond": _format_cond_expr_text(loop_ce),
                            "cond_expr": loop_ce,
                            "lhs": p_lhs,
                            "op": p_op,
                            "rhs": p_rhs,
                            "bits": p_bits,
                            "body": loop_body,
                        })
                        cur = exit_id
                        continue
                    # Undo premature `emitted.add(cur)` if both header arms stay inside `l_bset` (handled by general `while(1)` below)
                    emitted.discard(cur)

                # 3. General multi-block natural loop (e.g. header starts with an intra-loop diamond or switch)
                pdom_h = ipdom.get(cur)
                if pdom_h is not None and pdom_h != vexit and pdom_h not in l_bset:
                    exit_id = pdom_h
                elif len(exit_cands) == 1:
                    exit_id = exit_cands[0]
                elif exit_cands:
                    non_ret = [e for e in exit_cands if e in bmap and bmap[e].succs]
                    exit_id = non_ret[0] if non_ret else exit_cands[0]
                else:
                    exit_id = None

                next_stack = (*loop_stack, (cur, l_bset, exit_id))
                true_ce = {"kind": "cmp", "lhs": 1, "op": "!=", "rhs": 0, "bits": fn.word_bits}
                loop_body = _build_region(
                    cur,
                    stop_at=exit_id,
                    loop_stack=next_stack,
                    in_switch=False,
                    entered_hdrs=entered_hdrs | {cur},
                )
                # Strip redundant trailing `continue;` at very bottom of `while (1)` body
                if loop_body and loop_body[-1].get("kind") == "continue":
                    loop_body.pop()
                nodes.append({
                    "kind": "while",
                    "block_id": cur,
                    "header_block_id": None,
                    "cond": "1 != 0",
                    "cond_expr": true_ce,
                    "lhs": 1,
                    "op": "!=",
                    "rhs": 0,
                    "bits": fn.word_bits,
                    "body": loop_body,
                })
                cur = exit_id
                continue

            emitted.add(cur)
            if body_insns:
                nodes.append({"kind": "block", "block_id": cur})

            if last is None or last.op == "RET":
                break

            if last.op == "JMP":
                nxt = str(last.args[0])
                if nxt == stop_at:
                    break
                if active_loop is not None:
                    if nxt == active_loop[0]:
                        nodes.append({"kind": "continue"})
                        break
                    if active_loop[2] is not None and nxt == active_loop[2] and not in_switch:
                        nodes.append({"kind": "break"})
                        break
                cur = nxt
                continue

            if last.op == "SWITCH" and len(last.args) >= 2:
                sw_node, merge_id = _build_switch_node(
                    cur,
                    bool(body_insns),
                    last.args[0],
                    last.bits,
                    str(last.args[1]),
                    [(int(cv), str(tb)) for cv, tb in last.args[2:]],
                    stop_at,
                    loop_stack,
                    entered_hdrs,
                )
                nodes.append(sw_node)
                cur = merge_id
                continue

            if last.op == "BR_COND":
                # Check >= 3 cascaded `==` / `!=` comparisons on same scrutinee -> structured `switch`
                casc = _try_match_cascaded_switch(cur, last, stop_at)
                if casc is not None:
                    c_scrut, c_bits, c_def, c_cases, c_mids = casc
                    for m_bid in c_mids:
                        emitted.add(m_bid)
                    sw_node, merge_id = _build_switch_node(
                        cur,
                        bool(body_insns),
                        c_scrut,
                        c_bits,
                        c_def,
                        c_cases,
                        stop_at,
                        loop_stack,
                        entered_hdrs,
                    )
                    nodes.append(sw_node)
                    cur = merge_id
                    continue

                init_ce = {
                    "kind": "cmp",
                    "lhs": last.args[0],
                    "op": normalize_rel_op(last.subop),
                    "rhs": last.args[1],
                    "bits": last.bits,
                }
                t_raw, f_raw = str(last.args[2]), str(last.args[3])
                ce, t_id, f_id = _fold_short_circuit(cur, init_ce, t_raw, f_raw, stop_at)

                # Inside a loop body: check `break` guard (`goto loop_exit`) and `continue` guard (`goto loop_hdr`)
                if active_loop is not None:
                    hdr_id, l_bset, l_exit = active_loop
                    if l_exit is not None and not in_switch and ((t_id == l_exit) ^ (f_id == l_exit)):
                        brk_ce = ce if t_id == l_exit else _negate_cond_expr(ce)
                        cont_id = f_id if t_id == l_exit else t_id
                        p_lhs, p_op, p_rhs, p_bits = _primary_cmp_fields(brk_ce, last.bits)
                        nodes.append({
                            "kind": "if",
                            "block_id": cur if not body_insns else None,
                            "cond": _format_cond_expr_text(brk_ce),
                            "cond_expr": brk_ce,
                            "lhs": p_lhs,
                            "op": p_op,
                            "rhs": p_rhs,
                            "bits": p_bits,
                            "then": [{"kind": "break"}],
                            "else": [],
                        })
                        cur = cont_id
                        continue
                    if (t_id == hdr_id) ^ (f_id == hdr_id):
                        cnt_ce = ce if t_id == hdr_id else _negate_cond_expr(ce)
                        cont_id = f_id if t_id == hdr_id else t_id
                        if cont_id in l_bset:
                            p_lhs, p_op, p_rhs, p_bits = _primary_cmp_fields(cnt_ce, last.bits)
                            nodes.append({
                                "kind": "if",
                                "block_id": cur if not body_insns else None,
                                "cond": _format_cond_expr_text(cnt_ce),
                                "cond_expr": cnt_ce,
                                "lhs": p_lhs,
                                "op": p_op,
                                "rhs": p_rhs,
                                "bits": p_bits,
                                "then": [{"kind": "continue"}],
                                "else": [],
                            })
                            cur = cont_id
                            continue

                # Determine exact post-dominator merge point `join_id`
                raw_join = ipdom.get(cur)
                if raw_join is None or raw_join == vexit:
                    join_id: str | None = None
                elif active_loop is not None and raw_join not in active_loop[1]:
                    join_id = None
                else:
                    join_id = raw_join

                if join_id is not None:
                    if t_id == join_id and f_id == join_id:
                        cur = join_id
                        continue
                    if t_id == join_id and f_id != join_id:
                        ce = _negate_cond_expr(ce)
                        t_id, f_id = f_id, t_id
                    then_ast = _build_arm(t_id, join_id, loop_stack, in_switch, entered_hdrs)
                    else_ast = [] if f_id == join_id else _build_arm(f_id, join_id, loop_stack, in_switch, entered_hdrs)
                    p_lhs, p_op, p_rhs, p_bits = _primary_cmp_fields(ce, last.bits)
                    nodes.append({
                        "kind": "if",
                        "block_id": cur if not body_insns else None,
                        "cond": _format_cond_expr_text(ce),
                        "cond_expr": ce,
                        "lhs": p_lhs,
                        "op": p_op,
                        "rhs": p_rhs,
                        "bits": p_bits,
                        "then": then_ast,
                        "else": else_ast,
                    })
                    cur = join_id
                    continue

                # `join_id is None`: check asymmetric early-return guard (`if (err) { return ...; } <continuation>`)
                if _is_short_leaf_ret(t_id) and _is_nontrivial_continuation(f_id):
                    then_ast = _build_arm(t_id, stop_at, loop_stack, in_switch, entered_hdrs)
                    p_lhs, p_op, p_rhs, p_bits = _primary_cmp_fields(ce, last.bits)
                    nodes.append({
                        "kind": "if",
                        "block_id": cur if not body_insns else None,
                        "cond": _format_cond_expr_text(ce),
                        "cond_expr": ce,
                        "lhs": p_lhs,
                        "op": p_op,
                        "rhs": p_rhs,
                        "bits": p_bits,
                        "then": then_ast,
                        "else": [],
                    })
                    cur = f_id
                    continue
                if _is_short_leaf_ret(f_id) and _is_nontrivial_continuation(t_id):
                    neg_ce = _negate_cond_expr(ce)
                    then_ast = _build_arm(f_id, stop_at, loop_stack, in_switch, entered_hdrs)
                    p_lhs, p_op, p_rhs, p_bits = _primary_cmp_fields(neg_ce, last.bits)
                    nodes.append({
                        "kind": "if",
                        "block_id": cur if not body_insns else None,
                        "cond": _format_cond_expr_text(neg_ce),
                        "cond_expr": neg_ce,
                        "lhs": p_lhs,
                        "op": p_op,
                        "rhs": p_rhs,
                        "bits": p_bits,
                        "then": then_ast,
                        "else": [],
                    })
                    cur = t_id
                    continue

                # Symmetric / two-armed exit conditional
                then_ast = _build_arm(t_id, stop_at, loop_stack, in_switch, entered_hdrs)
                else_ast = _build_arm(f_id, stop_at, loop_stack, in_switch, entered_hdrs)
                p_lhs, p_op, p_rhs, p_bits = _primary_cmp_fields(ce, last.bits)
                nodes.append({
                    "kind": "if",
                    "block_id": cur if not body_insns else None,
                    "cond": _format_cond_expr_text(ce),
                    "cond_expr": ce,
                    "lhs": p_lhs,
                    "op": p_op,
                    "rhs": p_rhs,
                    "bits": p_bits,
                    "then": then_ast,
                    "else": else_ast,
                })
                break
            break
        return nodes

    fn.structured_ast = _build_region(fn.blocks[0].block_id) if fn.blocks else []


def optimize_vir(fn: VirFunction) -> VirFunction:
    """Execute the full SSA deobfuscation pipeline in place and return ``fn``."""
    fn.recompute_cfg_links()
    _pass1_promote_vregs_to_ssa(fn)
    _pass2_fold_universal_and_mba(fn)
    _pass2b_known_bits_and_idioms(fn)
    _pass3_sccp_constant_fold(fn)
    _pass4_forward_memory_stores(fn)
    _pass2_fold_universal_and_mba(fn)
    _pass2b_known_bits_and_idioms(fn)
    _pass3_sccp_constant_fold(fn)
    _pass5_eliminate_dead_code(fn)
    _pass6_structure_control_flow(fn)
    fn.optimized_ir_insns = sum(len(b.insns) for b in fn.blocks)
    return fn
