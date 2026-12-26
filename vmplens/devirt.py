"""Static VMProtect bytecode stream devirtualizer & Virtual CFG builder (Phase 2 — O2 / P2).

Given a virtualized function callsite (``push <imm32_key>; call/jmp <VM_ENTER>`` or WOW64
Heaven's Gate ``ljmp 0x33:...``) or an explicit ``(vm_enter_rva, pushed_key)`` pair, this
module statically executes ``entry_command_ -> init_command_`` and steps through the
encrypted bytecode stream without dynamic execution:

  1. Strips dead-flag / dead-register mutations per handler via ``semantics.chain_liveness``
     (preserving x64 32-bit zero-extension semantics).
  2. Tracks ``VIP`` (``pcode_reg``), rolling ``crypt_reg`` (including 8/16/32-bit sub-register
     updates and x64 ``[rsp]`` rolling-key idioms), dynamic virtual-stack relocation across
     ``check_stack`` (``cld/std`` + ``rep movsb/w/d/q``), and ``VJMP`` register rotation.
  3. Propagates ``semantics.SymExpr`` ASTs across registers and virtual-stack slots so
     universal ``VNOR``/``VNAND``/``VADD`` handler sequences fold into clean expressions
     (``folded_ir`` / ``folded_statements``) and merged handlers expose ``merged_ops``.
  4. Reconstructs multi-block Virtual CFGs across two-target ``VJCC`` conditional branches
     via bounded worklist exploration (``trace_bytecode_cfg``) with optional Z3 condition
     solving, while never guessing genuinely dynamic indirect branches.
"""

from __future__ import annotations

from collections import Counter, deque
from dataclasses import dataclass, field
from pathlib import Path
import struct
from typing import Any

from . import core, semantics


@dataclass(frozen=True)
class VmInstruction:
    step: int
    handler_rva: int
    archetype: str
    confidence: str
    formula: str
    vip_rva_before: int | None
    vip_rva_after: int | None
    crypt_key_after: int | None
    bytecode_bytes_consumed: int
    vreg_ops: tuple[str, ...] = ()
    immediates: tuple[str, ...] = ()
    next_handler_rva: int | None = None
    folded_ir: str | None = None
    merged_ops: tuple[dict[str, Any], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "step": self.step,
            "handler_rva": f"0x{self.handler_rva:X}",
            "archetype": self.archetype,
            "confidence": self.confidence,
            "formula": self.formula,
            "vip_rva_before": f"0x{self.vip_rva_before:X}" if self.vip_rva_before is not None else None,
            "vip_rva_after": f"0x{self.vip_rva_after:X}" if self.vip_rva_after is not None else None,
            "crypt_key_after": f"0x{self.crypt_key_after:X}" if self.crypt_key_after is not None else None,
            "bytecode_bytes_consumed": self.bytecode_bytes_consumed,
            "vreg_ops": list(self.vreg_ops),
            "immediates": list(self.immediates),
            "next_handler_rva": f"0x{self.next_handler_rva:X}" if self.next_handler_rva is not None else None,
            "folded_ir": self.folded_ir,
        }
        if self.merged_ops:
            d["merged_ops"] = list(self.merged_ops)
        return d


@dataclass(frozen=True)
class BytecodeTraceReport:
    sample: str
    arch: str
    callsite_rva: int | None
    vm_enter_rva: int
    pushed_key: int
    transfer: str
    entry_profile: dict[str, Any]
    vreg_initial_map: dict[str, str]
    instructions: tuple[VmInstruction, ...]
    archetype_histogram: dict[str, int]
    stop_reason: str
    folded_statements: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "sample": self.sample,
            "arch": self.arch,
            "callsite_rva": f"0x{self.callsite_rva:X}" if self.callsite_rva is not None else None,
            "vm_enter_rva": f"0x{self.vm_enter_rva:X}",
            "pushed_key": f"0x{self.pushed_key:08X}",
            "transfer": self.transfer,
            "steps_decoded": len(self.instructions),
            "stop_reason": self.stop_reason,
            "entry_profile": self.entry_profile,
            "vreg_initial_map": self.vreg_initial_map,
            "archetype_histogram": self.archetype_histogram,
            "folded_statements": list(self.folded_statements),
            "instructions": [i.to_dict() for i in self.instructions],
        }


@dataclass
class _VmExecState:
    regs_c: dict[str, int | None]
    regs_sym: dict[str, str]
    regs_ast: dict[str, semantics.SymExpr]
    mem_c: dict[int, int | None]
    mem_sym: dict[int, str]
    mem_ast: dict[int, semantics.SymExpr]
    pcode_rf: str
    vsp_rf: str
    crypt_rf: str
    df_flag: bool = False
    last_symbolic_alu: semantics.SymExpr | None = None
    flag_origins: dict[str, semantics.SymExpr] = field(default_factory=dict)
    stack_range: tuple[int, int] = (0x60000, 0x180000)

    def clone(self) -> _VmExecState:
        return _VmExecState(
            regs_c=dict(self.regs_c),
            regs_sym=dict(self.regs_sym),
            regs_ast=dict(self.regs_ast),
            mem_c=dict(self.mem_c),
            mem_sym=dict(self.mem_sym),
            mem_ast=dict(self.mem_ast),
            pcode_rf=self.pcode_rf,
            vsp_rf=self.vsp_rf,
            crypt_rf=self.crypt_rf,
            df_flag=self.df_flag,
            last_symbolic_alu=self.last_symbolic_alu,
            flag_origins=dict(self.flag_origins),
            stack_range=self.stack_range,
        )


def _normalize_rva(val: int | str, eff_base: int, sample: core.SampleIdentity) -> int:
    raw = int(str(val), 0) if isinstance(val, str) else int(val)
    if raw >= sample.size_of_image:
        if eff_base <= raw < eff_base + sample.size_of_image:
            return raw - eff_base
        if sample.base <= raw < sample.base + sample.size_of_image:
            return raw - sample.base
    return raw


def _resolve_target_rva_and_key(
    image: core.ImagePort,
    sample: core.SampleIdentity,
    eff_base: int,
    at_rva: int,
    pushed_key: int | None,
    vm_enters: list[core.VmInstanceEntry] | None,
    profile: Any = None,
) -> tuple[int | None, int, int | None, str, core.Arch]:
    """Resolve ``(callsite_rva, vm_enter_rva, pushed_key, transfer, arch)`` from ``at_rva``."""
    raw = image.read(at_rva, 16) or b""
    by_enter = {v.enter_rva: v for v in (vm_enters or ())}

    # Case 1: WOW64 Heaven's Gate `EA <va64> 33 00` -> 64-bit `68 <imm32> E8/E9 <rel32>`
    if len(raw) >= 7 and raw[0] == 0xEA and raw[5:7] == b"\x33\x00":
        va64 = struct.unpack_from("<I", raw, 1)[0]
        rva64 = _normalize_rva(va64, eff_base, sample)
        stub64 = image.read(rva64, 16) or b""
        if len(stub64) >= 10 and stub64[0] == 0x68 and stub64[5] in (0xE8, 0xE9):
            imm = struct.unpack_from("<I", stub64, 1)[0]
            rel = struct.unpack_from("<i", stub64, 6)[0]
            tgt64 = (rva64 + 10 + rel) & 0xFFFFFFFF
            kind = "call" if stub64[5] == 0xE8 else "jmp"
            return (at_rva, tgt64, pushed_key if pushed_key is not None else imm, kind, core.Arch.X64)

    # Case 2: Standard `68 <imm32> E8/E9 <rel32>` virtualized function prologue
    if len(raw) >= 10 and raw[0] == 0x68 and raw[5] in (0xE8, 0xE9):
        imm = struct.unpack_from("<I", raw, 1)[0]
        rel = struct.unpack_from("<i", raw, 6)[0]
        mask = 0xFFFFFFFFFFFFFFFF if sample.arch is core.Arch.X64 else 0xFFFFFFFF
        tgt = (at_rva + 10 + rel) & mask
        kind = "call" if raw[5] == 0xE8 else "jmp"
        t_arch = by_enter[tgt].arch if tgt in by_enter else sample.arch
        return (at_rva, tgt, pushed_key if pushed_key is not None else imm, kind, t_arch)

    # Case 2b: Multi-hop `.text -> jmp/call .vmp* -> push/mov key; call/jmp VM_ENTER` trampoline
    tramp = core.resolve_entry_trampoline(image, sample, at_rva, profile=profile)
    if tramp is not None:
        tr_cs, tr_enter, tr_key, tr_transfer = tramp
        t_arch = by_enter[tr_enter].arch if tr_enter in by_enter else sample.arch
        return (tr_cs, tr_enter, pushed_key if pushed_key is not None else tr_key, tr_transfer, t_arch)

    # Case 3: `at_rva` is itself a `VM_ENTER` hub (lazy whole-binary scan only when needed)
    if vm_enters is None:
        vm_enters = core.discover_vm_enters(image, sample, profile=profile)
        by_enter = {v.enter_rva: v for v in vm_enters}
    if at_rva in by_enter:
        vi = by_enter[at_rva]
        if pushed_key is not None:
            return (None, at_rva, pushed_key, "call", vi.arch)
        if vi.callsites:
            cs0 = vi.callsites[0]
            return (cs0.callsite_rva, at_rva, cs0.pushed_key, cs0.transfer, vi.arch)
        return (None, at_rva, None, "call", vi.arch)

    return (None, at_rva, pushed_key, "call", sample.arch)


def _va_to_rva(va: int, eff_base: int, sample: core.SampleIdentity) -> int | None:
    if eff_base <= va < eff_base + sample.size_of_image:
        return va - eff_base
    if sample.base <= va < sample.base + sample.size_of_image:
        return va - sample.base
    return None


def _is_stack_addr(
    addr: int,
    regs_c: dict[str, int | None],
    vsp_rf: str,
    stack_range: tuple[int, int] = (0x60000, 0x180000),
) -> bool:
    """Return True when ``addr`` lies inside the initial or dynamically relocated VM stack."""
    if stack_range[0] <= addr <= stack_range[1]:
        return True
    sp_v = regs_c.get("esp")
    if isinstance(sp_v, int) and abs(addr - sp_v) <= 0x40000:
        return True
    if vsp_rf:
        vp_v = regs_c.get(vsp_rf)
        if isinstance(vp_v, int) and abs(addr - vp_v) <= 0x40000:
            return True
    return False


def _cap_sym_expr(
    expr: semantics.SymExpr,
    max_depth: int = 10,
    max_nodes: int = 80,
) -> semantics.SymExpr:
    """Bound symbolic AST depth/node count to prevent exponential O(2^n) blowup."""
    cnt = [0]

    def _walk(e: semantics.SymExpr, d: int) -> semantics.SymExpr:
        cnt[0] += 1
        if d <= 0 or cnt[0] > max_nodes:
            if isinstance(e, (semantics.SymConst, semantics.SymVar)):
                return e
            return semantics.SymVar(f"opaque_{cnt[0]:03d}", e.bits)
        if isinstance(e, (semantics.SymConst, semantics.SymVar)):
            return e
        if isinstance(e, semantics.SymUnary):
            return semantics.SymUnary(e.op, _walk(e.operand, d - 1), e.bits)
        if isinstance(e, semantics.SymBin):
            return semantics.SymBin(e.op, _walk(e.left, d - 1), _walk(e.right, d - 1), e.bits)
        if isinstance(e, semantics.SymSlice):
            return semantics.SymSlice(_walk(e.expr, d - 1), e.hi, e.lo)
        if isinstance(e, semantics.SymConcat):
            return semantics.SymConcat(_walk(e.hi_expr, d - 1), _walk(e.lo_expr, d - 1), e.bits)
        if isinstance(e, semantics.SymMem):
            return semantics.SymMem(_walk(e.addr, d - 1), e.bits)
        return e

    return _walk(expr, max_depth)


def _fit_sym_width(expr: semantics.SymExpr, target_bits: int, sign_extend: bool = False) -> semantics.SymExpr:
    expr = semantics.simplify_sym(expr)
    if expr.bits == target_bits:
        return expr
    if expr.bits > target_bits:
        return semantics.simplify_sym(semantics.SymSlice(expr, target_bits - 1, 0))
    pad = target_bits - expr.bits
    if sign_extend and isinstance(expr, semantics.SymConst):
        sign_bit = 1 << (expr.bits - 1)
        val = expr.val & ((1 << expr.bits) - 1)
        if val & sign_bit:
            val = (val - (1 << expr.bits)) & ((1 << target_bits) - 1)
        return semantics.SymConst(val, target_bits)
    return semantics.simplify_sym(semantics.SymConcat(semantics.SymConst(0, pad), expr, target_bits))


def _write_reg_ast_arch(
    regs_ast: dict[str, semantics.SymExpr],
    reg_tok: str,
    val_expr: semantics.SymExpr,
    t_arch: core.Arch,
) -> None:
    full_bits = 64 if t_arch is core.Arch.X64 else 32
    t = reg_tok.strip().lower()
    rf = core._root_fam(t)
    if not rf:
        return
    w_bits = semantics._infer_reg_width_bits(t)
    # On x64, writing a 32-bit register (`eax`, `r8d`) zero-extends to 64 bits!
    if t_arch is core.Arch.X64 and w_bits == 32 and t not in semantics._SUBREG_SLICES:
        low32 = _fit_sym_width(val_expr, 32)
        regs_ast[rf] = _fit_sym_width(low32, 64)
        return
    fitted = _fit_sym_width(val_expr, w_bits if t in semantics._SUBREG_SLICES else full_bits)
    semantics._write_sym_reg(regs_ast, t, fitted, full_bits=full_bits)


def _read_op_ast(
    op_tok: str,
    state: _VmExecState,
    t_arch: core.Arch,
) -> semantics.SymExpr:
    full_bits = 64 if t_arch is core.Arch.X64 else 32
    t = op_tok.strip()
    rf = core._root_fam(t.lower()) if "[" not in t else None
    if rf:
        cv, c_bits = semantics._conc_read_reg(state.regs_c, t, t_arch)
        if isinstance(cv, int):
            return semantics.SymConst(cv, c_bits)
        return semantics._read_sym_reg(state.regs_ast, t, full_bits=full_bits)
    imm = semantics._parse_int_tok(t)
    if imm is not None:
        return semantics.SymConst(imm & ((1 << full_bits) - 1), full_bits)
    return semantics.SymVar(t, full_bits)


def _eval_sym_addr(
    mem_op: str,
    state: _VmExecState,
    ins_rva: int,
    ins_size: int,
    eff_base: int,
    t_arch: core.Arch,
) -> semantics.SymExpr:
    """Evaluate the address expression inside ``[...]`` into a ``SymExpr``."""
    full_bits = 64 if t_arch is core.Arch.X64 else 32
    conc = semantics._conc_eval_addr(mem_op, state.regs_c, ins_rva, ins_size, eff_base, t_arch)
    if isinstance(conc, int):
        return semantics.SymConst(conc & ((1 << full_bits) - 1), full_bits)

    lb = mem_op.find("[")
    rb = mem_op.rfind("]")
    if lb < 0 or rb <= lb:
        return semantics.SymVar(mem_op.strip(), full_bits)
    inner = mem_op[lb + 1 : rb].strip()
    # Normalise `-` into `+ -` for linear term splitting
    norm = inner.replace("-", "+-")
    parts = [p.strip() for p in norm.split("+") if p.strip()]
    acc: semantics.SymExpr | None = None
    for part in parts:
        neg = False
        if part.startswith("-"):
            neg = True
            part = part[1:].strip()
        if not part:
            continue
        if "*" in part:
            subs = [s.strip() for s in part.split("*", 1)]
            lhs_t, rhs_t = subs[0], subs[1]
            scale = semantics._parse_int_tok(rhs_t)
            reg_t = lhs_t
            if scale is None:
                scale = semantics._parse_int_tok(lhs_t)
                reg_t = rhs_t
            r_ast = _fit_sym_width(_read_op_ast(reg_t, state, t_arch), full_bits)
            if scale in (1, 2, 4, 8):
                sh = {1: 0, 2: 1, 4: 2, 8: 3}[scale]
                term = r_ast if sh == 0 else semantics.SymBin("<<", r_ast, semantics.SymConst(sh, full_bits), full_bits)
            else:
                term = r_ast
        elif part.lower() in ("riz", "eiz"):
            term = semantics.SymConst(0, full_bits)
        elif part.lower() == "rip":
            rip_va = (eff_base + ins_rva + ins_size) & ((1 << full_bits) - 1)
            term = semantics.SymConst(rip_va, full_bits)
        else:
            imm = semantics._parse_int_tok(part)
            if imm is not None:
                term = semantics.SymConst(imm & ((1 << full_bits) - 1), full_bits)
            else:
                term = _fit_sym_width(_read_op_ast(part, state, t_arch), full_bits)

        if acc is None:
            acc = semantics.SymUnary("-", term, full_bits) if neg else term
        else:
            acc = semantics.SymBin("-" if neg else "+", acc, term, full_bits)

    return semantics.simplify_sym(acc) if acc is not None else semantics.SymConst(0, full_bits)


def _collect_sym_vars(expr: semantics.SymExpr, out: dict[str, int] | None = None) -> dict[str, int]:
    res = out if out is not None else {}
    if isinstance(expr, semantics.SymVar):
        res[expr.name] = expr.bits
    elif isinstance(expr, semantics.SymMem):
        _collect_sym_vars(expr.addr, res)
    elif isinstance(expr, semantics.SymSlice):
        _collect_sym_vars(expr.expr, res)
    elif isinstance(expr, semantics.SymConcat):
        _collect_sym_vars(expr.hi_expr, res)
        _collect_sym_vars(expr.lo_expr, res)
    elif isinstance(expr, semantics.SymUnary):
        _collect_sym_vars(expr.operand, res)
    elif isinstance(expr, semantics.SymBin):
        _collect_sym_vars(expr.left, res)
        _collect_sym_vars(expr.right, res)
    return res


def _eval_sym_with_env(expr: semantics.SymExpr, env: dict[str, int]) -> int | None:
    if isinstance(expr, semantics.SymConst):
        return expr.val & ((1 << expr.bits) - 1)
    if isinstance(expr, semantics.SymVar):
        if expr.name in env:
            return env[expr.name] & ((1 << expr.bits) - 1)
        return None
    if isinstance(expr, semantics.SymSlice):
        sub = _eval_sym_with_env(expr.expr, env)
        if sub is None:
            return None
        w = expr.hi - expr.lo + 1
        return (sub >> expr.lo) & ((1 << w) - 1)
    if isinstance(expr, semantics.SymConcat):
        hv = _eval_sym_with_env(expr.hi_expr, env)
        lv = _eval_sym_with_env(expr.lo_expr, env)
        if hv is None or lv is None:
            return None
        return ((hv << expr.lo_expr.bits) | (lv & ((1 << expr.lo_expr.bits) - 1))) & ((1 << expr.bits) - 1)
    if isinstance(expr, semantics.SymUnary):
        sv = _eval_sym_with_env(expr.operand, env)
        if sv is None:
            return None
        mask = (1 << expr.bits) - 1
        return ((~sv) & mask) if expr.op == "~" else ((-sv) & mask)
    if isinstance(expr, semantics.SymBin):
        lv = _eval_sym_with_env(expr.left, env)
        rv = _eval_sym_with_env(expr.right, env)
        if lv is None or rv is None:
            return None
        mask = (1 << expr.bits) - 1
        sh_mask = 63 if expr.bits > 32 else 31
        if expr.op == "+":
            return (lv + rv) & mask
        if expr.op == "-":
            return (lv - rv) & mask
        if expr.op == "*":
            return (lv * rv) & mask
        if expr.op == "^":
            return (lv ^ rv) & mask
        if expr.op == "&":
            return (lv & rv) & mask
        if expr.op == "|":
            return (lv | rv) & mask
        if expr.op == "<<":
            return (lv << (rv & sh_mask)) & mask
        if expr.op == ">>":
            return (lv >> (rv & sh_mask)) & mask
    return None


_TWO_VALS_UNSET = object()


def _extract_exact_two_values(expr: semantics.SymExpr) -> tuple[int, int] | None:
    """Return ``(val_0, val_1)`` iff ``expr`` is proven (or bounded-mask verified)
    to take *exact* cardinality 2 across all assignments to its symbolic inputs."""
    simp = semantics.simplify_sym(expr)
    cached = getattr(simp, "_vmplens_two_vals", _TWO_VALS_UNSET)
    if cached is not _TWO_VALS_UNSET:
        return cached  # type: ignore[return-value]

    def _store(val: tuple[int, int] | None) -> tuple[int, int] | None:
        try:
            object.__setattr__(simp, "_vmplens_two_vals", val)
        except Exception:
            pass
        return val

    svars = _collect_sym_vars(simp)
    if not svars:
        return _store(None)

    # Sound O(1) concrete counterexample rejector: if 3+ distinct outputs exist under concrete
    # inputs, exact cardinality 2 is mathematically impossible — avoids thousands of wasted Z3 solves.
    probe_vals = (0, 1, 2, 0x40, 0x12345678, 0xFFFFFFFF)
    seen_quick: set[int] = set()
    svar_list = sorted(svars)
    for pv in probe_vals:
        ev = _eval_sym_with_env(simp, {k: pv for k in svar_list})
        if ev is None:
            break
        seen_quick.add(ev)
        if len(seen_quick) >= 3:
            return _store(None)
    if len(seen_quick) < 3 and 1 < len(svar_list) <= 4:
        for k_flip in svar_list:
            for pv in (1, 0x12345678):
                env_f = {k: 0 for k in svar_list}
                env_f[k_flip] = pv
                ev = _eval_sym_with_env(simp, env_f)
                if ev is None:
                    break
                seen_quick.add(ev)
                if len(seen_quick) >= 3:
                    return _store(None)

    if semantics.z3_available():
        try:
            import z3

            bv, _ = semantics.sym_to_z3(simp)
            s = z3.Solver()
            s.set("timeout", 1000)
            if s.check() != z3.sat:
                return _store(None)
            v0 = int(s.model().eval(bv, model_completion=True).as_long())
            s.add(bv != z3.BitVecVal(v0, int(bv.size())))
            if s.check() != z3.sat:
                return _store(None)
            v1 = int(s.model().eval(bv, model_completion=True).as_long())
            s.add(bv != z3.BitVecVal(v1, int(bv.size())))
            # Must be UNSAT for a 3rd value — guarantees exact cardinality 2!
            if s.check() != z3.unsat:
                return _store(None)
            # Order canonically by zero-assignment first when possible
            zero_env = {k: 0 for k in svars}
            zv = _eval_sym_with_env(simp, zero_env)
            if zv == v1:
                return _store((v1, v0))
            return _store((v0, v1))
        except Exception:
            pass

    # Pure-Python fallback when z3 is absent (single symbolic variable + bitmask)
    if len(svars) == 1:
        vname = next(iter(svars))
        seen: list[int] = []
        for probe in (0, 1, 2, 4, 8, 0x40, 0x80, 0xFF, 0x12345678, 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF):
            ev = _eval_sym_with_env(simp, {vname: probe})
            if ev is None:
                return _store(None)
            if ev not in seen:
                seen.append(ev)
                if len(seen) > 2:
                    return _store(None)
        if len(seen) == 2:
            return _store((seen[0], seen[1]))
    return _store(None)


def _try_resolve_two_way_stack_load(
    ptr_ast: semantics.SymExpr,
    w_bytes: int,
    state: _VmExecState,
) -> tuple[int, int, semantics.SymExpr] | None:
    """Check if symbolic stack pointer ``ptr_ast`` has exact cardinality 2 ``(addr0, addr1)``
    where both ``state.mem_c[addr0]`` and ``state.mem_c[addr1]`` hold concrete integers."""
    two_addrs = _extract_exact_two_values(ptr_ast)
    if two_addrs is None:
        return None
    a0, a1 = two_addrs
    if not (_is_stack_addr(a0, state.regs_c, state.vsp_rf) and _is_stack_addr(a1, state.regs_c, state.vsp_rf)):
        return None
    v0 = state.mem_c.get(a0)
    v1 = state.mem_c.get(a1)
    if not (isinstance(v0, int) and isinstance(v1, int)):
        return None

    w_bits = w_bytes * 8
    m = (1 << w_bits) - 1
    c0 = v0 & m
    c1 = v1 & m
    if c0 == c1:
        return None

    # Build exact 2-valued MUX AST: when ptr_ast == a0 -> c0, when ptr_ast == a1 -> c1
    diff = (a1 - a0) & ((1 << ptr_ast.bits) - 1)
    delta_ast = semantics.SymBin("-", ptr_ast, semantics.SymConst(a0, ptr_ast.bits), ptr_ast.bits)
    if diff in (1, 2, 4, 8):
        sh = {1: 0, 2: 1, 4: 2, 8: 3}[diff]
        bit_ast = delta_ast if sh == 0 else semantics.SymBin(">>", delta_ast, semantics.SymConst(sh, ptr_ast.bits), ptr_ast.bits)
        bit_1 = _fit_sym_width(semantics.SymBin("&", bit_ast, semantics.SymConst(1, ptr_ast.bits), ptr_ast.bits), w_bits)
        mask_ast = semantics.SymBin("-", semantics.SymConst(0, w_bits), bit_1, w_bits)
        mux = semantics.simplify_sym(
            semantics.SymBin(
                "|",
                semantics.SymBin("&", semantics.SymUnary("~", mask_ast, w_bits), semantics.SymConst(c0, w_bits), w_bits),
                semantics.SymBin("&", mask_ast, semantics.SymConst(c1, w_bits), w_bits),
                w_bits,
            )
        )
        return (c0, c1, mux)
    return None


def _build_initial_state(
    sample: core.SampleIdentity,
    eff_base: int,
    cs_rva: int | None,
    enter_rva: int,
    key_val: int | None,
    transfer: str,
    t_arch: core.Arch,
    entry_prof: dict[str, Any],
    sp0: int | None = None,
) -> _VmExecState:
    if sp0 is None:
        sp0, stack_range = semantics.pick_static_stack_base(eff_base, sample.size_of_image, t_arch)
    else:
        stack_range = (max(0x1000, sp0 - 0xA0000), sp0 + 0x80000)
    word_size = 8 if t_arch is core.Arch.X64 else 4
    full_bits = 64 if t_arch is core.Arch.X64 else 32
    full_mask = (1 << full_bits) - 1

    regs_c: dict[str, int | None] = {"esp": sp0}
    regs_sym: dict[str, str] = {}
    regs_ast: dict[str, semantics.SymExpr] = {"esp": semantics.SymConst(sp0, full_bits)}
    for rf in ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"):
        if t_arch is core.Arch.X86 and rf.startswith("r"):
            continue
        lbl = f"{core.canonical_reg(rf, t_arch).upper()}_0"
        regs_sym[rf] = lbl
        regs_ast[rf] = semantics.SymVar(lbl, full_bits)

    mem_c: dict[int, int | None] = {}
    mem_sym: dict[int, str] = {}
    mem_ast: dict[int, semantics.SymExpr] = {}

    if key_val is None:
        ret_va_raw = (eff_base + (cs_rva + 10 if cs_rva is not None else enter_rva)) & full_mask
        mem_c[sp0] = ret_va_raw
        mem_sym[sp0] = "RETADDR_0"
        mem_ast[sp0] = semantics.SymVar("RETADDR_0", full_bits)
        arg_base = sp0 + word_size
    else:
        k_ext = key_val & 0xFFFFFFFF
        if t_arch is core.Arch.X64 and (k_ext & 0x80000000):
            k_ext |= 0xFFFFFFFF00000000

        if transfer == "jmp":
            mem_c[sp0] = k_ext
            mem_sym[sp0] = f"KEY(0x{key_val:08X})"
            mem_ast[sp0] = semantics.SymConst(k_ext, full_bits)
            ret_va_j = (eff_base + (cs_rva + 10 if cs_rva is not None else enter_rva)) & full_mask
            mem_c[sp0 + word_size] = ret_va_j
            mem_sym[sp0 + word_size] = "RETADDR_0"
            mem_ast[sp0 + word_size] = semantics.SymVar("RETADDR_0", full_bits)
            arg_base = sp0 + 2 * word_size
        else:
            ret_va = (eff_base + (cs_rva + 10 if cs_rva is not None else enter_rva)) & full_mask
            mem_c[sp0] = ret_va
            mem_sym[sp0] = "RETADDR_0"
            mem_ast[sp0] = semantics.SymVar("RETADDR_0", full_bits)
            mem_c[sp0 + word_size] = k_ext
            mem_sym[sp0 + word_size] = f"KEY(0x{key_val:08X})"
            mem_ast[sp0 + word_size] = semantics.SymConst(k_ext, full_bits)
            arg_base = sp0 + 2 * word_size

    if t_arch is core.Arch.X86:
        for arg_i in range(4):
            a_slot = arg_base + arg_i * 4
            a_lbl = f"ARG{arg_i}_0"
            mem_c[a_slot] = None
            mem_sym[a_slot] = a_lbl
            mem_ast[a_slot] = semantics.SymVar(a_lbl, 32)

    pcode_rf = core._root_fam((entry_prof.get("pcode_reg") or "").lower())
    vsp_rf = core._root_fam((entry_prof.get("vsp_reg") or "").lower())
    crypt_rf = core._root_fam((entry_prof.get("crypt_reg") or "").lower())
    return _VmExecState(
        regs_c=regs_c,
        regs_sym=regs_sym,
        regs_ast=regs_ast,
        mem_c=mem_c,
        mem_sym=mem_sym,
        mem_ast=mem_ast,
        pcode_rf=pcode_rf,
        vsp_rf=vsp_rf,
        crypt_rf=crypt_rf,
        stack_range=stack_range,
    )


def _execute_single_handler(
    cur_rva: int,
    step: int,
    enter_rva: int,
    entry_prof: dict[str, Any],
    state: _VmExecState,
    image: core.ImagePort,
    sample: core.SampleIdentity,
    lift_sample: core.SampleIdentity,
    eff_base: int,
    t_arch: core.Arch,
    vreg_initial_map: dict[str, str],
    local_cache: dict[tuple[int, core.Arch], tuple[list[core.Block], semantics.LivenessResult, semantics.HandlerLiftResult]],
    forced_two_way_choice: int | None = None,
    profile: Any = None,
) -> tuple[VmInstruction | None, int | None, str | None, dict[str, Any]]:
    """Execute one handler starting at ``cur_rva`` and mutate ``state`` in place.

    Returns ``(vm_insn, next_rva, terminal_stop_reason_or_none, branch_meta)``.
    """
    word_size = 8 if t_arch is core.Arch.X64 else 4
    full_bits = 64 if t_arch is core.Arch.X64 else 32
    full_mask = (1 << full_bits) - 1
    allow_movabs = True if profile is None else bool(getattr(profile, "support_movabs_delta", True))
    allow_table_rel = True if profile is None else bool(getattr(profile, "support_table_rel_dispatch", True))

    cache_key = (cur_rva, t_arch)
    cached = local_cache.get(cache_key)
    if cached is not None:
        blks, liv, lift = cached
    else:
        blks = semantics.trace_stub_blocks(
            image,
            sample,
            cur_rva,
            max_hops=24,
            arch_override=t_arch,
            follow_check_stack=True,
            profile=profile,
        )
        if not blks:
            return (None, None, f"unreadable_handler@0x{cur_rva:X}", {})
        liv = semantics.chain_liveness(blks, arch=t_arch)
        lift = semantics.lift_handler_blocks(blks, sample=lift_sample, start_rva=cur_rva)
        local_cache[cache_key] = (blks, liv, lift)

    if step == 0 and cur_rva == enter_rva:
        h_arch = "VM_ENTER"
        h_conf = "HIGH"
        h_form = f"VM_ENTER(registr_order={entry_prof.get('registr_order', [])})"
        merged_ops: tuple[dict[str, Any], ...] = ()
    else:
        h_arch = lift.archetype
        h_conf = lift.confidence
        h_form = lift.formula
        merged_ops = tuple(lift.metadata.get("merged_ops") or ())

    vip_before: int | None = None
    if state.pcode_rf and isinstance(state.regs_c.get(state.pcode_rf), int):
        vip_before = _va_to_rva(int(state.regs_c[state.pcode_rf]), eff_base, sample)  # type: ignore[arg-type]

    next_va: int | None = None
    vreg_ops: list[str] = []
    immediates: list[str] = []
    folded_items: list[str] = []
    vip_loaded_from_vsp = False
    two_way_load_meta: dict[str, Any] = {}
    ret_pop_extra = 0
    is_table_rel_vm = entry_prof.get("vm_architecture") == "vtTableRel"
    table_base_va = semantics._parse_int_tok(str(entry_prof.get("opcode_entry_va") or ""))
    in_table_rel_dispatch = False

    for ins in liv.surviving_insns:
        mn = ins.mnemonic.lower()
        ops = [p.strip() for p in ins.op_str.split(",") if p.strip()]

        # Suppress VMP 3.9–3.11+ centralized `vtTableRel` shared dispatcher tail from polluting
        # business `state.last_symbolic_alu` or `folded_items` (concrete `regs_c` still executes!)
        if is_table_rel_vm and not in_table_rel_dispatch and step > 0:
            if (
                mn in ("movzx", "movsxd")
                and len(ops) == 2
                and "[" in ops[1]
                and (
                    "*4" in ops[1].replace(" ", "")
                    or (state.pcode_rf and state.pcode_rf in ops[1].lower() and "byte ptr" in ops[1].lower())
                )
            ):
                in_table_rel_dispatch = True
            elif mn == "lea" and len(ops) == 2 and table_base_va is not None:
                c_addr_d = semantics._conc_eval_addr(ops[1], state.regs_c, ins.rva, ins.size, eff_base, t_arch)
                if c_addr_d == table_base_va:
                    in_table_rel_dispatch = True

        if mn == "call" and len(ops) == 1:
            sp_v = state.regs_c.get("esp")
            if isinstance(sp_v, int):
                new_sp = (sp_v - word_size) & full_mask
                ret_va_c = (eff_base + ins.rva + ins.size) & full_mask
                state.regs_c["esp"] = new_sp
                state.regs_ast["esp"] = semantics.SymConst(new_sp, full_bits)
                state.mem_c[new_sp] = ret_va_c
                state.mem_ast[new_sp] = semantics.SymConst(ret_va_c, full_bits)
            continue

        if mn == "cld":
            state.df_flag = False
            continue
        if mn == "std":
            state.df_flag = True
            continue

        if mn.startswith("rep movs") or mn in ("movsb", "movsw", "movsd", "movsq"):
            elem = 1 if mn.endswith("b") else (2 if mn.endswith("w") else (8 if mn.endswith("q") else 4))
            is_rep = mn.startswith("rep")
            cnt = state.regs_c.get("ecx") if is_rep else 1
            si_v = state.regs_c.get("esi")
            di_v = state.regs_c.get("edi")
            if isinstance(cnt, int) and isinstance(si_v, int) and isinstance(di_v, int) and 0 <= cnt <= 0x8000:
                delta = -elem if state.df_flag else elem
                for k in range(cnt):
                    s_cur = (si_v + k * delta) & full_mask
                    d_cur = (di_v + k * delta) & full_mask
                    if s_cur in state.mem_c:
                        state.mem_c[d_cur] = state.mem_c[s_cur]
                    else:
                        state.mem_c.pop(d_cur, None)
                    if s_cur in state.mem_sym:
                        state.mem_sym[d_cur] = state.mem_sym[s_cur]
                    else:
                        state.mem_sym.pop(d_cur, None)
                    if s_cur in state.mem_ast:
                        state.mem_ast[d_cur] = state.mem_ast[s_cur]
                    else:
                        state.mem_ast.pop(d_cur, None)
                new_si = (si_v + cnt * delta) & full_mask
                new_di = (di_v + cnt * delta) & full_mask
                state.regs_c["esi"] = new_si
                state.regs_c["edi"] = new_di
                state.regs_ast["esi"] = semantics.SymConst(new_si, full_bits)
                state.regs_ast["edi"] = semantics.SymConst(new_di, full_bits)
                if is_rep:
                    state.regs_c["ecx"] = 0
                    state.regs_sym.pop("ecx", None)
                    state.regs_ast["ecx"] = semantics.SymConst(0, full_bits)
            continue

        if mn in ("jmp", "ljmp"):
            if (mn == "ljmp" and ops and "0x33" in ops[0].lower()) or (ops and "0x33:" in ops[0].lower()):
                next_va = None
                break
            if ops and not ops[0].startswith("0x") and "[" not in ops[0]:
                next_va, _ = semantics._conc_read_reg(state.regs_c, ops[0], t_arch)
            elif ops and "[" in ops[0]:
                addr = semantics._conc_eval_addr(ops[0], state.regs_c, ins.rva, ins.size, eff_base, t_arch)
                if addr is not None:
                    t_rva = _va_to_rva(addr, eff_base, sample)
                    if t_rva is not None:
                        raw_t = image.read(t_rva, word_size)
                        if raw_t and len(raw_t) == word_size:
                            next_va = int.from_bytes(raw_t, "little")
            continue

        if mn in ("syscall", "sysenter"):
            next_va = None
            break

        if mn in ("ret", "retn", "retf"):
            extra = (semantics._parse_int_tok(ops[0]) or 0) if ops else 0
            ret_pop_extra = extra
            sp_v = state.regs_c.get("esp")
            if isinstance(sp_v, int):
                next_va = state.mem_c.get(sp_v)
                new_sp = (sp_v + word_size + extra) & full_mask
                state.regs_c["esp"] = new_sp
                state.regs_ast["esp"] = semantics.SymConst(new_sp, full_bits)
            if h_arch == "VM_EXIT":
                ret_reg = "rax" if t_arch is core.Arch.X64 else "eax"
                ret_ast = state.regs_ast.get("eax")
                if ret_ast is not None:
                    folded_items.append(f"return {ret_reg}={semantics.simplify_sym(ret_ast).render()}")
            break

        if mn == "xchg" and len(ops) == 2:
            op0, op1 = ops[0], ops[1]
            if "[" not in op0 and "[" not in op1:
                v0, _ = semantics._conc_read_reg(state.regs_c, op0, t_arch)
                v1, _ = semantics._conc_read_reg(state.regs_c, op1, t_arch)
                a0 = _read_op_ast(op0, state, t_arch)
                a1 = _read_op_ast(op1, state, t_arch)
                rf0 = core._root_fam(op0.lower())
                rf1 = core._root_fam(op1.lower())
                s0 = state.regs_sym.get(rf0) if rf0 else None
                s1 = state.regs_sym.get(rf1) if rf1 else None
                semantics._conc_write_reg(state.regs_c, op0, v1, t_arch)
                semantics._conc_write_reg(state.regs_c, op1, v0, t_arch)
                _write_reg_ast_arch(state.regs_ast, op0, a1, t_arch)
                _write_reg_ast_arch(state.regs_ast, op1, a0, t_arch)
                if rf0:
                    if s1:
                        state.regs_sym[rf0] = s1
                    else:
                        state.regs_sym.pop(rf0, None)
                if rf1:
                    if s0:
                        state.regs_sym[rf1] = s0
                    else:
                        state.regs_sym.pop(rf1, None)
            else:
                mem_op = op0 if "[" in op0 else op1
                reg_op = op1 if "[" in op0 else op0
                addr = semantics._conc_eval_addr(mem_op, state.regs_c, ins.rva, ins.size, eff_base, t_arch)
                rv, _ = semantics._conc_read_reg(state.regs_c, reg_op, t_arch)
                ra = _read_op_ast(reg_op, state, t_arch)
                if isinstance(addr, int) and _is_stack_addr(addr, state.regs_c, state.vsp_rf, state.stack_range):
                    old_m = state.mem_c.get(addr)
                    old_a = state.mem_ast.get(addr, semantics.SymConst(old_m, full_bits) if isinstance(old_m, int) else semantics.SymVar(f"STACK_0x{addr:X}", full_bits))
                    state.mem_c[addr] = rv
                    state.mem_ast[addr] = ra
                    semantics._conc_write_reg(state.regs_c, reg_op, old_m, t_arch)
                    _write_reg_ast_arch(state.regs_ast, reg_op, old_a, t_arch)
            continue

        if mn in ("ud2", "int3") or (mn == "int" and ops and ops[0].strip() in ("3", "0x3")):
            return (
                VmInstruction(
                    step=step,
                    handler_rva=cur_rva,
                    archetype="VSEH_EXCEPTION",
                    confidence="HIGH",
                    formula=f"exception_driven_seh({mn})",
                    vip_rva_before=vip_before,
                    vip_rva_after=None,
                    crypt_key_after=None,
                    bytecode_bytes_consumed=0,
                    folded_ir=None,
                ),
                None,
                "exception_driven_seh",
                {},
            )

        if mn == "imul" and len(ops) in (2, 3) and "[" not in ops[0]:
            d_bits = semantics._infer_reg_width_bits(ops[0])
            if len(ops) == 3:
                la_m = _fit_sym_width(_read_op_ast(ops[1], state, t_arch), d_bits)
                ra_m = _fit_sym_width(_read_op_ast(ops[2], state, t_arch), d_bits)
                lv_m, _ = semantics._conc_read_reg(state.regs_c, ops[1], t_arch)
                rv_m = semantics._parse_int_tok(ops[2])
            else:
                la_m = _fit_sym_width(_read_op_ast(ops[0], state, t_arch), d_bits)
                ra_m = _fit_sym_width(_read_op_ast(ops[1], state, t_arch), d_bits)
                lv_m, _ = semantics._conc_read_reg(state.regs_c, ops[0], t_arch)
                rv_m, _ = semantics._conc_read_reg(state.regs_c, ops[1], t_arch)
                if rv_m is None:
                    rv_m = semantics._parse_int_tok(ops[1])
            d_rf = core._root_fam(ops[0].lower())
            if d_rf:
                state.regs_sym.pop(d_rf, None)
            if isinstance(lv_m, int) and isinstance(rv_m, int):
                res_m = (lv_m * rv_m) & ((1 << d_bits) - 1)
                semantics._conc_write_reg(state.regs_c, ops[0], res_m, t_arch)
                _write_reg_ast_arch(state.regs_ast, ops[0], semantics.SymConst(res_m, d_bits), t_arch)
            else:
                semantics._conc_write_reg(state.regs_c, ops[0], None, t_arch)
                new_m = semantics.simplify_sym(semantics.SymBin("*", la_m, ra_m, d_bits))
                _write_reg_ast_arch(state.regs_ast, ops[0], new_m, t_arch)
                if not isinstance(new_m, semantics.SymConst):
                    state.last_symbolic_alu = new_m
            continue

        if mn == "push" and len(ops) == 1:
            sp_v = state.regs_c.get("esp")
            if "[" in ops[0]:
                addr_p = semantics._conc_eval_addr(ops[0], state.regs_c, ins.rva, ins.size, eff_base, t_arch)
                v = state.mem_c.get(addr_p) if (isinstance(addr_p, int) and _is_stack_addr(addr_p, state.regs_c, state.vsp_rf, state.stack_range)) else None
                sym_p = state.mem_sym.get(addr_p) if isinstance(addr_p, int) else None
                ast_p = state.mem_ast.get(addr_p) if isinstance(addr_p, int) else None
                if ast_p is None:
                    ast_p = semantics.SymConst(v, full_bits) if isinstance(v, int) else semantics.SymMem(_eval_sym_addr(ops[0], state, ins.rva, ins.size, eff_base, t_arch), full_bits)
            else:
                v, _ = semantics._conc_read_reg(state.regs_c, ops[0], t_arch)
                rf_p = core._root_fam(ops[0].lower())
                sym_p = state.regs_sym.get(rf_p) if rf_p else None
                if v is None:
                    imm = semantics._parse_int_tok(ops[0])
                    if imm is not None:
                        v = imm & full_mask
                ast_p = _fit_sym_width(_read_op_ast(ops[0], state, t_arch), full_bits)
            if isinstance(sp_v, int):
                sp_v = (sp_v - word_size) & full_mask
                state.regs_c["esp"] = sp_v
                state.regs_ast["esp"] = semantics.SymConst(sp_v, full_bits)
                state.mem_c[sp_v] = v
                state.mem_ast[sp_v] = ast_p
                if isinstance(v, int) and sym_p is None:
                    state.mem_sym[sp_v] = f"0x{v:X}"
                elif sym_p:
                    state.mem_sym[sp_v] = sym_p
        elif mn in ("pushf", "pushfd", "pushfq"):
            sp_v = state.regs_c.get("esp")
            if isinstance(sp_v, int):
                sp_v = (sp_v - word_size) & full_mask
                state.regs_c["esp"] = sp_v
                state.regs_ast["esp"] = semantics.SymConst(sp_v, full_bits)
                state.mem_c[sp_v] = None
                fl_lbl = f"FLAGS_{step}"
                state.mem_sym[sp_v] = "RFLAGS_0" if (step == 0 and t_arch is core.Arch.X64) else ("EFLAGS_0" if step == 0 else fl_lbl)
                state.mem_ast[sp_v] = semantics.SymVar(state.mem_sym[sp_v], full_bits)
                if step > 0 and state.last_symbolic_alu is not None:
                    state.flag_origins[fl_lbl] = state.last_symbolic_alu
        elif mn == "pop" and len(ops) == 1:
            sp_v = state.regs_c.get("esp")
            if isinstance(sp_v, int):
                v = state.mem_c.get(sp_v)
                s_lbl = state.mem_sym.get(sp_v)
                a_pop = state.mem_ast.get(sp_v)
                if a_pop is None:
                    a_pop = semantics.SymConst(v, full_bits) if isinstance(v, int) else semantics.SymVar(s_lbl or f"STACK_0x{sp_v:X}", full_bits)
                new_sp = (sp_v + word_size) & full_mask
                state.regs_c["esp"] = new_sp
                state.regs_ast["esp"] = semantics.SymConst(new_sp, full_bits)
                if "[" not in ops[0]:
                    semantics._conc_write_reg(state.regs_c, ops[0], v, t_arch)
                    _write_reg_ast_arch(state.regs_ast, ops[0], a_pop, t_arch)
                    rf_d = core._root_fam(ops[0].lower())
                    if rf_d:
                        if s_lbl:
                            state.regs_sym[rf_d] = s_lbl
                        else:
                            state.regs_sym.pop(rf_d, None)
                else:
                    addr_d = semantics._conc_eval_addr(ops[0], state.regs_c, ins.rva, ins.size, eff_base, t_arch)
                    if isinstance(addr_d, int) and _is_stack_addr(addr_d, state.regs_c, state.vsp_rf, state.stack_range):
                        state.mem_c[addr_d] = v
                        state.mem_ast[addr_d] = a_pop
                        if s_lbl:
                            state.mem_sym[addr_d] = s_lbl
                        else:
                            state.mem_sym.pop(addr_d, None)
        elif mn in ("popf", "popfd", "popfq"):
            sp_v = state.regs_c.get("esp")
            if isinstance(sp_v, int):
                new_sp = (sp_v + word_size) & full_mask
                state.regs_c["esp"] = new_sp
                state.regs_ast["esp"] = semantics.SymConst(new_sp, full_bits)
        elif (mn in ("mov", "movzx", "movsx", "movsxd") or (mn == "movabs" and allow_movabs)) and len(ops) == 2:
            dst, src = ops[0], ops[1]
            dst_rf = core._root_fam(dst.lower()) if "[" not in dst else None
            if "[" in src:
                addr = semantics._conc_eval_addr(src, state.regs_c, ins.rva, ins.size, eff_base, t_arch)
                w = 1 if "byte" in src.lower() else (2 if "word" in src.lower() and "dword" not in src.lower() and "qword" not in src.lower() else (8 if "qword" in src.lower() else 4))
                val: int | None = None
                sym_loaded: str | None = None
                ast_loaded: semantics.SymExpr | None = None

                if state.vsp_rf and state.vsp_rf in src.lower() and dst_rf == state.pcode_rf:
                    vip_loaded_from_vsp = True

                if "fs:" in src.lower() or "gs:" in src.lower():
                    # Synthesize clean non-debugged TEB/PEB/TLS pointer reads (`fs:[0x18]`/`fs:[0x30]`/`gs:[0x60]`)
                    src_l = src.lower()
                    if "0x30" in src_l or "0x60" in src_l:
                        val = 0x7FFDF000
                        ast_loaded = semantics.SymConst(val, full_bits)
                    elif "0x18" in src_l:
                        val = 0x7FFDE000
                        ast_loaded = semantics.SymConst(val, full_bits)
                    else:
                        val = 0
                        ast_loaded = semantics.SymConst(0, w * 8)
                elif isinstance(addr, int):
                    if addr in (0x7FFDF002, 0x7FFDF068, 0x7FFDF0BC, 0x7FFE02D4):
                        # Clean non-debugged PEB.BeingDebugged / NtGlobalFlag / KUSER_SHARED_DATA.KdDebuggerEnabled = 0
                        val = 0
                        ast_loaded = semantics.SymConst(0, w * 8)
                    elif _is_stack_addr(addr, state.regs_c, state.vsp_rf, state.stack_range):
                        raw_slot = state.mem_c.get(addr)
                        sym_loaded = state.mem_sym.get(addr)
                        slot_ast = state.mem_ast.get(addr)
                        if isinstance(raw_slot, int):
                            val = raw_slot & ((1 << (w * 8)) - 1)
                            ast_loaded = semantics.SymConst(val, w * 8)
                        elif slot_ast is not None:
                            ast_loaded = _fit_sym_width(slot_ast, w * 8)
                        else:
                            ast_loaded = semantics.SymVar(sym_loaded or f"STACK_0x{addr:X}", w * 8)
                        sp_cur = state.regs_c.get("esp")
                        if step > 0 and isinstance(sp_cur, int) and ("esp" in src.lower() or "rsp" in src.lower()):
                            slot_off = addr - sp_cur
                            slot_key = f"0x{slot_off:X}"
                            origin = vreg_initial_map.get(slot_key)
                            tag = f"RD_VREG[{slot_key}" + (f" ({origin})]" if origin else "]")
                            vreg_ops.append(tag)
                    else:
                        img_rva = _va_to_rva(addr, eff_base, sample)
                        if img_rva is not None:
                            raw_b = image.read(img_rva, w)
                            if raw_b and len(raw_b) == w:
                                val = int.from_bytes(raw_b, "little")
                                ast_loaded = semantics.SymConst(val, w * 8)
                        if ast_loaded is None:
                            ast_loaded = semantics.SymMem(semantics.SymConst(addr, full_bits), w * 8)
                else:
                    ptr_ast = _eval_sym_addr(src, state, ins.rva, ins.size, eff_base, t_arch)
                    two_way = _try_resolve_two_way_stack_load(ptr_ast, w, state)
                    if two_way is not None:
                        c0, c1, mux_ast = two_way
                        two_way_load_meta = {
                            "ptr_ast": ptr_ast,
                            "val_0": c0,
                            "val_1": c1,
                            "mux_ast": mux_ast,
                        }
                        if forced_two_way_choice in (0, 1):
                            val = c0 if forced_two_way_choice == 0 else c1
                            ast_loaded = semantics.SymConst(val, w * 8)
                        else:
                            ast_loaded = mux_ast
                    else:
                        ast_loaded = semantics.SymMem(ptr_ast, w * 8)

                if isinstance(val, int) and mn in ("movsx", "movsxd"):
                    sign_bit = 1 << (w * 8 - 1)
                    if val & sign_bit:
                        val = (val - (1 << (w * 8))) & full_mask
                    ast_loaded = semantics.SymConst(val, full_bits)
                elif ast_loaded is not None:
                    ast_loaded = _fit_sym_width(ast_loaded, semantics._infer_reg_width_bits(dst), sign_extend=(mn in ("movsx", "movsxd")))

                semantics._conc_write_reg(state.regs_c, dst, val, t_arch)
                if ast_loaded is not None:
                    _write_reg_ast_arch(state.regs_ast, dst, ast_loaded, t_arch)
                if dst_rf:
                    if sym_loaded:
                        state.regs_sym[dst_rf] = sym_loaded
                    else:
                        state.regs_sym.pop(dst_rf, None)
            elif "[" in dst:
                addr = semantics._conc_eval_addr(dst, state.regs_c, ins.rva, ins.size, eff_base, t_arch)
                w_d = 1 if "byte" in dst.lower() else (2 if "word" in dst.lower() and "dword" not in dst.lower() and "qword" not in dst.lower() else (8 if "qword" in dst.lower() else 4))
                src_rf = core._root_fam(src.lower()) if "[" not in src else None
                sv, _ = semantics._conc_read_reg(state.regs_c, src, t_arch)
                if sv is None and "[" not in src:
                    sv = semantics._parse_int_tok(src)
                sym_src = state.regs_sym.get(src_rf) if src_rf else None
                ast_src = _fit_sym_width(_read_op_ast(src, state, t_arch), w_d * 8)

                if isinstance(addr, int) and _is_stack_addr(addr, state.regs_c, state.vsp_rf, state.stack_range):
                    state.mem_c[addr] = sv
                    state.mem_ast[addr] = ast_src
                    if sym_src:
                        state.mem_sym[addr] = sym_src
                    elif isinstance(sv, int):
                        state.mem_sym[addr] = f"0x{sv:X}"
                    else:
                        state.mem_sym.pop(addr, None)

                    sp_cur = state.regs_c.get("esp")
                    if step > 0 and isinstance(sp_cur, int) and ("esp" in dst.lower() or "rsp" in dst.lower()):
                        slot_off = addr - sp_cur
                        slot_key = f"0x{slot_off:X}"
                        if slot_key not in vreg_initial_map and sym_src and (sym_src.endswith("_0") or sym_src.startswith("KEY(")):
                            vreg_initial_map[slot_key] = sym_src
                        lbl = sym_src or (f"0x{sv:X}" if isinstance(sv, int) else None)
                        vreg_ops.append(f"WR_VREG[{slot_key}]" + (f"={lbl}" if lbl else ""))
                        origin = vreg_initial_map.get(slot_key)
                        vreg_tag = f"VREG[{slot_key}" + (f" ({origin})]" if origin else "]")
                        rhs_txt = semantics.simplify_sym(ast_src).render()
                        if not (origin and rhs_txt == origin):
                            folded_items.append(f"{vreg_tag} = {rhs_txt}")
                    elif step > 0 and isinstance(sv, int) and h_arch == "VPUSH_IMM":
                        immediates.append(f"0x{sv:X}")
                elif "fs:" not in dst.lower() and "gs:" not in dst.lower():
                    ptr_ast = _eval_sym_addr(dst, state, ins.rva, ins.size, eff_base, t_arch)
                    folded_items.append(f"Mem{w_d * 8}[{ptr_ast.render()}] = {semantics.simplify_sym(ast_src).render()}")
            else:
                src_rf = core._root_fam(src.lower())
                sv, s_bits = semantics._conc_read_reg(state.regs_c, src, t_arch)
                if sv is None:
                    sv = semantics._parse_int_tok(src)
                if isinstance(sv, int) and mn in ("movsx", "movsxd"):
                    sign_bit = 1 << (s_bits - 1)
                    if sv & sign_bit:
                        sv = (sv - (1 << s_bits)) & full_mask
                ast_s = _read_op_ast(src, state, t_arch)
                semantics._conc_write_reg(state.regs_c, dst, sv, t_arch)
                _write_reg_ast_arch(
                    state.regs_ast,
                    dst,
                    _fit_sym_width(ast_s, semantics._infer_reg_width_bits(dst), sign_extend=(mn in ("movsx", "movsxd"))),
                    t_arch,
                )
                if dst_rf:
                    if src_rf and src_rf in state.regs_sym:
                        state.regs_sym[dst_rf] = state.regs_sym[src_rf]
                    elif isinstance(sv, int) and step == 0 and sv == ((eff_base - sample.base) & full_mask):
                        state.regs_sym[dst_rf] = f"ASLR_DELTA(0x{sv:X})"
                    else:
                        state.regs_sym.pop(dst_rf, None)
        elif mn == "lea" and len(ops) == 2 and "[" not in ops[0]:
            addr = semantics._conc_eval_addr(ops[1], state.regs_c, ins.rva, ins.size, eff_base, t_arch)
            addr_ast = _eval_sym_addr(ops[1], state, ins.rva, ins.size, eff_base, t_arch)
            semantics._conc_write_reg(state.regs_c, ops[0], addr, t_arch)
            _write_reg_ast_arch(state.regs_ast, ops[0], addr_ast, t_arch)
            d_rf = core._root_fam(ops[0].lower())
            if d_rf:
                if step == 0 and isinstance(addr, int) and addr == ((eff_base - sample.base) & full_mask):
                    state.regs_sym[d_rf] = f"ASLR_DELTA(0x{addr:X})"
                else:
                    state.regs_sym.pop(d_rf, None)
        elif mn in ("cmp", "test") and len(ops) == 2:
            if "[" in ops[0]:
                addr_l = semantics._conc_eval_addr(ops[0], state.regs_c, ins.rva, ins.size, eff_base, t_arch)
                la = state.mem_ast.get(addr_l) if isinstance(addr_l, int) else None
                if la is None:
                    la = semantics.SymMem(_eval_sym_addr(ops[0], state, ins.rva, ins.size, eff_base, t_arch), full_bits)
            else:
                la = _read_op_ast(ops[0], state, t_arch)
            if "[" in ops[1]:
                addr_r = semantics._conc_eval_addr(ops[1], state.regs_c, ins.rva, ins.size, eff_base, t_arch)
                ra = state.mem_ast.get(addr_r) if isinstance(addr_r, int) else None
                if la is not None and ra is None:
                    ra = semantics.SymMem(_eval_sym_addr(ops[1], state, ins.rva, ins.size, eff_base, t_arch), la.bits)
            else:
                ra = _fit_sym_width(_read_op_ast(ops[1], state, t_arch), la.bits)
            comb = semantics.simplify_sym(semantics.SymBin("-" if mn == "cmp" else "&", la, ra, la.bits))
            if not isinstance(comb, semantics.SymConst) and not in_table_rel_dispatch:
                state.last_symbolic_alu = comb
        elif mn in ("add", "sub", "xor", "and", "or", "rol", "ror", "shl", "sal", "shr", "sar") and len(ops) == 2:
            ast_op = {"add": "+", "sub": "-", "xor": "^", "and": "&", "or": "|", "shl": "<<", "sal": "<<", "shr": ">>", "sar": ">>"}.get(mn)
            if "[" in ops[0]:
                addr = semantics._conc_eval_addr(ops[0], state.regs_c, ins.rva, ins.size, eff_base, t_arch)
                rv, _ = semantics._conc_read_reg(state.regs_c, ops[1], t_arch)
                if rv is None:
                    rv = semantics._parse_int_tok(ops[1])
                ra = _read_op_ast(ops[1], state, t_arch)
                if isinstance(addr, int) and _is_stack_addr(addr, state.regs_c, state.vsp_rf, state.stack_range):
                    w_m = 8 if "byte" in ops[0].lower() else (16 if "word" in ops[0].lower() and "dword" not in ops[0].lower() and "qword" not in ops[0].lower() else (32 if "dword" in ops[0].lower() else full_bits))
                    cur_ast = state.mem_ast.get(addr)
                    if cur_ast is None:
                        cm = state.mem_c.get(addr)
                        cur_ast = semantics.SymConst(cm, w_m) if isinstance(cm, int) else semantics.SymVar(f"STACK_0x{addr:X}", w_m)
                    cur_ast = _fit_sym_width(cur_ast, w_m)
                    ra_w = _fit_sym_width(ra, w_m)
                    if isinstance(state.mem_c.get(addr), int) and isinstance(rv, int):
                        cur_m = int(state.mem_c[addr])  # type: ignore[arg-type]
                        m_mask = (1 << w_m) - 1
                        sh_m = 0x3F if w_m >= 64 else 0x1F
                        sub_m = cur_m & m_mask
                        if mn == "xor":
                            sub_m = (sub_m ^ rv) & m_mask
                        elif mn == "add":
                            sub_m = (sub_m + rv) & m_mask
                        elif mn == "sub":
                            sub_m = (sub_m - rv) & m_mask
                        elif mn == "and":
                            sub_m = (sub_m & rv) & m_mask
                        elif mn == "or":
                            sub_m = (sub_m | rv) & m_mask
                        elif mn in ("shl", "sal"):
                            sub_m = (sub_m << (rv & sh_m)) & m_mask
                        elif mn == "shr":
                            sub_m = (sub_m & m_mask) >> (rv & sh_m)
                        elif mn == "sar":
                            s_bit = 1 << (w_m - 1)
                            s_val = (sub_m - (1 << w_m)) if (sub_m & s_bit) else sub_m
                            sub_m = (s_val >> (rv & sh_m)) & m_mask
                        elif mn == "rol":
                            sub_m = semantics._rol(sub_m, rv, w_m)
                        elif mn == "ror":
                            sub_m = semantics._ror(sub_m, rv, w_m)
                        new_mc = (cur_m & ~m_mask) | sub_m
                        state.mem_c[addr] = new_mc
                        state.mem_ast[addr] = semantics.SymConst(new_mc, full_bits if w_m < full_bits else w_m)
                    else:
                        state.mem_c[addr] = None
                        if ast_op is not None:
                            new_ast = semantics.simplify_sym(semantics.SymBin(ast_op, cur_ast, ra_w, w_m))
                            state.mem_ast[addr] = new_ast
                            if not isinstance(new_ast, semantics.SymConst):
                                state.last_symbolic_alu = new_ast
            else:
                lv, l_bits = semantics._conc_read_reg(state.regs_c, ops[0], t_arch)
                la = _fit_sym_width(_read_op_ast(ops[0], state, t_arch), l_bits)
                if "[" in ops[1]:
                    addr_r = semantics._conc_eval_addr(ops[1], state.regs_c, ins.rva, ins.size, eff_base, t_arch)
                    w_r = 1 if "byte" in ops[1].lower() else (2 if "word" in ops[1].lower() and "dword" not in ops[1].lower() and "qword" not in ops[1].lower() else (8 if "qword" in ops[1].lower() else 4))
                    if isinstance(addr_r, int) and _is_stack_addr(addr_r, state.regs_c, state.vsp_rf, state.stack_range):
                        rv = state.mem_c.get(addr_r)
                        ra_m = state.mem_ast.get(addr_r)
                        ra = _fit_sym_width(ra_m, l_bits) if ra_m is not None else (semantics.SymConst(rv, l_bits) if isinstance(rv, int) else semantics.SymVar(f"STACK_0x{addr_r:X}", l_bits))
                    elif allow_table_rel and isinstance(addr_r, int) and (img_rva_r := _va_to_rva(addr_r, eff_base, sample)) is not None:
                        # Support VMP 3.8–3.11+ `add ebx, dword ptr [ebx + edx*4]` (vtTableRel!)
                        raw_br = image.read(img_rva_r, w_r)
                        if raw_br and len(raw_br) == w_r:
                            rv = int.from_bytes(raw_br, "little")
                            ra = semantics.SymConst(rv, l_bits)
                        else:
                            rv = None
                            ra = semantics.SymMem(_eval_sym_addr(ops[1], state, ins.rva, ins.size, eff_base, t_arch), l_bits)
                    else:
                        rv = None
                        ra = semantics.SymMem(_eval_sym_addr(ops[1], state, ins.rva, ins.size, eff_base, t_arch), l_bits)
                else:
                    rv, _ = semantics._conc_read_reg(state.regs_c, ops[1], t_arch)
                    if rv is None:
                        rv = semantics._parse_int_tok(ops[1])
                    ra = _fit_sym_width(_read_op_ast(ops[1], state, t_arch), l_bits)
                d_rf = core._root_fam(ops[0].lower())
                if d_rf:
                    state.regs_sym.pop(d_rf, None)
                if isinstance(lv, int) and isinstance(rv, int):
                    b_mask = (1 << l_bits) - 1
                    sh_m_reg = 0x3F if l_bits >= 64 else 0x1F
                    if mn == "add":
                        res_v = (lv + rv) & b_mask
                    elif mn == "sub":
                        res_v = (lv - rv) & b_mask
                    elif mn == "xor":
                        res_v = (lv ^ rv) & b_mask
                    elif mn == "and":
                        res_v = (lv & rv) & b_mask
                    elif mn == "or":
                        res_v = (lv | rv) & b_mask
                    elif mn in ("shl", "sal"):
                        res_v = (lv << (rv & sh_m_reg)) & b_mask
                    elif mn == "shr":
                        res_v = (lv & b_mask) >> (rv & sh_m_reg)
                    elif mn == "sar":
                        s_bit = 1 << (l_bits - 1)
                        signed_lv = (lv - (1 << l_bits)) if (lv & s_bit) else lv
                        res_v = (signed_lv >> (rv & sh_m_reg)) & b_mask
                    elif mn == "rol":
                        res_v = semantics._rol(lv, rv, l_bits)
                    else:
                        res_v = semantics._ror(lv, rv, l_bits)
                    semantics._conc_write_reg(state.regs_c, ops[0], res_v, t_arch)
                    _write_reg_ast_arch(state.regs_ast, ops[0], semantics.SymConst(res_v, l_bits), t_arch)
                else:
                    semantics._conc_write_reg(state.regs_c, ops[0], None, t_arch)
                    if ast_op is not None:
                        new_ast = _cap_sym_expr(semantics.simplify_sym(semantics.SymBin(ast_op, la, ra, l_bits)))
                        _write_reg_ast_arch(state.regs_ast, ops[0], new_ast, t_arch)
                        if not isinstance(new_ast, semantics.SymConst) and not in_table_rel_dispatch:
                            state.last_symbolic_alu = new_ast
        elif mn in ("not", "neg", "inc", "dec", "bswap") and len(ops) == 1:
            if "[" in ops[0]:
                addr = semantics._conc_eval_addr(ops[0], state.regs_c, ins.rva, ins.size, eff_base, t_arch)
                if isinstance(addr, int) and _is_stack_addr(addr, state.regs_c, state.vsp_rf, state.stack_range):
                    w_m = 32 if "dword" in ops[0].lower() else full_bits
                    cur_ast = state.mem_ast.get(addr)
                    if cur_ast is None:
                        cm = state.mem_c.get(addr)
                        cur_ast = semantics.SymConst(cm, w_m) if isinstance(cm, int) else semantics.SymVar(f"STACK_0x{addr:X}", w_m)
                    cur_ast = _fit_sym_width(cur_ast, w_m)
                    if isinstance(state.mem_c.get(addr), int):
                        cur_m = int(state.mem_c[addr])  # type: ignore[arg-type]
                        m_mask = (1 << w_m) - 1
                        sub_m = (~cur_m if mn == "not" else (-cur_m if mn == "neg" else (cur_m + 1 if mn == "inc" else cur_m - 1))) & m_mask
                        new_mc = (cur_m & ~m_mask) | sub_m
                        state.mem_c[addr] = new_mc
                        state.mem_ast[addr] = semantics.SymConst(new_mc, full_bits if w_m < full_bits else w_m)
                    else:
                        state.mem_c[addr] = None
                        if mn in ("not", "neg"):
                            u_ast = semantics.simplify_sym(semantics.SymUnary("~" if mn == "not" else "-", cur_ast, w_m))
                        elif mn in ("inc", "dec"):
                            u_ast = semantics.simplify_sym(semantics.SymBin("+" if mn == "inc" else "-", cur_ast, semantics.SymConst(1, w_m), w_m))
                        else:
                            u_ast = cur_ast
                        state.mem_ast[addr] = u_ast
                        if mn != "not" and not isinstance(u_ast, semantics.SymConst):
                            state.last_symbolic_alu = u_ast
            else:
                lv, l_bits = semantics._conc_read_reg(state.regs_c, ops[0], t_arch)
                la = _fit_sym_width(_read_op_ast(ops[0], state, t_arch), l_bits)
                d_rf = core._root_fam(ops[0].lower())
                if d_rf:
                    state.regs_sym.pop(d_rf, None)
                if isinstance(lv, int):
                    b_mask = (1 << l_bits) - 1
                    if mn == "not":
                        res_v = (~lv) & b_mask
                    elif mn == "neg":
                        res_v = (-lv) & b_mask
                    elif mn == "inc":
                        res_v = (lv + 1) & b_mask
                    elif mn == "dec":
                        res_v = (lv - 1) & b_mask
                    else:
                        res_v = semantics._bswap(lv, l_bits)
                    semantics._conc_write_reg(state.regs_c, ops[0], res_v, t_arch)
                    _write_reg_ast_arch(state.regs_ast, ops[0], semantics.SymConst(res_v, l_bits), t_arch)
                else:
                    semantics._conc_write_reg(state.regs_c, ops[0], None, t_arch)
                    if mn in ("not", "neg"):
                        u_ast = semantics.simplify_sym(semantics.SymUnary("~" if mn == "not" else "-", la, l_bits))
                    elif mn in ("inc", "dec"):
                        u_ast = semantics.simplify_sym(semantics.SymBin("+" if mn == "inc" else "-", la, semantics.SymConst(1, l_bits), l_bits))
                    else:
                        u_ast = la
                    _write_reg_ast_arch(state.regs_ast, ops[0], u_ast, t_arch)
                    if mn != "not" and not isinstance(u_ast, semantics.SymConst):
                        state.last_symbolic_alu = u_ast
        elif mn in ("adc", "sbb") and len(ops) == 2 and "[" not in ops[0]:
            _, l_bits = semantics._conc_read_reg(state.regs_c, ops[0], t_arch)
            d_rf = core._root_fam(ops[0].lower())
            if d_rf:
                state.regs_sym.pop(d_rf, None)
            semantics._conc_write_reg(state.regs_c, ops[0], None, t_arch)
            _write_reg_ast_arch(state.regs_ast, ops[0], semantics.SymVar(f"CARRY_{step}", l_bits), t_arch)

    # If a true `VJMP` rotated VM registers, refresh `(pcode_rf, vsp_rf, crypt_rf)` dynamically
    if h_arch == "VJMP" and vip_loaded_from_vsp:
        if not (
            state.vsp_rf
            and state.vsp_rf != "esp"
            and isinstance(state.regs_c.get(state.vsp_rf), int)
            and _is_stack_addr(int(state.regs_c[state.vsp_rf]), state.regs_c, state.vsp_rf)  # type: ignore[arg-type]
        ):
            for r_cand, v_cand in state.regs_c.items():
                if r_cand != "esp" and isinstance(v_cand, int) and state.stack_range[0] <= v_cand <= state.stack_range[1]:
                    state.vsp_rf = r_cand
                    break
        c_chain = lift.cryptor
        cand_vip = c_chain.get("vip_reg")
        if cand_vip and cand_vip not in ("esp", state.vsp_rf):
            state.pcode_rf = cand_vip
        else:
            # `VJMP` begins with `mov new_vip, [vsp]` before `mov op, [new_vip]`; skip `[vsp]`!
            for ins_v in liv.surviving_insns:
                if ins_v.mnemonic.lower() in ("mov", "movzx", "movsx") and "[" in ins_v.op_str:
                    parts_v = ins_v.op_str.split(",")
                    if len(parts_v) == 2 and "[" in parts_v[1]:
                        inner_v = parts_v[1][parts_v[1].find("[") + 1 : parts_v[1].rfind("]")].strip().lower()
                        rf_v = core._root_fam(inner_v.split("+")[0].split("-")[0].strip())
                        if rf_v and rf_v not in ("esp", state.vsp_rf):
                            vv = state.regs_c.get(rf_v)
                            if vv is None or _va_to_rva(vv, eff_base, sample) is not None:
                                state.pcode_rf = rf_v
                                break
        cand_crypt = c_chain.get("crypt_reg")
        has_real_key_upd = any(
            getattr(st, "updates_crypt_key", False)
            for st in (c_chain.get("_steps_obj") or ())
        )
        if has_real_key_upd and cand_crypt and cand_crypt not in ("esp", state.vsp_rf, state.pcode_rf):
            state.crypt_rf = cand_crypt

    vip_after: int | None = None
    if state.pcode_rf and isinstance(state.regs_c.get(state.pcode_rf), int):
        vip_after = _va_to_rva(int(state.regs_c[state.pcode_rf]), eff_base, sample)  # type: ignore[arg-type]
    crypt_after = int(state.regs_c[state.crypt_rf]) if (state.crypt_rf and isinstance(state.regs_c.get(state.crypt_rf), int)) else None  # type: ignore[arg-type]

    if step == 0 and entry_prof.get("initial_vip_rva") and vip_after is not None:
        init_vip = int(entry_prof["initial_vip_rva"], 16)
        consumed = abs(vip_after - init_vip)
    elif vip_before is not None and vip_after is not None:
        consumed = abs(vip_after - vip_before)
    else:
        consumed = 0

    next_rva = _va_to_rva(next_va, eff_base, sample) if isinstance(next_va, int) else None
    folded_str = "; ".join(folded_items) if step > 0 and folded_items else None

    vm_ins = VmInstruction(
        step=step,
        handler_rva=cur_rva,
        archetype=h_arch,
        confidence=h_conf,
        formula=h_form,
        vip_rva_before=vip_before,
        vip_rva_after=vip_after,
        crypt_key_after=crypt_after,
        bytecode_bytes_consumed=consumed,
        vreg_ops=tuple(vreg_ops),
        immediates=tuple(immediates),
        next_handler_rva=next_rva if h_arch != "VM_EXIT" else None,
        folded_ir=folded_str,
        merged_ops=merged_ops,
    )

    term_reason: str | None = None
    if h_arch == "VM_EXIT":
        term_reason = "vm_exit"
    elif h_arch == "VSYSCALL" and next_rva is None:
        term_reason = "wow64_heavens_gate_or_syscall_transition"
    elif next_va is None or (state.pcode_rf and state.regs_c.get(state.pcode_rf) is None):
        term_reason = "indirect_or_vjcc_branch" if step > 0 else "unresolved_entry_dispatch"
    elif next_rva is None:
        term_reason = "indirect_or_vjcc_branch" if vip_loaded_from_vsp else f"target_outside_image:0x{next_va:X}"

    b_meta = {
        "vip_loaded_from_vsp": vip_loaded_from_vsp,
        "two_way_load": two_way_load_meta,
        "ret_pop_extra": ret_pop_extra,
    }
    return (vm_ins, next_rva, term_reason, b_meta)


def trace_bytecode(
    pe_path: str | Path,
    image_path: str | Path | None = None,
    at_rva: int | str = 0,
    pushed_key: int | str | None = None,
    max_steps: int = 128,
    ctx: core.AnalysisContext | None = None,
    handler_cache: dict[tuple[int, core.Arch], tuple[list[core.Block], semantics.LivenessResult, semantics.HandlerLiftResult]] | None = None,
) -> dict[str, Any]:
    """Statically devirtualize a VMProtect bytecode stream starting from ``at_rva`` (O2)."""
    if ctx is not None:
        sample = ctx.sample
        image = ctx.image
        eff_base = ctx.effective_base
        vm_enters = ctx.vm_enters
    else:
        sample = core.load_sample(pe_path)
        image = core.resolve_image(sample, image_path)
        eff_base = core.effective_image_base(image, sample)
        vm_enters = None

    norm_at = _normalize_rva(at_rva, eff_base, sample)
    parsed_key: int | None = None
    if pushed_key is not None:
        parsed_key = int(str(pushed_key), 0) if isinstance(pushed_key, str) else int(pushed_key)

    from . import profiles as _profiles
    _prof, _ = _profiles.classify_vmp_version(sample, image=image)
    cs_rva, enter_rva, key_val, transfer, t_arch = _resolve_target_rva_and_key(
        image, sample, eff_base, norm_at, parsed_key, vm_enters, profile=_prof
    )

    entry_prof: dict[str, Any]
    entry_cache_key: Any = ("entry", enter_rva, t_arch)
    if handler_cache is not None and entry_cache_key in handler_cache:
        entry_prof = handler_cache[entry_cache_key][0]  # type: ignore[assignment]
    else:
        entry_prof = semantics.analyze_vm_entry(
            image,
            sample,
            enter_rva,
            pushed_key=key_val if handler_cache is None else None,
            arch_override=t_arch,
            transfer=transfer,
            profile=_prof,
        )
        if handler_cache is not None:
            handler_cache[entry_cache_key] = (entry_prof, None, None)  # type: ignore[assignment]

    if key_val is None:
        return {
            "sample": str(sample.path),
            "arch": t_arch.value,
            "callsite_rva": f"0x{cs_rva:X}" if cs_rva is not None else None,
            "vm_enter_rva": f"0x{enter_rva:X}",
            "pushed_key": None,
            "transfer": transfer,
            "steps_decoded": 0,
            "stop_reason": "missing_pushed_key",
            "entry_profile": entry_prof,
            "vreg_initial_map": {},
            "archetype_histogram": {},
            "folded_statements": [],
            "instructions": [],
        }

    state = _build_initial_state(sample, eff_base, cs_rva, enter_rva, key_val, transfer, t_arch, entry_prof)
    vreg_initial_map: dict[str, str] = {}
    instructions: list[VmInstruction] = []
    folded_stmts: list[str] = []
    hist: Counter[str] = Counter()
    seen_states: set[tuple[int, int | None, int | None]] = set()

    lift_sample = sample
    if sample.arch != t_arch:
        lift_sample = core.SampleIdentity(
            path=sample.path,
            sha256=sample.sha256,
            size=sample.size,
            base=sample.base,
            sections=sample.sections,
            arch=t_arch,
            headers_size=sample.headers_size,
        )

    local_cache = handler_cache if handler_cache is not None else {}
    cur_rva = enter_rva
    stop_reason = "max_steps_reached"

    for step in range(max_steps):
        vm_ins, next_rva, term_reason, _ = _execute_single_handler(
            cur_rva=cur_rva,
            step=step,
            enter_rva=enter_rva,
            entry_prof=entry_prof,
            state=state,
            image=image,
            sample=sample,
            lift_sample=lift_sample,
            eff_base=eff_base,
            t_arch=t_arch,
            vreg_initial_map=vreg_initial_map,
            local_cache=local_cache,
            profile=_prof,
        )
        if vm_ins is None:
            stop_reason = term_reason or f"unreadable_handler@0x{cur_rva:X}"
            break

        hist[vm_ins.archetype] += 1
        instructions.append(vm_ins)
        if vm_ins.folded_ir:
            folded_stmts.append(vm_ins.folded_ir)

        if term_reason is not None:
            stop_reason = term_reason
            break

        assert next_rva is not None
        state_sig = (next_rva, vm_ins.vip_rva_after, vm_ins.crypt_key_after)
        if state_sig in seen_states:
            stop_reason = "bytecode_loop_detected"
            break
        seen_states.add(state_sig)
        cur_rva = next_rva

    report = BytecodeTraceReport(
        sample=str(sample.path),
        arch=t_arch.value,
        callsite_rva=cs_rva,
        vm_enter_rva=enter_rva,
        pushed_key=key_val,
        transfer=transfer,
        entry_profile=entry_prof,
        vreg_initial_map=vreg_initial_map,
        instructions=tuple(instructions),
        archetype_histogram=dict(hist),
        stop_reason=stop_reason,
        folded_statements=tuple(folded_stmts),
    )
    return report.to_dict()


def _resolve_vjcc_fork(
    cur_rva: int,
    step: int,
    enter_rva: int,
    entry_prof: dict[str, Any],
    pre_state: _VmExecState,
    post_state: _VmExecState,
    branch_meta: dict[str, Any],
    image: core.ImagePort,
    sample: core.SampleIdentity,
    lift_sample: core.SampleIdentity,
    eff_base: int,
    t_arch: core.Arch,
    vreg_initial_map: dict[str, str],
    local_cache: dict[tuple[int, core.Arch], tuple[list[core.Block], semantics.LivenessResult, semantics.HandlerLiftResult]],
    solve_constraints: bool,
    profile: Any = None,
) -> dict[str, Any] | None:
    """Attempt to resolve a stopped ``indirect_or_vjcc_branch`` at ``cur_rva`` into two
    verified concrete successor states ``(branch_0, branch_1)`` without guessing."""
    full_bits = 64 if t_arch is core.Arch.X64 else 32
    allow_vnor_vjcc = True if profile is None else bool(getattr(profile, "support_vnor_masked_vjcc", True))
    selector_ast: semantics.SymExpr | None = None
    forks: list[tuple[VmInstruction, int, _VmExecState, int]] = []

    # Strategy A: Pre-VJMP virtual-stack top holds a 2-valued MUX expression (gated by `profile.support_vnor_masked_vjcc`)
    vsp_addr = pre_state.regs_c.get(pre_state.vsp_rf) if pre_state.vsp_rf else pre_state.regs_c.get("esp")
    if allow_vnor_vjcc and isinstance(vsp_addr, int) and pre_state.mem_c.get(vsp_addr) is None and vsp_addr in pre_state.mem_ast:
        cand_ast = pre_state.mem_ast[vsp_addr]
        two_vals = _extract_exact_two_values(cand_ast)
        if two_vals is not None:
            selector_ast = cand_ast
            for val_cand in two_vals:
                st_clone = pre_state.clone()
                st_clone.mem_c[vsp_addr] = val_cand
                st_clone.mem_ast[vsp_addr] = semantics.SymConst(val_cand, full_bits)
                ins_c, nxt_c, term_c, _ = _execute_single_handler(
                    cur_rva=cur_rva,
                    step=step,
                    enter_rva=enter_rva,
                    entry_prof=entry_prof,
                    state=st_clone,
                    image=image,
                    sample=sample,
                    lift_sample=lift_sample,
                    eff_base=eff_base,
                    t_arch=t_arch,
                    vreg_initial_map=dict(vreg_initial_map),
                    local_cache=local_cache,
                    profile=profile,
                )
                if ins_c is not None and term_c is None and nxt_c is not None and ins_c.vip_rva_after is not None:
                    forks.append((ins_c, nxt_c, st_clone, val_cand))

    # Strategy B: Fused handler performed a 2-way stack-indexed load internally
    if len(forks) != 2 and branch_meta.get("two_way_load"):
        forks.clear()
        tw = branch_meta["two_way_load"]
        selector_ast = tw.get("mux_ast")
        for choice_idx, val_cand in ((0, tw["val_0"]), (1, tw["val_1"])):
            st_clone = pre_state.clone()
            ins_c, nxt_c, term_c, _ = _execute_single_handler(
                cur_rva=cur_rva,
                step=step,
                enter_rva=enter_rva,
                entry_prof=entry_prof,
                state=st_clone,
                image=image,
                sample=sample,
                lift_sample=lift_sample,
                eff_base=eff_base,
                t_arch=t_arch,
                vreg_initial_map=dict(vreg_initial_map),
                local_cache=local_cache,
                forced_two_way_choice=choice_idx,
                profile=profile,
            )
            if ins_c is not None and term_c is None and nxt_c is not None and ins_c.vip_rva_after is not None:
                forks.append((ins_c, nxt_c, st_clone, val_cand))

    if len(forks) != 2 or selector_ast is None:
        return None

    # Identify underlying symbolic condition (map `FLAGS_k` back to the ALU comparison!)
    svars = _collect_sym_vars(selector_ast)
    cond_ast: semantics.SymExpr | None = None
    flag_var_name: str | None = None
    for vn in svars:
        if vn in post_state.flag_origins:
            cond_ast = post_state.flag_origins[vn]
            flag_var_name = vn
            break
    if cond_ast is None:
        # Express condition directly as `selector_ast - val_0` (== 0 for branch 0, != 0 for branch 1)
        cond_ast = semantics.simplify_sym(
            semantics.SymBin("-", selector_ast, semantics.SymConst(forks[0][3], selector_ast.bits), selector_ast.bits)
        )
    elif flag_var_name is not None:
        # Verify exact x86 Zero Flag (`ZF`, bit 6 = 0x40) polarity:
        # `cmp a, b` / `test a, b` sets `ZF = 1` iff `cond_ast == 0`, and `ZF = 0` iff `cond_ast != 0`.
        # Ensure `forks[0]` is ALWAYS the branch taken when `cond_ast == 0` (`ZF = 1`)!
        env_zf1 = {k: (0x40 if k == flag_var_name else 0) for k in svars}
        env_zf0 = {k: 0 for k in svars}
        val_zf1 = _eval_sym_with_env(selector_ast, env_zf1)
        val_zf0 = _eval_sym_with_env(selector_ast, env_zf0)
        if val_zf1 is not None and val_zf0 is not None and val_zf1 != val_zf0:
            if val_zf1 == forks[1][3] and val_zf0 == forks[0][3]:
                forks = [forks[1], forks[0]]

    solver_info = semantics.solve_sym_condition(cond_ast) if solve_constraints else {"condition": cond_ast.render()}
    return {
        "selector_expr": semantics.simplify_sym(selector_ast).render(),
        "condition_expr": semantics.simplify_sym(cond_ast).render(),
        "solver": solver_info,
        "branches": forks,
    }


def trace_bytecode_cfg(
    pe_path: str | Path,
    image_path: str | Path | None = None,
    at_rva: int | str = 0,
    pushed_key: int | str | None = None,
    max_blocks: int = 32,
    max_steps_per_block: int = 64,
    solve_constraints: bool = True,
    ctx: core.AnalysisContext | None = None,
    handler_cache: dict[tuple[int, core.Arch], tuple[list[core.Block], semantics.LivenessResult, semantics.HandlerLiftResult]] | None = None,
) -> dict[str, Any]:
    """Reconstruct a multi-block Virtual CFG across two-target ``VJCC`` conditional branches (P2)."""
    if ctx is not None:
        sample = ctx.sample
        image = ctx.image
        eff_base = ctx.effective_base
        vm_enters = ctx.vm_enters
    else:
        sample = core.load_sample(pe_path)
        image = core.resolve_image(sample, image_path)
        eff_base = core.effective_image_base(image, sample)
        vm_enters = None

    norm_at = _normalize_rva(at_rva, eff_base, sample)
    parsed_key: int | None = None
    if pushed_key is not None:
        parsed_key = int(str(pushed_key), 0) if isinstance(pushed_key, str) else int(pushed_key)

    from . import profiles as _profiles
    _prof, _ = _profiles.classify_vmp_version(sample, image=image)
    cs_rva, enter_rva, key_val, transfer, t_arch = _resolve_target_rva_and_key(
        image, sample, eff_base, norm_at, parsed_key, vm_enters, profile=_prof
    )
    entry_prof = semantics.analyze_vm_entry(
        image,
        sample,
        enter_rva,
        pushed_key=key_val,
        arch_override=t_arch,
        transfer=transfer,
        profile=_prof,
    )
    if key_val is None:
        return {
            "mode": "virtual_cfg",
            "sample": str(sample.path),
            "arch": t_arch.value,
            "callsite_rva": f"0x{cs_rva:X}" if cs_rva is not None else None,
            "vm_enter_rva": f"0x{enter_rva:X}",
            "pushed_key": None,
            "block_count": 0,
            "edge_count": 0,
            "is_complete": False,
            "stop_summary": {"missing_pushed_key": 1},
            "virtual_blocks": [],
            "virtual_edges": [],
            "branch_conditions": [],
            "folded_pseudocode": [],
        }

    lift_sample = sample
    if sample.arch != t_arch:
        lift_sample = core.SampleIdentity(
            path=sample.path,
            sha256=sample.sha256,
            size=sample.size,
            base=sample.base,
            sections=sample.sections,
            arch=t_arch,
            headers_size=sample.headers_size,
        )

    init_state = _build_initial_state(sample, eff_base, cs_rva, enter_rva, key_val, transfer, t_arch, entry_prof)
    vreg_initial_map: dict[str, str] = {}
    local_cache = handler_cache if handler_cache is not None else {}

    # Worklist entries: `(block_id, start_handler_rva, start_vip_rva, state, start_step_idx)`
    entry_to_bid: dict[tuple[int, int | None], str] = {(enter_rva, None): "B0"}
    worklist: deque[tuple[str, int, int | None, _VmExecState, int]] = deque(
        [("B0", enter_rva, None, init_state, 0)]
    )

    virtual_blocks: list[dict[str, Any]] = []
    virtual_edges: list[dict[str, Any]] = []
    branch_conditions: list[dict[str, Any]] = []
    stop_summary: Counter[str] = Counter()
    max_ret_pop_extra = 0
    truncated_by_max_blocks = False

    while worklist and len(virtual_blocks) < max_blocks:
        bid, start_h, start_vip, state, base_step = worklist.popleft()
        cur_rva = start_h
        blk_insns: list[VmInstruction] = []
        blk_folded: list[str] = []
        blk_succs: list[dict[str, Any]] = []
        blk_stop = "max_steps_per_block_reached"
        local_seen: set[tuple[int, int | None, int | None]] = set()

        for rel_s in range(max_steps_per_block):
            g_step = base_step + rel_s
            cur_vip = None
            if state.pcode_rf and isinstance(state.regs_c.get(state.pcode_rf), int):
                cur_vip = _va_to_rva(int(state.regs_c[state.pcode_rf]), eff_base, sample)  # type: ignore[arg-type]

            # Detect merge or loop into an already-registered virtual block header
            if rel_s > 0 and cur_vip is not None and (cur_rva, cur_vip) in entry_to_bid:
                target_bid = entry_to_bid[(cur_rva, cur_vip)]
                edge_kind = "loop_backedge" if int(target_bid[1:]) <= int(bid[1:]) else "merge"
                blk_stop = edge_kind
                succ = {
                    "target_block": target_bid,
                    "kind": edge_kind,
                    "target_handler_rva": f"0x{cur_rva:X}",
                    "target_vip_rva": f"0x{cur_vip:X}",
                }
                blk_succs.append(succ)
                virtual_edges.append({"src": bid, "dst": target_bid, "kind": edge_kind, "condition": None})
                break

            pre_snap = state.clone()
            vm_ins, next_rva, term_reason, b_meta = _execute_single_handler(
                cur_rva=cur_rva,
                step=g_step,
                enter_rva=enter_rva,
                entry_prof=entry_prof,
                state=state,
                image=image,
                sample=sample,
                lift_sample=lift_sample,
                eff_base=eff_base,
                t_arch=t_arch,
                vreg_initial_map=vreg_initial_map,
                local_cache=local_cache,
                profile=_prof,
            )
            if vm_ins is None:
                blk_stop = term_reason or f"unreadable_handler@0x{cur_rva:X}"
                break
            if vm_ins.archetype == "VM_EXIT" and b_meta.get("ret_pop_extra", 0) > max_ret_pop_extra:
                max_ret_pop_extra = int(b_meta["ret_pop_extra"])

            if term_reason == "indirect_or_vjcc_branch":
                fork_res = _resolve_vjcc_fork(
                    cur_rva=cur_rva,
                    step=g_step,
                    enter_rva=enter_rva,
                    entry_prof=entry_prof,
                    pre_state=pre_snap,
                    post_state=state,
                    branch_meta=b_meta,
                    image=image,
                    sample=sample,
                    lift_sample=lift_sample,
                    eff_base=eff_base,
                    t_arch=t_arch,
                    vreg_initial_map=vreg_initial_map,
                    local_cache=local_cache,
                    solve_constraints=solve_constraints,
                    profile=_prof,
                )
                if fork_res is not None:
                    blk_insns.append(
                        VmInstruction(
                            step=vm_ins.step,
                            handler_rva=vm_ins.handler_rva,
                            archetype="VJCC",
                            confidence="HIGH",
                            formula=f"VJCC({fork_res['condition_expr']})",
                            vip_rva_before=vm_ins.vip_rva_before,
                            vip_rva_after=None,
                            crypt_key_after=None,
                            bytecode_bytes_consumed=0,
                            folded_ir=f"if ({fork_res['condition_expr']})",
                        )
                    )
                    blk_stop = "vjcc_two_way"
                    b_targets: list[str] = []
                    for br_idx, (ins_b, nxt_b, st_b, key_b) in enumerate(fork_res["branches"]):
                        vip_b = ins_b.vip_rva_after
                        sig_b = (nxt_b, vip_b)
                        if sig_b in entry_to_bid:
                            t_bid = entry_to_bid[sig_b]
                        elif len(entry_to_bid) < max_blocks:
                            t_bid = f"B{len(entry_to_bid)}"
                            entry_to_bid[sig_b] = t_bid
                            worklist.append((t_bid, nxt_b, vip_b, st_b, g_step + 1))
                        else:
                            t_bid = f"B{len(entry_to_bid)}"
                            truncated_by_max_blocks = True
                        b_targets.append(t_bid)
                        kind_lbl = f"vjcc_branch_{br_idx}"
                        cond_lbl = f"({fork_res['condition_expr']}) == 0" if br_idx == 0 else f"({fork_res['condition_expr']}) != 0"
                        blk_succs.append({
                            "target_block": t_bid,
                            "kind": kind_lbl,
                            "condition": cond_lbl,
                            "branch_key": f"0x{key_b:X}",
                            "target_handler_rva": f"0x{nxt_b:X}",
                            "target_vip_rva": f"0x{vip_b:X}" if vip_b is not None else None,
                        })
                        virtual_edges.append({
                            "src": bid,
                            "dst": t_bid,
                            "kind": kind_lbl,
                            "condition": cond_lbl,
                        })
                    blk_folded.append(f"if ({fork_res['condition_expr']}) == 0 goto {b_targets[0]} else goto {b_targets[1]}")
                    branch_conditions.append({
                        "block_id": bid,
                        "handler_rva": f"0x{cur_rva:X}",
                        "selector_expr": fork_res["selector_expr"],
                        "condition_expr": fork_res["condition_expr"],
                        "branch_0_block": b_targets[0],
                        "branch_1_block": b_targets[1],
                        "solver": fork_res["solver"],
                    })
                    break

                # Honest fallback: target is genuinely dynamic (>2 values or unresolvable)
                blk_insns.append(vm_ins)
                blk_stop = "unresolved_dynamic_branch"
                break

            blk_insns.append(vm_ins)
            if vm_ins.folded_ir:
                blk_folded.append(vm_ins.folded_ir)

            if term_reason is not None:
                blk_stop = term_reason
                break

            assert next_rva is not None
            lsig = (next_rva, vm_ins.vip_rva_after, vm_ins.crypt_key_after)
            if lsig in local_seen:
                blk_stop = "intra_block_loop"
                break
            local_seen.add(lsig)
            cur_rva = next_rva

        stop_summary[blk_stop] += 1
        end_vip = blk_insns[-1].vip_rva_after if blk_insns else start_vip
        virtual_blocks.append({
            "block_id": bid,
            "start_handler_rva": f"0x{start_h:X}",
            "start_vip_rva": f"0x{start_vip:X}" if start_vip is not None else None,
            "end_vip_rva": f"0x{end_vip:X}" if end_vip is not None else None,
            "steps_decoded": len(blk_insns),
            "stop_reason": blk_stop,
            "folded_statements": blk_folded,
            "successors": blk_succs,
            "instructions": [i.to_dict() for i in blk_insns],
        })

    pseudo_lines: list[str] = []
    for vb in virtual_blocks:
        vip_s = f", vip={vb['start_vip_rva']}" if vb["start_vip_rva"] else ""
        pseudo_lines.append(f"{vb['block_id']} (handler={vb['start_handler_rva']}{vip_s}, stop={vb['stop_reason']}):")
        if vb["folded_statements"]:
            for st in vb["folded_statements"]:
                pseudo_lines.append(f"  {st}")
        else:
            pseudo_lines.append(f"  /* {vb['steps_decoded']} VM steps */")

    clean_stops = {"vm_exit", "vjcc_two_way", "loop_backedge", "merge"}
    is_complete = (
        bool(virtual_blocks)
        and not worklist
        and not truncated_by_max_blocks
        and all(vb["stop_reason"] in clean_stops for vb in virtual_blocks)
        and any(vb["stop_reason"] == "vm_exit" for vb in virtual_blocks)
    )

    word_sz_cfg = 8 if t_arch is core.Arch.X64 else 4
    ret_pop_bytes = max(0, max_ret_pop_extra - word_sz_cfg) if t_arch is core.Arch.X86 else 0

    return {
        "mode": "virtual_cfg",
        "sample": str(sample.path),
        "arch": t_arch.value,
        "callsite_rva": f"0x{cs_rva:X}" if cs_rva is not None else None,
        "vm_enter_rva": f"0x{enter_rva:X}",
        "pushed_key": f"0x{key_val:08X}",
        "transfer": transfer,
        "ret_pop_bytes": ret_pop_bytes,
        "stack_ranges": [list(init_state.stack_range)],
        "entry_profile": entry_prof,
        "vreg_initial_map": vreg_initial_map,
        "block_count": len(virtual_blocks),
        "edge_count": len(virtual_edges),
        "is_complete": is_complete,
        "stop_summary": dict(stop_summary),
        "virtual_blocks": virtual_blocks,
        "virtual_edges": virtual_edges,
        "branch_conditions": branch_conditions,
        "folded_pseudocode": pseudo_lines,
    }


def harvest_bytecode_edges(
    pe_path: str | Path,
    image_path: str | Path | None = None,
    max_callsites: int = 300,
    max_steps_per_callsite: int = 48,
    ctx: core.AnalysisContext | None = None,
) -> dict[str, Any]:
    """Batch-devirtualize discovered ``VM_ENTER`` callsites to harvest verified indirect
    dispatch edges (``src_rva -> dst_rva``) across the VM handler graph.
    """
    if ctx is None:
        ctx = core.build_context(pe_path, image_path, verbose=False)

    edges: set[tuple[int, int]] = set()
    handler_seeds: set[int] = set()
    traced_callsites = 0

    # Round-robin across all discovered VM hubs so every multi-VM instance contributes edges
    hub_queues = [list(vi.callsites) for vi in ctx.vm_enters]
    shared_cache: dict[tuple[int, core.Arch], tuple[list[core.Block], semantics.LivenessResult, semantics.HandlerLiftResult]] = {}
    for vi in ctx.vm_enters:
        if vi.arch == ctx.sample.arch:
            handler_seeds.add(vi.enter_rva)

    round_idx = 0
    while (max_callsites <= 0 or traced_callsites < max_callsites) and any(hub_queues):
        progressed = False
        for vi, q in zip(ctx.vm_enters, hub_queues):
            if round_idx >= len(q):
                continue
            progressed = True
            cs = q[round_idx]
            traced_callsites += 1
            rep = trace_bytecode(
                pe_path,
                image_path=image_path,
                at_rva=cs.callsite_rva,
                max_steps=max_steps_per_callsite,
                ctx=ctx,
                handler_cache=shared_cache,
            )
            ins_list = rep.get("instructions") or []
            for a, b in zip(ins_list, ins_list[1:]):
                src_h = int(a["handler_rva"], 16)
                dst_h = int(b["handler_rva"], 16)
                edges.add((src_h, dst_h))
                if vi.arch == ctx.sample.arch:
                    handler_seeds.add(src_h)
                    handler_seeds.add(dst_h)
            if max_callsites > 0 and traced_callsites >= max_callsites:
                break
        if not progressed:
            break
        round_idx += 1

    sorted_edges = sorted(edges)
    return {
        "traced_callsites": traced_callsites,
        "vm_hubs": len(ctx.vm_enters),
        "unique_edges": len(sorted_edges),
        "unique_handler_seeds": len(handler_seeds),
        "edges": sorted_edges,
        "handler_seeds": sorted(handler_seeds),
        "edges_text": "\n".join(f"0x{s:08X} -> 0x{d:08X}" for s, d in sorted_edges) + ("\n" if sorted_edges else ""),
    }


def replay_guided_trace(
    *,
    sample: core.SampleIdentity,
    image: core.ImagePort,
    eff_base: int,
    cs_rva: int | None,
    enter_rva: int,
    key_val: int | None,
    transfer: str,
    t_arch: core.Arch,
    entry_prof: dict[str, Any],
    trace_steps: list[dict[str, Any]],
    sp0: int = 0x100000,
    arena_base: int = 0x20010000,
    arena_stride: int = 0x10000,
    sentinel_ret_va: int = 0x0FFF0000,
    exited_cleanly: bool = False,
    concrete_return: int | None = None,
    solve_constraints: bool = True,
    handler_cache: dict[tuple[int, core.Arch], tuple[list[core.Block], semantics.LivenessResult, semantics.HandlerLiftResult]] | None = None,
    profile: Any = None,
) -> dict[str, Any]:
    """Replay a concrete Unicorn handler trace through the symbolic lifter (v1.3.1).

    Uses Unicorn's ground-truth ``(handler_rva, vip_rva, crypt_key)`` trajectory to navigate
    across loops, heap loads, and external API calls without ever losing rolling-key sync,
    while keeping input registers / arenas symbolic so ``folded_ir`` and post-loop ``VJCC``
    conditions are recovered at full fidelity.
    """
    from . import profiles as _profiles
    _prof = profile if profile is not None else _profiles.classify_vmp_version(sample, image=image)[0]
    word_size = 8 if t_arch is core.Arch.X64 else 4
    full_bits = 64 if t_arch is core.Arch.X64 else 32
    full_mask = (1 << full_bits) - 1

    lift_sample = sample
    if sample.arch != t_arch:
        lift_sample = core.SampleIdentity(
            path=sample.path,
            sha256=sample.sha256,
            size=sample.size,
            base=sample.base,
            sections=sample.sections,
            arch=t_arch,
            headers_size=sample.headers_size,
        )

    state = _build_initial_state(
        sample, eff_base, cs_rva, enter_rva, key_val, transfer, t_arch, entry_prof, sp0=sp0
    )
    vreg_initial_map: dict[str, str] = {}
    local_cache = handler_cache if handler_cache is not None else {}

    arena_names = (
        ("RCX_0", "RDX_0", "R8_0", "R9_0", "RBX_0", "RSI_0")
        if t_arch is core.Arch.X64
        else ("ECX_0", "EDX_0", "ARG0_0", "ARG1_0", "ARG2_0", "ARG3_0")
    )

    def _val_to_arena_sym(val: int) -> semantics.SymExpr | None:
        for idx_a, a_nm in enumerate(arena_names):
            lo = arena_base + idx_a * arena_stride
            if lo <= val < lo + 0x2000:
                disp = val - lo
                base_v = semantics.SymVar(a_nm, full_bits)
                return base_v if disp == 0 else semantics.SymBin("+", base_v, semantics.SymConst(disp, full_bits), full_bits)
        return None

    def _fmt_arg_tok(tok_s: str) -> str:
        iv = semantics._parse_int_tok(tok_s)
        if iv is not None:
            asym = _val_to_arena_sym(iv)
            if asym is not None:
                return asym.render()
        return tok_s

    replayed_steps: list[dict[str, Any]] = []
    vjcc_sites: list[dict[str, Any]] = []
    observed_stack_addrs: set[int] = set()
    max_ret_pop_extra = 0
    call_seq = 0
    trace_node_set = {(int(s["handler_rva"]), s.get("vip_rva")) for s in trace_steps}

    def _note_stack_ptr(ptr_v: int | None) -> None:
        if not isinstance(ptr_v, int) or ptr_v <= 0x1000:
            return
        if eff_base <= ptr_v < eff_base + sample.size_of_image:
            sec_s = sample.section_of(ptr_v - eff_base)
            if sec_s is not None and sec_s.name_is_anomalous:
                observed_stack_addrs.add(ptr_v)
        elif not (arena_base <= ptr_v < arena_base + 6 * arena_stride):
            observed_stack_addrs.add(ptr_v)

    for idx, ts in enumerate(trace_steps):
        if ts.get("is_seh_callback"):
            continue
        cur_rva = int(ts["handler_rva"])
        raw_step = int(ts.get("raw_step", idx))
        ts_vip = ts.get("vip_rva")
        ts_ckey = ts.get("crypt_key")

        # 0. Apply post-SEH `CONTEXT` mutations (e.g. `eax = 0x55AA`, restored `esp`) cleanly without leaking OS SEH plumbing
        seh_delta = ts.get("seh_resume_delta")
        if isinstance(seh_delta, dict):
            for rk, rv in seh_delta.items():
                rf_s = core._root_fam(str(rk).lower())
                if rf_s:
                    val_s = int(rv) & full_mask
                    state.regs_c[rf_s] = val_s
                    state.regs_ast[rf_s] = semantics.SymConst(val_s, full_bits)
                    state.regs_sym.pop(rf_s, None)

        # 1. Re-anchor concrete VIP, rolling crypt_key, ESP/VSP, and throttled-loop stack outputs before stepping
        if idx > 0:
            prev_raw = int(trace_steps[idx - 1].get("raw_step", idx - 1))
            had_loop_gap = raw_step > prev_raw + 1

            if state.pcode_rf and isinstance(ts_vip, int):
                state.regs_c[state.pcode_rf] = (eff_base + ts_vip) & full_mask
                state.regs_ast[state.pcode_rf] = semantics.SymConst((eff_base + ts_vip) & full_mask, full_bits)
            if state.crypt_rf and isinstance(ts_ckey, int):
                state.regs_c[state.crypt_rf] = ts_ckey & full_mask
                state.regs_ast[state.crypt_rf] = semantics.SymConst(ts_ckey & full_mask, full_bits)

            sp_now = ts.get("sp_va")
            vsp_now = ts.get("vsp_va")
            if isinstance(sp_now, int) and sp_now > 0x1000:
                state.regs_c["esp"] = sp_now & full_mask
                state.regs_ast["esp"] = semantics.SymConst(sp_now & full_mask, full_bits)
                _note_stack_ptr(sp_now & full_mask)
            if state.vsp_rf and isinstance(vsp_now, int) and vsp_now > 0x1000 and abs(vsp_now - sp0) <= 0x40000:
                state.regs_c[state.vsp_rf] = vsp_now & full_mask
                state.regs_ast[state.vsp_rf] = semantics.SymConst(vsp_now & full_mask, full_bits)
                _note_stack_ptr(vsp_now & full_mask)

            # Guard against `pushfd` stack-slot collisions (`FLAGS_<k>`) polluting pointer registers:
            # usermode x86/x64 EFLAGS never sets bits 12..15 (IOPL/NT) or 22..31 (`0xFFC0F000`).
            gpr_snap = ts.get("gpr_snap")
            if isinstance(gpr_snap, dict):
                for rk, rv in gpr_snap.items():
                    cur_ast = state.regs_ast.get(rk)
                    cur_sym_s = state.regs_sym.get(rk) or ""
                    is_flags_ast = (
                        (isinstance(cur_ast, semantics.SymVar) and cur_ast.name.upper().startswith("FLAGS_"))
                        or cur_sym_s.upper().startswith("FLAGS_")
                    )
                    rv_m = int(rv) & full_mask
                    if is_flags_ast and (rv_m & 0xFFC0F000) != 0:
                        asym = _val_to_arena_sym(rv_m)
                        if asym is not None:
                            state.regs_c[rk] = None
                            state.regs_ast[rk] = asym
                            state.regs_sym[rk] = asym.render()
                        else:
                            state.regs_c[rk] = rv_m
                            state.regs_ast[rk] = semantics.SymConst(rv_m, full_bits)
                            state.regs_sym.pop(rk, None)

            if had_loop_gap:
                for s_addr, s_val in (ts.get("stack_snap") or {}).items():
                    addr_i = int(s_addr)
                    val_i = int(s_val) & full_mask
                    if val_i == sentinel_ret_va:
                        continue
                    asym = _val_to_arena_sym(val_i)
                    if asym is not None:
                        state.mem_c[addr_i] = None
                        state.mem_ast[addr_i] = asym
                        continue
                    state.mem_c[addr_i] = val_i
                    state.mem_ast[addr_i] = semantics.SymConst(val_i, full_bits)

        pre_snap = state.clone()
        vm_ins, next_rva, term_reason, b_meta = _execute_single_handler(
            cur_rva=cur_rva,
            step=idx,
            enter_rva=enter_rva,
            entry_prof=entry_prof,
            state=state,
            image=image,
            sample=sample,
            lift_sample=lift_sample,
            eff_base=eff_base,
            t_arch=t_arch,
            vreg_initial_map=vreg_initial_map,
            local_cache=local_cache,
            profile=_prof,
        )

        if vm_ins is None:
            break
        if vm_ins.archetype == "VM_EXIT" and b_meta.get("ret_pop_extra", 0) > max_ret_pop_extra:
            max_ret_pop_extra = int(b_meta["ret_pop_extra"])

        step_stmts: list[str] = []
        if vm_ins.folded_ir:
            step_stmts.extend(p.strip() for p in vm_ins.folded_ir.split(";") if p.strip())

        # 2. Inject external API and VMT trap calls captured during this step with fresh symbolic return values!
        for ec in ts.get("ext_calls") or []:
            call_seq += 1
            fmt_args = ", ".join(_fmt_arg_tok(str(a)) for a in (ec.get("args") or [])[:4])
            ret_nm = f"call_ret_{call_seq}"
            step_stmts.append(f"{ret_nm} = call {ec['api']}({fmt_args})")
            state.regs_c["eax"] = None
            state.regs_ast["eax"] = semantics.SymVar(ret_nm, full_bits)

        for vc in ts.get("vmt_calls") or []:
            call_seq += 1
            this_s = _fmt_arg_tok(str(vc.get("this_ptr", "0x0")))
            ret_nm = f"vmt_ret_{call_seq}"
            step_stmts.append(f"{ret_nm} = call_vmt({this_s}, {vc.get('slot_offset', '0x0')})")
            state.regs_c["eax"] = None
            state.regs_ast["eax"] = semantics.SymVar(ret_nm, full_bits)

        # 3. Inspect `VJCC` / `VJMP` branch sites (including post-loop & crypto-guarded branches!)
        is_vjmp_like = term_reason == "indirect_or_vjcc_branch" or bool(b_meta.get("vip_loaded_from_vsp")) or vm_ins.archetype == "VJMP"
        if is_vjmp_like and idx + 1 < len(trace_steps):
            taken_next_h = int(trace_steps[idx + 1]["handler_rva"])
            taken_next_vip = trace_steps[idx + 1].get("vip_rva")
            fork_res = None
            if term_reason == "indirect_or_vjcc_branch":
                fork_res = _resolve_vjcc_fork(
                    cur_rva=cur_rva,
                    step=idx,
                    enter_rva=enter_rva,
                    entry_prof=entry_prof,
                    pre_state=pre_snap,
                    post_state=state,
                    branch_meta=b_meta,
                    image=image,
                    sample=sample,
                    lift_sample=lift_sample,
                    eff_base=eff_base,
                    t_arch=t_arch,
                    vreg_initial_map=vreg_initial_map,
                    local_cache=local_cache,
                    solve_constraints=solve_constraints,
                    profile=_prof,
                )

            if fork_res is not None:
                brs = fork_res["branches"]
                vjcc_sites.append({
                    "trace_idx": idx,
                    "raw_step": raw_step,
                    "handler_rva": cur_rva,
                    "vip_rva": ts_vip,
                    "condition_expr": fork_res["condition_expr"],
                    "selector_expr": fork_res["selector_expr"],
                    "solver": fork_res["solver"],
                    "branch_0": {"key": brs[0][3], "next_h": brs[0][1], "next_vip": brs[0][0].vip_rva_after},
                    "branch_1": {"key": brs[1][3], "next_h": brs[1][1], "next_vip": brs[1][0].vip_rva_after},
                    "taken_next": (taken_next_h, taken_next_vip),
                })
            else:
                # Fallback: test concrete `[VSP]` window candidates captured live by Unicorn (e.g. after crypto/loop)!
                vsp_cands = [int(x) for x in (ts.get("vsp_candidates") or [])]
                vsp_slot = pre_snap.regs_c.get(pre_snap.vsp_rf) if pre_snap.vsp_rf else pre_snap.regs_c.get("esp")
                if vsp_cands and isinstance(vsp_slot, int):
                    valid_targets: list[tuple[int, int, int]] = []
                    seen_t: set[tuple[int, int]] = set()
                    for cand_k in vsp_cands:
                        st_try = pre_snap.clone()
                        st_try.mem_c[vsp_slot] = cand_k & full_mask
                        st_try.mem_ast[vsp_slot] = semantics.SymConst(cand_k & full_mask, full_bits)
                        ins_t, nxt_t, term_t, _ = _execute_single_handler(
                            cur_rva=cur_rva,
                            step=idx,
                            enter_rva=enter_rva,
                            entry_prof=entry_prof,
                            state=st_try,
                            image=image,
                            sample=sample,
                            lift_sample=lift_sample,
                            eff_base=eff_base,
                            t_arch=t_arch,
                            vreg_initial_map=dict(vreg_initial_map),
                            local_cache=local_cache,
                            profile=_prof,
                        )
                        if ins_t is not None and term_t is None and nxt_t is not None and ins_t.vip_rva_after is not None:
                            sec_t = sample.section_of(nxt_t)
                            if sec_t is not None and (sec_t.characteristics & 0x20000000 or sec_t.name_is_anomalous or sec_t.name.lower() in (".text", "code")):
                                sig_t = (nxt_t, ins_t.vip_rva_after)
                                if sig_t not in seen_t:
                                    seen_t.add(sig_t)
                                    valid_targets.append((cand_k & full_mask, nxt_t, ins_t.vip_rva_after))
                    if (
                        len(valid_targets) == 2
                        and any((nh, nv) != (taken_next_h, taken_next_vip) for _, nh, nv in valid_targets)
                        and not all((nh, nv) in trace_node_set for _, nh, nv in valid_targets)
                    ):
                        # Derive best-effort condition from most recent symbolic ALU comparison if present
                        cond_fb = (
                            semantics.simplify_sym(state.last_symbolic_alu).render()
                            if state.last_symbolic_alu is not None
                            else f"opaque_cond_0x{raw_step:X}"
                        )
                        vjcc_sites.append({
                            "trace_idx": idx,
                            "raw_step": raw_step,
                            "handler_rva": cur_rva,
                            "vip_rva": ts_vip,
                            "condition_expr": cond_fb,
                            "selector_expr": cond_fb,
                            "solver": {"solver_available": False, "condition": cond_fb},
                            "branch_0": {"key": valid_targets[0][0], "next_h": valid_targets[0][1], "next_vip": valid_targets[0][2]},
                            "branch_1": {"key": valid_targets[1][0], "next_h": valid_targets[1][1], "next_vip": valid_targets[1][2]},
                            "taken_next": (taken_next_h, taken_next_vip),
                        })

        _note_stack_ptr(state.regs_c.get("esp"))
        if state.vsp_rf:
            _note_stack_ptr(state.regs_c.get(state.vsp_rf))

        replayed_steps.append({
            "trace_idx": idx,
            "raw_step": raw_step,
            "handler_rva": cur_rva,
            "vip_rva": ts_vip if isinstance(ts_vip, int) else vm_ins.vip_rva_before,
            "vip_rva_after": vm_ins.vip_rva_after,
            "archetype": vm_ins.archetype,
            "instruction": vm_ins.to_dict(),
            "statements": step_stmts,
        })

    if exited_cleanly and replayed_steps:
        last_stmts = replayed_steps[-1]["statements"]
        ret_reg = "rax" if t_arch is core.Arch.X64 else "eax"
        if not any(s.startswith("return ") for s in last_stmts):
            ret_ast = state.regs_ast.get("eax")
            init_ret_nm = "RAX_0" if t_arch is core.Arch.X64 else "EAX_0"
            if ret_ast is not None and not (isinstance(ret_ast, semantics.SymVar) and ret_ast.name == init_ret_nm):
                last_stmts.append(f"return {ret_reg}={semantics.simplify_sym(ret_ast).render()}")
            elif concrete_return is not None:
                last_stmts.append(f"return {ret_reg}=0x{concrete_return & full_mask:X}")
        elif concrete_return is not None:
            for r_i, s_txt in enumerate(last_stmts):
                if s_txt.startswith("return "):
                    rhs_s = s_txt.split("=", 1)[1].strip() if "=" in s_txt else s_txt[7:].strip()
                    const_v = semantics._parse_int_tok(rhs_s)
                    if const_v is not None and (const_v & full_mask) != (concrete_return & full_mask):
                        last_stmts[r_i] = f"return {ret_reg}=0x{concrete_return & full_mask:X}"
    elif not exited_cleanly and replayed_steps:
        # Preserve live result on truncated `partial_paths` runs so ADCE does not wipe 100% of instructions
        last_stmts = replayed_steps[-1]["statements"]
        if not any(s.startswith("return ") or s.startswith("if ") for s in last_stmts):
            ret_reg = "rax" if t_arch is core.Arch.X64 else "eax"
            init_ret_nm = "RAX_0" if t_arch is core.Arch.X64 else "EAX_0"
            cand_ast = state.regs_ast.get("eax")
            if cand_ast is None or (isinstance(cand_ast, semantics.SymVar) and cand_ast.name == init_ret_nm):
                vsp_cur = state.regs_c.get(state.vsp_rf) if state.vsp_rf else state.regs_c.get("esp")
                if isinstance(vsp_cur, int) and vsp_cur in state.mem_ast:
                    cand_ast = state.mem_ast[vsp_cur]
            if cand_ast is not None and not (isinstance(cand_ast, semantics.SymVar) and cand_ast.name == init_ret_nm):
                last_stmts.append(f"return {ret_reg}={semantics.simplify_sym(cand_ast).render()}")

    ret_pop_bytes = max(0, max_ret_pop_extra - word_size) if t_arch is core.Arch.X86 else 0
    return {
        "steps": replayed_steps,
        "vjcc_sites": vjcc_sites,
        "vreg_initial_map": vreg_initial_map,
        "ret_pop_bytes": ret_pop_bytes,
        "observed_stack_addrs": sorted(observed_stack_addrs),
    }
