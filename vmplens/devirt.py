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
    flag_origins_detail: dict[str, dict[str, Any]] = field(default_factory=dict)
    last_flag_info: dict[str, Any] | None = None
    cf_val: int | None = None
    cf_ast: semantics.SymExpr | None = None
    stack_range: tuple[int, int] = (0x60000, 0x180000)
    ext_mem_bytes: dict[int, int] = field(default_factory=dict)
    mock_mem_addrs: set[int] = field(default_factory=set)
    sym_conc_hints: dict[str, int] = field(default_factory=dict)
    last_error_val: int = 0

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
            flag_origins_detail=dict(self.flag_origins_detail),
            last_flag_info=dict(self.last_flag_info) if self.last_flag_info is not None else None,
            cf_val=self.cf_val,
            cf_ast=self.cf_ast,
            stack_range=self.stack_range,
            ext_mem_bytes=dict(self.ext_mem_bytes),
            mock_mem_addrs=set(self.mock_mem_addrs),
            sym_conc_hints=dict(self.sym_conc_hints),
            last_error_val=self.last_error_val,
        )


def _is_mock_mem_range(state: _VmExecState, addr: int, width_bytes: int) -> bool:
    if width_bytes <= 0 or not state.mock_mem_addrs:
        return False
    return any((addr + k) in state.mock_mem_addrs for k in range(width_bytes))


def _read_ext_mem_int(state: _VmExecState, addr: int, width_bytes: int) -> int | None:
    if width_bytes <= 0 or not state.ext_mem_bytes:
        return None
    if all((addr + k) in state.ext_mem_bytes for k in range(width_bytes)):
        return int.from_bytes(bytes(state.ext_mem_bytes[addr + k] for k in range(width_bytes)), "little")
    return None


def _write_ext_mem_bytes_to_state(
    state: _VmExecState,
    va: int,
    payload: bytes,
    *,
    full_bits: int,
    full_mask: int,
    word_size: int,
    is_mock: bool = False,
) -> None:
    if not payload or va < 0x1000:
        return
    for i, b in enumerate(payload):
        ba_i = (va + i) & full_mask
        state.ext_mem_bytes[ba_i] = b
        if is_mock:
            state.mock_mem_addrs.add(ba_i)
        else:
            state.mock_mem_addrs.discard(ba_i)
    # Sync overlapping stack slots (both 4-byte and `word_size` granularities)
    end_va = va + len(payload)
    for gran in ({4, word_size}):
        a_lo = va & ~(gran - 1)
        a_hi = (end_va + gran - 1) & ~(gran - 1)
        for slot_a in range(a_lo, a_hi, gran):
            if _is_stack_addr(slot_a, state.regs_c, state.vsp_rf, state.stack_range):
                if is_mock:
                    state.mem_c[slot_a] = None
                    state.mem_ast[slot_a] = semantics.SymMem(
                        semantics.SymConst(slot_a, full_bits),
                        (full_bits if gran == word_size else 32),
                    )
                    state.mem_sym.pop(slot_a, None)
                    continue
                existing = state.mem_c.get(slot_a)
                buf = bytearray(
                    int(existing).to_bytes(gran, "little", signed=False)
                    if isinstance(existing, int)
                    else b"\x00" * gran
                )
                complete = True
                for k in range(gran):
                    ba = slot_a + k
                    if ba in state.ext_mem_bytes:
                        buf[k] = state.ext_mem_bytes[ba]
                    elif not isinstance(existing, int):
                        complete = False
                if complete and gran == word_size:
                    val_w = int.from_bytes(buf, "little")
                    state.mem_c[slot_a] = val_w
                    state.mem_ast[slot_a] = semantics.SymConst(val_w, full_bits)
                    state.mem_sym[slot_a] = f"0x{val_w:X}"
                elif complete and gran == 4 and slot_a not in state.mem_c:
                    val32 = int.from_bytes(buf, "little")
                    state.mem_c[slot_a] = val32
                    state.mem_ast[slot_a] = semantics.SymConst(val32, 32)
                    state.mem_sym[slot_a] = f"0x{val32:X}"


def _apply_ext_call_effect(
    ec: dict[str, Any],
    state: _VmExecState,
    call_seq_box: list[int],
    fmt_arg_fn: Any,
    *,
    full_bits: int,
    full_mask: int,
    word_size: int,
) -> str:
    call_seq_box[0] += 1
    ret_nm = f"call_ret_{call_seq_box[0]}"
    raw_args = list(ec.get("args") or [])[:8]
    fmt_args = ", ".join(fmt_arg_fn(str(a)) for a in raw_args) if fmt_arg_fn is not None else ", ".join(str(a) for a in raw_args)
    try:
        ret_v = int(str(ec.get("return_value", "0")), 0) & full_mask
    except ValueError:
        ret_v = 0
    state.regs_c["eax"] = None
    state.regs_ast["eax"] = semantics.SymVar(ret_nm, full_bits)
    state.regs_sym["eax"] = ret_nm
    state.sym_conc_hints[ret_nm] = ret_v

    if ec.get("last_error") is not None:
        try:
            state.last_error_val = int(str(ec["last_error"]), 0) & 0xFFFFFFFF
        except ValueError:
            pass

    for mw in ec.get("mem_writes") or []:
        if not isinstance(mw, dict) or not mw.get("bytes_hex"):
            continue
        try:
            w_va = int(str(mw["va"]), 0) & full_mask
            w_bytes = bytes.fromhex(str(mw["bytes_hex"]))
        except ValueError:
            continue
        is_mock_ec = str(ec.get("mode") or "") == "mock"
        _write_ext_mem_bytes_to_state(
            state,
            w_va,
            w_bytes,
            full_bits=full_bits,
            full_mask=full_mask,
            word_size=word_size,
            is_mock=is_mock_ec,
        )
    return f"{ret_nm} = call {ec['api']}({fmt_args})"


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
    max_depth: int = 32,
    max_nodes: int = 512,
) -> semantics.SymExpr:
    """Simplify first, then bound symbolic AST depth/node count to prevent exponential O(2^n) blowup."""
    simp = semantics.simplify_sym(expr)
    cnt = [0]
    was_capped = [False]

    def _walk(e: semantics.SymExpr, d: int) -> semantics.SymExpr:
        cnt[0] += 1
        if d <= 0 or cnt[0] > max_nodes:
            if isinstance(e, (semantics.SymConst, semantics.SymVar)):
                return e
            was_capped[0] = True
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

    res = _walk(simp, max_depth)
    return res if was_capped[0] else simp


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
    mask_ptr = (1 << ptr_ast.bits) - 1
    diff = (a1 - a0) & mask_ptr
    neg_diff = (a0 - a1) & mask_ptr
    base_a, val_lo, val_hi, step_d = (a0, c0, c1, diff)
    if diff not in (1, 2, 4, 8) and neg_diff in (1, 2, 4, 8):
        base_a, val_lo, val_hi, step_d = (a1, c1, c0, neg_diff)
    if step_d in (1, 2, 4, 8):
        delta_ast = semantics.SymBin("-", ptr_ast, semantics.SymConst(base_a, ptr_ast.bits), ptr_ast.bits)
        sh = {1: 0, 2: 1, 4: 2, 8: 3}[step_d]
        bit_ast = delta_ast if sh == 0 else semantics.SymBin(">>", delta_ast, semantics.SymConst(sh, ptr_ast.bits), ptr_ast.bits)
        bit_1 = _fit_sym_width(semantics.SymBin("&", bit_ast, semantics.SymConst(1, ptr_ast.bits), ptr_ast.bits), w_bits)
        mask_ast = semantics.SymBin("-", semantics.SymConst(0, w_bits), bit_1, w_bits)
        mux = semantics.simplify_sym(
            semantics.SymBin(
                "|",
                semantics.SymBin("&", semantics.SymUnary("~", mask_ast, w_bits), semantics.SymConst(val_lo, w_bits), w_bits),
                semantics.SymBin("&", mask_ast, semantics.SymConst(val_hi, w_bits), w_bits),
                w_bits,
            )
        )
        return (val_lo, val_hi, mux)
    return None


# ---------------------------------------------------------------------------
# P0: Full x86/x64 EFLAGS (CF/ZF/SF/OF) Relational Recovery & Z3 Solver
# ---------------------------------------------------------------------------
_EFLAGS_CF = 0x001
_EFLAGS_ZF = 0x040
_EFLAGS_SF = 0x080
_EFLAGS_OF = 0x800

CANONICAL_REL_OPS: tuple[str, ...] = ("==", "!=", "<u", "<=u", ">u", ">=u", "<s", "<=s", ">s", ">=s")

_INVERT_REL_OP: dict[str, str] = {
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

# 5 canonical logical comparison regimes (with `ult_sgt` and `ugt_slt` tested across both
# `OF=0` and `OF=1` silicon realizations so `SF ^ OF` signed comparisons are 100% sound):
# Columns: (eq, ult_slt, ult_sgt_no_of, ult_sgt_of, ugt_slt_no_of, ugt_slt_of, ugt_sgt)
_CMP_REL_TRUTH_TABLES: dict[tuple[bool, ...], str] = {
    (True,  False, False, False, False, False, False): "==",
    (False, True,  True,  True,  True,  True,  True):  "!=",
    (False, True,  True,  True,  False, False, False): "<u",
    (True,  False, False, False, True,  True,  True):  ">=u",
    (True,  True,  True,  True,  False, False, False): "<=u",
    (False, False, False, False, True,  True,  True):  ">u",
    (False, True,  False, False, True,  True,  False): "<s",
    (True,  False, True,  True,  False, False, True):  ">=s",
    (True,  True,  False, False, True,  True,  False): "<=s",
    (False, False, True,  True,  False, False, True):  ">s",
}

# Direct 5-regime truth table (eq, ult_slt, ult_sgt, ugt_slt, ugt_sgt) for pure 5-point checks
_CMP_5REGIME_EFLAGS: tuple[tuple[str, int], ...] = (
    ("eq",      _EFLAGS_ZF),                            # ZF=1, CF=0, SF=0, OF=0
    ("ult_slt", _EFLAGS_CF | _EFLAGS_SF),               # ZF=0, CF=1, SF=1, OF=0
    ("ult_sgt", _EFLAGS_CF | _EFLAGS_SF | _EFLAGS_OF),  # ZF=0, CF=1, SF=1, OF=1 (SF == OF)
    ("ugt_slt", _EFLAGS_OF),                            # ZF=0, CF=0, SF=0, OF=1 (SF != OF)
    ("ugt_sgt", 0x000),                                 # ZF=0, CF=0, SF=0, OF=0
)

_LOGIC_EFLAGS_STATES: tuple[tuple[str, int], ...] = (
    ("eq",  _EFLAGS_ZF),  # expr == 0: ZF=1, CF=0, SF=0, OF=0
    ("slt", _EFLAGS_SF),  # expr <s 0: ZF=0, CF=0, SF=1, OF=0
    ("sgt", 0x000),       # expr >s 0: ZF=0, CF=0, SF=0, OF=0
)

_LOGIC_REL_TRUTH_TABLES: dict[tuple[bool, bool, bool], str] = {
    (True,  False, False): "==",
    (False, True,  True):  "!=",
    (False, True,  False): "<s",
    (True,  False, True):  ">=s",
    (True,  True,  False): "<=s",
    (False, False, True):  ">s",
}


def _cmp_regime_concrete_pairs(bits: int) -> tuple[tuple[int, int], ...]:
    """Return 7 concrete ``(lhs_val, rhs_val)`` pairs realizing all reachable ``CMP`` EFLAGS states."""
    w = max(8, int(bits))
    mask = (1 << w) - 1
    sign_bit = 1 << (w - 1)
    max_s = sign_bit - 1
    return (
        (0x12 & mask, 0x12 & mask),                     # eq
        (0x10 & mask, 0x25 & mask),                     # ult_slt (OF=0, SF=1)
        (0x10 & mask, (mask - 0x05) & mask),            # ult_sgt_0 (OF=0, SF=0)
        ((max_s - 2) & mask, (mask - 0x05) & mask),     # ult_sgt_1 (OF=1, SF=1)
        ((mask - 0x05) & mask, 0x10 & mask),            # ugt_slt_0 (OF=0, SF=1)
        ((sign_bit + 2) & mask, 0x10 & mask),           # ugt_slt_1 (OF=1, SF=0)
        (0x25 & mask, 0x10 & mask),                     # ugt_sgt (OF=0, SF=0)
    )


def _x86_alu_eflags(op: str, lv: int, rv: int, bits: int, *, cf_in: int = 0) -> int:
    """Compute exact x86 ``CF | ZF | SF | OF`` EFLAGS bits for ``op(lv, rv)`` at ``bits`` width."""
    w = max(1, int(bits))
    mask = (1 << w) - 1
    sign_bit = 1 << (w - 1)
    a = lv & mask
    b = rv & mask
    if op in ("cmp", "sub"):
        res = (a - b) & mask
        cf = 1 if a < b else 0
        of = 1 if (((a ^ b) & (a ^ res)) & sign_bit) else 0
    elif op == "add":
        res = (a + b) & mask
        cf = 1 if (a + b) > mask else 0
        of = 1 if ((~(a ^ b) & (a ^ res)) & sign_bit) else 0
    elif op == "inc":
        res = (a + 1) & mask
        cf = cf_in & 1
        of = 1 if (a == (sign_bit - 1)) else 0
    elif op == "dec":
        res = (a - 1) & mask
        cf = cf_in & 1
        of = 1 if (a == sign_bit) else 0
    elif op == "neg":
        res = (-a) & mask
        cf = 0 if a == 0 else 1
        of = 1 if (a == sign_bit) else 0
    elif op in ("test", "and"):
        res = (a & b) & mask
        cf = 0
        of = 0
    elif op == "or":
        res = (a | b) & mask
        cf = 0
        of = 0
    else:  # xor
        res = (a ^ b) & mask
        cf = 0
        of = 0
    zf = 1 if res == 0 else 0
    sf = 1 if (res & sign_bit) else 0
    return (cf * _EFLAGS_CF) | (zf * _EFLAGS_ZF) | (sf * _EFLAGS_SF) | (of * _EFLAGS_OF)


def _unwrap_twos_neg(expr: semantics.SymExpr) -> semantics.SymExpr | None:
    """Return ``X`` when ``expr`` is ``-X`` or ``0 - X`` (e.g. ``(~X) + 1`` after ``simplify_sym``)."""
    if isinstance(expr, semantics.SymUnary) and expr.op == "-":
        return expr.operand
    if (
        isinstance(expr, semantics.SymBin)
        and expr.op == "-"
        and isinstance(expr.left, semantics.SymConst)
        and (expr.left.val & ((1 << expr.bits) - 1)) == 0
    ):
        return expr.right
    return None


def _build_sym_rotate(
    mn: str,
    x: semantics.SymExpr,
    cnt: semantics.SymExpr,
    w: int,
) -> tuple[semantics.SymExpr, semantics.SymExpr | None]:
    """Expand ``rol`` / ``ror`` into ``(x << k) | (x >> (w - k))`` bitvector ``SymBin`` expressions."""
    sh_mask = 63 if w >= 64 else 31
    x_w = _fit_sym_width(x, w)
    cnt_s = semantics.simplify_sym(cnt)
    if isinstance(cnt_s, semantics.SymConst):
        raw_k = cnt_s.val & sh_mask
        if raw_k == 0:
            return (x_w, None)
        k = raw_k % w
        if k == 0:
            rot = x_w
        elif mn == "rol":
            rot = semantics.simplify_sym(
                semantics.SymBin(
                    "|",
                    semantics.SymBin("<<", x_w, semantics.SymConst(k, w), w),
                    semantics.SymBin(">>", x_w, semantics.SymConst(w - k, w), w),
                    w,
                )
            )
        else:
            rot = semantics.simplify_sym(
                semantics.SymBin(
                    "|",
                    semantics.SymBin(">>", x_w, semantics.SymConst(k, w), w),
                    semantics.SymBin("<<", x_w, semantics.SymConst(w - k, w), w),
                    w,
                )
            )
        cf_out = (
            semantics.SymBin("&", rot, semantics.SymConst(1, w), w)
            if mn == "rol"
            else semantics.SymBin("&", semantics.SymBin(">>", rot, semantics.SymConst(w - 1, w), w), semantics.SymConst(1, w), w)
        )
        return (_cap_sym_expr(rot), _cap_sym_expr(cf_out))

    # Power-of-two width symbolic rotate: when k == 0, `(0 - 0) & (w - 1) == 0` so `(x << 0) | (x >> 0) == x`!
    k_sym = semantics.SymBin("&", _fit_sym_width(cnt_s, w), semantics.SymConst(w - 1, w), w)
    inv_k = semantics.SymBin("&", semantics.SymBin("-", semantics.SymConst(0, w), k_sym, w), semantics.SymConst(w - 1, w), w)
    if mn == "rol":
        rot_s = semantics.SymBin("|", semantics.SymBin("<<", x_w, k_sym, w), semantics.SymBin(">>", x_w, inv_k, w), w)
    else:
        rot_s = semantics.SymBin("|", semantics.SymBin(">>", x_w, k_sym, w), semantics.SymBin("<<", x_w, inv_k, w), w)
    return (_cap_sym_expr(rot_s), None)


def _build_sym_shld_shrd(
    mn: str,
    dst_a: semantics.SymExpr,
    src_a: semantics.SymExpr,
    cnt_v: int | None,
    w: int,
) -> tuple[semantics.SymExpr | None, semantics.SymExpr | None]:
    """Expand constant-count ``shld`` / ``shrd`` into ``(dst << k) | (src >> (w - k))`` (or right dual)."""
    if not isinstance(cnt_v, int):
        return (None, None)
    sh_mask = 63 if w >= 64 else 31
    raw_k = cnt_v & sh_mask
    dst_w = _fit_sym_width(dst_a, w)
    src_w = _fit_sym_width(src_a, w)
    if raw_k == 0:
        return (dst_w, None)
    k = raw_k % w
    if k == 0:
        return (dst_w, None)
    if mn == "shld":
        res_a = semantics.SymBin(
            "|",
            semantics.SymBin("<<", dst_w, semantics.SymConst(k, w), w),
            semantics.SymBin(">>", src_w, semantics.SymConst(w - k, w), w),
            w,
        )
        cf_a = semantics.SymBin("&", semantics.SymBin(">>", dst_w, semantics.SymConst(w - k, w), w), semantics.SymConst(1, w), w)
    else:
        res_a = semantics.SymBin(
            "|",
            semantics.SymBin(">>", dst_w, semantics.SymConst(k, w), w),
            semantics.SymBin("<<", src_w, semantics.SymConst(w - k, w), w),
            w,
        )
        cf_a = semantics.SymBin("&", semantics.SymBin(">>", dst_w, semantics.SymConst(k - 1, w), w), semantics.SymConst(1, w), w)
    return (_cap_sym_expr(res_a), _cap_sym_expr(cf_a))


def _sym_carry_add(a: semantics.SymExpr, b: semantics.SymExpr, w: int) -> semantics.SymExpr:
    """Exact 1-bit (0/1 in ``w`` bits) unsigned carry-out of ``a + b``."""
    s = semantics.SymBin("+", a, b, w)
    c_msb = semantics.SymBin(
        "|",
        semantics.SymBin("&", a, b, w),
        semantics.SymBin("&", semantics.SymBin("|", a, b, w), semantics.SymUnary("~", s, w), w),
        w,
    )
    return _cap_sym_expr(semantics.SymBin(">>", c_msb, semantics.SymConst(w - 1, w), w))


def _sym_borrow_sub(a: semantics.SymExpr, b: semantics.SymExpr, w: int) -> semantics.SymExpr:
    """Exact 1-bit (0/1 in ``w`` bits) unsigned borrow-out of ``a - b`` (1 iff ``a <u b``)."""
    na = semantics.SymUnary("~", a, w)
    d = semantics.SymBin("-", a, b, w)
    b_msb = semantics.SymBin(
        "|",
        semantics.SymBin("&", na, b, w),
        semantics.SymBin("&", semantics.SymBin("|", na, b, w), d, w),
        w,
    )
    return _cap_sym_expr(semantics.SymBin(">>", b_msb, semantics.SymConst(w - 1, w), w))


def _make_flag_info(
    mn: str,
    la: semantics.SymExpr,
    ra: semantics.SymExpr | None,
    res_expr: semantics.SymExpr,
    w: int,
) -> dict[str, Any]:
    """Build structured flag provenance for ``cmp``, ``sub``, ``VADD`` subtraction, ``test``, and ALU ops."""
    la_s = semantics.simplify_sym(la)
    ra_s = semantics.simplify_sym(ra) if ra is not None else None
    res_s = semantics.simplify_sym(res_expr)
    v_lhs = semantics.SymVar("__REL_LHS__", w)
    v_rhs = semantics.SymVar("__REL_RHS__", w)

    if mn in ("cmp", "sub") and ra_s is not None:
        return {
            "kind": mn,
            "op": "sub",
            "lhs": la_s,
            "rhs": ra_s,
            "expr": res_s,
            "bits": w,
            "tpl_l": v_lhs,
            "tpl_r": v_rhs,
        }

    if mn == "add" and ra_s is not None:
        # 1. VMP `VNOR + VADD` subtraction: `(~A) + B` or `B + (~A)` -> compares `(A, B)`!
        la_is_not = isinstance(la_s, semantics.SymUnary) and la_s.op == "~"
        ra_is_not = isinstance(ra_s, semantics.SymUnary) and ra_s.op == "~"
        if la_is_not and not ra_is_not:
            a_op, b_op = la_s.operand, ra_s  # type: ignore[attr-defined]
            return {
                "kind": "sub",
                "op": "add",
                "lhs": a_op,
                "rhs": b_op,
                "expr": semantics.simplify_sym(semantics.SymBin("-", a_op, b_op, w)),
                "bits": w,
                "tpl_l": semantics.SymUnary("~", v_lhs, w),
                "tpl_r": v_rhs,
            }
        if ra_is_not and not la_is_not:
            a_op, b_op = ra_s.operand, la_s  # type: ignore[attr-defined]
            return {
                "kind": "sub",
                "op": "add",
                "lhs": a_op,
                "rhs": b_op,
                "expr": semantics.simplify_sym(semantics.SymBin("-", a_op, b_op, w)),
                "bits": w,
                "tpl_l": v_rhs,
                "tpl_r": semantics.SymUnary("~", v_lhs, w),
            }
        # 2. Two's-complement `A + (~B + 1)` / `A + (0 - B)` / `A + (-B)`
        neg_r = _unwrap_twos_neg(ra_s)
        if neg_r is not None:
            return {
                "kind": "sub",
                "op": "add",
                "lhs": la_s,
                "rhs": neg_r,
                "expr": semantics.simplify_sym(semantics.SymBin("-", la_s, neg_r, w)),
                "bits": w,
                "tpl_l": v_lhs,
                "tpl_r": semantics.SymUnary("-", v_rhs, w),
            }
        neg_l = _unwrap_twos_neg(la_s)
        if neg_l is not None:
            return {
                "kind": "sub",
                "op": "add",
                "lhs": ra_s,
                "rhs": neg_l,
                "expr": semantics.simplify_sym(semantics.SymBin("-", ra_s, neg_l, w)),
                "bits": w,
                "tpl_l": semantics.SymUnary("-", v_rhs, w),
                "tpl_r": v_lhs,
            }
        # 3. Two-step `(A + ~B) + 1`
        mask_w = (1 << w) - 1
        if isinstance(ra_s, semantics.SymConst) and (ra_s.val & mask_w) == 1 and isinstance(la_s, semantics.SymBin) and la_s.op == "+":
            if isinstance(la_s.right, semantics.SymUnary) and la_s.right.op == "~":
                return {
                    "kind": "sub",
                    "op": "add",
                    "lhs": la_s.left,
                    "rhs": la_s.right.operand,
                    "expr": res_s,
                    "bits": w,
                    "tpl_l": semantics.SymBin("+", v_lhs, semantics.SymUnary("~", v_rhs, w), w),
                    "tpl_r": semantics.SymConst(1, w),
                }
            if isinstance(la_s.left, semantics.SymUnary) and la_s.left.op == "~":
                return {
                    "kind": "sub",
                    "op": "add",
                    "lhs": la_s.right,
                    "rhs": la_s.left.operand,
                    "expr": res_s,
                    "bits": w,
                    "tpl_l": semantics.SymBin("+", semantics.SymUnary("~", v_rhs, w), v_lhs, w),
                    "tpl_r": semantics.SymConst(1, w),
                }
        # 4. Negative immediate addition `A + (-C)` (two's-complement compare against `C = (-imm) & mask`!)
        sign_w = 1 << (w - 1)
        if isinstance(ra_s, semantics.SymConst) and (ra_s.val & mask_w) != 0 and (ra_s.val & mask_w) != sign_w:
            pos_c = (-ra_s.val) & mask_w
            rhs_pos = semantics.SymConst(pos_c, w)
            return {
                "kind": "sub",
                "op": "add",
                "lhs": la_s,
                "rhs": rhs_pos,
                "expr": semantics.simplify_sym(semantics.SymBin("-", la_s, rhs_pos, w)),
                "bits": w,
                "tpl_l": v_lhs,
                "tpl_r": semantics.SymUnary("-", v_rhs, w),
            }
        if isinstance(la_s, semantics.SymConst) and (la_s.val & mask_w) != 0 and (la_s.val & mask_w) != sign_w:
            pos_c = (-la_s.val) & mask_w
            rhs_pos = semantics.SymConst(pos_c, w)
            return {
                "kind": "sub",
                "op": "add",
                "lhs": ra_s,
                "rhs": rhs_pos,
                "expr": semantics.simplify_sym(semantics.SymBin("-", ra_s, rhs_pos, w)),
                "bits": w,
                "tpl_l": semantics.SymUnary("-", v_rhs, w),
                "tpl_r": v_lhs,
            }
        return {
            "kind": "alu",
            "op": "add",
            "lhs": res_s,
            "rhs": semantics.SymConst(0, w),
            "expr": res_s,
            "bits": w,
        }

    if mn in ("test", "and", "or", "xor") and ra_s is not None:
        info: dict[str, Any] = {
            "kind": "test" if mn == "test" else "alu",
            "op": mn,
            "lhs": res_s,
            "rhs": semantics.SymConst(0, w),
            "expr": res_s,
            "bits": w,
        }
        if isinstance(res_s, semantics.SymBin) and res_s.op == "-":
            diff_v = semantics.SymBin("-", v_lhs, v_rhs, w)
            info["diff_lhs"] = res_s.left
            info["diff_rhs"] = res_s.right
            info["diff_tpl_l"] = diff_v
            info["diff_tpl_r"] = diff_v
        return info

    if mn == "inc" and isinstance(la_s, semantics.SymBin) and la_s.op == "+":
        if isinstance(la_s.right, semantics.SymUnary) and la_s.right.op == "~":
            return {
                "kind": "sub",
                "op": "inc_after_add_not",
                "lhs": la_s.left,
                "rhs": la_s.right.operand,
                "expr": res_s,
                "bits": w,
                "tpl_l": semantics.SymBin("+", v_lhs, semantics.SymUnary("~", v_rhs, w), w),
                "tpl_r": semantics.SymConst(1, w),
            }
        if isinstance(la_s.left, semantics.SymUnary) and la_s.left.op == "~":
            return {
                "kind": "sub",
                "op": "inc_after_add_not",
                "lhs": la_s.right,
                "rhs": la_s.left.operand,
                "expr": res_s,
                "bits": w,
                "tpl_l": semantics.SymBin("+", semantics.SymUnary("~", v_rhs, w), v_lhs, w),
                "tpl_r": semantics.SymConst(1, w),
            }

    return {
        "kind": "alu",
        "op": mn,
        "lhs": res_s,
        "rhs": semantics.SymConst(0, w),
        "expr": res_s,
        "bits": w,
    }


def classify_eflags_relation(
    selector_ast: semantics.SymExpr,
    val_0: int,
    val_1: int,
    flag_origins_detail: dict[str, dict[str, Any]] | None = None,
    *,
    default_flag_var: str | None = None,
    default_lhs: semantics.SymExpr | None = None,
    default_rhs: semantics.SymExpr | None = None,
) -> tuple[str, semantics.SymExpr, semantics.SymExpr] | None:
    """Evaluate ``selector_ast`` across the canonical x86 ``CF/ZF/SF/OF`` comparison regimes
    and recover the exact relational operator ``(rel_op, lhs_ast, rhs_ast)`` selecting ``val_0``."""
    if val_0 == val_1:
        return None
    simp_sel = semantics.simplify_sym(selector_ast)
    svars = _collect_sym_vars(simp_sel)
    if not svars:
        return None

    details: dict[str, dict[str, Any]] = dict(flag_origins_detail or {})
    if not details and default_lhs is not None and default_rhs is not None:
        fvar = default_flag_var or (next(iter(svars)) if len(svars) == 1 else None)
        if fvar:
            w_d = default_lhs.bits
            details[fvar] = _make_flag_info(
                "cmp",
                default_lhs,
                _fit_sym_width(default_rhs, w_d),
                semantics.SymBin("-", default_lhs, _fit_sym_width(default_rhs, w_d), w_d),
                w_d,
            )

    matched_vars = [vn for vn in sorted(svars) if vn in details]
    if not matched_vars:
        return None
    other_vars = [vn for vn in sorted(svars) if vn not in details]

    # Collect candidate 2-operand `(lhs, rhs, bits)` comparisons (preferring cmp/sub/VADD subtraction)
    cand_pairs: list[tuple[semantics.SymExpr, semantics.SymExpr, int]] = []
    for vn in reversed(matched_vars):
        dv = details[vn]
        if dv.get("kind") in ("cmp", "sub") and dv.get("tpl_l") is not None:
            pair = (dv["lhs"], dv["rhs"], int(dv["bits"]))
            if pair not in cand_pairs:
                cand_pairs.append(pair)
    for vn in reversed(matched_vars):
        dv = details[vn]
        if "diff_lhs" in dv and "diff_rhs" in dv:
            pair = (dv["diff_lhs"], dv["diff_rhs"], int(dv["bits"]))
            if pair not in cand_pairs:
                cand_pairs.append(pair)

    # Pass A: Full 2-operand relational classification (`==, !=, <u, <=u, >u, >=u, <s, <=s, >s, >=s`)
    for lhs_c, rhs_c, w_c in cand_pairs:
        mask_c = (1 << max(1, w_c)) - 1
        regime_pairs = _cmp_regime_concrete_pairs(w_c)
        evals7: list[int] = []
        valid7 = True
        for a_val, b_val in regime_pairs:
            ab_env = {"__REL_LHS__": a_val, "__REL_RHS__": b_val}
            env: dict[str, int] = {k: 0 for k in svars}
            for vn in matched_vars:
                dv = details[vn]
                if dv.get("tpl_l") is not None and dv.get("lhs") == lhs_c and dv.get("rhs") == rhs_c:
                    lv = _eval_sym_with_env(dv["tpl_l"], ab_env)
                    rv = _eval_sym_with_env(dv["tpl_r"], ab_env)
                    if lv is None or rv is None:
                        valid7 = False
                        break
                    op_k = str(dv["op"])
                    if op_k == "inc_after_add_not":
                        cf_pre = 1 if ((a_val & mask_c) + ((~b_val) & mask_c)) > mask_c else 0
                        env[vn] = _x86_alu_eflags("inc", lv, 1, w_c, cf_in=cf_pre)
                    else:
                        env[vn] = _x86_alu_eflags(op_k, lv, rv, w_c)
                elif dv.get("diff_tpl_l") is not None and dv.get("diff_lhs") == lhs_c and dv.get("diff_rhs") == rhs_c:
                    lv = _eval_sym_with_env(dv["diff_tpl_l"], ab_env)
                    if lv is None:
                        valid7 = False
                        break
                    env[vn] = _x86_alu_eflags("and", lv, lv, w_c)
                else:
                    valid7 = False
                    break
            if not valid7:
                break
            ev = _eval_sym_with_env(simp_sel, env)
            if ev is None or ev not in (val_0, val_1):
                valid7 = False
                break
            if other_vars:
                env_alt = dict(env)
                for ov in other_vars:
                    env_alt[ov] = 0x12345678
                if _eval_sym_with_env(simp_sel, env_alt) != ev:
                    valid7 = False
                    break
            evals7.append(ev)

        if valid7 and len(evals7) == 7:
            vec7 = tuple(ev == val_0 for ev in evals7)
            rel_op = _CMP_REL_TRUTH_TABLES.get(vec7)
            if rel_op is not None:
                return (rel_op, lhs_c, rhs_c)

    # Pass B: Logic / ALU flags against 0 (`test`, `and`, `or`, `xor`, `neg`, etc.)
    for vn in reversed(matched_vars):
        dv = details[vn]
        expr_c = semantics.simplify_sym(dv["expr"])
        w_c = int(dv["bits"])
        zero_c = semantics.SymConst(0, w_c)
        evals3: list[int] = []
        valid3 = True
        for _rname, fl_bits in _LOGIC_EFLAGS_STATES:
            env3 = {k: (fl_bits if k == vn else 0) for k in svars}
            ev3 = _eval_sym_with_env(simp_sel, env3)
            if ev3 is None or ev3 not in (val_0, val_1):
                valid3 = False
                break
            if len(svars) > 1:
                env3_alt = {k: (fl_bits if k == vn else 0x12345678) for k in svars}
                if _eval_sym_with_env(simp_sel, env3_alt) != ev3:
                    valid3 = False
                    break
            evals3.append(ev3)
        if valid3 and len(evals3) == 3:
            vec3 = (evals3[0] == val_0, evals3[1] == val_0, evals3[2] == val_0)
            rel_op3 = _LOGIC_REL_TRUTH_TABLES.get(vec3)
            if rel_op3 is not None:
                if rel_op3 in ("==", "!=") and isinstance(expr_c, semantics.SymBin) and expr_c.op in ("-", "^"):
                    return (rel_op3, expr_c.left, expr_c.right)
                return (rel_op3, expr_c, zero_c)

    return None


def _build_z3_rel_constraint(rel_op: str, l_bv: Any, r_bv: Any) -> Any:
    """Build exact Z3 bitvector predicate for ``rel_op`` in ``CANONICAL_REL_OPS``."""
    import z3

    lw = int(l_bv.size())
    rw = int(r_bv.size())
    if lw != rw:
        tw = max(lw, rw)
        if lw < tw:
            l_bv = z3.ZeroExt(tw - lw, l_bv)
        if rw < tw:
            r_bv = z3.ZeroExt(tw - rw, r_bv)
    if rel_op == "==":
        return l_bv == r_bv
    if rel_op == "!=":
        return l_bv != r_bv
    if rel_op == "<u":
        return z3.ULT(l_bv, r_bv)
    if rel_op == "<=u":
        return z3.ULE(l_bv, r_bv)
    if rel_op == ">u":
        return z3.UGT(l_bv, r_bv)
    if rel_op == ">=u":
        return z3.UGE(l_bv, r_bv)
    if rel_op == "<s":
        return l_bv < r_bv
    if rel_op == "<=s":
        return l_bv <= r_bv
    if rel_op == ">s":
        return l_bv > r_bv
    if rel_op == ">=s":
        return l_bv >= r_bv
    return l_bv == r_bv


def solve_relational_condition(
    rel_op: str,
    lhs_expr: semantics.SymExpr,
    rhs_expr: semantics.SymExpr,
    *,
    extra_constraints: list[tuple[str, semantics.SymExpr, semantics.SymExpr]] | None = None,
    max_dag_nodes: int = 384,
    max_dag_depth: int = 36,
    max_tree_nodes: int = 4096,
) -> dict[str, Any]:
    """Solve exact Z3 bitvector relational constraints (and optional accumulated path constraints)
    for both ``branch_0`` (``zero_branch``: ``lhs <rel_op> rhs``) and ``branch_1`` (``nonzero_branch``)."""
    lhs_s = semantics.simplify_sym(lhs_expr)
    rhs_s = semantics.simplify_sym(rhs_expr)
    cond_str = f"({lhs_s.render()}) {rel_op} {rhs_s.render()}"

    all_exprs = [lhs_s, rhs_s]
    for _op_e, le_e, re_e in (extra_constraints or ()):
        all_exprs.append(semantics.simplify_sym(le_e))
        all_exprs.append(semantics.simplify_sym(re_e))

    for chk_e in all_exprs:
        dn, dd = semantics._sym_dag_size(chk_e, limit=max_dag_nodes + 1)
        tn = semantics._sym_tree_size(chk_e, limit=max_tree_nodes + 1)
        if dn > max_dag_nodes or dd > max_dag_depth or tn > max_tree_nodes:
            return {
                "solver_available": False,
                "crypto_barrier": True,
                "reason": f"dag_complexity_exceeded(nodes={dn},depth={dd},tree={tn})",
                "condition": cond_str,
                "condition_op": rel_op,
                "lhs_expr": lhs_s.render(),
                "rhs_expr": rhs_s.render(),
            }

    if not semantics.z3_available():
        return {
            "solver_available": False,
            "condition": cond_str,
            "condition_op": rel_op,
            "lhs_expr": lhs_s.render(),
            "rhs_expr": rhs_s.render(),
        }

    try:
        import z3

        vmap: dict[str, Any] = {}
        l_bv, vmap = semantics.sym_to_z3(lhs_s, vmap)
        r_bv, vmap = semantics.sym_to_z3(rhs_s, vmap)
        pred = _build_z3_rel_constraint(rel_op, l_bv, r_bv)

        prefix_preds: list[Any] = []
        for op_p, lp_e, rp_e in (extra_constraints or ()):
            lp_bv, vmap = semantics.sym_to_z3(semantics.simplify_sym(lp_e), vmap)
            rp_bv, vmap = semantics.sym_to_z3(semantics.simplify_sym(rp_e), vmap)
            prefix_preds.append(_build_z3_rel_constraint(op_p, lp_bv, rp_bv))

        out: dict[str, Any] = {
            "solver_available": True,
            "condition": cond_str,
            "condition_op": rel_op,
            "lhs_expr": lhs_s.render(),
            "rhs_expr": rhs_s.render(),
        }
        for label, arm_pred in (("zero_branch", pred), ("nonzero_branch", z3.Not(pred))):
            s = z3.Solver()
            s.set("timeout", 1500)
            for pp in prefix_preds:
                s.add(pp)
            s.add(arm_pred)
            chk = s.check()
            if chk == z3.sat:
                mdl = s.model()
                assigns: dict[str, str] = {}
                for _k, sym_v in sorted(vmap.items()):
                    val_ref = mdl.eval(sym_v, model_completion=True)
                    try:
                        assigns[str(sym_v)] = f"0x{int(val_ref.as_long()):X}"
                    except Exception:
                        assigns[str(sym_v)] = str(val_ref)
                out[label] = {"satisfiable": True, "example_inputs": assigns}
            else:
                out[label] = {"satisfiable": False, "status": str(chk)}
        return out
    except Exception as exc:
        return {
            "solver_available": False,
            "condition": cond_str,
            "condition_op": rel_op,
            "lhs_expr": lhs_s.render(),
            "rhs_expr": rhs_s.render(),
            "error": str(exc),
        }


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
    step_ext_calls: list[dict[str, Any]] | None = None,
    call_seq_box: list[int] | None = None,
    fmt_arg_fn: Any = None,
    is_mid_trace_step: bool = False,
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
            call_tgt: int | None = None
            if "[" in ops[0]:
                iat_a = semantics._conc_eval_addr(ops[0], state.regs_c, ins.rva, ins.size, eff_base, t_arch)
                if isinstance(iat_a, int):
                    ext_ptr = _read_ext_mem_int(state, iat_a, word_size)
                    if ext_ptr is not None:
                        call_tgt = ext_ptr
                    else:
                        iat_rva = _va_to_rva(iat_a, eff_base, sample)
                        if iat_rva is not None:
                            raw_p = image.read(iat_rva, word_size)
                            if raw_p and len(raw_p) == word_size:
                                call_tgt = int.from_bytes(raw_p, "little")
            else:
                call_tgt, _ = semantics._conc_read_reg(state.regs_c, ops[0], t_arch)
                if call_tgt is None:
                    call_tgt = semantics._parse_int_tok(ops[0])

            is_in_image_call = isinstance(call_tgt, int) and _va_to_rva(call_tgt, eff_base, sample) is not None
            if step_ext_calls and call_seq_box is not None and not is_in_image_call:
                ec_inline = step_ext_calls.pop(0)
                sp_v = state.regs_c.get("esp")
                pop_b = int(ec_inline.get("stdcall_pop_bytes") or 0) if t_arch is core.Arch.X86 else 0
                if isinstance(sp_v, int) and pop_b:
                    new_sp = (sp_v + pop_b) & full_mask
                    state.regs_c["esp"] = new_sp
                    state.regs_ast["esp"] = semantics.SymConst(new_sp, full_bits)
                stmt_c = _apply_ext_call_effect(
                    ec_inline,
                    state,
                    call_seq_box,
                    fmt_arg_fn,
                    full_bits=full_bits,
                    full_mask=full_mask,
                    word_size=word_size,
                )
                folded_items.append(stmt_c)
                continue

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
        if mn == "clc":
            state.cf_val = 0
            state.cf_ast = semantics.SymConst(0, 1)
            continue
        if mn == "stc":
            state.cf_val = 1
            state.cf_ast = semantics.SymConst(1, 1)
            continue
        if mn == "cmc":
            if state.cf_val is not None:
                state.cf_val = 1 - state.cf_val
                state.cf_ast = semantics.SymConst(state.cf_val, 1)
            elif state.cf_ast is not None:
                state.cf_ast = semantics.simplify_sym(
                    semantics.SymBin("^", state.cf_ast, semantics.SymConst(1, state.cf_ast.bits), state.cf_ast.bits)
                )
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
            if h_arch == "VM_EXIT" and not is_mid_trace_step:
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
            state.cf_val = None
            state.cf_ast = None
            if isinstance(lv_m, int) and isinstance(rv_m, int):
                res_m = (lv_m * rv_m) & ((1 << d_bits) - 1)
                semantics._conc_write_reg(state.regs_c, ops[0], res_m, t_arch)
                _write_reg_ast_arch(state.regs_ast, ops[0], semantics.SymConst(res_m, d_bits), t_arch)
            else:
                semantics._conc_write_reg(state.regs_c, ops[0], None, t_arch)
                new_m = _cap_sym_expr(semantics.SymBin("*", la_m, ra_m, d_bits))
                _write_reg_ast_arch(state.regs_ast, ops[0], new_m, t_arch)
                if not isinstance(new_m, semantics.SymConst) and not in_table_rel_dispatch:
                    state.last_symbolic_alu = new_m
                    state.last_flag_info = _make_flag_info("imul", la_m, ra_m, new_m, d_bits)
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
                    if state.last_flag_info is not None:
                        state.flag_origins_detail[fl_lbl] = dict(state.last_flag_info)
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
                fl_c = state.mem_c.get(sp_v)
                fl_a = state.mem_ast.get(sp_v)
                if isinstance(fl_c, int):
                    state.cf_val = fl_c & 1
                    state.cf_ast = semantics.SymConst(state.cf_val, 1)
                elif fl_a is not None:
                    state.cf_val = None
                    state.cf_ast = _cap_sym_expr(semantics.SymBin("&", fl_a, semantics.SymConst(1, fl_a.bits), fl_a.bits))
                else:
                    state.cf_val = None
                    state.cf_ast = None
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

                if addr is None and state.sym_conc_hints and "fs:" not in src.lower() and "gs:" not in src.lower():
                    hint_ptr = _eval_sym_addr(src, state, ins.rva, ins.size, eff_base, t_arch)
                    cand_a = _eval_sym_with_env(hint_ptr, state.sym_conc_hints)
                    if isinstance(cand_a, int) and cand_a >= 0x1000:
                        addr = cand_a & full_mask

                if "fs:" in src.lower() or "gs:" in src.lower():
                    # Synthesize clean non-debugged TEB/PEB/TLS pointer & LastErrorValue reads
                    src_l = src.lower()
                    if ("fs:" in src_l and "0x34" in src_l) or ("gs:" in src_l and "0x68" in src_l):
                        val = state.last_error_val & ((1 << (w * 8)) - 1)
                        ast_loaded = semantics.SymConst(val, w * 8)
                    elif "0x30" in src_l or "0x60" in src_l:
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
                        ext_stk_v = _read_ext_mem_int(state, addr, w) if raw_slot is None and slot_ast is None else None
                        if isinstance(raw_slot, int):
                            val = raw_slot & ((1 << (w * 8)) - 1)
                            ast_loaded = semantics.SymConst(val, w * 8)
                        elif ext_stk_v is not None:
                            val = ext_stk_v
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
                        if _is_mock_mem_range(state, addr, w):
                            val = None
                            ast_loaded = semantics.SymMem(semantics.SymConst(addr, full_bits), w * 8)
                        else:
                            ext_v = _read_ext_mem_int(state, addr, w)
                            if ext_v is not None:
                                val = ext_v
                                ast_loaded = semantics.SymConst(val, w * 8)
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
                    if addr is None and state.sym_conc_hints:
                        cand_d = _eval_sym_with_env(_eval_sym_addr(dst, state, ins.rva, ins.size, eff_base, t_arch), state.sym_conc_hints)
                        if isinstance(cand_d, int) and cand_d >= 0x1000:
                            addr = cand_d & full_mask
                    if isinstance(addr, int) and addr >= 0x1000:
                        if isinstance(sv, int):
                            _write_ext_mem_bytes_to_state(
                                state,
                                addr,
                                (sv & ((1 << (w_d * 8)) - 1)).to_bytes(w_d, "little"),
                                full_bits=full_bits,
                                full_mask=full_mask,
                                word_size=word_size,
                                is_mock=False,
                            )
                        else:
                            for k_m in range(w_d):
                                ba_m = (addr + k_m) & full_mask
                                state.ext_mem_bytes.pop(ba_m, None)
                                state.mock_mem_addrs.add(ba_m)
                    ptr_ast = _eval_sym_addr(dst, state, ins.rva, ins.size, eff_base, t_arch)
                    folded_items.append(f"Mem{w_d * 8}[{ptr_ast.render()}] = {semantics.simplify_sym(ast_src).render()}")
                elif isinstance(sv, int) and (("fs:" in dst.lower() and "0x34" in dst.lower()) or ("gs:" in dst.lower() and "0x68" in dst.lower())):
                    state.last_error_val = sv & 0xFFFFFFFF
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
        elif mn == "bt" and len(ops) == 2:
            if "[" in ops[0]:
                addr_bt = semantics._conc_eval_addr(ops[0], state.regs_c, ins.rva, ins.size, eff_base, t_arch)
                lv_bt = state.mem_c.get(addr_bt) if isinstance(addr_bt, int) else None
                la_bt = state.mem_ast.get(addr_bt) if isinstance(addr_bt, int) else None
                if la_bt is None:
                    la_bt = (
                        semantics.SymConst(lv_bt, full_bits)
                        if isinstance(lv_bt, int)
                        else semantics.SymMem(_eval_sym_addr(ops[0], state, ins.rva, ins.size, eff_base, t_arch), full_bits)
                    )
            else:
                lv_bt, b_w = semantics._conc_read_reg(state.regs_c, ops[0], t_arch)
                la_bt = _fit_sym_width(_read_op_ast(ops[0], state, t_arch), b_w)
            rv_bt, _ = semantics._conc_read_reg(state.regs_c, ops[1], t_arch) if "[" not in ops[1] else (None, 32)
            if rv_bt is None:
                rv_bt = semantics._parse_int_tok(ops[1])
            ra_bt = _fit_sym_width(_read_op_ast(ops[1], state, t_arch), la_bt.bits)
            sh_bt = 63 if la_bt.bits >= 64 else 31
            if isinstance(lv_bt, int) and isinstance(rv_bt, int):
                state.cf_val = (lv_bt >> (rv_bt & sh_bt)) & 1
                state.cf_ast = semantics.SymConst(state.cf_val, 1)
            else:
                state.cf_val = None
                state.cf_ast = _cap_sym_expr(
                    semantics.SymBin("&", semantics.SymBin(">>", la_bt, ra_bt, la_bt.bits), semantics.SymConst(1, la_bt.bits), la_bt.bits)
                )
        elif mn in ("cmp", "test") and len(ops) == 2:
            lv_c: int | None = None
            rv_c: int | None = None
            if "[" in ops[0]:
                w_cmp = 8 if "byte" in ops[0].lower() else (16 if "word" in ops[0].lower() and "dword" not in ops[0].lower() and "qword" not in ops[0].lower() else (32 if "dword" in ops[0].lower() else full_bits))
                w_cmp_b = max(1, w_cmp // 8)
                addr_l = semantics._conc_eval_addr(ops[0], state.regs_c, ins.rva, ins.size, eff_base, t_arch)
                if addr_l is None and state.sym_conc_hints:
                    addr_l = _eval_sym_with_env(_eval_sym_addr(ops[0], state, ins.rva, ins.size, eff_base, t_arch), state.sym_conc_hints)
                if isinstance(addr_l, int) and _is_mock_mem_range(state, addr_l, w_cmp_b):
                    lv_c = None
                    la = semantics.SymMem(semantics.SymConst(addr_l, full_bits), w_cmp)
                else:
                    lv_c = state.mem_c.get(addr_l) if isinstance(addr_l, int) else None
                    if lv_c is None and isinstance(addr_l, int):
                        lv_c = _read_ext_mem_int(state, addr_l, w_cmp_b)
                    la = state.mem_ast.get(addr_l) if isinstance(addr_l, int) else None
                    if la is None:
                        la = (
                            semantics.SymConst(lv_c, w_cmp)
                            if isinstance(lv_c, int)
                            else semantics.SymMem(_eval_sym_addr(ops[0], state, ins.rva, ins.size, eff_base, t_arch), w_cmp)
                        )
                    else:
                        la = _fit_sym_width(la, w_cmp)
            else:
                lv_c, _ = semantics._conc_read_reg(state.regs_c, ops[0], t_arch)
                la = _read_op_ast(ops[0], state, t_arch)
            if "[" in ops[1]:
                w_r_b = max(1, la.bits // 8) if la is not None else 4
                addr_r = semantics._conc_eval_addr(ops[1], state.regs_c, ins.rva, ins.size, eff_base, t_arch)
                if addr_r is None and state.sym_conc_hints:
                    addr_r = _eval_sym_with_env(_eval_sym_addr(ops[1], state, ins.rva, ins.size, eff_base, t_arch), state.sym_conc_hints)
                if isinstance(addr_r, int) and la is not None and _is_mock_mem_range(state, addr_r, w_r_b):
                    rv_c = None
                    ra = semantics.SymMem(semantics.SymConst(addr_r, full_bits), la.bits)
                else:
                    rv_c = state.mem_c.get(addr_r) if isinstance(addr_r, int) else None
                    if rv_c is None and isinstance(addr_r, int) and la is not None:
                        rv_c = _read_ext_mem_int(state, addr_r, w_r_b)
                    ra = state.mem_ast.get(addr_r) if isinstance(addr_r, int) else None
                    if la is not None and ra is None:
                        ra = (
                            semantics.SymConst(rv_c, la.bits)
                            if isinstance(rv_c, int)
                            else semantics.SymMem(_eval_sym_addr(ops[1], state, ins.rva, ins.size, eff_base, t_arch), la.bits)
                        )
                    elif ra is not None:
                        ra = _fit_sym_width(ra, la.bits)
            else:
                rv_c, _ = semantics._conc_read_reg(state.regs_c, ops[1], t_arch)
                if rv_c is None:
                    rv_c = semantics._parse_int_tok(ops[1])
                ra = _fit_sym_width(_read_op_ast(ops[1], state, t_arch), la.bits)
            c_mask = (1 << la.bits) - 1
            if mn == "test":
                state.cf_val = 0
                state.cf_ast = semantics.SymConst(0, 1)
            elif isinstance(lv_c, int) and isinstance(rv_c, int):
                state.cf_val = 1 if (lv_c & c_mask) < (rv_c & c_mask) else 0
                state.cf_ast = semantics.SymConst(state.cf_val, 1)
            else:
                state.cf_val = None
                state.cf_ast = _sym_borrow_sub(la, ra, la.bits)
            comb = _cap_sym_expr(semantics.SymBin("-" if mn == "cmp" else "&", la, ra, la.bits))
            if not in_table_rel_dispatch:
                state.last_symbolic_alu = comb
                state.last_flag_info = _make_flag_info(mn, la, ra, comb, la.bits)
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
                        rv_m = rv & m_mask
                        if mn == "xor":
                            sub_m = (sub_m ^ rv_m) & m_mask
                            state.cf_val = 0
                        elif mn == "add":
                            state.cf_val = 1 if (sub_m + rv_m) > m_mask else 0
                            sub_m = (sub_m + rv_m) & m_mask
                        elif mn == "sub":
                            state.cf_val = 1 if sub_m < rv_m else 0
                            sub_m = (sub_m - rv_m) & m_mask
                        elif mn == "and":
                            sub_m = (sub_m & rv_m) & m_mask
                            state.cf_val = 0
                        elif mn == "or":
                            sub_m = (sub_m | rv_m) & m_mask
                            state.cf_val = 0
                        elif mn in ("shl", "sal"):
                            rk = rv & sh_m
                            if rk > 0:
                                state.cf_val = ((sub_m >> (w_m - rk)) & 1) if rk <= w_m else 0
                            sub_m = (sub_m << rk) & m_mask
                        elif mn == "shr":
                            rk = rv & sh_m
                            if rk > 0:
                                state.cf_val = ((sub_m >> (rk - 1)) & 1) if rk <= w_m else 0
                            sub_m = (sub_m & m_mask) >> rk
                        elif mn == "sar":
                            rk = rv & sh_m
                            s_bit = 1 << (w_m - 1)
                            s_val = (sub_m - (1 << w_m)) if (sub_m & s_bit) else sub_m
                            if rk > 0:
                                state.cf_val = ((sub_m >> (rk - 1)) & 1) if rk <= w_m else (1 if (sub_m & s_bit) else 0)
                            sub_m = (s_val >> rk) & m_mask
                        elif mn == "rol":
                            rk = rv & sh_m
                            sub_m = semantics._rol(sub_m, rv, w_m)
                            if rk > 0:
                                state.cf_val = sub_m & 1
                        elif mn == "ror":
                            rk = rv & sh_m
                            sub_m = semantics._ror(sub_m, rv, w_m)
                            if rk > 0:
                                state.cf_val = (sub_m >> (w_m - 1)) & 1
                        state.cf_ast = semantics.SymConst(state.cf_val, 1) if state.cf_val is not None else state.cf_ast
                        new_mc = (cur_m & ~m_mask) | sub_m
                        state.mem_c[addr] = new_mc
                        state.mem_ast[addr] = semantics.SymConst(new_mc, full_bits if w_m < full_bits else w_m)
                    else:
                        state.mem_c[addr] = None
                        new_ast_m: semantics.SymExpr | None = None
                        if mn in ("rol", "ror"):
                            new_ast_m, cf_rot = _build_sym_rotate(mn, cur_ast, ra_w, w_m)
                            if cf_rot is not None:
                                state.cf_val = None
                                state.cf_ast = cf_rot
                        elif ast_op is not None:
                            if mn == "add" and (_neg_rm := _unwrap_twos_neg(ra_w)) is not None:
                                new_ast_m = _cap_sym_expr(semantics.SymBin("-", cur_ast, _neg_rm, w_m))
                            elif mn == "add" and (_neg_lm := _unwrap_twos_neg(cur_ast)) is not None:
                                new_ast_m = _cap_sym_expr(semantics.SymBin("-", ra_w, _neg_lm, w_m))
                            else:
                                new_ast_m = _cap_sym_expr(semantics.SymBin(ast_op, cur_ast, ra_w, w_m))
                            if mn in ("xor", "and", "or"):
                                state.cf_val = 0
                                state.cf_ast = semantics.SymConst(0, 1)
                            elif mn == "add":
                                state.cf_val = None
                                state.cf_ast = _sym_carry_add(cur_ast, ra_w, w_m)
                            elif mn == "sub":
                                state.cf_val = None
                                state.cf_ast = _sym_borrow_sub(cur_ast, ra_w, w_m)
                            else:
                                state.cf_val = None
                                state.cf_ast = None
                        if new_ast_m is not None:
                            state.mem_ast[addr] = new_ast_m
                            if not (isinstance(cur_ast, semantics.SymConst) and isinstance(ra_w, semantics.SymConst)) and not in_table_rel_dispatch:
                                state.last_symbolic_alu = new_ast_m
                                if mn in ("add", "sub", "xor", "and", "or"):
                                    state.last_flag_info = _make_flag_info(mn, cur_ast, ra_w, new_ast_m, w_m)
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
                    elif isinstance(addr_r, int) and _is_mock_mem_range(state, addr_r, w_r):
                        rv = None
                        ra = semantics.SymMem(semantics.SymConst(addr_r, full_bits), l_bits)
                    elif isinstance(addr_r, int) and (ext_vr := _read_ext_mem_int(state, addr_r, w_r)) is not None:
                        rv = ext_vr
                        ra = semantics.SymConst(ext_vr, l_bits)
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
                    lv_u = lv & b_mask
                    rv_u = rv & b_mask
                    if mn == "add":
                        state.cf_val = 1 if (lv_u + rv_u) > b_mask else 0
                        res_v = (lv_u + rv_u) & b_mask
                    elif mn == "sub":
                        state.cf_val = 1 if lv_u < rv_u else 0
                        res_v = (lv_u - rv_u) & b_mask
                    elif mn == "xor":
                        res_v = (lv_u ^ rv_u) & b_mask
                        state.cf_val = 0
                    elif mn == "and":
                        res_v = (lv_u & rv_u) & b_mask
                        state.cf_val = 0
                    elif mn == "or":
                        res_v = (lv_u | rv_u) & b_mask
                        state.cf_val = 0
                    elif mn in ("shl", "sal"):
                        rk = rv & sh_m_reg
                        if rk > 0:
                            state.cf_val = ((lv_u >> (l_bits - rk)) & 1) if rk <= l_bits else 0
                        res_v = (lv_u << rk) & b_mask
                    elif mn == "shr":
                        rk = rv & sh_m_reg
                        if rk > 0:
                            state.cf_val = ((lv_u >> (rk - 1)) & 1) if rk <= l_bits else 0
                        res_v = lv_u >> rk
                    elif mn == "sar":
                        rk = rv & sh_m_reg
                        s_bit = 1 << (l_bits - 1)
                        signed_lv = (lv_u - (1 << l_bits)) if (lv_u & s_bit) else lv_u
                        if rk > 0:
                            state.cf_val = ((lv_u >> (rk - 1)) & 1) if rk <= l_bits else (1 if (lv_u & s_bit) else 0)
                        res_v = (signed_lv >> rk) & b_mask
                    elif mn == "rol":
                        rk = rv & sh_m_reg
                        res_v = semantics._rol(lv_u, rv, l_bits)
                        if rk > 0:
                            state.cf_val = res_v & 1
                    else:
                        rk = rv & sh_m_reg
                        res_v = semantics._ror(lv_u, rv, l_bits)
                        if rk > 0:
                            state.cf_val = (res_v >> (l_bits - 1)) & 1
                    state.cf_ast = semantics.SymConst(state.cf_val, 1) if state.cf_val is not None else state.cf_ast
                    semantics._conc_write_reg(state.regs_c, ops[0], res_v, t_arch)
                    _write_reg_ast_arch(state.regs_ast, ops[0], semantics.SymConst(res_v, l_bits), t_arch)
                else:
                    semantics._conc_write_reg(state.regs_c, ops[0], None, t_arch)
                    new_ast_r: semantics.SymExpr | None = None
                    if mn in ("rol", "ror"):
                        new_ast_r, cf_rot = _build_sym_rotate(mn, la, ra, l_bits)
                        if cf_rot is not None:
                            state.cf_val = None
                            state.cf_ast = cf_rot
                    elif ast_op is not None:
                        if mn == "add" and (_neg_r := _unwrap_twos_neg(ra)) is not None:
                            new_ast_r = _cap_sym_expr(semantics.SymBin("-", la, _neg_r, l_bits))
                        elif mn == "add" and (_neg_l := _unwrap_twos_neg(la)) is not None:
                            new_ast_r = _cap_sym_expr(semantics.SymBin("-", ra, _neg_l, l_bits))
                        else:
                            new_ast_r = _cap_sym_expr(semantics.SymBin(ast_op, la, ra, l_bits))
                        if mn in ("xor", "and", "or"):
                            state.cf_val = 0
                            state.cf_ast = semantics.SymConst(0, 1)
                        elif mn == "add":
                            state.cf_val = None
                            state.cf_ast = _sym_carry_add(la, ra, l_bits)
                        elif mn == "sub":
                            state.cf_val = None
                            state.cf_ast = _sym_borrow_sub(la, ra, l_bits)
                        else:
                            sh_m_reg = 0x3F if l_bits >= 64 else 0x1F
                            if isinstance(rv, int) and (rk := (rv & sh_m_reg)) > 0:
                                state.cf_val = None
                                if mn in ("shl", "sal") and rk <= l_bits:
                                    state.cf_ast = _cap_sym_expr(
                                        semantics.SymBin("&", semantics.SymBin(">>", la, semantics.SymConst(l_bits - rk, l_bits), l_bits), semantics.SymConst(1, l_bits), l_bits)
                                    )
                                elif mn in ("shr", "sar") and rk <= l_bits:
                                    state.cf_ast = _cap_sym_expr(
                                        semantics.SymBin("&", semantics.SymBin(">>", la, semantics.SymConst(rk - 1, l_bits), l_bits), semantics.SymConst(1, l_bits), l_bits)
                                    )
                                else:
                                    state.cf_ast = None
                            elif not isinstance(rv, int):
                                state.cf_val = None
                                state.cf_ast = None
                    if new_ast_r is not None:
                        _write_reg_ast_arch(state.regs_ast, ops[0], new_ast_r, t_arch)
                        if not (isinstance(la, semantics.SymConst) and isinstance(ra, semantics.SymConst)) and not in_table_rel_dispatch:
                            state.last_symbolic_alu = new_ast_r
                            if mn in ("add", "sub", "xor", "and", "or"):
                                state.last_flag_info = _make_flag_info(mn, la, ra, new_ast_r, l_bits)
        elif mn in ("shld", "shrd") and len(ops) == 3:
            rv_s, _ = semantics._conc_read_reg(state.regs_c, ops[1], t_arch)
            ra_s = _read_op_ast(ops[1], state, t_arch)
            cv_s, _ = semantics._conc_read_reg(state.regs_c, ops[2], t_arch) if "[" not in ops[2] else (None, 8)
            if cv_s is None:
                cv_s = semantics._parse_int_tok(ops[2])
            if "[" in ops[0]:
                addr_sh = semantics._conc_eval_addr(ops[0], state.regs_c, ins.rva, ins.size, eff_base, t_arch)
                if isinstance(addr_sh, int) and _is_stack_addr(addr_sh, state.regs_c, state.vsp_rf, state.stack_range):
                    w_sh = 16 if ("word" in ops[0].lower() and "dword" not in ops[0].lower() and "qword" not in ops[0].lower()) else (32 if "dword" in ops[0].lower() else full_bits)
                    cur_sh = state.mem_ast.get(addr_sh)
                    if cur_sh is None:
                        cm_sh = state.mem_c.get(addr_sh)
                        cur_sh = semantics.SymConst(cm_sh, w_sh) if isinstance(cm_sh, int) else semantics.SymVar(f"STACK_0x{addr_sh:X}", w_sh)
                    cur_sh = _fit_sym_width(cur_sh, w_sh)
                    ra_sh = _fit_sym_width(ra_s, w_sh)
                    if isinstance(state.mem_c.get(addr_sh), int) and isinstance(rv_s, int) and isinstance(cv_s, int):
                        m_mask = (1 << w_sh) - 1
                        sh_m = 0x3F if w_sh >= 64 else 0x1F
                        rk = cv_s & sh_m
                        lv_u = int(state.mem_c[addr_sh]) & m_mask  # type: ignore[arg-type]
                        rv_u = rv_s & m_mask
                        k = rk % w_sh
                        if k == 0:
                            sub_sh = lv_u
                        elif mn == "shld":
                            sub_sh = ((lv_u << k) | (rv_u >> (w_sh - k))) & m_mask
                            state.cf_val = (lv_u >> (w_sh - k)) & 1
                            state.cf_ast = semantics.SymConst(state.cf_val, 1)
                        else:
                            sub_sh = ((lv_u >> k) | (rv_u << (w_sh - k))) & m_mask
                            state.cf_val = (lv_u >> (k - 1)) & 1
                            state.cf_ast = semantics.SymConst(state.cf_val, 1)
                        new_mc = (int(state.mem_c[addr_sh]) & ~m_mask) | sub_sh  # type: ignore[arg-type]
                        state.mem_c[addr_sh] = new_mc
                        state.mem_ast[addr_sh] = semantics.SymConst(new_mc, full_bits if w_sh < full_bits else w_sh)
                    else:
                        state.mem_c[addr_sh] = None
                        sym_sh, cf_sh = _build_sym_shld_shrd(mn, cur_sh, ra_sh, cv_s, w_sh)
                        out_sh = sym_sh if sym_sh is not None else semantics.SymVar(f"{mn.upper()}_{step}", w_sh)
                        state.mem_ast[addr_sh] = out_sh
                        state.cf_val = None
                        state.cf_ast = cf_sh
                        if not isinstance(out_sh, semantics.SymConst) and not in_table_rel_dispatch:
                            state.last_symbolic_alu = out_sh
            else:
                lv_s, l_bits = semantics._conc_read_reg(state.regs_c, ops[0], t_arch)
                la_s = _fit_sym_width(_read_op_ast(ops[0], state, t_arch), l_bits)
                ra_sh = _fit_sym_width(ra_s, l_bits)
                d_rf = core._root_fam(ops[0].lower())
                if d_rf:
                    state.regs_sym.pop(d_rf, None)
                if isinstance(lv_s, int) and isinstance(rv_s, int) and isinstance(cv_s, int):
                    b_mask = (1 << l_bits) - 1
                    sh_m = 0x3F if l_bits >= 64 else 0x1F
                    rk = cv_s & sh_m
                    lv_u = lv_s & b_mask
                    rv_u = rv_s & b_mask
                    k = rk % l_bits
                    if k == 0:
                        res_sh = lv_u
                    elif mn == "shld":
                        res_sh = ((lv_u << k) | (rv_u >> (l_bits - k))) & b_mask
                        state.cf_val = (lv_u >> (l_bits - k)) & 1
                        state.cf_ast = semantics.SymConst(state.cf_val, 1)
                    else:
                        res_sh = ((lv_u >> k) | (rv_u << (l_bits - k))) & b_mask
                        state.cf_val = (lv_u >> (k - 1)) & 1
                        state.cf_ast = semantics.SymConst(state.cf_val, 1)
                    semantics._conc_write_reg(state.regs_c, ops[0], res_sh, t_arch)
                    _write_reg_ast_arch(state.regs_ast, ops[0], semantics.SymConst(res_sh, l_bits), t_arch)
                else:
                    semantics._conc_write_reg(state.regs_c, ops[0], None, t_arch)
                    sym_sh, cf_sh = _build_sym_shld_shrd(mn, la_s, ra_sh, cv_s, l_bits)
                    out_sh = sym_sh if sym_sh is not None else semantics.SymVar(f"{mn.upper()}_{step}", l_bits)
                    _write_reg_ast_arch(state.regs_ast, ops[0], out_sh, t_arch)
                    state.cf_val = None
                    state.cf_ast = cf_sh
                    if not isinstance(out_sh, semantics.SymConst) and not in_table_rel_dispatch:
                        state.last_symbolic_alu = out_sh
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
                        if mn == "neg":
                            state.cf_val = 0 if (cur_m & m_mask) == 0 else 1
                            state.cf_ast = semantics.SymConst(state.cf_val, 1)
                        sub_m = (~cur_m if mn == "not" else (-cur_m if mn == "neg" else (cur_m + 1 if mn == "inc" else cur_m - 1))) & m_mask
                        new_mc = (cur_m & ~m_mask) | sub_m
                        state.mem_c[addr] = new_mc
                        state.mem_ast[addr] = semantics.SymConst(new_mc, full_bits if w_m < full_bits else w_m)
                    else:
                        state.mem_c[addr] = None
                        if mn in ("not", "neg"):
                            u_ast = _cap_sym_expr(semantics.SymUnary("~" if mn == "not" else "-", cur_ast, w_m))
                        elif mn in ("inc", "dec"):
                            u_ast = _cap_sym_expr(semantics.SymBin("+" if mn == "inc" else "-", cur_ast, semantics.SymConst(1, w_m), w_m))
                        else:
                            u_ast = cur_ast
                        if mn == "neg":
                            state.cf_val = None
                            state.cf_ast = _sym_borrow_sub(semantics.SymConst(0, w_m), cur_ast, w_m)
                        state.mem_ast[addr] = u_ast
                        if mn in ("neg", "inc", "dec") and not isinstance(u_ast, semantics.SymConst) and not in_table_rel_dispatch:
                            state.last_symbolic_alu = u_ast
                            state.last_flag_info = _make_flag_info(mn, cur_ast, None, u_ast, w_m)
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
                        state.cf_val = 0 if (lv & b_mask) == 0 else 1
                        state.cf_ast = semantics.SymConst(state.cf_val, 1)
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
                        u_ast = _cap_sym_expr(semantics.SymUnary("~" if mn == "not" else "-", la, l_bits))
                    elif mn in ("inc", "dec"):
                        u_ast = _cap_sym_expr(semantics.SymBin("+" if mn == "inc" else "-", la, semantics.SymConst(1, l_bits), l_bits))
                    else:
                        u_ast = la
                    if mn == "neg":
                        state.cf_val = None
                        state.cf_ast = _sym_borrow_sub(semantics.SymConst(0, l_bits), la, l_bits)
                    _write_reg_ast_arch(state.regs_ast, ops[0], u_ast, t_arch)
                    if mn in ("neg", "inc", "dec") and not isinstance(u_ast, semantics.SymConst) and not in_table_rel_dispatch:
                        state.last_symbolic_alu = u_ast
                        state.last_flag_info = _make_flag_info(mn, la, None, u_ast, l_bits)
        elif mn in ("adc", "sbb") and len(ops) == 2:
            if "[" in ops[0]:
                addr_c = semantics._conc_eval_addr(ops[0], state.regs_c, ins.rva, ins.size, eff_base, t_arch)
                rv_c2, _ = semantics._conc_read_reg(state.regs_c, ops[1], t_arch)
                if rv_c2 is None:
                    rv_c2 = semantics._parse_int_tok(ops[1])
                ra_c2 = _read_op_ast(ops[1], state, t_arch)
                if isinstance(addr_c, int) and _is_stack_addr(addr_c, state.regs_c, state.vsp_rf, state.stack_range):
                    w_mc = 8 if "byte" in ops[0].lower() else (16 if "word" in ops[0].lower() and "dword" not in ops[0].lower() and "qword" not in ops[0].lower() else (32 if "dword" in ops[0].lower() else full_bits))
                    cur_mc = state.mem_c.get(addr_c)
                    cur_ma = state.mem_ast.get(addr_c)
                    if cur_ma is None:
                        cur_ma = semantics.SymConst(cur_mc, w_mc) if isinstance(cur_mc, int) else semantics.SymVar(f"STACK_0x{addr_c:X}", w_mc)
                    cur_ma = _fit_sym_width(cur_ma, w_mc)
                    ra_mw = _fit_sym_width(ra_c2, w_mc)
                    m_mask = (1 << w_mc) - 1
                    if isinstance(cur_mc, int) and isinstance(rv_c2, int) and state.cf_val is not None:
                        lv_u = cur_mc & m_mask
                        rv_u = rv_c2 & m_mask
                        cin = state.cf_val & 1
                        if mn == "adc":
                            tot = lv_u + rv_u + cin
                            sub_mc = tot & m_mask
                            state.cf_val = 1 if tot > m_mask else 0
                        else:
                            sub_mc = (lv_u - rv_u - cin) & m_mask
                            state.cf_val = 1 if lv_u < (rv_u + cin) else 0
                        state.cf_ast = semantics.SymConst(state.cf_val, 1)
                        new_mc = (cur_mc & ~m_mask) | sub_mc
                        state.mem_c[addr_c] = new_mc
                        state.mem_ast[addr_c] = semantics.SymConst(new_mc, full_bits if w_mc < full_bits else w_mc)
                    elif state.cf_val is not None or state.cf_ast is not None:
                        state.mem_c[addr_c] = None
                        c_term = semantics.SymConst(state.cf_val, w_mc) if state.cf_val is not None else _fit_sym_width(state.cf_ast, w_mc)  # type: ignore[arg-type]
                        base_op = "+" if mn == "adc" else "-"
                        new_ma = _cap_sym_expr(semantics.SymBin(base_op, semantics.SymBin(base_op, cur_ma, ra_mw, w_mc), c_term, w_mc))
                        state.mem_ast[addr_c] = new_ma
                        state.cf_val = None
                        state.cf_ast = None
                    else:
                        state.mem_c[addr_c] = None
                        state.mem_ast[addr_c] = semantics.SymVar(f"CARRY_{step}", w_mc)
                        state.cf_val = None
                        state.cf_ast = None
            else:
                lv_c2, l_bits = semantics._conc_read_reg(state.regs_c, ops[0], t_arch)
                la_c2 = _fit_sym_width(_read_op_ast(ops[0], state, t_arch), l_bits)
                if "[" in ops[1]:
                    addr_r2 = semantics._conc_eval_addr(ops[1], state.regs_c, ins.rva, ins.size, eff_base, t_arch)
                    if isinstance(addr_r2, int) and _is_stack_addr(addr_r2, state.regs_c, state.vsp_rf, state.stack_range):
                        rv_c2 = state.mem_c.get(addr_r2)
                        ra_m2 = state.mem_ast.get(addr_r2)
                        ra_c2 = _fit_sym_width(ra_m2, l_bits) if ra_m2 is not None else (semantics.SymConst(rv_c2, l_bits) if isinstance(rv_c2, int) else semantics.SymVar(f"STACK_0x{addr_r2:X}", l_bits))
                    else:
                        rv_c2 = None
                        ra_c2 = semantics.SymMem(_eval_sym_addr(ops[1], state, ins.rva, ins.size, eff_base, t_arch), l_bits)
                else:
                    rv_c2, _ = semantics._conc_read_reg(state.regs_c, ops[1], t_arch)
                    if rv_c2 is None:
                        rv_c2 = semantics._parse_int_tok(ops[1])
                    ra_c2 = _fit_sym_width(_read_op_ast(ops[1], state, t_arch), l_bits)
                same_reg = (mn == "sbb") and (ops[0].strip().lower() == ops[1].strip().lower())
                d_rf = core._root_fam(ops[0].lower())
                if d_rf:
                    state.regs_sym.pop(d_rf, None)
                b_mask = (1 << l_bits) - 1
                if state.cf_val is not None and (same_reg or (isinstance(lv_c2, int) and isinstance(rv_c2, int))):
                    cin = state.cf_val & 1
                    if same_reg:
                        res_c2 = (-cin) & b_mask
                        new_cf = cin
                    elif mn == "adc":
                        tot = (int(lv_c2) & b_mask) + (int(rv_c2) & b_mask) + cin  # type: ignore[arg-type]
                        res_c2 = tot & b_mask
                        new_cf = 1 if tot > b_mask else 0
                    else:
                        lv_u = int(lv_c2) & b_mask  # type: ignore[arg-type]
                        rv_u = int(rv_c2) & b_mask  # type: ignore[arg-type]
                        res_c2 = (lv_u - rv_u - cin) & b_mask
                        new_cf = 1 if lv_u < (rv_u + cin) else 0
                    state.cf_val = new_cf
                    state.cf_ast = semantics.SymConst(new_cf, 1)
                    semantics._conc_write_reg(state.regs_c, ops[0], res_c2, t_arch)
                    _write_reg_ast_arch(state.regs_ast, ops[0], semantics.SymConst(res_c2, l_bits), t_arch)
                elif state.cf_val is not None or state.cf_ast is not None:
                    semantics._conc_write_reg(state.regs_c, ops[0], None, t_arch)
                    c_term = semantics.SymConst(state.cf_val, l_bits) if state.cf_val is not None else _fit_sym_width(state.cf_ast, l_bits)  # type: ignore[arg-type]
                    if same_reg:
                        new_a2 = _cap_sym_expr(semantics.SymUnary("-", c_term, l_bits))
                        # `sbb r, r` preserves CF (`r - r - CF` borrows iff `CF == 1`)!
                        prev_cf = state.cf_ast if state.cf_ast is not None else semantics.SymConst(int(state.cf_val), 1)  # type: ignore[arg-type]
                        state.cf_val = None
                        state.cf_ast = prev_cf
                    elif mn == "adc":
                        ab_sum = semantics.SymBin("+", la_c2, ra_c2, l_bits)
                        new_a2 = _cap_sym_expr(semantics.SymBin("+", ab_sum, c_term, l_bits))
                        if state.cf_val == 0:
                            state.cf_ast = _sym_carry_add(la_c2, ra_c2, l_bits)
                        else:
                            state.cf_ast = None
                        state.cf_val = None
                    else:
                        ab_diff = semantics.SymBin("-", la_c2, ra_c2, l_bits)
                        new_a2 = _cap_sym_expr(semantics.SymBin("-", ab_diff, c_term, l_bits))
                        if state.cf_val == 0:
                            state.cf_ast = _sym_borrow_sub(la_c2, ra_c2, l_bits)
                        else:
                            state.cf_ast = None
                        state.cf_val = None
                    _write_reg_ast_arch(state.regs_ast, ops[0], new_a2, t_arch)
                    if not isinstance(new_a2, semantics.SymConst) and not in_table_rel_dispatch:
                        state.last_symbolic_alu = new_a2
                else:
                    semantics._conc_write_reg(state.regs_c, ops[0], None, t_arch)
                    _write_reg_ast_arch(state.regs_ast, ops[0], semantics.SymVar(f"CARRY_{step}", l_bits), t_arch)
                    state.cf_val = None
                    state.cf_ast = None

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
            vv_c = state.regs_c.get(cand_vip)
            if vv_c is None or _va_to_rva(vv_c, eff_base, sample) is not None:
                state.pcode_rf = cand_vip
        else:
            # `VJMP` begins with `mov new_vip, [vsp]` before `mov op, [new_vip]`; skip `[vsp]`!
            for ins_v in liv.surviving_insns:
                if ins_v.mnemonic.lower() in ("mov", "movzx", "movsx", "movsxd") and "[" in ins_v.op_str:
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
        if (
            cand_vip
            and cand_vip not in ("esp", state.vsp_rf)
            and cand_vip == state.pcode_rf
            and has_real_key_upd
            and cand_crypt
            and cand_crypt not in ("esp", state.vsp_rf, state.pcode_rf)
        ):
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
    folded_str = "; ".join(folded_items) if (step > 0 or h_arch != "VM_ENTER") and folded_items else None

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

    # Identify underlying relational or boolean symbolic condition from EFLAGS provenance
    rel_res = classify_eflags_relation(
        selector_ast,
        forks[0][3],
        forks[1][3],
        post_state.flag_origins_detail,
    )
    if rel_res is not None:
        rel_op, lhs_ast, rhs_ast = rel_res
        # Canonicalize `!=` to `==` by ordering the `==` (`ZF=1`) arm as `forks[0]`
        if rel_op == "!=":
            forks = [forks[1], forks[0]]
            rel_op = "=="
        lhs_s = semantics.simplify_sym(lhs_ast)
        rhs_s = semantics.simplify_sym(rhs_ast)
        cond_ast = semantics.simplify_sym(
            lhs_s
            if (isinstance(rhs_s, semantics.SymConst) and rhs_s.val == 0)
            else semantics.SymBin("-", lhs_s, _fit_sym_width(rhs_s, lhs_s.bits), lhs_s.bits)
        )
        lhs_str = lhs_s.render()
        rhs_str = rhs_s.render()
        solver_info = (
            solve_relational_condition(rel_op, lhs_s, rhs_s)
            if solve_constraints
            else {
                "condition": f"({lhs_str}) {rel_op} {rhs_str}",
                "condition_op": rel_op,
                "lhs_expr": lhs_str,
                "rhs_expr": rhs_str,
            }
        )
        return {
            "selector_expr": semantics.simplify_sym(selector_ast).render(),
            "condition_expr": semantics.simplify_sym(cond_ast).render(),
            "condition_op": rel_op,
            "lhs_expr": lhs_str,
            "rhs_expr": rhs_str,
            "is_relational": True,
            "_lhs_ast": lhs_s,
            "_rhs_ast": rhs_s,
            "solver": solver_info,
            "branches": forks,
        }

    # Non-relational fallback: map `FLAGS_k` back to the ALU expression or `selector_ast - val_0`
    svars = _collect_sym_vars(selector_ast)
    cond_ast_fb: semantics.SymExpr | None = None
    flag_var_name: str | None = None
    for vn in svars:
        if vn in post_state.flag_origins:
            cond_ast_fb = post_state.flag_origins[vn]
            flag_var_name = vn
            break
    if cond_ast_fb is None:
        cond_ast_fb = semantics.simplify_sym(
            semantics.SymBin("-", selector_ast, semantics.SymConst(forks[0][3], selector_ast.bits), selector_ast.bits)
        )
    elif flag_var_name is not None:
        env_zf1 = {k: (0x40 if k == flag_var_name else 0) for k in svars}
        env_zf0 = {k: 0 for k in svars}
        val_zf1 = _eval_sym_with_env(selector_ast, env_zf1)
        val_zf0 = _eval_sym_with_env(selector_ast, env_zf0)
        if val_zf1 is not None and val_zf0 is not None and val_zf1 != val_zf0:
            if val_zf1 == forks[1][3] and val_zf0 == forks[0][3]:
                forks = [forks[1], forks[0]]

    cond_fb_s = semantics.simplify_sym(cond_ast_fb)
    cond_fb_str = cond_fb_s.render()
    zero_fb = semantics.SymConst(0, cond_fb_s.bits)
    solver_info = semantics.solve_sym_condition(cond_fb_s) if solve_constraints else {"condition": cond_fb_str}
    return {
        "selector_expr": semantics.simplify_sym(selector_ast).render(),
        "condition_expr": cond_fb_str,
        "condition_op": "==",
        "lhs_expr": cond_fb_str,
        "rhs_expr": "0",
        "is_relational": False,
        "_lhs_ast": cond_fb_s,
        "_rhs_ast": zero_fb,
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
                    c_op = str(fork_res.get("condition_op") or "==")
                    lhs_e = str(fork_res.get("lhs_expr") or fork_res["condition_expr"])
                    rhs_e = str(fork_res.get("rhs_expr") or "0")
                    inv_op = _INVERT_REL_OP.get(c_op, "!=")
                    cond_disp = f"({lhs_e}) {c_op} {rhs_e}"
                    blk_insns.append(
                        VmInstruction(
                            step=vm_ins.step,
                            handler_rva=vm_ins.handler_rva,
                            archetype="VJCC",
                            confidence="HIGH",
                            formula=f"VJCC({cond_disp})",
                            vip_rva_before=vm_ins.vip_rva_before,
                            vip_rva_after=None,
                            crypt_key_after=None,
                            bytecode_bytes_consumed=0,
                            folded_ir=f"if {cond_disp}",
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
                        cond_lbl = f"({lhs_e}) {c_op if br_idx == 0 else inv_op} {rhs_e}"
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
                    blk_folded.append(f"if ({lhs_e}) {c_op} {rhs_e} goto {b_targets[0]} else goto {b_targets[1]}")
                    branch_conditions.append({
                        "block_id": bid,
                        "handler_rva": f"0x{cur_rva:X}",
                        "selector_expr": fork_res["selector_expr"],
                        "condition_expr": fork_res["condition_expr"],
                        "condition_op": c_op,
                        "lhs_expr": lhs_e,
                        "rhs_expr": rhs_e,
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
        pending_exts = list(ts.get("ext_calls") or [])
        call_seq_box = [call_seq]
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
            step_ext_calls=pending_exts,
            call_seq_box=call_seq_box,
            fmt_arg_fn=_fmt_arg_tok,
            is_mid_trace_step=(idx + 1 < len(trace_steps)),
        )
        call_seq = call_seq_box[0]

        if vm_ins is None:
            break
        if vm_ins.archetype == "VM_EXIT" and b_meta.get("ret_pop_extra", 0) > max_ret_pop_extra:
            max_ret_pop_extra = int(b_meta["ret_pop_extra"])

        step_stmts: list[str] = []
        if vm_ins.folded_ir:
            step_stmts.extend(p.strip() for p in vm_ins.folded_ir.split(";") if p.strip())

        # 2. Inject any remaining external API (e.g. `VM_EXIT -> API -> VM_ENTER` sandwich) and VMT trap calls!
        for ec in pending_exts:
            step_stmts.append(
                _apply_ext_call_effect(
                    ec,
                    state,
                    call_seq_box,
                    _fmt_arg_tok,
                    full_bits=full_bits,
                    full_mask=full_mask,
                    word_size=word_size,
                )
            )
        call_seq = call_seq_box[0]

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
                    "condition_op": fork_res.get("condition_op", "=="),
                    "lhs_expr": fork_res.get("lhs_expr", fork_res["condition_expr"]),
                    "rhs_expr": fork_res.get("rhs_expr", "0"),
                    "_lhs_ast": fork_res.get("_lhs_ast"),
                    "_rhs_ast": fork_res.get("_rhs_ast"),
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
                        # Attempt relational recovery if pre-VJMP stack slot or recent flag info carries symbolic provenance
                        fb_sel_ast = pre_snap.mem_ast.get(vsp_slot)
                        fb_rel = (
                            classify_eflags_relation(
                                fb_sel_ast,
                                valid_targets[0][0],
                                valid_targets[1][0],
                                state.flag_origins_detail,
                            )
                            if (fb_sel_ast is not None and not isinstance(fb_sel_ast, semantics.SymConst))
                            else None
                        )
                        if fb_rel is not None:
                            fb_op, fb_lhs_a, fb_rhs_a = fb_rel
                            if fb_op == "!=":
                                valid_targets = [valid_targets[1], valid_targets[0]]
                                fb_op = "=="
                            fb_lhs_s = semantics.simplify_sym(fb_lhs_a)
                            fb_rhs_s = semantics.simplify_sym(fb_rhs_a)
                            cond_fb = semantics.simplify_sym(
                                semantics.SymBin("-", fb_lhs_s, _fit_sym_width(fb_rhs_s, fb_lhs_s.bits), fb_lhs_s.bits)
                            ).render()
                            fb_lhs_str = fb_lhs_s.render()
                            fb_rhs_str = fb_rhs_s.render()
                            fb_solver = (
                                solve_relational_condition(fb_op, fb_lhs_s, fb_rhs_s)
                                if solve_constraints
                                else {"solver_available": False, "condition": f"({fb_lhs_str}) {fb_op} {fb_rhs_str}"}
                            )
                        else:
                            fb_op = "=="
                            if state.last_flag_info is not None and state.last_flag_info.get("kind") in ("cmp", "sub"):
                                fb_lhs_s = semantics.simplify_sym(state.last_flag_info["lhs"])
                                fb_rhs_s = semantics.simplify_sym(state.last_flag_info["rhs"])
                                cond_fb = semantics.simplify_sym(state.last_flag_info["expr"]).render()
                                fb_lhs_str = fb_lhs_s.render()
                                fb_rhs_str = fb_rhs_s.render()
                            else:
                                cond_fb = (
                                    semantics.simplify_sym(state.last_symbolic_alu).render()
                                    if state.last_symbolic_alu is not None
                                    else f"opaque_cond_0x{raw_step:X}"
                                )
                                fb_lhs_s = None
                                fb_rhs_s = None
                                fb_lhs_str = cond_fb
                                fb_rhs_str = "0"
                            fb_solver = {"solver_available": False, "condition": cond_fb}

                        vjcc_sites.append({
                            "trace_idx": idx,
                            "raw_step": raw_step,
                            "handler_rva": cur_rva,
                            "vip_rva": ts_vip,
                            "condition_expr": cond_fb,
                            "condition_op": fb_op,
                            "lhs_expr": fb_lhs_str,
                            "rhs_expr": fb_rhs_str,
                            "_lhs_ast": fb_lhs_s,
                            "_rhs_ast": fb_rhs_s,
                            "selector_expr": fb_sel_ast.render() if (fb_sel_ast is not None and not isinstance(fb_sel_ast, semantics.SymConst)) else cond_fb,
                            "solver": fb_solver,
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
