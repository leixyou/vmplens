"""Static VMProtect bytecode stream devirtualizer (Phase 2 — Module O2).

Given a virtualized function callsite (``push <imm32_key>; call/jmp <VM_ENTER>`` or WOW64
Heaven's Gate ``ljmp 0x33:...``) or an explicit ``(vm_enter_rva, pushed_key)`` pair, this
module statically executes ``entry_command_ -> init_command_`` and steps through the
encrypted bytecode stream without dynamic execution:

  1. Strips dead-flag / dead-register mutations per handler via ``semantics.chain_liveness``.
  2. Tracks ``VIP`` (``pcode_reg``), rolling ``crypt_reg`` (including 8/16/32-bit sub-register
     updates and x64 ``[rsp]`` rolling-key idioms), and ``vtAdvanced``/``vtClassic`` dispatch
     targets concretely against the binary/dump image.
  3. Tracks the initial native context pushed by ``VM_ENTER`` symbolically so the prologue
     ``VREG_STORE`` sequence automatically maps VM scratch register offsets (``[esp + slot]``)
     back to native entry registers (e.g. ``VREG[0x34] <- EAX_0``).
  4. Never guesses unresolved branches: stops cleanly with an explicit ``stop_reason`` on
     ``VM_EXIT``, data-dependent ``VJCC``/``VJMP`` branches, or step budget exhaustion.
"""

from __future__ import annotations

from collections import Counter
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

    def to_dict(self) -> dict[str, Any]:
        return {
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
        }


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
            "instructions": [i.to_dict() for i in self.instructions],
        }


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
    vm_enters: list[core.VmInstanceEntry],
) -> tuple[int | None, int, int | None, str, core.Arch]:
    """Resolve ``(callsite_rva, vm_enter_rva, pushed_key, transfer, arch)`` from ``at_rva``."""
    raw = image.read(at_rva, 16) or b""
    by_enter = {v.enter_rva: v for v in vm_enters}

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

    # Case 3: `at_rva` is itself a `VM_ENTER` hub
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
        vm_enters = core.discover_vm_enters(image, sample)

    norm_at = _normalize_rva(at_rva, eff_base, sample)
    parsed_key: int | None = None
    if pushed_key is not None:
        parsed_key = int(str(pushed_key), 0) if isinstance(pushed_key, str) else int(pushed_key)

    cs_rva, enter_rva, key_val, transfer, t_arch = _resolve_target_rva_and_key(
        image, sample, eff_base, norm_at, parsed_key, vm_enters
    )

    entry_prof: dict[str, Any]
    if handler_cache is not None and (-enter_rva, t_arch) in handler_cache:
        entry_prof = handler_cache[(-enter_rva, t_arch)][0]  # type: ignore[assignment]
    else:
        entry_prof = semantics.analyze_vm_entry(
            image,
            sample,
            enter_rva,
            pushed_key=key_val if handler_cache is None else None,
            arch_override=t_arch,
            transfer=transfer,
        )
        if handler_cache is not None:
            handler_cache[(-enter_rva, t_arch)] = (entry_prof, None, None)  # type: ignore[assignment]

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
            "instructions": [],
        }

    word_size = 8 if t_arch is core.Arch.X64 else 4
    full_bits = 64 if t_arch is core.Arch.X64 else 32
    full_mask = (1 << full_bits) - 1

    # Concrete + symbolic state across VM_ENTER and subsequent handlers
    sp0 = 0x100000
    regs_c: dict[str, int | None] = {"esp": sp0}
    regs_sym: dict[str, str] = {}
    for rf in ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"):
        if t_arch is core.Arch.X86 and rf.startswith("r"):
            continue
        regs_sym[rf] = f"{core.canonical_reg(rf, t_arch).upper()}_0"

    mem_c: dict[int, int | None] = {}
    mem_sym: dict[int, str] = {}

    k_ext = key_val & 0xFFFFFFFF
    if t_arch is core.Arch.X64 and (k_ext & 0x80000000):
        k_ext |= 0xFFFFFFFF00000000

    if transfer == "jmp":
        mem_c[sp0] = k_ext
        mem_sym[sp0] = f"KEY(0x{key_val:08X})"
    else:
        ret_va = (eff_base + (cs_rva + 10 if cs_rva is not None else enter_rva)) & full_mask
        mem_c[sp0] = ret_va
        mem_sym[sp0] = "RETADDR_0"
        mem_c[sp0 + word_size] = k_ext
        mem_sym[sp0 + word_size] = f"KEY(0x{key_val:08X})"

    pcode_rf = core._root_fam((entry_prof.get("pcode_reg") or "").lower())
    vsp_rf = core._root_fam((entry_prof.get("vsp_reg") or "").lower())
    crypt_rf = core._root_fam((entry_prof.get("crypt_reg") or "").lower())

    vreg_initial_map: dict[str, str] = {}
    instructions: list[VmInstruction] = []
    hist: Counter[str] = Counter()
    seen_states: set[tuple[int, int | None, int | None]] = set()

    # Build a sample view matching `t_arch` if tracing an embedded 64-bit sub-VM inside a WOW64 binary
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
        cache_key = (cur_rva, t_arch)
        cached = local_cache.get(cache_key)
        if cached is not None:
            blks, liv, lift = cached
        else:
            blks = semantics.trace_stub_blocks(
                image,
                sample,
                cur_rva,
                max_hops=16,
                arch_override=t_arch,
                follow_check_stack=True,
            )
            if not blks:
                stop_reason = f"unreadable_handler@0x{cur_rva:X}"
                break
            liv = semantics.chain_liveness(blks)
            lift = semantics.lift_handler_blocks(blks, sample=lift_sample, start_rva=cur_rva)
            local_cache[cache_key] = (blks, liv, lift)
        if step == 0 and cur_rva == enter_rva:
            h_arch = "VM_ENTER"
            h_conf = "HIGH"
            h_form = f"VM_ENTER(registr_order={entry_prof.get('registr_order', [])})"
        else:
            h_arch = lift.archetype
            h_conf = lift.confidence
            h_form = lift.formula

        vip_before: int | None = None
        if pcode_rf and isinstance(regs_c.get(pcode_rf), int):
            vip_before = _va_to_rva(int(regs_c[pcode_rf]), eff_base, sample)  # type: ignore[arg-type]

        next_va: int | None = None
        vreg_ops: list[str] = []
        immediates: list[str] = []
        vip_loaded_from_vsp = False

        for ins in liv.surviving_insns:
            mn = ins.mnemonic.lower()
            ops = [p.strip() for p in ins.op_str.split(",") if p.strip()]

            if mn in ("jmp", "ljmp"):
                if (mn == "ljmp" and ops and "0x33" in ops[0].lower()) or (ops and "0x33:" in ops[0].lower()):
                    next_va = None
                    break
                if ops and not ops[0].startswith("0x") and "[" not in ops[0]:
                    next_va, _ = semantics._conc_read_reg(regs_c, ops[0], t_arch)
                elif ops and "[" in ops[0]:
                    addr = semantics._conc_eval_addr(ops[0], regs_c, ins.rva, ins.size, eff_base, t_arch)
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
                sp_v = regs_c.get("esp")
                if isinstance(sp_v, int):
                    next_va = mem_c.get(sp_v)
                    extra = (semantics._parse_int_tok(ops[0]) or 0) if ops else 0
                    regs_c["esp"] = (sp_v + word_size + extra) & full_mask
                break

            if mn == "xchg" and len(ops) == 2:
                op0, op1 = ops[0], ops[1]
                if "[" not in op0 and "[" not in op1:
                    v0, _ = semantics._conc_read_reg(regs_c, op0, t_arch)
                    v1, _ = semantics._conc_read_reg(regs_c, op1, t_arch)
                    rf0 = core._root_fam(op0.lower())
                    rf1 = core._root_fam(op1.lower())
                    s0 = regs_sym.get(rf0) if rf0 else None
                    s1 = regs_sym.get(rf1) if rf1 else None
                    semantics._conc_write_reg(regs_c, op0, v1, t_arch)
                    semantics._conc_write_reg(regs_c, op1, v0, t_arch)
                    if rf0:
                        if s1:
                            regs_sym[rf0] = s1
                        else:
                            regs_sym.pop(rf0, None)
                    if rf1:
                        if s0:
                            regs_sym[rf1] = s0
                        else:
                            regs_sym.pop(rf1, None)
                else:
                    mem_op = op0 if "[" in op0 else op1
                    reg_op = op1 if "[" in op0 else op0
                    addr = semantics._conc_eval_addr(mem_op, regs_c, ins.rva, ins.size, eff_base, t_arch)
                    rv, _ = semantics._conc_read_reg(regs_c, reg_op, t_arch)
                    if isinstance(addr, int) and 0xC0000 <= addr <= 0x120000:
                        old_m = mem_c.get(addr)
                        mem_c[addr] = rv
                        semantics._conc_write_reg(regs_c, reg_op, old_m, t_arch)
                continue

            if mn == "push" and len(ops) == 1:
                sp_v = regs_c.get("esp")
                v, _ = semantics._conc_read_reg(regs_c, ops[0], t_arch)
                rf_p = core._root_fam(ops[0].lower()) if "[" not in ops[0] else None
                sym_p = regs_sym.get(rf_p) if rf_p else None
                if v is None and "[" not in ops[0]:
                    imm = semantics._parse_int_tok(ops[0])
                    if imm is not None:
                        v = imm & full_mask
                if isinstance(sp_v, int):
                    sp_v = (sp_v - word_size) & full_mask
                    regs_c["esp"] = sp_v
                    mem_c[sp_v] = v
                    if isinstance(v, int) and sym_p is None:
                        mem_sym[sp_v] = f"0x{v:X}"
                    elif sym_p:
                        mem_sym[sp_v] = sym_p
            elif mn in ("pushf", "pushfd", "pushfq"):
                sp_v = regs_c.get("esp")
                if isinstance(sp_v, int):
                    sp_v = (sp_v - word_size) & full_mask
                    regs_c["esp"] = sp_v
                    mem_c[sp_v] = None
                    mem_sym[sp_v] = "RFLAGS_0" if t_arch is core.Arch.X64 else "EFLAGS_0"
            elif mn == "pop" and len(ops) == 1:
                sp_v = regs_c.get("esp")
                if isinstance(sp_v, int):
                    v = mem_c.get(sp_v)
                    s_lbl = mem_sym.get(sp_v)
                    regs_c["esp"] = (sp_v + word_size) & full_mask
                    if "[" not in ops[0]:
                        semantics._conc_write_reg(regs_c, ops[0], v, t_arch)
                        rf_d = core._root_fam(ops[0].lower())
                        if rf_d:
                            if s_lbl:
                                regs_sym[rf_d] = s_lbl
                            else:
                                regs_sym.pop(rf_d, None)
            elif mn in ("popf", "popfd", "popfq"):
                sp_v = regs_c.get("esp")
                if isinstance(sp_v, int):
                    regs_c["esp"] = (sp_v + word_size) & full_mask
            elif mn in ("mov", "movzx", "movsx", "movsxd") and len(ops) == 2:
                dst, src = ops[0], ops[1]
                dst_rf = core._root_fam(dst.lower()) if "[" not in dst else None
                if "[" in src:
                    addr = semantics._conc_eval_addr(src, regs_c, ins.rva, ins.size, eff_base, t_arch)
                    w = 1 if "byte" in src.lower() else (2 if "word" in src.lower() and "dword" not in src.lower() and "qword" not in src.lower() else (8 if "qword" in src.lower() else 4))
                    val: int | None = None
                    sym_loaded: str | None = None
                    if isinstance(addr, int):
                        if 0xC0000 <= addr <= 0x120000:
                            raw_slot = mem_c.get(addr)
                            sym_loaded = mem_sym.get(addr)
                            if isinstance(raw_slot, int):
                                val = raw_slot & ((1 << (w * 8)) - 1)
                            sp_cur = regs_c.get("esp")
                            if step > 0 and isinstance(sp_cur, int) and ("esp" in src.lower() or "rsp" in src.lower()):
                                slot_off = addr - sp_cur
                                slot_key = f"0x{slot_off:X}"
                                origin = vreg_initial_map.get(slot_key)
                                tag = f"RD_VREG[{slot_key}" + (f" ({origin})]" if origin else "]")
                                vreg_ops.append(tag)
                            if vsp_rf and vsp_rf in src.lower() and dst_rf == pcode_rf:
                                vip_loaded_from_vsp = True
                        else:
                            img_rva = _va_to_rva(addr, eff_base, sample)
                            if img_rva is not None:
                                raw_b = image.read(img_rva, w)
                                if raw_b and len(raw_b) == w:
                                    val = int.from_bytes(raw_b, "little")
                    if isinstance(val, int) and mn in ("movsx", "movsxd"):
                        sign_bit = 1 << (w * 8 - 1)
                        if val & sign_bit:
                            val = (val - (1 << (w * 8))) & full_mask
                    semantics._conc_write_reg(regs_c, dst, val, t_arch)
                    if dst_rf:
                        if sym_loaded:
                            regs_sym[dst_rf] = sym_loaded
                        else:
                            regs_sym.pop(dst_rf, None)
                elif "[" in dst:
                    addr = semantics._conc_eval_addr(dst, regs_c, ins.rva, ins.size, eff_base, t_arch)
                    src_rf = core._root_fam(src.lower()) if "[" not in src else None
                    sv, _ = semantics._conc_read_reg(regs_c, src, t_arch)
                    if sv is None and "[" not in src:
                        sv = semantics._parse_int_tok(src)
                    sym_src = regs_sym.get(src_rf) if src_rf else None
                    if isinstance(addr, int) and 0xC0000 <= addr <= 0x120000:
                        mem_c[addr] = sv
                        if sym_src:
                            mem_sym[addr] = sym_src
                        elif isinstance(sv, int):
                            mem_sym[addr] = f"0x{sv:X}"
                        else:
                            mem_sym.pop(addr, None)

                        sp_cur = regs_c.get("esp")
                        if step > 0 and isinstance(sp_cur, int) and ("esp" in dst.lower() or "rsp" in dst.lower()):
                            slot_off = addr - sp_cur
                            slot_key = f"0x{slot_off:X}"
                            if slot_key not in vreg_initial_map and sym_src and (sym_src.endswith("_0") or sym_src.startswith("KEY(")):
                                vreg_initial_map[slot_key] = sym_src
                            lbl = sym_src or (f"0x{sv:X}" if isinstance(sv, int) else None)
                            vreg_ops.append(f"WR_VREG[{slot_key}]" + (f"={lbl}" if lbl else ""))
                        elif step > 0 and isinstance(sv, int) and h_arch == "VPUSH_IMM":
                            immediates.append(f"0x{sv:X}")
                else:
                    src_rf = core._root_fam(src.lower())
                    sv, s_bits = semantics._conc_read_reg(regs_c, src, t_arch)
                    if sv is None:
                        sv = semantics._parse_int_tok(src)
                    if isinstance(sv, int) and mn in ("movsx", "movsxd"):
                        sign_bit = 1 << (s_bits - 1)
                        if sv & sign_bit:
                            sv = (sv - (1 << s_bits)) & full_mask
                    semantics._conc_write_reg(regs_c, dst, sv, t_arch)
                    if dst_rf:
                        if src_rf and src_rf in regs_sym:
                            regs_sym[dst_rf] = regs_sym[src_rf]
                        elif isinstance(sv, int) and step == 0 and sv == ((eff_base - sample.base) & full_mask):
                            regs_sym[dst_rf] = f"ASLR_DELTA(0x{sv:X})"
                        else:
                            regs_sym.pop(dst_rf, None)
            elif mn == "lea" and len(ops) == 2 and "[" not in ops[0]:
                addr = semantics._conc_eval_addr(ops[1], regs_c, ins.rva, ins.size, eff_base, t_arch)
                semantics._conc_write_reg(regs_c, ops[0], addr, t_arch)
                d_rf = core._root_fam(ops[0].lower())
                if d_rf:
                    if step == 0 and isinstance(addr, int) and addr == ((eff_base - sample.base) & full_mask):
                        regs_sym[d_rf] = f"ASLR_DELTA(0x{addr:X})"
                    else:
                        regs_sym.pop(d_rf, None)
            elif mn in ("add", "sub", "xor", "and", "or", "rol", "ror", "shl", "sal", "shr", "sar") and len(ops) == 2:
                if "[" in ops[0]:
                    addr = semantics._conc_eval_addr(ops[0], regs_c, ins.rva, ins.size, eff_base, t_arch)
                    rv, _ = semantics._conc_read_reg(regs_c, ops[1], t_arch)
                    if rv is None:
                        rv = semantics._parse_int_tok(ops[1])
                    if isinstance(addr, int) and 0xC0000 <= addr <= 0x120000:
                        if isinstance(mem_c.get(addr), int) and isinstance(rv, int):
                            cur_m = int(mem_c[addr])  # type: ignore[arg-type]
                            w_m = 8 if "byte" in ops[0].lower() else (16 if "word" in ops[0].lower() and "dword" not in ops[0].lower() and "qword" not in ops[0].lower() else (32 if "dword" in ops[0].lower() else full_bits))
                            m_mask = (1 << w_m) - 1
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
                            mem_c[addr] = (cur_m & ~m_mask) | sub_m
                        else:
                            mem_c[addr] = None
                else:
                    lv, l_bits = semantics._conc_read_reg(regs_c, ops[0], t_arch)
                    if "[" in ops[1]:
                        addr_r = semantics._conc_eval_addr(ops[1], regs_c, ins.rva, ins.size, eff_base, t_arch)
                        rv = mem_c.get(addr_r) if (isinstance(addr_r, int) and 0xC0000 <= addr_r <= 0x120000) else None
                    else:
                        rv, _ = semantics._conc_read_reg(regs_c, ops[1], t_arch)
                        if rv is None:
                            rv = semantics._parse_int_tok(ops[1])
                    d_rf = core._root_fam(ops[0].lower())
                    if d_rf:
                        regs_sym.pop(d_rf, None)
                    if isinstance(lv, int) and isinstance(rv, int):
                        b_mask = (1 << l_bits) - 1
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
                            res_v = (lv << (rv & 0x3F)) & b_mask
                        elif mn == "shr":
                            res_v = (lv & b_mask) >> (rv & 0x3F)
                        elif mn == "sar":
                            s_bit = 1 << (l_bits - 1)
                            signed_lv = (lv - (1 << l_bits)) if (lv & s_bit) else lv
                            res_v = (signed_lv >> (rv & 0x3F)) & b_mask
                        elif mn == "rol":
                            res_v = semantics._rol(lv, rv, l_bits)
                        else:
                            res_v = semantics._ror(lv, rv, l_bits)
                        semantics._conc_write_reg(regs_c, ops[0], res_v, t_arch)
                    else:
                        semantics._conc_write_reg(regs_c, ops[0], None, t_arch)
            elif mn in ("not", "neg", "inc", "dec", "bswap") and len(ops) == 1:
                if "[" in ops[0]:
                    addr = semantics._conc_eval_addr(ops[0], regs_c, ins.rva, ins.size, eff_base, t_arch)
                    if isinstance(addr, int) and 0xC0000 <= addr <= 0x120000:
                        if isinstance(mem_c.get(addr), int):
                            cur_m = int(mem_c[addr])  # type: ignore[arg-type]
                            w_m = 32 if "dword" in ops[0].lower() else full_bits
                            m_mask = (1 << w_m) - 1
                            sub_m = (~cur_m if mn == "not" else (-cur_m if mn == "neg" else (cur_m + 1 if mn == "inc" else cur_m - 1))) & m_mask
                            mem_c[addr] = (cur_m & ~m_mask) | sub_m
                        else:
                            mem_c[addr] = None
                else:
                    lv, l_bits = semantics._conc_read_reg(regs_c, ops[0], t_arch)
                    d_rf = core._root_fam(ops[0].lower())
                    if d_rf:
                        regs_sym.pop(d_rf, None)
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
                        semantics._conc_write_reg(regs_c, ops[0], res_v, t_arch)
                    else:
                        semantics._conc_write_reg(regs_c, ops[0], None, t_arch)

        # If `VJMP` rotated VM registers, refresh `(pcode_rf, vsp_rf, crypt_rf)` dynamically
        if h_arch == "VJMP":
            for r_cand, v_cand in regs_c.items():
                if r_cand != "esp" and isinstance(v_cand, int) and 0xC0000 <= v_cand <= 0x120000:
                    vsp_rf = r_cand
                    break
            c_chain = lift.cryptor
            if c_chain.get("vip_reg"):
                pcode_rf = c_chain["vip_reg"]
            if c_chain.get("crypt_reg"):
                crypt_rf = c_chain["crypt_reg"]

        vip_after: int | None = None
        if pcode_rf and isinstance(regs_c.get(pcode_rf), int):
            vip_after = _va_to_rva(int(regs_c[pcode_rf]), eff_base, sample)  # type: ignore[arg-type]
        crypt_after = int(regs_c[crypt_rf]) if (crypt_rf and isinstance(regs_c.get(crypt_rf), int)) else None  # type: ignore[arg-type]

        if step == 0 and entry_prof.get("initial_vip_rva") and vip_after is not None:
            init_vip = int(entry_prof["initial_vip_rva"], 16)
            consumed = abs(vip_after - init_vip)
        elif vip_before is not None and vip_after is not None:
            consumed = abs(vip_after - vip_before)
        else:
            consumed = 0

        next_rva = _va_to_rva(next_va, eff_base, sample) if isinstance(next_va, int) else None

        hist[h_arch] += 1
        instructions.append(
            VmInstruction(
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
            )
        )

        if h_arch == "VM_EXIT":
            stop_reason = "vm_exit"
            break
        if h_arch == "VSYSCALL" and next_rva is None:
            stop_reason = "wow64_heavens_gate_or_syscall_transition"
            break
        if next_va is None or (pcode_rf and regs_c.get(pcode_rf) is None):
            stop_reason = "indirect_or_vjcc_branch" if step > 0 else "unresolved_entry_dispatch"
            break
        if next_rva is None:
            stop_reason = "indirect_or_vjcc_branch" if vip_loaded_from_vsp else f"target_outside_image:0x{next_va:X}"
            break

        state_sig = (next_rva, vip_after, crypt_after)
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
    )
    return report.to_dict()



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
