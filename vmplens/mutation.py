"""Read-Only Mutation-Only (Native/Hybrid x86 & x64 Function) Deobfuscation Pipeline (P2-B).

Recovers, cleans, lifts to SSA ``VirFunction``, algebraically simplifies (via SiMBA &
SCCP opaque-predicate folding), and emits structured Pseudo-C for non-virtualized
VMProtect "Mutation" / hybrid x86 & x64 functions in ``.text`` or ``.vmp*`` sections:

  1. **CFG & Mutated Trampoline Recovery (`recover_mutated_cfg`)**:
     - Worklist instruction discovery from ``at_rva`` across ``.text`` and ``.vmp*``
     - Folds ``push imm_va; [non-stack junk]; ret`` pseudo-jumps, M4 ``roUseAsJmp``
       (``call $+5; ...; add [esp/rsp], delta; ret`` & ``call -> pop; lea; jmp``),
       and ``call $+5; pop reg`` / ``get_pc_thunk`` PIC base thunks
     - Penetrates VMP inline import stubs (``CALL_STUB``, ``PREFIX_SPLIT_CALL_STUB``,
       ``TAIL_JMP_STUB``, ``DATA_MOV_STUB``) via ``semantics.resolve_stub_chain`` and
       skips proven ``1..4`` fake trailer bytes (e.g. ``0xC3``)
     - Splits blocks accurately at all conditional branch targets, fallthroughs, and
       loop backedge headers, then collapses single-predecessor ``jmp`` spaghetti chains.
  2. **Cross-Block Liveness & Junk Stripping**:
     - Applies ``semantics.chain_liveness`` across merged linear chains to strip
       ``SELF_NOP``, overwritten ``DEAD_WRITE`` mutations, and ``DEAD_FLAG`` noise.
  3. **Native x86/x64 -> ``optimizer.VirFunction`` SSA Lifting (`lift_mutated_cfg_to_vir`)**:
     - Lifts surviving GPRs, sub-registers, stack arguments, local frame variables,
       memory ``LOAD``/``STORE``, ``lea``, ALU/shift/rotate/sign-extend ops, ``cmovcc``,
       ``setcc``, ``CALL_EXT`` / ``CALL_VMT``, and all 10 relational ``jcc`` terminators
       (``==, !=, <u, <=u, >u, >=u, <s, <=s, >s, >=s``) into multi-block ``VirFunction``.
  4. **6-Pass SSA Optimization & Opaque-Predicate Elimination (`deobfuscate_mutated_function`)**:
     - Runs ``optimizer.optimize_vir`` (SSA ``PHI`` promotion, SiMBA MBA simplification,
       SCCP opaque-branch folding & dead-arm pruning, store forwarding, ADCE, and
       ``if/else``/``while`` structuring) and renders C via ``codegen.emit_pseudo_c``.

Strictly read-only offline analysis: never patches or modifies binaries on disk.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
import heapq
import inspect
from pathlib import Path
import struct
import time
from typing import Any

import capstone
from capstone import x86 as cs_x86
import lief

from . import codegen, core, namer, native_disasm, optimizer, profiles, semantics, xrefs


# ---------------------------------------------------------------------------
# x86 / x64 Register & Condition-Code Tables
# ---------------------------------------------------------------------------
# Maps lowercase register token -> (root_reg_32, root_reg_64, bit_width, is_high_byte)
_REG_INFO: dict[str, tuple[str, str, int, bool]] = {
    "rax": ("eax", "rax", 64, False), "eax": ("eax", "rax", 32, False), "ax": ("eax", "rax", 16, False), "al": ("eax", "rax", 8, False), "ah": ("eax", "rax", 8, True),
    "rbx": ("ebx", "rbx", 64, False), "ebx": ("ebx", "rbx", 32, False), "bx": ("ebx", "rbx", 16, False), "bl": ("ebx", "rbx", 8, False), "bh": ("ebx", "rbx", 8, True),
    "rcx": ("ecx", "rcx", 64, False), "ecx": ("ecx", "rcx", 32, False), "cx": ("ecx", "rcx", 16, False), "cl": ("ecx", "rcx", 8, False), "ch": ("ecx", "rcx", 8, True),
    "rdx": ("edx", "rdx", 64, False), "edx": ("edx", "rdx", 32, False), "dx": ("edx", "rdx", 16, False), "dl": ("edx", "rdx", 8, False), "dh": ("edx", "rdx", 8, True),
    "rsi": ("esi", "rsi", 64, False), "esi": ("esi", "rsi", 32, False), "si": ("esi", "rsi", 16, False), "sil": ("esi", "rsi", 8, False),
    "rdi": ("edi", "rdi", 64, False), "edi": ("edi", "rdi", 32, False), "di": ("edi", "rdi", 16, False), "dil": ("edi", "rdi", 8, False),
    "rbp": ("ebp", "rbp", 64, False), "ebp": ("ebp", "rbp", 32, False), "bp": ("ebp", "rbp", 16, False), "bpl": ("ebp", "rbp", 8, False),
    "rsp": ("esp", "rsp", 64, False), "esp": ("esp", "rsp", 32, False), "sp": ("esp", "rsp", 16, False), "spl": ("esp", "rsp", 8, False),
    "r8": ("r8", "r8", 64, False), "r8d": ("r8", "r8", 32, False), "r8w": ("r8", "r8", 16, False), "r8b": ("r8", "r8", 8, False),
    "r9": ("r9", "r9", 64, False), "r9d": ("r9", "r9", 32, False), "r9w": ("r9", "r9", 16, False), "r9b": ("r9", "r9", 8, False),
    "r10": ("r10", "r10", 64, False), "r10d": ("r10", "r10", 32, False), "r10w": ("r10", "r10", 16, False), "r10b": ("r10", "r10", 8, False),
    "r11": ("r11", "r11", 64, False), "r11d": ("r11", "r11", 32, False), "r11w": ("r11", "r11", 16, False), "r11b": ("r11", "r11", 8, False),
    "r12": ("r12", "r12", 64, False), "r12d": ("r12", "r12", 32, False), "r12w": ("r12", "r12", 16, False), "r12b": ("r12", "r12", 8, False),
    "r13": ("r13", "r13", 64, False), "r13d": ("r13", "r13", 32, False), "r13w": ("r13", "r13", 16, False), "r13b": ("r13", "r13", 8, False),
    "r14": ("r14", "r14", 64, False), "r14d": ("r14", "r14", 32, False), "r14w": ("r14", "r14", 16, False), "r14b": ("r14", "r14", 8, False),
    "r15": ("r15", "r15", 64, False), "r15d": ("r15", "r15", 32, False), "r15w": ("r15", "r15", 16, False), "r15b": ("r15", "r15", 8, False),
}

_GPRS_X86: tuple[str, ...] = ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp")
_GPRS_X64: tuple[str, ...] = (
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
)

_CC_TO_REL_OP: dict[str, str] = {
    "e": "==", "z": "==",
    "ne": "!=", "nz": "!=",
    "b": "<u", "c": "<u", "nae": "<u",
    "be": "<=u", "na": "<=u",
    "a": ">u", "nbe": ">u",
    "ae": ">=u", "nb": ">=u", "nc": ">=u",
    "l": "<s", "nge": "<s",
    "le": "<=s", "ng": "<=s",
    "g": ">s", "nle": ">s",
    "ge": ">=s", "nl": ">=s",
}

_NON_EXEC_SEC_NAMES: frozenset[str] = frozenset({
    ".rdata", ".data", ".rodata", ".rsrc", ".reloc", ".idata", ".edata", ".pdata", ".tls", ".bss",
})

# Common Win32 x86 stdcall argument counts (popped by callee when `StubResolution.ret_pop_bytes == 0`)
_KNOWN_WIN32_STDCALL_ARGC: dict[str, int] = {
    "getlasterror": 0, "setlasterror": 1, "getcurrentprocessid": 0, "getcurrentthreadid": 0,
    "gettickcount": 0, "isdebuggerpresent": 0, "exitprocess": 1, "sleep": 1,
    "loadlibrarya": 1, "loadlibraryw": 1, "getmodulehandlea": 1, "getmodulehandlew": 1,
    "closehandle": 1, "virtualfree": 3, "virtualalloc": 4, "virtualprotect": 4,
    "heapalloc": 3, "heapfree": 3, "readfile": 5, "writefile": 5,
    "createfilea": 7, "createfilew": 7, "deviceiocontrol": 8,
    "lstrlena": 1, "lstrlenw": 1, "lstrcmpa": 2, "lstrcmpw": 2, "lstrcmpia": 2, "lstrcmpiw": 2,
    "lstrcpya": 2, "lstrcpyw": 2, "multibytetowidechar": 6, "widechartomultibyte": 8,
}


def _canon_reg(name: str, is_64: bool) -> tuple[str, int, bool] | None:
    info = _REG_INFO.get(name.strip().lower())
    if info is None:
        return None
    r32, r64, bits, is_hi = info
    return (r64 if is_64 else r32, bits, is_hi)


def _is_code_rva(sample: core.SampleIdentity, rva: int) -> bool:
    if not (0 < rva < sample.size_of_image):
        return False
    sec = sample.section_of(rva)
    if sec is None:
        return False
    if sec.name_is_anomalous:
        return True
    return sec.name.lower() not in _NON_EXEC_SEC_NAMES


def _va_to_rva(va: int, eff_base: int, sample: core.SampleIdentity) -> int | None:
    if eff_base <= va < eff_base + sample.size_of_image:
        return va - eff_base
    if sample.base <= va < sample.base + sample.size_of_image:
        return va - sample.base
    return None


@dataclass
class _MutInsn:
    rva: int
    size: int
    next_rva: int
    mn: str
    op_str: str
    cs_insn: capstone.CsInsn | None = None
    synth_kind: str = ""  # "", "ext_call", "vm_call", "tail_ext_call", "tail_vm_call", "data_mov", "pseudo_jmp", "vmt_call"
    synth_data: dict[str, Any] = field(default_factory=dict)
    flow_kind: str = "step"  # "step", "jmp", "jcc", "ret", "trap"
    targets: tuple[int, ...] = ()
    comment: str = ""

    def to_core_insn(self) -> core.Insn:
        if self.synth_kind == "data_mov":
            d_reg = str(self.synth_data.get("dest_reg") or "eax")
            imm_v = int(self.synth_data.get("imm_val") or 0)
            return core.Insn(va=self.rva, size=self.size, mn="mov", ops=f"{d_reg}, 0x{imm_v:X}")
        if self.synth_kind in ("ext_call", "vm_call", "vmt_call"):
            return core.Insn(va=self.rva, size=self.size, mn="call", ops=self.op_str or "0x0")
        if self.synth_kind in ("tail_ext_call", "tail_vm_call"):
            return core.Insn(va=self.rva, size=self.size, mn="ret", ops="")
        if self.synth_kind == "pseudo_jmp":
            tgt = self.targets[0] if self.targets else 0
            return core.Insn(va=self.rva, size=self.size, mn="jmp", ops=f"0x{tgt:X}")
        return core.Insn(va=self.rva, size=self.size, mn=self.mn, ops=self.op_str)


@dataclass
class _MutBlock:
    block_id: str
    start_rva: int
    raw_insns: list[_MutInsn] = field(default_factory=list)
    clean_insns: list[_MutInsn] = field(default_factory=list)
    flow_kind: str = "ret"  # "jmp", "jcc", "switch", "ret", "trap"
    jcc_mn: str = ""
    succ_ids: list[str] = field(default_factory=list)
    preds: list[str] = field(default_factory=list)
    switch_info: dict[str, Any] | None = None


def _detect_pic_get_pc_thunk(
    image: core.ImagePort,
    tgt_rva: int,
    cs_engine: capstone.Cs,
    is_64: bool,
) -> str | None:
    """Detect `mov <reg>, [esp/rsp]; ret` out-of-line PIC base-pointer thunk."""
    raw = image.read(tgt_rva, 12)
    if not raw or len(raw) < 4:
        return None
    ins_list = list(cs_engine.disasm(raw, tgt_rva, count=2))
    if len(ins_list) != 2:
        return None
    i0, i1 = ins_list[0], ins_list[1]
    if i0.mnemonic.lower() != "mov" or i1.mnemonic.lower() != "ret" or i1.op_str.strip():
        return None
    if len(i0.operands) != 2:
        return None
    op0, op1 = i0.operands[0], i0.operands[1]
    if op0.type != cs_x86.X86_OP_REG or op1.type != cs_x86.X86_OP_MEM:
        return None
    if op1.mem.index != 0 or op1.mem.disp != 0 or op1.mem.base == 0:
        return None
    base_nm = i0.reg_name(op1.mem.base).lower()
    if base_nm not in ("esp", "rsp"):
        return None
    return i0.reg_name(op0.reg).lower()


def _insn_touches_sp(cs_ins: capstone.CsInsn) -> bool:
    mn = cs_ins.mnemonic.lower()
    if mn in ("push", "pop", "pushf", "pushfd", "pushfq", "popf", "popfd", "popfq", "call", "ret", "retn", "leave", "enter"):
        return True
    if mn.startswith("j") or mn.startswith("loop") or mn in ("int", "int3", "ud2", "syscall", "sysenter"):
        return True
    op_low = cs_ins.op_str.lower()
    return any(tok in op_low for tok in ("esp", "rsp", "sp", "spl"))


def _try_resolve_jump_table(
    pc: int,
    jmp_cs: capstone.CsInsn,
    insn_by_rva: dict[int, _MutInsn],
    image: core.ImagePort,
    sample: core.SampleIdentity,
    eff_base: int,
    is_64: bool,
    vm_enter_set: set[int],
) -> dict[str, Any] | None:
    """Statically resolve bounded x86 absolute and x64 RIP/image-relative switch jump tables."""
    if len(jmp_cs.operands) != 1:
        return None
    mask = 0xFFFFFFFFFFFFFFFF if is_64 else 0xFFFFFFFF
    word_bits = 64 if is_64 else 32

    # Build reverse CFG edges across already-decoded instructions to trace up to 16 steps back from `pc`
    preds_of: dict[int, list[tuple[int, str]]] = {}
    for mi in insn_by_rva.values():
        if mi.flow_kind == "step":
            preds_of.setdefault(mi.next_rva, []).append((mi.rva, "step"))
        elif mi.flow_kind == "jmp" and mi.targets:
            preds_of.setdefault(mi.targets[0], []).append((mi.rva, "jmp"))
        elif mi.flow_kind == "jcc" and len(mi.targets) == 2:
            preds_of.setdefault(mi.targets[0], []).append((mi.rva, "jcc_taken"))
            preds_of.setdefault(mi.targets[1], []).append((mi.rva, "jcc_fall"))

    rev_steps: list[tuple[_MutInsn, str, int]] = []
    cur_r = pc
    visited_r: set[int] = {pc}
    for _ in range(16):
        cands = [(sr, ek) for sr, ek in preds_of.get(cur_r, []) if sr not in visited_r and sr in insn_by_rva]
        if not cands:
            break
        # Prefer `step` / `jcc_*` edges with `sr < cur_r`, else first available predecessor
        cands.sort(key=lambda pair: (0 if pair[1].startswith(("step", "jcc")) else 1, 0 if pair[0] < cur_r else 1, abs(cur_r - pair[0])))
        best_sr, best_ek = cands[0]
        visited_r.add(best_sr)
        rev_steps.append((insn_by_rva[best_sr], best_ek, cur_r))
        cur_r = best_sr
    trace = list(reversed(rev_steps))

    # Mini-symbolic register lattice:
    # - ("const", int_va)
    # - ("var", root_reg, delta_int, width_bits, actual_reg_name)
    # - ("idx1", orig_var_tuple, byte_table_va, def_rva)
    # - ("tbl_load", idx_tuple, table_va, scale_bytes, is_signed, capture_rva, load_rva)
    # - ("tbl_target", idx_tuple, table_va, scale_bytes, is_signed, base_add_va, capture_rva, rva_set_tuple)
    reg_env: dict[str, tuple[Any, ...]] = {}

    def _root_and_bits(reg_nm: str) -> tuple[str, int] | None:
        ci = _canon_reg(reg_nm, is_64)
        if ci is None:
            return None
        return (ci[0], ci[1])

    def _get_reg(reg_nm: str) -> tuple[Any, ...]:
        rb = _root_and_bits(reg_nm)
        if rb is None:
            return ("unknown",)
        root_r, b_w = rb
        if root_r in reg_env:
            st = reg_env[root_r]
            if st[0] == "var" and b_w < st[3]:
                return ("var", st[1], st[2], b_w, reg_nm.lower())
            return st
        return ("var", root_r, 0, b_w, reg_nm.lower())

    def _set_reg(reg_nm: str, val: tuple[Any, ...]) -> None:
        rb = _root_and_bits(reg_nm)
        if rb is not None:
            reg_env[rb[0]] = val

    def _resolve_jmp_redirect(rva_t: int) -> int:
        seen_j: set[int] = set()
        cur_t = rva_t
        while cur_t in insn_by_rva and cur_t not in seen_j:
            seen_j.add(cur_t)
            mj = insn_by_rva[cur_t]
            if mj.flow_kind == "jmp" and mj.targets and len(mj.op_str) > 0 and mj.mn == "jmp":
                # Only follow trivial single-insn jump trampolines (`jmp def_rva`)
                cur_t = mj.targets[0]
            else:
                break
        return cur_t

    _STACK_REGS = frozenset({"esp", "rsp", "ebp", "rbp", "sp", "bp"})

    def _parse_table_mem(
        cs_i: capstone.CsInsn,
        mem: Any,
        insn_rva: int,
        insn_next_rva: int,
    ) -> tuple[tuple[Any, ...], int, int] | None:
        """Parse `[base + idx * scale + disp]` into `(idx_state, table_va, scale)`."""
        scale = int(mem.scale or 1)
        disp = int(mem.disp or 0)
        base_nm = cs_i.reg_name(mem.base).lower() if mem.base != 0 else ""
        idx_nm = cs_i.reg_name(mem.index).lower() if mem.index != 0 else ""
        if base_nm in _STACK_REGS or idx_nm in _STACK_REGS:
            return None

        base_va = 0
        idx_st: tuple[Any, ...] | None = None
        if base_nm == "rip":
            base_va = (eff_base + insn_next_rva) & mask
        elif base_nm:
            bst = _get_reg(base_nm)
            if bst[0] == "const":
                base_va = int(bst[1])
            elif scale == 1 and not idx_nm and bst[0] in ("var", "idx1"):
                idx_st = bst
            else:
                return None

        if idx_nm:
            ist = _get_reg(idx_nm)
            if ist[0] in ("var", "idx1"):
                idx_st = ist
            elif scale == 1 and ist[0] == "const" and idx_st is not None:
                base_va = (base_va + int(ist[1])) & mask
            else:
                return None

        if idx_st is None:
            return None
        table_va = (base_va + disp) & mask
        return (idx_st, table_va, scale)

    # Bounds constraints keyed by `root_reg`: `{"min": int, "max": int | None, "default_rva": int | None}`
    bounds_by_root: dict[str, dict[str, Any]] = {}
    last_cmp: tuple[tuple[Any, ...], int, int] | None = None

    for mi, edge_k, _nxt_r in trace:
        if mi.synth_kind == "data_mov":
            d_reg = str(mi.synth_data.get("dest_reg") or "")
            imm_v = int(mi.synth_data.get("imm_val") or 0) & mask
            if d_reg:
                _set_reg(d_reg, ("const", imm_v))
            continue

        cs_i = mi.cs_insn
        if cs_i is None:
            if mi.synth_kind in ("ext_call", "vm_call", "vmt_call"):
                reg_env.clear()
                last_cmp = None
            continue

        mn = mi.mn
        ops = cs_i.operands

        if mi.flow_kind == "jcc" and len(mi.targets) == 2 and last_cmp is not None:
            cmp_st, cmp_imm, cmp_w = last_cmp
            if cmp_st[0] == "var":
                root_c, delta_c = str(cmp_st[1]), int(cmp_st[2])
                c_mask = (1 << cmp_w) - 1
                u_imm = cmp_imm & c_mask
                # Convert signed 32-bit bias like `0xFFFFFFF6` (-10) to signed int
                if delta_c >= (1 << (cmp_w - 1)):
                    delta_c -= (1 << cmp_w)
                taken_r, fall_r = mi.targets[0], mi.targets[1]
                cc = mn[1:].lower()
                b_rec = bounds_by_root.setdefault(root_c, {"min": -delta_c, "max": None, "default_rva": None})
                if edge_k == "jcc_fall":
                    def_cand = _resolve_jmp_redirect(taken_r)
                    if cc in ("a", "nbe"):  # fallthrough means `val + delta <= u_imm`
                        b_rec["min"] = max(b_rec["min"], -delta_c)
                        b_rec["max"] = u_imm - delta_c if b_rec["max"] is None else min(b_rec["max"], u_imm - delta_c)
                        b_rec["default_rva"] = def_cand
                    elif cc in ("ae", "nb", "nc") and u_imm >= 1:  # fallthrough means `val + delta < u_imm`
                        b_rec["min"] = max(b_rec["min"], -delta_c)
                        b_rec["max"] = (u_imm - 1) - delta_c if b_rec["max"] is None else min(b_rec["max"], (u_imm - 1) - delta_c)
                        b_rec["default_rva"] = def_cand
                    elif cc in ("b", "nae", "c"):  # fallthrough means `val + delta >= u_imm`
                        b_rec["min"] = max(b_rec["min"], u_imm - delta_c)
                        if b_rec["default_rva"] is None:
                            b_rec["default_rva"] = def_cand
                    elif cc in ("be", "na"):  # fallthrough means `val + delta > u_imm`
                        b_rec["min"] = max(b_rec["min"], (u_imm + 1) - delta_c)
                        if b_rec["default_rva"] is None:
                            b_rec["default_rva"] = def_cand
                elif edge_k == "jcc_taken":
                    def_cand = _resolve_jmp_redirect(fall_r)
                    if cc in ("be", "na"):  # taken means `val + delta <= u_imm`
                        b_rec["min"] = max(b_rec["min"], -delta_c)
                        b_rec["max"] = u_imm - delta_c if b_rec["max"] is None else min(b_rec["max"], u_imm - delta_c)
                        b_rec["default_rva"] = def_cand
                    elif cc in ("b", "nae", "c") and u_imm >= 1:  # taken means `val + delta < u_imm`
                        b_rec["min"] = max(b_rec["min"], -delta_c)
                        b_rec["max"] = (u_imm - 1) - delta_c if b_rec["max"] is None else min(b_rec["max"], (u_imm - 1) - delta_c)
                        b_rec["default_rva"] = def_cand
                    elif cc in ("ae", "nb", "nc"):
                        b_rec["min"] = max(b_rec["min"], u_imm - delta_c)
                        if b_rec["default_rva"] is None:
                            b_rec["default_rva"] = def_cand
                    elif cc in ("a", "nbe"):
                        b_rec["min"] = max(b_rec["min"], (u_imm + 1) - delta_c)
                        if b_rec["default_rva"] is None:
                            b_rec["default_rva"] = def_cand
            continue

        if mn == "cmp" and len(ops) == 2 and ops[0].type == cs_x86.X86_OP_REG and ops[1].type == cs_x86.X86_OP_IMM:
            r_nm = cs_i.reg_name(ops[0].reg).lower()
            rb = _root_and_bits(r_nm)
            c_bits = rb[1] if rb else word_bits
            last_cmp = (_get_reg(r_nm), int(ops[1].imm), c_bits)
            continue

        if mn == "lea" and len(ops) == 2 and ops[0].type == cs_x86.X86_OP_REG and ops[1].type == cs_x86.X86_OP_MEM:
            dst_nm = cs_i.reg_name(ops[0].reg).lower()
            dst_rb = _root_and_bits(dst_nm)
            d_bits = dst_rb[1] if dst_rb else word_bits
            mem = ops[1].mem
            b_nm = cs_i.reg_name(mem.base).lower() if mem.base != 0 else ""
            i_nm = cs_i.reg_name(mem.index).lower() if mem.index != 0 else ""
            disp = int(mem.disp or 0)
            if b_nm == "rip" and not i_nm:
                _set_reg(dst_nm, ("const", (eff_base + mi.next_rva + disp) & mask))
            elif b_nm and not i_nm:
                bst = _get_reg(b_nm)
                if bst[0] == "const":
                    _set_reg(dst_nm, ("const", (int(bst[1]) + disp) & mask))
                elif bst[0] == "var":
                    _set_reg(dst_nm, ("var", bst[1], int(bst[2]) + disp, min(d_bits, int(bst[3])), dst_nm))
                else:
                    _set_reg(dst_nm, ("unknown",))
            elif b_nm and i_nm and int(mem.scale or 1) == 1 and disp == 0:
                bst, ist = _get_reg(b_nm), _get_reg(i_nm)
                if bst[0] == "tbl_load" and ist[0] == "const":
                    _set_reg(dst_nm, ("tbl_target", bst[1], bst[2], bst[3], bst[4], int(ist[1]), bst[5], (bst[6], mi.rva)))
                elif ist[0] == "tbl_load" and bst[0] == "const":
                    _set_reg(dst_nm, ("tbl_target", ist[1], ist[2], ist[3], ist[4], int(bst[1]), ist[5], (ist[6], mi.rva)))
                else:
                    _set_reg(dst_nm, ("unknown",))
            else:
                _set_reg(dst_nm, ("unknown",))
            continue

        if mn in ("mov", "movabs", "movzx", "movsx", "movsxd") and len(ops) == 2 and ops[0].type == cs_x86.X86_OP_REG:
            dst_nm = cs_i.reg_name(ops[0].reg).lower()
            dst_rb = _root_and_bits(dst_nm)
            d_bits = dst_rb[1] if dst_rb else word_bits
            if ops[1].type == cs_x86.X86_OP_IMM:
                _set_reg(dst_nm, ("const", int(ops[1].imm) & mask))
            elif ops[1].type == cs_x86.X86_OP_REG:
                src_nm = cs_i.reg_name(ops[1].reg).lower()
                src_rb = _root_and_bits(src_nm)
                s_bits = src_rb[1] if src_rb else d_bits
                sst = _get_reg(src_nm)
                if sst[0] == "var":
                    _set_reg(dst_nm, ("var", sst[1], sst[2], min(s_bits, int(sst[3])), dst_nm))
                else:
                    _set_reg(dst_nm, sst)
            elif ops[1].type == cs_x86.X86_OP_MEM:
                mem_sz = int(ops[1].size or (4 if not is_64 else 8))
                parsed_m = _parse_table_mem(cs_i, ops[1].mem, mi.rva, mi.next_rva)
                matched_tbl = False
                if parsed_m is not None:
                    idx_st, tbl_va, sc = parsed_m
                    if mem_sz == 1 and sc == 1 and idx_st[0] == "var":
                        _set_reg(dst_nm, ("idx1", idx_st, tbl_va, mi.rva))
                        matched_tbl = True
                    elif mem_sz in (4, 8) and sc == mem_sz:
                        is_sx = mn in ("movsx", "movsxd")
                        cap_rva = int(idx_st[3]) if idx_st[0] == "idx1" else mi.rva
                        _set_reg(dst_nm, ("tbl_load", idx_st, tbl_va, sc, is_sx, cap_rva, mi.rva))
                        matched_tbl = True
                if not matched_tbl and dst_rb is not None:
                    # Fresh load (e.g. `mov eax, [esp+4]` loading switch scrutinee into `eax`) resets `dst_nm` to fresh var!
                    _set_reg(dst_nm, ("var", dst_rb[0], 0, d_bits, dst_nm))
                    bounds_by_root.pop(dst_rb[0], None)
            continue

        if mn in ("add", "sub") and len(ops) == 2 and ops[0].type == cs_x86.X86_OP_REG:
            dst_nm = cs_i.reg_name(ops[0].reg).lower()
            dst_rb = _root_and_bits(dst_nm)
            d_bits = dst_rb[1] if dst_rb else word_bits
            dst_st = _get_reg(dst_nm)
            if ops[1].type == cs_x86.X86_OP_IMM and dst_st[0] == "var":
                imm_d = int(ops[1].imm)
                if imm_d >= (1 << (d_bits - 1)):
                    imm_d -= (1 << d_bits)
                step_d = imm_d if mn == "add" else -imm_d
                new_st = ("var", dst_st[1], int(dst_st[2]) + step_d, min(d_bits, int(dst_st[3])), dst_nm)
                _set_reg(dst_nm, new_st)
                if mn == "sub":
                    last_cmp = (dst_st, int(ops[1].imm), d_bits)
                continue
            if mn == "add" and ops[1].type == cs_x86.X86_OP_REG:
                rhs_st = _get_reg(cs_i.reg_name(ops[1].reg).lower())
                if dst_st[0] == "tbl_load" and rhs_st[0] == "const":
                    _set_reg(
                        dst_nm,
                        ("tbl_target", dst_st[1], dst_st[2], dst_st[3], dst_st[4], int(rhs_st[1]), dst_st[5], (dst_st[6], mi.rva)),
                    )
                    continue
                if dst_st[0] == "const" and rhs_st[0] == "tbl_load":
                    _set_reg(
                        dst_nm,
                        ("tbl_target", rhs_st[1], rhs_st[2], rhs_st[3], rhs_st[4], int(dst_st[1]), rhs_st[5], (rhs_st[6], mi.rva)),
                    )
                    continue
            _set_reg(dst_nm, ("unknown",))
            continue

        if mn == "and" and len(ops) == 2 and ops[0].type == cs_x86.X86_OP_REG and ops[1].type == cs_x86.X86_OP_IMM:
            # e.g. `and eax, 0xFFFFFFFF` / `and ecx, 0x3` bitmask Switch Bounds!!
            dst_nm = cs_i.reg_name(ops[0].reg).lower()
            dst_st = _get_reg(dst_nm)
            imm_m = int(ops[1].imm) & mask
            if dst_st[0] == "var":
                if imm_m == 0xFFFFFFFF:
                    _set_reg(dst_nm, ("var", dst_st[1], dst_st[2], min(32, int(dst_st[3])), dst_nm))
                    continue
                if 1 <= imm_m <= 255 and (imm_m & (imm_m + 1)) == 0 and int(dst_st[2]) == 0:
                    # Power-of-2 mask `and reg, 0x7` bounds `reg` to `0..7` with no default branch needed
                    root_c = str(dst_st[1])
                    b_rec = bounds_by_root.setdefault(root_c, {"min": 0, "max": imm_m, "default_rva": None})
                    b_rec["min"] = 0
                    b_rec["max"] = imm_m if b_rec["max"] is None else min(b_rec["max"], imm_m)
                    continue

        # Any other instruction overwriting a register invalidates its symbolic value
        if ops and ops[0].type == cs_x86.X86_OP_REG and mn not in ("test", "push"):
            _set_reg(cs_i.reg_name(ops[0].reg).lower(), ("unknown",))

    # Inspect the indirect `jmp` operand at `pc`
    jmp_op = jmp_cs.operands[0]
    target_desc: tuple[Any, ...] | None = None
    if jmp_op.type == cs_x86.X86_OP_MEM:
        pm = _parse_table_mem(jmp_cs, jmp_op.mem, pc, pc + jmp_cs.size)
        if pm is not None and pm[2] in (4, 8):
            idx_st_j, tbl_va_j, sc_j = pm
            cap_r = int(idx_st_j[3]) if idx_st_j[0] == "idx1" else pc
            disp_set = (int(idx_st_j[3]),) if idx_st_j[0] == "idx1" else ()
            target_desc = ("tbl_target", idx_st_j, tbl_va_j, sc_j, False, 0, cap_r, disp_set)
    elif jmp_op.type == cs_x86.X86_OP_REG:
        rst = _get_reg(jmp_cs.reg_name(jmp_op.reg).lower())
        if rst[0] == "tbl_target":
            target_desc = rst
        elif rst[0] == "tbl_load":
            extra_d = (int(rst[1][3]), int(rst[6])) if rst[1][0] == "idx1" else (int(rst[6]),)
            target_desc = ("tbl_target", rst[1], rst[2], rst[3], rst[4], 0, rst[5], extra_d)

    if target_desc is None:
        return None

    _, idx_st_f, table_va, entry_sz, is_signed_off, add_base_va, capture_rva, disp_rvas_raw = target_desc
    disp_rvas = set(int(x) for x in disp_rvas_raw)
    byte_tbl_rva: int | None = None
    if idx_st_f[0] == "idx1":
        disp_rvas.add(int(idx_st_f[3]))
        byte_tbl_rva = _va_to_rva(int(idx_st_f[2]), eff_base, sample)
        if byte_tbl_rva is None:
            return None
        var_st = idx_st_f[1]
    elif idx_st_f[0] == "var":
        var_st = idx_st_f
    else:
        return None

    _, root_reg, idx_delta, idx_bits, actual_reg = var_st
    b_info = bounds_by_root.get(str(root_reg))
    if b_info is None or b_info.get("max") is None:
        return None

    v_min = int(b_info["min"])
    v_max = int(b_info["max"])
    i_min = v_min + int(idx_delta)
    i_max = v_max + int(idx_delta)
    num_cases = i_max - i_min + 1
    if i_min < 0 or num_cases < 2 or num_cases > 256:
        return None

    table_rva = _va_to_rva(int(table_va), eff_base, sample)
    if table_rva is None:
        return None

    cases_out: list[tuple[int, int]] = []
    for i_idx in range(i_min, i_max + 1):
        case_val = i_idx - int(idx_delta)
        if byte_tbl_rva is not None:
            b_raw = image.read(byte_tbl_rva + i_idx, 1)
            if not b_raw or len(b_raw) != 1:
                return None
            slot_idx = b_raw[0]
        else:
            slot_idx = i_idx

        ent_rva = table_rva + slot_idx * int(entry_sz)
        if not (0 <= ent_rva < sample.size_of_image):
            return None
        ent_bytes = image.read(ent_rva, int(entry_sz))
        if not ent_bytes or len(ent_bytes) != int(entry_sz):
            return None
        if int(entry_sz) == 8:
            raw_val = struct.unpack_from("<q" if is_signed_off else "<Q", ent_bytes, 0)[0]
        else:
            # On x64 `add rax, rbase` with RVA or signed PIC table offset: `<i` handles negative PIC offsets
            # while positive ImageBase RVAs (< 2GB PE SizeOfImage) are identical under `<i` and `<I`!
            fmt = "<i" if (is_signed_off or (is_64 and add_base_va != 0)) else "<I"
            raw_val = struct.unpack_from(fmt, ent_bytes, 0)[0]

        tgt_va = (int(add_base_va) + raw_val) & mask if add_base_va != 0 else (raw_val & mask)
        tgt_rva = _va_to_rva(tgt_va, eff_base, sample)
        if tgt_rva is None or not _is_code_rva(sample, tgt_rva) or tgt_rva in vm_enter_set:
            return None
        cases_out.append((case_val, tgt_rva))

    default_rva = b_info.get("default_rva")
    if default_rva is None:
        # Bitmask-bounded full switch (e.g. `and ecx, 3`): last arm or first arm acts as fallback default
        default_rva = cases_out[-1][1]
    if not _is_code_rva(sample, int(default_rva)) or int(default_rva) in vm_enter_set:
        return None

    # Identify which register holds the live index AT `capture_rva`
    # Note: if `capture_rva` is inside the same block or preceding block, `actual_reg` holds `root_reg + idx_delta`!
    return {
        "scrutinee_reg": str(actual_reg),
        "scrutinee_bits": int(idx_bits),
        "scrutinee_bias": -int(idx_delta),
        "capture_rva": int(capture_rva),
        "dispatch_rvas": sorted(disp_rvas),
        "default_rva": int(default_rva),
        "cases": cases_out,
        "table_rva": int(table_rva),
    }


# ---------------------------------------------------------------------------
# Stage 1 & 2: Mutated CFG Recovery, Trampoline/Stub Folding & Junk Liveness
# ---------------------------------------------------------------------------
def recover_mutated_cfg(
    pe_path: str | Path,
    at_rva: int | str,
    *,
    image_path: str | Path | None = None,
    lab_dir: str | Path | None = None,
    max_insns: int = 800,
    max_blocks: int = 128,
    ctx: core.AnalysisContext | None = None,
    authority: namer.SymbolAuthority | None = None,
) -> dict[str, Any]:
    """Recover basic-block CFG of a native/mutated function, folding trampolines/stubs and stripping junk."""
    if ctx is None:
        ctx = core.build_context(pe_path, image_path, verbose=False)
    sample = ctx.sample
    image = ctx.image
    eff_base = ctx.effective_base
    is_64 = sample.arch is core.Arch.X64
    mask = 0xFFFFFFFFFFFFFFFF if is_64 else 0xFFFFFFFF
    ptr_size = 8 if is_64 else 4

    fn_rva = native_disasm._normalize_rva(at_rva, sample, eff_base)
    if not _is_code_rva(sample, fn_rva):
        raise ValueError(f"at_rva 0x{fn_rva:X} is not inside a valid code/VMP section")

    eff_lab = lab_dir
    mod_json_p = core.find_modules_json(image_path)
    if eff_lab is None and mod_json_p is not None:
        eff_lab = str(mod_json_p.parent)
    if authority is None:
        authority = namer.SymbolAuthority.from_lab_dir(
            eff_lab if eff_lab is not None else sample.path.parent,
            arch=sample.arch,
            host_name=sample.path.name,
        )
        authority.add_search_dir(sample.path.parent, high_priority=True)
        if mod_json_p is not None:
            authority._load_modules_json(mod_json_p)

    static_pe_imports: dict[int, tuple[str, str]] = {}
    if Path(pe_path).is_file():
        try:
            pe_obj = lief.PE.parse(str(pe_path))
            if pe_obj is not None:
                for imp in pe_obj.imports:
                    d_nm = (imp.name or "unknown.dll").lower()
                    for ent in imp.entries:
                        iat_rva = int(ent.iat_address)
                        if iat_rva > 0:
                            static_pe_imports[iat_rva] = (d_nm, ent.name or f"ord_{ent.ordinal}")
        except Exception:
            pass

    prof, _ = profiles.classify_vmp_version(sample, image=image)
    cs_engine = capstone.Cs(
        capstone.CS_ARCH_X86,
        capstone.CS_MODE_64 if is_64 else capstone.CS_MODE_32,
    )
    cs_engine.detail = True

    vm_enter_set = {ve.enter_rva for ve in ctx.vm_enters}
    vm_cs_map: dict[int, tuple[int, int]] = {}
    for vi in ctx.vm_enters:
        for cs_rec in vi.callsites:
            vm_cs_map[cs_rec.callsite_rva] = (vi.enter_rva, cs_rec.pushed_key)
            if cs_rec.bridge_rva is not None:
                vm_cs_map[cs_rec.bridge_rva] = (vi.enter_rva, cs_rec.pushed_key)

    stub_cache: dict[tuple[int, int | None], semantics.StubResolution] = {}
    tramp_cache: dict[int, tuple[int, int, int, str] | None] = {}

    def _get_stub(tgt_rva: int, cs_rva: int | None) -> semantics.StubResolution:
        key = (tgt_rva, cs_rva)
        if key not in stub_cache:
            stub_cache[key] = semantics.resolve_stub_chain(
                image, sample, tgt_rva, authority=authority, callsite_rva=cs_rva, profile=prof
            )
        return stub_cache[key]

    def _get_tramp(tgt_rva: int) -> tuple[int, int, int, str] | None:
        if tgt_rva not in tramp_cache:
            tramp_cache[tgt_rva] = core.resolve_entry_trampoline(image, sample, tgt_rva, profile=prof)
        return tramp_cache[tgt_rva]

    def _resolve_iat_slot(slot_rva: int) -> tuple[str | None, int | None]:
        raw_ptr = image.read(slot_rva, ptr_size)
        t_va = int.from_bytes(raw_ptr, "little") if (raw_ptr and len(raw_ptr) == ptr_size) else None
        if t_va and t_va > 0x10000:
            verd = authority.lookup(t_va, memory_image=image, sample=sample)
            if verd.kind not in (namer.SymbolKind.NO_SYMBOL, namer.SymbolKind.INTERNAL):
                return (native_disasm._format_symbol_display(verd.to_dict(), t_va), t_va)
        if slot_rva in static_pe_imports:
            dll_nm, fn_nm = static_pe_imports[slot_rva]
            mapped = namer._map_apiset_dll(dll_nm) or dll_nm
            dem = namer.demangle_msvc(fn_nm)
            return (native_disasm._format_symbol_display({"symbol": f"{mapped}!{fn_nm}", "demangled": dem}), t_va)
        if t_va and t_va > 0x10000:
            verd = authority.lookup(t_va, memory_image=image, sample=sample)
            return (native_disasm._format_symbol_display(verd.to_dict(), t_va), t_va)
        return (None, t_va)

    insn_by_rva: dict[int, _MutInsn] = {}
    leaders: set[int] = {fn_rva}
    worklist: list[int] = [fn_rva]
    queued: set[int] = {fn_rva}

    stubs_penetrated = 0
    fake_trailers_skipped = 0
    trampolines_folded = 0
    jump_tables_recovered = 0
    switch_cases_recovered = 0
    external_calls: list[dict[str, Any]] = []
    vm_calls: list[dict[str, Any]] = []
    truncated_budget = False
    raw_decoded_count = 0
    max_insn_budget = max(32, int(max_insns))

    def _enqueue_leader(tgt_rva: int) -> bool:
        if not _is_code_rva(sample, tgt_rva) or tgt_rva in vm_enter_set:
            return False
        leaders.add(tgt_rva)
        if tgt_rva not in queued and tgt_rva not in insn_by_rva:
            queued.add(tgt_rva)
            heapq.heappush(worklist, tgt_rva)
        return True

    while worklist:
        if raw_decoded_count >= max_insn_budget or len(leaders) > max_blocks * 4:
            truncated_budget = True
            break
        pc = heapq.heappop(worklist)
        while _is_code_rva(sample, pc):
            if pc in insn_by_rva:
                leaders.add(pc)
                break
            if raw_decoded_count >= max_insn_budget:
                truncated_budget = True
                break
            buf = image.read(pc, 48)
            if not buf:
                break

            # 1. `PREFIX_SPLIT_CALL_STUB` (`50..57 E8 <rel32>`)
            if len(buf) >= 6 and 0x50 <= buf[0] <= 0x57 and buf[1] == 0xE8:
                rel_ps = struct.unpack_from("<i", buf, 2)[0]
                tgt_ps = (pc + 6 + rel_ps) & mask
                t_sec_ps = sample.section_of(tgt_ps)
                if t_sec_ps is not None and t_sec_ps.name_is_anomalous and tgt_ps not in vm_enter_set:
                    res_ps = _get_stub(tgt_ps, pc + 1)
                    if res_ps.stub_type in ("PREFIX_SPLIT_CALL_STUB", "PRE_LOADER_PREFIX_SPLIT_CALL_STUB"):
                        eff_va_ps = res_ps.target_va
                        sym_txt = (
                            native_disasm._format_symbol_display(res_ps.symbol, eff_va_ps)
                            if res_ps.resolved
                            else f"iat_stub_0x{(res_ps.table_slot_va or tgt_ps):X}"
                        )
                        insn_by_rva[pc] = _MutInsn(
                            rva=pc,
                            size=6,
                            next_rva=pc + 6,
                            mn="call",
                            op_str=sym_txt,
                            synth_kind="ext_call",
                            synth_data={
                                "api": sym_txt,
                                "target_va": eff_va_ps,
                                "ret_pop_bytes": res_ps.ret_pop_bytes,
                            },
                            flow_kind="step",
                            comment=f"{res_ps.stub_type} 0x{tgt_ps:X}",
                        )
                        raw_decoded_count += 2
                        stubs_penetrated += 1
                        trampolines_folded += 1
                        external_calls.append({
                            "rva": f"0x{pc:X}",
                            "api": sym_txt,
                            "target_va": f"0x{eff_va_ps:X}" if eff_va_ps else None,
                            "stub_type": res_ps.stub_type,
                        })
                        if any(nr in sym_txt.lower() for nr in native_disasm._NORETURN_HINT_SUBSTRS):
                            insn_by_rva[pc].flow_kind = "trap"
                            break
                        pc += 6
                        continue

            # 2. `90 E9 <rel32>` VMP tail-jump thunk
            if len(buf) >= 6 and buf[0] == 0x90 and buf[1] == 0xE9:
                rel_ne = struct.unpack_from("<i", buf, 2)[0]
                tgt_ne = (pc + 6 + rel_ne) & mask
                t_sec_ne = sample.section_of(tgt_ne)
                if t_sec_ne is not None and t_sec_ne.name_is_anomalous:
                    res_ne = _get_stub(tgt_ne, pc + 1)
                    is_ext_ne = (
                        (res_ne.resolved and (res_ne.target_va is None or _va_to_rva(res_ne.target_va, eff_base, sample) is None))
                        or res_ne.stub_type.startswith("PRE_LOADER_")
                    )
                    if is_ext_ne:
                        sym_txt = (
                            native_disasm._format_symbol_display(res_ne.symbol, res_ne.target_va)
                            if res_ne.resolved
                            else f"iat_stub_0x{(res_ne.table_slot_va or tgt_ne):X}"
                        )
                        insn_by_rva[pc] = _MutInsn(
                            rva=pc,
                            size=6,
                            next_rva=pc + 6,
                            mn="jmp",
                            op_str=sym_txt,
                            synth_kind="tail_ext_call",
                            synth_data={
                                "api": sym_txt,
                                "target_va": res_ne.target_va,
                                "ret_pop_bytes": res_ne.ret_pop_bytes,
                            },
                            flow_kind="ret",
                            comment=f"{res_ne.stub_type} 0x{tgt_ne:X}",
                        )
                        raw_decoded_count += 2
                        stubs_penetrated += 1
                        external_calls.append({
                            "rva": f"0x{pc:X}",
                            "api": sym_txt,
                            "target_va": f"0x{res_ne.target_va:X}" if res_ne.target_va else None,
                            "stub_type": res_ne.stub_type,
                        })
                        break

            # 3. Hybrid inline `68 <key> E8/E9 <vm_enter>` 10-byte VM callsite
            if len(buf) >= 10 and buf[0] == 0x68 and buf[5] in (0xE8, 0xE9):
                imm_k = struct.unpack_from("<I", buf, 1)[0]
                rel_v = struct.unpack_from("<i", buf, 6)[0]
                tgt_v = (pc + 10 + rel_v) & mask
                if tgt_v in vm_enter_set or pc in vm_cs_map:
                    is_tail_vm = buf[5] == 0xE9
                    vm_sym = f"vm_sub_{pc:X}"
                    vm_calls.append({
                        "rva": f"0x{pc:X}",
                        "callsite_rva": f"0x{pc:X}",
                        "vm_enter_rva": f"0x{tgt_v:X}",
                        "pushed_key": f"0x{imm_k:08X}",
                    })
                    insn_by_rva[pc] = _MutInsn(
                        rva=pc,
                        size=10,
                        next_rva=pc + 10,
                        mn="jmp" if is_tail_vm else "call",
                        op_str=vm_sym,
                        synth_kind="tail_vm_call" if is_tail_vm else "vm_call",
                        synth_data={"api": vm_sym, "vm_enter_rva": tgt_v, "pushed_key": imm_k},
                        flow_kind="ret" if is_tail_vm else "step",
                        comment=f"VM_ENTER 0x{tgt_v:X} key=0x{imm_k:08X}",
                    )
                    raw_decoded_count += 2
                    if is_tail_vm:
                        break
                    pc += 10
                    continue

            cs_ins = next(iter(cs_engine.disasm(buf[:16], pc, count=1)), None)
            if cs_ins is None:
                break

            mn = cs_ins.mnemonic.lower()
            op_s = cs_ins.op_str.strip()
            ib = bytes(cs_ins.bytes)
            next_pc = pc + cs_ins.size

            # 4. Mutated `push imm_va; [0..6 non-stack insns]; ret` pseudo-jump!
            if mn == "push" and len(cs_ins.operands) == 1 and cs_ins.operands[0].type == cs_x86.X86_OP_IMM:
                imm_push = cs_ins.operands[0].imm & mask
                push_tgt_rva = _va_to_rva(imm_push, eff_base, sample)
                if push_tgt_rva is not None and _is_code_rva(sample, push_tgt_rva) and push_tgt_rva not in vm_enter_set:
                    # Scan forward up to 6 pure non-stack instructions for a plain `ret` (`0xC3`)
                    tail_raw = image.read(next_pc, 48) or b""
                    mid_insns: list[capstone.CsInsn] = []
                    hit_ret: capstone.CsInsn | None = None
                    for cand_i in cs_engine.disasm(tail_raw, next_pc, count=7):
                        c_mn = cand_i.mnemonic.lower()
                        if c_mn == "ret" and not cand_i.op_str.strip():
                            hit_ret = cand_i
                            break
                        if len(mid_insns) >= 6 or _insn_touches_sp(cand_i):
                            break
                        mid_insns.append(cand_i)
                    if hit_ret is not None:
                        raw_decoded_count += 2 + len(mid_insns)
                        trampolines_folded += 1
                        _enqueue_leader(push_tgt_rva)
                        if not mid_insns:
                            tot_sz = (hit_ret.address + hit_ret.size) - pc
                            insn_by_rva[pc] = _MutInsn(
                                rva=pc,
                                size=tot_sz,
                                next_rva=pc + tot_sz,
                                mn="jmp",
                                op_str=f"0x{push_tgt_rva:X}",
                                synth_kind="pseudo_jmp",
                                flow_kind="jmp",
                                targets=(push_tgt_rva,),
                                comment=f"folded push+ret -> 0x{push_tgt_rva:X}",
                            )
                        else:
                            # Turn `push` into an eliminated `nop`, keep intervening instructions, and turn `ret` into `pseudo_jmp`!
                            insn_by_rva[pc] = _MutInsn(
                                rva=pc,
                                size=cs_ins.size,
                                next_rva=next_pc,
                                mn="nop",
                                op_str="",
                                flow_kind="step",
                                comment="elided push of push+ret",
                            )
                            for m_i in mid_insns:
                                insn_by_rva[m_i.address] = _MutInsn(
                                    rva=m_i.address,
                                    size=m_i.size,
                                    next_rva=m_i.address + m_i.size,
                                    mn=m_i.mnemonic.lower(),
                                    op_str=m_i.op_str.strip(),
                                    cs_insn=m_i,
                                    flow_kind="step",
                                )
                            insn_by_rva[hit_ret.address] = _MutInsn(
                                rva=hit_ret.address,
                                size=hit_ret.size,
                                next_rva=hit_ret.address + hit_ret.size,
                                mn="jmp",
                                op_str=f"0x{push_tgt_rva:X}",
                                synth_kind="pseudo_jmp",
                                flow_kind="jmp",
                                targets=(push_tgt_rva,),
                                comment=f"folded push+ret -> 0x{push_tgt_rva:X}",
                            )
                        break

            raw_decoded_count += 1

            # 5. Direct `call rel32` (`E8 <rel32>`)
            if mn == "call" and len(ib) == 5 and ib[0] == 0xE8:
                rel_c = struct.unpack_from("<i", ib, 1)[0]
                tgt_c = (pc + 5 + rel_c) & mask
                t_sec_c = sample.section_of(tgt_c)

                # 5a. Inline `call $+5; pop <reg>` PIC base load!
                if tgt_c == next_pc:
                    pop_buf = image.read(next_pc, 8) or b""
                    pop_ins = next(iter(cs_engine.disasm(pop_buf, next_pc, count=1)), None)
                    if (
                        pop_ins is not None
                        and pop_ins.mnemonic.lower() == "pop"
                        and len(pop_ins.operands) == 1
                        and pop_ins.operands[0].type == cs_x86.X86_OP_REG
                    ):
                        pop_reg = pop_ins.reg_name(pop_ins.operands[0].reg).lower()
                        comb_sz = 5 + pop_ins.size
                        pic_va = (eff_base + next_pc) & mask
                        insn_by_rva[pc] = _MutInsn(
                            rva=pc,
                            size=comb_sz,
                            next_rva=pc + comb_sz,
                            mn="mov",
                            op_str=f"{pop_reg}, 0x{pic_va:X}",
                            synth_kind="data_mov",
                            synth_data={"dest_reg": pop_reg, "imm_val": pic_va},
                            flow_kind="step",
                            comment=f"folded call $+5; pop {pop_reg}",
                        )
                        raw_decoded_count += 1
                        trampolines_folded += 1
                        pc += comb_sz
                        continue

                # 5b. `VM_ENTER` or VM trampoline call
                if tgt_c in vm_enter_set:
                    vm_sym = f"vm_enter_{tgt_c:X}"
                    vm_calls.append({"rva": f"0x{pc:X}", "vm_enter_rva": f"0x{tgt_c:X}"})
                    insn_by_rva[pc] = _MutInsn(
                        rva=pc, size=5, next_rva=next_pc, mn="call", op_str=vm_sym,
                        synth_kind="vm_call", synth_data={"api": vm_sym, "vm_enter_rva": tgt_c},
                        comment=f"VM_ENTER 0x{tgt_c:X}",
                    )
                    pc = next_pc
                    continue

                tr_hit = _get_tramp(tgt_c)
                if tr_hit is not None:
                    vm_sym = f"vm_sub_{tr_hit[0]:X}"
                    vm_calls.append({
                        "rva": f"0x{pc:X}",
                        "callsite_rva": f"0x{tr_hit[0]:X}",
                        "vm_enter_rva": f"0x{tr_hit[1]:X}",
                        "pushed_key": f"0x{tr_hit[2]:08X}",
                    })
                    insn_by_rva[pc] = _MutInsn(
                        rva=pc, size=5, next_rva=next_pc, mn="call", op_str=vm_sym,
                        synth_kind="vm_call", synth_data={"api": vm_sym, "vm_enter_rva": tr_hit[1], "pushed_key": tr_hit[2]},
                        comment=f"VM_ENTER 0x{tr_hit[1]:X} key=0x{tr_hit[2]:08X}",
                    )
                    pc = next_pc
                    continue

                # 5c. VMP `.vmp*` import/data stub (`CALL_STUB`, `DATA_MOV_STUB`, `TAIL_JMP_STUB`, + `PRE_LOADER_*`)
                if t_sec_c is not None and t_sec_c.name_is_anomalous:
                    res_c = _get_stub(tgt_c, pc)
                    if res_c.resolved or res_c.stub_type.startswith("PRE_LOADER_"):
                        sym_txt = (
                            native_disasm._format_symbol_display(res_c.symbol, res_c.target_va)
                            if res_c.resolved
                            else f"iat_stub_0x{(res_c.table_slot_va or tgt_c):X}"
                        )
                        stubs_penetrated += 1
                        delta = res_c.retaddr_delta if (1 <= res_c.retaddr_delta <= 4) else 0
                        if delta > 0:
                            fake_trailers_skipped += 1
                        eff_next = pc + 5 + delta
                        if res_c.stub_type in ("DATA_MOV_STUB", "PRE_LOADER_DATA_MOV_STUB") and res_c.dest_reg:
                            mov_val = res_c.target_va if res_c.target_va is not None else (res_c.table_slot_va or 0)
                            insn_by_rva[pc] = _MutInsn(
                                rva=pc,
                                size=5 + delta,
                                next_rva=eff_next,
                                mn="mov",
                                op_str=f"{res_c.dest_reg}, 0x{mov_val:X}",
                                synth_kind="data_mov",
                                synth_data={
                                    "dest_reg": res_c.dest_reg,
                                    "imm_val": mov_val,
                                    "symbol": sym_txt,
                                },
                                comment=f"{res_c.stub_type} {sym_txt} (+{delta}B skipped)",
                            )
                        else:
                            is_nr = any(nr in sym_txt.lower() for nr in native_disasm._NORETURN_HINT_SUBSTRS)
                            insn_by_rva[pc] = _MutInsn(
                                rva=pc,
                                size=5 + delta,
                                next_rva=eff_next,
                                mn="call",
                                op_str=sym_txt,
                                synth_kind="ext_call",
                                synth_data={
                                    "api": sym_txt,
                                    "target_va": res_c.target_va,
                                    "ret_pop_bytes": res_c.ret_pop_bytes,
                                },
                                flow_kind="trap" if is_nr else "step",
                                comment=f"{res_c.stub_type} (+{delta}B skipped)" if delta else res_c.stub_type,
                            )
                            external_calls.append({
                                "rva": f"0x{pc:X}",
                                "api": sym_txt,
                                "target_va": f"0x{res_c.target_va:X}" if res_c.target_va else None,
                                "stub_type": res_c.stub_type,
                                "fake_trailer_bytes_skipped": delta,
                            })
                            if is_nr:
                                break
                        pc = eff_next
                        continue

                # 5d. M4 `roUseAsJmp` (`call $+5; ...; add [esp], delta; ret` or `call -> pop; lea; jmp`)
                ro_tgt = core._fold_ro_use_as_jmp(
                    image,
                    core.Insn(va=pc, size=5, mn="call", ops=f"0x{tgt_c:X}"),
                    tgt_c,
                    arch=sample.arch,
                )
                if ro_tgt is not None and _is_code_rva(sample, ro_tgt) and ro_tgt not in vm_enter_set:
                    trampolines_folded += 1
                    _enqueue_leader(ro_tgt)
                    insn_by_rva[pc] = _MutInsn(
                        rva=pc,
                        size=5,
                        next_rva=next_pc,
                        mn="jmp",
                        op_str=f"0x{ro_tgt:X}",
                        synth_kind="pseudo_jmp",
                        flow_kind="jmp",
                        targets=(ro_tgt,),
                        comment=f"folded roUseAsJmp -> 0x{ro_tgt:X}",
                    )
                    break

                # 5e. Out-of-line `__x86.get_pc_thunk.<reg>` (`mov <reg>, [esp/rsp]; ret`)
                if _is_code_rva(sample, tgt_c):
                    pic_reg = _detect_pic_get_pc_thunk(image, tgt_c, cs_engine, is_64)
                    if pic_reg is not None:
                        pic_va = (eff_base + next_pc) & mask
                        trampolines_folded += 1
                        insn_by_rva[pc] = _MutInsn(
                            rva=pc,
                            size=5,
                            next_rva=next_pc,
                            mn="mov",
                            op_str=f"{pic_reg}, 0x{pic_va:X}",
                            synth_kind="data_mov",
                            synth_data={"dest_reg": pic_reg, "imm_val": pic_va},
                            comment=f"folded get_pc_thunk -> {pic_reg}=0x{pic_va:X}",
                        )
                        pc = next_pc
                        continue

                # 5f. 1-hop `.text` IAT / `.vmp` wrapper thunk or regular internal `sub_XXX` call
                resolved_sym: str | None = None
                resolved_va: int | None = None
                if _is_code_rva(sample, tgt_c):
                    fwd = xrefs._inspect_wrapper_target(image, tgt_c, mask, sample.size_of_image)
                    if fwd is not None and (s_fw := sample.section_of(fwd)) is not None and s_fw.name_is_anomalous:
                        res_fw = _get_stub(fwd, tgt_c)
                        if res_fw.resolved:
                            resolved_sym = native_disasm._format_symbol_display(res_fw.symbol, res_fw.target_va)
                            resolved_va = res_fw.target_va
                            stubs_penetrated += 1
                    if resolved_sym is None:
                        head_t = image.read(tgt_c, 6) or b""
                        if len(head_t) >= 6 and head_t[0] == 0xFF and head_t[1] == 0x25:
                            if is_64:
                                s_rva = (tgt_c + 6 + struct.unpack_from("<i", head_t, 2)[0]) & 0xFFFFFFFF
                            else:
                                imm_v = struct.unpack_from("<I", head_t, 2)[0]
                                s_rva = _va_to_rva(imm_v, eff_base, sample) or -1
                            if 0 < s_rva < sample.size_of_image:
                                resolved_sym, resolved_va = _resolve_iat_slot(s_rva)
                api_lbl = resolved_sym or f"sub_{tgt_c:X}"
                eff_va = resolved_va if resolved_va is not None else ((eff_base + tgt_c) & mask)
                if resolved_sym:
                    external_calls.append({
                        "rva": f"0x{pc:X}",
                        "api": api_lbl,
                        "target_va": f"0x{eff_va:X}",
                        "stub_type": "THUNK",
                    })
                is_nr_t = any(nr in api_lbl.lower() for nr in native_disasm._NORETURN_HINT_SUBSTRS)
                insn_by_rva[pc] = _MutInsn(
                    rva=pc,
                    size=5,
                    next_rva=next_pc,
                    mn="call",
                    op_str=api_lbl,
                    synth_kind="ext_call",
                    synth_data={"api": api_lbl, "target_va": eff_va, "ret_pop_bytes": 0},
                    flow_kind="trap" if is_nr_t else "step",
                )
                if is_nr_t:
                    break
                pc = next_pc
                continue

            # 6. Direct IAT `FF 15` (`call [IAT]`) / `FF 25` (`jmp [IAT]`)
            if len(ib) >= 6 and ib[0] == 0xFF and ib[1] in (0x15, 0x25):
                if is_64:
                    slot_rva = (pc + cs_ins.size + struct.unpack_from("<i", ib, 2)[0]) & 0xFFFFFFFF
                else:
                    imm_v = struct.unpack_from("<I", ib, 2)[0]
                    slot_rva = _va_to_rva(imm_v, eff_base, sample) or -1
                sym_iat, va_iat = (_resolve_iat_slot(slot_rva) if 0 < slot_rva < sample.size_of_image else (None, None))
                api_iat = sym_iat or (f"iat_0x{slot_rva:X}" if slot_rva > 0 else f"ind_0x{pc:X}")
                external_calls.append({
                    "rva": f"0x{pc:X}",
                    "api": api_iat,
                    "target_va": f"0x{va_iat:X}" if va_iat else None,
                    "stub_type": "NATIVE_IAT",
                })
                is_tail_iat = ib[1] == 0x25
                is_nr_iat = any(nr in api_iat.lower() for nr in native_disasm._NORETURN_HINT_SUBSTRS)
                insn_by_rva[pc] = _MutInsn(
                    rva=pc,
                    size=cs_ins.size,
                    next_rva=next_pc,
                    mn="jmp" if is_tail_iat else "call",
                    op_str=api_iat,
                    synth_kind="tail_ext_call" if is_tail_iat else "ext_call",
                    synth_data={"api": api_iat, "target_va": va_iat, "ret_pop_bytes": 0},
                    flow_kind="ret" if is_tail_iat else ("trap" if is_nr_iat else "step"),
                )
                if is_tail_iat or is_nr_iat:
                    break
                pc = next_pc
                continue

            # 7. Indirect `call [reg + disp]` (`CALL_VMT`) or `call reg`
            if mn == "call":
                m_vmt = native_disasm._VMT_CALL_RE.match(op_s)
                if m_vmt:
                    base_r = m_vmt.group(1).lower()
                    slot_off = int(m_vmt.group(2), 0) if m_vmt.group(2) else 0
                    insn_by_rva[pc] = _MutInsn(
                        rva=pc,
                        size=cs_ins.size,
                        next_rva=next_pc,
                        mn="call",
                        op_str=op_s,
                        cs_insn=cs_ins,
                        synth_kind="vmt_call",
                        synth_data={"base_reg": base_r, "slot_offset": slot_off},
                    )
                else:
                    insn_by_rva[pc] = _MutInsn(
                        rva=pc,
                        size=cs_ins.size,
                        next_rva=next_pc,
                        mn="call",
                        op_str=op_s,
                        cs_insn=cs_ins,
                        synth_kind="ext_call",
                        synth_data={"api": f"ind_call_0x{pc:X}", "target_va": None, "ret_pop_bytes": 0},
                    )
                pc = next_pc
                continue

            # 8. Unconditional `jmp`
            if mn == "jmp":
                if len(cs_ins.operands) == 1 and cs_ins.operands[0].type == cs_x86.X86_OP_IMM:
                    tgt_j = cs_ins.operands[0].imm & mask
                    t_sec_j = sample.section_of(tgt_j)
                    if tgt_j in vm_enter_set or (tr_j := _get_tramp(tgt_j)) is not None:
                        ve_r = tgt_j if tgt_j in vm_enter_set else tr_j[1]  # type: ignore[index]
                        vm_sym = f"vm_tail_{tgt_j:X}"
                        vm_calls.append({"rva": f"0x{pc:X}", "vm_enter_rva": f"0x{ve_r:X}"})
                        insn_by_rva[pc] = _MutInsn(
                            rva=pc, size=cs_ins.size, next_rva=next_pc, mn="jmp", op_str=vm_sym,
                            synth_kind="tail_vm_call", synth_data={"api": vm_sym, "vm_enter_rva": ve_r},
                            flow_kind="ret",
                        )
                        break
                    if t_sec_j is not None and t_sec_j.name_is_anomalous:
                        res_j = _get_stub(tgt_j, pc)
                        # Only treat `jmp .vmp*` as an external tail-call stub when `target_va` leaves the module
                        # (an internal `push in_module_va; ret` inside `.vmp*` is an intra-function mutated block!).
                        is_ext_tail = (
                            (res_j.resolved and res_j.target_va is not None and _va_to_rva(res_j.target_va, eff_base, sample) is None)
                            or res_j.stub_type.startswith("PRE_LOADER_")
                        )
                        if is_ext_tail:
                            sym_j = (
                                native_disasm._format_symbol_display(res_j.symbol, res_j.target_va)
                                if res_j.resolved
                                else f"iat_stub_0x{(res_j.table_slot_va or tgt_j):X}"
                            )
                            stubs_penetrated += 1
                            external_calls.append({
                                "rva": f"0x{pc:X}",
                                "api": sym_j,
                                "target_va": f"0x{res_j.target_va:X}" if res_j.target_va else None,
                                "stub_type": res_j.stub_type,
                            })
                            insn_by_rva[pc] = _MutInsn(
                                rva=pc, size=cs_ins.size, next_rva=next_pc, mn="jmp", op_str=sym_j,
                                synth_kind="tail_ext_call",
                                synth_data={"api": sym_j, "target_va": res_j.target_va, "ret_pop_bytes": res_j.ret_pop_bytes},
                                flow_kind="ret",
                            )
                            break
                    if _enqueue_leader(tgt_j):
                        insn_by_rva[pc] = _MutInsn(
                            rva=pc, size=cs_ins.size, next_rva=next_pc, mn="jmp", op_str=op_s,
                            cs_insn=cs_ins, flow_kind="jmp", targets=(tgt_j,),
                        )
                        break
                # 8b. Bounded x86 / x64 static switch jump table (`jmp [table + idx*4]` or `lea+movsxd+add+jmp reg`)
                jt_res = _try_resolve_jump_table(
                    pc,
                    cs_ins,
                    insn_by_rva,
                    image,
                    sample,
                    eff_base,
                    is_64,
                    vm_enter_set,
                )
                if jt_res is not None:
                    all_sw_tgts: list[int] = []
                    for _cv, c_rva in jt_res["cases"]:
                        if c_rva not in all_sw_tgts:
                            all_sw_tgts.append(c_rva)
                    if jt_res["default_rva"] not in all_sw_tgts:
                        all_sw_tgts.append(jt_res["default_rva"])
                    if all(_enqueue_leader(t_r) for t_r in all_sw_tgts):
                        jump_tables_recovered += 1
                        switch_cases_recovered += len(jt_res["cases"])
                        insn_by_rva[pc] = _MutInsn(
                            rva=pc,
                            size=cs_ins.size,
                            next_rva=next_pc,
                            mn="jmp",
                            op_str=op_s,
                            cs_insn=cs_ins,
                            flow_kind="switch",
                            targets=tuple(all_sw_tgts),
                            synth_data=jt_res,
                            comment=f"jump_table 0x{jt_res['table_rva']:X} ({len(jt_res['cases'])} cases)",
                        )
                        break
                # Unresolved indirect `jmp reg` / `jmp [table]`
                insn_by_rva[pc] = _MutInsn(
                    rva=pc, size=cs_ins.size, next_rva=next_pc, mn="jmp", op_str=op_s,
                    cs_insn=cs_ins, flow_kind="trap",
                )
                truncated_budget = True
                break

            # 9. Conditional branch `jcc` (and `jecxz` / `jrcxz` / `loop`)
            if (mn.startswith("j") and mn != "jmp") or mn in ("loop", "loope", "loopne"):
                if len(cs_ins.operands) == 1 and cs_ins.operands[0].type == cs_x86.X86_OP_IMM:
                    tgt_jc = cs_ins.operands[0].imm & mask
                    ok_t = _enqueue_leader(tgt_jc)
                    ok_f = _enqueue_leader(next_pc)
                    if ok_t and ok_f:
                        insn_by_rva[pc] = _MutInsn(
                            rva=pc, size=cs_ins.size, next_rva=next_pc, mn=mn, op_str=op_s,
                            cs_insn=cs_ins, flow_kind="jcc", targets=(tgt_jc, next_pc),
                        )
                        break
                insn_by_rva[pc] = _MutInsn(
                    rva=pc, size=cs_ins.size, next_rva=next_pc, mn=mn, op_str=op_s,
                    cs_insn=cs_ins, flow_kind="trap",
                )
                truncated_budget = True
                break

            # 10. Function return (`ret`, `retn`) or trap (`int3`, `ud2`, `hlt`)
            if mn in ("ret", "retn", "retf", "iret", "iretd", "iretq"):
                insn_by_rva[pc] = _MutInsn(
                    rva=pc, size=cs_ins.size, next_rva=next_pc, mn=mn, op_str=op_s,
                    cs_insn=cs_ins, flow_kind="ret",
                )
                break
            if mn in ("int3", "ud2", "hlt"):
                insn_by_rva[pc] = _MutInsn(
                    rva=pc, size=cs_ins.size, next_rva=next_pc, mn=mn, op_str=op_s,
                    cs_insn=cs_ins, flow_kind="trap",
                )
                break

            # 11. Standard sequential instruction
            insn_by_rva[pc] = _MutInsn(
                rva=pc,
                size=cs_ins.size,
                next_rva=next_pc,
                mn=mn,
                op_str=op_s,
                cs_insn=cs_ins,
                flow_kind="step",
            )
            pc = next_pc

    # Slice `insn_by_rva` into basic blocks at all `leaders`
    valid_leaders = sorted(l_rva for l_rva in leaders if l_rva in insn_by_rva)
    leader_set = set(valid_leaders)
    bid_by_rva = {l_rva: ("B0" if l_rva == fn_rva else f"B_{l_rva:X}") for l_rva in valid_leaders}
    # Ensure `fn_rva` (`B0`) is first in block list
    ordered_leaders = [fn_rva] + [l_rva for l_rva in valid_leaders if l_rva != fn_rva] if fn_rva in leader_set else valid_leaders

    mblocks: dict[str, _MutBlock] = {}
    for l_rva in ordered_leaders:
        bid = bid_by_rva[l_rva]
        b_insns: list[_MutInsn] = []
        cur_p = l_rva
        f_kind = "ret"
        j_mn = ""
        s_ids: list[str] = []
        sw_info_blk: dict[str, Any] | None = None
        while cur_p in insn_by_rva:
            mi = insn_by_rva[cur_p]
            b_insns.append(mi)
            if mi.flow_kind == "jmp":
                f_kind = "jmp"
                if mi.targets and mi.targets[0] in bid_by_rva:
                    s_ids = [bid_by_rva[mi.targets[0]]]
                else:
                    f_kind = "trap"
                    truncated_budget = True
                break
            if mi.flow_kind == "jcc":
                f_kind = "jcc"
                j_mn = mi.mn
                if len(mi.targets) == 2 and mi.targets[0] in bid_by_rva and mi.targets[1] in bid_by_rva:
                    s_ids = [bid_by_rva[mi.targets[0]], bid_by_rva[mi.targets[1]]]
                else:
                    f_kind = "trap"
                    truncated_budget = True
                break
            if mi.flow_kind == "switch":
                def_r = int(mi.synth_data.get("default_rva", -1))
                raw_cases = list(mi.synth_data.get("cases") or [])
                if def_r in bid_by_rva and all(tr in bid_by_rva for _cv, tr in raw_cases):
                    f_kind = "switch"
                    def_bid_s = bid_by_rva[def_r]
                    c_bids = [(int(cv), bid_by_rva[tr]) for cv, tr in raw_cases]
                    for _cv, tb_s in c_bids:
                        if tb_s not in s_ids:
                            s_ids.append(tb_s)
                    if def_bid_s not in s_ids:
                        s_ids.append(def_bid_s)
                    sw_info_blk = {
                        **mi.synth_data,
                        "default_bid": def_bid_s,
                        "case_bids": c_bids,
                    }
                else:
                    f_kind = "trap"
                    truncated_budget = True
                break
            if mi.flow_kind in ("ret", "trap"):
                f_kind = mi.flow_kind
                break
            nxt = mi.next_rva
            if nxt in leader_set:
                f_kind = "jmp"
                s_ids = [bid_by_rva[nxt]]
                break
            if nxt not in insn_by_rva:
                f_kind = "trap"
                truncated_budget = True
                break
            cur_p = nxt

        mblocks[bid] = _MutBlock(
            block_id=bid,
            start_rva=l_rva,
            raw_insns=b_insns,
            flow_kind=f_kind,
            jcc_mn=j_mn,
            succ_ids=s_ids,
            switch_info=sw_info_blk,
        )

    def _recompute_mblock_preds() -> None:
        for mb in mblocks.values():
            mb.preds.clear()
        for mb in mblocks.values():
            for sid in mb.succ_ids:
                if sid in mblocks and mb.block_id not in mblocks[sid].preds:
                    mblocks[sid].preds.append(mb.block_id)

    _recompute_mblock_preds()

    # Prune unreachable blocks before coalescing
    if "B0" in mblocks:
        reach_b: set[str] = set()
        q_r = ["B0"]
        while q_r:
            cb = q_r.pop()
            if cb in reach_b or cb not in mblocks:
                continue
            reach_b.add(cb)
            for s_b in mblocks[cb].succ_ids:
                if s_b not in reach_b:
                    q_r.append(s_b)
        for dead_k in [k for k in mblocks if k not in reach_b]:
            del mblocks[dead_k]
        _recompute_mblock_preds()

    # Collapse single-entry/single-exit spaghetti `jmp` chains (`A -> jmp B` where `B.preds == [A]` and `B != B0`)
    jmp_chains_folded = 0
    coalesced = True
    while coalesced:
        coalesced = False
        for bid_a in list(mblocks.keys()):
            mb_a = mblocks.get(bid_a)
            if mb_a is None or mb_a.flow_kind != "jmp" or len(mb_a.succ_ids) != 1:
                continue
            tgt_id = mb_a.succ_ids[0]
            if tgt_id == bid_a or tgt_id == "B0" or tgt_id not in mblocks:
                continue
            mb_b = mblocks[tgt_id]
            if mb_b.preds == [bid_a]:
                # Drop trailing explicit `jmp` / `pseudo_jmp` from `mb_a` before appending `mb_b`
                if mb_a.raw_insns and mb_a.raw_insns[-1].flow_kind == "jmp":
                    dropped_jmp = mb_a.raw_insns.pop()
                    if dropped_jmp.synth_kind != "pseudo_jmp":
                        jmp_chains_folded += 1
                mb_a.raw_insns.extend(mb_b.raw_insns)
                mb_a.flow_kind = mb_b.flow_kind
                mb_a.jcc_mn = mb_b.jcc_mn
                mb_a.succ_ids = list(mb_b.succ_ids)
                mb_a.switch_info = mb_b.switch_info
                del mblocks[tgt_id]
                _recompute_mblock_preds()
                coalesced = True
                break

    # Run `semantics.chain_liveness` across each merged block to strip SELF_NOP, DEAD_WRITE, DEAD_FLAG!
    raw_insns_total = 0
    surviving_insns_total = 0
    ordered_blocks: list[_MutBlock] = []
    if "B0" in mblocks:
        ordered_blocks.append(mblocks["B0"])
    for k_b, mb_v in mblocks.items():
        if k_b != "B0":
            ordered_blocks.append(mb_v)

    for mb in ordered_blocks:
        raw_insns_total += len(mb.raw_insns)
        core_list = [mi.to_core_insn() for mi in mb.raw_insns]
        liv = semantics.chain_liveness(core_list, arch=sample.arch)
        clean_list: list[_MutInsn] = []
        for mi, tagged in zip(mb.raw_insns, liv.tagged_insns):
            # Always keep explicit block terminators (`jcc`, `switch`, `ret`, `trap`, `tail_*`)
            if tagged.is_live or mi.flow_kind in ("jcc", "switch", "ret", "trap") or mi.synth_kind.startswith("tail_"):
                if mi.mn == "nop" and not mi.synth_kind:
                    continue
                clean_list.append(mi)
        mb.clean_insns = clean_list
        surviving_insns_total += len(clean_list)

    return {
        "sample": sample,
        "image": image,
        "effective_base": eff_base,
        "_ctx": ctx,
        "arch": sample.arch,
        "fn_rva": fn_rva,
        "blocks": ordered_blocks,
        "raw_insns": raw_insns_total,
        "surviving_insns": surviving_insns_total,
        "jmp_chains_folded": jmp_chains_folded,
        "trampolines_folded": trampolines_folded,
        "stubs_penetrated": stubs_penetrated,
        "fake_trailers_skipped": fake_trailers_skipped,
        "jump_tables_recovered": jump_tables_recovered,
        "switch_cases_recovered": switch_cases_recovered,
        "external_calls": external_calls,
        "vm_calls": vm_calls,
        "is_complete": (not truncated_budget) and bool(ordered_blocks),
    }


# ---------------------------------------------------------------------------
# Stage 3: Native x86/x64 -> Multi-Block SSA `VirFunction` Lifter
# ---------------------------------------------------------------------------
def _infer_stdcall_pop_bytes(api_name: str, explicit_pop: int) -> int:
    if explicit_pop > 0:
        return explicit_pop
    short = api_name.split("!")[-1].split("(")[0].strip().lower()
    # Check MSVC `@N` stdcall suffix (`_Foo@12`)
    if "@" in short:
        tail = short.rsplit("@", 1)[-1]
        if tail.isdigit():
            return int(tail)
    argc = _KNOWN_WIN32_STDCALL_ARGC.get(short)
    return (argc * 4) if argc is not None else 0


def lift_mutated_cfg_to_vir(
    cfg_rep: dict[str, Any],
    *,
    func_name: str | None = None,
) -> optimizer.VirFunction:
    """Lift a recovered native/mutated CFG (``recover_mutated_cfg``) into ``optimizer.VirFunction``."""
    arch: core.Arch = cfg_rep["arch"]
    is_64 = arch is core.Arch.X64
    word_bits = 64 if is_64 else 32
    word_bytes = 8 if is_64 else 4
    word_mask = (1 << word_bits) - 1
    fn_rva = int(cfg_rep["fn_rva"])
    eff_base = int(cfg_rep.get("effective_base") or 0)
    mblocks: list[_MutBlock] = cfg_rep["blocks"]
    gprs = _GPRS_X64 if is_64 else _GPRS_X86
    sp_reg = "rsp" if is_64 else "esp"
    fp_reg_name = "rbp" if is_64 else "ebp"
    acc_reg = "rax" if is_64 else "eax"

    fn_nm = func_name or f"mut_sub_{fn_rva:X}"
    if not mblocks:
        empty_b = optimizer.VirBlock("B0", [optimizer.VirInsn("RET", args=[0], bits=word_bits)])
        return optimizer.VirFunction(fn_nm, arch, fn_rva, None, None, [empty_b], fidelity="mutation_ssa_partial")

    # 1. Forward propagate `(entry_sp_delta, entry_fp_delta, frame_floor_sp)` across blocks
    #    and detect any stack frame offsets whose address is taken via `lea`!
    bmap_m = {mb.block_id: mb for mb in mblocks}
    block_in_sp: dict[str, tuple[int, int | None, int]] = {"B0": (0, None, 0)}
    escaped_min_off: int | None = None

    q_sp: deque[str] = deque(["B0"] if "B0" in bmap_m else [mblocks[0].block_id])
    if mblocks[0].block_id not in block_in_sp:
        block_in_sp[mblocks[0].block_id] = (0, None, 0)

    while q_sp:
        bid_c = q_sp.popleft()
        mb_c = bmap_m[bid_c]
        sp_d, fp_d, floor_d = block_in_sp[bid_c]
        for mi in mb_c.clean_insns:
            if mi.synth_kind == "ext_call":
                if not is_64:
                    pop_b = _infer_stdcall_pop_bytes(
                        str(mi.synth_data.get("api") or ""),
                        int(mi.synth_data.get("ret_pop_bytes") or 0),
                    )
                    sp_d += pop_b
                    if sp_d > floor_d:
                        floor_d = sp_d
                continue
            cs_i = mi.cs_insn
            if cs_i is None:
                continue
            mn = mi.mn
            ops = cs_i.operands
            if mn in ("push", "pushf", "pushfd", "pushfq"):
                sp_d -= word_bytes
                # Callee-saved register pushes before frame allocation lower `floor_d`
                if len(ops) == 1 and ops[0].type == cs_x86.X86_OP_REG:
                    r_pushed = cs_i.reg_name(ops[0].reg).lower()
                    if r_pushed in ("ebp", "rbp", "ebx", "rbx", "esi", "rsi", "edi", "rdi", "r12", "r13", "r14", "r15"):
                        if fp_d is None or r_pushed in ("ebx", "rbx", "esi", "rsi", "edi", "rdi", "r12", "r13", "r14", "r15"):
                            floor_d = min(floor_d, sp_d)
            elif mn in ("pop", "popf", "popfd", "popfq"):
                sp_d += word_bytes
            elif mn == "leave":
                if fp_d is not None:
                    sp_d = fp_d + word_bytes
                    fp_d = None
            elif mn == "mov" and len(ops) == 2 and ops[0].type == cs_x86.X86_OP_REG and ops[1].type == cs_x86.X86_OP_REG:
                d_r = cs_i.reg_name(ops[0].reg).lower()
                s_r = cs_i.reg_name(ops[1].reg).lower()
                if d_r == fp_reg_name and s_r == sp_reg:
                    fp_d = sp_d
                    floor_d = min(floor_d, sp_d)
                elif d_r == sp_reg and s_r == fp_reg_name and fp_d is not None:
                    sp_d = fp_d
            elif mn in ("sub", "add") and len(ops) == 2 and ops[0].type == cs_x86.X86_OP_REG and ops[1].type == cs_x86.X86_OP_IMM:
                if cs_i.reg_name(ops[0].reg).lower() == sp_reg:
                    imm_s = int(ops[1].imm)
                    if mn == "sub":
                        sp_d -= imm_s
                        floor_d = min(floor_d, sp_d)
                    else:
                        sp_d += imm_s
            elif mn == "lea" and len(ops) == 2 and ops[0].type == cs_x86.X86_OP_REG and ops[1].type == cs_x86.X86_OP_MEM:
                d_r = cs_i.reg_name(ops[0].reg).lower()
                mem = ops[1].mem
                b_r = cs_i.reg_name(mem.base).lower() if mem.base != 0 else ""
                if mem.index == 0 and d_r == sp_reg:
                    if b_r == sp_reg:
                        sp_d += int(mem.disp)
                    elif b_r == fp_reg_name and fp_d is not None:
                        sp_d = fp_d + int(mem.disp)
                elif mem.index == 0 and d_r == fp_reg_name and b_r == sp_reg:
                    fp_d = sp_d + int(mem.disp)
                    floor_d = min(floor_d, sp_d)
                elif b_r in (sp_reg, fp_reg_name):
                    base_d = sp_d if b_r == sp_reg else fp_d
                    if base_d is not None:
                        lea_off = base_d + int(mem.disp)
                        if lea_off < 0:
                            escaped_min_off = lea_off if escaped_min_off is None else max(escaped_min_off, lea_off)

        for sid in mb_c.succ_ids:
            if sid in bmap_m and sid not in block_in_sp:
                block_in_sp[sid] = (sp_d, fp_d, floor_d)
                q_sp.append(sid)

    # Scan which x64 argument registers (`rcx, rdx, r8, r9`) are written or used across the function
    tmp_seq = [0]
    micro_seq = [0]
    ret_pop_bytes = 0
    vir_blocks: list[optimizer.VirBlock] = []

    def _new_tmp() -> str:
        tmp_seq[0] += 1
        return f"t{tmp_seq[0]}"

    # Add a dedicated entry preheader `B_entry` whenever `mblocks[0]` has incoming backedges
    entry_mb_id = mblocks[0].block_id
    if mblocks[0].preds:
        pre_insns = [
            optimizer.VirInsn("ASSIGN", dst=r, args=[f"{r}_0"], bits=word_bits)
            for r in gprs
        ]
        pre_insns.append(optimizer.VirInsn("JMP", args=[entry_mb_id], bits=word_bits))
        vir_blocks.append(optimizer.VirBlock("B_entry", pre_insns))

    for mb_idx, mb in enumerate(mblocks):
        cur_bid = mb.block_id
        cur_insns: list[optimizer.VirInsn] = []
        if mb_idx == 0 and not mb.preds:
            for r in gprs:
                cur_insns.append(optimizer.VirInsn("ASSIGN", dst=r, args=[f"{r}_0"], bits=word_bits))

        sp_d, fp_d, floor_d = block_in_sp.get(cur_bid, (0, None, 0))
        pending_push_args: list[tuple[int, optimizer.Operand]] = []
        x64_written_arg_regs: set[str] = set()
        # last_flags = (kind: "cmp"|"test"|"alu", lhs, rhs, res_val, bits)
        last_flags: tuple[str, optimizer.Operand, optimizer.Operand, optimizer.Operand, int] | None = None

        def _emit_bin(subop: str, lhs: optimizer.Operand, rhs: optimizer.Operand, bits: int = word_bits) -> optimizer.Operand:
            b_mask = (1 << bits) - 1
            if isinstance(lhs, int) and isinstance(rhs, int):
                lv, rv = lhs & b_mask, rhs & b_mask
                sh_m = 63 if bits > 32 else 31
                if subop == "+":
                    return (lv + rv) & b_mask
                if subop == "-":
                    return (lv - rv) & b_mask
                if subop == "*":
                    return (lv * rv) & b_mask
                if subop == "^":
                    return (lv ^ rv) & b_mask
                if subop == "&":
                    return (lv & rv) & b_mask
                if subop == "|":
                    return (lv | rv) & b_mask
                if subop == "<<":
                    return (lv << (rv & sh_m)) & b_mask
                if subop == ">>":
                    return (lv >> (rv & sh_m)) & b_mask
            t = _new_tmp()
            cur_insns.append(optimizer.VirInsn("BINOP", dst=t, subop=subop, args=[lhs, rhs], bits=bits))
            return t

        def _emit_un(subop: str, val: optimizer.Operand, bits: int = word_bits) -> optimizer.Operand:
            b_mask = (1 << bits) - 1
            if isinstance(val, int):
                v0 = val & b_mask
                return ((-v0) & b_mask) if subop == "neg" else ((~v0) & b_mask)
            t = _new_tmp()
            cur_insns.append(optimizer.VirInsn("UNOP", dst=t, subop=subop, args=[val], bits=bits))
            return t

        def _read_reg(r_name: str) -> tuple[optimizer.Operand, int]:
            c_info = _canon_reg(r_name, is_64)
            if c_info is None:
                return (0, word_bits)
            root_r, r_bits, is_hi = c_info
            if r_bits == word_bits:
                return (root_r, word_bits)
            if is_hi:
                sh = _emit_bin(">>", root_r, 8, word_bits)
                return (_emit_bin("&", sh, 0xFF, word_bits), 8)
            return (_emit_bin("&", root_r, (1 << r_bits) - 1, word_bits), r_bits)

        def _write_reg(r_name: str, val: optimizer.Operand) -> None:
            c_info = _canon_reg(r_name, is_64)
            if c_info is None:
                return
            root_r, r_bits, is_hi = c_info
            if is_64 and root_r in ("rcx", "rdx", "r8", "r9"):
                x64_written_arg_regs.add(root_r)
            if r_bits == word_bits:
                cur_insns.append(optimizer.VirInsn("ASSIGN", dst=root_r, args=[val], bits=word_bits))
            elif is_64 and r_bits == 32:
                # x64 32-bit GPR write zero-extends into 64-bit root register!
                masked32 = _emit_bin("&", val, 0xFFFFFFFF, word_bits)
                cur_insns.append(optimizer.VirInsn("ASSIGN", dst=root_r, args=[masked32], bits=word_bits))
            elif is_hi:
                low_b = _emit_bin("&", val, 0xFF, word_bits)
                sh_b = _emit_bin("<<", low_b, 8, word_bits)
                kept = _emit_bin("&", root_r, (~0xFF00) & word_mask, word_bits)
                merged = _emit_bin("|", kept, sh_b, word_bits)
                cur_insns.append(optimizer.VirInsn("ASSIGN", dst=root_r, args=[merged], bits=word_bits))
            else:
                sub_m = (1 << r_bits) - 1
                low_v = _emit_bin("&", val, sub_m, word_bits)
                kept = _emit_bin("&", root_r, (~sub_m) & word_mask, word_bits)
                merged = _emit_bin("|", kept, low_v, word_bits)
                cur_insns.append(optimizer.VirInsn("ASSIGN", dst=root_r, args=[merged], bits=word_bits))

        def _classify_frame_slot(cs_i: capstone.CsInsn, mem: Any, op_bits: int) -> tuple[str, Any]:
            """Classify a memory operand into `("arg", "argN_0")`, `("slot", "vsp_loc_XX")`, or `("mem", addr_op)`."""
            b_nm = cs_i.reg_name(mem.base).lower() if mem.base != 0 else ""
            idx_nm = cs_i.reg_name(mem.index).lower() if mem.index != 0 else ""
            disp = int(mem.disp or 0)

            if not idx_nm and b_nm in (sp_reg, fp_reg_name):
                base_d = sp_d if b_nm == sp_reg else fp_d
                if base_d is not None:
                    entry_off = base_d + disp
                    if not is_64 and op_bits == 32 and entry_off >= 4 and (entry_off - 4) % 4 == 0:
                        a_idx = (entry_off - 4) // 4
                        if 0 <= a_idx < 8:
                            return ("arg", f"arg{a_idx}_0")
                    if is_64 and op_bits == 64 and entry_off >= 0x28 and (entry_off - 0x28) % 8 == 0:
                        a_idx = 4 + (entry_off - 0x28) // 8
                        if 4 <= a_idx < 10:
                            return ("arg", f"arg{a_idx}_0")
                    if (
                        entry_off < 0
                        and op_bits == word_bits
                        and (entry_off % word_bytes == 0)
                        and (escaped_min_off is None or entry_off < escaped_min_off)
                    ):
                        return ("slot", f"vsp_loc_{abs(entry_off):x}")

            # Build full effective address expression
            addr: optimizer.Operand | None = None
            if b_nm in ("rip", "eip"):
                addr = (eff_base + cs_i.address + cs_i.size + disp) & word_mask
            elif b_nm:
                b_op, _ = _read_reg(b_nm)
                addr = b_op
            if idx_nm:
                i_op, _ = _read_reg(idx_nm)
                sc = int(mem.scale or 1)
                scaled = _emit_bin("*", i_op, sc, word_bits) if sc > 1 else i_op
                addr = scaled if addr is None else _emit_bin("+", addr, scaled, word_bits)
            if disp != 0:
                if addr is None:
                    addr = disp & word_mask
                elif disp > 0:
                    addr = _emit_bin("+", addr, disp & word_mask, word_bits)
                else:
                    addr = _emit_bin("-", addr, (-disp) & word_mask, word_bits)
            if addr is None:
                addr = 0
            return ("mem", addr)

        def _read_op(cs_i: capstone.CsInsn, op: Any) -> tuple[optimizer.Operand, int]:
            op_bits = max(8, int(op.size or (word_bytes)) * 8)
            if op.type == cs_x86.X86_OP_IMM:
                return (int(op.imm) & ((1 << op_bits) - 1), op_bits)
            if op.type == cs_x86.X86_OP_REG:
                return _read_reg(cs_i.reg_name(op.reg))
            if op.type == cs_x86.X86_OP_MEM:
                kind, target = _classify_frame_slot(cs_i, op.mem, op_bits)
                if kind in ("arg", "slot"):
                    return (str(target), word_bits)
                t_ld = _new_tmp()
                cur_insns.append(optimizer.VirInsn("LOAD", dst=t_ld, args=[target], bits=op_bits))
                return (t_ld, op_bits)
            return (0, word_bits)

        def _write_op(cs_i: capstone.CsInsn, op: Any, val: optimizer.Operand) -> None:
            op_bits = max(8, int(op.size or (word_bytes)) * 8)
            if op.type == cs_x86.X86_OP_REG:
                _write_reg(cs_i.reg_name(op.reg), val)
            elif op.type == cs_x86.X86_OP_MEM:
                kind, target = _classify_frame_slot(cs_i, op.mem, op_bits)
                if kind == "slot":
                    cur_insns.append(optimizer.VirInsn("ASSIGN", dst=str(target), args=[val], bits=word_bits))
                elif kind == "arg":
                    # Mutating incoming stack arg slot: promote via local alias
                    cur_insns.append(optimizer.VirInsn("ASSIGN", dst=f"vsp_{target}", args=[val], bits=word_bits))
                else:
                    cur_insns.append(optimizer.VirInsn("STORE", dst=None, args=[target, val], bits=op_bits))

        def _cond_from_cc(cc_raw: str) -> tuple[optimizer.Operand, str, optimizer.Operand, int]:
            cc = cc_raw.lower()
            if last_flags is None:
                rel_d = _CC_TO_REL_OP.get(cc, "!=")
                return ("cond_0", rel_d, 0, word_bits)
            f_kind, f_lhs, f_rhs, f_res, f_bits = last_flags
            if cc in ("s", "ns"):
                return (f_res, "<s" if cc == "s" else ">=s", 0, f_bits)
            rel_op = _CC_TO_REL_OP.get(cc, "!=")
            if f_kind == "cmp":
                return (f_lhs, rel_op, f_rhs, f_bits)
            # `test reg, reg` (`f_kind == "test_self"`): OF=0, CF=0 -> `<s, <=s, >s, >=s, ==, !=` compare directly against 0!
            return (f_res, rel_op, 0, f_bits)

        def _split_micro_diamond(
            lhs_c: optimizer.Operand,
            rel_c: str,
            rhs_c: optimizer.Operand,
            c_bits: int,
            then_insns: list[optimizer.VirInsn],
            else_insns: list[optimizer.VirInsn] | None = None,
        ) -> None:
            nonlocal cur_bid, cur_insns
            micro_seq[0] += 1
            seq_i = micro_seq[0]
            then_bid = f"{mb.block_id}_m{seq_i}_t"
            join_bid = f"{mb.block_id}_m{seq_i}_j"
            if else_insns:
                else_bid = f"{mb.block_id}_m{seq_i}_f"
                cur_insns.append(optimizer.VirInsn("BR_COND", subop=rel_c, args=[lhs_c, rhs_c, then_bid, else_bid], bits=c_bits))
                vir_blocks.append(optimizer.VirBlock(cur_bid, cur_insns))
                vir_blocks.append(
                    optimizer.VirBlock(then_bid, [*then_insns, optimizer.VirInsn("JMP", args=[join_bid], bits=word_bits)])
                )
                vir_blocks.append(
                    optimizer.VirBlock(else_bid, [*else_insns, optimizer.VirInsn("JMP", args=[join_bid], bits=word_bits)])
                )
            else:
                cur_insns.append(optimizer.VirInsn("BR_COND", subop=rel_c, args=[lhs_c, rhs_c, then_bid, join_bid], bits=c_bits))
                vir_blocks.append(optimizer.VirBlock(cur_bid, cur_insns))
                vir_blocks.append(
                    optimizer.VirBlock(then_bid, [*then_insns, optimizer.VirInsn("JMP", args=[join_bid], bits=word_bits)])
                )
            cur_bid = join_bid
            cur_insns = []

        def _build_call_args(api_nm: str, explicit_pop: int) -> tuple[list[optimizer.Operand], int]:
            if is_64:
                abi_order = ["rcx", "rdx", "r8", "r9"]
                max_idx = -1
                for idx_a, r_a in enumerate(abi_order):
                    if r_a in x64_written_arg_regs:
                        max_idx = idx_a
                x64_written_arg_regs.clear()
                return (abi_order[: max_idx + 1] if max_idx >= 0 else [], 0)
            pop_b = _infer_stdcall_pop_bytes(api_nm, explicit_pop)
            if pop_b > 0:
                n_args = pop_b // 4
            else:
                # Use arguments pushed below `floor_d` since last frame baseline / cleanup
                n_args = sum(1 for sp_slot, _v in pending_push_args if sp_slot < floor_d)
                n_args = min(n_args, 8)
            # Arguments on x86 are pushed right-to-left: most recent push (`pending_push_args[-1]`) is `arg0`!
            chosen: list[optimizer.Operand] = []
            for _idx_p in range(min(n_args, len(pending_push_args))):
                _sp_s, v_arg = pending_push_args.pop()
                chosen.append(v_arg)
            if pop_b == 0:
                # Keep `pending_push_args` cleared after consuming cdecl call args
                pending_push_args.clear()
            return (chosen, pop_b)

        ins_list = mb.clean_insns
        idx_i = 0
        has_term = False
        sw_meta = mb.switch_info if mb.flow_kind == "switch" else None
        sw_capture_rva = int(sw_meta["capture_rva"]) if (sw_meta and "capture_rva" in sw_meta) else -1
        sw_dispatch_rvas = {int(r_x) for r_x in (sw_meta.get("dispatch_rvas") or ())} if sw_meta else set()
        captured_sw_scrut: optimizer.Operand | None = None

        while idx_i < len(ins_list):
            mi = ins_list[idx_i]
            idx_i += 1

            if sw_meta is not None and mi.rva == sw_capture_rva and captured_sw_scrut is None:
                s_bits = int(sw_meta.get("scrutinee_bits") or word_bits)
                raw_sc, _ = _read_reg(str(sw_meta["scrutinee_reg"]))
                if s_bits < word_bits:
                    raw_sc = _emit_bin("&", raw_sc, (1 << s_bits) - 1, s_bits)
                s_bias = int(sw_meta.get("scrutinee_bias") or 0)
                captured_sw_scrut = _emit_bin("+", raw_sc, s_bias, s_bits) if s_bias != 0 else raw_sc

            if mi.rva in sw_dispatch_rvas and mi.flow_kind != "switch":
                continue

            if mi.flow_kind == "switch" and sw_meta is not None:
                s_bits = int(sw_meta.get("scrutinee_bits") or word_bits)
                scrut_v = captured_sw_scrut
                if scrut_v is None:
                    raw_sc, _ = _read_reg(str(sw_meta["scrutinee_reg"]))
                    if s_bits < word_bits:
                        raw_sc = _emit_bin("&", raw_sc, (1 << s_bits) - 1, s_bits)
                    s_bias = int(sw_meta.get("scrutinee_bias") or 0)
                    scrut_v = _emit_bin("+", raw_sc, s_bias, s_bits) if s_bias != 0 else raw_sc
                def_bid = str(sw_meta["default_bid"])
                case_bids = [(int(cv), str(tb)) for cv, tb in sw_meta["case_bids"]]
                cur_insns.append(
                    optimizer.VirInsn("SWITCH", dst=None, args=[scrut_v, def_bid, *case_bids], bits=s_bits)
                )
                has_term = True
                break

            # Handle synthetic Penetration / Trampoline nodes first
            if mi.synth_kind == "data_mov":
                d_reg = str(mi.synth_data["dest_reg"])
                imm_v = int(mi.synth_data["imm_val"]) & word_mask
                _write_reg(d_reg, imm_v)
                continue

            if mi.synth_kind in ("ext_call", "vm_call"):
                api_nm = str(mi.synth_data.get("api") or mi.op_str or f"sub_{mi.rva:X}")
                va_t = mi.synth_data.get("target_va")
                c_args, pop_b = _build_call_args(api_nm, int(mi.synth_data.get("ret_pop_bytes") or 0))
                sp_d += pop_b
                if sp_d > floor_d:
                    floor_d = sp_d
                ret_t = _new_tmp()
                cmt = f"va=0x{va_t:X}" if isinstance(va_t, int) and va_t > 0 else ""
                cur_insns.append(
                    optimizer.VirInsn("CALL_EXT", dst=ret_t, args=[api_nm, *c_args], bits=word_bits, comment=cmt)
                )
                _write_reg(acc_reg, ret_t)
                if mi.flow_kind == "trap":
                    cur_insns.append(optimizer.VirInsn("RET", args=[acc_reg], bits=word_bits))
                    has_term = True
                    break
                continue

            if mi.synth_kind in ("tail_ext_call", "tail_vm_call"):
                api_nm = str(mi.synth_data.get("api") or mi.op_str or f"tail_{mi.rva:X}")
                va_t = mi.synth_data.get("target_va")
                c_args, _ = _build_call_args(api_nm, int(mi.synth_data.get("ret_pop_bytes") or 0))
                ret_t = _new_tmp()
                cmt = f"va=0x{va_t:X}" if isinstance(va_t, int) and va_t > 0 else ""
                cur_insns.append(
                    optimizer.VirInsn("CALL_EXT", dst=ret_t, args=[api_nm, *c_args], bits=word_bits, comment=cmt)
                )
                cur_insns.append(optimizer.VirInsn("RET", args=[ret_t], bits=word_bits))
                has_term = True
                break

            if mi.synth_kind == "vmt_call":
                base_r = str(mi.synth_data.get("base_reg") or ("rcx" if is_64 else "ecx"))
                slot_off = int(mi.synth_data.get("slot_offset") or 0)
                this_op, _ = _read_reg("rcx" if is_64 else "ecx")
                # If `call [eax + slot]` loaded vtable into `base_r` from `[this]`, pass `ecx`/`rcx` (or `base_r`)
                ret_t = _new_tmp()
                cur_insns.append(optimizer.VirInsn("CALL_VMT", dst=ret_t, args=[this_op, slot_off], bits=word_bits))
                _write_reg(acc_reg, ret_t)
                continue

            if mi.synth_kind == "pseudo_jmp" or mi.flow_kind == "jmp":
                if mb.succ_ids:
                    cur_insns.append(optimizer.VirInsn("JMP", args=[mb.succ_ids[0]], bits=word_bits))
                    has_term = True
                break

            cs_i = mi.cs_insn
            if cs_i is None:
                continue
            mn = mi.mn
            ops = cs_i.operands

            # Terminators
            if mi.flow_kind == "ret":
                if len(ops) == 1 and ops[0].type == cs_x86.X86_OP_IMM:
                    ret_pop_bytes = max(ret_pop_bytes, int(ops[0].imm))
                cur_insns.append(optimizer.VirInsn("RET", args=[acc_reg], bits=word_bits))
                has_term = True
                break

            if mi.flow_kind == "jcc":
                t_bid, f_bid = mb.succ_ids[0], mb.succ_ids[1]
                if mn in ("jecxz", "jrcxz"):
                    cx_op, cx_b = _read_reg("rcx" if mn == "jrcxz" else "ecx")
                    cur_insns.append(optimizer.VirInsn("BR_COND", subop="==", args=[cx_op, 0, t_bid, f_bid], bits=cx_b))
                elif mn.startswith("loop"):
                    cx_nm = "rcx" if is_64 else "ecx"
                    cx_v, _ = _read_reg(cx_nm)
                    dec_v = _emit_bin("-", cx_v, 1, word_bits)
                    _write_reg(cx_nm, dec_v)
                    cur_insns.append(optimizer.VirInsn("BR_COND", subop="!=", args=[dec_v, 0, t_bid, f_bid], bits=word_bits))
                else:
                    cc_s = mn[1:]
                    lhs_c, rel_c, rhs_c, c_bits = _cond_from_cc(cc_s)
                    cur_insns.append(optimizer.VirInsn("BR_COND", subop=rel_c, args=[lhs_c, rhs_c, t_bid, f_bid], bits=c_bits))
                has_term = True
                break

            if mi.flow_kind == "trap":
                cur_insns.append(optimizer.VirInsn("RET", args=[acc_reg], bits=word_bits, comment=f"trap:{mn}"))
                has_term = True
                break

            # Stack & Frame Operations
            if mn == "push" and len(ops) == 1:
                v_p, _ = _read_op(cs_i, ops[0])
                sp_d -= word_bytes
                _write_reg(sp_reg, _emit_bin("-", sp_reg, word_bytes, word_bits))
                if ops[0].type == cs_x86.X86_OP_REG and cs_i.reg_name(ops[0].reg).lower() in (
                    "ebp", "rbp", "ebx", "rbx", "esi", "rsi", "edi", "rdi", "r12", "r13", "r14", "r15"
                ):
                    if fp_d is None or cs_i.reg_name(ops[0].reg).lower() not in ("ebp", "rbp"):
                        floor_d = min(floor_d, sp_d)
                else:
                    pending_push_args.append((sp_d, v_p))
                if escaped_min_off is None or sp_d < escaped_min_off:
                    cur_insns.append(optimizer.VirInsn("ASSIGN", dst=f"vsp_loc_{abs(sp_d):x}", args=[v_p], bits=word_bits))
                else:
                    cur_insns.append(optimizer.VirInsn("STORE", args=[sp_reg, v_p], bits=word_bits))
                continue

            if mn == "pop" and len(ops) == 1:
                if escaped_min_off is None or sp_d < escaped_min_off:
                    popped_v: optimizer.Operand = f"vsp_loc_{abs(sp_d):x}"
                else:
                    popped_v = _new_tmp()
                    cur_insns.append(optimizer.VirInsn("LOAD", dst=popped_v, args=[sp_reg], bits=word_bits))
                if pending_push_args and pending_push_args[-1][0] == sp_d:
                    pending_push_args.pop()
                sp_d += word_bytes
                _write_reg(sp_reg, _emit_bin("+", sp_reg, word_bytes, word_bits))
                _write_op(cs_i, ops[0], popped_v)
                continue

            if mn == "leave":
                if fp_d is not None:
                    old_fp_slot = f"vsp_loc_{abs(fp_d):x}"
                    _write_reg(fp_reg_name, old_fp_slot)
                    sp_d = fp_d + word_bytes
                    fp_d = None
                _write_reg(sp_reg, _emit_bin("+", fp_reg_name, word_bytes, word_bits))
                pending_push_args.clear()
                continue

            # Data Movement, Zero/Sign Extension, and `lea`
            if mn in ("mov", "movabs") and len(ops) == 2:
                if ops[0].type == cs_x86.X86_OP_REG and ops[1].type == cs_x86.X86_OP_REG:
                    dr = cs_i.reg_name(ops[0].reg).lower()
                    sr = cs_i.reg_name(ops[1].reg).lower()
                    if dr == fp_reg_name and sr == sp_reg:
                        fp_d = sp_d
                        floor_d = min(floor_d, sp_d)
                    elif dr == sp_reg and sr == fp_reg_name and fp_d is not None:
                        sp_d = fp_d
                        pending_push_args.clear()
                v_src, _ = _read_op(cs_i, ops[1])
                _write_op(cs_i, ops[0], v_src)
                continue

            if mn == "movzx" and len(ops) == 2:
                v_src, s_bits = _read_op(cs_i, ops[1])
                z_v = _emit_bin("&", v_src, (1 << s_bits) - 1, word_bits)
                _write_op(cs_i, ops[0], z_v)
                continue

            if mn in ("movsx", "movsxd") and len(ops) == 2:
                v_src, s_bits = _read_op(cs_i, ops[1])
                d_bits = max(16, int(ops[0].size or word_bytes) * 8)
                if s_bits < d_bits:
                    u_v = _emit_bin("&", v_src, (1 << s_bits) - 1, word_bits)
                    sign_b = 1 << (s_bits - 1)
                    sx_v = _emit_bin("-", _emit_bin("^", u_v, sign_b, word_bits), sign_b, word_bits)
                    if d_bits < word_bits:
                        sx_v = _emit_bin("&", sx_v, (1 << d_bits) - 1, word_bits)
                    _write_op(cs_i, ops[0], sx_v)
                else:
                    _write_op(cs_i, ops[0], v_src)
                continue

            if mn in ("cbw", "cwde", "cdqe"):
                s_bits = 8 if mn == "cbw" else (16 if mn == "cwde" else 32)
                d_reg = "ax" if mn == "cbw" else ("eax" if mn == "cwde" else "rax")
                v_a, _ = _read_reg("al" if mn == "cbw" else ("ax" if mn == "cwde" else "eax"))
                sign_b = 1 << (s_bits - 1)
                sx_v = _emit_bin("-", _emit_bin("^", v_a, sign_b, word_bits), sign_b, word_bits)
                _write_reg(d_reg, sx_v)
                continue

            if mn in ("cdq", "cqo"):
                s_r = "rax" if mn == "cqo" else "eax"
                d_r = "rdx" if mn == "cqo" else "edx"
                s_b = 64 if mn == "cqo" else 32
                v_a, _ = _read_reg(s_r)
                sign_fill = _emit_un("neg", _emit_bin(">>", v_a, s_b - 1, s_b), s_b)
                _write_reg(d_r, sign_fill)
                continue

            if mn == "lea" and len(ops) == 2 and ops[1].type == cs_x86.X86_OP_MEM:
                mem = ops[1].mem
                dr = cs_i.reg_name(ops[0].reg).lower() if ops[0].type == cs_x86.X86_OP_REG else ""
                br = cs_i.reg_name(mem.base).lower() if mem.base != 0 else ""
                if mem.index == 0 and dr == sp_reg:
                    if br == sp_reg:
                        sp_d += int(mem.disp)
                    elif br == fp_reg_name and fp_d is not None:
                        sp_d = fp_d + int(mem.disp)
                    if sp_d >= floor_d:
                        pending_push_args.clear()
                elif mem.index == 0 and dr == fp_reg_name and br == sp_reg:
                    fp_d = sp_d + int(mem.disp)
                    floor_d = min(floor_d, sp_d)
                # Compute effective address algebraically (never dereference!)
                _, addr_op = _classify_frame_slot(cs_i, mem, 7)  # op_bits=7 forces pure ("mem", addr_op)
                _write_op(cs_i, ops[0], addr_op)
                continue

            if mn == "xchg" and len(ops) == 2:
                v0, _ = _read_op(cs_i, ops[0])
                v1, _ = _read_op(cs_i, ops[1])
                _write_op(cs_i, ops[0], v1)
                _write_op(cs_i, ops[1], v0)
                continue

            if mn == "xadd" and len(ops) == 2:
                v0, b0 = _read_op(cs_i, ops[0])
                v1, _ = _read_op(cs_i, ops[1])
                s_v = _emit_bin("+", v0, v1, b0 if b0 == word_bits else word_bits)
                _write_op(cs_i, ops[1], v0)
                _write_op(cs_i, ops[0], s_v)
                last_flags = ("alu", v0, v1, s_v, b0)
                continue

            if mn == "bswap" and len(ops) == 1:
                v0, b0 = _read_op(cs_i, ops[0])
                n_bytes = max(2, b0 // 8)
                acc_bs: optimizer.Operand = 0
                for bi in range(n_bytes):
                    byte_v = _emit_bin("&", _emit_bin(">>", v0, bi * 8, word_bits) if bi else v0, 0xFF, word_bits)
                    dst_sh = (n_bytes - 1 - bi) * 8
                    placed = _emit_bin("<<", byte_v, dst_sh, word_bits) if dst_sh else byte_v
                    acc_bs = placed if acc_bs == 0 else _emit_bin("|", acc_bs, placed, word_bits)
                _write_op(cs_i, ops[0], acc_bs)
                continue

            # Flag-only Comparisons (`cmp`, `test`)
            if mn == "cmp" and len(ops) == 2:
                v0, b0 = _read_op(cs_i, ops[0])
                v1, _ = _read_op(cs_i, ops[1])
                diff_v = _emit_bin("-", v0, v1, b0 if b0 in (8, 16, 32, 64) else word_bits)
                last_flags = ("cmp", v0, v1, diff_v, b0)
                continue

            if mn == "test" and len(ops) == 2:
                v0, b0 = _read_op(cs_i, ops[0])
                if ops[0].type == cs_x86.X86_OP_REG and ops[1].type == cs_x86.X86_OP_REG and ops[0].reg == ops[1].reg:
                    last_flags = ("test_self", v0, 0, v0, b0)
                else:
                    v1, _ = _read_op(cs_i, ops[1])
                    and_v = _emit_bin("&", v0, v1, b0 if b0 in (8, 16, 32, 64) else word_bits)
                    last_flags = ("alu", v0, v1, and_v, b0)
                continue

            # Conditional `setcc` & `cmovcc`
            if mn.startswith("set") and len(ops) == 1:
                cc_s = mn[3:]
                lhs_c, rel_c, rhs_c, c_bits = _cond_from_cc(cc_s)
                # Peephole: `set<cc> r; [movzx r2, r]; test r, r; jnz/jz` -> preserve `last_flags` or micro-diamond!
                tmp_set = _new_tmp()
                _split_micro_diamond(
                    lhs_c,
                    rel_c,
                    rhs_c,
                    c_bits,
                    [optimizer.VirInsn("ASSIGN", dst=f"vsp_set_{tmp_set}", args=[1], bits=word_bits)],
                    [optimizer.VirInsn("ASSIGN", dst=f"vsp_set_{tmp_set}", args=[0], bits=word_bits)],
                )
                _write_op(cs_i, ops[0], f"vsp_set_{tmp_set}")
                continue

            if mn.startswith("cmov") and len(ops) == 2 and ops[0].type == cs_x86.X86_OP_REG:
                cc_s = mn[4:]
                lhs_c, rel_c, rhs_c, c_bits = _cond_from_cc(cc_s)
                v_src, _ = _read_op(cs_i, ops[1])
                dst_r_nm = cs_i.reg_name(ops[0].reg)
                saved_cur = list(cur_insns)
                cur_insns = []
                _write_reg(dst_r_nm, v_src)
                then_part = list(cur_insns)
                cur_insns = saved_cur
                _split_micro_diamond(lhs_c, rel_c, rhs_c, c_bits, then_part, None)
                continue

            # Unary ALU (`not`, `neg`, `inc`, `dec`)
            if mn in ("not", "neg", "inc", "dec") and len(ops) == 1:
                v0, b0 = _read_op(cs_i, ops[0])
                eff_b = b0 if b0 in (8, 16, 32, 64) else word_bits
                if mn == "not":
                    res_u = _emit_un("~", v0, eff_b)
                elif mn == "neg":
                    res_u = _emit_un("neg", v0, eff_b)
                    last_flags = ("cmp", 0, v0, res_u, eff_b)
                elif mn == "inc":
                    res_u = _emit_bin("+", v0, 1, eff_b)
                    last_flags = ("alu", v0, 1, res_u, eff_b)
                else:
                    res_u = _emit_bin("-", v0, 1, eff_b)
                    last_flags = ("cmp", v0, 1, res_u, eff_b)
                _write_op(cs_i, ops[0], res_u)
                continue

            # Binary ALU (`add`, `sub`, `xor`, `and`, `or`, `sbb`, `adc`)
            if mn in ("add", "sub", "xor", "and", "or", "sbb", "adc") and len(ops) == 2:
                # Self-zeroing `xor r, r` / `sub r, r` / `sbb r, r`
                if (
                    mn in ("xor", "sub", "sbb")
                    and ops[0].type == cs_x86.X86_OP_REG
                    and ops[1].type == cs_x86.X86_OP_REG
                    and ops[0].reg == ops[1].reg
                ):
                    r_nm = cs_i.reg_name(ops[0].reg)
                    _, b0 = _read_reg(r_nm)
                    if mn == "sbb" and last_flags is not None:
                        lhs_c, rel_c, rhs_c, c_bits = _cond_from_cc("b")
                        tmp_sb = _new_tmp()
                        _split_micro_diamond(
                            lhs_c,
                            rel_c,
                            rhs_c,
                            c_bits,
                            [optimizer.VirInsn("ASSIGN", dst=f"vsp_sbb_{tmp_sb}", args=[(1 << b0) - 1], bits=word_bits)],
                            [optimizer.VirInsn("ASSIGN", dst=f"vsp_sbb_{tmp_sb}", args=[0], bits=word_bits)],
                        )
                        _write_reg(r_nm, f"vsp_sbb_{tmp_sb}")
                    else:
                        _write_reg(r_nm, 0)
                        last_flags = ("cmp", 0, 0, 0, b0)
                    continue

                if mn in ("add", "sub") and ops[0].type == cs_x86.X86_OP_REG and ops[1].type == cs_x86.X86_OP_IMM:
                    if cs_i.reg_name(ops[0].reg).lower() == sp_reg:
                        imm_s = int(ops[1].imm)
                        if mn == "sub":
                            sp_d -= imm_s
                            floor_d = min(floor_d, sp_d)
                        else:
                            sp_d += imm_s
                            if sp_d >= floor_d:
                                pending_push_args.clear()

                v0, b0 = _read_op(cs_i, ops[0])
                v1, _ = _read_op(cs_i, ops[1])
                eff_b = b0 if b0 in (8, 16, 32, 64) else word_bits
                op_map = {"add": "+", "sub": "-", "xor": "^", "and": "&", "or": "|", "adc": "+", "sbb": "-"}
                res_b = _emit_bin(op_map[mn], v0, v1, eff_b)
                _write_op(cs_i, ops[0], res_b)
                if mn in ("sub", "sbb"):
                    last_flags = ("cmp", v0, v1, res_b, eff_b)
                else:
                    last_flags = ("alu", v0, v1, res_b, eff_b)
                continue

            # Multiplication (`imul` 1/2/3-operand, `mul` 1-operand)
            if mn == "imul":
                if len(ops) == 1:
                    v_m, bm = _read_op(cs_i, ops[0])
                    v_a, _ = _read_reg(acc_reg if bm == word_bits else "eax")
                    prod = _emit_bin("*", v_a, v_m, word_bits)
                    _write_reg(acc_reg if bm == word_bits else "eax", prod)
                elif len(ops) == 2:
                    v0, b0 = _read_op(cs_i, ops[0])
                    v1, _ = _read_op(cs_i, ops[1])
                    prod = _emit_bin("*", v0, v1, b0 if b0 in (16, 32, 64) else word_bits)
                    _write_op(cs_i, ops[0], prod)
                elif len(ops) == 3:
                    v1, b1 = _read_op(cs_i, ops[1])
                    v2, _ = _read_op(cs_i, ops[2])
                    prod = _emit_bin("*", v1, v2, b1 if b1 in (16, 32, 64) else word_bits)
                    _write_op(cs_i, ops[0], prod)
                continue

            if mn == "mul" and len(ops) == 1:
                v_m, bm = _read_op(cs_i, ops[0])
                v_a, _ = _read_reg(acc_reg if bm == word_bits else "eax")
                prod = _emit_bin("*", v_a, v_m, word_bits)
                _write_reg(acc_reg if bm == word_bits else "eax", prod)
                continue

            # Shifts & Rotates (`shl`, `sal`, `shr`, `sar`, `rol`, `ror`)
            if mn in ("shl", "sal", "shr", "sar", "rol", "ror") and len(ops) in (1, 2):
                v0, b0 = _read_op(cs_i, ops[0])
                cnt_op, _ = _read_op(cs_i, ops[1]) if len(ops) == 2 else (1, 8)
                eff_b = b0 if b0 in (8, 16, 32, 64) else word_bits
                if mn in ("shl", "sal"):
                    res_s = _emit_bin("<<", v0, cnt_op, eff_b)
                elif mn == "shr":
                    u_v = _emit_bin("&", v0, (1 << eff_b) - 1, word_bits) if eff_b < word_bits else v0
                    res_s = _emit_bin(">>", u_v, cnt_op, eff_b)
                elif mn == "sar":
                    u_v = _emit_bin("&", v0, (1 << eff_b) - 1, word_bits) if eff_b < word_bits else v0
                    if isinstance(cnt_op, int):
                        k = cnt_op & (63 if eff_b > 32 else 31)
                        if k == 0:
                            res_s = u_v
                        elif k >= eff_b:
                            res_s = _emit_un("neg", _emit_bin(">>", u_v, eff_b - 1, eff_b), eff_b)
                        else:
                            sh_u = _emit_bin(">>", u_v, k, eff_b)
                            sign_sh = 1 << (eff_b - 1 - k)
                            res_s = _emit_bin("-", _emit_bin("^", sh_u, sign_sh, eff_b), sign_sh, eff_b)
                    else:
                        res_s = _emit_bin(">>", u_v, cnt_op, eff_b)
                else:
                    # `rol` / `ror`
                    u_v = _emit_bin("&", v0, (1 << eff_b) - 1, word_bits) if eff_b < word_bits else v0
                    if isinstance(cnt_op, int):
                        k = cnt_op % eff_b
                        if k == 0:
                            res_s = u_v
                        elif mn == "rol":
                            res_s = _emit_bin("|", _emit_bin("<<", u_v, k, eff_b), _emit_bin(">>", u_v, eff_b - k, eff_b), eff_b)
                        else:
                            res_s = _emit_bin("|", _emit_bin(">>", u_v, k, eff_b), _emit_bin("<<", u_v, eff_b - k, eff_b), eff_b)
                    else:
                        inv_k = _emit_bin("-", eff_b, cnt_op, eff_b)
                        if mn == "rol":
                            res_s = _emit_bin("|", _emit_bin("<<", u_v, cnt_op, eff_b), _emit_bin(">>", u_v, inv_k, eff_b), eff_b)
                        else:
                            res_s = _emit_bin("|", _emit_bin(">>", u_v, cnt_op, eff_b), _emit_bin("<<", u_v, inv_k, eff_b), eff_b)
                _write_op(cs_i, ops[0], res_s)
                last_flags = ("alu", v0, cnt_op, res_s, eff_b)
                continue

        if not has_term:
            if mb.flow_kind == "jmp" and mb.succ_ids:
                cur_insns.append(optimizer.VirInsn("JMP", args=[mb.succ_ids[0]], bits=word_bits))
            else:
                cur_insns.append(optimizer.VirInsn("RET", args=[acc_reg], bits=word_bits))

        vir_blocks.append(optimizer.VirBlock(cur_bid, cur_insns))

    fidelity = "mutation_ssa_complete" if cfg_rep.get("is_complete") else "mutation_ssa_partial"
    fn = optimizer.VirFunction(
        name=fn_nm,
        arch=arch,
        vm_enter_rva=fn_rva,
        callsite_rva=None,
        pushed_key=None,
        blocks=vir_blocks,
        fidelity=fidelity,
        raw_vm_steps=int(cfg_rep.get("raw_insns") or 0),
        ret_pop_bytes=ret_pop_bytes,
    )
    fn.recompute_cfg_links()
    fn.initial_ir_insns = sum(len(b.insns) for b in fn.blocks)
    fn.optimized_ir_insns = fn.initial_ir_insns
    return fn


# ---------------------------------------------------------------------------
# Stage 4: End-to-End Mutation Deobfuscation & Pseudo-C Facade
# ---------------------------------------------------------------------------
def deobfuscate_mutated_function(
    pe_path: str | Path,
    at_rva: int | str,
    *,
    image_path: str | Path | None = None,
    lab_dir: str | Path | None = None,
    func_name: str | None = None,
    max_insns: int = 800,
    max_blocks: int = 128,
    ctx: core.AnalysisContext | None = None,
    authority: namer.SymbolAuthority | None = None,
    typed_c: bool = False,
    de_ssa: bool = False,
) -> dict[str, Any]:
    """End-to-end read-only deobfuscation of a mutated native/hybrid x86 or x64 function."""
    t0 = time.perf_counter()
    cfg_rep = recover_mutated_cfg(
        pe_path,
        at_rva,
        image_path=image_path,
        lab_dir=lab_dir,
        max_insns=max_insns,
        max_blocks=max_blocks,
        ctx=ctx,
        authority=authority,
    )
    eff_ctx = ctx if ctx is not None else cfg_rep.get("_ctx")
    vir_fn = lift_mutated_cfg_to_vir(cfg_rep, func_name=func_name)

    # Track original top-level `jcc` block IDs (excluding micro-diamond `_m<N>_` blocks)
    # to measure exact algebraic opaque-predicate branches folded during SSA + SiMBA + SCCP!
    orig_jcc_bids = {
        mb.block_id
        for mb in cfg_rep["blocks"]
        if mb.flow_kind == "jcc" and len(set(mb.succ_ids)) == 2
    }
    pre_opt_br_total = sum(1 for b in vir_fn.blocks for i in b.insns if i.op == "BR_COND")

    t_opt0 = time.perf_counter()
    optimizer.optimize_vir(vir_fn)
    optimize_ms = round((time.perf_counter() - t_opt0) * 1000.0, 2)

    post_opt_br_total = sum(1 for b in vir_fn.blocks for i in b.insns if i.op == "BR_COND")
    opaque_branches_folded = max(0, min(len(orig_jcc_bids), pre_opt_br_total - post_opt_br_total))
    if pre_opt_br_total > post_opt_br_total and opaque_branches_folded == 0:
        opaque_branches_folded = pre_opt_br_total - post_opt_br_total

    type_info_obj: Any = None
    type_info_dict: dict[str, Any] | None = None
    reconstructed_structs: list[dict[str, Any]] = []
    try:
        from . import typing_pass as _typing_pass  # type: ignore[attr-defined]
        type_info_obj = _typing_pass.infer_function_types(vir_fn, ctx=eff_ctx)
        if hasattr(type_info_obj, "to_dict"):
            type_info_dict = type_info_obj.to_dict()
            reconstructed_structs = list(type_info_dict.get("structs") or [])
    except Exception:
        type_info_obj = None

    sig_params = inspect.signature(codegen.emit_pseudo_c).parameters
    if "typed" in sig_params and "de_ssa" in sig_params:
        extra_kw: dict[str, Any] = {}
        if "ctx" in sig_params:
            extra_kw["ctx"] = eff_ctx
        if "type_info" in sig_params and type_info_obj is not None:
            extra_kw["type_info"] = type_info_obj
        typed_pseudo_c = codegen.emit_pseudo_c(vir_fn, typed=True, de_ssa=True, **extra_kw)
        if typed_c:
            pseudo_c = typed_pseudo_c
        elif de_ssa:
            pseudo_c = codegen.emit_pseudo_c(vir_fn, typed=False, de_ssa=True, **extra_kw)
        else:
            pseudo_c = codegen.emit_pseudo_c(vir_fn)
    else:
        pseudo_c = codegen.emit_pseudo_c(vir_fn)
        typed_pseudo_c = pseudo_c

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    cleaned_blocks_out = [
        {
            "block_id": mb.block_id,
            "start_rva": f"0x{mb.start_rva:X}",
            "raw_insn_count": len(mb.raw_insns),
            "surviving_insn_count": len(mb.clean_insns),
            "flow_kind": mb.flow_kind,
            "succs": list(mb.succ_ids),
            "insns": [
                f"0x{mi.rva:X}: {mi.mn} {mi.op_str}".strip()
                + (f"  ; {mi.comment}" if mi.comment else "")
                for mi in mb.clean_insns
            ],
        }
        for mb in cfg_rep["blocks"]
    ]

    raw_cnt = int(cfg_rep["raw_insns"])
    surv_cnt = int(cfg_rep["surviving_insns"])
    opt_cnt = int(vir_fn.optimized_ir_insns)
    red_ratio = round(max(0.0, 1.0 - (opt_cnt / max(raw_cnt, vir_fn.initial_ir_insns, 1))), 4)

    stats = {
        "raw_insns": raw_cnt,
        "surviving_insns": surv_cnt,
        "initial_ir_insns": int(vir_fn.initial_ir_insns),
        "optimized_ir_insns": opt_cnt,
        "reduction_ratio": red_ratio,
        "jmp_chains_folded": int(cfg_rep["jmp_chains_folded"]),
        "trampolines_folded": int(cfg_rep["trampolines_folded"]),
        "opaque_branches_folded": int(opaque_branches_folded),
        "stubs_penetrated": int(cfg_rep["stubs_penetrated"]),
        "fake_trailers_skipped": int(cfg_rep["fake_trailers_skipped"]),
        "jump_tables_recovered": int(cfg_rep.get("jump_tables_recovered") or 0),
        "switch_cases_recovered": int(cfg_rep.get("switch_cases_recovered") or 0),
        "elapsed_ms": elapsed_ms,
    }

    return {
        "function": vir_fn.to_dict(),
        "pseudo_c": pseudo_c,
        "typed_pseudo_c": typed_pseudo_c,
        "type_info": type_info_dict,
        "reconstructed_structs": reconstructed_structs,
        "fidelity": vir_fn.fidelity,
        "cleaned_blocks": cleaned_blocks_out,
        "deobfuscation_stats": stats,
        "external_calls": cfg_rep["external_calls"],
        "vm_calls": cfg_rep["vm_calls"],
        "optimize_ms": optimize_ms,
        "_vir_fn": vir_fn,
    }
