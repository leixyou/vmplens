"""Five-Stage VMProtect Semantic Engine & Mechanism Scanner (Mechanisms M1-M10).

Upgrades VMPLens from a single-block register read/write bag to a source-aligned
semantic analysis pipeline grounded in VMProtect 3.5.1 (``core/intel.cc``,
``core/processors.cc``) and empirical reverse-engineering campaigns:

  - Legacy API (100% backward compatible):
      ``Effect``, ``fam()``, ``effect(block)``, ``summarise(pe_path, image_path=None)``
  - Stage 0 (``scan_vm_mechanisms``):
      Whole-binary detector for ``vtClassic`` vs ``vtAdvanced`` (M2), bytecode
      ``backward_direction_`` & multi-VM handoffs (M3), ``check_stack`` shared tail
      anchors (M6), ``VM_ENTER``/``VM_EXIT`` ``registr_order_`` frames (M7), salted
      ``cmCrc`` integrity loops (M8), ``cmSyscall`` & WOW64 ``0x33`` Heaven's Gate
      64-bit bridges (M9), and 4KB page materialisation profiles (M10).
  - Stage 1 (``chain_liveness`` / ``clean_insns``):
      Cross-block backward dataflow liveness & dead-instruction elimination (stripping
      VMP junk mutations, self-NOPs, dead partial-register writes, and dead flag ops).
  - Stage 2 (``resolve_stub_chain`` / ``resolve_all_stubs``):
      Abstract interpreter resolving all 4 VMP import/relocation stub variants (M1:
      ``CALL_STUB``, ``PREFIX_SPLIT_CALL_STUB``, ``TAIL_JMP_STUB``, and ``DATA_MOV_STUB``
      without ``xchg [esp], reg``) plus M4 ``IntelObfuscation`` scratch-stack slots and
      ``call+add [esp]+ret`` pseudo-call jumps, with optional ``namer.SymbolAuthority``
      symbol verification.
  - Stage 3 (``lift_handler``):
      Symbolic execution engine lifting cleaned VM handler blocks/chains into register,
      virtual-stack (``VSP``), context-frame (``VCTX``), and memory (``Mem``) formulas,
      and classifying handlers into 18 source-aligned VMP archetypes (including
      ``VNOR``, ``VNAND``, ``VADD``, ``VLOAD_MEM8`` at ``0x4EB1EF``, ``VREG_LOAD``,
      ``VREG_STORE``, ``VSTACK_CHECK``, ``VCRC32``, ``VSYSCALL``).
  - Stage 4 (``extract_addr_chain`` / ``eval_addr_chain`` / ``decode_addr_chain_steps``):
      10-operator ``ValueCryptor``/``OpcodeCryptor`` algebraic extractor and reversible
      modular solver (M5, including x64 ``push crypt_reg; op dword ptr [rsp], reg32; pop``).
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
import re
import struct
from typing import Any

from capstone import CS_ARCH_X86, CS_MODE_32, CS_MODE_64, Cs

from . import core
from . import namer


# ---------------------------------------------------------------------------
# Legacy Per-Block Effect Model (Backward Compatible)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Effect:
    reads: frozenset[str]
    writes: frozenset[str]
    mem_read: bool
    mem_write: bool

    @property
    def sig(self) -> str:
        r = ",".join(sorted(self.reads))
        w = ",".join(sorted(self.writes))
        m = ("R" if self.mem_read else "") + ("W" if self.mem_write else "")
        return f"r[{r}] w[{w}] mem[{m}]"

    @property
    def empty(self) -> bool:
        return not (self.reads or self.writes or self.mem_read or self.mem_write)


_MEM_RE = re.compile(r"\[([^\]]+)\]")
_REG_TOKEN = re.compile(r"\b([a-z][a-z0-9]{1,3})\b")
_MEM_BASE_DISP_RE = re.compile(
    r"\[\s*([a-z][a-z0-9]{1,3})(?:\s*([+-])\s*(0x[0-9a-fA-F]+|\d+))?\s*\]",
    re.IGNORECASE,
)


_X64_DIRECT_REGS = {"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp"}


def fam(token: str) -> str | None:
    t = token.strip().lower()
    if t in core._REG_FAMILY:
        return core._REG_FAMILY[t]
    if t in _X64_DIRECT_REGS:
        return t
    return None


def _regs_in(expr: str) -> set[str]:
    out: set[str] = set()
    for m in _REG_TOKEN.finditer(expr.lower()):
        f = fam(m.group(1))
        if f:
            out.add(f)
    return out


_READ_WRITE_BOTH = {
    "add", "sub", "xor", "or", "and", "adc", "sbb",
    "rol", "ror", "rcl", "rcr", "shl", "shr", "sal", "sar", "shld", "shrd",
    "imul", "xadd", "btc", "btr", "bts",
}
_WRITE_ONLY_DST = {"mov", "movzx", "movsx", "movsxd", "lea", "setne", "sete", "seta", "setb", "setg", "setl"}
_UNARY_RW = {"inc", "dec", "not", "neg", "bswap"}
_FLAG_ONLY_OPS = {"cmp", "test", "bt"}


def effect(block: core.Block) -> Effect:
    """Compute a coarse register/memory effect summary for a basic block."""
    reads: set[str] = set()
    writes: set[str] = set()
    mem_r = False
    mem_w = False

    def use_src(op: str) -> None:
        nonlocal mem_r
        for m in _MEM_RE.finditer(op):
            mem_r = True
            for r in _regs_in(m.group(1)):
                if r not in writes:
                    reads.add(r)
        if "[" not in op:
            for r in _regs_in(op):
                if r not in writes:
                    reads.add(r)

    def def_dst(op: str, also_read: bool = False) -> None:
        nonlocal mem_w, mem_r
        if "[" in op:
            mem_w = True
            if also_read:
                mem_r = True
            for m in _MEM_RE.finditer(op):
                for r in _regs_in(m.group(1)):
                    if r not in writes:
                        reads.add(r)
            return
        for r in _regs_in(op):
            if also_read and r not in writes:
                reads.add(r)
            writes.add(r)

    for ins in block.insns:
        mn = ins.mnemonic.lower()
        if mn in ("jmp", "call", "ret", "retn", "retf", "nop") or mn.startswith("j"):
            continue
        ops = [p.strip() for p in ins.op_str.split(",") if p.strip()]
        if mn == "push":
            if ops:
                use_src(ops[0])
            mem_w = True
        elif mn == "pop":
            mem_r = True
            if ops:
                def_dst(ops[0])
        elif mn in _FLAG_ONLY_OPS and len(ops) >= 2:
            use_src(ops[0])
            use_src(ops[1])
        elif mn in _WRITE_ONLY_DST and len(ops) == 2:
            if mn == "lea":
                for m in _MEM_RE.finditer(ops[1]):
                    for r in _regs_in(m.group(1)):
                        if r not in writes:
                            reads.add(r)
            else:
                use_src(ops[1])
            def_dst(ops[0], also_read=False)
        elif mn in _READ_WRITE_BOTH and len(ops) >= 2:
            use_src(ops[1])
            def_dst(ops[0], also_read=True)
        elif mn in _UNARY_RW and len(ops) == 1:
            def_dst(ops[0], also_read=True)
        elif mn == "xchg" and len(ops) == 2:
            use_src(ops[0])
            use_src(ops[1])
            def_dst(ops[0], also_read=True)
            def_dst(ops[1], also_read=True)
        else:
            for op in ops[1:]:
                use_src(op)
            if ops:
                def_dst(ops[0], also_read=True)

    return Effect(
        reads=frozenset(reads),
        writes=frozenset(writes),
        mem_read=mem_r,
        mem_write=mem_w,
    )


# ---------------------------------------------------------------------------
# Stage 1: Cross-Block Liveness & Dead-Instruction Elimination
# ---------------------------------------------------------------------------

_FULL_REGS_32_64 = {
    "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp",
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
    "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
}

_FLAG_CONSUMERS = {
    "adc", "sbb", "rcl", "rcr", "pushf", "pushfd", "pushfq", "lahf",
}
_FLAG_SETTERS = {
    "add", "sub", "xor", "or", "and", "adc", "sbb", "neg", "inc", "dec",
    "shl", "shr", "sal", "sar", "shld", "shrd", "rol", "ror", "rcl", "rcr",
    "imul", "mul", "div", "idiv", "cmp", "test", "bt", "bts", "btr", "btc",
    "popf", "popfd", "popfq", "sahf", "clc", "stc", "cmc",
}


@dataclass(frozen=True)
class TaggedInsn:
    insn: core.Insn
    tag: str  # LIVE_WRITE, DEAD_WRITE, SELF_NOP, DEAD_FLAG, FLAG_OP, MEMORY, CONTROL

    @property
    def is_live(self) -> bool:
        return self.tag not in ("DEAD_WRITE", "SELF_NOP", "DEAD_FLAG")


@dataclass(frozen=True)
class LivenessResult:
    total_insns: int
    live_insns: int
    dead_insns: int
    junk_ratio: float
    tagged_insns: tuple[TaggedInsn, ...]
    surviving_insns: tuple[core.Insn, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_insns": self.total_insns,
            "live_insns": self.live_insns,
            "dead_insns": self.dead_insns,
            "junk_ratio": round(self.junk_ratio, 4),
            "surviving_preview": [
                f"0x{i.rva:X}: {i.mnemonic} {i.op_str}".strip()
                for i in self.surviving_insns[:24]
            ],
        }


def _root_regs_in(expr: str) -> set[str]:
    out: set[str] = set()
    for m in _REG_TOKEN.finditer(expr.lower()):
        f = core._root_fam(m.group(1))
        if f:
            out.add(f)
    return out


_X64_ZEROEXT_32_REGS = frozenset({
    "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp",
    "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d",
})


def _is_self_nop(ins: core.Insn, arch: core.Arch = core.Arch.X86) -> bool:
    mn = ins.mnemonic.lower()
    if mn in ("nop", "fnop"):
        return True
    ops = [p.strip().lower() for p in ins.op_str.split(",") if p.strip()]
    if mn in ("mov", "xchg") and len(ops) == 2 and ops[0] == ops[1] and "[" not in ops[0]:
        # On x64, `mov eax, eax` zero-extends bits [31:0] into [63:0] (clears upper 32 bits of rax),
        # so it is a live zero-extension rather than a no-op!
        if mn == "mov" and arch is core.Arch.X64 and ops[0] in _X64_ZEROEXT_32_REGS:
            return False
        return True
    if mn == "lea" and len(ops) == 2:
        dst = ops[0]
        m = _MEM_BASE_DISP_RE.fullmatch(ops[1])
        if m and m.group(1).lower() == dst:
            disp = int(m.group(3), 0) if m.group(3) else 0
            if disp == 0:
                return True
    return False


_SYS_REG_TOKENS = frozenset({
    "dr0", "dr1", "dr2", "dr3", "dr4", "dr5", "dr6", "dr7",
    "cr0", "cr2", "cr3", "cr4", "cr8",
    "cs", "ds", "es", "fs", "gs", "ss",
})
_SIMD_REG_RE = re.compile(r"\b(?:xmm|ymm|zmm|mm|st)\d*\b")
_ALWAYS_PRESERVE_MNEMONICS = frozenset({
    "cld", "std", "clc", "stc", "cmc", "cli", "sti", "sahf",
    "rdtsc", "rdtscp", "cpuid", "rdmsr", "wrmsr", "rdpmc", "xgetbv", "xsetbv",
    "lfence", "mfence", "sfence", "pause", "invlpg", "wbinvd", "rsm",
    "wait", "fwait", "stmxcsr", "ldmxcsr", "fxsave", "fxrstor", "xsave", "xrstor",
    "emms", "femms", "vzeroupper", "vzeroall", "clflush", "prefetchnta",
    "prefetcht0", "prefetcht1", "prefetcht2", "prefetchw",
    "sidt", "sgdt", "sldt", "str", "smsw", "lidt", "lgdt", "lldt", "ltr", "lmsw",
})
_STRING_OP_BASES = frozenset({
    "movsb", "movsw", "movsd", "movsq",
    "stosb", "stosw", "stosd", "stosq",
    "scasb", "scasw", "scasd", "scasq",
    "cmpsb", "cmpsw", "cmpsd", "cmpsq",
    "lodsb", "lodsw", "lodsd", "lodsq",
})


def _classify_insn_df(ins: core.Insn) -> tuple[
    set[str],  # read root regs
    set[str],  # written root regs
    set[str],  # killed root regs (full register overwrite)
    bool,      # has_mem_side_effect (mem write or stack pointer mutation)
    bool,      # is_control
    bool,      # reads_flags
    bool,      # writes_flags
    bool,      # pure_flag_op (writes only flags, no registers/memory)
]:
    mn_raw = ins.mnemonic.lower().strip()
    is_lock = mn_raw.startswith("lock ")
    mn = mn_raw[5:].strip() if is_lock else mn_raw
    ops = [p.strip() for p in ins.op_str.split(",") if p.strip()]
    op_low_all = ins.op_str.lower()

    reads: set[str] = set()
    writes: set[str] = set()
    kills: set[str] = set()
    mem_side_effect = is_lock
    is_control = False
    reads_flags = (
        mn in _FLAG_CONSUMERS
        or mn == "lahf"
        or (mn.startswith("j") and mn != "jmp")
        or mn.startswith("cmov")
        or mn.startswith("set")
    )
    writes_flags = mn in _FLAG_SETTERS or mn in ("sahf", "clc", "stc", "cmc", "cld", "std")
    pure_flag_op = mn in ("cmp", "test", "bt")

    if mn in ("jmp", "ljmp", "call", "ret", "retn", "retf", "iret", "iretd", "iretq", "syscall", "sysenter", "int", "int3", "into", "ud2") or mn.startswith("j") or mn.startswith("loop"):
        is_control = True
        for op in ops:
            reads |= _root_regs_in(op)
        if mn.startswith("loop"):
            reads.add("ecx")
            writes.add("ecx")
        if mn in ("ret", "retn", "retf", "iret", "iretd", "iretq", "call"):
            reads.add("esp")
            writes.add("esp")
            mem_side_effect = True
        return reads, writes, kills, mem_side_effect, is_control, reads_flags, writes_flags, pure_flag_op

    # Flag/direction/system/barrier instructions that must never be eliminated as dead writes
    if mn in _ALWAYS_PRESERVE_MNEMONICS:
        for op in ops:
            reads |= _root_regs_in(op)
        if mn == "sahf":
            reads.add("eax")
        elif mn == "cpuid":
            reads |= {"eax", "ecx"}
            writes |= {"eax", "ebx", "ecx", "edx"}
            kills |= {"eax", "ebx", "ecx", "edx"}
        elif mn in ("rdtsc", "rdtscp"):
            writes |= {"eax", "edx"}
            kills |= {"eax", "edx"}
            if mn == "rdtscp":
                writes.add("ecx")
                kills.add("ecx")
        elif mn == "rdmsr":
            reads.add("ecx")
            writes |= {"eax", "edx"}
            kills |= {"eax", "edx"}
        elif mn == "wrmsr":
            reads |= {"eax", "ecx", "edx"}
        elif mn == "xgetbv":
            reads.add("ecx")
            writes |= {"eax", "edx"}
        mem_side_effect = True
        return reads, writes, kills, mem_side_effect, is_control, reads_flags, writes_flags, pure_flag_op

    # x87 FPU (`f*` except `fnop`) and SSE/AVX/MMX vector instructions: preserve side effects & base regs
    if (mn.startswith("f") and mn != "fnop") or _SIMD_REG_RE.search(op_low_all):
        for op in ops:
            reads |= _root_regs_in(op)
            if "[" not in op:
                rf = core._root_fam(op.lower())
                if rf:
                    writes.add(rf)
        mem_side_effect = True
        return reads, writes, kills, mem_side_effect, is_control, reads_flags, writes_flags, pure_flag_op

    if mn == "lahf":
        reads_flags = True
        writes.add("eax")
        return reads, writes, kills, mem_side_effect, is_control, reads_flags, writes_flags, pure_flag_op

    if mn in ("cdq", "cqo", "cwd"):
        reads.add("eax")
        writes.add("edx")
        if mn in ("cdq", "cqo"):
            kills.add("edx")
        return reads, writes, kills, mem_side_effect, is_control, reads_flags, writes_flags, pure_flag_op

    if mn in ("cbw", "cwde", "cdqe"):
        reads.add("eax")
        writes.add("eax")
        return reads, writes, kills, mem_side_effect, is_control, reads_flags, writes_flags, pure_flag_op

    if mn in ("xlat", "xlatb"):
        reads |= {"eax", "ebx"}
        writes.add("eax")
        return reads, writes, kills, mem_side_effect, is_control, reads_flags, writes_flags, pure_flag_op

    if mn in ("push", "pushf", "pushfd", "pushfq"):
        if ops:
            reads |= _root_regs_in(ops[0])
        if mn in ("pushf", "pushfd", "pushfq"):
            reads_flags = True
        reads.add("esp")
        writes.add("esp")
        mem_side_effect = True
        return reads, writes, kills, mem_side_effect, is_control, reads_flags, writes_flags, pure_flag_op

    if mn in ("pop", "popf", "popfd", "popfq"):
        reads.add("esp")
        writes.add("esp")
        mem_side_effect = True
        if mn in ("popf", "popfd", "popfq"):
            writes_flags = True
        if ops:
            dst = ops[0].lower()
            if "[" in dst:
                reads |= _root_regs_in(dst)
            else:
                rf = core._root_fam(dst)
                if rf:
                    writes.add(rf)
                    if dst in _FULL_REGS_32_64:
                        kills.add(rf)
        return reads, writes, kills, mem_side_effect, is_control, reads_flags, writes_flags, pure_flag_op

    # String instructions with optional `rep`/`repe`/`repz`/`repne`/`repnz` prefix
    mn_parts = mn.split()
    str_base = mn_parts[-1] if mn_parts else ""
    has_rep = len(mn_parts) >= 2 and mn_parts[0] in ("rep", "repe", "repz", "repne", "repnz")
    if str_base in _STRING_OP_BASES:
        if has_rep:
            reads.add("ecx")
            writes.add("ecx")
        if str_base.startswith("movs"):
            reads |= {"esi", "edi"}
            writes |= {"esi", "edi"}
            mem_side_effect = True
        elif str_base.startswith("stos"):
            reads |= {"eax", "edi"}
            writes.add("edi")
            mem_side_effect = True
        elif str_base.startswith("scas"):
            reads |= {"eax", "edi"}
            writes.add("edi")
            writes_flags = True
            mem_side_effect = True
        elif str_base.startswith("cmps"):
            reads |= {"esi", "edi"}
            writes |= {"esi", "edi"}
            writes_flags = True
            mem_side_effect = True
        elif str_base.startswith("lods"):
            reads.add("esi")
            writes |= {"esi", "eax"}
            if str_base in ("lodsd", "lodsq"):
                kills.add("eax")
            if has_rep:
                mem_side_effect = True
        return reads, writes, kills, mem_side_effect, is_control, reads_flags, writes_flags, pure_flag_op

    if pure_flag_op:
        for op in ops:
            reads |= _root_regs_in(op)
        return reads, writes, kills, mem_side_effect, is_control, reads_flags, writes_flags, pure_flag_op

    if mn in ("mov", "movabs", "movzx", "movsx", "movsxd", "lea") and len(ops) == 2:
        dst, src = ops[0].lower(), ops[1].lower()
        reads |= _root_regs_in(src)
        # Preserve debug/control/segment register moves (`mov dr0, eax`, `mov eax, cr0`, `mov fs:[0], eax`)
        if dst in _SYS_REG_TOKENS or src in _SYS_REG_TOKENS or "fs:" in dst or "gs:" in dst:
            reads |= _root_regs_in(dst)
            mem_side_effect = True
            rf_s = core._root_fam(dst)
            if rf_s:
                writes.add(rf_s)
            return reads, writes, kills, mem_side_effect, is_control, reads_flags, writes_flags, pure_flag_op
        if "[" in dst:
            reads |= _root_regs_in(dst)
            mem_side_effect = True
        else:
            rf = core._root_fam(dst)
            if rf:
                writes.add(rf)
                if dst in _FULL_REGS_32_64:
                    kills.add(rf)
                if rf == "esp":
                    mem_side_effect = True
        return reads, writes, kills, mem_side_effect, is_control, reads_flags, writes_flags, pure_flag_op

    if mn in ("xor", "sub") and len(ops) == 2:
        d0, s0 = ops[0].lower(), ops[1].lower()
        if d0 == s0 and "[" not in d0:
            rf = core._root_fam(d0)
            if rf:
                writes.add(rf)
                if d0 in _FULL_REGS_32_64:
                    kills.add(rf)
            return reads, writes, kills, mem_side_effect, is_control, reads_flags, writes_flags, pure_flag_op

    if mn in ("xchg", "xadd") and len(ops) == 2:
        for op in ops:
            reads |= _root_regs_in(op)
            if "[" in op:
                mem_side_effect = True
            else:
                rf = core._root_fam(op.lower())
                if rf:
                    writes.add(rf)
                    if rf == "esp":
                        mem_side_effect = True
        return reads, writes, kills, mem_side_effect, is_control, reads_flags, writes_flags, pure_flag_op

    if mn == "cmpxchg" and len(ops) == 2:
        reads.add("eax")
        writes.add("eax")
        for op in ops:
            reads |= _root_regs_in(op)
        if "[" in ops[0]:
            mem_side_effect = True
        else:
            rf = core._root_fam(ops[0].lower())
            if rf:
                writes.add(rf)
        writes_flags = True
        return reads, writes, kills, mem_side_effect, is_control, reads_flags, writes_flags, pure_flag_op

    if mn in ("mul", "imul", "div", "idiv") and len(ops) == 1:
        reads |= _root_regs_in(ops[0]) | {"eax", "edx"}
        writes |= {"eax", "edx"}
        return reads, writes, kills, mem_side_effect, is_control, reads_flags, writes_flags, pure_flag_op

    # General 1- or 2-operand read-modify-write or setcc/cmov
    for op in ops[1:]:
        reads |= _root_regs_in(op)
    if ops:
        dst = ops[0].lower()
        if "[" in dst:
            reads |= _root_regs_in(dst)
            mem_side_effect = True
        else:
            rf = core._root_fam(dst)
            if rf:
                if not mn.startswith("set"):
                    reads.add(rf)
                writes.add(rf)
                if rf == "esp":
                    mem_side_effect = True

    return reads, writes, kills, mem_side_effect, is_control, reads_flags, writes_flags, pure_flag_op


def chain_liveness(
    blocks_or_insns: list[core.Block] | list[core.Insn] | core.Block,
    live_out_regs: set[str] | None = None,
    arch: core.Arch = core.Arch.X86,
) -> LivenessResult:
    """Run backward cross-block register & flag liveness analysis across a block or chain.

    Eliminates:
      - ``SELF_NOP`` (``xchg r, r``, ``lea r, [r+0]``, ``nop``; preserves x64 ``mov r32, r32`` zero-ext)
      - ``DEAD_WRITE`` (register mutations whose target register is overwritten by a later
        full-register write before any intervening read, and whose flags are not consumed)
      - ``DEAD_FLAG`` (``cmp``/``test``/``bt`` whose flags are overwritten before any consumer)
    """
    if isinstance(blocks_or_insns, core.Block):
        insns = list(blocks_or_insns.insns)
    elif blocks_or_insns and isinstance(blocks_or_insns[0], core.Block):
        insns = [
            ins
            for blk in blocks_or_insns  # type: ignore[union-attr]
            for ins in blk.insns
        ]
    else:
        insns = list(blocks_or_insns)  # type: ignore[arg-type]

    if not insns:
        return LivenessResult(0, 0, 0, 0.0, (), ())

    # All general registers are assumed live at chain exit unless overwritten before read
    default_live = {
        "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp",
        "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
    }
    live_regs: set[str] = set(live_out_regs) if live_out_regs is not None else set(default_live)
    flags_live = False

    tagged_rev: list[TaggedInsn] = []

    for ins in reversed(insns):
        if _is_self_nop(ins, arch=arch):
            tagged_rev.append(TaggedInsn(ins, "SELF_NOP"))
            continue

        reads, writes, kills, mem_side, is_ctrl, r_flags, w_flags, pure_flag = _classify_insn_df(ins)

        if is_ctrl:
            tagged_rev.append(TaggedInsn(ins, "CONTROL"))
            live_regs = (live_regs - kills) | reads
            if r_flags:
                flags_live = True
            elif w_flags:
                flags_live = False
            continue

        if mem_side:
            tagged_rev.append(TaggedInsn(ins, "MEMORY"))
            live_regs = (live_regs - kills) | reads
            if r_flags:
                flags_live = True
            elif w_flags:
                flags_live = False
            continue

        if pure_flag:
            if flags_live:
                tagged_rev.append(TaggedInsn(ins, "FLAG_OP"))
                live_regs |= reads
                flags_live = False
            else:
                tagged_rev.append(TaggedInsn(ins, "DEAD_FLAG"))
            continue

        # Pure register computation (no memory write, no stack pointer change, not control)
        reg_needed = bool(writes & live_regs)
        flag_needed = bool(w_flags and flags_live)

        if not reg_needed and not flag_needed:
            tagged_rev.append(TaggedInsn(ins, "DEAD_WRITE"))
            # Dead instruction is pruned: do NOT add its `reads` to `live_regs`!
            continue

        tagged_rev.append(TaggedInsn(ins, "LIVE_WRITE"))
        live_regs = (live_regs - kills) | reads
        if r_flags:
            flags_live = True
        elif w_flags:
            flags_live = False

    tagged = tuple(reversed(tagged_rev))
    surviving = tuple(t.insn for t in tagged if t.is_live)
    total = len(tagged)
    live_cnt = len(surviving)
    dead_cnt = total - live_cnt
    ratio = (dead_cnt / total) if total > 0 else 0.0

    return LivenessResult(
        total_insns=total,
        live_insns=live_cnt,
        dead_insns=dead_cnt,
        junk_ratio=ratio,
        tagged_insns=tagged,
        surviving_insns=surviving,
    )


def clean_insns(
    blocks_or_insns: list[core.Block] | list[core.Insn] | core.Block,
    arch: core.Arch = core.Arch.X86,
) -> list[core.Insn]:
    """Return only the live instructions after backward cross-block dead-code elimination."""
    return list(chain_liveness(blocks_or_insns, arch=arch).surviving_insns)


# ---------------------------------------------------------------------------
# Stage 2: Relocation & Import Stub Abstract Interpreter (M1 + M4)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class StubResolution:
    entry_rva: int
    stub_type: str  # CALL_STUB, PREFIX_SPLIT_CALL_STUB, TAIL_JMP_STUB, DATA_MOV_STUB, UNRESOLVED
    target_va: int | None
    dest_reg: str | None
    retaddr_delta: int
    ret_pop_bytes: int
    table_slot_va: int | None
    table_raw_val: int | None
    decrypt_key: int | None
    chain_blocks: tuple[int, ...]
    liveness: LivenessResult
    symbol: dict[str, Any] | None = None
    reason: str = ""

    @property
    def resolved(self) -> bool:
        return (
            self.stub_type != "UNRESOLVED"
            and not self.stub_type.startswith("PRE_LOADER_")
            and self.target_va is not None
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "entry_rva": f"0x{self.entry_rva:X}",
            "stub_type": self.stub_type,
            "resolved": self.resolved,
            "target_va": f"0x{self.target_va:X}" if self.target_va is not None else None,
            "dest_reg": self.dest_reg,
            "retaddr_delta": self.retaddr_delta,
            "ret_pop_bytes": self.ret_pop_bytes,
            "table_slot_va": f"0x{self.table_slot_va:X}" if self.table_slot_va is not None else None,
            "table_raw_val": f"0x{self.table_raw_val:X}" if self.table_raw_val is not None else None,
            "decrypt_key": f"0x{self.decrypt_key:X}" if self.decrypt_key is not None else None,
            "chain_blocks": [f"0x{b:X}" for b in self.chain_blocks],
            "liveness": self.liveness.to_dict(),
            "symbol": self.symbol,
            "reason": self.reason,
        }


def trace_stub_blocks(
    image: core.MemoryImage,
    sample: core.Sample,
    entry_rva: int,
    max_hops: int = 16,
    arch_override: core.Arch | None = None,
    follow_check_stack: bool = False,
    profile: Any = None,
) -> list[core.Block]:
    """Trace a stub or handler chain from ``entry_rva``, following direct ``jmp`` edges,
    constant-folded indirect jumps, M4 ``IntelObfuscation`` ``call+add [esp]+ret``
    pseudo-call jumps, VMP 3.8.x ``call -> pop; lea; jmp`` chains, and optionally M6
    ``check_stack`` fast-path branches."""
    t_arch = arch_override if arch_override is not None else sample.arch
    allow_call_pop = True if profile is None else bool(getattr(profile, "support_call_pop_lea_jmp", True))
    blocks: list[core.Block] = []
    seen: set[int] = set()
    cur: int | None = entry_rva

    for _ in range(max_hops):
        if cur is None or cur in seen:
            break
        seen.add(cur)
        blk = core.read_block(image, cur, max_insns=96, arch=t_arch)
        if not blk.insns:
            break
        blocks.append(blk)
        if blk.end_reason == "budget":
            cur = blk.insns[-1].va + blk.insns[-1].size
            continue
        term = blk.terminator
        if term == "jmp" and blk.target is not None:
            cur = blk.target
            continue
        # Optionally follow M6 `check_stack` fast path (`ja/jae/jg/jge fast_dispatch` after `cmp vsp, esp+off`)
        # or short intra-handler `VCRC32` bit-loop fallthroughs (`jae/jb` forward <= 12B, `loop` backward <= 24B)
        if follow_check_stack and blk.insns[-1].op_str.strip().startswith("0x"):
            last_ins = blk.insns[-1]
            cand_jcc = int(last_ins.op_str.strip(), 16)
            fallthrough = last_ins.va + last_ins.size
            if term in ("ja", "jae", "jg", "jge"):
                # Look back up to 4 blocks so split `lea rcx,[rsp+0x140]; jmp -> cmp rdi,rcx; jmp -> ja` resolves!
                recent = [ins for prev_b in blocks[-4:] for ins in prev_b.insns]
                has_sp_ref = any(
                    i.mnemonic.lower() in ("lea", "mov", "add")
                    and ("esp" in i.op_str.lower() or "rsp" in i.op_str.lower())
                    for i in recent
                )
                has_cmp = any(i.mnemonic.lower() == "cmp" for i in recent)
                if has_sp_ref and has_cmp and 0 < cand_jcc < sample.size_of_image:
                    cur = cand_jcc
                    continue
                if 0 < cand_jcc - fallthrough <= 12 and 0 < cand_jcc < sample.size_of_image:
                    cur = cand_jcc
                    continue
            elif term in ("loop", "loope", "loopne") and 0 < fallthrough - cand_jcc <= 32:
                if 0 < fallthrough < sample.size_of_image:
                    cur = fallthrough
                    continue
        # Check M4 pseudo-call jump (`call next; ...; add [esp], delta; ret N`)
        # and VMP 3.8.x out-of-line pseudo-call (`call callee -> pop reg; lea reg, [reg+disp]; jmp reg`)
        # Note: `read_block` continues past `call`, so scan all `call 0x...` in `blk.insns` and
        # truncate dead anti-disassembly tail bytes after the folding `call`!
        followed_ro = False
        for c_idx, c_ins in enumerate(blk.insns):
            if c_ins.mnemonic.lower() == "call" and c_ins.op_str.strip().startswith("0x"):
                callee = int(c_ins.op_str.strip(), 16)
                ro_out = core._fold_ro_use_as_jmp(
                    image, c_ins, callee, arch=t_arch, allow_call_pop_lea_jmp=allow_call_pop
                )
                if ro_out is not None and 0 < ro_out < sample.size_of_image:
                    # Truncate dead bytes after the pseudo-call in `blocks[-1]`
                    if c_idx + 1 < len(blk.insns):
                        from dataclasses import replace as _dc_replace
                        blocks[-1] = _dc_replace(
                            blk,
                            insns=blk.insns[:c_idx],
                            end_reason="pseudo_call",
                        )
                    cur = ro_out
                    followed_ro = True
                    break
                # VMP 3.8.x `call-as-push-jmp`: `call callee` where `callee`'s first instruction
                # immediately overwrites `[rsp]`/`[esp]` with a register (`mov qword/dword ptr [rsp], reg`),
                # acting as `push reg; jmp callee+len`! Keep `call` at end of `blocks[-1]` so SP decrements.
                if allow_call_pop and 0 < callee < sample.size_of_image and sample.in_vmp(callee):
                    callee_head = core.read_block(image, callee, max_insns=2, arch=t_arch)
                    if callee_head.insns:
                        ch0 = callee_head.insns[0]
                        op0_low = (ch0.ops or "").lower().replace(" ", "")
                        if ch0.mn == "mov" and (op0_low.startswith("qwordptr[rsp],") or op0_low.startswith("dwordptr[esp],")):
                            from dataclasses import replace as _dc_replace
                            blocks[-1] = _dc_replace(
                                blk,
                                insns=blk.insns[: c_idx + 1],
                                end_reason="call_push_jmp",
                            )
                            cur = callee
                            followed_ro = True
                            break
        if followed_ro:
            continue
        ro_target = core._fold_ro_use_as_jmp(blk, t_arch)
        if ro_target is not None and 0 < ro_target < sample.size_of_image:
            cur = ro_target
            continue
        # Check constant-folded `push reg; ret` / `jmp reg` into within-module code
        if term == "ret" and len(blk.insns) >= 2 and blk.insns[-2].mnemonic.lower() == "push":
            reg = blk.insns[-2].op_str.strip().lower()
            val, _ = core.fold_block_register(blk, reg, t_arch)
            if val is not None:
                eff_base = core.effective_image_base(image, sample)
                cand_rva = val - eff_base if val >= eff_base else val
                if 0 < cand_rva < sample.size_of_image and sample.in_vmp(cand_rva):
                    cur = cand_rva
                    continue
        break

    return blocks


def _parse_int_tok(tok: str) -> int | None:
    t = tok.strip().lower()
    if not t:
        return None
    sign = -1 if t.startswith("-") else 1
    if t.startswith(("+", "-")):
        t = t[1:].strip()
    try:
        if t.startswith("0x"):
            return sign * int(t, 16)
        if t.isdigit():
            return sign * int(t, 10)
    except ValueError:
        return None
    return None


def resolve_stub_chain(
    image: core.MemoryImage,
    sample: core.Sample,
    entry_rva: int,
    authority: namer.SymbolAuthority | None = None,
    callsite_rva: int | None = None,
    max_hops: int = 16,
    profile: Any = None,
) -> StubResolution:
    """Resolve a VMP relocation/import stub chain starting at ``entry_rva``.

    Implements an abstract interpreter over registers and a symbolic stack frame
    supporting all 4 VMP stub patterns from ``core/intel.cc:21135-21252``:
      1. ``CALL_STUB`` (adjusts caller return address by ``+(c-5)``, swaps target onto stack)
      2. ``PREFIX_SPLIT_CALL_STUB`` (1B prefix pushed at callsite, ``retaddr_delta == 0``)
      3. ``TAIL_JMP_STUB`` (``ref_type == cmJmp``, exits via ``ret 4`` / ``ret 8``)
      4. ``DATA_MOV_STUB`` (``is_mov_command``, ``mov reg, [IAT]``: NO ``xchg [esp], reg``!
         Returns to ``RETADDR + (c-5)`` with decrypted API VA in ``dest_reg``)
    """
    blocks = trace_stub_blocks(image, sample, entry_rva, max_hops=max_hops, profile=profile)
    liveness = chain_liveness(blocks, arch=sample.arch)
    ptr_size = 8 if sample.arch == core.Arch.X64 else 4
    mask = 0xFFFFFFFFFFFFFFFF if sample.arch == core.Arch.X64 else 0xFFFFFFFF

    if not blocks:
        return StubResolution(
            entry_rva=entry_rva,
            stub_type="UNRESOLVED",
            target_va=None,
            dest_reg=None,
            retaddr_delta=0,
            ret_pop_bytes=0,
            table_slot_va=None,
            table_raw_val=None,
            decrypt_key=None,
            chain_blocks=(),
            liveness=liveness,
            reason="Empty block at entry_rva",
        )

    # Check if a 1-byte prefix push (`push reg`) occurred at `callsite_rva - 1`
    prefix_pushed = False
    callsite_is_call = False
    if callsite_rva is not None:
        b_cs = image.read(callsite_rva, 1)
        if b_cs and b_cs[0] == 0xE8:
            callsite_is_call = True
        if callsite_rva >= 1:
            b_prev = image.read(callsite_rva - 1, 1)
            if b_prev and 0x50 <= b_prev[0] <= 0x57:
                prefix_pushed = True
    else:
        # Also detect prefix-split stub structurally: first live instruction is `pop reg`
        # or `xchg [esp], reg` without a preceding `push` in the stub
        first_ins = liveness.surviving_insns[0] if liveness.surviving_insns else blocks[0].insns[0]
        f_mn = first_ins.mnemonic.lower()
        f_op = first_ins.op_str.lower()
        if f_mn == "pop" or (f_mn == "xchg" and ("[esp]" in f_op or "[rsp]" in f_op)):
            prefix_pushed = True

    # Symbolic state:
    # Values can be:
    #   - int: concrete constant / VA
    #   - ("RETADDR", delta_int): caller return address + delta
    #   - None: unknown
    sp = 0
    stack: dict[int, Any] = {}
    if callsite_is_call:
        # A `call` (`0xE8`) ALWAYS places caller return address at `[esp/rsp + 0]`.
        # If preceded by `push reg` (`0x50..0x57`), the pushed scratch slot sits at `[esp/rsp + ptr_size]`.
        stack[0] = ("RETADDR", 0)
        if prefix_pushed:
            stack[ptr_size] = ("SCRATCH", 0)
    elif prefix_pushed:
        stack[0] = ("SCRATCH", 0)
        stack[ptr_size] = ("RETADDR", 0)
    else:
        stack[0] = ("RETADDR", 0)

    regs: dict[str, Any] = {}
    reg_derived_from_table: dict[str, tuple[int, int, int]] = {}
    # maps root_reg -> (table_slot_va, raw_table_val, current_key_delta)

    last_table_slot_va: int | None = None
    last_table_raw_val: int | None = None
    last_decrypt_key: int | None = None
    ret_pop_bytes = 0

    def _add_val(v: Any, delta: int) -> Any:
        if isinstance(v, int):
            return (v + delta) & mask
        if isinstance(v, tuple) and v[0] == "RETADDR":
            return ("RETADDR", v[1] + delta)
        return None

    eff_base = core.effective_image_base(image, sample)

    def _read_image_ptr(va: int) -> int | None:
        if isinstance(image, core.RegionSetImage):
            raw = image.read_va(va, ptr_size)
            if raw and len(raw) == ptr_size:
                return struct.unpack("<Q" if ptr_size == 8 else "<I", raw)[0]
        if eff_base <= va < eff_base + sample.size_of_image:
            rva = va - eff_base
            return image.u64(rva) if ptr_size == 8 else image.u32(rva)
        if sample.image_base <= va < sample.image_base + sample.size_of_image:
            rva = va - sample.image_base
            return image.u64(rva) if ptr_size == 8 else image.u32(rva)
        if 0 <= va < sample.size_of_image:
            return image.u64(va) if ptr_size == 8 else image.u32(va)
        return None

    def _eval_mem_addr(mem_op: str) -> tuple[str | None, int]:
        """Return ``(base_root_reg_or_rip, signed_disp)`` for ``[reg + disp]``."""
        m = _MEM_BASE_DISP_RE.search(mem_op)
        if not m:
            return None, 0
        raw_base = m.group(1).lower()
        base = "rip" if raw_base == "rip" else core._root_fam(raw_base)
        disp = 0
        if m.group(3):
            d = _parse_int_tok(m.group(3)) or 0
            disp = -d if m.group(2) == "-" else d
            # Sign-extend 32-bit displacement if written as unsigned 0x80000000..0xFFFFFFFF on x64
            if sample.arch == core.Arch.X64 and m.group(2) == "+" and 0x80000000 <= d <= 0xFFFFFFFF:
                disp = d - 0x100000000
        return base, disp

    # Execute block by block; if a block is an M4 pseudo-call jump, fold its stack effect
    for blk_idx, blk in enumerate(blocks):
        ro_target = core._fold_ro_use_as_jmp(blk, sample.arch)
        is_ro_pseudo_call = (
            ro_target is not None
            and blk_idx + 1 < len(blocks)
            and blocks[blk_idx + 1].start_rva == ro_target
        )

        for ins in blk.insns:
            if _is_self_nop(ins, arch=sample.arch):
                continue
            mn = ins.mnemonic.lower()
            ops = [p.strip() for p in ins.op_str.split(",") if p.strip()]

            if is_ro_pseudo_call and mn in ("call", "ret", "retn"):
                if mn == "call":
                    sp -= ptr_size
                    stack[sp] = (eff_base + ins.rva + ins.size) & mask
                elif mn in ("ret", "retn"):
                    imm_pop = (_parse_int_tok(ops[0]) or 0) if ops else 0
                    sp += ptr_size + imm_pop
                continue

            if mn == "push" and len(ops) == 1:
                op0 = ops[0].lower()
                val: Any = None
                rf = core._root_fam(op0)
                if rf:
                    val = regs.get(rf)
                else:
                    imm = _parse_int_tok(op0)
                    if imm is not None:
                        val = imm & mask
                sp -= ptr_size
                stack[sp] = val

            elif mn == "pop" and len(ops) == 1:
                val = stack.get(sp)
                sp += ptr_size
                rf = core._root_fam(ops[0].lower())
                if rf:
                    regs[rf] = val
                    if not isinstance(val, int):
                        reg_derived_from_table.pop(rf, None)

            elif mn in ("mov", "movabs") and len(ops) == 2:
                dst, src = ops[0].lower(), ops[1].lower()
                dst_rf = core._root_fam(dst) if "[" not in dst else None
                src_rf = core._root_fam(src) if "[" not in src else None

                # Determine source value
                src_val: Any = None
                table_origin: tuple[int, int, int] | None = None
                if src_rf:
                    if src not in _FULL_REGS_32_64:
                        src_val = None
                    else:
                        src_val = regs.get(src_rf)
                        table_origin = reg_derived_from_table.get(src_rf)
                elif "[" in src:
                    base, disp = _eval_mem_addr(src)
                    if base == "esp":
                        src_val = stack.get(sp + disp)
                    elif base == "rip":
                        rip_va = (eff_base + ins.rva + ins.size) & mask
                        slot_va = (rip_va + disp) & mask
                        loaded = _read_image_ptr(slot_va)
                        if loaded is not None:
                            src_val = loaded
                            last_table_slot_va = slot_va
                            last_table_raw_val = loaded
                            table_origin = (slot_va, loaded, 0)
                    elif base and isinstance(regs.get(base), int):
                        slot_va = (regs[base] + disp) & mask
                        loaded = _read_image_ptr(slot_va)
                        if loaded is not None:
                            src_val = loaded
                            last_table_slot_va = slot_va
                            last_table_raw_val = loaded
                            table_origin = (slot_va, loaded, 0)
                    else:
                        m_abs_mem = re.search(r"\[\s*(0x[0-9a-fA-F]+|\d+)\s*\]", src)
                        if m_abs_mem:
                            slot_va = (_parse_int_tok(m_abs_mem.group(1)) or 0) & mask
                            loaded = _read_image_ptr(slot_va)
                            if loaded is not None:
                                src_val = loaded
                                last_table_slot_va = slot_va
                                last_table_raw_val = loaded
                                table_origin = (slot_va, loaded, 0)
                else:
                    imm = _parse_int_tok(src)
                    if imm is not None:
                        src_val = imm & mask

                # Write destination
                if dst_rf:
                    if dst not in _FULL_REGS_32_64:
                        regs[dst_rf] = None
                        reg_derived_from_table.pop(dst_rf, None)
                    elif dst_rf == "esp" and isinstance(src_val, int):
                        sp = src_val
                    else:
                        regs[dst_rf] = src_val
                        if table_origin is not None:
                            reg_derived_from_table[dst_rf] = table_origin
                        else:
                            reg_derived_from_table.pop(dst_rf, None)
                elif "[" in dst:
                    base, disp = _eval_mem_addr(dst)
                    if base == "esp":
                        stack[sp + disp] = src_val

            elif mn == "lea" and len(ops) == 2:
                dst_rf = core._root_fam(ops[0].lower())
                base, disp = _eval_mem_addr(ops[1])
                if dst_rf and base:
                    if base == "esp":
                        if dst_rf == "esp":
                            sp += disp
                        else:
                            regs[dst_rf] = None
                    elif base == "rip":
                        rip_va = (eff_base + ins.rva + ins.size) & mask
                        regs[dst_rf] = (rip_va + disp) & mask
                        reg_derived_from_table.pop(dst_rf, None)
                    else:
                        bval = regs.get(base)
                        regs[dst_rf] = _add_val(bval, disp)
                        if base in reg_derived_from_table and isinstance(regs[dst_rf], int):
                            slot_va, raw_v, prev_k = reg_derived_from_table[base]
                            new_k = (prev_k + disp) & mask
                            reg_derived_from_table[dst_rf] = (slot_va, raw_v, new_k)
                            last_decrypt_key = new_k
                        else:
                            reg_derived_from_table.pop(dst_rf, None)
                elif dst_rf and (profile is None or bool(getattr(profile, "allow_registerless_lea_slot", True))):
                    # VMP 3.8–3.11+ x86 import stubs use registerless `lea reg, [0x442acf]`
                    m_abs_lea = re.search(r"\[\s*(0x[0-9a-fA-F]+|\d+)\s*\]", ops[1])
                    if m_abs_lea:
                        regs[dst_rf] = (_parse_int_tok(m_abs_lea.group(1)) or 0) & mask
                        reg_derived_from_table.pop(dst_rf, None)

            elif mn in ("add", "sub", "xor") and len(ops) == 2:
                dst, src = ops[0].lower(), ops[1].lower()
                dst_rf = core._root_fam(dst) if "[" not in dst else None
                src_rf = core._root_fam(src) if "[" not in src else None
                rhs = regs.get(src_rf) if src_rf else _parse_int_tok(src)

                if dst_rf == "esp" and isinstance(rhs, int) and mn in ("add", "sub"):
                    sp += rhs if mn == "add" else -rhs
                elif dst_rf and dst_rf == src_rf and mn in ("xor", "sub"):
                    regs[dst_rf] = 0
                    reg_derived_from_table.pop(dst_rf, None)
                elif dst_rf and isinstance(rhs, int):
                    cur_v = regs.get(dst_rf)
                    if mn == "add":
                        regs[dst_rf] = _add_val(cur_v, rhs)
                    elif mn == "sub":
                        regs[dst_rf] = _add_val(cur_v, -rhs)
                    elif mn == "xor" and isinstance(cur_v, int):
                        regs[dst_rf] = (cur_v ^ rhs) & mask
                    if dst_rf in reg_derived_from_table and isinstance(regs.get(dst_rf), int):
                        slot_va, raw_v, prev_k = reg_derived_from_table[dst_rf]
                        new_k = rhs & mask if mn == "xor" else ((prev_k + (rhs if mn == "add" else -rhs)) & mask)
                        reg_derived_from_table[dst_rf] = (slot_va, raw_v, new_k)
                        last_decrypt_key = new_k
                elif "[" in dst and isinstance(rhs, int) and mn in ("add", "sub"):
                    base, disp = _eval_mem_addr(dst)
                    if base == "esp":
                        cur_s = stack.get(sp + disp)
                        stack[sp + disp] = _add_val(cur_s, rhs if mn == "add" else -rhs)

            elif mn in ("inc", "dec", "not", "neg") and len(ops) == 1:
                dst_rf = core._root_fam(ops[0].lower())
                if dst_rf and dst_rf in regs:
                    cur_v = regs[dst_rf]
                    if mn == "inc":
                        regs[dst_rf] = _add_val(cur_v, 1)
                    elif mn == "dec":
                        regs[dst_rf] = _add_val(cur_v, -1)
                    elif mn == "not" and isinstance(cur_v, int):
                        regs[dst_rf] = (~cur_v) & mask
                    elif mn == "neg" and isinstance(cur_v, int):
                        regs[dst_rf] = (-cur_v) & mask

            elif mn == "xchg" and len(ops) == 2:
                op0, op1 = ops[0].lower(), ops[1].lower()
                if "[" in op0 or "[" in op1:
                    mem_op = op0 if "[" in op0 else op1
                    reg_op = op1 if "[" in op0 else op0
                    rf = core._root_fam(reg_op)
                    base, disp = _eval_mem_addr(mem_op)
                    if rf and base == "esp":
                        old_s = stack.get(sp + disp)
                        old_r = regs.get(rf)
                        stack[sp + disp] = old_r
                        regs[rf] = old_s
                        reg_derived_from_table.pop(rf, None)
                else:
                    rf0, rf1 = core._root_fam(op0), core._root_fam(op1)
                    if rf0 and rf1:
                        regs[rf0], regs[rf1] = regs.get(rf1), regs.get(rf0)
                        t0 = reg_derived_from_table.pop(rf0, None)
                        t1 = reg_derived_from_table.pop(rf1, None)
                        if t1 is not None:
                            reg_derived_from_table[rf0] = t1
                        if t0 is not None:
                            reg_derived_from_table[rf1] = t0

            elif mn in ("and", "or", "rol", "ror", "shl", "sal", "shr", "sar") and len(ops) == 2:
                dst, src = ops[0].lower(), ops[1].lower()
                dst_rf = core._root_fam(dst) if "[" not in dst else None
                src_rf = core._root_fam(src) if "[" not in src else None
                rhs = regs.get(src_rf) if src_rf else _parse_int_tok(src)
                if dst_rf:
                    cur_v = regs.get(dst_rf)
                    w_b = _infer_reg_width_bits(dst)
                    if dst in _FULL_REGS_32_64 and isinstance(cur_v, int) and isinstance(rhs, int):
                        b_mask = (1 << w_b) - 1
                        sh_m = 63 if w_b >= 64 else 31
                        if mn == "and":
                            regs[dst_rf] = (cur_v & rhs) & b_mask
                        elif mn == "or":
                            regs[dst_rf] = (cur_v | rhs) & b_mask
                        elif mn == "rol":
                            regs[dst_rf] = _rol(cur_v, rhs, w_b)
                        elif mn == "ror":
                            regs[dst_rf] = _ror(cur_v, rhs, w_b)
                        elif mn in ("shl", "sal"):
                            regs[dst_rf] = (cur_v << (rhs & sh_m)) & b_mask
                        elif mn == "shr":
                            regs[dst_rf] = (cur_v & b_mask) >> (rhs & sh_m)
                        elif mn == "sar":
                            s_bit = 1 << (w_b - 1)
                            s_cur = (cur_v - (1 << w_b)) if (cur_v & s_bit) else (cur_v & b_mask)
                            regs[dst_rf] = (s_cur >> (rhs & sh_m)) & b_mask
                    else:
                        regs[dst_rf] = None
                        reg_derived_from_table.pop(dst_rf, None)

            elif mn == "bswap" and len(ops) == 1 and "[" not in ops[0]:
                dst = ops[0].lower()
                dst_rf = core._root_fam(dst)
                if dst_rf:
                    cur_v = regs.get(dst_rf)
                    w_b = _infer_reg_width_bits(dst)
                    if dst in _FULL_REGS_32_64 and isinstance(cur_v, int):
                        regs[dst_rf] = _bswap(cur_v, w_b)
                    else:
                        regs[dst_rf] = None
                        reg_derived_from_table.pop(dst_rf, None)

            elif mn in ("ret", "retn"):
                ret_pop_bytes = (_parse_int_tok(ops[0]) or 0) if ops else 0

            elif ops and "[" not in ops[0] and mn not in ("cmp", "test", "bt", "jmp", "ljmp", "call") and not mn.startswith("j"):
                # Conservatively invalidate destination register on any unmodelled mutating instruction
                dst_rf = core._root_fam(ops[0].lower())
                if dst_rf:
                    regs[dst_rf] = None
                    reg_derived_from_table.pop(dst_rf, None)

    # Evaluate final state at chain exit
    top_val = stack.get(sp)
    caller_ret_slot = stack.get(sp + ptr_size)

    # Extract retaddr_delta from either top_val or caller_ret_slot
    retaddr_delta = 0
    if isinstance(caller_ret_slot, tuple) and caller_ret_slot[0] == "RETADDR":
        retaddr_delta = int(caller_ret_slot[1])
    elif isinstance(top_val, tuple) and top_val[0] == "RETADDR":
        retaddr_delta = int(top_val[1])

    stub_type = "UNRESOLVED"
    target_va: int | None = None
    dest_reg: str | None = None
    reason = ""

    # Case 1-3: Target VA was placed on top of stack (`xchg [esp], reg; ret` or `ret 4/8`)
    if isinstance(top_val, int) and top_val > 0x10000:
        target_va = top_val
        if ret_pop_bytes in (4, 8):
            stub_type = "TAIL_JMP_STUB"
            reason = f"Decrypted target VA 0x{target_va:X} at [sp] with tail-jmp ret {ret_pop_bytes}"
        elif retaddr_delta != 0:
            stub_type = "CALL_STUB"
            reason = f"Decrypted target VA 0x{target_va:X} at [sp] with return-address delta {retaddr_delta:+d}"
        else:
            stub_type = "PREFIX_SPLIT_CALL_STUB"
            reason = f"Decrypted target VA 0x{target_va:X} at [sp] with prefix-split callsite (delta=0)"

    # Case 4 (M1 `is_mov_command` / `mov reg, [IAT]`):
    # Top of stack is `("RETADDR", delta)` (returns to caller!) and a general register holds
    # a decrypted pointer derived from a table read!
    elif (
        isinstance(top_val, tuple)
        and top_val[0] == "RETADDR"
        and reg_derived_from_table
    ):
        for r_name, (slot_va, raw_v, k_val) in reg_derived_from_table.items():
            cand_va = regs.get(r_name)
            if isinstance(cand_va, int) and cand_va > 0x10000:
                stub_type = "DATA_MOV_STUB"
                target_va = cand_va
                dest_reg = core.canonical_reg(r_name, sample.arch)
                last_table_slot_va = slot_va
                last_table_raw_val = raw_v
                last_decrypt_key = k_val
                reason = (
                    f"is_mov_command DATA_MOV_STUB: returns to caller (delta={retaddr_delta:+d}) "
                    f"with decrypted pointer 0x{target_va:X} in {dest_reg}"
                )
                break

    if stub_type == "UNRESOLVED":
        reason = "Chain did not produce a concrete decrypted target VA on stack or in a table-derived register"
    elif target_va is not None:
        # O3 Guard: Check x64 canonical address & on-disk PeFileImage pre-loader state
        is_canonical = True
        if sample.arch == core.Arch.X64:
            is_canonical = (0x10000 <= target_va <= 0x00007FFFFFFFFFFF) or (target_va >= 0xFFFF800000000000)
        in_own_module = eff_base <= target_va < eff_base + sample.size_of_image
        if not is_canonical or (isinstance(image, core.PeFileImage) and not in_own_module):
            slot_str = f"0x{last_table_slot_va:X}" if last_table_slot_va is not None else "?"
            key_str = f"0x{last_decrypt_key:X}" if last_decrypt_key is not None else "0x0"
            stub_type = f"PRE_LOADER_{stub_type}"
            reason = (
                f"Pre-loader stub template (on-disk PeFileImage or uninitialised IAT slot {slot_str}, "
                f"key={key_str}; runtime dump required for resolved external VA)"
            )
            target_va = None

    sym_dict: dict[str, Any] | None = None
    if target_va is not None and authority is not None:
        sym_dict = authority.lookup(target_va, memory_image=image, sample=sample).to_dict()

    return StubResolution(
        entry_rva=entry_rva,
        stub_type=stub_type,
        target_va=target_va,
        dest_reg=dest_reg,
        retaddr_delta=retaddr_delta,
        ret_pop_bytes=ret_pop_bytes,
        table_slot_va=last_table_slot_va,
        table_raw_val=last_table_raw_val,
        decrypt_key=last_decrypt_key,
        chain_blocks=tuple(b.start_rva for b in blocks),
        liveness=liveness,
        symbol=sym_dict,
        reason=reason,
    )


def resolve_all_stubs(
    pe_path: str | Path,
    image_path: str | Path | None = None,
    lab_dir: str | Path | None = None,
    entry_rva: int | str | None = None,
    limit: int = 50,
    ctx: core.AnalysisContext | None = None,
) -> dict[str, Any]:
    """Batch-resolve VMP relocation/import stubs across the binary (or at a single ``entry_rva``)."""
    sample = ctx.sample if ctx is not None else core.load_sample(pe_path)
    image = ctx.image if ctx is not None else core.resolve_image(sample, image_path)

    authority = namer.SymbolAuthority.from_lab_dir(
        lab_dir if lab_dir is not None else sample.path.parent,
        arch=sample.arch,
        host_name=sample.path.name,
    )
    authority.add_search_dir(sample.path.parent, high_priority=True)
    mod_json_p = core.find_modules_json(image_path)
    if mod_json_p is not None:
        authority._load_modules_json(mod_json_p)

    if entry_rva is not None:
        raw_e = int(str(entry_rva), 0) if isinstance(entry_rva, str) else int(entry_rva)
        eff_b = core.effective_image_base(image, sample)
        if eff_b <= raw_e < eff_b + sample.size_of_image:
            e_rva = raw_e - eff_b
        elif sample.image_base <= raw_e < sample.image_base + sample.size_of_image:
            e_rva = raw_e - sample.image_base
        else:
            e_rva = raw_e
        res = resolve_stub_chain(image, sample, e_rva, authority=authority)
        return {
            "sample": str(sample.path),
            "arch": sample.arch.value,
            "mode": "single_entry",
            "total_entries_checked": 1,
            "resolved_count": 1 if res.resolved else 0,
            "by_stub_type": {res.stub_type: 1},
            "results": [res.to_dict()],
        }

    entries = ctx.result.entries if (ctx is not None and ctx.result.entries) else core.find_entries(image, sample)
    # Group callsites by unique target_rva
    target_to_callsites: dict[int, list[int]] = {}
    for e in entries:
        target_to_callsites.setdefault(e.target_rva, []).append(e.callsite_rva)

    # Always harvest direct non-VM code (`E8 <rel32>` & `50..57 E8 <rel32>`) calls targeting
    # anomalous VM sections (VMP 3.5–3.11+ mixes `90 E9`, `E8 <rel32> <junk>`, and `50..57 E8`
    # prefix-split inline import stubs). Using a fast byte scan avoids linear disassembly desync
    # across 1-byte fake trailers (such as `0xC3` ret).
    from . import profiles as _profiles
    _prof, _ = _profiles.classify_vmp_version(sample, image=image)
    classic_targets = set(target_to_callsites.keys())
    harvested_e8_targets: set[int] = set()
    has_anomalous_secs = any(s.name_is_anomalous for s in sample.sections)
    if has_anomalous_secs:
        if _prof.allow_non_nop_callsite_trailer:
            # Drop `.text`-internal accidental `90 E9` byte matches on VMP 3.8+ binaries.
            target_to_callsites = {
                t_k: cs_v
                for t_k, cs_v in target_to_callsites.items()
                if (s_k := sample.section_of(t_k)) is not None and s_k.name_is_anomalous
            }
            classic_targets = set(target_to_callsites.keys())
        vm_enter_set = {ve.enter_rva for ve in (ctx.vm_enters if ctx is not None else ())}
        code_secs = [
            s for s in sample.sections
            if not s.name_is_anomalous
            and s.name.lower() not in (".rdata", ".data", ".rsrc", ".reloc", ".pdata", ".idata", ".edata", ".tls", ".bss")
        ]
        mask_s = 0xFFFFFFFFFFFFFFFF if sample.arch is core.Arch.X64 else core.MASK32
        md_s = core._md_for(sample.arch)
        _STUB_HEAD_MNS = frozenset({
            "push", "pop", "xchg", "jmp", "lea", "mov", "movabs", "nop",
            "pushf", "pushfd", "pushfq", "add", "sub", "xor", "clc", "stc", "cmc",
            "inc", "dec", "not", "neg", "cmp", "test", "bt", "btc", "btr", "bts",
        })
        checked_candidate_tv: dict[int, bool] = {}
        for code_sec in code_secs:
            raw_t = core.section_bytes(image, code_sec)
            n_t = len(raw_t)
            pos_e8 = 0
            lim_e8 = n_t - 5
            while pos_e8 < lim_e8:
                i = raw_t.find(b"\xe8", pos_e8)
                if i < 0 or i >= lim_e8:
                    break
                pos_e8 = i + 1
                cs_rva_e8 = code_sec.va + i
                rel_e8 = struct.unpack_from("<i", raw_t, i + 1)[0]
                tv_s = (cs_rva_e8 + 5 + rel_e8) & mask_s
                if tv_s in vm_enter_set or not (0 < tv_s < sample.size_of_image):
                    continue
                t_sec = sample.section_of(tv_s)
                if t_sec is None or not t_sec.name_is_anomalous:
                    continue
                ok_tv = checked_candidate_tv.get(tv_s)
                if ok_tv is None:
                    ok_tv = True
                    head_b = image.read(tv_s, 16) or b""
                    if len(head_b) >= 10 and head_b[0] == 0x68 and head_b[5] in (0xE8, 0xE9):
                        ok_tv = False
                    else:
                        first_i = next(iter(md_s.disasm(head_b, tv_s, count=1)), None)
                        if first_i is None or first_i.mnemonic.lower() not in _STUB_HEAD_MNS:
                            ok_tv = False
                        elif core.resolve_entry_trampoline(image, sample, tv_s, max_hops=4, profile=_prof) is not None:
                            ok_tv = False
                    checked_candidate_tv[tv_s] = ok_tv
                if not ok_tv:
                    continue
                if tv_s not in classic_targets:
                    harvested_e8_targets.add(tv_s)
                cs_bucket = target_to_callsites.setdefault(tv_s, [])
                if cs_rva_e8 not in cs_bucket:
                    cs_bucket.append(cs_rva_e8)

    unique_targets = sorted(target_to_callsites.keys())
    checked_targets = unique_targets[:limit] if limit > 0 else unique_targets

    by_type: Counter[str] = Counter()
    by_symbol_kind: Counter[str] = Counter()
    raw_resolutions: list[tuple[StubResolution, list[int]]] = []
    resolved_cnt = 0
    mutated_func_cnt = 0

    for t_rva in checked_targets:
        cs_list = target_to_callsites[t_rva]
        res = resolve_stub_chain(
            image,
            sample,
            t_rva,
            authority=None,
            callsite_rva=cs_list[0] if cs_list else None,
            profile=_prof,
        )
        # On `.text` harvested `E8` calls (not classic `90 E9` import thunks), distinguish direct
        # calls to mutated native functions (which never touch an IAT slot) from true unresolved
        # import stubs.
        if (
            not res.resolved
            and t_rva in harvested_e8_targets
            and res.table_slot_va is None
            and (
                _prof.allow_non_nop_callsite_trailer
                or (
                    res.chain_blocks
                    and any(
                        (sample.section_of(b) is not None and not sample.section_of(b).name_is_anomalous)
                        for b in res.chain_blocks
                    )
                )
            )
        ):
            res = StubResolution(
                entry_rva=res.entry_rva,
                stub_type="MUTATED_FUNC_CALL",
                target_va=None,
                dest_reg=None,
                retaddr_delta=res.retaddr_delta,
                ret_pop_bytes=res.ret_pop_bytes,
                table_slot_va=None,
                table_raw_val=None,
                decrypt_key=None,
                chain_blocks=res.chain_blocks,
                liveness=res.liveness,
                symbol=None,
                reason="Direct call into mutated native function body (not an import stub)",
            )
            mutated_func_cnt += 1
        raw_resolutions.append((res, cs_list))
        by_type[res.stub_type] += 1
        if res.resolved:
            resolved_cnt += 1

    inferred_modules: dict[str, str] = {}
    if not isinstance(image, core.RegionSetImage) and not authority._runtime_modules:
        all_vas = [r.target_va for r, _ in raw_resolutions if r.target_va is not None]
        inferred_modules = authority.infer_bases_from_vas(all_vas, sample_pe_path=sample.path)

    results: list[dict[str, Any]] = []
    for res, cs_list in raw_resolutions:
        d = res.to_dict()
        if res.target_va is not None:
            sym_dict = authority.lookup(res.target_va, memory_image=image, sample=sample).to_dict()
            d["symbol"] = sym_dict
            by_symbol_kind[sym_dict.get("kind", "UNKNOWN")] += 1
        d["callsite_count"] = len(cs_list)
        d["sample_callsites"] = [f"0x{c:X}" for c in cs_list[:5]]
        results.append(d)

    import_stub_denom = max(0, len(checked_targets) - mutated_func_cnt)
    return {
        "sample": str(sample.path),
        "arch": sample.arch.value,
        "effective_image_base": f"0x{core.effective_image_base(image, sample):X}",
        "inferred_module_bases": inferred_modules,
        "mode": "batch",
        "total_unique_entry_targets": len(unique_targets),
        "total_entries_checked": len(checked_targets),
        "import_stub_candidates": import_stub_denom,
        "mutated_func_calls_excluded": mutated_func_cnt,
        "resolved_count": resolved_cnt,
        "resolution_rate": round(resolved_cnt / import_stub_denom, 4) if import_stub_denom else 0.0,
        "by_stub_type": dict(by_type),
        "by_symbol_kind": dict(by_symbol_kind),
        "results": results,
    }


# ---------------------------------------------------------------------------
# Stage 4: Cryptor Algebraic Extractor & Solver (M5)
# ---------------------------------------------------------------------------

_CRYPTOR_OPS = {"add", "sub", "xor", "inc", "dec", "bswap", "rol", "ror", "not", "neg"}


@dataclass(frozen=True)
class CryptorStep:
    op: str          # add, sub, xor, inc, dec, bswap, rol, ror, not, neg
    arg: int | str | None  # integer constant, "CRYPT_KEY", or None (unary)
    width_bits: int = 32
    updates_crypt_key: bool = False
    rva: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "rva": f"0x{self.rva:X}",
            "op": self.op,
            "arg": f"0x{self.arg:X}" if isinstance(self.arg, int) else self.arg,
            "width_bits": self.width_bits,
            "updates_crypt_key": self.updates_crypt_key,
        }


def _rol(val: int, shift: int, bits: int) -> int:
    mask = (1 << bits) - 1
    s = shift % bits
    val &= mask
    return ((val << s) | (val >> (bits - s))) & mask if s else val


def _ror(val: int, shift: int, bits: int) -> int:
    mask = (1 << bits) - 1
    s = shift % bits
    val &= mask
    return ((val >> s) | (val << (bits - s))) & mask if s else val


def _bswap(val: int, bits: int) -> int:
    mask = (1 << bits) - 1
    val &= mask
    if bits == 16:
        return ((val & 0xFF) << 8) | ((val >> 8) & 0xFF)
    if bits == 64:
        return int.from_bytes(val.to_bytes(8, "little"), "big")
    return int.from_bytes((val & 0xFFFFFFFF).to_bytes(4, "little"), "big")


def _infer_reg_width_bits(reg_tok: str) -> int:
    t = reg_tok.strip().lower()
    if t in ("al", "bl", "cl", "dl", "ah", "bh", "ch", "dh", "sil", "dil", "bpl", "spl") or t.endswith("b"):
        return 8
    if t in ("ax", "bx", "cx", "dx", "si", "di", "bp", "sp") or t.endswith("w"):
        return 16
    if t.startswith("r") and not t.endswith("d"):
        return 64
    return 32


def extract_addr_chain(
    blocks_or_insns: list[core.Block] | list[core.Insn] | core.Block,
    arch: core.Arch = core.Arch.X86,
) -> dict[str, Any]:
    """Extract the M5 ``ValueCryptor``/``OpcodeCryptor`` 10-operator decryption chain
    and VIP bytecode direction from a handler block or chain.

    Also detects the x64 32-bit rolling key update idiom from ``intel.cc:27814``:
      ``push crypt_reg64; xor/add/sub dword ptr [rsp], val_reg32; pop crypt_reg64``
    """
    liv = chain_liveness(blocks_or_insns, arch=arch)
    insns = list(liv.surviving_insns)

    # Identify VIP load register and rolling key register heuristics
    val_reg: str | None = None
    crypt_reg: str | None = None
    vip_reg: str | None = None
    backward_direction: bool | None = None
    vip_step_bytes: int | None = None

    # Scan for `[vip]` load (`lodsb`/`lodsd` or `mov reg, [vip]`) and `sub/add vip, N`
    saw_vip_load = False
    for idx, ins in enumerate(insns):
        mn = ins.mnemonic.lower()
        ops = [p.strip() for p in ins.op_str.split(",") if p.strip()]
        if mn in ("lodsb", "lodsw", "lodsd", "lodsq"):
            vip_reg = "esi"
            val_reg = "eax"
            saw_vip_load = True
            if backward_direction is None:
                backward_direction = False
        elif mn in ("mov", "movzx", "movsxd") and len(ops) == 2 and "[" in ops[1]:
            m = _MEM_BASE_DISP_RE.search(ops[1])
            if m and not m.group(3):
                base_rf = core._root_fam(m.group(1).lower())
                dst_rf = core._root_fam(ops[0].lower())
                if base_rf in ("esi", "edi", "ebx", "ebp") and dst_rf:
                    if vip_reg is None:
                        vip_reg = base_rf
                        val_reg = dst_rf
                        saw_vip_load = True
        elif mn in ("sub", "add") and len(ops) == 2:
            dst_rf = core._root_fam(ops[0].lower())
            imm = _parse_int_tok(ops[1])
            if dst_rf and imm in (1, 2, 4, 8):
                if mn == "sub" and not saw_vip_load:
                    vip_reg = dst_rf
                    backward_direction = True
                    vip_step_bytes = imm
                elif mn == "add" and saw_vip_load and dst_rf == vip_reg:
                    if backward_direction is None:
                        backward_direction = False
                    vip_step_bytes = imm
        elif mn == "lea" and len(ops) == 2:
            dst_rf = core._root_fam(ops[0].lower())
            m_lea = _MEM_BASE_DISP_RE.search(ops[1])
            if dst_rf and m_lea and core._root_fam(m_lea.group(1).lower()) == dst_rf and m_lea.group(3):
                imm_d = _parse_int_tok(m_lea.group(3))
                if imm_d in (1, 2, 4, 8):
                    if m_lea.group(2) == "-" and not saw_vip_load:
                        vip_reg = dst_rf
                        backward_direction = True
                        vip_step_bytes = imm_d
                    elif m_lea.group(2) == "+" and saw_vip_load and dst_rf == vip_reg:
                        if backward_direction is None:
                            backward_direction = False
                        vip_step_bytes = imm_d

    # Fallback: pick the register undergoing the most cryptor operations (`xor/add/sub/rol/ror/bswap/not/neg/inc/dec`)
    if val_reg is None:
        counts: Counter[str] = Counter()
        for ins in insns:
            mn = ins.mnemonic.lower()
            if mn in _CRYPTOR_OPS:
                ops = [p.strip() for p in ins.op_str.split(",") if p.strip()]
                if ops and "[" not in ops[0]:
                    rf = core._root_fam(ops[0].lower())
                    if rf and rf not in ("esp", "ebp"):
                        counts[rf] += 1
        if counts:
            val_reg = counts.most_common(1)[0][0]

    steps: list[CryptorStep] = []
    i = 0
    while i < len(insns):
        ins = insns[i]
        mn = ins.mnemonic.lower()
        ops = [p.strip() for p in ins.op_str.split(",") if p.strip()]

        # Check x64 `push crypt_reg; op dword ptr [rsp], val_reg32; pop crypt_reg` (`intel.cc:27814`)
        if (
            mn == "push"
            and i + 2 < len(insns)
            and insns[i + 2].mnemonic.lower() == "pop"
            and ops
            and ops[0].lower() == insns[i + 2].op_str.strip().lower()
        ):
            mid = insns[i + 1]
            mid_mn = mid.mnemonic.lower()
            mid_ops = [p.strip() for p in mid.op_str.split(",") if p.strip()]
            if (
                mid_mn in ("xor", "add", "sub")
                and len(mid_ops) == 2
                and ("[rsp]" in mid_ops[0].lower() or "[esp]" in mid_ops[0].lower())
            ):
                c_rf = core._root_fam(ops[0].lower())
                s_rf = core._root_fam(mid_ops[1].lower())
                if c_rf and (val_reg is None or s_rf == val_reg):
                    crypt_reg = c_rf
                    steps.append(
                        CryptorStep(
                            op=mid_mn,
                            arg="CRYPT_KEY",
                            width_bits=32 if "dword" in mid_ops[0].lower() else 64,
                            updates_crypt_key=True,
                            rva=mid.rva,
                        )
                    )
                    i += 3
                    continue

        if mn in _CRYPTOR_OPS and ops and "[" not in ops[0]:
            dst_tok = ops[0].lower()
            dst_rf = core._root_fam(dst_tok)
            w_bits = _infer_reg_width_bits(dst_tok)

            if val_reg is not None and dst_rf == val_reg:
                if len(ops) == 1:
                    steps.append(CryptorStep(op=mn, arg=None, width_bits=w_bits, rva=ins.rva))
                elif len(ops) == 2:
                    rhs_tok = ops[1].lower()
                    imm = _parse_int_tok(rhs_tok)
                    rhs_rf = core._root_fam(rhs_tok)
                    if imm is not None:
                        steps.append(CryptorStep(op=mn, arg=imm, width_bits=w_bits, rva=ins.rva))
                    elif rhs_rf and rhs_rf != val_reg:
                        crypt_reg = crypt_reg or rhs_rf
                        steps.append(CryptorStep(op=mn, arg="CRYPT_KEY", width_bits=w_bits, rva=ins.rva))
            elif len(ops) == 2 and val_reg is not None:
                # Rolling key update: `xor/add/sub crypt_reg, val_reg`
                rhs_rf = core._root_fam(ops[1].lower())
                if rhs_rf == val_reg and dst_rf and dst_rf not in ("esp", "vip", vip_reg):
                    crypt_reg = crypt_reg or dst_rf
                    steps.append(
                        CryptorStep(
                            op=mn,
                            arg="CRYPT_KEY",
                            width_bits=w_bits,
                            updates_crypt_key=True,
                            rva=ins.rva,
                        )
                    )
        elif mn == "lea" and len(ops) == 2 and "[" not in ops[0] and val_reg is not None:
            dst_tok = ops[0].lower()
            dst_rf = core._root_fam(dst_tok)
            if dst_rf == val_reg:
                m_lea = _MEM_BASE_DISP_RE.search(ops[1])
                if m_lea and core._root_fam(m_lea.group(1).lower()) == val_reg and m_lea.group(3):
                    imm_d = _parse_int_tok(m_lea.group(3))
                    if imm_d is not None:
                        op_kind = "sub" if m_lea.group(2) == "-" else "add"
                        steps.append(
                            CryptorStep(
                                op=op_kind,
                                arg=imm_d,
                                width_bits=_infer_reg_width_bits(dst_tok),
                                rva=ins.rva,
                            )
                        )
        i += 1

    return {
        "val_reg": val_reg,
        "vip_reg": vip_reg,
        "crypt_reg": crypt_reg,
        "backward_direction": backward_direction,
        "vip_step_bytes": vip_step_bytes,
        "step_count": len(steps),
        "steps": [s.to_dict() for s in steps],
        "_steps_obj": steps,
    }


def eval_addr_chain(
    steps: list[CryptorStep],
    raw_val: int,
    crypt_key: int = 0,
    invert: bool = False,
) -> dict[str, int]:
    """Evaluate a ``ValueCryptor``/``OpcodeCryptor`` step sequence forward (decrypt)
    or in reverse (encrypt/invert)."""
    val = raw_val
    key = crypt_key

    if not invert:
        for st in steps:
            mask = (1 << st.width_bits) - 1
            v_sub = val & mask
            k_sub = key & mask
            if st.updates_crypt_key:
                if st.op == "xor":
                    k_sub = (k_sub ^ v_sub) & mask
                elif st.op == "add":
                    k_sub = (k_sub + v_sub) & mask
                elif st.op == "sub":
                    k_sub = (k_sub - v_sub) & mask
                key = (key & ~mask) | k_sub
                continue

            arg_v = k_sub if st.arg == "CRYPT_KEY" else (int(st.arg) & mask if isinstance(st.arg, int) else 0)
            if st.op == "add":
                v_sub = (v_sub + arg_v) & mask
            elif st.op == "sub":
                v_sub = (v_sub - arg_v) & mask
            elif st.op == "xor":
                v_sub = (v_sub ^ arg_v) & mask
            elif st.op == "inc":
                v_sub = (v_sub + 1) & mask
            elif st.op == "dec":
                v_sub = (v_sub - 1) & mask
            elif st.op == "not":
                v_sub = (~v_sub) & mask
            elif st.op == "neg":
                v_sub = (-v_sub) & mask
            elif st.op == "bswap":
                v_sub = _bswap(v_sub, st.width_bits)
            elif st.op == "rol":
                v_sub = _rol(v_sub, arg_v, st.width_bits)
            elif st.op == "ror":
                v_sub = _ror(v_sub, arg_v, st.width_bits)
            val = (val & ~mask) | v_sub
    else:
        # Reverse transformation for constant-key or pre-updated key steps
        for st in reversed(steps):
            if st.updates_crypt_key:
                continue
            mask = (1 << st.width_bits) - 1
            v_sub = val & mask
            k_sub = key & mask
            arg_v = k_sub if st.arg == "CRYPT_KEY" else (int(st.arg) & mask if isinstance(st.arg, int) else 0)
            if st.op == "add":
                v_sub = (v_sub - arg_v) & mask
            elif st.op == "sub":
                v_sub = (v_sub + arg_v) & mask
            elif st.op == "xor":
                v_sub = (v_sub ^ arg_v) & mask
            elif st.op == "inc":
                v_sub = (v_sub - 1) & mask
            elif st.op == "dec":
                v_sub = (v_sub + 1) & mask
            elif st.op == "not":
                v_sub = (~v_sub) & mask
            elif st.op == "neg":
                v_sub = (-v_sub) & mask
            elif st.op == "bswap":
                v_sub = _bswap(v_sub, st.width_bits)
            elif st.op == "rol":
                v_sub = _ror(v_sub, arg_v, st.width_bits)
            elif st.op == "ror":
                v_sub = _rol(v_sub, arg_v, st.width_bits)
            val = (val & ~mask) | v_sub

    return {"value": val, "crypt_key": key}


# ---------------------------------------------------------------------------
# O4: Bit-Level Symbolic AST & Boolean / De Morgan Algebraic Simplifier
# ---------------------------------------------------------------------------

class SymExpr:
    bits: int = 32

    def render(self, *, _budget: list[int] | None = None) -> str:
        raise NotImplementedError


def _sym_dag_size(expr: SymExpr, limit: int = 256) -> tuple[int, int]:
    """Return ``(unique_dag_nodes, max_depth)`` with O(min(|V|, limit)) memoized traversal."""
    depths: dict[int, int] = {}
    stack: list[tuple[SymExpr, bool]] = [(expr, False)]
    while stack:
        node, expanded = stack.pop()
        nid = id(node)
        if nid in depths:
            continue
        if expanded:
            if isinstance(node, (SymConst, SymVar)):
                depths[nid] = 1
            elif isinstance(node, SymSlice):
                depths[nid] = 1 + depths.get(id(node.expr), 1)
            elif isinstance(node, SymConcat):
                depths[nid] = 1 + max(depths.get(id(node.hi_expr), 1), depths.get(id(node.lo_expr), 1))
            elif isinstance(node, SymUnary):
                depths[nid] = 1 + depths.get(id(node.operand), 1)
            elif isinstance(node, SymBin):
                depths[nid] = 1 + max(depths.get(id(node.left), 1), depths.get(id(node.right), 1))
            elif isinstance(node, SymMem):
                depths[nid] = 1 + depths.get(id(node.addr), 1)
            else:
                depths[nid] = 1
            if len(depths) > limit:
                return (len(depths), max(depths.values(), default=1))
            continue
        stack.append((node, True))
        if isinstance(node, SymSlice):
            if id(node.expr) not in depths:
                stack.append((node.expr, False))
        elif isinstance(node, SymConcat):
            if id(node.lo_expr) not in depths:
                stack.append((node.lo_expr, False))
            if id(node.hi_expr) not in depths:
                stack.append((node.hi_expr, False))
        elif isinstance(node, SymUnary):
            if id(node.operand) not in depths:
                stack.append((node.operand, False))
        elif isinstance(node, SymBin):
            if id(node.right) not in depths:
                stack.append((node.right, False))
            if id(node.left) not in depths:
                stack.append((node.left, False))
        elif isinstance(node, SymMem):
            if id(node.addr) not in depths:
                stack.append((node.addr, False))
    return (len(depths), depths.get(id(expr), 1))


def _sym_tree_size(expr: SymExpr, limit: int = 2048) -> int:
    """Return expanded tree node count capped at ``limit`` without exponential blowup."""
    sizes: dict[int, int] = {}
    stack: list[tuple[SymExpr, bool]] = [(expr, False)]
    while stack:
        node, expanded = stack.pop()
        nid = id(node)
        if nid in sizes:
            continue
        if expanded:
            if isinstance(node, (SymConst, SymVar)):
                s = 1
            elif isinstance(node, SymSlice):
                s = 1 + sizes.get(id(node.expr), 1)
            elif isinstance(node, SymConcat):
                s = 1 + sizes.get(id(node.hi_expr), 1) + sizes.get(id(node.lo_expr), 1)
            elif isinstance(node, SymUnary):
                s = 1 + sizes.get(id(node.operand), 1)
            elif isinstance(node, SymBin):
                s = 1 + sizes.get(id(node.left), 1) + sizes.get(id(node.right), 1)
            elif isinstance(node, SymMem):
                s = 1 + sizes.get(id(node.addr), 1)
            else:
                s = 1
            sizes[nid] = min(s, limit)
            continue
        stack.append((node, True))
        if isinstance(node, SymSlice):
            if id(node.expr) not in sizes:
                stack.append((node.expr, False))
        elif isinstance(node, SymConcat):
            if id(node.lo_expr) not in sizes:
                stack.append((node.lo_expr, False))
            if id(node.hi_expr) not in sizes:
                stack.append((node.hi_expr, False))
        elif isinstance(node, SymUnary):
            if id(node.operand) not in sizes:
                stack.append((node.operand, False))
        elif isinstance(node, SymBin):
            if id(node.right) not in sizes:
                stack.append((node.right, False))
            if id(node.left) not in sizes:
                stack.append((node.left, False))
        elif isinstance(node, SymMem):
            if id(node.addr) not in sizes:
                stack.append((node.addr, False))
    return sizes.get(id(expr), 1)


@dataclass(frozen=True)
class SymConst(SymExpr):
    val: int
    bits: int = 32

    def render(self, *, _budget: list[int] | None = None) -> str:
        mask = (1 << self.bits) - 1
        return f"0x{self.val & mask:X}"


@dataclass(frozen=True)
class SymVar(SymExpr):
    name: str
    bits: int = 32

    def render(self, *, _budget: list[int] | None = None) -> str:
        return self.name


@dataclass(frozen=True)
class SymSlice(SymExpr):
    expr: SymExpr
    hi: int
    lo: int

    @property
    def bits(self) -> int:  # type: ignore[override]
        return self.hi - self.lo + 1

    def render(self, *, _budget: list[int] | None = None) -> str:
        b = _budget if _budget is not None else [512]
        if b[0] <= 0:
            return "<expr_truncated>"
        b[0] -= 1
        return f"{self.expr.render(_budget=b)}[{self.hi}:{self.lo}]"


@dataclass(frozen=True)
class SymConcat(SymExpr):
    hi_expr: SymExpr
    lo_expr: SymExpr
    bits: int = 32

    def render(self, *, _budget: list[int] | None = None) -> str:
        b = _budget if _budget is not None else [512]
        if b[0] <= 0:
            return "<expr_truncated>"
        b[0] -= 1
        return f"Concat({self.hi_expr.render(_budget=b)}, {self.lo_expr.render(_budget=b)})"


@dataclass(frozen=True)
class SymUnary(SymExpr):
    op: str  # "~", "-"
    operand: SymExpr
    bits: int = 32

    def render(self, *, _budget: list[int] | None = None) -> str:
        b = _budget if _budget is not None else [512]
        if b[0] <= 0:
            return "<expr_truncated>"
        b[0] -= 1
        return f"({self.op}{self.operand.render(_budget=b)})"


@dataclass(frozen=True)
class SymBin(SymExpr):
    op: str  # "+", "-", "*", "^", "&", "|", "<<", ">>"
    left: SymExpr
    right: SymExpr
    bits: int = 32

    def render(self, *, _budget: list[int] | None = None) -> str:
        b = _budget if _budget is not None else [512]
        if b[0] <= 0:
            return "<expr_truncated>"
        b[0] -= 1
        return f"({self.left.render(_budget=b)} {self.op} {self.right.render(_budget=b)})"


@dataclass(frozen=True)
class SymMem(SymExpr):
    addr: SymExpr
    bits: int = 32

    def render(self, *, _budget: list[int] | None = None) -> str:
        b = _budget if _budget is not None else [512]
        if b[0] <= 0:
            return "<expr_truncated>"
        b[0] -= 1
        return f"Mem{self.bits}[{self.addr.render(_budget=b)}]"


def simplify_sym(expr: SymExpr, _memo: dict[int, SymExpr] | None = None) -> SymExpr:
    """Recursively simplify a symbolic AST node using modular arithmetic,
    sub-register bit-slice identities, and De Morgan universal gate laws (O4).

    Memoizes both per-call DAG node identity (preventing O(2^N) traversal on shared
    diamond DAGs) and completion on immutable ``SymExpr`` results.
    """
    if isinstance(expr, (SymConst, SymVar)):
        return expr
    if getattr(expr, "_vmplens_simp", False):
        return expr
    memo = _memo if _memo is not None else {}
    eid = id(expr)
    if eid in memo:
        return memo[eid]
    res = _simplify_sym_impl(expr, memo)
    if not isinstance(res, (SymConst, SymVar)):
        try:
            object.__setattr__(res, "_vmplens_simp", True)
        except Exception:
            pass
    memo[eid] = res
    return res


def _simplify_sym_impl(expr: SymExpr, memo: dict[int, SymExpr]) -> SymExpr:
    if isinstance(expr, (SymConst, SymVar)):
        return expr

    if isinstance(expr, SymMem):
        return SymMem(simplify_sym(expr.addr, memo), expr.bits)

    if isinstance(expr, SymSlice):
        inner = simplify_sym(expr.expr, memo)
        w = expr.hi - expr.lo + 1
        if expr.lo == 0 and expr.hi == inner.bits - 1:
            return inner
        if isinstance(inner, SymConst):
            return SymConst((inner.val >> expr.lo) & ((1 << w) - 1), w)
        if isinstance(inner, SymConcat):
            lo_w = inner.lo_expr.bits
            if expr.hi < lo_w:
                return simplify_sym(SymSlice(inner.lo_expr, expr.hi, expr.lo), memo)
            if expr.lo >= lo_w:
                return simplify_sym(SymSlice(inner.hi_expr, expr.hi - lo_w, expr.lo - lo_w), memo)
        return SymSlice(inner, expr.hi, expr.lo)

    if isinstance(expr, SymConcat):
        h = simplify_sym(expr.hi_expr, memo)
        l = simplify_sym(expr.lo_expr, memo)
        if isinstance(h, SymConst) and isinstance(l, SymConst):
            l_mask = (1 << l.bits) - 1
            return SymConst(((h.val << l.bits) | (l.val & l_mask)) & ((1 << expr.bits) - 1), expr.bits)
        if (
            isinstance(h, SymSlice)
            and isinstance(l, SymSlice)
            and h.expr == l.expr
            and l.hi + 1 == h.lo
        ):
            return simplify_sym(SymSlice(h.expr, h.hi, l.lo), memo)
        return SymConcat(h, l, expr.bits)

    if isinstance(expr, SymUnary):
        sub = simplify_sym(expr.operand, memo)
        mask = (1 << expr.bits) - 1
        if isinstance(sub, SymConst):
            if expr.op == "~":
                return SymConst((~sub.val) & mask, expr.bits)
            if expr.op == "-":
                return SymConst((-sub.val) & mask, expr.bits)
        # Double negation: ~(~x) -> x, -(-x) -> x
        if isinstance(sub, SymUnary) and sub.op == expr.op:
            return sub.operand
        # Two's-complement unary bridges (exact mod 2^bits):
        #   -(~x) == x + 1
        #   ~(-x) == x - 1
        #   -(a - b) == b - a
        #   ~(c - x) == x - (c + 1),  ~(x - c) == (c - 1) - x
        if expr.op == "-" and isinstance(sub, SymUnary) and sub.op == "~":
            return simplify_sym(SymBin("+", sub.operand, SymConst(1, expr.bits), expr.bits), memo)
        if expr.op == "~" and isinstance(sub, SymUnary) and sub.op == "-":
            return simplify_sym(SymBin("-", sub.operand, SymConst(1, expr.bits), expr.bits), memo)
        if expr.op == "-" and isinstance(sub, SymBin) and sub.op == "-":
            return simplify_sym(SymBin("-", sub.right, sub.left, expr.bits), memo)
        if expr.op == "~" and isinstance(sub, SymBin) and sub.op == "-":
            if isinstance(sub.left, SymConst):
                return simplify_sym(SymBin("-", sub.right, SymConst((sub.left.val + 1) & mask, expr.bits), expr.bits), memo)
            if isinstance(sub.right, SymConst):
                return simplify_sym(SymBin("-", SymConst((sub.right.val - 1) & mask, expr.bits), sub.left, expr.bits), memo)
        # De Morgan's Laws:
        if expr.op == "~" and isinstance(sub, SymBin) and sub.op in ("&", "|"):
            dual_op = "|" if sub.op == "&" else "&"
            if isinstance(sub.left, SymUnary) and sub.left.op == "~" and isinstance(sub.right, SymUnary) and sub.right.op == "~":
                return simplify_sym(SymBin(dual_op, sub.left.operand, sub.right.operand, expr.bits), memo)
            if isinstance(sub.left, SymUnary) and sub.left.op == "~":
                return simplify_sym(SymBin(dual_op, sub.left.operand, SymUnary("~", sub.right, expr.bits), expr.bits), memo)
            if isinstance(sub.right, SymUnary) and sub.right.op == "~":
                return simplify_sym(SymBin(dual_op, SymUnary("~", sub.left, expr.bits), sub.right.operand, expr.bits), memo)
        # Universal VMP subtraction identity (`VNOR + VADD`):
        if expr.op == "~" and isinstance(sub, SymBin) and sub.op == "+":
            if isinstance(sub.left, SymUnary) and sub.left.op == "~":
                return simplify_sym(SymBin("-", sub.left.operand, sub.right, expr.bits), memo)
            if isinstance(sub.right, SymUnary) and sub.right.op == "~":
                return simplify_sym(SymBin("-", sub.right.operand, sub.left, expr.bits), memo)
        return SymUnary(expr.op, sub, expr.bits)

    if isinstance(expr, SymBin):
        lhs = simplify_sym(expr.left, memo)
        rhs = simplify_sym(expr.right, memo)
        mask = (1 << expr.bits) - 1
        op = expr.op

        # Both constants
        sh_mask = 63 if expr.bits > 32 else 31
        if isinstance(lhs, SymConst) and isinstance(rhs, SymConst):
            lv, rv = lhs.val & mask, rhs.val & mask
            if op == "+":
                return SymConst((lv + rv) & mask, expr.bits)
            if op == "-":
                return SymConst((lv - rv) & mask, expr.bits)
            if op == "*":
                return SymConst((lv * rv) & mask, expr.bits)
            if op == "^":
                return SymConst((lv ^ rv) & mask, expr.bits)
            if op == "&":
                return SymConst((lv & rv) & mask, expr.bits)
            if op == "|":
                return SymConst((lv | rv) & mask, expr.bits)
            if op == "<<":
                return SymConst((lv << (rv & sh_mask)) & mask, expr.bits)
            if op == ">>":
                return SymConst((lv >> (rv & sh_mask)) & mask, expr.bits)

        # Algebraic identities
        if isinstance(rhs, SymConst):
            rv = rhs.val & mask
            if rv == 0 and op in ("+", "-", "^", "|", "<<", ">>"):
                return lhs
            if rv == 0 and op in ("&", "*"):
                return SymConst(0, expr.bits)
            if rv == 1 and op == "*":
                return lhs
            if rv == mask and op == "&":
                return lhs
            if rv == mask and op == "|":
                return SymConst(mask, expr.bits)
            if rv == mask and op == "^":
                return simplify_sym(SymUnary("~", lhs, expr.bits))
        if isinstance(lhs, SymConst):
            lv = lhs.val & mask
            if lv == 0 and op in ("&", "*"):
                return SymConst(0, expr.bits)
            if lv == 1 and op == "*":
                return rhs
            if lv == 0 and op in ("+", "^", "|"):
                return rhs

        if op in ("^", "-", "&", "|") and (lhs is rhs or lhs == rhs):
            if op in ("^", "-"):
                return SymConst(0, expr.bits)
            return lhs

        # Normalize unary negation & two's-complement bitwise NOT with constants:
        #   a + (-b) -> a - b,  (-a) + b -> b - a,  a - (-b) -> a + b
        #   c - (~x) -> x + (c + 1),  c + (~x) -> (c - 1) - x,  (~x) + c -> (c - 1) - x
        if op == "+" and isinstance(rhs, SymUnary) and rhs.op == "-":
            return simplify_sym(SymBin("-", lhs, rhs.operand, expr.bits))
        if op == "+" and isinstance(lhs, SymUnary) and lhs.op == "-":
            return simplify_sym(SymBin("-", rhs, lhs.operand, expr.bits))
        if op == "-" and isinstance(rhs, SymUnary) and rhs.op == "-":
            return simplify_sym(SymBin("+", lhs, rhs.operand, expr.bits))

        def _mk_add_const(base_e: SymExpr, c_raw: int) -> SymExpr:
            c_m = c_raw & mask
            if c_m == 0:
                return base_e
            if expr.bits >= 16 and c_m > (mask - 0x10000):
                return simplify_sym(SymBin("-", base_e, SymConst((-c_m) & mask, expr.bits), expr.bits))
            return simplify_sym(SymBin("+", base_e, SymConst(c_m, expr.bits), expr.bits))

        if op == "-" and isinstance(lhs, SymConst) and isinstance(rhs, SymUnary) and rhs.op == "~":
            return _mk_add_const(rhs.operand, lhs.val + 1)
        if op == "+" and isinstance(lhs, SymConst) and isinstance(rhs, SymUnary) and rhs.op == "~":
            return simplify_sym(SymBin("-", SymConst((lhs.val - 1) & mask, expr.bits), rhs.operand, expr.bits))
        if op == "+" and isinstance(rhs, SymConst) and isinstance(lhs, SymUnary) and lhs.op == "~":
            return simplify_sym(SymBin("-", SymConst((rhs.val - 1) & mask, expr.bits), lhs.operand, expr.bits))

        # Associative constant folding (RHS constant):
        if isinstance(rhs, SymConst) and isinstance(lhs, SymBin):
            if isinstance(lhs.right, SymConst):
                if op == "+" and lhs.op == "+":
                    return _mk_add_const(lhs.left, lhs.right.val + rhs.val)
                if op == "+" and lhs.op == "-":
                    return _mk_add_const(lhs.left, rhs.val - lhs.right.val)
                if op == "-" and lhs.op == "+":
                    return _mk_add_const(lhs.left, lhs.right.val - rhs.val)
                if op == "-" and lhs.op == "-":
                    return simplify_sym(SymBin("-", lhs.left, SymConst((lhs.right.val + rhs.val) & mask, expr.bits), expr.bits))
                if op == "^" and lhs.op == "^":
                    return simplify_sym(SymBin("^", lhs.left, SymConst((lhs.right.val ^ rhs.val) & mask, expr.bits), expr.bits))
            if isinstance(lhs.left, SymConst) and lhs.op == "-":
                if op == "+":
                    return simplify_sym(SymBin("-", SymConst((lhs.left.val + rhs.val) & mask, expr.bits), lhs.right, expr.bits))
                if op == "-":
                    return simplify_sym(SymBin("-", SymConst((lhs.left.val - rhs.val) & mask, expr.bits), lhs.right, expr.bits))

        # Associative constant folding (LHS constant):
        if isinstance(lhs, SymConst) and isinstance(rhs, SymBin):
            if isinstance(rhs.right, SymConst):
                if op == "+" and rhs.op == "+":
                    return _mk_add_const(rhs.left, lhs.val + rhs.right.val)
                if op == "+" and rhs.op == "-":
                    return _mk_add_const(rhs.left, lhs.val - rhs.right.val)
                if op == "-" and rhs.op == "+":
                    return simplify_sym(SymBin("-", SymConst((lhs.val - rhs.right.val) & mask, expr.bits), rhs.left, expr.bits))
                if op == "-" and rhs.op == "-":
                    return simplify_sym(SymBin("-", SymConst((lhs.val + rhs.right.val) & mask, expr.bits), rhs.left, expr.bits))
            if isinstance(rhs.left, SymConst) and rhs.op == "-":
                if op == "+":
                    return simplify_sym(SymBin("-", SymConst((lhs.val + rhs.left.val) & mask, expr.bits), rhs.right, expr.bits))
                if op == "-":
                    return _mk_add_const(rhs.right, lhs.val - rhs.left.val)

        # Two's complement subtraction: (a + (~b)) + 1 -> (a - b)
        if op == "+" and isinstance(rhs, SymConst) and (rhs.val & mask) == 1:
            if isinstance(lhs, SymBin) and lhs.op == "+":
                if isinstance(lhs.right, SymUnary) and lhs.right.op == "~":
                    return simplify_sym(SymBin("-", lhs.left, lhs.right.operand, expr.bits))
                if isinstance(lhs.left, SymUnary) and lhs.left.op == "~":
                    return simplify_sym(SymBin("-", lhs.right, lhs.left.operand, expr.bits))

        # De Morgan VNOR reduction: (~a) & (~b) -> ~(a | b)
        if op == "&" and isinstance(lhs, SymUnary) and lhs.op == "~" and isinstance(rhs, SymUnary) and rhs.op == "~":
            return simplify_sym(SymUnary("~", SymBin("|", lhs.operand, rhs.operand, expr.bits), expr.bits))

        # XOR synthesis reduction: ((a | b) & (~(a & b))) -> (a ^ b)
        if op == "&":
            if (
                isinstance(lhs, SymBin) and lhs.op == "|"
                and isinstance(rhs, SymUnary) and rhs.op == "~"
                and isinstance(rhs.operand, SymBin) and rhs.operand.op == "&"
                and {lhs.left, lhs.right} == {rhs.operand.left, rhs.operand.right}
            ):
                return SymBin("^", lhs.left, lhs.right, expr.bits)

        # Dual XOR synthesis: ((~a & b) | (a & ~b)) -> (a ^ b)
        if op == "|" and isinstance(lhs, SymBin) and lhs.op == "&" and isinstance(rhs, SymBin) and rhs.op == "&":
            if (
                isinstance(lhs.left, SymUnary) and lhs.left.op == "~"
                and isinstance(rhs.right, SymUnary) and rhs.right.op == "~"
                and lhs.left.operand == rhs.left and lhs.right == rhs.right.operand
            ):
                return SymBin("^", rhs.left, lhs.right, expr.bits)
            if (
                isinstance(lhs.right, SymUnary) and lhs.right.op == "~"
                and isinstance(rhs.left, SymUnary) and rhs.left.op == "~"
                and lhs.left == rhs.left.operand and lhs.right.operand == rhs.right
            ):
                return SymBin("^", lhs.left, rhs.right, expr.bits)

        return SymBin(op, lhs, rhs, expr.bits)

    return expr


def z3_available() -> bool:
    """Return True when the optional ``z3-solver`` package is importable."""
    try:
        import z3  # noqa: F401
        return True
    except Exception:
        return False


def sym_to_z3(
    expr: SymExpr,
    var_map: dict[str, Any] | None = None,
    _memo: dict[int, Any] | None = None,
) -> tuple[Any, dict[str, Any]]:
    """Translate a ``SymExpr`` into a fixed-width ``z3.BitVecRef`` and variable map (DAG-memoized)."""
    import z3

    vmap = var_map if var_map is not None else {}
    memo = _memo if _memo is not None else {}
    eid = id(expr)
    if eid in memo:
        return (memo[eid], vmap)

    w = max(1, int(expr.bits))

    def _fit(bv: Any, target_w: int) -> Any:
        cur_w = int(bv.size())
        if cur_w == target_w:
            return bv
        if cur_w > target_w:
            return z3.Extract(target_w - 1, 0, bv)
        return z3.ZeroExt(target_w - cur_w, bv)

    if isinstance(expr, SymConst):
        res = z3.BitVecVal(expr.val & ((1 << w) - 1), w)
        memo[eid] = res
        return (res, vmap)

    if isinstance(expr, SymVar):
        key = f"{expr.name}:{w}"
        if key not in vmap:
            vmap[key] = z3.BitVec(expr.name, w)
        memo[eid] = vmap[key]
        return (vmap[key], vmap)

    if isinstance(expr, SymMem):
        addr_s = simplify_sym(expr.addr).render()
        mem_name = f"Mem{w}[{addr_s}]"
        key = f"{mem_name}:{w}"
        if key not in vmap:
            vmap[key] = z3.BitVec(mem_name, w)
        memo[eid] = vmap[key]
        return (vmap[key], vmap)

    if isinstance(expr, SymSlice):
        sub_bv, _ = sym_to_z3(expr.expr, vmap, memo)
        hi = min(expr.hi, int(sub_bv.size()) - 1)
        lo = max(0, min(expr.lo, hi))
        res = _fit(z3.Extract(hi, lo, sub_bv), w)
        memo[eid] = res
        return (res, vmap)

    if isinstance(expr, SymConcat):
        hi_bv, _ = sym_to_z3(expr.hi_expr, vmap, memo)
        lo_bv, _ = sym_to_z3(expr.lo_expr, vmap, memo)
        res = _fit(z3.Concat(hi_bv, lo_bv), w)
        memo[eid] = res
        return (res, vmap)

    if isinstance(expr, SymUnary):
        sub_bv, _ = sym_to_z3(expr.operand, vmap, memo)
        sub_bv = _fit(sub_bv, w)
        if expr.op == "~":
            res = ~sub_bv
        elif expr.op == "-":
            res = -sub_bv
        else:
            res = sub_bv
        memo[eid] = res
        return (res, vmap)

    if isinstance(expr, SymBin):
        l_bv, _ = sym_to_z3(expr.left, vmap, memo)
        r_bv, _ = sym_to_z3(expr.right, vmap, memo)
        l_bv = _fit(l_bv, w)
        r_bv = _fit(r_bv, w)
        sh_mask = 63 if w > 32 else 31
        res = None
        if expr.op == "+":
            res = l_bv + r_bv
        elif expr.op == "-":
            res = l_bv - r_bv
        elif expr.op == "*":
            res = l_bv * r_bv
        elif expr.op == "^":
            res = l_bv ^ r_bv
        elif expr.op == "&":
            res = l_bv & r_bv
        elif expr.op == "|":
            res = l_bv | r_bv
        elif expr.op == "<<":
            res = l_bv << (r_bv & z3.BitVecVal(sh_mask, w))
        elif expr.op == ">>":
            res = z3.LShR(l_bv, r_bv & z3.BitVecVal(sh_mask, w))
        if res is not None:
            memo[eid] = res
            return (res, vmap)

    fallback_name = expr.render()
    key = f"{fallback_name}:{w}"
    if key not in vmap:
        vmap[key] = z3.BitVec(fallback_name, w)
    memo[eid] = vmap[key]
    return (vmap[key], vmap)


def simplify_with_z3(expr: SymExpr) -> str:
    """Simplify ``expr`` via algebraic rules first, then ``z3.simplify`` when available."""
    alg = simplify_sym(expr)
    dag_nodes, dag_depth = _sym_dag_size(alg, limit=256)
    if dag_nodes > 200 or dag_depth > 20 or not z3_available():
        return alg.render()
    try:
        import z3
        bv, _ = sym_to_z3(alg)
        simp = z3.simplify(bv)
        s_txt = str(simp).replace("\n", " ")
        s_txt = re.sub(r"\s+", " ", s_txt).strip()
        # Keep `alg.render()` when shorter/cleaner than prefix-heavy SMT syntax
        alg_txt = alg.render()
        return s_txt if len(s_txt) < len(alg_txt) else alg_txt
    except Exception:
        return alg.render()


def solve_sym_condition(
    cond_expr: SymExpr,
    *,
    max_dag_nodes: int = 256,
    max_dag_depth: int = 24,
    max_tree_nodes: int = 2048,
) -> dict[str, Any]:
    """Solve for concrete bitvector assignments satisfying ``cond_expr != 0`` and ``cond_expr == 0``.

    Enforces an upfront DAG/tree complexity circuit-breaker BEFORE simplifying or invoking Z3 so
    shared diamond expressions or multi-round crypto barriers never stall the solver.
    """
    pre_nodes, pre_depth = _sym_dag_size(cond_expr, limit=max_dag_nodes + 1)
    pre_tree = _sym_tree_size(cond_expr, limit=max_tree_nodes + 1)
    if pre_nodes > max_dag_nodes or pre_depth > max_dag_depth or pre_tree > max_tree_nodes:
        return {
            "solver_available": False,
            "crypto_barrier": True,
            "reason": f"dag_complexity_exceeded(nodes={pre_nodes},depth={pre_depth},tree={pre_tree})",
            "condition": cond_expr.render(),
        }
    alg = simplify_sym(cond_expr)
    dag_nodes, dag_depth = _sym_dag_size(alg, limit=max_dag_nodes + 1)
    tree_nodes = _sym_tree_size(alg, limit=max_tree_nodes + 1)
    if dag_nodes > max_dag_nodes or dag_depth > max_dag_depth or tree_nodes > max_tree_nodes:
        return {
            "solver_available": False,
            "crypto_barrier": True,
            "reason": f"dag_complexity_exceeded(nodes={dag_nodes},depth={dag_depth},tree={tree_nodes})",
            "condition": alg.render(),
        }
    if not z3_available():
        return {
            "solver_available": False,
            "condition": alg.render(),
        }
    try:
        import z3
        bv, vmap = sym_to_z3(alg)
        w = int(bv.size())
        zero = z3.BitVecVal(0, w)

        out: dict[str, Any] = {
            "solver_available": True,
            "condition": alg.render(),
        }
        for label, constraint in (("nonzero_branch", bv != zero), ("zero_branch", bv == zero)):
            s = z3.Solver()
            s.set("timeout", 1500)
            s.add(constraint)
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
            "condition": alg.render(),
            "error": str(exc),
        }


_SUBREG_SLICES: dict[str, tuple[int, int]] = {
    "al": (7, 0), "bl": (7, 0), "cl": (7, 0), "dl": (7, 0),
    "sil": (7, 0), "dil": (7, 0), "bpl": (7, 0), "spl": (7, 0),
    "r8b": (7, 0), "r9b": (7, 0), "r10b": (7, 0), "r11b": (7, 0),
    "r12b": (7, 0), "r13b": (7, 0), "r14b": (7, 0), "r15b": (7, 0),
    "ah": (15, 8), "bh": (15, 8), "ch": (15, 8), "dh": (15, 8),
    "ax": (15, 0), "bx": (15, 0), "cx": (15, 0), "dx": (15, 0),
    "si": (15, 0), "di": (15, 0), "bp": (15, 0), "sp": (15, 0),
    "r8w": (15, 0), "r9w": (15, 0), "r10w": (15, 0), "r11w": (15, 0),
    "r12w": (15, 0), "r13w": (15, 0), "r14w": (15, 0), "r15w": (15, 0),
}


def _read_sym_reg(sym_ast: dict[str, SymExpr], reg_tok: str, full_bits: int = 32) -> SymExpr:
    t = reg_tok.strip().lower()
    rf = core._root_fam(t)
    if not rf:
        imm = _parse_int_tok(t)
        if imm is not None:
            return SymConst(imm, full_bits)
        return SymVar(t, full_bits)
    base_expr = sym_ast.get(rf, SymVar(f"{rf.upper()}_0", full_bits))
    if t in _SUBREG_SLICES:
        hi, lo = _SUBREG_SLICES[t]
        return simplify_sym(SymSlice(base_expr, hi, lo))
    if full_bits == 64 and t in _X64_ZEROEXT_32_REGS:
        return simplify_sym(SymSlice(base_expr, 31, 0))
    return base_expr


def _write_sym_reg(sym_ast: dict[str, SymExpr], reg_tok: str, new_val: SymExpr, full_bits: int = 32) -> None:
    t = reg_tok.strip().lower()
    rf = core._root_fam(t)
    if not rf:
        return
    val_simp = simplify_sym(new_val)
    if t in _SUBREG_SLICES:
        hi, lo = _SUBREG_SLICES[t]
        old_full = sym_ast.get(rf, SymVar(f"{rf.upper()}_0", full_bits))
        w = hi - lo + 1
        part = val_simp if val_simp.bits == w else simplify_sym(SymSlice(val_simp, w - 1, 0))
        if lo == 0:
            upper = simplify_sym(SymSlice(old_full, full_bits - 1, hi + 1))
            sym_ast[rf] = simplify_sym(SymConcat(upper, part, full_bits))
        else:
            # e.g. `ah` / `dh` [15:8]: preserve [full_bits-1:16] and [7:0]
            upper = simplify_sym(SymSlice(old_full, full_bits - 1, hi + 1))
            lower = simplify_sym(SymSlice(old_full, lo - 1, 0))
            mid_lo = simplify_sym(SymConcat(part, lower, hi + 1))
            sym_ast[rf] = simplify_sym(SymConcat(upper, mid_lo, full_bits))
    elif full_bits == 64 and t in _X64_ZEROEXT_32_REGS:
        # On x64, writing a 32-bit GP register zero-extends into the upper 32 bits!
        low32 = val_simp if val_simp.bits == 32 else simplify_sym(SymSlice(val_simp, 31, 0))
        sym_ast[rf] = simplify_sym(SymConcat(SymConst(0, 32), low32, 64))
    else:
        sym_ast[rf] = val_simp


# ---------------------------------------------------------------------------
# Stage 3: Symbolic Handler Lifter & 18-Archetype Classifier (M6 / M7 / M8 / M9)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class HandlerLiftResult:
    rva: int
    archetype: str
    confidence: str  # HIGH, MEDIUM, LOW
    formula: str
    liveness: LivenessResult
    chain_blocks: tuple[int, ...]
    reg_expressions: dict[str, str]
    stack_writes: dict[str, str]
    mem_writes: list[tuple[str, str]]
    cryptor: dict[str, Any]
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        crypt_clean = {k: v for k, v in self.cryptor.items() if not k.startswith("_")}
        return {
            "rva": f"0x{self.rva:X}",
            "archetype": self.archetype,
            "confidence": self.confidence,
            "formula": self.formula,
            "chain_blocks": [f"0x{b:X}" for b in self.chain_blocks],
            "liveness": self.liveness.to_dict(),
            "reg_expressions": self.reg_expressions,
            "stack_writes": self.stack_writes,
            "mem_writes": [{"addr": a, "val": v} for a, v in self.mem_writes],
            "cryptor": crypt_clean,
            "metadata": self.metadata,
        }


def lift_handler(
    image: core.MemoryImage,
    sample: core.Sample,
    rva: int,
    max_hops: int = 8,
) -> HandlerLiftResult:
    """Trace, clean, symbolically execute, and classify a VMP handler starting at ``rva``."""
    blocks = trace_stub_blocks(image, sample, rva, max_hops=max_hops)
    return lift_handler_blocks(blocks, sample=sample, start_rva=rva)


def split_merged_handler(
    insns: list[core.Insn],
    sample: core.Sample | None = None,
) -> list[dict[str, Any]]:
    """Segment a VMP 3.7+/3.8+ merged handler chain at bookkeeping commit boundaries
    (writes to ``[esp/rsp + slot]`` or ``[vsp]`` / ``pop [vsp]``) into ordered micro-ops."""
    if len(insns) < 5:
        return []

    commit_indices: list[int] = []
    n = len(insns)
    i = 0
    while i < n:
        ins = insns[i]
        mn = ins.mnemonic.lower()
        ops = [p.strip() for p in ins.op_str.split(",") if p.strip()]
        if mn == "mov" and len(ops) == 2 and "[" in ops[0]:
            # If immediately followed by `pushf*; pop [vsp]` (flags commit pair), group them together!
            if (
                i + 2 < n
                and insns[i + 1].mnemonic.lower() in ("pushf", "pushfd", "pushfq")
                and insns[i + 2].mnemonic.lower() == "pop"
                and "[" in insns[i + 2].op_str
            ):
                commit_indices.append(i + 2)
                i += 3
                continue
            # Also group `add/sub vsp, 4` immediately following a `[esp + slot]` store
            if (
                i + 1 < n
                and insns[i + 1].mnemonic.lower() in ("add", "sub", "lea")
                and "[" not in insns[i + 1].op_str.split(",")[0]
                and ("esp" in ops[0].lower() or "rsp" in ops[0].lower())
            ):
                commit_indices.append(i + 1)
                i += 2
                continue
            commit_indices.append(i)
        elif mn == "pop" and len(ops) == 1 and "[" in ops[0]:
            commit_indices.append(i)
        i += 1

    if len(commit_indices) < 2:
        return []

    sub_ops: list[dict[str, Any]] = []
    seg_start = 0
    for c_idx in commit_indices:
        seg = insns[seg_start : c_idx + 1]
        seg_start = c_idx + 1
        if not seg:
            continue
        sub_lift = lift_handler_blocks(
            seg,
            sample=sample,
            start_rva=seg[0].rva,
            _detect_merged=False,
        )
        if sub_lift.archetype not in ("VM_GENERIC_HANDLER", "VM_ENTER", "VM_EXIT", "VSTACK_CHECK"):
            sub_ops.append({
                "index": len(sub_ops),
                "start_rva": f"0x{seg[0].rva:X}",
                "archetype": sub_lift.archetype,
                "formula": sub_lift.formula,
            })

    return sub_ops if len(sub_ops) >= 2 else []


def lift_handler_blocks(
    blocks_or_insns: list[core.Block] | list[core.Insn] | core.Block,
    sample: core.Sample | None = None,
    start_rva: int = 0,
    _detect_merged: bool = True,
) -> HandlerLiftResult:
    """Symbolically execute and classify a handler from its basic blocks or instructions."""
    arch = sample.arch if sample is not None else core.Arch.X86
    liveness = chain_liveness(blocks_or_insns, arch=arch)
    insns = list(liveness.surviving_insns)
    all_insns = [t.insn for t in liveness.tagged_insns]
    if not start_rva and all_insns:
        start_rva = all_insns[0].rva

    if isinstance(blocks_or_insns, core.Block):
        chain_rvas = (blocks_or_insns.start_rva,)
    elif blocks_or_insns and isinstance(blocks_or_insns[0], core.Block):
        chain_rvas = tuple(b.start_rva for b in blocks_or_insns)  # type: ignore[union-attr]
    else:
        chain_rvas = (start_rva,)

    cryptor = extract_addr_chain(blocks_or_insns, arch=arch)
    full_bits = 64 if arch == core.Arch.X64 else 32

    # Symbolic execution AST state (O4)
    base_reg_fams = ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp") + (
        ("r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15") if arch == core.Arch.X64 else ()
    )
    sym_ast: dict[str, SymExpr] = {
        r: SymVar(f"{core.canonical_reg(r, arch).upper()}_0", full_bits)
        for r in base_reg_fams
    }
    stack_writes: dict[str, str] = {}
    mem_writes: list[tuple[str, str]] = []
    mem_reads: list[tuple[str, str, int]] = []  # (dst_reg, addr_expr, width_bits)
    vctx_loads: list[str] = []
    vctx_stores: list[str] = []
    pushed_regs: list[str] = []
    popped_regs: list[str] = []

    saw_not_regs: set[str] = set()
    saw_nor = False
    saw_nand = False
    saw_add_regs = False
    saw_lock = False
    saw_rep_movs = False
    saw_popf = False
    saw_pushf = False
    saw_rdtsc = False
    saw_cpuid = False
    saw_syscall = False
    saw_heavens_gate = False
    saw_debug_reg = False
    saw_ctrl_reg = False
    saw_fpu = False
    saw_shl = False
    saw_shr = False
    saw_rcl = False
    saw_rcr = False
    saw_shld = False
    saw_shrd = False
    saw_mul = False
    saw_imul = False
    saw_div = False
    saw_idiv = False
    saw_sub_esp_frame = False
    saw_mov_esp_vsp = False
    saw_vjmp_rekey = False
    vsp_like_regs: set[str] = {"edi", "ebp"}
    crc_salt: int | None = None
    crc_table_va: int | None = None

    def _get_ast(tok: str, bits: int = full_bits) -> SymExpr:
        t = tok.strip()
        rf = core._root_fam(t.lower())
        if rf:
            return _read_sym_reg(sym_ast, t, full_bits)
        imm = _parse_int_tok(t)
        if imm is not None:
            return SymConst(imm, bits)
        if "[" in t:
            m = _MEM_BASE_DISP_RE.search(t)
            if m:
                b_rf = core._root_fam(m.group(1).lower())
                disp = 0
                if m.group(3):
                    d = _parse_int_tok(m.group(3)) or 0
                    disp = -d if m.group(2) == "-" else d
                b_expr = sym_ast.get(b_rf, SymVar(m.group(1).upper(), full_bits)) if b_rf else SymVar(m.group(1), full_bits)
                addr_e = simplify_sym(SymBin("+", b_expr, SymConst(disp, full_bits), full_bits)) if disp else b_expr
                return SymMem(addr_e, bits)
            return SymMem(SymVar(t, full_bits), bits)
        return SymVar(t, bits)

    for ins in insns:
        raw_mn = ins.mnemonic.lower()
        if raw_mn.startswith("lock"):
            saw_lock = True
            mn = raw_mn.replace("lock", "").strip()
        else:
            mn = raw_mn
        ops = [p.strip() for p in ins.op_str.split(",") if p.strip()]
        op_low = ins.op_str.lower()

        # Check special instructions
        if "rep movs" in raw_mn or (mn.startswith("movs") and "rep" in op_low):
            saw_rep_movs = True
        if mn in ("popf", "popfd", "popfq"):
            saw_popf = True
        if mn in ("pushf", "pushfd", "pushfq"):
            saw_pushf = True
        if mn == "rdtsc":
            saw_rdtsc = True
        if mn == "cpuid":
            saw_cpuid = True
        if mn in ("syscall", "sysenter"):
            saw_syscall = True
        if (mn == "ljmp" and "0x33" in op_low) or (mn == "jmp" and "0x33:" in op_low):
            saw_heavens_gate = True
        if any(f"dr{d}" in op_low for d in range(8)):
            saw_debug_reg = True
        if any(f"cr{d}" in op_low for d in range(9)):
            saw_ctrl_reg = True
        if mn.startswith("f") and mn not in ("fnop",):
            saw_fpu = True
        if mn in ("shl", "sal"):
            saw_shl = True
        elif mn in ("shr", "sar"):
            saw_shr = True
        elif mn == "rcl":
            saw_rcl = True
        elif mn == "rcr":
            saw_rcr = True
        elif mn == "shld":
            saw_shld = True
        elif mn == "shrd":
            saw_shrd = True
        elif mn == "mul":
            saw_mul = True
        elif mn == "imul":
            saw_imul = True
        elif mn == "div":
            saw_div = True
        elif mn == "idiv":
            saw_idiv = True

        # Track register push/pop lists for VM_ENTER / VM_EXIT `registr_order_`
        if mn == "push" and len(ops) == 1 and "[" not in ops[0]:
            rf = core._root_fam(ops[0].lower())
            if rf:
                pushed_regs.append(core.canonical_reg(rf, arch))
        elif mn == "pop" and len(ops) == 1 and "[" not in ops[0]:
            rf = core._root_fam(ops[0].lower())
            if rf:
                popped_regs.append(core.canonical_reg(rf, arch))

        # Check `sub esp, 0xC0/0x140` or `lea esp, [esp - 0xC0/0x140]` (VM_ENTER context frame allocation)
        if mn == "sub" and len(ops) == 2 and core._root_fam(ops[0].lower()) == "esp":
            imm = _parse_int_tok(ops[1])
            if imm is not None and imm >= 0x60:
                saw_sub_esp_frame = True
        elif mn == "lea" and len(ops) == 2 and core._root_fam(ops[0].lower()) == "esp":
            m_sp = _MEM_BASE_DISP_RE.search(ops[1])
            if m_sp and core._root_fam(m_sp.group(1).lower()) == "esp" and m_sp.group(2) == "-" and m_sp.group(3):
                imm = _parse_int_tok(m_sp.group(3))
                if imm is not None and imm >= 0x60:
                    saw_sub_esp_frame = True

        # Check `mov esp, vsp` (VM_EXIT stack restoration)
        if mn == "mov" and len(ops) == 2 and core._root_fam(ops[0].lower()) == "esp":
            src_rf = core._root_fam(ops[1].lower())
            if src_rf and src_rf != "esp":
                saw_mov_esp_vsp = True

        # Check `cmCrc` pattern: `[table + reg*4]` load + `shr reg, 8` + `xor reg, salt`
        if mn == "mov" and len(ops) == 2 and "*4" in ops[1].replace(" ", ""):
            m_tbl = re.search(r"(0x[0-9a-fA-F]{5,})", ops[1])
            if m_tbl:
                crc_table_va = int(m_tbl.group(1), 16)
        if mn == "xor" and len(ops) == 2:
            imm = _parse_int_tok(ops[1])
            if imm is not None and imm > 0xFFFF and crc_table_va is not None:
                crc_salt = imm

        # Track `not reg` -> `and reg1, reg2` (`VNOR`) / `or reg1, reg2` (`VNAND`)
        if mn in ("not", "neg", "inc", "dec") and len(ops) == 1:
            dst_tok = ops[0].lower()
            rf = core._root_fam(dst_tok)
            if rf:
                cur_e = _read_sym_reg(sym_ast, dst_tok, full_bits)
                if mn == "not":
                    saw_not_regs.add(rf)
                    _write_sym_reg(sym_ast, dst_tok, SymUnary("~", cur_e, cur_e.bits), full_bits)
                elif mn == "neg":
                    _write_sym_reg(sym_ast, dst_tok, SymUnary("-", cur_e, cur_e.bits), full_bits)
                elif mn == "inc":
                    _write_sym_reg(sym_ast, dst_tok, SymBin("+", cur_e, SymConst(1, cur_e.bits), cur_e.bits), full_bits)
                else:
                    _write_sym_reg(sym_ast, dst_tok, SymBin("-", cur_e, SymConst(1, cur_e.bits), cur_e.bits), full_bits)
            elif mn == "not" and "[" in dst_tok:
                saw_not_regs.add("MEM")

        elif mn == "and" and len(ops) == 2:
            r0 = core._root_fam(ops[0].lower()) if "[" not in ops[0] else "MEM"
            r1 = core._root_fam(ops[1].lower()) if "[" not in ops[1] else "MEM"
            if (r0 in saw_not_regs and r1 in saw_not_regs) or len(saw_not_regs) >= 2:
                saw_nor = True
            if r0 and r0 != "MEM":
                lhs_e = _read_sym_reg(sym_ast, ops[0], full_bits)
                rhs_e = _get_ast(ops[1], lhs_e.bits)
                _write_sym_reg(sym_ast, ops[0], SymBin("&", lhs_e, rhs_e, lhs_e.bits), full_bits)

        elif mn == "or" and len(ops) == 2:
            r0 = core._root_fam(ops[0].lower()) if "[" not in ops[0] else "MEM"
            r1 = core._root_fam(ops[1].lower()) if "[" not in ops[1] else "MEM"
            if (r0 in saw_not_regs and r1 in saw_not_regs) or len(saw_not_regs) >= 2:
                saw_nand = True
            if r0 and r0 != "MEM":
                lhs_e = _read_sym_reg(sym_ast, ops[0], full_bits)
                rhs_e = _get_ast(ops[1], lhs_e.bits)
                _write_sym_reg(sym_ast, ops[0], SymBin("|", lhs_e, rhs_e, lhs_e.bits), full_bits)

        elif mn in ("add", "sub", "xor") and len(ops) == 2:
            r0 = core._root_fam(ops[0].lower()) if "[" not in ops[0] else None
            r1 = core._root_fam(ops[1].lower()) if "[" not in ops[1] else None
            if mn == "add" and r0 and r0 not in ("esp", "esi", "edi", "ebp") and (r1 or "[" in ops[1]):
                saw_add_regs = True
            if mn == "sub" and r0 and r0 not in ("esp", cryptor.get("vip_reg")):
                imm_sub = _parse_int_tok(ops[1])
                if imm_sub in (2, 4, 8):
                    vsp_like_regs.add(r0)
            if r0:
                lhs_e = _read_sym_reg(sym_ast, ops[0], full_bits)
                rhs_e = _get_ast(ops[1], lhs_e.bits)
                op_sym = "+" if mn == "add" else ("-" if mn == "sub" else "^")
                _write_sym_reg(sym_ast, ops[0], SymBin(op_sym, lhs_e, rhs_e, lhs_e.bits), full_bits)

        elif mn == "lea" and len(ops) == 2:
            r0 = core._root_fam(ops[0].lower()) if "[" not in ops[0] else None
            m = _MEM_BASE_DISP_RE.search(ops[1])
            if r0 and m:
                raw_b = m.group(1).lower()
                if raw_b == "rip" and r0 != "esp":
                    saw_vjmp_rekey = True
                b_rf = core._root_fam(raw_b)
                disp = 0
                if m.group(3):
                    d = _parse_int_tok(m.group(3)) or 0
                    disp = -d if m.group(2) == "-" else d
                    if b_rf == r0 and m.group(2) == "-" and d in (2, 4, 8) and r0 not in ("esp", cryptor.get("vip_reg")):
                        vsp_like_regs.add(r0)
                b_e = sym_ast.get(b_rf, SymVar(m.group(1).upper(), full_bits)) if b_rf else SymVar(m.group(1), full_bits)
                _write_sym_reg(sym_ast, ops[0], SymBin("+", b_e, SymConst(disp, full_bits), full_bits), full_bits)
            elif r0 and r0 != "esp" and re.search(r"\[\s*0x[0-9a-fA-F]{5,}\s*\]", ops[1]):
                saw_vjmp_rekey = True

        elif mn in ("mov", "movzx", "movsx", "movsxd") and len(ops) == 2:
            dst, src = ops[0], ops[1]
            dst_rf = core._root_fam(dst.lower()) if "[" not in dst else None

            if "[" in src and dst_rf:
                if "esp" in src.lower() or "rsp" in src.lower():
                    vctx_loads.append(f"VCTX[{src}] -> {dst_rf}")
                    _write_sym_reg(sym_ast, dst, SymVar(f"VCTX[{src}]", _infer_reg_width_bits(dst)), full_bits)
                else:
                    m = _MEM_BASE_DISP_RE.search(src)
                    base_rf = core._root_fam(m.group(1).lower()) if m else None
                    w_bits = 8 if "byte" in src.lower() else (16 if "word" in src.lower() and "dword" not in src.lower() and "qword" not in src.lower() else (64 if "qword" in src.lower() else 32))
                    addr_ast = sym_ast.get(base_rf, SymVar(base_rf.upper(), full_bits)) if base_rf else SymVar(src, full_bits)
                    addr_expr = simplify_sym(addr_ast).render()
                    mem_reads.append((dst_rf, addr_expr, w_bits))
                    _write_sym_reg(sym_ast, dst, SymMem(addr_ast, _infer_reg_width_bits(dst) if mn != "mov" else w_bits), full_bits)
            elif "[" in dst:
                val_expr = simplify_sym(_get_ast(src)).render()
                if "esp" in dst.lower() or "rsp" in dst.lower():
                    vctx_stores.append(f"{val_expr} -> VCTX[{dst}]")
                    stack_writes[dst] = val_expr
                else:
                    m = _MEM_BASE_DISP_RE.search(dst)
                    base_rf = core._root_fam(m.group(1).lower()) if m else None
                    base_sym_s = simplify_sym(sym_ast[base_rf]).render() if base_rf and base_rf in sym_ast else ""
                    if base_rf in vsp_like_regs and "Mem" not in base_sym_s:
                        stack_writes[dst] = val_expr
                    else:
                        addr_expr = base_sym_s if base_sym_s else dst
                        mem_writes.append((addr_expr, val_expr))
            elif dst_rf:
                _write_sym_reg(sym_ast, dst, _get_ast(src, _infer_reg_width_bits(dst)), full_bits)

    sym_regs: dict[str, str] = {k: simplify_sym(v).render() for k, v in sym_ast.items()}

    # Classify into one of the 18 VMP handler archetypes
    archetype = "VM_GENERIC_HANDLER"
    confidence = "MEDIUM"
    formula = "unknown"
    metadata: dict[str, Any] = {}

    if saw_heavens_gate:
        archetype = "VSYSCALL"
        confidence = "HIGH"
        formula = "WOW64 Heaven's Gate (ljmp 0x33:...) -> 64-bit syscall processor"
        metadata["wow64_heavens_gate"] = True
    elif saw_syscall:
        archetype = "VSYSCALL"
        confidence = "HIGH"
        formula = "Direct kernel syscall / sysenter handler"
    elif crc_table_va is not None:
        archetype = "VCRC32"
        confidence = "HIGH"
        salt_str = f"0x{crc_salt:X}" if crc_salt is not None else "0x0"
        formula = f"Salted CRC32 integrity handler (table=0x{crc_table_va:X}, salt={salt_str})"
        metadata["crc_table_va"] = f"0x{crc_table_va:X}"
        if crc_salt is not None:
            metadata["crc_table_salt"] = f"0x{crc_salt:X}"
    elif saw_rep_movs:
        archetype = "VSTACK_CHECK"
        confidence = "HIGH"
        formula = "if (VSP <= ESP + ScratchFrame) relocate_vm_stack(rep movsb)"
    elif len(pushed_regs) >= 6 and saw_sub_esp_frame:
        archetype = "VM_ENTER"
        confidence = "HIGH"
        formula = f"VM_ENTER(registr_order={pushed_regs})"
        metadata["registr_order"] = pushed_regs
    elif len(popped_regs) >= 6 and saw_mov_esp_vsp:
        archetype = "VM_EXIT"
        confidence = "HIGH"
        formula = f"VM_EXIT(reverse_registr_order={popped_regs})"
        metadata["reverse_registr_order"] = popped_regs
    elif saw_vjmp_rekey and len(pushed_regs) < 4 and not saw_sub_esp_frame:
        archetype = "VJMP"
        confidence = "HIGH"
        formula = "VIP = VSP_pop(); init_command_(rotate VM registers & crypt_key)"
    elif saw_lock:
        archetype = "VLOCK_MEM"
        confidence = "HIGH"
        formula = "Atomic LOCK memory read-modify-write handler"
    elif saw_rdtsc:
        archetype = "VRDTSC"
        confidence = "HIGH"
        formula = "VSP_push(EDX:EAX = rdtsc())"
    elif saw_cpuid:
        archetype = "VCPUID"
        confidence = "HIGH"
        formula = "VSP_push(EAX, EBX, ECX, EDX = cpuid(EAX))"
    elif saw_debug_reg:
        archetype = "VDEBUG_REG"
        confidence = "HIGH"
        formula = "Hardware debug register (DR0-DR7) access handler"
    elif saw_ctrl_reg:
        archetype = "VCTRL_REG"
        confidence = "HIGH"
        formula = "Control register (CR0-CR8) access handler"
    elif saw_fpu:
        archetype = "VFPU"
        confidence = "HIGH"
        formula = "x87 FPU instruction handler"
    elif saw_nor:
        archetype = "VNOR"
        confidence = "HIGH"
        formula = "VSP[+4] = (~VSP[0] & ~VSP[+4]); VSP[0] = EFLAGS"
    elif saw_nand:
        archetype = "VNAND"
        confidence = "HIGH"
        formula = "VSP[+4] = (~VSP[0] | ~VSP[+4]); VSP[0] = EFLAGS"
    elif saw_shld:
        archetype = "VSHLD"
        confidence = "HIGH"
        formula = "VSP_push(shld(dst, src, shift), EFLAGS)"
    elif saw_shrd:
        archetype = "VSHRD"
        confidence = "HIGH"
        formula = "VSP_push(shrd(dst, src, shift), EFLAGS)"
    elif saw_rcl:
        archetype = "VRCL"
        confidence = "HIGH"
        formula = "VSP_push(rcl(val, shift), EFLAGS)"
    elif saw_rcr:
        archetype = "VRCR"
        confidence = "HIGH"
        formula = "VSP_push(rcr(val, shift), EFLAGS)"
    elif saw_shl:
        archetype = "VSHL"
        confidence = "HIGH"
        formula = "VSP_push(val << shift, EFLAGS)"
    elif saw_shr:
        archetype = "VSHR"
        confidence = "HIGH"
        formula = "VSP_push(val >> shift, EFLAGS)"
    elif saw_imul:
        archetype = "VIMUL"
        confidence = "HIGH"
        formula = "VSP_push(imul(a, b), EFLAGS)"
    elif saw_mul:
        archetype = "VMUL"
        confidence = "HIGH"
        formula = "VSP_push(mul(a, b), EFLAGS)"
    elif saw_idiv:
        archetype = "VIDIV"
        confidence = "HIGH"
        formula = "VSP_push(idiv_quotient, idiv_remainder, EFLAGS)"
    elif saw_div:
        archetype = "VDIV"
        confidence = "HIGH"
        formula = "VSP_push(div_quotient, div_remainder, EFLAGS)"
    elif vctx_loads and not vctx_stores:
        archetype = "VREG_LOAD"
        confidence = "HIGH"
        formula = f"VSP_push({vctx_loads[0]})"
    elif vctx_stores and not vctx_loads:
        archetype = "VREG_STORE"
        confidence = "HIGH"
        formula = f"{vctx_stores[0]} = VSP_pop()"
    elif saw_popf and not saw_pushf:
        archetype = "VPOPF"
        confidence = "HIGH"
        formula = "EFLAGS = VSP_pop()"
    elif mem_writes:
        archetype = "VSTORE_MEM"
        confidence = "HIGH"
        a_expr, v_expr = mem_writes[0]
        formula = f"Mem[{a_expr}] = {v_expr}"
    elif any("Mem" in r[1] for r in mem_reads):
        # First read pops address from `[vsp]`, second read dereferences `[addr]` (e.g. Round 50 `0x4EB1EF` `VLOAD_MEM8`)
        mem_derefs = [r for r in mem_reads if "Mem" in r[1]]
        last_dst, last_addr, w_bits = mem_derefs[-1]
        archetype = f"VLOAD_MEM{w_bits}"
        confidence = "HIGH"
        formula = f"VSP_top = decrypt_or_val(Mem{w_bits}[{last_addr}])"
        metadata["deref_width_bits"] = w_bits
        metadata["deref_addr_expr"] = last_addr
    elif saw_add_regs and saw_pushf:
        archetype = "VADD"
        confidence = "HIGH"
        formula = "VSP[+4] = VSP[0] + VSP[+4]; VSP[0] = EFLAGS"
    elif cryptor["step_count"] >= 2 and stack_writes:
        archetype = "VPUSH_IMM"
        confidence = "HIGH"
        formula = f"VSP_push(ValueCryptor.decrypt(*VIP, steps={cryptor['step_count']}))"
    elif mem_reads:
        last_dst, last_addr, w_bits = mem_reads[-1]
        archetype = "VLOAD_MEM"
        confidence = "MEDIUM"
        formula = f"{last_dst} = Mem{w_bits}[{last_addr}]"

    if _detect_merged and archetype not in ("VM_ENTER", "VM_EXIT", "VSTACK_CHECK", "VCRC32"):
        merged_ops = split_merged_handler(insns, sample=sample)
        if len(merged_ops) >= 2:
            metadata["is_merged_handler"] = True
            metadata["merged_ops"] = merged_ops
            if archetype == "VM_GENERIC_HANDLER":
                archetype = merged_ops[0]["archetype"]
                formula = " ; ".join(f"{op['archetype']}: {op['formula']}" for op in merged_ops)

    return HandlerLiftResult(
        rva=start_rva,
        archetype=archetype,
        confidence=confidence,
        formula=formula,
        liveness=liveness,
        chain_blocks=chain_rvas,
        reg_expressions=sym_regs,
        stack_writes=stack_writes,
        mem_writes=mem_writes,
        cryptor=cryptor,
        metadata=metadata,
    )


# ---------------------------------------------------------------------------
# O1 / O2: VM_ENTER -> init_command_ Structural & Concrete Analyzer
# ---------------------------------------------------------------------------

_CONC_SUB8_LO = {
    "al": "eax", "bl": "ebx", "cl": "ecx", "dl": "edx",
    "sil": "esi", "dil": "edi", "bpl": "ebp", "spl": "esp",
    "r8b": "r8", "r9b": "r9", "r10b": "r10", "r11b": "r11",
    "r12b": "r12", "r13b": "r13", "r14b": "r14", "r15b": "r15",
}
_CONC_SUB8_HI = {"ah": "eax", "bh": "ebx", "ch": "ecx", "dh": "edx"}
_CONC_SUB16 = {
    "ax": "eax", "bx": "ebx", "cx": "ecx", "dx": "edx",
    "si": "esi", "di": "edi", "bp": "ebp", "sp": "esp",
    "r8w": "r8", "r9w": "r9", "r10w": "r10", "r11w": "r11",
    "r12w": "r12", "r13w": "r13", "r14w": "r14", "r15w": "r15",
}
_CONC_SUB32_X64 = {
    "eax": "eax", "ebx": "ebx", "ecx": "ecx", "edx": "edx",
    "esi": "esi", "edi": "edi", "ebp": "ebp", "esp": "esp",
    "r8d": "r8", "r9d": "r9", "r10d": "r10", "r11d": "r11",
    "r12d": "r12", "r13d": "r13", "r14d": "r14", "r15d": "r15",
}
_CONC_MEM_RE = re.compile(
    r"\[\s*(?:([a-z][a-z0-9]*)"
    r"(?:\s*\+\s*([a-z][a-z0-9]*)(?:\s*\*\s*([1248]))?)?"
    r"(?:\s*([+-])\s*(0x[0-9a-fA-F]+|\d+))?"
    r"|(0x[0-9a-fA-F]+|\d+))\s*\]",
    re.I,
)


def _conc_read_reg(regs: dict[str, int | None], tok: str, arch: core.Arch) -> tuple[int | None, int]:
    t = tok.strip().lower()
    full_bits = 64 if arch == core.Arch.X64 else 32
    if t in _CONC_SUB8_LO:
        v = regs.get(_CONC_SUB8_LO[t])
        return ((v & 0xFF), 8) if isinstance(v, int) else (None, 8)
    if t in _CONC_SUB8_HI:
        v = regs.get(_CONC_SUB8_HI[t])
        return (((v >> 8) & 0xFF), 8) if isinstance(v, int) else (None, 8)
    if t in _CONC_SUB16:
        v = regs.get(_CONC_SUB16[t])
        return ((v & 0xFFFF), 16) if isinstance(v, int) else (None, 16)
    if arch == core.Arch.X64 and t in _CONC_SUB32_X64:
        v = regs.get(_CONC_SUB32_X64[t])
        return ((v & 0xFFFFFFFF), 32) if isinstance(v, int) else (None, 32)
    rf = core._root_fam(t)
    if rf:
        v = regs.get(rf)
        mask = (1 << full_bits) - 1
        return ((v & mask), full_bits) if isinstance(v, int) else (None, full_bits)
    return (None, full_bits)


def _conc_write_reg(regs: dict[str, int | None], tok: str, val: int | None, arch: core.Arch) -> None:
    t = tok.strip().lower()
    full_bits = 64 if arch == core.Arch.X64 else 32
    full_mask = (1 << full_bits) - 1
    if val is None:
        rf = core._root_fam(t)
        if rf:
            regs[rf] = None
        return
    if t in _CONC_SUB8_LO:
        rf = _CONC_SUB8_LO[t]
        old = regs.get(rf)
        regs[rf] = ((old & ~0xFF) | (val & 0xFF)) & full_mask if isinstance(old, int) else (val & 0xFF)
        return
    if t in _CONC_SUB8_HI:
        rf = _CONC_SUB8_HI[t]
        old = regs.get(rf)
        regs[rf] = ((old & ~0xFF00) | ((val & 0xFF) << 8)) & full_mask if isinstance(old, int) else None
        return
    if t in _CONC_SUB16:
        rf = _CONC_SUB16[t]
        old = regs.get(rf)
        regs[rf] = ((old & ~0xFFFF) | (val & 0xFFFF)) & full_mask if isinstance(old, int) else (val & 0xFFFF)
        return
    if arch == core.Arch.X64 and t in _CONC_SUB32_X64:
        # On x64, writing a 32-bit general-purpose register zero-extends to 64 bits!
        rf = _CONC_SUB32_X64[t]
        regs[rf] = val & 0xFFFFFFFF
        return
    rf = core._root_fam(t)
    if rf:
        regs[rf] = val & full_mask


def _conc_eval_addr(
    mem_op: str,
    regs: dict[str, int | None],
    ins_rva: int,
    ins_size: int,
    eff_base: int,
    arch: core.Arch,
) -> int | None:
    m = _CONC_MEM_RE.search(mem_op)
    if not m:
        return None
    full_mask = (1 << (64 if arch == core.Arch.X64 else 32)) - 1
    if m.group(6):
        c = _parse_int_tok(m.group(6))
        return (c & full_mask) if c is not None else None
    base_tok = m.group(1).lower()
    if base_tok == "rip":
        b_val: int | None = (eff_base + ins_rva + ins_size) & full_mask
    else:
        b_val, _ = _conc_read_reg(regs, base_tok, arch)
    if b_val is None:
        return None
    idx_val = 0
    if m.group(2):
        idx_tok = m.group(2).lower()
        if idx_tok in ("riz", "eiz"):
            iv: int | None = 0
        else:
            iv, _ = _conc_read_reg(regs, idx_tok, arch)
        if iv is None:
            return None
        scale = int(m.group(3)) if m.group(3) else 1
        idx_val = iv * scale
    disp = 0
    if m.group(5):
        d = _parse_int_tok(m.group(5)) or 0
        disp = -d if m.group(4) == "-" else d
        if arch == core.Arch.X64 and m.group(4) == "+" and 0x80000000 <= d <= 0xFFFFFFFF:
            disp = d - 0x100000000
    return (b_val + idx_val + disp) & full_mask


def pick_static_stack_base(
    eff_base: int,
    size_of_image: int,
    arch: core.Arch = core.Arch.X86,
) -> tuple[int, tuple[int, int]]:
    """Choose a static virtual stack pointer ``sp0`` and ``(lo, hi)`` interval that
    never overlaps the PE image mapping ``[eff_base, eff_base + size_of_image)``."""
    img_lo = int(eff_base)
    img_hi = img_lo + max(int(size_of_image or 0), 0x1000)

    def _overlaps(lo: int, hi: int) -> bool:
        return img_lo < hi and lo < img_hi

    if not _overlaps(0x60000, 0x180000):
        return (0x100000, (0x60000, 0x180000))

    candidates = (
        [(0x7FFF00100000, (0x7FFF00060000, 0x7FFF00180000)), (0x6FFF00100000, (0x6FFF00060000, 0x6FFF00180000))]
        if arch is core.Arch.X64
        else [(0x70100000, (0x70060000, 0x70180000)), (0x50100000, (0x50060000, 0x50180000))]
    )
    for sp0, rng in candidates:
        if not _overlaps(rng[0], rng[1]):
            return (sp0, rng)
    return (0x100000, (0x60000, 0x180000))


def analyze_vm_entry(
    image: core.MemoryImage,
    sample: core.Sample,
    vm_enter_rva: int,
    pushed_key: int | None = None,
    arch_override: core.Arch | None = None,
    transfer: str = "call",
    profile: Any = None,
) -> dict[str, Any]:
    """Analyze a VMProtect ``VM_ENTER -> init_command_`` chain (``intel.cc:28688-28758``).

    Recovers ``registr_order``, ``pcode_reg`` (VIP), ``vsp_reg`` (VSP), ``crypt_reg``,
    ``jmp_reg``, ``scratch_frame_bytes``, ``opcode_entry_va``, ``vm_architecture``
    (``vtAdvanced`` vs ``vtClassic`` vs ``vtTableRel``), ``backward_direction``, and — when
    ``pushed_key`` is supplied — concretely decrypts ``initial_vip_rva`` and ``first_handler_rva``.
    """
    t_arch = arch_override if arch_override is not None else sample.arch
    word_size = 8 if t_arch == core.Arch.X64 else 4
    full_bits = 64 if t_arch == core.Arch.X64 else 32
    full_mask = (1 << full_bits) - 1
    eff_base = core.effective_image_base(image, sample)

    allow_lea_vsp = True if profile is None else bool(getattr(profile, "support_lea_vsp_frame", True))
    allow_table_rel = True if profile is None else bool(getattr(profile, "support_table_rel_dispatch", True))
    allow_movabs = True if profile is None else bool(getattr(profile, "support_movabs_delta", True))
    allow_rolling = True if profile is None else bool(getattr(profile, "uses_rolling_cryptor", True))

    blocks = trace_stub_blocks(
        image,
        sample,
        vm_enter_rva,
        max_hops=32,
        arch_override=t_arch,
        follow_check_stack=True,
        profile=profile,
    )
    liv = chain_liveness(blocks, arch=t_arch)
    insns = list(liv.surviving_insns)

    registr_order: list[str] = []
    vsp_reg: str | None = None
    pcode_reg: str | None = None
    crypt_reg: str | None = None
    jmp_reg: str | None = None
    scratch_frame_bytes: int | None = None
    opcode_entry_va: int | None = None
    backward_direction: bool | None = None
    vm_architecture = "undetermined"
    has_rolling_key_update = False

    # Structural scan over surviving instructions
    collecting_pushes = True
    for idx, ins in enumerate(insns):
        mn = ins.mnemonic.lower()
        ops = [p.strip() for p in ins.op_str.split(",") if p.strip()]
        op_low = ins.op_str.lower()

        if collecting_pushes:
            if mn == "push" and len(ops) == 1 and "[" not in ops[0]:
                rf = core._root_fam(ops[0].lower())
                if rf:
                    # Stop collecting registr_order if this push follows a `mov/lea reg, imm` (the ASLR fixup push!)
                    if idx > 0:
                        prev = insns[idx - 1]
                        prev_ops = [p.strip() for p in prev.op_str.split(",") if p.strip()]
                        if prev.mnemonic.lower() in ("mov", "lea") and prev_ops and core._root_fam(prev_ops[0].lower()) == rf:
                            collecting_pushes = False
                        else:
                            registr_order.append(core.canonical_reg(rf, t_arch))
                            continue
                    else:
                        registr_order.append(core.canonical_reg(rf, t_arch))
                        continue
            elif mn in ("pushf", "pushfd", "pushfq"):
                registr_order.append("rflags" if t_arch == core.Arch.X64 else "eflags")
                continue
            elif mn == "jmp":
                continue
            elif pcode_reg is None and vsp_reg is None and mn not in ("sub", "ret", "retn", "call"):
                # VMP 3.5+ x64 interleaves junk (`movzx`/`cmov`/`btr`/`sbb`/`ror`) between register pushes
                pass
            else:
                collecting_pushes = False

        # Detect `[esp + off]` / `[rsp + off]` load of `pushed_key` into `pcode_reg`
        if pcode_reg is None and mn == "mov" and len(ops) == 2 and ("esp" in ops[1].lower() or "rsp" in ops[1].lower()):
            rf = core._root_fam(ops[0].lower())
            if rf and rf != "esp":
                pcode_reg = rf
                collecting_pushes = False

        # Detect `mov vsp_reg, esp/rsp` OR VMP 3.9–3.11+ `lea vsp_reg, [esp - k]` (gated by `profile.support_lea_vsp_frame`)
        if vsp_reg is None and len(ops) == 2:
            if mn == "mov" and core._root_fam(ops[1].lower()) == "esp":
                rf = core._root_fam(ops[0].lower())
                if rf and rf != "esp":
                    vsp_reg = rf
                    collecting_pushes = False
            elif mn == "lea" and allow_lea_vsp:
                m_vsp = _MEM_BASE_DISP_RE.search(ops[1])
                if m_vsp and core._root_fam(m_vsp.group(1).lower()) == "esp":
                    disp_v = _parse_int_tok(m_vsp.group(3) or "0") or 0
                    if disp_v <= 0x20:
                        rf = core._root_fam(ops[0].lower())
                        if rf and rf != "esp":
                            vsp_reg = rf
                            collecting_pushes = False

        # Detect scratch frame allocation `sub esp, 0xC0/0x140`, `lea esp, [esp - 0xC0]`, or VMP 3.8+ `lea tmp, [vsp - 0xC0/0x200]`
        if scratch_frame_bytes is None:
            if mn == "sub" and len(ops) == 2 and core._root_fam(ops[0].lower()) == "esp":
                imm = _parse_int_tok(ops[1])
                if imm is not None and imm >= 0x40:
                    scratch_frame_bytes = imm
            elif mn == "lea" and len(ops) == 2:
                m_sp = _MEM_BASE_DISP_RE.search(ops[1])
                if m_sp and m_sp.group(2) == "-" and m_sp.group(3):
                    b_rf = core._root_fam(m_sp.group(1).lower())
                    if b_rf in ("esp", vsp_reg):
                        imm = _parse_int_tok(m_sp.group(3))
                        if imm is not None and imm >= 0x40:
                            scratch_frame_bytes = imm

        # Detect `mov crypt_reg, pcode_reg` in `init_command_`
        if pcode_reg is not None and crypt_reg is None and mn == "mov" and len(ops) == 2:
            d_rf = core._root_fam(ops[0].lower())
            s_rf = core._root_fam(ops[1].lower())
            if d_rf and s_rf == pcode_reg and d_rf != pcode_reg:
                crypt_reg = d_rf

        # Detect `lea jmp_reg, [opcode_entry_va]` or `lea jmp_reg, [rip ± disp]` after `vsp_reg` is set
        if vsp_reg is not None and jmp_reg is None and mn == "lea" and len(ops) == 2:
            d_rf = core._root_fam(ops[0].lower())
            if d_rf and d_rf not in ("esp", pcode_reg, crypt_reg, vsp_reg):
                if "rip" in ops[1].lower():
                    m_rip = _MEM_BASE_DISP_RE.search(ops[1])
                    if m_rip:
                        d = _parse_int_tok(m_rip.group(3) or "0") or 0
                        if m_rip.group(2) == "-":
                            d = -d
                        cand_va = (eff_base + ins.rva + ins.size + d) & full_mask
                        if eff_base <= cand_va < eff_base + sample.size_of_image:
                            jmp_reg = d_rf
                            opcode_entry_va = cand_va
                else:
                    m_abs = re.search(r"\[\s*(0x[0-9a-fA-F]+|\d+)\s*\]", ops[1])
                    if m_abs:
                        cand_va = _parse_int_tok(m_abs.group(1))
                        if cand_va is not None and (
                            eff_base <= cand_va < eff_base + sample.size_of_image
                            or sample.image_base <= cand_va < sample.image_base + sample.size_of_image
                        ):
                            jmp_reg = d_rf
                            opcode_entry_va = cand_va

        # Detect VIP direction on `pcode_reg`
        if pcode_reg is not None and backward_direction is None:
            if mn in ("sub", "add") and len(ops) == 2 and core._root_fam(ops[0].lower()) == pcode_reg:
                imm = _parse_int_tok(ops[1])
                if imm in (1, 2, 4, 8):
                    backward_direction = (mn == "sub")
            elif mn == "lea" and len(ops) == 2 and core._root_fam(ops[0].lower()) == pcode_reg:
                m_l = _MEM_BASE_DISP_RE.search(ops[1])
                if m_l and core._root_fam(m_l.group(1).lower()) == pcode_reg and m_l.group(3):
                    imm = _parse_int_tok(m_l.group(3))
                    if imm in (1, 2, 4, 8):
                        backward_direction = (m_l.group(2) == "-")

        # Detect rolling key update (`xor/add/sub crypt_reg, ...` or `[rsp]` idiom, gated by `profile.uses_rolling_cryptor`)
        if allow_rolling and crypt_reg is not None:
            if mn in ("xor", "add", "sub") and len(ops) == 2 and core._root_fam(ops[0].lower()) == crypt_reg:
                s_rf = core._root_fam(ops[1].lower())
                if s_rf and s_rf not in (pcode_reg, "esp"):
                    has_rolling_key_update = True
            elif mn == "push" and len(ops) == 1 and core._root_fam(ops[0].lower()) == crypt_reg:
                if idx + 2 < len(insns) and insns[idx + 2].mnemonic.lower() == "pop":
                    has_rolling_key_update = True

        # Detect M2 dispatch style: `vtTableRel` (gated by `profile.support_table_rel_dispatch`), `vtClassic`, `vtAdvanced`
        if allow_table_rel and mn == "movsxd" and len(ops) == 2 and "[" in ops[1] and "*4" in ops[1].replace(" ", ""):
            vm_architecture = "vtTableRel"
        elif allow_table_rel and mn == "add" and len(ops) == 2 and "[" in ops[1] and "*4" in ops[1].replace(" ", ""):
            vm_architecture = "vtTableRel"
        elif mn == "jmp" and "[" in op_low and ("*4" in op_low.replace(" ", "") or "*8" in op_low.replace(" ", "")):
            vm_architecture = "vtClassic"
        elif vm_architecture == "undetermined" and jmp_reg is not None and (
            (mn == "jmp" and core._root_fam(op_low) == jmp_reg)
            or (mn == "push" and core._root_fam(op_low) == jmp_reg)
        ):
            vm_architecture = "vtAdvanced"

    # Concrete simulation when `pushed_key` is provided
    initial_vip_rva: int | None = None
    vip_rva_after_init: int | None = None
    crypt_key_after_init: int | None = None
    first_handler_va: int | None = None
    first_handler_rva: int | None = None

    if pushed_key is not None and insns:
        sp0, (stk_lo, stk_hi) = pick_static_stack_base(eff_base, sample.size_of_image, t_arch)
        regs_c: dict[str, int | None] = {"esp": sp0}
        mem_c: dict[int, int | None] = {}
        # x86/x64 `push imm32` sign-extends 32-bit immediate to 64 bits on x64!
        key_val = pushed_key & 0xFFFFFFFF
        if t_arch == core.Arch.X64 and (key_val & 0x80000000):
            key_val |= 0xFFFFFFFF00000000
        if transfer == "jmp":
            mem_c[sp0] = key_val
        else:
            mem_c[sp0] = (eff_base + vm_enter_rva) & full_mask  # dummy return address
            mem_c[sp0 + word_size] = key_val

        next_va: int | None = None
        for ins in insns:
            mn = ins.mnemonic.lower()
            ops = [p.strip() for p in ins.op_str.split(",") if p.strip()]
            # Capture `initial_vip_rva` right before the first bytecode fetch `[pcode_reg]`
            # (handles VMP 3.8–3.11+ `lea vsp, [esp-4]; add esi, eax; movzx ecx, byte ptr [esi]`).
            if (
                initial_vip_rva is None
                and pcode_reg
                and (
                    (mn in ("mov", "movzx", "movsx", "movsxd") and len(ops) == 2 and "[" in ops[1] and pcode_reg in [core._root_fam(t) for t in re.findall(r"[a-z0-9]+", ops[1].lower())])
                    or mn in ("lodsb", "lodsw", "lodsd", "lodsq")
                )
            ):
                pv0 = regs_c.get(pcode_reg)
                if isinstance(pv0, int):
                    if eff_base <= pv0 < eff_base + sample.size_of_image:
                        initial_vip_rva = pv0 - eff_base
                    elif sample.image_base <= pv0 < sample.image_base + sample.size_of_image:
                        initial_vip_rva = pv0 - sample.image_base
            if mn in ("jmp", "ljmp"):
                if ops and not ops[0].startswith("0x") and "[" not in ops[0]:
                    next_va, _ = _conc_read_reg(regs_c, ops[0], t_arch)
                elif ops and "[" in ops[0]:
                    addr = _conc_eval_addr(ops[0], regs_c, ins.rva, ins.size, eff_base, t_arch)
                    if addr is not None and eff_base <= addr < eff_base + sample.size_of_image:
                        raw_t = image.read(addr - eff_base, word_size)
                        if raw_t and len(raw_t) == word_size:
                            next_va = int.from_bytes(raw_t, "little")
                continue
            if mn in ("ret", "retn"):
                sp_v = regs_c.get("esp")
                if isinstance(sp_v, int):
                    next_va = mem_c.get(sp_v)
                    extra = (_parse_int_tok(ops[0]) or 0) if ops else 0
                    regs_c["esp"] = (sp_v + word_size + extra) & full_mask
                break
            if mn == "push" and len(ops) == 1:
                sp_v = regs_c.get("esp")
                v, _ = _conc_read_reg(regs_c, ops[0], t_arch)
                if v is None and "[" not in ops[0]:
                    imm = _parse_int_tok(ops[0])
                    if imm is not None:
                        v = imm & full_mask
                if isinstance(sp_v, int):
                    sp_v = (sp_v - word_size) & full_mask
                    regs_c["esp"] = sp_v
                    mem_c[sp_v] = v
            elif mn == "call":
                sp_v = regs_c.get("esp")
                if isinstance(sp_v, int):
                    sp_v = (sp_v - word_size) & full_mask
                    regs_c["esp"] = sp_v
                    mem_c[sp_v] = (eff_base + ins.rva + ins.size) & full_mask
            elif mn in ("pushf", "pushfd", "pushfq"):
                sp_v = regs_c.get("esp")
                if isinstance(sp_v, int):
                    sp_v = (sp_v - word_size) & full_mask
                    regs_c["esp"] = sp_v
                    mem_c[sp_v] = None
            elif mn == "pop" and len(ops) == 1:
                sp_v = regs_c.get("esp")
                if isinstance(sp_v, int):
                    v = mem_c.get(sp_v)
                    regs_c["esp"] = (sp_v + word_size) & full_mask
                    if "[" not in ops[0]:
                        _conc_write_reg(regs_c, ops[0], v, t_arch)
            elif mn in ("popf", "popfd", "popfq"):
                sp_v = regs_c.get("esp")
                if isinstance(sp_v, int):
                    regs_c["esp"] = (sp_v + word_size) & full_mask
            elif (mn in ("mov", "movzx", "movsx", "movsxd") or (mn == "movabs" and allow_movabs)) and len(ops) == 2:
                dst, src = ops[0], ops[1]
                if "[" in src:
                    addr = _conc_eval_addr(src, regs_c, ins.rva, ins.size, eff_base, t_arch)
                    w = 1 if "byte" in src.lower() else (2 if "word" in src.lower() and "dword" not in src.lower() and "qword" not in src.lower() else (8 if "qword" in src.lower() else 4))
                    val: int | None = None
                    if isinstance(addr, int):
                        if stk_lo <= addr <= stk_hi:
                            raw_slot = mem_c.get(addr)
                            if isinstance(raw_slot, int):
                                val = raw_slot & ((1 << (w * 8)) - 1)
                        elif eff_base <= addr < eff_base + sample.size_of_image:
                            raw_b = image.read(addr - eff_base, w)
                            if raw_b and len(raw_b) == w:
                                val = int.from_bytes(raw_b, "little")
                        elif sample.image_base <= addr < sample.image_base + sample.size_of_image:
                            raw_b = image.read(addr - sample.image_base, w)
                            if raw_b and len(raw_b) == w:
                                val = int.from_bytes(raw_b, "little")
                    if isinstance(val, int) and mn in ("movsx", "movsxd"):
                        sign_bit = 1 << (w * 8 - 1)
                        if val & sign_bit:
                            val = (val - (1 << (w * 8))) & full_mask
                    _conc_write_reg(regs_c, dst, val, t_arch)
                elif "[" in dst:
                    addr = _conc_eval_addr(dst, regs_c, ins.rva, ins.size, eff_base, t_arch)
                    sv, _ = _conc_read_reg(regs_c, src, t_arch)
                    if sv is None and "[" not in src:
                        sv = _parse_int_tok(src)
                    if isinstance(addr, int) and stk_lo <= addr <= stk_hi:
                        mem_c[addr] = sv
                else:
                    sv, s_bits = _conc_read_reg(regs_c, src, t_arch)
                    if sv is None:
                        sv = _parse_int_tok(src)
                    if isinstance(sv, int) and mn in ("movsx", "movsxd"):
                        sign_bit = 1 << (s_bits - 1)
                        if sv & sign_bit:
                            sv = (sv - (1 << s_bits)) & full_mask
                    _conc_write_reg(regs_c, dst, sv, t_arch)
            elif mn == "lea" and len(ops) == 2 and "[" not in ops[0]:
                addr = _conc_eval_addr(ops[1], regs_c, ins.rva, ins.size, eff_base, t_arch)
                _conc_write_reg(regs_c, ops[0], addr, t_arch)
            elif mn in ("add", "sub", "xor", "and", "or", "rol", "ror") and len(ops) == 2:
                if "[" in ops[0]:
                    # Handle x64 `xor/add/sub dword ptr [rsp], reg32` (`intel.cc:27814`)
                    addr = _conc_eval_addr(ops[0], regs_c, ins.rva, ins.size, eff_base, t_arch)
                    rv, r_bits = _conc_read_reg(regs_c, ops[1], t_arch)
                    if rv is None:
                        rv = _parse_int_tok(ops[1])
                    if isinstance(addr, int) and stk_lo <= addr <= stk_hi and isinstance(mem_c.get(addr), int) and isinstance(rv, int):
                        cur_m = int(mem_c[addr])  # type: ignore[arg-type]
                        w_m = 32 if "dword" in ops[0].lower() else full_bits
                        m_mask = (1 << w_m) - 1
                        sub_m = cur_m & m_mask
                        if mn == "xor":
                            sub_m = (sub_m ^ rv) & m_mask
                        elif mn == "add":
                            sub_m = (sub_m + rv) & m_mask
                        elif mn == "sub":
                            sub_m = (sub_m - rv) & m_mask
                        mem_c[addr] = (cur_m & ~m_mask) | sub_m
                else:
                    lv, l_bits = _conc_read_reg(regs_c, ops[0], t_arch)
                    if "[" in ops[1] and allow_table_rel:
                        # Support VMP 3.8–3.11+ x86 `add edx, dword ptr [edx + ecx*4]` (vtTableRel!)
                        r_addr = _conc_eval_addr(ops[1], regs_c, ins.rva, ins.size, eff_base, t_arch)
                        w_r = 1 if "byte" in ops[1].lower() else (2 if "word" in ops[1].lower() and "dword" not in ops[1].lower() and "qword" not in ops[1].lower() else (8 if "qword" in ops[1].lower() else 4))
                        rv = None
                        if isinstance(r_addr, int):
                            if stk_lo <= r_addr <= stk_hi:
                                raw_sl = mem_c.get(r_addr)
                                if isinstance(raw_sl, int):
                                    rv = raw_sl & ((1 << (w_r * 8)) - 1)
                            elif eff_base <= r_addr < eff_base + sample.size_of_image:
                                raw_b = image.read(r_addr - eff_base, w_r)
                                if raw_b and len(raw_b) == w_r:
                                    rv = int.from_bytes(raw_b, "little")
                            elif sample.image_base <= r_addr < sample.image_base + sample.size_of_image:
                                raw_b = image.read(r_addr - sample.image_base, w_r)
                                if raw_b and len(raw_b) == w_r:
                                    rv = int.from_bytes(raw_b, "little")
                    else:
                        rv, _ = _conc_read_reg(regs_c, ops[1], t_arch)
                        if rv is None:
                            rv = _parse_int_tok(ops[1])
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
                        elif mn == "rol":
                            res_v = _rol(lv, rv, l_bits)
                        else:
                            res_v = _ror(lv, rv, l_bits)
                        _conc_write_reg(regs_c, ops[0], res_v, t_arch)
                    else:
                        _conc_write_reg(regs_c, ops[0], None, t_arch)
            elif mn in ("not", "neg", "inc", "dec", "bswap") and len(ops) == 1 and "[" not in ops[0]:
                lv, l_bits = _conc_read_reg(regs_c, ops[0], t_arch)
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
                        res_v = _bswap(lv, l_bits)
                    _conc_write_reg(regs_c, ops[0], res_v, t_arch)

            # Capture `initial_vip_rva` right when `vsp_reg = esp` executes (end of `entry_command_`)
            if initial_vip_rva is None and pcode_reg and mn == "mov" and len(ops) == 2 and core._root_fam(ops[1].lower()) == "esp":
                pv = regs_c.get(pcode_reg)
                if isinstance(pv, int):
                    if eff_base <= pv < eff_base + sample.size_of_image:
                        initial_vip_rva = pv - eff_base
                    elif sample.image_base <= pv < sample.image_base + sample.size_of_image:
                        initial_vip_rva = pv - sample.image_base

        if pcode_reg and isinstance(regs_c.get(pcode_reg), int):
            pv2 = int(regs_c[pcode_reg])  # type: ignore[arg-type]
            if eff_base <= pv2 < eff_base + sample.size_of_image:
                vip_rva_after_init = pv2 - eff_base
            elif sample.image_base <= pv2 < sample.image_base + sample.size_of_image:
                vip_rva_after_init = pv2 - sample.image_base
        if crypt_reg and isinstance(regs_c.get(crypt_reg), int):
            crypt_key_after_init = int(regs_c[crypt_reg])  # type: ignore[arg-type]
        if isinstance(next_va, int):
            first_handler_va = next_va
            if eff_base <= next_va < eff_base + sample.size_of_image:
                first_handler_rva = next_va - eff_base
            elif sample.image_base <= next_va < sample.image_base + sample.size_of_image:
                first_handler_rva = next_va - sample.image_base

    opcode_entry_rva: int | None = None
    if opcode_entry_va is not None:
        if eff_base <= opcode_entry_va < eff_base + sample.size_of_image:
            opcode_entry_rva = opcode_entry_va - eff_base
        elif sample.image_base <= opcode_entry_va < sample.image_base + sample.size_of_image:
            opcode_entry_rva = opcode_entry_va - sample.image_base

    return {
        "enter_rva": f"0x{vm_enter_rva:X}",
        "arch": t_arch.value,
        "chain_blocks": [f"0x{b.start_rva:X}" for b in blocks],
        "liveness": liv.to_dict(),
        "registr_order": registr_order,
        "pcode_reg": core.canonical_reg(pcode_reg, t_arch) if pcode_reg else None,
        "vsp_reg": core.canonical_reg(vsp_reg, t_arch) if vsp_reg else None,
        "crypt_reg": core.canonical_reg(crypt_reg, t_arch) if crypt_reg else None,
        "jmp_reg": core.canonical_reg(jmp_reg, t_arch) if jmp_reg else None,
        "scratch_frame_bytes": f"0x{scratch_frame_bytes:X}" if scratch_frame_bytes is not None else None,
        "opcode_entry_va": f"0x{opcode_entry_va:X}" if opcode_entry_va is not None else None,
        "opcode_entry_rva": f"0x{opcode_entry_rva:X}" if opcode_entry_rva is not None else None,
        "vm_architecture": vm_architecture,
        "backward_direction": backward_direction,
        "has_rolling_key_update": has_rolling_key_update,
        "pushed_key": f"0x{pushed_key:08X}" if pushed_key is not None else None,
        "initial_vip_rva": f"0x{initial_vip_rva:X}" if initial_vip_rva is not None else None,
        "vip_rva_after_init": f"0x{vip_rva_after_init:X}" if vip_rva_after_init is not None else None,
        "crypt_key_after_init": f"0x{crypt_key_after_init:X}" if crypt_key_after_init is not None else None,
        "first_handler_va": f"0x{first_handler_va:X}" if first_handler_va is not None else None,
        "first_handler_rva": f"0x{first_handler_rva:X}" if first_handler_rva is not None else None,
    }


# ---------------------------------------------------------------------------
# Stage 0: Whole-Binary VM Mechanism Scanner (M2, M3, M6, M7, M8, M9, M10)
# ---------------------------------------------------------------------------

def scan_vm_mechanisms(
    pe_path: str | Path,
    image_path: str | Path | None = None,
    ctx: core.AnalysisContext | None = None,
) -> dict[str, Any]:
    """Scan a VMProtect binary for Mechanisms M2-M10 and return a structured profile."""
    if ctx is not None:
        sample = ctx.sample
        image = ctx.image
        eff_base = ctx.effective_base
    else:
        sample = core.load_sample(pe_path)
        image = core.resolve_image(sample, image_path)
        eff_base = core.effective_image_base(image, sample)
    md = Cs(
        CS_ARCH_X86,
        CS_MODE_64 if sample.arch == core.Arch.X64 else CS_MODE_32,
    )
    md64 = Cs(CS_ARCH_X86, CS_MODE_64)

    vt_classic_sites: list[dict[str, Any]] = []
    vt_advanced_sites: list[dict[str, Any]] = []
    vt_table_rel_sites: list[dict[str, Any]] = []
    backward_vip_sites: list[str] = []
    forward_vip_sites: list[str] = []
    check_stack_sites: list[dict[str, Any]] = []
    vm_enter_sites: list[dict[str, Any]] = []
    vm_exit_sites: list[dict[str, Any]] = []
    crc32_sites: list[dict[str, Any]] = []
    syscall_sites: list[dict[str, Any]] = []
    heavens_gate_sites: list[dict[str, Any]] = []
    anti_debug_sites: list[dict[str, Any]] = []
    x64_rsp_crypt_sites: list[str] = []

    target_sections = sample.vmp_sections if sample.vmp_sections else sample.sections

    for sec in target_sections:
        data = core.section_bytes(image, sec)
        if not data:
            continue

        # 1. Byte-level fast pattern scans for M6 (check_stack `rep movsb` F3 A4),
        #    M9 (syscall 0F 05, sysenter 0F 34, Heaven's Gate EA <addr32> 33 00),
        #    and anti-debug (rdtsc 0F 31, cpuid 0F A2).
        n = len(data)

        # Scan for `FC F3 A4` / `FC F3 A5` (`cld; rep movsb/movsd`) -> `check_stack` anchor (M6, intel.cc:28782)
        sec_m6_before = len(check_stack_sites)
        for rep_pat in (b"\xfc\xf3\xa4", b"\xfc\xf3\xa5", b"\xfc\xf3\x48\xa5"):
            pos = 0
            while True:
                idx = data.find(rep_pat, pos)
                if idx < 0:
                    break
                pos = idx + len(rep_pat)
                rva = sec.rva + idx
                back = min(36, idx)
                win = list(md.disasm(data[idx - back : min(n, idx + 12)], rva - back))
                mns = [w.mnemonic.lower() for w in win]
                if "cmp" in mns and any(m in ("ja", "jg", "jae", "jge") for m in mns):
                    cmp_ops = [w.op_str for w in win if w.mnemonic.lower() == "cmp"]
                    if len(check_stack_sites) < 25:
                        check_stack_sites.append({
                            "rva": f"0x{rva:X}",
                            "section": sec.name,
                            "cmp_operands": cmp_ops[-1] if cmp_ops else "",
                        })

        # Fallback for split-block M6 (`cld` -> `jmp` -> `rep movsb/movsd/movsq` in VMP 3.5–3.11)
        if len(check_stack_sites) == sec_m6_before and sec.name_is_anomalous:
            for rep_pat in (b"\xf3\xa4", b"\xf3\xa5", b"\xf3\x48\xa5"):
                pos = 0
                while len(check_stack_sites) < 25:
                    idx = data.find(rep_pat, pos)
                    if idx < 0:
                        break
                    pos = idx + len(rep_pat)
                    rva = sec.rva + idx
                    back = min(20, idx)
                    win = list(md.disasm(data[idx - back : min(n, idx + len(rep_pat) + 6)], rva - back))
                    if any("movs" in w.mnemonic.lower() for w in win) and any(
                        w.mnemonic.lower() in ("mov", "lea", "sub", "cld")
                        and any(r in w.op_str.lower() for r in ("esp", "rsp", "edi", "rdi", "ecx", "rcx"))
                        for w in win
                    ):
                        check_stack_sites.append({
                            "rva": f"0x{rva:X}",
                            "section": sec.name,
                            "cmp_operands": "split_block_rep_movs",
                        })

        # Scan for WOW64 Heaven's Gate `EA <off32> 33 00` (`ljmp 0x33:off32`) (M9)
        pos = 0
        while pos <= n - 7:
            idx = data.find(b"\x33\x00", pos)
            if idx < 0:
                break
            pos = idx + 1
            if idx >= 5 and data[idx - 5] == 0xEA:
                gate_rva = sec.rva + idx - 5
                target_va64 = struct.unpack_from("<I", data, idx - 4)[0]
                if eff_base <= target_va64 < eff_base + sample.size_of_image:
                    target_rva64 = target_va64 - eff_base
                elif sample.image_base <= target_va64 < sample.image_base + sample.size_of_image:
                    target_rva64 = target_va64 - sample.image_base
                else:
                    target_rva64 = -1
                if 0 < target_rva64 < sample.size_of_image:
                    code64 = image.read(target_rva64, 96) or b""
                    decoded64 = list(md64.disasm(code64, target_va64))
                    ins64 = [
                        f"0x{x.address:X}: {x.mnemonic} {x.op_str}".strip()
                        for x in decoded64[:12]
                    ]
                    for x64 in decoded64:
                        if x64.mnemonic.lower() == "syscall" and len(syscall_sites) < 30:
                            sc_rva64 = target_rva64 + (x64.address - target_va64)
                            syscall_sites.append({
                                "rva": f"0x{sc_rva64:X}",
                                "type": "syscall_wow64_0x33",
                                "section": sec.name,
                                "via_heavens_gate": f"0x{gate_rva:X}",
                            })
                    if len(heavens_gate_sites) < 20:
                        heavens_gate_sites.append({
                            "gate_rva": f"0x{gate_rva:X}",
                            "target_va64": f"0x{target_va64:X}",
                            "target_rva64": f"0x{target_rva64:X}",
                            "disasm_64bit_preview": ins64,
                        })

        # Scan for genuine `mov r10, rcx ... syscall` (4C 8B D1 ... 0F 05) or `mov edx, esp; sysenter` (8B D4 0F 34) (M9)
        pos = 0
        while len(syscall_sites) < 30:
            idx = data.find(b"\x0f\x05", pos)
            if idx < 0:
                break
            pos = idx + 2
            window_before = data[max(0, idx - 24) : idx]
            if b"\x4c\x8b\xd1" in window_before or (idx + 1 < n and data[idx + 2 : idx + 3] in (b"\xc3", b"\xcb") and sample.arch == core.Arch.X64):
                syscall_sites.append({
                    "rva": f"0x{sec.rva + idx:X}",
                    "type": "syscall",
                    "section": sec.name,
                })
        pos = 0
        while len(syscall_sites) < 30:
            idx = data.find(b"\x8b\xd4\x0f\x34", pos)
            if idx < 0:
                break
            pos = idx + 4
            syscall_sites.append({
                "rva": f"0x{sec.rva + idx + 2:X}",
                "type": "sysenter",
                "section": sec.name,
            })

        # Scan for `rdtsc` (0F 31) and `cpuid` (0F A2)
        for pat, label in ((b"\x0f\x31", "rdtsc"), (b"\x0f\xa2", "cpuid")):
            pos = 0
            while len(anti_debug_sites) < 30:
                idx = data.find(pat, pos)
                if idx < 0:
                    break
                pos = idx + 2
                anti_debug_sites.append({
                    "rva": f"0x{sec.rva + idx:X}",
                    "type": label,
                    "section": sec.name,
                })

        # Scan for IEEE-802.3 `VCRC32` polynomial (`0xEDB88320`, M8 integrity loop inside VM handlers)
        pos = 0
        while len(crc32_sites) < 15:
            idx = data.find(b"\x20\x83\xb8\xed", pos)
            if idx < 0:
                break
            pos = idx + 4
            back = min(8, idx)
            win_crc = list(md.disasm(data[idx - back : min(n, idx + 8)], sec.rva + idx - back))
            hit_crc = next(
                (w for w in win_crc if w.mnemonic.lower() == "xor" and "edb88320" in w.op_str.lower()),
                None,
            )
            if hit_crc is not None:
                crc32_sites.append({
                    "rva": f"0x{hit_crc.address:X}",
                    "section": sec.name,
                    "polynomial": "0xEDB88320",
                    "insn": f"{hit_crc.mnemonic} {hit_crc.op_str}",
                })

    # 2. Multi-VM `VM_ENTER` hub discovery & `init_command_` analysis (O1)
    vm_enters = ctx.vm_enters if ctx is not None else core.discover_vm_enters(image, sample)
    vm_instances: list[dict[str, Any]] = []
    seen_vm_enter_rvas: set[int] = set()
    for inst in vm_enters[:25]:
        cs0 = inst.callsites[0] if inst.callsites else None
        entry_info = analyze_vm_entry(
            image,
            sample,
            inst.enter_rva,
            pushed_key=cs0.pushed_key if cs0 else None,
            arch_override=inst.arch,
            transfer=cs0.transfer if cs0 else "call",
        )
        entry_info["caller_count"] = inst.caller_count
        entry_info["section"] = inst.section
        entry_info["sample_callsites"] = [
            {
                "callsite_rva": f"0x{c.callsite_rva:X}",
                "pushed_key": f"0x{c.pushed_key:08X}",
                "transfer": c.transfer,
            }
            for c in inst.callsites[:6]
        ]
        vm_instances.append(entry_info)
        seen_vm_enter_rvas.add(inst.enter_rva)

        vm_enter_sites.append({
            "rva": f"0x{inst.enter_rva:X}",
            "arch": inst.arch.value,
            "caller_count": inst.caller_count,
            "registr_order": entry_info.get("registr_order", []),
            "pcode_reg": entry_info.get("pcode_reg"),
            "vsp_reg": entry_info.get("vsp_reg"),
            "crypt_reg": entry_info.get("crypt_reg"),
            "jmp_reg": entry_info.get("jmp_reg"),
        })
        if entry_info.get("vm_architecture") == "vtTableRel" and len(vt_table_rel_sites) < 25:
            vt_table_rel_sites.append({
                "rva": f"0x{inst.enter_rva:X}",
                "jmp_reg": entry_info.get("jmp_reg"),
                "table_rva": entry_info.get("opcode_entry_rva"),
                "dispatch_insn": f"vtTableRel -> {entry_info.get('jmp_reg')}",
            })
        elif entry_info.get("vm_architecture") == "vtAdvanced" and len(vt_advanced_sites) < 25:
            vt_advanced_sites.append({
                "rva": f"0x{inst.enter_rva:X}",
                "jmp_reg": entry_info.get("jmp_reg"),
                "uses_movsxd": inst.arch == core.Arch.X64,
                "dispatch_insn": f"init_command_ -> {entry_info.get('jmp_reg')}",
            })
        elif entry_info.get("vm_architecture") == "vtClassic" and len(vt_classic_sites) < 25:
            vt_classic_sites.append({
                "rva": f"0x{inst.enter_rva:X}",
                "dispatch_insn": "init_command_ -> table_jmp",
            })
        if entry_info.get("backward_direction") is True and len(backward_vip_sites) < 25:
            backward_vip_sites.append(f"0x{inst.enter_rva:X}")
        elif entry_info.get("backward_direction") is False and len(forward_vip_sites) < 25:
            forward_vip_sites.append(f"0x{inst.enter_rva:X}")
        if entry_info.get("has_rolling_key_update") and len(x64_rsp_crypt_sites) < 25:
            x64_rsp_crypt_sites.append(f"0x{inst.enter_rva:X}")

    # 3. Sampled CFG block scan across entries and handlers for M2, M3, M5, M7, M8
    if ctx is not None and ctx.result.chains:
        chains = ctx.result.chains
    else:
        entries = core.find_entries(image, sample)
        chains = core.trace_chains(image, sample, entries, max_hops=12)
    prioritized_chains = sorted(
        chains,
        key=lambda c: (0 if ("push " in c.end_reason or "indirect" in c.end_reason) else 1, c.entry),
    )

    for ch in prioritized_chains[:250]:
        blocks: list[core.Block] = []
        for b_rva in ch.blocks:
            blk = core.read_block(image, b_rva, arch=sample.arch)
            if blk.insns:
                blocks.append(blk)
        if not blocks:
            continue

        last_blk = blocks[-1]

        # Check M2: `vtClassic` (`jmp [reg*4 + base]`) vs `vtAdvanced` (`add jmp_reg, reg; jmp jmp_reg` or `push jmp_reg; ret`)
        if last_blk.insns:
            term_ins = last_blk.insns[-1]
            t_mn = term_ins.mnemonic.lower()
            t_op = term_ins.op_str.lower()
            if t_mn == "jmp" and "[" in t_op and ("*4" in t_op.replace(" ", "") or "*8" in t_op.replace(" ", "")):
                if len(vt_classic_sites) < 25:
                    vt_classic_sites.append({
                        "rva": f"0x{term_ins.rva:X}",
                        "dispatch_insn": f"{term_ins.mnemonic} {term_ins.op_str}",
                    })
            elif t_mn == "jmp" and "[" not in t_op and core._root_fam(t_op) is not None:
                j_rf = core._root_fam(t_op)
                prev_mns = [(i.mnemonic.lower(), i.op_str.lower()) for i in last_blk.insns[:-1]]
                has_add = any(m == "add" and o.startswith(t_op) for m, o in prev_mns)
                has_movsxd = any(m == "movsxd" for m, _ in prev_mns)
                if has_add and len(vt_advanced_sites) < 25:
                    vt_advanced_sites.append({
                        "rva": f"0x{term_ins.rva:X}",
                        "jmp_reg": j_rf,
                        "uses_movsxd": has_movsxd,
                        "dispatch_insn": f"{term_ins.mnemonic} {term_ins.op_str}",
                    })
            elif (
                t_mn in ("ret", "retn")
                and len(last_blk.insns) >= 2
                and last_blk.insns[-2].mnemonic.lower() == "push"
            ):
                p_op = last_blk.insns[-2].op_str.strip().lower()
                j_rf = core._root_fam(p_op)
                if j_rf:
                    prev_mns = [(i.mnemonic.lower(), i.op_str.lower()) for i in last_blk.insns[:-2]]
                    has_add = any(m == "add" and o.startswith(p_op) for m, o in prev_mns)
                    has_movsxd = any(m == "movsxd" for m, _ in prev_mns)
                    if has_add and len(vt_advanced_sites) < 25:
                        vt_advanced_sites.append({
                            "rva": f"0x{last_blk.insns[-2].rva:X}",
                            "jmp_reg": j_rf,
                            "uses_movsxd": has_movsxd,
                            "dispatch_insn": f"push {p_op}; {term_ins.mnemonic}",
                        })

        # Check M3 & M5 via `extract_addr_chain`
        c_info = extract_addr_chain(blocks)
        if c_info["backward_direction"] is True and len(backward_vip_sites) < 25:
            backward_vip_sites.append(f"0x{ch.entry:X}")
        elif c_info["backward_direction"] is False and len(forward_vip_sites) < 25:
            forward_vip_sites.append(f"0x{ch.entry:X}")

        for st in c_info["_steps_obj"]:
            if st.updates_crypt_key and len(x64_rsp_crypt_sites) < 25:
                x64_rsp_crypt_sites.append(f"0x{st.rva:X}")

        # Check M7 (`VM_ENTER` / `VM_EXIT`) and M8 (`VCRC32`) via `lift_handler_blocks`
        lift = lift_handler_blocks(blocks, sample=sample, start_rva=ch.entry)
        if lift.archetype == "VM_ENTER" and lift.rva not in seen_vm_enter_rvas and len(vm_enter_sites) < 25:
            vm_enter_sites.append({
                "rva": f"0x{lift.rva:X}",
                "registr_order": lift.metadata.get("registr_order", []),
            })
        elif lift.archetype == "VM_EXIT" and len(vm_exit_sites) < 15:
            vm_exit_sites.append({
                "rva": f"0x{lift.rva:X}",
                "reverse_registr_order": lift.metadata.get("reverse_registr_order", []),
            })
        elif lift.archetype == "VCRC32" and len(crc32_sites) < 15:
            crc32_sites.append({
                "rva": f"0x{lift.rva:X}",
                **lift.metadata,
            })

    # Determine dominant VM architecture
    if vt_table_rel_sites and not vt_classic_sites and not vt_advanced_sites:
        dominant_vm_type = "vtTableRel"
    elif vt_table_rel_sites and (vt_advanced_sites or vt_classic_sites):
        dominant_vm_type = "vtTableRel" if len(vt_table_rel_sites) >= len(vt_advanced_sites) else "hybrid_vtTableRel"
    elif vt_advanced_sites and not vt_classic_sites:
        dominant_vm_type = "vtAdvanced"
    elif vt_classic_sites and not vt_advanced_sites:
        dominant_vm_type = "vtClassic"
    elif vt_advanced_sites and vt_classic_sites:
        dominant_vm_type = "hybrid_vtClassic_vtAdvanced"
    else:
        dominant_vm_type = "relocation_stub_or_undetermined"

    page_stats = core.section_page_stats(image, sample)

    mech_out: dict[str, Any] = {
        "sample": str(sample.path),
        "arch": sample.arch.value,
        "image_base": f"0x{sample.image_base:X}",
        "effective_image_base": f"0x{eff_base:X}",
        "M2_vm_architecture": {
            "dominant_type": dominant_vm_type,
            "vtClassic_count": len(vt_classic_sites),
            "vtAdvanced_count": len(vt_advanced_sites),
            "vtTableRel_count": len(vt_table_rel_sites),
            "vtClassic_samples": vt_classic_sites[:8],
            "vtAdvanced_samples": vt_advanced_sites[:8],
            "vtTableRel_samples": vt_table_rel_sites[:8],
        },
        "M3_bytecode_direction": {
            "backward_pre_decrement_count": len(backward_vip_sites),
            "forward_post_increment_count": len(forward_vip_sites),
            "backward_samples": backward_vip_sites[:8],
            "forward_samples": forward_vip_sites[:8],
        },
        "M5_rolling_cryptor": {
            "key_update_sites_count": len(x64_rsp_crypt_sites),
            "sample_sites": x64_rsp_crypt_sites[:8],
        },
        "M6_check_stack_anchors": {
            "count": len(check_stack_sites),
            "sites": check_stack_sites[:10],
        },
        "M7_context_frames": {
            "vm_enter_count": max(len(vm_enters), len(vm_enter_sites)),
            "total_virtualized_callsites": sum(v.caller_count for v in vm_enters),
            "vm_exit_count": len(vm_exit_sites),
            "vm_enter_sites": vm_enter_sites[:10],
            "vm_exit_sites": vm_exit_sites[:8],
            "vm_instances": vm_instances,
        },
        "M8_crc32_integrity": {
            "count": len(crc32_sites),
            "sites": crc32_sites[:8],
            "anti_debug_count": len(anti_debug_sites),
            "anti_debug_sites": anti_debug_sites[:10],
        },
        "M9_syscall_and_heavens_gate": {
            "syscall_count": len(syscall_sites),
            "syscall_sites": syscall_sites[:10],
            "heavens_gate_0x33_count": len(heavens_gate_sites),
            "heavens_gate_0x33_sites": heavens_gate_sites[:10],
        },
        "M10_page_materialisation": page_stats,
    }
    from . import profiles as _profiles
    prof, prof_ev = _profiles.classify_vmp_version(sample, image=image, mechanisms=mech_out)
    mech_out["vmp_profile"] = prof.to_dict()
    mech_out["vmp_profile_evidence"] = prof_ev
    return mech_out


# ---------------------------------------------------------------------------
# Cluster-level semantic summary (`summarise` — upgraded & backward compatible)
# ---------------------------------------------------------------------------

def _infer_role(trait_sig: str, top_effects: list[tuple[str, int]]) -> dict[str, Any]:
    traits = set(trait_sig.split("+")) if trait_sig else set()
    if "TERMINAL_INDIRECT" in traits and "HAS_PUSH_POP" in traits:
        return {
            "role": "VM_DISPATCH_OR_EXIT_STUB",
            "confidence": "MEDIUM",
            "evidence": "indirect terminal jump/ret combined with stack frame manipulation",
        }
    if "USES_LEA" in traits and "READS_MEM" in traits and "WRITES_MEM" in traits:
        return {
            "role": "ADDRESS_CALC_AND_STATE_COMMIT",
            "confidence": "LOW",
            "evidence": "LEA address arithmetic with both memory loads and stores",
        }
    if "BIT_ROTATE" in traits or "USES_BSWAP" in traits:
        return {
            "role": "ROLLING_KEY_DECRYPT_STEP",
            "confidence": "MEDIUM",
            "evidence": "bitwise rotation / byte-swap characteristic of VMP rolling key decoding",
        }
    return {
        "role": "UNCLASSIFIED_OBFUSCATED_GLUE",
        "confidence": "NONE",
        "evidence": "insufficient structural constraints to assign a specific VM role honestly",
    }


def summarise(
    pe_path: str | Path,
    image_path: str | Path | None = None,
    verbose: bool = False,
    lab_dir: str | Path | None = None,
    ctx: core.AnalysisContext | None = None,
) -> dict[str, Any]:
    """Produce a comprehensive semantic report combining legacy block effects with the
    5-stage semantic engine (liveness, stub resolution, handler archetypes, and M2-M10 mechanisms).
    Uses a shared single-pass ``AnalysisContext`` (O8)."""
    if ctx is None:
        ctx = core.build_context(pe_path, image_path, verbose=verbose)
    res = ctx.result
    sample = ctx.sample
    image = ctx.image

    entries = res.entries
    chains = res.chains
    clusters = res.clusters

    by_trait: dict[str, Counter[str]] = {}
    trait_blocks: Counter[str] = Counter()
    read_counts: Counter[str] = Counter()
    write_counts: Counter[str] = Counter()
    total_blocks = 0
    non_empty_effects = 0

    for c in clusters:
        t_name = c.trait.name
        eff = effect(c.representative)
        weight = c.copies
        total_blocks += weight
        if not eff.empty:
            non_empty_effects += weight
        by_trait.setdefault(t_name, Counter())[eff.sig] += weight
        trait_blocks[t_name] += weight
        for r in eff.reads:
            read_counts[r] += weight
        for w in eff.writes:
            write_counts[w] += weight

    stub_summary = resolve_all_stubs(
        pe_path,
        image_path=image_path,
        lab_dir=lab_dir,
        limit=200,
        ctx=ctx,
    )
    mech_summary = scan_vm_mechanisms(pe_path, image_path=image_path, ctx=ctx)

    # Exclude RVAs confirmed to be import/relocation stubs from VM handler archetype statistics (O8)
    stub_rvas: set[int] = set()
    for r in stub_summary["results"]:
        if r.get("resolved") or str(r.get("stub_type", "")).startswith("PRE_LOADER_"):
            stub_rvas.add(int(r["entry_rva"], 16))

    total_insns_all = 0
    live_insns_all = 0
    dead_insns_all = 0
    archetype_counts: Counter[str] = Counter()
    lifted_samples: list[dict[str, Any]] = []

    # Lift genuine VM entry/first-handler chains discovered via M7 `vm_instances`
    seen_lifted_rvas: set[int] = set()
    for vmi in mech_summary["M7_context_frames"].get("vm_instances", []):
        for key_field in ("enter_rva", "first_handler_rva"):
            rva_hex = vmi.get(key_field)
            if not rva_hex:
                continue
            h_rva = int(rva_hex, 16)
            if h_rva in seen_lifted_rvas or h_rva in stub_rvas:
                continue
            seen_lifted_rvas.add(h_rva)
            h_arch = core.Arch.X64 if vmi.get("arch") == "x64" else core.Arch.X86
            h_blks = trace_stub_blocks(image, sample, h_rva, max_hops=12, arch_override=h_arch, follow_check_stack=True)
            if h_blks:
                liv = chain_liveness(h_blks, arch=h_arch)
                total_insns_all += liv.total_insns
                live_insns_all += liv.live_insns
                dead_insns_all += liv.dead_insns
                h_sample = sample
                if h_arch != sample.arch:
                    h_sample = core.SampleIdentity(
                        path=sample.path,
                        sha256=sample.sha256,
                        size=sample.size,
                        base=sample.base,
                        sections=sample.sections,
                        arch=h_arch,
                        headers_size=sample.headers_size,
                    )
                lift = lift_handler_blocks(h_blks, sample=h_sample, start_rva=h_rva)
                archetype_counts[lift.archetype] += 1
                if lift.archetype != "VM_GENERIC_HANDLER" and len(lifted_samples) < 20:
                    lifted_samples.append({
                        "entry_rva": f"0x{h_rva:X}",
                        "archetype": lift.archetype,
                        "confidence": lift.confidence,
                        "formula": lift.formula,
                    })

    for ch in chains[:200]:
        ch_blocks: list[core.Block] = []
        for rva in ch.blocks:
            blk = core.read_block(image, rva, arch=sample.arch)
            if blk.insns:
                ch_blocks.append(blk)

        if ch_blocks:
            liv = chain_liveness(ch_blocks, arch=sample.arch)
            total_insns_all += liv.total_insns
            live_insns_all += liv.live_insns
            dead_insns_all += liv.dead_insns

            # Do not misclassify resolved IAT relocation stubs as VM handlers!
            if ch.entry in stub_rvas or ch.entry in seen_lifted_rvas:
                continue
            # Also check if an unchecked (>limit) chain is actually a relocation stub
            if len(stub_summary["results"]) < stub_summary.get("total_unique_entry_targets", 0):
                probe = resolve_stub_chain(image, sample, ch.entry)
                if probe.resolved or probe.stub_type.startswith("PRE_LOADER_"):
                    stub_rvas.add(ch.entry)
                    continue

            lift = lift_handler_blocks(ch_blocks, sample=sample, start_rva=ch.entry)
            archetype_counts[lift.archetype] += 1
            if lift.archetype != "VM_GENERIC_HANDLER" and len(lifted_samples) < 20:
                lifted_samples.append({
                    "entry_rva": f"0x{ch.entry:X}",
                    "archetype": lift.archetype,
                    "confidence": lift.confidence,
                    "formula": lift.formula,
                })

    top_effects = {
        t: c.most_common(5)
        for t, c in sorted(by_trait.items(), key=lambda kv: -trait_blocks[kv[0]])
    }
    trait_roles = {t: _infer_role(t, effs) for t, effs in top_effects.items()}
    roles = {
        "most_read": read_counts.most_common(8),
        "most_written": write_counts.most_common(8),
        "pointer_rotation": "per-handler (no global virtual instruction pointer)",
        "trait_roles": trait_roles,
    }
    effect_cov = (non_empty_effects / total_blocks) if total_blocks else 0.0
    overall_junk_ratio = (dead_insns_all / total_insns_all) if total_insns_all else 0.0

    return {
        "entries": len(entries),
        "clusters": len(clusters),
        "coverage": res.coverage or {"coverage_ratio": round(effect_cov, 4)},
        "effect_coverage": round(effect_cov, 4),
        "per_trait_top_effects": top_effects,
        "per_trait_blocks": dict(trait_blocks),
        "roles": roles,
        "liveness_summary": {
            "total_chain_insns": total_insns_all,
            "live_chain_insns": live_insns_all,
            "dead_chain_insns": dead_insns_all,
            "junk_ratio": round(overall_junk_ratio, 4),
        },
        "stub_resolution": {
            "checked": stub_summary["total_entries_checked"],
            "resolved": stub_summary["resolved_count"],
            "resolution_rate": stub_summary["resolution_rate"],
            "by_stub_type": stub_summary["by_stub_type"],
            "by_symbol_kind": stub_summary["by_symbol_kind"],
            "top_resolved": [r for r in stub_summary["results"] if r["resolved"]][:15],
        },
        "handler_archetypes": {
            "counts": dict(archetype_counts),
            "lifted_samples": lifted_samples,
        },
        "mechanisms_summary": {
            "M2_vm_architecture": mech_summary["M2_vm_architecture"]["dominant_type"],
            "M6_check_stack_count": mech_summary["M6_check_stack_anchors"]["count"],
            "M7_vm_enter_count": mech_summary["M7_context_frames"]["vm_enter_count"],
            "M7_total_virtualized_callsites": mech_summary["M7_context_frames"]["total_virtualized_callsites"],
            "M7_vm_exit_count": mech_summary["M7_context_frames"]["vm_exit_count"],
            "M8_crc32_count": mech_summary["M8_crc32_integrity"]["count"],
            "M9_heavens_gate_count": mech_summary["M9_syscall_and_heavens_gate"]["heavens_gate_0x33_count"],
        },
    }
