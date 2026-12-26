"""C++ Virtual Method Table (VMT) hybrid analyzer for VMProtect binaries (Mechanism M11).

Captures the static + surgical-dump VMT analysis workflow developed in Rounds 29-35:
  1. VMT validation & Round 34 false-VMT rejection (distinguishing genuine function-pointer
     arrays in .rdata/.text from code bytes like ``55 8B EC`` misread as pointer arrays).
  2. Per-method semantic classification:
       - EMPTY_STUB      (ret / xor eax,eax; ret N)
       - CONST_GETTER    (mov eax, imm; ret N)
       - VMT_INIT        (constructor writing [this] = vmt_va and [this + disp] = imm)
       - VMT_DISPATCHER  (method chaining to call/jmp [reg + slot])
       - FLAG_EXTRACTOR  (bitfield extraction shr/and/sete storing or returning boolean flag)
       - VM_BRIDGE       (method jumping/calling directly into .vmp/.fWP sections)
       - FIELD_ACCESS    (method reading/writing [this + disp] member fields)
       - COMPLEX_METHOD  (general multi-block/multi-call method)
  3. __thiscall object field layout reconstruction ([ecx/rcx + disp] and aliased this
     registers esi/edi/rbx across all VMT methods).
  4. Conditional VMT decision callsite detection (scanning for ``call [reg + slot]`` gated
     by preceding ``cmp/test + jcc``, such as Round 31-32's ``0x95FE81: jnz -> call [eax+0x50]``).
  5. Surgical dump parser for ``vmt_funcs.bin`` text dumps (``== idx N VA 0x... ==\\n<hex>``).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
import re
import struct
from typing import Any

from capstone import CS_ARCH_X86, CS_MODE_32, CS_MODE_64, Cs

from . import core


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class VmtMethodInfo:
    index: int
    va: int
    rva: int
    slot_offset: int
    archetype: str
    insn_count: int
    ret_pop_bytes: int | None
    fields_read: tuple[int, ...]
    fields_written: tuple[int, ...]
    dispatched_slots: tuple[int, ...]
    constants: tuple[int, ...]
    calls_vm: bool
    summary: str
    preview_insns: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "va": f"0x{self.va:X}",
            "rva": f"0x{self.rva:X}",
            "slot_offset": f"0x{self.slot_offset:X}",
            "archetype": self.archetype,
            "insn_count": self.insn_count,
            "ret_pop_bytes": self.ret_pop_bytes,
            "fields_read": [f"+0x{off:X}" if off >= 0 else f"-0x{-off:X}" for off in self.fields_read],
            "fields_written": [f"+0x{off:X}" if off >= 0 else f"-0x{-off:X}" for off in self.fields_written],
            "dispatched_slots": [f"+0x{s:X}" for s in self.dispatched_slots],
            "constants": [f"0x{c:X}" for c in self.constants],
            "calls_vm": self.calls_vm,
            "summary": self.summary,
            "preview_insns": list(self.preview_insns),
        }


@dataclass(frozen=True)
class ObjectFieldInfo:
    offset: int
    reads: int
    writes: int
    comparisons: int
    access_widths: tuple[int, ...]
    constants_seen: tuple[int, ...]
    method_indices: tuple[int, ...]
    sample_insns: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "offset": f"+0x{self.offset:X}" if self.offset >= 0 else f"-0x{-self.offset:X}",
            "offset_int": self.offset,
            "reads": self.reads,
            "writes": self.writes,
            "comparisons": self.comparisons,
            "access_widths": list(self.access_widths),
            "constants_seen": [f"0x{c:X}" for c in self.constants_seen],
            "method_indices": list(self.method_indices),
            "sample_insns": list(self.sample_insns),
        }


@dataclass(frozen=True)
class VmtCallsite:
    rva: int
    va: int
    base_reg: str
    slot_offset: int
    call_insn: str
    is_conditional_decision: bool
    condition_mnemonic: str | None
    condition_target_rva: int | None
    preceding_insns: tuple[str, ...]
    ptr_size: int = 4

    def to_dict(self) -> dict[str, Any]:
        ps = self.ptr_size if self.ptr_size in (4, 8) else 4
        return {
            "rva": f"0x{self.rva:X}",
            "va": f"0x{self.va:X}",
            "base_reg": self.base_reg,
            "slot_offset": f"0x{self.slot_offset:X}",
            "slot_index": self.slot_offset // ps,
            "slot_index_x86": self.slot_offset // 4,
            "call_insn": self.call_insn,
            "is_conditional_decision": self.is_conditional_decision,
            "condition_mnemonic": self.condition_mnemonic,
            "condition_target_rva": (
                f"0x{self.condition_target_rva:X}" if self.condition_target_rva is not None else None
            ),
            "preceding_insns": list(self.preceding_insns),
        }


@dataclass(frozen=True)
class VmtTableValidation:
    table_rva: int
    table_va: int
    is_valid: bool
    reason: str
    entry_vas: tuple[int, ...] = ()
    entry_rvas: tuple[int, ...] = ()
    rejected_at_index: int | None = None
    rejected_value: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "table_rva": f"0x{self.table_rva:X}",
            "table_va": f"0x{self.table_va:X}",
            "is_valid": self.is_valid,
            "reason": self.reason,
            "entry_count": len(self.entry_vas),
            "entry_vas": [f"0x{v:X}" for v in self.entry_vas],
            "entry_rvas": [f"0x{r:X}" for r in self.entry_rvas],
            "rejected_at_index": self.rejected_at_index,
            "rejected_value": f"0x{self.rejected_value:X}" if self.rejected_value is not None else None,
        }


# ---------------------------------------------------------------------------
# Disassembly & parsing helpers
# ---------------------------------------------------------------------------

def _make_cs(arch: core.Arch) -> Cs:
    mode = CS_MODE_64 if arch == core.Arch.X64 else CS_MODE_32
    md = Cs(CS_ARCH_X86, mode)
    md.detail = False
    return md


_HEADER_RE = re.compile(
    r"==\s*idx\s+(\d+)\s+VA\s+0x([0-9a-fA-F]+)\s*==",
    re.IGNORECASE,
)


def parse_funcs_dump(text_or_path: str | Path) -> list[tuple[int, int, bytes]]:
    """Parse surgical dump text format ``== idx N VA 0x... ==\\n<hex>``.

    Accepts either a file path or raw text content. Returns a list of
    ``(index, va, raw_bytes)`` tuples sorted by index.
    """
    if isinstance(text_or_path, Path):
        text = text_or_path.read_text(encoding="utf-8", errors="replace")
    else:
        s = str(text_or_path)
        if "\n" not in s and len(s) < 260 and Path(s).exists():
            text = Path(s).read_text(encoding="utf-8", errors="replace")
        else:
            text = s

    entries: list[tuple[int, int, bytes]] = []
    cur_idx: int | None = None
    cur_va: int | None = None
    hex_chunks: list[str] = []

    def _flush() -> None:
        nonlocal cur_idx, cur_va, hex_chunks
        if cur_idx is not None and cur_va is not None:
            hex_str = "".join(hex_chunks)
            hex_clean = re.sub(r"[^0-9a-fA-F]", "", hex_str)
            if len(hex_clean) % 2 == 1:
                hex_clean = hex_clean[:-1]
            entries.append((cur_idx, cur_va, bytes.fromhex(hex_clean)))
        cur_idx = None
        cur_va = None
        hex_chunks = []

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        m = _HEADER_RE.search(line)
        if m:
            _flush()
            cur_idx = int(m.group(1))
            cur_va = int(m.group(2), 16)
        elif cur_idx is not None:
            hex_chunks.append(line)
    _flush()
    return entries


def _disasm_method_bytes(
    code: bytes,
    va: int,
    arch: core.Arch = core.Arch.X86,
    max_insns: int = 48,
) -> list[tuple[int, str, str, int]]:
    """Disassemble method bytes from entry, stopping cleanly on terminal return/unconditional jmp
    if no forward local branch target lies beyond it."""
    md = _make_cs(arch)
    insns: list[tuple[int, str, str, int]] = []
    max_local_target = va
    for ins in md.disasm(code, va):
        mn = ins.mnemonic.lower()
        op = ins.op_str.strip()
        insns.append((int(ins.address), mn, op, len(ins.bytes)))
        if mn.startswith("j") and mn != "jmp":
            t = _parse_hex_int(op)
            if t is not None and va <= t < va + len(code):
                max_local_target = max(max_local_target, t)
        if mn in ("ret", "retn", "retf", "iret", "iretd", "iretq"):
            if int(ins.address) >= max_local_target:
                break
        if mn == "int3" and len(insns) > 1:
            break
        if len(insns) >= max_insns:
            break
    return insns


def _parse_hex_int(tok: str) -> int | None:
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


# ---------------------------------------------------------------------------
# VMT Table Validation (with Round 34 false-VMT rejection)
# ---------------------------------------------------------------------------

_PROLOGUE_FIRST_BYTES = {
    0x55,  # push ebp / rbp
    0x53,  # push ebx / rbx
    0x56,  # push esi / rsi
    0x57,  # push edi / rdi
    0x51,  # push ecx / rcx
    0x52,  # push edx / rdx
    0x8B,  # mov reg, ...
    0x89,  # mov ..., reg
    0x83,  # sub/add/cmp reg, imm8
    0x81,  # sub/add/cmp reg, imm32
    0x31,  # xor reg, reg
    0x33,  # xor reg, reg
    0xB8, 0xB9, 0xBA, 0xBB,  # mov reg, imm32
    0xB0,  # mov al, imm8
    0xC2, 0xC3,  # ret N / ret
    0xE8, 0xE9,  # call / jmp rel32
    0xFF,  # jmp/call/push [mem]
    0x6A, 0x68,  # push imm8 / imm32
    0xA1,  # mov eax, [moffs]
    0x0F,  # two-byte opcode (movzx, setcc, etc.)
    0x40, 0x48, 0x4C,  # REX prefixes (x64)
}

# Common x86 function prologue prefixes that indicate the address itself is code, NOT a pointer table
_CODE_PROLOGUE_PATTERNS = (
    b"\x55\x8b\xec",          # push ebp; mov ebp, esp
    b"\x55\x89\xe5",          # push ebp; mov ebp, esp (GCC)
    b"\x48\x89\x5c\x24",      # mov [rsp+...], rbx
    b"\x48\x83\xec",          # sub rsp, imm8
    b"\x8b\xff\x55\x8b\xec",  # mov edi, edi; push ebp; mov ebp, esp
)


def _is_exec_rva(sample: core.Sample, rva: int) -> bool:
    sec = sample.section_Holding_rva(rva)
    if sec is None:
        return False
    # Standard code or VMP sections, or IMAGE_SCN_MEM_EXECUTE (0x20000000)
    if sec.characteristics & 0x20000000:
        return True
    name_low = sec.name.lower()
    return name_low in (".text", "code", ".code", ".vmp0", ".vmp1", ".vmp2", ".fwp", "page")


def validate_vmt_table(
    image: core.MemoryImage,
    sample: core.Sample,
    table_rva: int,
    max_entries: int = 160,
    min_entries: int = 3,
) -> VmtTableValidation:
    """Validate whether ``table_rva`` points to a genuine C++ Virtual Method Table.

    Implements Round 34 false-VMT rejection:
      - Checks if the bytes at ``table_rva`` itself begin with a function prologue
        (e.g. ``55 8B EC ...`` where reading dwords yields ``0x08148BEC``).
      - Checks that consecutive pointer slots fall inside the module VA range and
        land in executable sections.
      - Verifies that the target bytes at each pointer are readable and decode into
        plausible instructions rather than zero-filled padding or unmapped pages.
    """
    ptr_size = 8 if sample.arch == core.Arch.X64 else 4
    eff_base = core.effective_image_base(image, sample)
    table_va = eff_base + table_rva
    head_bytes = image.read(table_rva, max(16, ptr_size * min_entries))
    if head_bytes is None:
        return VmtTableValidation(
            table_rva=table_rva,
            table_va=table_va,
            is_valid=False,
            reason="table_rva is not readable in image",
        )

    # Check if the candidate table address is actually the start of an x86/x64 function prologue
    for pat in _CODE_PROLOGUE_PATTERNS:
        if head_bytes.startswith(pat):
            first_val = (
                struct.unpack_from("<Q", head_bytes, 0)[0]
                if ptr_size == 8
                else struct.unpack_from("<I", head_bytes, 0)[0]
            )
            return VmtTableValidation(
                table_rva=table_rva,
                table_va=table_va,
                is_valid=False,
                reason=(
                    f"False VMT (Round 34 pattern): bytes at 0x{table_rva:X} match code prologue "
                    f"{pat.hex()} (first slot decodes as 0x{first_val:X})"
                ),
                rejected_at_index=0,
                rejected_value=first_val,
            )

    entry_vas: list[int] = []
    entry_rvas: list[int] = []
    first_bad_idx: int | None = None
    first_bad_val: int | None = None
    first_bad_reason: str = ""

    lo_va = eff_base
    hi_va = eff_base + sample.size_of_image

    for idx in range(max_entries):
        slot_rva = table_rva + idx * ptr_size
        val = image.u64(slot_rva) if ptr_size == 8 else image.u32(slot_rva)
        if val is None:
            first_bad_idx = idx
            first_bad_reason = f"slot {idx} at RVA 0x{slot_rva:X} unreadable"
            break
        if val == 0:
            # Null terminator often marks the end of a VMT
            if idx == 0:
                first_bad_idx = 0
                first_bad_val = 0
                first_bad_reason = "first slot is NULL (0x0)"
            break
        if not (lo_va <= val < hi_va):
            first_bad_idx = idx
            first_bad_val = val
            first_bad_reason = (
                f"slot {idx} value 0x{val:X} outside image VA range "
                f"[0x{lo_va:X}, 0x{hi_va:X})"
            )
            break
        target_rva = val - eff_base
        if not _is_exec_rva(sample, target_rva):
            first_bad_idx = idx
            first_bad_val = val
            sec = sample.section_Holding_rva(target_rva)
            sec_name = sec.name if sec else "unmapped"
            first_bad_reason = (
                f"slot {idx} target 0x{val:X} (RVA 0x{target_rva:X}) lands in "
                f"non-executable region ({sec_name})"
            )
            break
        target_bytes = image.read(target_rva, 16)
        if target_bytes is None or target_bytes == b"\x00" * len(target_bytes):
            first_bad_idx = idx
            first_bad_val = val
            first_bad_reason = (
                f"slot {idx} target 0x{val:X} (RVA 0x{target_rva:X}) points to "
                f"unmaterialized/zeroed memory"
            )
            break
        insns = _disasm_method_bytes(target_bytes, val, sample.arch, max_insns=4)
        if not insns:
            first_bad_idx = idx
            first_bad_val = val
            first_bad_reason = f"slot {idx} target 0x{val:X} failed to disassemble"
            break
        entry_vas.append(val)
        entry_rvas.append(target_rva)

    if len(entry_vas) < min_entries:
        reason = first_bad_reason or f"only {len(entry_vas)} valid entries (< min_entries={min_entries})"
        return VmtTableValidation(
            table_rva=table_rva,
            table_va=table_va,
            is_valid=False,
            reason=f"False or truncated VMT: {reason}",
            entry_vas=tuple(entry_vas),
            entry_rvas=tuple(entry_rvas),
            rejected_at_index=first_bad_idx,
            rejected_value=first_bad_val,
        )

    # Secondary check: ensure at least half of the targets start with a known prologue byte
    prologue_hits = 0
    for rva in entry_rvas:
        b = image.read(rva, 1)
        if b and b[0] in _PROLOGUE_FIRST_BYTES:
            prologue_hits += 1
    if prologue_hits * 2 < len(entry_rvas):
        return VmtTableValidation(
            table_rva=table_rva,
            table_va=table_va,
            is_valid=False,
            reason=(
                f"Low prologue density: only {prologue_hits}/{len(entry_rvas)} targets "
                f"start with valid function prologue opcodes"
            ),
            entry_vas=tuple(entry_vas),
            entry_rvas=tuple(entry_rvas),
        )

    return VmtTableValidation(
        table_rva=table_rva,
        table_va=table_va,
        is_valid=True,
        reason=f"Valid VMT with {len(entry_vas)} virtual method pointers",
        entry_vas=tuple(entry_vas),
        entry_rvas=tuple(entry_rvas),
    )


# ---------------------------------------------------------------------------
# Per-method analysis & object field reconstruction
# ---------------------------------------------------------------------------

_MEM_BASE_DISP_RE = re.compile(
    r"\[\s*(e?[abcd]x|e?[sd]i|e?[sb]p|r[abcd]x|r[sd]i|r[sb]p|r\d+)"
    r"(?:\s*([+-])\s*(0x[0-9a-fA-F]+|\d+))?\s*\]",
    re.IGNORECASE,
)


def _extract_this_accesses(
    insns: list[tuple[int, str, str, int]],
    arch: core.Arch = core.Arch.X86,
) -> tuple[
    list[tuple[int, str, int, int | None, str]],
    list[int],
    list[int],
    int | None,
]:
    """Track ``this`` pointer (``ecx``/``rcx`` and aliases) in a method.

    Returns:
      - ``field_events``: list of ``(offset, kind, width, imm_const, insn_text)``
        where ``kind`` is one of ``"READ"``, ``"WRITE"``, ``"CMP"``
      - ``dispatched_slots``: list of VMT slot offsets called via ``call/jmp [reg + slot]``
      - ``constants``: immediate constants loaded or written
      - ``ret_pop_bytes``: stack cleanup bytes in ``ret N`` (or 0 for ``ret``)
    """
    this_regs: set[str] = {"ecx", "rcx"} if arch == core.Arch.X64 else {"ecx"}
    vmt_ptr_regs: set[str] = set()
    field_events: list[tuple[int, str, int, int | None, str]] = []
    dispatched_slots: list[int] = []
    constants: list[int] = []
    ret_pop_bytes: int | None = None

    for addr, mn, op, _sz in insns:
        insn_str = f"{mn} {op}".strip()
        parts = [p.strip() for p in op.split(",") if p.strip()]

        if mn in ("ret", "retn"):
            if parts:
                v = _parse_hex_int(parts[0])
                ret_pop_bytes = v if v is not None else 0
            else:
                ret_pop_bytes = 0

        # Detect VMT table pointer load: `mov edx, [ecx]` or `mov rax, [rcx]`
        if mn == "mov" and len(parts) == 2:
            dst = parts[0].lower()
            m_src = _MEM_BASE_DISP_RE.search(parts[1])
            if m_src:
                base = m_src.group(1).lower()
                disp = 0
                if m_src.group(3):
                    raw_d = _parse_hex_int(m_src.group(3)) or 0
                    disp = -raw_d if m_src.group(2) == "-" else raw_d
                if base in this_regs and disp == 0 and re.fullmatch(r"e?[abcds][xip]|r[abcds][xip]|r\d+", dst):
                    vmt_ptr_regs.add(dst)

        # Detect indirect VMT dispatch: `call dword ptr [edx + 0x60]` or `jmp dword ptr [eax + 0x50]`
        if mn in ("call", "jmp") and len(parts) == 1 and "[" in parts[0]:
            m_call = _MEM_BASE_DISP_RE.search(parts[0])
            if m_call:
                c_base = m_call.group(1).lower()
                disp = 0
                if m_call.group(3):
                    raw_d = _parse_hex_int(m_call.group(3)) or 0
                    disp = -raw_d if m_call.group(2) == "-" else raw_d
                # Only treat as a VMT dispatch if base register holds a loaded vtable pointer and disp >= 0
                if c_base in vmt_ptr_regs and disp >= 0:
                    dispatched_slots.append(disp)

        # Collect immediate constants in mov/cmp/and/add/sub
        if len(parts) == 2:
            imm = _parse_hex_int(parts[1])
            if imm is not None and dst_is_meaningful_const(mn, parts[0].lower(), imm):
                if imm not in constants:
                    constants.append(imm)

        # Check memory operands referencing `[this_reg + disp]` BEFORE updating `this_regs`
        for idx, p in enumerate(parts):
            if "[" not in p:
                continue
            m_mem = _MEM_BASE_DISP_RE.search(p)
            if not m_mem:
                continue
            base = m_mem.group(1).lower()
            if base not in this_regs:
                continue
            disp = 0
            if m_mem.group(3):
                raw_d = _parse_hex_int(m_mem.group(3)) or 0
                disp = -raw_d if m_mem.group(2) == "-" else raw_d

            width = _infer_mem_width(p, arch)
            if mn in ("cmp", "test"):
                kind = "CMP"
            elif mn == "lea":
                kind = "READ"
            elif idx == 0 and mn not in ("push", "cmp", "test"):
                kind = "WRITE"
            else:
                kind = "READ"

            imm_val = _parse_hex_int(parts[1]) if len(parts) == 2 and idx == 0 else None
            field_events.append((disp, kind, width, imm_val, insn_str))

        # Update `this_regs` alias set AFTER recording operands read by this instruction
        if mn == "mov" and len(parts) == 2:
            dst, src = parts[0].lower(), parts[1].lower()
            if src in this_regs and re.fullmatch(r"e?[abcds][xip]|r[abcds][xip]|r\d+", dst):
                this_regs.add(dst)
                if dst == "ecx" and arch == core.Arch.X64:
                    this_regs.discard("rcx")
            elif dst in this_regs and src not in this_regs:
                this_regs.discard(dst)
                if dst in ("ecx", "rcx"):
                    this_regs.discard("ecx")
                    this_regs.discard("rcx")
        elif mn == "lea" and len(parts) == 2:
            dst = parts[0].lower()
            m_lea = _MEM_BASE_DISP_RE.fullmatch(parts[1].strip())
            if m_lea and m_lea.group(1).lower() in this_regs and not m_lea.group(3):
                if re.fullmatch(r"e?[abcds][xip]|r[abcds][xip]|r\d+", dst):
                    this_regs.add(dst)
            elif dst in this_regs:
                this_regs.discard(dst)
                if dst in ("ecx", "rcx"):
                    this_regs.discard("ecx")
                    this_regs.discard("rcx")
        elif mn in ("xor", "sub") and len(parts) == 2 and parts[0].lower() == parts[1].lower():
            dst = parts[0].lower()
            this_regs.discard(dst)
            if dst in ("ecx", "rcx"):
                this_regs.discard("ecx")
                this_regs.discard("rcx")
        elif mn == "pop" and len(parts) == 1:
            dst = parts[0].lower()
            this_regs.discard(dst)
            if dst in ("ecx", "rcx"):
                this_regs.discard("ecx")
                this_regs.discard("rcx")
        elif mn == "call":
            # Volatile registers (`ecx`/`rcx`, `eax`/`rax`, `edx`/`rdx`, `r8`..`r11`) are clobbered across calls;
            # callee-saved aliases (`esi`/`edi`/`ebx`/`rsi`/`rdi`/`rbx`/`r12`..`r15`) survive.
            for vol in ("eax", "ecx", "edx", "rax", "rcx", "rdx", "r8", "r9", "r10", "r11"):
                this_regs.discard(vol)

    return field_events, dispatched_slots, constants, ret_pop_bytes


def dst_is_meaningful_const(mn: str, dst: str, imm: int) -> bool:
    if dst in ("esp", "ebp", "rsp", "rbp"):
        return False
    if mn in ("ret", "retn"):
        return False
    return True


def _infer_mem_width(operand_text: str, arch: core.Arch) -> int:
    low = operand_text.lower()
    if "byte ptr" in low:
        return 1
    if "word ptr" in low and "dword ptr" not in low and "qword ptr" not in low:
        return 2
    if "dword ptr" in low:
        return 4
    if "qword ptr" in low:
        return 8
    return 8 if arch == core.Arch.X64 else 4


def infer_funcs_dump_base(
    entries: list[tuple[int, int, bytes]],
    sample: core.Sample,
    image: core.MemoryImage | None = None,
) -> int:
    """Infer the 64 KB-aligned ASLR image base of a surgical ``vmt_funcs.bin`` dump session (O6).

    1. When ``image`` is materialized, matches reloc-free method byte prefixes directly inside
       code sections requiring ``(va - rva) & 0xFFFF == 0`` (exact ground-truth match).
    2. Otherwise, checks ``sample.image_base`` first, then finds the 64 KB-aligned ``B``
       maximizing ``(in_code, in_img)`` with minimal RVA offset from ``.text`` start.
    """
    if not entries:
        return sample.image_base

    vas = [va for _, va, _ in entries if va > 0x10000]
    if not vas:
        return sample.image_base

    code_secs = [
        s for s in sample.sections
        if s.name.lower() in (".text", "code", ".code", "page")
    ] or list(sample.sections)

    # 1. Exact byte-prefix matching against materialized `image` when available
    if image is not None:
        base_votes: dict[int, int] = {}
        for sec in code_secs:
            sec_raw = core.section_bytes(image, sec)
            if len(sec_raw) < 16:
                continue
            for _, va, raw_m in entries:
                if len(raw_m) < 6:
                    continue
                prefix = raw_m[: min(12, len(raw_m))]
                pos = 0
                while True:
                    hit = sec_raw.find(prefix, pos)
                    if hit < 0:
                        break
                    pos = hit + 1
                    rva = sec.va + hit
                    cand = va - rva
                    if cand > 0 and (cand & 0xFFFF) == 0:
                        base_votes[cand] = base_votes.get(cand, 0) + 1
                        break
        if base_votes:
            return max(base_votes.items(), key=lambda kv: (kv[1], kv[0]))[0]

    # 2. If `sample.image_base` itself already places all VAs inside `code_secs`, keep it
    if all(
        0 <= (va - sample.image_base) < sample.size_of_image
        and any(s.contains(va - sample.image_base) for s in code_secs)
        for va in vas
    ):
        return sample.image_base

    min_va = min(vas)
    lo_cand = max(0x10000, (min_va - sample.size_of_image) & ~0xFFFF)
    hi_cand = min_va & ~0xFFFF

    step = 0x10000
    if (hi_cand - lo_cand) // step > 1024:
        lo_cand = max(0x10000, hi_cand - 1024 * step)

    best_base = sample.image_base
    best_score = (-1, -1, -0xFFFFFFFFFFFFFFFF)

    for cand_b in range(lo_cand, hi_cand + step, step):
        in_code = 0
        in_img = 0
        for va in vas:
            rva = va - cand_b
            if 0 <= rva < sample.size_of_image:
                in_img += 1
                if any(s.contains(rva) for s in code_secs):
                    in_code += 1
        # Prefer smallest non-negative RVA offset into `.text` (`cand_b` closest to `min_va`)
        score = (in_code, in_img, -(min_va - cand_b))
        if score > best_score:
            best_score = score
            best_base = cand_b

    return best_base


def classify_vmt_method(
    insns: list[tuple[int, str, str, int]],
    index: int = 0,
    va: int = 0,
    sample: core.Sample | None = None,
    base_va: int | None = None,
) -> VmtMethodInfo:
    """Classify a disassembled VMT method into one of the M11 archetypes."""
    arch = sample.arch if sample is not None else core.Arch.X86
    ptr_size = 8 if arch == core.Arch.X64 else 4
    eff_base = base_va if base_va is not None else (sample.image_base if sample is not None else 0)
    rva = (va - eff_base) if (eff_base > 0 and va >= eff_base) else va

    field_events, dispatched_slots, constants, ret_pop = _extract_this_accesses(insns, arch)
    fields_read = tuple(sorted({off for off, kind, _, _, _ in field_events if kind in ("READ", "CMP")}))
    fields_written = tuple(sorted({off for off, kind, _, _, _ in field_events if kind == "WRITE"}))

    mnemonics = [mn for _, mn, _, _ in insns]
    preview = tuple(f"0x{a:X}: {mn} {op}".strip() for a, mn, op, _ in insns[:12])

    # Check if any call/jmp targets a genuine VM section (.vmp0/.vmp1/.fWP, NOT plain unpacked .text!)
    calls_vm = False
    if sample is not None:
        for _, mn, op, _ in insns:
            if mn in ("call", "jmp") or mn.startswith("j"):
                target_va = _parse_hex_int(op)
                if target_va is not None and eff_base > 0 and target_va >= eff_base:
                    t_rva = target_va - eff_base
                    t_sec = sample.section_of(t_rva)
                    if t_sec is not None and t_sec.name_is_anomalous:
                        calls_vm = True
                        break

    # Filter out standard frame boilerplate (push ebp; mov ebp, esp; pop ebp; ret)
    core_insns = [
        (mn, op)
        for _, mn, op, _ in insns
        if not (
            (mn == "push" and op.lower() in ("ebp", "rbp", "ebx", "esi", "edi"))
            or (mn == "pop" and op.lower() in ("ebp", "rbp", "ebx", "esi", "edi"))
            or (mn == "mov" and op.lower().replace(" ", "") in ("ebp,esp", "esp,ebp", "rbp,rsp", "rsp,rbp"))
        )
    ]

    archetype = "COMPLEX_METHOD"
    summary = f"{len(insns)} insns"

    # 1. EMPTY_STUB: only ret, or xor eax,eax; ret
    if len(core_insns) == 1 and core_insns[0][0] in ("ret", "retn"):
        archetype = "EMPTY_STUB"
        summary = f"No-op virtual stub (ret {ret_pop or 0})"
    elif (
        len(core_insns) == 2
        and core_insns[1][0] in ("ret", "retn")
        and core_insns[0][0] == "xor"
        and core_insns[0][1].lower().replace(" ", "") in ("eax,eax", "al,al", "rax,rax")
    ):
        archetype = "EMPTY_STUB"
        summary = f"Zero-return stub (returns 0, ret {ret_pop or 0})"
    # 2. CONST_GETTER: mov eax/al, imm; ret
    elif (
        len(core_insns) == 2
        and core_insns[1][0] in ("ret", "retn")
        and core_insns[0][0] == "mov"
        and core_insns[0][1].lower().startswith(("eax,", "al,", "ax,", "rax,"))
        and not fields_read
        and not fields_written
    ):
        c_str = core_insns[0][1].split(",", 1)[1].strip()
        archetype = "CONST_GETTER"
        summary = f"Constant getter returning {c_str} (ret {ret_pop or 0})"
    # 3. VMT_INIT: writes [this + 0] (VMT pointer install) and/or multiple field initializations
    elif 0 in fields_written:
        vmt_writes = [imm for off, kind, _, imm, _ in field_events if off == 0 and kind == "WRITE" and imm is not None]
        vmt_str = f"0x{vmt_writes[0]:X}" if vmt_writes else "vmt_ptr"
        archetype = "VMT_INIT"
        summary = (
            f"Constructor / VMT initializer installing [this]=({vmt_str}) "
            f"and writing {len(fields_written)} fields"
        )
    # 4. VMT_DISPATCHER: calls or jumps through `[reg + slot]`
    elif dispatched_slots:
        slots_str = ", ".join(f"+0x{s:X}" for s in dispatched_slots)
        archetype = "VMT_DISPATCHER"
        summary = f"Virtual dispatcher chaining to VMT slot(s) {slots_str}"
    # 5. FLAG_EXTRACTOR: bit shift / mask / setcc extracting a boolean flag
    elif any(m in ("shr", "sar", "shl", "bt", "bts", "btr") for m in mnemonics) and (
        any(m == "and" for m in mnemonics) or any(m.startswith("set") for m in mnemonics)
    ):
        archetype = "FLAG_EXTRACTOR"
        target_desc = (
            f"writing {', '.join(f'[this+0x{o:X}]' for o in fields_written)}"
            if fields_written
            else "returning extracted bit flag"
        )
        summary = f"Bitfield/flag extractor ({target_desc})"
    # 6. VM_BRIDGE: jumps/calls directly into VMProtect section
    elif calls_vm:
        archetype = "VM_BRIDGE"
        summary = "VM bridge transitioning into protected .vmp/.fWP section"
    # 7. FIELD_ACCESS: reads or writes `[this + disp]` without complex calls
    elif (fields_read or fields_written) and "call" not in mnemonics:
        archetype = "FIELD_ACCESS"
        r_str = ", ".join(f"+0x{o:X}" for o in fields_read) or "none"
        w_str = ", ".join(f"+0x{o:X}" for o in fields_written) or "none"
        summary = f"Field accessor (reads: [{r_str}], writes: [{w_str}])"
    else:
        r_str = ", ".join(f"+0x{o:X}" for o in fields_read) if fields_read else "none"
        w_str = ", ".join(f"+0x{o:X}" for o in fields_written) if fields_written else "none"
        summary = f"Method ({len(insns)} insns, reads: [{r_str}], writes: [{w_str}])"

    return VmtMethodInfo(
        index=index,
        va=va,
        rva=rva,
        slot_offset=index * ptr_size,
        archetype=archetype,
        insn_count=len(insns),
        ret_pop_bytes=ret_pop,
        fields_read=fields_read,
        fields_written=fields_written,
        dispatched_slots=tuple(dispatched_slots),
        constants=tuple(constants[:8]),
        calls_vm=calls_vm,
        summary=summary,
        preview_insns=preview,
    )


def reconstruct_object_layout(
    method_insns: list[tuple[int, list[tuple[int, str, str, int]]]],
    arch: core.Arch = core.Arch.X86,
) -> list[ObjectFieldInfo]:
    """Aggregate ``[this + disp]`` accesses across all methods of a VMT to reconstruct
    the C++ object's member field layout."""
    by_offset: dict[int, dict[str, Any]] = {}

    for method_idx, insns in method_insns:
        events, _, _, _ = _extract_this_accesses(insns, arch)
        for off, kind, width, imm, insn_str in events:
            slot = by_offset.setdefault(
                off,
                {
                    "reads": 0,
                    "writes": 0,
                    "comparisons": 0,
                    "widths": set(),
                    "constants": [],
                    "methods": set(),
                    "samples": [],
                },
            )
            if kind == "READ":
                slot["reads"] += 1
            elif kind == "WRITE":
                slot["writes"] += 1
            elif kind == "CMP":
                slot["comparisons"] += 1
            slot["widths"].add(width)
            if imm is not None and imm not in slot["constants"]:
                slot["constants"].append(imm)
            slot["methods"].add(method_idx)
            if len(slot["samples"]) < 4 and insn_str not in slot["samples"]:
                slot["samples"].append(insn_str)

    layout: list[ObjectFieldInfo] = []
    for off in sorted(by_offset):
        info = by_offset[off]
        layout.append(
            ObjectFieldInfo(
                offset=off,
                reads=info["reads"],
                writes=info["writes"],
                comparisons=info["comparisons"],
                access_widths=tuple(sorted(info["widths"])),
                constants_seen=tuple(info["constants"][:8]),
                method_indices=tuple(sorted(info["methods"])),
                sample_insns=tuple(info["samples"]),
            )
        )
    return layout


# ---------------------------------------------------------------------------
# Conditional VMT decision callsite scanner (Rounds 31-32 pattern)
# ---------------------------------------------------------------------------

_REG32_NAMES = ("eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi")
_REG64_NAMES = (
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
)
_JCC_MNEMONICS = {
    "je", "jne", "jz", "jnz", "ja", "jae", "jb", "jbe",
    "jg", "jge", "jl", "jle", "js", "jns", "jo", "jno", "jp", "jnp",
}


def find_vmt_callsites(
    image: core.MemoryImage,
    sample: core.Sample,
    slot_offset: int | None = None,
    max_results: int = 200,
) -> list[VmtCallsite]:
    """Scan executable sections for indirect VMT calls ``call [reg + slot_offset]``
    and detect preceding ``cmp/test + jcc`` decision gates."""
    results: list[VmtCallsite] = []
    md = _make_cs(sample.arch)
    is_x64 = sample.arch == core.Arch.X64
    ptr_size = 8 if is_x64 else 4
    eff_base = core.effective_image_base(image, sample)

    for sec in sample.sections:
        if not _is_exec_rva(sample, sec.rva):
            continue
        data = core.section_bytes(image, sec)
        if not data:
            continue

        n = len(data)
        pos = 0
        while pos < n - 1:
            i = data.find(b"\xff", pos)
            if i < 0 or i >= n - 1:
                break
            b1 = data[i + 1]
            # ModRM for `call [reg + disp8]`: mod=01 (0x40), reg/opcode=010 (0x10) -> 0x50..0x57
            # ModRM for `call [reg + disp32]`: mod=10 (0x80), reg/opcode=010 (0x10) -> 0x90..0x97
            # ModRM for `call [reg]`: mod=00 (0x00), reg/opcode=010 (0x10) -> 0x10..0x17
            rm = b1 & 0x07
            if 0x50 <= b1 <= 0x57 and rm != 4 and i + 3 <= n:
                disp = struct.unpack_from("<b", data, i + 2)[0]
                ff_len = 3
            elif 0x90 <= b1 <= 0x97 and rm != 4 and i + 6 <= n:
                disp = struct.unpack_from("<i", data, i + 2)[0]
                ff_len = 6
            elif 0x10 <= b1 <= 0x17 and rm not in (4, 5):
                disp = 0
                ff_len = 2
            else:
                pos = i + 1
                continue

            if disp < 0 or (disp % ptr_size != 0):
                pos = i + 1
                continue
            if slot_offset is not None and disp != slot_offset:
                pos = i + 1
                continue

            has_rex = is_x64 and i > 0 and 0x40 <= data[i - 1] <= 0x4F
            rex = data[i - 1] if has_rex else 0
            insn_start = i - 1 if has_rex else i
            insn_len = ff_len + (1 if has_rex else 0)

            call_rva = sec.rva + insn_start
            call_va = eff_base + call_rva
            if is_x64:
                reg_idx = rm | ((rex & 0x01) << 3)
                base_reg = _REG64_NAMES[reg_idx]
            else:
                base_reg = _REG32_NAMES[rm]

            # Disassemble the candidate call and a backward window to verify instruction alignment
            call_insns = list(md.disasm(data[insn_start : insn_start + insn_len], call_va))
            if not call_insns or call_insns[0].mnemonic.lower() != "call":
                pos = i + 1
                continue
            call_text = f"{call_insns[0].mnemonic} {call_insns[0].op_str}".strip()

            # Check backward window (try aligned start offsets 6..24 bytes before call)
            preceding: list[tuple[int, str, str]] = []
            for back in (24, 20, 16, 12, 8, 6):
                if insn_start < back:
                    continue
                window = list(md.disasm(data[insn_start - back : insn_start + insn_len], call_va - back))
                addrs = [int(x.address) for x in window]
                if call_va in addrs:
                    idx_call = addrs.index(call_va)
                    preceding = [
                        (int(x.address), x.mnemonic.lower(), x.op_str.strip())
                        for x in window[max(0, idx_call - 5) : idx_call]
                    ]
                    break

            is_cond = False
            cond_mn: str | None = None
            cond_target_rva: int | None = None
            for p_va, p_mn, p_op in reversed(preceding):
                if p_mn in _JCC_MNEMONICS:
                    is_cond = True
                    cond_mn = p_mn
                    t_va = _parse_hex_int(p_op)
                    if t_va is not None:
                        if eff_base <= t_va < eff_base + sample.size_of_image:
                            cond_target_rva = t_va - eff_base
                        elif sample.image_base <= t_va < sample.image_base + sample.size_of_image:
                            cond_target_rva = t_va - sample.image_base
                    break

            results.append(
                VmtCallsite(
                    rva=call_rva,
                    va=call_va,
                    base_reg=base_reg,
                    slot_offset=disp,
                    call_insn=call_text,
                    is_conditional_decision=is_cond,
                    condition_mnemonic=cond_mn,
                    condition_target_rva=cond_target_rva,
                    preceding_insns=tuple(f"0x{a:X}: {m} {o}".strip() for a, m, o in preceding),
                    ptr_size=ptr_size,
                )
            )
            if len(results) >= max_results:
                return results
            pos = insn_start + insn_len

    return results


# ---------------------------------------------------------------------------
# Automatic VMT discovery & high-level entry point
# ---------------------------------------------------------------------------

def _has_msvc_rtti_col(
    image: core.MemoryImage,
    sample: core.Sample,
    table_rva: int,
    eff_base: int,
) -> bool:
    """Return True if ``[table_rva - ptr_size]`` points to a plausible MSVC RTTI
    ``RTTICompleteObjectLocator`` in ``.rdata`` (``signature`` 0 on x86, 1 on x64)."""
    ptr_size = 8 if sample.arch == core.Arch.X64 else 4
    if table_rva < ptr_size:
        return False
    col_va = image.u64(table_rva - ptr_size) if ptr_size == 8 else image.u32(table_rva - ptr_size)
    if col_va is None or not (eff_base <= col_va < eff_base + sample.size_of_image):
        return False
    col_rva = col_va - eff_base
    sec = sample.section_Holding_rva(col_rva)
    if sec is None or sec.name.lower() not in (".rdata", ".rodata", ".data"):
        return False
    sig = image.u32(col_rva)
    expected_sig = 1 if sample.arch == core.Arch.X64 else 0
    if sig != expected_sig:
        return False
    # `pTypeDescriptor` (offset 12) must be a valid VA (x86) or RVA (x64) inside the image
    td_raw = image.u32(col_rva + 12)
    if td_raw is None:
        return False
    if sample.arch == core.Arch.X64:
        return 0 < td_raw < sample.size_of_image
    return eff_base <= td_raw < eff_base + sample.size_of_image


def discover_vmts(
    image: core.MemoryImage,
    sample: core.Sample,
    min_entries: int = 4,
    max_tables: int = 20,
) -> list[VmtTableValidation]:
    """Scan ``.rdata``, ``.data``, and ``.text`` sections for valid VMT pointer tables.

    Prioritizes read-only data sections (``.rdata``/``.rodata``) and tables preceded by a
    valid MSVC RTTI ``CompleteObjectLocator`` pointer so genuine C++ vtables rank ahead of
    ``.text`` switch jump tables.
    """
    ptr_size = 8 if sample.arch == core.Arch.X64 else 4
    eff_base = core.effective_image_base(image, sample)
    lo_va = eff_base
    hi_va = eff_base + sample.size_of_image
    scored: list[tuple[tuple[int, int, int, int], VmtTableValidation]] = []

    sec_order = sorted(
        sample.sections,
        key=lambda s: (
            0 if s.name.lower() in (".rdata", ".rodata") else (1 if s.name.lower() in (".data", "data") else 2),
            s.rva,
        ),
    )

    for sec in sec_order:
        name_low = sec.name.lower()
        if name_low not in (".rdata", ".data", ".text", "data", "code", ".rodata"):
            continue
        in_rdata = 1 if name_low in (".rdata", ".rodata") else 0
        data = core.section_bytes(image, sec)
        if not data or len(data) < ptr_size * min_entries:
            continue

        limit = len(data) - ptr_size * min_entries
        off = 0
        while off <= limit:
            val = (
                struct.unpack_from("<Q", data, off)[0]
                if ptr_size == 8
                else struct.unpack_from("<I", data, off)[0]
            )
            if lo_va <= val < hi_va and _is_exec_rva(sample, val - lo_va):
                cand_rva = sec.rva + off
                verdict = validate_vmt_table(
                    image,
                    sample,
                    cand_rva,
                    max_entries=160,
                    min_entries=min_entries,
                )
                if verdict.is_valid:
                    has_rtti = 1 if _has_msvc_rtti_col(image, sample, cand_rva, eff_base) else 0
                    scored.append(((has_rtti, in_rdata, len(verdict.entry_vas), -cand_rva), verdict))
                    off += len(verdict.entry_vas) * ptr_size
                    continue
            off += ptr_size

    scored.sort(key=lambda item: item[0], reverse=True)
    return [v for _, v in scored[:max_tables]]


# ---------------------------------------------------------------------------
# Base-vs-Derived VMT Override Diffing & MFC AFX_MSGMAP Reconstruction (v1.15)
# ---------------------------------------------------------------------------
_WM_NAMES: dict[int, str] = {
    0x0001: "WM_CREATE",
    0x0002: "WM_DESTROY",
    0x0005: "WM_SIZE",
    0x000F: "WM_PAINT",
    0x0010: "WM_CLOSE",
    0x004A: "WM_COPYDATA",
    0x004E: "WM_NOTIFY",
    0x007B: "WM_CONTEXTMENU",
    0x0110: "WM_INITDIALOG",
    0x0111: "WM_COMMAND",
    0x0112: "WM_SYSCOMMAND",
    0x0113: "WM_TIMER",
    0x0114: "WM_HSCROLL",
    0x0115: "WM_VSCROLL",
    0x0201: "WM_LBUTTONDOWN",
    0x0202: "WM_LBUTTONUP",
    0x0203: "WM_LBUTTONDBLCLK",
    0x0204: "WM_RBUTTONDOWN",
    0x0219: "WM_DEVICECHANGE",
    0xC000: "ON_REGISTERED_MESSAGE",
}

_WM_COMMAND_CODES: dict[int, str] = {
    0x0000: "BN_CLICKED / ON_COMMAND",
    0x0001: "CBN_SELCHANGE / ACCEL",
    0x0100: "EN_SETFOCUS",
    0x0200: "EN_KILLFOCUS",
    0x0300: "EN_CHANGE",
    0xFFFF: "ON_UPDATE_COMMAND_UI",
}


def _format_wm_name(msg: int) -> str:
    if msg in _WM_NAMES:
        return _WM_NAMES[msg]
    if 0x0400 <= msg < 0x8000:
        return f"WM_USER+0x{msg - 0x0400:X}"
    if 0x8000 <= msg < 0xC000:
        return f"WM_APP+0x{msg - 0x8000:X}"
    return f"0x{msg:04X}"


def _inspect_handler_vm_bridge(
    image: core.MemoryImage,
    sample: core.Sample,
    handler_rva: int,
    eff_base: int,
) -> dict[str, Any]:
    """Classify an MFC/VMT method RVA as NATIVE vs VM_BRIDGE / VM_ENTER and extract pushed VM key if present."""
    sec = sample.section_Holding_rva(handler_rva)
    sec_name = sec.name if sec is not None else ""
    is_anomalous_sec = bool(sec is not None and (sec.name_is_anomalous or ".vmp" in sec_name.lower()))
    if is_anomalous_sec:
        return {
            "handler_kind": "VM_DIRECT",
            "calls_vm": True,
            "section": sec_name,
            "vm_target_rva": f"0x{handler_rva:X}",
            "pushed_key": None,
        }

    code = image.read(handler_rva, 48) or b""
    insns = _disasm_method_bytes(code, eff_base + handler_rva, sample.arch, max_insns=8)
    pushed_imm: int | None = None
    for ins_va, mn, op, _sz in insns[:6]:
        if mn == "push":
            v = _parse_hex_int(op)
            if v is not None:
                pushed_imm = v & 0xFFFFFFFF
        elif mn in ("jmp", "call"):
            t_va = _parse_hex_int(op)
            if t_va is not None and eff_base <= t_va < eff_base + sample.size_of_image:
                t_rva = t_va - eff_base
                t_sec = sample.section_Holding_rva(t_rva)
                if t_sec is not None and (t_sec.name_is_anomalous or ".vmp" in t_sec.name.lower()):
                    # Check if `t_rva` itself is a `push key; call vm_enter` stub in `.vmp*`
                    if pushed_imm is None:
                        stub_b = image.read(t_rva, 16) or b""
                        if len(stub_b) >= 10 and stub_b[0] == 0x68 and stub_b[5] in (0xE8, 0xE9):
                            pushed_imm = struct.unpack_from("<I", stub_b, 1)[0]
                    return {
                        "handler_kind": "VM_BRIDGE",
                        "calls_vm": True,
                        "section": sec_name,
                        "vm_target_rva": f"0x{t_rva:X}",
                        "pushed_key": f"0x{pushed_imm:08X}" if pushed_imm is not None else None,
                    }
    return {
        "handler_kind": "NATIVE",
        "calls_vm": False,
        "section": sec_name,
        "vm_target_rva": None,
        "pushed_key": None,
    }


def diff_vmt_tables(
    image: core.MemoryImage,
    sample: core.Sample,
    base_table_rva: int,
    derived_table_rva: int,
    eff_base: int,
    max_entries: int = 160,
) -> dict[str, Any]:
    """Compare two C++ VMTs slot-by-slot to pinpoint overridden virtual methods and `.vmp*` bridges."""
    ptr_sz = 8 if sample.arch == core.Arch.X64 else 4
    v_base = validate_vmt_table(image, sample, base_table_rva, max_entries=max_entries, min_entries=2)
    v_der = validate_vmt_table(image, sample, derived_table_rva, max_entries=max_entries, min_entries=2)
    if not v_base.is_valid or not v_der.is_valid:
        return {
            "ok": False,
            "error": (
                f"Invalid VMT for comparison: base(0x{base_table_rva:X})={v_base.is_valid} ({v_base.reason}), "
                f"derived(0x{derived_table_rva:X})={v_der.is_valid} ({v_der.reason})"
            ),
        }

    # Auto-orient if caller passed `(derived, base)` in reverse order
    oriented_swapped = False
    if len(v_base.entry_rvas) > len(v_der.entry_rvas):
        v_base, v_der = v_der, v_base
        base_table_rva, derived_table_rva = derived_table_rva, base_table_rva
        oriented_swapped = True

    common_len = min(len(v_base.entry_rvas), len(v_der.entry_rvas))
    shared_count = 0
    overridden: list[dict[str, Any]] = []
    for idx in range(common_len):
        b_rva = v_base.entry_rvas[idx]
        d_rva = v_der.entry_rvas[idx]
        if b_rva == d_rva:
            shared_count += 1
            continue
        b_ins = _disasm_method_bytes(image.read(b_rva, 96) or b"", v_base.entry_vas[idx], sample.arch)
        d_ins = _disasm_method_bytes(image.read(d_rva, 96) or b"", v_der.entry_vas[idx], sample.arch)
        b_m = classify_vmt_method(b_ins, index=idx, va=v_base.entry_vas[idx], sample=sample, base_va=eff_base)
        d_m = classify_vmt_method(d_ins, index=idx, va=v_der.entry_vas[idx], sample=sample, base_va=eff_base)
        overridden.append({
            "index": idx,
            "slot_offset": f"0x{idx * ptr_sz:X}",
            "base_rva": f"0x{b_rva:X}",
            "base_archetype": b_m.archetype,
            "base_summary": b_m.summary,
            "derived_rva": f"0x{d_rva:X}",
            "derived_archetype": d_m.archetype,
            "derived_calls_vm": d_m.calls_vm,
            "derived_summary": d_m.summary,
        })

    extended: list[dict[str, Any]] = []
    for idx in range(common_len, len(v_der.entry_rvas)):
        d_rva = v_der.entry_rvas[idx]
        d_ins = _disasm_method_bytes(image.read(d_rva, 96) or b"", v_der.entry_vas[idx], sample.arch)
        d_m = classify_vmt_method(d_ins, index=idx, va=v_der.entry_vas[idx], sample=sample, base_va=eff_base)
        extended.append({
            "index": idx,
            "slot_offset": f"0x{idx * ptr_sz:X}",
            "derived_rva": f"0x{d_rva:X}",
            "derived_archetype": d_m.archetype,
            "derived_calls_vm": d_m.calls_vm,
            "derived_summary": d_m.summary,
        })

    return {
        "ok": True,
        "oriented_swapped": oriented_swapped,
        "base_table_rva": f"0x{base_table_rva:X}",
        "base_entry_count": len(v_base.entry_rvas),
        "derived_table_rva": f"0x{derived_table_rva:X}",
        "derived_entry_count": len(v_der.entry_rvas),
        "shared_slot_count": shared_count,
        "overlap_ratio": round(shared_count / max(1, common_len), 3),
        "overridden_count": len(overridden),
        "overridden_slots": overridden,
        "extended_count": len(extended),
        "extended_slots": extended,
    }


def find_vmt_inheritance_candidates(tables: list[VmtTableValidation]) -> list[dict[str, Any]]:
    """Identify base/derived C++ VMT pairs sharing >= 50% of prefix slots with >= 1 override."""
    pairs: list[dict[str, Any]] = []
    for i in range(len(tables)):
        for j in range(i + 1, len(tables)):
            t1, t2 = tables[i], tables[j]
            base_t, der_t = (t1, t2) if len(t1.entry_rvas) <= len(t2.entry_rvas) else (t2, t1)
            n = len(base_t.entry_rvas)
            if n < 4:
                continue
            shared = sum(1 for k in range(n) if base_t.entry_rvas[k] == der_t.entry_rvas[k])
            diff_n = n - shared
            ratio = shared / n
            if ratio >= 0.5 and (diff_n >= 1 or len(der_t.entry_rvas) > n):
                pairs.append({
                    "base_table_rva": f"0x{base_t.table_rva:X}",
                    "base_slots": n,
                    "derived_table_rva": f"0x{der_t.table_rva:X}",
                    "derived_slots": len(der_t.entry_rvas),
                    "shared_slots": shared,
                    "overridden_slots": diff_n,
                    "overlap_ratio": round(ratio, 3),
                })
    pairs.sort(key=lambda p: (-p["overlap_ratio"], -p["shared_slots"]))
    return pairs[:16]


def scan_mfc_message_maps(
    image: core.MemoryImage,
    sample: core.Sample,
    eff_base: int,
    *,
    discovered_vmts: list[VmtTableValidation] | None = None,
    max_maps: int = 24,
) -> list[dict[str, Any]]:
    """Scan `.rdata`/`.data` for MSVC MFC `AFX_MSGMAP` + `AFX_MSGMAP_ENTRY` UI command/event tables."""
    is_x64 = sample.arch == core.Arch.X64
    ptr_sz = 8 if is_x64 else 4
    entry_sz = 32 if is_x64 else 24
    entry_fmt = "<IIIIQQ" if is_x64 else "<IIIIII"
    zero_sentinel = b"\x00" * entry_sz

    # Build quick lookup `msgmap_va -> vmt_rva` from VMT methods that return a constant `AFX_MSGMAP*`
    msgmap_va_to_vmt: dict[int, int] = {}
    for vt in discovered_vmts or []:
        for m_rva in vt.entry_rvas[:24]:
            cb = image.read(m_rva, 16) or b""
            # x86 `B8 <imm32> C3` (`mov eax, offset messageMap; ret`)
            if not is_x64 and len(cb) >= 6 and cb[0] == 0xB8 and cb[5] in (0xC3, 0xC2):
                m_va = struct.unpack_from("<I", cb, 1)[0]
                msgmap_va_to_vmt[m_va] = vt.table_rva
            # x64 `48 8D 05 <disp32> C3` (`lea rax, [rip + disp32]; ret`)
            elif is_x64 and len(cb) >= 8 and cb[:3] == b"\x48\x8d\x05" and cb[7] == 0xC3:
                disp = struct.unpack_from("<i", cb, 3)[0]
                msgmap_va_to_vmt[eff_base + m_rva + 7 + disp] = vt.table_rva

    valid_bases = list(dict.fromkeys([eff_base, sample.image_base]))
    data_secs = [
        s for s in sample.sections
        if s.name.lower() in (".rdata", ".data", ".rodata", "data")
    ]
    sec_views: list[tuple[core.Section, bytes]] = []
    rva_to_sec_data: list[tuple[int, int, bytes]] = []
    for s in data_secs:
        raw = core.section_bytes(image, s)[: 8 * 1024 * 1024]
        if raw and len(raw) >= entry_sz * 2:
            sec_views.append((s, raw))
            rva_to_sec_data.append((s.rva, s.rva + len(raw), raw))

    def _read_rdata(rva: int, n: int) -> bytes | None:
        for lo, hi, buf in rva_to_sec_data:
            if lo <= rva < hi:
                end_i = min(rva + n, hi)
                if end_i - rva >= entry_sz * 2:
                    return buf[rva - lo : end_i - lo]
        return None

    def _va_to_img_rva(va: int) -> tuple[int, int] | None:
        for b in valid_bases:
            if b <= va < b + sample.size_of_image:
                return va - b, b
        return None

    def _is_plausible_msg(msg: int, code: int, nid: int, last_id: int, sig: int) -> bool:
        if not (1 <= sig <= 120):
            return False
        if last_id < nid or last_id > 0xFFFF:
            return False
        if not (0x0001 <= msg <= 0x0FFF or 0x0400 <= msg <= 0xBFFF or msg == 0xC000):
            return False
        if code > 0xFFFF and code != 0xFFFFFFFF:
            return False
        return True

    maps_found: list[dict[str, Any]] = []
    seen_entries_rvas: set[int] = set()

    for sec, raw in sec_views:
        hdr_sz = ptr_sz * 2
        hdr_fmt = "<QQ" if is_x64 else "<II"
        limit = len(raw) - hdr_sz
        for off in range(0, limit + 1, ptr_sz):
            if len(maps_found) >= max_maps:
                break
            base_or_getter, lp_entries = struct.unpack_from(hdr_fmt, raw, off)
            ent_loc = _va_to_img_rva(lp_entries)
            if ent_loc is None:
                continue
            entries_rva, matched_base = ent_loc
            if entries_rva in seen_entries_rvas:
                continue
            # `base_or_getter` must be NULL (root CCmdTarget) or a plausible user-mode pointer
            if base_or_getter != 0 and not (0x00010000 <= base_or_getter < (0x7FFFFFFFFFFF if is_x64 else 0x7FFF0000)):
                continue

            # Parse consecutive `AFX_MSGMAP_ENTRY` items until zero sentinel
            ebuf = _read_rdata(entries_rva, entry_sz * 96)
            if not ebuf or len(ebuf) < entry_sz * 2:
                continue

            parsed_entries: list[dict[str, Any]] = []
            terminated_cleanly = False
            for idx_e in range(len(ebuf) // entry_sz):
                chunk = ebuf[idx_e * entry_sz : (idx_e + 1) * entry_sz]
                if chunk == zero_sentinel:
                    terminated_cleanly = idx_e >= 1
                    break
                n_msg, n_code, n_id, n_last_id, n_sig, pfn = struct.unpack_from(entry_fmt, chunk, 0)
                if not _is_plausible_msg(n_msg, n_code, n_id, n_last_id, int(n_sig)):
                    break
                pfn_loc = _va_to_img_rva(pfn)
                if pfn_loc is None:
                    break
                pfn_rva, _ = pfn_loc
                if not _is_exec_rva(sample, pfn_rva):
                    break

                vm_info = _inspect_handler_vm_bridge(image, sample, pfn_rva, matched_base)
                msg_nm = _format_wm_name(n_msg)
                code_nm = (
                    _WM_COMMAND_CODES.get(n_code, f"0x{n_code:X}")
                    if n_msg == 0x0111
                    else (f"0x{n_code:X}" if n_code else "0")
                )
                id_str = (
                    f"0x{n_id:X} ({n_id})"
                    if n_id == n_last_id and n_id > 0
                    else (f"0x{n_id:X}..0x{n_last_id:X}" if n_last_id > n_id else "0")
                )
                parsed_entries.append({
                    "index": idx_e,
                    "message": f"0x{n_msg:04X}",
                    "message_name": msg_nm,
                    "notify_code": code_nm,
                    "control_id": n_id,
                    "control_last_id": n_last_id,
                    "control_id_display": id_str,
                    "afx_sig": int(n_sig),
                    "handler_rva": f"0x{pfn_rva:X}",
                    "handler_va": f"0x{pfn:X}",
                    **vm_info,
                })

            if not terminated_cleanly or not parsed_entries:
                continue

            seen_entries_rvas.add(entries_rva)
            map_rva = sec.rva + off
            assoc_vmt = msgmap_va_to_vmt.get(matched_base + map_rva)
            # Fallback heuristic: in MSVC `.rdata`, `vftable` frequently immediately follows the zero sentinel!
            if assoc_vmt is None:
                after_sentinel_rva = entries_rva + (len(parsed_entries) + 1) * entry_sz
                for vt in discovered_vmts or []:
                    if 0 <= (vt.table_rva - after_sentinel_rva) <= 32:
                        assoc_vmt = vt.table_rva
                        break

            base_loc = _va_to_img_rva(base_or_getter)
            maps_found.append({
                "msgmap_rva": f"0x{map_rva:X}",
                "entries_rva": f"0x{entries_rva:X}",
                "base_map_or_getter": f"0x{base_loc[0]:X}" if base_loc else (f"0x{base_or_getter:X}" if base_or_getter else None),
                "associated_vmt_rva": f"0x{assoc_vmt:X}" if assoc_vmt is not None else None,
                "entry_count": len(parsed_entries),
                "vm_handler_count": sum(1 for e in parsed_entries if e["calls_vm"]),
                "entries": parsed_entries,
            })

    return maps_found


def analyze_vmt(
    pe_path: str | Path,
    image_path: str | Path | None = None,
    table_rva: int | str | None = None,
    funcs_dump_path: str | Path | None = None,
    slot_offset: int | str | None = None,
    max_entries: int = 128,
    ctx: core.AnalysisContext | None = None,
    *,
    compare_table_rva: int | str | None = None,
    include_mfc_msgmaps: bool = True,
) -> dict[str, Any]:
    """High-level VMT hybrid analyzer entry point (CLI ``vmplens vmt`` / MCP ``vmp_vmt_analyze``).

    Supports three complementary input modes:
      1. ``funcs_dump_path``: Parse a surgical dump file (``vmt_funcs.bin``) and classify all
         dumped virtual methods + reconstruct the ``__thiscall`` object field layout.
      2. ``table_rva``: Validate a candidate VMT address in ``image`` (rejecting Round 34
         false VMTs), disassemble every method entry, classify archetypes, and reconstruct
         the object layout.
      3. Discovery mode (neither ``table_rva`` nor ``funcs_dump_path`` set): Scan the binary
         for valid VMTs and analyze the top candidate(s).

    If ``slot_offset`` is provided (e.g. ``0x50``), also scans executable sections for
    ``call [reg + slot_offset]`` callsites and highlights conditional decision gates.
    """
    sample = ctx.sample if ctx is not None else core.load_sample(pe_path)
    image = ctx.image if ctx is not None else core.resolve_image(sample, image_path)
    eff_img_base = ctx.effective_base if ctx is not None else core.effective_image_base(image, sample)
    inferred_dump_base: int | None = None

    parsed_table_rva: int | None = None
    if table_rva is not None:
        raw_t = int(str(table_rva), 0) if isinstance(table_rva, str) else int(table_rva)
        if eff_img_base <= raw_t < eff_img_base + sample.size_of_image:
            parsed_table_rva = raw_t - eff_img_base
        elif sample.image_base <= raw_t < sample.image_base + sample.size_of_image:
            parsed_table_rva = raw_t - sample.image_base
        else:
            parsed_table_rva = raw_t

    parsed_slot: int | None = None
    if slot_offset is not None:
        parsed_slot = int(str(slot_offset), 0) if isinstance(slot_offset, str) else int(slot_offset)

    parsed_cmp_rva: int | None = None
    if compare_table_rva is not None and str(compare_table_rva).strip():
        raw_c = int(str(compare_table_rva).strip(), 0) if isinstance(compare_table_rva, str) else int(compare_table_rva)
        if eff_img_base <= raw_c < eff_img_base + sample.size_of_image:
            parsed_cmp_rva = raw_c - eff_img_base
        elif sample.image_base <= raw_c < sample.image_base + sample.size_of_image:
            parsed_cmp_rva = raw_c - sample.image_base
        else:
            parsed_cmp_rva = raw_c

    eff_max_entries = max(4, min(256, int(max_entries or 128)))
    methods: list[VmtMethodInfo] = []
    method_insns_for_layout: list[tuple[int, list[tuple[int, str, str, int]]]] = []
    validation_dict: dict[str, Any] | None = None
    discovered_tables: list[dict[str, Any]] = []
    disc_objs: list[VmtTableValidation] = []

    # Mode 1: Surgical dump file (`vmt_funcs.bin`)
    if funcs_dump_path is not None:
        entries = parse_funcs_dump(funcs_dump_path)
        inferred_dump_base = infer_funcs_dump_base(entries, sample, image=image)
        for idx, va, code_bytes in entries[:eff_max_entries]:
            insns = _disasm_method_bytes(code_bytes, va, sample.arch)
            m_info = classify_vmt_method(
                insns, index=idx, va=va, sample=sample, base_va=inferred_dump_base
            )
            methods.append(m_info)
            method_insns_for_layout.append((idx, insns))

    # Mode 2: Explicit `table_rva`
    if parsed_table_rva is not None:
        verdict = validate_vmt_table(image, sample, parsed_table_rva, max_entries=eff_max_entries)
        validation_dict = verdict.to_dict()
        if verdict.is_valid:
            disc_objs.append(verdict)
        if verdict.is_valid and not methods:
            for idx, (va, rva) in enumerate(zip(verdict.entry_vas, verdict.entry_rvas)):
                code_bytes = image.read(rva, 128) or b""
                insns = _disasm_method_bytes(code_bytes, va, sample.arch)
                m_info = classify_vmt_method(
                    insns, index=idx, va=va, sample=sample, base_va=eff_img_base
                )
                methods.append(m_info)
                method_insns_for_layout.append((idx, insns))

    # Mode 3: Auto-discover VMTs if neither table_rva nor funcs_dump_path produced methods
    if parsed_table_rva is None and funcs_dump_path is None:
        disc_objs = discover_vmts(image, sample, min_entries=4, max_tables=16)
        discovered_tables = [d.to_dict() for d in disc_objs]
        if disc_objs:
            top = disc_objs[0]
            validation_dict = top.to_dict()
            for idx, (va, rva) in enumerate(zip(top.entry_vas[:eff_max_entries], top.entry_rvas[:eff_max_entries])):
                code_bytes = image.read(rva, 128) or b""
                insns = _disasm_method_bytes(code_bytes, va, sample.arch)
                m_info = classify_vmt_method(
                    insns, index=idx, va=va, sample=sample, base_va=eff_img_base
                )
                methods.append(m_info)
                method_insns_for_layout.append((idx, insns))

    object_layout = reconstruct_object_layout(method_insns_for_layout, sample.arch)

    callsites: list[VmtCallsite] = []
    if parsed_slot is not None:
        callsites = find_vmt_callsites(image, sample, slot_offset=parsed_slot, max_results=100)

    archetype_counts: dict[str, int] = {}
    for m in methods:
        archetype_counts[m.archetype] = archetype_counts.get(m.archetype, 0) + 1

    inheritance_candidates = find_vmt_inheritance_candidates(disc_objs) if len(disc_objs) >= 2 else []
    table_diff: dict[str, Any] | None = None
    if parsed_cmp_rva is not None:
        anchor_rva = parsed_table_rva if parsed_table_rva is not None else (disc_objs[0].table_rva if disc_objs else None)
        if anchor_rva is not None:
            table_diff = diff_vmt_tables(image, sample, anchor_rva, parsed_cmp_rva, eff_img_base, max_entries=eff_max_entries)
    elif inheritance_candidates and parsed_table_rva is None and funcs_dump_path is None:
        top_pair = inheritance_candidates[0]
        table_diff = diff_vmt_tables(
            image,
            sample,
            int(top_pair["base_table_rva"], 16),
            int(top_pair["derived_table_rva"], 16),
            eff_img_base,
            max_entries=eff_max_entries,
        )

    mfc_vmts = list(disc_objs) if disc_objs else (discover_vmts(image, sample, max_tables=16) if include_mfc_msgmaps else [])
    if include_mfc_msgmaps:
        known_vmt_rvas = {vt.table_rva for vt in mfc_vmts}
        for explicit_rva in (parsed_table_rva, parsed_cmp_rva):
            if explicit_rva is not None and explicit_rva not in known_vmt_rvas:
                v_exp = validate_vmt_table(image, sample, explicit_rva, max_entries=eff_max_entries, min_entries=2)
                if v_exp.is_valid:
                    mfc_vmts.insert(0, v_exp)
                    known_vmt_rvas.add(explicit_rva)
    mfc_message_maps = (
        scan_mfc_message_maps(image, sample, eff_img_base, discovered_vmts=mfc_vmts)
        if include_mfc_msgmaps
        else []
    )

    return {
        "sample": str(sample.path),
        "arch": sample.arch.value,
        "image_base": f"0x{sample.image_base:X}",
        "effective_image_base": f"0x{eff_img_base:X}",
        "inferred_dump_base": f"0x{inferred_dump_base:X}" if inferred_dump_base is not None else None,
        "validation": validation_dict,
        "discovered_tables": discovered_tables,
        "inheritance_candidates": inheritance_candidates,
        "table_diff": table_diff,
        "mfc_message_maps": mfc_message_maps,
        "method_count": len(methods),
        "archetype_counts": archetype_counts,
        "methods": [m.to_dict() for m in methods],
        "object_layout": [f.to_dict() for f in object_layout],
        "callsites": [c.to_dict() for c in callsites],
        "conditional_decision_callsites": [
            c.to_dict() for c in callsites if c.is_conditional_decision
        ],
    }
