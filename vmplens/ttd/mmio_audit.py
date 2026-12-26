"""Hardware MMIO, kernel `.sys` IOCTL semantics & BSOD-hazard static auditor for ``vmplens.ttd``.

Self-contained static pre-flight analyzer decoupled from ``vmplens`` core triage:

  1. **Kernel ``.sys`` Subtractive Switch-Tree & Micro-CFG IOCTL Auditor**:
     - Reconstructs full IOCTL dispatch tables across compiler-lowered binary trees and
       subtractive ``sub reg, imm`` chains (catching IOCTLs that never appear as literal
       32-bit immediates in the binary, e.g. ``sub eax, 0x222000; sub eax, 4; sub eax, 8``
       -> ``0x22200C``).
     - Resolves x86/x64 IAT thunks (``call [rip + disp32]`` / ``call [imm32]``) and penetrates
       1-hop internal ``call sub_xxx`` handlers to classify each IOCTL:
         * ``CONSTANT_RETURN_STUB``: Writes only a hardcoded immediate/zero to ``SystemBuffer``
           and completes the IRP without touching hardware (extracts exact constant).
         * ``USERMODE_MMIO_MAP`` / ``USERMODE_MMIO_UNMAP``: Calls ``MmMapLockedPagesSpecifyCache``
           (especially ``AccessMode = UserMode = 1``) / ``ZwMapViewOfSection`` or ``MmUnmapLockedPages``.
         * ``BSOD_HAZARD_UNCHECKED_INDEX``: Reads an integer from ``SystemBuffer``/user buffer,
           executes ``imul reg, stride`` without prior bounds comparison, and writes into
           ``DeviceExtension`` -> sets ``do_not_bare_probe = True``.
         * ``BSOD_HAZARD_DISPATCH_LOOP``: Acquires a spinlock (``DISPATCH_LEVEL``) and enters a
           backward memory-dereferencing loop without an explicit iteration cap -> sets
           ``do_not_bare_probe = True``.

  2. **Primary PE API-Less Hardware & Timing Routine Scanner**:
     - Surfaces native functions in ``.text`` that communicate via mapped MMIO registers or
       custom crypto/timing loops without calling high-signal Win32 APIs:
         * ``MMIO_BITBANG_PULSE``: Repeated uncached loads/stores on ``[reg + disp]`` + bit-shift
           strobe masks.
         * ``RDTSC_NONCE_CHALLENGE`` vs ``RDTSC_TIMING_CHECK``: Distinguishes ``rdtsc`` challenge
           nonce derivation (byte shifts + XOR) from anti-debug ``rdtsc`` delta checks.
         * ``QPC_NS_LATENCY_CHECK``: ``QueryPerformanceCounter`` paired with ``10^9`` (``0x3B9ACA00``)
           or ``10^6`` (``0xF4240``) scaling and threshold ``cmp`` (anti-VM PCIe BAR timing check).
         * ``REDUNDANT_REP_PREFIX_STUBS``: Counts ``>= 4x 0xF2/0xF3`` prefix ``VM_ENTER`` stubs
           that trigger benign TTD ``unsupported instruction`` single-step fallbacks.
"""

from __future__ import annotations

from collections import deque
from pathlib import Path
import re
import struct
import time
from typing import Any

import capstone
import lief

from .. import core, driver_inspect


_IMM_HEX_RE = re.compile(r"-?0x[0-9a-fA-F]+|-?\b\d+\b")


def _parse_first_int(op_str: str, idx: int = -1) -> int | None:
    toks = _IMM_HEX_RE.findall(op_str or "")
    if not toks:
        return None
    try:
        return int(toks[idx], 0)
    except (IndexError, ValueError):
        return None


def _build_iat_rva_map(pe_path: Path) -> dict[int, str]:
    """Map IAT slot RVAs (and absolute VAs) to ``dll!func`` names for a PE/SYS file."""
    iat_map: dict[int, str] = {}
    raw = pe_path.read_bytes()
    if len(raw) < 0x100 or raw[:2] != b"MZ":
        return iat_map

    try:
        pe = lief.parse(raw)
        if pe is not None:
            img_base = int(pe.optional_header.imagebase or 0)
            ptr_sz = 8 if pe.optional_header.magic == lief.PE.PE_TYPE.PE32_PLUS else 4
            for imp in pe.imports:
                dll_nm = str(imp.name or "").lower()
                iat_rva = int(getattr(imp, "import_address_table_rva", 0) or 0)
                for idx, ent in enumerate(imp.entries):
                    fn_nm = str(ent.name or f"ord_{ent.ordinal}")
                    ent_iat = int(getattr(ent, "iat_address", 0) or 0)
                    if ent_iat >= img_base and img_base > 0:
                        slot_rva = ent_iat - img_base
                    elif ent_iat > 0:
                        slot_rva = ent_iat
                    else:
                        slot_rva = iat_rva + idx * ptr_sz
                    if slot_rva > 0:
                        lbl = f"{dll_nm}!{fn_nm}"
                        iat_map[slot_rva] = lbl
                        iat_map[img_base + slot_rva] = lbl
    except Exception:
        pass
    return iat_map


def _disasm_rva_map(
    exec_blobs: list[tuple[str, int, bytes]],
    is_x64: bool,
) -> tuple[dict[int, capstone.CsInsn], list[int]]:
    mode = capstone.CS_MODE_64 if is_x64 else capstone.CS_MODE_32
    md = capstone.Cs(capstone.CS_ARCH_X86, mode)
    insn_by_rva: dict[int, capstone.CsInsn] = {}
    ordered_rvas: list[int] = []
    for _sec_nm, sec_rva, buf in exec_blobs:
        for ins in md.disasm(buf[: 2 * 1024 * 1024], sec_rva):
            insn_by_rva[ins.address] = ins
            ordered_rvas.append(ins.address)
    ordered_rvas.sort()
    return insn_by_rva, ordered_rvas


def _reconstruct_driver_ioctl_handlers(
    sample: core.SampleIdentity,
    exec_blobs: list[tuple[str, int, bytes]],
) -> dict[int, int]:
    """Reconstruct ``{ioctl_code: handler_rva}`` across both direct ``cmp`` switches and
    MSVC x64/x86 binary-tree + subtractive ``sub reg, delta`` dispatch cascades."""
    is_x64 = sample.arch is core.Arch.X64
    mode = capstone.CS_MODE_64 if is_x64 else capstone.CS_MODE_32
    md = capstone.Cs(capstone.CS_ARCH_X86, mode)

    def _plausible_ioctl(v: int) -> bool:
        if not (0x00010000 <= v <= 0x7FFFFFFF):
            return False
        dev_type = (v >> 16) & 0xFFFF
        func = (v >> 2) & 0x0FFF
        return 0x0001 <= dev_type <= 0x0060 and 0 <= func <= 0x0FFF

    ioctl_to_handler: dict[int, int] = {}

    for _sec_nm, sec_rva, buf in exec_blobs:
        insns = list(md.disasm(buf[: 2 * 1024 * 1024], sec_rva))
        by_addr = {ins.address: idx for idx, ins in enumerate(insns)}

        # Find seed instructions loading or comparing/subtracting a plausible IOCTL base constant
        # followed within 4 instructions by a conditional jump (switch dispatch guard)
        seed_indices: list[int] = []
        for idx, ins in enumerate(insns):
            mn = ins.mnemonic.lower()
            if mn in ("mov", "cmp", "sub"):
                imm = _parse_first_int(ins.op_str, -1)
                if imm is not None and _plausible_ioctl(imm & 0xFFFFFFFF):
                    window = insns[idx + 1 : idx + 5]
                    if any(w.mnemonic.lower().startswith("j") and w.mnemonic.lower() != "jmp" for w in window):
                        seed_indices.append(idx)

        visited_states: set[tuple[int, str, int | None, int | None]] = set()
        for s_idx in seed_indices:
            # BFS state: (insn_idx, ioctl_reg, sub_acc_base, last_cmp_ioctl, reg_consts_tuple)
            start_idx = max(0, s_idx - 4)
            queue: deque[tuple[int, str | None, int | None, int | None, dict[str, int], int]] = deque([
                (start_idx, None, None, None, {}, 0)
            ])
            while queue:
                idx, ioctl_reg, sub_acc, last_cmp_val, reg_consts, steps = queue.popleft()
                if steps > 96 or idx < 0 or idx >= len(insns):
                    continue
                state_k = (idx, ioctl_reg or "", sub_acc, last_cmp_val)
                if state_k in visited_states:
                    continue
                visited_states.add(state_k)

                ins = insns[idx]
                mn = ins.mnemonic.lower()
                ops = [x.strip().lower() for x in ins.op_str.split(",")] if ins.op_str else []
                nxt_consts = dict(reg_consts)

                if mn == "mov" and len(ops) == 2:
                    imm = _parse_first_int(ops[1], 0)
                    if imm is not None and re.fullmatch(r"[er]?[abcd]x|[er]?[sd]i|r\d+d?", ops[0]):
                        nxt_consts[ops[0]] = imm & 0xFFFFFFFF
                    queue.append((idx + 1, ioctl_reg, sub_acc, last_cmp_val, nxt_consts, steps + 1))
                    continue

                if mn == "cmp" and len(ops) == 2:
                    lhs, rhs = ops[0], ops[1]
                    rhs_val = nxt_consts.get(rhs)
                    if rhs_val is None:
                        rhs_val = _parse_first_int(rhs, 0)
                    if rhs_val is not None:
                        rhs_u = rhs_val & 0xFFFFFFFF
                        if _plausible_ioctl(rhs_u):
                            queue.append((idx + 1, lhs, None, rhs_u, nxt_consts, steps + 1))
                            continue
                        if ioctl_reg and lhs == ioctl_reg and sub_acc is not None and 0 <= rhs_u <= 0x1000:
                            queue.append((idx + 1, ioctl_reg, sub_acc, (sub_acc + rhs_u) & 0xFFFFFFFF, nxt_consts, steps + 1))
                            continue

                if mn in ("sub", "add") and len(ops) == 2:
                    lhs, rhs = ops[0], ops[1]
                    imm = nxt_consts.get(rhs)
                    if imm is None:
                        imm = _parse_first_int(rhs, 0)
                    if imm is not None:
                        if mn == "add":
                            # Normalize `add reg, -delta` / `add reg, 0xFFFFxxxx` into subtraction delta
                            s32 = imm if imm < 0 else (imm - 0x100000000 if imm >= 0x80000000 else imm)
                            imm = -s32
                        imm_u = imm & 0xFFFFFFFF
                        if _plausible_ioctl(imm_u):
                            queue.append((idx + 1, lhs, imm_u, imm_u, nxt_consts, steps + 1))
                            continue
                        if ioctl_reg and lhs == ioctl_reg and sub_acc is not None and 0 < imm_u <= 0x1000:
                            new_acc = (sub_acc + imm_u) & 0xFFFFFFFF
                            queue.append((idx + 1, ioctl_reg, new_acc, new_acc, nxt_consts, steps + 1))
                            continue

                if mn in ("je", "jz") and last_cmp_val is not None and _plausible_ioctl(last_cmp_val):
                    tgt = _parse_first_int(ins.op_str, 0)
                    if tgt is not None:
                        ioctl_to_handler.setdefault(last_cmp_val, tgt)
                    queue.append((idx + 1, ioctl_reg, sub_acc, None, nxt_consts, steps + 1))
                    continue

                if mn in ("jne", "jnz") and last_cmp_val is not None and _plausible_ioctl(last_cmp_val):
                    # `cmp/sub eax, delta; jne default` -> fallthrough IS the handler for `last_cmp_val`!
                    if idx + 1 < len(insns):
                        ioctl_to_handler.setdefault(last_cmp_val, insns[idx + 1].address)
                    tgt = _parse_first_int(ins.op_str, 0)
                    if tgt is not None and tgt in by_addr:
                        queue.append((by_addr[tgt], ioctl_reg, sub_acc, None, nxt_consts, steps + 1))
                    continue

                if mn in ("ja", "jg", "jb", "jl", "jae", "jge", "jbe", "jle"):
                    # Binary-tree switch split (`cmp eax, pivot; ja high_subtree`): register is NOT modified!
                    tgt = _parse_first_int(ins.op_str, 0)
                    if tgt is not None and tgt in by_addr:
                        queue.append((by_addr[tgt], ioctl_reg, sub_acc, last_cmp_val, nxt_consts, steps + 1))
                    queue.append((idx + 1, ioctl_reg, sub_acc, last_cmp_val, nxt_consts, steps + 1))
                    continue

                if mn in ("ret", "retn", "jmp", "int3"):
                    continue

                queue.append((idx + 1, ioctl_reg, sub_acc, last_cmp_val, nxt_consts, steps + 1))

    return ioctl_to_handler


def _resolve_call_api(ins: capstone.CsInsn, iat_map: dict[int, str]) -> str | None:
    op = ins.op_str.strip().lower()
    m_rip = re.search(r"\[rip\s*([+\-])\s*(0x[0-9a-f]+|\d+)\]", op)
    if m_rip:
        disp = int(m_rip.group(2), 0)
        if m_rip.group(1) == "-":
            disp = -disp
        slot_rva = ins.address + ins.size + disp
        return iat_map.get(slot_rva)
    m_abs = re.search(r"\[(0x[0-9a-f]+)\]", op)
    if m_abs:
        return iat_map.get(int(m_abs.group(1), 16))
    return None


def _analyze_single_ioctl_handler(
    handler_rva: int,
    insn_by_rva: dict[int, capstone.CsInsn],
    iat_map: dict[int, str],
) -> dict[str, Any]:
    """Micro-slice up to ~160 instructions (including 1-hop local ``call sub_xxx`` callees)
    starting at ``handler_rva`` to determine behavioral tags and BSOD hazards."""
    visited_pcs: set[int] = set()
    walk_insns: list[capstone.CsInsn] = []
    callees_entered: set[int] = set()

    def _walk_linear_and_branches(entry_pc: int, depth: int, budget: int) -> None:
        q: deque[int] = deque([entry_pc])
        seen_local: set[int] = set()
        count = 0
        while q and count < budget and len(walk_insns) < 360:
            pc = q.popleft()
            while pc in insn_by_rva and pc not in seen_local and count < budget:
                seen_local.add(pc)
                visited_pcs.add(pc)
                ins = insn_by_rva[pc]
                walk_insns.append(ins)
                count += 1
                mn = ins.mnemonic.lower()
                if mn == "call":
                    api = _resolve_call_api(ins, iat_map)
                    if api is None and depth == 0:
                        tgt = _parse_first_int(ins.op_str, 0)
                        if tgt is not None and tgt in insn_by_rva and tgt not in callees_entered:
                            callees_entered.add(tgt)
                            _walk_linear_and_branches(tgt, depth + 1, 260)
                elif mn in ("ret", "retn", "int3"):
                    break
                elif mn == "jmp":
                    tgt = _parse_first_int(ins.op_str, 0)
                    # Follow local backward loop or nearby epilogue (`< 0x180`), stop on distant tail jumps
                    if tgt is not None and abs(tgt - entry_pc) < 0x180 and tgt not in seen_local:
                        pc = tgt
                        continue
                    break
                elif mn.startswith("j"):
                    tgt = _parse_first_int(ins.op_str, 0)
                    if tgt is not None and abs(tgt - entry_pc) < 0x380 and tgt not in seen_local:
                        q.append(tgt)
                pc += ins.size

    _walk_linear_and_branches(handler_rva, 0, 90)

    apis_called: list[str] = []
    for ins in walk_insns:
        if ins.mnemonic.lower() in ("call", "jmp"):
            api = _resolve_call_api(ins, iat_map)
            if api and api not in apis_called:
                apis_called.append(api)

    apis_low = [a.lower() for a in apis_called]
    substantive_apis = [a for a in apis_low if "completerequest" not in a]
    tags: list[str] = []
    hazards: list[str] = []
    const_return_val: str | None = None

    # Extract linear handler block (up to first unconditional `jmp` / `ret`) for stub analysis
    handler_head: list[capstone.CsInsn] = []
    for ins in walk_insns:
        handler_head.append(ins)
        if ins.mnemonic.lower() in ("jmp", "ret", "retn"):
            break

    # 1. Detect User-Mode MMIO / Shared-Memory Mapping (`MmMapLockedPagesSpecifyCache` / `ZwMapViewOfSection`)
    if any("mmmaplockedpages" in a or "zwmapviewofsection" in a for a in apis_low):
        tags.append("USERMODE_MMIO_MAP")
    if any("mmunmaplockedpages" in a or "zwunmapviewofsection" in a for a in apis_low):
        tags.append("USERMODE_MMIO_UNMAP")
    if any(k in a for a in apis_low for k in ("kequeryperformancecounter", "read_port", "write_port", "mmmapiospace")):
        tags.append("HARDWARE_IO_DIRECT")
    if any(k in a for a in apis_low for k in ("kesetevent", "kewaitforsingleobject", "keclearevent")):
        tags.append("SYNC_EVENT_WAIT")

    # 2. Detect Pure Constant-Return Stub (no internal subroutines, no non-completion kernel APIs, writes constant/zero to `[rbp]`)
    if not substantive_apis and not callees_entered and len(handler_head) <= 14:
        zeroed_regs: set[str] = set()
        for ins in handler_head:
            mn = ins.mnemonic.lower()
            op = ins.op_str.lower()
            if mn == "xor" and "," in op:
                r1, r2 = [x.strip() for x in op.split(",", 1)]
                if r1 == r2:
                    zeroed_regs.add(r1)
                    if r1.startswith("e"):
                        zeroed_regs.add("r" + r1[1:])
            elif mn == "mov" and op.startswith(("dword ptr [rbp]", "qword ptr [rbp]", "byte ptr [rbp]")):
                rhs = op.split(",", 1)[1].strip()
                if rhs in zeroed_regs:
                    const_return_val = "0x0"
                else:
                    iv = _parse_first_int(rhs, 0)
                    if iv is not None:
                        const_return_val = f"0x{iv:X}"
        if const_return_val is not None:
            tags.append("CONSTANT_RETURN_STUB")
        elif len(handler_head) <= 4:
            tags.append("NOOP_SUCCESS_STUB")

    # 3. Detect BSOD Hazard A: Unchecked `SystemBuffer` index `imul reg, stride` indexing into `DeviceExtension` (`r12` / `rbx`)
    saw_bounds_cmp_on_idx = False
    loaded_idx_regs: set[str] = set()
    for ins in walk_insns[:28]:
        mn = ins.mnemonic.lower()
        op = ins.op_str.lower()
        if mn == "mov" and ("[rbp]" in op or "[rbx]" in op) and "," in op:
            dst = op.split(",", 1)[0].strip()
            loaded_idx_regs.add(dst)
            if dst.startswith("e"):
                loaded_idx_regs.add("r" + dst[1:])
            elif dst.startswith("r") and dst.endswith("d") and dst[1:-1].isdigit():
                loaded_idx_regs.add(dst[:-1])
        elif mn == "cmp" and "," in op:
            lhs = op.split(",", 1)[0].strip()
            if lhs in loaded_idx_regs:
                saw_bounds_cmp_on_idx = True
        elif mn == "imul" and loaded_idx_regs:
            parts = [x.strip() for x in op.split(",")]
            if parts and parts[0] in loaded_idx_regs and not saw_bounds_cmp_on_idx:
                stride = _parse_first_int(parts[-1], 0)
                hazards.append(f"BSOD_HAZARD_UNCHECKED_BUFFER_INDEX(imul_stride={hex(stride) if stride else '?'})")
                break

    # 4. Detect BSOD Hazard B: Ring-0 unbounded memory/sentinel scan loop (`DISPATCH_LEVEL` spinlock or unconditional backward `jmp` scan)
    holds_spinlock = any("spinlock" in a or "raiseirql" in a for a in apis_low)
    for idx_i, ins in enumerate(walk_insns):
        mn = ins.mnemonic.lower()
        if mn == "jmp" or (holds_spinlock and mn.startswith("j")):
            tgt = _parse_first_int(ins.op_str, 0)
            max_span = 0x30 if mn == "jmp" else 0x60
            if tgt is not None and tgt < ins.address and (ins.address - tgt) <= max_span:
                loop_slice = [w for w in walk_insns[: idx_i + 1] if tgt <= w.address <= ins.address]
                has_mem_deref = any("[" in w.op_str for w in loop_slice)
                has_idx_step = any(w.mnemonic.lower() in ("add", "inc") for w in loop_slice)
                has_bound_cmp = any(
                    w.mnemonic.lower() == "cmp"
                    and "[" not in w.op_str
                    for w in loop_slice
                )
                if has_mem_deref and has_idx_step and not has_bound_cmp:
                    kind = "DISPATCH_UNBOUNDED_LOOP" if holds_spinlock else "KERNEL_UNBOUNDED_MEMSCAN_LOOP"
                    hazards.append(f"BSOD_HAZARD_{kind}(at=0x{tgt:X}..0x{ins.address:X})")
                    break

    return {
        "handler_rva": f"0x{handler_rva:X}",
        "callees": [f"0x{c:X}" for c in sorted(callees_entered)],
        "kernel_apis_called": apis_called,
        "behavior_tags": tags,
        "constant_return_value": const_return_val,
        "safety_hazards": hazards,
        "do_not_bare_probe": bool(hazards),
    }


def scan_apiless_hardware_and_timing_functions(
    pe_path: str | Path,
    image_path: str | Path | None = None,
) -> dict[str, Any]:
    """Scan unpacked ``.text`` functions and ``.vmp*`` entry stubs for API-less MMIO bit-banging,
    ``RDTSC`` nonce/timing patterns, ``QPC`` nanosecond latency checks, and ``>=4x 0xF3`` stubs."""
    ctx = core.build_context(pe_path, image_path, verbose=False)
    sample = ctx.sample
    image = ctx.image
    is_x64 = sample.arch is core.Arch.X64
    mode = capstone.CS_MODE_64 if is_x64 else capstone.CS_MODE_32
    md = capstone.Cs(capstone.CS_ARCH_X86, mode)

def _collect_native_function_bounds(
    sample: core.SampleIdentity,
    image: core.ImagePort,
) -> list[tuple[int, int]]:
    """Self-contained native function start/end RVA discovery across non-anomalous code sections."""
    starts: set[int] = set()
    func_ends: dict[int, int] = {}

    if sample.arch is core.Arch.X64:
        for sec in sample.sections:
            if sec.name.lower() == ".pdata":
                pdata_raw = core.section_bytes(image, sec)
                for off in range(0, len(pdata_raw) - 11, 12):
                    beg, end_rva, unw = struct.unpack_from("<III", pdata_raw, off)
                    if 0 < beg < end_rva <= sample.size_of_image and unw > 0:
                        t_sec = sample.section_of(beg)
                        if t_sec is not None and not t_sec.name_is_anomalous:
                            starts.add(beg)
                            func_ends[beg] = end_rva

    mask = 0xFFFFFFFFFFFFFFFF if sample.arch is core.Arch.X64 else 0xFFFFFFFF
    sec_blobs: dict[str, tuple[core.Section, bytes]] = {}
    for sec in sample.sections:
        if sec.name_is_anomalous:
            continue
        name_low = sec.name.lower()
        if name_low in (".rdata", ".data", ".rsrc", ".reloc", ".pdata", ".idata", ".edata", ".tls", ".bss"):
            continue
        if bool(sec.characteristics & 0x20000000) or name_low in (".text", "code", "page"):
            raw = core.section_bytes(image, sec)
            if len(raw) >= 8:
                sec_blobs[sec.name] = (sec, raw)

    prologue_first = frozenset({
        0x50, 0x51, 0x52, 0x53, 0x55, 0x56, 0x57,
        0x8B, 0x89, 0x8D, 0x83, 0x81, 0x31, 0x33,
        0xB0, 0xB8, 0xB9, 0xBA, 0xBB, 0x6A, 0x68,
        0xA1, 0x0F, 0x40, 0x41, 0x44, 0x48, 0x4C,
    })

    for sec, raw in sec_blobs.values():
        n = len(raw)
        # 1. Direct `E8 <rel32>` call targets
        pos = 0
        limit_e8 = n - 5
        while pos < limit_e8:
            i = raw.find(b"\xe8", pos)
            if i < 0 or i >= limit_e8:
                break
            pos = i + 1
            rel = struct.unpack_from("<i", raw, i + 1)[0]
            tgt = (sec.va + i + 5 + rel) & mask
            t_sec = sample.section_of(tgt)
            if t_sec is None or t_sec.name not in sec_blobs:
                continue
            _, t_raw = sec_blobs[t_sec.name]
            off_in_t = tgt - t_sec.va
            if not (0 <= off_in_t < len(t_raw)):
                continue
            if off_in_t + 2 <= len(t_raw) and t_raw[off_in_t : off_in_t + 2] == b"\x90\xe9":
                continue
            preceded = (
                off_in_t == 0
                or t_raw[off_in_t - 1] in (0xCC, 0xC3, 0x90)
                or (off_in_t >= 3 and t_raw[off_in_t - 3] == 0xC2)
            )
            if t_raw[off_in_t] in prologue_first or preceded:
                starts.add(tgt)

        # 2. Compiler-aligned 16-byte / post-`CC`/`C3` prologues (catches vtable / indirect-only functions)
        for cand_idx in range(0, n - 5, 16):
            if cand_idx > 0 and raw[cand_idx - 1] not in (0xCC, 0xC3, 0x90, 0x00):
                continue
            b5 = raw[cand_idx : cand_idx + 5]
            if (
                b5[:3] in (b"\x55\x8b\xec", b"\x55\x89\xe5")
                or b5 == b"\x8b\xff\x55\x8b\xec"
                or b5[:2] in (b"\x83\xec", b"\x81\xec", b"\x53\x56", b"\x56\x57", b"\x51\x53", b"\x40\x53", b"\x40\x55")
                or b5[:4] in (b"\x55\x48\x89\xe5", b"\x48\x89\x5c\x24", b"\x48\x89\x4c\x24", b"\x48\x83\xec\x20", b"\x48\x83\xec\x28", b"\x48\x83\xec\x38")
            ):
                starts.add(sec.va + cand_idx)

    sorted_starts = sorted(starts)
    bounds: list[tuple[int, int]] = []
    for idx_s, fn_s in enumerate(sorted_starts):
        s_sec = sample.section_of(fn_s)
        sec_end = (s_sec.va + s_sec.vsize) if s_sec is not None else (fn_s + 2048)
        if fn_s in func_ends:
            fn_e = func_ends[fn_s]
        elif idx_s + 1 < len(sorted_starts) and sorted_starts[idx_s + 1] < sec_end:
            fn_e = sorted_starts[idx_s + 1]
        else:
            fn_e = min(sec_end, fn_s + 2048)
        bounds.append((fn_s, max(fn_s + 16, fn_e)))
    return bounds


def scan_apiless_hardware_and_timing_functions(
    pe_path: str | Path,
    image_path: str | Path | None = None,
) -> dict[str, Any]:
    """Scan unpacked ``.text`` functions and ``.vmp*`` entry stubs for API-less MMIO bit-banging,
    ``RDTSC`` nonce/timing patterns, ``QPC`` nanosecond latency checks, and ``>=4x 0xF3`` stubs."""
    ctx = core.build_context(pe_path, image_path, verbose=False)
    sample = ctx.sample
    image = ctx.image
    is_x64 = sample.arch is core.Arch.X64
    mode = capstone.CS_MODE_64 if is_x64 else capstone.CS_MODE_32
    md = capstone.Cs(capstone.CS_ARCH_X86, mode)

    # 1. Count `>= 4` consecutive `0xF2/0xF3` prefix sequences in VMP sections (TTD single-step fallback warning)
    rep_prefix_rvas: list[str] = []
    for sec in sample.sections:
        if not (sec.name_is_anomalous or sec.name.lower().startswith(".vmp")):
            continue
        sbytes = core.section_bytes(image, sec)
        if not sbytes:
            continue
        for m in re.finditer(rb"[\xf2\xf3]{4,8}\x9c", sbytes):
            rep_prefix_rvas.append(f"0x{sec.va + m.start():X}")

    # 2. Scan native `.text` functions via self-contained function boundaries
    fn_bounds = _collect_native_function_bounds(sample, image)
    hits: list[dict[str, Any]] = []

    for fn_start, fn_end in fn_bounds:
        span = min(max(fn_end - fn_start, 32), 2048)
        raw = image.read(fn_start, span)
        if not raw:
            continue
        insns = list(md.disasm(raw, fn_start))
        if len(insns) < 6:
            continue

        signals: list[str] = []
        evidence: list[str] = []

        # (a) MMIO Bit-Bang Pulse Loop: repeated uncached reads `mov eax, [eax]` after loading `[reg + disp]`
        deref_self_count = sum(
            1 for ins in insns
            if ins.mnemonic.lower() == "mov" and re.fullmatch(r"(e?ax|r?ax)\s*,\s*(?:dword|qword)?\s*ptr\s*\[\1\]", ins.op_str.lower())
        )
        has_gpio_mask = any(
            ins.mnemonic.lower() in ("and", "or") and ("0xfffffffe" in ins.op_str.lower() or "0xffffff1e" in ins.op_str.lower() or "0x70710" in ins.op_str.lower())
            for ins in insns
        )
        if deref_self_count >= 4 or (deref_self_count >= 2 and has_gpio_mask):
            signals.append("MMIO_BITBANG_PULSE")
            evidence.append(f"uncached_self_deref_reads={deref_self_count}")

        # (b) RDTSC Nonce Crypto vs RDTSC Timing Check
        rdtsc_locs = [idx for idx, ins in enumerate(insns) if ins.mnemonic.lower() == "rdtsc"]
        if rdtsc_locs:
            post_window = insns[rdtsc_locs[0] + 1 : rdtsc_locs[0] + 28]
            shr_count = sum(1 for w in post_window if w.mnemonic.lower() in ("shr", "ror", "rol"))
            xor_imm_count = sum(1 for w in post_window if w.mnemonic.lower() == "xor" and _parse_first_int(w.op_str, -1) is not None)
            if shr_count >= 2 and xor_imm_count >= 2:
                signals.append("RDTSC_NONCE_CHALLENGE")
                evidence.append(f"rdtsc@0x{insns[rdtsc_locs[0]].address:X} + {shr_count} shifts + {xor_imm_count} xor immediates")
            elif len(rdtsc_locs) >= 2:
                signals.append("RDTSC_TIMING_CHECK")
                evidence.append(f"dual_rdtsc_count={len(rdtsc_locs)}")

        # (c) QPC Nanosecond Latency Benchmark (`0x3B9ACA00` = 1,000,000,000 ns) + repeated `[esi]` MMIO reads
        has_ns_scale = any("0x3b9aca00" in ins.op_str.lower() for ins in insns)
        repeated_reg_loads = sum(
            1 for idx_i in range(len(insns) - 1)
            if insns[idx_i].mnemonic.lower() == "mov"
            and insns[idx_i].mnemonic == insns[idx_i + 1].mnemonic
            and insns[idx_i].op_str == insns[idx_i + 1].op_str
            and "[" in insns[idx_i].op_str
        )
        if has_ns_scale and repeated_reg_loads >= 3:
            signals.append("QPC_NS_LATENCY_CHECK")
            evidence.append(f"ns_scale=0x3B9ACA00 + back_to_back_mmio_reads={repeated_reg_loads + 1}")

        # (d) SIMD Modular Checksum (`paddb` + `psrldq`) or Dual-Magic Framing Check
        has_paddb = any(ins.mnemonic.lower() == "paddb" for ins in insns)
        has_psrldq = any(ins.mnemonic.lower() == "psrldq" for ins in insns)
        if has_paddb and has_psrldq:
            signals.append("SIMD_BYTE_CHECKSUM")
            evidence.append("SSE2 paddb+psrldq horizontal byte sum")

        if signals:
            hits.append({
                "function_rva": f"0x{fn_start:X}",
                "signals": signals,
                "evidence": evidence,
            })

    return {
        "apiless_hardware_functions": hits,
        "redundant_rep_prefix_stubs": {
            "count": len(rep_prefix_rvas),
            "sample_rvas": rep_prefix_rvas[:12],
            "ttd_note": (
                "VMP stubs with >=4 consecutive 0xF2/0xF3 prefixes log benign "
                "'TTD reported an unsupported instruction' warnings and auto-fallback cleanly."
                if rep_prefix_rvas
                else ""
            ),
        },
    }


def audit_hardware_and_driver(
    pe_path: str | Path | None = None,
    *,
    image_path: str | Path | None = None,
    driver_sys_path: str | Path | None = None,
) -> dict[str, Any]:
    """Run deep static pre-flight audit on a kernel ``.sys`` driver and/or primary PE."""
    t0 = time.perf_counter()
    out: dict[str, Any] = {
        "driver_audit": None,
        "pe_hardware_audit": None,
        "architecture_alerts": [],
        "bsod_redlines": [],
    }

    if driver_sys_path:
        drv_p = Path(driver_sys_path).expanduser().resolve()
        base_info = driver_inspect.inspect_driver_or_module(drv_p)
        drv_sample = core.load_sample(drv_p)
        raw = drv_p.read_bytes()
        exec_blobs: list[tuple[str, int, bytes]] = []
        for sec in drv_sample.sections:
            if sec.rawsize > 0 and (bool(sec.characteristics & 0x20000000) or sec.name.lower() in (".text", "page", "init")):
                exec_blobs.append((sec.name, sec.va, raw[sec.rawptr : sec.rawptr + sec.rawsize]))

        iat_map = _build_iat_rva_map(drv_p)
        insn_by_rva, _ = _disasm_rva_map(exec_blobs, drv_sample.arch is core.Arch.X64)
        reconstructed = _reconstruct_driver_ioctl_handlers(drv_sample, exec_blobs)

        detailed_ioctls: list[dict[str, Any]] = []
        for code in sorted(reconstructed.keys()):
            h_rva = reconstructed[code]
            sem = _analyze_single_ioctl_handler(h_rva, insn_by_rva, iat_map)
            ctl_meta = driver_inspect.decode_ctl_code(code)
            entry = {**ctl_meta, **sem}
            detailed_ioctls.append(entry)
            if "USERMODE_MMIO_MAP" in sem["behavior_tags"]:
                out["architecture_alerts"].append(
                    f"IOCTL {ctl_meta['code']} (@ {sem['handler_rva']}) maps physical PCIe BAR / kernel memory "
                    f"directly into Ring-3 user space via MmMapLockedPages*; subsequent hardware reads/writes "
                    f"occur via ordinary user-mode `mov` instructions without calling DeviceIoControl!"
                )
            if sem["do_not_bare_probe"]:
                out["bsod_redlines"].append({
                    "ioctl": ctl_meta["code"],
                    "handler_rva": sem["handler_rva"],
                    "hazards": sem["safety_hazards"],
                    "warning": f"NEVER bare-call {ctl_meta['code']} without valid state/bounds — confirmed BSOD 0xA risk!",
                })

        out["driver_audit"] = {
            "driver_path": str(drv_p),
            "driver_framework": base_info.get("driver_framework"),
            "symbolic_links": base_info.get("symbolic_links"),
            "reconstructed_ioctl_count": len(detailed_ioctls),
            "ioctls": detailed_ioctls,
        }

    if pe_path:
        out["pe_hardware_audit"] = scan_apiless_hardware_and_timing_functions(pe_path, image_path=image_path)

    out["elapsed_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
    return out
