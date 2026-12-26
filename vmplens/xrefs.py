"""Whole-binary bidirectional cross-reference graph (Phase 2 O7 + v1.1 P0).

Connects unpacked native functions (and C++ VMT virtual methods) to:
  1. Decrypted VMProtect IAT relocation stubs (``CALL_STUB``, ``PREFIX_SPLIT_CALL_STUB``,
     ``TAIL_JMP_STUB``, ``DATA_MOV_STUB``, and ``PRE_LOADER_*``) AND standard native
     ``FF 15`` / ``FF 25`` IAT calls/thunks, with full symbol + MSVC C++ demangled names
     from ``namer.SymbolAuthority``.
  2. Virtualized function transitions (``push <imm32_key>; call/jmp <VM_ENTER>`` and WOW64
     ``0x33:`` Heaven's Gate sub-VM bridges), including 1-to-3 hop back-propagation across
     ``.text -> wrapper -> .vmp0`` forwarding thunks.
  3. Native function-to-function call graph (``callees`` / ``callers``), materialised ASCII
     & UTF-16LE string references, and Win32 IOCTL ``CTL_CODE`` constants.

Supports fast regex filtering via ``query`` across API names, demangled C++ signatures,
DLL names, strings, IOCTL hex constants, VMT method labels, and hex RVAs.
"""

from __future__ import annotations

from bisect import bisect_right
from collections import defaultdict
from pathlib import Path
import re
import struct
from typing import Any

from . import core, namer, semantics, vmt


_CALLEE_FIRST_BYTES = frozenset({
    0x50, 0x51, 0x52, 0x53, 0x55, 0x56, 0x57,  # push reg
    0x8B, 0x89, 0x8D,                          # mov / lea
    0x83, 0x81,                                # sub/add/cmp reg, imm
    0x31, 0x33,                                # xor reg, reg
    0xB0, 0xB8, 0xB9, 0xBA, 0xBB,              # mov reg, imm
    0x6A, 0x68,                                # push imm8 / imm32
    0xE8, 0xE9, 0xEB,                          # call / jmp / jmp short
    0xFF,                                      # jmp/call [mem]
    0xA1, 0x0F,                                # mov eax,[moffs] / 2B opcode
    0xC2, 0xC3,                                # ret N / ret
    0x40, 0x41, 0x44, 0x48, 0x4C,              # x64 REX prefixes
})

# Standard Win32 FILE_DEVICE_* upper-16-bit prefixes used in `CTL_CODE(DeviceType, Function, Method, Access)`
_WIN32_IOCTL_DEVICES = frozenset({
    0x0001, 0x0002, 0x0004, 0x0007, 0x0008, 0x0009, 0x000B, 0x0011,
    0x0012, 0x0014, 0x0015, 0x001B, 0x0021, 0x0022, 0x0023, 0x0024,
    0x0027, 0x0029, 0x002A, 0x002D, 0x002F, 0x0032, 0x0033, 0x0034,
    0x0036, 0x0038, 0x0039, 0x003A, 0x0053, 0x0056,
})


_LOW_NOISE_IOCTL_DEVICES = frozenset({0x0001, 0x0002, 0x0004})


def _is_plausible_ioctl(val: int, eff_base: int, sample: core.SampleIdentity) -> bool:
    """Identify Win32 ``CTL_CODE`` constants while excluding image VAs and trivial ints."""
    if val <= 0xFFFF or val >= 0x80000000:
        return False
    # Only exclude image VA ranges for standard bases (>= 0x400000); WDK x64 `.sys` drivers
    # default to ImageBase=0x10000, which otherwise swallows 0x0022xxxx IOCTLs on VMP-enlarged drivers.
    if eff_base >= 0x400000 and eff_base <= val < eff_base + sample.size_of_image:
        return False
    if sample.base >= 0x400000 and sample.base <= val < sample.base + sample.size_of_image:
        return False
    dev_type = (val >> 16) & 0xFFFF
    func_code = (val >> 2) & 0x0FFF
    if dev_type not in _WIN32_IOCTL_DEVICES:
        return False
    # Custom/vendor IOCTLs use function codes 0x800..0xFFF; standard OS IOCTLs live in low ranges.
    # Tightening low-numbered devices (BEEP/CD_ROM/CONTROLLER) eliminates Win32 GUI/flag false positives.
    if dev_type in _LOW_NOISE_IOCTL_DEVICES:
        return (1 <= func_code <= 0x0FF) or (0x800 <= func_code <= 0x0FFF)
    return (1 <= func_code <= 0x3FF) or (0x800 <= func_code <= 0x0FFF)


def _discover_code_functions(
    image: core.ImagePort,
    sample: core.SampleIdentity,
    vmt_labels: dict[int, str],
) -> tuple[list[int], dict[int, str], dict[int, int]]:
    """Collect candidate function start RVAs (and optional `.pdata` end RVAs) across non-VMP code sections."""
    starts: set[int] = set(vmt_labels.keys())
    labels: dict[int, str] = dict(vmt_labels)
    func_ends: dict[int, int] = {}

    code_secs = [s for s in sample.sections if not s.name_is_anomalous]
    if not code_secs:
        code_secs = list(sample.sections)

    # 0. x64 `.pdata` exception table provides exact compiler-emitted function boundaries
    if sample.arch is core.Arch.X64:
        for sec in sample.sections:
            if sec.name.lower() == ".pdata":
                pdata_raw = core.section_bytes(image, sec)
                for off in range(0, len(pdata_raw) - 11, 12):
                    beg, end_rva, unw = struct.unpack_from("<III", pdata_raw, off)
                    if beg == 0 and end_rva == 0:
                        continue
                    if 0 < beg < end_rva <= sample.size_of_image and unw > 0:
                        t_sec = sample.section_of(beg)
                        if t_sec is not None and not t_sec.name_is_anomalous:
                            starts.add(beg)
                            func_ends[beg] = end_rva

    mask = 0xFFFFFFFFFFFFFFFF if sample.arch is core.Arch.X64 else 0xFFFFFFFF
    sec_blobs: dict[str, tuple[core.Section, bytes]] = {}
    for sec in code_secs:
        name_low = sec.name.lower()
        if name_low in (".rdata", ".data", ".rsrc", ".reloc", ".pdata", ".idata", ".edata", ".tls", ".bss"):
            continue
        raw = core.section_bytes(image, sec)
        if len(raw) >= 6:
            sec_blobs[sec.name] = (sec, raw)

    for sec, raw in sec_blobs.values():
        n = len(raw)

        # 1. Direct `E8 <rel32>` call targets landing inside non-VMP code sections,
        #    validated by target prologue/boundary bytes so mid-immediate `0xE8` noise is rejected.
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
            if t_sec is None or t_sec.name_is_anomalous or t_sec.name not in sec_blobs:
                continue
            _, t_raw = sec_blobs[t_sec.name]
            off_in_t = tgt - t_sec.va
            if not (0 <= off_in_t < len(t_raw)):
                continue
            # Exclude `90 E9` inline VMP thunks from function starts
            if off_in_t + 2 <= len(t_raw) and t_raw[off_in_t : off_in_t + 2] == b"\x90\xe9":
                continue
            # Exclude `68 <imm32> E8/E9 <rel32>` VMP prologues ONLY if not preceded by boundary
            b0 = t_raw[off_in_t]
            preceded_by_boundary = (
                off_in_t == 0
                or t_raw[off_in_t - 1] in (0xCC, 0xC3, 0x90)
                or (off_in_t >= 3 and t_raw[off_in_t - 3] == 0xC2)
            )
            if b0 in _CALLEE_FIRST_BYTES or preceded_by_boundary:
                starts.add(tgt)

        # 2. Standard x86 / x64 prologues aligned at section start or after `CC` / `C3` / `C2 xx xx`
        for boundary_byte in (b"\xcc", b"\xc3", b"\xc2"):
            b_pos = 0
            while b_pos < n - 5:
                hit = raw.find(boundary_byte, b_pos)
                if hit < 0:
                    break
                cand_idx = hit + (3 if boundary_byte == b"\xc2" else 1)
                b_pos = hit + 1
                if cand_idx >= n - 5:
                    continue
                b5 = raw[cand_idx : cand_idx + 5]
                if (
                    b5[:3] in (b"\x55\x8b\xec", b"\x55\x89\xe5")
                    or b5 == b"\x8b\xff\x55\x8b\xec"
                    or b5[:4] in (b"\x55\x48\x89\xe5", b"\x48\x89\x5c\x24", b"\x48\x89\x4c\x24", b"\x48\x83\xec\x20", b"\x48\x83\xec\x28", b"\x48\x83\xec\x38")
                    or b5[:2] in (b"\x40\x53", b"\x40\x55")
                ):
                    starts.add(sec.va + cand_idx)

        # 2B. Also check 16-byte aligned function boundaries (e.g. zero or NOP-padded compiler alignment)
        for cand_idx in range(0, n - 5, 16):
            if cand_idx > 0 and raw[cand_idx - 1] not in (0xCC, 0xC3, 0x90, 0x00):
                continue
            b5_a = raw[cand_idx : cand_idx + 5]
            if (
                b5_a[:3] in (b"\x55\x8b\xec", b"\x55\x89\xe5")
                or b5_a == b"\x8b\xff\x55\x8b\xec"
                or b5_a[:4] in (b"\x55\x48\x89\xe5", b"\x48\x89\x5c\x24", b"\x48\x89\x4c\x24", b"\x48\x83\xec\x20", b"\x48\x83\xec\x28", b"\x48\x83\xec\x38")
                or b5_a[:2] in (b"\x40\x53", b"\x40\x55")
            ):
                starts.add(sec.va + cand_idx)

    sorted_starts = sorted(starts)
    for rva in sorted_starts:
        if rva not in labels:
            labels[rva] = f"sub_{rva:X}"
    return sorted_starts, labels, func_ends


def _enclosing_func(
    rva: int,
    sorted_starts: list[int],
    labels: dict[int, str],
    sample: core.SampleIdentity,
    func_ends: dict[int, int] | None = None,
) -> tuple[int | None, str | None]:
    if not sorted_starts:
        return None, None
    idx = bisect_right(sorted_starts, rva) - 1
    if idx < 0:
        return None, None
    fn_rva = sorted_starts[idx]
    if func_ends and fn_rva in func_ends:
        if rva >= func_ends[fn_rva]:
            return None, None
    elif rva - fn_rva > 0x8000:
        return None, None
    s1 = sample.section_of(rva)
    s2 = sample.section_of(fn_rva)
    if s1 is not None and s2 is not None and s1.name != s2.name:
        return None, None
    return fn_rva, labels.get(fn_rva, f"sub_{fn_rva:X}")


def _extract_section_strings(
    image: core.ImagePort,
    sample: core.SampleIdentity,
    min_ascii: int = 5,
    min_utf16: int = 4,
    max_strings: int = 4000,
) -> dict[int, tuple[str, str]]:
    """Extract materialised ASCII and UTF-16LE strings keyed by RVA -> ``(text, encoding)``."""
    out: dict[int, tuple[str, str]] = {}
    ascii_re = re.compile(rb"[\x20-\x7e]{" + str(min_ascii).encode() + rb",160}\x00")
    utf16_re = re.compile(rb"(?:[\x20-\x7e]\x00){" + str(min_utf16).encode() + rb",160}\x00\x00")

    for sec in sample.sections:
        if sec.name_is_anomalous:
            continue
        name_low = sec.name.lower()
        if name_low not in (".rdata", ".data", ".rodata", "data", ".text", "code"):
            continue
        raw = core.section_bytes(image, sec)
        if not raw:
            continue

        for m in utf16_re.finditer(raw):
            if len(out) >= max_strings:
                return out
            rva = sec.va + m.start()
            txt = m.group(0)[:-2].decode("utf-16le", errors="ignore").strip()
            if len(txt) >= min_utf16:
                out[rva] = (txt, "utf16le")

        for m in ascii_re.finditer(raw):
            if len(out) >= max_strings:
                return out
            rva = sec.va + m.start()
            if rva in out:
                continue
            txt = m.group(0)[:-1].decode("ascii", errors="ignore").strip()
            if len(txt) >= min_ascii:
                out[rva] = (txt, "ascii")

    return out


def _inspect_wrapper_target(
    image: core.ImagePort,
    rva: int,
    mask: int,
    size_limit: int,
) -> int | None:
    """If ``rva`` is a tiny forwarding wrapper/thunk (e.g. ``jmp tgt``, ``call tgt; ret``, or
    ``push ebp; mov ebp,esp; pop ebp; jmp/call tgt``), return ``tgt`` RVA."""
    buf = image.read(rva, 20)
    if not buf or len(buf) < 2:
        return None
    off = 0
    # Optional `mov edi, edi` (8B FF) hotpatch prefix
    if buf[off : off + 2] == b"\x8b\xff":
        off += 2
    # Optional `push ebp; mov ebp, esp; pop ebp` (55 8B EC 5D) empty frame wrapper
    if buf[off : off + 4] == b"\x55\x8b\xec\x5d":
        off += 4
    # Optional x64 `sub rsp, 0x28; call rel32; add rsp, 0x28; ret`
    if buf[off : off + 4] == b"\x48\x83\xec\x28" and len(buf) >= off + 14 and buf[off + 4] == 0xE8:
        if buf[off + 9 : off + 14] == b"\x48\x83\xc4\x28\xc3":
            rel = struct.unpack_from("<i", buf, off + 5)[0]
            tgt = (rva + off + 9 + rel) & mask
            return tgt if 0 < tgt < size_limit else None

    if off >= len(buf):
        return None
    op = buf[off]
    if op == 0xEB and off + 2 <= len(buf):
        rel8 = struct.unpack_from("<b", buf, off + 1)[0]
        tgt = (rva + off + 2 + rel8) & mask
        return tgt if 0 < tgt < size_limit else None
    if op == 0xE9 and off + 5 <= len(buf):
        rel = struct.unpack_from("<i", buf, off + 1)[0]
        tgt = (rva + off + 5 + rel) & mask
        return tgt if 0 < tgt < size_limit else None
    if op == 0xE8 and off + 6 <= len(buf) and buf[off + 5] in (0xC3, 0xC2):
        rel = struct.unpack_from("<i", buf, off + 1)[0]
        tgt = (rva + off + 5 + rel) & mask
        return tgt if 0 < tgt < size_limit else None
    if op == 0x90 and off + 6 <= len(buf) and buf[off + 1] == 0xE9:
        rel = struct.unpack_from("<i", buf, off + 2)[0]
        tgt = (rva + off + 6 + rel) & mask
        return tgt if 0 < tgt < size_limit else None
    return None


def build_xrefs(
    pe_path: str | Path,
    image_path: str | Path | None = None,
    lab_dir: str | Path | None = None,
    funcs_dump_path: str | Path | None = None,
    query: str | None = None,
    limit: int = 200,
    ctx: core.AnalysisContext | None = None,
) -> dict[str, Any]:
    """Build a bidirectional cross-reference graph linking functions/VMT methods,
    resolved VMP import stubs + native IAT calls, strings/IOCTL constants, and
    virtualized ``VM_ENTER`` callsites (with multi-hop wrapper back-propagation)."""
    if ctx is None:
        ctx = core.build_context(pe_path, image_path, verbose=False)
    sample = ctx.sample
    image = ctx.image
    eff_base = ctx.effective_base
    mask = 0xFFFFFFFFFFFFFFFF if sample.arch is core.Arch.X64 else 0xFFFFFFFF
    ptr_size = 8 if sample.arch is core.Arch.X64 else 4

    # 1. Optional VMT method labels & slot map (integrates M11 + O6 with O7, reusing `ctx`)
    vmt_labels: dict[int, str] = {}
    vmt_slot_methods: dict[int, list[dict[str, Any]]] = defaultdict(list)
    if funcs_dump_path is not None or (Path(pe_path).is_file() and any(not s.is_zero_raw for s in sample.sections)):
        try:
            vmt_rep = vmt.analyze_vmt(
                pe_path,
                image_path=image_path,
                funcs_dump_path=funcs_dump_path,
                ctx=ctx,
            )
            dump_base_s = vmt_rep.get("inferred_dump_base") or vmt_rep.get("effective_image_base")
            dump_base = int(dump_base_s, 16) if dump_base_s else eff_base
            for m in vmt_rep.get("methods", []):
                m_va = int(m["va"], 16)
                m_rva = m_va - dump_base if dump_base <= m_va < dump_base + sample.size_of_image else (
                    m_va - eff_base if eff_base <= m_va < eff_base + sample.size_of_image else (
                        m_va - sample.base if sample.base <= m_va < sample.size_of_image + sample.base else -1
                    )
                )
                if 0 < m_rva < sample.size_of_image:
                    lbl_m = f"vmt[{m['index']}]_{m['archetype']}"
                    vmt_labels[m_rva] = lbl_m
                    slot_off_i = int(str(m.get("slot_offset", "0x0")), 0)
                    vmt_slot_methods[slot_off_i].append({
                        "index": int(m["index"]),
                        "slot_offset": f"0x{slot_off_i:X}",
                        "method_rva": f"0x{m_rva:X}",
                        "archetype": str(m["archetype"]),
                        "calls_vm": bool(m.get("calls_vm")),
                        "label": lbl_m,
                    })
        except Exception:
            pass

    func_starts, func_labels, func_ends = _discover_code_functions(image, sample, vmt_labels)

    eff_lab_dir = lab_dir
    if eff_lab_dir is None and image_path is not None and (Path(image_path).parent / "modules.json").is_file():
        eff_lab_dir = str(Path(image_path).parent)

    # 2. Full stub resolution across all discovered `90 E9` & `.text` inline `E8` entries
    stub_rep = semantics.resolve_all_stubs(
        pe_path,
        image_path=image_path,
        lab_dir=eff_lab_dir,
        limit=0,
        ctx=ctx,
    )

    stub_by_rva: dict[int, dict[str, Any]] = {}
    for r in stub_rep.get("results", []):
        if r.get("resolved") or str(r.get("stub_type", "")).startswith("PRE_LOADER_"):
            s_rva = int(r["entry_rva"], 16)
            stub_by_rva[s_rva] = r

    # Prepare SymbolAuthority for standard native `FF 15` / `FF 25` IAT resolution as well
    authority = namer.SymbolAuthority.from_lab_dir(
        eff_lab_dir if eff_lab_dir is not None else sample.path.parent,
        arch=sample.arch,
        host_name=sample.path.name,
    )
    authority.add_search_dir(sample.path.parent, high_priority=True)
    mod_json_p = core.find_modules_json(image_path)
    if mod_json_p is not None:
        authority._load_modules_json(mod_json_p)
    if not authority._runtime_modules:
        for mod_dll, mod_desc in (stub_rep.get("inferred_module_bases") or {}).items():
            m_hex = re.match(r"0x([0-9a-fA-F]+)", str(mod_desc))
            if m_hex:
                b_v = int(m_hex.group(1), 16)
                mod_obj = authority.get_module(mod_dll)
                authority._runtime_modules.append((b_v, mod_dll, mod_obj.path if mod_obj else None))
    authority._runtime_modules.sort(key=lambda x: x[0])

    # Also index on-disk PE import table (RVA -> (dll, fn)) so static on-disk binaries resolve `FF 15/25`
    static_pe_imports: dict[int, tuple[str, str]] = {}
    if Path(pe_path).is_file():
        try:
            import lief
            pe_obj = lief.PE.parse(str(pe_path))
            if pe_obj is not None:
                for imp in pe_obj.imports:
                    d_nm = (imp.name or "unknown.dll").lower()
                    for ent in imp.entries:
                        # LIEF ImportEntry.iat_address is already an RVA (never subtract sample.base!)
                        iat_rva = int(ent.iat_address)
                        fn_nm = ent.name or f"ord_{ent.ordinal}"
                        if iat_rva > 0:
                            static_pe_imports[iat_rva] = (d_nm, fn_nm)
        except Exception:
            pass

    # Map inline `90 E9` callsite RVAs -> stub RVA
    thunk_to_stub: dict[int, int] = {}
    raw_api_edges: list[tuple[int, int]] = []  # (callsite_rva, stub_or_synth_rva)
    seen_edges: set[tuple[int, int]] = set()

    entries = ctx.result.entries if ctx.result.entries else core.discover_entries(image, sample)
    for e in entries:
        if e.target_rva in stub_by_rva:
            s_info = stub_by_rva[e.target_rva]
            cs_actual = e.rva
            if s_info.get("stub_type") == "PREFIX_SPLIT_CALL_STUB" and e.rva >= 1:
                b_pre = image.read(e.rva - 1, 1)
                if b_pre and 0x50 <= b_pre[0] <= 0x57:
                    cs_actual = e.rva - 1
            thunk_to_stub[e.rva] = e.target_rva
            thunk_to_stub[cs_actual] = e.target_rva
            edge = (cs_actual, e.target_rva)
            if edge not in seen_edges:
                seen_edges.add(edge)
                raw_api_edges.append(edge)

    # 2B. Scan non-VMP code sections for:
    #     - Direct `FF 15` (`call [IAT]`) and `FF 25` (`jmp [IAT]`) native imports
    #     - Direct `E8`/`E9` transfers (for stub thunks, native callgraph, and VM wrapper back-propagation)
    #     - String & Win32 IOCTL immediate references
    iat_thunk_to_slot: dict[int, int] = {}
    incoming_transfers: dict[int, list[int]] = defaultdict(list)  # target_rva -> [caller_insn_rva]
    func_callees: dict[int, set[int]] = defaultdict(set)
    func_callers: dict[int, set[int]] = defaultdict(set)

    extracted_strings = _extract_section_strings(image, sample)
    string_by_va: dict[int, tuple[int, str, str]] = {}
    for s_rva, (s_txt, s_enc) in extracted_strings.items():
        string_by_va[eff_base + s_rva] = (s_rva, s_txt, s_enc)
        if sample.base != eff_base:
            string_by_va[sample.base + s_rva] = (s_rva, s_txt, s_enc)

    func_strings: dict[int, list[dict[str, Any]]] = defaultdict(list)
    func_constants: dict[int, list[dict[str, Any]]] = defaultdict(list)
    string_groups: dict[int, dict[str, Any]] = {}
    constant_groups: dict[int, dict[str, Any]] = {}
    seen_const_refs: set[tuple[int, int]] = set()

    def _record_ioctl_ref(imm32: int, ins_rva: int) -> None:
        key_c = (imm32, ins_rva)
        if key_c in seen_const_refs:
            return
        seen_const_refs.add(key_c)
        fn_rva, fn_lbl = _enclosing_func(ins_rva, func_starts, func_labels, sample, func_ends)
        cg = constant_groups.setdefault(
            imm32,
            {"value": f"0x{imm32:08X}", "kind": "WIN32_IOCTL", "refs": []},
        )
        cg["refs"].append({
            "insn_rva": f"0x{ins_rva:X}",
            "enclosing_function": f"0x{fn_rva:X}" if fn_rva is not None else None,
            "function_label": fn_lbl,
        })
        if fn_rva is not None and len(func_constants[fn_rva]) < 16:
            func_constants[fn_rva].append({"rva": f"0x{ins_rva:X}", "value": f"0x{imm32:08X}", "kind": "WIN32_IOCTL"})

    iat_infer_attempted = [False]

    def _resolve_iat_slot(slot_rva: int) -> dict[str, Any] | None:
        synth_key = -slot_rva - 1
        if synth_key in stub_by_rva:
            return stub_by_rva[synth_key]
        raw_ptr = image.read(slot_rva, ptr_size)
        target_va = int.from_bytes(raw_ptr, "little") if (raw_ptr and len(raw_ptr) == ptr_size) else None
        sym_dict: dict[str, Any] | None = None
        if target_va and target_va > 0x10000:
            if not authority._runtime_modules and not isinstance(image, core.RegionSetImage) and not iat_infer_attempted[0]:
                iat_infer_attempted[0] = True
                authority.infer_bases_from_vas([target_va], sample_pe_path=sample.path)
            verd = authority.lookup(target_va, memory_image=image, sample=sample)
            if verd.kind not in (namer.SymbolKind.NO_SYMBOL, namer.SymbolKind.INTERNAL):
                sym_dict = verd.to_dict()
        if sym_dict is None and slot_rva in static_pe_imports:
            dll_nm, fn_nm = static_pe_imports[slot_rva]
            mapped_dll = namer._map_apiset_dll(dll_nm) or dll_nm
            full_s = f"{mapped_dll}!{fn_nm}"
            sym_dict = {
                "kind": "static_import",
                "name": full_s,
                "symbol": full_s,
                "module": mapped_dll,
                "rva": f"0x{slot_rva:X}",
                "detail": "PE import table",
                **({"demangled": namer.demangle_msvc(fn_nm)} if namer.demangle_msvc(fn_nm) else {}),
            }
        if sym_dict is None and target_va and target_va > 0x10000:
            in_own = (eff_base <= target_va < eff_base + sample.size_of_image) or (
                sample.base <= target_va < sample.base + sample.size_of_image
            )
            is_canon = True
            if sample.arch is core.Arch.X64:
                is_canon = (0x10000 <= target_va <= 0x00007FFFFFFFFFFF) or (target_va >= 0xFFFF800000000000)
            if is_canon and not in_own and not isinstance(image, core.PeFileImage):
                sym_dict = authority.lookup(target_va, memory_image=image, sample=sample).to_dict()
        if sym_dict is None:
            return None
        rec = {
            "entry_rva": f"0x{slot_rva:X}",
            "stub_type": "NATIVE_IAT",
            "resolved": True,
            "target_va": f"0x{target_va:X}" if target_va else None,
            "symbol": sym_dict,
        }
        stub_by_rva[synth_key] = rec
        return rec

    code_sec_list = [
        s for s in sample.sections
        if not s.name_is_anomalous
        and s.name.lower() not in (".rdata", ".data", ".rsrc", ".reloc", ".pdata", ".idata", ".edata", ".tls", ".bss")
    ]

    # Pass A: Find `FF 15` (`call [IAT]`) and `FF 25` (`jmp [IAT]`) in non-anomalous code sections
    for sec in code_sec_list:
        raw = core.section_bytes(image, sec)
        n = len(raw)
        pos_ff = 0
        while pos_ff < n - 6:
            i = raw.find(b"\xff", pos_ff)
            if i < 0 or i >= n - 6:
                break
            pos_ff = i + 1
            b1 = raw[i + 1]
            if b1 not in (0x15, 0x25):
                continue
            cs_rva = sec.va + i
            if sample.arch is core.Arch.X64:
                rel = struct.unpack_from("<i", raw, i + 2)[0]
                slot_rva = (cs_rva + 6 + rel) & 0xFFFFFFFF
            else:
                imm_va = struct.unpack_from("<I", raw, i + 2)[0]
                if eff_base <= imm_va < eff_base + sample.size_of_image:
                    slot_rva = imm_va - eff_base
                elif sample.base <= imm_va < sample.base + sample.size_of_image:
                    slot_rva = imm_va - sample.base
                else:
                    continue
            if not (0 < slot_rva < sample.size_of_image):
                continue
            iat_rec = _resolve_iat_slot(slot_rva)
            if iat_rec is None:
                continue
            synth_key = -slot_rva - 1
            if b1 == 0x25:
                iat_thunk_to_slot[cs_rva] = synth_key
            else:
                edge = (cs_rva, synth_key)
                if edge not in seen_edges:
                    seen_edges.add(edge)
                    raw_api_edges.append(edge)

    # Pass B: Scan `E8`/`E9` transfers + strings & IOCTL immediates
    func_set = set(func_starts)
    for sec in code_sec_list:
        raw = core.section_bytes(image, sec)
        n = len(raw)

        for op_byte in (b"\xe8", b"\xe9"):
            pos = 0
            limit_e = n - 5
            while pos < limit_e:
                i = raw.find(op_byte, pos)
                if i < 0 or i >= limit_e:
                    break
                pos = i + 1
                if op_byte == b"\xe9" and i >= 1 and raw[i - 1] == 0x90:
                    continue
                rel = struct.unpack_from("<i", raw, i + 1)[0]
                cs_rva = sec.va + i
                tgt = (cs_rva + 5 + rel) & mask
                if not (0 < tgt < sample.size_of_image):
                    continue

                incoming_transfers[tgt].append(cs_rva)

                resolved_stub = (
                    tgt if tgt in stub_by_rva
                    else thunk_to_stub.get(tgt, iat_thunk_to_slot.get(tgt))
                )
                if resolved_stub is not None:
                    edge_cs = cs_rva
                    s_meta = stub_by_rva.get(resolved_stub) or {}
                    if (
                        op_byte == b"\xe8"
                        and s_meta.get("stub_type") == "PREFIX_SPLIT_CALL_STUB"
                        and i >= 1
                        and 0x50 <= raw[i - 1] <= 0x57
                    ):
                        edge_cs = cs_rva - 1
                    edge = (edge_cs, resolved_stub)
                    if edge not in seen_edges:
                        seen_edges.add(edge)
                        raw_api_edges.append(edge)
                elif op_byte == b"\xe8" and tgt in func_set:
                    caller_fn, _ = _enclosing_func(cs_rva, func_starts, func_labels, sample, func_ends)
                    if caller_fn is not None and caller_fn != tgt:
                        func_callees[caller_fn].add(tgt)
                        func_callers[tgt].add(caller_fn)

        # Scan x64 `48/4C 8D <modrm_rip> <disp32>` (`lea reg, [rip + disp32]`) for strings
        if sample.arch is core.Arch.X64:
            pos_lea = 0
            while pos_lea < n - 7:
                i = raw.find(b"\x8d", pos_lea)
                if i < 0 or i >= n - 6:
                    break
                pos_lea = i + 1
                if i == 0 or raw[i - 1] not in (0x48, 0x4C):
                    continue
                modrm = raw[i + 1]
                if (modrm & 0xC7) != 0x05:  # RIP-relative ModRM `00 reg 101`
                    continue
                ins_rva = sec.va + i - 1
                disp = struct.unpack_from("<i", raw, i + 2)[0]
                target_rva = (ins_rva + 7 + disp) & 0xFFFFFFFF
                if target_rva in extracted_strings:
                    s_txt, s_enc = extracted_strings[target_rva]
                    fn_rva, fn_lbl = _enclosing_func(ins_rva, func_starts, func_labels, sample, func_ends)
                    sg = string_groups.setdefault(
                        target_rva,
                        {"string_rva": f"0x{target_rva:X}", "value": s_txt, "encoding": s_enc, "refs": []},
                    )
                    ref_obj = {
                        "insn_rva": f"0x{ins_rva:X}",
                        "enclosing_function": f"0x{fn_rva:X}" if fn_rva is not None else None,
                        "function_label": fn_lbl,
                    }
                    sg["refs"].append(ref_obj)
                    if fn_rva is not None and len(func_strings[fn_rva]) < 20:
                        func_strings[fn_rva].append({"rva": f"0x{ins_rva:X}", "string_rva": f"0x{target_rva:X}", "value": s_txt})
        else:
            # x86 `push <imm32>` (`68`), `mov reg, <imm32>` (`B8..BF`), `cmp eax` (`3D`), and `sub eax` (`2D`)
            for op_imm in (b"\x68", b"\xb8", b"\xb9", b"\xba", b"\xbb", b"\xbe", b"\xbf", b"\x3d", b"\x2d"):
                p_im = 0
                while p_im < n - 5:
                    i = raw.find(op_imm, p_im)
                    if i < 0 or i >= n - 5:
                        break
                    p_im = i + 1
                    imm32 = struct.unpack_from("<I", raw, i + 1)[0]
                    ins_rva = sec.va + i
                    if op_imm not in (b"\x3d", b"\x2d") and imm32 in string_by_va:
                        s_rva, s_txt, s_enc = string_by_va[imm32]
                        fn_rva, fn_lbl = _enclosing_func(ins_rva, func_starts, func_labels, sample, func_ends)
                        sg = string_groups.setdefault(
                            s_rva,
                            {"string_rva": f"0x{s_rva:X}", "value": s_txt, "encoding": s_enc, "refs": []},
                        )
                        sg["refs"].append({
                            "insn_rva": f"0x{ins_rva:X}",
                            "enclosing_function": f"0x{fn_rva:X}" if fn_rva is not None else None,
                            "function_label": fn_lbl,
                        })
                        if fn_rva is not None and len(func_strings[fn_rva]) < 20:
                            func_strings[fn_rva].append({"rva": f"0x{ins_rva:X}", "string_rva": f"0x{s_rva:X}", "value": s_txt})
                    elif _is_plausible_ioctl(imm32, eff_base, sample):
                        _record_ioctl_ref(imm32, ins_rva)

        # Both x86 and x64: `81 F8..FF` (`cmp reg, imm32`), `81 E8..EF` (`sub reg, imm32`),
        # and `81 /7 [reg + disp8], imm32` (IRP_MJ_DEVICE_CONTROL stack-location switch checks)
        p_81 = 0
        while p_81 < n - 6:
            i = raw.find(b"\x81", p_81)
            if i < 0 or i >= n - 6:
                break
            p_81 = i + 1
            modrm = raw[i + 1]
            if (0xF8 <= modrm <= 0xFF) or (0xE8 <= modrm <= 0xEF):
                imm32 = struct.unpack_from("<I", raw, i + 2)[0]
                if _is_plausible_ioctl(imm32, eff_base, sample):
                    ins_rva = sec.va + (i - 1 if (sample.arch is core.Arch.X64 and i > 0 and 0x40 <= raw[i - 1] <= 0x4F) else i)
                    _record_ioctl_ref(imm32, ins_rva)
            elif (modrm & 0x38) == 0x38 and (modrm & 0xC0) == 0x40:
                sib_extra = 1 if (modrm & 0x07) == 4 else 0
                if i + 3 + sib_extra + 4 <= n:
                    imm32 = struct.unpack_from("<I", raw, i + 3 + sib_extra)[0]
                    if _is_plausible_ioctl(imm32, eff_base, sample):
                        ins_rva = sec.va + (i - 1 if (sample.arch is core.Arch.X64 and i > 0 and 0x40 <= raw[i - 1] <= 0x4F) else i)
                        _record_ioctl_ref(imm32, ins_rva)

        # x64 `cmp/sub eax` (`3D`/`2D`) and `mov eax/ecx/edx/ebx/r8d..` (`B8..BB`, optionally prefixed by REX `41`)
        if sample.arch is core.Arch.X64:
            for op_ioctl in (b"\x3d", b"\x2d", b"\xb8", b"\xb9", b"\xba", b"\xbb"):
                p_ic = 0
                while p_ic < n - 5:
                    i = raw.find(op_ioctl, p_ic)
                    if i < 0 or i >= n - 5:
                        break
                    p_ic = i + 1
                    imm32 = struct.unpack_from("<I", raw, i + 1)[0]
                    if _is_plausible_ioctl(imm32, eff_base, sample):
                        has_rex = op_ioctl not in (b"\x3d", b"\x2d") and i > 0 and raw[i - 1] == 0x41
                        ins_rva = sec.va + (i - 1 if has_rex else i)
                        _record_ioctl_ref(imm32, ins_rva)

    # Precompute wrapper forwarding map across discovered functions so `.text -> wrapper -> .vmp0` resolves cleanly
    wrapper_target_of: dict[int, int] = {}
    for fn_start in func_starts:
        fwd = _inspect_wrapper_target(image, fn_start, mask, sample.size_of_image)
        if fwd is not None:
            wrapper_target_of[fn_start] = fwd
            incoming_transfers[fwd].append(fn_start)

    # Detect MSVC `@__security_check_cookie@4` / `__security_check_cookie` stack-cookie check callsites
    md_cookie = core._md_for(sample.arch)

    def _is_security_cookie_callsite(cs_rva: int) -> bool:
        """Return True if ``cs_rva`` matches MSVC GS cookie check epilogue:
        x86: ``mov ecx, [ebp-disp]; xor ecx, ebp; call <cookie_fn>; mov esp,ebp / leave / pop; ret``
        x64: ``mov rcx, [rsp+disp]; xor rcx, rsp/rbp; call <cookie_fn>; add rsp,... / pop; ret``
        """
        if cs_rva < 4:
            return False
        pre = image.read(max(0, cs_rva - 10), min(10, cs_rva)) or b""
        if sample.arch is core.Arch.X64:
            has_xor_cookie = (
                b"\x48\x33\xcc" in pre or b"\x48\x31\xe1" in pre
                or b"\x48\x33\xcd" in pre or b"\x48\x31\xe9" in pre
            )
        else:
            has_xor_cookie = (
                b"\x33\xcd" in pre or b"\x31\xe9" in pre
                or b"\x33\xcc" in pre or b"\x31\xe1" in pre
            )
        if not has_xor_cookie:
            return False
        # Inspect post-call instructions (skip the call instruction itself)
        call_and_post = image.read(cs_rva, 28) or b""
        if len(call_and_post) < 6:
            return False
        insns_p = list(md_cookie.disasm(call_and_post, cs_rva))
        if not insns_p:
            return False
        start_p = 1 if insns_p[0].mnemonic.lower() in ("call", "jmp") else 0
        # Also handle `68 <key>; E8 <rel32>` (10-byte inline VM callsite)
        if insns_p[0].mnemonic.lower() == "push" and len(insns_p) > 1 and insns_p[1].mnemonic.lower() in ("call", "jmp"):
            start_p = 2
        for post_i in insns_p[start_p : start_p + 6]:
            mn_p = post_i.mnemonic.lower()
            if mn_p in ("ret", "retn"):
                return True
            if mn_p == "call" or (mn_p.startswith("j") and mn_p != "jmp"):
                return False
            if mn_p == "jmp":
                # Tail jump to epilogue helper (e.g. `_EH_epilog3`)
                return True
        return False

    security_cookie_funcs: set[int] = set()
    for tgt_rva, callers_raw in incoming_transfers.items():
        if len(callers_raw) < 2:
            continue
        sec_t = sample.section_of(tgt_rva)
        if sec_t is None:
            continue
        sample_cs = callers_raw[:24]
        hits = sum(1 for c_r in sample_cs if _is_security_cookie_callsite(c_r))
        if hits >= 2 and (hits / len(sample_cs)) > 0.5:
            security_cookie_funcs.add(tgt_rva)
            if tgt_rva in func_labels and not func_labels[tgt_rva].startswith("vmt["):
                func_labels[tgt_rva] = "__security_check_cookie_vm"

    # 3. Group API edges by canonical symbol AND by enclosing function
    api_groups: dict[str, dict[str, Any]] = {}
    func_outgoing: dict[int, dict[str, Any]] = defaultdict(
        lambda: {
            "function_rva": "",
            "label": "",
            "api_calls": [],
            "vm_calls": [],
            "callees": [],
            "callers": [],
            "strings": [],
            "constants": [],
        }
    )

    def _ensure_func_entry(fn_rva: int) -> dict[str, Any]:
        fo = func_outgoing[fn_rva]
        if not fo["function_rva"]:
            fo["function_rva"] = f"0x{fn_rva:X}"
            fo["label"] = func_labels.get(fn_rva, f"sub_{fn_rva:X}")
        return fo

    for cs_rva, stub_rva in sorted(raw_api_edges):
        # Skip standalone `90 E9` thunk definitions that already have incoming `E8`/`E9` callers
        # (their callers carry dedicated edges in `raw_api_edges`, preventing unrelated preceding functions from inheriting them)
        if cs_rva in thunk_to_stub and incoming_transfers.get(cs_rva):
            continue
        s_info = stub_by_rva[stub_rva]
        sym_obj = s_info.get("symbol") or {}
        real_stub_rva_str = s_info.get("entry_rva") or f"0x{abs(stub_rva):X}"
        sym_name = sym_obj.get("symbol") or s_info.get("target_va") or f"stub_{real_stub_rva_str}"
        demangled = sym_obj.get("demangled")
        mod_name = sym_obj.get("module")
        sym_kind = sym_obj.get("kind", "UNRESOLVED")
        s_type = s_info.get("stub_type", "UNKNOWN")

        fn_rva, fn_lbl = _enclosing_func(cs_rva, func_starts, func_labels, sample, func_ends)

        grp = api_groups.get(sym_name)
        if grp is None:
            grp = {
                "api": sym_name,
                "demangled": demangled,
                "module": mod_name,
                "kind": sym_kind,
                "target_va": s_info.get("target_va"),
                "stub_types": set(),
                "callsites": [],
            }
            api_groups[sym_name] = grp
        grp["stub_types"].add(s_type)
        grp["callsites"].append({
            "callsite_rva": f"0x{cs_rva:X}",
            "stub_rva": real_stub_rva_str,
            "stub_type": s_type,
            "enclosing_function": f"0x{fn_rva:X}" if fn_rva is not None else None,
            "function_label": fn_lbl,
        })

        if fn_rva is not None:
            fo = _ensure_func_entry(fn_rva)
            fo["api_calls"].append({
                "callsite_rva": f"0x{cs_rva:X}",
                "api": sym_name,
                "demangled": demangled,
                "stub_type": s_type,
            })

    # 4. Index `VM_ENTER` callsites into `vm_xrefs` and `func_outgoing`, with 1..3-hop wrapper back-propagation!
    def _resolve_native_vm_callers(cs_obj: core.VmCallsite) -> list[tuple[int, int, str, bool]]:
        """Return ``(caller_insn_rva, enclosing_fn_rva, fn_label, via_wrapper)`` for a VmCallsite."""
        seeds = [cs_obj.callsite_rva]
        if cs_obj.bridge_rva is not None and cs_obj.bridge_rva not in seeds:
            seeds.insert(0, cs_obj.bridge_rva)

        found_callers: list[tuple[int, int, str, bool]] = []
        seen_fn_insns: set[tuple[int, int]] = set()

        for s_rva in seeds:
            fn_rva, fn_lbl = _enclosing_func(s_rva, func_starts, func_labels, sample, func_ends)
            # Direct in-body `.text` callsite (not merely the head of a forwarding wrapper)
            if fn_rva is not None and s_rva != fn_rva and fn_rva not in wrapper_target_of:
                key = (s_rva, fn_rva)
                if key not in seen_fn_insns:
                    seen_fn_insns.add(key)
                    found_callers.append((s_rva, fn_rva, fn_lbl or f"sub_{fn_rva:X}", cs_obj.bridge_rva is not None))

        # Back-propagate up to 3 hops across `incoming_transfers` & `wrapper_target_of`
        frontier = list(seeds)
        for s_rva in seeds:
            fn_rva, _ = _enclosing_func(s_rva, func_starts, func_labels, sample, func_ends)
            if fn_rva is not None and (s_rva == fn_rva or fn_rva in wrapper_target_of):
                if fn_rva not in frontier:
                    frontier.append(fn_rva)

        visited_targets: set[int] = set(frontier)
        for _hop in range(3):
            next_frontier: list[int] = []
            for tgt_rva in frontier:
                for caller_insn in incoming_transfers.get(tgt_rva, ()):
                    c_fn, c_lbl = _enclosing_func(caller_insn, func_starts, func_labels, sample, func_ends)
                    if c_fn is None:
                        continue
                    if c_fn in wrapper_target_of or caller_insn == c_fn:
                        if c_fn not in visited_targets:
                            visited_targets.add(c_fn)
                            next_frontier.append(c_fn)
                    else:
                        key = (caller_insn, c_fn)
                        if key not in seen_fn_insns:
                            seen_fn_insns.add(key)
                            found_callers.append((caller_insn, c_fn, c_lbl or f"sub_{c_fn:X}", True))
            if not next_frontier:
                break
            frontier = next_frontier

        # Fallback: if `s_rva` is at a function start with no callers found, keep `fn_rva` itself
        if not found_callers:
            for s_rva in seeds:
                fn_rva, fn_lbl = _enclosing_func(s_rva, func_starts, func_labels, sample, func_ends)
                if fn_rva is not None:
                    found_callers.append((s_rva, fn_rva, fn_lbl or f"sub_{fn_rva:X}", False))
                    break
        return found_callers

    vm_xrefs: list[dict[str, Any]] = []
    security_cookie_vm_pairs: set[tuple[str, str]] = set()
    total_vm_callsites = 0
    for vi in ctx.vm_enters:
        total_vm_callsites += vi.caller_count
        cs_entries: list[dict[str, Any]] = []
        ent_hex_v = f"0x{vi.enter_rva:X}"
        for cs in vi.callsites:
            resolved_callers = _resolve_native_vm_callers(cs)
            primary_fn_rva = resolved_callers[0][1] if resolved_callers else None
            primary_fn_lbl = resolved_callers[0][2] if resolved_callers else None
            key_hex_v = f"0x{cs.pushed_key:08X}"

            # Check if this VM callsite is a virtualized MSVC `@__security_check_cookie@4`
            is_cookie_cs = (
                cs.callsite_rva in security_cookie_funcs
                or (cs.bridge_rva is not None and cs.bridge_rva in security_cookie_funcs)
                or (primary_fn_rva is not None and primary_fn_rva in security_cookie_funcs)
            )
            if not is_cookie_cs and resolved_callers:
                sample_rc = resolved_callers[:24]
                cookie_hits = sum(
                    1 for c_ins, c_fn, _, _ in sample_rc
                    if c_fn in security_cookie_funcs or _is_security_cookie_callsite(c_ins)
                )
                if (len(sample_rc) >= 2 and cookie_hits / len(sample_rc) > 0.5) or (
                    len(sample_rc) == 1 and cookie_hits == 1
                ):
                    is_cookie_cs = True
            if is_cookie_cs:
                security_cookie_vm_pairs.add((ent_hex_v, key_hex_v))

            rec: dict[str, Any] = {
                "callsite_rva": f"0x{cs.callsite_rva:X}",
                "pushed_key": key_hex_v,
                "transfer": cs.transfer,
                "enclosing_function": f"0x{primary_fn_rva:X}" if primary_fn_rva is not None else None,
                "function_label": primary_fn_lbl,
            }
            if is_cookie_cs:
                rec["is_security_cookie_check"] = True
            if cs.bridge_rva is not None:
                rec["bridge_rva"] = f"0x{cs.bridge_rva:X}"
            if len(resolved_callers) > 1 or (resolved_callers and resolved_callers[0][3]):
                rec["native_callers"] = [
                    {
                        "caller_insn_rva": f"0x{c_ins:X}",
                        "function_rva": f"0x{c_fn:X}",
                        "function_label": c_lbl,
                        "via_wrapper": via_w,
                    }
                    for c_ins, c_fn, c_lbl, via_w in resolved_callers[:8]
                ]
            cs_entries.append(rec)

            for c_ins, c_fn, _c_lbl, via_w in resolved_callers:
                fo = _ensure_func_entry(c_fn)
                vc_item: dict[str, Any] = {
                    "callsite_rva": f"0x{cs.callsite_rva:X}",
                    "caller_insn_rva": f"0x{c_ins:X}",
                    "vm_enter_rva": ent_hex_v,
                    "arch": vi.arch.value,
                    "pushed_key": key_hex_v,
                    "via_wrapper": via_w,
                }
                if is_cookie_cs or c_fn in security_cookie_funcs or _is_security_cookie_callsite(c_ins):
                    vc_item["is_security_cookie_check"] = True
                fo["vm_calls"].append(vc_item)

        vm_xrefs.append({
            "vm_enter_rva": ent_hex_v,
            "arch": vi.arch.value,
            "section": vi.section,
            "caller_count": vi.caller_count,
            "callsites": cs_entries if (limit == 0 or query) else cs_entries[:25],
        })

    # 4b. Direct `.text` trampoline attribution (VMP 3.3–3.11+):
    #     Scan `.text` function starts that jump/call into `.vmp*` trampolines (`resolve_entry_trampoline`)
    #     so virtualized business functions (`CheckEntitlementTier`, `ValidateInvoiceQuota`, etc.) get
    #     their real `(tramp_cs, vm_enter_rva, pushed_key)` attached directly to `func_outgoing`!
    from . import profiles as _profiles
    _prof_x, _ = _profiles.classify_vmp_version(sample, image=image)
    existing_vm_pairs_by_fn: dict[int, set[tuple[str, str]]] = {
        fn_k: {(vc["vm_enter_rva"], vc["pushed_key"]) for vc in fo.get("vm_calls", [])}
        for fn_k, fo in func_outgoing.items()
    }
    for fn_start in func_starts:
        sec_f = sample.section_of(fn_start)
        if sec_f is None or sec_f.name_is_anomalous:
            continue
        tramp_hit = core.resolve_entry_trampoline(image, sample, fn_start, profile=_prof_x)
        if tramp_hit is None:
            continue
        tr_cs, tr_ent, tr_key, _tr_tr = tramp_hit
        ent_hex = f"0x{tr_ent:X}"
        key_hex = f"0x{tr_key:08X}"
        is_cookie_fn = fn_start in security_cookie_funcs or (ent_hex, key_hex) in security_cookie_vm_pairs
        if is_cookie_fn:
            security_cookie_vm_pairs.add((ent_hex, key_hex))
        seen_p = existing_vm_pairs_by_fn.setdefault(fn_start, set())
        if (ent_hex, key_hex) not in seen_p:
            seen_p.add((ent_hex, key_hex))
            fo = _ensure_func_entry(fn_start)
            vc_tr: dict[str, Any] = {
                "callsite_rva": f"0x{tr_cs:X}",
                "caller_insn_rva": f"0x{fn_start:X}",
                "native_entry_rva": f"0x{fn_start:X}",
                "vm_enter_rva": ent_hex,
                "arch": sample.arch.value,
                "pushed_key": key_hex,
                "via_wrapper": True,
                "via_trampoline": True,
            }
            if is_cookie_fn:
                vc_tr["is_security_cookie_check"] = True
            fo["vm_calls"].append(vc_tr)

    # Propagate `security_cookie_vm_pairs` consistently across all `func_outgoing` entries
    for fn_rva_k, fo in func_outgoing.items():
        if fn_rva_k in security_cookie_funcs:
            fo["is_security_cookie_check"] = True
        for vc in fo.get("vm_calls", []):
            if (vc["vm_enter_rva"], vc["pushed_key"]) in security_cookie_vm_pairs:
                vc["is_security_cookie_check"] = True

    # Enrich VMT slot methods with resolved VM callsite / VM_ENTER / pushed_key metadata
    vm_cs_by_rva: dict[int, tuple[int, int, int]] = {}
    for vi in ctx.vm_enters:
        for cs in vi.callsites:
            vm_cs_by_rva[cs.callsite_rva] = (cs.callsite_rva, vi.enter_rva, cs.pushed_key)
            if cs.bridge_rva is not None:
                vm_cs_by_rva[cs.bridge_rva] = (cs.callsite_rva, vi.enter_rva, cs.pushed_key)
    vmt_slot_map_out: dict[str, list[dict[str, Any]]] = {}
    for slot_off_i, m_list in vmt_slot_methods.items():
        enriched_list: list[dict[str, Any]] = []
        for m_rec in m_list:
            m_rva_i = int(m_rec["method_rva"], 16)
            rec_copy = dict(m_rec)
            # 1. Check direct vm_calls recorded on this method
            fo_m = func_outgoing.get(m_rva_i)
            vm_hit = None
            if fo_m and fo_m.get("vm_calls"):
                for vc in fo_m["vm_calls"]:
                    if not vc.get("is_security_cookie_check"):
                        vm_hit = (vc["callsite_rva"], vc["vm_enter_rva"], vc["pushed_key"])
                        break
            if vm_hit is None and m_rva_i in vm_cs_by_rva:
                c_r, e_r, k_r = vm_cs_by_rva[m_rva_i]
                vm_hit = (f"0x{c_r:X}", f"0x{e_r:X}", f"0x{k_r:08X}")
            if vm_hit is None and (m_rec.get("calls_vm") or "VM_BRIDGE" in str(m_rec.get("archetype"))):
                tr_m = core.resolve_entry_trampoline(image, sample, m_rva_i, profile=_prof_x)
                if tr_m is not None:
                    vm_hit = (f"0x{tr_m[0]:X}", f"0x{tr_m[1]:X}", f"0x{tr_m[2]:08X}")
            if vm_hit is not None:
                rec_copy["target_vm_callsite"] = vm_hit[0]
                rec_copy["vm_enter_rva"] = vm_hit[1]
                rec_copy["pushed_key"] = vm_hit[2]
            enriched_list.append(rec_copy)
        vmt_slot_map_out[f"0x{slot_off_i:X}"] = enriched_list

    # Attach native callgraph edges, strings, and constants to `func_outgoing`
    all_touched_funcs = (
        set(func_outgoing.keys())
        | set(func_callees.keys())
        | set(func_callers.keys())
        | set(func_strings.keys())
        | set(func_constants.keys())
    )
    for fn_rva in all_touched_funcs:
        fo = _ensure_func_entry(fn_rva)
        if fn_rva in func_callees:
            fo["callees"] = [f"0x{x:X}" for x in sorted(func_callees[fn_rva])[:32]]
        if fn_rva in func_callers:
            fo["callers"] = [f"0x{x:X}" for x in sorted(func_callers[fn_rva])[:32]]
        if fn_rva in func_strings:
            fo["strings"] = func_strings[fn_rva]
        if fn_rva in func_constants:
            fo["constants"] = func_constants[fn_rva]

    # Finalize `api_xrefs`, `string_xrefs`, `constant_xrefs`
    keep_all_edges = (limit == 0) or bool(query)
    api_list: list[dict[str, Any]] = []
    for grp in api_groups.values():
        api_list.append({
            "api": grp["api"],
            "demangled": grp["demangled"],
            "module": grp["module"],
            "kind": grp["kind"],
            "target_va": grp["target_va"],
            "stub_types": sorted(grp["stub_types"]),
            "callsite_count": len(grp["callsites"]),
            "callsites": grp["callsites"] if keep_all_edges else grp["callsites"][:30],
        })
    api_list.sort(key=lambda x: (-x["callsite_count"], x["api"]))

    string_list = sorted(
        (
            {
                **sg,
                "ref_count": len(sg["refs"]),
                "refs": sg["refs"] if keep_all_edges else sg["refs"][:20],
            }
            for sg in string_groups.values()
        ),
        key=lambda s: (-s["ref_count"], s["string_rva"]),
    )
    constant_list = sorted(
        (
            {
                **cg,
                "ref_count": len(cg["refs"]),
                "refs": cg["refs"] if keep_all_edges else cg["refs"][:20],
            }
            for cg in constant_groups.values()
        ),
        key=lambda c: (-c["ref_count"], c["value"]),
    )

    func_list = sorted(
        [
            f for f in func_outgoing.values()
            if f["api_calls"] or f["vm_calls"] or f["strings"] or f["constants"] or str(f["label"]).startswith("vmt[")
        ],
        key=lambda f: (
            0 if str(f["label"]).startswith("vmt[") else 1,
            -(len(f["api_calls"]) + len(f["vm_calls"]) + len(f["constants"]) + len(f["strings"])),
            f["function_rva"],
        ),
    )

    unfiltered_rep: dict[str, Any] = {
        "sample": str(sample.path),
        "arch": sample.arch.value,
        "effective_image_base": f"0x{eff_base:X}",
        "query": None,
        "summary": {
            "discovered_code_functions": len(func_starts),
            "pdata_functions": len(func_ends),
            "wrapper_thunks": len(wrapper_target_of),
            "vmt_labeled_functions": len(vmt_labels),
            "total_unique_apis": len(api_list),
            "total_api_callsites": len(raw_api_edges),
            "total_vm_hubs": len(ctx.vm_enters),
            "total_vm_callsites": total_vm_callsites,
            "total_string_xrefs": len(string_list),
            "total_ioctl_constants": len(constant_list),
            "security_cookie_functions_detected": len(security_cookie_funcs),
            "security_cookie_vm_pairs_detected": len(security_cookie_vm_pairs),
            "matched_apis": len(api_list),
            "matched_functions": len(func_list),
            "matched_vm_hubs": len(vm_xrefs),
            "matched_strings": len(string_list),
            "matched_constants": len(constant_list),
        },
        "vmt_slot_methods": vmt_slot_map_out,
        "security_cookie_functions": [f"0x{x:X}" for x in sorted(security_cookie_funcs)],
        "security_cookie_vm_pairs": [
            {"vm_enter_rva": e, "pushed_key": k}
            for e, k in sorted(security_cookie_vm_pairs)
        ],
        "api_xrefs": api_list,
        "function_xrefs": func_list,
        "vm_xrefs": vm_xrefs,
        "string_xrefs": string_list,
        "constant_xrefs": constant_list,
    }
    return filter_xrefs_report(unfiltered_rep, query=query, limit=limit)


def filter_xrefs_report(
    full_rep: dict[str, Any],
    *,
    query: str | None = None,
    limit: int = 300,
) -> dict[str, Any]:
    """Filter and slice a previously built unfiltered ``build_xrefs(..., query=None, limit=0)``
    report purely in memory (``< 5 ms``) without rescanning the binary."""
    api_list = full_rep.get("api_xrefs") or []
    func_list = full_rep.get("function_xrefs") or []
    vm_xrefs = full_rep.get("vm_xrefs") or []
    string_list = full_rep.get("string_xrefs") or []
    constant_list = full_rep.get("constant_xrefs") or []

    rx = None
    if query:
        try:
            rx = re.compile(query, re.I)
        except re.error:
            rx = re.compile(re.escape(query), re.I)
    if rx is not None:
        filtered_apis: list[dict[str, Any]] = []
        for item in api_list:
            header_text = " ".join(
                str(x)
                for x in (
                    item.get("api") or "",
                    item.get("demangled") or "",
                    item.get("module") or "",
                    " ".join(item.get("stub_types") or ()),
                )
            )
            if rx.search(header_text):
                filtered_apis.append(item)
            else:
                matching_cs = [
                    c
                    for c in (item.get("callsites") or ())
                    if rx.search(
                        f"{c.get('callsite_rva') or ''} {c.get('stub_rva') or ''} "
                        f"{c.get('enclosing_function') or ''} {c.get('function_label') or ''}"
                    )
                ]
                if matching_cs:
                    copied = dict(item)
                    copied["callsites"] = matching_cs
                    copied["callsite_count"] = len(matching_cs)
                    filtered_apis.append(copied)

        filtered_funcs = [
            f
            for f in func_list
            if rx.search(f"{f.get('function_rva') or ''} {f.get('label') or ''}")
            or any(
                rx.search(f"{a.get('callsite_rva') or ''} {a.get('api') or ''} {a.get('demangled') or ''}")
                for a in (f.get("api_calls") or ())
            )
            or any(
                rx.search(
                    f"{v.get('callsite_rva') or ''} {v.get('caller_insn_rva') or ''} "
                    f"{v.get('vm_enter_rva') or ''} {v.get('pushed_key') or ''}"
                )
                for v in (f.get("vm_calls") or ())
            )
            or any(
                rx.search(f"{s.get('string_rva') or ''} {s.get('value') or ''}")
                for s in (f.get("strings") or ())
            )
            or any(
                rx.search(f"{c.get('rva') or ''} {c.get('value') or ''} {c.get('kind') or ''}")
                for c in (f.get("constants") or ())
            )
        ]
        filtered_vms = [
            v
            for v in vm_xrefs
            if rx.search(f"{v.get('vm_enter_rva') or ''} {v.get('arch') or ''} {v.get('section') or ''}")
            or any(
                rx.search(
                    f"{c.get('callsite_rva') or ''} {c.get('pushed_key') or ''} "
                    f"{c.get('function_label') or ''} {c.get('enclosing_function') or ''}"
                )
                for c in (v.get("callsites") or ())
            )
        ]
        filtered_strings = [
            s
            for s in string_list
            if rx.search(f"{s.get('string_rva') or ''} {s.get('value') or ''}")
            or any(
                rx.search(
                    f"{r.get('insn_rva') or ''} {r.get('enclosing_function') or ''} {r.get('function_label') or ''}"
                )
                for r in (s.get("refs") or ())
            )
        ]
        filtered_consts = [
            c
            for c in constant_list
            if rx.search(f"{c.get('value') or ''} {c.get('kind') or ''}")
            or any(
                rx.search(
                    f"{r.get('insn_rva') or ''} {r.get('enclosing_function') or ''} {r.get('function_label') or ''}"
                )
                for r in (c.get("refs") or ())
            )
        ]
    else:
        filtered_apis = list(api_list)
        filtered_funcs = list(func_list)
        filtered_vms = list(vm_xrefs)
        filtered_strings = list(string_list)
        filtered_consts = list(constant_list)

    cap = limit if limit > 0 else max(len(filtered_apis), len(filtered_funcs), 1)
    summary = dict(full_rep.get("summary") or {})
    summary["matched_apis"] = len(filtered_apis)
    summary["matched_functions"] = len(filtered_funcs)
    summary["matched_vm_hubs"] = len(filtered_vms)
    summary["matched_strings"] = len(filtered_strings)
    summary["matched_constants"] = len(filtered_consts)

    return {
        "sample": full_rep.get("sample"),
        "arch": full_rep.get("arch"),
        "effective_image_base": full_rep.get("effective_image_base"),
        "query": query,
        "summary": summary,
        "vmt_slot_methods": full_rep.get("vmt_slot_methods") or {},
        "security_cookie_functions": full_rep.get("security_cookie_functions") or [],
        "security_cookie_vm_pairs": full_rep.get("security_cookie_vm_pairs") or [],
        "api_xrefs": filtered_apis[:cap],
        "function_xrefs": filtered_funcs[: min(cap, 150) if limit > 0 else len(filtered_funcs)],
        "vm_xrefs": filtered_vms[: min(cap, 50) if limit > 0 else len(filtered_vms)],
        "string_xrefs": filtered_strings[: min(cap, 80) if limit > 0 else len(filtered_strings)],
        "constant_xrefs": filtered_consts[: min(cap, 50) if limit > 0 else len(filtered_consts)],
    }
