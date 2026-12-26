"""Deobfuscating native/hybrid function disassembler for AI & human reverse engineering (v1.7).

Penetrates VMProtect inline import/relocation stubs inside unpacked ``.text`` functions so
LLMs (DeepSeek / Claude) and analysts can read business logic directly without fighting
fake ``0xC3`` (``ret``) trailer bytes or obfuscated ``50..57 E8`` prefix-split calls:

  1. **CFG-aware multi-basic-block recovery**: Follows local ``jcc`` and intra-function
     ``jmp`` edges via a sorted worklist, recovering cold error/exit blocks (e.g.
     ``ExitProcess``) that sit past an earlier ``ret``.
  2. **Real-time VMP inline stub penetration**:
     - Folds 6-byte ``push reg; call <.vmp_stub>`` (``PREFIX_SPLIT_CALL_STUB``) into a
       single clean ``call <Symbol>``.
     - Skips ``1..4`` unreachable junk trailer bytes (such as fake ``0xC3`` ``ret``) after
       proven ``CALL_STUB`` / ``DATA_MOV_STUB`` calls with ``retaddr_delta > 0``.
  3. **High-density inline annotations**:
     - External Win32 / CRT / companion C++ DLL symbols (with MSVC ``dbghelp`` demangling
       and ``mfc140u.dll`` 1-hop wrapper hints).
     - On-demand ASCII & UTF-16LE string literals from ``.rdata`` / ``.data`` (including
       short protocol tokens like ``L"stop"``, ``L"exit"``, ``L"expire"``, ``"POST"``).
     - C++ VMT indirect call slot mapping (``vmt[23]_VM_BRIDGE -> 0x4250B6``).
     - ``VM_ENTER`` callsites & keys, plus explicit ``[MSVC __security_check_cookie]`` tags.
"""

from __future__ import annotations

import heapq
from pathlib import Path
import re
import struct
import threading
from typing import Any

import lief

from . import core, namer, profiles, semantics, vmt, xrefs

_FALLBACK_ENV_LOCK = threading.RLock()


_HEX_TOK_RE = re.compile(r"\b0x([0-9a-fA-F]{4,16})\b")
_RIP_REL_RE = re.compile(r"\[\s*rip\s*([+-])\s*(0x[0-9a-fA-F]+|\d+)\s*\]", re.I)
_VMT_CALL_RE = re.compile(
    r"^(?:dword|qword)\s+ptr\s+\[\s*(e[a-z]{2}|r(?:[a-z0-9]{2}|[89]))(?:\s*\+\s*(0x[0-9a-fA-F]+|\d+))?\s*\]$",
    re.I,
)
_NORETURN_HINT_SUBSTRS = (
    "exitprocess", "terminateprocess", "ntterminateprocess", "fatalappexit",
    "_cxxthrowexception", "abort", "__fastfail", "raiseexception",
)


def _normalize_rva(
    raw_at: int | str,
    sample: core.SampleIdentity,
    eff_base: int,
) -> int:
    val = int(str(raw_at), 0) if isinstance(raw_at, str) else int(raw_at)
    if val >= sample.size_of_image:
        if eff_base <= val < eff_base + sample.size_of_image:
            return val - eff_base
        if sample.base <= val < sample.base + sample.size_of_image:
            return val - sample.base
    return val


def _try_read_string_at_rva(
    image: core.ImagePort,
    sample: core.SampleIdentity,
    rva: int,
    *,
    min_len: int = 2,
    max_chars: int = 96,
) -> tuple[str, str] | None:
    """Attempt to read a null-terminated UTF-16LE or ASCII string at ``rva`` inside a data section."""
    if rva <= 0 or rva >= sample.size_of_image:
        return None
    sec = sample.section_of(rva)
    if sec is None or sec.name_is_anomalous:
        return None
    if sec.name.lower() not in (".rdata", ".data", ".rodata", "data", ".rsrc"):
        return None
    raw = image.read(rva, max_chars * 2 + 2)
    if not raw or len(raw) < 4:
        return None

    # 1. Try UTF-16LE (printable ASCII codepoints `<c> 0x00` terminated by `0x00 0x00`)
    if 0x20 <= raw[0] <= 0x7E and raw[1] == 0x00:
        wchars: list[int] = []
        i = 0
        while i + 1 < len(raw) and len(wchars) < max_chars:
            lo, hi = raw[i], raw[i + 1]
            if lo == 0 and hi == 0:
                break
            if hi == 0 and (0x20 <= lo <= 0x7E or lo in (0x09, 0x0A, 0x0D)):
                wchars.append(lo)
            else:
                wchars = []
                break
            i += 2
        if len(wchars) >= min_len and i + 1 < len(raw) and raw[i] == 0 and raw[i + 1] == 0:
            txt = bytes(wchars).decode("ascii", errors="ignore")
            if any(ch.isalnum() or ch in "/\\:._-+%" for ch in txt):
                return (txt, "utf16le")

    # 2. Try ASCII (printable chars terminated by `0x00`)
    if 0x20 <= raw[0] <= 0x7E:
        achars: list[int] = []
        i = 0
        while i < len(raw) and len(achars) < max_chars:
            b = raw[i]
            if b == 0:
                break
            if 0x20 <= b <= 0x7E or b in (0x09, 0x0A, 0x0D):
                achars.append(b)
            else:
                achars = []
                break
            i += 1
        if len(achars) >= max(min_len, 3) and i < len(raw) and raw[i] == 0:
            txt = bytes(achars).decode("ascii", errors="ignore")
            if any(ch.isalnum() or ch in "/\\:._-+%" for ch in txt):
                return (txt, "ascii")

    return None


def _format_symbol_display(sym_dict: dict[str, Any] | None, fallback_va: int | None = None) -> str:
    if sym_dict:
        sym = str(sym_dict.get("symbol") or sym_dict.get("name") or "").strip()
        dem = str(sym_dict.get("demangled") or "").strip()
        if sym and dem and dem not in sym:
            # Keep concise C++ signature: `dll!demangled`
            mod_prefix = sym.split("!", 1)[0] + "!" if "!" in sym else ""
            # Strip calling-convention verbosity for compact readability
            clean_dem = (
                dem.replace("public: ", "")
                .replace("private: ", "")
                .replace("protected: ", "")
                .replace("__thiscall ", "")
                .replace("__stdcall ", "")
                .replace("__cdecl ", "")
                .replace("__fastcall ", "")
            )
            return f"{mod_prefix}{clean_dem}"
        if sym:
            return sym
    if fallback_va is not None:
        return f"0x{fallback_va:X}"
    return "<unresolved>"


def _looks_like_new_function_prologue(raw: bytes, arch: core.Arch) -> bool:
    if len(raw) < 4:
        return False
    if raw[:3] in (b"\x55\x8b\xec", b"\x55\x89\xe5"):
        return True
    if len(raw) >= 5 and raw[:5] == b"\x8b\xff\x55\x8b\xec":
        return True
    if arch is core.Arch.X64 and raw[:4] in (
        b"\x55\x48\x89\xe5",
        b"\x48\x89\x5c\x24",
        b"\x48\x89\x4c\x24",
        b"\x40\x53\x48\x83",
        b"\x40\x55\x48\x83",
    ):
        return True
    return False


def _is_local_cookie_call(
    image: core.ImagePort,
    sample: core.SampleIdentity,
    cs_rva: int,
    md: Any,
) -> bool:
    if cs_rva < 4:
        return False
    pre = image.read(max(0, cs_rva - 10), min(10, cs_rva)) or b""
    if sample.arch is core.Arch.X64:
        has_xor = (
            b"\x48\x33\xcc" in pre or b"\x48\x31\xe1" in pre
            or b"\x48\x33\xcd" in pre or b"\x48\x31\xe9" in pre
        )
    else:
        has_xor = (
            b"\x33\xcd" in pre or b"\x31\xe9" in pre
            or b"\x33\xcc" in pre or b"\x31\xe1" in pre
        )
    if not has_xor:
        return False
    post = image.read(cs_rva + 5, 20) or b""
    for ins in list(md.disasm(post, cs_rva + 5))[:5]:
        mn = ins.mnemonic.lower()
        if mn in ("ret", "retn", "jmp"):
            return True
        if mn == "call" or (mn.startswith("j") and mn != "jmp"):
            return False
    return False


def disasm_native_function(
    pe_path: str | Path,
    at_rva: int | str,
    *,
    image_path: str | Path | None = None,
    lab_dir: str | Path | None = None,
    max_insns: int = 220,
    ctx: core.AnalysisContext | None = None,
    xrefs_rep: dict[str, Any] | None = None,
    authority: namer.SymbolAuthority | None = None,
) -> dict[str, Any]:
    """Disassemble a native/hybrid function at ``at_rva``, penetrating VMP inline import stubs,
    skipping proven fake trailer bytes (e.g. ``0xC3``), folding 6B ``PREFIX_SPLIT_CALL_STUB``
    pairs, and emitting inline API / C++ / String / VMT / VM_ENTER annotations."""
    if ctx is None:
        ctx = core.build_context(pe_path, image_path, verbose=False)
    sample = ctx.sample
    image = ctx.image
    eff_base = ctx.effective_base
    mask = 0xFFFFFFFFFFFFFFFF if sample.arch is core.Arch.X64 else 0xFFFFFFFF
    ptr_size = 8 if sample.arch is core.Arch.X64 else 4

    fn_rva = _normalize_rva(at_rva, sample, eff_base)
    if not (0 < fn_rva < sample.size_of_image):
        raise ValueError(f"at_rva 0x{fn_rva:X} is outside image size 0x{sample.size_of_image:X}")
    fn_sec = sample.section_of(fn_rva)
    if fn_sec is None:
        raise ValueError(f"at_rva 0x{fn_rva:X} does not fall inside any PE section")

    # Reuse cached static disassembly environment (`authority`, `static_pe_imports`, `vmt_slot_best`,
    # `prof`, `pdata_ranges`) on `ctx` to avoid re-running LIEF PE parsing, DLL export loading,
    # and full VMT scanning on every call (25x+ faster & eliminates C++ heap growth).
    eff_lab = lab_dir
    mod_json_p = core.find_modules_json(image_path)
    if eff_lab is None and mod_json_p is not None:
        eff_lab = str(mod_json_p.parent)
    env_key = f"{eff_lab or ''}|{image_path or ''}"
    ctx_lock = getattr(ctx, "_cache_lock", None) or _FALLBACK_ENV_LOCK
    with ctx_lock:
        env_cache: dict[str, dict[str, Any]] | None = getattr(ctx, "_vmplens_disasm_env", None)
        if env_cache is None:
            env_cache = {}
            setattr(ctx, "_vmplens_disasm_env", env_cache)
        cached_env = env_cache.get(env_key)
        cached_env_snap = dict(cached_env) if cached_env is not None else None

    caller_supplied_auth = authority is not None
    if authority is None:
        if cached_env_snap is not None and cached_env_snap.get("authority") is not None:
            authority = cached_env_snap["authority"]
        else:
            authority = namer.SymbolAuthority.from_lab_dir(
                eff_lab if eff_lab is not None else sample.path.parent,
                arch=sample.arch,
                host_name=sample.path.name,
            )
            authority.add_search_dir(sample.path.parent, high_priority=True)
            if mod_json_p is not None:
                authority._load_modules_json(mod_json_p)

    if cached_env_snap is not None and cached_env_snap.get("static_pe_imports") is not None:
        static_pe_imports: dict[int, tuple[str, str]] = cached_env_snap["static_pe_imports"]
    else:
        static_pe_imports = {}
        if Path(pe_path).is_file():
            try:
                pe_obj = lief.PE.parse(str(pe_path))
                if pe_obj is not None:
                    for imp in pe_obj.imports:
                        d_nm = (imp.name or "unknown.dll").lower()
                        for ent in imp.entries:
                            # LIEF ImportEntry.iat_address is already an RVA
                            iat_rva = int(ent.iat_address)
                            if iat_rva > 0:
                                static_pe_imports[iat_rva] = (d_nm, ent.name or f"ord_{ent.ordinal}")
            except Exception:
                pass

    # Prefer explicit `xrefs_rep`, else cached full xrefs on `ctx` if available
    eff_xrefs = xrefs_rep if xrefs_rep is not None else getattr(ctx, "_vmplens_xrefs_full", None)

    vmt_slot_best: dict[int, dict[str, Any]] = {}
    cookie_funcs: set[int] = set()
    fn_label = f"sub_{fn_rva:X}"
    fn_labels_idx: dict[str, str] | None = None
    if eff_xrefs is not None:
        for slot_hex, m_list in (eff_xrefs.get("vmt_slot_methods") or {}).items():
            try:
                s_off_i = int(slot_hex, 0)
            except ValueError:
                continue
            chosen = next((m for m in m_list if m.get("target_vm_callsite")), None) or (m_list[0] if m_list else None)
            if chosen:
                vmt_slot_best[s_off_i] = chosen
        for cf in eff_xrefs.get("security_cookie_functions") or []:
            try:
                cookie_funcs.add(int(cf, 0))
            except ValueError:
                pass
        if cached_env_snap is not None and cached_env_snap.get("xrefs_obj_id") == id(eff_xrefs):
            fn_labels_idx = cached_env_snap.get("xrefs_fn_labels")
        if fn_labels_idx is None:
            fn_labels_idx = {
                str(f_rec.get("function_rva") or "").lower(): str(f_rec["label"])
                for f_rec in (eff_xrefs.get("function_xrefs") or [])
                if f_rec.get("label")
            }
            if cached_env is not None:
                with ctx_lock:
                    cached_env["xrefs_fn_labels"] = fn_labels_idx
                    cached_env["xrefs_obj_id"] = id(eff_xrefs)
        lbl_hit = fn_labels_idx.get(f"0x{fn_rva:x}")
        if lbl_hit:
            fn_label = lbl_hit
    elif cached_env_snap is not None and cached_env_snap.get("vmt_slot_best") is not None:
        vmt_slot_best = cached_env_snap["vmt_slot_best"]
    else:
        try:
            vmt_rep = vmt.analyze_vmt(pe_path, image_path=image_path, ctx=ctx)
            for m in vmt_rep.get("methods", []):
                s_off_i = int(str(m.get("slot_offset", "0x0")), 0)
                if s_off_i not in vmt_slot_best or "VM_BRIDGE" in str(m.get("archetype")):
                    m_rec = {
                        "index": int(m["index"]),
                        "slot_offset": f"0x{s_off_i:X}",
                        "method_rva": m.get("rva"),
                        "archetype": m.get("archetype"),
                        "label": f"vmt[{m['index']}]_{m['archetype']}",
                    }
                    if "VM_BRIDGE" in str(m.get("archetype")) and m.get("rva"):
                        m_rva_i = int(str(m["rva"]), 0)
                        tr_m = core.resolve_entry_trampoline(image, sample, m_rva_i)
                        if tr_m is not None:
                            m_rec["target_vm_callsite"] = f"0x{tr_m[0]:X}"
                            m_rec["vm_enter_rva"] = f"0x{tr_m[1]:X}"
                            m_rec["pushed_key"] = f"0x{tr_m[2]:08X}"
                    vmt_slot_best[s_off_i] = m_rec
        except Exception:
            pass

    if cached_env_snap is not None and cached_env_snap.get("prof") is not None:
        prof = cached_env_snap["prof"]
    else:
        prof, _ = profiles.classify_vmp_version(sample, image=image)

    # Cache `.pdata` ranges on `env_cache` to avoid rescanning `.pdata` on every disasm call
    pdata_ranges: list[tuple[int, int]] | None = cached_env_snap.get("pdata_ranges") if cached_env_snap else None
    if pdata_ranges is None:
        pdata_ranges = []
        if sample.arch is core.Arch.X64:
            for sec in sample.sections:
                if sec.name.lower() == ".pdata":
                    p_raw = core.section_bytes(image, sec)
                    for off in range(0, len(p_raw) - 11, 12):
                        beg, end_r, unw = struct.unpack_from("<III", p_raw, off)
                        if unw > 0 and 0 < beg < end_r <= sample.size_of_image:
                            pdata_ranges.append((beg, end_r))
            pdata_ranges.sort()

    if cached_env_snap is None and not caller_supplied_auth:
        with ctx_lock:
            env_cache.setdefault(
                env_key,
                {
                    "authority": authority,
                    "static_pe_imports": static_pe_imports,
                    "vmt_slot_best": vmt_slot_best,
                    "prof": prof,
                    "pdata_ranges": pdata_ranges,
                    "xrefs_fn_labels": fn_labels_idx,
                    "xrefs_obj_id": id(eff_xrefs) if eff_xrefs is not None else 0,
                },
            )

    # Determine optional `.pdata` exact upper bound on x64 via binary search
    pdata_end: int | None = None
    if pdata_ranges:
        import bisect as _bisect
        lo_i = _bisect.bisect_right(pdata_ranges, (fn_rva, 0xFFFFFFFF)) - 1
        if lo_i >= 0 and pdata_ranges[lo_i][0] <= fn_rva < pdata_ranges[lo_i][1]:
            pdata_end = pdata_ranges[lo_i][1]

    max_func_end = min(fn_sec.end, pdata_end if pdata_end is not None else (fn_rva + 0x4000))
    md = core._md_for(sample.arch)

    vm_enter_set = {ve.enter_rva for ve in ctx.vm_enters}
    vm_cs_map: dict[int, tuple[int, int]] = {}
    for vi in ctx.vm_enters:
        for cs in vi.callsites:
            vm_cs_map[cs.callsite_rva] = (vi.enter_rva, cs.pushed_key)
            if cs.bridge_rva is not None:
                vm_cs_map[cs.bridge_rva] = (vi.enter_rva, cs.pushed_key)

    stub_cache: dict[tuple[int, int | None], semantics.StubResolution] = {}
    tramp_cache: dict[int, tuple[int, int, int, str] | None] = {}
    str_cache: dict[int, tuple[str, str] | None] = {}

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

    def _lookup_string_for_va(va_val: int) -> tuple[int, str, str] | None:
        rva_cand = -1
        if eff_base <= va_val < eff_base + sample.size_of_image:
            rva_cand = va_val - eff_base
        elif sample.base <= va_val < sample.base + sample.size_of_image:
            rva_cand = va_val - sample.base
        if rva_cand <= 0:
            return None
        if rva_cand not in str_cache:
            str_cache[rva_cand] = _try_read_string_at_rva(image, sample, rva_cand)
        hit = str_cache[rva_cand]
        return (rva_cand, hit[0], hit[1]) if hit is not None else None

    def _lookup_string_for_rva(rva_cand: int) -> tuple[int, str, str] | None:
        if rva_cand <= 0 or rva_cand >= sample.size_of_image:
            return None
        if rva_cand not in str_cache:
            str_cache[rva_cand] = _try_read_string_at_rva(image, sample, rva_cand)
        hit = str_cache[rva_cand]
        return (rva_cand, hit[0], hit[1]) if hit is not None else None

    def _resolve_iat_slot(slot_rva: int) -> str | None:
        raw_ptr = image.read(slot_rva, ptr_size)
        t_va = int.from_bytes(raw_ptr, "little") if (raw_ptr and len(raw_ptr) == ptr_size) else None
        if t_va and t_va > 0x10000:
            verd = authority.lookup(t_va, memory_image=image, sample=sample)
            if verd.kind not in (namer.SymbolKind.NO_SYMBOL, namer.SymbolKind.INTERNAL):
                return _format_symbol_display(verd.to_dict(), t_va)
        if slot_rva in static_pe_imports:
            dll_nm, fn_nm = static_pe_imports[slot_rva]
            mapped = namer._map_apiset_dll(dll_nm) or dll_nm
            dem = namer.demangle_msvc(fn_nm)
            return _format_symbol_display({"symbol": f"{mapped}!{fn_nm}", "demangled": dem})
        if t_va and t_va > 0x10000:
            verd = authority.lookup(t_va, memory_image=image, sample=sample)
            return _format_symbol_display(verd.to_dict(), t_va)
        return None

    # Worklist CFG disassembly (priority queue ordered by RVA)
    worklist: list[int] = [fn_rva]
    queued_starts: set[int] = {fn_rva}
    branch_targets: set[int] = set()
    visited_insns: set[int] = set()
    blocks_by_start: dict[int, list[dict[str, Any]]] = {}

    stubs_penetrated = 0
    fake_trailers_skipped = 0
    prefix_splits_folded = 0
    total_insns = 0
    max_budget = max(16, int(max_insns))

    decision_branches: list[dict[str, Any]] = []
    execution_outline: list[str] = []
    referenced_strings: list[dict[str, Any]] = []
    seen_str_rvas: set[int] = set()
    external_calls: list[dict[str, Any]] = []
    vm_calls_seen: list[dict[str, Any]] = []
    vmt_calls_seen: list[dict[str, Any]] = []

    def _enqueue(target_rva: int, *, is_jcc: bool) -> bool:
        if not (fn_rva <= target_rva < max_func_end):
            return False
        t_sec = sample.section_of(target_rva)
        if t_sec is None or t_sec.name != fn_sec.name:
            return False
        if not is_jcc and target_rva != fn_rva:
            head_t = image.read(target_rva, 8) or b""
            if _looks_like_new_function_prologue(head_t, sample.arch):
                return False
        branch_targets.add(target_rva)
        if target_rva not in queued_starts and target_rva not in visited_insns:
            queued_starts.add(target_rva)
            heapq.heappush(worklist, target_rva)
        return True

    while worklist and total_insns < max_budget:
        blk_start = heapq.heappop(worklist)
        if blk_start in visited_insns:
            continue
        blk_rows: list[dict[str, Any]] = []
        pc = blk_start
        prev_cmp_text = ""

        while pc < max_func_end and total_insns < max_budget:
            if pc in visited_insns:
                break
            buf = image.read(pc, 16)
            if not buf:
                break

            # Special Pattern A: 6-byte `50..57 E8 <rel32>` (`PREFIX_SPLIT_CALL_STUB`)
            if len(buf) >= 6 and 0x50 <= buf[0] <= 0x57 and buf[1] == 0xE8:
                rel_ps = struct.unpack_from("<i", buf, 2)[0]
                tgt_ps = (pc + 6 + rel_ps) & mask
                t_sec_ps = sample.section_of(tgt_ps)
                if t_sec_ps is not None and t_sec_ps.name_is_anomalous and tgt_ps not in vm_enter_set:
                    res_ps = _get_stub(tgt_ps, pc + 1)
                    if res_ps.resolved and res_ps.stub_type == "PREFIX_SPLIT_CALL_STUB":
                        sym_txt = _format_symbol_display(res_ps.symbol, res_ps.target_va)
                        comment = f"[PREFIX_SPLIT_CALL_STUB 6B folded, stub=0x{tgt_ps:X}]"
                        blk_rows.append({
                            "rva": pc,
                            "mnemonic": "call",
                            "op_str": sym_txt,
                            "comment": comment,
                            "raw_size": 6,
                        })
                        visited_insns.add(pc)
                        visited_insns.add(pc + 1)
                        total_insns += 1
                        stubs_penetrated += 1
                        prefix_splits_folded += 1
                        external_calls.append({"rva": f"0x{pc:X}", "api": sym_txt, "stub_type": res_ps.stub_type})
                        execution_outline.append(f"0x{pc:X}: call {sym_txt}")
                        pc += 6
                        if any(nr in sym_txt.lower() for nr in _NORETURN_HINT_SUBSTRS):
                            blk_rows[-1]["comment"] += " [noreturn]"
                            break
                        continue

            # Special Pattern B: `90 E9 <rel32>` VMP thunk
            if len(buf) >= 6 and buf[0] == 0x90 and buf[1] == 0xE9:
                rel_ne = struct.unpack_from("<i", buf, 2)[0]
                tgt_ne = (pc + 6 + rel_ne) & mask
                t_sec_ne = sample.section_of(tgt_ne)
                if t_sec_ne is not None and t_sec_ne.name_is_anomalous:
                    res_ne = _get_stub(tgt_ne, pc + 1)
                    if res_ne.resolved:
                        sym_txt = _format_symbol_display(res_ne.symbol, res_ne.target_va)
                        blk_rows.append({
                            "rva": pc,
                            "mnemonic": "jmp",
                            "op_str": sym_txt,
                            "comment": f"[{res_ne.stub_type} -> 0x{tgt_ne:X}]",
                            "raw_size": 6,
                        })
                        visited_insns.add(pc)
                        total_insns += 1
                        stubs_penetrated += 1
                        external_calls.append({"rva": f"0x{pc:X}", "api": sym_txt, "stub_type": res_ne.stub_type})
                        execution_outline.append(f"0x{pc:X}: jmp {sym_txt}")
                        break

            ins = next(iter(md.disasm(buf, pc, count=1)), None)
            if ins is None:
                break

            visited_insns.add(pc)
            total_insns += 1
            mn = ins.mnemonic.lower()
            op_s = ins.op_str.strip()
            ib = bytes(ins.bytes)
            comments: list[str] = []
            next_pc = pc + ins.size
            stop_block = False

            # Track comparisons/tests for decision branch summaries
            if mn in ("cmp", "test"):
                prev_cmp_text = f"{mn} {op_s}"

            # 1. `68 <key>; E8/E9 <vm_enter>` inline VM callsite
            if mn == "push" and len(ib) == 5 and ib[0] == 0x68 and pc in vm_cs_map:
                ve_rva, p_key = vm_cs_map[pc]
                comments.append(f"VM_KEY=0x{p_key:08X} -> VM_ENTER 0x{ve_rva:X}")

            # 2. Direct `call rel32` (`E8`)
            if mn == "call" and len(ib) == 5 and ib[0] == 0xE8:
                rel_c = struct.unpack_from("<i", ib, 1)[0]
                tgt_c = (pc + 5 + rel_c) & mask
                t_sec_c = sample.section_of(tgt_c)
                if tgt_c in vm_enter_set:
                    comments.append(f"[VM_ENTER 0x{tgt_c:X}]")
                    vm_calls_seen.append({"rva": f"0x{pc:X}", "vm_enter_rva": f"0x{tgt_c:X}"})
                    execution_outline.append(f"0x{pc:X}: call VM_ENTER 0x{tgt_c:X}")
                elif t_sec_c is not None and t_sec_c.name_is_anomalous:
                    tr_hit = _get_tramp(tgt_c)
                    if tr_hit is not None:
                        comments.append(f"[VM_ENTER 0x{tr_hit[1]:X}, key=0x{tr_hit[2]:08X}]")
                        vm_calls_seen.append({
                            "rva": f"0x{pc:X}",
                            "callsite_rva": f"0x{tr_hit[0]:X}",
                            "vm_enter_rva": f"0x{tr_hit[1]:X}",
                            "pushed_key": f"0x{tr_hit[2]:08X}",
                        })
                        execution_outline.append(f"0x{pc:X}: call VM_ENTER 0x{tr_hit[1]:X} (key=0x{tr_hit[2]:08X})")
                    else:
                        res_c = _get_stub(tgt_c, pc)
                        if res_c.resolved:
                            sym_txt = _format_symbol_display(res_c.symbol, res_c.target_va)
                            stubs_penetrated += 1
                            delta = res_c.retaddr_delta
                            if res_c.stub_type == "DATA_MOV_STUB" and res_c.dest_reg:
                                mn = "mov"
                                op_s = f"{res_c.dest_reg}, {sym_txt}"
                                comments.append(f"[DATA_MOV_STUB -> 0x{tgt_c:X}]")
                            else:
                                op_s = sym_txt
                                comments.append(f"[{res_c.stub_type} -> 0x{tgt_c:X}]")
                            if 1 <= delta <= 4:
                                junk = image.read(pc + 5, delta) or b""
                                comments.append(f"[skips +{delta}B junk 0x{junk.hex().upper()}]")
                                next_pc = pc + 5 + delta
                                fake_trailers_skipped += 1
                            external_calls.append({"rva": f"0x{pc:X}", "api": sym_txt, "stub_type": res_c.stub_type})
                            execution_outline.append(f"0x{pc:X}: {mn} {op_s}")
                            if any(nr in sym_txt.lower() for nr in _NORETURN_HINT_SUBSTRS):
                                comments.append("[noreturn]")
                                stop_block = True
                        else:
                            comments.append(f"[.vmp_call 0x{tgt_c:X}]")
                else:
                    # Target is inside `.text` (native callee, wrapper, or GS cookie check)
                    if tgt_c in cookie_funcs or _is_local_cookie_call(image, sample, pc, md):
                        comments.append("[MSVC __security_check_cookie]")
                    else:
                        tr_w = _get_tramp(tgt_c)
                        if tr_w is not None:
                            comments.append(f"[-> VM_ENTER 0x{tr_w[1]:X}, key=0x{tr_w[2]:08X}]")
                            vm_calls_seen.append({
                                "rva": f"0x{pc:X}",
                                "callsite_rva": f"0x{tr_w[0]:X}",
                                "vm_enter_rva": f"0x{tr_w[1]:X}",
                                "pushed_key": f"0x{tr_w[2]:08X}",
                            })
                            execution_outline.append(f"0x{pc:X}: call sub_{tgt_c:X} -> VM_ENTER 0x{tr_w[1]:X}")
                        else:
                            # Check 1-hop native IAT thunk (`FF 25`) or VMP stub thunk
                            fwd = xrefs._inspect_wrapper_target(image, tgt_c, mask, sample.size_of_image)
                            resolved_w = None
                            if fwd is not None and (s_fw := sample.section_of(fwd)) is not None and s_fw.name_is_anomalous:
                                res_fw = _get_stub(fwd, tgt_c)
                                if res_fw.resolved:
                                    resolved_w = _format_symbol_display(res_fw.symbol, res_fw.target_va)
                            if resolved_w is None:
                                head_t = image.read(tgt_c, 6) or b""
                                if len(head_t) >= 6 and head_t[0] == 0xFF and head_t[1] == 0x25:
                                    if sample.arch is core.Arch.X64:
                                        s_rva = (tgt_c + 6 + struct.unpack_from("<i", head_t, 2)[0]) & 0xFFFFFFFF
                                    else:
                                        imm_v = struct.unpack_from("<I", head_t, 2)[0]
                                        s_rva = imm_v - eff_base if eff_base <= imm_v < eff_base + sample.size_of_image else (imm_v - sample.base)
                                    if 0 < s_rva < sample.size_of_image:
                                        resolved_w = _resolve_iat_slot(s_rva)
                            if resolved_w:
                                op_s = resolved_w
                                comments.append(f"[thunk 0x{tgt_c:X}]")
                                external_calls.append({"rva": f"0x{pc:X}", "api": resolved_w, "stub_type": "THUNK"})
                                execution_outline.append(f"0x{pc:X}: call {resolved_w}")
                                if any(nr in resolved_w.lower() for nr in _NORETURN_HINT_SUBSTRS):
                                    comments.append("[noreturn]")
                                    stop_block = True

            # 3. Direct native IAT `FF 15` / `FF 25` (`call/jmp [IAT]`)
            elif len(ib) >= 6 and ib[0] == 0xFF and ib[1] in (0x15, 0x25):
                if sample.arch is core.Arch.X64:
                    slot_rva = (pc + ins.size + struct.unpack_from("<i", ib, 2)[0]) & 0xFFFFFFFF
                else:
                    imm_v = struct.unpack_from("<I", ib, 2)[0]
                    slot_rva = (
                        imm_v - eff_base if eff_base <= imm_v < eff_base + sample.size_of_image
                        else (imm_v - sample.base if sample.base <= imm_v < sample.base + sample.size_of_image else -1)
                    )
                if 0 < slot_rva < sample.size_of_image:
                    sym_iat = _resolve_iat_slot(slot_rva)
                    if sym_iat:
                        comments.append(f"API: {sym_iat}")
                        external_calls.append({"rva": f"0x{pc:X}", "api": sym_iat, "stub_type": "NATIVE_IAT"})
                        execution_outline.append(f"0x{pc:X}: {mn} {sym_iat}")
                        if any(nr in sym_iat.lower() for nr in _NORETURN_HINT_SUBSTRS):
                            comments.append("[noreturn]")
                            stop_block = True
                if ib[1] == 0x25:
                    stop_block = True

            # 4. VMT indirect call `call dword/qword ptr [reg + offset]`
            elif mn == "call" and "[" in op_s:
                m_vmt = _VMT_CALL_RE.match(op_s)
                if m_vmt:
                    slot_off_i = int(m_vmt.group(2), 0) if m_vmt.group(2) else 0
                    slot_m = vmt_slot_best.get(slot_off_i)
                    if slot_m:
                        vm_extra = f" (callsite {slot_m['target_vm_callsite']})" if slot_m.get("target_vm_callsite") else ""
                        comments.append(f"vmt_slot +0x{slot_off_i:X} -> {slot_m['label']}{vm_extra}")
                        vmt_calls_seen.append({
                            "rva": f"0x{pc:X}",
                            "slot_offset": f"0x{slot_off_i:X}",
                            "vmt_label": slot_m["label"],
                            "target_vm_callsite": slot_m.get("target_vm_callsite"),
                        })
                        execution_outline.append(
                            f"0x{pc:X}: call [{m_vmt.group(1)}+0x{slot_off_i:X}] -> {slot_m['label']}{vm_extra}"
                        )
                    elif slot_off_i > 0:
                        comments.append(f"vmt_slot +0x{slot_off_i:X} (idx {slot_off_i // ptr_size})")

            # 5. Control-flow transfers (`jcc`, `jmp`, `ret`, `int3`)
            elif mn == "jmp":
                stop_block = True
                if "[" not in op_s:
                    try:
                        tgt_j = int(op_s, 0) & mask
                        t_sec_j = sample.section_of(tgt_j)
                        if t_sec_j is not None and t_sec_j.name_is_anomalous:
                            tr_j = _get_tramp(tgt_j)
                            if tr_j is not None:
                                comments.append(f"[tail -> VM_ENTER 0x{tr_j[1]:X}, key=0x{tr_j[2]:08X}]")
                            else:
                                res_j = _get_stub(tgt_j, pc)
                                if res_j.resolved:
                                    sym_j = _format_symbol_display(res_j.symbol, res_j.target_va)
                                    op_s = sym_j
                                    comments.append(f"[{res_j.stub_type} -> 0x{tgt_j:X}]")
                                    stubs_penetrated += 1
                                    external_calls.append({"rva": f"0x{pc:X}", "api": sym_j, "stub_type": res_j.stub_type})
                                    execution_outline.append(f"0x{pc:X}: jmp {sym_j}")
                        elif _enqueue(tgt_j, is_jcc=False):
                            comments.append(f"-> loc_0x{tgt_j:X}")
                    except ValueError:
                        pass
            elif mn.startswith("j") and mn != "jmp":
                if "[" not in op_s:
                    try:
                        tgt_jc = int(op_s, 0) & mask
                        if _enqueue(tgt_jc, is_jcc=True):
                            comments.append(f"branch -> loc_0x{tgt_jc:X}")
                        decision_branches.append({
                            "rva": f"0x{pc:X}",
                            "condition": prev_cmp_text or None,
                            "mnemonic": mn,
                            "target": f"0x{tgt_jc:X}",
                        })
                    except ValueError:
                        pass
            elif mn in ("ret", "retn", "retf", "iret", "iretd", "iretq", "int3", "ud2", "hlt"):
                stop_block = True

            # 6. Inline String & Win32 IOCTL operand annotations
            if mn not in ("call", "jmp") and not mn.startswith("j"):
                # x64 RIP-relative `[rip + disp]`
                if sample.arch is core.Arch.X64:
                    m_rip = _RIP_REL_RE.search(op_s)
                    if m_rip:
                        d_v = int(m_rip.group(2), 0)
                        if m_rip.group(1) == "-":
                            d_v = -d_v
                        s_hit = _lookup_string_for_rva((pc + ins.size + d_v) & 0xFFFFFFFF)
                        if s_hit is not None:
                            s_rva_h, s_txt_h, s_enc_h = s_hit
                            pfx = "L" if s_enc_h == "utf16le" else ""
                            comments.append(f'str={pfx}"{s_txt_h[:64]}"')
                            if s_rva_h not in seen_str_rvas:
                                seen_str_rvas.add(s_rva_h)
                                referenced_strings.append({
                                    "insn_rva": f"0x{pc:X}",
                                    "string_rva": f"0x{s_rva_h:X}",
                                    "encoding": s_enc_h,
                                    "value": s_txt_h,
                                })
                                execution_outline.append(f'0x{pc:X}: str {pfx}"{s_txt_h[:64]}"')
                # Hex immediates (x86 string VAs & Win32 IOCTL constants)
                for m_hex in _HEX_TOK_RE.finditer(op_s):
                    val_h = int(m_hex.group(1), 16)
                    s_hit = _lookup_string_for_va(val_h)
                    if s_hit is not None:
                        s_rva_h, s_txt_h, s_enc_h = s_hit
                        pfx = "L" if s_enc_h == "utf16le" else ""
                        comments.append(f'str={pfx}"{s_txt_h[:64]}"')
                        if s_rva_h not in seen_str_rvas:
                            seen_str_rvas.add(s_rva_h)
                            referenced_strings.append({
                                "insn_rva": f"0x{pc:X}",
                                "string_rva": f"0x{s_rva_h:X}",
                                "encoding": s_enc_h,
                                "value": s_txt_h,
                            })
                            execution_outline.append(f'0x{pc:X}: str {pfx}"{s_txt_h[:64]}"')
                    elif xrefs._is_plausible_ioctl(val_h, eff_base, sample):
                        comments.append(f"IOCTL 0x{val_h:08X}")

            blk_rows.append({
                "rva": pc,
                "mnemonic": mn,
                "op_str": op_s,
                "comment": " ; ".join(comments),
                "raw_size": ins.size,
            })

            if stop_block:
                break
            pc = next_pc

        if blk_rows:
            blocks_by_start[blk_start] = blk_rows

    # Collect actionable virtualized callsite RVAs so AI immediately knows to escalate to `vmp_decompile`
    vm_decompile_targets: list[str] = []
    seen_vm_t: set[str] = set()
    for vc in vm_calls_seen:
        cand_r = str(vc.get("callsite_rva") or vc.get("rva") or "").strip()
        if cand_r and cand_r.upper() not in seen_vm_t:
            seen_vm_t.add(cand_r.upper())
            vm_decompile_targets.append(cand_r)
    for vmc in vmt_calls_seen:
        cand_r = str(vmc.get("target_vm_callsite") or "").strip()
        if cand_r and cand_r.upper() not in seen_vm_t:
            seen_vm_t.add(cand_r.upper())
            vm_decompile_targets.append(cand_r)

    # Render ordered annotated assembly listing
    ordered_starts = sorted(blocks_by_start.keys())
    asm_lines: list[str] = [
        f"; Function {fn_label} @ RVA 0x{fn_rva:X} (VA 0x{eff_base + fn_rva:X}, {sample.arch.value})",
        f"; Blocks={len(ordered_starts)} Insns={total_insns} StubsPenetrated={stubs_penetrated} "
        f"FakeTrailersSkipped={fake_trailers_skipped} PrefixSplitsFolded={prefix_splits_folded}",
    ]
    if vm_decompile_targets:
        sample_ts = ", ".join(vm_decompile_targets[:5])
        asm_lines.append(
            f'; [VMPLens Hint] {len(vm_decompile_targets)} virtualized VM_ENTER/VM_BRIDGE target(s) ({sample_ts}) '
            f'-> call vmp_decompile(at_rva="{vm_decompile_targets[0]}") for Unicorn+Z3 Pseudo-C'
        )
    for b_idx, b_start in enumerate(ordered_starts):
        if b_idx > 0 or b_start in branch_targets:
            asm_lines.append(f"loc_0x{b_start:X}:")
        for row in blocks_by_start[b_start]:
            body = f"0x{row['rva']:08X}  {row['mnemonic']:<8} {row['op_str']}".rstrip()
            if row["comment"]:
                asm_lines.append(f"{body:<58} ; {row['comment']}")
            else:
                asm_lines.append(body)

    out_rep: dict[str, Any] = {
        "sample": str(sample.path),
        "arch": sample.arch.value,
        "effective_image_base": f"0x{eff_base:X}",
        "function_rva": f"0x{fn_rva:X}",
        "function_va": f"0x{eff_base + fn_rva:X}",
        "label": fn_label,
        "blocks_recovered": len(ordered_starts),
        "instructions_decoded": total_insns,
        "stubs_penetrated": stubs_penetrated,
        "fake_trailers_skipped": fake_trailers_skipped,
        "prefix_splits_folded": prefix_splits_folded,
        "annotated_asm": "\n".join(asm_lines),
        "decision_branches": decision_branches[:40],
        "execution_outline": execution_outline[:80],
        "referenced_strings": referenced_strings[:40],
        "external_calls": external_calls[:60],
        "vm_calls": vm_calls_seen[:25],
        "vmt_calls": vmt_calls_seen[:25],
    }
    if vm_decompile_targets:
        out_rep["vm_next_step"] = {
            "recommended_tool": "vmp_decompile",
            "reason": (
                "This function invokes VMProtect-virtualized code. Call `vmp_decompile` directly on these "
                "callsites to recover Unicorn+Z3 structured Pseudo-C and resolved Win32 APIs instead of guessing."
            ),
            "callsite_rvas": vm_decompile_targets[:8],
            "example_args": {
                "pe_path": str(sample.path),
                "at_rva": vm_decompile_targets[0],
                "mode": "auto",
            },
        }
    return out_rep
