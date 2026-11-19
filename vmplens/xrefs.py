"""Whole-binary bidirectional cross-reference graph (Phase 2 — Module O7).

Connects unpacked native functions (and C++ VMT virtual methods) to:
  1. Decrypted VMProtect IAT relocation stubs (``CALL_STUB``, ``PREFIX_SPLIT_CALL_STUB``,
     ``TAIL_JMP_STUB``, ``DATA_MOV_STUB``, and ``PRE_LOADER_*``), with full symbol + MSVC
     C++ demangled names from ``namer.SymbolAuthority``.
  2. Virtualized function transitions (``push <imm32_key>; call/jmp <VM_ENTER>`` and WOW64
     ``0x33`` Heaven's Gate sub-VM bridges).

Supports fast regex filtering via ``query`` across API names, demangled C++ signatures,
DLL names, VMT method labels, and hex RVAs.
"""

from __future__ import annotations

from bisect import bisect_right
from collections import defaultdict
from pathlib import Path
import re
import struct
from typing import Any

from . import core, semantics, vmt


def _discover_code_functions(
    image: core.ImagePort,
    sample: core.SampleIdentity,
    vmt_labels: dict[int, str],
) -> tuple[list[int], dict[int, str]]:
    """Collect candidate function start RVAs across non-VMP code sections."""
    starts: set[int] = set(vmt_labels.keys())
    labels: dict[int, str] = dict(vmt_labels)

    code_secs = [s for s in sample.sections if not s.name_is_anomalous]
    if not code_secs:
        code_secs = list(sample.sections)

    mask = 0xFFFFFFFFFFFFFFFF if sample.arch is core.Arch.X64 else 0xFFFFFFFF

    for sec in code_secs:
        raw = core.section_bytes(image, sec)
        n = len(raw)
        if n < 6:
            continue

        # 1. Direct `E8 <rel32>` call targets landing inside non-VMP code sections
        for i in range(0, n - 5):
            if raw[i] == 0xE8:
                rel = struct.unpack_from("<i", raw, i + 1)[0]
                tgt = (sec.va + i + 5 + rel) & mask
                t_sec = sample.section_of(tgt)
                if t_sec is not None and not t_sec.name_is_anomalous:
                    # Exclude `90 E9` inline VMP thunks from function starts
                    off_in_t = tgt - t_sec.va
                    if not (t_sec == sec and 0 <= off_in_t + 2 <= n and raw[off_in_t : off_in_t + 2] == b"\x90\xe9"):
                        starts.add(tgt)

        # 2. Standard x86 / x64 prologues aligned at section start or after `CC` / `C3` / `C2 xx xx`
        for i in range(0, n - 5):
            at_boundary = (
                i == 0
                or raw[i - 1] in (0xCC, 0xC3)
                or (i >= 3 and raw[i - 3] == 0xC2)
            )
            if not at_boundary:
                continue
            b5 = raw[i : i + 5]
            if (
                b5[:3] == b"\x55\x8b\xec"                      # push ebp; mov ebp, esp
                or b5 == b"\x8b\xff\x55\x8b\xec"               # mov edi, edi; push ebp; mov ebp, esp
                or b5[:4] in (b"\x48\x89\x5c\x24", b"\x48\x83\xec\x20", b"\x48\x83\xec\x28", b"\x48\x83\xec\x38")
                or b5[:2] in (b"\x40\x53", b"\x40\x55")
            ):
                starts.add(sec.va + i)

    sorted_starts = sorted(starts)
    for rva in sorted_starts:
        if rva not in labels:
            labels[rva] = f"sub_{rva:X}"
    return sorted_starts, labels


def _enclosing_func(
    rva: int,
    sorted_starts: list[int],
    labels: dict[int, str],
    sample: core.SampleIdentity,
) -> tuple[int | None, str | None]:
    if not sorted_starts:
        return None, None
    idx = bisect_right(sorted_starts, rva) - 1
    if idx < 0:
        return None, None
    fn_rva = sorted_starts[idx]
    if rva - fn_rva > 0x4000:
        return None, None
    s1 = sample.section_of(rva)
    s2 = sample.section_of(fn_rva)
    if s1 is not None and s2 is not None and s1.name != s2.name:
        return None, None
    return fn_rva, labels.get(fn_rva, f"sub_{fn_rva:X}")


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
    resolved VMP import stubs, and virtualized ``VM_ENTER`` callsites (O7)."""
    if ctx is None:
        ctx = core.build_context(pe_path, image_path, verbose=False)
    sample = ctx.sample
    image = ctx.image
    eff_base = ctx.effective_base

    # 1. Optional VMT method labels (integrates M11 + O6 with O7!)
    vmt_labels: dict[int, str] = {}
    if funcs_dump_path is not None or (Path(pe_path).is_file() and any(not s.is_zero_raw for s in sample.sections)):
        try:
            vmt_rep = vmt.analyze_vmt(
                pe_path,
                image_path=image_path,
                funcs_dump_path=funcs_dump_path,
            )
            dump_base_s = vmt_rep.get("inferred_dump_base") or vmt_rep.get("effective_image_base")
            dump_base = int(dump_base_s, 16) if dump_base_s else eff_base
            for m in vmt_rep.get("methods", []):
                m_va = int(m["va"], 16)
                m_rva = m_va - dump_base if dump_base <= m_va < dump_base + sample.size_of_image else (
                    m_va - eff_base if eff_base <= m_va < eff_base + sample.size_of_image else (
                        m_va - sample.base if sample.base <= m_va < sample.base + sample.size_of_image else -1
                    )
                )
                if 0 < m_rva < sample.size_of_image:
                    vmt_labels[m_rva] = f"vmt[{m['index']}]_{m['archetype']}"
        except Exception:
            pass

    func_starts, func_labels = _discover_code_functions(image, sample, vmt_labels)

    # 2. Full stub resolution across all discovered `90 E9` entries
    stub_rep = semantics.resolve_all_stubs(
        pe_path,
        image_path=image_path,
        lab_dir=lab_dir,
        limit=0,
        ctx=ctx,
    )

    stub_by_rva: dict[int, dict[str, Any]] = {}
    for r in stub_rep.get("results", []):
        if r.get("resolved") or str(r.get("stub_type", "")).startswith("PRE_LOADER_"):
            s_rva = int(r["entry_rva"], 16)
            stub_by_rva[s_rva] = r

    # Map inline `90 E9` callsite RVAs -> stub RVA, and also scan for direct E8/E9 to stubs/thunks
    thunk_to_stub: dict[int, int] = {}
    raw_api_edges: list[tuple[int, int]] = []  # (callsite_rva, stub_rva)
    seen_edges: set[tuple[int, int]] = set()

    entries = ctx.result.entries if ctx.result.entries else core.discover_entries(image, sample)
    for e in entries:
        if e.target_rva in stub_by_rva:
            # If preceded by 1-byte `push reg` (`PREFIX_SPLIT_CALL_STUB`), actual callsite starts at `e.rva - 1`
            s_info = stub_by_rva[e.target_rva]
            cs_actual = e.rva - 1 if s_info.get("stub_type") == "PREFIX_SPLIT_CALL_STUB" and e.rva >= 1 else e.rva
            thunk_to_stub[e.rva] = e.target_rva
            thunk_to_stub[cs_actual] = e.target_rva
            edge = (cs_actual, e.target_rva)
            if edge not in seen_edges:
                seen_edges.add(edge)
                raw_api_edges.append(edge)

    mask = 0xFFFFFFFFFFFFFFFF if sample.arch is core.Arch.X64 else 0xFFFFFFFF
    for sec in sample.sections:
        if sec.name_is_anomalous:
            continue
        raw = core.section_bytes(image, sec)
        n = len(raw)
        for i in range(0, n - 5):
            if raw[i] in (0xE8, 0xE9):
                # Skip `90 E9` already recorded above
                if raw[i] == 0xE9 and i >= 1 and raw[i - 1] == 0x90:
                    continue
                rel = struct.unpack_from("<i", raw, i + 1)[0]
                cs_rva = sec.va + i
                tgt = (cs_rva + 5 + rel) & mask
                resolved_stub = tgt if tgt in stub_by_rva else thunk_to_stub.get(tgt)
                if resolved_stub is not None:
                    edge = (cs_rva, resolved_stub)
                    if edge not in seen_edges:
                        seen_edges.add(edge)
                        raw_api_edges.append(edge)

    # 3. Group API edges by canonical symbol AND by enclosing function
    api_groups: dict[str, dict[str, Any]] = {}
    func_outgoing: dict[int, dict[str, Any]] = defaultdict(
        lambda: {"function_rva": "", "label": "", "api_calls": [], "vm_calls": []}
    )

    for cs_rva, stub_rva in sorted(raw_api_edges):
        s_info = stub_by_rva[stub_rva]
        sym_obj = s_info.get("symbol") or {}
        sym_name = sym_obj.get("symbol") or s_info.get("target_va") or f"stub_0x{stub_rva:X}"
        demangled = sym_obj.get("demangled")
        mod_name = sym_obj.get("module")
        sym_kind = sym_obj.get("kind", "UNRESOLVED")
        s_type = s_info.get("stub_type", "UNKNOWN")

        fn_rva, fn_lbl = _enclosing_func(cs_rva, func_starts, func_labels, sample)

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
            "stub_rva": f"0x{stub_rva:X}",
            "stub_type": s_type,
            "enclosing_function": f"0x{fn_rva:X}" if fn_rva is not None else None,
            "function_label": fn_lbl,
        })

        if fn_rva is not None:
            fo = func_outgoing[fn_rva]
            fo["function_rva"] = f"0x{fn_rva:X}"
            fo["label"] = fn_lbl or f"sub_{fn_rva:X}"
            fo["api_calls"].append({
                "callsite_rva": f"0x{cs_rva:X}",
                "api": sym_name,
                "demangled": demangled,
                "stub_type": s_type,
            })

    # 4. Index `VM_ENTER` callsites into `vm_xrefs` and `func_outgoing`
    vm_xrefs: list[dict[str, Any]] = []
    total_vm_callsites = 0
    for vi in ctx.vm_enters:
        total_vm_callsites += vi.caller_count
        cs_entries: list[dict[str, Any]] = []
        for cs in vi.callsites:
            fn_rva, fn_lbl = _enclosing_func(cs.callsite_rva, func_starts, func_labels, sample)
            rec = {
                "callsite_rva": f"0x{cs.callsite_rva:X}",
                "pushed_key": f"0x{cs.pushed_key:08X}",
                "transfer": cs.transfer,
                "enclosing_function": f"0x{fn_rva:X}" if fn_rva is not None else None,
                "function_label": fn_lbl,
            }
            cs_entries.append(rec)
            if fn_rva is not None:
                fo = func_outgoing[fn_rva]
                fo["function_rva"] = f"0x{fn_rva:X}"
                fo["label"] = fn_lbl or f"sub_{fn_rva:X}"
                fo["vm_calls"].append({
                    "callsite_rva": f"0x{cs.callsite_rva:X}",
                    "vm_enter_rva": f"0x{vi.enter_rva:X}",
                    "arch": vi.arch.value,
                    "pushed_key": f"0x{cs.pushed_key:08X}",
                })
        vm_xrefs.append({
            "vm_enter_rva": f"0x{vi.enter_rva:X}",
            "arch": vi.arch.value,
            "section": vi.section,
            "caller_count": vi.caller_count,
            "callsites": cs_entries[:25],
        })

    # Finalize `api_xrefs` list sorted by callsite count descending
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
            "callsites": grp["callsites"][:30],
        })
    api_list.sort(key=lambda x: (-x["callsite_count"], x["api"]))

    func_list = sorted(
        func_outgoing.values(),
        key=lambda f: (0 if str(f["label"]).startswith("vmt[") else 1, -(len(f["api_calls"]) + len(f["vm_calls"])), f["function_rva"]),
    )

    # 5. Optional regex filtering (`query`)
    rx = re.compile(query, re.I) if query else None
    if rx is not None:
        filtered_apis: list[dict[str, Any]] = []
        for item in api_list:
            header_text = " ".join(
                str(x) for x in (item["api"], item.get("demangled") or "", item.get("module") or "", " ".join(item["stub_types"]))
            )
            if rx.search(header_text):
                filtered_apis.append(item)
            else:
                matching_cs = [
                    c for c in item["callsites"]
                    if rx.search(
                        f"{c['callsite_rva']} {c['stub_rva']} {c.get('enclosing_function') or ''} {c.get('function_label') or ''}"
                    )
                ]
                if matching_cs:
                    copied = dict(item)
                    copied["callsites"] = matching_cs
                    copied["callsite_count"] = len(matching_cs)
                    filtered_apis.append(copied)

        filtered_funcs = [
            f for f in func_list
            if rx.search(f"{f['function_rva']} {f['label']}")
            or any(rx.search(f"{a['callsite_rva']} {a['api']} {a.get('demangled') or ''}") for a in f["api_calls"])
            or any(rx.search(f"{v['callsite_rva']} {v['vm_enter_rva']} {v['pushed_key']}") for v in f["vm_calls"])
        ]
        filtered_vms = [
            v for v in vm_xrefs
            if rx.search(f"{v['vm_enter_rva']} {v['arch']} {v['section']}")
            or any(rx.search(f"{c['callsite_rva']} {c['pushed_key']} {c.get('function_label') or ''}") for c in v["callsites"])
        ]
    else:
        filtered_apis = api_list
        filtered_funcs = func_list
        filtered_vms = vm_xrefs

    cap = limit if limit > 0 else len(filtered_apis)

    return {
        "sample": str(sample.path),
        "arch": sample.arch.value,
        "effective_image_base": f"0x{eff_base:X}",
        "query": query,
        "summary": {
            "discovered_code_functions": len(func_starts),
            "vmt_labeled_functions": len(vmt_labels),
            "total_unique_apis": len(api_list),
            "total_api_callsites": len(raw_api_edges),
            "total_vm_hubs": len(ctx.vm_enters),
            "total_vm_callsites": total_vm_callsites,
            "matched_apis": len(filtered_apis),
            "matched_functions": len(filtered_funcs),
            "matched_vm_hubs": len(filtered_vms),
        },
        "api_xrefs": filtered_apis[:cap],
        "function_xrefs": filtered_funcs[: min(cap, 100) if limit > 0 else len(filtered_funcs)],
        "vm_xrefs": filtered_vms[: min(cap, 50) if limit > 0 else len(filtered_vms)],
    }
