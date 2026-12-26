"""Runtime boundary callstack correlation & memory-image differ (v1.1 — Module P1).

Provides two lightweight, self-contained dynamic-to-static convergence tools that require
no inline code hooks or hardware debug registers inside VMProtect-protected sections:

  1. ``correlate_trace``: Consumes external DLL API call logs (JSON/JSONL or plain-text
     WinDbg / x64dbg / Frida stack traces), aligns ASLR session bases, maps every return
     address back to ``xrefs`` functions / VMT methods / ``VM_ENTER`` callsites, and
     computes the **Lowest Common Ancestor (LCA)** decision gate across distinct I/O and
     UI/error events (plus Pass-vs-Fail divergence when a comparison trace is supplied).
  2. ``diff_images``: Diffs on-disk PE vs runtime dump (or two runtime dumps ``T1`` vs
     ``T2``), summarizing per-section page transitions, loader write-back spans, and
     runtime-materialised ASCII/UTF-16LE strings and RFC-4122 ``GUID`` structures in
     ``.data`` / ``.rdata``.
"""

from __future__ import annotations

from bisect import bisect_right
from collections import Counter, defaultdict
import json
from pathlib import Path
import re
import struct
import uuid
from typing import Any

from . import core, xrefs


_MOD_OFFSET_RE = re.compile(r"\b([A-Za-z0-9_.-]+)\+\s*0x([0-9a-fA-F]+)\b")
_HEX_ADDR_RE = re.compile(r"\b0x([0-9a-fA-F]{5,16})\b")
_WINDBG_COL_RE = re.compile(r"^\s*[0-9a-fA-F]{2}\s+[0-9a-fA-F`]+\s+([0-9a-fA-F`]{6,17})\b")


def _parse_int_auto(val: Any) -> int | None:
    if val is None:
        return None
    if isinstance(val, int):
        return val
    s = str(val).strip().replace("`", "")
    if not s:
        return None
    try:
        return int(s, 0) if s.lower().startswith("0x") else int(s, 16)
    except ValueError:
        return None


def parse_trace_events(text_or_path: str | Path) -> list[dict[str, Any]]:
    """Parse runtime API callstack events from JSON, JSONL, or plain-text debugger/Frida logs."""
    if isinstance(text_or_path, Path):
        raw_text = text_or_path.read_text(encoding="utf-8", errors="replace")
    else:
        s = str(text_or_path)
        if "\n" not in s and len(s) < 260 and Path(s).is_file():
            raw_text = Path(s).read_text(encoding="utf-8", errors="replace")
        else:
            raw_text = s

    stripped = raw_text.strip()
    if not stripped:
        return []

    # 1. Whole-file JSON array or `{ "events": [...] }` object
    if stripped[0] in ("[", "{"):
        try:
            parsed = json.loads(stripped)
            if isinstance(parsed, list):
                return [_normalize_json_event(e, idx) for idx, e in enumerate(parsed) if isinstance(e, dict)]
            if isinstance(parsed, dict) and isinstance(parsed.get("events"), list):
                mod_b = parsed.get("module_base")
                out_ev = []
                for idx, e in enumerate(parsed["events"]):
                    if isinstance(e, dict):
                        norm = _normalize_json_event(e, idx)
                        if norm.get("module_base") is None and mod_b is not None:
                            norm["module_base"] = _parse_int_auto(mod_b)
                        out_ev.append(norm)
                return out_ev
        except Exception:
            pass

    # 2. Line-delimited JSONL
    jsonl_events: list[dict[str, Any]] = []
    non_empty_lines = [ln.strip() for ln in stripped.splitlines() if ln.strip()]
    if non_empty_lines and all(ln.startswith("{") for ln in non_empty_lines[: min(3, len(non_empty_lines))]):
        for idx, ln in enumerate(non_empty_lines):
            if not ln.startswith("{"):
                continue
            try:
                obj = json.loads(ln)
                if isinstance(obj, dict):
                    jsonl_events.append(_normalize_json_event(obj, idx))
            except Exception:
                continue
        if jsonl_events:
            return jsonl_events

    # 3. Plain-text debugger / Frida stack trace blocks (separated by blank lines or `=== ... ===` headers)
    events: list[dict[str, Any]] = []
    cur_label = "stack_0"
    cur_frames: list[str] = []

    def _flush_block() -> None:
        nonlocal cur_frames
        if cur_frames:
            events.append({
                "index": len(events),
                "api": cur_label,
                "frames_raw": list(cur_frames),
                "module_base": None,
                "args": [],
                "retval": None,
            })
            cur_frames = []

    for raw_ln in raw_text.splitlines():
        ln = raw_ln.strip()
        if not ln:
            _flush_block()
            cur_label = f"stack_{len(events)}"
            continue
        if ln.startswith(("#", "//")):
            continue
        if ln.startswith(("===", "---", "[")) and not _HEX_ADDR_RE.search(ln) and not _MOD_OFFSET_RE.search(ln):
            _flush_block()
            cur_label = ln.strip("=-[] \t") or f"stack_{len(events)}"
            continue

        # Extract `module+0xRVA` tokens first if present
        m_mod = _MOD_OFFSET_RE.search(ln)
        if m_mod:
            mod_part = m_mod.group(1)
            off_part = m_mod.group(2)
            if cur_label.startswith("stack_") and "!" in ln:
                cur_label = ln.split()[0]
            cur_frames.append(f"{mod_part}+0x{off_part}")
            continue

        m_wdbg = _WINDBG_COL_RE.match(ln)
        if m_wdbg:
            cur_frames.append("0x" + m_wdbg.group(1).replace("`", ""))
            continue

        hex_hits = _HEX_ADDR_RE.findall(ln)
        if hex_hits:
            # If line starts with an API name like `DeviceIoControl: 0x1019891 -> 0x101ae5e`
            if ":" in ln and not ln.lower().startswith("0x"):
                head = ln.split(":", 1)[0].strip()
                if head and not _HEX_ADDR_RE.search(head):
                    if cur_frames:
                        _flush_block()
                    cur_label = head
            for hx in hex_hits:
                cur_frames.append(f"0x{hx}")

    _flush_block()
    return events


def _normalize_json_event(ev: dict[str, Any], idx: int) -> dict[str, Any]:
    api = (
        ev.get("api")
        or ev.get("symbol")
        or ev.get("target")
        or ev.get("name")
        or ev.get("event")
        or f"event_{idx}"
    )
    raw_bt = (
        ev.get("backtrace")
        or ev.get("callstack")
        or ev.get("frames")
        or ev.get("stack")
        or []
    )
    if isinstance(raw_bt, str):
        frames = [tok.strip() for tok in re.split(r"[,;\s]+", raw_bt) if tok.strip()]
    elif isinstance(raw_bt, list):
        frames = [
            (f.get("address") or f.get("pc") or f.get("return_address") or str(f))
            if isinstance(f, dict) else str(f)
            for f in raw_bt
        ]
    else:
        frames = []

    for single_k in ("callsite_address", "return_address", "caller", "pc", "address"):
        if ev.get(single_k) and str(ev[single_k]) not in frames:
            frames.insert(0, str(ev[single_k]))

    return {
        "index": idx,
        "api": str(api),
        "frames_raw": frames,
        "module_base": _parse_int_auto(ev.get("module_base")),
        "args": ev.get("args") if isinstance(ev.get("args"), list) else ([ev["args"]] if ev.get("args") is not None else []),
        "retval": ev.get("retval"),
    }


def _infer_trace_base(
    raw_vas: list[int],
    sample: core.SampleIdentity,
    eff_base: int,
    func_starts: list[int],
) -> int:
    """Infer the 64 KB-aligned ASLR base of external stack frames when not explicitly given."""
    if not raw_vas:
        return eff_base
    # Check `eff_base` and `sample.base` first
    for known_b in (eff_base, sample.base):
        if any(known_b <= v < known_b + sample.size_of_image for v in raw_vas):
            return known_b

    code_secs = [
        s for s in sample.sections
        if not s.name_is_anomalous and s.name.lower() in (".text", "code", ".code", "page")
    ] or list(sample.sections)

    min_va = min(raw_vas)
    lo_b = max(0x10000, (min_va - sample.size_of_image) & ~0xFFFF)
    hi_b = min_va & ~0xFFFF
    if (hi_b - lo_b) // 0x10000 > 1024:
        lo_b = max(0x10000, hi_b - 1024 * 0x10000)

    best_b = eff_base
    best_score = (-1, -1, -1)
    for cand_b in range(lo_b, hi_b + 0x10000, 0x10000):
        in_code = 0
        near_fn = 0
        for v in raw_vas:
            rva = v - cand_b
            if 0 <= rva < sample.size_of_image and any(s.contains(rva) for s in code_secs):
                in_code += 1
                if func_starts:
                    idx = bisect_right(func_starts, rva) - 1
                    if idx >= 0 and rva - func_starts[idx] <= 0x2000:
                        near_fn += 1
        score = (in_code, near_fn, -(min_va - cand_b))
        if score > best_score and in_code > 0:
            best_score = score
            best_b = cand_b
    return best_b


def _map_events_to_graph(
    events: list[dict[str, Any]],
    sample: core.SampleIdentity,
    eff_base: int,
    explicit_base: int | None,
    func_starts: list[int],
    func_labels: dict[int, str],
    callsite_lookup: dict[int, dict[str, Any]],
) -> tuple[int, list[dict[str, Any]]]:
    host_stem = sample.path.stem.lower()
    host_name = sample.path.name.lower()

    # Collect raw numeric VAs for auto-base inference if needed
    numeric_vas: list[int] = []
    for ev in events:
        if ev.get("module_base") is not None:
            continue
        for tok in ev["frames_raw"]:
            if "+" in tok:
                continue
            v = _parse_int_auto(tok)
            if v is not None and v >= sample.size_of_image:
                numeric_vas.append(v)

    inferred_base = explicit_base if explicit_base is not None else _infer_trace_base(
        numeric_vas, sample, eff_base, func_starts
    )

    mapped_events: list[dict[str, Any]] = []
    for ev in events:
        ev_base = ev["module_base"] if ev.get("module_base") is not None else inferred_base
        frames_out: list[dict[str, Any]] = []
        fn_chain: list[str] = []

        for tok in ev["frames_raw"]:
            rva: int | None = None
            ext_mod: str | None = None
            m_mod = _MOD_OFFSET_RE.search(tok)
            if m_mod:
                mod_low = m_mod.group(1).lower()
                off_val = int(m_mod.group(2), 16)
                if mod_low in (host_name, host_stem):
                    rva = off_val
                else:
                    ext_mod = f"{m_mod.group(1)}+0x{off_val:X}"
            else:
                val = _parse_int_auto(tok)
                if val is not None:
                    if ev_base <= val < ev_base + sample.size_of_image:
                        rva = val - ev_base
                    elif eff_base <= val < eff_base + sample.size_of_image:
                        rva = val - eff_base
                    elif sample.base <= val < sample.base + sample.size_of_image:
                        rva = val - sample.base
                    elif 0 < val < sample.size_of_image:
                        rva = val
                    else:
                        ext_mod = f"0x{val:X}"

            if rva is None or not (0 < rva < sample.size_of_image):
                frames_out.append({"raw": tok, "in_module": False, "external": ext_mod or tok})
                continue

            sec = sample.section_of(rva)
            sec_name = sec.name if sec else "unknown"
            fn_rva: int | None = None
            fn_lbl: str | None = None
            if func_starts and sec is not None and not sec.name_is_anomalous:
                idx = bisect_right(func_starts, rva) - 1
                if idx >= 0 and rva - func_starts[idx] <= 0x8000:
                    s_fn = sample.section_of(func_starts[idx])
                    if s_fn is not None and s_fn.name == sec.name:
                        fn_rva = func_starts[idx]
                        fn_lbl = func_labels.get(fn_rva, f"sub_{fn_rva:X}")

            # Return address on stack sits right after `call` (typically 5, 6, or 10 bytes after callsite)
            matched_call: dict[str, Any] | None = None
            for back_off in (5, 6, 10, 2, 3, 7, 0):
                cand_cs = rva - back_off
                if cand_cs in callsite_lookup:
                    matched_call = callsite_lookup[cand_cs]
                    break

            fn_hex = f"0x{fn_rva:X}" if fn_rva is not None else None
            if fn_hex and (not fn_chain or fn_chain[-1] != fn_hex):
                fn_chain.append(fn_hex)

            frames_out.append({
                "raw": tok,
                "in_module": True,
                "rva": f"0x{rva:X}",
                "section": sec_name,
                "in_vmp_section": bool(sec and sec.name_is_anomalous),
                "function_rva": fn_hex,
                "function_label": fn_lbl,
                "resolved_callsite": matched_call,
            })

        mapped_events.append({
            "index": ev["index"],
            "api": ev["api"],
            "args": ev["args"],
            "retval": ev["retval"],
            "function_chain_leaf_to_root": fn_chain,
            "frames": frames_out,
        })

    return inferred_base, mapped_events


def correlate_trace(
    pe_path: str | Path,
    trace_input: str | Path,
    image_path: str | Path | None = None,
    compare_trace_input: str | Path | None = None,
    module_base: int | str | None = None,
    lab_dir: str | Path | None = None,
    ctx: core.AnalysisContext | None = None,
) -> dict[str, Any]:
    """Correlate external API callstack logs with VMPLens static cross-references and locate
    Lowest Common Ancestor (LCA) decision gates + optional Pass-vs-Fail divergence."""
    if ctx is None:
        ctx = core.build_context(pe_path, image_path, verbose=False)
    sample = ctx.sample
    image = ctx.image
    eff_base = ctx.effective_base

    xr = xrefs.build_xrefs(pe_path, image_path=image_path, lab_dir=lab_dir, limit=0, ctx=ctx)

    func_map: dict[str, dict[str, Any]] = {
        f["function_rva"]: f for f in xr.get("function_xrefs", []) if f.get("function_rva")
    }
    # Ensure all discovered code functions are available for frame lookup even if they had no direct API calls
    vmt_labels: dict[int, str] = {
        int(k, 16): str(v.get("label") or f"sub_{int(k, 16):X}")
        for k, v in func_map.items()
    }
    func_starts, func_labels, _ = xrefs._discover_code_functions(image, sample, vmt_labels)

    # Index known API and VM callsites by RVA so stack return addresses (`call_rva + len`) resolve immediately
    callsite_lookup: dict[int, dict[str, Any]] = {}
    for f_obj in func_map.values():
        for ac in f_obj.get("api_calls", []):
            cs_i = int(ac["callsite_rva"], 16)
            callsite_lookup[cs_i] = {"kind": "API_CALL", "callsite_rva": ac["callsite_rva"], "target": ac["api"]}
        for vc in f_obj.get("vm_calls", []):
            cs_s = vc.get("caller_insn_rva") or vc.get("callsite_rva")
            if cs_s:
                cs_i = int(cs_s, 16)
                callsite_lookup[cs_i] = {
                    "kind": "VM_CALL",
                    "callsite_rva": cs_s,
                    "vm_enter_rva": vc["vm_enter_rva"],
                    "pushed_key": vc["pushed_key"],
                }

    explicit_b = _parse_int_auto(module_base) if module_base is not None else None
    primary_raw = parse_trace_events(trace_input)
    session_base, mapped_primary = _map_events_to_graph(
        primary_raw, sample, eff_base, explicit_b, func_starts, func_labels, callsite_lookup
    )

    # Augment each event's `function_chain_leaf_to_root` with up to 2 hops of static callers from `xrefs`
    # when a stack trace stopped early or omitted tail-called frames.
    static_callers_of: dict[str, list[str]] = {
        k: list(v.get("callers") or []) for k, v in func_map.items()
    }

    event_ancestors: list[tuple[int, str, list[str]]] = []
    for mev in mapped_primary:
        chain = list(mev["function_chain_leaf_to_root"])
        if chain:
            cur_top = chain[-1]
            for _ in range(2):
                parents = static_callers_of.get(cur_top, [])
                if len(parents) == 1 and parents[0] not in chain:
                    chain.append(parents[0])
                    cur_top = parents[0]
                else:
                    break
        event_ancestors.append((mev["index"], mev["api"], chain))

    # Compute Lowest Common Ancestor (LCA) candidates shared across distinct API types!
    fn_to_apis: dict[str, set[str]] = defaultdict(set)
    fn_min_depth_sum: dict[str, list[int]] = defaultdict(list)
    fn_child_branches: dict[str, set[str]] = defaultdict(set)

    for _e_idx, e_api, chain in event_ancestors:
        for depth, fn_hex in enumerate(chain):
            fn_to_apis[fn_hex].add(e_api)
            fn_min_depth_sum[fn_hex].append(depth)
            if depth > 0:
                fn_child_branches[fn_hex].add(f"{chain[depth - 1]} (->{e_api})")
            else:
                fn_child_branches[fn_hex].add(f"direct (->{e_api})")

    lca_candidates: list[dict[str, Any]] = []
    for fn_hex, apis_set in fn_to_apis.items():
        if len(apis_set) < 2 and len(mapped_primary) >= 2:
            continue
        avg_depth = sum(fn_min_depth_sum[fn_hex]) / len(fn_min_depth_sum[fn_hex])
        f_info = func_map.get(fn_hex, {})
        lca_candidates.append({
            "function_rva": fn_hex,
            "function_va": f"0x{eff_base + int(fn_hex, 16):X}",
            "label": func_labels.get(int(fn_hex, 16), f"sub_{int(fn_hex, 16):X}"),
            "distinct_apis_reached": sorted(apis_set),
            "distinct_api_count": len(apis_set),
            "avg_callstack_depth": round(avg_depth, 2),
            "diverging_children": sorted(fn_child_branches[fn_hex])[:8],
            "vm_calls_in_function": (f_info.get("vm_calls") or [])[:6],
        })

    # Deepest shared ancestor (smallest `avg_callstack_depth` covering the most distinct APIs) is the true LCA gate!
    lca_candidates.sort(key=lambda x: (-x["distinct_api_count"], x["avg_callstack_depth"], x["function_rva"]))

    # Optional Pass-vs-Fail trace comparison
    differential: dict[str, Any] | None = None
    if compare_trace_input is not None:
        comp_raw = parse_trace_events(compare_trace_input)
        _, mapped_comp = _map_events_to_graph(
            comp_raw, sample, eff_base, explicit_b, func_starts, func_labels, callsite_lookup
        )
        prim_fns = [fn for ev in mapped_primary for fn in reversed(ev["function_chain_leaf_to_root"])]
        comp_fns = [fn for ev in mapped_comp for fn in reversed(ev["function_chain_leaf_to_root"])]
        prim_set = set(prim_fns)
        comp_set = set(comp_fns)
        shared_ordered = [fn for fn in prim_fns if fn in comp_set]
        last_shared = shared_ordered[-1] if shared_ordered else None
        differential = {
            "primary_events": len(mapped_primary),
            "compare_events": len(mapped_comp),
            "last_shared_function": last_shared,
            "only_in_primary_functions": sorted(prim_set - comp_set),
            "only_in_compare_functions": sorted(comp_set - prim_set),
            "only_in_primary_apis": sorted({e["api"] for e in mapped_primary} - {e["api"] for e in mapped_comp}),
            "only_in_compare_apis": sorted({e["api"] for e in mapped_comp} - {e["api"] for e in mapped_primary}),
        }

    return {
        "sample": str(sample.path),
        "arch": sample.arch.value,
        "effective_image_base": f"0x{eff_base:X}",
        "trace_session_base": f"0x{session_base:X}",
        "events_parsed": len(mapped_primary),
        "lca_decision_gates": lca_candidates[:15],
        "differential": differential,
        "mapped_events": mapped_primary[:100],
    }


def _pe_excluded_guid_ranges(image: core.ImagePort, sample: core.SampleIdentity) -> list[tuple[int, int]]:
    """Extract PE DataDirectory RVA spans (Import, Exception, Debug, LoadConfig, IAT, DelayImport)
    that hold system/loader tables rather than user-defined RFC-4122 GUIDs."""
    ranges: list[tuple[int, int]] = []
    mz = image.read(0, 0x40)
    if not mz or len(mz) < 0x40 or mz[:2] != b"MZ":
        return ranges
    e_lfanew = struct.unpack_from("<I", mz, 0x3C)[0]
    if not (0x40 <= e_lfanew < 0x1000):
        return ranges
    pe_hdr = image.read(e_lfanew, 0x108)
    if not pe_hdr or len(pe_hdr) < 0x90 or pe_hdr[:4] != b"PE\x00\x00":
        return ranges
    magic = struct.unpack_from("<H", pe_hdr, 24)[0]
    dd_off = 24 + (112 if magic == 0x20B else 96)
    # Exclude Import(1), Exception(3), Security(4), Reloc(5), Debug(6), LoadConfig(10), BoundImport(11), IAT(12), DelayImport(13)
    for dd_idx in (1, 3, 4, 5, 6, 10, 11, 12, 13):
        off_i = dd_off + dd_idx * 8
        if off_i + 8 <= len(pe_hdr):
            rva_d, sz_d = struct.unpack_from("<II", pe_hdr, off_i)
            if rva_d > 0 and sz_d > 0:
                ranges.append((rva_d, rva_d + sz_d))
    return ranges


def _scan_rfc4122_guids(
    buf: bytes,
    base_rva: int,
    before_buf: bytes,
    *,
    eff_base: int = 0,
    size_of_image: int = 0,
    excluded_ranges: list[tuple[int, int]] | None = None,
) -> list[dict[str, str]]:
    """Detect newly materialised 16-byte Windows ``GUID`` structures (valid RFC-4122 v1/v3/v4/v5
    version + variant bits, non-trivial entropy) in modified data pages, filtering out printable
    ASCII/UTF-16 strings, 32/64-bit pointer tables, PE IAT/directory tables, and contiguous
    encrypted/random blobs (e.g. VMP-wiped IATs)."""
    found: list[dict[str, str]] = []
    seen_str: set[str] = set()
    n = len(buf)
    excl = excluded_ranges or []
    off = 0
    while off <= n - 16:
        cur_rva = base_rva + off
        if excl and any(lo <= cur_rva < hi for lo, hi in excl):
            off += 4
            continue
        raw16 = buf[off : off + 16]
        if off + 16 <= len(before_buf) and before_buf[off : off + 16] == raw16:
            off += 4
            continue
        if len(set(raw16)) < 11 or raw16.count(0) >= 3:  # reject sparse tables, repeating arrays, and small-int structs
            off += 4
            continue
        # Reject printable ASCII / UTF-16LE string slices masquerading as binary GUIDs
        ascii_or_nul = sum(1 for b in raw16 if (0x20 <= b <= 0x7E) or b == 0)
        if ascii_or_nul >= 13:
            off += 4
            continue
        # Reject 32-bit and 64-bit pointer tables (in-image pointers or x64 user-mode VAs)
        if eff_base and size_of_image:
            dws = struct.unpack_from("<IIII", raw16, 0)
            if sum(1 for d in dws if eff_base <= d < eff_base + size_of_image) >= 2:
                off += 4
                continue
            q0, q1 = struct.unpack_from("<QQ", raw16, 0)
            is_ptr64 = lambda q: (eff_base <= q < eff_base + size_of_image) or (0x00007FF000000000 <= q <= 0x00007FFFFFFFFFFF)
            if is_ptr64(q0) or is_ptr64(q1):
                off += 4
                continue
        # Reject 16-byte slices buried inside a contiguous high-entropy ciphertext/lookup/wiped-IAT sea:
        # real discrete `.rdata` GUIDs sit adjacent to padding, strings, or structured fields rather than
        # dense uniform random tables on both sides (or immediately followed by dense random tables).
        if off >= 16 and off + 32 <= n:
            prev16 = buf[off - 16 : off]
            next16 = buf[off + 16 : off + 32]
            if (
                prev16.count(0) <= 3
                and next16.count(0) <= 3
                and len(set(prev16)) >= 11
                and len(set(next16)) >= 11
            ):
                off += 4
                continue
            if off + 48 <= n:
                next32 = buf[off + 32 : off + 48]
                if (
                    next16.count(0) <= 3
                    and next32.count(0) <= 3
                    and len(set(next16)) >= 11
                    and len(set(next32)) >= 11
                    and prev16.count(0) <= 10
                ):
                    off += 4
                    continue
        d1, d2, d3 = struct.unpack_from("<IHH", raw16, 0)
        ver = (d3 >> 12) & 0xF
        var_bits = (raw16[8] >> 6) & 0x3
        if ver in (1, 3, 4, 5) and var_bits == 0b10 and d1 not in (0, 0xFFFFFFFF):
            g_str = "{" + str(uuid.UUID(bytes_le=raw16)) + "}"
            if g_str not in seen_str:
                seen_str.add(g_str)
                found.append({"rva": f"0x{cur_rva:X}", "guid": g_str})
                if len(found) >= 40:
                    break
                off += 16
                continue
        off += 4
    return found


def diff_images(
    pe_path: str | Path,
    after_image_path: str | Path,
    before_image_path: str | Path | None = None,
    min_str_len: int = 5,
    page_size: int = 0x1000,
) -> dict[str, Any]:
    """Compare ``after_image_path`` against ``before_image_path`` (or the on-disk PE file
    when ``before_image_path`` is omitted) to extract newly materialised strings, runtime-built
    GUIDs, modified ``.data`` flags, and code write-back spans."""
    sample = core.load_sample(pe_path)
    after_img = core.resolve_image(sample, after_image_path)
    before_img = (
        core.resolve_image(sample, before_image_path)
        if before_image_path is not None
        else core.PeFileImage.of(sample)
    )

    section_diffs: dict[str, dict[str, Any]] = {}
    new_strings: list[dict[str, str]] = []
    new_guids: list[dict[str, str]] = []
    modified_spans: list[dict[str, Any]] = []

    ascii_re = re.compile(rb"[\x20-\x7e]{" + str(min_str_len).encode() + rb",160}\x00")
    utf16_re = re.compile(rb"(?:[\x20-\x7e]\x00){" + str(max(4, min_str_len - 1)).encode() + rb",160}\x00\x00")

    for sec in sample.sections:
        total_pages = max(1, (sec.vsize + page_size - 1) // page_size)
        newly_mat = 0
        modified_mat = 0
        unchanged = 0

        after_blob = core.section_bytes(after_img, sec)
        before_blob = core.section_bytes(before_img, sec)
        max_len = len(after_blob)

        for p in range(total_pages):
            off = p * page_size
            if off >= max_len:
                break
            a_pg = after_blob[off : min(max_len, off + page_size)]
            b_pg = before_blob[off : min(len(before_blob), off + page_size)] if off < len(before_blob) else b""
            if a_pg == b_pg:
                unchanged += 1
            elif not any(b_pg) and any(a_pg):
                newly_mat += 1
            else:
                modified_mat += 1

        section_diffs[sec.name] = {
            "total_pages": total_pages,
            "unchanged_pages": unchanged,
            "newly_materialised_pages": newly_mat,
            "modified_existing_pages": modified_mat,
        }

        if sec.name_is_anomalous or not after_blob:
            continue

        sec_low = sec.name.lower()
        # Record compact byte-diff spans for modified existing non-zero regions (`.data` flags or `.text` write-backs)
        if before_blob and modified_mat > 0 and len(modified_spans) < 60:
            cmp_len = min(len(before_blob), len(after_blob))
            in_span = False
            span_start = 0
            for idx in range(cmp_len):
                if before_blob[idx] != after_blob[idx] and (before_blob[idx] != 0 or sec_low in (".data", "data")):
                    if not in_span:
                        in_span = True
                        span_start = idx
                elif in_span:
                    if idx - span_start <= 64 and len(modified_spans) < 60:
                        modified_spans.append({
                            "section": sec.name,
                            "rva": f"0x{sec.va + span_start:X}",
                            "size": idx - span_start,
                            "before_hex": before_blob[span_start:idx].hex(),
                            "after_hex": after_blob[span_start:idx].hex(),
                        })
                    in_span = False
            if in_span and cmp_len - span_start <= 64 and len(modified_spans) < 60:
                modified_spans.append({
                    "section": sec.name,
                    "rva": f"0x{sec.va + span_start:X}",
                    "size": cmp_len - span_start,
                    "before_hex": before_blob[span_start:cmp_len].hex(),
                    "after_hex": after_blob[span_start:cmp_len].hex(),
                })

        # Extract newly materialised strings & RFC-4122 GUIDs in `.data` / `.rdata`
        if sec_low in (".data", ".rdata", "data", ".rodata"):
            before_str_set: set[str] = set()
            if before_blob:
                for m in utf16_re.finditer(before_blob):
                    before_str_set.add(m.group(0)[:-2].decode("utf-16le", errors="ignore").strip())
                for m in ascii_re.finditer(before_blob):
                    before_str_set.add(m.group(0)[:-1].decode("ascii", errors="ignore").strip())

            seen_here: set[str] = set()
            for m in utf16_re.finditer(after_blob):
                if len(new_strings) >= 80:
                    break
                txt = m.group(0)[:-2].decode("utf-16le", errors="ignore").strip()
                if len(txt) >= 4 and txt not in before_str_set and txt not in seen_here:
                    seen_here.add(txt)
                    new_strings.append({
                        "section": sec.name,
                        "rva": f"0x{sec.va + m.start():X}",
                        "encoding": "utf16le",
                        "value": txt,
                    })
            for m in ascii_re.finditer(after_blob):
                if len(new_strings) >= 80:
                    break
                txt = m.group(0)[:-1].decode("ascii", errors="ignore").strip()
                if len(txt) >= min_str_len and txt not in before_str_set and txt not in seen_here:
                    seen_here.add(txt)
                    new_strings.append({
                        "section": sec.name,
                        "rva": f"0x{sec.va + m.start():X}",
                        "encoding": "ascii",
                        "value": txt,
                    })

            if len(new_guids) < 40:
                eff_b = core.effective_image_base(after_img, sample)
                excl_r = _pe_excluded_guid_ranges(after_img, sample)
                for g in _scan_rfc4122_guids(
                    after_blob,
                    sec.va,
                    before_blob,
                    eff_base=eff_b,
                    size_of_image=sample.size_of_image,
                    excluded_ranges=excl_r,
                ):
                    new_guids.append({"section": sec.name, **g})

    return {
        "sample": str(sample.path),
        "before_source": str(before_image_path) if before_image_path else "on_disk_pe",
        "after_source": str(after_image_path),
        "section_diffs": section_diffs,
        "new_runtime_guids": new_guids[:40],
        "new_runtime_strings": new_strings[:80],
        "modified_spans": modified_spans[:60],
    }
