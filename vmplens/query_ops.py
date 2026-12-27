"""Shared zero-MCP-dependency binary & workspace query operations for VMPLens.

Shared across:
  1. ``vmplens.mcp_server`` (standalone MCP tools for external agents)
  2. ``vmplens.ui.worker`` (warm ``AnalysisContext`` subprocess actions)
  3. ``vmplens.ui.copilot_tools`` (built-in Workbench Copilot)
"""

from __future__ import annotations

from bisect import bisect_right
from collections import OrderedDict
import json
from pathlib import Path
import re
import struct
import threading
from typing import Any

from . import core as F
from . import namer as namer_mod
from . import native_disasm as nd_mod
from . import semantics as sem_mod
from . import xrefs as xrefs_mod

_FALLBACK_CACHE_LOCK = threading.RLock()


def _ctx_cache_lock(ctx: Any) -> threading.RLock:
    lk = getattr(ctx, "_cache_lock", None)
    return lk if lk is not None else _FALLBACK_CACHE_LOCK


def norm_rva_in_ctx(raw_at: int | str, ctx: F.AnalysisContext) -> int:
    if isinstance(raw_at, str):
        s = raw_at.strip()
        try:
            val = int(s, 0)
        except ValueError as exc:
            raise ValueError(f"Invalid RVA/VA address {raw_at!r}: expected hex/int (e.g. '0x1420')") from exc
    else:
        val = int(raw_at)
    sz = ctx.sample.size_of_image
    if val >= sz:
        if ctx.effective_base <= val < ctx.effective_base + sz:
            return val - ctx.effective_base
        if ctx.sample.base <= val < ctx.sample.base + sz:
            return val - ctx.sample.base
    return val


def format_hexdump(base_rva: int, raw: bytes) -> str:
    lines: list[str] = []
    for off in range(0, len(raw), 16):
        chunk = raw[off : off + 16]
        hex_part = " ".join(f"{b:02X}" for b in chunk).ljust(47)
        asc_part = "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in chunk)
        lines.append(f"0x{base_rva + off:08X}  {hex_part}  |{asc_part}|")
    return "\n".join(lines)


def get_cached_disasm(
    ctx: F.AnalysisContext,
    pe_path: str,
    at_rva: int | str,
    image_path: str | None,
    lab_dir: str | None,
    max_insns: int,
) -> tuple[dict[str, Any], bool]:
    norm_rva = norm_rva_in_ctx(at_rva, ctx)
    lock = _ctx_cache_lock(ctx)
    with lock:
        dcache: OrderedDict[tuple[Any, ...], dict[str, Any]] | None = getattr(ctx, "_vmplens_disasm_cache", None)
        if dcache is None:
            dcache = OrderedDict()
            setattr(ctx, "_vmplens_disasm_cache", dcache)
        has_xrefs = getattr(ctx, "_vmplens_xrefs_full", None) is not None
        key = (norm_rva, int(max_insns), str(lab_dir or ""), has_xrefs)
        if key in dcache:
            dcache.move_to_end(key)
            return dict(dcache[key]), True
    rep = nd_mod.disasm_native_function(
        pe_path,
        at_rva=f"0x{norm_rva:X}",
        image_path=image_path,
        lab_dir=lab_dir,
        max_insns=int(max_insns),
        ctx=ctx,
    )
    with lock:
        dcache = getattr(ctx, "_vmplens_disasm_cache", None)
        if dcache is None:
            dcache = OrderedDict()
            setattr(ctx, "_vmplens_disasm_cache", dcache)
        dcache[key] = rep
        dcache.move_to_end(key)
        while len(dcache) > 64:
            dcache.popitem(last=False)
    return dict(rep), False


def get_or_build_callgraph_index(ctx: F.AnalysisContext) -> dict[str, Any]:
    lock = _ctx_cache_lock(ctx)
    with lock:
        cached = getattr(ctx, "_vmplens_cg_cache", None)
        if isinstance(cached, dict):
            return cached
        return _build_callgraph_index_locked(ctx)


def _build_callgraph_index_locked(ctx: F.AnalysisContext) -> dict[str, Any]:
    func_starts_raw, func_labels, func_ends = xrefs_mod._discover_code_functions(ctx.image, ctx.sample, {})
    func_starts = sorted(func_starts_raw)
    func_set = set(func_starts)
    callers_of: dict[int, list[tuple[int, int]]] = {}
    callees_of: dict[int, list[tuple[int, int]]] = {}
    vm_callers_of: dict[int, list[dict[str, Any]]] = {}
    obf_stub_map: dict[int, int] = {}  # stub_entry_rva -> resolved internal target_rva
    obf_callers_of: dict[int, list[dict[str, Any]]] = {}
    mask = 0xFFFFFFFFFFFFFFFF if ctx.sample.arch is F.Arch.X64 else 0xFFFFFFFF
    vm_enter_set = {ve.enter_rva for ve in (ctx.vm_enters or ())}

    def _enclosing(rva: int) -> int | None:
        idx = bisect_right(func_starts, rva) - 1
        if idx < 0:
            return None
        fn = func_starts[idx]
        end_rva = func_ends.get(fn)
        if end_rva is not None and rva >= end_rva:
            return None
        return fn

    non_exec_names = frozenset({".rdata", ".data", ".rsrc", ".reloc", ".pdata", ".idata", ".edata", ".tls", ".bss"})
    code_secs = [
        s for s in ctx.sample.sections
        if not s.name_is_anomalous and s.name.lower() not in non_exec_names
    ] or [s for s in ctx.sample.sections if s.name.lower() not in non_exec_names]
    vm_secs = [
        s for s in ctx.sample.sections
        if s not in code_secs and s.name.lower() not in non_exec_names and (s.name_is_anomalous or (s.characteristics & 0x20000000))
    ]
    vm_ranges = [(s.va, s.va + max(s.vsize, s.rawsize)) for s in vm_secs]

    def _in_vm_sec(rva: int) -> bool:
        return any(lo <= rva < hi for lo, hi in vm_ranges)

    stub_probe_cache: dict[int, int | None] = {}

    for sec in code_secs:
        raw = F.section_bytes(ctx.image, sec)
        n = len(raw)
        if n < 6:
            continue
        for opcode in (0xE8, 0xE9):
            pos = 0
            limit = n - 5
            while pos < limit:
                i = raw.find(bytes([opcode]), pos)
                if i < 0 or i >= limit:
                    break
                pos = i + 1
                rel = struct.unpack_from("<i", raw, i + 1)[0]
                callsite = sec.va + i
                tgt = (callsite + 5 + rel) & mask
                if tgt in func_set:
                    caller_fn = _enclosing(callsite)
                    if caller_fn is None or caller_fn == tgt:
                        continue
                    callers_of.setdefault(tgt, []).append((caller_fn, callsite))
                    callees_of.setdefault(caller_fn, []).append((tgt, callsite))
                elif (
                    vm_ranges
                    and len(stub_probe_cache) < 384
                    and tgt not in vm_enter_set
                    and _in_vm_sec(tgt)
                ):
                    if tgt not in stub_probe_cache:
                        internal_rva: int | None = None
                        try:
                            # Fast check for 1-hop `.vmp*` `E9 <rel32>` trampoline back into `.text`
                            tb5 = ctx.image.read(tgt, 5)
                            if tb5 and len(tb5) == 5 and tb5[0] == 0xE9:
                                j_dst = (tgt + 5 + struct.unpack_from("<i", tb5, 1)[0]) & mask
                                if j_dst in func_set or (0x1000 <= j_dst < ctx.sample.size_of_image and not _in_vm_sec(j_dst)):
                                    internal_rva = j_dst
                            if internal_rva is None:
                                sr = sem_mod.resolve_stub_chain(
                                    ctx.image,
                                    ctx.sample,
                                    tgt,
                                    callsite_rva=callsite,
                                    max_hops=10,
                                    profile=getattr(ctx, "profile", None),
                                )
                                if sr.target_va is not None:
                                    if ctx.effective_base <= sr.target_va < ctx.effective_base + ctx.sample.size_of_image:
                                        cand_rva = sr.target_va - ctx.effective_base
                                        if cand_rva in func_set or (0x1000 <= cand_rva < ctx.sample.size_of_image and not _in_vm_sec(cand_rva)):
                                            internal_rva = cand_rva
                                    elif ctx.sample.base <= sr.target_va < ctx.sample.base + ctx.sample.size_of_image:
                                        cand_rva = sr.target_va - ctx.sample.base
                                        if cand_rva in func_set or (0x1000 <= cand_rva < ctx.sample.size_of_image and not _in_vm_sec(cand_rva)):
                                            internal_rva = cand_rva
                        except Exception:
                            internal_rva = None
                        stub_probe_cache[tgt] = internal_rva
                        if internal_rva is not None:
                            obf_stub_map[tgt] = internal_rva
                    resolved_int = stub_probe_cache.get(tgt)
                    if resolved_int is not None:
                        caller_fn = _enclosing(callsite)
                        obf_callers_of.setdefault(resolved_int, []).append({
                            "caller_function": f"0x{caller_fn:X}" if caller_fn is not None else None,
                            "callsite_rva": f"0x{callsite:X}",
                            "stub_rva": f"0x{tgt:X}",
                            "section": sec.name,
                            "edge_kind": "INTERNAL_OBF_STUB",
                        })
                        if caller_fn is not None and caller_fn != resolved_int:
                            callees_of.setdefault(caller_fn, []).append((resolved_int, callsite))

    # Cross-section `.vmp* -> .text` direct E8/E9 bridges (capped per target to stay <40ms on giant dumps)
    for sec in vm_secs:
        raw = F.section_bytes(ctx.image, sec)
        n = len(raw)
        if n < 6:
            continue
        view = raw[: 16 * 1024 * 1024]
        vn = len(view)
        for opcode, kind_lbl in ((0xE8, "VM_SECTION_CALL"), (0xE9, "VM_SECTION_JMP")):
            pos = 0
            limit = vn - 5
            while pos < limit:
                i = view.find(bytes([opcode]), pos)
                if i < 0 or i >= limit:
                    break
                pos = i + 1
                rel = struct.unpack_from("<i", view, i + 1)[0]
                callsite = sec.va + i
                tgt = (callsite + 5 + rel) & mask
                if tgt not in func_set:
                    continue
                bucket = vm_callers_of.setdefault(tgt, [])
                if len(bucket) < 32:
                    bucket.append({
                        "caller_function": None,
                        "callsite_rva": f"0x{callsite:X}",
                        "section": sec.name,
                        "edge_kind": kind_lbl,
                    })

    idx_obj = {
        "func_starts": func_starts,
        "func_labels": func_labels,
        "func_ends": func_ends,
        "callers_of": callers_of,
        "callees_of": callees_of,
        "vm_callers_of": vm_callers_of,
        "obf_callers_of": obf_callers_of,
        "obf_stub_map": obf_stub_map,
    }
    setattr(ctx, "_vmplens_cg_cache", idx_obj)
    return idx_obj


def find_indirect_pointer_refs(ctx: F.AnalysisContext, fn_rva: int, limit: int = 12) -> list[dict[str, Any]]:
    fmt = "<Q" if ctx.sample.arch is F.Arch.X64 else "<I"
    vas = list(dict.fromkeys([ctx.effective_base + fn_rva, ctx.sample.base + fn_rva]))
    pats = [(va, struct.pack(fmt, va)) for va in vas if va > 0]
    refs: list[dict[str, Any]] = []
    seen_rvas: set[int] = set()
    for sec in ctx.sample.sections:
        if sec.name.lower() not in (".rdata", ".data", ".rodata", "data", ".rsrc"):
            continue
        raw = F.section_bytes(ctx.image, sec)
        if not raw:
            continue
        for va, pb in pats:
            pos = 0
            while pos < len(raw) and len(refs) < limit:
                idx = raw.find(pb, pos)
                if idx < 0:
                    break
                pos = idx + 1
                hit_rva = sec.va + idx
                if hit_rva in seen_rvas:
                    continue
                seen_rvas.add(hit_rva)
                refs.append({
                    "rva": f"0x{hit_rva:X}",
                    "va": f"0x{ctx.effective_base + hit_rva:X}",
                    "section": sec.name,
                    "pointer_va": f"0x{va:X}",
                })
            if len(refs) >= limit:
                break
    return refs


def parse_byte_search_patterns(query: str, ctx: F.AnalysisContext) -> list[tuple[str, bytes, bytes | None]]:
    q = (query or "").strip()
    if not q:
        return []
    out: list[tuple[str, bytes, bytes | None]] = []
    toks = q.split()
    if len(toks) >= 2 and all(t == "??" or (len(t) == 2 and all(c in "0123456789abcdefABCDEF" for c in t)) for t in toks):
        pat_b = bytearray()
        msk_b = bytearray()
        has_wild = False
        for t in toks:
            if t == "??":
                pat_b.append(0)
                msk_b.append(0)
                has_wild = True
            else:
                pat_b.append(int(t, 16))
                msk_b.append(0xFF)
        if any(msk_b):
            out.append((f"hex:{q}", bytes(pat_b), bytes(msk_b) if has_wild else None))
            return out
    if re.fullmatch(r"0[xX][0-9a-fA-F]+", q):
        val = int(q, 16)
        if val <= 0xFFFFFFFF:
            out.append((f"u32_le:0x{val:08X}", struct.pack("<I", val), None))
            if 0 < val < ctx.sample.size_of_image:
                va = ctx.effective_base + val
                if va <= 0xFFFFFFFF:
                    out.append((f"va32_le:0x{va:08X}", struct.pack("<I", va), None))
                else:
                    out.append((f"va64_le:0x{va:016X}", struct.pack("<Q", va), None))
        elif val <= 0xFFFFFFFFFFFFFFFF:
            out.append((f"u64_le:0x{val:016X}", struct.pack("<Q", val), None))
        return out
    asc = q.encode("ascii", errors="ignore")
    if len(asc) >= 2:
        out.append((f"ascii:{q}", asc, None))
    u16 = q.encode("utf-16le", errors="ignore")
    if len(u16) >= 4:
        out.append((f"utf16le:{q}", u16, None))
    return out


def inspect_functions_batch(
    ctx: F.AnalysisContext,
    pe_path: str,
    at_rvas: list[str] | str,
    image_path: str | None = None,
    lab_dir: str | None = None,
    max_insns: int = 200,
) -> dict[str, Any]:
    raw_rvas = [x.strip() for x in at_rvas.split(",") if x.strip()] if isinstance(at_rvas, str) else list(at_rvas or [])
    targets = [str(r).strip() for r in raw_rvas if str(r).strip()][:10]
    if not targets:
        return {"error": "at_rvas (non-empty list of hex RVAs) is required"}
    lim = max(48, min(360, int(max_insns or 200)))
    out_fns: list[dict[str, Any]] = []
    for rva_s in targets:
        try:
            d_rep, dis_hit = get_cached_disasm(ctx, pe_path, rva_s, image_path, lab_dir, lim)
            out_fns.append({
                "requested_rva": rva_s,
                "function_rva": d_rep.get("function_rva"),
                "label": d_rep.get("label"),
                "blocks_recovered": d_rep.get("blocks_recovered"),
                "instructions_decoded": d_rep.get("instructions_decoded"),
                "stubs_penetrated": d_rep.get("stubs_penetrated"),
                "cache_hit": dis_hit,
                "execution_outline": (d_rep.get("execution_outline") or [])[:22],
                "referenced_strings": (d_rep.get("referenced_strings") or [])[:12],
                "vmt_calls": (d_rep.get("vmt_calls") or [])[:8],
                "vm_calls": (d_rep.get("vm_calls") or [])[:8],
            })
        except Exception as exc:
            out_fns.append({"requested_rva": rva_s, "error": str(exc)})
    return {"inspected_count": len(out_fns), "functions": out_fns}


def read_memory(
    ctx: F.AnalysisContext,
    at_rva: int | str,
    size: int = 128,
    mode: str = "auto",
    lab_dir: str | None = None,
) -> dict[str, Any]:
    rva = norm_rva_in_ctx(at_rva, ctx)
    sz = max(16, min(1024, int(size or 128)))
    m = str(mode or "auto").strip().lower()
    sec = ctx.sample.section_of(rva)
    raw = ctx.image.read(rva, sz) or b""
    if not raw:
        return {"error": f"Address 0x{rva:X} (VA 0x{ctx.effective_base + rva:X}) is unmapped or out of image bounds."}
    asc_chars: list[int] = []
    for b in raw:
        if b == 0:
            break
        if 0x20 <= b <= 0x7E or b in (0x09, 0x0A, 0x0D):
            asc_chars.append(b)
        else:
            break
    ascii_preview = bytes(asc_chars).decode("ascii", errors="ignore") if len(asc_chars) >= 3 else ""
    utf16_preview = ""
    if len(raw) >= 4 and 0x20 <= raw[0] <= 0x7E and raw[1] == 0:
        wchars: list[int] = []
        for wi in range(0, len(raw) - 1, 2):
            lo, hi = raw[wi], raw[wi + 1]
            if lo == 0 and hi == 0:
                break
            if hi == 0 and (0x20 <= lo <= 0x7E or lo in (0x09, 0x0A, 0x0D)):
                wchars.append(lo)
            else:
                break
        if len(wchars) >= 2:
            utf16_preview = bytes(wchars).decode("ascii", errors="ignore")
    ptr_hints: list[dict[str, Any]] = []
    if m in ("auto", "ptrs", "u32", "u64"):
        stride = 8 if (m == "u64" or (m in ("auto", "ptrs") and ctx.sample.arch is F.Arch.X64)) else 4
        fmt = "<Q" if stride == 8 else "<I"
        sym_auth = (
            namer_mod.SymbolAuthority.from_lab_dir(lab_dir, arch=ctx.sample.arch, host_name=ctx.sample.path.name)
            if lab_dir
            else None
        )
        for si in range(min(len(raw) // stride, 32)):
            val = struct.unpack_from(fmt, raw, si * stride)[0]
            hint: dict[str, Any] = {
                "offset": f"+0x{si * stride:X}",
                "value": f"0x{val:016X}" if stride == 8 else f"0x{val:08X}",
            }
            t_rva: int | None = None
            if ctx.effective_base <= val < ctx.effective_base + ctx.sample.size_of_image:
                t_rva = val - ctx.effective_base
            elif ctx.sample.base <= val < ctx.sample.base + ctx.sample.size_of_image:
                t_rva = val - ctx.sample.base
            if t_rva is not None:
                t_sec = ctx.sample.section_of(t_rva)
                hint["target_rva"] = f"0x{t_rva:X}"
                if t_sec is not None:
                    hint["target_section"] = t_sec.name
                s_hit = nd_mod._try_read_string_at_rva(ctx.image, ctx.sample, t_rva, min_len=2, max_chars=72)
                if s_hit is not None:
                    hint["target_string"] = f"{'L' if s_hit[1] == 'utf16le' else ''}{s_hit[0]!r}"
            elif sym_auth is not None and val > 0x10000:
                sr = sym_auth.resolve_va(val, sample=ctx.sample, image=ctx.image)
                if sr is not None and sr.name and sr.kind not in (
                    namer_mod.SymbolKind.NO_SYMBOL,
                    namer_mod.SymbolKind.OUT_OF_IMAGE,
                ):
                    sym_txt = sr.name if ("!" in sr.name or not sr.module) else f"{sr.module}!{sr.name}"
                    hint["external_symbol"] = sym_txt
            if m in ("ptrs", "u32", "u64") or "target_rva" in hint or "external_symbol" in hint:
                ptr_hints.append(hint)
    return {
        "rva": f"0x{rva:X}",
        "va": f"0x{ctx.effective_base + rva:X}",
        "section": sec.name if sec is not None else None,
        "bytes_read": len(raw),
        "hexdump": format_hexdump(rva, raw),
        "ascii_preview": ascii_preview or None,
        "utf16_preview": utf16_preview or None,
        "pointer_and_word_hints": ptr_hints[:32],
    }


def _load_decompile_callers_for_rva(
    ctx: F.AnalysisContext,
    fn_rva: int,
    *,
    decompile_data: dict[str, Any] | None = None,
    project_id: str | None = None,
    workspace: Any = None,
) -> list[dict[str, Any]]:
    dec = decompile_data
    if dec is None and project_id:
        try:
            ws = workspace
            close_ws = False
            if ws is None:
                from .ui.workspace_store import WorkspaceStore

                ws = WorkspaceStore()
                close_ws = True
            try:
                snap = ws.load_snapshot(project_id, "decompile")
                if isinstance(snap, dict):
                    dec = snap
            finally:
                if close_ws and ws is not None:
                    ws.close()
        except Exception:
            dec = None
    if dec is None:
        for cand_dir in (ctx.sample.path.parent, ctx.sample.path.parent / f"vmplens_out_{ctx.sample.path.stem}"):
            dj = cand_dir / "decompile.json"
            if dj.is_file():
                try:
                    dec = json.loads(dj.read_text(encoding="utf-8"))
                    break
                except Exception:
                    pass
    if not isinstance(dec, dict):
        return []

    hex_pat = re.compile(
        rf"(?<![0-9a-f])(?:0x{fn_rva:x}|sub_{fn_rva:x}|0x{(ctx.effective_base + fn_rva):x})(?![0-9a-f])",
        re.I,
    )
    hits: list[dict[str, Any]] = []
    for f_entry in dec.get("functions") or []:
        if not isinstance(f_entry, dict):
            continue
        fn_meta = f_entry.get("function") if isinstance(f_entry.get("function"), dict) else {}
        ftel = f_entry.get("frontend_telemetry") if isinstance(f_entry.get("frontend_telemetry"), dict) else {}
        ext_calls = ftel.get("external_calls") or f_entry.get("external_calls") or []
        blob_low = json.dumps(
            {
                "pseudo_c": f_entry.get("pseudo_c") or "",
                "external_calls": ext_calls,
            },
            ensure_ascii=False,
        ).lower()
        if hex_pat.search(blob_low):
            fn_name = str(fn_meta.get("name") or (f_entry.get("function") if isinstance(f_entry.get("function"), str) else "") or "")
            cs_rva = str(
                fn_meta.get("callsite_rva")
                or f_entry.get("callsite_rva")
                or fn_meta.get("vm_enter_rva")
                or f_entry.get("vm_enter_rva")
                or fn_name
                or ""
            )
            vm_ent = fn_meta.get("vm_enter_rva") or f_entry.get("vm_enter_rva")
            hits.append({
                "caller_function": fn_name or cs_rva,
                "callsite_rva": cs_rva,
                "vm_enter_rva": vm_ent,
                "edge_kind": "DEVIRT_CALL",
            })
    return hits


def callgraph_neighbors(
    ctx: F.AnalysisContext,
    pe_path: str,
    at_rva: int | str,
    max_callers: int = 30,
    max_callees: int = 40,
    image_path: str | None = None,
    lab_dir: str | None = None,
    *,
    decompile_data: dict[str, Any] | None = None,
    project_id: str | None = None,
    workspace: Any = None,
    target_api_domain: str | None = None,
    include_topo_order: bool = False,
) -> dict[str, Any]:
    req_rva = norm_rva_in_ctx(at_rva, ctx)
    cg = get_or_build_callgraph_index(ctx)
    starts: list[int] = cg["func_starts"]
    ends: dict[int, int] = cg["func_ends"]
    fn_rva = req_rva
    if starts:
        idx = bisect_right(starts, req_rva) - 1
        if idx >= 0:
            cand = starts[idx]
            end_cand = ends.get(cand)
            if (end_cand is None or req_rva < end_cand) and (req_rva - cand <= 0x8000):
                fn_rva = cand
    lim_callers = max(1, min(80, int(max_callers or 30)))
    raw_callers = cg["callers_of"].get(fn_rva, [])
    obf_callers = (cg.get("obf_callers_of") or {}).get(fn_rva, [])
    vm_callers = (cg.get("vm_callers_of") or {}).get(fn_rva, [])
    devirt_callers = _load_decompile_callers_for_rva(
        ctx, fn_rva, decompile_data=decompile_data, project_id=project_id, workspace=workspace
    )

    callers_out: list[dict[str, Any]] = []
    seen_sites: set[str] = set()
    for c_fn, c_site in raw_callers:
        site_s = f"0x{c_site:X}"
        if site_s not in seen_sites:
            seen_sites.add(site_s)
            callers_out.append({
                "caller_function": f"0x{c_fn:X}",
                "callsite_rva": site_s,
                "edge_kind": "DIRECT_CALL",
            })
            if len(callers_out) >= lim_callers:
                break
    for extra in (*obf_callers, *devirt_callers, *vm_callers):
        if len(callers_out) >= lim_callers:
            break
        site_s = str(extra.get("callsite_rva") or "")
        if site_s and site_s not in seen_sites:
            seen_sites.add(site_s)
            callers_out.append(dict(extra))

    raw_callees = cg["callees_of"].get(fn_rva, [])
    callees_out: list[dict[str, Any]] = []
    seen_t: set[tuple[int, int]] = set()
    for t_fn, t_site in raw_callees:
        if (t_fn, t_site) not in seen_t:
            seen_t.add((t_fn, t_site))
            callees_out.append({"callee_function": f"0x{t_fn:X}", "callsite_rva": f"0x{t_site:X}"})
            if len(callees_out) >= max(1, min(60, int(max_callees or 40))):
                break
    indirect_refs = find_indirect_pointer_refs(ctx, fn_rva, limit=16)
    dis_summary: dict[str, Any] = {}
    try:
        d_rep, _ = get_cached_disasm(ctx, pe_path, f"0x{fn_rva:X}", image_path, lab_dir, 180)
        dis_summary = {
            "label": d_rep.get("label"),
            "execution_outline": (d_rep.get("execution_outline") or [])[:25],
            "referenced_strings": (d_rep.get("referenced_strings") or [])[:15],
            "vm_calls": (d_rep.get("vm_calls") or [])[:10],
            "vmt_calls": (d_rep.get("vmt_calls") or [])[:10],
        }
    except Exception:
        pass
    result_out: dict[str, Any] = {
        "requested_rva": f"0x{req_rva:X}",
        "function_rva": f"0x{fn_rva:X}",
        "total_callers": len(raw_callers) + len(obf_callers) + len(vm_callers) + len(devirt_callers),
        "direct_callers_count": len(raw_callers),
        "obfuscated_stub_callers_count": len(obf_callers),
        "vm_section_callers_count": len(vm_callers),
        "devirt_callers_count": len(devirt_callers),
        "total_internal_callees": len(raw_callees),
        "callers": callers_out,
        "indirect_pointer_refs": indirect_refs,
        "internal_callees": callees_out,
        "function_summary": dis_summary,
    }
    if target_api_domain is not None or include_topo_order:
        cg_ext = analyze_static_callgraph(
            ctx,
            pe_path,
            image_path=image_path,
            lab_dir=lab_dir,
            from_rva=fn_rva,
            target_api_domain=target_api_domain,
        )
        result_out["paths_to_sinks"] = cg_ext.get("paths_to_sinks") or []
        if include_topo_order:
            result_out["bottom_up_order"] = cg_ext.get("bottom_up_order") or []
            result_out["strongly_connected_components"] = cg_ext.get("strongly_connected_components") or []
    return result_out


def search_bytes_or_const(
    ctx: F.AnalysisContext,
    query: str,
    section: str | None = None,
    limit: int = 40,
) -> dict[str, Any]:
    q_raw = str(query or "").strip()
    if not q_raw:
        return {"error": "query is required"}
    sec_filter = str(section or "").strip().lower()
    lim = max(1, min(100, int(limit or 40)))
    patterns = parse_byte_search_patterns(q_raw, ctx)
    if not patterns:
        return {"error": f"Could not parse search query: {q_raw!r}"}
    cg = get_or_build_callgraph_index(ctx)
    starts: list[int] = cg["func_starts"]
    ends: dict[int, int] = cg["func_ends"]

    def _find_enclosing(rva: int, is_code_sec: bool) -> str | None:
        if not is_code_sec or not starts:
            return None
        idx = bisect_right(starts, rva) - 1
        if idx < 0:
            return None
        fn = starts[idx]
        end_rva = ends.get(fn)
        if end_rva is not None and rva >= end_rva:
            return None
        return f"0x{fn:X}" if (rva - fn) <= 0x10000 else None

    hits: list[dict[str, Any]] = []
    seen_rvas: set[int] = set()
    for sec in ctx.sample.sections:
        if sec_filter and sec_filter not in sec.name.lower():
            continue
        raw = F.section_bytes(ctx.image, sec)
        if not raw:
            continue
        is_code = (not sec.name_is_anomalous) and sec.name.lower() not in (
            ".rdata", ".data", ".rsrc", ".reloc", ".pdata", ".idata", ".edata", ".tls", ".bss"
        )
        n = len(raw)
        for pat_lbl, pat_b, msk_b in patterns:
            plen = len(pat_b)
            if plen == 0 or plen > n:
                continue
            if msk_b is None:
                pos = 0
                while pos < n and len(hits) < lim:
                    idx = raw.find(pat_b, pos)
                    if idx < 0:
                        break
                    pos = idx + 1
                    rva = sec.va + idx
                    if rva in seen_rvas:
                        continue
                    seen_rvas.add(rva)
                    ctx_slice = raw[max(0, idx - 4) : min(n, idx + plen + 8)]
                    hits.append({
                        "rva": f"0x{rva:X}",
                        "va": f"0x{ctx.effective_base + rva:X}",
                        "section": sec.name,
                        "matched_pattern": pat_lbl,
                        "enclosing_function": _find_enclosing(rva, is_code),
                        "context_hex": " ".join(f"{b:02X}" for b in ctx_slice),
                    })
            else:
                anchor_off = next((k for k, m in enumerate(msk_b) if m == 0xFF), 0)
                anchor_byte = bytes([pat_b[anchor_off]])
                pos = anchor_off
                end_lim = n - plen + anchor_off
                while pos <= end_lim and len(hits) < lim:
                    found = raw.find(anchor_byte, pos)
                    if found < 0 or found > end_lim:
                        break
                    pos = found + 1
                    start_idx = found - anchor_off
                    if all((raw[start_idx + k] & msk_b[k]) == (pat_b[k] & msk_b[k]) for k in range(plen)):
                        rva = sec.va + start_idx
                        if rva in seen_rvas:
                            continue
                        seen_rvas.add(rva)
                        ctx_slice = raw[max(0, start_idx - 4) : min(n, start_idx + plen + 8)]
                        hits.append({
                            "rva": f"0x{rva:X}",
                            "va": f"0x{ctx.effective_base + rva:X}",
                            "section": sec.name,
                            "matched_pattern": pat_lbl,
                            "enclosing_function": _find_enclosing(rva, is_code),
                            "context_hex": " ".join(f"{b:02X}" for b in ctx_slice),
                        })
            if len(hits) >= lim:
                break
        if len(hits) >= lim:
            break
    return {
        "query": q_raw,
        "patterns_searched": [p[0] for p in patterns],
        "hit_count": len(hits),
        "hits": hits,
    }


def _match_text_filter(text: str, rx: re.Pattern[str] | None, q_low: str) -> bool:
    if not q_low:
        return True
    if rx is not None:
        return bool(rx.search(text))
    return q_low in text.lower()


def _compile_snapshot_query(query: str | None) -> tuple[re.Pattern[str] | None, str]:
    q_raw = str(query or "").strip()
    if not q_raw:
        return None, ""
    try:
        return re.compile(q_raw, re.IGNORECASE), q_raw.lower()
    except re.error:
        return None, q_raw.lower()


def query_project_snapshot(
    project_id: str,
    kind: str,
    query: str | None = None,
    section: str | None = None,
    limit: int = 30,
    offset: int = 0,
    target_id: str | None = None,
    *,
    workspace: Any = None,
) -> dict[str, Any]:
    """Query a persisted VMPLens project snapshot, target module list, or ledger on demand."""
    from .ui.workspace_store import WorkspaceStore

    pid = str(project_id or "").strip()
    k = str(kind or "").strip().lower()
    sec = str(section or "").strip().lower()
    lim = max(1, min(100, int(limit or 30)))
    off = max(0, int(offset or 0))
    rx, q_low = _compile_snapshot_query(query)

    allowed_kinds = {
        "list",
        "summary",
        "targets",
        "module_profile",
        "xrefs",
        "vmt",
        "diff",
        "correlate",
        "triage",
        "decompile",
        "diagnostics",
        "mechanisms",
        "disasm_history",
        "explored_functions",
        "auto_docs",
    }
    if not pid:
        return {"error": "project_id is required"}
    if k not in allowed_kinds:
        return {"error": f"Unsupported snapshot kind: {kind!r}. Allowed: {sorted(allowed_kinds)}"}

    resolved_tgt: dict[str, Any] | None = None
    eff_tid: str | None = None
    owns_ws = workspace is None
    ws = None
    try:
        ws = WorkspaceStore() if owns_ws else workspace
        proj = ws.get_project(pid, include_snapshots=False)
        if proj is None:
            return {"error": f"Project not found: {pid!r}"}
        if target_id:
            resolved_tgt = ws.resolve_target(pid, target_id)
            if resolved_tgt is None:
                return {
                    "error": f"Target {target_id!r} not found in project {pid!r}.",
                    "available_targets": [
                        {"id": t["id"], "label": t["label"], "role": t["role"], "file_path": t["file_path"]}
                        for t in (proj.get("targets") or [])
                    ],
                }
            eff_tid = resolved_tgt["id"]
        snap = (
            None
            if k in ("list", "summary", "targets", "explored_functions")
            else ws.load_snapshot(pid, k, target_id=eff_tid)
        )
    except Exception as exc:
        return {"error": f"Failed to query snapshot {k!r} for project {pid!r}: {exc}"}
    finally:
        if owns_ws and ws is not None:
            ws.close()

    # Fallback to on-disk vmplens_out_* artifacts if not yet saved in project snapshots/
    if snap is None and k in ("diff", "triage", "mechanisms", "diagnostics", "decompile", "auto_docs"):
        try:
            from .ui.ai_context_aggregator import discover_artifact_dir

            src_pe = (resolved_tgt.get("file_path") if resolved_tgt else proj.get("pe_path")) or None
            src_img = (resolved_tgt.get("image_path") if resolved_tgt else proj.get("image_path")) or None
            src_out = (resolved_tgt.get("auto_out_dir") if resolved_tgt else proj.get("auto_out_dir")) or None
            art_dir = discover_artifact_dir(
                pe_path=src_pe,
                image_path=src_img,
                explicit_out_dir=src_out,
            )
            if art_dir is not None:
                if k == "auto_docs":
                    ai_p = art_dir / "AI_CONTEXT.md"
                    sm_p = art_dir / "SUMMARY.md"
                    ai_t = ai_p.read_text(encoding="utf-8", errors="replace") if ai_p.is_file() else ""
                    sm_t = sm_p.read_text(encoding="utf-8", errors="replace") if sm_p.is_file() else ""
                    if ai_t or sm_t:
                        snap = {"out_dir": str(art_dir), "ai_context_markdown": ai_t, "summary_markdown": sm_t}
                elif k == "decompile":
                    dj = art_dir / "decompile.json"
                    dc = art_dir / "decompiled_top.c"
                    if dj.is_file():
                        snap = json.loads(dj.read_text(encoding="utf-8", errors="replace"))
                    elif dc.is_file():
                        snap = {"combined_pseudo_c": dc.read_text(encoding="utf-8", errors="replace"), "functions": []}
                else:
                    fp = art_dir / f"{k}.json"
                    if fp.is_file():
                        snap = json.loads(fp.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            pass

    if k in ("list", "summary"):
        return {
            "project_id": pid,
            "project_name": proj.get("name"),
            "pe_path": proj.get("pe_path"),
            "image_path": proj.get("image_path"),
            "auto_out_dir": proj.get("auto_out_dir"),
            "active_target_id": proj.get("active_target_id") or "",
            "target_count": len(proj.get("targets") or []),
            "targets": [
                {
                    "id": t["id"],
                    "label": t["label"],
                    "role": t["role"],
                    "pe_kind": t["pe_kind"],
                    "arch": t["arch"],
                    "file_path": t["file_path"],
                    "snapshot_kinds": t.get("snapshot_kinds") or [],
                    "summary": (t.get("driver_summary") or {}).get("summary_line") or t.get("vmp_summary") or "",
                }
                for t in (proj.get("targets") or [])
            ],
            "snapshots_meta": proj.get("snapshots_meta") or {},
            "explored_functions_count": len(proj.get("explored_functions") or []),
            "bookmarks_count": len(proj.get("bookmarks") or []),
            "notes_chars": len(proj.get("notes_markdown") or ""),
        }

    if k == "targets":
        t_items = [t for t in (proj.get("targets") or []) if isinstance(t, dict)]
        matched_t = [
            t for t in t_items
            if _match_text_filter(json.dumps(t, ensure_ascii=False), rx, q_low)
        ]
        return {
            "project_id": pid,
            "kind": k,
            "active_target_id": proj.get("active_target_id") or "",
            "total": len(matched_t),
            "targets": matched_t[off : off + lim],
        }

    if k == "explored_functions":
        items = [e for e in (proj.get("explored_functions") or []) if isinstance(e, dict)]
        matched = [
            e for e in items
            if _match_text_filter(json.dumps(e, ensure_ascii=False), rx, q_low)
        ]
        page = matched[off : off + lim]
        return {
            "project_id": pid,
            "kind": k,
            "query": str(query or ""),
            "total_matched": len(matched),
            "returned": len(page),
            "has_more": (off + len(page)) < len(matched),
            "explored_functions": page,
        }

    if snap is None:
        return {
            "project_id": pid,
            "kind": k,
            "available": False,
            "error": f"No saved '{k}' snapshot for project {pid!r}. Run the corresponding analysis or MCP tool first.",
        }

    if k == "xrefs" and isinstance(snap, dict):
        out: dict[str, Any] = {
            "project_id": pid,
            "kind": k,
            "query": str(query or ""),
            "summary": snap.get("summary") or {},
        }
        if not sec or sec in ("api", "apis", "api_xrefs"):
            apis = [a for a in (snap.get("api_xrefs") or []) if isinstance(a, dict)]
            m_apis = [
                {
                    "api": a.get("api"),
                    "module": a.get("module"),
                    "callsite_count": a.get("callsite_count"),
                    "stub_types": a.get("stub_types"),
                    "callsites": (a.get("callsites") or [])[:6],
                }
                for a in apis
                if _match_text_filter(
                    f"{a.get('api', '')} {a.get('module', '')} "
                    + " ".join(str(c.get("enclosing_function") or "") for c in (a.get("callsites") or [])[:12]),
                    rx,
                    q_low,
                )
            ]
            out["api_xrefs_total"] = len(m_apis)
            out["api_xrefs"] = m_apis[off : off + lim]
        if not sec or sec in ("string", "strings", "string_xrefs"):
            strs = [s for s in (snap.get("string_xrefs") or []) if isinstance(s, dict)]
            m_strs = [
                {
                    "string_rva": s.get("string_rva"),
                    "value": str(s.get("value") or "")[:160],
                    "encoding": s.get("encoding"),
                    "ref_count": s.get("ref_count"),
                    "refs": (s.get("refs") or [])[:6],
                }
                for s in strs
                if _match_text_filter(
                    f"{s.get('string_rva', '')} {s.get('value', '')} "
                    + " ".join(str(r.get("enclosing_function") or "") for r in (s.get("refs") or [])[:8]),
                    rx,
                    q_low,
                )
            ]
            out["string_xrefs_total"] = len(m_strs)
            out["string_xrefs"] = m_strs[off : off + lim]
        if not sec or sec in ("constant", "constants", "ioctl", "constant_xrefs"):
            consts = [c for c in (snap.get("constant_xrefs") or []) if isinstance(c, dict)]
            m_consts = [
                {
                    "value": c.get("value"),
                    "kind": c.get("kind"),
                    "ref_count": c.get("ref_count"),
                    "refs": (c.get("refs") or [])[:6],
                }
                for c in consts
                if _match_text_filter(
                    f"{c.get('value', '')} {c.get('kind', '')} "
                    + " ".join(str(r.get("enclosing_function") or "") for r in (c.get("refs") or [])[:8]),
                    rx,
                    q_low,
                )
            ]
            out["constant_xrefs_total"] = len(m_consts)
            out["constant_xrefs"] = m_consts[off : off + lim]
        if sec in ("vm", "vm_xrefs"):
            vms = [v for v in (snap.get("vm_xrefs") or []) if isinstance(v, dict)]
            m_vms = [
                {
                    "vm_enter_rva": v.get("vm_enter_rva"),
                    "section": v.get("section"),
                    "caller_count": v.get("caller_count"),
                    "callsites": (v.get("callsites") or [])[:8],
                }
                for v in vms
                if _match_text_filter(json.dumps(v, ensure_ascii=False)[:1000], rx, q_low)
            ]
            out["vm_xrefs_total"] = len(m_vms)
            out["vm_xrefs"] = m_vms[off : off + lim]
        return out

    if k == "vmt" and isinstance(snap, dict):
        vr = snap.get("vmt") if isinstance(snap.get("vmt"), dict) else snap
        sr = snap.get("stubs") if isinstance(snap.get("stubs"), dict) else {}
        out_v: dict[str, Any] = {
            "project_id": pid,
            "kind": k,
            "query": str(query or ""),
            "table_rva": vr.get("table_rva") or snap.get("_ui_table_rva") or "",
            "method_count": vr.get("method_count", len(vr.get("methods") or [])),
            "stubs_resolved_count": sr.get("resolved_count", 0),
            "stubs_checked_count": sr.get("total_entries_checked", 0),
        }
        if vr.get("table_diff"):
            out_v["table_diff"] = vr["table_diff"]
        if vr.get("inheritance_candidates"):
            out_v["inheritance_candidates"] = vr["inheritance_candidates"]
        if not sec or sec in ("vmt", "methods", "slots"):
            ms = [m for m in (vr.get("methods") or []) if isinstance(m, dict)]
            m_ms = [m for m in ms if _match_text_filter(json.dumps(m, ensure_ascii=False), rx, q_low)]
            out_v["methods_total"] = len(m_ms)
            out_v["methods"] = m_ms[off : off + lim]
        if not sec or sec in ("mfc", "msgmaps", "mfc_message_maps"):
            mfc_maps = [mp for mp in (vr.get("mfc_message_maps") or []) if isinstance(mp, dict)]
            if mfc_maps:
                m_mfc = [mp for mp in mfc_maps if _match_text_filter(json.dumps(mp, ensure_ascii=False), rx, q_low)]
                out_v["mfc_message_maps_total"] = len(m_mfc)
                out_v["mfc_message_maps"] = m_mfc[off : off + lim]
        if not sec or sec in ("stubs", "imports"):
            st = [r for r in (sr.get("results") or []) if isinstance(r, dict)]
            m_st = [r for r in st if _match_text_filter(json.dumps(r, ensure_ascii=False), rx, q_low)]
            out_v["stubs_total"] = len(m_st)
            out_v["stubs"] = m_st[off : off + lim]
        return out_v

    if k == "diff" and isinstance(snap, dict):
        out_d: dict[str, Any] = {
            "project_id": pid,
            "kind": k,
            "query": str(query or ""),
            "total_new_strings_count": snap.get("total_new_strings_count") or len(snap.get("new_runtime_strings") or []),
            "total_new_guids_count": len(snap.get("new_runtime_guids") or []),
        }
        if not sec or sec in ("strings", "new_runtime_strings"):
            strs = [s for s in (snap.get("new_runtime_strings") or []) if isinstance(s, dict)]
            m_strs = [
                s for s in strs
                if _match_text_filter(f"{s.get('section', '')} {s.get('rva', '')} {s.get('value', '')}", rx, q_low)
            ]
            out_d["strings_total"] = len(m_strs)
            out_d["new_runtime_strings"] = m_strs[off : off + lim]
        if not sec or sec in ("guids", "new_runtime_guids"):
            gs = [g for g in (snap.get("new_runtime_guids") or []) if isinstance(g, dict)]
            m_gs = [g for g in gs if _match_text_filter(json.dumps(g, ensure_ascii=False), rx, q_low)]
            out_d["guids_total"] = len(m_gs)
            out_d["new_runtime_guids"] = m_gs[off : off + lim]
        if sec in ("spans", "modified_spans"):
            sp = [x for x in (snap.get("modified_spans") or []) if isinstance(x, dict)]
            out_d["modified_spans"] = sp[off : off + lim]
        if sec == "sections":
            out_d["section_diffs"] = snap.get("section_diffs") or {}
        return out_d

    if k == "correlate" and isinstance(snap, dict):
        lcas = [g for g in (snap.get("lca_decision_gates") or []) if isinstance(g, dict)]
        m_lcas = [g for g in lcas if _match_text_filter(json.dumps(g, ensure_ascii=False), rx, q_low)]
        out_c: dict[str, Any] = {
            "project_id": pid,
            "kind": k,
            "query": str(query or ""),
            "events_parsed": snap.get("events_parsed", 0),
            "trace_session_base": snap.get("trace_session_base"),
            "effective_image_base": snap.get("effective_image_base"),
            "trace_input": snap.get("_ui_trace_input") or "",
            "compare_trace_input": snap.get("_ui_compare_trace_input") or "",
            "lca_total": len(m_lcas),
            "lca_decision_gates": m_lcas[off : off + lim],
            "differential": snap.get("differential"),
        }
        if sec == "events":
            evs = [e for e in (snap.get("mapped_events") or []) if isinstance(e, dict)]
            m_evs = [e for e in evs if _match_text_filter(json.dumps(e, ensure_ascii=False), rx, q_low)]
            out_c["mapped_events_total"] = len(m_evs)
            out_c["mapped_events"] = m_evs[off : off + lim]
        return out_c

    if k == "triage" and isinstance(snap, dict):
        out_t: dict[str, Any] = {
            "project_id": pid,
            "kind": k,
            "query": str(query or ""),
            "summary": snap.get("summary") or {},
        }
        if not sec or sec in ("functions", "ranked_functions"):
            fns = [f for f in (snap.get("ranked_functions") or []) if isinstance(f, dict)]
            m_fns = [f for f in fns if _match_text_filter(json.dumps(f, ensure_ascii=False), rx, q_low)]
            out_t["ranked_functions_total"] = len(m_fns)
            out_t["ranked_functions"] = m_fns[off : off + lim]
        if not sec or sec in ("vm", "vm_entries", "ranked_vm_entries"):
            vms = [v for v in (snap.get("ranked_vm_entries") or []) if isinstance(v, dict)]
            m_vms = [v for v in vms if _match_text_filter(json.dumps(v, ensure_ascii=False), rx, q_low)]
            out_t["ranked_vm_entries_total"] = len(m_vms)
            out_t["ranked_vm_entries"] = m_vms[off : off + lim]
        if not sec or sec in ("strings", "unreferenced_high_signal_strings"):
            us = [u for u in (snap.get("unreferenced_high_signal_strings") or []) if isinstance(u, dict)]
            m_us = [u for u in us if _match_text_filter(json.dumps(u, ensure_ascii=False), rx, q_low)]
            out_t["unreferenced_strings_total"] = len(m_us)
            out_t["unreferenced_high_signal_strings"] = m_us[off : off + lim]
        if not sec or sec in ("hooks", "recommended_external_hooks"):
            hks = [h for h in (snap.get("recommended_external_hooks") or []) if isinstance(h, dict)]
            m_hks = [h for h in hks if _match_text_filter(json.dumps(h, ensure_ascii=False), rx, q_low)]
            out_t["hooks_total"] = len(m_hks)
            out_t["recommended_external_hooks"] = m_hks[off : off + lim]
        return out_t

    if k == "decompile" and isinstance(snap, dict):
        fns = [f for f in (snap.get("functions") or []) if isinstance(f, dict)]
        fn_summaries = []
        for f in fns:
            fm = f.get("function") or {}
            pc = str(f.get("pseudo_c") or "")
            if _match_text_filter(f"{fm.get('name', '')} {fm.get('callsite_rva', '')} {pc[:2000]}", rx, q_low):
                fn_summaries.append({
                    "name": fm.get("name"),
                    "callsite_rva": fm.get("callsite_rva"),
                    "vm_enter_rva": fm.get("vm_enter_rva"),
                    "fidelity": fm.get("fidelity"),
                    "pseudo_c": pc[off : off + 4000] if q_low else pc[:1500],
                    "pseudo_c_len": len(pc),
                })
        comb = str(snap.get("combined_pseudo_c") or "")
        return {
            "project_id": pid,
            "kind": k,
            "query": str(query or ""),
            "decompiled_count": snap.get("decompiled_count", len(fns)),
            "matched_functions": fn_summaries[:lim],
            "combined_pseudo_c_slice": comb[off : off + 6000] if not fn_summaries and comb else "",
            "combined_pseudo_c_total_chars": len(comb),
        }

    if k == "diagnostics" and isinstance(snap, dict):
        md = str(snap.get("markdown_digest") or "")
        if q_low and md:
            lines_md = md.splitlines()
            matched_lines = [ln for ln in lines_md if _match_text_filter(ln, rx, q_low)]
            digest_out = "\n".join(matched_lines[off : off + lim * 3])
        else:
            digest_out = md[off : off + 6000]
        return {
            "project_id": pid,
            "kind": k,
            "query": str(query or ""),
            "defect_tags": snap.get("defect_tags") or [],
            "markdown_digest": digest_out,
            "total_chars": len(md),
        }

    if k == "mechanisms" and isinstance(snap, dict):
        m = snap.get("mechanisms") if isinstance(snap.get("mechanisms"), dict) else snap
        if sec and sec in m:
            return {"project_id": pid, "kind": k, "section": sec, "data": m[sec]}
        return {
            "project_id": pid,
            "kind": k,
            "vmp_profile": m.get("vmp_profile"),
            "M2_vm_architecture": m.get("M2_vm_architecture"),
            "M3_bytecode_direction": m.get("M3_bytecode_direction"),
            "M7_context_frames": m.get("M7_context_frames"),
            "M8_crc32_integrity": m.get("M8_crc32_integrity"),
            "M9_syscall_and_heavens_gate": m.get("M9_syscall_and_heavens_gate") or m.get("M9_anti_debug_syscalls"),
        }

    if k == "disasm_history" and isinstance(snap, list):
        items = [d for d in snap if isinstance(d, dict)]
        matched = [
            d for d in items
            if _match_text_filter(
                f"{d.get('function_rva', '')} {d.get('label', '')} "
                + " ".join(str(x) for x in (d.get("execution_outline") or [])[:15]),
                rx,
                q_low,
            )
        ]
        res_items = []
        for d in matched[off : off + lim]:
            asm = str(d.get("annotated_asm") or "")
            res_items.append({
                "function_rva": d.get("function_rva"),
                "label": d.get("label"),
                "instructions_decoded": d.get("instructions_decoded"),
                "stubs_penetrated": d.get("stubs_penetrated"),
                "execution_outline": (d.get("execution_outline") or [])[:12],
                "annotated_asm": asm[:5000] if q_low else asm[:1200],
                "annotated_asm_total_chars": len(asm),
            })
        return {
            "project_id": pid,
            "kind": k,
            "query": str(query or ""),
            "total_matched": len(matched),
            "returned": len(res_items),
            "items": res_items,
        }

    if k == "auto_docs" and isinstance(snap, dict):
        doc_key = "summary_markdown" if sec == "summary" else "ai_context_markdown"
        text = str(snap.get(doc_key) or snap.get("ai_context_markdown") or snap.get("summary_markdown") or "")
        if q_low and text:
            all_lns = text.splitlines()
            hit_idxs: list[int] = [i for i, ln in enumerate(all_lns) if _match_text_filter(ln, rx, q_low)]
            snippets: list[str] = []
            seen_ln: set[int] = set()
            for hi in hit_idxs[off : off + lim]:
                lo_i, hi_i = max(0, hi - 1), min(len(all_lns), hi + 2)
                chunk_lns = [f"L{j + 1}: {all_lns[j]}" for j in range(lo_i, hi_i) if j not in seen_ln]
                seen_ln.update(range(lo_i, hi_i))
                if chunk_lns:
                    snippets.append("\n".join(chunk_lns))
            return {
                "project_id": pid,
                "kind": k,
                "doc": doc_key,
                "out_dir": snap.get("out_dir") or "",
                "query": str(query or ""),
                "hit_lines": len(hit_idxs),
                "matches": "\n---\n".join(snippets)[:8000],
            }
        return {
            "project_id": pid,
            "kind": k,
            "doc": doc_key,
            "out_dir": snap.get("out_dir") or "",
            "total_chars": len(text),
            "offset": off,
            "has_more": (off + 6000) < len(text),
            "content": text[off : off + 6000],
        }

    if k == "module_profile" and isinstance(snap, dict):
        ioctls = [c for c in (snap.get("ioctl_candidates") or []) if isinstance(c, dict)]
        m_ioctls = [c for c in ioctls if _match_text_filter(json.dumps(c, ensure_ascii=False), rx, q_low)]
        exps = [e for e in (snap.get("top_exports") or []) if isinstance(e, dict)]
        m_exps = [e for e in exps if _match_text_filter(json.dumps(e, ensure_ascii=False), rx, q_low)]
        return {
            "project_id": pid,
            "target_id": eff_tid,
            "kind": k,
            "query": str(query or ""),
            "file_name": snap.get("file_name"),
            "pe_path": snap.get("pe_path"),
            "pe_kind": snap.get("pe_kind"),
            "arch": snap.get("arch"),
            "is_kernel_driver": snap.get("is_kernel_driver"),
            "driver_framework": snap.get("driver_framework"),
            "driver_entry_rva": snap.get("driver_entry_rva"),
            "device_names": snap.get("device_names") or [],
            "symbolic_links": snap.get("symbolic_links") or [],
            "kernel_api_groups": snap.get("kernel_api_groups") or {},
            "matched_ioctls": snap.get("matched_ioctls") or [],
            "ioctl_candidates_total": len(m_ioctls),
            "ioctl_candidates": m_ioctls[off : off + lim],
            "exports_total": len(m_exps),
            "top_exports": m_exps[off : off + lim],
            "notable_strings": (snap.get("notable_strings") or [])[:24],
            "summary_line": snap.get("summary_line") or "",
        }

    return {"project_id": pid, "target_id": eff_tid, "kind": k, "data": snap}


def inspect_minidump(
    dmp_path: str | Path,
    *,
    pe_path: str | Path | None = None,
    image_path: str | Path | None = None,
    thread_id: int | None = None,
    ctx: F.AnalysisContext | None = None,
) -> dict[str, Any]:
    """Pure-Python `.ecxr` Minidump forensics: exception record, registers, faulting instruction
    window, symbolized stack words, and candidate VMProtect `VIP` register pointers."""
    import capstone
    from . import emulate as emu_mod

    p = Path(dmp_path).expanduser().resolve()
    if not p.is_file():
        return {"error": f"Minidump file not found: {p}"}

    # For very large full-memory dumps (>256 MB), avoid reading the entire file if only header+exception needed,
    # otherwise load full context + memory ranges for instruction & stack decoding.
    if p.stat().st_size > 256 * 1024 * 1024:
        hdr_sum = emu_mod.fast_minidump_summary(p)
        return {
            "dmp_path": str(p),
            "mode": "header_only_large_dump",
            **hdr_sum,
        }

    try:
        mdmp = emu_mod.load_minidump_context(p, thread_id=thread_id)
    except Exception as exc:
        return {"error": f"Failed to parse Minidump {p.name}: {exc}"}

    is_x64 = mdmp.arch is F.Arch.X64
    ip_reg = "rip" if is_x64 else "eip"
    sp_reg = "rsp" if is_x64 else "esp"
    ip_val = mdmp.registers.get(ip_reg, 0)
    sp_val = mdmp.registers.get(sp_reg, 0)
    if not ip_val and mdmp.exception:
        try:
            ip_val = int(str(mdmp.exception.get("exception_address") or "0"), 0)
        except ValueError:
            ip_val = 0

    if ctx is None and pe_path and Path(pe_path).expanduser().is_file():
        try:
            ctx = F.build_context(pe_path, image_path, verbose=False)
        except Exception:
            ctx = None

    def _sym_va(va: int) -> str | None:
        m_nm, m_off = mdmp.resolve_module_offset(va)
        if m_nm is not None and m_off is not None:
            return f"{m_nm}+0x{m_off:X}"
        if ctx is not None:
            if ctx.effective_base <= va < ctx.effective_base + ctx.sample.size_of_image:
                return f"{ctx.sample.path.name}+0x{va - ctx.effective_base:X}"
            if ctx.sample.base <= va < ctx.sample.base + ctx.sample.size_of_image:
                return f"{ctx.sample.path.name}+0x{va - ctx.sample.base:X}"
        return None

    # Disassemble around faulting / snapshot IP
    disasm_lines: list[str] = []
    fault_insn_str: str | None = None
    if ip_val:
        code_start = max(0, ip_val - 24)
        code_bytes = mdmp.read_memory(code_start, 64)
        if code_bytes is None and ctx is not None:
            m_nm, m_off = mdmp.resolve_module_offset(ip_val)
            rva_guess: int | None = None
            if m_nm and m_off is not None and m_nm.lower() == ctx.sample.path.name.lower():
                rva_guess = m_off
            elif ctx.effective_base <= ip_val < ctx.effective_base + ctx.sample.size_of_image:
                rva_guess = ip_val - ctx.effective_base
            elif ctx.sample.base <= ip_val < ctx.sample.base + ctx.sample.size_of_image:
                rva_guess = ip_val - ctx.sample.base
            if rva_guess is not None and rva_guess >= 24:
                code_bytes = ctx.image.read(rva_guess - 24, 64)
                code_start = ip_val - 24

        if code_bytes:
            md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64 if is_x64 else capstone.CS_MODE_32)
            ip_off = ip_val - code_start
            aligned_insns: list[Any] = []
            for back in (24, 20, 16, 12, 8, 6, 4, 0):
                st_o = ip_off - back
                if st_o < 0 or st_o >= len(code_bytes):
                    continue
                cand = list(md.disasm(code_bytes[st_o:], code_start + st_o))
                if any(int(ins.address) == ip_val for ins in cand):
                    aligned_insns = cand
                    break
            ip_idx = next((idx for idx, ins in enumerate(aligned_insns) if int(ins.address) == ip_val), 0)
            win_lo = max(0, ip_idx - 5)
            win_hi = min(len(aligned_insns), ip_idx + 9)
            for ins in aligned_insns[win_lo:win_hi]:
                addr_i = int(ins.address)
                marker = ">>>" if addr_i == ip_val else "   "
                txt = f"{ins.mnemonic} {ins.op_str}".strip()
                if addr_i == ip_val:
                    fault_insn_str = txt
                disasm_lines.append(f"{marker} 0x{addr_i:X}: {txt}")

    # Inspect top 16 stack slots
    stack_words: list[dict[str, Any]] = []
    if sp_val:
        ptr_sz = 8 if is_x64 else 4
        fmt = "<Q" if is_x64 else "<I"
        st_raw = mdmp.read_memory(sp_val, ptr_sz * 16)
        if st_raw is None:
            words_buf = bytearray()
            for idx_w in range(16):
                wb = mdmp.read_memory(sp_val + idx_w * ptr_sz, ptr_sz)
                if not wb:
                    break
                words_buf.extend(wb)
            st_raw = bytes(words_buf) if words_buf else None
        if st_raw and len(st_raw) >= ptr_sz:
            for idx in range(len(st_raw) // ptr_sz):
                val = struct.unpack_from(fmt, st_raw, idx * ptr_sz)[0]
                slot_va = sp_val + idx * ptr_sz
                entry: dict[str, Any] = {
                    "stack_va": f"0x{slot_va:X}",
                    "offset": f"+0x{idx * ptr_sz:X}",
                    "value": f"0x{val:016X}" if is_x64 else f"0x{val:08X}",
                }
                sym = _sym_va(val)
                if sym:
                    entry["symbol"] = sym
                stack_words.append(entry)

    # Identify candidate VMProtect `VIP` registers pointing inside `.vmp*` / anomalous sections
    vip_candidates: list[dict[str, str]] = []
    main_mod_base: int | None = None
    if ctx is not None:
        for m in mdmp.modules:
            if str(m.get("name") or "").lower() == ctx.sample.path.name.lower():
                main_mod_base = int(str(m["base"]), 16)
                break
        if main_mod_base is None:
            main_mod_base = ctx.effective_base
        for rname, rval in mdmp.registers.items():
            if rname in ("eip", "rip", "esp", "rsp", "eflags", "cs"):
                continue
            if main_mod_base <= rval < main_mod_base + ctx.sample.size_of_image:
                rva_v = rval - main_mod_base
                sec_v = ctx.sample.section_of(rva_v)
                if sec_v is not None and (sec_v.name_is_anomalous or ".vmp" in sec_v.name.lower()):
                    vip_candidates.append({
                        "register": rname,
                        "va": f"0x{rval:X}",
                        "rva": f"0x{rva_v:X}",
                        "section": sec_v.name,
                    })

    return {
        "dmp_path": str(p),
        "arch": mdmp.arch.value,
        "thread_id": mdmp.thread_id,
        "teb_va": f"0x{mdmp.teb_va:X}",
        "exception": mdmp.exception,
        "ip": f"0x{ip_val:X}" if ip_val else None,
        "ip_symbol": _sym_va(ip_val) if ip_val else None,
        "fault_instruction": fault_insn_str,
        "registers": {k: (f"0x{v:016X}" if is_x64 else f"0x{v:08X}") for k, v in mdmp.registers.items()},
        "disassembly_window": disasm_lines,
        "stack_preview": stack_words,
        "candidate_vm_vip_registers": vip_candidates,
        "modules": mdmp.modules[:40],
        "memory_range_count": len(mdmp.memory_ranges),
    }


_CANON_REG_MAP: dict[str, str] = {
    "eax": "eax", "ax": "eax", "al": "eax",
    "ecx": "ecx", "cx": "ecx", "cl": "ecx",
    "edx": "edx", "dx": "edx", "dl": "edx",
    "ebx": "ebx", "bx": "ebx", "bl": "ebx",
    "esi": "esi", "si": "esi",
    "edi": "edi", "di": "edi",
    "rax": "rax", "rcx": "rcx", "rdx": "rdx", "rbx": "rbx",
    "rsi": "rsi", "rdi": "rdi",
    "r8": "r8", "r8d": "r8", "r8w": "r8", "r8b": "r8",
    "r9": "r9", "r9d": "r9", "r9w": "r9", "r9b": "r9",
}
_X64_SUBREG_TO_64: dict[str, str] = {
    "eax": "rax", "ecx": "rcx", "edx": "rdx", "ebx": "rbx", "esi": "rsi", "edi": "rdi",
}


def _parse_str_list_arg(raw_val: list[str] | str | None) -> list[str]:
    if raw_val is None:
        return []
    if isinstance(raw_val, str):
        return [x.strip() for x in re.split(r"[,\s;]+", raw_val) if x.strip()]
    return [str(x).strip() for x in raw_val if str(x).strip()]


def _extract_callsite_args_window(
    ctx: F.AnalysisContext,
    md: Any,
    sec_raw: bytes,
    sec_rva: int,
    call_off: int,
    call_len: int,
    enclosing_rva: int | None,
) -> dict[str, Any]:
    """Disassemble an aligned basic-block slice preceding ``sec_rva + call_off`` and fold arguments."""
    is_x64 = ctx.sample.arch is F.Arch.X64
    call_rva = sec_rva + call_off
    max_back = min(call_off, 56)
    if enclosing_rva is not None and sec_rva <= enclosing_rva <= call_rva and (call_rva - enclosing_rva) <= 64:
        cand_backs = [call_rva - enclosing_rva] + [b for b in range(48, 4, -2) if b <= max_back]
    else:
        cand_backs = [b for b in range(min(48, max_back), 2, -2)]
    if 0 not in cand_backs:
        cand_backs.append(0)

    aligned_pre: list[Any] = []
    call_ins: Any = None
    for back in cand_backs:
        st_off = call_off - back
        if st_off < 0:
            continue
        decoded = list(md.disasm(sec_raw[st_off : min(len(sec_raw), call_off + call_len)], sec_rva + st_off))
        addrs = [int(ins.address) for ins in decoded]
        if call_rva in addrs:
            c_idx = addrs.index(call_rva)
            call_ins = decoded[c_idx]
            aligned_pre = decoded[max(0, c_idx - 14) : c_idx]
            break

    if call_ins is None:
        fallback = list(md.disasm(sec_raw[call_off : min(len(sec_raw), call_off + call_len)], call_rva))
        call_ins = fallback[0] if fallback else None

    # Trim at basic-block barrier (`call`, `ret`, unconditional `jmp`, `int3`) from the right
    bb_slice: list[Any] = []
    for ins in reversed(aligned_pre):
        mn_l = ins.mnemonic.lower()
        if mn_l in ("call", "ret", "retn", "jmp", "int3"):
            break
        bb_slice.append(ins)
    bb_slice.reverse()

    def _fmt_val(val: int) -> str:
        s_rva: int | None = None
        if ctx.effective_base <= val < ctx.effective_base + ctx.sample.size_of_image:
            s_rva = val - ctx.effective_base
        elif ctx.sample.base <= val < ctx.sample.base + ctx.sample.size_of_image:
            s_rva = val - ctx.sample.base
        elif 0 < val < ctx.sample.size_of_image:
            s_rva = val
        if s_rva is not None:
            s_hit = nd_mod._try_read_string_at_rva(ctx.image, ctx.sample, s_rva, min_len=2, max_chars=48)
            if s_hit is not None:
                pref = "L" if s_hit[1] == "utf16le" else ""
                return f"0x{val:X} ({pref}{s_hit[0]!r})"
        return f"0x{val:X}"

    def _canon_reg(r_tok: str) -> str:
        rl = r_tok.strip().lower()
        c = _CANON_REG_MAP.get(rl, rl)
        if is_x64 and c in _X64_SUBREG_TO_64:
            return _X64_SUBREG_TO_64[c]
        return c

    reg_vals: dict[str, str] = {}
    pushes: list[str] = []
    rsp_slots: dict[int, str] = {}

    for ins in bb_slice:
        mn = ins.mnemonic.lower()
        op_s = ins.op_str.strip()
        ops = [x.strip() for x in op_s.split(",")] if op_s else []

        if mn == "xor" and len(ops) == 2 and ops[0].lower() == ops[1].lower():
            reg_vals[_canon_reg(ops[0])] = "0x0"
            continue

        if mn in ("mov", "movabs", "movzx", "movsx", "movsxd", "lea") and len(ops) == 2:
            dst, src = ops[0], ops[1]
            if dst.lower().startswith(("dword ptr [rsp", "qword ptr [rsp", "[rsp")):
                m_sp = re.search(r"\[\s*rsp\s*\+\s*(0x[0-9a-fA-F]+|\d+)\s*\]", dst, re.I)
                if m_sp:
                    disp_sp = int(m_sp.group(1), 0)
                    if re.fullmatch(r"-?(?:0x[0-9a-fA-F]+|\d+)", src):
                        rsp_slots[disp_sp] = _fmt_val(int(src, 0) & 0xFFFFFFFFFFFFFFFF)
                    else:
                        rsp_slots[disp_sp] = reg_vals.get(_canon_reg(src), src)
                continue

            c_dst = _canon_reg(dst)
            if re.fullmatch(r"-?(?:0x[0-9a-fA-F]+|\d+)", src):
                mask = 0xFFFFFFFFFFFFFFFF if is_x64 else 0xFFFFFFFF
                reg_vals[c_dst] = _fmt_val(int(src, 0) & mask)
            elif mn == "lea":
                m_rip = re.search(r"\[\s*rip\s*([+-])\s*(0x[0-9a-fA-F]+|\d+)\s*\]", src, re.I)
                if m_rip:
                    disp = int(m_rip.group(2), 0) * (-1 if m_rip.group(1) == "-" else 1)
                    tgt_rva = int(ins.address) + len(ins.bytes) + disp
                    reg_vals[c_dst] = _fmt_val(ctx.effective_base + tgt_rva)
                else:
                    reg_vals[c_dst] = src
            elif _canon_reg(src) in reg_vals and "[" not in src:
                reg_vals[c_dst] = reg_vals[_canon_reg(src)]
            else:
                reg_vals[c_dst] = src
            continue

        if mn == "push" and len(ops) == 1 and not is_x64:
            p0 = ops[0]
            if re.fullmatch(r"-?(?:0x[0-9a-fA-F]+|\d+)", p0):
                pushes.append(_fmt_val(int(p0, 0) & 0xFFFFFFFF))
            elif _canon_reg(p0) in reg_vals and "[" not in p0:
                pushes.append(reg_vals[_canon_reg(p0)])
            else:
                pushes.append(p0)

    # On x86 stdcall/cdecl/thiscall, the LAST push immediately preceding `call` is stack_arg[0]!
    stack_args = list(reversed(pushes))[:6]
    reg_args: dict[str, str] = {}
    if is_x64:
        for rn in ("rcx", "rdx", "r8", "r9"):
            if rn in reg_vals:
                reg_args[rn] = reg_vals[rn]
        for sp_off in (0x20, 0x28, 0x30, 0x38):
            if sp_off in rsp_slots:
                stack_args.append(rsp_slots[sp_off])
    else:
        for rn in ("ecx", "edx"):
            if rn in reg_vals:
                reg_args[rn] = reg_vals[rn]

    call_txt = f"{call_ins.mnemonic} {call_ins.op_str}".strip() if call_ins else ""
    return {
        "call_insn": call_txt,
        "stack_args": stack_args,
        "register_args": reg_args,
        "preceding_insns": [f"0x{int(x.address):X}: {x.mnemonic} {x.op_str}".strip() for x in bb_slice[-6:]],
    }


def sweep_callsites(
    ctx: F.AnalysisContext,
    *,
    target_rvas: list[str] | str | None = None,
    vmt_slots: list[str] | str | None = None,
    include_vm_sections: bool = True,
    max_callsites_per_target: int = 80,
    lab_dir: str | None = None,
) -> dict[str, Any]:
    """Sweep the entire image (`.text` + optional `.vmp*`) for direct, obfuscated-stub, indirect-pointer,
    and VMT-slot callsites, reconstructing concrete/symbolic arguments and an aggregated command/value matrix."""
    import capstone

    _ = lab_dir
    raw_targets = _parse_str_list_arg(target_rvas)
    raw_slots = _parse_str_list_arg(vmt_slots)
    if not raw_targets and not raw_slots:
        return {"error": "Provide at least one target_rvas (e.g. ['0x1213D0']) or vmt_slots (e.g. ['0x40'])."}

    parsed_targets: list[int] = []
    for rt in raw_targets[:24]:
        try:
            r = norm_rva_in_ctx(rt, ctx)
        except ValueError as exc:
            return {"error": str(exc)}
        if r not in parsed_targets:
            parsed_targets.append(r)

    parsed_slots: list[int] = []
    for rs in raw_slots[:16]:
        try:
            sv = int(rs, 0)
        except ValueError:
            return {"error": f"Invalid vmt_slot offset {rs!r}: expected hex/int (e.g. '0x40')"}
        if sv >= 0 and sv not in parsed_slots:
            parsed_slots.append(sv)

    is_x64 = ctx.sample.arch is F.Arch.X64
    ptr_sz = 8 if is_x64 else 4
    mask = 0xFFFFFFFFFFFFFFFF if is_x64 else 0xFFFFFFFF
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64 if is_x64 else capstone.CS_MODE_32)

    cg = get_or_build_callgraph_index(ctx)
    starts: list[int] = cg["func_starts"]
    ends: dict[int, int] = cg["func_ends"]
    obf_stub_map: dict[int, int] = cg.get("obf_stub_map") or {}
    target_set = set(parsed_targets)
    slot_set = set(parsed_slots)
    per_target_cap = max(5, min(250, int(max_callsites_per_target or 80)))

    # Map `.rdata`/`.data` pointer slot VAs/RVAs back to `target_rva` so `FF 15` / `FF 25` indirect calls match too
    ptr_slot_to_target: dict[int, int] = {}
    for tr in parsed_targets:
        for iref in find_indirect_pointer_refs(ctx, tr, limit=16):
            p_rva = int(iref["rva"], 16)
            ptr_slot_to_target[p_rva] = tr
            ptr_slot_to_target[ctx.effective_base + p_rva] = tr
            ptr_slot_to_target[ctx.sample.base + p_rva] = tr

    def _enclosing(rva: int, is_vm: bool) -> str | None:
        if is_vm or not starts:
            return None
        idx = bisect_right(starts, rva) - 1
        if idx < 0:
            return None
        fn = starts[idx]
        end_r = ends.get(fn)
        if end_r is not None and rva >= end_r:
            return None
        return f"0x{fn:X}" if (rva - fn) <= 0x10000 else None

    non_exec = frozenset({".rdata", ".data", ".rsrc", ".reloc", ".pdata", ".idata", ".edata", ".tls", ".bss"})
    scan_secs = [
        s for s in ctx.sample.sections
        if s.name.lower() not in non_exec
        and (include_vm_sections or not s.name_is_anomalous)
    ]

    grouped_hits: dict[str, list[dict[str, Any]]] = {f"0x{t:X}": [] for t in parsed_targets}
    for sl in parsed_slots:
        grouped_hits[f"vmt+0x{sl:X}"] = []

    for sec in scan_secs:
        raw = F.section_bytes(ctx.image, sec)
        if not raw or len(raw) < 6:
            continue
        view = raw[: 16 * 1024 * 1024]
        vn = len(view)
        is_vm_sec = bool(sec.name_is_anomalous or ".vmp" in sec.name.lower())

        # 1. Direct E8/E9 calls/jumps (and internal obfuscated stub calls)
        if target_set:
            for opcode, kind_tag in ((0xE8, "CALL"), (0xE9, "JMP")):
                pos = 0
                lim_b = vn - 5
                while pos < lim_b:
                    i = view.find(bytes([opcode]), pos)
                    if i < 0 or i >= lim_b:
                        break
                    pos = i + 1
                    rel = struct.unpack_from("<i", view, i + 1)[0]
                    cs_rva = sec.va + i
                    if is_vm_sec and cs_rva in obf_stub_map:
                        continue
                    raw_tgt = (cs_rva + 5 + rel) & mask
                    resolved_tgt = raw_tgt if raw_tgt in target_set else obf_stub_map.get(raw_tgt)
                    if resolved_tgt is None or resolved_tgt not in target_set:
                        continue
                    t_key = f"0x{resolved_tgt:X}"
                    if len(grouped_hits[t_key]) >= per_target_cap:
                        continue
                    enc = _enclosing(cs_rva, is_vm_sec)
                    enc_int = int(enc, 16) if enc else None
                    arg_info = _extract_callsite_args_window(ctx, md, view, sec.va, i, 5, enc_int)
                    grouped_hits[t_key].append({
                        "callsite_rva": f"0x{cs_rva:X}",
                        "section": sec.name,
                        "is_vm_section": is_vm_sec,
                        "enclosing_function": enc,
                        "call_kind": f"OBF_STUB_{kind_tag}" if resolved_tgt != raw_tgt else f"DIRECT_{kind_tag}",
                        **arg_info,
                    })

        # 2. `0xFF` indirect pointer calls (`FF 15`/`FF 25`) & VMT slot calls (`FF 50..57`, `FF 90..97`, `FF 10..17`)
        if ptr_slot_to_target or slot_set:
            pos = 0
            while pos < vn - 2:
                i = view.find(b"\xff", pos)
                if i < 0 or i >= vn - 2:
                    break
                b1 = view[i + 1]
                pos = i + 1

                # 2a. `FF 15 <disp32>` / `FF 25 <disp32>` indirect pointer slot call/jmp
                if ptr_slot_to_target and b1 in (0x15, 0x25) and i + 6 <= vn:
                    disp32 = struct.unpack_from("<i", view, i + 2)[0]
                    slot_lookup = (sec.va + i + 6 + disp32) if is_x64 else (disp32 & 0xFFFFFFFF)
                    matched_t = ptr_slot_to_target.get(slot_lookup)
                    if matched_t is not None and matched_t in target_set:
                        t_key = f"0x{matched_t:X}"
                        if len(grouped_hits[t_key]) < per_target_cap:
                            enc = _enclosing(sec.va + i, is_vm_sec)
                            arg_info = _extract_callsite_args_window(
                                ctx, md, view, sec.va, i, 6, int(enc, 16) if enc else None
                            )
                            grouped_hits[t_key].append({
                                "callsite_rva": f"0x{sec.va + i:X}",
                                "section": sec.name,
                                "is_vm_section": is_vm_sec,
                                "enclosing_function": enc,
                                "call_kind": "INDIRECT_PTR_CALL" if b1 == 0x15 else "INDIRECT_PTR_JMP",
                                **arg_info,
                            })
                    continue

                # 2b. `call/jmp [reg + slot]` VMT slot callsites
                if not slot_set:
                    continue
                rm = b1 & 0x07
                is_call_op = (b1 & 0x38) == 0x10
                is_jmp_op = (b1 & 0x38) == 0x20
                if not (is_call_op or is_jmp_op) or rm == 4:
                    continue
                mod = (b1 >> 6) & 0x03
                if mod == 1 and i + 3 <= vn:
                    disp_v = struct.unpack_from("<b", view, i + 2)[0]
                    ff_len = 3
                elif mod == 2 and i + 6 <= vn:
                    disp_v = struct.unpack_from("<i", view, i + 2)[0]
                    ff_len = 6
                elif mod == 0 and rm != 5:
                    disp_v = 0
                    ff_len = 2
                else:
                    continue
                if disp_v not in slot_set or (disp_v % ptr_sz != 0):
                    continue

                has_rex = is_x64 and i > 0 and 0x40 <= view[i - 1] <= 0x4F
                st_i = i - 1 if has_rex else i
                ins_len = ff_len + (1 if has_rex else 0)
                s_key = f"vmt+0x{disp_v:X}"
                if len(grouped_hits[s_key]) >= per_target_cap:
                    continue
                cs_rva = sec.va + st_i
                enc = _enclosing(cs_rva, is_vm_sec)
                arg_info = _extract_callsite_args_window(
                    ctx, md, view, sec.va, st_i, ins_len, int(enc, 16) if enc else None
                )
                if not arg_info["call_insn"].lower().startswith(("call", "jmp")):
                    continue
                grouped_hits[s_key].append({
                    "callsite_rva": f"0x{cs_rva:X}",
                    "section": sec.name,
                    "is_vm_section": is_vm_sec,
                    "enclosing_function": enc,
                    "call_kind": "VMT_SLOT_CALL" if is_call_op else "VMT_SLOT_JMP",
                    **arg_info,
                })

    # Synthesize per-target `argument_matrix` summarizing distinct immediate/constant values per parameter slot
    argument_matrix: dict[str, dict[str, list[dict[str, Any]]]] = {}
    for key, sites in grouped_hits.items():
        slot_buckets: dict[str, dict[str, list[str]]] = {}
        for site in sites:
            cs_s = site["callsite_rva"]
            for idx_a, aval in enumerate(site.get("stack_args") or []):
                if aval.startswith("0x"):
                    slot_buckets.setdefault(f"stack_arg[{idx_a}]", {}).setdefault(aval, []).append(cs_s)
            for rn, rval in (site.get("register_args") or {}).items():
                if rval.startswith("0x"):
                    slot_buckets.setdefault(rn, {}).setdefault(rval, []).append(cs_s)
        summarized_slots: dict[str, list[dict[str, Any]]] = {}
        for param_nm, val_map in slot_buckets.items():
            ranked_vals = sorted(val_map.items(), key=lambda kv: (-len(kv[1]), kv[0]))
            summarized_slots[param_nm] = [
                {
                    "value": val_s,
                    "count": len(rva_list),
                    "sample_callsites": rva_list[:8],
                }
                for val_s, rva_list in ranked_vals[:48]
            ]
        argument_matrix[key] = summarized_slots

    return {
        "sample": str(ctx.sample.path),
        "arch": ctx.sample.arch.value,
        "effective_image_base": f"0x{ctx.effective_base:X}",
        "include_vm_sections": bool(include_vm_sections),
        "total_callsites": sum(len(v) for v in grouped_hits.values()),
        "callsites_by_target": grouped_hits,
        "argument_matrix": argument_matrix,
    }


_HIGH_INTEREST_API_DOMAINS = frozenset({
    "HARDWARE_IO",
    "CRYPTO_VERIFY",
    "NETWORK_IPC",
    "UI_ERROR_SINK",
    "ENV_PERSISTENCE",
    "ANTI_ANALYSIS",
})


def _get_or_build_full_xrefs(
    ctx: F.AnalysisContext,
    pe_path: str | Path,
    image_path: str | Path | None = None,
    lab_dir: str | Path | None = None,
) -> dict[str, Any]:
    lock = _ctx_cache_lock(ctx)
    with lock:
        cached = getattr(ctx, "_vmplens_xrefs_full", None)
        if isinstance(cached, dict):
            return cached
    rep = xrefs_mod.build_xrefs(
        pe_path,
        image_path=image_path,
        lab_dir=lab_dir,
        query=None,
        limit=0,
        ctx=ctx,
    )
    with lock:
        if getattr(ctx, "_vmplens_xrefs_full", None) is None:
            setattr(ctx, "_vmplens_xrefs_full", rep)
        return getattr(ctx, "_vmplens_xrefs_full", rep)


def _tarjan_scc_iterative(
    node_ids: list[str],
    adj: dict[str, list[str]],
    node_sort_key: dict[str, tuple[int, str]],
) -> list[list[str]]:
    """Deterministic iterative Tarjan Strongly Connected Components in O(V + E)."""
    index_counter = 0
    indices: dict[str, int] = {}
    lowlink: dict[str, int] = {}
    on_stack: set[str] = set()
    tarjan_stack: list[str] = []
    sccs: list[list[str]] = []

    for root in sorted(node_ids, key=lambda n: node_sort_key.get(n, (0, n))):
        if root in indices:
            continue
        indices[root] = index_counter
        lowlink[root] = index_counter
        index_counter += 1
        tarjan_stack.append(root)
        on_stack.add(root)

        work_stack: list[tuple[str, list[str], int]] = [
            (root, [w for w in adj.get(root, ()) if w in node_sort_key], 0)
        ]
        while work_stack:
            v, nbrs, idx = work_stack[-1]
            if idx < len(nbrs):
                work_stack[-1] = (v, nbrs, idx + 1)
                w = nbrs[idx]
                if w not in indices:
                    indices[w] = index_counter
                    lowlink[w] = index_counter
                    index_counter += 1
                    tarjan_stack.append(w)
                    on_stack.add(w)
                    work_stack.append((w, [x for x in adj.get(w, ()) if x in node_sort_key], 0))
                elif w in on_stack:
                    if indices[w] < lowlink[v]:
                        lowlink[v] = indices[w]
            else:
                work_stack.pop()
                if work_stack:
                    parent = work_stack[-1][0]
                    if lowlink[v] < lowlink[parent]:
                        lowlink[parent] = lowlink[v]
                if lowlink[v] == indices[v]:
                    comp: list[str] = []
                    while True:
                        w = tarjan_stack.pop()
                        on_stack.discard(w)
                        comp.append(w)
                        if w == v:
                            break
                    comp.sort(key=lambda n: node_sort_key.get(n, (0, n)))
                    sccs.append(comp)
    return sccs


def _sanitize_mermaid_label(text: str) -> str:
    cleaned = (
        str(text or "")
        .replace("\\", "/")
        .replace('"', "'")
        .replace("\r", " ")
        .replace("\n", " ")
        .replace("<", "(")
        .replace(">", ")")
        .replace("`", "'")
    )
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned[:96] if len(cleaned) > 96 else cleaned


def analyze_static_callgraph(
    ctx: F.AnalysisContext,
    pe_path: str | Path,
    *,
    image_path: str | Path | None = None,
    lab_dir: str | Path | None = None,
    from_rva: int | str | None = None,
    target_api_domain: str | None = None,
    max_depth: int = 6,
    max_nodes: int = 256,
) -> dict[str, Any]:
    """Build a unified static call-graph across native `.text` functions, `.vmp*` mutated routines,
    `VM_ENTER` hubs, C++ VMT virtual methods, and domain-classified external API sinks.

    Computes:
      1. ``strongly_connected_components`` (Tarjan SCCs with ``is_recursive`` cycle detection),
      2. ``bottom_up_order`` (leaf-first topological decompilation order across the SCC condensation DAG),
      3. ``paths_to_sinks`` (shortest static call chains to high-interest or filtered API domains),
      4. ``mermaid_graph`` (quoted ``flowchart LR`` diagram ready for Markdown rendering).
    """
    from collections import deque
    import heapq
    from . import triage as triage_mod

    eff_depth = max(1, min(32, int(max_depth or 6)))
    eff_max_nodes = max(8, min(2048, int(max_nodes or 256)))

    cg = get_or_build_callgraph_index(ctx)
    xr = _get_or_build_full_xrefs(ctx, pe_path, image_path=image_path, lab_dir=lab_dir)

    func_starts: list[int] = list(cg.get("func_starts") or [])
    func_labels: dict[int, str] = dict(cg.get("func_labels") or {})
    func_ends: dict[int, int] = dict(cg.get("func_ends") or {})
    callees_of: dict[int, list[tuple[int, int]]] = cg.get("callees_of") or {}
    obf_callers_of: dict[int, list[dict[str, Any]]] = cg.get("obf_callers_of") or {}
    obf_stub_map: dict[int, int] = cg.get("obf_stub_map") or {}
    vm_callers_of: dict[int, list[dict[str, Any]]] = cg.get("vm_callers_of") or {}

    vmt_slot_methods_raw: dict[str, Any] = xr.get("vmt_slot_methods") or {}
    vmt_rva_labels: dict[int, str] = {}
    for slot_k, m_val in vmt_slot_methods_raw.items():
        if isinstance(m_val, dict) and m_val.get("rva"):
            try:
                mr = int(str(m_val["rva"]), 0)
                vmt_rva_labels[mr] = str(m_val.get("label") or f"vmt[{slot_k}]")
            except ValueError:
                pass
        elif isinstance(m_val, list):
            for item_m in m_val:
                if isinstance(item_m, dict) and item_m.get("rva"):
                    try:
                        mr = int(str(item_m["rva"]), 0)
                        vmt_rva_labels[mr] = str(item_m.get("label") or f"vmt[{slot_k}]")
                    except ValueError:
                        pass
    for rva_k, lbl_v in func_labels.items():
        if str(lbl_v).startswith("vmt["):
            vmt_rva_labels.setdefault(rva_k, str(lbl_v))

    vm_enter_rvas: set[int] = {ve.enter_rva for ve in (ctx.vm_enters or ())}
    for vx in xr.get("vm_xrefs") or []:
        if isinstance(vx, dict) and vx.get("vm_enter_rva"):
            try:
                vm_enter_rvas.add(int(str(vx["vm_enter_rva"]), 0))
            except ValueError:
                pass

    nodes: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []
    seen_edges: set[tuple[str, str, str]] = set()
    adj: dict[str, list[str]] = {}
    edge_kind_map: dict[tuple[str, str], str] = {}

    def _ensure_internal_node(rva_val: int, *, preferred_kind: str | None = None, label_hint: str | None = None) -> str:
        nid = f"0x{rva_val:X}"
        sec = ctx.sample.section_of(rva_val)
        is_vmp_sec = bool(sec is not None and (sec.name_is_anomalous or ".vmp" in sec.name.lower()))
        if rva_val in vm_enter_rvas or preferred_kind == "vm_enter":
            n_kind = "vm_enter"
            default_lbl = f"vm_enter_{rva_val:X}"
        elif rva_val in vmt_rva_labels or preferred_kind == "vmt_method":
            n_kind = "vmt_method"
            default_lbl = vmt_rva_labels.get(rva_val) or func_labels.get(rva_val) or f"vmt_sub_{rva_val:X}"
        elif is_vmp_sec or preferred_kind == "mutated_function":
            n_kind = "mutated_function"
            default_lbl = func_labels.get(rva_val) or f"mut_sub_{rva_val:X}"
        else:
            n_kind = "native_function"
            default_lbl = func_labels.get(rva_val) or f"sub_{rva_val:X}"

        if nid not in nodes:
            nodes[nid] = {
                "id": nid,
                "rva": nid,
                "rva_int": rva_val,
                "kind": n_kind,
                "label": label_hint or default_lbl,
                "section": sec.name if sec is not None else None,
            }
        else:
            # Upgrade generic native_function kind if a stronger classification arrives
            cur_k = nodes[nid]["kind"]
            if cur_k == "native_function" and n_kind != "native_function":
                nodes[nid]["kind"] = n_kind
            if label_hint and str(nodes[nid]["label"]).startswith("sub_"):
                nodes[nid]["label"] = label_hint
        return nid

    def _ensure_api_node(api_name: str, module_name: str = "", demangled: str | None = None) -> str:
        clean_api = str(api_name or "").strip() or "unknown_api"
        nid = f"api:{clean_api}"
        if nid not in nodes:
            dom, weight = triage_mod.classify_api_domain(clean_api, demangled)
            nodes[nid] = {
                "id": nid,
                "rva": None,
                "rva_int": 0x7FFFFFFF,
                "kind": "external_api",
                "api": clean_api,
                "module": module_name,
                "demangled": demangled,
                "label": clean_api,
                "domain": dom,
                "domain_weight": weight,
            }
        return nid

    def _add_edge(src_id: str, dst_id: str, kind: str, callsite_rva: str | None = None, extra: dict[str, Any] | None = None) -> None:
        if src_id == dst_id and kind not in ("DIRECT_CALL", "INTERNAL_OBF_STUB", "MUTATED_CALL", "SELF_RECURSION"):
            return
        ek = (src_id, dst_id, kind)
        if ek in seen_edges:
            return
        seen_edges.add(ek)
        adj.setdefault(src_id, [])
        if dst_id not in adj[src_id]:
            adj[src_id].append(dst_id)
        edge_kind_map.setdefault((src_id, dst_id), kind)
        e_dict: dict[str, Any] = {"src": src_id, "dst": dst_id, "kind": kind}
        if callsite_rva:
            e_dict["callsite_rva"] = callsite_rva
        if extra:
            e_dict.update(extra)
        edges.append(e_dict)

    # 1. Populate discovered native & VMT functions + direct/obfuscated internal call edges
    for fn_rva in func_starts:
        _ensure_internal_node(fn_rva)
    for v_rva, v_lbl in vmt_rva_labels.items():
        _ensure_internal_node(v_rva, preferred_kind="vmt_method", label_hint=v_lbl)
    for ve_rva in sorted(vm_enter_rvas):
        _ensure_internal_node(ve_rva, preferred_kind="vm_enter")

    for caller_rva, callee_list in callees_of.items():
        src_id = _ensure_internal_node(caller_rva)
        for callee_rva, cs_rva in callee_list:
            dst_id = _ensure_internal_node(callee_rva)
            _add_edge(src_id, dst_id, "DIRECT_CALL", callsite_rva=f"0x{cs_rva:X}")

    #Also detect explicit self-recursion (`E8 <rel32>` targeting own `fn_rva`), which `_build_callgraph_index_locked` skips
    mask = 0xFFFFFFFFFFFFFFFF if ctx.sample.arch is F.Arch.X64 else 0xFFFFFFFF
    func_set = set(func_starts)
    for sec in ctx.sample.sections:
        if sec.name_is_anomalous or sec.name.lower() in (".rdata", ".data", ".rsrc", ".reloc", ".pdata", ".idata", ".edata", ".tls", ".bss"):
            continue
        raw_s = F.section_bytes(ctx.image, sec)
        pos = 0
        lim_s = len(raw_s) - 5
        while pos < lim_s:
            i = raw_s.find(b"\xe8", pos)
            if i < 0 or i >= lim_s:
                break
            pos = i + 1
            cs_rva = sec.va + i
            rel = struct.unpack_from("<i", raw_s, i + 1)[0]
            tgt = (cs_rva + 5 + rel) & mask
            if tgt in func_set and func_starts:
                idx_f = bisect_right(func_starts, cs_rva) - 1
                if idx_f >= 0 and func_starts[idx_f] == tgt:
                    end_f = func_ends.get(tgt)
                    if (end_f is None or cs_rva < end_f) and (cs_rva - tgt <= 0x8000):
                        self_id = _ensure_internal_node(tgt)
                        _add_edge(self_id, self_id, "DIRECT_CALL", callsite_rva=f"0x{cs_rva:X}")

    for target_rva, obf_list in obf_callers_of.items():
        dst_id = _ensure_internal_node(target_rva)
        for item in obf_list:
            c_fn_s = item.get("caller_function")
            stub_s = item.get("stub_rva")
            cs_s = item.get("callsite_rva")
            if stub_s:
                try:
                    stub_rva = int(str(stub_s), 0)
                    mut_id = _ensure_internal_node(stub_rva, preferred_kind="mutated_function", label_hint=f"obf_stub_{stub_rva:X}")
                    _add_edge(mut_id, dst_id, "INTERNAL_OBF_STUB", callsite_rva=stub_s)
                    if c_fn_s:
                        c_id = _ensure_internal_node(int(str(c_fn_s), 0))
                        _add_edge(c_id, mut_id, "MUTATED_CALL", callsite_rva=cs_s)
                except ValueError:
                    pass
            elif c_fn_s:
                try:
                    c_id = _ensure_internal_node(int(str(c_fn_s), 0))
                    _add_edge(c_id, dst_id, "INTERNAL_OBF_STUB", callsite_rva=cs_s)
                except ValueError:
                    pass

    # 2. Cross-section `.vmp*` mutated callers -> `.text` targets
    for target_rva, vm_c_list in vm_callers_of.items():
        dst_id = _ensure_internal_node(target_rva)
        for item in vm_c_list[:8]:
            cs_s = item.get("callsite_rva")
            if not cs_s:
                continue
            try:
                cs_int = int(str(cs_s), 0)
            except ValueError:
                continue
            mut_src = _ensure_internal_node(cs_int, preferred_kind="mutated_function", label_hint=f"mut_site_{cs_int:X}")
            _add_edge(mut_src, dst_id, str(item.get("edge_kind") or "VM_SECTION_CALL"), callsite_rva=cs_s)

    # 3. `VM_ENTER` transitions & API calls from `xrefs`
    for fn_item in xr.get("function_xrefs") or []:
        if not isinstance(fn_item, dict) or not fn_item.get("function_rva"):
            continue
        try:
            f_rva = int(str(fn_item["function_rva"]), 0)
        except ValueError:
            continue
        f_lbl = str(fn_item.get("label") or "") or None
        p_kind = "vmt_method" if (f_lbl and f_lbl.startswith("vmt[")) else None
        src_id = _ensure_internal_node(f_rva, preferred_kind=p_kind, label_hint=f_lbl)

        for vc in fn_item.get("vm_calls") or []:
            if not isinstance(vc, dict) or not vc.get("vm_enter_rva"):
                continue
            try:
                ve_int = int(str(vc["vm_enter_rva"]), 0)
            except ValueError:
                continue
            ve_id = _ensure_internal_node(ve_int, preferred_kind="vm_enter")
            _add_edge(
                src_id,
                ve_id,
                "VM_ENTER_CALL",
                callsite_rva=str(vc.get("callsite_rva") or ""),
                extra={"pushed_key": vc.get("pushed_key")},
            )

        for ac in fn_item.get("api_calls") or []:
            if not isinstance(ac, dict) or not ac.get("api"):
                continue
            api_id = _ensure_api_node(
                str(ac["api"]),
                module_name=str(ac.get("module") or ""),
                demangled=ac.get("demangled"),
            )
            _add_edge(src_id, api_id, "API_CALL", callsite_rva=str(ac.get("callsite_rva") or ""))

    for vx in xr.get("vm_xrefs") or []:
        if not isinstance(vx, dict) or not vx.get("vm_enter_rva"):
            continue
        try:
            ve_int = int(str(vx["vm_enter_rva"]), 0)
        except ValueError:
            continue
        ve_id = _ensure_internal_node(ve_int, preferred_kind="vm_enter")
        for cs in vx.get("callsites") or []:
            if not isinstance(cs, dict):
                continue
            enc_s = cs.get("enclosing_function")
            if enc_s:
                try:
                    c_id = _ensure_internal_node(int(str(enc_s), 0), label_hint=cs.get("function_label"))
                    _add_edge(
                        c_id,
                        ve_id,
                        "VM_ENTER_CALL",
                        callsite_rva=str(cs.get("callsite_rva") or ""),
                        extra={"pushed_key": cs.get("pushed_key")},
                    )
                except ValueError:
                    pass

    for ax in xr.get("api_xrefs") or []:
        if not isinstance(ax, dict) or not ax.get("api"):
            continue
        api_id = _ensure_api_node(
            str(ax["api"]),
            module_name=str(ax.get("module") or ""),
            demangled=ax.get("demangled"),
        )
        for cs in ax.get("callsites") or []:
            if not isinstance(cs, dict):
                continue
            enc_s = cs.get("enclosing_function")
            if enc_s:
                try:
                    c_id = _ensure_internal_node(int(str(enc_s), 0), label_hint=cs.get("function_label"))
                    _add_edge(c_id, api_id, "API_CALL", callsite_rva=str(cs.get("callsite_rva") or ""))
                except ValueError:
                    pass

    # Resolve optional `from_rva` anchor
    resolved_from_id: str | None = None
    if from_rva is not None:
        req_from = norm_rva_in_ctx(from_rva, ctx)
        cand_id = f"0x{req_from:X}"
        if cand_id in nodes:
            resolved_from_id = cand_id
        elif func_starts:
            idx_e = bisect_right(func_starts, req_from) - 1
            if idx_e >= 0:
                fn_c = func_starts[idx_e]
                end_c = func_ends.get(fn_c)
                if (end_c is None or req_from < end_c) and (req_from - fn_c <= 0x8000):
                    resolved_from_id = _ensure_internal_node(fn_c)
        if resolved_from_id is None:
            resolved_from_id = _ensure_internal_node(req_from)

    # 4. Tarjan Strongly Connected Components over internal functions/hubs
    internal_ids = [nid for nid, meta in nodes.items() if meta["kind"] != "external_api"]
    internal_sort_key = {nid: (int(nodes[nid]["rva_int"]), nid) for nid in internal_ids}
    internal_adj: dict[str, list[str]] = {
        nid: [dst for dst in adj.get(nid, ()) if dst in internal_sort_key]
        for nid in internal_ids
    }

    raw_sccs = _tarjan_scc_iterative(internal_ids, internal_adj, internal_sort_key)
    # Sort SCCs deterministically by smallest RVA member for clean reporting
    raw_sccs.sort(key=lambda comp: internal_sort_key[comp[0]])

    scc_of: dict[str, int] = {}
    scc_records: list[dict[str, Any]] = []
    recursive_scc_count = 0
    for scc_idx, comp in enumerate(raw_sccs):
        for nid in comp:
            scc_of[nid] = scc_idx
        is_rec = len(comp) > 1 or (comp[0] in internal_adj.get(comp[0], ()))
        if is_rec:
            recursive_scc_count += 1
        scc_records.append({
            "scc_id": scc_idx,
            "nodes": comp,
            "labels": [nodes[n]["label"] for n in comp],
            "size": len(comp),
            "is_recursive": is_rec,
        })

    # 5. Bottom-Up Topological Decompilation Order (callees / leaves FIRST, callers AFTER)
    callee_sccs: dict[int, set[int]] = {i: set() for i in range(len(raw_sccs))}
    caller_sccs: dict[int, set[int]] = {i: set() for i in range(len(raw_sccs))}
    for u_id in internal_ids:
        su = scc_of[u_id]
        for v_id in internal_adj.get(u_id, ()):
            sv = scc_of[v_id]
            if su != sv:
                callee_sccs[su].add(sv)
                caller_sccs[sv].add(su)

    rem_out_deg: dict[int, int] = {i: len(callee_sccs[i]) for i in range(len(raw_sccs))}
    ready_heap: list[tuple[int, int]] = []
    for s_id, deg in rem_out_deg.items():
        if deg == 0:
            min_rva = int(nodes[raw_sccs[s_id][0]]["rva_int"])
            heapq.heappush(ready_heap, (min_rva, s_id))

    bottom_up_order: list[str] = []
    bottom_up_nodes: list[dict[str, Any]] = []
    visited_sccs: set[int] = set()
    while ready_heap:
        _min_r, s_id = heapq.heappop(ready_heap)
        if s_id in visited_sccs:
            continue
        visited_sccs.add(s_id)
        rec_flag = scc_records[s_id]["is_recursive"]
        for nid in raw_sccs[s_id]:
            bottom_up_order.append(nid)
            bottom_up_nodes.append({
                "node": nid,
                "label": nodes[nid]["label"],
                "kind": nodes[nid]["kind"],
                "scc_id": s_id,
                "is_recursive": rec_flag,
            })
        for parent_scc in sorted(caller_sccs[s_id]):
            rem_out_deg[parent_scc] -= 1
            if rem_out_deg[parent_scc] == 0:
                p_rva = int(nodes[raw_sccs[parent_scc][0]]["rva_int"])
                heapq.heappush(ready_heap, (p_rva, parent_scc))

    # 6. Shortest Static Call Paths to API Sinks (`paths_to_sinks`)
    dom_filter = str(target_api_domain or "").strip().upper()
    matching_api_sinks: set[str] = set()
    for nid, meta in nodes.items():
        if meta["kind"] != "external_api":
            continue
        dom = str(meta.get("domain") or "GENERAL_API").upper()
        if dom_filter:
            if dom == dom_filter or dom_filter in dom:
                matching_api_sinks.add(nid)
        elif dom in _HIGH_INTEREST_API_DOMAINS:
            matching_api_sinks.add(nid)

    if not matching_api_sinks and not dom_filter:
        # Fallback when binary only imports general non-CRT APIs
        for nid, meta in nodes.items():
            if meta["kind"] == "external_api" and meta.get("domain") != "CRT_BOILERPLATE":
                matching_api_sinks.add(nid)

    in_deg_internal: dict[str, int] = {nid: 0 for nid in internal_ids}
    for u_id in internal_ids:
        for v_id in internal_adj.get(u_id, ()):
            if v_id != u_id:
                in_deg_internal[v_id] = in_deg_internal.get(v_id, 0) + 1

    if resolved_from_id is not None:
        bfs_roots = [resolved_from_id]
    else:
        zero_in = sorted(
            [nid for nid in internal_ids if in_deg_internal.get(nid, 0) == 0 and adj.get(nid)],
            key=lambda n: internal_sort_key[n],
        )
        vmt_and_vm = sorted(
            [nid for nid in internal_ids if nodes[nid]["kind"] in ("vmt_method", "vm_enter") and adj.get(nid)],
            key=lambda n: internal_sort_key[n],
        )
        bfs_roots = list(dict.fromkeys([*zero_in, *vmt_and_vm]))
        if not bfs_roots:
            bfs_roots = sorted([nid for nid in internal_ids if adj.get(nid)], key=lambda n: internal_sort_key[n])[:32]

    paths_to_sinks: list[dict[str, Any]] = []
    seen_root_sink: set[tuple[str, str]] = set()

    for root_id in bfs_roots[:64]:
        q_bfs: deque[tuple[str, list[str]]] = deque([(root_id, [root_id])])
        vis_from_root: set[str] = {root_id}
        while q_bfs:
            cur_n, cur_path = q_bfs.popleft()
            hops = len(cur_path) - 1
            if hops >= eff_depth:
                continue
            for nxt_n in adj.get(cur_n, ()):
                if nxt_n in matching_api_sinks:
                    rs_key = (root_id, nxt_n)
                    if rs_key not in seen_root_sink:
                        seen_root_sink.add(rs_key)
                        full_p = [*cur_path, nxt_n]
                        sink_meta = nodes[nxt_n]
                        paths_to_sinks.append({
                            "source": root_id,
                            "source_label": nodes[root_id]["label"],
                            "sink_api": sink_meta["api"],
                            "sink_node": nxt_n,
                            "domain": sink_meta["domain"],
                            "domain_weight": sink_meta["domain_weight"],
                            "hop_count": len(full_p) - 1,
                            "path": full_p,
                            "path_labels": [nodes[p]["label"] for p in full_p],
                            "edge_kinds": [edge_kind_map.get((full_p[i], full_p[i + 1]), "DIRECT_CALL") for i in range(len(full_p) - 1)],
                        })
                    continue
                if nxt_n not in vis_from_root and nodes.get(nxt_n, {}).get("kind") != "external_api":
                    vis_from_root.add(nxt_n)
                    q_bfs.append((nxt_n, [*cur_path, nxt_n]))

    paths_to_sinks.sort(key=lambda p: (p["hop_count"], -float(p["domain_weight"]), p["source"], p["sink_api"]))

    # 7. Select bounded active node set (<= eff_max_nodes) & render valid quoted Mermaid `flowchart LR`
    selected_ids: list[str] = []
    selected_set: set[str] = set()

    def _select_node(nid: str) -> None:
        if nid in nodes and nid not in selected_set and len(selected_ids) < eff_max_nodes:
            selected_set.add(nid)
            selected_ids.append(nid)

    if resolved_from_id:
        _select_node(resolved_from_id)
    for p_item in paths_to_sinks[:40]:
        for p_nid in p_item["path"]:
            _select_node(p_nid)
    for scc_r in scc_records:
        if scc_r["is_recursive"]:
            for r_nid in scc_r["nodes"]:
                _select_node(r_nid)
    if resolved_from_id:
        # Expand local BFS neighborhood around `from_rva`
        q_loc: deque[tuple[str, int]] = deque([(resolved_from_id, 0)])
        while q_loc and len(selected_ids) < eff_max_nodes:
            cn, cd = q_loc.popleft()
            if cd >= eff_depth:
                continue
            for nb in adj.get(cn, ()):
                if nb not in selected_set:
                    _select_node(nb)
                    if nodes[nb]["kind"] != "external_api":
                        q_loc.append((nb, cd + 1))
    for nid in internal_ids:
        if len(selected_ids) >= eff_max_nodes:
            break
        if adj.get(nid) or in_deg_internal.get(nid, 0) > 0 or len(internal_ids) <= eff_max_nodes:
            _select_node(nid)
    for nid in sorted(matching_api_sinks):
        if len(selected_ids) >= eff_max_nodes:
            break
        _select_node(nid)

    mermaid_id_of: dict[str, str] = {}
    mermaid_lines: list[str] = ["flowchart LR"]
    api_seq = 0
    for nid in selected_ids:
        meta = nodes[nid]
        k = meta["kind"]
        if k == "external_api":
            api_seq += 1
            mid = f"API_{api_seq}"
            lbl_txt = _sanitize_mermaid_label(f"{meta['api']} [{meta['domain']}]")
        else:
            rva_hex = str(meta["rva"]).replace("0x", "")
            mid = f"N_{rva_hex}"
            lbl_base = str(meta["label"])
            if meta["rva"] and meta["rva"].lower() not in lbl_base.lower():
                lbl_base = f"{lbl_base} ({meta['rva']})"
            if k in ("vm_enter", "vmt_method", "mutated_function"):
                lbl_base = f"{lbl_base} [{k}]"
            lbl_txt = _sanitize_mermaid_label(lbl_base)
        mermaid_id_of[nid] = mid
        mermaid_lines.append(f'    {mid}["{lbl_txt}"]')

    emitted_m_edges: set[tuple[str, str, str]] = set()
    for e_item in edges:
        s_id, d_id, e_kind = e_item["src"], e_item["dst"], e_item["kind"]
        if s_id in mermaid_id_of and d_id in mermaid_id_of:
            mk = (s_id, d_id, e_kind)
            if mk in emitted_m_edges:
                continue
            emitted_m_edges.add(mk)
            ms, md_id = mermaid_id_of[s_id], mermaid_id_of[d_id]
            if e_kind == "DIRECT_CALL":
                mermaid_lines.append(f"    {ms} --> {md_id}")
            else:
                elbl = _sanitize_mermaid_label(e_kind)
                mermaid_lines.append(f'    {ms} -->|"{elbl}"| {md_id}')

    kind_counts: dict[str, int] = {}
    for meta in nodes.values():
        kk = meta["kind"]
        kind_counts[kk] = kind_counts.get(kk, 0) + 1

    return {
        "sample": str(ctx.sample.path),
        "arch": ctx.sample.arch.value,
        "effective_image_base": f"0x{ctx.effective_base:X}",
        "from_rva": resolved_from_id,
        "target_api_domain": dom_filter or None,
        "max_depth": eff_depth,
        "summary": {
            "total_nodes": len(nodes),
            "exported_nodes": len(selected_ids),
            "total_edges": len(edges),
            "node_counts_by_kind": kind_counts,
            "scc_count": len(scc_records),
            "recursive_scc_count": recursive_scc_count,
            "paths_to_sinks_count": len(paths_to_sinks),
        },
        "nodes": [nodes[nid] for nid in selected_ids],
        "edges": [e for e in edges if e["src"] in selected_set and e["dst"] in selected_set],
        "strongly_connected_components": scc_records,
        "recursive_components": [s for s in scc_records if s["is_recursive"]],
        "bottom_up_order": bottom_up_order,
        "bottom_up_nodes": bottom_up_nodes,
        "paths_to_sinks": paths_to_sinks[:100],
        "mermaid_graph": "\n".join(mermaid_lines),
    }



