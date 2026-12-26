"""Automated Pass-vs-Fail Two-Trace First-Divergence Locator (P0-B) for ``vmplens.ttd``.

Performs three-stage ASLR-immune differential forensics between two WinDbg TTD ``.run``
traces (e.g., ``Fail.run`` vs ``Pass.run``):

  1. **Stage 1 (Normalized Timeline Extraction)**: Extracts chronologically ordered external
     API calls, symbol-less target-module ``function_rvas`` (optionally seeded from ``triage``),
     and exception events normalized to ASLR-independent keys (``call:<sym>``, ``rva:0x...``).
  2. **Stage 2 (Sequence Alignment)**: Aligns ordered timelines via ``SequenceMatcher`` to pin
     down the exact ``last_common_anchor`` before divergence and the ``first_divergence`` slice.
  3. **Stage 3 (Instruction-Level Drill-Down & Pointer-Memory Byte Diff)**: Steps forward in
     lockstep from ``(anchor_a, anchor_b)`` comparing ASLR-normalized ``mod+RVA`` until the
     exact first divergent branch (``rva_a == rva_b`` -> ``next_rva_a != next_rva_b``), then
     diffs all CPU registers, EFLAGS bits (``ZF``/``CF``/``SF``/``OF``), and 64-byte windows
     pointed to by every live pointer register!
"""

from __future__ import annotations

import difflib
import json
from pathlib import Path
import tempfile
import time
from typing import Any

from . import runtime_env, slicer


_DEFAULT_DIFF_CALLS: tuple[str, ...] = (
    "user32!*MessageBox*",
    "comctl32!*TaskDialog*",
    "user32!*DialogBox*",
    "user32!SetWindowText*",
    "kernelbase!CreateFile*",
    "kernelbase!DeviceIoControl",
    "ntdll!RtlExitUserProcess",
)

_EFLAGS_BITS: tuple[tuple[str, int], ...] = (
    ("CF", 0x0001),
    ("PF", 0x0004),
    ("AF", 0x0010),
    ("ZF", 0x0040),
    ("SF", 0x0080),
    ("OF", 0x0800),
)


def decode_eflags_diff(efl_a: int, efl_b: int) -> list[str]:
    """Return human-readable flag deltas (e.g. ``ZF: 1 -> 0``) between two EFLAGS values."""
    diffs: list[str] = []
    for nm, mask in _EFLAGS_BITS:
        ba = 1 if (efl_a & mask) else 0
        bb = 1 if (efl_b & mask) else 0
        if ba != bb:
            diffs.append(f"{nm}: {ba} -> {bb}")
    return diffs


def diff_memory_windows(
    bytes_a: bytes,
    bytes_b: bytes,
    *,
    max_diffs: int = 32,
) -> list[dict[str, Any]]:
    """Byte-for-byte diff of two equal-origin memory windows."""
    n = min(len(bytes_a), len(bytes_b))
    out: list[dict[str, Any]] = []
    for off in range(n):
        if bytes_a[off] != bytes_b[off]:
            out.append({
                "offset": f"+0x{off:X}",
                "trace_a": f"0x{bytes_a[off]:02X}",
                "trace_b": f"0x{bytes_b[off]:02X}",
            })
            if len(out) >= max_diffs:
                break
    return out


def align_trace_timelines(
    timeline_a: list[dict[str, Any]],
    timeline_b: list[dict[str, Any]],
) -> dict[str, Any]:
    """Align two ASLR-normalized event timelines and locate the last common anchor and first divergence."""
    keys_a = [str(ev.get("key") or "") for ev in timeline_a]
    keys_b = [str(ev.get("key") or "") for ev in timeline_b]

    sm = difflib.SequenceMatcher(a=keys_a, b=keys_b, autojunk=False)
    opcodes = sm.get_opcodes()

    last_common_anchor: dict[str, Any] | None = None
    first_div: dict[str, Any] | None = None

    for tag, i1, i2, j1, j2 in opcodes:
        if tag == "equal":
            if i2 > i1 and j2 > j1 and first_div is None:
                ea = timeline_a[i2 - 1]
                eb = timeline_b[j2 - 1]
                last_common_anchor = {
                    "event_key": ea.get("key"),
                    "kind": ea.get("kind"),
                    "pos_a": ea.get("pos"),
                    "pos_b": eb.get("pos"),
                    "index_a": i2 - 1,
                    "index_b": j2 - 1,
                    "matched_prefix_events": i2 - i1,
                }
        else:
            if first_div is None:
                first_div = {
                    "diff_kind": tag,
                    "trace_a_events": [
                        {"pos": timeline_a[k].get("pos"), "key": timeline_a[k].get("key"), "detail": timeline_a[k].get("detail", "")}
                        for k in range(i1, min(i2, i1 + 12))
                    ],
                    "trace_b_events": [
                        {"pos": timeline_b[k].get("pos"), "key": timeline_b[k].get("key"), "detail": timeline_b[k].get("detail", "")}
                        for k in range(j1, min(j2, j1 + 12))
                    ],
                }
            break

    counts_a: dict[str, int] = {}
    counts_b: dict[str, int] = {}
    for k in keys_a:
        counts_a[k] = counts_a.get(k, 0) + 1
    for k in keys_b:
        counts_b[k] = counts_b.get(k, 0) + 1

    all_k = sorted(set(counts_a) | set(counts_b))
    only_a = [k for k in all_k if counts_a.get(k, 0) > 0 and counts_b.get(k, 0) == 0]
    only_b = [k for k in all_k if counts_b.get(k, 0) > 0 and counts_a.get(k, 0) == 0]
    deltas = {
        k: {"trace_a": counts_a.get(k, 0), "trace_b": counts_b.get(k, 0), "delta": counts_a.get(k, 0) - counts_b.get(k, 0)}
        for k in all_k
        if counts_a.get(k, 0) != counts_b.get(k, 0)
    }

    return {
        "similarity_ratio": round(sm.ratio(), 4),
        "events_a_count": len(timeline_a),
        "events_b_count": len(timeline_b),
        "last_common_anchor": last_common_anchor,
        "first_divergence": first_div,
        "only_in_trace_a": only_a,
        "only_in_trace_b": only_b,
        "count_deltas": deltas,
    }


def _extract_normalized_timeline(
    run_path: str | Path,
    *,
    calls: list[str],
    function_rvas: list[str] | None,
    module_name: str | None,
    rt_dir: Path | None = None,
) -> dict[str, Any]:
    """Query a single trace and flatten its API calls, function RVA hits, and exceptions into one timeline."""
    q = slicer.query_ttd_trace(
        run_path,
        calls=calls or None,
        function_rvas=function_rvas or None,
        module_name=module_name,
        include_exceptions=True,
        rt_dir=rt_dir,
    )
    if not q.get("ok"):
        return q

    events: list[dict[str, Any]] = []
    for sym_pat, hits in (q.get("calls") or {}).items():
        for h in hits:
            pos = str(h.get("TimeStart") or "")
            fn_nm = str(h.get("Function") or sym_pat).strip()
            events.append({
                "pos": pos,
                "pos_tuple": slicer._pos_to_tuple(pos),
                "kind": "call",
                "key": f"call:{fn_nm}",
                "thread_id": str(h.get("ThreadId") or ""),
                "detail": f"ret={h.get('ReturnValue', '')}",
            })

    for rva_str, hits in (q.get("function_executions") or {}).items():
        for h in hits:
            pos = str(h.get("position") or "")
            events.append({
                "pos": pos,
                "pos_tuple": slicer._pos_to_tuple(pos),
                "kind": "rva",
                "key": f"rva:{rva_str}",
                "thread_id": str(h.get("thread_id") or ""),
                "detail": f"ip={h.get('ip', '')}",
            })

    for ex in q.get("exceptions") or []:
        pos = str(ex.get("position") or "")
        code = str(ex.get("code") or "")
        if pos and code:
            events.append({
                "pos": pos,
                "pos_tuple": slicer._pos_to_tuple(pos),
                "kind": "exception",
                "key": f"exc:{code}",
                "thread_id": str(ex.get("thread_id") or ""),
                "detail": str(ex.get("symbol") or ex.get("ip") or ""),
            })

    events.sort(key=lambda e: e["pos_tuple"])
    return {
        "ok": True,
        "trace_path": q.get("trace_path"),
        "lifetime": q.get("lifetime") or {},
        "module_bases": q.get("module_bases") or {},
        "timeline": events,
    }


def _collect_rva_step_stream(
    run_path: str | Path,
    *,
    start_pos: str,
    module_name: str | None,
    max_steps: int,
    rt_dir: Path | None = None,
) -> dict[str, Any]:
    """Collect a compact ASLR-normalized ``[(pos, rva, ip, regs)]`` stream via JsProvider for lockstep diffing."""
    clean_start = slicer._validate_ttd_pos(start_pos, field="start_pos")
    mod_filter_js = (module_name or "").strip().lower().replace("\\", "\\\\").replace('"', '\\"')
    capped = max(10, min(10000, int(max_steps or 2500)))

    js_src = f"""
"use strict";
function _hex(v) {{
    if (v === undefined || v === null) return "0";
    try {{ return v.toString(16); }} catch (e) {{ return "0"; }}
}}
function _i64(v) {{
    if (v === undefined || v === null) return host.Int64(0);
    if (typeof v === "object" && typeof v.compareTo === "function") return v;
    return host.Int64(v);
}}
function _readRegs() {{
    var u = host.currentThread.Registers.User;
    var is64 = (typeof u.rip !== "undefined");
    var o = {{ is64: is64 ? 1 : 0 }};
    var names = is64
        ? ["rax","rbx","rcx","rdx","rsi","rdi","rbp","rsp","r8","r9","r10","r11","rip","efl"]
        : ["eax","ebx","ecx","edx","esi","edi","ebp","esp","eip","efl"];
    for (var i = 0; i < names.length; i++) {{
        var k = names[i];
        try {{ o[k] = _hex(u[k]); }} catch (e) {{}}
    }}
    return o;
}}
function _findTargetMod(filterName) {{
    var mods = host.currentProcess.Modules;
    var first = null;
    for (var m of mods) {{
        if (!first) first = m;
        if (filterName && ("" + m.Name).toLowerCase().indexOf(filterName) >= 0) return m;
    }}
    return first;
}}
function invokeScript() {{
    var ctl = host.namespace.Debugger.Utility.Control;
    ctl.ExecuteCommand("!tt {clean_start}");
    var tmod = _findTargetMod("{mod_filter_js}");
    var modBase = tmod ? _i64(tmod.BaseAddress) : host.Int64(0);
    var modSize = tmod ? _i64(tmod.Size) : host.Int64(0);
    var modEnd = modBase.add(modSize);
    var initR = _readRegs();
    var is64 = initR.is64 === 1;
    host.diagnostics.debugLog("@@DIFF_META@@" + JSON.stringify({{
        module_name: tmod ? ("" + tmod.Name) : "",
        module_base: _hex(modBase),
        module_size: _hex(modSize),
        arch: is64 ? "x64" : "x86"
    }}) + "\\n");
    for (var i = 0; i < {capped}; i++) {{
        var pos = host.currentThread.TTD.Position;
        var posStr = _hex(pos.Sequence) + ":" + _hex(pos.Steps);
        var regs = _readRegs();
        var curIp = _i64(is64 ? host.currentThread.Registers.User.rip : host.currentThread.Registers.User.eip);
        if (modSize.compareTo(0) > 0 && (curIp.compareTo(modBase) < 0 || curIp.compareTo(modEnd) >= 0)) {{
            host.diagnostics.debugLog("@@DIFF_STEP@@" + JSON.stringify({{ pos: posStr, ext: 1, ip: _hex(curIp), regs: regs }}) + "\\n");
            ctl.ExecuteCommand("gu");
            var npos = host.currentThread.TTD.Position;
            if ((_hex(npos.Sequence) + ":" + _hex(npos.Steps)) === posStr) break;
            continue;
        }}
        var rva = curIp.subtract(modBase);
        host.diagnostics.debugLog("@@DIFF_STEP@@" + JSON.stringify({{ pos: posStr, ext: 0, ip: _hex(curIp), rva: _hex(rva), regs: regs }}) + "\\n");
        ctl.ExecuteCommand("t");
        var p2 = host.currentThread.TTD.Position;
        if ((_hex(p2.Sequence) + ":" + _hex(p2.Steps)) === posStr) break;
    }}
}}
"""
    with tempfile.TemporaryDirectory(prefix="vmplens_ttd_diff_") as td:
        js_p = Path(td) / "diff_steps.js"
        js_p.write_text(js_src, encoding="utf-8")
        wds = runtime_env.run_hermetic_wds(
            run_path,
            [f'.scriptrun "{js_p}"'],
            rt_dir=rt_dir,
            timeout_sec=max(45.0, min(180.0, 20.0 + capped * 0.025)),
        )
        if not wds.get("ok"):
            return wds

    sec_txt = (wds.get("sections") or [""])[0]
    meta: dict[str, Any] = {}
    steps: list[dict[str, Any]] = []
    for raw_ln in sec_txt.splitlines():
        if "@@DIFF_META@@" in raw_ln:
            try:
                meta = json.loads(raw_ln.split("@@DIFF_META@@", 1)[1].strip())
            except Exception:
                pass
        elif "@@DIFF_STEP@@" in raw_ln:
            try:
                obj = json.loads(raw_ln.split("@@DIFF_STEP@@", 1)[1].strip())
                regs_i = {k: int(str(v), 16) for k, v in (obj.get("regs") or {}).items() if k != "is64"}
                steps.append({
                    "pos": str(obj.get("pos") or ""),
                    "ext": bool(obj.get("ext")),
                    "ip": int(str(obj.get("ip") or "0"), 16),
                    "rva": int(str(obj.get("rva") or "0"), 16) if not obj.get("ext") else -1,
                    "regs": regs_i,
                })
            except Exception:
                continue
    return {"ok": True, "meta": meta, "steps": steps}


def find_first_divergent_step(
    steps_a: list[dict[str, Any]],
    steps_b: list[dict[str, Any]],
) -> dict[str, Any] | None:
    """Pure-Python lockstep comparator over two ASLR-normalized step streams."""
    n = min(len(steps_a), len(steps_b))
    if n < 2:
        return None
    for idx in range(n):
        sa, sb = steps_a[idx], steps_b[idx]
        same_loc = (not sa["ext"] and not sb["ext"] and sa["rva"] == sb["rva"]) or (sa["ext"] and sb["ext"])
        if not same_loc:
            # Divergence occurred right at the transition from `idx - 1` -> `idx`!
            branch_idx = max(0, idx - 1)
            ba, bb = steps_a[branch_idx], steps_b[branch_idx]
            reg_diffs: list[dict[str, str]] = []
            for rnm in sorted(set(ba["regs"]) | set(bb["regs"])):
                if rnm in ("eip", "rip", "esp", "rsp"):
                    continue
                va = ba["regs"].get(rnm, 0)
                vb = bb["regs"].get(rnm, 0)
                if va != vb:
                    item = {"reg": rnm, "trace_a": f"0x{va:X}", "trace_b": f"0x{vb:X}"}
                    if rnm == "efl":
                        item["flag_deltas"] = ", ".join(decode_eflags_diff(va, vb))
                    reg_diffs.append(item)
            return {
                "step_index": branch_idx,
                "branch_rva": f"0x{ba['rva']:X}" if ba["rva"] >= 0 else "external",
                "trace_a_branch_pos": ba["pos"],
                "trace_b_branch_pos": bb["pos"],
                "trace_a_next_pos": sa["pos"],
                "trace_b_next_pos": sb["pos"],
                "trace_a_next_rva": f"0x{sa['rva']:X}" if sa["rva"] >= 0 else f"ext:0x{sa['ip']:X}",
                "trace_b_next_rva": f"0x{sb['rva']:X}" if sb["rva"] >= 0 else f"ext:0x{sb['ip']:X}",
                "branch_regs_a": ba["regs"],
                "branch_regs_b": bb["regs"],
                "register_diffs": reg_diffs,
            }
    return None


def find_first_data_divergence(
    steps_a: list[dict[str, Any]],
    steps_b: list[dict[str, Any]],
) -> dict[str, Any] | None:
    """Locate the earliest step where a non-pointer GPR value or EFLAGS bit first diverges
    while both traces are still executing identical ASLR-normalized RVAs (catches branchless
    VMP ``VJCC`` data splits even when control-flow divergence happens thousands of steps later)."""
    n = min(len(steps_a), len(steps_b))
    if n < 2:
        return None
    # Track which GPRs already differed at step 0 (e.g., ASLR/heap-allocated object pointers like `eax`/`esp`)
    r0a, r0b = steps_a[0]["regs"], steps_b[0]["regs"]
    init_diff_regs = {k for k in (set(r0a) | set(r0b)) if r0a.get(k) != r0b.get(k)}

    for idx in range(1, n):
        sa, sb = steps_a[idx], steps_b[idx]
        if sa["ext"] or sb["ext"] or sa["rva"] != sb["rva"]:
            break
        ra, rb = sa["regs"], sb["regs"]
        new_diffs: list[dict[str, str]] = []
        for rnm in sorted(set(ra) | set(rb)):
            if rnm in ("eip", "rip", "esp", "rsp") or rnm in init_diff_regs:
                continue
            va, vb = ra.get(rnm, 0), rb.get(rnm, 0)
            if va != vb:
                item = {"reg": rnm, "trace_a": f"0x{va:X}", "trace_b": f"0x{vb:X}"}
                if rnm == "efl":
                    item["flag_deltas"] = ", ".join(decode_eflags_diff(va, vb))
                new_diffs.append(item)
        if new_diffs:
            prev_a, prev_b = steps_a[idx - 1], steps_b[idx - 1]
            return {
                "step_index": idx - 1,
                "producer_rva": f"0x{prev_a['rva']:X}",
                "trace_a_pos": prev_a["pos"],
                "trace_b_pos": prev_b["pos"],
                "newly_diverged_registers": new_diffs,
                "branch_regs_a": prev_a["regs"],
                "branch_regs_b": prev_b["regs"],
            }
    return None


def _dump_and_diff_pointer_memory(
    trace_a_path: str | Path,
    trace_b_path: str | Path,
    pos_a: str,
    pos_b: str,
    regs_a: dict[str, int],
    regs_b: dict[str, int],
    *,
    rt_dir: Path | None = None,
) -> list[dict[str, Any]]:
    """At ``(pos_a, pos_b)``, dump 64-byte windows for shared live pointer registers and diff them."""
    if not pos_a or not pos_b:
        return []

    cand_regs: list[tuple[str, int, int]] = []
    for rnm in ("ecx", "edx", "esi", "edi", "eax", "ebx", "ebp", "rcx", "rdx", "rsi", "rdi", "rax", "rbx", "r8", "r9"):
        va = regs_a.get(rnm, 0)
        vb = regs_b.get(rnm, 0)
        if 0x00010000 <= va < 0x7FFF00000000 and 0x00010000 <= vb < 0x7FFF00000000:
            cand_regs.append((rnm, va, vb))
    if not cand_regs:
        return []

    cmds_a = [f"!tt {pos_a}"] + [f"db 0x{va:X} L40" for _, va, _ in cand_regs]
    cmds_b = [f"!tt {pos_b}"] + [f"db 0x{vb:X} L40" for _, _, vb in cand_regs]
    ra = runtime_env.run_hermetic_wds(trace_a_path, cmds_a, rt_dir=rt_dir, timeout_sec=30.0)
    rb = runtime_env.run_hermetic_wds(trace_b_path, cmds_b, rt_dir=rt_dir, timeout_sec=30.0)
    if not (ra.get("ok") and rb.get("ok")):
        return []

    mem_diffs: list[dict[str, Any]] = []
    for idx, (rnm, va, vb) in enumerate(cand_regs):
        _, ba = slicer._parse_db_bytes(ra["sections"][idx + 1])
        _, bb = slicer._parse_db_bytes(rb["sections"][idx + 1])
        if not ba or not bb:
            continue
        diffs = diff_memory_windows(ba, bb, max_diffs=16)
        if diffs:
            mem_diffs.append({
                "pointer_reg": rnm,
                "trace_a_va": f"0x{va:X}",
                "trace_b_va": f"0x{vb:X}",
                "byte_diffs": diffs,
            })
    return mem_diffs


def _auto_seed_triage_rvas(
    pe_path: str | Path | None,
    image_path: str | Path | None,
    max_rvas: int = 24,
) -> list[str]:
    """Optionally pull top native business functions + VM_ENTER callsites from ``triage`` for RVA alignment."""
    if not pe_path or not Path(pe_path).expanduser().is_file():
        return []
    try:
        from .. import triage as triage_mod

        rep = triage_mod.triage_binary(pe_path, image_path=image_path, top_k=12, preview_devirt_top=0)
        rvas: list[str] = []
        seen: set[str] = set()
        for fn in (rep.get("ranked_functions") or [])[:12]:
            rv = str(fn.get("function_rva") or "").strip()
            if rv and rv.upper() not in seen:
                seen.add(rv.upper())
                rvas.append(rv)
        for vm in (rep.get("ranked_vm_entries") or [])[:12]:
            if vm.get("tag") == "MSVC_GS_COOKIE":
                continue
            rv = str(vm.get("callsite_rva") or "").strip()
            if rv and rv.upper() not in seen:
                seen.add(rv.upper())
                rvas.append(rv)
        return rvas[:max_rvas]
    except Exception:
        return []


def diff_ttd_traces(
    trace_a_path: str | Path,
    trace_b_path: str | Path,
    *,
    calls: list[str] | None = None,
    function_rvas: list[str] | None = None,
    pe_path: str | Path | None = None,
    image_path: str | Path | None = None,
    module_name: str | None = None,
    anchor_pos_a: str | None = None,
    anchor_pos_b: str | None = None,
    drill_down: bool = True,
    max_drill_steps: int = 2500,
    rt_dir: Path | None = None,
) -> dict[str, Any]:
    """Three-stage automated Pass-vs-Fail TTD first-divergence locator & memory-state differ."""
    t0 = time.perf_counter()

    eff_calls = list(calls) if calls else list(_DEFAULT_DIFF_CALLS)
    eff_rvas = list(function_rvas or [])
    if not eff_rvas and pe_path:
        eff_rvas = _auto_seed_triage_rvas(pe_path, image_path, max_rvas=24)

    # Stage 1: Extract ASLR-normalized event timelines
    tl_a = _extract_normalized_timeline(
        trace_a_path, calls=eff_calls, function_rvas=eff_rvas or None, module_name=module_name, rt_dir=rt_dir
    )
    if not tl_a.get("ok"):
        return tl_a
    tl_b = _extract_normalized_timeline(
        trace_b_path, calls=eff_calls, function_rvas=eff_rvas or None, module_name=module_name, rt_dir=rt_dir
    )
    if not tl_b.get("ok"):
        return tl_b

    # Stage 2: Sequence alignment -> Last Common Anchor & First Divergence
    alignment = align_trace_timelines(tl_a["timeline"], tl_b["timeline"])

    # Stage 3: Lockstep instruction-level drill-down + live pointer-memory byte diff
    drill_a = (anchor_pos_a or "").strip()
    drill_b = (anchor_pos_b or "").strip()
    anchor = alignment.get("last_common_anchor")
    if not (drill_a and drill_b) and isinstance(anchor, dict):
        if anchor.get("kind") == "rva" and anchor.get("pos_a") and anchor.get("pos_b"):
            drill_a = str(anchor["pos_a"])
            drill_b = str(anchor["pos_b"])

    branch_diff: dict[str, Any] | None = None
    data_diff: dict[str, Any] | None = None
    if drill_down and drill_a and drill_b:
        sa = _collect_rva_step_stream(
            trace_a_path, start_pos=drill_a, module_name=module_name, max_steps=max_drill_steps, rt_dir=rt_dir
        )
        sb = _collect_rva_step_stream(
            trace_b_path, start_pos=drill_b, module_name=module_name, max_steps=max_drill_steps, rt_dir=rt_dir
        )
        if sa.get("ok") and sb.get("ok"):
            found_data = find_first_data_divergence(sa["steps"], sb["steps"])
            if found_data is not None:
                dis_d = runtime_env.run_hermetic_wds(
                    trace_a_path,
                    [f"!tt {found_data['trace_a_pos']}\nu @$ip L2"],
                    rt_dir=rt_dir,
                    timeout_sec=25.0,
                )
                d_mem = _dump_and_diff_pointer_memory(
                    trace_a_path,
                    trace_b_path,
                    found_data["trace_a_pos"],
                    found_data["trace_b_pos"],
                    found_data.get("branch_regs_a") or {},
                    found_data.get("branch_regs_b") or {},
                    rt_dir=rt_dir,
                )
                found_data.pop("branch_regs_a", None)
                found_data.pop("branch_regs_b", None)
                found_data["producer_disassembly"] = (dis_d.get("sections") or [""])[0] if dis_d.get("ok") else ""
                found_data["pointer_memory_diffs"] = d_mem
                data_diff = found_data

            found = find_first_divergent_step(sa["steps"], sb["steps"])
            if found is not None:
                dis_q = runtime_env.run_hermetic_wds(
                    trace_a_path,
                    [f"!tt {found['trace_a_branch_pos']}\nu @$ip L2"],
                    rt_dir=rt_dir,
                    timeout_sec=25.0,
                )
                branch_disasm = (dis_q.get("sections") or [""])[0] if dis_q.get("ok") else ""
                ptr_mem_diffs = _dump_and_diff_pointer_memory(
                    trace_a_path,
                    trace_b_path,
                    found["trace_a_branch_pos"],
                    found["trace_b_branch_pos"],
                    found.get("branch_regs_a") or {},
                    found.get("branch_regs_b") or {},
                    rt_dir=rt_dir,
                )
                found.pop("branch_regs_a", None)
                found.pop("branch_regs_b", None)
                found["branch_disassembly"] = branch_disasm
                found["pointer_memory_diffs"] = ptr_mem_diffs
                found["anchor_used"] = {"trace_a": drill_a, "trace_b": drill_b}
                found["steps_compared"] = min(len(sa["steps"]), len(sb["steps"]))
                branch_diff = found

    return {
        "ok": True,
        "trace_a": {
            "path": tl_a.get("trace_path"),
            "lifetime": tl_a.get("lifetime"),
            "events_captured": len(tl_a["timeline"]),
        },
        "trace_b": {
            "path": tl_b.get("trace_path"),
            "lifetime": tl_b.get("lifetime"),
            "events_captured": len(tl_b["timeline"]),
        },
        "queries_used": {
            "calls": eff_calls,
            "function_rvas": eff_rvas,
        },
        "timeline_alignment": alignment,
        "data_divergence": data_diff,
        "instruction_divergence": branch_diff,
        "recommended_lift_window": (
            {
                "trace_a_start": drill_a,
                "trace_a_end": branch_diff["trace_a_next_pos"] if branch_diff else (data_diff["trace_a_pos"] if data_diff else drill_a),
                "trace_b_start": drill_b,
                "trace_b_end": branch_diff["trace_b_next_pos"] if branch_diff else (data_diff["trace_b_pos"] if data_diff else drill_b),
            }
            if (branch_diff or data_diff)
            else None
        ),
        "elapsed_sec": round(time.perf_counter() - t0, 3),
    }
