"""One-click end-to-end automated VMProtect analysis & decompilation pipeline (v1.3).

Orchestrates the entire VMPLens funnel in a single command (``vmplens auto`` / ``vmp_auto``)
while sharing a single ``core.AnalysisContext`` across stages:

  0. **Fingerprint & Image Acquisition**: Detects zero-raw vs on-disk VM sections; uses
     ``--image`` if supplied, performs zero-invasion runtime capture via ``dumper.dump_process``
     when ``--pid`` / ``--process-name`` / explicit ``--spawn`` is given, or stops safely
     without executing untrusted binaries if a runtime image is required but not authorized.
  1. **VM Architecture & Mechanisms** (``mechanisms.json``): ``M2–M10`` profile.
  2. **Runtime Memory Diff** (``diff.json``): Newly materialised strings, ``GUID``s & ``.data`` spans.
  3. **Business-Logic Semantic Triage** (``triage.json``): IDF domain scoring, ``VM_SANDWICH_GATE``
     checks, ranked virtualized entrypoints, and recommended external DLL hooks.
  4. **Optional Trace Correlation** (``correlate.json``): Callstack LCA & Pass/Fail divergence.
  5. **Hardened Decompilation & Native Recompilation** (``decompiled_top.c``,
     ``<stem>_devirt<ext>``, ``decompile.json``): ``Unicorn + Z3`` micro-emulation, 6-pass SSA
     optimization, structured Pseudo-C, and standalone IDA/Ghidra ``F5`` ``.devirt`` PE.
  6. **Context Capture Scripts** (``capture_context.js``, ``capture_context.wds``): Ready-to-run
     Frida and WinDbg scripts targeting top VM gates.
  7. **Executive Report** (``SUMMARY.md``, ``auto_report.json``): Human-readable summary + JSON index.
"""

from __future__ import annotations

import json
from pathlib import Path
import time
from typing import Any

from . import codegen, core, correlate, diagnostics, dumper, emulate, namer, native_disasm, semantics, triage


def _needs_runtime_image(sample: core.SampleIdentity, fp: core.VmpFingerprint) -> bool:
    """Return True when code or VM body sections are zero-raw on disk (`SizeOfRawData == 0`)."""
    text_sec = next((s for s in sample.sections if s.name == ".text"), None)
    if text_sec is not None and text_sec.is_zero_raw:
        return True
    if fp.vm_bodies and not fp.handler_areas:
        vm_secs = [s for s in sample.sections if s.name in fp.vm_bodies]
        if vm_secs and all(s.is_zero_raw for s in vm_secs):
            return True
    return False


def _render_summary_markdown(
    *,
    status: str,
    sample: core.SampleIdentity,
    fp: core.VmpFingerprint,
    image_source: str,
    effective_base: int,
    ctx_res: core.AnalysisResult | None,
    dump_rep: dict[str, Any] | None,
    mech_rep: dict[str, Any] | None,
    diff_rep: dict[str, Any] | None,
    triage_rep: dict[str, Any] | None,
    corr_rep: dict[str, Any] | None,
    decomp_rep: dict[str, Any] | None,
    artifacts: dict[str, str],
    warnings: list[str],
    elapsed_sec: float,
    diag_rep: dict[str, Any] | None = None,
) -> str:
    lines: list[str] = [
        f"# VMPLens Automated Analysis Report: `{sample.path.name}`",
        "",
        "## 1. Overview & Fingerprint",
        "",
        "| Field | Value |",
        "|---|---|",
        f"| Status | **`{status}`** ({elapsed_sec:.2f} s) |",
        f"| Target File | `{sample.path}` ({sample.size:,} B) |",
        f"| SHA-256 | `{sample.sha256}` |",
        f"| Architecture | **{sample.arch.value}** |",
        f"| Effective Base | `0x{effective_base:X}` (disk `0x{sample.base:X}`) |",
        f"| Image Source | {image_source} |",
        f"| VMP Detected | **{fp.is_vmp}** (confidence `{fp.confidence:.2f}`) |",
        f"| VM Sections | `{', '.join(fp.vm_bodies) if fp.vm_bodies else '(none)'}` |",
    ]

    if ctx_res is not None and ctx_res.coverage:
        cov = ctx_res.coverage
        lines.append(
            f"| Static Handler Coverage | `{cov.get('dispatch_blocks_reached_by_walk', 0)}/"
            f"{cov.get('dispatch_primitives_in_body', 0)}` (`{cov.get('coverage_ratio', 0.0)}`) |"
        )

    if fp.signals:
        lines += ["", "**Fingerprint Signals:**"]
        for k, v in fp.signals.items():
            lines.append(f"- `{k}`: `{v}`")

    lines += [
        "",
        "**PE Section Layout:**",
        "",
        "| Section | RVA | VirtualSize | RawSize | Zero-Raw |",
        "|---|---|---|---|---|",
    ]
    for sec in sample.sections:
        lines.append(
            f"| `{sec.name}` | `0x{sec.va:X}` | `0x{sec.vsize:X}` | `0x{sec.rawsize:X}` | `{sec.is_zero_raw}` |"
        )

    if status == "needs_runtime_image":
        lines += [
            "",
            "## 2. Action Required: Packed Zero-Raw Binary",
            "",
            "The `.text` / VM sections have `SizeOfRawData == 0` on disk (compressed by the packer loader).",
            "By safety policy, `vmplens auto` never executes a target binary implicitly without `--spawn`.",
            "",
            "Choose one of the following one-line commands:",
            "",
            "```powershell",
            f"# Option A (Recommended): Start {sample.path.name} normally, then attach zero-invasively by name or PID",
            f"vmplens auto \"{sample.path}\" --process-name \"{sample.path.name}\"",
            f"vmplens auto \"{sample.path}\" --pid <PID>",
            "",
            "# Option B: Explicitly spawn, poll until unpacked, dump, decompile, and auto-terminate",
            f"vmplens auto \"{sample.path}\" --spawn",
            "",
            "# Option C: Supply an existing offline memory dump",
            f"vmplens auto \"{sample.path}\" --image <dump.bin>",
            "```",
        ]
        if warnings:
            lines += ["", "## Diagnostics"] + [f"- {w}" for w in warnings]
        return "\n".join(lines) + "\n"

    if dump_rep is not None:
        m_st = dump_rep.get("memory_stats") or {}
        h_fx = dump_rep.get("header_fixup") or {}
        lines += [
            "",
            "## 2. Zero-Invasion Runtime Dump",
            "",
            f"- **Mode**: `{dump_rep.get('acquisition_mode')}` (PID `{dump_rep.get('pid')}`, "
            f"poll attempts `{dump_rep.get('poll_attempts')}`)",
            f"- **Modules Captured**: `{dump_rep.get('module_count')}` target-arch DLLs in `modules.json`",
            f"- **Pages Copied**: `{m_st.get('copied_pages', 0)}` "
            f"(guard pages preserved untouched: `{m_st.get('skipped_guard_pages', 0)}`, "
            f"uncommitted: `{m_st.get('uncommitted_pages', 0)}`)",
            f"- **Header Calibration**: `header_repaired={h_fx.get('header_repaired')}`, "
            f"`effective_imagebase={h_fx.get('effective_imagebase')}`",
        ]

    if mech_rep is not None:
        m2 = mech_rep.get("M2_vm_architecture") or {}
        m3 = mech_rep.get("M3_bytecode_direction") or {}
        m7 = mech_rep.get("M7_context_frames") or {}
        m8 = mech_rep.get("M8_crc32_integrity") or {}
        m9 = mech_rep.get("M9_syscall_and_heavens_gate") or mech_rep.get("M9_anti_debug_syscalls") or {}
        bwd_c = int(m3.get("backward_pre_decrement_count", 0) or 0)
        fwd_c = int(m3.get("forward_post_increment_count", 0) or 0)
        dir_str = (
            f"backward (bwd={bwd_c}, fwd={fwd_c})" if bwd_c > fwd_c
            else (f"forward (fwd={fwd_c}, bwd={bwd_c})" if fwd_c > bwd_c else f"undetermined (bwd={bwd_c}, fwd={fwd_c})")
        )
        vp = mech_rep.get("vmp_profile") or {}
        lines += [
            "",
            "## 3. VM Architecture & Protection Mechanisms (`M2–M10`)",
            "",
            f"- **VMP Version Profile**: `{vp.get('generation') or 'generic_or_synthetic'}` "
            f"(`{vp.get('display_name') or 'Generic / Synthetic'}`)",
            f"- **M2 Architecture**: `{m2.get('dominant_type') or 'unknown'}` "
            f"(`vtClassic={m2.get('vtClassic_count', 0)}`, `vtAdvanced={m2.get('vtAdvanced_count', 0)}`, "
            f"`vtTableRel={m2.get('vtTableRel_count', 0)}`)",
            f"- **M3 Bytecode Direction**: `{dir_str}`",
            f"- **M7 VM Instances**: `{m7.get('vm_enter_count', 0)}` `VM_ENTER` hub(s) "
            f"(`{m7.get('total_virtualized_callsites', 0)}` virtualized callsite(s))",
            f"- **M8 `VCRC32` Integrity & Anti-Debug**: `crc32_loops={m8.get('count', 0)}`, "
            f"`anti_debug_sites={m8.get('anti_debug_count', 0)}`",
            f"- **M9 Inline Syscall / `0x33:` Heaven's Gate**: "
            f"`syscalls={m9.get('syscall_count', 0)}`, `heavens_gate_0x33={m9.get('heavens_gate_0x33_count', 0)}`",
        ]

    if diff_rep is not None:
        new_strs = diff_rep.get("new_runtime_strings") or []
        new_guids = diff_rep.get("new_runtime_guids") or []
        lines += [
            "",
            "## 4. Runtime Memory Diff (Unpacked Strings & GUIDs)",
            "",
            f"- **Newly Materialised Strings**: `{len(new_strs)}`",
            f"- **Newly Materialised RFC-4122 GUIDs**: `{len(new_guids)}`",
        ]
        if new_guids:
            lines.append("")
            for g in new_guids[:8]:
                lines.append(f"  - `{g['section']} {g['rva']}`: `{g['guid']}`")
        if new_strs:
            lines += [
                "",
                "| Section | RVA | Encoding | Runtime String Preview |",
                "|---|---|---|---|",
            ]
            for s_it in new_strs[:12]:
                preview = str(s_it.get("value") or "").replace("|", "\\|").replace("\n", " ")[:72]
                lines.append(f"| `{s_it['section']}` | `{s_it['rva']}` | `{s_it['encoding']}` | `{preview}` |")

    if triage_rep is not None:
        tsum = triage_rep.get("summary") or {}
        r_fns = triage_rep.get("ranked_functions") or []
        r_vms = triage_rep.get("ranked_vm_entries") or []
        r_hks = triage_rep.get("recommended_external_hooks") or []
        lines += [
            "",
            "## 5. Business-Logic Triage & Decision Gates",
            "",
            f"- **Functions Scored**: `{tsum.get('scored_business_functions', 0)}/"
            f"{tsum.get('discovered_functions', 0)}` "
            f"(`VM_SANDWICH_GATE={tsum.get('vm_sandwich_gates', 0)}`, "
            f"`VM_RETURN_GATE={tsum.get('vm_return_gates', 0)}`, "
            f"`CONDITIONAL_VMT_GATE={tsum.get('conditional_vmt_gates', 0)}`)",
        ]
        if r_fns:
            lines += [
                "",
                "### Top Business-Logic Candidate Functions",
                "",
                "| Function RVA | Score | VM Calls | Domains | Key Patterns | Matched Strings |",
                "|---|---|---|---|---|---|",
            ]
            for fn in r_fns[:10]:
                doms = ", ".join(fn.get("domains") or []) or "-"
                pats = ", ".join((fn.get("patterns") or [])[:3]) or "-"
                vm_n = len(fn.get("vm_calls") or [])
                m_strs = ", ".join(
                    str(s).replace("|", "\\|").replace("\n", " ")[:28]
                    for s in (fn.get("matched_strings") or [])[:3]
                ) or "-"
                lines.append(
                    f"| `{fn['function_rva']}` | `{fn['triage_score']:.2f}` | `{vm_n}` | `{doms}` | `{pats}` | `{m_strs}` |"
                )
            vmt_links = [
                (fn["function_rva"], g)
                for fn in r_fns[:15]
                for g in (fn.get("vmt_decision_gates") or [])
                if g.get("target_vm_callsite")
            ]
            if vmt_links:
                lines += ["", "**Linked Conditional VMT -> `VM_BRIDGE` Slots:**"]
                seen_vl: set[tuple[str, str]] = set()
                for fn_r, g in vmt_links:
                    vk = (fn_r, str(g.get("slot_offset")))
                    if vk in seen_vl:
                        continue
                    seen_vl.add(vk)
                    lines.append(
                        f"- `{fn_r}` `{g.get('condition')}` -> `{g.get('call')}` "
                        f"(`slot {g.get('slot_offset')}` -> `{g.get('vmt_label')}`, VM callsite `{g.get('target_vm_callsite')}`)"
                    )
        unref_strs = triage_rep.get("unreferenced_high_signal_strings") or []
        if unref_strs:
            lines += [
                "",
                "### Pure-VM / Unreferenced High-Signal Runtime Strings (0 native `.text` xrefs)",
                "",
                "| RVA | Section | Encoding | String Value | Hint |",
                "|---|---|---|---|---|",
            ]
            for us in unref_strs[:15]:
                uv = str(us.get("value") or "").replace("|", "\\|").replace("\n", " ")[:64]
                lines.append(
                    f"| `{us.get('string_rva')}` | `{us.get('section')}` | `{us.get('encoding')}` | `{uv}` | `{us.get('note')}` |"
                )
        if r_vms:
            lines += [
                "",
                "### Top Virtualized Entrypoints (`VM_ENTER`)",
                "",
                "| Callsite RVA | VM Hub RVA | Pushed Key | Caller Function | Triage Score |",
                "|---|---|---|---|---|",
            ]
            for vc in r_vms[:8]:
                tag_s = f" [{vc['tag']}]" if vc.get("tag") else ""
                lines.append(
                    f"| `{vc['callsite_rva']}` | `{vc['vm_enter_rva']}` | `{vc['pushed_key']}` | "
                    f"`{vc.get('caller_function') or '-'}`{tag_s} | `{vc['triage_score']:.2f}` |"
                )
        if r_hks:
            lines += [
                "",
                "### Recommended Non-Invasive External DLL Hooks",
                "",
                "| External API | Capability Domain | Distinct Callers | Priority |",
                "|---|---|---|---|",
            ]
            for hk in r_hks[:8]:
                lines.append(
                    f"| `{hk['api']}` | `{hk['domain']}` | `{hk['distinct_caller_functions']}` | "
                    f"`{hk['priority_score']:.2f}` |"
                )

    if corr_rep is not None:
        lcas = corr_rep.get("lca_decision_gates") or []
        lines += [
            "",
            "## 6. Runtime Callstack Correlation (`LCA`)",
            "",
            f"- **Events Parsed**: `{corr_rep.get('events_parsed', 0)}` "
            f"(session base `{corr_rep.get('trace_session_base')}`)",
            f"- **LCA Decision Gates**: `{len(lcas)}`",
        ]
        for g in lcas[:5]:
            lines.append(
                f"  - `{g['function_rva']}` (`{g['label']}`): distinct APIs=`{g['distinct_apis_reached']}`, "
                f"VM calls=`{len(g.get('vm_calls_in_function') or [])}`"
            )

    if decomp_rep is not None and decomp_rep.get("functions"):
        dp = decomp_rep.get("devirt_pe") or {}
        lines += [
            "",
            "## 7. Decompiled Virtualized Functions & `.devirt` PE",
            "",
            f"- **Functions Decompiled**: `{decomp_rep.get('decompiled_count', 0)}`",
        ]
        if dp.get("out_pe_path"):
            neut_cnt = int(dp.get("neutralized_stub_trailers_count", 0) or 0)
            lines.append(
                f"- **IDA / Ghidra `F5` Ready PE**: `{dp['out_pe_path']}` "
                f"(`.devirt` @ `{dp.get('devirt_section_rva')}`, "
                f"patched callsites: `{len(dp.get('patched_callsites') or [])}`, "
                f"neutralized fake stub trailers: `{neut_cnt}`)"
            )
        lines += [
            "",
            "| Function | Callsite | Hub | Fidelity | SSA Elimination | Alerts |",
            "|---|---|---|---|---|---|",
        ]
        for item in decomp_rep["functions"]:
            fmeta = item.get("function") or {}
            red_ratio = float(fmeta.get("ir_reduction_ratio", 0.0) or 0.0)
            raw_alerts = list(fmeta.get("crypto_signals") or []) + list(fmeta.get("divergence_alerts") or [])
            fmt_alerts = [
                str(a.get("reason") or a.get("alert") or a) if isinstance(a, dict) else str(a)
                for a in raw_alerts[:2]
            ]
            alert_txt = ", ".join(fmt_alerts) if fmt_alerts else "-"
            lines.append(
                f"| `{fmeta.get('name')}` | `{fmeta.get('callsite_rva') or '-'}` | "
                f"`{fmeta.get('vm_enter_rva')}` | `{fmeta.get('fidelity')}` | "
                f"`{red_ratio:.1%}` | `{alert_txt}` |"
            )

        lines += [
            "",
            "### Recovered Structured Pseudo-C",
            "",
            "```c",
            (decomp_rep.get("combined_pseudo_c") or "").rstrip(),
            "```",
        ]

    if diag_rep is not None and diag_rep.get("markdown_digest"):
        lines += [
            "",
            "## 8. Engine Diagnostics & Blind-Spot Telemetry",
            "",
            str(diag_rep["markdown_digest"]).rstrip(),
        ]

    lines += [
        "",
        "## 9. Generated Artefacts",
        "",
        "| Artefact | Path |",
        "|---|---|",
    ]
    for k, v in artifacts.items():
        lines.append(f"| `{k}` | `{v}` |")

    if warnings:
        lines += ["", "## Diagnostics & Warnings"]
        for w in warnings:
            lines.append(f"- {w}")

    return "\n".join(lines) + "\n"


_AI_TIER1_TOKENS = (
    "winhttp", "hexbin", "exitprocess", "terminateprocess", "wcscmp", "strcmp",
    "https://", "http://", "serial", "chipid", "snid", '"stop"', '"exit"', '"expire"',
    "upgrade", "license", "locked", "regsetvalue", "regopenkey", "setupdi",
    "deviceiocontrol", "createfile", "crypt", "bcrypt", "vm_enter", "vmt_slot",
    "ioctl ", "shchangenotify", "getapppath",
)


def _is_ai_tier1(text: str) -> bool:
    low = text.lower()
    return any(tok in low for tok in _AI_TIER1_TOKENS)


def _smart_trim_asm_for_ai(asm_txt: str, char_cap: int, fn_rva: str) -> str:
    """Trim a long annotated disassembly listing to ``char_cap`` while prioritizing
    tier-1 security/auth/network/crypto/exit/VMT/VM instructions over repetitive UI setup."""
    if len(asm_txt) <= char_cap:
        return asm_txt
    all_lines = asm_txt.splitlines()
    if len(all_lines) <= 12:
        return asm_txt[:char_cap]

    tier1_idx: list[int] = []
    tier2_idx: list[int] = []
    for idx, ln in enumerate(all_lines):
        if idx < 2:
            continue
        if _is_ai_tier1(ln):
            tier1_idx.append(idx)
        elif (
            "str=" in ln
            or (" ; [" in ln and "~CString_Release" not in ln and "ord_316" not in ln and "ord_280" not in ln and "ord_1523" not in ln and "ord_1525" not in ln)
            or " ; API:" in ln
        ):
            tier2_idx.append(idx)

    # Select Tier-1 anchors (+/- 1 line for context) first, then fill remaining budget with Tier-2
    selected: set[int] = {0, 1}
    budget_left = max(200, char_cap - 110 - sum(len(all_lines[i]) + 1 for i in selected))

    def _try_add(indices: list[int], radius: int) -> None:
        nonlocal budget_left
        for center in indices:
            for d in range(-radius, radius + 1):
                j = center + d
                if 2 <= j < len(all_lines) and j not in selected:
                    cost = len(all_lines[j]) + 28  # reserve space for possible gap marker
                    if cost <= budget_left:
                        selected.add(j)
                        budget_left -= len(all_lines[j]) + 1

    _try_add(tier1_idx, radius=1)
    _try_add(tier2_idx, radius=0)
    if len(selected) < 10:
        _try_add(list(range(2, min(len(all_lines), 30))), radius=0)

    ordered = sorted(selected)
    out: list[str] = []
    cur_len = 0
    prev_idx = -1
    for idx in ordered:
        if prev_idx >= 0 and idx > prev_idx + 1:
            gap_ln = f"; ... ({idx - prev_idx - 1} insns omitted) ..."
            if cur_len + len(gap_ln) + 1 > char_cap - 95:
                break
            out.append(gap_ln)
            cur_len += len(gap_ln) + 1
        ln = all_lines[idx]
        if cur_len + len(ln) + 1 > char_cap - 95:
            break
        out.append(ln)
        cur_len += len(ln) + 1
        prev_idx = idx

    if len(out) < len(all_lines):
        out.append(f"; ... (run `vmplens disasm --at {fn_rva} --max-insns 700` for full {len(all_lines)}-line listing)")
    return "\n".join(out)


def _compact_outline_for_ai(outline: list[str], max_items: int = 16) -> list[str]:
    """Keep tier-1 auth/network/crypto/exit/VMT/VM events first, preserving execution order,
    while sanitizing CR/LF and deduplicating repetitive MFC release/dialog-text calls."""
    cleaned: list[tuple[int, str, bool]] = []
    seen_counts: dict[str, int] = {}
    for idx, raw_ev in enumerate(outline):
        ev = raw_ev.replace("\r", "\\r").replace("\n", "\\n")
        if any(n in ev for n in ("~CString_Release", "ord_316", "ord_280", "ord_1523", "ord_1525")):
            continue
        is_t1 = _is_ai_tier1(ev)
        key = ev.split(": ", 1)[-1]
        cnt = seen_counts.get(key, 0)
        if not is_t1 and cnt >= 1 and "str " not in key:
            continue
        if cnt >= 3 and "str " not in key:
            continue
        seen_counts[key] = cnt + 1
        cleaned.append((idx, ev, is_t1))

    t1 = [x for x in cleaned if x[2]]
    t2 = [x for x in cleaned if not x[2]]
    chosen = t1[:max_items]
    if len(chosen) < max_items:
        chosen += t2[: max_items - len(chosen)]
    chosen.sort(key=lambda x: x[0])
    return [ev for _, ev, _ in chosen]


def _render_ai_context_markdown(
    *,
    sample: core.SampleIdentity,
    effective_base: int,
    mech_rep: dict[str, Any] | None,
    triage_rep: dict[str, Any] | None,
    decomp_rep: dict[str, Any] | None,
    top_disasms: list[tuple[dict[str, Any], dict[str, Any]]],
    max_bytes: int = 19500,
) -> str:
    """Render a compact (<20 KB) self-contained Markdown packet designed to be pasted directly
    into LLMs (DeepSeek / Claude) for autonomous business-logic reverse engineering."""
    vp = (mech_rep or {}).get("vmp_profile") or {}
    m2 = (mech_rep or {}).get("M2_vm_architecture") or {}
    m7 = (mech_rep or {}).get("M7_context_frames") or {}
    tsum = (triage_rep or {}).get("summary") or {}

    header_lines: list[str] = [
        f"# VMPLens AI Business-Logic Context: `{sample.path.name}`",
        "",
        f"- **Binary**: `{sample.path.name}` ({sample.arch.value}, base `0x{effective_base:X}`, "
        f"profile=`{vp.get('generation') or 'unknown'}`, M2=`{m2.get('dominant_type') or 'unknown'}`, "
        f"VM hubs=`{m7.get('vm_enter_count', 0)}` / callsites=`{m7.get('total_virtualized_callsites', 0)}`)",
        f"- **Triage**: `{tsum.get('scored_business_functions', 0)}/{tsum.get('discovered_functions', 0)}` functions scored, "
        f"`VM_SANDWICH={tsum.get('vm_sandwich_gates', 0)}`, `VMT_GATE={tsum.get('conditional_vmt_gates', 0)}`, "
        f"GS cookies demoted=`{tsum.get('security_cookie_vm_entries_demoted', 0)}`",
        "",
        "## 1. Top Business-Logic Native / Hybrid Functions",
        "",
        "| RVA | Score | Domains | Patterns | Top APIs | Strings |",
        "|---|---|---|---|---|---|",
    ]
    for fn in ((triage_rep or {}).get("ranked_functions") or [])[:10]:
        doms = ",".join(fn.get("domains") or []) or "-"
        pats = ",".join((fn.get("patterns") or [])[:3]) or "-"
        apis = ", ".join(a["api"] for a in (fn.get("top_apis") or [])[:3]) or "-"
        strs = ", ".join(
            str(s).replace("|", "\\|").replace("\n", " ")[:24]
            for s in (fn.get("matched_strings") or [])[:3]
        ) or "-"
        header_lines.append(
            f"| `{fn['function_rva']}` | `{fn['triage_score']:.1f}` | `{doms}` | `{pats}` | `{apis[:60]}` | `{strs}` |"
        )

    # Pre-build Sections 3, 4, and 5 FIRST so they are guaranteed never to be truncated off the bottom!
    tail_lines: list[str] = []
    r_vms = [vc for vc in ((triage_rep or {}).get("ranked_vm_entries") or []) if vc.get("tag") != "MSVC_GS_COOKIE"]
    if r_vms:
        tail_lines += [
            "",
            "## 3. Top Real Virtualized Functions (`VM_ENTER`, GS Cookies Excluded)",
            "",
            "| Callsite | VM Hub | Pushed Key | Caller / VMT Link | Score |",
            "|---|---|---|---|---|",
        ]
        for vc in r_vms[:8]:
            caller_s = vc.get("caller_function") or "-"
            if vc.get("caller_label"):
                caller_s = f"{caller_s} ({vc['caller_label']})"
            tail_lines.append(
                f"| `{vc['callsite_rva']}` | `{vc['vm_enter_rva']}` | `{vc['pushed_key']}` | `{caller_s}` | `{vc['triage_score']:.1f}` |"
            )

    if decomp_rep and decomp_rep.get("combined_pseudo_c"):
        pc_txt = str(decomp_rep["combined_pseudo_c"]).strip()
        if len(pc_txt) > 1800:
            pc_txt = pc_txt[:1750].rstrip() + "\n/* ... truncated; see decompiled_top.c ... */"
        tail_lines += ["", "### Recovered VM Pseudo-C", "```c", pc_txt, "```"]

    unref = (triage_rep or {}).get("unreferenced_high_signal_strings") or []
    if unref:
        tail_lines += [
            "",
            "## 4. Pure-VM / Unreferenced High-Signal Runtime Strings (0 native `.text` xrefs)",
            "",
        ]
        for us in unref[:16]:
            tail_lines.append(f"- `{us.get('string_rva')}` (`{us.get('section')}`, {us.get('encoding')}): `{us.get('value')}`")

    hooks = (triage_rep or {}).get("recommended_external_hooks") or []
    if hooks:
        tail_lines += [
            "",
            "## 5. Recommended Non-Invasive External DLL Hooks (Frida / WinDbg)",
            "",
        ]
        for hk in hooks[:10]:
            callers_s = ", ".join(hk.get("sample_callers") or [])
            tail_lines.append(f"- `{hk['api']}` [{hk['domain']}] (df={hk['distinct_caller_functions']}, callers: {callers_s})")

    header_txt = "\n".join(header_lines)
    tail_txt = "\n".join(tail_lines)
    reserved_bytes = len(header_txt.encode("utf-8")) + len(tail_txt.encode("utf-8")) + 500
    disasm_budget = max(2000, max_bytes - reserved_bytes)

    mid_lines: list[str] = []
    if top_disasms:
        mid_lines += ["", "## 2. Deobfuscated Top Native Business Functions (Stubs Penetrated, Fake `0xC3` Skipped)"]
        # Precompute per-function metadata headers + compacted outlines so asm budgets fit STRICTLY inside `max_bytes`
        pre_metas: list[tuple[list[str], dict[str, Any], dict[str, Any]]] = []
        meta_bytes_total = len("\n".join(mid_lines).encode("utf-8"))
        for fn_meta, d_rep in top_disasms:
            vmt_txt = ""
            vmt_gs = [g for g in (fn_meta.get("vmt_decision_gates") or []) if g.get("target_vm_callsite")]
            if vmt_gs:
                vmt_txt = " | VMT->VM: " + ", ".join(
                    f"{g['slot_offset']}->{g.get('vmt_label')}({g['target_vm_callsite']})"
                    for g in vmt_gs[:3]
                )
            fn_hdr = [
                "",
                f"### `{fn_meta['function_rva']}` (`{fn_meta.get('label') or ''}`, score `{fn_meta['triage_score']:.1f}`{vmt_txt})",
                f"- Stubs penetrated: `{d_rep.get('stubs_penetrated', 0)}` "
                f"(fake trailers skipped=`{d_rep.get('fake_trailers_skipped', 0)}`, "
                f"6B prefix-splits folded=`{d_rep.get('prefix_splits_folded', 0)}`)",
            ]
            outline = _compact_outline_for_ai(d_rep.get("execution_outline") or [], max_items=14)
            if outline:
                fn_hdr.append("- **Execution Outline**: " + " -> ".join(outline))
            meta_bytes_total += len("\n".join(fn_hdr).encode("utf-8")) + 24
            pre_metas.append((fn_hdr, fn_meta, d_rep))

        asm_pool = max(1200, disasm_budget - meta_bytes_total)
        per_fn_cap = max(450, asm_pool // max(1, len(pre_metas)))
        for fn_hdr, fn_meta, d_rep in pre_metas:
            mid_lines.extend(fn_hdr)
            asm_txt = _smart_trim_asm_for_ai(
                str(d_rep.get("annotated_asm") or ""),
                per_fn_cap,
                str(fn_meta["function_rva"]),
            )
            mid_lines += ["```asm", asm_txt.rstrip(), "```"]

    out_text = "\n".join([header_txt, "\n".join(mid_lines), tail_txt]) + "\n"
    if len(out_text.encode("utf-8")) > max_bytes:
        encoded = out_text.encode("utf-8")[: max_bytes - 96]
        out_text = encoded.decode("utf-8", errors="ignore").rstrip() + "\n\n*(Context truncated to <20 KB budget; see SUMMARY.md & triage.json for full data)*\n"
    return out_text


def run_auto_pipeline(
    pe_path: str | Path,
    out_dir: str | Path | None = None,
    *,
    image_path: str | Path | None = None,
    pid: int | None = None,
    process_name: str | None = None,
    spawn: bool = False,
    spawn_args: list[str] | None = None,
    timeout_sec: float = 15.0,
    keep_alive: bool = False,
    with_minidump: bool = False,
    full_minidump: bool = False,
    minidump_path: str | Path | None = None,
    context_path: str | Path | None = None,
    trace_path: str | Path | None = None,
    compare_trace_path: str | Path | None = None,
    lab_dir: str | Path | None = None,
    triage_top_k: int = 20,
    decompile_top_k: int = 5,
    decompile_mode: str = "auto",
    progress_cb: Any = None,
    ctx: core.AnalysisContext | None = None,
) -> dict[str, Any]:
    """Run the complete VMPLens workflow and emit `SUMMARY.md` + all artefacts in `out_dir`."""
    def _emit(pct: int, msg: str) -> None:
        if callable(progress_cb):
            try:
                progress_cb(pct, msg)
            except Exception:
                pass

    t0 = time.monotonic()
    p_pe = Path(pe_path)
    if not p_pe.is_file():
        raise FileNotFoundError(f"PE file not found: {p_pe}")

    dst_dir = Path(out_dir) if out_dir is not None else (Path.cwd() / f"vmplens_out_{p_pe.stem}")
    dst_dir.mkdir(parents=True, exist_ok=True)

    _emit(5, f"Stage 0/7: Inspecting PE fingerprint ({p_pe.name})...")
    sample = ctx.sample if ctx is not None else core.load_sample(p_pe)
    fp = core.detect(sample)
    needs_runtime = _needs_runtime_image(sample, fp)

    artifacts: dict[str, str] = {}
    warnings: list[str] = []
    stage_timings_sec: dict[str, float] = {}
    dump_rep: dict[str, Any] | None = None
    eff_image_path: str | None = str(Path(image_path)) if image_path else None
    eff_lab_dir: str | None = str(Path(lab_dir)) if lab_dir else None
    eff_minidump_path: str | None = str(Path(minidump_path)) if minidump_path else None
    image_source = "on-disk PE (materialised sections)"

    # Stage 0: Resolve or capture runtime image
    t_s0 = time.monotonic()
    if eff_image_path is not None:
        img_p = Path(eff_image_path)
        image_source = f"supplied runtime dump (`{img_p}`)"
        if eff_lab_dir is None and (img_p.parent / "modules.json").is_file():
            eff_lab_dir = str(img_p.parent)
        if eff_minidump_path is None and (img_p.parent / "context.dmp").is_file():
            eff_minidump_path = str(img_p.parent / "context.dmp")
    elif pid is not None or process_name or spawn:
        _emit(12, "Stage 0/7: Capturing zero-invasion Win32 runtime dump...")
        dump_subdir = dst_dir / "dump"
        dump_rep = dumper.dump_process(
            p_pe,
            dump_subdir,
            pid=pid,
            process_name=process_name,
            spawn=spawn,
            spawn_args=spawn_args,
            timeout_sec=timeout_sec,
            keep_alive=keep_alive,
            with_minidump=with_minidump,
            full_minidump=full_minidump,
        )
        stage_timings_sec["dump_sec"] = round(time.monotonic() - t_s0, 3)
        eff_image_path = dump_rep["image_path"]
        artifacts["runtime_image"] = dump_rep["image_path"]
        artifacts["modules_json"] = dump_rep["modules_json_path"]
        artifacts["dump_meta_json"] = dump_rep["dump_meta_path"]
        if eff_lab_dir is None:
            eff_lab_dir = str(dump_subdir)
        if (dump_rep.get("minidump") or {}).get("ok"):
            eff_minidump_path = dump_rep["minidump"]["minidump_path"]
            artifacts["context_minidump"] = eff_minidump_path
        image_source = f"live Win32 dump (`{dump_rep['acquisition_mode']}`, PID `{dump_rep['pid']}`)"
        if dump_rep.get("validation_problems"):
            warnings.extend(dump_rep["validation_problems"])
    elif needs_runtime:
        # Safety gate: never implicitly launch an unknown packed PE without explicit `--spawn`!
        summary_path = dst_dir / "SUMMARY.md"
        report_path = dst_dir / "auto_report.json"
        artifacts["summary_markdown"] = str(summary_path)
        artifacts["auto_report_json"] = str(report_path)
        elapsed = round(time.monotonic() - t0, 3)
        md_text = _render_summary_markdown(
            status="needs_runtime_image",
            sample=sample,
            fp=fp,
            image_source="none (zero-raw packed sections on disk)",
            effective_base=sample.base,
            ctx_res=None,
            dump_rep=None,
            mech_rep=None,
            diff_rep=None,
            triage_rep=None,
            corr_rep=None,
            decomp_rep=None,
            artifacts=artifacts,
            warnings=[
                "Target has zero-raw code/VM sections on disk; supply --pid, --process-name, "
                "explicit --spawn, or --image <dump.bin>."
            ],
            elapsed_sec=elapsed,
        )
        summary_path.write_text(md_text, encoding="utf-8")
        early_rep: dict[str, Any] = {
            "status": "needs_runtime_image",
            "sample": str(p_pe),
            "arch": sample.arch.value,
            "is_vmp": fp.is_vmp,
            "confidence": fp.confidence,
            "signals": fp.signals,
            "out_dir": str(dst_dir),
            "summary_markdown_path": str(summary_path),
            "artifacts": artifacts,
            "warnings": [
                "Target has zero-raw code/VM sections on disk; supply --pid, --process-name, "
                "explicit --spawn, or --image <dump.bin>."
            ],
            "elapsed_sec": elapsed,
        }
        report_path.write_text(json.dumps(early_rep, indent=2), encoding="utf-8")
        return early_rep

    # Validate runtime image if supplied
    if eff_image_path is not None:
        img_check, _ = core.open_image(sample, Path(eff_image_path))
        val_probs = core.validate_runtime_dump(img_check, sample)
        for vp in val_probs:
            if vp not in warnings:
                warnings.append(vp)

    # Build single shared AnalysisContext for all downstream stages
    t_ctx = time.monotonic()
    if ctx is None:
        _emit(22, "Stage 1/7: Building shared AnalysisContext (handler chains & VM_ENTER hubs)...")
        ctx = core.build_context(p_pe, eff_image_path, verbose=False)
    else:
        _emit(22, "Stage 1/7: Reusing warm AnalysisContext cache...")
    stage_timings_sec["build_context_sec"] = round(time.monotonic() - t_ctx, 3)

    # Stage 1: VM Mechanisms (`M2-M10`)
    _emit(36, "Stage 2/7: Scanning M2-M10 VM protection mechanisms & version profile...")
    t_mech = time.monotonic()
    mech_rep: dict[str, Any] | None = None
    try:
        mech_rep = semantics.scan_vm_mechanisms(p_pe, image_path=eff_image_path)
        mech_path = dst_dir / "mechanisms.json"
        mech_path.write_text(json.dumps(mech_rep, indent=2), encoding="utf-8")
        artifacts["mechanisms_json"] = str(mech_path)
    except Exception as exc:
        warnings.append(f"mechanisms stage warning: {type(exc).__name__}: {exc}")
    stage_timings_sec["mechanisms_sec"] = round(time.monotonic() - t_mech, 3)

    # Stage 2: Runtime Memory Diff (`diff.json`)
    diff_rep: dict[str, Any] | None = None
    if eff_image_path is not None:
        _emit(50, "Stage 3/7: Diffing runtime memory image for unpacked strings & GUIDs...")
        t_diff = time.monotonic()
        try:
            diff_rep = correlate.diff_images(p_pe, after_image_path=eff_image_path)
            diff_path = dst_dir / "diff.json"
            diff_path.write_text(json.dumps(diff_rep, indent=2), encoding="utf-8")
            artifacts["diff_json"] = str(diff_path)
        except Exception as exc:
            warnings.append(f"diff stage warning: {type(exc).__name__}: {exc}")
        stage_timings_sec["diff_sec"] = round(time.monotonic() - t_diff, 3)

    # Stage 3: Business-Logic Semantic Triage (`triage.json`)
    _emit(64, "Stage 4/7: Ranking business-logic functions, VM_SANDWICH gates & VM entrypoints...")
    t_tri = time.monotonic()
    triage_rep: dict[str, Any] | None = None
    try:
        triage_rep = triage.triage_binary(
            p_pe,
            image_path=eff_image_path,
            lab_dir=eff_lab_dir,
            top_k=max(1, int(triage_top_k)),
            preview_devirt_top=0,
            ctx=ctx,
            diff_rep=diff_rep,
        )
        triage_path = dst_dir / "triage.json"
        triage_path.write_text(json.dumps(triage_rep, indent=2), encoding="utf-8")
        artifacts["triage_json"] = str(triage_path)
    except Exception as exc:
        warnings.append(f"triage stage warning: {type(exc).__name__}: {exc}")
    stage_timings_sec["triage_sec"] = round(time.monotonic() - t_tri, 3)

    # Stage 4: Optional Runtime Callstack Correlation (`correlate.json`)
    corr_rep: dict[str, Any] | None = None
    if trace_path is not None:
        t_corr = time.monotonic()
        try:
            corr_rep = correlate.correlate_trace(
                p_pe,
                trace_input=trace_path,
                image_path=eff_image_path,
                compare_trace_input=compare_trace_path,
                lab_dir=eff_lab_dir,
                ctx=ctx,
            )
            corr_path = dst_dir / "correlate.json"
            corr_path.write_text(json.dumps(corr_rep, indent=2), encoding="utf-8")
            artifacts["correlate_json"] = str(corr_path)
        except Exception as exc:
            warnings.append(f"correlate stage warning: {type(exc).__name__}: {exc}")
        stage_timings_sec["correlate_sec"] = round(time.monotonic() - t_corr, 3)

    # Stage 5: Hardened Decompilation & `.devirt` PE Generation
    decomp_rep: dict[str, Any] | None = None
    has_vm_targets = bool((triage_rep or {}).get("ranked_vm_entries")) or bool(ctx.vm_enters)
    if decompile_top_k > 0 and has_vm_targets:
        _emit(80, f"Stage 5/7: Running Unicorn+Z3 decompilation & .devirt PE recompilation (top {decompile_top_k})...")
        t_dec = time.monotonic()
        out_c_p = dst_dir / "decompiled_top.c"
        ext = p_pe.suffix if p_pe.suffix else ".exe"
        out_pe_p = dst_dir / f"{p_pe.stem}_devirt{ext}"
        try:
            decomp_rep = codegen.decompile_batch(
                p_pe,
                image_path=eff_image_path,
                top_triage_k=int(decompile_top_k),
                mode=decompile_mode,
                minidump_path=eff_minidump_path,
                context_data=context_path,
                explore_branches=True,
                force_predicates=True,
                out_c_path=out_c_p,
                out_pe_path=out_pe_p,
                ctx=ctx,
                lab_dir=eff_lab_dir,
                triage_rep=triage_rep,
            )
            decomp_json_p = dst_dir / "decompile.json"
            decomp_json_p.write_text(json.dumps(decomp_rep, indent=2), encoding="utf-8")
            artifacts["decompiled_c"] = str(out_c_p)
            artifacts["decompile_json"] = str(decomp_json_p)
            if out_pe_p.is_file():
                artifacts["devirt_pe"] = str(out_pe_p)
        except Exception as exc:
            warnings.append(f"decompile stage warning: {type(exc).__name__}: {exc}")
        stage_timings_sec["decompile_sec"] = round(time.monotonic() - t_dec, 3)
    elif decompile_top_k > 0 and not has_vm_targets:
        warnings.append("No virtualized VM_ENTER entrypoints discovered for bytecode decompilation.")

    # Stage 6: Context Snapshot Scripts (Frida & WinDbg), Top-5 Native Deobfuscated Disasm & Diagnostics
    _emit(91, "Stage 6/7: Generating Frida/WinDbg scripts, AI_CONTEXT.md, diagnostics.json & SUMMARY.md...")
    t_snap = time.monotonic()
    try:
        frida_rep = emulate.generate_snapshot_script(
            p_pe,
            image_path=eff_image_path,
            top_triage_k=min(3, max(1, int(decompile_top_k))),
            backend="frida",
            ctx=ctx,
        )
        frida_p = dst_dir / "capture_context.js"
        frida_p.write_text(frida_rep["script"], encoding="utf-8")
        artifacts["frida_capture_script"] = str(frida_p)

        wdbg_rep = emulate.generate_snapshot_script(
            p_pe,
            image_path=eff_image_path,
            top_triage_k=min(3, max(1, int(decompile_top_k))),
            backend="windbg",
            ctx=ctx,
        )
        wdbg_p = dst_dir / "capture_context.wds"
        wdbg_p.write_text(wdbg_rep["script"], encoding="utf-8")
        artifacts["windbg_capture_script"] = str(wdbg_p)
    except Exception as exc:
        warnings.append(f"snapshot-script stage warning: {type(exc).__name__}: {exc}")
    stage_timings_sec["snapshot_script_sec"] = round(time.monotonic() - t_snap, 3)

    # Disassemble Top 5 triaged native/hybrid business functions & emit `AI_CONTEXT.md`
    t_ai = time.monotonic()
    ai_context_path = dst_dir / "AI_CONTEXT.md"
    top_disasms: list[tuple[dict[str, Any], dict[str, Any]]] = []
    try:
        shared_auth = namer.SymbolAuthority.from_lab_dir(
            eff_lab_dir if eff_lab_dir is not None else sample.path.parent,
            arch=sample.arch,
            host_name=sample.path.name,
        )
        shared_auth.add_search_dir(sample.path.parent, high_priority=True)
        if eff_image_path is not None and (Path(eff_image_path).parent / "modules.json").is_file():
            shared_auth._load_modules_json(Path(eff_image_path).parent / "modules.json")
        for fn_item in ((triage_rep or {}).get("ranked_functions") or [])[:5]:
            try:
                d_rep = native_disasm.disasm_native_function(
                    p_pe,
                    fn_item["function_rva"],
                    image_path=eff_image_path,
                    lab_dir=eff_lab_dir,
                    max_insns=650,
                    ctx=ctx,
                    authority=shared_auth,
                )
                top_disasms.append((fn_item, d_rep))
            except Exception:
                pass
        ai_md = _render_ai_context_markdown(
            sample=sample,
            effective_base=ctx.effective_base,
            mech_rep=mech_rep,
            triage_rep=triage_rep,
            decomp_rep=decomp_rep,
            top_disasms=top_disasms,
        )
        ai_context_path.write_text(ai_md, encoding="utf-8")
        artifacts["ai_context_markdown"] = str(ai_context_path)
    except Exception as exc:
        warnings.append(f"ai-context stage warning: {type(exc).__name__}: {exc}")
    stage_timings_sec["ai_context_sec"] = round(time.monotonic() - t_ai, 3)

    diag_rep: dict[str, Any] | None = None
    try:
        stage_timings_sec["total_sec"] = round(time.monotonic() - t0, 3)
        diag_rep = diagnostics.build_diagnostics_report(
            p_pe,
            image_path=eff_image_path,
            lab_dir=eff_lab_dir,
            minidump_path=eff_minidump_path,
            ctx=ctx,
            mech_rep=mech_rep,
            decomp_rep=decomp_rep,
            stage_timings_sec=stage_timings_sec,
            warnings=warnings,
        )
        diag_path = dst_dir / "diagnostics.json"
        diag_path.write_text(json.dumps(diag_rep, indent=2), encoding="utf-8")
        artifacts["diagnostics_json"] = str(diag_path)
    except Exception as exc:
        warnings.append(f"diagnostics stage warning: {type(exc).__name__}: {exc}")

    # Stage 7: Executive Summary Markdown & JSON Index
    summary_path = dst_dir / "SUMMARY.md"
    report_path = dst_dir / "auto_report.json"
    artifacts["summary_markdown"] = str(summary_path)
    artifacts["auto_report_json"] = str(report_path)

    elapsed = round(time.monotonic() - t0, 3)
    stage_timings_sec["total_sec"] = elapsed
    status_final = "completed_with_warnings" if warnings else "completed"
    md_text = _render_summary_markdown(
        status=status_final,
        sample=sample,
        fp=fp,
        image_source=image_source,
        effective_base=ctx.effective_base,
        ctx_res=ctx.result,
        dump_rep=dump_rep,
        mech_rep=mech_rep,
        diff_rep=diff_rep,
        triage_rep=triage_rep,
        corr_rep=corr_rep,
        decomp_rep=decomp_rep,
        artifacts=artifacts,
        warnings=warnings,
        elapsed_sec=elapsed,
        diag_rep=diag_rep,
    )
    summary_path.write_text(md_text, encoding="utf-8")

    full_report: dict[str, Any] = {
        "status": status_final,
        "sample": str(p_pe),
        "arch": sample.arch.value,
        "effective_image_base": f"0x{ctx.effective_base:X}",
        "image_source": image_source,
        "is_vmp": fp.is_vmp,
        "confidence": fp.confidence,
        "signals": fp.signals,
        "out_dir": str(dst_dir),
        "summary_markdown_path": str(summary_path),
        "ai_context_markdown_path": artifacts.get("ai_context_markdown"),
        "diagnostics_json_path": artifacts.get("diagnostics_json"),
        "defect_tags": (diag_rep or {}).get("defect_tags", []),
        "stage_timings_sec": stage_timings_sec,
        "decompiled_count": (decomp_rep or {}).get("decompiled_count", 0),
        "devirt_pe_path": artifacts.get("devirt_pe"),
        "decompiled_c_path": artifacts.get("decompiled_c"),
        "ranked_vm_entrypoints": ((triage_rep or {}).get("ranked_vm_entries") or [])[:5],
        "new_runtime_strings_count": len((diff_rep or {}).get("new_runtime_strings") or []),
        "new_runtime_guids_count": len((diff_rep or {}).get("new_runtime_guids") or []),
        "artifacts": artifacts,
        "warnings": warnings,
        "elapsed_sec": elapsed,
    }
    report_path.write_text(json.dumps(full_report, indent=2), encoding="utf-8")
    return full_report
