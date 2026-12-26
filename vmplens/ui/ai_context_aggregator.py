"""Multi-source analysis context aggregator for VMPLens built-in AI Assistant (v1.8).

Combines live UI session results (PE inspect, M2-M10 mechanisms, triage, cached native
deobfuscated disassemblies, xrefs, runtime diff, decompiled Pseudo-C, diagnostics) with
on-disk ``vmplens auto`` artefacts (``AI_CONTEXT.md``, ``SUMMARY.md``, ``triage.json``,
``diff.json``, ``decompiled_top.c``, ``diagnostics.json``) into a structured, budget-aware
Markdown dossier ready to inject into DeepSeek / Gemini / OpenAI-compatible prompts.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


ALL_CONTEXT_SECTIONS: tuple[str, ...] = (
    "ai_context",
    "overview",
    "project_targets",
    "project_notes",
    "mechanisms",
    "triage",
    "native_disasm",
    "xrefs",
    "vmt",
    "diff",
    "correlate",
    "decompile",
    "diagnostics",
)

# In reference-first (progressive disclosure) mode, only ultra-compact, always-relevant
# anchors stay inline by default; heavy analysis datasets become 1-line on-demand pointers.
DEFAULT_INLINE_SOURCES_IN_REF_MODE: frozenset[str] = frozenset({
    "overview",
    "project_targets",
    "project_notes",
    "native_disasm",
})


def resolve_effective_source_modes(
    context_mode: str = "inline",
    source_modes: dict[str, str] | None = None,
) -> dict[str, str]:
    """Compute effective ``'inline'`` vs ``'reference'`` mode for every context source."""
    mode = "reference" if str(context_mode or "").strip().lower() == "reference" else "inline"
    overrides = source_modes if isinstance(source_modes, dict) else {}
    out: dict[str, str] = {}
    for k in (*ALL_CONTEXT_SECTIONS, "explored_functions"):
        ov = str(overrides.get(k) or "").strip().lower()
        if ov in ("inline", "reference"):
            out[k] = ov
        elif mode == "reference":
            out[k] = "inline" if k in DEFAULT_INLINE_SOURCES_IN_REF_MODE else "reference"
        else:
            out[k] = "inline"
    return out

_ARTIFACT_FILENAMES = (
    "AI_CONTEXT.md",
    "SUMMARY.md",
    "triage.json",
    "diff.json",
    "decompiled_top.c",
    "diagnostics.json",
    "mechanisms.json",
)


def _has_any_artifact(d: Path) -> bool:
    if not d.is_dir():
        return False
    return any((d / nm).is_file() for nm in _ARTIFACT_FILENAMES)


def discover_artifact_dir(
    pe_path: str | None = None,
    image_path: str | None = None,
    explicit_out_dir: str | None = None,
) -> Path | None:
    """Locate the freshest existing ``vmplens auto`` output directory for ``pe_path``."""
    candidates: list[Path] = []

    if explicit_out_dir:
        p_exp = Path(explicit_out_dir).expanduser()
        if p_exp.is_file():
            p_exp = p_exp.parent
        candidates.append(p_exp)

    if image_path:
        p_img = Path(image_path).expanduser()
        candidates.append(p_img.parent)
        if p_img.parent.name.lower() == "dump":
            candidates.append(p_img.parent.parent)

    stem = Path(pe_path).stem if pe_path else ""
    if pe_path:
        p_pe = Path(pe_path).expanduser()
        candidates.append(p_pe.parent / f"vmplens_out_{stem}")
        candidates.append(Path.cwd() / f"vmplens_out_{stem}")
        candidates.append(Path.home() / f"vmplens_out_{stem}")

    # Direct hits first (prefer explicit_out_dir when supplied)
    for idx, cand in enumerate(candidates):
        try:
            if _has_any_artifact(cand):
                if idx == 0 and explicit_out_dir:
                    return cand.resolve()
                # Keep checking if a newer sibling `vmplens_out_<stem>*` exists when not explicit
                break
        except OSError:
            continue

    # Also check sibling folders matching `vmplens_out_<stem>*` sorted by newest AI_CONTEXT.md / triage.json
    scored: list[tuple[float, Path]] = []
    seen_resolved: set[str] = set()

    def _consider(d: Path) -> None:
        try:
            if not d.is_dir():
                return
            rp = d.resolve()
            key = str(rp).lower()
            if key in seen_resolved:
                return
            seen_resolved.add(key)
            if not _has_any_artifact(rp):
                return
            # Score by presence of AI_CONTEXT.md (+bonus) and latest artifact mtime
            mtimes = [
                (rp / nm).stat().st_mtime
                for nm in _ARTIFACT_FILENAMES
                if (rp / nm).is_file()
            ]
            has_ai = 1e12 if (rp / "AI_CONTEXT.md").is_file() else 0.0
            scored.append((has_ai + max(mtimes, default=0.0), rp))
        except OSError:
            pass

    for cand in candidates:
        _consider(cand)

    if stem:
        scan_roots: list[Path] = [Path.cwd(), Path.home()]
        if pe_path:
            scan_roots.insert(0, Path(pe_path).expanduser().parent)
        if image_path:
            p_img_parent = Path(image_path).expanduser().parent
            scan_roots.insert(0, p_img_parent.parent)
            if p_img_parent.parent.parent.is_dir():
                scan_roots.append(p_img_parent.parent.parent)
        prefix_low = f"vmplens_out_{stem}".lower()
        visited_roots: set[str] = set()
        for root in scan_roots:
            try:
                if not root.is_dir():
                    continue
                rk = str(root.resolve()).lower()
                if rk in visited_roots:
                    continue
                visited_roots.add(rk)
                for child in root.iterdir():
                    if child.is_dir() and child.name.lower().startswith(prefix_low):
                        _consider(child)
            except OSError:
                continue

    if not scored:
        return None
    scored.sort(key=lambda item: item[0], reverse=True)
    return scored[0][1]


def _read_text_safe(p: Path, max_bytes: int = 128_000) -> str:
    try:
        if not p.is_file():
            return ""
        raw = p.read_bytes()[:max_bytes]
        return raw.decode("utf-8", errors="replace").strip()
    except OSError:
        return ""


def _read_json_safe(p: Path) -> dict[str, Any] | None:
    try:
        if not p.is_file():
            return None
        obj = json.loads(p.read_text(encoding="utf-8", errors="replace"))
        return obj if isinstance(obj, dict) else None
    except Exception:
        return None


def _clip(text: str, limit: int, note: str = "truncated") -> str:
    if len(text) <= limit:
        return text
    return text[: max(120, limit - 64)].rstrip() + f"\n... ({note}, {len(text) - limit} chars omitted)"


def _format_overview_section(pe_path: str | None, image_path: str | None, inspect_data: dict[str, Any] | None) -> str:
    lines = ["## Target Binary Overview"]
    if inspect_data and isinstance(inspect_data.get("pe"), dict):
        pe = inspect_data["pe"]
        fp = inspect_data.get("fingerprint") or {}
        rt = inspect_data.get("runtime_image") or {}
        prof = inspect_data.get("vmp_profile_preview") or fp.get("profile_preview") or {}
        sz = pe.get("file_size_bytes") if pe.get("file_size_bytes") is not None else pe.get("size_bytes", 0)
        img_base = pe.get("disk_image_base") or pe.get("image_base") or "?"
        ep = pe.get("entry_point_rva") or pe.get("entry_point") or "?"
        lines.append(
            f"- **File**: `{pe.get('path') or pe_path or '(unknown)'}` "
            f"({pe.get('arch', '?')}, {int(sz or 0):,} B, DiskBase=`{img_base}`, EP=`{ep}`, Subsystem=`{pe.get('subsystem') or '?'}`)"
        )
        lines.append(
            f"- **VMP Fingerprint**: `is_vmp={fp.get('is_vmp')}` (confidence=`{fp.get('confidence')}`), "
            f"profile=`{prof.get('display_name') or prof.get('generation') or 'unknown'}`, "
            f"needs_runtime_dump=`{fp.get('needs_runtime_dump')}`"
        )
        if rt.get("bound"):
            lines.append(
                f"- **Bound Runtime Image**: `{rt.get('path')}` "
                f"(effective_base=`{rt.get('effective_image_base')}`, lab_dir=`{rt.get('lab_dir') or '-'}`)"
            )
        secs = inspect_data.get("sections") or []
        if secs:
            sec_s = ", ".join(
                f"{s.get('name')}({s.get('rva') or s.get('va')}, raw={s.get('rawsize') or s.get('raw_size')}, ent={s.get('sampled_entropy') if s.get('sampled_entropy') is not None else s.get('entropy')})"
                for s in secs[:12]
            )
            lines.append(f"- **Sections**: {sec_s}")
    else:
        lines.append(f"- **PE Path**: `{pe_path or '(not loaded)'}`")
        if image_path:
            lines.append(f"- **Runtime Image**: `{image_path}`")
    return "\n".join(lines)


def _format_mechanisms_section(mech: dict[str, Any]) -> str:
    vp = mech.get("vmp_profile") or {}
    m2 = mech.get("M2_vm_architecture") or {}
    m3 = mech.get("M3_bytecode_direction") or {}
    m7 = mech.get("M7_context_frames") or {}
    m8 = mech.get("M8_crc32_integrity") or {}
    m9 = mech.get("M9_syscall_and_heavens_gate") or mech.get("M9_anti_debug_syscalls") or {}
    return "\n".join([
        "## VM Architecture & Protection Mechanisms (M2-M10)",
        f"- **Profile**: `{vp.get('generation')}` (`{vp.get('display_name')}`)",
        f"- **M2**: `{m2.get('dominant_type')}` (vtClassic={m2.get('vtClassic_count', 0)}, vtAdvanced={m2.get('vtAdvanced_count', 0)}, vtTableRel={m2.get('vtTableRel_count', 0)})",
        f"- **M3 Direction**: backward={m3.get('backward_pre_decrement_count', 0)}, forward={m3.get('forward_post_increment_count', 0)}",
        f"- **M7 VM Hubs**: `{m7.get('vm_enter_count', 0)}` hubs, `{m7.get('total_virtualized_callsites', 0)}` virtualized callsites",
        f"- **M8/M9**: crc32_loops={m8.get('count', 0)}, anti_debug={m8.get('anti_debug_count', 0)}, syscalls={m9.get('syscall_count', 0)}, heavens_gate_0x33={m9.get('heavens_gate_0x33_count', 0)}",
    ])


def _format_triage_section(tri: dict[str, Any]) -> str:
    s = tri.get("summary") or {}
    lines = [
        "## Business-Logic Semantic Triage",
        f"- Scored `{s.get('scored_business_functions', 0)}/{s.get('discovered_functions', 0)}` functions | "
        f"`VM_SANDWICH={s.get('vm_sandwich_gates', 0)}`, `VMT_GATE={s.get('conditional_vmt_gates', 0)}`, "
        f"GS cookies demoted=`{s.get('security_cookie_vm_entries_demoted', 0)}`",
        "",
        "### Top Native / Hybrid Candidate Functions",
        "| RVA | Score | Domains | Patterns | Top APIs | Strings |",
        "|---|---|---|---|---|---|",
    ]
    for fn in (tri.get("ranked_functions") or [])[:15]:
        doms = ",".join(fn.get("domains") or []) or "-"
        pats = ",".join((fn.get("patterns") or [])[:3]) or "-"
        apis = ", ".join(a.get("api", "") for a in (fn.get("top_apis") or [])[:3]) or "-"
        strs = ", ".join(
            str(st).replace("|", "\\|").replace("\n", " ")[:28]
            for st in (fn.get("matched_strings") or [])[:3]
        ) or "-"
        lines.append(
            f"| `{fn.get('function_rva')}` | `{float(fn.get('triage_score', 0)):.1f}` | `{doms}` | `{pats}` | `{apis[:72]}` | `{strs}` |"
        )

    vms = [v for v in (tri.get("ranked_vm_entries") or []) if v.get("tag") != "MSVC_GS_COOKIE"]
    if vms:
        lines += [
            "",
            "### Top Real Virtualized Functions (VM_ENTER)",
            "| Callsite | VM Hub | Pushed Key | Caller / VMT Link | Score |",
            "|---|---|---|---|---|",
        ]
        for v in vms[:10]:
            caller_s = v.get("caller_function") or "-"
            if v.get("caller_label"):
                caller_s = f"{caller_s} ({v['caller_label']})"
            lines.append(
                f"| `{v.get('callsite_rva')}` | `{v.get('vm_enter_rva')}` | `{v.get('pushed_key')}` | `{caller_s}` | `{float(v.get('triage_score', 0)):.1f}` |"
            )

    unref = tri.get("unreferenced_high_signal_strings") or []
    if unref:
        lines += ["", "### Pure-VM / Unreferenced High-Signal Strings (0 native .text xrefs)"]
        for u in unref[:18]:
            lines.append(f"- `{u.get('string_rva')}` ({u.get('section')}, {u.get('encoding')}): `{u.get('value')}`")

    hooks = tri.get("recommended_external_hooks") or []
    if hooks:
        lines += ["", "### Recommended External DLL Hooks"]
        for hk in hooks[:10]:
            callers = ", ".join(hk.get("sample_callers") or [])
            lines.append(f"- `{hk.get('api')}` [{hk.get('domain')}] (df={hk.get('distinct_caller_functions')}, callers: {callers})")

    return "\n".join(lines)


def _format_project_targets_section(
    targets: list[dict[str, Any]],
    *,
    active_target_id: str = "",
    project_id: str = "",
    active_module_profile: dict[str, Any] | None = None,
) -> str:
    """Render a compact multi-module table for projects containing drivers, DLLs, companion EXEs, or attachments."""
    if not targets:
        return ""
    lines = [
        "## Project Targets & Dependencies (Multi-Module)",
        "| Target | Role | Kind / Arch | Path | Highlights & Saved Snapshots |",
        "|---|---|---|---|---|",
    ]
    for t in targets[:24]:
        lbl = str(t.get("label") or Path(str(t.get("file_path") or "")).name or "module").replace("|", "/")
        is_act = bool(active_target_id and t.get("id") == active_target_id)
        if t.get("is_primary"):
            lbl_s = f"**★ {lbl}**" + (" (active)" if is_act else "")
        else:
            lbl_s = (f"**{lbl}** (active)" if is_act else f"`{lbl}`")
        role_s = str(t.get("role") or "dll")
        kind_s = f"{t.get('pe_kind') or 'PE'}/{t.get('arch') or '-'}" if role_s != "attachment" else "FILE"
        fp = str(t.get("file_path") or "").replace("|", "/")
        ds = t.get("driver_summary") if isinstance(t.get("driver_summary"), dict) else {}
        hi_parts: list[str] = []
        if ds.get("is_attachment"):
            if ds.get("summary_line"):
                hi_parts.append(str(ds["summary_line"]))
        elif ds.get("is_kernel_driver"):
            fw_s = str(ds.get("driver_framework") or "WDM")
            hi_parts.append(fw_s)
            syms_d = ds.get("symbolic_links") or ds.get("device_names") or []
            if syms_d:
                hi_parts.append(str(syms_d[0]))
            m_ioctls = ds.get("matched_ioctls") or []
            if m_ioctls:
                hi_parts.append(f"匹配IOCTL×{len(m_ioctls)} ({', '.join(str(x) for x in m_ioctls[:4])})")
        elif ds:
            exp_c = int(ds.get("exports_count") or 0)
            imp_c = int(ds.get("imports_dll_count") or 0)
            if exp_c or imp_c:
                hi_parts.append(f"{exp_c}导出/{imp_c}导入DLL")
            m_ioctls = ds.get("matched_ioctls") or []
            if m_ioctls:
                hi_parts.append(f"IOCTL×{len(m_ioctls)}")
            if ds.get("analysis_status") == "metadata_only_needs_dump" or (
                ds.get("needs_runtime_dump") and not t.get("image_path") and role_s != "driver"
            ):
                hi_parts.append("⚠ VMP零落盘(需绑Dump)")
        if not hi_parts:
            if ds.get("summary_line"):
                hi_parts.append(str(ds["summary_line"]))
            elif t.get("vmp_summary"):
                hi_parts.append(str(t["vmp_summary"]))
        if t.get("notes"):
            hi_parts.append(f"note: {str(t['notes'])[:60]}")
        skinds = [str(k) for k in (t.get("snapshot_kinds") or [])]
        if skinds:
            hi_parts.append(f"snaps: `{','.join(skinds)}`")
        hi_txt = " · ".join(hi_parts).replace("|", "/") or "-"
        lines.append(f"| {lbl_s} | `{role_s}` | `{kind_s}` | `{fp}` | {hi_txt} |")

    if isinstance(active_module_profile, dict) and active_module_profile.get("is_kernel_driver"):
        devs = ", ".join(f"`{d}`" for d in (active_module_profile.get("device_names") or [])[:4])
        syms = ", ".join(f"`{s}`" for s in (active_module_profile.get("symbolic_links") or [])[:4])
        mio = active_module_profile.get("matched_ioctls") or []
        lines.append("")
        lines.append(
            f"- **Active Driver Profile**: `{active_module_profile.get('file_name')}` "
            f"({active_module_profile.get('driver_framework')}, DriverEntry=`{active_module_profile.get('driver_entry_rva')}`)"
            + (f", Devices={devs}" if devs else "")
            + (f", Symlinks={syms}" if syms else "")
        )
        if mio:
            m_str = ", ".join(
                f"`{m.get('code')}`@{(m.get('refs') or [{}])[0].get('rva', '?')}"
                for m in mio[:8]
            )
            lines.append(f"- **Primary↔Driver Matched IOCTLs**: {m_str}")

    if project_id:
        lines.append(
            f"- *Cross-module MCP*: pass any target's `Path` to `vmp_inspect_driver` / `vmp_disasm_function` / `vmp_xrefs`, "
            f'or query per-module snapshots via `vmp_query_snapshot(project_id="{project_id}", target_id="<Target>", kind="...")`.'
        )
    return "\n".join(lines)


def _format_project_notes_section(notes_md: str, bookmarks: list[dict[str, Any]]) -> str:
    lines: list[str] = ["## Analyst Project Notes & Key Address Bookmarks"]
    clean_notes = str(notes_md or "").strip()
    if clean_notes:
        lines.append("### Saved Notes")
        lines.append(clean_notes)
    clean_bm = [b for b in (bookmarks or []) if isinstance(b, dict) and str(b.get("rva") or "").strip()]
    if clean_bm:
        lines += [
            "### Key Address Bookmarks",
            "| RVA | Label | Note |",
            "|---|---|---|",
        ]
        for b in clean_bm[:40]:
            rva = str(b.get("rva") or "").replace("|", "\\|")
            lbl = str(b.get("label") or "").replace("|", "\\|")
            nt = str(b.get("note") or "-").replace("|", "\\|").replace("\n", " ")[:120]
            lines.append(f"| `{rva}` | `{lbl}` | {nt} |")
    return "\n".join(lines) if len(lines) > 1 else ""


def _format_explored_functions_section(explored_items: list[dict[str, Any]]) -> str:
    if not explored_items:
        return ""
    lines = [
        "## Previously Explored Functions in This Chat Session",
        "> 以下函数已在本对话的前序轮次中反汇编或批量鸟瞰过；若无需查看更多指令分页，请直接复用已有结论，避免重复调用 `disasm_native`。",
    ]
    for item in explored_items[:24]:
        rva = str(item.get("function_rva") or "").strip()
        if not rva:
            continue
        lbl = str(item.get("label") or "").strip()
        outline = [str(x).replace("\r", " ").replace("\n", " ")[:60] for x in (item.get("outline") or [])[:5]]
        strs = [str(x).replace("\r", " ").replace("\n", " ")[:40] for x in (item.get("strings") or [])[:3]]
        parts = [f"`{rva}`" + (f" (`{lbl}`)" if lbl else "")]
        if outline:
            parts.append("flow: " + " -> ".join(outline))
        if strs:
            parts.append("strings: " + ", ".join(f"`{s}`" for s in strs))
        lines.append("- " + " | ".join(parts))
    return "\n".join(lines) if len(lines) > 2 else ""


def _format_disasm_section(disasm_items: list[dict[str, Any]], max_per_fn: int = 3800) -> str:
    if not disasm_items:
        return ""
    lines = ["## Inspected Deobfuscated Native Functions (Stubs Penetrated, Fake 0xC3 Skipped)"]
    for item in disasm_items[:6]:
        rva = item.get("function_rva") or "?"
        lbl = item.get("label") or ""
        outline = item.get("execution_outline") or []
        asm = str(item.get("annotated_asm") or "")
        lines.append(f"\n### `{rva}` (`{lbl}`)")
        lines.append(
            f"- Blocks=`{item.get('blocks_recovered', 0)}`, Insns=`{item.get('instructions_decoded', 0)}`, "
            f"Stubs=`{item.get('stubs_penetrated', 0)}`, FakeTrailersSkipped=`{item.get('fake_trailers_skipped', 0)}`"
        )
        if outline:
            clean_ol = [str(x).replace("\r", " ").replace("\n", " ") for x in outline[:18]]
            lines.append("- **Outline**: " + " -> ".join(clean_ol))
        if asm:
            lines += ["```asm", _clip(asm, max_per_fn, "disasm trimmed"), "```"]
    return "\n".join(lines)


def _is_boilerplate_api(api_name: str) -> bool:
    low = api_name.lower()
    return (
        "[~cstring_release]" in low
        or "__security_check_cookie" in low
        or "vcruntime" in low
        or low.endswith("!memset")
        or low.endswith("!memcpy")
        or low.endswith("!free")
    )


def _format_xrefs_section(xr: dict[str, Any]) -> str:
    s = xr.get("summary") or {}
    q_txt = str(xr.get("_ui_query") or xr.get("query") or "").strip()
    header_suffix = f" (query=`{q_txt}`)" if q_txt else ""
    lines = [
        f"## Cross-References Summary (Tab 4){header_suffix}",
        f"- Functions=`{s.get('discovered_code_functions', 0)}`, APIs=`{s.get('total_unique_apis', 0)}` "
        f"({s.get('total_api_callsites', 0)} callsites), Strings=`{s.get('total_string_xrefs', 0)}`, "
        f"IOCTLs=`{s.get('total_ioctl_constants', 0)}`, VM Hubs=`{s.get('total_vm_hubs', 0)}`",
    ]

    # Prioritize non-boilerplate business APIs first
    apis = [a for a in (xr.get("api_xrefs") or []) if isinstance(a, dict)]
    if apis:
        apis_ranked = sorted(
            apis,
            key=lambda a: (1 if _is_boilerplate_api(str(a.get("api") or "")) else 0, -int(a.get("callsite_count") or 0)),
        )
        lines.append("### Key API Cross-References")
        for a in apis_ranked[:22]:
            cs_s = ", ".join(
                f"{c.get('enclosing_function') or c.get('callsite_rva')}"
                for c in (a.get("callsites") or [])[:4]
            )
            lines.append(f"- x{a.get('callsite_count', 0)} `{a.get('api')}` -> [{cs_s}]")

    # Include high-signal String Xrefs (with enclosing function RVAs)
    str_refs = [st for st in (xr.get("string_xrefs") or []) if isinstance(st, dict) and st.get("value")]
    if str_refs:
        str_ranked = sorted(
            str_refs,
            key=lambda st: (-_score_runtime_string(str(st.get("value") or "")), -int(st.get("ref_count") or 0)),
        )
        lines.append("### Key String Cross-References")
        for st in str_ranked[:20]:
            val = str(st.get("value") or "").replace("\r", " ").replace("\n", " ")[:85]
            fns = ", ".join(
                str(r.get("enclosing_function") or r.get("insn_rva") or "?")
                for r in (st.get("refs") or [])[:4]
            )
            lines.append(f"- `{st.get('string_rva')}` `{val}` -> [{fns}]")

    # Include IOCTL / Constant Xrefs
    const_refs = [c for c in (xr.get("constant_xrefs") or []) if isinstance(c, dict)]
    if const_refs:
        lines.append("### Key IOCTL / Constant Cross-References")
        for c in const_refs[:12]:
            fns = ", ".join(
                str(r.get("enclosing_function") or r.get("insn_rva") or "?")
                for r in (c.get("refs") or [])[:4]
            )
            lines.append(f"- `{c.get('value')}` ({c.get('kind') or 'CONST'}, x{c.get('ref_count', 0)}) -> [{fns}]")

    return "\n".join(lines)


def _format_vmt_section(vmt_res: dict[str, Any]) -> str:
    vr = vmt_res.get("vmt") if isinstance(vmt_res.get("vmt"), dict) else vmt_res
    sr = vmt_res.get("stubs") if isinstance(vmt_res.get("stubs"), dict) else {}
    methods = [m for m in (vr.get("methods") or []) if isinstance(m, dict)]
    stubs = [r for r in (sr.get("results") or []) if isinstance(r, dict)]
    td = vr.get("table_diff") if isinstance(vr.get("table_diff"), dict) else None
    mfc_maps = [mp for mp in (vr.get("mfc_message_maps") or []) if isinstance(mp, dict)]
    if not methods and not stubs and not td and not mfc_maps:
        return ""
    lines = [
        "## C++ Polymorphic VMT, MFC Message Maps & M1/M4 Import Stubs (Tab 4)",
        f"- VMT Table=`{vr.get('table_rva') or vmt_res.get('_ui_table_rva') or 'auto'}`, "
        f"Slots=`{vr.get('method_count', len(methods))}`, "
        f"MFC Maps=`{len(mfc_maps)}`, "
        f"Resolved M1/M4 Stubs=`{sr.get('resolved_count', 0)}/{sr.get('total_entries_checked', len(stubs))}`",
    ]
    if td and td.get("ok"):
        lines.append(
            f"- **VMT Inheritance Diff**: base `{td.get('base_table_rva')}` ({td.get('base_entry_count')} slots) vs "
            f"derived `{td.get('derived_table_rva')}` ({td.get('derived_entry_count')} slots) -> "
            f"shared=`{td.get('shared_slot_count')}`, overridden=`{td.get('overridden_count')}`, extended=`{td.get('extended_count')}`"
        )
        for ov in (td.get("overridden_slots") or [])[:12]:
            lines.append(f"  - override `[{ov.get('index')}] {ov.get('slot_offset')}`: `{ov.get('base_rva')}` -> `{ov.get('derived_rva')}`")
    if mfc_maps:
        lines.append("### MFC AFX_MSGMAP Event & Command Routing")
        for mp in mfc_maps[:6]:
            v_s = f", vmt=`{mp.get('associated_vmt_rva')}`" if mp.get("associated_vmt_rva") else ""
            lines.append(f"- Map `{mp.get('msgmap_rva')}` (base=`{mp.get('base_map_or_getter') or '-'}`{v_s}, entries=`{mp.get('entry_count')}`):")
            for ent in (mp.get("entries") or [])[:8]:
                vm_s = f" -> vm=`{ent.get('vm_target_rva')}` key=`{ent.get('pushed_key')}`" if ent.get("vm_target_rva") else ""
                lines.append(
                    f"  - `{ent.get('message_name')}` (`{ent.get('notify_code')}`, id=`{ent.get('control_id_display')}`) "
                    f"-> `{ent.get('handler_rva')}` [`{ent.get('handler_kind')}`]{vm_s}"
                )
    if methods:
        # Prioritize VM_BRIDGE / virtualized slots first
        ranked_m = sorted(
            methods,
            key=lambda m: (0 if "VM" in str(m.get("archetype") or "").upper() else 1, int(m.get("index") or 0)),
        )
        lines.append("### VMT Slots")
        for m in ranked_m[:20]:
            lines.append(
                f"- `[{m.get('index')}] {m.get('slot_offset')}` -> `{m.get('va')}` "
                f"[`{m.get('archetype')}`] {str(m.get('summary') or '')[:90]}"
            )
    if stubs:
        resolved_stubs = [r for r in stubs if r.get("symbol") or r.get("target_va")]
        lines.append("### Resolved Obfuscated Import Stubs")
        for r in (resolved_stubs or stubs)[:20]:
            sym = r.get("symbol") if isinstance(r.get("symbol"), dict) else {}
            sym_s = f"{sym.get('module') or ''}!{sym.get('symbol') or ''}".strip("!") or str(r.get("target_va") or "-")
            lines.append(f"- `{r.get('entry_rva')}` (`{r.get('stub_type')}`) -> `{sym_s}`")
    return "\n".join(lines)


def _format_correlate_section(corr: dict[str, Any]) -> str:
    lcas = [g for g in (corr.get("lca_decision_gates") or []) if isinstance(g, dict)]
    diff_obj = corr.get("differential") if isinstance(corr.get("differential"), dict) else None
    events_cnt = int(corr.get("events_parsed") or 0)
    if not lcas and not diff_obj and events_cnt == 0:
        return ""

    trace_src = str(corr.get("_ui_trace_input") or "").strip()
    trace_tag = f" (`{Path(trace_src).name}`)" if trace_src else ""
    lines = [
        f"## Callstack Convergence & Pass-vs-Fail Divergence (Tab 5 Callstack LCA){trace_tag}",
        f"- Events Parsed=`{events_cnt}`, Trace Session Base=`{corr.get('trace_session_base') or '?'}`, "
        f"Effective Image Base=`{corr.get('effective_image_base') or '?'}`, LCA Candidates=`{len(lcas)}`",
    ]
    if lcas:
        lines.append("### Top LCA Decision Gates (Lowest Common Ancestors)")
        for g in lcas[:10]:
            apis_raw = g.get("distinct_apis_reached")
            if isinstance(apis_raw, list):
                api_cnt = int(g.get("distinct_api_count") or len(apis_raw))
                api_preview = ", ".join(str(x) for x in apis_raw[:5])
            else:
                api_cnt = int(g.get("distinct_api_count") or 0)
                api_preview = str(apis_raw or "")
            vms = g.get("vm_calls_in_function") or []
            vm_tag = f", VM_CALLS={len(vms)}" if vms else ""
            lines.append(
                f"- `{g.get('function_rva')}` (`{g.get('label') or ''}`) — "
                f"APIs={api_cnt}, avg_depth={g.get('avg_callstack_depth')}{vm_tag}"
                + (f" | [{api_preview}]" if api_preview else "")
            )
            divs = g.get("diverging_children") or []
            if divs:
                lines.append("  - branches: " + "; ".join(str(x)[:60] for x in divs[:4]))
    if diff_obj:
        lines.append("### Pass-vs-Fail Differential Trace Analysis")
        lines.append(
            f"- **Last Shared Function (Divergence Gate)**: `{diff_obj.get('last_shared_function')}` "
            f"(primary_events={diff_obj.get('primary_events', 0)}, compare_events={diff_obj.get('compare_events', 0)})"
        )
        if diff_obj.get("only_in_primary_functions"):
            lines.append("- Only in Primary trace: " + ", ".join(f"`{x}`" for x in diff_obj["only_in_primary_functions"][:10]))
        if diff_obj.get("only_in_compare_functions"):
            lines.append("- Only in Compare trace: " + ", ".join(f"`{x}`" for x in diff_obj["only_in_compare_functions"][:10]))
        if diff_obj.get("only_in_primary_apis"):
            lines.append("- APIs only in Primary: " + ", ".join(f"`{x}`" for x in diff_obj["only_in_primary_apis"][:8]))
        if diff_obj.get("only_in_compare_apis"):
            lines.append("- APIs only in Compare: " + ", ".join(f"`{x}`" for x in diff_obj["only_in_compare_apis"][:8]))
    return "\n".join(lines)


_HIGH_SIGNAL_STR_TOKENS = (
    "http://", "https://", "://", "license", "serial", "key", "token", "auth", "login",
    "expire", "lock", "error", "fail", "invalid", "device", "dongle", "usb", "chip",
    "upgrade", "reg", "software\\", "\\\\.\\", ".dll", ".exe", ".sys", "%s", "%d", "type=",
)


def _score_runtime_string(val: str) -> int:
    low = val.lower()
    score = 0
    for tok in _HIGH_SIGNAL_STR_TOKENS:
        if tok in low:
            score += 3
    if 6 <= len(val) <= 90:
        score += 1
    return score


def _format_diff_section(diff_rep: dict[str, Any]) -> str:
    strs = diff_rep.get("new_runtime_strings") or []
    guids = diff_rep.get("new_runtime_guids") or []
    total_cnt = diff_rep.get("total_new_strings_count") or len(strs)
    lines = [
        "## Runtime Memory Diff (Unpacked Strings & GUIDs)",
        f"- Newly materialised strings: `{total_cnt}` | RFC-4122 GUIDs: `{len(guids)}`",
    ]
    if guids:
        lines.append("- **GUIDs**: " + ", ".join(f"`{g.get('guid')}`@{g.get('rva')}" for g in guids[:12]))
    if strs:
        ranked = sorted(strs, key=lambda it: (-_score_runtime_string(str(it.get("value") or "")), str(it.get("rva") or "")))
        lines.append("- **High-Signal Runtime Strings**:")
        for s_it in ranked[:45]:
            val = str(s_it.get("value") or "").replace("\r", " ").replace("\n", " ")[:110]
            lines.append(f"  - `{s_it.get('rva')}` ({s_it.get('section')}, {s_it.get('encoding') or 'str'}): `{val}`")
    return "\n".join(lines)


def _format_decompile_section(decomp_c: str, decomp_obj: dict[str, Any] | None, cap: int = 5000) -> str:
    lines = ["## Decompiled Virtualized Functions (Structured Pseudo-C)"]
    if decomp_obj and isinstance(decomp_obj.get("functions"), list):
        for fn in decomp_obj["functions"][:6]:
            fm = fn.get("function") or {}
            lines.append(
                f"- `{fm.get('name')}` @ callsite `{fm.get('callsite_rva')}` (hub `{fm.get('vm_enter_rva')}`, "
                f"fidelity=`{fm.get('fidelity')}`)"
            )
    body = decomp_c.strip() or str((decomp_obj or {}).get("combined_pseudo_c") or "").strip()
    if body:
        lines += ["```c", _clip(body, cap, "pseudo-C trimmed"), "```"]
    return "\n".join(lines)


def _fmt_kb(n_bytes: int) -> str:
    if n_bytes >= 1024 * 1024:
        return f"{n_bytes / (1024 * 1024):.1f} MB"
    if n_bytes >= 1024:
        return f"{n_bytes / 1024:.1f} KB"
    return f"{n_bytes} B"


def _md_cell(text: str, max_len: int = 160) -> str:
    s = str(text or "").replace("\r", " ").replace("\n", " ").replace("|", "\\|").strip()
    if len(s) <= max_len:
        return s
    clipped = s[: max_len - 1].rstrip()
    # Never leave an unclosed inline-code backtick when truncating a Markdown table cell
    if clipped.count("`") % 2 == 1:
        clipped = clipped[:-1].rstrip() + "`" if len(clipped) > 1 else ""
    return clipped + "…"


def _build_reference_catalog_section(rows: list[tuple[str, str, str, str]], project_id: str | None) -> str:
    if not rows:
        return ""
    pid_note = f"（当前项目 `project_id=\"{project_id}\"`）" if project_id else ""
    lines = [
        "## Available Analysis Artifacts & Snapshots (On-Demand References)",
        f"> 以下重型分析结果采用**按需引用**（未全文塞入首轮提示词以省 Token 并聚焦注意力）{pid_note}。仅当与当前问题直接相关时，优先通过下表推荐工具或文件定向查询：",
        "| Source | Summary | Ref / Path | On-Demand Query |",
        "|---|---|---|---|",
    ]
    for src, summ, loc, hint in rows:
        lines.append(f"| `{src}` | {_md_cell(summ, 190)} | {_md_cell(loc, 140)} | {_md_cell(hint, 240)} |")
    return "\n".join(lines)


def build_aggregated_ai_context(
    *,
    pe_path: str | None = None,
    image_path: str | None = None,
    explicit_out_dir: str | None = None,
    session_data: dict[str, Any] | None = None,
    sections: list[str] | None = None,
    max_chars: int = 32_000,
    context_mode: str = "inline",
    source_modes: dict[str, str] | None = None,
    project_id: str | None = None,
    snapshots_meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Aggregate live UI session state + on-disk ``vmplens auto`` artefacts into a single
    structured Markdown dossier for LLM analysis and Q&A.

    Supports two modes:
      - ``context_mode='reference'`` (Progressive Disclosure / Agent-first): keeps only
        compact anchors inline (PE overview, analyst notes/bookmarks, latest clicked disasm)
        and lists all heavy datasets as 1-line on-demand references queryable via
        ``mcp__vmplens__vmp_query_snapshot`` or direct file/bash tools.
      - ``context_mode='inline'``: embeds compact summaries for every checked source using
        two-pass reserved-floor budget allocation.
    """
    sess = session_data if isinstance(session_data, dict) else {}
    req_secs = [s for s in (sections or list(ALL_CONTEXT_SECTIONS)) if s in ALL_CONTEXT_SECTIONS]
    if not req_secs:
        req_secs = list(ALL_CONTEXT_SECTIONS)
    budget = max(4000, min(160_000, int(max_chars or 32_000)))
    norm_mode = "reference" if str(context_mode or "").strip().lower() == "reference" else "inline"
    eff_modes = resolve_effective_source_modes(norm_mode, source_modes)
    pid_s = str(project_id or sess.get("project_id") or "").strip()
    snap_meta = snapshots_meta if isinstance(snapshots_meta, dict) else {}

    art_dir = discover_artifact_dir(
        pe_path=pe_path,
        image_path=image_path,
        explicit_out_dir=explicit_out_dir or sess.get("auto_out_dir"),
    )

    # Resolve each data source: prefer live session object, fall back to disk artifact
    ai_ctx_md = str(sess.get("ai_context_markdown") or "").strip()
    if not ai_ctx_md and art_dir is not None:
        ai_ctx_md = _read_text_safe(art_dir / "AI_CONTEXT.md", max_bytes=48_000)

    summary_md = str(sess.get("summary_markdown") or "").strip()
    if not summary_md and art_dir is not None:
        summary_md = _read_text_safe(art_dir / "SUMMARY.md", max_bytes=32_000)

    inspect_data = sess.get("inspect") if isinstance(sess.get("inspect"), dict) else None
    mech_data = sess.get("mechanisms") if isinstance(sess.get("mechanisms"), dict) else None
    if mech_data is None and art_dir is not None:
        mech_data = _read_json_safe(art_dir / "mechanisms.json")

    triage_data = sess.get("triage") if isinstance(sess.get("triage"), dict) else None
    if triage_data is None and art_dir is not None:
        triage_data = _read_json_safe(art_dir / "triage.json")

    xrefs_data = sess.get("xrefs") if isinstance(sess.get("xrefs"), dict) else None
    vmt_data = sess.get("vmt") if isinstance(sess.get("vmt"), dict) else None

    diff_data = sess.get("diff") if isinstance(sess.get("diff"), dict) else None
    if diff_data is None and art_dir is not None:
        diff_data = _read_json_safe(art_dir / "diff.json")

    correlate_data = sess.get("correlate") if isinstance(sess.get("correlate"), dict) else None

    decomp_data = sess.get("decompile") if isinstance(sess.get("decompile"), dict) else None
    decomp_c = str(sess.get("pseudo_c") or "").strip()
    if not decomp_c and art_dir is not None:
        decomp_c = _read_text_safe(art_dir / "decompiled_top.c", max_bytes=48_000)

    diag_data = sess.get("diagnostics") if isinstance(sess.get("diagnostics"), dict) else None
    if diag_data is None and art_dir is not None:
        diag_data = _read_json_safe(art_dir / "diagnostics.json")

    disasm_list = [
        d for d in (sess.get("disasm_history") or [])
        if isinstance(d, dict) and (d.get("annotated_asm") or d.get("execution_outline"))
    ]
    explored_list = [
        f for f in (sess.get("explored_functions") or [])
        if isinstance(f, dict) and f.get("function_rva")
    ]
    notes_md = str(sess.get("notes_markdown") or "").strip()
    bookmarks_list = [
        b for b in (sess.get("bookmarks") or [])
        if isinstance(b, dict) and str(b.get("rva") or "").strip()
    ]
    proj_targets = [
        t for t in (sess.get("project_targets") or [])
        if isinstance(t, dict) and t.get("file_path")
    ]
    active_tid = str(sess.get("active_target_id") or "")
    mod_profile = sess.get("module_profile") if isinstance(sess.get("module_profile"), dict) else None
    has_multi_targets = len(proj_targets) > 1 or bool(mod_profile and mod_profile.get("is_kernel_driver"))

    available_sources: dict[str, bool] = {
        "ai_context": bool(ai_ctx_md or summary_md),
        "overview": bool(pe_path or inspect_data),
        "project_targets": has_multi_targets,
        "project_notes": bool(notes_md or bookmarks_list),
        "mechanisms": bool(mech_data),
        "triage": bool(triage_data),
        "native_disasm": bool(disasm_list),
        "explored_functions": bool(explored_list),
        "xrefs": bool(xrefs_data),
        "vmt": bool(
            vmt_data
            and (
                (vmt_data.get("vmt") or {}).get("methods")
                or (vmt_data.get("vmt") or {}).get("mfc_message_maps")
                or (vmt_data.get("vmt") or {}).get("table_diff")
                or (vmt_data.get("stubs") or {}).get("results")
                or vmt_data.get("methods")
                or vmt_data.get("mfc_message_maps")
            )
        ),
        "diff": bool(diff_data),
        "correlate": bool(correlate_data and (correlate_data.get("lca_decision_gates") or correlate_data.get("differential") or correlate_data.get("events_parsed"))),
        "decompile": bool(decomp_c or decomp_data),
        "diagnostics": bool(diag_data and diag_data.get("markdown_digest")),
    }

    chunks: list[tuple[str, str]] = []
    ref_rows: list[tuple[str, str, str, str]] = []
    referenced_sources: list[str] = []

    def _snap_call(kind: str, extra: str = "") -> str:
        if pid_s:
            return f'`vmp_query_snapshot(project_id="{pid_s}", kind="{kind}"{extra})`'
        return f"`vmp_query_snapshot(kind=\"{kind}\"{extra})`"

    def _disk_path_str(filename: str) -> str:
        if art_dir is not None and (art_dir / filename).is_file():
            return str((art_dir / filename).resolve())
        return ""

    def _add_ref(src: str, summ: str, loc: str, hint: str, *, track_key: str | None = None) -> None:
        ref_rows.append((src, summ, loc, hint))
        tk = track_key or src
        if tk not in referenced_sources:
            referenced_sources.append(tk)

    # 1. Overview
    if "overview" in req_secs and available_sources["overview"]:
        if eff_modes["overview"] == "inline":
            chunks.append(("overview", _format_overview_section(pe_path, image_path, inspect_data)))
        else:
            _add_ref(
                "overview",
                f"PE=`{Path(pe_path).name if pe_path else '?'}`",
                f"`{pe_path or '-'}`",
                "`vmp_detect` / `read_file`",
            )

    # 1b. Multi-module project targets & kernel drivers (compact table; omitted on single-PE projects)
    if "project_targets" in req_secs and has_multi_targets:
        if eff_modes["project_targets"] == "inline":
            chunks.append((
                "project_targets",
                _clip(
                    _format_project_targets_section(
                        proj_targets,
                        active_target_id=active_tid,
                        project_id=pid_s,
                        active_module_profile=mod_profile,
                    ),
                    min(3200, int(budget * 0.25)),
                    "project targets trimmed",
                ),
            ))
        else:
            sec_names = ", ".join(str(t.get("label") or "") for t in proj_targets if not t.get("is_primary"))[:120]
            _add_ref(
                "project_targets",
                f"{len(proj_targets)} 个工程模块 ({sec_names})",
                f"`snapshot://{pid_s}/targets`" if pid_s else "workspace",
                _snap_call("targets"),
            )
        for t in proj_targets:
            if t.get("is_primary"):
                continue
            sks = [str(k) for k in (t.get("snapshot_kinds") or [])]
            if sks and pid_s:
                t_lbl = str(t.get("label") or t.get("id"))
                ds = t.get("driver_summary") if isinstance(t.get("driver_summary"), dict) else {}
                t_smeta = t.get("snapshots_meta") if isinstance(t.get("snapshots_meta"), dict) else {}
                is_meta_only = (
                    ds.get("analysis_status") == "metadata_only_needs_dump"
                    or (
                        bool(ds.get("needs_runtime_dump"))
                        and not t.get("image_path")
                        and str(t.get("role") or "") != "driver"
                        and not ds.get("xrefs_apis")
                        and not ds.get("triage_total")
                    )
                )
                # Build compact, non-redundant snapshot summary (avoids duplicating Project Targets summary_line)
                snap_bits: list[str] = []
                if is_meta_only:
                    exp_c = int(ds.get("exports_count") or 0)
                    imp_c = int(ds.get("imports_dll_count") or 0)
                    snap_bits.append(f"仅元信息(VMP零落盘): {exp_c}导出/{imp_c}导入DLL")
                for sk in ("xrefs", "triage", "mechanisms", "vmt", "diff", "correlate", "module_profile"):
                    if sk not in sks:
                        continue
                    sm_txt = str((t_smeta.get(sk) or {}).get("summary") or "").strip()
                    if sk == "module_profile":
                        if not snap_bits:
                            snap_bits.append(sm_txt[:90] if sm_txt else "module_profile")
                        elif ds.get("matched_ioctls"):
                            mio_l = ds.get("matched_ioctls") or []
                            snap_bits.append(f"IOCTL×{len(mio_l)}")
                    elif sk == "mechanisms":
                        if sm_txt:
                            snap_bits.append(f"VMP({sm_txt[:42]})")
                        else:
                            snap_bits.append("mechanisms")
                    else:
                        snap_bits.append(f"{sk}({sm_txt})" if sm_txt else sk)
                kinds_hint = "|".join(sks[:5])
                if not is_meta_only and "xrefs" in sks:
                    pref_kind = "xrefs"
                elif not is_meta_only and "triage" in sks:
                    pref_kind = "triage"
                elif "module_profile" in sks:
                    pref_kind = "module_profile"
                else:
                    pref_kind = sks[0]
                _add_ref(
                    f"target:{t_lbl}",
                    " · ".join(snap_bits) or ", ".join(sks),
                    f"`{t.get('file_path')}`",
                    f'`vmp_query_snapshot(project_id="{pid_s}", target_id="{t_lbl}", kind="{pref_kind}")` (kind: `{kinds_hint}`)',
                    track_key="project_targets",
                )

    # 2. Analyst Notes & Bookmarks
    if "project_notes" in req_secs and available_sources["project_notes"]:
        if eff_modes["project_notes"] == "inline":
            pn_md = _format_project_notes_section(notes_md, bookmarks_list)
            if pn_md:
                chunks.append(("project_notes", _clip(pn_md, min(4500, int(budget * 0.16)), "project notes trimmed")))
        else:
            _add_ref(
                "project_notes",
                f"笔记 {len(notes_md)} 字 · 书签 {len(bookmarks_list)} 个",
                f"`project://{pid_s}/notes`" if pid_s else "workspace",
                "切换为内联查看全部人工笔记",
            )

    # 3. Callstack Convergence (Tab 5 LCA)
    if "correlate" in req_secs and available_sources["correlate"] and correlate_data:
        if eff_modes["correlate"] == "inline":
            corr_md = _format_correlate_section(correlate_data)
            if corr_md:
                chunks.append(("correlate", _clip(corr_md, min(4500, int(budget * 0.16)), "correlate trimmed")))
        else:
            lcas = [g for g in (correlate_data.get("lca_decision_gates") or []) if isinstance(g, dict)]
            top_lca = ", ".join(str(g.get("function_rva") or "") for g in lcas[:3] if g.get("function_rva")) or "-"
            diff_c = correlate_data.get("differential") if isinstance(correlate_data.get("differential"), dict) else None
            split_tag = f" · 分叉 `{diff_c.get('last_shared_function')}`" if diff_c and diff_c.get("last_shared_function") else ""
            _add_ref(
                "correlate",
                f"{correlate_data.get('events_parsed', 0)} 栈事件 · Top LCA: `{top_lca}`{split_tag}",
                f"`snapshot://{pid_s}/correlate`" if pid_s else "session",
                _snap_call("correlate"),
            )

    # 4. C++ VMT & Obfuscated Import Stubs (Tab 4)
    if "vmt" in req_secs and available_sources["vmt"] and vmt_data:
        if eff_modes["vmt"] == "inline":
            vmt_md = _format_vmt_section(vmt_data)
            if vmt_md:
                chunks.append(("vmt", _clip(vmt_md, min(4000, int(budget * 0.14)), "vmt trimmed")))
        else:
            vr = vmt_data.get("vmt") if isinstance(vmt_data.get("vmt"), dict) else vmt_data
            sr = vmt_data.get("stubs") if isinstance(vmt_data.get("stubs"), dict) else {}
            ms = [m for m in (vr.get("methods") or []) if isinstance(m, dict)]
            vm_br = sum(1 for m in ms if "VM" in str(m.get("archetype") or "").upper())
            mfc_cnt = len(vr.get("mfc_message_maps") or [])
            td_obj = vr.get("table_diff") if isinstance(vr.get("table_diff"), dict) else None
            extra_v = []
            if td_obj:
                extra_v.append(f"重写={td_obj.get('overridden_count', 0)}")
            if mfc_cnt:
                extra_v.append(f"MFC消息映射={mfc_cnt}")
            extra_v_s = (" · " + " · ".join(extra_v)) if extra_v else ""
            _add_ref(
                "vmt",
                f"{vr.get('method_count', len(ms))} 虚表槽 (VM_BRIDGE={vm_br}){extra_v_s} · {sr.get('resolved_count', 0)}/{sr.get('total_entries_checked', 0)} 混淆桩",
                f"`snapshot://{pid_s}/vmt`" if pid_s else "session",
                _snap_call("vmt", ', query="..."') + " 或 `vmp_vmt_analyze`",
            )

    # 5. Live inspected native disassemblies
    if "native_disasm" in req_secs and disasm_list:
        if eff_modes["native_disasm"] == "inline":
            in_items = disasm_list[:1] if norm_mode == "reference" else disasm_list[:6]
            chunks.append(("native_disasm", _format_disasm_section(in_items, max_per_fn=max(2400, min(4200, budget // 6)))))
            if norm_mode == "reference" and len(disasm_list) > 1:
                rvas = ", ".join(str(d.get("function_rva") or "?") for d in disasm_list[1:6])
                _add_ref(
                    "disasm_history",
                    f"另有 {len(disasm_list) - 1} 个已缓存反混淆函数（{rvas}）",
                    f"`snapshot://{pid_s}/disasm_history`" if pid_s else "session",
                    _snap_call("disasm_history", ', query="0x..."'),
                    track_key="native_disasm",
                )
        else:
            rvas = ", ".join(str(d.get("function_rva") or "?") for d in disasm_list[:5])
            _add_ref(
                "native_disasm",
                f"已缓存 {len(disasm_list)} 个反混淆原生函数（{rvas}）",
                f"`snapshot://{pid_s}/disasm_history`" if pid_s else "session",
                _snap_call("disasm_history", ', query="0x..."'),
            )

    # 6. AI_CONTEXT.md / SUMMARY.md
    has_primary_ai_ctx_inline = False
    if "ai_context" in req_secs and available_sources["ai_context"]:
        if eff_modes["ai_context"] == "inline":
            if ai_ctx_md:
                chunks.append(("ai_context", _clip(ai_ctx_md, min(22_000, int(budget * 0.65)), "AI_CONTEXT.md trimmed")))
                has_primary_ai_ctx_inline = True
            elif summary_md:
                chunks.append(("ai_context", _clip(summary_md, min(14_000, int(budget * 0.45)), "SUMMARY.md trimmed")))
        else:
            p_ai = _disk_path_str("AI_CONTEXT.md")
            p_sum = _disk_path_str("SUMMARY.md")
            parts_sz = []
            if ai_ctx_md:
                parts_sz.append(f"AI_CONTEXT.md ({_fmt_kb(len(ai_ctx_md.encode('utf-8')))})")
            if summary_md:
                parts_sz.append(f"SUMMARY.md ({_fmt_kb(len(summary_md.encode('utf-8')))})")
            loc = f"`{p_ai or p_sum}`" if (p_ai or p_sum) else (f"`snapshot://{pid_s}/auto_docs`" if pid_s else "session")
            hint = "`read_local_file`" if (p_ai or p_sum) else _snap_call("auto_docs", ', query="..."')
            _add_ref("ai_context", ", ".join(parts_sz) or "Auto 摘要文档", loc, hint)

    # 7. Cross-turn explored functions ledger
    if explored_list:
        if eff_modes["explored_functions"] == "inline":
            exp_md = _format_explored_functions_section(explored_list)
            if exp_md:
                chunks.append(("explored_functions", _clip(exp_md, min(3500, int(budget * 0.14)), "explored functions trimmed")))
        else:
            sample_rvas = ", ".join(str(e.get("function_rva") or "") for e in explored_list[:6] if e.get("function_rva"))
            _add_ref(
                "explored_functions",
                f"历史已探索 {len(explored_list)} 个函数（{sample_rvas}{'…' if len(explored_list) > 6 else ''}）",
                f"`snapshot://{pid_s}/explored_functions`" if pid_s else "session",
                _snap_call("explored_functions", ', query="..."'),
            )

    # 8. Cross-References (Tab 4)
    if "xrefs" in req_secs and xrefs_data:
        if eff_modes["xrefs"] == "inline":
            chunks.append(("xrefs", _clip(_format_xrefs_section(xrefs_data), min(5200, int(budget * 0.18)), "xrefs trimmed")))
        else:
            sx = xrefs_data.get("summary") or {}
            qx = str(xrefs_data.get("_ui_query") or xrefs_data.get("query") or "").strip()
            q_tag = f" [q={qx}]" if qx else ""
            raw_sz = int(((snap_meta.get("xrefs") or {}).get("raw_bytes")) or 0)
            sz_tag = f" ({_fmt_kb(raw_sz)})" if raw_sz else ""
            _add_ref(
                "xrefs",
                f"{sx.get('total_unique_apis', 0)} API ({sx.get('total_api_callsites', 0)} 调用) · {sx.get('total_string_xrefs', 0)} 串 · {sx.get('total_ioctl_constants', 0)} IOCTL{q_tag}{sz_tag}",
                f"`snapshot://{pid_s}/xrefs`" if pid_s else "session",
                _snap_call("xrefs", ', query="..."') + " 或 `vmp_xrefs`",
            )

    # 9. Runtime Memory Diff (Tab 5)
    if "diff" in req_secs and diff_data:
        if eff_modes["diff"] == "inline":
            chunks.append(("diff", _clip(_format_diff_section(diff_data), min(5000, int(budget * 0.18)), "diff trimmed")))
        else:
            p_df = _disk_path_str("diff.json")
            s_cnt = diff_data.get("total_new_strings_count") or len(diff_data.get("new_runtime_strings") or [])
            g_cnt = len(diff_data.get("new_runtime_guids") or [])
            loc = f"`{p_df}`" if p_df else (f"`snapshot://{pid_s}/diff`" if pid_s else "session")
            hint = _snap_call("diff", ', query="..."') + (" 或 `rg` 查 `diff.json`" if p_df else "")
            _add_ref("diff", f"{s_cnt} 条运行态解密字符串 · {g_cnt} 个 RFC-4122 GUID", loc, hint)

    # 10. Triage
    if "triage" in req_secs and triage_data:
        if eff_modes["triage"] == "inline":
            if not has_primary_ai_ctx_inline or isinstance(sess.get("triage"), dict):
                chunks.append(("triage", _clip(_format_triage_section(triage_data), min(9000, int(budget * 0.30)), "triage trimmed")))
        else:
            st = triage_data.get("summary") or {}
            top3 = ", ".join(str(fn.get("function_rva") or "") for fn in (triage_data.get("ranked_functions") or [])[:3])
            p_tr = _disk_path_str("triage.json")
            loc = f"`{p_tr}`" if p_tr else (f"`snapshot://{pid_s}/triage`" if pid_s else "session")
            _add_ref(
                "triage",
                f"{st.get('scored_business_functions', 0)}/{st.get('discovered_functions', 0)} 业务函数" + (f" · Top: `{top3}`" if top3 else ""),
                loc,
                _snap_call("triage", ', query="..."') + " 或 `vmp_triage`",
            )

    # 11. Mechanisms M2-M10
    if "mechanisms" in req_secs and mech_data:
        if eff_modes["mechanisms"] == "inline":
            if not has_primary_ai_ctx_inline:
                chunks.append(("mechanisms", _format_mechanisms_section(mech_data)))
        else:
            vp = mech_data.get("vmp_profile") or {}
            m2 = mech_data.get("M2_vm_architecture") or {}
            m7 = mech_data.get("M7_context_frames") or {}
            p_mc = _disk_path_str("mechanisms.json")
            loc = f"`{p_mc}`" if p_mc else (f"`snapshot://{pid_s}/mechanisms`" if pid_s else "session")
            _add_ref(
                "mechanisms",
                f"{vp.get('display_name') or vp.get('generation') or 'VMP'} · M2={m2.get('dominant_type') or '?'} · {m7.get('vm_enter_count', 0)} VM Hubs",
                loc,
                _snap_call("mechanisms") + (" 或 `jq` 查 `mechanisms.json`" if p_mc else ""),
            )

    # 12. Decompiled Pseudo-C
    if "decompile" in req_secs and (decomp_c or decomp_data):
        if eff_modes["decompile"] == "inline":
            chunks.append(("decompile", _format_decompile_section(decomp_c, decomp_data, cap=min(7000, int(budget * 0.25)))))
        else:
            p_dc = _disk_path_str("decompiled_top.c")
            fns_d = (decomp_data.get("functions") if isinstance(decomp_data, dict) else None) or []
            fn_cnt = (decomp_data.get("decompiled_count") if isinstance(decomp_data, dict) else None) or len(fns_d)
            sz_c = len((decomp_c or str((decomp_data or {}).get("combined_pseudo_c") or "")).encode("utf-8"))
            loc = f"`{p_dc}`" if p_dc else (f"`snapshot://{pid_s}/decompile`" if pid_s else "session")
            hint = (
                "`read_local_file` (`decompiled_top.c`)；新发现 VM_ENTER 直接调 `vmp_decompile(at_rva=\"0x...\")`"
                if p_dc
                else _snap_call("decompile", ', query="..."') + ' 或 `vmp_decompile(at_rva="0x...")`'
            )
            cnt_lbl = f"{fn_cnt} 个虚拟化函数伪 C" if fn_cnt else "虚拟化函数伪 C"
            _add_ref("decompile", f"{cnt_lbl} ({_fmt_kb(sz_c)})", loc, hint)

    # 13. Engine Diagnostics (only read when debugging blind-spots!)
    if "diagnostics" in req_secs and diag_data and diag_data.get("markdown_digest"):
        if eff_modes["diagnostics"] == "inline":
            chunks.append((
                "diagnostics",
                "## Engine Diagnostics & Blind-Spots\n"
                + _clip(str(diag_data["markdown_digest"]).strip(), min(3500, int(budget * 0.12)), "diagnostics trimmed"),
            ))
        else:
            tags = [str(t) for t in (diag_data.get("defect_tags") or [])[:4]]
            p_dg = _disk_path_str("diagnostics.json")
            loc = f"`{p_dg}`" if p_dg else (f"`snapshot://{pid_s}/diagnostics`" if pid_s else "session")
            _add_ref(
                "diagnostics",
                "引擎自检与盲区摘要" + (f" (tags={','.join(tags)})" if tags else "") + " — 仅排障时按需读取",
                loc,
                _snap_call("diagnostics"),
            )

    # Append consolidated Reference Catalog block (always compact!)
    ref_catalog_md = _build_reference_catalog_section(ref_rows, pid_s or None)
    if ref_catalog_md:
        chunks.append(("__references__", ref_catalog_md))

    # Two-pass fair budget assembly:
    # Guarantee every checked & available section gets a usable reserved floor (so Tab 4/5
    # xrefs/vmt/diff/correlate are NEVER starved out to 0 chars under the default 32K budget),
    # then distribute surplus characters in priority order.
    non_empty = [(k, t) for k, t in chunks if t]
    sep = "\n\n---\n\n"
    sep_cost = len(sep) * max(0, len(non_empty) - 1)
    content_budget = max(1200, budget - sep_cost)
    total_raw = sum(len(t) for _, t in non_empty)

    assembled_parts: list[str] = []
    inline_sources: list[str] = []
    if total_raw <= content_budget:
        for sec_key, txt in non_empty:
            assembled_parts.append(txt)
            if sec_key != "__references__":
                inline_sources.append(sec_key)
    else:
        n_sec = len(non_empty)
        floor_cap = max(700, min(2200, content_budget // max(1, n_sec)))
        allocs = [min(len(t), floor_cap) for _, t in non_empty]
        surplus = max(0, content_budget - sum(allocs))
        if surplus > 0:
            for idx, (_sec_key, txt) in enumerate(non_empty):
                need = len(txt) - allocs[idx]
                if need <= 0:
                    continue
                add = min(need, surplus)
                allocs[idx] += add
                surplus -= add
                if surplus <= 0:
                    break
        for (sec_key, txt), limit_i in zip(non_empty, allocs):
            if limit_i <= 0:
                continue
            piece = txt if len(txt) <= limit_i else _clip(txt, limit_i, f"{sec_key} trimmed to context budget")
            assembled_parts.append(piece)
            if sec_key != "__references__":
                inline_sources.append(sec_key)

    included_sources: list[str] = []
    for k in (*inline_sources, *referenced_sources):
        if k not in included_sources:
            included_sources.append(k)

    final_md = "\n\n---\n\n".join(assembled_parts).strip()
    if not final_md:
        final_md = (
            "*(当前尚未载入目标 PE 或无可用分析产物。请先载入 PE / 运行「② 一键 Auto」或「③ 核心逻辑分诊」，"
            "或在左侧指定已有的 `vmplens_out_*` 目录。)*"
        )

    return {
        "ok": True,
        "context_mode": norm_mode,
        "source_modes_effective": eff_modes,
        "context_markdown": final_md,
        "char_count": len(final_md),
        "approx_tokens": max(1, len(final_md) // 3),
        "max_chars": budget,
        "discovered_out_dir": str(art_dir) if art_dir is not None else None,
        "available_sources": available_sources,
        "inline_sources": inline_sources,
        "referenced_sources": referenced_sources,
        "included_sources": included_sources,
    }
