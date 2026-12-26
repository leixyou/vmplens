"""Engine self-introspection & black-box defect telemetry analyzer (v1.6).

Collects structured diagnostic evidence across every VMPLens stage so gaps on novel or
heavily obfuscated targets can be diagnosed directly from ``diagnostics.json`` without
blind re-runs:

  * **Stage timings & bottleneck identification**: Wall-clock seconds per stage.
  * **Unresolved M1/M4 import stubs**: Disassembly + raw hex slices of stubs that could
    not be resolved to a clean target VA / export symbol.
  * **Incomplete VM_ENTER hubs**: Hubs whose ``VIP`` / ``VSP`` / ``first_handler_rva``
    remained undetermined statically, with prologue disassembly previews.
  * **Decompilation & path-stop audit**: Per-function ``path_runs`` stop reasons, WOW64
    transitions, SEH traps, residual IR smells (``flags_``, ``stack_0x``, ``opaque_``,
    unreduced ``~(-)``), and ``.devirt`` PE trampoline patch coverage.
"""

from __future__ import annotations

import json
from pathlib import Path
import re
import time
from typing import Any

import capstone

from . import codegen, core, semantics, triage


_FLAGS_SMELL_RE = re.compile(r"\bflags_\d+\b", re.IGNORECASE)
_STACK_SMELL_RE = re.compile(r"\bstack_0x[0-9a-fA-F]+\b", re.IGNORECASE)
_OPAQUE_SMELL_RE = re.compile(r"\bopaque_[A-Za-z0-9_]+\b", re.IGNORECASE)
_NESTED_COMP_RE = re.compile(r"(?:~\s*\(\s*-|-\s*\(\s*~)")


def _disasm_preview(
    image: core.ImagePort,
    arch: core.Arch,
    rva: int,
    max_insns: int = 10,
    max_bytes: int = 48,
) -> dict[str, Any]:
    raw = image.read(rva, max_bytes) or b""
    if not raw:
        return {"raw_hex": "", "insns": ["<unreadable>"]}
    mode = capstone.CS_MODE_64 if arch is core.Arch.X64 else capstone.CS_MODE_32
    md = capstone.Cs(capstone.CS_ARCH_X86, mode)
    ins_lines: list[str] = []
    for ins in md.disasm(raw, rva):
        ins_lines.append(f"0x{ins.address:X}: {ins.mnemonic} {ins.op_str}".rstrip())
        if len(ins_lines) >= max_insns:
            break
    return {
        "raw_hex": raw[:24].hex(),
        "insns": ins_lines or ["<undecodable>"],
    }


def _audit_decompiled_functions(decomp_rep: dict[str, Any] | None) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    fn_audits: list[dict[str, Any]] = []
    devirt_pe_info = (decomp_rep or {}).get("devirt_pe") or {}
    patched = list(devirt_pe_info.get("patched_callsites") or [])
    unpatched = list(devirt_pe_info.get("unpatched_callsites") or [])

    for item in (decomp_rep or {}).get("functions") or []:
        fmeta = item.get("function") or {}
        c_code = str(item.get("pseudo_c") or "")
        ftel = item.get("frontend_telemetry") or {}
        nrec = item.get("native_recompilation") or {}

        smells = {
            "flags_pollution_count": len(_FLAGS_SMELL_RE.findall(c_code)),
            "raw_stack_var_count": len(_STACK_SMELL_RE.findall(c_code)),
            "opaque_placeholder_count": len(_OPAQUE_SMELL_RE.findall(c_code)),
            "nested_complement_count": len(_NESTED_COMP_RE.findall(c_code)),
            "empty_after_optimization": int(fmeta.get("optimized_ir_insns", 0) or 0) == 0,
        }
        has_smell = any(
            (v > 0 if isinstance(v, int) else bool(v))
            for v in smells.values()
        )
        fn_audits.append({
            "name": fmeta.get("name"),
            "callsite_rva": fmeta.get("callsite_rva"),
            "vm_enter_rva": fmeta.get("vm_enter_rva"),
            "pushed_key": fmeta.get("pushed_key"),
            "fidelity": fmeta.get("fidelity"),
            "frontend_mode": item.get("frontend_mode"),
            "raw_vm_steps": fmeta.get("raw_vm_steps", 0),
            "initial_ir_insns": fmeta.get("initial_ir_insns", 0),
            "optimized_ir_insns": fmeta.get("optimized_ir_insns", 0),
            "ir_reduction_ratio": fmeta.get("ir_reduction_ratio", 0.0),
            "timings_ms": {
                "frontend_ms": ftel.get("frontend_ms"),
                "optimize_ms": ftel.get("optimize_ms"),
                "codegen_ms": ftel.get("codegen_ms"),
            },
            "path_runs": ftel.get("path_runs") or [],
            "stop_summary": ftel.get("stop_summary"),
            "native_recompilation_ok": (
                bool(not nrec.get("assembler_error") and int(nrec.get("machine_code_size") or 0) > 0)
                if nrec
                else None
            ),
            "smells": smells,
            "has_defect_or_smell": has_smell or fmeta.get("fidelity") in ("partial_paths", "diverged_halted"),
        })

    pe_audit = {
        "generated": bool(devirt_pe_info.get("out_pe_path")),
        "out_pe_path": devirt_pe_info.get("out_pe_path"),
        "materialized_sections": devirt_pe_info.get("materialized_sections") or [],
        "patched_count": len(patched),
        "unpatched_count": len(unpatched),
        "patched_callsites": patched,
        "unpatched_callsites": unpatched,
    }
    return fn_audits, pe_audit


def build_diagnostics_report(
    pe_path: str | Path,
    *,
    image_path: str | Path | None = None,
    lab_dir: str | Path | None = None,
    minidump_path: str | Path | None = None,
    ctx: core.AnalysisContext | None = None,
    mech_rep: dict[str, Any] | None = None,
    decomp_rep: dict[str, Any] | None = None,
    stage_timings_sec: dict[str, float] | None = None,
    warnings: list[str] | None = None,
    run_sample_decompile_if_missing: bool = False,
) -> dict[str, Any]:
    """Build a comprehensive black-box defect & blind-spot telemetry report."""
    t0 = time.perf_counter()
    p_pe = Path(pe_path).resolve()
    timings = dict(stage_timings_sec or {})

    if ctx is None:
        t_c = time.perf_counter()
        ctx = core.build_context(p_pe, image_path, verbose=False)
        timings.setdefault("build_context_sec", round(time.perf_counter() - t_c, 3))

    if mech_rep is None:
        t_m = time.perf_counter()
        mech_rep = semantics.scan_vm_mechanisms(p_pe, image_path=image_path, ctx=ctx)
        timings.setdefault("mechanisms_sec", round(time.perf_counter() - t_m, 3))

    if decomp_rep is None and run_sample_decompile_if_missing and ctx.vm_enters:
        t_d = time.perf_counter()
        try:
            decomp_rep = codegen.decompile_batch(
                p_pe,
                image_path=image_path,
                top_triage_k=2,
                mode="auto",
                minidump_path=minidump_path,
                ctx=ctx,
            )
        except Exception:
            decomp_rep = None
        timings.setdefault("decompile_sec", round(time.perf_counter() - t_d, 3))

    # 1. Inspect M1/M4 stub resolution blind spots
    stubs_rep = semantics.resolve_all_stubs(
        p_pe,
        image_path=image_path,
        lab_dir=lab_dir,
        limit=80,
        ctx=ctx,
    )
    unresolved_samples: list[dict[str, Any]] = []
    for s_item in stubs_rep.get("results") or []:
        st_type = str(s_item.get("stub_type") or "")
        if st_type.startswith("UNRESOLVED") or st_type.startswith("PRE_LOADER") or not s_item.get("target_va"):
            if len(unresolved_samples) < 12:
                rva_i = int(str(s_item["entry_rva"]), 16)
                unresolved_samples.append({
                    "entry_rva": s_item["entry_rva"],
                    "stub_type": st_type,
                    **_disasm_preview(ctx.image, ctx.sample.arch, rva_i, max_insns=10),
                })

    # 2. Inspect VM_ENTER hub register-inference blind spots
    m7 = (mech_rep or {}).get("M7_context_frames") or {}
    incomplete_hubs: list[dict[str, Any]] = []
    for vi in m7.get("vm_instances") or []:
        if not vi.get("pcode_reg") or not vi.get("vsp_reg") or not vi.get("first_handler_rva"):
            if len(incomplete_hubs) < 10:
                h_rva = int(str(vi["enter_rva"]), 16)
                incomplete_hubs.append({
                    "enter_rva": vi["enter_rva"],
                    "caller_count": vi.get("caller_count", 0),
                    "pcode_reg": vi.get("pcode_reg"),
                    "vsp_reg": vi.get("vsp_reg"),
                    "crypt_reg": vi.get("crypt_reg"),
                    "first_handler_rva": vi.get("first_handler_rva"),
                    **_disasm_preview(ctx.image, ctx.sample.arch, h_rva, max_insns=10),
                })

    # 3. Audit decompiled functions & `.devirt` PE patching
    fn_audits, pe_audit = _audit_decompiled_functions(decomp_rep)

    # 4. Classify actionable defect tags & concrete engineering recommendations
    defect_tags: list[str] = []
    recommendations: list[str] = []

    cov = ctx.result.coverage or {}
    cov_ratio = float(cov.get("coverage_ratio") or 0.0)
    if cov.get("dispatch_primitives_in_body", 0) > 0 and cov_ratio < 0.35:
        defect_tags.append("LOW_STATIC_HANDLER_COVERAGE")
        recommendations.append(
            f"Static chain walk reached {cov_ratio:.1%} of dispatch primitives; indirect VM handler edges dominate (run `merge-edges --from-devirt` or Unicorn emulation)."
        )

    checked_stubs = int(stubs_rep.get("total_entries_checked", 0))
    resolved_stubs = int(stubs_rep.get("resolved_count", 0))
    if checked_stubs > 0 and resolved_stubs < checked_stubs:
        defect_tags.append("UNRESOLVED_IMPORT_STUBS")
        recommendations.append(
            f"{checked_stubs - resolved_stubs}/{checked_stubs} sampled M1/M4 stubs were unresolved — inspect `blindspots.unresolved_import_stubs` disassembly slices to add new stub patterns."
        )

    if incomplete_hubs:
        defect_tags.append("INCOMPLETE_VM_HUB_INFERENCE")
        recommendations.append(
            f"{len(incomplete_hubs)} VM_ENTER hub(s) lacked static VIP/VSP/first_handler inference (often obfuscated multi-hop entry trampolines)."
        )

    m9 = (mech_rep or {}).get("M9_syscall_and_heavens_gate") or {}
    if int(m9.get("heavens_gate_0x33_count", 0) or 0) > 0:
        defect_tags.append("WOW64_HEAVENS_GATE_ACTIVE")
        recommendations.append(
            f"Detected {m9['heavens_gate_0x33_count']} WOW64 `0x33:` far-jump gate(s) — ensure 32->64 Unicorn bridge & 64-bit ntdll SSN table stay active."
        )

    partial_fns = [f for f in fn_audits if f["fidelity"] in ("partial_paths", "diverged_halted")]
    if partial_fns:
        defect_tags.append("PARTIAL_OR_TRUNCATED_VM_PATHS")
        stop_reasons = sorted({
            str(pr.get("stop_reason"))
            for f in partial_fns
            for pr in (f.get("path_runs") or [])
            if pr.get("stop_reason") and pr.get("stop_reason") != "vm_exit"
        })
        recommendations.append(
            f"{len(partial_fns)} decompiled VM function(s) stopped before clean VM_EXIT (reasons: {', '.join(stop_reasons) or 'static_incomplete'}). Capture live entry context via `capture_context.js` for concrete register/heap pointers."
        )

    smelly_fns = [
        f for f in fn_audits
        if f["smells"]["flags_pollution_count"] > 0
        or f["smells"]["raw_stack_var_count"] > 0
        or f["smells"]["nested_complement_count"] > 0
        or f["smells"]["empty_after_optimization"]
    ]
    if smelly_fns:
        defect_tags.append("RESIDUAL_IR_SMELLS")
        recommendations.append(
            f"{len(smelly_fns)} function(s) contain residual IR smells (`flags_` / `stack_0x` / nested `~(-)` / empty body) — inspect `decompilation_audit`."
        )

    if pe_audit["unpatched_count"] > 0:
        defect_tags.append("UNPATCHED_DEVIRT_CALLSITES")
        recommendations.append(
            f"{pe_audit['unpatched_count']} `.devirt` callsite(s) used non-standard prologues (`unpatched_callsites` lists exact RVA & bytes)."
        )

    if not defect_tags:
        defect_tags.append("CLEAN_PASS")
        recommendations.append("All audited stubs, VM_ENTER hubs, decompiled paths, and .devirt trampolines passed cleanly.")

    bottleneck = None
    stage_only = {k: v for k, v in timings.items() if k != "total_sec"}
    if stage_only:
        b_k = max(stage_only, key=lambda k: stage_only[k])
        bottleneck = {"stage": b_k, "seconds": stage_only[b_k]}

    # Build concise Markdown digest for `SUMMARY.md` and 1-click AI copy
    md_lines = [
        f"- **Defect Tags**: {', '.join(f'`{t}`' for t in defect_tags)}",
        f"- **M1/M4 Stub Resolution**: `{resolved_stubs}/{checked_stubs}` resolved",
        f"- **Incomplete `VM_ENTER` Hubs**: `{len(incomplete_hubs)}` / `{m7.get('vm_enter_count', 0)}`",
    ]
    if bottleneck:
        md_lines.append(f"- **Slowest Stage**: `{bottleneck['stage']}` (`{bottleneck['seconds']}s`)")
    if pe_audit["generated"]:
        md_lines.append(
            f"- **`.devirt` Trampoline Patches**: `{pe_audit['patched_count']}` patched, "
            f"`{pe_audit['unpatched_count']}` unpatched (materialised: `{', '.join(pe_audit['materialized_sections']) or 'on-disk'}`)"
        )
    for f in fn_audits:
        stops = [f"{r.get('path_id')}:{r.get('stop_reason')}@{r.get('last_handler_rva') or '-'}" for r in (f.get("path_runs") or [])[:3]]
        sm = f["smells"]
        md_lines.append(
            f"- **`{f['name']}` (`{f['fidelity']}`)**: `{f['initial_ir_insns']} -> {f['optimized_ir_insns']}` SSA insns "
            f"| runs=`{', '.join(stops) or f['frontend_mode']}` "
            f"| smells(`flags={sm['flags_pollution_count']}`, `stack_var={sm['raw_stack_var_count']}`, `~(-)={sm['nested_complement_count']}`)"
        )
    for rec in recommendations:
        md_lines.append(f"- **Action**: {rec}")

    return {
        "sample": str(p_pe),
        "arch": ctx.sample.arch.value,
        "effective_image_base": f"0x{ctx.effective_base:X}",
        "diagnostics_elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "defect_tags": defect_tags,
        "recommendations": recommendations,
        "stage_timings_sec": timings,
        "bottleneck_stage": bottleneck,
        "blindspots": {
            "static_handler_coverage": cov,
            "stub_resolution_checked": checked_stubs,
            "stub_resolution_resolved": resolved_stubs,
            "unresolved_import_stubs": unresolved_samples,
            "incomplete_vm_hubs": incomplete_hubs,
        },
        "decompilation_audit": fn_audits,
        "devirt_pe_audit": pe_audit,
        "pipeline_warnings": list(warnings or []),
        "markdown_digest": "\n".join(md_lines),
    }
