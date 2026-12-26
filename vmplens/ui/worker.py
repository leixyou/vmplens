"""Isolated persistent worker subprocess for VMPLens UI heavy analysis jobs.

Running Capstone disassembly, LIEF full parsing, Unicorn micro-emulation, Z3 SMT solving,
and SSA optimization inside an isolated subprocess guarantees:
  1. **Zero GIL contention** with the main UI HTTP/SSE server (UI stays <10ms responsive).
  2. **Instant hard cancellation** (``TerminateProcess`` / ``SIGKILL``) even inside native C
     extensions, followed by transparent background worker respawn.
  3. **Warm ``AnalysisContext`` LRU(2) cache** across sequential user clicks on the same sample.
"""

from __future__ import annotations

from collections import OrderedDict
import hashlib
import importlib.util
import inspect
import json
import math
import os
from pathlib import Path
import re
import sys
import time
import traceback
from typing import Any

# Isolate OS fd 1 BEFORE importing native C extensions (lief/unicorn/z3) when launched
# as the worker subprocess, so any C-level printf/puts to stdout lands on stderr and
# never corrupts the framed JSONL IPC channel.
_IPC_OUT: Any = None
if __name__ == "__main__":
    try:
        _ipc_fd = os.dup(1)
        os.dup2(2, 1)
        _IPC_OUT = os.fdopen(_ipc_fd, "w", encoding="utf-8", buffering=1)
        sys.stdout = sys.stderr
    except Exception:
        _IPC_OUT = None

from .. import (
    codegen,
    core,
    correlate,
    devirt,
    diagnostics,
    driver_inspect,
    dumper,
    emulate,
    native_disasm,
    pipeline,
    query_ops,
    semantics,
    triage,
    vmt,
    xrefs,
)
from .fast_pe import fast_pe_inspect

IPC_PREFIX = "__VMPLENS_IPC__:"
_MAX_CTX_CACHE = 4
_CTX_CACHE: OrderedDict[tuple[str, int, str, int], core.AnalysisContext] = OrderedDict()


def _stat_mtime_ns(p_str: str | None) -> tuple[str, int]:
    if not p_str:
        return ("", 0)
    p = Path(p_str).expanduser().resolve()
    try:
        return (str(p), p.stat().st_mtime_ns)
    except OSError:
        return (str(p), 0)


def _get_cached_context(
    pe_path: str,
    image_path: str | None,
    emit_progress: Any,
) -> tuple[core.AnalysisContext, bool]:
    pe_k, pe_mt = _stat_mtime_ns(pe_path)
    im_k, im_mt = _stat_mtime_ns(image_path)
    cache_key = (pe_k, pe_mt, im_k, im_mt)

    if cache_key in _CTX_CACHE:
        _CTX_CACHE.move_to_end(cache_key)
        emit_progress(15, "Hit warm AnalysisContext cache (<1 ms)...")
        return _CTX_CACHE[cache_key], True

    emit_progress(12, "Building shared AnalysisContext (scanning handler chains & VM_ENTER hubs)...")
    ctx = core.build_context(pe_k, im_k or None, verbose=False)
    _CTX_CACHE[cache_key] = ctx
    while len(_CTX_CACHE) > _MAX_CTX_CACHE:
        _CTX_CACHE.popitem(last=False)
    return ctx, False


def _call_with_optional_ctx(fn: Any, *args: Any, ctx: core.AnalysisContext | None = None, **kwargs: Any) -> Any:
    if ctx is not None:
        try:
            sig = inspect.signature(fn)
            if "ctx" in sig.parameters:
                kwargs["ctx"] = ctx
        except (TypeError, ValueError):
            pass
    return fn(*args, **kwargs)


def _capabilities() -> dict[str, bool]:
    return {
        "unicorn": emulate.unicorn_available(),
        "z3": semantics.z3_available(),
        "keystone": importlib.util.find_spec("keystone") is not None,
        "win32_dumper": dumper.is_windows_host(),
    }


def _normalize_rva_in_ctx(raw_at: int | str, ctx: core.AnalysisContext) -> int:
    val = int(str(raw_at).strip(), 0) if isinstance(raw_at, str) else int(raw_at)
    sz = ctx.sample.size_of_image
    if val >= sz:
        if ctx.effective_base <= val < ctx.effective_base + sz:
            return val - ctx.effective_base
        if ctx.sample.base <= val < ctx.sample.base + sz:
            return val - ctx.sample.base
    return val


def _default_ui_out_dir(pe_path: str | None, prefix: str) -> str | None:
    if not pe_path:
        return None
    try:
        p_pe = Path(pe_path).expanduser().resolve()
        if p_pe.parent.is_dir() and os.access(p_pe.parent, os.W_OK):
            return str(p_pe.parent / f"{prefix}_{p_pe.stem}")
    except OSError:
        pass
    return None


def _get_cached_xrefs_full(
    ctx: core.AnalysisContext,
    pe_path: str,
    image_path: str | None,
    lab_dir: str | None,
    funcs_dump_path: str | None = None,
) -> tuple[dict[str, Any], bool]:
    key = (str(lab_dir or ""), str(funcs_dump_path or ""))
    cache: dict[tuple[str, str], dict[str, Any]] = getattr(ctx, "_vmplens_xrefs_cache", None) or {}
    if key in cache:
        return cache[key], True
    full_rep = _call_with_optional_ctx(
        xrefs.build_xrefs,
        pe_path,
        image_path=image_path,
        lab_dir=lab_dir,
        funcs_dump_path=funcs_dump_path,
        query=None,
        limit=0,
        ctx=ctx,
    )
    cache[key] = full_rep
    setattr(ctx, "_vmplens_xrefs_cache", cache)
    if not funcs_dump_path:
        setattr(ctx, "_vmplens_xrefs_full", full_rep)
        # Build O(1) semantic function badge index for `callgraph_neighbors`
        fn_meta: dict[str, dict[str, Any]] = {}
        for f_rec in full_rep.get("function_xrefs") or []:
            rva_u = str(f_rec.get("function_rva") or "").upper()
            if not rva_u:
                continue
            api_names = list(
                dict.fromkeys(
                    str(a.get("api") or "")
                    for a in (f_rec.get("api_calls") or [])
                    if a.get("api")
                )
            )
            str_vals = list(
                dict.fromkeys(
                    str(s.get("value") or "")[:48]
                    for s in (f_rec.get("strings") or [])
                    if s.get("value")
                )
            )
            fn_meta[rva_u] = {
                "label": f_rec.get("label") or f"sub_{rva_u[2:]}",
                "api_count": len(f_rec.get("api_calls") or []),
                "top_apis": api_names[:3],
                "strings": str_vals[:2],
                "vm_count": len(f_rec.get("vm_calls") or []),
            }
        setattr(ctx, "_vmplens_fn_meta_idx", fn_meta)
    return full_rep, False


def _handle_action(action: str, params: dict[str, Any], emit_progress: Any) -> dict[str, Any]:
    if action == "ping_worker":
        return {
            "worker_pid": os.getpid(),
            "cached_contexts": len(_CTX_CACHE),
            "capabilities": _capabilities(),
        }

    if action == "debug_burn_cpu":
        # Used by automated anti-freeze & hard-cancel tests to peg worker CPU deterministically
        dur = float(params.get("duration_sec", 5.0))
        deadline = time.perf_counter() + max(0.05, min(dur, 60.0))
        acc = 0
        last_tick = 0.0
        while time.perf_counter() < deadline:
            for i in range(25000):
                acc = (acc + (i ^ 0x5A5A)) & 0xFFFFFFFF
            now = time.perf_counter()
            if now - last_tick >= 0.08:
                rem = max(0.0, deadline - now)
                pct = int(min(95, max(5, (1.0 - rem / max(dur, 0.05)) * 100)))
                emit_progress(pct, f"Running CPU stress probe ({rem:.1f}s remaining)...")
                last_tick = now
        return {"ok": True, "checksum": acc}

    pe_path = params.get("pe_path")
    image_path = params.get("image_path") or None
    lab_dir = params.get("lab_dir") or None
    minidump_path = params.get("minidump_path") or None

    if image_path and not lab_dir:
        cand_mod = Path(image_path).parent / "modules.json"
        if cand_mod.is_file():
            lab_dir = str(cand_mod.parent)
    if image_path and not minidump_path:
        cand_dmp = Path(image_path).parent / "context.dmp"
        if cand_dmp.is_file():
            minidump_path = str(cand_dmp)

    if action == "sha256":
        if not pe_path:
            raise ValueError("pe_path is required for sha256")
        p = Path(pe_path).expanduser().resolve()
        total = max(1, p.stat().st_size)
        h = hashlib.sha256()
        done = 0
        last_pct = -1
        with p.open("rb") as f:
            while True:
                chunk = f.read(1024 * 1024)
                if not chunk:
                    break
                h.update(chunk)
                done += len(chunk)
                pct = int((done * 100) / total)
                if pct >= last_pct + 10:
                    last_pct = pct
                    emit_progress(min(99, pct), f"Hashing {p.name} ({done // (1024 * 1024)} MB)...")
        return {"pe_path": str(p), "sha256": h.hexdigest(), "size_bytes": total}

    if action == "dump":
        pid = int(params["pid"]) if params.get("pid") not in (None, "") else None
        proc_name = (params.get("process_name") or "").strip() or None
        mod_name_opt = (params.get("module_name") or "").strip() or None
        auto_host = bool(params.get("auto_find_host", False))
        spawn = bool(params.get("spawn", False))
        if pid is None and not proc_name and not spawn and not auto_host:
            raise ValueError("Select a running PID / process name, enable auto_find_host, or explicitly authorize --spawn.")

        dump_out_dir = (params.get("out_dir") or "").strip() or _default_ui_out_dir(pe_path, "vmplens_dump")
        emit_progress(15, "Starting zero-invasion Win32 runtime memory capture...")
        rep = dumper.dump_process(
            pe_path=pe_path or None,
            out_dir=dump_out_dir,
            pid=pid,
            process_name=proc_name,
            module_name=mod_name_opt,
            strict_module_match=bool(params.get("strict_module_match", bool(mod_name_opt))),
            preferred_process_names=params.get("preferred_process_names"),
            auto_find_host=auto_host,
            spawn=spawn,
            timeout_sec=float(params.get("timeout_sec", 15.0)),
            settle_delay_sec=float(params.get("settle_delay_sec", 0.4)),
            keep_alive=bool(params.get("keep_alive", False)),
            with_minidump=bool(params.get("with_minidump", True)),
            full_minidump=bool(params.get("full_minidump", False)),
        )
        emit_progress(90, "Validating captured runtime image...")
        inspect_after = None
        if pe_path and rep.get("image_path"):
            inspect_after = fast_pe_inspect(pe_path, rep["image_path"])
        return {"dump": rep, "inspect": inspect_after}

    if action == "inspect_minidump":
        dmp_p = (params.get("dmp_path") or minidump_path or "").strip()
        if not dmp_p:
            raise ValueError("dmp_path (or minidump_path) is required for inspect_minidump")
        ctx_opt: core.AnalysisContext | None = None
        ctx_hit = False
        if pe_path:
            try:
                ctx_opt, ctx_hit = _get_cached_context(pe_path, image_path, emit_progress)
            except Exception:
                ctx_opt = None
        emit_progress(50, f"Inspecting Minidump exception & thread context ({Path(dmp_p).name})...")
        tid_raw = params.get("thread_id")
        tid_val = int(str(tid_raw), 0) if tid_raw not in (None, "") else None
        rep = query_ops.inspect_minidump(
            dmp_p,
            pe_path=pe_path,
            image_path=image_path,
            thread_id=tid_val,
            ctx=ctx_opt,
        )
        rep["cache_hit"] = ctx_hit
        return rep

    if not pe_path:
        raise ValueError(f"pe_path is required for action '{action}'")

    if action == "inspect_module":
        emit_progress(25, f"Inspecting module / kernel driver {Path(pe_path).name}...")
        rep = driver_inspect.inspect_driver_or_module(
            pe_path,
            image_path=image_path,
            reference_ioctls=params.get("reference_ioctls"),
        )
        emit_progress(95, "Driver & module profile complete.")
        return rep

    if action in ("analyze_target", "dump_and_analyze_target"):
        mod_name = Path(pe_path).name
        dump_rep: dict[str, Any] | None = None
        pre_warnings: list[str] = []

        if action == "dump_and_analyze_target":
            if Path(pe_path).suffix.lower() == ".sys":
                raise ValueError(f"内核驱动 {mod_name} 无需用户态内存 Dump，请直接使用「⚡ 深度分析」。")
            pid = int(params["pid"]) if params.get("pid") not in (None, "") else None
            proc_name = (params.get("process_name") or "").strip() or None
            mod_override = (params.get("module_name") or "").strip() or mod_name
            pref_hosts = params.get("preferred_process_names")
            dump_out_dir = (params.get("out_dir") or "").strip() or _default_ui_out_dir(pe_path, "vmplens_dump")

            emit_progress(
                8,
                f"[{mod_name}] 0/4 正在自动查找加载了 {mod_override} 的运行中进程并零侵入抓取内存镜像...",
            )
            dump_rep = dumper.dump_process(
                pe_path=pe_path,
                out_dir=dump_out_dir,
                pid=pid,
                process_name=proc_name,
                module_name=mod_override,
                strict_module_match=True,
                preferred_process_names=pref_hosts,
                auto_find_host=(pid is None and not proc_name),
                spawn=False,
                with_minidump=bool(params.get("with_minidump", False)),
                full_minidump=False,
            )
            image_path = str(dump_rep["image_path"])
            lab_dir = str(Path(image_path).parent)
            pm_d = dump_rep.get("primary_module") or {}
            ms_d = dump_rep.get("memory_stats") or {}
            host_nm = str(dump_rep.get("host_process_name") or f"PID {dump_rep.get('pid')}")
            emit_progress(
                28,
                f"[{mod_name}] 已从 {host_nm} (PID {dump_rep.get('pid')}) 抓取 {pm_d.get('name', mod_name)} @ {pm_d.get('base', '?')} ({ms_d.get('copied_pages', 0)} 页)，开始深度分析...",
            )
            for vp in (dump_rep.get("validation_problems") or []):
                pre_warnings.append(f"dump校验: {vp}")

        p1 = 35 if dump_rep is not None else 12
        p2 = 52 if dump_rep is not None else 35
        p3 = 76 if dump_rep is not None else 68
        p4 = 90 if dump_rep is not None else 86

        emit_progress(p1, f"[{mod_name}] 1/4 提取驱动特征、导入导出与 IOCTL 跨模块匹配...")
        prof = driver_inspect.inspect_driver_or_module(
            pe_path,
            image_path=image_path,
            reference_ioctls=params.get("reference_ioctls"),
        )
        fp_quick = fast_pe_inspect(pe_path, image_path=image_path)
        needs_dump = (
            bool((fp_quick.get("fingerprint") or {}).get("needs_runtime_dump"))
            and not bool(image_path)
            and not bool(prof.get("is_kernel_driver"))
        )

        warnings: list[str] = list(pre_warnings)
        ctx: core.AnalysisContext | None = None
        xr_rep: dict[str, Any] | None = None
        tr_rep: dict[str, Any] | None = None
        mech_rep: dict[str, Any] | None = None

        emit_progress(p2, f"[{mod_name}] 2/4 构建分析上下文与交叉引用 (APIs / Strings / IOCTLs)...")
        try:
            ctx, _hit = _get_cached_context(pe_path, image_path, emit_progress)
            xr_rep = _call_with_optional_ctx(
                xrefs.build_xrefs,
                pe_path,
                image_path=image_path,
                lab_dir=lab_dir,
                limit=0,
                ctx=ctx,
            )
        except Exception as exc:
            warnings.append(f"xrefs: {type(exc).__name__}: {exc}")

        emit_progress(p3, f"[{mod_name}] 3/4 核心函数分诊与入口评分 (Triage)...")
        try:
            tr_rep = _call_with_optional_ctx(
                triage.triage_binary,
                pe_path,
                image_path=image_path,
                lab_dir=lab_dir,
                top_k=30,
                preview_devirt_top=0,
                ctx=ctx,
            )
        except Exception as exc:
            warnings.append(f"triage: {type(exc).__name__}: {exc}")

        if prof.get("is_vmp") and ctx is not None:
            emit_progress(p4, f"[{mod_name}] 4/4 扫描 VMProtect M2–M10 虚拟机机制...")
            try:
                mech_rep = {
                    "mechanisms": _call_with_optional_ctx(
                        semantics.scan_vm_mechanisms,
                        pe_path,
                        image_path=image_path,
                        ctx=ctx,
                    )
                }
            except Exception as exc:
                warnings.append(f"mechanisms: {type(exc).__name__}: {exc}")

        xs = (xr_rep or {}).get("summary") or {}
        ts = (tr_rep or {}).get("summary") or {}
        has_native_code = bool(
            xs.get("total_unique_apis")
            or xs.get("total_string_xrefs")
            or xs.get("discovered_code_functions")
            or ts.get("discovered_functions")
        )
        # On genuinely zero-raw VMP DLLs/EXEs without a bound runtime dump, drop empty 0/0 xrefs & triage
        # snapshots so the UI and AI Reference Catalog point to module_profile/mechanisms instead of empty blobs.
        analysis_status = "complete"
        if needs_dump and not has_native_code:
            xr_rep = None
            tr_rep = None
            xs = {}
            ts = {}
            analysis_status = "metadata_only_needs_dump"
            warnings.append(
                "该 VMP 模块磁盘 .text 为零落盘，已保留导出/导入表与 VMP 机制并跳过空 xrefs/triage；"
                "请点击「🧲 抓Dump并分析」或「📦 绑Dump」绑定运行态 image.bin 后重跑深度分析。"
            )

        extra_bits: list[str] = []
        if xs.get("total_unique_apis"):
            extra_bits.append(f"{xs['total_unique_apis']} APIs")
        if xs.get("total_string_xrefs"):
            extra_bits.append(f"{xs['total_string_xrefs']} 串")
        if ts.get("scored_business_functions"):
            extra_bits.append(f"{ts['scored_business_functions']}/{ts.get('discovered_functions', 0)} 函数")
        if analysis_status == "metadata_only_needs_dump":
            extra_bits.append("VMP零落盘(仅元信息,需绑Dump)")
        combined_summary = str(prof.get("summary_line") or mod_name)
        if extra_bits:
            combined_summary = f"{combined_summary} · {' / '.join(extra_bits)}"

        emit_progress(98, f"[{mod_name}] 分析完成，正在落盘独立快照并更新 AI 引用...")
        out_payload: dict[str, Any] = {
            "pe_path": str(Path(pe_path).expanduser().resolve()),
            "target_id": params.get("target_id"),
            "image_path": image_path,
            "lab_dir": lab_dir,
            "module_profile": prof,
            "xrefs": xr_rep,
            "triage": tr_rep,
            "mechanisms": mech_rep,
            "needs_runtime_dump": needs_dump,
            "analysis_status": analysis_status,
            "summary_line": combined_summary,
            "warnings": warnings,
        }
        if dump_rep is not None:
            out_payload["dump"] = dump_rep
        return out_payload

    if action == "auto":
        pid = int(params["pid"]) if params.get("pid") not in (None, "") else None
        proc_name = (params.get("process_name") or "").strip() or None
        spawn = bool(params.get("spawn", False))
        warm_ctx = None
        if not (pid or proc_name or spawn):
            pe_k, pe_mt = _stat_mtime_ns(pe_path)
            im_k, im_mt = _stat_mtime_ns(image_path)
            warm_ctx = _CTX_CACHE.get((pe_k, pe_mt, im_k, im_mt))

        auto_out_dir = (params.get("out_dir") or "").strip() or _default_ui_out_dir(pe_path, "vmplens_out")
        rep = pipeline.run_auto_pipeline(
            pe_path,
            out_dir=auto_out_dir,
            image_path=image_path,
            pid=pid,
            process_name=proc_name,
            spawn=spawn,
            timeout_sec=float(params.get("timeout_sec", 15.0)),
            keep_alive=bool(params.get("keep_alive", False)),
            with_minidump=bool(params.get("with_minidump", True)),
            full_minidump=bool(params.get("full_minidump", False)),
            minidump_path=minidump_path,
            context_path=params.get("context_path") or None,
            trace_path=params.get("trace_path") or None,
            compare_trace_path=params.get("compare_trace_path") or None,
            lab_dir=lab_dir,
            triage_top_k=int(params.get("top_triage", 20)),
            decompile_top_k=int(params.get("top_decompile", 5)),
            decompile_mode=str(params.get("mode", "auto")),
            progress_cb=emit_progress,
            ctx=warm_ctx,
        )
        summary_md_text = ""
        if rep.get("summary_markdown_path") and Path(rep["summary_markdown_path"]).is_file():
            summary_md_text = Path(rep["summary_markdown_path"]).read_text(encoding="utf-8", errors="replace")
        ai_context_md_text = ""
        ai_ctx_p = rep.get("ai_context_markdown_path") or (rep.get("artifacts") or {}).get("ai_context_markdown")
        if ai_ctx_p and Path(ai_ctx_p).is_file():
            ai_context_md_text = Path(ai_ctx_p).read_text(encoding="utf-8", errors="replace")
        pseudo_c_text = ""
        if rep.get("decompiled_c_path") and Path(rep["decompiled_c_path"]).is_file():
            pseudo_c_text = Path(rep["decompiled_c_path"]).read_text(encoding="utf-8", errors="replace")

        diag_obj = None
        diag_path = (rep.get("artifacts") or {}).get("diagnostics_json")
        if diag_path and Path(diag_path).is_file():
            try:
                diag_obj = json.loads(Path(diag_path).read_text(encoding="utf-8", errors="replace"))
            except Exception:
                diag_obj = None

        captured_img = (rep.get("artifacts") or {}).get("runtime_image") or image_path
        inspect_after = fast_pe_inspect(pe_path, captured_img) if captured_img else None
        return {
            "report": rep,
            "summary_markdown": summary_md_text,
            "ai_context_markdown": ai_context_md_text,
            "pseudo_c": pseudo_c_text,
            "diagnostics": diag_obj,
            "inspect": inspect_after,
        }

    if action == "mechanisms_census":
        ctx, cache_hit = _get_cached_context(pe_path, image_path, emit_progress)
        emit_progress(55, "Scanning M2-M10 VM protection mechanisms & version profile...")
        mech = _call_with_optional_ctx(semantics.scan_vm_mechanisms, pe_path, image_path=image_path, ctx=ctx)
        res = ctx.result
        top_clusters = [
            {
                "shape_hash": cl.key,
                "trait": cl.trait.value,
                "count": cl.copies,
                "representative_rva": f"0x{cl.representative.entry:X}",
                "mnemonic_skeleton": [ins.mn for ins in cl.representative.insns[:12]],
            }
            for cl in sorted(res.clusters, key=lambda c: -c.copies)[:30]
        ]
        regs_d = None
        if res.registers is not None:
            regs_d = res.registers.to_dict() if hasattr(res.registers, "to_dict") else str(res.registers)
        return {
            "cache_hit": cache_hit,
            "mechanisms": mech,
            "census": {
                "entry_count": len(res.entries),
                "chain_count": len(res.chains),
                "cluster_count": len(res.clusters),
                "vm_enter_count": len(ctx.vm_enters),
                "effective_image_base": f"0x{ctx.effective_base:X}",
                "coverage": res.coverage,
                "registers": regs_d,
                "diagnostics": list(res.diagnostics),
                "top_clusters": top_clusters,
            },
        }

    if action == "triage":
        ctx, cache_hit = _get_cached_context(pe_path, image_path, emit_progress)
        top_k = int(params.get("top_k", 40))
        fd_p = params.get("funcs_dump_path") or None
        t_key = (top_k, str(lab_dir or ""), str(fd_p or ""))
        t_cache: dict[tuple[int, str, str], dict[str, Any]] = getattr(ctx, "_vmplens_triage_cache", None) or {}
        if t_key in t_cache:
            rep = dict(t_cache[t_key])
            rep["cache_hit"] = True
            return rep
        emit_progress(55, "Scoring IDF API domains, VM_SANDWICH gates & virtualized entrypoints...")
        rep = triage.triage_binary(
            pe_path,
            image_path=image_path,
            lab_dir=lab_dir,
            funcs_dump_path=fd_p,
            top_k=top_k,
            preview_devirt_top=0,
            ctx=ctx,
        )
        t_cache[t_key] = rep
        setattr(ctx, "_vmplens_triage_cache", t_cache)
        rep = dict(rep)
        rep["cache_hit"] = cache_hit
        return rep

    if action == "disasm_native":
        at_rva = params.get("at_rva")
        if not at_rva:
            raise ValueError("Specify target native function RVA/VA (at_rva).")
        ctx, ctx_hit = _get_cached_context(pe_path, image_path, emit_progress)
        emit_progress(55, f"Disassembling & penetrating VMP inline stubs at {at_rva}...")
        rep, dis_hit = query_ops.get_cached_disasm(
            ctx,
            pe_path,
            at_rva,
            image_path=image_path,
            lab_dir=lab_dir,
            max_insns=int(params.get("max_insns", 220)),
        )
        rep["cache_hit"] = bool(ctx_hit or dis_hit)
        rep["disasm_cache_hit"] = dis_hit
        return rep

    if action == "inspect_functions_batch":
        at_rvas = params.get("at_rvas")
        if not at_rvas:
            raise ValueError("Specify target RVAs (at_rvas).")
        ctx, ctx_hit = _get_cached_context(pe_path, image_path, emit_progress)
        emit_progress(50, "Batch-inspecting native/hybrid functions on warm context...")
        rep = query_ops.inspect_functions_batch(
            ctx,
            pe_path,
            at_rvas,
            image_path=image_path,
            lab_dir=lab_dir,
            max_insns=int(params.get("max_insns", 200)),
        )
        rep["context_cache_hit"] = ctx_hit
        return rep

    if action == "read_memory":
        at_rva = params.get("at_rva")
        if at_rva is None or str(at_rva).strip() == "":
            raise ValueError("Specify target RVA/VA (at_rva).")
        ctx, ctx_hit = _get_cached_context(pe_path, image_path, emit_progress)
        rep = query_ops.read_memory(
            ctx,
            at_rva=at_rva,
            size=int(params.get("size", 128)),
            mode=str(params.get("mode", "auto")),
            lab_dir=lab_dir,
        )
        rep["cache_hit"] = ctx_hit
        return rep

    if action == "callgraph_neighbors":
        at_rva = params.get("at_rva")
        if not at_rva:
            raise ValueError("Specify target function RVA/VA (at_rva).")
        ctx, ctx_hit = _get_cached_context(pe_path, image_path, emit_progress)
        rep = query_ops.callgraph_neighbors(
            ctx,
            pe_path,
            at_rva=at_rva,
            max_callers=int(params.get("max_callers", 30)),
            max_callees=int(params.get("max_callees", 40)),
            image_path=image_path,
            lab_dir=lab_dir,
            project_id=params.get("project_id") or None,
        )
        rep["cache_hit"] = ctx_hit
        return rep

    if action == "sweep_callsites":
        ctx, ctx_hit = _get_cached_context(pe_path, image_path, emit_progress)
        emit_progress(50, "Sweeping cross-section callsites & folding argument/command matrix...")
        rep = query_ops.sweep_callsites(
            ctx,
            target_rvas=params.get("target_rvas"),
            vmt_slots=params.get("vmt_slots"),
            include_vm_sections=bool(params.get("include_vm_sections", True)),
            max_callsites_per_target=int(params.get("max_callsites_per_target", 80)),
            lab_dir=lab_dir,
        )
        rep["cache_hit"] = ctx_hit
        return rep

    if action == "search_bytes_or_const":
        q_val = str(params.get("query") or "").strip()
        if not q_val:
            raise ValueError("Specify search query.")
        ctx, ctx_hit = _get_cached_context(pe_path, image_path, emit_progress)
        rep = query_ops.search_bytes_or_const(
            ctx,
            query=q_val,
            section=params.get("section") or None,
            limit=int(params.get("limit", 40)),
        )
        rep["cache_hit"] = ctx_hit
        return rep

    if action == "xrefs":
        ctx, ctx_hit = _get_cached_context(pe_path, image_path, emit_progress)
        emit_progress(50, "Building/filtering bidirectional API / VM_ENTER / String / IOCTL cross-references...")
        full_rep, xrefs_hit = _get_cached_xrefs_full(
            ctx,
            pe_path,
            image_path=image_path,
            lab_dir=lab_dir,
            funcs_dump_path=params.get("funcs_dump_path") or None,
        )
        rep = xrefs.filter_xrefs_report(
            full_rep,
            query=params.get("query") or None,
            limit=int(params.get("limit", 300)),
        )
        rep["cache_hit"] = bool(ctx_hit or xrefs_hit)
        rep["xrefs_cache_hit"] = xrefs_hit
        return rep

    if action == "vmt_resolve":
        ctx, cache_hit = _get_cached_context(pe_path, image_path, emit_progress)
        emit_progress(40, "Analyzing C++ VMT tables, inheritance diff & MFC AFX_MSGMAP routing...")
        vmt_rep = _call_with_optional_ctx(
            vmt.analyze_vmt,
            pe_path,
            image_path=image_path,
            table_rva=params.get("table_rva") or None,
            compare_table_rva=params.get("compare_table_rva") or None,
            funcs_dump_path=params.get("funcs_dump_path") or None,
            slot_offset=params.get("slot_offset") or None,
            max_entries=int(params.get("max_entries", 128)),
            include_mfc_msgmaps=bool(params.get("include_mfc_msgmaps", True)),
            ctx=ctx,
        )
        emit_progress(75, "Resolving M1/M4 obfuscated import & relocation stubs...")
        stubs_rep = _call_with_optional_ctx(
            semantics.resolve_all_stubs,
            pe_path,
            image_path=image_path,
            lab_dir=lab_dir,
            entry_rva=params.get("entry_rva") or None,
            limit=int(params.get("limit", 120)),
            ctx=ctx,
        )
        return {"cache_hit": cache_hit, "vmt": vmt_rep, "stubs": stubs_rep}

    if action == "diff":
        if not image_path:
            raise ValueError("Bind an unpacked runtime image.bin before running Memory Snapshot Diff.")
        ctx, ctx_hit = _get_cached_context(pe_path, image_path, emit_progress)
        before_p = params.get("before_image_path") or None
        min_len = int(params.get("min_len", 5))
        diff_cache: dict[tuple[str, int], dict[str, Any]] = getattr(ctx, "_vmplens_diff_cache", None) or {}
        d_key = (str(before_p or ""), min_len)
        diff_hit = d_key in diff_cache
        if diff_hit:
            base_rep = diff_cache[d_key]
        else:
            emit_progress(35, "Diffing runtime image against baseline PE for decrypted strings & GUIDs...")
            base_rep = correlate.diff_images(
                pe_path,
                after_image_path=image_path,
                before_image_path=before_p,
                min_str_len=min_len,
            )
            diff_cache[d_key] = base_rep
            setattr(ctx, "_vmplens_diff_cache", diff_cache)

        rep = dict(base_rep)
        all_strs = base_rep.get("new_runtime_strings") or []
        rep["total_new_strings_count"] = len(all_strs)
        rep["diff_cache_hit"] = diff_hit
        rep["cache_hit"] = bool(ctx_hit or diff_hit)
        kw = str(params.get("keyword") or "").strip()
        is_regex = bool(params.get("is_regex", False))
        max_lim = max(1, min(int(params.get("limit") or 1500), 1500))
        if kw:
            if is_regex:
                rx = re.compile(kw, re.I)
                matched = [s for s in all_strs if rx.search(str(s.get("value") or ""))]
            else:
                kw_low = kw.lower()
                matched = [s for s in all_strs if kw_low in str(s.get("value") or "").lower()]
            rep["matched_count"] = len(matched)
            rep["new_runtime_strings"] = matched[:max_lim]
            rep["strings_truncated_for_ui"] = len(matched) > max_lim
        else:
            rep["matched_count"] = len(all_strs)
            if len(all_strs) > max_lim:
                rep["new_runtime_strings"] = all_strs[:max_lim]
                rep["strings_truncated_for_ui"] = True
        return rep

    if action == "correlate":
        trace_in = params.get("trace_input")
        if not trace_in:
            raise ValueError("Provide a runtime stack trace file or text for LCA correlation.")
        ctx, cache_hit = _get_cached_context(pe_path, image_path, emit_progress)
        emit_progress(55, "Correlating callstack frames & locating LCA decision gates...")
        rep = correlate.correlate_trace(
            pe_path,
            trace_input=trace_in,
            image_path=image_path,
            compare_trace_input=params.get("compare_trace_input") or None,
            module_base=params.get("module_base") or None,
            lab_dir=lab_dir,
            ctx=ctx,
        )
        rep["cache_hit"] = cache_hit
        return rep

    if action == "cfg_auto":
        at_rva = params.get("at_rva")
        if not at_rva:
            raise ValueError("Specify target callsite or VM_ENTER RVA (--at).")
        ctx, cache_hit = _get_cached_context(pe_path, image_path, emit_progress)
        emit_progress(35, f"Running hybrid CFG: trying static virtual CFG at {at_rva}...")
        static_err: str | None = None
        rep: dict[str, Any] | None = None
        try:
            rep = _call_with_optional_ctx(
                devirt.trace_bytecode_cfg,
                pe_path,
                image_path=image_path,
                at_rva=at_rva,
                pushed_key=params.get("pushed_key") or None,
                max_blocks=int(params.get("max_blocks", 48)),
                max_steps_per_block=int(params.get("max_steps", 128)),
                solve_constraints=bool(params.get("solve", True)),
                ctx=ctx,
            )
        except Exception as exc:
            static_err = f"{type(exc).__name__}: {exc}"

        blocks = (rep or {}).get("virtual_blocks") or (rep or {}).get("blocks") or []
        static_ok = bool(rep and not rep.get("error") and len(blocks) >= 1 and rep.get("is_complete", True))
        if static_ok and rep is not None:
            rep["engine_used"] = "devirt_cfg"
            rep["cache_hit"] = cache_hit
            return rep

        emit_progress(58, f"Static CFG incomplete/blocked ({static_err or 'partial'}); switching to Unicorn+Z3 emulate...")
        emu_rep = _call_with_optional_ctx(
            emulate.emulate_vm_function,
            pe_path,
            image_path=image_path,
            at_rva=at_rva,
            pushed_key=params.get("pushed_key") or None,
            minidump_path=minidump_path,
            context_data=params.get("context_path") or None,
            explore_branches=bool(params.get("explore_branches", True)),
            force_predicates=bool(params.get("force_predicates", True)),
            max_paths=int(params.get("max_paths", 8)),
            max_insns_per_path=int(params.get("max_insns", 250000)),
            ctx=ctx,
        )
        emu_rep["engine_used"] = "emulate"
        if static_err:
            emu_rep["static_fallback_reason"] = static_err
        emu_rep["cache_hit"] = cache_hit
        return emu_rep

    if action == "devirt_cfg":
        at_rva = params.get("at_rva")
        if not at_rva:
            raise ValueError("Specify target callsite or VM_ENTER RVA (--at).")
        ctx, cache_hit = _get_cached_context(pe_path, image_path, emit_progress)
        emit_progress(42, f"Reconstructing static Virtual CFG at {at_rva}...")
        rep = _call_with_optional_ctx(
            devirt.trace_bytecode_cfg,
            pe_path,
            image_path=image_path,
            at_rva=at_rva,
            pushed_key=params.get("pushed_key") or None,
            max_blocks=int(params.get("max_blocks", 48)),
            max_steps_per_block=int(params.get("max_steps", 128)),
            solve_constraints=bool(params.get("solve", True)),
            ctx=ctx,
        )
        rep["cache_hit"] = cache_hit
        return rep

    if action == "lift":
        at_rva = params.get("at_rva")
        if not at_rva:
            raise ValueError("Specify handler RVA/VA to lift.")
        ctx, _ = _get_cached_context(pe_path, image_path, emit_progress)
        raw_at = int(str(at_rva), 0)
        if raw_at >= ctx.sample.size_of_image and raw_at >= ctx.effective_base:
            rva = raw_at - ctx.effective_base
        elif raw_at >= ctx.sample.size_of_image and raw_at >= ctx.sample.image_base:
            rva = raw_at - ctx.sample.image_base
        else:
            rva = raw_at
        emit_progress(60, f"Lifting handler semantics & chain liveness at 0x{rva:X}...")
        res = semantics.lift_handler(ctx.image, ctx.sample, rva, max_hops=int(params.get("hops", 8)))
        return res.to_dict()

    if action == "emulate":
        at_rva = params.get("at_rva")
        if not at_rva:
            raise ValueError("Specify target callsite or VM_ENTER RVA (--at) for Unicorn emulation.")
        ctx, cache_hit = _get_cached_context(pe_path, image_path, emit_progress)
        emit_progress(45, f"Running hardened Unicorn+Z3 concolic micro-emulation at {at_rva}...")
        rep = _call_with_optional_ctx(
            emulate.emulate_vm_function,
            pe_path,
            image_path=image_path,
            at_rva=at_rva,
            pushed_key=params.get("pushed_key") or None,
            minidump_path=minidump_path,
            context_data=params.get("context_path") or None,
            explore_branches=bool(params.get("explore_branches", True)),
            force_predicates=bool(params.get("force_predicates", True)),
            max_paths=int(params.get("max_paths", 8)),
            max_insns_per_path=int(params.get("max_insns", 250000)),
            ctx=ctx,
        )
        rep["cache_hit"] = cache_hit
        return rep

    if action == "decompile":
        ctx, cache_hit = _get_cached_context(pe_path, image_path, emit_progress)
        raw_at = (params.get("at_rvas") or "").strip()
        at_list = [x.strip() for x in raw_at.split(",") if x.strip()] if raw_at else None
        top_k = int(params.get("top_triage_k", 0))
        if not at_list and top_k <= 0:
            top_k = 2

        out_pe_path = (params.get("out_pe_path") or "").strip() or None
        out_c_path = (params.get("out_c_path") or "").strip() or None
        if params.get("export_devirt_pe") and not out_pe_path:
            p_pe = Path(pe_path).resolve()
            out_dir = p_pe.parent / f"vmplens_out_{p_pe.stem}"
            out_dir.mkdir(parents=True, exist_ok=True)
            ext = p_pe.suffix or ".exe"
            out_pe_path = str(out_dir / f"{p_pe.stem}_devirt{ext}")
            if not out_c_path:
                out_c_path = str(out_dir / "decompiled_ui.c")

        emit_progress(50, "Running 6-pass VIR SSA optimization, Pseudo-C structuring & Keystone recompilation...")
        rep = codegen.decompile_batch(
            pe_path,
            image_path=image_path,
            at_rvas=at_list,
            pushed_key=params.get("pushed_key") or None,
            top_triage_k=top_k,
            mode=str(params.get("mode", "auto")),
            minidump_path=minidump_path,
            context_data=params.get("context_path") or None,
            explore_branches=bool(params.get("explore_branches", True)),
            force_predicates=bool(params.get("force_predicates", True)),
            out_c_path=out_c_path,
            out_pe_path=out_pe_path,
            ctx=ctx,
        )
        rep["cache_hit"] = cache_hit
        return rep

    if action == "snapshot_script":
        ctx, cache_hit = _get_cached_context(pe_path, image_path, emit_progress)
        emit_progress(55, "Generating Frida / WinDbg context-capture script...")
        rep = _call_with_optional_ctx(
            emulate.generate_snapshot_script,
            pe_path,
            image_path=image_path,
            at_rva=params.get("at_rva") or None,
            top_triage_k=int(params.get("top_triage_k", 3)),
            backend=str(params.get("backend", "frida")),
            ctx=ctx,
        )
        rep["cache_hit"] = cache_hit
        return rep

    if action == "diagnostics":
        ctx, cache_hit = _get_cached_context(pe_path, image_path, emit_progress)
        with_decompile = bool(params.get("with_decompile", False))
        p_pe = Path(pe_path).expanduser().resolve()

        # Discover existing auto-pipeline artifacts in sibling or CWD output folders when present
        cand_dirs: list[Path] = []
        if params.get("out_dir"):
            cand_dirs.append(Path(str(params["out_dir"])).expanduser().resolve())
        cand_dirs.append(p_pe.parent / f"vmplens_out_{p_pe.stem}")
        cand_dirs.append(Path.cwd() / f"vmplens_out_{p_pe.stem}")
        if image_path:
            img_p = Path(image_path).expanduser().resolve()
            if img_p.parent.name == "dump":
                cand_dirs.append(img_p.parent.parent)

        existing_decomp = None
        existing_mech = None
        existing_timings = None
        existing_warnings = None
        target_out_dir: Path | None = None
        for d_cand in cand_dirs:
            if d_cand.is_dir():
                if target_out_dir is None:
                    target_out_dir = d_cand
                dec_f = d_cand / "decompile.json"
                if existing_decomp is None and not with_decompile and dec_f.is_file():
                    try:
                        existing_decomp = json.loads(dec_f.read_text(encoding="utf-8", errors="replace"))
                    except Exception:
                        pass
                mech_f = d_cand / "mechanisms.json"
                if existing_mech is None and mech_f.is_file():
                    try:
                        existing_mech = json.loads(mech_f.read_text(encoding="utf-8", errors="replace"))
                    except Exception:
                        pass
                sum_f = d_cand / "auto_report.json"
                if existing_timings is None and sum_f.is_file():
                    try:
                        s_obj = json.loads(sum_f.read_text(encoding="utf-8", errors="replace"))
                        existing_timings = s_obj.get("stage_timings_sec")
                        existing_warnings = s_obj.get("warnings")
                    except Exception:
                        pass

        emit_progress(52, "Auditing M1/M4 stubs, VM_ENTER hubs, decompiled paths & IR smells...")
        rep = diagnostics.build_diagnostics_report(
            pe_path,
            image_path=image_path,
            lab_dir=lab_dir,
            minidump_path=minidump_path,
            ctx=ctx,
            mech_rep=existing_mech,
            decomp_rep=existing_decomp,
            stage_timings_sec=existing_timings,
            warnings=existing_warnings,
            run_sample_decompile_if_missing=with_decompile,
        )
        rep["cache_hit"] = cache_hit
        if target_out_dir is not None and os.access(target_out_dir, os.W_OK):
            diag_file = target_out_dir / "diagnostics.json"
            try:
                diag_file.write_text(json.dumps(rep, indent=2, ensure_ascii=False), encoding="utf-8")
                rep["diagnostics_json_path"] = str(diag_file)
            except OSError:
                pass
        return rep

    raise ValueError(f"Unknown UI worker action: {action}")


def _sanitize_json_numbers(val: Any) -> Any:
    if isinstance(val, float):
        return None if not math.isfinite(val) else val
    if isinstance(val, dict):
        return {k: _sanitize_json_numbers(v) for k, v in val.items()}
    if isinstance(val, list):
        return [_sanitize_json_numbers(x) for x in val]
    if isinstance(val, tuple):
        return [_sanitize_json_numbers(x) for x in val]
    return val


def main() -> int:
    global _IPC_OUT
    try:
        sys.stdin.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    # Reserve `ipc_out` strictly for framed JSONL on the duplicated OS fd 1;
    # route both Python print() and native C fd 1 writes to stderr.
    if _IPC_OUT is not None:
        ipc_out = _IPC_OUT
    else:
        try:
            _ipc_fd = os.dup(1)
            os.dup2(2, 1)
            ipc_out = os.fdopen(_ipc_fd, "w", encoding="utf-8", buffering=1)
        except Exception:
            try:
                sys.stdout.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass
            ipc_out = sys.stdout
        _IPC_OUT = ipc_out
    sys.stdout = sys.stderr

    def _send(obj: dict[str, Any]) -> None:
        try:
            payload = json.dumps(obj, ensure_ascii=False, allow_nan=False)
        except ValueError:
            payload = json.dumps(_sanitize_json_numbers(obj), ensure_ascii=False, allow_nan=False)
        ipc_out.write(IPC_PREFIX + payload + "\n")
        ipc_out.flush()

    _send({"type": "ready", "pid": os.getpid(), "capabilities": _capabilities()})

    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError as exc:
            _send({"type": "protocol_error", "error": f"Invalid JSON request: {exc}"})
            continue

        if req.get("cmd") == "shutdown":
            _send({"type": "bye"})
            return 0

        job_id = str(req.get("job_id") or "")
        action = str(req.get("action") or "")
        params = dict(req.get("params") or {})
        t0 = time.perf_counter()

        def _emit_progress(pct: int, message: str) -> None:
            _send({
                "type": "progress",
                "job_id": job_id,
                "pct": int(max(0, min(99, pct))),
                "message": str(message),
                "elapsed_sec": round(time.perf_counter() - t0, 3),
            })

        try:
            _emit_progress(5, f"Dispatching '{action}' to isolated worker (PID {os.getpid()})...")
            result = _handle_action(action, params, _emit_progress)
            _send({
                "type": "result",
                "job_id": job_id,
                "ok": True,
                "elapsed_sec": round(time.perf_counter() - t0, 3),
                "result": result,
            })
        except Exception as exc:
            _send({
                "type": "result",
                "job_id": job_id,
                "ok": False,
                "elapsed_sec": round(time.perf_counter() - t0, 3),
                "error": f"{type(exc).__name__}: {exc}",
                "traceback": traceback.format_exc(limit=6),
            })

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
