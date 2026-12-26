"""Non-blocking loopback HTTP + SSE server and hard-cancellable Worker Supervisor.

Guarantees:
  * **Loopback-only + Token/Host/Origin security**: Prevents cross-origin CSRF and DNS rebinding.
  * **Zero main-server blocking**: ``/api/inspect``, ``/api/ping``, and ``/api/processes`` run
    independently of the heavy worker subprocess so the UI never freezes.
  * **Sub-5ms hard cancellation**: ``POST /api/jobs/<id>/cancel`` invokes ``proc.kill()``
    (Win32 ``TerminateProcess``) on the isolated worker and transparently respawns a clean worker.
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field
import hmac
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import mimetypes
import os
from pathlib import Path
import queue
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
from typing import Any
from urllib.parse import parse_qs, urlparse
import uuid
import webbrowser

from .. import __version__, driver_inspect, dumper, exec_tools
from .ai_context_aggregator import build_aggregated_ai_context
from .fast_pe import fast_pe_inspect
from .llm_client import (
    DEFAULT_MAX_ROUNDS,
    normalize_execution_mode,
    run_chat_stream,
    sdk_capabilities,
    test_connection,
)
from .llm_config import LlmConfigStore
from .llm_transport import register_abort_hook, snapshot_abort_hooks, unregister_abort_hook
from .win_dialog import open_native_file_dialog, reveal_in_explorer
from .worker import IPC_PREFIX
from .workspace_store import WorkspaceStore

ASSETS_DIR = Path(__file__).resolve().parent / "assets"
COOKIE_NAME = "vmplens_ui_session"
_MAX_AUDIT_LOG_BYTES = 5 * 1024 * 1024


def _default_ui_job_log_path() -> Path:
    env_override = (os.environ.get("VMPLENS_UI_JOB_LOG") or "").strip()
    if env_override:
        return Path(env_override).expanduser()
    return Path.home() / ".vmplens" / "logs" / "ui_jobs.jsonl"


def _default_ai_chat_log_path() -> Path:
    env_override = (os.environ.get("VMPLENS_AI_CHAT_LOG") or "").strip()
    if env_override:
        return Path(env_override).expanduser()
    return Path.home() / ".vmplens" / "logs" / "ai_chats.jsonl"


def _collect_project_reference_ioctls(workspace: WorkspaceStore, project_id: str | None) -> list[str]:
    """Gather IOCTL constants from the project's primary PE `xrefs` snapshot (if available)
    so attached `.sys` kernel drivers can auto-match handler branches against primary callsites."""
    if not project_id:
        return []
    out: list[str] = []
    seen: set[str] = set()
    try:
        xr = workspace.load_snapshot(project_id, "xrefs", target_id="primary")
        if isinstance(xr, dict):
            for ic in (xr.get("ioctl_constants") or xr.get("constant_xrefs") or []):
                val = ic.get("value") if isinstance(ic, dict) else ic
                if isinstance(val, str) and val.strip():
                    k = val.strip().upper()
                    try:
                        iv = int(k, 0) & 0xFFFFFFFF
                        dev_t = (iv >> 16) & 0xFFFF
                        fn_c = (iv >> 2) & 0x0FFF
                        # Filter legacy pre-v1.13.1 Win32/GUI false positives (e.g. 0x000106C0, 0x00020660)
                        if dev_t in (0x0001, 0x0002, 0x0004) and not ((1 <= fn_c <= 0x0FF) or (0x800 <= fn_c <= 0x0FFF)):
                            continue
                    except ValueError:
                        pass
                    if k not in seen:
                        seen.add(k)
                        out.append(k)
    except Exception:
        pass
    return out[:120]


def _collect_project_preferred_host_processes(
    workspace: WorkspaceStore,
    project_id: str,
    target_pe_path: str | None = None,
) -> list[str]:
    """Build priority-ordered candidate host executable names for live DLL/EXE runtime capture."""
    out: list[str] = []
    seen: set[str] = set()

    def _add(name_or_path: str | None) -> None:
        s = Path(str(name_or_path or "")).name.strip()
        if s and s.lower().endswith(".exe") and s.lower() not in seen:
            seen.add(s.lower())
            out.append(s)

    if target_pe_path:
        _add(target_pe_path)
    try:
        targets = workspace.list_targets(project_id)
        for t in targets:
            if t.get("is_primary"):
                _add(t.get("file_path") or t.get("label"))
        for t in targets:
            if not t.get("is_primary") and str(t.get("pe_kind") or "").upper() == "EXE":
                _add(t.get("file_path") or t.get("label"))
    except Exception:
        pass
    return out


def _default_target_dump_dir(
    workspace: WorkspaceStore,
    project_id: str,
    target_id: str | None,
    pe_path: str | None,
) -> str | None:
    """Return an isolated persistent dump directory inside the project's workspace folder."""
    pid_s = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(project_id or "").strip()).strip("._")
    if not pid_s:
        return None
    raw_sub = str(target_id or "").strip() or (Path(pe_path).stem if pe_path else "module")
    tid_s = re.sub(r"[^A-Za-z0-9_.-]+", "_", raw_sub).strip("._") or "module"
    return str(workspace.root_dir / "projects" / pid_s / "dumps" / tid_s)


def _resolve_job_target_id(
    workspace: WorkspaceStore,
    project_id: str,
    params: dict[str, Any],
) -> tuple[str | None, bool]:
    """Resolve ``(target_id, is_primary)`` for a completed background worker job."""
    explicit_tid = str(params.get("target_id") or "").strip()
    targets = workspace.list_targets(project_id)
    if explicit_tid:
        for t in targets:
            if t["id"] == explicit_tid:
                return t["id"], bool(t["is_primary"])
    job_pe = str(params.get("pe_path") or "").strip()
    if job_pe:
        try:
            job_norm = os.path.normcase(str(Path(job_pe).expanduser().resolve()))
        except OSError:
            job_norm = os.path.normcase(job_pe)
        for t in targets:
            try:
                t_norm = os.path.normcase(str(Path(t["file_path"]).expanduser().resolve()))
            except OSError:
                t_norm = os.path.normcase(t["file_path"])
            if t_norm == job_norm:
                return t["id"], bool(t["is_primary"])
    return None, True


def _persist_job_snapshot_to_workspace(
    workspace: WorkspaceStore,
    project_id: str | None,
    action: str,
    params: dict[str, Any],
    result: Any,
) -> None:
    """Automatically persist completed Worker analysis outputs into the target's
    compressed snapshot store (non-fatal; never disrupts job completion)."""
    if not project_id or not isinstance(result, dict):
        return
    try:
        tid, is_prim = _resolve_job_target_id(workspace, project_id, params)
        if action in ("analyze_target", "dump_and_analyze_target"):
            prof = result.get("module_profile") if isinstance(result.get("module_profile"), dict) else None
            xr_res = result.get("xrefs") if isinstance(result.get("xrefs"), dict) else None
            tr_res = result.get("triage") if isinstance(result.get("triage"), dict) else None
            mc_res = result.get("mechanisms") if isinstance(result.get("mechanisms"), dict) else None
            if prof:
                workspace.save_snapshot(
                    project_id,
                    "module_profile",
                    prof,
                    summary=str(prof.get("summary_line") or "module")[:160],
                    target_id=tid,
                )
            if xr_res:
                xs = xr_res.get("summary") or {}
                payload_xr = dict(xr_res)
                payload_xr["_ui_query"] = ""
                workspace.save_snapshot(
                    project_id,
                    "xrefs",
                    payload_xr,
                    summary=f"{xs.get('total_unique_apis', 0)} APIs, {xs.get('total_string_xrefs', 0)} strings",
                    target_id=tid,
                )
            elif tid and not is_prim and result.get("needs_runtime_dump"):
                # Purge stale empty 0/0 xrefs snapshot from earlier runs on zero-raw VMP modules
                workspace.delete_snapshot(project_id, "xrefs", target_id=tid)
            if tr_res:
                ts = tr_res.get("summary") or {}
                workspace.save_snapshot(
                    project_id,
                    "triage",
                    tr_res,
                    summary=f"{ts.get('scored_business_functions', 0)}/{ts.get('discovered_functions', 0)} fns",
                    target_id=tid,
                )
            elif tid and not is_prim and result.get("needs_runtime_dump"):
                workspace.delete_snapshot(project_id, "triage", target_id=tid)
            if mc_res:
                m_inner = mc_res.get("mechanisms") or {}
                vp_m = m_inner.get("vmp_profile") or {}
                workspace.save_snapshot(
                    project_id,
                    "mechanisms",
                    mc_res,
                    summary=str(vp_m.get("display_name") or vp_m.get("generation") or "M2-M10"),
                    target_id=tid,
                )
            if tid and prof:
                xs = (xr_res or {}).get("summary") or {}
                ts = (tr_res or {}).get("summary") or {}
                an_status = str(
                    result.get("analysis_status")
                    or ("metadata_only_needs_dump" if (result.get("needs_runtime_dump") and not xr_res) else "complete")
                )
                patch_at: dict[str, Any] = {
                    "driver_summary": {
                        "is_kernel_driver": bool(prof.get("is_kernel_driver")),
                        "driver_framework": prof.get("driver_framework") or "",
                        "driver_entry_rva": prof.get("driver_entry_rva") or "",
                        "device_names": (prof.get("device_names") or [])[:8],
                        "symbolic_links": (prof.get("symbolic_links") or [])[:8],
                        "matched_ioctls": [m.get("code") for m in (prof.get("matched_ioctls") or [])[:12]],
                        "ioctl_count": len(prof.get("ioctl_candidates") or []),
                        "exports_count": int(prof.get("exports_count") or 0),
                        "imports_dll_count": int(prof.get("imports_dll_count") or 0),
                        "xrefs_apis": int(xs.get("total_unique_apis") or 0),
                        "xrefs_strings": int(xs.get("total_string_xrefs") or 0),
                        "triage_scored": int(ts.get("scored_business_functions") or 0),
                        "triage_total": int(ts.get("discovered_functions") or 0),
                        "needs_runtime_dump": bool(result.get("needs_runtime_dump")),
                        "analysis_status": an_status,
                        "analyzed": an_status == "complete",
                        "summary_line": str(result.get("summary_line") or prof.get("summary_line") or ""),
                    },
                }
                if action == "dump_and_analyze_target" and result.get("image_path"):
                    patch_at["image_path"] = str(result["image_path"])
                    patch_at["lab_dir"] = str(result.get("lab_dir") or Path(str(result["image_path"])).parent)
                if prof.get("arch"):
                    patch_at["arch"] = str(prof["arch"])
                if prof.get("pe_kind"):
                    patch_at["pe_kind"] = str(prof["pe_kind"])
                if prof.get("vmp_summary"):
                    patch_at["vmp_summary"] = str(prof["vmp_summary"])
                workspace.update_target(project_id, tid, patch_at)
        elif action == "inspect_module":
            workspace.save_snapshot(
                project_id,
                "module_profile",
                result,
                summary=str(result.get("summary_line") or result.get("driver_framework") or "module")[:160],
                target_id=tid,
            )
            if tid:
                patch_m: dict[str, Any] = {
                    "driver_summary": {
                        "is_kernel_driver": bool(result.get("is_kernel_driver")),
                        "driver_framework": result.get("driver_framework") or "",
                        "driver_entry_rva": result.get("driver_entry_rva") or "",
                        "device_names": (result.get("device_names") or [])[:8],
                        "symbolic_links": (result.get("symbolic_links") or [])[:8],
                        "matched_ioctls": [m.get("code") for m in (result.get("matched_ioctls") or [])[:12]],
                        "ioctl_count": len(result.get("ioctl_candidates") or []),
                        "exports_count": int(result.get("exports_count") or 0),
                        "imports_dll_count": int(result.get("imports_dll_count") or 0),
                        "summary_line": str(result.get("summary_line") or ""),
                    },
                }
                if result.get("arch"):
                    patch_m["arch"] = str(result["arch"])
                if result.get("pe_kind"):
                    patch_m["pe_kind"] = str(result["pe_kind"])
                if result.get("vmp_summary"):
                    patch_m["vmp_summary"] = str(result["vmp_summary"])
                workspace.update_target(project_id, tid, patch_m)
        elif action == "mechanisms_census":
            m = result.get("mechanisms") or {}
            vp = m.get("vmp_profile") or {}
            workspace.save_snapshot(
                project_id,
                "mechanisms",
                result,
                summary=str(vp.get("display_name") or vp.get("generation") or "M2-M10"),
                target_id=tid,
            )
            if vp.get("display_name") or vp.get("generation"):
                v_sum = str(vp.get("display_name") or vp.get("generation"))
                if is_prim:
                    workspace.update_project(project_id, {"vmp_summary": v_sum})
                elif tid:
                    workspace.update_target(project_id, tid, {"vmp_summary": v_sum})
        elif action == "triage":
            s = result.get("summary") or {}
            workspace.save_snapshot(
                project_id,
                "triage",
                result,
                summary=f"{s.get('scored_business_functions', 0)}/{s.get('discovered_functions', 0)} fns",
                target_id=tid,
            )
        elif action == "xrefs":
            q_txt = str(params.get("query") or "").strip()
            existing_xr = workspace.load_snapshot(project_id, "xrefs", target_id=tid) if q_txt else None
            has_full_existing = isinstance(existing_xr, dict) and not str(existing_xr.get("_ui_query") or "").strip()
            if (not q_txt) or (not has_full_existing):
                s = result.get("summary") or {}
                payload_xr = dict(result)
                payload_xr["_ui_query"] = q_txt
                q_suffix = f" [q={q_txt[:24]}]" if q_txt else ""
                workspace.save_snapshot(
                    project_id,
                    "xrefs",
                    payload_xr,
                    summary=f"{s.get('total_unique_apis', 0)} APIs, {s.get('total_string_xrefs', 0)} strings{q_suffix}",
                    target_id=tid,
                )
        elif action == "vmt_resolve":
            vr = result.get("vmt") or {}
            sr = result.get("stubs") or {}
            payload_vmt = dict(result)
            payload_vmt["_ui_table_rva"] = str(params.get("table_rva") or "").strip()
            payload_vmt["_ui_compare_table_rva"] = str(params.get("compare_table_rva") or "").strip()
            payload_vmt["_ui_slot_offset"] = str(params.get("slot_offset") or "").strip()
            mfc_cnt = len(vr.get("mfc_message_maps") or [])
            mfc_note = f", {mfc_cnt} MFC maps" if mfc_cnt else ""
            workspace.save_snapshot(
                project_id,
                "vmt",
                payload_vmt,
                summary=f"{vr.get('method_count', 0)} slots, {sr.get('resolved_count', 0)} stubs{mfc_note}",
                target_id=tid,
            )
        elif action == "diff":
            kw_txt = str(params.get("keyword") or "").strip()
            existing_df = workspace.load_snapshot(project_id, "diff", target_id=tid) if kw_txt else None
            has_full_df = isinstance(existing_df, dict) and not str(existing_df.get("_ui_keyword") or "").strip()
            if (not kw_txt) or (not has_full_df):
                payload_df = dict(result)
                payload_df["_ui_keyword"] = kw_txt
                workspace.save_snapshot(
                    project_id,
                    "diff",
                    payload_df,
                    summary=f"{result.get('total_new_strings_count', 0)} strs, {len(result.get('new_runtime_guids') or [])} GUIDs",
                    target_id=tid,
                )
        elif action == "correlate":
            lcas = result.get("lca_decision_gates") or []
            ev_cnt = int(result.get("events_parsed") or 0)
            payload_corr = dict(result)
            payload_corr["_ui_trace_input"] = str(params.get("trace_input") or "").strip()
            payload_corr["_ui_compare_trace_input"] = str(params.get("compare_trace_input") or "").strip()
            diff_obj = result.get("differential")
            diff_note = f", split={diff_obj.get('last_shared_function')}" if isinstance(diff_obj, dict) and diff_obj.get("last_shared_function") else ""
            workspace.save_snapshot(
                project_id,
                "correlate",
                payload_corr,
                summary=f"{len(lcas)} LCAs, {ev_cnt} events{diff_note}",
                target_id=tid,
            )
        elif action == "decompile":
            workspace.save_snapshot(
                project_id,
                "decompile",
                result,
                summary=f"{result.get('decompiled_count', 0)} VM fns",
                target_id=tid,
            )
        elif action == "diagnostics":
            tags = result.get("defect_tags") or []
            workspace.save_snapshot(
                project_id,
                "diagnostics",
                result,
                summary=", ".join(str(t) for t in tags[:3]) or "OK",
                target_id=tid,
            )
        elif action == "disasm_native":
            workspace.append_disasm_snapshot(project_id, result, target_id=tid)
        elif action == "dump":
            d = result.get("dump") or {}
            patch: dict[str, Any] = {}
            if d.get("image_path"):
                patch["image_path"] = str(d["image_path"])
            if d.get("out_dir"):
                patch["lab_dir"] = str(d["out_dir"])
            if d.get("minidump_path"):
                patch["minidump_path"] = str(d["minidump_path"])
            if patch:
                if is_prim:
                    workspace.update_project(project_id, patch)
                elif tid:
                    workspace.update_target(project_id, tid, patch)
        elif action == "auto":
            rep = result.get("report") or {}
            patch_a: dict[str, Any] = {}
            if rep.get("out_dir"):
                patch_a["auto_out_dir"] = str(rep["out_dir"])
            if rep.get("effective_image_path"):
                patch_a["image_path"] = str(rep["effective_image_path"])
            if patch_a:
                if is_prim:
                    workspace.update_project(project_id, patch_a)
                elif tid:
                    workspace.update_target(project_id, tid, patch_a)
            auto_docs = {
                "out_dir": rep.get("out_dir") or "",
                "ai_context_markdown": str(result.get("ai_context_markdown") or ""),
                "summary_markdown": str(result.get("summary_markdown") or ""),
            }
            if auto_docs["ai_context_markdown"] or auto_docs["summary_markdown"]:
                workspace.save_snapshot(project_id, "auto_docs", auto_docs, summary="AI_CONTEXT & SUMMARY", target_id=tid)
            if isinstance(result.get("triage"), dict):
                workspace.save_snapshot(project_id, "triage", result["triage"], summary="from auto", target_id=tid)
            if isinstance(result.get("diff"), dict):
                workspace.save_snapshot(project_id, "diff", result["diff"], summary="from auto", target_id=tid)
            if isinstance(result.get("decompile"), dict):
                workspace.save_snapshot(project_id, "decompile", result["decompile"], summary="from auto", target_id=tid)
            if isinstance(result.get("diagnostics"), dict):
                workspace.save_snapshot(project_id, "diagnostics", result["diagnostics"], summary="from auto", target_id=tid)
    except Exception:
        pass


def _hydrate_session_data_from_project(
    workspace: WorkspaceStore,
    project_id: str | None,
    raw_sess_data: dict[str, Any],
) -> tuple[dict[str, Any] | None, dict[str, Any]]:
    """Fill missing live UI session datasets from the project's persisted workspace snapshots
    so Tab 4/5 (xrefs, vmt, diff, correlate) and notes/bookmarks are always available to AI."""
    merged = dict(raw_sess_data) if isinstance(raw_sess_data, dict) else {}
    if not project_id:
        return None, merged
    try:
        proj_obj = workspace.get_project(project_id, include_snapshots=True)
    except Exception:
        return None, merged
    if proj_obj is None:
        return None, merged

    if not merged.get("auto_out_dir") and proj_obj.get("auto_out_dir"):
        merged["auto_out_dir"] = proj_obj["auto_out_dir"]
    if not merged.get("notes_markdown") and proj_obj.get("notes_markdown"):
        merged["notes_markdown"] = proj_obj["notes_markdown"]
    if not merged.get("bookmarks") and proj_obj.get("bookmarks"):
        merged["bookmarks"] = proj_obj["bookmarks"]
    if proj_obj.get("explored_functions"):
        merged_exp: dict[str, dict[str, Any]] = {}
        for ef in proj_obj["explored_functions"]:
            if isinstance(ef, dict) and ef.get("function_rva"):
                merged_exp[str(ef["function_rva"]).upper()] = ef
        for ef in merged.get("explored_functions") or []:
            if isinstance(ef, dict) and ef.get("function_rva"):
                merged_exp[str(ef["function_rva"]).upper()] = ef
        merged["explored_functions"] = list(merged_exp.values())[-40:]

    snaps = proj_obj.get("snapshots") if isinstance(proj_obj.get("snapshots"), dict) else {}
    auto_docs = snaps.get("auto_docs") if isinstance(snaps.get("auto_docs"), dict) else None
    if auto_docs:
        if not merged.get("ai_context_markdown") and auto_docs.get("ai_context_markdown"):
            merged["ai_context_markdown"] = auto_docs["ai_context_markdown"]
        if not merged.get("summary_markdown") and auto_docs.get("summary_markdown"):
            merged["summary_markdown"] = auto_docs["summary_markdown"]
        if not merged.get("auto_out_dir") and auto_docs.get("out_dir"):
            merged["auto_out_dir"] = auto_docs["out_dir"]

    if not merged.get("mechanisms") and isinstance(snaps.get("mechanisms"), dict):
        m_snap = snaps["mechanisms"]
        merged["mechanisms"] = m_snap.get("mechanisms") if isinstance(m_snap.get("mechanisms"), dict) else m_snap
    for snap_key in ("triage", "xrefs", "vmt", "diff", "correlate", "decompile", "diagnostics", "module_profile"):
        if not merged.get(snap_key) and isinstance(snaps.get(snap_key), dict):
            merged[snap_key] = snaps[snap_key]
    if not merged.get("pseudo_c") and isinstance(merged.get("decompile"), dict):
        merged["pseudo_c"] = str(merged["decompile"].get("combined_pseudo_c") or "")
    if not merged.get("disasm_history") and isinstance(snaps.get("disasm_history"), list):
        merged["disasm_history"] = snaps["disasm_history"]
    if isinstance(proj_obj.get("targets"), list):
        merged["project_targets"] = proj_obj["targets"]
    merged["active_target_id"] = str(proj_obj.get("active_target_id") or "")

    return proj_obj, merged


@dataclass
class JobRecord:
    job_id: str
    action: str
    params: dict[str, Any]
    project_id: str | None = None
    created_at: float = field(default_factory=time.time)
    started_at: float | None = None
    finished_at: float | None = None
    status: str = "queued"  # queued | running | completed | failed | cancelled
    pct: int = 0
    message: str = "Queued"
    logs: list[str] = field(default_factory=list)
    events: list[dict[str, Any]] = field(default_factory=list)
    result: Any = None
    error: str | None = None
    traceback: str | None = None
    include_event_result: bool = True

    def elapsed_sec(self) -> float:
        t_start = self.started_at or self.created_at
        t_end = self.finished_at or time.time()
        return round(max(0.0, t_end - t_start), 3)

    def to_summary(self, include_result: bool = True) -> dict[str, Any]:
        d: dict[str, Any] = {
            "job_id": self.job_id,
            "action": self.action,
            "status": self.status,
            "pct": self.pct,
            "message": self.message,
            "elapsed_sec": self.elapsed_sec(),
            "logs": self.logs[-80:],
            "error": self.error,
        }
        if include_result:
            d["result"] = self.result
            if self.traceback:
                d["traceback"] = self.traceback
        return d


class JobSupervisor:
    """Manages the isolated persistent ``vmplens.ui.worker`` subprocess and job lifecycle."""

    def __init__(
        self,
        max_history: int = 40,
        log_path: str | Path | None = None,
        on_job_completed: Any | None = None,
    ) -> None:
        self._cond = threading.Condition()
        self._spawn_lock = threading.Lock()
        self._log_lock = threading.Lock()
        self._log_path = Path(log_path).expanduser() if log_path is not None else _default_ui_job_log_path()
        self._on_job_completed = on_job_completed
        self._jobs: OrderedDict[str, JobRecord] = OrderedDict()
        self._queue: queue.Queue[str | None] = queue.Queue()
        self._max_history = max_history
        self._closed = False

        self._worker_proc: subprocess.Popen[str] | None = None
        self._worker_pid: int | None = None
        self._worker_caps: dict[str, bool] = {}
        self._active_job_id: str | None = None

        self._dispatch_thread = threading.Thread(
            target=self._dispatcher_loop, name="vmplens-ui-dispatcher", daemon=True
        )
        self._dispatch_thread.start()

    @property
    def log_path(self) -> Path:
        return self._log_path

    def _build_audit_entry_locked(self, jb: JobRecord) -> dict[str, Any]:
        keep_keys = (
            "pe_path", "image_path", "target_id", "module_name", "out_dir", "pid", "process_name",
            "spawn", "mode", "at_rva", "at_rvas", "top_decompile", "top_triage",
            "query", "keyword", "is_regex", "offset_chars", "section",
            "slot_offset", "table_rva", "backend", "pushed_key", "size",
        )
        params_slim = {k: jb.params[k] for k in keep_keys if jb.params.get(k) not in (None, "")}
        res_slim: dict[str, Any] = {}
        if isinstance(jb.result, dict):
            if isinstance(jb.result.get("report"), dict):
                r = jb.result["report"]
                res_slim = {
                    "status": r.get("status"),
                    "out_dir": r.get("out_dir"),
                    "decompiled_count": r.get("decompiled_count"),
                    "devirt_pe_path": r.get("devirt_pe_path"),
                    "diagnostics_json": (r.get("artifacts") or {}).get("diagnostics_json"),
                }
            elif "module_profile" in jb.result or jb.action in ("analyze_target", "dump_and_analyze_target", "inspect_module"):
                mp = jb.result.get("module_profile") if isinstance(jb.result.get("module_profile"), dict) else jb.result
                xs_a = ((jb.result.get("xrefs") or {}).get("summary") or {}) if isinstance(jb.result.get("xrefs"), dict) else {}
                ts_a = ((jb.result.get("triage") or {}).get("summary") or {}) if isinstance(jb.result.get("triage"), dict) else {}
                dmp_a = jb.result.get("dump") if isinstance(jb.result.get("dump"), dict) else None
                res_slim = {
                    "summary_line": jb.result.get("summary_line") or (mp.get("summary_line") if isinstance(mp, dict) else None),
                    "analysis_status": jb.result.get("analysis_status"),
                    "needs_runtime_dump": jb.result.get("needs_runtime_dump"),
                    "matched_ioctl_count": mp.get("matched_ioctl_count") if isinstance(mp, dict) else None,
                    "xrefs_apis": xs_a.get("total_unique_apis"),
                    "triage_scored": ts_a.get("scored_business_functions"),
                    "warnings": list(jb.result.get("warnings") or [])[:6],
                }
                if dmp_a is not None:
                    res_slim["dump_pid"] = dmp_a.get("pid")
                    res_slim["host_process_name"] = dmp_a.get("host_process_name")
                    res_slim["image_path"] = dmp_a.get("image_path")
            elif isinstance(jb.result.get("dump"), dict):
                d = jb.result["dump"]
                res_slim = {
                    "image_path": d.get("image_path"),
                    "pid": d.get("pid"),
                    "host_process_name": d.get("host_process_name"),
                    "dumped_module_name": d.get("dumped_module_name"),
                    "copied_pages": (d.get("memory_stats") or {}).get("copied_pages"),
                }
            elif "defect_tags" in jb.result:
                res_slim = {
                    "defect_tags": jb.result.get("defect_tags"),
                    "diagnostics_json_path": jb.result.get("diagnostics_json_path"),
                }
            elif "decompiled_count" in jb.result:
                res_slim = {
                    "decompiled_count": jb.result.get("decompiled_count"),
                    "out_pe_path": (jb.result.get("devirt_pe") or {}).get("out_pe_path"),
                }
        return {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(jb.finished_at or time.time())),
            "finished_epoch": round(jb.finished_at or time.time(), 3),
            "job_id": jb.job_id,
            "project_id": jb.project_id,
            "action": jb.action,
            "status": jb.status,
            "elapsed_sec": jb.elapsed_sec(),
            "message": jb.message,
            "params": params_slim,
            "result_summary": res_slim,
            "error": jb.error,
            "traceback": jb.traceback,
            "logs_tail": list(jb.logs[-50:]),
        }

    def _persist_audit_entry(self, entry: dict[str, Any] | None) -> None:
        if not entry or entry.get("action") == "ping_worker":
            return
        try:
            with self._log_lock:
                self._log_path.parent.mkdir(parents=True, exist_ok=True)
                if self._log_path.is_file() and self._log_path.stat().st_size >= _MAX_AUDIT_LOG_BYTES:
                    backup = self._log_path.with_name(self._log_path.name + ".1")
                    self._log_path.replace(backup)
                with self._log_path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        except OSError:
            pass

    def read_job_history(self, limit: int = 50) -> dict[str, Any]:
        cap = max(1, min(int(limit or 50), 250))
        entries: list[dict[str, Any]] = []
        with self._log_lock:
            exists = self._log_path.is_file()
            size_bytes = self._log_path.stat().st_size if exists else 0
            if exists:
                try:
                    raw_lines = self._log_path.read_text(encoding="utf-8", errors="replace").splitlines()
                    for ln in reversed(raw_lines):
                        ln_s = ln.strip()
                        if not ln_s:
                            continue
                        try:
                            entries.append(json.loads(ln_s))
                            if len(entries) >= cap:
                                break
                        except json.JSONDecodeError:
                            continue
                except OSError:
                    pass
        return {
            "log_path": str(self._log_path),
            "exists": exists,
            "size_bytes": size_bytes,
            "entries": entries,
        }

    def prewarm_worker(self) -> None:
        threading.Thread(target=self._safe_ensure_worker, name="vmplens-ui-prewarm", daemon=True).start()

    def _safe_ensure_worker(self) -> None:
        try:
            self._ensure_worker()
        except Exception:
            pass

    @staticmethod
    def _close_proc_quietly(proc: subprocess.Popen[str] | None) -> None:
        if proc is None:
            return
        try:
            if proc.poll() is None:
                proc.kill()
        except Exception:
            pass
        try:
            proc.wait(timeout=2.0)
        except Exception:
            pass
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except Exception:
                    pass

    def _ensure_worker(self) -> subprocess.Popen[str]:
        with self._spawn_lock:
            with self._cond:
                if self._closed:
                    raise RuntimeError("JobSupervisor closed")
                if self._worker_proc is not None and self._worker_proc.poll() is None:
                    return self._worker_proc

            env = dict(os.environ)
            root_pkg = str(Path(__file__).resolve().parents[2])
            existing_pp = env.get("PYTHONPATH", "")
            env["PYTHONPATH"] = f"{root_pkg}{os.pathsep}{existing_pp}" if existing_pp else root_pkg
            env["PYTHONUNBUFFERED"] = "1"

            creationflags = 0
            if sys.platform == "win32":
                creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

            proc = subprocess.Popen(
                [sys.executable, "-m", "vmplens.ui.worker"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                env=env,
                creationflags=creationflags,
            )

            # Drain stderr continuously so Windows 4KB pipe buffers never block child C libraries
            def _drain_stderr(p: subprocess.Popen[str]) -> None:
                assert p.stderr is not None
                try:
                    for s_line in p.stderr:
                        txt = s_line.rstrip()
                        if not txt:
                            continue
                        with self._cond:
                            if self._active_job_id and self._active_job_id in self._jobs:
                                jb = self._jobs[self._active_job_id]
                                jb.logs.append(f"[stderr] {txt}")
                                self._push_event_locked(jb, "log", {"line": f"[stderr] {txt}"})
                except Exception:
                    pass

            threading.Thread(target=_drain_stderr, args=(proc,), daemon=True).start()

            # Wait briefly for initial `ready` handshake line OUTSIDE `self._cond`
            try:
                assert proc.stdout is not None
                ready_line = proc.stdout.readline()
            except Exception:
                self._close_proc_quietly(proc)
                raise
            if not ready_line and proc.poll() is not None:
                rc = proc.poll()
                self._close_proc_quietly(proc)
                raise RuntimeError(f"Worker exited during startup handshake (code={rc})")

            w_pid = proc.pid
            w_caps: dict[str, bool] = {}
            if ready_line.startswith(IPC_PREFIX):
                try:
                    info = json.loads(ready_line[len(IPC_PREFIX) :].strip())
                    if info.get("type") == "ready":
                        w_pid = int(info.get("pid") or proc.pid)
                        w_caps = dict(info.get("capabilities") or {})
                except Exception:
                    pass

            with self._cond:
                if self._closed:
                    self._close_proc_quietly(proc)
                    raise RuntimeError("JobSupervisor closed")
                self._worker_proc = proc
                self._worker_pid = w_pid
                self._worker_caps = w_caps
                return proc

    def _push_event_locked(self, job: JobRecord, event_name: str, payload: dict[str, Any]) -> None:
        job.events.append({"event": event_name, "data": payload})
        self._cond.notify_all()

    def status_snapshot(self) -> dict[str, Any]:
        with self._cond:
            alive = self._worker_proc is not None and self._worker_proc.poll() is None
            active_summary = None
            if self._active_job_id and self._active_job_id in self._jobs:
                active_summary = self._jobs[self._active_job_id].to_summary(include_result=False)
            return {
                "worker_alive": alive,
                "worker_pid": self._worker_pid if alive else None,
                "capabilities": dict(self._worker_caps),
                "active_job": active_summary,
                "job_count": len(self._jobs),
            }

    def submit_job(
        self,
        action: str,
        params: dict[str, Any],
        *,
        project_id: str | None = None,
        include_event_result: bool = True,
    ) -> JobRecord:
        job_id = uuid.uuid4().hex[:12]
        rec = JobRecord(
            job_id=job_id,
            action=action,
            params=dict(params),
            project_id=(str(project_id).strip() or None) if project_id else None,
            include_event_result=bool(include_event_result),
        )
        with self._cond:
            if self._closed:
                raise RuntimeError("JobSupervisor is shutting down")
            self._jobs[job_id] = rec
            while len(self._jobs) > self._max_history:
                oldest_id, oldest_job = next(iter(self._jobs.items()))
                if oldest_job.status in ("running", "queued"):
                    break
                self._jobs.pop(oldest_id, None)
            self._push_event_locked(
                rec,
                "progress",
                {"job_id": job_id, "status": "queued", "pct": 1, "message": f"Queued '{action}'..."},
            )
        self._queue.put(job_id)
        return rec

    def get_job(self, job_id: str, include_result: bool = True) -> dict[str, Any] | None:
        with self._cond:
            jb = self._jobs.get(job_id)
            return jb.to_summary(include_result=include_result) if jb else None

    def release_job_result(self, job_id: str) -> None:
        """Drop heavy in-memory ``result`` payload after an internal consumer (e.g. AI Agent) reads it."""
        with self._cond:
            jb = self._jobs.get(job_id)
            if jb is not None:
                jb.result = None

    def run_job_sync(
        self,
        action: str,
        params: dict[str, Any],
        *,
        cancel_event: threading.Event | None = None,
        abort_hooks: list[Any] | None = None,
        timeout_sec: float = 180.0,
    ) -> dict[str, Any]:
        """Submit ``action`` to the warm isolated Worker and wait for completion without busy-polling."""
        if cancel_event is not None and cancel_event.is_set():
            return {"error": "Operation cancelled by user"}
        # Internal sync jobs read `jb.result` directly and release it; avoid duplicating
        # multi-MB payloads into `jb.events`.
        rec = self.submit_job(action, params, include_event_result=False)
        job_id = rec.job_id

        def _abort_job() -> None:
            self.cancel_job(job_id)

        register_abort_hook(abort_hooks, _abort_job)

        deadline = time.monotonic() + max(5.0, float(timeout_sec or 180.0))
        try:
            while True:
                if cancel_event is not None and cancel_event.is_set():
                    self.cancel_job(job_id)
                    return {"error": "Operation cancelled by user"}
                rem = deadline - time.monotonic()
                if rem <= 0:
                    self.cancel_job(job_id)
                    return {"error": f"Worker action '{action}' timed out after {timeout_sec:.0f}s"}
                with self._cond:
                    jb = self._jobs.get(job_id)
                    if jb is None:
                        return {"error": f"Job {job_id} disappeared"}
                    if jb.status in ("completed", "failed", "cancelled"):
                        if jb.status == "completed":
                            out = jb.result if isinstance(jb.result, dict) else {"result": jb.result}
                        elif jb.status == "cancelled":
                            out = {"error": "Operation cancelled by user"}
                        else:
                            out = {"error": str(jb.error or f"Worker '{action}' failed")}
                        break
                    self._cond.wait(timeout=min(0.15, rem))
            self.release_job_result(job_id)
            return out
        finally:
            unregister_abort_hook(abort_hooks, _abort_job)

    def cancel_job(self, job_id: str | None = None) -> dict[str, Any]:
        """Hard-cancel ``job_id`` (or the currently active job if ``job_id`` is omitted)."""
        proc_to_kill: subprocess.Popen[str] | None = None
        killed_pid: int | None = None
        target_id: str | None = None

        audit_entry: dict[str, Any] | None = None
        with self._cond:
            target_id = job_id or self._active_job_id
            if not target_id or target_id not in self._jobs:
                return {"ok": False, "cancelled": False, "reason": "No matching job found"}

            jb = self._jobs[target_id]
            if jb.status in ("completed", "failed", "cancelled"):
                return {"ok": True, "cancelled": False, "status": jb.status, "job_id": target_id}

            was_running = jb.status == "running" and self._active_job_id == target_id
            jb.status = "cancelled"
            jb.finished_at = time.time()
            jb.message = "Cancelled by user (worker process terminated immediately)"
            jb.logs.append("[supervisor] Hard-cancelled by user.")

            if self._active_job_id == target_id:
                self._active_job_id = None
            if was_running and self._worker_proc is not None:
                proc_to_kill = self._worker_proc
                killed_pid = self._worker_pid
                self._worker_proc = None
                self._worker_pid = None

            self._push_event_locked(
                jb,
                "done",
                jb.to_summary(include_result=False),
            )
            audit_entry = self._build_audit_entry_locked(jb)

        self._persist_audit_entry(audit_entry)

        if proc_to_kill is not None:
            try:
                proc_to_kill.kill()
            except Exception:
                pass

            def _reap_and_respawn(p: subprocess.Popen[str]) -> None:
                self._close_proc_quietly(p)
                self._safe_ensure_worker()

            threading.Thread(target=_reap_and_respawn, args=(proc_to_kill,), daemon=True).start()

        return {
            "ok": True,
            "cancelled": True,
            "job_id": target_id,
            "killed_worker_pid": killed_pid,
        }

    def iter_sse_events(self, job_id: str, timeout_sec: float = 300.0):
        """Yield ``(event_name, data_dict)`` tuples for ``job_id`` until completion or timeout.

        NEVER holds ``self._cond`` across any ``yield`` (blocking TCP write/flush), preventing
        a slow or disconnected SSE peer from deadlocking the worker supervisor.
        """
        idx = 0
        deadline = time.time() + timeout_sec
        while not self._closed:
            pending: list[dict[str, Any]] = []
            ping_payload: dict[str, Any] | None = None
            unknown_err = False
            terminal_summary: dict[str, Any] | None = None

            with self._cond:
                jb = self._jobs.get(job_id)
                if jb is None:
                    unknown_err = True
                else:
                    if idx >= len(jb.events) and jb.status in ("queued", "running") and not self._closed:
                        rem = deadline - time.time()
                        if rem <= 0:
                            ping_payload = {"ts": time.time()}
                            deadline = time.time() + timeout_sec
                        else:
                            self._cond.wait(timeout=min(1.5, rem))
                            if idx >= len(jb.events) and jb.status in ("queued", "running"):
                                ping_payload = {"ts": time.time(), "elapsed_sec": jb.elapsed_sec()}

                    if idx < len(jb.events):
                        pending = list(jb.events[idx:])
                        idx = len(jb.events)
                    elif jb.status in ("completed", "failed", "cancelled"):
                        terminal_summary = jb.to_summary(include_result=True)

            if unknown_err:
                yield ("done", {"error": f"Unknown job_id {job_id}", "status": "failed"})
                return

            for ev in pending:
                yield (ev["event"], ev["data"])
                if ev["event"] == "done":
                    return

            if ping_payload is not None and not pending:
                yield ("ping", ping_payload)

            if terminal_summary is not None:
                yield ("done", terminal_summary)
                return

    def _dispatcher_loop(self) -> None:
        while not self._closed:
            job_id = self._queue.get()
            if job_id is None or self._closed:
                break

            with self._cond:
                jb = self._jobs.get(job_id)
                if jb is None or jb.status == "cancelled":
                    continue
                jb.status = "running"
                jb.started_at = time.time()
                jb.pct = max(jb.pct, 3)
                jb.message = f"Starting '{jb.action}'..."
                self._active_job_id = job_id
                self._push_event_locked(
                    jb,
                    "progress",
                    {
                        "job_id": job_id,
                        "status": "running",
                        "pct": jb.pct,
                        "message": jb.message,
                        "elapsed_sec": 0.0,
                    },
                )
            try:
                proc = self._ensure_worker()
            except Exception as exc:
                audit_spawn: dict[str, Any] | None = None
                with self._cond:
                    jb.status = "failed"
                    jb.finished_at = time.time()
                    jb.error = f"Failed to spawn worker process: {exc}"
                    self._active_job_id = None
                    self._push_event_locked(jb, "done", jb.to_summary(include_result=False))
                    audit_spawn = self._build_audit_entry_locked(jb)
                self._persist_audit_entry(audit_spawn)
                continue

            with self._cond:
                if jb.status == "cancelled":
                    continue

            req_line = json.dumps(
                {"job_id": job_id, "action": jb.action, "params": jb.params},
                ensure_ascii=False,
            )
            audit_done: dict[str, Any] | None = None
            try:
                assert proc.stdin is not None and proc.stdout is not None
                proc.stdin.write(req_line + "\n")
                proc.stdin.flush()

                got_result = False
                while True:
                    raw = proc.stdout.readline()
                    if not raw:
                        break
                    if not raw.startswith(IPC_PREFIX):
                        txt = raw.rstrip()
                        if txt:
                            with self._cond:
                                if jb.status == "running":
                                    jb.logs.append(txt)
                                    self._push_event_locked(jb, "log", {"line": txt})
                        continue

                    msg = json.loads(raw[len(IPC_PREFIX) :].strip())
                    mtype = msg.get("type")
                    if mtype == "progress" and msg.get("job_id") == job_id:
                        with self._cond:
                            if jb.status == "running":
                                jb.pct = int(msg.get("pct", jb.pct))
                                jb.message = str(msg.get("message") or jb.message)
                                jb.logs.append(jb.message)
                                self._push_event_locked(
                                    jb,
                                    "progress",
                                    {
                                        "job_id": job_id,
                                        "status": "running",
                                        "pct": jb.pct,
                                        "message": jb.message,
                                        "elapsed_sec": jb.elapsed_sec(),
                                    },
                                )
                    elif mtype == "result" and msg.get("job_id") == job_id:
                        got_result = True
                        res_ok = bool(msg.get("ok"))
                        res_payload = msg.get("result")
                        # Persist project snapshots BEFORE transitioning `jb.status` / emitting SSE "done",
                        # so frontend listeners refreshing project snapshots on "done" never race stale DB state.
                        if res_ok and self._on_job_completed is not None and jb.project_id:
                            with self._cond:
                                still_active = jb.status != "cancelled"
                            if still_active:
                                try:
                                    self._on_job_completed(jb.project_id, jb.action, jb.params, res_payload)
                                except Exception:
                                    pass
                        with self._cond:
                            if jb.status != "cancelled":
                                jb.finished_at = time.time()
                                if res_ok:
                                    jb.status = "completed"
                                    jb.pct = 100
                                    jb.message = f"Completed in {jb.elapsed_sec()}s"
                                    jb.result = res_payload
                                else:
                                    jb.status = "failed"
                                    jb.error = str(msg.get("error") or "Worker execution error")
                                    jb.traceback = msg.get("traceback")
                                    jb.message = jb.error
                                if self._active_job_id == job_id:
                                    self._active_job_id = None
                                self._push_event_locked(
                                    jb,
                                    "done",
                                    jb.to_summary(include_result=jb.include_event_result),
                                )
                                audit_done = self._build_audit_entry_locked(jb)
                        break

                if not got_result:
                    broken_proc: subprocess.Popen[str] | None = None
                    with self._cond:
                        if self._worker_proc is proc:
                            broken_proc = proc
                            self._worker_proc = None
                            self._worker_pid = None
                        if jb.status == "running":
                            jb.status = "failed"
                            jb.finished_at = time.time()
                            rc = proc.poll()
                            jb.error = f"Worker subprocess exited unexpectedly (code={rc})"
                            jb.message = jb.error
                            if self._active_job_id == job_id:
                                self._active_job_id = None
                            self._push_event_locked(jb, "done", jb.to_summary(include_result=False))
                            audit_done = self._build_audit_entry_locked(jb)
                    if broken_proc is not None:
                        self._close_proc_quietly(broken_proc)
            except Exception as exc:
                broken_proc = None
                with self._cond:
                    if self._worker_proc is proc:
                        broken_proc = proc
                        self._worker_proc = None
                        self._worker_pid = None
                    if jb.status == "running":
                        jb.status = "failed"
                        jb.finished_at = time.time()
                        jb.error = f"Supervisor pipe error: {exc}"
                        jb.message = jb.error
                        if self._active_job_id == job_id:
                            self._active_job_id = None
                        self._push_event_locked(jb, "done", jb.to_summary(include_result=False))
                        audit_done = self._build_audit_entry_locked(jb)
                if broken_proc is not None:
                    self._close_proc_quietly(broken_proc)
            self._persist_audit_entry(audit_done)

    def shutdown(self) -> None:
        with self._cond:
            self._closed = True
            proc = self._worker_proc
            self._worker_proc = None
            self._worker_pid = None
            self._cond.notify_all()
        self._queue.put(None)
        if proc is not None:
            try:
                if proc.stdin:
                    proc.stdin.write(json.dumps({"cmd": "shutdown"}) + "\n")
                    proc.stdin.flush()
                proc.wait(timeout=1.0)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=1.0)
                except Exception:
                    pass
            finally:
                for stream in (proc.stdin, proc.stdout, proc.stderr):
                    if stream is not None:
                        try:
                            stream.close()
                        except Exception:
                            pass


@dataclass
class _ActiveChatState:
    cancel_event: threading.Event = field(default_factory=threading.Event)
    abort_hooks: list[Any] = field(default_factory=list)


class _WorkbenchHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_cls: type[BaseHTTPRequestHandler],
        *,
        session_token: str,
        supervisor: JobSupervisor,
        llm_store: LlmConfigStore,
        workspace: WorkspaceStore,
        initial_pe: str | None = None,
        initial_image: str | None = None,
        initial_project: str | None = None,
        ai_chat_log_path: str | Path | None = None,
    ) -> None:
        super().__init__(server_address, handler_cls)
        self.session_token = session_token
        self.supervisor = supervisor
        self.llm_store = llm_store
        self.workspace = workspace
        self.initial_pe = str(Path(initial_pe).resolve()) if initial_pe else None
        self.initial_image = str(Path(initial_image).resolve()) if initial_image else None
        self.initial_project = str(initial_project).strip() if initial_project else None
        self._chat_lock = threading.Lock()
        self._active_chats: dict[str, _ActiveChatState] = {}
        self._ai_chat_log_lock = threading.Lock()
        self._ai_chat_log_path = (
            Path(ai_chat_log_path).expanduser()
            if ai_chat_log_path is not None
            else _default_ai_chat_log_path()
        )

    @property
    def ai_chat_log_path(self) -> Path:
        return self._ai_chat_log_path

    def persist_ai_chat_audit(self, entry: dict[str, Any]) -> None:
        """Append a zero-secret AI chat audit record to ``ai_chats.jsonl`` (5 MiB rotation)."""
        try:
            with self._ai_chat_log_lock:
                self._ai_chat_log_path.parent.mkdir(parents=True, exist_ok=True)
                if (
                    self._ai_chat_log_path.is_file()
                    and self._ai_chat_log_path.stat().st_size >= _MAX_AUDIT_LOG_BYTES
                ):
                    backup = self._ai_chat_log_path.with_name(self._ai_chat_log_path.name + ".1")
                    self._ai_chat_log_path.replace(backup)
                with self._ai_chat_log_path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        except OSError:
            pass

    def register_chat(self, chat_id: str) -> _ActiveChatState:
        st = _ActiveChatState()
        with self._chat_lock:
            self._active_chats[chat_id] = st
        return st

    def unregister_chat(self, chat_id: str) -> None:
        with self._chat_lock:
            self._active_chats.pop(chat_id, None)

    def cancel_chat(self, chat_id: str | None = None) -> dict[str, Any]:
        cancelled_ids: list[str] = []
        hooks_to_run: list[Any] = []
        with self._chat_lock:
            if chat_id is None or chat_id == "active":
                for cid, st in list(self._active_chats.items()):
                    st.cancel_event.set()
                    hooks_to_run.extend(snapshot_abort_hooks(st.abort_hooks))
                    cancelled_ids.append(cid)
            else:
                st = self._active_chats.get(chat_id)
                if st is not None:
                    st.cancel_event.set()
                    hooks_to_run.extend(snapshot_abort_hooks(st.abort_hooks))
                    cancelled_ids.append(chat_id)
        for hook in hooks_to_run:
            try:
                hook()
            except Exception:
                pass
        return {
            "ok": True,
            "cancelled": bool(cancelled_ids),
            "cancelled_chat_ids": cancelled_ids,
        }


class _WorkbenchRequestHandler(BaseHTTPRequestHandler):
    server: _WorkbenchHTTPServer

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        # Suppress noisy per-request HTTP stdout logs so terminal stays clean
        return

    def _allowed_hosts(self) -> set[str]:
        port = self.server.server_port
        return {
            f"127.0.0.1:{port}",
            f"localhost:{port}",
            f"[::1]:{port}",
        }

    def _asset_cookie_value(self) -> str:
        return hmac.new(
            self.server.session_token.encode("utf-8"),
            b"vmplens-ui-assets-v1",
            "sha256",
        ).hexdigest()

    def _read_cookie_token(self) -> str:
        raw_cookie = self.headers.get("Cookie") or ""
        if raw_cookie:
            c = SimpleCookie()
            try:
                c.load(raw_cookie)
                if COOKIE_NAME in c:
                    return c[COOKIE_NAME].value.strip()
            except Exception:
                pass
        return ""

    def _extract_session_token(
        self,
        query_params: dict[str, list[str]],
        *,
        allow_query: bool = True,
        allow_cookie: bool = False,
    ) -> str:
        hdr_tok = (self.headers.get("X-VMPLens-Token") or "").strip()
        if hdr_tok:
            return hdr_tok
        if allow_query:
            q_toks = query_params.get("token")
            if q_toks and q_toks[0]:
                return q_toks[0].strip()
        if allow_cookie:
            return self._read_cookie_token()
        return ""

    def _check_security(
        self,
        query_params: dict[str, list[str]],
        require_token: bool,
        *,
        allow_query: bool = True,
        allow_asset_cookie: bool = False,
    ) -> bool:
        host_hdr = (self.headers.get("Host") or "").strip().lower()
        if host_hdr not in self._allowed_hosts():
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"ok": False, "error": "Forbidden Host header (DNS rebinding protection)"},
            )
            return False

        origin = (self.headers.get("Origin") or "").strip().lower()
        if origin:
            parsed_o = urlparse(origin)
            if parsed_o.netloc not in self._allowed_hosts():
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"ok": False, "error": "Forbidden cross-origin request"},
                )
                return False

        if require_token:
            supplied = self._extract_session_token(query_params, allow_query=allow_query, allow_cookie=False)
            if supplied and hmac.compare_digest(supplied, self.server.session_token):
                return True
            if allow_asset_cookie:
                ck = self._read_cookie_token()
                if ck and (
                    hmac.compare_digest(ck, self._asset_cookie_value())
                    or hmac.compare_digest(ck, self.server.session_token)
                ):
                    return True
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"ok": False, "error": "Missing or invalid X-VMPLens-Token"},
            )
            return False
        return True

    def _send_json(self, status: int | HTTPStatus, payload: dict[str, Any], extra_headers: dict[str, str] | None = None) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(int(status))
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            return {}
        if length > 12 * 1024 * 1024:
            raise ValueError("JSON request payload exceeds 12 MiB limit")
        raw = self.rfile.read(length)
        return json.loads(raw.decode("utf-8"))

    def _serve_index(self, query_params: dict[str, list[str]]) -> None:
        supplied = self._extract_session_token(query_params, allow_query=True, allow_cookie=False)
        has_master = bool(supplied and hmac.compare_digest(supplied, self.server.session_token))
        ck = self._read_cookie_token()
        has_asset_ck = bool(ck and hmac.compare_digest(ck, self._asset_cookie_value()))
        if not has_master and not has_asset_ck:
            msg = (
                b"403 Forbidden: Open VMPLens UI via the tokenized URL printed in your terminal "
                b"(e.g. `vmplens ui`)."
            )
            self.send_response(HTTPStatus.FORBIDDEN)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(msg)))
            self.end_headers()
            self.wfile.write(msg)
            return

        html_path = ASSETS_DIR / "index.html"
        html = html_path.read_text(encoding="utf-8")
        # Never embed the master token on cookie-only reload; browser restores it from origin+port-scoped sessionStorage.
        boot_cfg = {
            "token": self.server.session_token if has_master else "",
            "version": __version__,
            "initial_pe": self.server.initial_pe,
            "initial_image": self.server.initial_image,
            "initial_project": self.server.initial_project,
            "workspace_dir": str(self.server.workspace.root_dir),
            "is_admin": exec_tools.is_admin(),
            "can_elevate": exec_tools.can_elevate_windows(),
        }
        boot_json = (
            json.dumps(boot_cfg, ensure_ascii=False)
            .replace("&", "\\u0026")
            .replace("<", "\\u003c")
            .replace(">", "\\u003e")
        )
        csp_nonce = secrets.token_urlsafe(16)
        boot_script = f'<script nonce="{csp_nonce}">window.__VMPLENS_BOOT__ = {boot_json};</script>'
        html = html.replace("<!--__VMPLENS_BOOT__-->", boot_script, 1)
        body = html.encode("utf-8")

        csp_header = (
            f"default-src 'self'; "
            f"script-src 'self' 'nonce-{csp_nonce}'; "
            f"style-src 'self' 'unsafe-inline'; "
            f"img-src 'self' data:; "
            f"connect-src 'self'; "
            f"object-src 'none'; "
            f"base-uri 'none'; "
            f"frame-ancestors 'none'"
        )
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", csp_header)
        self.send_header("X-Content-Type-Options", "nosniff")
        # Store only the derived non-privileged asset cookie (never the master API session_token)
        self.send_header(
            "Set-Cookie",
            f"{COOKIE_NAME}={self._asset_cookie_value()}; Path=/; HttpOnly; SameSite=Strict",
        )
        self.end_headers()
        self.wfile.write(body)

    def _serve_static_asset(self, rel_name: str) -> None:
        clean_name = Path(rel_name).name
        target = (ASSETS_DIR / clean_name).resolve()
        if target.parent != ASSETS_DIR or not target.is_file():
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "Asset not found"})
            return
        ctype, _ = mimetypes.guess_type(str(target))
        if target.suffix == ".js":
            ctype = "application/javascript; charset=utf-8"
        elif target.suffix == ".css":
            ctype = "text/css; charset=utf-8"
        data = target.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", ctype or "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if path in ("/", "/index.html"):
            if not self._check_security(qs, require_token=False):
                return
            self._serve_index(qs)
            return

        if path.startswith("/assets/"):
            if not self._check_security(qs, require_token=True, allow_query=True, allow_asset_cookie=True):
                return
            self._serve_static_asset(path[len("/assets/") :])
            return

        if not self._check_security(qs, require_token=True, allow_query=True, allow_asset_cookie=False):
            return

        if path == "/api/ping":
            t0 = time.perf_counter()
            snap = self.server.supervisor.status_snapshot()
            self._send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "version": __version__,
                    "server_pid": os.getpid(),
                    "is_admin": exec_tools.is_admin(),
                    "can_elevate": exec_tools.can_elevate_windows(),
                    "ping_ms": round((time.perf_counter() - t0) * 1000.0, 3),
                    "supervisor": snap,
                },
            )
            return

        if path == "/api/logs/history":
            limit = int((qs.get("limit") or ["50"])[0])
            hist = self.server.supervisor.read_job_history(limit=limit)
            self._send_json(HTTPStatus.OK, {"ok": True, **hist})
            return

        if path == "/api/llm/config":
            self._send_json(
                HTTPStatus.OK,
                {"ok": True, **self.server.llm_store.get_public_state(), "sdks": sdk_capabilities()},
            )
            return

        if path == "/api/processes":
            query = (qs.get("q") or [""])[0]
            prefer = (qs.get("prefer") or [""])[0]
            limit = int((qs.get("limit") or ["250"])[0])
            try:
                procs = dumper.list_processes(query=query or None, prefer_name=prefer or None, limit=limit)
                self._send_json(HTTPStatus.OK, {"ok": True, "processes": procs})
            except Exception as exc:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": str(exc)})
            return

        if path.startswith("/api/jobs/") and path.endswith("/events"):
            job_id = path[len("/api/jobs/") : -len("/events")].strip("/")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "close")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()
            self.close_connection = True
            try:
                for ev_name, ev_data in self.server.supervisor.iter_sse_events(job_id):
                    chunk = f"event: {ev_name}\ndata: {json.dumps(ev_data, ensure_ascii=False)}\n\n"
                    self.wfile.write(chunk.encode("utf-8"))
                    self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
                pass
            return

        if path == "/api/projects":
            q_str = (qs.get("q") or [""])[0]
            pinned_only = (qs.get("pinned") or ["0"])[0] in ("1", "true", "yes")
            res = self.server.workspace.list_projects(query=q_str or None, pinned_only=pinned_only)
            self._send_json(HTTPStatus.OK, {"ok": True, **res})
            return

        if path == "/api/sessions/search":
            q_str = (qs.get("q") or [""])[0]
            pid_opt = (qs.get("project_id") or [""])[0].strip() or None
            lim = int((qs.get("limit") or ["40"])[0])
            try:
                hits = self.server.workspace.search_sessions(q_str, project_id=pid_opt, limit=lim)
                self._send_json(HTTPStatus.OK, {"ok": True, "query": q_str, "hits": hits})
            except Exception as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
            return

        if path.startswith("/api/sessions/"):
            sid = path[len("/api/sessions/") :].strip("/")
            if "/" not in sid:
                try:
                    inc_msgs = (qs.get("include_messages") or ["1"])[0] not in ("0", "false", "no")
                    sess = self.server.workspace.get_session(sid, include_messages=inc_msgs)
                    if sess is None:
                        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Session not found: {sid}"})
                    else:
                        self._send_json(HTTPStatus.OK, {"ok": True, "session": sess})
                except Exception as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
                return

        if path.startswith("/api/projects/"):
            segs = [s for s in path[len("/api/projects/") :].split("/") if s]
            try:
                if len(segs) == 1:
                    pid = segs[0]
                    inc_snaps = (qs.get("include_snapshots") or ["0"])[0] in ("1", "true", "yes")
                    proj = self.server.workspace.get_project(pid, include_snapshots=inc_snaps)
                    if proj is None:
                        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Project not found: {pid}"})
                    else:
                        sessions = self.server.workspace.list_sessions(pid)
                        self._send_json(HTTPStatus.OK, {"ok": True, "project": proj, "sessions": sessions})
                    return
                if len(segs) == 2 and segs[1] == "sessions":
                    pid = segs[0]
                    q_s = (qs.get("q") or [""])[0]
                    sessions = self.server.workspace.list_sessions(pid, query=q_s or None)
                    self._send_json(HTTPStatus.OK, {"ok": True, "project_id": pid, "sessions": sessions})
                    return
                if len(segs) == 2 and segs[1] == "export":
                    pid = segs[0]
                    inc_snaps = (qs.get("include_snapshots") or ["0"])[0] in ("1", "true", "yes")
                    bundle = self.server.workspace.export_project_bundle(pid, include_snapshots=inc_snaps)
                    self._send_json(HTTPStatus.OK, {"ok": True, "bundle": bundle})
                    return
                if len(segs) == 2 and segs[1] == "targets":
                    pid = segs[0]
                    proj_t = self.server.workspace.get_project(pid, include_snapshots=False)
                    if proj_t is None:
                        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Project not found: {pid}"})
                    else:
                        self._send_json(
                            HTTPStatus.OK,
                            {
                                "ok": True,
                                "project_id": pid,
                                "active_target_id": proj_t.get("active_target_id") or "",
                                "targets": proj_t.get("targets") or [],
                            },
                        )
                    return
                if len(segs) == 3 and segs[1] == "snapshots":
                    pid, kind = segs[0], segs[2]
                    tid_q = (qs.get("target_id") or [""])[0].strip() or None
                    data = self.server.workspace.load_snapshot(pid, kind, target_id=tid_q)
                    if data is None:
                        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Snapshot not found: {kind}"})
                    else:
                        self._send_json(HTTPStatus.OK, {"ok": True, "kind": kind, "target_id": tid_q, "data": data})
                    return
            except KeyError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": str(exc)})
                return
            except Exception as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
                return

        if path.startswith("/api/jobs/"):
            job_id = path[len("/api/jobs/") :].strip("/")
            jb = self.server.supervisor.get_job(job_id, include_result=True)
            if jb is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Job not found: {job_id}"})
            else:
                self._send_json(HTTPStatus.OK, {"ok": True, "job": jb})
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Unknown route: {path}"})

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        # Mutating POST endpoints strictly require X-VMPLens-Token header (never Cookie or query string)
        if not self._check_security(qs, require_token=True, allow_query=False, allow_asset_cookie=False):
            return

        try:
            body = self._read_json_body()
        except Exception as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": f"Invalid JSON body: {exc}"})
            return

        if path == "/api/inspect":
            pe_path = (body.get("pe_path") or "").strip()
            image_path = (body.get("image_path") or "").strip() or None
            if not pe_path:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "pe_path is required"})
                return
            try:
                res = fast_pe_inspect(pe_path, image_path=image_path)
                self._send_json(HTTPStatus.OK, res)
            except FileNotFoundError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": str(exc)})
            except Exception as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
            return

        if path == "/api/dialog/open-file":
            kind = str(body.get("kind") or "pe")
            initial_dir = (body.get("initial_dir") or "").strip() or None
            multi = bool(body.get("multi", False))
            try:
                dlg = open_native_file_dialog(kind=kind, initial_dir=initial_dir, multi=multi)
                self._send_json(HTTPStatus.OK, {"ok": True, **dlg})
            except Exception as exc:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": str(exc)})
            return

        if path == "/api/dialog/reveal":
            target = (body.get("path") or "").strip()
            if not target:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "path is required"})
                return
            try:
                rev = reveal_in_explorer(target)
                self._send_json(HTTPStatus.OK, rev)
            except Exception as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
            return

        if path == "/api/jobs":
            action = str(body.get("action") or "").strip()
            params = dict(body.get("params") or {})
            project_id = str(body.get("project_id") or "").strip() or None
            if not action:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "action is required"})
                return
            if action in ("analyze_target", "dump_and_analyze_target", "inspect_module") and project_id and not params.get("reference_ioctls"):
                params["reference_ioctls"] = _collect_project_reference_ioctls(self.server.workspace, project_id)
            if action == "dump_and_analyze_target" and project_id:
                if not params.get("preferred_process_names"):
                    params["preferred_process_names"] = _collect_project_preferred_host_processes(
                        self.server.workspace,
                        project_id,
                        params.get("pe_path"),
                    )
                if not params.get("out_dir"):
                    tid_hint, _ = _resolve_job_target_id(self.server.workspace, project_id, params)
                    auto_dir = _default_target_dump_dir(
                        self.server.workspace,
                        project_id,
                        tid_hint or params.get("target_id"),
                        params.get("pe_path"),
                    )
                    if auto_dir:
                        params["out_dir"] = auto_dir
            try:
                rec = self.server.supervisor.submit_job(action, params, project_id=project_id)
                self._send_json(
                    HTTPStatus.ACCEPTED,
                    {"ok": True, "job": rec.to_summary(include_result=False)},
                )
            except Exception as exc:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": str(exc)})
            return

        if path.startswith("/api/jobs/") and path.endswith("/cancel"):
            job_id = path[len("/api/jobs/") : -len("/cancel")].strip("/")
            res = self.server.supervisor.cancel_job(None if job_id == "active" else job_id)
            self._send_json(HTTPStatus.OK, res)
            return

        if path == "/api/projects":
            try:
                proj = self.server.workspace.create_project(
                    name=body.get("name"),
                    pe_path=str(body.get("pe_path") or ""),
                    image_path=str(body.get("image_path") or ""),
                    lab_dir=str(body.get("lab_dir") or ""),
                    minidump_path=str(body.get("minidump_path") or ""),
                    auto_out_dir=str(body.get("auto_out_dir") or ""),
                    description=str(body.get("description") or ""),
                    tags=body.get("tags") if isinstance(body.get("tags"), list) else [],
                    arch=str(body.get("arch") or ""),
                    vmp_summary=str(body.get("vmp_summary") or ""),
                    set_active=bool(body.get("set_active", True)),
                )
                self._send_json(
                    HTTPStatus.OK,
                    {"ok": True, "project": proj, **self.server.workspace.list_projects()},
                )
            except Exception as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
            return

        if path == "/api/projects/open-target":
            try:
                res = self.server.workspace.open_or_create_for_target(
                    str(body.get("pe_path") or ""),
                    image_path=body.get("image_path"),
                    lab_dir=body.get("lab_dir"),
                    minidump_path=body.get("minidump_path"),
                    auto_out_dir=body.get("auto_out_dir"),
                    inspect_data=body.get("inspect_data") if isinstance(body.get("inspect_data"), dict) else None,
                    force_new=bool(body.get("force_new", False)),
                    name=body.get("name"),
                )
                pid = (res.get("project") or {}).get("id")
                sessions = self.server.workspace.list_sessions(pid) if pid else []
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        **res,
                        "sessions": sessions,
                        **self.server.workspace.list_projects(),
                    },
                )
            except Exception as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
            return

        if path == "/api/projects/import":
            try:
                bundle = body.get("bundle") if isinstance(body.get("bundle"), dict) else body
                imp = self.server.workspace.import_project_bundle(
                    bundle,
                    set_active=bool(body.get("set_active", True)),
                )
                self._send_json(
                    HTTPStatus.OK,
                    {"ok": True, **imp, **self.server.workspace.list_projects()},
                )
            except Exception as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
            return

        if path.startswith("/api/projects/"):
            segs = [s for s in path[len("/api/projects/") :].split("/") if s]
            try:
                if len(segs) == 2 and segs[1] == "update":
                    proj = self.server.workspace.update_project(segs[0], body)
                    if proj is None:
                        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Project not found: {segs[0]}"})
                    else:
                        self._send_json(HTTPStatus.OK, {"ok": True, "project": proj})
                    return
                if len(segs) == 2 and segs[1] == "activate":
                    proj = self.server.workspace.set_active_project(segs[0])
                    if proj is None:
                        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Project not found: {segs[0]}"})
                    else:
                        full_proj = self.server.workspace.get_project(segs[0], include_snapshots=True)
                        sessions = self.server.workspace.list_sessions(segs[0])
                        self._send_json(
                            HTTPStatus.OK,
                            {
                                "ok": True,
                                "project": full_proj,
                                "sessions": sessions,
                                **self.server.workspace.list_projects(),
                            },
                        )
                    return
                if len(segs) == 2 and segs[1] == "delete":
                    deleted = self.server.workspace.delete_project(segs[0])
                    self._send_json(
                        HTTPStatus.OK,
                        {"ok": True, "deleted": deleted, **self.server.workspace.list_projects()},
                    )
                    return
                if len(segs) == 2 and segs[1] == "bookmarks":
                    bm_action = str(body.get("action") or "upsert").strip().lower()
                    if bm_action == "delete":
                        bms = self.server.workspace.delete_bookmark(segs[0], str(body.get("rva") or ""))
                    else:
                        bms = self.server.workspace.upsert_bookmark(
                            segs[0],
                            rva=str(body.get("rva") or ""),
                            label=str(body.get("label") or ""),
                            note=str(body.get("note") or ""),
                        )
                    self._send_json(HTTPStatus.OK, {"ok": True, "bookmarks": bms})
                    return
                if len(segs) == 2 and segs[1] == "sessions":
                    sess = self.server.workspace.create_session(
                        segs[0],
                        title=str(body.get("title") or "新会话"),
                        set_active=bool(body.get("set_active", True)),
                    )
                    sessions = self.server.workspace.list_sessions(segs[0])
                    self._send_json(HTTPStatus.OK, {"ok": True, "session": sess, "sessions": sessions})
                    return
                if len(segs) == 2 and segs[1] == "targets":
                    pid = segs[0]
                    raw_items: list[dict[str, Any]] = []
                    if isinstance(body.get("items"), list):
                        for it in body["items"]:
                            if isinstance(it, dict) and (it.get("file_path") or it.get("path")):
                                raw_items.append(it)
                    elif isinstance(body.get("paths"), list):
                        for p_item in body["paths"]:
                            if str(p_item or "").strip():
                                raw_items.append({"file_path": str(p_item).strip(), "role": body.get("role")})
                    else:
                        fp_single = str(body.get("file_path") or body.get("path") or "").strip()
                        if fp_single:
                            raw_items.append(body)
                    if not raw_items:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "file_path (or paths/items) is required"})
                        return
                    ref_ioctls = _collect_project_reference_ioctls(self.server.workspace, pid)
                    auto_inspect = bool(body.get("auto_inspect", True))
                    added_targets: list[dict[str, Any]] = []
                    for it in raw_items[:30]:
                        fp_s = str(it.get("file_path") or it.get("path") or "").strip()
                        if not fp_s:
                            continue
                        p_obj = Path(fp_s).expanduser()
                        role_hint = str(it.get("role") or "").strip().lower() or None
                        pe_kind_d = ""
                        arch_d = ""
                        vmp_d = ""
                        drv_sum_d: dict[str, Any] = {}
                        prof_full: dict[str, Any] | None = None
                        is_pe_cand = role_hint != "attachment" and p_obj.suffix.lower() in (".exe", ".dll", ".sys", ".ocx", ".drv", ".cpl", ".scr")
                        if p_obj.is_file():
                            if is_pe_cand:
                                try:
                                    fp_info = fast_pe_inspect(p_obj, image_path=it.get("image_path") or None)
                                    pe_i = fp_info.get("pe") or {}
                                    pe_kind_d = str(pe_i.get("pe_kind") or "")
                                    if p_obj.suffix.lower() == ".sys":
                                        pe_kind_d = "SYS"
                                    arch_d = str(pe_i.get("arch") or "")
                                    vmp_d = (
                                        f"VMProtect ({arch_d}, {pe_kind_d})"
                                        if (fp_info.get("fingerprint") or {}).get("is_vmp")
                                        else f"Plain PE ({arch_d}, {pe_kind_d})"
                                    )
                                    if auto_inspect:
                                        prof_full = driver_inspect.inspect_driver_or_module(
                                            p_obj,
                                            image_path=it.get("image_path") or None,
                                            reference_ioctls=ref_ioctls,
                                        )
                                        drv_sum_d = {
                                            "is_kernel_driver": bool(prof_full.get("is_kernel_driver")),
                                            "driver_framework": prof_full.get("driver_framework") or "",
                                            "driver_entry_rva": prof_full.get("driver_entry_rva") or "",
                                            "device_names": (prof_full.get("device_names") or [])[:8],
                                            "symbolic_links": (prof_full.get("symbolic_links") or [])[:8],
                                            "matched_ioctls": [m.get("code") for m in (prof_full.get("matched_ioctls") or [])[:12]],
                                            "ioctl_count": len(prof_full.get("ioctl_candidates") or []),
                                            "exports_count": int(prof_full.get("exports_count") or 0),
                                            "imports_dll_count": int(prof_full.get("imports_dll_count") or 0),
                                            "summary_line": str(prof_full.get("summary_line") or ""),
                                        }
                                except Exception:
                                    is_pe_cand = False
                            if not is_pe_cand:
                                pe_kind_d = "FILE"
                                role_hint = "attachment"
                                try:
                                    att = driver_inspect.inspect_attachment(p_obj)
                                    drv_sum_d = {
                                        "is_attachment": True,
                                        "format": att.get("format") or "FILE",
                                        "is_text": bool(att.get("is_text")),
                                        "line_count_sample": int(att.get("line_count_sample") or 0),
                                        "preview": str(att.get("preview") or "")[:300],
                                        "summary_line": str(att.get("summary_line") or ""),
                                    }
                                except Exception:
                                    pass
                        res_add = self.server.workspace.add_target(
                            pid,
                            str(p_obj.resolve()) if p_obj.exists() else fp_s,
                            role=role_hint,
                            label=str(it.get("label") or "") or None,
                            image_path=str(it.get("image_path") or ""),
                            lab_dir=str(it.get("lab_dir") or ""),
                            minidump_path=str(it.get("minidump_path") or ""),
                            auto_out_dir=str(it.get("auto_out_dir") or ""),
                            pe_kind=pe_kind_d,
                            arch=arch_d,
                            vmp_summary=vmp_d,
                            driver_summary=drv_sum_d,
                            notes=str(it.get("notes") or ""),
                        )
                        tgt_obj = res_add.get("target")
                        if tgt_obj and prof_full is not None:
                            self.server.workspace.save_snapshot(
                                pid,
                                "module_profile",
                                prof_full,
                                summary=str(prof_full.get("summary_line") or "")[:160],
                                target_id=tgt_obj["id"],
                            )
                            tgt_obj = self.server.workspace.get_target(pid, tgt_obj["id"]) or tgt_obj
                        if tgt_obj:
                            added_targets.append(tgt_obj)
                    proj_after = self.server.workspace.get_project(pid, include_snapshots=False)
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "ok": True,
                            "added": added_targets,
                            "target": added_targets[0] if added_targets else None,
                            "targets": (proj_after or {}).get("targets") or [],
                            "project": proj_after,
                        },
                    )
                    return
                if len(segs) == 3 and segs[1] == "targets" and segs[2] == "discover":
                    pid = segs[0]
                    proj_d = self.server.workspace.get_project(pid, include_snapshots=False)
                    if proj_d is None:
                        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Project not found: {pid}"})
                        return
                    pe_main = str(proj_d.get("pe_path") or "").strip()
                    if not pe_main or not Path(pe_main).is_file():
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "主目标 PE 文件不存在，无法扫描依赖"})
                        return
                    existing_ps = {str(t.get("file_path") or "") for t in (proj_d.get("targets") or [])}
                    disc = driver_inspect.discover_project_dependencies(
                        pe_main,
                        image_path=proj_d.get("image_path") or None,
                        lab_dir=proj_d.get("lab_dir") or None,
                        existing_paths=existing_ps,
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, **disc})
                    return
                if len(segs) == 4 and segs[1] == "targets" and segs[3] == "activate":
                    pid, tid = segs[0], segs[2]
                    tgt = self.server.workspace.set_active_target(pid, tid)
                    if tgt is None:
                        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Target not found: {tid}"})
                        return
                    inspect_res = None
                    if tgt.get("file_path") and Path(tgt["file_path"]).is_file():
                        try:
                            inspect_res = fast_pe_inspect(tgt["file_path"], image_path=tgt.get("image_path") or None)
                        except Exception:
                            inspect_res = None
                    snaps_t = self.server.workspace.load_all_snapshots(pid, target_id=tgt["id"])
                    proj_act = self.server.workspace.get_project(pid, include_snapshots=False)
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "ok": True,
                            "target": tgt,
                            "inspect": inspect_res,
                            "snapshots": snaps_t,
                            "targets": (proj_act or {}).get("targets") or [],
                            "project": proj_act,
                        },
                    )
                    return
                if len(segs) == 4 and segs[1] == "targets" and segs[3] == "update":
                    pid, tid = segs[0], segs[2]
                    tgt = self.server.workspace.update_target(pid, tid, body)
                    if tgt is None:
                        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Target not found: {tid}"})
                        return
                    targets_all = self.server.workspace.list_targets(pid)
                    self._send_json(HTTPStatus.OK, {"ok": True, "target": tgt, "targets": targets_all})
                    return
                if len(segs) == 4 and segs[1] == "targets" and segs[3] == "inspect":
                    pid, tid = segs[0], segs[2]
                    tgt = self.server.workspace.get_target(pid, tid)
                    if tgt is None:
                        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Target not found: {tid}"})
                        return
                    fp_t = str(tgt.get("file_path") or "").strip()
                    if not fp_t or not Path(fp_t).is_file():
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": f"目标文件不存在: {fp_t}"})
                        return
                    if tgt.get("role") == "attachment" or tgt.get("pe_kind") == "FILE":
                        att = driver_inspect.inspect_attachment(fp_t)
                        drv_sum = {
                            "is_attachment": True,
                            "format": att.get("format") or "FILE",
                            "is_text": bool(att.get("is_text")),
                            "line_count_sample": int(att.get("line_count_sample") or 0),
                            "preview": str(att.get("preview") or "")[:300],
                            "summary_line": str(att.get("summary_line") or ""),
                        }
                        tgt_u = self.server.workspace.update_target(pid, tid, {"driver_summary": drv_sum})
                        self._send_json(HTTPStatus.OK, {"ok": True, "target": tgt_u, "profile": att, "targets": self.server.workspace.list_targets(pid)})
                        return
                    ref_ioctls = _collect_project_reference_ioctls(self.server.workspace, pid)
                    prof = driver_inspect.inspect_driver_or_module(
                        fp_t,
                        image_path=tgt.get("image_path") or None,
                        reference_ioctls=ref_ioctls,
                    )
                    self.server.workspace.save_snapshot(
                        pid,
                        "module_profile",
                        prof,
                        summary=str(prof.get("summary_line") or "")[:160],
                        target_id=tid,
                    )
                    drv_sum = {
                        "is_kernel_driver": bool(prof.get("is_kernel_driver")),
                        "driver_framework": prof.get("driver_framework") or "",
                        "driver_entry_rva": prof.get("driver_entry_rva") or "",
                        "device_names": (prof.get("device_names") or [])[:8],
                        "symbolic_links": (prof.get("symbolic_links") or [])[:8],
                        "matched_ioctls": [m.get("code") for m in (prof.get("matched_ioctls") or [])[:12]],
                        "ioctl_count": len(prof.get("ioctl_candidates") or []),
                        "exports_count": int(prof.get("exports_count") or 0),
                        "imports_dll_count": int(prof.get("imports_dll_count") or 0),
                        "summary_line": str(prof.get("summary_line") or ""),
                    }
                    tgt_u = self.server.workspace.update_target(
                        pid,
                        tid,
                        {
                            "arch": str(prof.get("arch") or ""),
                            "pe_kind": str(prof.get("pe_kind") or ""),
                            "vmp_summary": str(prof.get("vmp_summary") or ""),
                            "driver_summary": drv_sum,
                        },
                    )
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "ok": True,
                            "target": tgt_u,
                            "profile": prof,
                            "targets": self.server.workspace.list_targets(pid),
                        },
                    )
                    return
                if len(segs) == 4 and segs[1] == "targets" and segs[3] == "delete":
                    pid, tid = segs[0], segs[2]
                    res_del = self.server.workspace.delete_target(pid, tid)
                    proj_d = self.server.workspace.get_project(pid, include_snapshots=False)
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "ok": True,
                            **res_del,
                            "targets": (proj_d or {}).get("targets") or [],
                            "project": proj_d,
                        },
                    )
                    return
                if len(segs) == 3 and segs[1] == "snapshots":
                    tid_b = str(body.get("target_id") or "").strip() or None
                    meta = self.server.workspace.save_snapshot(
                        segs[0],
                        segs[2],
                        body.get("data"),
                        summary=body.get("summary"),
                        target_id=tid_b,
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, "kind": segs[2], "target_id": tid_b, "meta": meta})
                    return
                if len(segs) == 4 and segs[1] == "snapshots" and segs[3] == "delete":
                    tid_b = str(body.get("target_id") or "").strip() or None
                    deleted = self.server.workspace.delete_snapshot(segs[0], segs[2], target_id=tid_b)
                    self._send_json(HTTPStatus.OK, {"ok": True, "deleted": deleted})
                    return
            except KeyError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": str(exc)})
                return
            except Exception as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
                return

        if path.startswith("/api/sessions/"):
            segs = [s for s in path[len("/api/sessions/") :].split("/") if s]
            try:
                if len(segs) == 2 and segs[1] == "update":
                    sess = self.server.workspace.update_session(
                        segs[0],
                        title=body.get("title") if "title" in body else None,
                        pinned=body.get("pinned") if "pinned" in body else None,
                        archived=body.get("archived") if "archived" in body else None,
                        set_active=bool(body.get("set_active", False)),
                    )
                    if sess is None:
                        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Session not found: {segs[0]}"})
                    else:
                        sessions = self.server.workspace.list_sessions(sess["project_id"])
                        self._send_json(HTTPStatus.OK, {"ok": True, "session": sess, "sessions": sessions})
                    return
                if len(segs) == 2 and segs[1] == "fork":
                    forked = self.server.workspace.fork_session(
                        segs[0],
                        up_to_message_id=body.get("up_to_message_id") or None,
                        new_title=body.get("title") or None,
                    )
                    sessions = self.server.workspace.list_sessions(forked["project_id"])
                    self._send_json(HTTPStatus.OK, {"ok": True, "session": forked, "sessions": sessions})
                    return
                if len(segs) == 2 and segs[1] == "delete":
                    res = self.server.workspace.delete_session(segs[0])
                    pid_after = res.get("project_id")
                    sessions = self.server.workspace.list_sessions(pid_after) if pid_after else []
                    self._send_json(HTTPStatus.OK, {"ok": True, **res, "sessions": sessions})
                    return
                if len(segs) == 4 and segs[1] == "messages" and segs[3] == "delete":
                    res = self.server.workspace.delete_message(
                        segs[0],
                        segs[2],
                        truncate_after=bool(body.get("truncate_after", False)),
                        include_paired_user=bool(body.get("include_paired_user", False)),
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, **res})
                    return
            except KeyError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": str(exc)})
                return
            except Exception as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
                return

        if path == "/api/llm/config":
            action = str(body.get("action") or "upsert").strip().lower()
            try:
                if action == "upsert":
                    prof_dict = body.get("profile")
                    if not isinstance(prof_dict, dict):
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "profile object is required"})
                        return
                    set_active = bool(body.get("set_active", True))
                    clear_api_key = bool(body.get("clear_api_key", False))
                    saved, auto_activated = self.server.llm_store.upsert_profile(
                        prof_dict,
                        set_active=set_active,
                        clear_api_key=clear_api_key,
                    )
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "ok": True,
                            "saved_profile": saved.to_public_dict(),
                            "auto_activated": auto_activated,
                            "sdks": sdk_capabilities(),
                            **self.server.llm_store.get_public_state(),
                        },
                    )
                    return

                if action == "delete":
                    pid = str(body.get("profile_id") or "").strip()
                    if not pid:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "profile_id is required"})
                        return
                    deleted = self.server.llm_store.delete_profile(pid)
                    self._send_json(
                        HTTPStatus.OK,
                        {"ok": True, "deleted": deleted, "sdks": sdk_capabilities(), **self.server.llm_store.get_public_state()},
                    )
                    return

                if action == "set_active":
                    pid = str(body.get("profile_id") or "").strip()
                    if not pid:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "profile_id is required"})
                        return
                    ok_set = self.server.llm_store.set_active(pid)
                    if not ok_set:
                        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Profile not found: {pid}"})
                        return
                    self._send_json(HTTPStatus.OK, {"ok": True, "sdks": sdk_capabilities(), **self.server.llm_store.get_public_state()})
                    return

                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": f"Unsupported action: {action}"})
            except Exception as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
            return

        if path == "/api/llm/test":
            try:
                prof = self.server.llm_store.resolve_candidate_profile(
                    body.get("profile") if isinstance(body.get("profile"), dict) else None,
                    profile_id=str(body.get("profile_id") or "").strip() or None,
                    clear_api_key=bool(body.get("clear_api_key", False)),
                )
            except Exception as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
                return
            if prof is None:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "No LLM profile configured"})
                return
            try:
                res = test_connection(prof)
                self._send_json(HTTPStatus.OK, res)
            except Exception as exc:
                self._send_json(HTTPStatus.OK, {"ok": False, "error": f"{type(exc).__name__}: {exc}"})
            return

        if path == "/api/llm/context":
            try:
                ctx_pid = str(body.get("project_id") or "").strip() or None
                raw_ctx_sess = body.get("session_data") if isinstance(body.get("session_data"), dict) else {}
                _p_ctx, hydrated_sess = _hydrate_session_data_from_project(
                    self.server.workspace, ctx_pid, raw_ctx_sess
                )
                req_mode = str(body.get("context_mode") or "").strip().lower()
                if body.get("enable_tools") is False:
                    eff_mode = "inline"
                elif req_mode in ("reference", "inline"):
                    eff_mode = req_mode
                else:
                    eff_mode = "inline"
                ctx = build_aggregated_ai_context(
                    pe_path=(body.get("pe_path") or "").strip() or None,
                    image_path=(body.get("image_path") or "").strip() or None,
                    explicit_out_dir=(body.get("explicit_out_dir") or body.get("out_dir") or "").strip() or None,
                    session_data=hydrated_sess,
                    sections=body.get("sections") if isinstance(body.get("sections"), list) else None,
                    max_chars=int(body.get("max_chars") or 32_000),
                    context_mode=eff_mode,
                    source_modes=body.get("source_modes") if isinstance(body.get("source_modes"), dict) else None,
                    project_id=ctx_pid,
                    snapshots_meta=_p_ctx.get("snapshots_meta") if isinstance(_p_ctx, dict) else None,
                )
                self._send_json(HTTPStatus.OK, ctx)
            except Exception as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
            return

        if path == "/api/system/relaunch-elevated":
            if exec_tools.is_admin():
                self._send_json(HTTPStatus.OK, {"ok": True, "already_admin": True, "is_admin": True})
                return
            if not exec_tools.can_elevate_windows():
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"ok": False, "error": "UAC 提权重启仅支持 Windows 主机"},
                )
                return
            launch_args = ["-m", "vmplens", "ui"]
            proj_arg = str(body.get("project_id") or "").strip()
            pe_arg = str(body.get("pe_path") or "").strip()
            img_arg = str(body.get("image_path") or "").strip()
            if pe_arg:
                if pe_arg.startswith("-"):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Invalid pe_path argument"})
                    return
                pe_p = Path(pe_arg).expanduser().resolve()
                if not pe_p.is_file():
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": f"pe_path not found: {pe_p}"})
                    return
                pe_arg = str(pe_p)
            if img_arg:
                if img_arg.startswith("-"):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Invalid image_path argument"})
                    return
                img_p = Path(img_arg).expanduser().resolve()
                if not img_p.exists():
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": f"image_path not found: {img_p}"})
                    return
                launch_args.extend(["--image", str(img_p)])
            if proj_arg:
                if proj_arg.startswith("-") or not re.match(r"^[A-Za-z0-9._\-\s]{1,120}$", proj_arg):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "Invalid project_id argument"})
                    return
                launch_args.extend(["--project", proj_arg])
            if pe_arg:
                launch_args.extend(["--", pe_arg])
            ok_el, detail_el = exec_tools.relaunch_elevated_windows(launch_args)
            if not ok_el:
                self._send_json(HTTPStatus.OK, {"ok": False, "elevating": False, "error": detail_el})
                return
            self._send_json(HTTPStatus.OK, {"ok": True, "elevating": True, "detail": detail_el})
            if not bool(body.get("keep_current", False)):
                srv_ref = self.server

                def _delayed_shutdown() -> None:
                    time.sleep(0.8)
                    try:
                        srv_ref.shutdown()
                    except Exception:
                        pass

                threading.Thread(target=_delayed_shutdown, name="vmplens-elevate-shutdown", daemon=True).start()
            return

        if path == "/api/llm/chat":
            prof = self.server.llm_store.get_profile(str(body.get("profile_id") or "").strip() or None)
            if prof is None:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "No LLM profile configured"})
                return
            messages = body.get("messages")
            if not isinstance(messages, list) or not messages:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "messages list is required"})
                return

            pe_path = (body.get("pe_path") or "").strip() or None
            image_path = (body.get("image_path") or "").strip() or None
            lab_dir = (body.get("lab_dir") or "").strip() or None
            explicit_out_dir = (body.get("explicit_out_dir") or body.get("out_dir") or "").strip() or None
            enable_tools = bool(body.get("enable_tools", False))
            execution_mode = normalize_execution_mode(body.get("execution_mode"))

            # Optional persistent Project + Session tracking (SQLite single source of truth)
            project_id = str(body.get("project_id") or "").strip() or None
            session_id = str(body.get("session_id") or "").strip() or None
            session_title = ""
            user_message_id = ""
            raw_sess_data = dict(body.get("session_data")) if isinstance(body.get("session_data"), dict) else {}
            prior_db_messages: list[dict[str, Any]] | None = None

            if project_id:
                proj_obj, raw_sess_data = _hydrate_session_data_from_project(
                    self.server.workspace, project_id, raw_sess_data
                )
                if proj_obj is None:
                    project_id = None
                    session_id = None
                else:
                    sess_obj = None
                    if session_id:
                        try:
                            cand_s = self.server.workspace.get_session(session_id, include_messages=True)
                            if cand_s and cand_s.get("project_id") == project_id:
                                sess_obj = cand_s
                                prior_db_messages = list(cand_s.get("messages") or [])
                        except Exception:
                            sess_obj = None
                    if sess_obj is None:
                        sess_obj = self.server.workspace.create_session(project_id, title="新会话", set_active=True)
                        prior_db_messages = []
                    session_id = str(sess_obj["id"])
                    session_title = str(sess_obj.get("title") or "新会话")

            last_user_full = ""
            for m in reversed(messages):
                if isinstance(m, dict) and str(m.get("role") or "").strip().lower() == "user":
                    last_user_full = str(m.get("content") or "").strip()
                    break
            last_user_preview = last_user_full[:240]

            # Persist the new user message immediately so it is never lost
            if project_id and session_id and last_user_full:
                try:
                    u_saved = self.server.workspace.append_message(
                        session_id,
                        role="user",
                        content=last_user_full,
                    )
                    user_message_id = str((u_saved.get("message") or {}).get("id") or "")
                    session_title = str(u_saved.get("session_title") or session_title)
                except Exception:
                    pass

            if prior_db_messages is not None and last_user_full:
                history_for_copilot = [*prior_db_messages, {"role": "user", "content": last_user_full}]
            else:
                history_for_copilot = messages

            provided_ctx = str(body.get("context_markdown") or "").strip()
            rebuild_ctx = bool(body.get("rebuild_context", not bool(provided_ctx)))
            if rebuild_ctx:
                req_chat_mode = str(body.get("context_mode") or "").strip().lower()
                if not enable_tools:
                    eff_chat_mode = "inline"
                elif req_chat_mode in ("reference", "inline"):
                    eff_chat_mode = req_chat_mode
                else:
                    eff_chat_mode = "reference"
                ctx_info = build_aggregated_ai_context(
                    pe_path=pe_path,
                    image_path=image_path,
                    explicit_out_dir=explicit_out_dir,
                    session_data=raw_sess_data or None,
                    sections=body.get("sections") if isinstance(body.get("sections"), list) else None,
                    max_chars=int(body.get("max_chars") or 32_000),
                    context_mode=eff_chat_mode,
                    source_modes=body.get("source_modes") if isinstance(body.get("source_modes"), dict) else None,
                    project_id=project_id,
                    snapshots_meta=(proj_obj.get("snapshots_meta") if isinstance(proj_obj, dict) else None) if project_id else None,
                )
                context_md = str(ctx_info.get("context_markdown") or "")
                ctx_meta = {
                    "context_chars": ctx_info.get("char_count", len(context_md)),
                    "context_tokens": ctx_info.get("approx_tokens", max(1, len(context_md) // 3)),
                    "context_mode": ctx_info.get("context_mode", eff_chat_mode),
                    "inline_sources": ctx_info.get("inline_sources") or [],
                    "referenced_sources": ctx_info.get("referenced_sources") or [],
                    "included_sources": ctx_info.get("included_sources") or [],
                    "discovered_out_dir": ctx_info.get("discovered_out_dir"),
                }
            else:
                context_md = provided_ctx
                ctx_meta = {
                    "context_chars": len(context_md),
                    "context_tokens": max(1, len(context_md) // 3),
                    "included_sources": body.get("sections") if isinstance(body.get("sections"), list) else [],
                    "discovered_out_dir": explicit_out_dir,
                }

            chat_id = uuid.uuid4().hex[:12]
            try:
                max_agent_rounds = max(1, min(40, int(body.get("max_agent_rounds") or DEFAULT_MAX_ROUNDS)))
            except (TypeError, ValueError):
                max_agent_rounds = DEFAULT_MAX_ROUNDS
            chat_state = self.server.register_chat(chat_id)
            cancel_ev = chat_state.cancel_event
            write_lock = threading.Lock()
            t_chat0 = time.perf_counter()
            first_token_sec: float | None = None
            answer_chars = 0
            thinking_chars = 0
            acc_content: list[str] = []
            acc_thinking: list[str] = []
            acc_tools: list[dict[str, Any]] = []
            acc_error = ""

            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "close")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()
            self.close_connection = True

            def _emit(ev_name: str, ev_data: dict[str, Any]) -> None:
                nonlocal first_token_sec, answer_chars, thinking_chars, acc_error
                if ev_name == "content_delta":
                    txt_c = str(ev_data.get("text") or "")
                    if txt_c:
                        acc_content.append(txt_c)
                        answer_chars += len(txt_c)
                        if first_token_sec is None:
                            first_token_sec = round(time.perf_counter() - t_chat0, 3)
                elif ev_name == "thinking_delta":
                    txt_t = str(ev_data.get("text") or "")
                    if txt_t:
                        acc_thinking.append(txt_t)
                        thinking_chars += len(txt_t)
                        if first_token_sec is None:
                            first_token_sec = round(time.perf_counter() - t_chat0, 3)
                elif ev_name == "tool_call":
                    acc_tools.append({
                        "id": ev_data.get("id"),
                        "name": ev_data.get("name"),
                        "arguments": ev_data.get("arguments") or {},
                        "done": False,
                        "ok": True,
                        "summary": "",
                        "elapsed_sec": 0.0,
                    })
                elif ev_name == "tool_result":
                    tid = ev_data.get("id")
                    t_item = next((t for t in acc_tools if t.get("id") == tid), acc_tools[-1] if acc_tools else None)
                    if t_item is not None:
                        t_item["done"] = True
                        t_item["ok"] = bool(ev_data.get("ok"))
                        t_item["summary"] = str(ev_data.get("summary") or "")
                        t_item["elapsed_sec"] = ev_data.get("elapsed_sec", 0.0)
                elif ev_name == "error":
                    acc_error = str(ev_data.get("error") or "")

                chunk = f"event: {ev_name}\ndata: {json.dumps(ev_data, ensure_ascii=False)}\n\n"
                with write_lock:
                    try:
                        self.wfile.write(chunk.encode("utf-8"))
                        self.wfile.flush()
                    except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
                        self.server.cancel_chat(chat_id)

            chat_summary: dict[str, Any] = {}
            try:
                _emit(
                    "meta",
                    {
                        "chat_id": chat_id,
                        "project_id": project_id,
                        "session_id": session_id,
                        "session_title": session_title,
                        "user_message_id": user_message_id,
                        "profile_id": prof.id,
                        "profile_name": prof.name,
                        "provider": prof.provider,
                        "model": prof.model,
                        "enable_tools": bool(enable_tools),
                        "execution_mode": execution_mode,
                        "is_admin": exec_tools.is_admin(),
                        "max_rounds": max_agent_rounds,
                        **ctx_meta,
                    },
                )
                chat_summary = run_chat_stream(
                    profile=prof,
                    history_messages=history_for_copilot,
                    context_markdown=context_md,
                    enable_tools=enable_tools,
                    supervisor=self.server.supervisor,
                    workspace=self.server.workspace,
                    project_id=project_id,
                    pe_path=pe_path,
                    image_path=image_path,
                    lab_dir=lab_dir,
                    explicit_out_dir=explicit_out_dir,
                    cancel_event=cancel_ev,
                    emit=_emit,
                    max_agent_rounds=max_agent_rounds,
                    session_id=session_id,
                    execution_mode=execution_mode,
                    abort_hooks=chat_state.abort_hooks,
                ) or {}
            finally:
                self.server.unregister_chat(chat_id)
                elapsed_chat = round(time.perf_counter() - t_chat0, 3)
                # Persist complete assistant message into WorkspaceStore (even on cancel/error!)
                if project_id and session_id:
                    asst_meta = {
                        "chat_id": chat_id,
                        "profile_id": prof.id,
                        "profile_name": prof.name,
                        "provider": prof.provider,
                        "model": prof.model,
                        "sdk_backend": chat_summary.get("sdk_backend"),
                        "enable_tools": bool(enable_tools),
                        "execution_mode": chat_summary.get("execution_mode", execution_mode),
                        "exec_tools_count": int(chat_summary.get("exec_tools_count", 0)),
                        "is_admin": exec_tools.is_admin(),
                        "context_chars": ctx_meta.get("context_chars", 0),
                        "rounds_used": chat_summary.get("rounds_used", 0),
                        "tool_calls_count": chat_summary.get("tool_calls_count", len(acc_tools)),
                        "finish_reason": chat_summary.get("finish_reason") or ("error" if acc_error else "completed"),
                        "cancelled": bool(chat_summary.get("cancelled", cancel_ev.is_set())),
                        "elapsed_sec": chat_summary.get("elapsed_sec", elapsed_chat),
                        "usage": chat_summary.get("usage") or {},
                    }
                    try:
                        self.server.workspace.append_message(
                            session_id,
                            role="assistant",
                            content="".join(acc_content),
                            thinking="".join(acc_thinking),
                            tools=acc_tools,
                            meta=asst_meta,
                            error=acc_error or str(chat_summary.get("error") or ""),
                            explored_functions=chat_summary.get("explored_functions") or [],
                        )
                    except Exception:
                        pass

                audit_rec = {
                    "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime()),
                    "chat_id": chat_id,
                    "project_id": project_id,
                    "session_id": session_id,
                    "profile_id": prof.id,
                    "profile_name": prof.name,
                    "provider": prof.provider,
                    "model": prof.model,
                    "sdk_backend": chat_summary.get("sdk_backend"),
                    "key_source": chat_summary.get("key_source"),
                    "pe_path": pe_path,
                    "image_path": image_path,
                    "enable_tools": bool(enable_tools),
                    "execution_mode": chat_summary.get("execution_mode", execution_mode),
                    "exec_tools_count": int(chat_summary.get("exec_tools_count", 0)),
                    "is_admin": exec_tools.is_admin(),
                    "user_prompt_preview": last_user_preview,
                    "context_chars": ctx_meta.get("context_chars", 0),
                    "included_sources": ctx_meta.get("included_sources") or [],
                    "rounds_used": chat_summary.get("rounds_used", 0),
                    "tool_calls_count": chat_summary.get("tool_calls_count", 0),
                    "tools_used": chat_summary.get("tools_used") or {},
                    "finish_reason": chat_summary.get("finish_reason") or ("error" if chat_summary.get("error") else "unknown"),
                    "cancelled": bool(chat_summary.get("cancelled", cancel_ev.is_set())),
                    "ok": bool(chat_summary.get("ok", False)),
                    "error": chat_summary.get("error"),
                    "elapsed_sec": elapsed_chat,
                    "first_token_sec": first_token_sec,
                    "answer_chars": answer_chars,
                    "thinking_chars": thinking_chars,
                    "usage": chat_summary.get("usage") or {},
                }
                self.server.persist_ai_chat_audit(audit_rec)
            return

        if path.startswith("/api/llm/chat/") and path.endswith("/cancel"):
            chat_id = path[len("/api/llm/chat/") : -len("/cancel")].strip("/")
            res = self.server.cancel_chat(None if chat_id == "active" else chat_id)
            self._send_json(HTTPStatus.OK, res)
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Unknown POST route: {path}"})


class WorkbenchServer:
    """Embeddable lifecycle wrapper around the local VMPLens UI server + worker supervisor."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        *,
        initial_pe: str | None = None,
        initial_image: str | None = None,
        initial_project: str | None = None,
        session_token: str | None = None,
        log_path: str | Path | None = None,
        llm_config_path: str | Path | None = None,
        ai_chat_log_path: str | Path | None = None,
        workspace_dir: str | Path | None = None,
    ) -> None:
        self.session_token = session_token or secrets.token_urlsafe(24)
        self.workspace = WorkspaceStore(workspace_dir=workspace_dir)
        self.supervisor = JobSupervisor(
            log_path=log_path,
            on_job_completed=lambda pid, act, prms, res: _persist_job_snapshot_to_workspace(
                self.workspace, pid, act, prms, res
            ),
        )
        self.llm_store = LlmConfigStore(config_path=llm_config_path)
        resolved_init_proj = None
        if initial_project:
            found_p = self.workspace.find_project_by_name_or_id(initial_project)
            resolved_init_proj = found_p["id"] if found_p else str(initial_project).strip()
        self.httpd = _WorkbenchHTTPServer(
            (host, port),
            _WorkbenchRequestHandler,
            session_token=self.session_token,
            supervisor=self.supervisor,
            llm_store=self.llm_store,
            workspace=self.workspace,
            initial_pe=initial_pe,
            initial_image=initial_image,
            initial_project=resolved_init_proj,
            ai_chat_log_path=ai_chat_log_path,
        )
        self._thread: threading.Thread | None = None

    @property
    def host(self) -> str:
        return str(self.httpd.server_address[0])

    @property
    def port(self) -> int:
        return int(self.httpd.server_address[1])

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    @property
    def app_url(self) -> str:
        return f"{self.base_url}/?token={self.session_token}"

    def start_background(self, prewarm: bool = True) -> None:
        if prewarm:
            self.supervisor.prewarm_worker()
        self._thread = threading.Thread(
            target=self.httpd.serve_forever,
            kwargs={"poll_interval": 0.2},
            name="vmplens-ui-httpd",
            daemon=True,
        )
        self._thread.start()

    def serve_forever(self, prewarm: bool = True) -> None:
        if prewarm:
            self.supervisor.prewarm_worker()
        self.httpd.serve_forever(poll_interval=0.25)

    def stop(self) -> None:
        try:
            self.httpd.cancel_chat(None)
            self.httpd.shutdown()
            self.httpd.server_close()
        finally:
            self.supervisor.shutdown()
            self.workspace.close()


def _find_chromium_app_browser() -> str | None:
    """Locate Microsoft Edge or Google Chrome to launch a chromeless ``--app`` desktop window."""
    candidates: list[str] = []
    if sys.platform == "win32":
        for env_k in ("ProgramFiles(x86)", "ProgramFiles", "LocalAppData"):
            root = os.environ.get(env_k)
            if not root:
                continue
            candidates.extend([
                str(Path(root) / "Microsoft" / "Edge" / "Application" / "msedge.exe"),
                str(Path(root) / "Google" / "Chrome" / "Application" / "chrome.exe"),
            ])
    for cmd_name in ("msedge", "microsoft-edge", "google-chrome", "chrome", "chromium"):
        w = shutil.which(cmd_name)
        if w:
            candidates.append(w)

    for c in candidates:
        if Path(c).is_file():
            return c
    return None


def _open_workbench_window(app_url: str, standalone_app: bool = True) -> str:
    if standalone_app:
        browser_bin = _find_chromium_app_browser()
        if browser_bin:
            creationflags = getattr(subprocess, "DETACHED_PROCESS", 0) if sys.platform == "win32" else 0
            subprocess.Popen(
                [browser_bin, f"--app={app_url}", "--window-size=1520,940"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=creationflags,
            )
            return f"standalone desktop window ({Path(browser_bin).name} --app)"
    webbrowser.open(app_url)
    return "default browser tab"


def run_selfcheck(initial_pe: str | None = None, initial_image: str | None = None) -> dict[str, Any]:
    """Spin up the UI server + worker subprocess, verify fast inspect & worker ping, and exit."""
    import urllib.request

    srv = WorkbenchServer(
        "127.0.0.1",
        0,
        initial_pe=initial_pe,
        initial_image=initial_image,
    )
    srv.start_background(prewarm=True)
    try:
        hdrs = {
            "X-VMPLens-Token": srv.session_token,
            "Content-Type": "application/json",
        }
        req_ping = urllib.request.Request(f"{srv.base_url}/api/ping", headers=hdrs)
        with urllib.request.urlopen(req_ping, timeout=5.0) as resp:
            ping_data = json.loads(resp.read().decode("utf-8"))

        inspect_data = None
        if initial_pe:
            payload = json.dumps({"pe_path": initial_pe, "image_path": initial_image}).encode("utf-8")
            req_ins = urllib.request.Request(f"{srv.base_url}/api/inspect", data=payload, headers=hdrs, method="POST")
            with urllib.request.urlopen(req_ins, timeout=5.0) as resp:
                inspect_data = json.loads(resp.read().decode("utf-8"))

        # Verify isolated worker subprocess round-trip
        job_payload = json.dumps({"action": "ping_worker", "params": {}}).encode("utf-8")
        req_job = urllib.request.Request(f"{srv.base_url}/api/jobs", data=job_payload, headers=hdrs, method="POST")
        with urllib.request.urlopen(req_job, timeout=5.0) as resp:
            job_sub = json.loads(resp.read().decode("utf-8"))
        job_id = job_sub["job"]["job_id"]

        worker_res = None
        deadline = time.time() + 10.0
        while time.time() < deadline:
            req_st = urllib.request.Request(f"{srv.base_url}/api/jobs/{job_id}", headers=hdrs)
            with urllib.request.urlopen(req_st, timeout=5.0) as resp:
                st_d = json.loads(resp.read().decode("utf-8"))["job"]
            if st_d["status"] == "completed":
                worker_res = st_d["result"]
                break
            if st_d["status"] in ("failed", "cancelled"):
                raise RuntimeError(f"Worker selfcheck failed: {st_d.get('error')}")
            time.sleep(0.05)

        if worker_res is None:
            raise TimeoutError("Timed out waiting for UI worker subprocess")

        return {
            "ok": True,
            "ping": ping_data,
            "worker": worker_res,
            "inspect": inspect_data,
        }
    finally:
        srv.stop()


def launch_ui(
    *,
    host: str = "127.0.0.1",
    port: int = 0,
    open_mode: str = "app",  # app | browser | none
    initial_pe: str | None = None,
    initial_image: str | None = None,
    initial_project: str | None = None,
) -> int:
    srv = WorkbenchServer(
        host=host,
        port=port,
        initial_pe=initial_pe,
        initial_image=initial_image,
        initial_project=initial_project,
    )
    srv.supervisor.prewarm_worker()

    mode_desc = "none (--no-open)"
    if open_mode != "none":
        mode_desc = _open_workbench_window(srv.app_url, standalone_app=(open_mode == "app"))

    print(f"VMPLens UI Workbench v{__version__}")
    print(f"  url         : {srv.app_url}")
    print(f"  window_mode : {mode_desc}")
    print(f"  workspace   : {srv.workspace.root_dir}")
    if srv.httpd.initial_project:
        print(f"  project     : {srv.httpd.initial_project}")
    if srv.httpd.initial_pe:
        print(f"  initial_pe  : {srv.httpd.initial_pe}")
    print("  press Ctrl+C to stop the workbench server.")
    sys.stdout.flush()

    try:
        srv.serve_forever(prewarm=False)
    except KeyboardInterrupt:
        print("\nShutting down VMPLens UI Workbench...")
    finally:
        srv.stop()
    return 0
