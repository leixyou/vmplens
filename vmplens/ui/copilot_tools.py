"""Permission-gated tool registry & warm-cache dispatcher for VMPLens Copilot (v1.14).

Design guarantees:
  1. **True two-layer permission isolation**:
     - ``enable_tools=False`` exposes zero tool schemas and rejects all tool calls.
     - ``execution_mode="read_only"`` exposes ONLY read-only binary/snapshot/TTD-query tools;
       any attempt to invoke ``vmp_probe_env``, ``vmp_build_native``, ``vmp_run_dynamic_probe``,
       or ``ttd_record`` is omitted from schemas AND blocked at dispatch time.
     - ``execution_mode="exec"`` unlocks host probing, ``.vmplens_probes/`` inline native builds,
       bounded Job-Object dynamic probing, and TTD recording.
  2. **Session-default parameter auto-injection**: ``pe_path``, ``image_path``, ``lab_dir``,
     and ``project_id`` are optional in LLM-facing schemas and auto-populated from the active
     Workbench session when omitted.
  3. **Prompt-injection-safe ``read_local_file``**: strictly blocks ``~/.vmplens`` (protecting
     saved API keys and local databases) and binary file extensions, restricting text reads to
     approved project/artifact/probe directories.
  4. **Single shared warm ``AnalysisContext``**: dispatches binary analysis actions to
     ``JobSupervisor.run_job_sync()`` so UI clicks and Copilot tool calls share one warm cache.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import sys
import threading
import time
from typing import Any, Callable

from .. import codegen, core, driver_inspect, emulate, exec_tools, query_ops, triage, vmt, xrefs
from .ai_context_aggregator import discover_artifact_dir


MAX_TOOL_JSON_CHARS = 16_000
MAX_READ_FILE_CHARS = 64_000

_BLOCKED_READ_EXTS = frozenset({
    ".exe", ".dll", ".sys", ".ocx", ".scr",
    ".bin", ".dmp", ".mdmp", ".run", ".idx",
    ".db", ".sqlite", ".sqlite3", ".gz", ".zip", ".7z",
    ".pyc", ".pyo", ".obj", ".lib", ".exp", ".pdb",
})


def _canonical_local_path(raw: str | Path, *, base_dir: Path | None = None) -> Path:
    """Canonicalize a local filesystem path, stripping Windows ``\\\\?\\`` / ``\\\\.\\``
    extended-length prefixes and rejecting UNC / device paths."""
    s = str(raw or "").strip()
    if not s or "\x00" in s:
        raise ValueError("Invalid empty or NUL path")
    # Strip Windows extended-length prefixes before resolve so denylist/root checks cannot be bypassed!
    if sys.platform == "win32":
        norm_bs = s.replace("/", "\\")
        if norm_bs.startswith("\\\\?\\UNC\\") or norm_bs.startswith("\\\\.\\UNC\\"):
            raise ValueError("Access denied: UNC network paths are prohibited.")
        if norm_bs.startswith("\\\\?\\"):
            s = norm_bs[4:]
        elif norm_bs.startswith("\\\\.\\"):
            raise ValueError("Access denied: Windows device paths are prohibited.")
        elif norm_bs.startswith("\\\\"):
            raise ValueError("Access denied: UNC network paths are prohibited.")
    p = Path(s).expanduser()
    if not p.is_absolute() and base_dir is not None:
        p = base_dir / p
    rp = p.resolve()
    if sys.platform == "win32":
        rs = str(rp)
        if rs.startswith("\\\\?\\UNC\\"):
            raise ValueError("Access denied: UNC network paths are prohibited.")
        if rs.startswith("\\\\?\\"):
            rp = Path(rs[4:])
        elif rs.startswith("\\\\"):
            raise ValueError("Access denied: UNC network paths are prohibited.")
    return rp


def _path_is_under(candidate: Path, root: Path) -> bool:
    """Case-insensitive on Windows, exact on POSIX containment check."""
    try:
        c_str = os.path.normcase(str(candidate))
        r_str = os.path.normcase(str(root))
        return os.path.commonpath([c_str, r_str]) == r_str
    except ValueError:
        return False


def _read_bounded_bytes(path: Path, max_bytes: int) -> bytes:
    with path.open("rb") as f:
        return f.read(max_bytes)


def normalize_execution_mode(mode: str | None) -> str:
    """Normalize execution mode to ``'read_only'`` (safe default) or ``'exec'``."""
    m = str(mode or "").strip().lower()
    if m in ("exec", "auto", "execute"):
        return "exec"
    return "read_only"


def is_exec_tier_tool(tool_name: str) -> bool:
    """Return True when ``tool_name`` belongs to the host-execution tier."""
    n = str(tool_name or "").strip().lower()
    return n in {
        "vmp_probe_env",
        "vmp_build_native",
        "vmp_run_dynamic_probe",
        "ttd_record",
    }


@dataclass(frozen=True)
class ToolSpec:
    name: str
    tier: str  # "read_only" | "exec"
    description: str
    parameters: dict[str, Any]
    windows_only: bool = False


_TOOL_SPECS: tuple[ToolSpec, ...] = (
    ToolSpec(
        name="vmp_query_snapshot",
        tier="read_only",
        description=(
            "Fast (<5ms) query over persisted project snapshots and dependency targets without recomputing. "
            "Supported kind: list, summary, targets, module_profile, xrefs, vmt, diff, correlate, triage, "
            "decompile, diagnostics, mechanisms, disasm_history, explored_functions, auto_docs."
        ),
        parameters={
            "type": "object",
            "properties": {
                "kind": {"type": "string", "description": "Snapshot kind to query (e.g. xrefs, triage, diff, vmt, decompile, targets, module_profile)."},
                "query": {"type": "string", "description": "Optional case-insensitive keyword or regex filter."},
                "section": {"type": "string", "description": "Optional sub-section filter (e.g. apis, strings, ioctl, functions, vm)."},
                "target_id": {"type": "string", "description": "Optional secondary target ID or module filename (e.g. driver.sys)."},
                "limit": {"type": "integer", "description": "Max items to return (1..100, default 30)."},
                "offset": {"type": "integer", "description": "Pagination offset (default 0)."},
                "project_id": {"type": "string", "description": "Optional project_id (defaults to active project)."},
            },
            "required": ["kind"],
        },
    ),
    ToolSpec(
        name="read_local_file",
        tier="read_only",
        description=(
            "Read UTF-8 text from an analysis artifact, decompiled .c file, log file, or staged probe script "
            "inside the active project/output directories (bounded to <=64 KB; binary files and ~/.vmplens are blocked)."
        ),
        parameters={
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "File path (absolute or relative to target working directory)."},
                "start_line": {"type": "integer", "description": "Optional 1-based start line (default 1)."},
                "max_lines": {"type": "integer", "description": "Optional max line count (default 200)."},
            },
            "required": ["path"],
        },
    ),
    ToolSpec(
        name="vmp_disasm_function",
        tier="read_only",
        description=(
            "Disassemble a native/hybrid function at RVA/VA while penetrating VMP obfuscated import/call stubs, "
            "returning annotated assembly, execution_outline, referenced_strings, vmt_calls, and vm_calls."
        ),
        parameters={
            "type": "object",
            "properties": {
                "at_rva": {"type": "string", "description": "Target function RVA or VA in hex (e.g. '0x1420')."},
                "max_insns": {"type": "integer", "description": "Max instructions to decode (default 220)."},
                "pe_path": {"type": "string", "description": "Optional PE path (defaults to active target)."},
                "image_path": {"type": "string", "description": "Optional runtime dump path (defaults to bound dump)."},
            },
            "required": ["at_rva"],
        },
    ),
    ToolSpec(
        name="vmp_inspect_functions_batch",
        tier="read_only",
        description=(
            "Batch-screen up to 10 native/hybrid function RVAs in one cached call, returning each function's "
            "execution_outline, referenced_strings, vmt_calls, and vm_calls."
        ),
        parameters={
            "type": "object",
            "properties": {
                "at_rvas": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "List of up to 10 hex RVAs/VAs (e.g. ['0x1000', '0x2400']).",
                },
                "max_insns": {"type": "integer", "description": "Max instructions per function (default 200)."},
                "pe_path": {"type": "string", "description": "Optional PE path (defaults to active target)."},
                "image_path": {"type": "string", "description": "Optional runtime dump path."},
            },
            "required": ["at_rvas"],
        },
    ),
    ToolSpec(
        name="vmp_callgraph_neighbors",
        tier="read_only",
        description=(
            "Find direct callers, obfuscated internal stub callers (INTERNAL_OBF_STUB), outgoing .vmp* -> .text "
            "calls (VM_SECTION_CALL), devirtualized Pseudo-C callers (DEVIRT_CALL), indirect .rdata/.data "
            "function-pointer references, and internal callees around a target function RVA/VA."
        ),
        parameters={
            "type": "object",
            "properties": {
                "at_rva": {"type": "string", "description": "Target function RVA or VA in hex."},
                "max_callers": {"type": "integer", "description": "Max callers to return (default 30)."},
                "max_callees": {"type": "integer", "description": "Max callees to return (default 40)."},
                "pe_path": {"type": "string", "description": "Optional PE path (defaults to active target)."},
                "image_path": {"type": "string", "description": "Optional runtime dump path."},
                "project_id": {"type": "string", "description": "Optional project_id (auto-loads devirtualized callers)."},
            },
            "required": ["at_rva"],
        },
    ),
    ToolSpec(
        name="vmp_sweep_callsites",
        tier="read_only",
        description=(
            "Sweep .text and .vmp* sections for all direct E8/E9, obfuscated-stub, indirect-pointer, and "
            "VMT-slot callsites to target_rvas and/or vmt_slots, folding concrete/symbolic stack & register "
            "arguments into an aggregated command/parameter matrix."
        ),
        parameters={
            "type": "object",
            "properties": {
                "target_rvas": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Target function RVAs/VAs in hex (e.g. ['0x1213D0', '0x6280']).",
                },
                "vmt_slots": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional VMT slot byte offsets in hex (e.g. ['0x40', '0x50']).",
                },
                "include_vm_sections": {"type": "boolean", "description": "Also scan .vmp* sections for outgoing calls (default true)."},
                "max_callsites_per_target": {"type": "integer", "description": "Max callsites per target (default 80)."},
                "pe_path": {"type": "string", "description": "Optional PE path (defaults to active target)."},
                "image_path": {"type": "string", "description": "Optional runtime dump path."},
            },
        },
    ),
    ToolSpec(
        name="vmp_inspect_minidump",
        tier="read_only",
        description=(
            "Pure-Python .ecxr Minidump crash/snapshot forensics (<50ms, no debugger spawn): parses ExceptionStream, "
            "WOW64 TLS guest context fallback, faulting registers, aligned faulting disassembly, symbolized stack "
            "words, and candidate VMProtect VIP registers pointing into .vmp* sections."
        ),
        parameters={
            "type": "object",
            "properties": {
                "dmp_path": {"type": "string", "description": "Path to .dmp / .mdmp Minidump file."},
                "thread_id": {"type": "integer", "description": "Optional explicit thread ID (defaults to faulting thread)."},
                "pe_path": {"type": "string", "description": "Optional PE path for module/section resolution."},
                "image_path": {"type": "string", "description": "Optional runtime dump path."},
            },
            "required": ["dmp_path"],
        },
    ),
    ToolSpec(
        name="vmp_read_memory",
        tier="read_only",
        description=(
            "Read 16..1024 bytes from the PE or runtime dump at RVA/VA with hexdump, ASCII/UTF-16LE previews, "
            "and pointer/symbol resolution hints."
        ),
        parameters={
            "type": "object",
            "properties": {
                "at_rva": {"type": "string", "description": "Target RVA or VA in hex."},
                "size": {"type": "integer", "description": "Bytes to read (16..1024, default 128)."},
                "mode": {"type": "string", "description": "Pointer hint mode: auto | ptrs | u32 | u64 | raw."},
                "pe_path": {"type": "string", "description": "Optional PE path (defaults to active target)."},
                "image_path": {"type": "string", "description": "Optional runtime dump path."},
            },
            "required": ["at_rva"],
        },
    ),
    ToolSpec(
        name="vmp_search_bytes_or_const",
        tier="read_only",
        description=(
            "Search sections for hex wildcard bytes (e.g. '55 8B EC ?? 68'), a 32/64-bit hex constant/RVA/VA, "
            "or ASCII/UTF-16LE text, mapping hits to enclosing functions."
        ),
        parameters={
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Hex wildcard pattern, 0x... constant, or literal text."},
                "section": {"type": "string", "description": "Optional section name filter (e.g. '.text', '.rdata')."},
                "limit": {"type": "integer", "description": "Max hits (1..100, default 40)."},
                "pe_path": {"type": "string", "description": "Optional PE path (defaults to active target)."},
                "image_path": {"type": "string", "description": "Optional runtime dump path."},
            },
            "required": ["query"],
        },
    ),
    ToolSpec(
        name="vmp_decompile",
        tier="read_only",
        description=(
            "Decompile VMProtect virtualized function(s) (VM_ENTER / callsite RVA) via Unicorn+Z3 concolic "
            "lifting and 6-pass SSA optimization into structured Pseudo-C with resolved Win32/DLL API calls."
        ),
        parameters={
            "type": "object",
            "properties": {
                "at_rva": {"type": "string", "description": "Single callsite or VM_ENTER RVA (e.g. '0x146601') or comma-separated RVAs."},
                "pushed_key": {"type": "string", "description": "Optional explicit pushed entry key if known."},
                "mode": {"type": "string", "description": "auto (default) | emulate | static."},
                "context_path": {"type": "string", "description": "Optional JSON runtime register/memory context."},
                "pe_path": {"type": "string", "description": "Optional PE path (defaults to active target)."},
                "image_path": {"type": "string", "description": "Optional runtime dump path."},
            },
            "required": ["at_rva"],
        },
    ),
    ToolSpec(
        name="vmp_emulate",
        tier="read_only",
        description=(
            "Run hardened Unicorn+Z3 micro-emulation on a virtualized entrypoint to inspect path constraints, "
            "external API calls, memory writes, and return values."
        ),
        parameters={
            "type": "object",
            "properties": {
                "at_rva": {"type": "string", "description": "Target callsite or VM_ENTER RVA in hex."},
                "pushed_key": {"type": "string", "description": "Optional explicit pushed key."},
                "context_path": {"type": "string", "description": "Optional JSON runtime context."},
                "explore_branches": {"type": "boolean", "description": "Explore VJCC branches with Z3 (default true)."},
                "force_predicates": {"type": "boolean", "description": "Force opaque/crypto predicates (default true)."},
                "pe_path": {"type": "string", "description": "Optional PE path (defaults to active target)."},
                "image_path": {"type": "string", "description": "Optional runtime dump path."},
            },
            "required": ["at_rva"],
        },
    ),
    ToolSpec(
        name="vmp_vmt_analyze",
        tier="read_only",
        description=(
            "Recover C++ polymorphic VMT slots (up to 256 slots), diff Base vs Derived VMTs, parse MFC "
            "AFX_MSGMAP / AFX_MSGMAP_ENTRY WM_COMMAND/BN_CLICKED handler routing tables, and resolve M1/M4 stubs."
        ),
        parameters={
            "type": "object",
            "properties": {
                "table_rva": {"type": "string", "description": "Optional specific VMT table RVA in hex."},
                "compare_table_rva": {"type": "string", "description": "Optional derived/second VMT RVA for slot override diffing."},
                "slot_offset": {"type": "string", "description": "Optional virtual call slot offset (e.g. '0x50')."},
                "max_entries": {"type": "integer", "description": "Max VMT slots to inspect (default 128, max 256)."},
                "include_mfc_msgmaps": {"type": "boolean", "description": "Scan MFC AFX_MSGMAP routing tables (default true)."},
                "pe_path": {"type": "string", "description": "Optional PE path (defaults to active target)."},
                "image_path": {"type": "string", "description": "Optional runtime dump path."},
            },
        },
    ),
    ToolSpec(
        name="vmp_xrefs",
        tier="read_only",
        description="Build or filter bidirectional API, VM_ENTER, string, and IOCTL cross-references on a PE/dump.",
        parameters={
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Keyword or regex filter (e.g. 'DeviceIoControl|CreateFile')."},
                "limit": {"type": "integer", "description": "Max items per category (default 100)."},
                "pe_path": {"type": "string", "description": "Optional PE path (defaults to active target)."},
                "image_path": {"type": "string", "description": "Optional runtime dump path."},
            },
        },
    ),
    ToolSpec(
        name="vmp_triage",
        tier="read_only",
        description="Score and rank business-logic functions, VM_SANDWICH gates, and virtualized entrypoints.",
        parameters={
            "type": "object",
            "properties": {
                "top_k": {"type": "integer", "description": "Number of top functions to return (default 25)."},
                "pe_path": {"type": "string", "description": "Optional PE path (defaults to active target)."},
                "image_path": {"type": "string", "description": "Optional runtime dump path."},
            },
        },
    ),
    ToolSpec(
        name="vmp_inspect_driver",
        tier="read_only",
        description="Fast static profile of a Windows .sys kernel driver or companion .dll/.exe (DriverEntry, device links, IOCTLs).",
        parameters={
            "type": "object",
            "properties": {
                "pe_path": {"type": "string", "description": "Path to .sys driver or companion PE module."},
                "image_path": {"type": "string", "description": "Optional runtime dump path."},
                "reference_ioctls": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional IOCTL codes from user-mode EXE to cross-match.",
                },
            },
        },
    ),
    # --- Windows TTD Read-Only Forensics ---
    ToolSpec(
        name="ttd_audit_hardware",
        tier="read_only",
        windows_only=True,
        description=(
            "Pre-flight static audit on companion .sys drivers and unpacked .text to identify USERMODE_MMIO_MAP "
            "channels, BSOD_HAZARD (do_not_bare_probe) IOCTLs, and RDTSC/QPC/MMIO routines."
        ),
        parameters={
            "type": "object",
            "properties": {
                "driver_sys_path": {"type": "string", "description": "Optional path to companion .sys driver."},
                "pe_path": {"type": "string", "description": "Optional user-mode PE path."},
                "image_path": {"type": "string", "description": "Optional runtime dump path."},
            },
        },
    ),
    ToolSpec(
        name="ttd_query_and_context",
        tier="read_only",
        windows_only=True,
        description=(
            "Query an existing WinDbg TTD .run trace in a single pass for Lifetime, Exception events, API calls, "
            "memory accesses, symbol-less internal function_rvas executions, multi-position snapshots, or two-trace "
            "diffs (optionally exporting context_data for vmp_decompile)."
        ),
        parameters={
            "type": "object",
            "properties": {
                "run_path": {"type": "string", "description": "Path to the .run TTD trace file."},
                "calls": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Wildcard module!symbol patterns (e.g. ['user32!*MessageBox*']).",
                },
                "memory_ranges": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "start": {"type": "string", "description": "Range start hex VA (e.g. '0x02290000')."},
                            "end": {"type": "string", "description": "Range end hex VA (e.g. '0x022A0000')."},
                            "mode": {"type": "string", "description": "Access mode: r | w | rw | e (default 'rw')."},
                        },
                        "required": ["start", "end"],
                    },
                    "description": "Optional list of {'start': '0x...', 'end': '0x...', 'mode': 'rw'} ranges.",
                },
                "memory_range": {"type": "string", "description": "Optional shorthand '0xStart-0xEnd' range."},
                "memory_mode": {"type": "string", "description": "r | w | rw | e (default 'rw')."},
                "function_rvas": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Symbol-less internal function RVAs to trace via TTD.Memory('e') (e.g. ['0x6280', '0x1213D0']).",
                },
                "module_name": {"type": "string", "description": "Optional module name for function_rvas (defaults to primary exe)."},
                "time_start": {"type": "string", "description": "Optional 'Seq:Step' lower bound."},
                "time_end": {"type": "string", "description": "Optional 'Seq:Step' upper bound."},
                "position": {"type": "string", "description": "Optional single 'Seq:Step' time coordinate to inspect."},
                "positions": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional batch list of 'Seq:Step' coordinates to inspect in one pass.",
                },
                "include_exceptions": {"type": "boolean", "description": "Include Lifetime & Exception events (default true)."},
                "compare_run_path": {"type": "string", "description": "Optional second .run trace path for two-trace diffing."},
                "export_vm_context": {"type": "boolean", "description": "Export register+stack/heap JSON for vmp_decompile."},
            },
            "required": ["run_path"],
        },
    ),
    ToolSpec(
        name="ttd_backward_slice",
        tier="read_only",
        windows_only=True,
        description=(
            "Trace a sink value (e.g. error code or MessageBox text) backwards in time through CRT and "
            "VMProtect VSP/VReg handlers to its exact physical/heap/API origin in a .run trace."
        ),
        parameters={
            "type": "object",
            "properties": {
                "run_path": {"type": "string", "description": "Path to the .run TTD trace file."},
                "sink_call": {"type": "string", "description": "Sink API symbol (default 'user32!MessageBoxTimeoutW')."},
                "sink_index": {"type": "integer", "description": "0-based call occurrence index (-1 for last)."},
                "match_utf16": {"type": "string", "description": "Substring to locate inside UTF-16 sink buffer."},
                "match_ascii": {"type": "string", "description": "Substring to locate inside ASCII sink buffer."},
                "start_position": {"type": "string", "description": "Optional explicit 'Seq:Step' start coordinate."},
                "target_address": {"type": "string", "description": "Optional explicit hex address to trace backwards."},
                "max_hops": {"type": "integer", "description": "Max backward dataflow hops (default 18)."},
                "follow_arithmetic": {"type": "boolean", "description": "Propagate taint across local XOR/ADD/SUB/shift ops (default true)."},
                "follow_control_deps": {"type": "boolean", "description": "Pivot to controlling branch cmp/test operand on constant assigns (default true)."},
            },
            "required": ["run_path"],
        },
    ),
    ToolSpec(
        name="ttd_lift_to_pseudo_c",
        tier="read_only",
        windows_only=True,
        description=(
            "Lift a real WinDbg TTD execution slice ([start_position..end_position] or a function_rva hit) "
            "directly into 6-pass SSA-optimized Pseudo-C, skipping external DLL internals via 'gu' while "
            "recording real API args/returns and folding VMP bytecode & VSP/VReg scratch."
        ),
        parameters={
            "type": "object",
            "properties": {
                "run_path": {"type": "string", "description": "Path to the .run TTD trace file."},
                "start_position": {"type": "string", "description": "Starting 'Seq:Step' coordinate."},
                "end_position": {"type": "string", "description": "Optional ending 'Seq:Step' coordinate."},
                "function_rva": {"type": "string", "description": "Optional target-module RVA (e.g. '0x2A08D0') to start from."},
                "call_index": {"type": "integer", "description": "0-based hit index when function_rva executes multiple times."},
                "module_name": {"type": "string", "description": "Optional target module name (defaults to primary exe)."},
                "pe_path": {"type": "string", "description": "Optional PE path for immutable .vmp*/.text section folding."},
                "max_steps": {"type": "integer", "description": "Max target-module instructions to step (default 4000, max 20000)."},
                "stop_on_return": {"type": "boolean", "description": "Stop when stack pointer rises above entry SP (default true)."},
            },
            "required": ["run_path"],
        },
    ),
    ToolSpec(
        name="ttd_diff_traces",
        tier="read_only",
        windows_only=True,
        description=(
            "Three-stage automated Pass-vs-Fail two-trace first-divergence locator: aligns ASLR-normalized "
            "API/RVA timelines across two .run traces to find the Last Common Anchor & First Divergence, "
            "then drills down in lockstep to the exact divergent branch with register & pointer-memory byte diffs."
        ),
        parameters={
            "type": "object",
            "properties": {
                "trace_a_path": {"type": "string", "description": "Primary (e.g. Fail) .run trace path."},
                "trace_b_path": {"type": "string", "description": "Comparison (e.g. Pass) .run trace path."},
                "calls": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional API wildcard patterns to align (defaults to high-signal UI/file/IOCTL/exit APIs).",
                },
                "function_rvas": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional internal function/VM_ENTER RVAs to align (auto-seeded from triage if pe_path given).",
                },
                "module_name": {"type": "string", "description": "Optional target module name."},
                "anchor_pos_a": {"type": "string", "description": "Optional explicit Trace A 'Seq:Step' anchor for Stage-3 drill-down."},
                "anchor_pos_b": {"type": "string", "description": "Optional explicit Trace B 'Seq:Step' anchor for Stage-3 drill-down."},
                "drill_down": {"type": "boolean", "description": "Run Stage-3 instruction lockstep & pointer-memory byte diff (default true)."},
                "max_drill_steps": {"type": "integer", "description": "Max instructions to compare in Stage-3 drill-down (default 2500)."},
                "pe_path": {"type": "string", "description": "Optional PE path (defaults to active target)."},
                "image_path": {"type": "string", "description": "Optional runtime dump path."},
            },
            "required": ["trace_a_path", "trace_b_path"],
        },
    ),
    # --- Host Execution & Dynamic Verification Tier (exec mode ONLY) ---
    ToolSpec(
        name="vmp_probe_env",
        tier="exec",
        description=(
            "Probe real host capabilities: Administrator elevation, MSVC vcvars32/64 & cl.exe, GCC/Clang, "
            "32/64-bit Python interpreters, vcpkg/MinHook, Frida, and working directory files."
        ),
        parameters={
            "type": "object",
            "properties": {
                "search_libs": {"type": "array", "items": {"type": "string"}, "description": "Libraries to search (default ['minhook'])."},
                "working_dir": {"type": "string", "description": "Optional directory to inspect."},
            },
        },
    ),
    ToolSpec(
        name="vmp_build_native",
        tier="exec",
        description=(
            "Compile x86 or x64 C/C++ DLL/EXE via auto-detected MSVC vcvars32/64 (or GCC/Clang). "
            "Pass inline_sources={'probe.c': '...'} to stage source files safely inside .vmplens_probes/ and build in one step."
        ),
        parameters={
            "type": "object",
            "properties": {
                "inline_sources": {
                    "type": "object",
                    "description": "Map of safe bare filename -> C/C++ source text (e.g. {'hook.c': '#include <windows.h>...'}).",
                },
                "sources": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional list of existing source file paths.",
                },
                "output_path": {"type": "string", "description": "Output DLL/EXE filename or path (e.g. 'hook_x86.dll')."},
                "arch": {"type": "string", "description": "x86 (32-bit) or x64 (64-bit)."},
                "kind": {"type": "string", "description": "dll or exe."},
                "libs": {"type": "array", "items": {"type": "string"}, "description": "Win32 import libraries (e.g. ['user32', 'ws2_32'])."},
                "extra_flags": {"type": "array", "items": {"type": "string"}, "description": "Extra compiler flags."},
                "working_dir": {"type": "string", "description": "Optional working directory."},
            },
        },
    ),
    ToolSpec(
        name="vmp_run_dynamic_probe",
        tier="exec",
        description=(
            "Run a bounded command, Frida script, or injector inside a Win32 Job Object (auto-cleans process tree on timeout), "
            "capturing stdout/stderr, incremental log deltas, and Win32 MessageBox/dialog texts. "
            "Supports inline_script + script_filename staged in .vmplens_probes/ (use {script_path} in command)."
        ),
        parameters={
            "type": "object",
            "properties": {
                "command": {"type": "string", "description": "Command to execute (may reference {script_path})."},
                "shell": {"type": "string", "description": "pwsh (default) | cmd | bash | direct."},
                "duration_sec": {"type": "number", "description": "Bounded run window in seconds (0.5..120, default 12)."},
                "inline_script": {"type": "string", "description": "Optional Frida .js / Python .py / PowerShell .ps1 script content."},
                "script_filename": {"type": "string", "description": "Safe bare filename for inline_script (e.g. 'hook.js', 'probe.py')."},
                "watch_log_paths": {"type": "array", "items": {"type": "string"}, "description": "Log files to tail incrementally."},
                "target_process_name": {"type": "string", "description": "Optional target process name for dialog capture & cleanup."},
                "kill_on_timeout": {"type": "boolean", "description": "Terminate spawned process tree on timeout (default true)."},
                "working_dir": {"type": "string", "description": "Optional working directory."},
            },
            "required": ["command"],
        },
    ),
    ToolSpec(
        name="ttd_record",
        tier="exec",
        windows_only=True,
        description=(
            "Record a two-pass zero-memory-modification WinDbg TTD .run trace on Windows, supporting clean "
            "TTD.exe -stop triggers on main window appearance (stop_on_window) or API hit count (stop_on_api)."
        ),
        parameters={
            "type": "object",
            "properties": {
                "exe_path": {"type": "string", "description": "Target executable path to record."},
                "out_run_path": {"type": "string", "description": "Destination .run trace path."},
                "mode": {"type": "string", "description": "milestone_attach (default) | launch."},
                "stop_on_window": {"type": "boolean", "description": "Stop cleanly once target main window appears."},
                "window_title_substr": {"type": "string", "description": "Optional window title substring for stop_on_window."},
                "stop_on_api": {"type": "string", "description": "Optional 'DLL!Function[:N]' trigger (e.g. 'advapi32.dll!RegOpenKeyExW:1')."},
                "post_trigger_dwell_ms": {"type": "integer", "description": "Dwell ms after trigger before TTD.exe -stop (default 500)."},
                "timeout_sec": {"type": "integer", "description": "Recording timeout in seconds (default 120)."},
                "working_dir": {"type": "string", "description": "Optional working directory."},
            },
            "required": ["exe_path", "out_run_path"],
        },
    ),
)

_SPEC_BY_NAME: dict[str, ToolSpec] = {s.name: s for s in _TOOL_SPECS}


def get_tool_schemas(
    *,
    enable_tools: bool,
    execution_mode: str = "read_only",
    is_windows: bool | None = None,
) -> list[dict[str, Any]]:
    """Return exact tool schemas permitted for ``(enable_tools, execution_mode)``."""
    if not enable_tools:
        return []
    eff_mode = normalize_execution_mode(execution_mode)
    win = (sys.platform == "win32") if is_windows is None else bool(is_windows)
    out: list[dict[str, Any]] = []
    for spec in _TOOL_SPECS:
        if spec.windows_only and not win:
            continue
        if spec.tier == "exec" and eff_mode != "exec":
            continue
        out.append({
            "name": spec.name,
            "description": spec.description,
            "parameters": spec.parameters,
        })
    return out


def summarize_tool_result(obj: Any) -> str:
    if isinstance(obj, dict):
        if obj.get("error"):
            return str(obj["error"])[:160]
        if "total_callsites" in obj and "argument_matrix" in obj:
            keys = list((obj.get("callsites_by_target") or {}).keys())[:3]
            return f"callsites={obj.get('total_callsites')} ({', '.join(keys)})"
        if "dmp_path" in obj and ("exception" in obj or "thread_id" in obj):
            exc = obj.get("exception") if isinstance(obj.get("exception"), dict) else {}
            code = exc.get("exception_code") or "snapshot"
            insn = obj.get("fault_instruction") or f"tid={obj.get('thread_id')}"
            return f"{code}: {insn}"[:160]
        if "functions" in obj and isinstance(obj["functions"], list):
            return f"functions={len(obj['functions'])}"
        if "function_rva" in obj:
            lbl = f" ({obj['label']})" if obj.get("label") else ""
            return f"{obj['function_rva']}{lbl}"
        if "rva" in obj and "bytes_read" in obj:
            return f"{obj['rva']} ({obj['bytes_read']} B)"
        if "hit_count" in obj:
            return f"hits={obj['hit_count']}"
        if "output_path" in obj and "compiler_used" in obj:
            return f"{'ok' if obj.get('ok') else 'failed'} -> {Path(str(obj['output_path'])).name}"
        if "captured_windows" in obj and "exit_code" in obj:
            wins = len(obj.get("captured_windows") or [])
            return f"exit={obj.get('exit_code')}, timed_out={obj.get('timed_out')}, windows={wins}"
        s = json.dumps(obj, ensure_ascii=False)
        return (s[:155] + "...") if len(s) > 155 else s
    s = str(obj or "完成").strip().replace("\r\n", " ").replace("\n", " ")
    return (s[:155] + "...") if len(s) > 155 else (s or "完成")


def serialize_tool_output(obj: Any, max_chars: int = MAX_TOOL_JSON_CHARS) -> str:
    raw = json.dumps(obj, ensure_ascii=False) if not isinstance(obj, str) else obj
    if len(raw) <= max_chars:
        return raw
    omitted = len(raw) - max_chars
    head = raw[: max_chars - 240]
    return f"{head}\n... [truncated {omitted} chars; refine query/offset/limit for narrower slice]"


class CopilotToolDispatcher:
    """Session-scoped dispatcher with strict permission checks & warm Worker reuse."""

    def __init__(
        self,
        *,
        enable_tools: bool,
        execution_mode: str = "read_only",
        pe_path: str | None = None,
        image_path: str | None = None,
        lab_dir: str | None = None,
        explicit_out_dir: str | None = None,
        project_id: str | None = None,
        workspace: Any = None,
        supervisor: Any = None,
        cancel_event: threading.Event | None = None,
        abort_hooks: list[Callable[[], None]] | None = None,
    ) -> None:
        self.enable_tools = bool(enable_tools)
        self.execution_mode = normalize_execution_mode(execution_mode)
        self.pe_path = (pe_path or "").strip() or None
        self.image_path = (image_path or "").strip() or None
        self.lab_dir = (lab_dir or "").strip() or None
        self.explicit_out_dir = (explicit_out_dir or "").strip() or None
        self.project_id = (project_id or "").strip() or None
        self.workspace = workspace
        self.supervisor = supervisor
        self.cancel_event = cancel_event or threading.Event()
        self.abort_hooks = abort_hooks
        self._fallback_ctx_cache: dict[tuple[str, str], core.AnalysisContext] = {}
        self._explored_by_rva: dict[str, dict[str, Any]] = {}
        self.exec_tools_count = 0

    @property
    def explored_functions(self) -> list[dict[str, Any]]:
        return list(self._explored_by_rva.values())[-40:]

    def resolve_working_dir(self) -> Path:
        for cand in (self.lab_dir, self.explicit_out_dir, self.image_path, self.pe_path):
            if cand:
                p = Path(cand).expanduser()
                d = p if p.is_dir() else p.parent
                if d.is_dir():
                    return d.resolve()
        return Path.cwd().resolve()

    def _allowed_read_roots(self) -> list[Path]:
        roots: list[Path] = []

        def _add_dir(raw: str | Path | None) -> None:
            if not raw:
                return
            try:
                p = _canonical_local_path(raw)
                d = p if p.is_dir() else p.parent
                if d.is_dir():
                    rp = _canonical_local_path(d)
                    if rp not in roots:
                        roots.append(rp)
            except (OSError, ValueError):
                pass

        _add_dir(self.pe_path)
        _add_dir(self.image_path)
        _add_dir(self.lab_dir)
        _add_dir(self.explicit_out_dir)
        _add_dir(discover_artifact_dir(self.pe_path, self.image_path, self.explicit_out_dir))
        wd = self.resolve_working_dir()
        _add_dir(wd)
        _add_dir(wd / ".vmplens_probes")

        if self.workspace is not None and self.project_id:
            try:
                proj = self.workspace.get_project(self.project_id, include_snapshots=False)
                if isinstance(proj, dict):
                    _add_dir(proj.get("pe_path"))
                    _add_dir(proj.get("image_path"))
                    _add_dir(proj.get("auto_out_dir"))
                    for t in proj.get("targets") or []:
                        if isinstance(t, dict):
                            _add_dir(t.get("file_path"))
                            _add_dir(t.get("image_path"))
            except Exception:
                pass
        return roots

    def _read_local_file_sandboxed(self, args: dict[str, Any]) -> dict[str, Any]:
        raw_p = str(args.get("path") or "").strip()
        if not raw_p:
            return {"error": "path is required"}
        wd = self.resolve_working_dir()
        try:
            rp = _canonical_local_path(raw_p, base_dir=wd)
        except (OSError, ValueError) as exc:
            return {"error": f"Invalid file path: {exc}"}

        # Hard-block ~/.vmplens, custom workspace dir, LLM config, and audit/chat logs
        blocked_paths: list[Path] = []
        try:
            blocked_paths.append(_canonical_local_path(Path.home() / ".vmplens"))
        except (OSError, ValueError):
            pass
        if self.workspace is not None and getattr(self.workspace, "root_dir", None):
            try:
                blocked_paths.append(_canonical_local_path(self.workspace.root_dir))
            except (OSError, ValueError):
                pass
        for env_k in ("VMPLENS_LLM_CONFIG", "VMPLENS_WORKSPACE_DIR", "VMPLENS_AI_CHAT_LOG", "VMPLENS_UI_JOB_LOG"):
            ov = (os.environ.get(env_k) or "").strip()
            if ov:
                try:
                    blocked_paths.append(_canonical_local_path(ov))
                except (OSError, ValueError):
                    pass

        for bp in blocked_paths:
            if _path_is_under(rp, bp):
                return {"error": "Access denied: reading VMPLens internal configuration/storage is prohibited."}

        if rp.suffix.lower() in _BLOCKED_READ_EXTS:
            return {
                "error": f"Refusing text read on binary/database extension {rp.suffix!r}; use binary inspection tools instead."
            }

        allowed = self._allowed_read_roots()
        if not any(_path_is_under(rp, rt) for rt in allowed):
            return {
                "error": f"Access denied: {rp} is outside the active project/artifact directories."
            }
        if not rp.is_file():
            return {"error": f"File not found: {rp}"}

        start_line = max(1, int(args.get("start_line") or 1))
        max_lines = max(1, min(600, int(args.get("max_lines") or 200)))
        try:
            raw_bytes = _read_bounded_bytes(rp, MAX_READ_FILE_CHARS * 4)
            if b"\x00" in raw_bytes[:512] and raw_bytes[1:2] != b"\x00":
                return {"error": f"Refusing text read: {rp.name} appears to be a binary file."}
            text = raw_bytes.decode("utf-8", errors="replace")
        except OSError as exc:
            return {"error": f"Failed reading {rp}: {exc}"}

        all_lines = text.splitlines()
        sliced = all_lines[start_line - 1 : start_line - 1 + max_lines]
        joined = "\n".join(f"{start_line + i}: {ln}" for i, ln in enumerate(sliced))
        if len(joined) > MAX_READ_FILE_CHARS:
            joined = joined[:MAX_READ_FILE_CHARS] + "\n... (truncated)"
        return {
            "path": str(rp),
            "total_lines": len(all_lines),
            "start_line": start_line,
            "returned_lines": len(sliced),
            "content": joined,
        }

    def _get_fallback_ctx(self, pe: str, img: str | None) -> core.AnalysisContext:
        key = (str(Path(pe).expanduser().resolve()), str(Path(img).expanduser().resolve()) if img else "")
        cached = self._fallback_ctx_cache.get(key)
        if cached is not None:
            return cached
        ctx = core.build_context(key[0], key[1] or None, verbose=False)
        self._fallback_ctx_cache[key] = ctx
        return ctx

    def _run_worker_or_inproc(self, action: str, params: dict[str, Any]) -> dict[str, Any]:
        if self.supervisor is not None and hasattr(self.supervisor, "run_job_sync"):
            return self.supervisor.run_job_sync(
                action,
                params,
                cancel_event=self.cancel_event,
                abort_hooks=self.abort_hooks,
            )

        # Direct in-process fallback for unit tests without a spawned WorkerSupervisor
        pe = str(params.get("pe_path") or "").strip()
        img = (str(params.get("image_path") or "").strip() or None)
        lab = (str(params.get("lab_dir") or "").strip() or None)
        if action == "inspect_minidump":
            dmp_p = str(params.get("dmp_path") or "").strip()
            if not dmp_p:
                return {"error": "dmp_path is required for vmp_inspect_minidump"}
            ctx_opt = self._get_fallback_ctx(pe, img) if pe and Path(pe).expanduser().is_file() else None
            tid_raw = params.get("thread_id")
            tid_val = int(str(tid_raw), 0) if tid_raw not in (None, "") else None
            return query_ops.inspect_minidump(dmp_p, pe_path=pe or None, image_path=img, thread_id=tid_val, ctx=ctx_opt)
        if not pe:
            return {"error": f"pe_path is required for {action} (load a PE in Workbench or pass pe_path)"}
        ctx = self._get_fallback_ctx(pe, img)
        if action == "disasm_native":
            rep, hit = query_ops.get_cached_disasm(ctx, pe, params["at_rva"], img, lab, int(params.get("max_insns") or 220))
            rep["cache_hit"] = hit
            return rep
        if action == "inspect_functions_batch":
            return query_ops.inspect_functions_batch(ctx, pe, params["at_rvas"], img, lab, int(params.get("max_insns") or 200))
        if action == "callgraph_neighbors":
            return query_ops.callgraph_neighbors(
                ctx,
                pe,
                params["at_rva"],
                int(params.get("max_callers") or 30),
                int(params.get("max_callees") or 40),
                img,
                lab,
                project_id=params.get("project_id") or None,
                workspace=self.workspace,
            )
        if action == "sweep_callsites":
            return query_ops.sweep_callsites(
                ctx,
                target_rvas=params.get("target_rvas"),
                vmt_slots=params.get("vmt_slots"),
                include_vm_sections=bool(params.get("include_vm_sections", True)),
                max_callsites_per_target=int(params.get("max_callsites_per_target") or 80),
                lab_dir=lab,
            )
        if action == "read_memory":
            return query_ops.read_memory(ctx, params["at_rva"], int(params.get("size") or 128), str(params.get("mode") or "auto"), lab)
        if action == "search_bytes_or_const":
            return query_ops.search_bytes_or_const(ctx, str(params["query"]), params.get("section"), int(params.get("limit") or 40))
        if action == "decompile":
            raw_at = str(params.get("at_rvas") or "").strip()
            at_list = [x.strip() for x in raw_at.split(",") if x.strip()] if raw_at else None
            return codegen.decompile_batch(
                pe,
                image_path=img,
                at_rvas=at_list,
                pushed_key=params.get("pushed_key") or None,
                mode=str(params.get("mode") or "auto"),
                context_data=params.get("context_path") or None,
                ctx=ctx,
            )
        if action == "emulate":
            return emulate.emulate_vm_function(
                pe,
                image_path=img,
                at_rva=params["at_rva"],
                pushed_key=params.get("pushed_key") or None,
                context_data=params.get("context_path") or None,
                explore_branches=bool(params.get("explore_branches", True)),
                force_predicates=bool(params.get("force_predicates", True)),
                ctx=ctx,
            )
        if action == "vmt_resolve":
            return vmt.analyze_vmt(
                pe,
                image_path=img,
                table_rva=params.get("table_rva") or None,
                compare_table_rva=params.get("compare_table_rva") or None,
                slot_offset=params.get("slot_offset") or None,
                max_entries=int(params.get("max_entries") or 128),
                include_mfc_msgmaps=bool(params.get("include_mfc_msgmaps", True)),
                ctx=ctx,
            )
        if action == "xrefs":
            full = xrefs.build_xrefs(pe, image_path=img, lab_dir=lab, limit=0, ctx=ctx)
            return xrefs.filter_xrefs_report(full, query=params.get("query") or None, limit=int(params.get("limit") or 100))
        if action == "triage":
            return triage.triage_binary(pe, image_path=img, lab_dir=lab, top_k=int(params.get("top_k") or 25), preview_devirt_top=0, ctx=ctx)
        if action == "inspect_module":
            return driver_inspect.inspect_driver_or_module(pe, image_path=img, reference_ioctls=params.get("reference_ioctls"))
        return {"error": f"Unsupported action: {action}"}

    def _record_explored(self, tname: str, args: dict[str, Any], res: Any) -> None:
        if isinstance(res, dict) and not res.get("error"):
            items = res.get("functions") if isinstance(res.get("functions"), list) else [res]
            for it in items:
                if not isinstance(it, dict):
                    continue
                fn_meta = it.get("function") if isinstance(it.get("function"), dict) else it
                rva = str(fn_meta.get("function_rva") or fn_meta.get("callsite_rva") or "").strip()
                if not rva:
                    continue
                self._explored_by_rva[rva.upper()] = {
                    "function_rva": rva,
                    "label": str(fn_meta.get("label") or fn_meta.get("name") or ""),
                    "outline": list(it.get("execution_outline") or it.get("outline") or [])[:6],
                    "strings": list(it.get("referenced_strings") or it.get("strings") or [])[:4],
                }
        elif any(k in tname for k in ("disasm", "decompile", "emulate", "callgraph")) and args.get("at_rva"):
            rva = str(args["at_rva"]).strip()
            if rva and rva.upper() not in self._explored_by_rva:
                self._explored_by_rva[rva.upper()] = {"function_rva": rva, "label": "", "outline": [], "strings": []}

    def dispatch(self, name: str, raw_args: dict[str, Any] | None) -> tuple[dict[str, Any], bool, float]:
        """Execute ``name`` with permission checks, returning ``(result_dict, ok, elapsed_sec)``."""
        t0 = time.perf_counter()
        tname = str(name or "").strip()
        args = dict(raw_args or {})

        if not self.enable_tools:
            return {"error": "Tools are disabled for this turn (enable_tools=False)."}, False, 0.0

        spec = _SPEC_BY_NAME.get(tname)
        if spec is None:
            return {"error": f"Unknown tool {tname!r}."}, False, 0.0
        if spec.windows_only and sys.platform != "win32":
            return {"error": f"Tool {tname!r} is only supported on Windows hosts."}, False, 0.0
        if spec.tier == "exec" and self.execution_mode != "exec":
            return {
                "error": (
                    f"Permission denied: {tname!r} requires execution_mode='exec' "
                    "(current mode is 'read_only' — switch to '⚡ 分析 + 本地验证' in the UI to allow host builds/probes)."
                )
            }, False, 0.0

        if spec.tier == "exec":
            self.exec_tools_count += 1

        eff_pe = str(args.get("pe_path") or self.pe_path or "").strip() or None
        eff_img = str(args.get("image_path") or "").strip() or (self.image_path if eff_pe == self.pe_path else None)
        eff_lab = str(args.get("lab_dir") or self.lab_dir or "").strip() or None
        eff_pid = str(args.get("project_id") or self.project_id or "").strip() or None
        eff_wd = str(args.get("working_dir") or "").strip() or str(self.resolve_working_dir())

        try:
            if tname == "vmp_query_snapshot":
                if not eff_pid:
                    res = {"error": "No active project_id available for vmp_query_snapshot."}
                else:
                    res = query_ops.query_project_snapshot(
                        project_id=eff_pid,
                        kind=str(args.get("kind") or "summary"),
                        query=args.get("query"),
                        section=args.get("section"),
                        limit=int(args.get("limit") or 30),
                        offset=int(args.get("offset") or 0),
                        target_id=args.get("target_id"),
                        workspace=self.workspace,
                    )
            elif tname == "read_local_file":
                res = self._read_local_file_sandboxed(args)
            elif tname == "vmp_disasm_function":
                res = self._run_worker_or_inproc(
                    "disasm_native",
                    {"pe_path": eff_pe, "image_path": eff_img, "lab_dir": eff_lab, "at_rva": args.get("at_rva"), "max_insns": args.get("max_insns", 220)},
                )
            elif tname == "vmp_inspect_functions_batch":
                res = self._run_worker_or_inproc(
                    "inspect_functions_batch",
                    {"pe_path": eff_pe, "image_path": eff_img, "lab_dir": eff_lab, "at_rvas": args.get("at_rvas"), "max_insns": args.get("max_insns", 200)},
                )
            elif tname == "vmp_callgraph_neighbors":
                res = self._run_worker_or_inproc(
                    "callgraph_neighbors",
                    {
                        "pe_path": eff_pe,
                        "image_path": eff_img,
                        "lab_dir": eff_lab,
                        "at_rva": args.get("at_rva"),
                        "max_callers": args.get("max_callers", 30),
                        "max_callees": args.get("max_callees", 40),
                        "project_id": eff_pid,
                    },
                )
            elif tname == "vmp_sweep_callsites":
                res = self._run_worker_or_inproc(
                    "sweep_callsites",
                    {
                        "pe_path": eff_pe,
                        "image_path": eff_img,
                        "lab_dir": eff_lab,
                        "target_rvas": args.get("target_rvas"),
                        "vmt_slots": args.get("vmt_slots"),
                        "include_vm_sections": args.get("include_vm_sections", True),
                        "max_callsites_per_target": args.get("max_callsites_per_target", 80),
                    },
                )
            elif tname == "vmp_inspect_minidump":
                res = self._run_worker_or_inproc(
                    "inspect_minidump",
                    {
                        "dmp_path": args.get("dmp_path"),
                        "thread_id": args.get("thread_id"),
                        "pe_path": eff_pe,
                        "image_path": eff_img,
                    },
                )
            elif tname == "vmp_read_memory":
                res = self._run_worker_or_inproc(
                    "read_memory",
                    {"pe_path": eff_pe, "image_path": eff_img, "lab_dir": eff_lab, "at_rva": args.get("at_rva"), "size": args.get("size", 128), "mode": args.get("mode", "auto")},
                )
            elif tname == "vmp_search_bytes_or_const":
                res = self._run_worker_or_inproc(
                    "search_bytes_or_const",
                    {"pe_path": eff_pe, "image_path": eff_img, "query": args.get("query"), "section": args.get("section"), "limit": args.get("limit", 40)},
                )
            elif tname == "vmp_decompile":
                res = self._run_worker_or_inproc(
                    "decompile",
                    {
                        "pe_path": eff_pe,
                        "image_path": eff_img,
                        "lab_dir": eff_lab,
                        "at_rvas": str(args.get("at_rva") or ""),
                        "pushed_key": args.get("pushed_key"),
                        "mode": args.get("mode", "auto"),
                        "context_path": args.get("context_path"),
                    },
                )
            elif tname == "vmp_emulate":
                res = self._run_worker_or_inproc(
                    "emulate",
                    {
                        "pe_path": eff_pe,
                        "image_path": eff_img,
                        "lab_dir": eff_lab,
                        "at_rva": args.get("at_rva"),
                        "pushed_key": args.get("pushed_key"),
                        "context_path": args.get("context_path"),
                        "explore_branches": args.get("explore_branches", True),
                        "force_predicates": args.get("force_predicates", True),
                    },
                )
            elif tname == "vmp_vmt_analyze":
                res = self._run_worker_or_inproc(
                    "vmt_resolve",
                    {
                        "pe_path": eff_pe,
                        "image_path": eff_img,
                        "lab_dir": eff_lab,
                        "table_rva": args.get("table_rva"),
                        "compare_table_rva": args.get("compare_table_rva"),
                        "slot_offset": args.get("slot_offset"),
                        "max_entries": args.get("max_entries", 128),
                        "include_mfc_msgmaps": args.get("include_mfc_msgmaps", True),
                    },
                )
            elif tname == "vmp_xrefs":
                res = self._run_worker_or_inproc(
                    "xrefs",
                    {"pe_path": eff_pe, "image_path": eff_img, "lab_dir": eff_lab, "query": args.get("query"), "limit": args.get("limit", 100)},
                )
            elif tname == "vmp_triage":
                res = self._run_worker_or_inproc(
                    "triage",
                    {"pe_path": eff_pe, "image_path": eff_img, "lab_dir": eff_lab, "top_k": args.get("top_k", 25)},
                )
            elif tname == "vmp_inspect_driver":
                if not eff_pe:
                    res = {"error": "pe_path is required for vmp_inspect_driver."}
                else:
                    res = driver_inspect.inspect_driver_or_module(
                        eff_pe,
                        image_path=eff_img,
                        reference_ioctls=args.get("reference_ioctls"),
                    )
            elif tname == "ttd_audit_hardware":
                from .. import ttd as ttd_mod

                res = ttd_mod.audit_hardware_and_driver(
                    pe_path=eff_pe,
                    image_path=eff_img,
                    driver_sys_path=args.get("driver_sys_path"),
                )
            elif tname == "ttd_query_and_context":
                from .. import ttd as ttd_mod

                run_p = str(args.get("run_path") or "").strip()
                mem_ranges = list(args.get("memory_ranges") or [])
                if args.get("memory_range"):
                    mr_str = str(args["memory_range"]).replace("..", "-").replace(":", "-")
                    parts_m = [x.strip() for x in mr_str.split("-") if x.strip()]
                    if parts_m:
                        mem_ranges.append({
                            "start": parts_m[0],
                            "end": parts_m[1] if len(parts_m) > 1 else parts_m[0],
                            "mode": str(args.get("memory_mode") or "rw"),
                        })
                q_res = ttd_mod.query_ttd_trace(
                    run_p,
                    calls=args.get("calls"),
                    memory_ranges=mem_ranges or None,
                    function_rvas=args.get("function_rvas"),
                    module_name=args.get("module_name"),
                    time_start=args.get("time_start"),
                    time_end=args.get("time_end"),
                    position=args.get("position"),
                    positions=args.get("positions"),
                    include_exceptions=bool(args.get("include_exceptions", True)),
                    compare_run_path=args.get("compare_run_path"),
                )
                if args.get("export_vm_context") and args.get("position"):
                    q_res["exported_vm_context"] = ttd_mod.extract_vm_context(run_p, str(args["position"]))
                res = q_res
            elif tname == "ttd_backward_slice":
                from .. import ttd as ttd_mod

                raw_idx = args.get("call_index")
                if raw_idx is None:
                    raw_idx = args.get("sink_index")
                c_idx = int(raw_idx) if raw_idx is not None else 0
                res = ttd_mod.backward_slice(
                    str(args.get("run_path") or ""),
                    sink_call=args.get("sink_call"),
                    call_index=c_idx,
                    match_utf16=args.get("match_utf16"),
                    match_ascii=args.get("match_ascii"),
                    start_position=args.get("start_position"),
                    target_address=args.get("target_address"),
                    max_hops=max(1, min(32, int(args.get("max_hops") or 12))),
                    follow_arithmetic=bool(args.get("follow_arithmetic", True)),
                    follow_control_deps=bool(args.get("follow_control_deps", True)),
                )
            elif tname == "ttd_lift_to_pseudo_c":
                from .. import ttd as ttd_mod

                res = ttd_mod.lift_ttd_trace_to_pseudo_c(
                    str(args.get("run_path") or ""),
                    start_position=args.get("start_position"),
                    end_position=args.get("end_position"),
                    function_rva=args.get("function_rva"),
                    call_index=int(args.get("call_index") or 0),
                    module_name=args.get("module_name"),
                    pe_path=eff_pe,
                    image_path=eff_img,
                    max_steps=max(10, min(20000, int(args.get("max_steps") or 4000))),
                    stop_on_return=bool(args.get("stop_on_return", True)),
                )
            elif tname == "ttd_diff_traces":
                from .. import ttd as ttd_mod

                res = ttd_mod.diff_ttd_traces(
                    str(args.get("trace_a_path") or ""),
                    str(args.get("trace_b_path") or ""),
                    calls=args.get("calls"),
                    function_rvas=args.get("function_rvas"),
                    pe_path=eff_pe,
                    image_path=eff_img,
                    module_name=args.get("module_name"),
                    anchor_pos_a=args.get("anchor_pos_a"),
                    anchor_pos_b=args.get("anchor_pos_b"),
                    drill_down=bool(args.get("drill_down", True)),
                    max_drill_steps=max(10, min(10000, int(args.get("max_drill_steps") or 2500))),
                )
            elif tname == "vmp_probe_env":
                info = exec_tools.probe_local_env(search_libs=args.get("search_libs"), working_dir=eff_wd)
                info["summary"] = exec_tools.format_compact_env_summary(info)
                res = info
            elif tname == "vmp_build_native":
                raw_inline = args.get("inline_sources")
                if isinstance(raw_inline, str) and raw_inline.strip():
                    try:
                        parsed_inline = json.loads(raw_inline)
                        if isinstance(parsed_inline, dict):
                            raw_inline = parsed_inline
                    except Exception:
                        pass
                res = exec_tools.build_native_artifact(
                    sources=args.get("sources"),
                    output_path=str(args.get("output_path") or ""),
                    arch=str(args.get("arch") or "x86"),
                    kind=str(args.get("kind") or "dll"),
                    include_dirs=args.get("include_dirs"),
                    lib_dirs=args.get("lib_dirs"),
                    libs=args.get("libs"),
                    extra_flags=args.get("extra_flags"),
                    working_dir=eff_wd,
                    inline_sources=raw_inline,
                )
            elif tname == "vmp_run_dynamic_probe":
                res = exec_tools.run_dynamic_probe(
                    command=str(args.get("command") or ""),
                    shell=str(args.get("shell") or "pwsh"),
                    working_dir=eff_wd,
                    duration_sec=float(args.get("duration_sec") or 12.0),
                    watch_log_paths=args.get("watch_log_paths"),
                    target_process_name=args.get("target_process_name"),
                    kill_on_timeout=bool(args.get("kill_on_timeout", True)),
                    inline_script=args.get("inline_script"),
                    script_filename=args.get("script_filename"),
                )
            elif tname == "ttd_record":
                from .. import ttd as ttd_mod

                res = ttd_mod.record_ttd_trace(
                    exe_path=str(args.get("exe_path") or eff_pe or ""),
                    out_run_path=str(args.get("out_run_path") or ""),
                    mode=str(args.get("mode") or "milestone_attach"),
                    working_dir=eff_wd,
                    stop_on_window=bool(args.get("stop_on_window", False)),
                    window_title_substr=str(args.get("window_title_substr") or ""),
                    stop_on_api=args.get("stop_on_api"),
                    post_trigger_dwell_ms=int(args.get("post_trigger_dwell_ms") or 500),
                    timeout_sec=int(args.get("timeout_sec") or 120),
                )
            else:
                res = {"error": f"Unhandled tool: {tname}"}
        except Exception as exc:
            res = {"error": f"{type(exc).__name__}: {exc}"}

        elapsed = round(time.perf_counter() - t0, 2)
        is_ok = not (isinstance(res, dict) and (res.get("error") or res.get("ok") is False))
        if is_ok:
            self._record_explored(tname, args, res)
        return res, is_ok, elapsed
