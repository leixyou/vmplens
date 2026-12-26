"""``vmplens.ttd`` — Standalone Optional Time-Travel & Hardware MMIO Forensics Subpackage.

Low-coupling, high-cohesion extension for ``vmplens``:
  - Core ``vmplens`` has **zero** reverse imports into ``vmplens.ttd``.
  - Manages its own isolated portable WinDbg ``cdb.exe`` + ``TTD.exe`` runtime inside
    ``vmplens/ttd/_runtime/`` (gitignored) via ``bootstrap_ttd_runtime()``.
  - Exports standard ``context_data`` JSON directly consumable by ``vmplens.emulate`` and
    ``vmplens.codegen`` without modifying the core decompiler.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .mmio_audit import audit_hardware_and_driver, scan_apiless_hardware_and_timing_functions
from .recorder import ensure_native_helper, record_ttd_trace
from .runtime_env import (
    bootstrap_ttd_runtime,
    default_runtime_dir,
    ensure_runtime_ready,
    inspect_runtime_status,
    run_hermetic_wds,
)
from .slicer import backward_slice, ensure_trace_indexed, extract_vm_context, query_ttd_trace
from .trace_diff import align_trace_timelines, diff_ttd_traces
from .trace_lifter import (
    TraceEvent,
    lift_multi_ttd_traces_to_pseudo_c,
    lift_ttd_steps_to_vir,
    lift_ttd_trace_to_pseudo_c,
    merge_ttd_traces_to_vir,
)

__all__ = [
    "TraceEvent",
    "align_trace_timelines",
    "audit_hardware_and_driver",
    "backward_slice",
    "bootstrap_ttd_runtime",
    "default_runtime_dir",
    "diff_ttd_traces",
    "ensure_native_helper",
    "ensure_runtime_ready",
    "ensure_trace_indexed",
    "extract_vm_context",
    "inspect_runtime_status",
    "lift_multi_ttd_traces_to_pseudo_c",
    "lift_ttd_steps_to_vir",
    "lift_ttd_trace_to_pseudo_c",
    "merge_ttd_traces_to_vir",
    "query_ttd_trace",
    "record_ttd_trace",
    "register_cli_subcommands",
    "register_mcp_tools",
    "run_hermetic_wds",
    "scan_apiless_hardware_and_timing_functions",
]


def register_mcp_tools(mcp_instance: Any) -> list[str]:
    """Attach the 7 cohesive ``ttd_*`` tools onto an existing ``MCPServer`` instance."""

    @mcp_instance.tool()
    def ttd_bootstrap_env(
        force: bool = False,
        allow_download: bool = False,
        compile_helper: bool = True,
    ) -> dict[str, Any]:
        """Provision or verify ``vmplens.ttd``'s hermetic WinDbg ``cdb.exe`` + ``TTD.exe`` runtime.

        Copies the minimal ~86 MB portable x64 + WOW64 TTD & CDB bundle from the host's
        Microsoft.WinDbg MSIX package (or downloads Microsoft's official MSIX bundle when
        ``allow_download=True``) into ``vmplens/ttd/_runtime/`` and compiles the cached
        two-pass native recorder ``vmplens_ttd_helper.exe``.
        """
        return bootstrap_ttd_runtime(
            force=force,
            allow_download=allow_download,
            compile_helper=compile_helper,
        )

    @mcp_instance.tool()
    def ttd_audit_hardware(
        pe_path: str | None = None,
        image_path: str | None = None,
        driver_sys_path: str | None = None,
    ) -> dict[str, Any]:
        """Deep static pre-flight audit for kernel ``.sys`` drivers and API-less MMIO/timing routines.

        - Reconstructs ``.sys`` IOCTL tables across compiler subtractive switch cascades and tags:
            * ``CONSTANT_RETURN_STUB`` (hardcoded constant IOCTLs),
            * ``USERMODE_MMIO_MAP`` (``MmMapLockedPages*`` direct Ring-3 BAR/shared-memory windows),
            * ``BSOD_HAZARD`` (``do_not_bare_probe=True`` for ``DISPATCH_LEVEL`` unbounded loops
              and unchecked ``SystemBuffer`` ``imul`` index writes).
        - Scans unpacked ``.text`` for API-less ``MMIO_BITBANG_PULSE``, ``RDTSC_NONCE_CHALLENGE``,
          ``RDTSC_TIMING_CHECK``, ``QPC_NS_LATENCY_CHECK``, and ``>=4x 0xF3`` prefix VM stubs.
        """
        return audit_hardware_and_driver(
            pe_path=pe_path,
            image_path=image_path,
            driver_sys_path=driver_sys_path,
        )

    @mcp_instance.tool()
    def ttd_record(
        exe_path: str,
        out_run_path: str,
        mode: str = "milestone_attach",
        working_dir: str | None = None,
        reloc_check_rva: int = 0,
        reloc_expected_delta: int = 0,
        ptr_global_rva: int = 0,
        field_offset: int = 0,
        run_calibration_pass: bool = True,
        auto_close_dialog: bool = True,
        stop_on_window: bool = False,
        window_title_substr: str = "",
        stop_on_api: str | None = None,
        post_trigger_dwell_ms: int = 500,
        timeout_sec: int = 120,
        allow_uac_prompt: bool = True,
    ) -> dict[str, Any]:
        """Record a zero-memory-mutation WinDbg TTD ``.run`` trace safely past VMP ``RDTSC`` & MMIO pulses.

        Supports ``mode="launch"`` (direct) and ``mode="milestone_attach"`` (Pass 1 pure-native
        calibration + Pass 2 sub-microsecond ``ReadProcessMemory`` spin suspend -> ``TTD.exe -attach``
        + empty ``#32770`` splash filter + optional ``stop_on_window`` / ``stop_on_api`` clean
        ``TTD.exe -stop`` trigger + automatic ``icacls`` read-ACL grant).
        """
        return record_ttd_trace(
            exe_path=exe_path,
            out_run_path=out_run_path,
            mode=mode,
            working_dir=working_dir,
            reloc_check_rva=reloc_check_rva,
            reloc_expected_delta=reloc_expected_delta,
            ptr_global_rva=ptr_global_rva,
            field_offset=field_offset,
            run_calibration_pass=run_calibration_pass,
            auto_close_dialog=auto_close_dialog,
            stop_on_window=stop_on_window,
            window_title_substr=window_title_substr,
            stop_on_api=stop_on_api,
            post_trigger_dwell_ms=post_trigger_dwell_ms,
            timeout_sec=timeout_sec,
            allow_uac_prompt=allow_uac_prompt,
        )

    @mcp_instance.tool()
    def ttd_backward_slice(
        run_path: str,
        sink_call: str | None = None,
        call_index: int = 0,
        arg_index: int = 1,
        match_utf16: str | None = None,
        match_ascii: str | None = None,
        start_position: str | None = None,
        target_address: str | None = None,
        target_size: int = 2,
        max_hops: int = 10,
        follow_arithmetic: bool = True,
        follow_control_deps: bool = True,
    ) -> dict[str, Any]:
        """Deterministic reverse data-flow & control-dependence slicer: traces a sink string/value back to its origin.

        If the exact ``sink_call`` symbol is not yet known from the user's prompt, first call
        ``ttd_query_and_context(run_path=..., calls=["user32!*MessageBox*", "user32!*WindowText*", ...])``
        to inspect candidate API calls, then pass the confirmed ``sink_call`` (or explicit
        ``start_position`` + ``target_address``) here.
        Automatically traverses CRT formatting (``memcpy`` / ``vswprintf`` ``va_list``), local
        arithmetic/XOR transforms (``follow_arithmetic``), constant-assignment controlling branches
        (``follow_control_deps``), and VMProtect ``VReg``/``VSP`` handlers back to the origin read.
        """
        return backward_slice(
            run_path=run_path,
            sink_call=sink_call,
            call_index=call_index,
            arg_index=arg_index,
            match_utf16=match_utf16,
            match_ascii=match_ascii,
            start_position=start_position,
            target_address=target_address,
            target_size=target_size,
            max_hops=max_hops,
            follow_arithmetic=follow_arithmetic,
            follow_control_deps=follow_control_deps,
        )

    @mcp_instance.tool()
    def ttd_query_and_context(
        run_path: str,
        calls: list[str] | None = None,
        memory_ranges: list[dict[str, Any]] | None = None,
        function_rvas: list[str] | None = None,
        module_name: str | None = None,
        time_start: str | None = None,
        time_end: str | None = None,
        position: str | None = None,
        positions: list[str] | None = None,
        include_exceptions: bool = True,
        compare_run_path: str | None = None,
        export_vm_context: bool = False,
        out_context_json: str | None = None,
        lift_multi_trace: bool = False,
        extra_run_paths: list[str] | None = None,
        call_indices: list[int] | None = None,
        pe_path: str | None = None,
        max_steps: int = 4000,
    ) -> dict[str, Any]:
        """Query ``TTD.Calls``, ``TTD.Memory``, symbol-less internal ``function_rvas`` executions,
        ``Lifetime`` + ``Exception`` events, multi-position snapshots, two-trace diffing, or
        multi-trace CFG Pseudo-C merging (``lift_multi_trace=True``) in ``.run`` traces, or export
        ``context_data`` JSON at ``position`` compatible with ``vmp_decompile``."""
        if lift_multi_trace:
            all_runs = [run_path, *(extra_run_paths or [])]
            if compare_run_path and compare_run_path not in all_runs:
                all_runs.append(compare_run_path)
            target_rva = function_rvas[0] if function_rvas else None
            start_pos_list = list(positions) if positions else ([position] if position else None)
            return lift_multi_ttd_traces_to_pseudo_c(
                all_runs,
                function_rva=target_rva,
                call_indices=call_indices,
                start_positions=start_pos_list,
                module_name=module_name,
                pe_path=pe_path,
                max_steps=max_steps,
            )
        if export_vm_context and position:
            ctx_res = extract_vm_context(run_path, position)
            if ctx_res.get("ok") and out_context_json:
                out_p = Path(out_context_json).expanduser().resolve()
                out_p.parent.mkdir(parents=True, exist_ok=True)
                out_p.write_text(json.dumps(ctx_res["context_data"], indent=2), encoding="utf-8")
                ctx_res["saved_path"] = str(out_p)
            return ctx_res
        return query_ttd_trace(
            run_path,
            calls=calls,
            memory_ranges=memory_ranges,
            function_rvas=function_rvas,
            module_name=module_name,
            time_start=time_start,
            time_end=time_end,
            position=position,
            positions=positions,
            include_exceptions=include_exceptions,
            compare_run_path=compare_run_path,
        )

    @mcp_instance.tool()
    def ttd_lift_to_pseudo_c(
        run_path: str,
        start_position: str | None = None,
        end_position: str | None = None,
        function_rva: str | None = None,
        call_index: int = 0,
        module_name: str | None = None,
        pe_path: str | None = None,
        image_path: str | None = None,
        max_steps: int = 4000,
        stop_on_return: bool = True,
        extra_run_paths: list[str] | None = None,
        call_indices: list[int] | None = None,
        start_positions: list[str] | None = None,
        end_positions: list[str] | None = None,
    ) -> dict[str, Any]:
        """Lift one or multiple WinDbg TTD execution windows directly into 6-pass SSA-optimized Pseudo-C.

        Bypasses Unicorn API/SEH/heap emulation limits by collecting real CPU steps directly from
        ``.run`` trace(s) (stepping over external DLLs via ``gu`` while logging concrete args and
        return values). When ``extra_run_paths``, ``call_indices``, or ``start_positions`` are
        supplied, merges all traces into a unified multi-block CFG with ``PHI`` joins, relational
        ``if/else`` branches, and loop compaction via ``lift_multi_ttd_traces_to_pseudo_c``.
        """
        if extra_run_paths or call_indices is not None or start_positions is not None:
            all_runs = [run_path, *(extra_run_paths or [])]
            eff_starts = start_positions if start_positions is not None else ([start_position] if start_position else None)
            eff_ends = end_positions if end_positions is not None else ([end_position] if end_position else None)
            return lift_multi_ttd_traces_to_pseudo_c(
                all_runs,
                function_rva=function_rva,
                call_indices=call_indices,
                start_positions=eff_starts,
                end_positions=eff_ends,
                module_name=module_name,
                pe_path=pe_path,
                image_path=image_path,
                max_steps=max_steps,
                stop_on_return=stop_on_return,
            )
        return lift_ttd_trace_to_pseudo_c(
            run_path,
            start_position=start_position,
            end_position=end_position,
            function_rva=function_rva,
            call_index=call_index,
            module_name=module_name,
            pe_path=pe_path,
            image_path=image_path,
            max_steps=max_steps,
            stop_on_return=stop_on_return,
        )

    @mcp_instance.tool()
    def ttd_diff_traces(
        trace_a_path: str,
        trace_b_path: str,
        calls: list[str] | None = None,
        function_rvas: list[str] | None = None,
        pe_path: str | None = None,
        image_path: str | None = None,
        module_name: str | None = None,
        anchor_pos_a: str | None = None,
        anchor_pos_b: str | None = None,
        drill_down: bool = True,
        max_drill_steps: int = 2500,
    ) -> dict[str, Any]:
        """Three-stage automated Pass-vs-Fail TTD first-divergence locator & pointer-memory byte differ.

        Aligns ASLR-normalized API/RVA timelines across ``trace_a_path`` and ``trace_b_path`` to
        locate the Last Common Anchor and First Divergent Event, then drills down in lockstep to
        the exact first divergent branch instruction and diffs live CPU registers + pointed-to memory.
        """
        return diff_ttd_traces(
            trace_a_path,
            trace_b_path,
            calls=calls,
            function_rvas=function_rvas,
            pe_path=pe_path,
            image_path=image_path,
            module_name=module_name,
            anchor_pos_a=anchor_pos_a,
            anchor_pos_b=anchor_pos_b,
            drill_down=drill_down,
            max_drill_steps=max_drill_steps,
        )

    return [
        "ttd_bootstrap_env",
        "ttd_audit_hardware",
        "ttd_record",
        "ttd_backward_slice",
        "ttd_query_and_context",
        "ttd_lift_to_pseudo_c",
        "ttd_diff_traces",
    ]


def _parse_cli_mem_spec(spec: str) -> dict[str, str]:
    parts = [x.strip() for x in str(spec or "").split(":") if x.strip()]
    if len(parts) >= 3:
        return {"start": parts[0], "end": parts[1], "mode": parts[2]}
    if len(parts) == 2:
        return {"start": parts[0], "end": parts[1], "mode": "rw"}
    return {"start": parts[0] if parts else "0", "end": parts[0] if parts else "0", "mode": "rw"}


def _cli_run_query(a: Any) -> int:
    if getattr(a, "export_context", None):
        if not a.pos:
            print(json.dumps({"ok": False, "error": "--export-context requires --pos SEQ:STEP"}, indent=2, ensure_ascii=False))
            return 1
        res = extract_vm_context(a.run, a.pos)
        if res.get("ok") and a.export_context != "-":
            out_p = Path(a.export_context).expanduser().resolve()
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(json.dumps(res["context_data"], indent=2), encoding="utf-8")
            res["saved_path"] = str(out_p)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res.get("ok") else 1

    mem_specs = [_parse_cli_mem_spec(m) for m in (a.mem or [])]
    res = query_ttd_trace(
        a.run,
        calls=a.calls or None,
        memory_ranges=mem_specs or None,
        function_rvas=a.rvas or None,
        module_name=a.module,
        time_start=a.time_start,
        time_end=a.time_end,
        position=a.pos,
        positions=a.positions or None,
        dump_addresses=a.dump or None,
        include_exceptions=not bool(a.no_exceptions),
        compare_run_path=a.compare_run,
    )
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res.get("ok") else 1


def register_cli_subcommands(subparsers: Any) -> None:
    """Attach optional ``vmplens ttd ...`` subcommands onto ``vmplens.cli``."""
    p_ttd = subparsers.add_parser("ttd", help="optional WinDbg TTD time-travel & MMIO forensics addon")
    ttd_sub = p_ttd.add_subparsers(dest="ttd_cmd", required=True)

    sp_b = ttd_sub.add_parser("bootstrap", help="provision isolated _runtime/ WinDbg TTD + CDB environment")
    sp_b.add_argument("--force", action="store_true", help="re-extract even if already provisioned")
    sp_b.add_argument("--download", action="store_true", help="download official MSIX if local WinDbg missing")
    sp_b.set_defaults(
        func=lambda a: (print(json.dumps(bootstrap_ttd_runtime(force=a.force, allow_download=a.download), indent=2, ensure_ascii=False)) or 0)
    )

    sp_a = ttd_sub.add_parser("audit", help="audit .sys driver IOCTLs (MMIO/BSOD) and .text API-less routines")
    sp_a.add_argument("--pe", default=None, help="primary PE path")
    sp_a.add_argument("--image", default=None, help="unpacked runtime image.bin")
    sp_a.add_argument("--driver", default=None, help="companion kernel .sys driver path")
    sp_a.set_defaults(
        func=lambda a: (print(json.dumps(audit_hardware_and_driver(a.pe, image_path=a.image, driver_sys_path=a.driver), indent=2, ensure_ascii=False)) or 0)
    )

    sp_r = ttd_sub.add_parser("record", help="record a WinDbg TTD .run trace (launch or milestone_attach)")
    sp_r.add_argument("exe", help="target executable path")
    sp_r.add_argument("--out", required=True, help="output .run trace path")
    sp_r.add_argument("--mode", choices=("milestone_attach", "launch"), default="milestone_attach", help="recording mode")
    sp_r.add_argument("--working-dir", default=None, help="optional working directory")
    sp_r.add_argument("--reloc-rva", type=lambda s: int(s, 0), default=0, help="relocation check RVA (hex/int)")
    sp_r.add_argument("--reloc-delta", type=lambda s: int(s, 0), default=0, help="expected relocated delta (hex/int)")
    sp_r.add_argument("--ptr-rva", type=lambda s: int(s, 0), default=0, help="global object pointer RVA (hex/int)")
    sp_r.add_argument("--field-offset", type=lambda s: int(s, 0), default=0, help="non-zero field offset inside object (hex/int)")
    sp_r.add_argument("--no-calibrate", action="store_true", help="skip Pass-1 timing calibration")
    sp_r.add_argument("--no-close-dialog", action="store_true", help="do not auto-close final modal dialog")
    sp_r.add_argument("--stop-on-window", action="store_true", help="stop TTD cleanly via TTD.exe -stop once target main window appears")
    sp_r.add_argument("--window-title", default="", help="optional window title substring for --stop-on-window")
    sp_r.add_argument("--stop-on-api", default=None, help="stop TTD cleanly after DLL!Function[:N] hits (e.g. advapi32.dll!RegOpenKeyExW:1)")
    sp_r.add_argument("--dwell-ms", type=int, default=500, help="post-trigger recording dwell in ms before TTD.exe -stop (default: 500)")
    sp_r.add_argument("--timeout", type=int, default=120, help="recording timeout seconds")
    sp_r.set_defaults(
        func=lambda a: (
            print(
                json.dumps(
                    record_ttd_trace(
                        exe_path=a.exe,
                        out_run_path=a.out,
                        mode=a.mode,
                        working_dir=a.working_dir,
                        reloc_check_rva=a.reloc_rva,
                        reloc_expected_delta=a.reloc_delta,
                        ptr_global_rva=a.ptr_rva,
                        field_offset=a.field_offset,
                        run_calibration_pass=not a.no_calibrate,
                        auto_close_dialog=not a.no_close_dialog,
                        stop_on_window=a.stop_on_window,
                        window_title_substr=a.window_title,
                        stop_on_api=a.stop_on_api,
                        post_trigger_dwell_ms=a.dwell_ms,
                        timeout_sec=a.timeout,
                    ),
                    indent=2,
                    ensure_ascii=False,
                )
            )
            or 0
        )
    )

    sp_q = ttd_sub.add_parser("query", help="query TTD.Calls, TTD.Memory, function RVAs, or export Unicorn VM context JSON")
    sp_q.add_argument("run", help="path to .run TTD trace file")
    sp_q.add_argument("--calls", nargs="+", default=None, help="one or more symbol/wildcard patterns e.g. user32!*MessageBox*")
    sp_q.add_argument("--mem", nargs="+", default=None, help="memory range specs START:END[:MODE] e.g. 0x224A800:0x224AA60:rw")
    sp_q.add_argument("--rvas", nargs="+", default=None, help="symbol-less internal function RVAs to trace via TTD.Memory('e') e.g. 0x6280 0x1213D0")
    sp_q.add_argument("--module", default=None, help="optional module name for --rvas (defaults to primary exe module)")
    sp_q.add_argument("--time-start", default=None, help="optional Seq:Step lower bound for calls/memory/rvas")
    sp_q.add_argument("--time-end", default=None, help="optional Seq:Step upper bound for calls/memory/rvas")
    sp_q.add_argument("--pos", default=None, help="single TTD Seq:Step position to inspect or export")
    sp_q.add_argument("--positions", nargs="+", default=None, help="multiple TTD Seq:Step positions to batch-inspect in one cdb pass")
    sp_q.add_argument("--dump", nargs="+", default=None, help="hex addresses to dump at --pos / --positions")
    sp_q.add_argument("--no-exceptions", action="store_true", help="skip automatic Lifetime & Exception event extraction")
    sp_q.add_argument("--compare-run", default=None, help="optional second .run trace path for two-trace API/RVA diffing")
    sp_q.add_argument("--export-context", default=None, help="output JSON path (or '-' for stdout) for vmp_decompile context_data")
    sp_q.set_defaults(func=_cli_run_query)

    sp_s = ttd_sub.add_parser("slice", help="deterministic backward taint slice on a .run TTD trace")
    sp_s.add_argument("run", help="path to .run TTD trace file")
    sp_s.add_argument("--sink", default=None, help="sink symbol e.g. user32!MessageBoxW")
    sp_s.add_argument("--call-index", type=int, default=0, help="0-based call index when sink is invoked multiple times")
    sp_s.add_argument("--arg-index", type=int, default=1, help="0-based API argument index holding the target buffer pointer")
    sp_s.add_argument("--match", default=None, help="UTF-16LE substring to locate in sink buffer e.g. 39")
    sp_s.add_argument("--match-ascii", default=None, help="ASCII/UTF-8 substring to locate in sink buffer")
    sp_s.add_argument("--pos", default=None, help="explicit starting Seq:Step position")
    sp_s.add_argument("--addr", default=None, help="explicit starting target VA hex")
    sp_s.add_argument("--size", type=int, default=2, help="target byte width (1..8)")
    sp_s.add_argument("--max-hops", type=int, default=10, help="maximum backward taint hops")
    sp_s.add_argument("--no-arithmetic", action="store_true", help="disable local arithmetic/XOR taint propagation")
    sp_s.add_argument("--no-control-deps", action="store_true", help="disable control-dependence branch pivot on constant assigns")
    sp_s.set_defaults(
        func=lambda a: (
            print(
                json.dumps(
                    backward_slice(
                        a.run,
                        sink_call=a.sink,
                        call_index=a.call_index,
                        arg_index=a.arg_index,
                        match_utf16=a.match,
                        match_ascii=a.match_ascii,
                        start_position=a.pos,
                        target_address=a.addr,
                        target_size=a.size,
                        max_hops=a.max_hops,
                        follow_arithmetic=not bool(a.no_arithmetic),
                        follow_control_deps=not bool(a.no_control_deps),
                    ),
                    indent=2,
                    ensure_ascii=False,
                )
            )
            or 0
        )
    )

    def _cli_run_lift(a: Any) -> int:
        extra_runs = list(getattr(a, "extra_runs", None) or [])
        call_indices = getattr(a, "call_indices", None)
        starts = getattr(a, "starts", None)
        ends = getattr(a, "ends", None)
        if extra_runs or call_indices is not None or starts is not None:
            res = lift_multi_ttd_traces_to_pseudo_c(
                [a.run, *extra_runs],
                function_rva=a.rva,
                call_indices=call_indices,
                start_positions=starts if starts is not None else ([a.start] if a.start else None),
                end_positions=ends if ends is not None else ([a.end] if a.end else None),
                module_name=a.module,
                pe_path=a.pe,
                image_path=a.image,
                max_steps=a.max_steps,
                stop_on_return=not bool(a.no_stop_return),
            )
        else:
            res = lift_ttd_trace_to_pseudo_c(
                a.run,
                start_position=a.start,
                end_position=a.end,
                function_rva=a.rva,
                call_index=a.call_index,
                module_name=a.module,
                pe_path=a.pe,
                image_path=a.image,
                max_steps=a.max_steps,
                stop_on_return=not bool(a.no_stop_return),
            )
        if res.get("ok") and getattr(a, "out_c", None):
            out_p = Path(a.out_c).expanduser().resolve()
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(str(res.get("pseudo_c") or ""), encoding="utf-8")
            res["saved_c_path"] = str(out_p)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res.get("ok") else 1

    sp_l = ttd_sub.add_parser("lift", help="lift one or multiple real TTD execution windows directly into 6-pass SSA Pseudo-C")
    sp_l.add_argument("run", help="path to primary .run TTD trace file")
    sp_l.add_argument("--extra-runs", nargs="+", default=None, help="optional additional .run trace files to merge (e.g. fail.run)")
    sp_l.add_argument("--start", default=None, help="starting Seq:Step position")
    sp_l.add_argument("--starts", nargs="+", default=None, help="multiple starting Seq:Step positions to merge into one CFG")
    sp_l.add_argument("--end", default=None, help="optional ending Seq:Step position")
    sp_l.add_argument("--ends", nargs="+", default=None, help="optional ending Seq:Step positions paired with --starts")
    sp_l.add_argument("--rva", default=None, help="optional internal function/VM_ENTER RVA to locate start position")
    sp_l.add_argument("--call-index", type=int, default=0, help="0-based hit index when --rva executes multiple times")
    sp_l.add_argument("--call-indices", nargs="+", type=int, default=None, help="multiple 0-based hit indices of --rva to merge into one CFG")
    sp_l.add_argument("--module", default=None, help="optional module name (defaults to primary exe)")
    sp_l.add_argument("--pe", default=None, help="optional PE path for immutable code/.vmp* section folding")
    sp_l.add_argument("--image", default=None, help="optional runtime dump image path")
    sp_l.add_argument("--max-steps", type=int, default=4000, help="max target-module instructions to step (default: 4000)")
    sp_l.add_argument("--no-stop-return", action="store_true", help="do not stop when SP rises above entry SP")
    sp_l.add_argument("--out-c", default=None, help="optional file path to save emitted Pseudo-C")
    sp_l.set_defaults(func=_cli_run_lift)

    sp_d = ttd_sub.add_parser("diff", help="automated Pass-vs-Fail two-trace first-divergence & memory-state diff")
    sp_d.add_argument("trace_a", help="primary (e.g. Fail) .run trace path")
    sp_d.add_argument("trace_b", help="comparison (e.g. Pass) .run trace path")
    sp_d.add_argument("--calls", nargs="+", default=None, help="API wildcard patterns to align")
    sp_d.add_argument("--rvas", nargs="+", default=None, help="internal function/VM_ENTER RVAs to align")
    sp_d.add_argument("--pe", default=None, help="optional PE path to auto-seed top triage/VM RVAs")
    sp_d.add_argument("--image", default=None, help="optional runtime dump image path")
    sp_d.add_argument("--module", default=None, help="optional module name")
    sp_d.add_argument("--anchor-a", default=None, help="explicit Trace A Seq:Step anchor for instruction drill-down")
    sp_d.add_argument("--anchor-b", default=None, help="explicit Trace B Seq:Step anchor for instruction drill-down")
    sp_d.add_argument("--no-drill", action="store_true", help="skip Stage-3 instruction-level lockstep drill-down")
    sp_d.add_argument("--max-drill-steps", type=int, default=2500, help="max instructions to compare in Stage-3 drill-down")
    sp_d.set_defaults(
        func=lambda a: (
            print(
                json.dumps(
                    diff_ttd_traces(
                        a.trace_a,
                        a.trace_b,
                        calls=a.calls or None,
                        function_rvas=a.rvas or None,
                        pe_path=a.pe,
                        image_path=a.image,
                        module_name=a.module,
                        anchor_pos_a=a.anchor_a,
                        anchor_pos_b=a.anchor_b,
                        drill_down=not bool(a.no_drill),
                        max_drill_steps=a.max_drill_steps,
                    ),
                    indent=2,
                    ensure_ascii=False,
                )
            )
            or 0
        )
    )
