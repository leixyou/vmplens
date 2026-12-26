"""Standalone MCP Server entrypoint for ``vmplens.ttd`` (``python -m vmplens.ttd.mcp_server``).

Runs completely independently of ``vmplens.mcp_server`` so the core 35-tool server stays
lean, while mounting 5 high-cohesion TTD & MMIO forensics tools under ``vmplens-ttd``.
"""

from __future__ import annotations

import os
from pathlib import Path
import sys
from types import SimpleNamespace
from typing import Any

try:
    from mcp.server.mcpserver import MCPServer  # type: ignore[import-not-found]
except Exception:  # pragma: no cover - optional `mcp` extra
    class _FallbackToolManager:
        def __init__(self) -> None:
            self._tools: list[Any] = []

        def register(self, fn: Any) -> None:
            self._tools.append(SimpleNamespace(name=getattr(fn, "__name__", "")))

        def list_tools(self) -> list[Any]:
            return list(self._tools)

    class MCPServer:  # type: ignore[no-redef]
        def __init__(self, name: str = "", instructions: str = "") -> None:
            self.name = name
            self.instructions = instructions
            self._tool_manager = _FallbackToolManager()

        def tool(self, *args: Any, **kwargs: Any) -> Any:
            def _decorator(fn: Any) -> Any:
                self._tool_manager.register(fn)
                return fn

            return _decorator

        def run(self, *args: Any, **kwargs: Any) -> None:
            raise RuntimeError("Optional dependency 'mcp>=2.3' is required to run stdio MCP server.")

if __package__:
    from . import audit_hardware_and_driver, bootstrap_ttd_runtime, inspect_runtime_status, register_mcp_tools
else:  # pragma: no cover
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from vmplens.ttd import (  # type: ignore[no-redef]
        audit_hardware_and_driver,
        bootstrap_ttd_runtime,
        inspect_runtime_status,
        register_mcp_tools,
    )

mcp = MCPServer(
    name="vmplens-ttd",
    instructions=(
        "Optional WinDbg TTD time-travel debugging & hardware/MMIO forensics addon for VMPLens (7 tools). "
        "Uses a dedicated hermetic cdb.exe + TTD.exe runtime inside vmplens/ttd/_runtime/ (zero symbol-server "
        "hangs, immune to legacy SDK DLL hijacking). "
        "Workflow: (1) ttd_audit_hardware on companion .sys drivers and unpacked .text to spot USERMODE_MMIO_MAP "
        "channels, CONSTANT_RETURN_STUBs, BSOD_HAZARD (do_not_bare_probe) redlines, and API-less bit-bang/RDTSC/QPC "
        "routines; (2) ttd_record in milestone_attach mode to record past packer RDTSC and microsecond MMIO pulses "
        "with zero memory modification; (3) ttd_diff_traces on Pass-vs-Fail .run pairs to automatically locate "
        "the first divergent branch and live pointer-memory byte diffs; (4) ttd_backward_slice to trace values "
        "backwards across CRT, arithmetic ops, controlling branches, and VMProtect VSP/VReg handlers; "
        "(5) ttd_lift_to_pseudo_c to lift real TTD execution slices straight into 6-pass SSA Pseudo-C."
    ),
)

_REGISTERED = register_mcp_tools(mcp)


def _selftest() -> int:
    checks: list[tuple[str, bool, str]] = []
    reg_tools = mcp._tool_manager.list_tools() if hasattr(mcp, "_tool_manager") else []
    reg_names = {getattr(t, "name", "") for t in reg_tools}
    checks.append((
        "ttd_mcp_registered_tools",
        len(reg_tools) == 7 and set(_REGISTERED).issubset(reg_names),
        f"registered={len(reg_tools)} ({sorted(reg_names)})",
    ))

    st = inspect_runtime_status()
    if sys.platform == "win32":
        boot = bootstrap_ttd_runtime(compile_helper=True)
        checks.append((
            "ttd_bootstrap_env",
            bool(boot.get("ok")),
            f"source={boot.get('source')} size={boot.get('size_mb')}MB helper={bool(boot.get('helper_exe'))}",
        ))
    else:
        checks.append(("ttd_runtime_status", isinstance(st, dict), "non-windows host skipped bootstrap"))

    drv_env = os.environ.get("VMPLENS_TTD_TEST_SYS", "")
    if drv_env and Path(drv_env).is_file():
        aud = audit_hardware_and_driver(driver_sys_path=drv_env)
        n_ioc = ((aud.get("driver_audit") or {}).get("reconstructed_ioctl_count")) or 0
        checks.append(("ttd_audit_hardware", n_ioc > 0, f"ioctls={n_ioc} redlines={len(aud.get('bsod_redlines') or [])}"))

    for nm, ok, det in checks:
        print(f"{nm:<28}{'PASS' if ok else 'FAIL':<8}{det}")
    failed = sum(1 for _, ok, _ in checks if not ok)
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        raise SystemExit(_selftest())
    mcp.run()
