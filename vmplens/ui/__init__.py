"""Non-blocking graphical reverse-engineering workbench for VMPLens (v1.5).

Architecture guarantees zero UI freezes when opening large packed binaries:
  * ``fast_pe``   : ``< 10 ms`` bounded 4 KB header + sampled-entropy PE inspector (no full-file read).
  * ``win_dialog``: Native Win32 ``GetOpenFileNameW`` zero-copy path picker & Explorer file reveal.
  * ``worker``    : Isolated persistent subprocess hosting an LRU ``AnalysisContext`` cache.
  * ``server``    : Loopback ``ThreadingHTTPServer`` + SSE telemetry + ``< 5 ms`` hard job kill.
"""

from __future__ import annotations

from .fast_pe import discover_companion_files, fast_pe_inspect
from .server import launch_ui, run_selfcheck

__all__ = [
    "discover_companion_files",
    "fast_pe_inspect",
    "launch_ui",
    "run_selfcheck",
]
