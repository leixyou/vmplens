"""VMPLens — static analysis for VMProtect-protected binaries.

The package answers one question honestly: *how much of this VM can be described, and
where does the description stop?*  Every result carries its own coverage, because a
handler count quoted without the fraction of the body actually reached is a number that
looks like a census and is a sample.

Modules
-------
core        fingerprinting, entry discovery, chain walking, handler clustering and
            trait classification, VM register inference, coverage measurement, and the
            per-sample virtual-conditional-jump idiom learner.
ir          turns the reachable handler subgraph into a linear IR listing plus aggregate
            statistics (VIP step keys, dispatch registers, successor kinds).
cli         command line front end for all of the above.
mcp_server  the same capabilities as MCP tools, for agent use (mcp__vmp__*).

Public entry points are re-exported here so callers can write ``from vmplens import
analyze`` instead of reaching into ``vmplens.core``.
"""

from __future__ import annotations

__version__ = "1.0.0"

from .core import (  # noqa: F401
    AnalysisContext,
    AnalysisResult,
    Arch,
    Block,
    BytesImage,
    Chain,
    Convention,
    Entry,
    HandlerCluster,
    Insn,
    LiefPe,
    PeFileImage,
    RegionSetImage,
    SampleIdentity,
    Trait,
    VmCallsite,
    VmInstanceEntry,
    VmRegisters,
    VmpFingerprint,
    analyze,
    build_context,
    classify,
    cluster,
    detect,
    discover_entries,
    discover_vm_enters,
    effective_image_base,
    fold_block_register,
    infer_vm_registers,
    learn_vjcc_idiom,
    map_vjcc,
    measure_coverage,
    open_image,
    read_block,
    resolve_image,
    section_page_stats,
    trace_cfg,
    trace_chains,
    validate_runtime_dump,
)
from . import devirt, namer, semantics, vmt, xrefs  # noqa: F401

__all__ = [
    "AnalysisContext", "AnalysisResult", "Arch", "Block", "BytesImage", "Chain",
    "Convention", "Entry", "HandlerCluster", "Insn", "LiefPe", "PeFileImage",
    "RegionSetImage", "SampleIdentity", "Trait", "VmCallsite", "VmInstanceEntry",
    "VmRegisters", "VmpFingerprint", "analyze", "build_context", "classify",
    "cluster", "detect", "discover_entries", "discover_vm_enters",
    "effective_image_base", "fold_block_register", "infer_vm_registers",
    "learn_vjcc_idiom", "map_vjcc", "measure_coverage", "open_image",
    "read_block", "resolve_image", "section_page_stats", "trace_cfg",
    "trace_chains", "validate_runtime_dump",
    "devirt", "namer", "semantics", "vmt", "xrefs", "__version__",
]
