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
mba         general SiMBA algebraic Mixed Boolean-Arithmetic simplification engine over
            8/16/32/64-bit SymExpr DAGs with 12-vector carry soundness guards and Z3 proofs.
api_models  CRT & Win32 memory/string/conversion/LastError SimProcedures and deterministic
            offline JSON/TTD API mock replay for Unicorn concolic emulation.
mutation    read-only CFG/trampoline/stub recovery, cross-block liveness junk stripping, and
            6-pass SSA Pseudo-C deobfuscation for non-virtualized mutated x86/x64 functions.
typing_pass 120+ Win32/NTDLL/CRT API prototype propagation, C struct/padding/VMT & strided
            array reconstruction, .rdata string/IOCTL enrichment, and non-mutating De-SSA.
exporters   strictly read-only C99 header, IDAPython, Ghidra, Binary Ninja, and Markdown/JSON
            annotation bundle exporters.
cli         command line front end for all of the above.
mcp_server  the same capabilities as MCP tools, for agent use (mcp__vmp__*).

Public entry points are re-exported here so callers can write ``from vmplens import
analyze`` instead of reaching into ``vmplens.core``.
"""

from __future__ import annotations

__version__ = "1.18.0"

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
from . import api_models, codegen, correlate, devirt, diagnostics, dumper, emulate, exporters, mba, mutation, namer, native_disasm, optimizer, pipeline, semantics, triage, typing_pass, vmt, xrefs  # noqa: F401
from .api_models import ApiMockRegistry, emulate_semantic_api, extract_api_mocks_from_ttd  # noqa: F401
from .diagnostics import build_diagnostics_report  # noqa: F401
from .dumper import dump_process  # noqa: F401
from .exporters import (  # noqa: F401
    export_binja_script,
    export_c_header,
    export_ghidra_script,
    export_ida_script,
    export_static_report,
    write_annotation_bundle,
)
from .mba import prove_mba_equiv_z3, simplify_mba, verify_mba_vectors  # noqa: F401
from .mutation import deobfuscate_mutated_function, lift_mutated_cfg_to_vir, recover_mutated_cfg  # noqa: F401
from .native_disasm import disasm_native_function  # noqa: F401
from .pipeline import run_auto_pipeline  # noqa: F401
from .query_ops import analyze_static_callgraph  # noqa: F401
from .typing_pass import (  # noqa: F401
    API_PROTOTYPE_DB,
    CType,
    FunctionTypeInfo,
    StructDef,
    StructField,
    decode_win32_ioctl,
    infer_function_types,
    lookup_api_prototype,
    meet_type,
    parse_c_type,
    try_extract_rdata_string,
)

__all__ = [
    "API_PROTOTYPE_DB", "AnalysisContext", "AnalysisResult", "ApiMockRegistry", "Arch",
    "Block", "BytesImage", "CType", "Chain", "Convention", "Entry", "FunctionTypeInfo",
    "HandlerCluster", "Insn", "LiefPe", "PeFileImage", "RegionSetImage", "SampleIdentity",
    "StructDef", "StructField", "Trait", "VmCallsite", "VmInstanceEntry", "VmRegisters",
    "VmpFingerprint", "analyze", "analyze_static_callgraph", "build_context",
    "build_diagnostics_report", "classify", "cluster", "decode_win32_ioctl",
    "deobfuscate_mutated_function", "detect", "disasm_native_function", "discover_entries",
    "discover_vm_enters", "dump_process", "effective_image_base", "emulate_semantic_api",
    "export_binja_script", "export_c_header", "export_ghidra_script", "export_ida_script",
    "export_static_report", "extract_api_mocks_from_ttd", "fold_block_register",
    "infer_function_types", "infer_vm_registers", "learn_vjcc_idiom",
    "lift_mutated_cfg_to_vir", "lookup_api_prototype", "map_vjcc", "measure_coverage",
    "meet_type", "open_image", "parse_c_type", "prove_mba_equiv_z3", "read_block",
    "recover_mutated_cfg", "resolve_image", "run_auto_pipeline", "section_page_stats",
    "simplify_mba", "trace_cfg", "trace_chains", "try_extract_rdata_string",
    "validate_runtime_dump", "verify_mba_vectors", "write_annotation_bundle",
    "api_models", "codegen", "correlate", "devirt", "diagnostics", "dumper", "emulate",
    "exporters", "mba", "mutation", "namer", "native_disasm", "optimizer", "pipeline",
    "semantics", "triage", "typing_pass", "vmt", "xrefs", "__version__",
]
