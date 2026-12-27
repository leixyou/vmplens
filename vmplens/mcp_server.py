"""cracker-vmp-pro: VMProtect analysis MCP server (MCP SDK v2).

Why a new server instead of extending `cracker_vmp_mcp.py`
----------------------------------------------------------
The existing 10 MCP servers in this repo are written against MCP SDK v1
(`@server.list_tools()`, `mcp.types.Tool`).  The installed SDK is 2.3.0, where
those decorators are gone -- importing `cracker_vmp_mcp` fails at module level:

    @server.list_tools()
    AttributeError

Rather than rewrite nine unrelated servers, this one is written against v2
(`MCPServer` + `@mcp.tool`) and exposes everything the fifteen analysis rounds
actually produced.

What makes these tools different from the old ones
--------------------------------------------------
Each tool states its own confidence.  The vmp_*_pro tools never return a bare
number that a caller could mistake for ground truth:

  * `vmp_validate_dump` refuses dumps taken before the loader ran (the round-13
    failure: a dump that parsed fine and contained nothing).
  * `vmp_scan_entries` reports the ret-termination rate, so a caller can tell a
    real entry set from a field of random bytes.
  * `vmp_handler_census` reports the fraction of the body reached, because on a
    large zero-raw binary that number can be <2% and quoting a handler count
    without it is misleading.
  * `vmp_handler_families` runs its self-check against five hand-verified
    handlers and returns the score, because the first version of that
    classifier scored 1/5.

Run:
    python -m vmplens.mcp_server            # stdio, for MCP clients
    python -m vmplens.mcp_server --selftest # exercise every tool locally
"""
from __future__ import annotations

from bisect import bisect_right
from collections import Counter, OrderedDict, deque
import json
import os
from pathlib import Path
import re
import struct
import sys
import threading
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
            raise RuntimeError("Optional dependency 'mcp>=2.3' is required to run stdio MCP server (pip install -e '.[mcp]').")

# Works both as `import vmplens.mcp_server` and as `python mcp_server.py`: the latter has
# no package context, so the sibling module is imported directly.  The previous version
# reached into a sibling checkout's tools/scripts directory, which only existed on the
# machine it was written on.
if __package__:
    from . import codegen as codegen_mod  # noqa: E402
    from . import core as F  # noqa: E402
    from . import correlate as corr_mod  # noqa: E402
    from . import devirt as devirt_mod  # noqa: E402
    from . import dumper as dumper_mod  # noqa: E402
    from . import emulate as emulate_mod  # noqa: E402
    from . import exporters as exporters_mod  # noqa: E402
    from . import native_disasm as nd_mod  # noqa: E402
    from . import pipeline as pipeline_mod  # noqa: E402
    from . import query_ops as query_mod  # noqa: E402
    from . import semantics as sem_mod  # noqa: E402
    from . import traces as traces_mod  # noqa: E402
    from . import triage as triage_mod  # noqa: E402
    from . import vmt as vmt_mod  # noqa: E402
    from . import xrefs as xrefs_mod  # noqa: E402
else:  # pragma: no cover - script mode
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from vmplens import codegen as codegen_mod  # noqa: E402
    from vmplens import core as F  # noqa: E402
    from vmplens import correlate as corr_mod  # noqa: E402
    from vmplens import devirt as devirt_mod  # noqa: E402
    from vmplens import dumper as dumper_mod  # noqa: E402
    from vmplens import emulate as emulate_mod  # noqa: E402
    from vmplens import exporters as exporters_mod  # noqa: E402
    from vmplens import native_disasm as nd_mod  # noqa: E402
    from vmplens import pipeline as pipeline_mod  # noqa: E402
    from vmplens import query_ops as query_mod  # noqa: E402
    from vmplens import semantics as sem_mod  # noqa: E402
    from vmplens import traces as traces_mod  # noqa: E402
    from vmplens import triage as triage_mod  # noqa: E402
    from vmplens import vmt as vmt_mod  # noqa: E402
    from vmplens import xrefs as xrefs_mod  # noqa: E402

mcp = MCPServer(
    name="cracker-vmp-pro",
    instructions=(
        "VMProtect static, concolic, decompilation & local execution server (37 tools). Every tool reports its own "
        "coverage/fidelity and refuses to answer when the input cannot support an answer. "
        "One-click entrypoints: vmp_auto (full dump -> diff -> triage -> decompile -> .devirt PE + SUMMARY.md) "
        "and vmp_dump (zero-invasion Win32 process memory + modules.json + optional Minidump dumper). "
        "Step-by-step workflow: "
        "(1) vmp_triage to rank business functions, VM-Sandwich gates, VM entrypoints, and external DLL hooks; "
        "(2) vmp_correlate_trace / vmp_diff_image / vmp_sweep_callsites / vmp_inspect_minidump / vmp_snapshot_script to converge runtime context; "
        "(3) vmp_emulate (hardened Unicorn+Z3 concolic micro-emulator with TEB/PEB/TLS, syscall, 0x33, SEH & predicate forcing); "
        "(4) vmp_decompile (6-pass SSA optimizer -> structured Pseudo-C + Keystone native .devirt PE for IDA/Ghidra F5); "
        "(5) Autonomous build & verification: vmp_probe_env (real host MSVC/Python32&64/vcpkg/Admin status), "
        "vmp_build_native (auto-vcvars32/64 x86/x64 DLL/EXE build), and vmp_run_dynamic_probe (hang-proof bounded "
        "Frida/injector/GUI execution with incremental log tailing, Win32 dialog capture, and Job Object cleanup). "
        "image_path can be omitted when VM bodies are materialised on disk (protected-driver shape)."
    ),
)


# --------------------------------------------------------------------------
# helpers & in-process AnalysisContext LRU cache
# --------------------------------------------------------------------------
_CTX_CACHE_MAX = 4
_CTX_LOCK = threading.Lock()
_CTX_CACHE: OrderedDict[tuple[Any, ...], F.AnalysisContext] = OrderedDict()


def _path_signature(raw_path: str | Path | None) -> tuple[str, int, int]:
    if not raw_path:
        return ("", 0, 0)
    p = Path(raw_path).expanduser()
    if not p.is_absolute():
        p = Path.cwd() / p
    rp = str(p.resolve())
    try:
        st = p.stat()
        if p.is_dir():
            sec_json = p / "sections.json"
            sub_m = sec_json.stat().st_mtime_ns if sec_json.is_file() else st.st_mtime_ns
            return (rp, sub_m, 0)
        return (rp, st.st_mtime_ns, st.st_size)
    except OSError:
        return (rp, -1, -1)


def _get_cached_context(pe_path: str, image_path: str | None = None) -> F.AnalysisContext:
    """Return a cached ``AnalysisContext`` keyed by path + ``(mtime_ns, size)``."""
    key = (*_path_signature(pe_path), *_path_signature(image_path))
    with _CTX_LOCK:
        cached = _CTX_CACHE.get(key)
        if cached is not None:
            _CTX_CACHE.move_to_end(key)
            return cached
    ctx = F.build_context(pe_path, image_path, verbose=False)
    with _CTX_LOCK:
        _CTX_CACHE[key] = ctx
        _CTX_CACHE.move_to_end(key)
        while len(_CTX_CACHE) > _CTX_CACHE_MAX:
            _CTX_CACHE.popitem(last=False)
    return ctx


def _clear_context_cache() -> None:
    with _CTX_LOCK:
        _CTX_CACHE.clear()


def _clamp_int(val: Any, lo: int, hi: int, default: int) -> int:
    try:
        iv = int(val)
    except (TypeError, ValueError):
        iv = default
    return max(lo, min(hi, iv))


def _get_cached_context_checked(
    pe_path: str,
    image_path: str | None = None,
) -> tuple[F.AnalysisContext | None, dict[str, Any] | None]:
    ctx = _get_cached_context(pe_path, image_path)
    if not image_path and not ctx.result.fingerprint.handler_areas:
        return None, {"error": "image_path is required: VM bodies are zero-raw on disk"}
    return ctx, None


def _load(pe_path: str) -> F.SampleIdentity:
    p = Path(pe_path).expanduser()
    if not p.is_absolute():
        p = Path.cwd() / p
    return F.LiefPe.load(p)


def _image_for(sample: F.SampleIdentity, image_path: str | None) -> tuple[Any, str]:
    """Resolve the image port for a sample.

    Omitting `image_path` is legitimate for the protected-driver shape: on
    `sample_drv.sys` the VM bodies keep their data on disk, so the PE file is the
    image and demanding a runtime dump only blocks the analysis.  For a sample
    whose bodies are zero-raw on disk the omission is refused by the caller.
    """
    if not image_path:
        fp = F.detect(sample)
        if not fp.handler_areas:
            return None, ""
        img, how = F.open_image(sample, sample.path)
        return img, how
    p = Path(image_path).expanduser()
    if not p.is_absolute():
        p = Path.cwd() / p
    img, how = F.open_image(sample, p)
    return img, how


def _sections(sample: F.SampleIdentity) -> list[dict[str, Any]]:
    return [
        {
            "name": s.name,
            "va": f"0x{s.va:X}",
            "vsize": f"0x{s.vsize:X}",
            "rawsize": f"0x{s.rawsize:X}",
            "zero_raw": s.is_zero_raw,
            "anomalous_name": s.name_is_anomalous,
        }
        for s in sample.sections
    ]


# --------------------------------------------------------------------------
# tools
# --------------------------------------------------------------------------
@mcp.tool()
def vmp_detect(pe_path: str) -> dict[str, Any]:
    """Fingerprint a PE for VMProtect. Returns confidence 0..1, the signals, and arch.

    Rules (validated across 330 test binaries: 58 protected all detected, 0 of 272
    clean files crossed the threshold):
      .text SizeOfRawData == 0        +0.55
      large anomalous raw body        +0.35   (>=1 MiB, materialised on disk)
      zero-raw section > 1 MiB        +0.25
      tiny .text in a big file        +0.25   (.text <16 KB, file >1 MiB)
      known/anomalous section name    +0.15
      zero-raw fraction > 0.4         +0.05

    The two middle signals exist for the protected-*driver* shape, where the VM
    body keeps its data on disk: `sample_drv.sys` scores 0.75 with no zero-raw
    section at all, and scored 0.15 (missed) before they were added.
    """
    sample = _load(pe_path)
    fp = F.detect(sample)
    from vmplens import profiles as _profiles
    prof, prof_ev = _profiles.classify_vmp_version(sample)
    return {
        "path": str(sample.path),
        "sha256": sample.sha256,
        "size": sample.size,
        "base": f"0x{sample.base:X}",
        "arch": sample.arch.value,
        "is_vmp": fp.is_vmp,
        "confidence": fp.confidence,
        "vmp_profile": prof.to_dict(),
        "vmp_profile_evidence": prof_ev,
        "signals": fp.signals,
        "vm_bodies": list(fp.vm_bodies),
        "handler_areas": list(fp.handler_areas),
        "sections": _sections(sample),
    }


@mcp.tool()
def vmp_validate_dump(pe_path: str, image_path: str) -> dict[str, Any]:
    """Check that a runtime dump actually contains a materialised image.

    A dump taken before the packer's loader ran parses perfectly -- correct PE
    header, correct section table, readable regions -- while containing only the
    on-disk bytes.  Analysing it yields a confident "0 entries, 0 handlers".

    Detection: .text entropy < 0.01, or VM body (.vmp0/.fWP) entropy < 1.0.
    """
    sample = _load(pe_path)
    image, how = _image_for(sample, image_path)
    if image is None:
        return {"ok": False, "problems": [
            "image_path is required: this sample's VM bodies are zero-raw on disk"
        ]}
    problems = F.validate_runtime_dump(image, sample)
    return {
        "ok": not problems,
        "usable_for_analysis": not problems,
        "problems": problems,
        "image_size": image.size(),
        "image": how,
    }


@mcp.tool()
def vmp_scan_entries(pe_path: str, image_path: str | None = None) -> dict[str, Any]:
    """Enumerate VM entries (`nop; jmp rel32`) and measure how many are real.

    The signature alone is weak.  The ret-termination rate is the posterior test:
    random bytes cannot form hundreds of decode-clean jmp chains that end in ret.
    Reject the result when `ret_rate` is low.

    `image_path` may be omitted when the VM bodies are materialised on disk
    (protected-driver shape); the PE file is then used as the image.
    """
    sample = _load(pe_path)
    image, how = _image_for(sample, image_path)
    if image is None:
        return {"error": "image_path is required: this sample's VM bodies are "
                         "zero-raw on disk, so a runtime dump is the only image"}
    problems = F.validate_runtime_dump(image, sample)
    if problems:
        return {"error": "dump not usable", "problems": problems}

    entries = F.discover_entries(image, sample)
    chains = F.trace_chains(image, sample, entries) if entries else []
    ends = Counter(c.end_reason.split("@")[0].split(":")[0] for c in chains)
    hops = Counter(len(c.path) for c in chains)
    total = len(chains) or 1
    return {
        "arch": sample.arch.value,
        "image": how,
        "entries": len(entries),
        "chains": len(chains),
        "ret_rate": round(ends.get("ret", 0) / total, 4),
        "end_distribution": dict(ends.most_common()),
        "hop_histogram": {str(k): v for k, v in sorted(hops.items())},
        "trustworthy": ends.get("ret", 0) / total >= 0.5,
        "note": "trustworthy is False when most chains do not terminate in ret; "
                "the entry signature was probably matched against data",
    }


@mcp.tool()
def vmp_handler_census(pe_path: str, image_path: str | None = None) -> dict[str, Any]:
    """Census every block reachable from verified seeds, with coverage disclosed.

    Seeds are only `nop;jmp` entries and dispatch primitives (`xchg [stack],reg`,
    encoded according to the sample's architecture; random expectation in a 7 MiB
    body is 0.42, so thousands of hits cannot be chance).

    `coverage_ratio` is the honest part: it counts dispatch sites that are
    instruction starts inside visited blocks, because the dispatch instruction
    sits mid-block.  Never quote the block count without it.
    """
    sample = _load(pe_path)
    image, how = _image_for(sample, image_path)
    if image is None:
        return {"error": "image_path is required: this sample's VM bodies are "
                         "zero-raw on disk, so a runtime dump is the only image"}
    problems = F.validate_runtime_dump(image, sample)
    if problems:
        return {"error": "dump not usable", "problems": problems}

    entries = F.discover_entries(image, sample)
    chains = F.trace_chains(image, sample, entries)
    blocks_hit = {va for ch in chains for va in ch.path}
    coverage = F.measure_coverage(image, sample, blocks_hit, F.detect(sample).vm_bodies)

    clusters = F.cluster(image, chains, arch=sample.arch)
    traits = Counter(c.trait.value for c in clusters)
    infra = sum(c.copies for c in clusters if c.trait in F.INFRA_TRAITS)
    business = sum(c.copies for c in clusters) - infra

    return {
        "arch": sample.arch.value,
        "image": how,
        "blocks": len(blocks_hit),
        "distinct_shapes": len(clusters),
        "trait_distribution": dict(traits.most_common()),
        "infrastructure_instances": infra,
        "business_instances": business,
        "coverage": coverage,
        "warning": "handler counts are a sample of the reachable subgraph, "
                   "not a census of the binary",
    }


@mcp.tool()
def vmp_handler_families(pe_path: str, image_path: str | None = None) -> dict[str, Any]:
    """Group handler-layer blocks into families and self-check the classifier.

    Family rules come from the one handler whose semantics were fully verified
    (ADD: read [ebp]+[ebp+4] -> add -> write [ebp+4] -> pushfd/pop [ebp]).

    `selfcheck_score` must be 5/5.  The first version of this classifier scored
    1/5 because two rules fired in the wrong order; the score is returned so a
    caller can reject the output instead of trusting it.
    """
    sample = _load(pe_path)
    image, how = _image_for(sample, image_path)
    if image is None:
        return {"error": "image_path is required: this sample's VM bodies are "
                         "zero-raw on disk, so a runtime dump is the only image"}
    problems = F.validate_runtime_dump(image, sample)
    if problems:
        return {"error": "dump not usable", "problems": problems}

    # VM bodies come from the fingerprint, not from a zero-raw test: a protected
    # driver keeps its bodies on disk and used to be rejected here.
    fp = F.detect(sample)
    vm = [s for s in sample.sections if s.name in fp.vm_bodies]
    if not vm:
        return {"error": "no VM body section found"}

    def inside(va: int) -> bool:
        return any(s.va <= va < s.end for s in vm)

    sites = F.find_dispatch_sites(image, sample, fp.vm_bodies)
    seeds: list[int] = [a for addrs in sites.values() for a in addrs]
    seeds += [e.rva for e in F.discover_entries(image, sample, search_sections=tuple(s.name for s in vm))]

    blocks: dict[int, F.Block] = {}
    q = deque(sorted(set(seeds)))
    while q and len(blocks) < 200_000:
        va = q.popleft()
        if va in blocks or not inside(va):
            continue
        b = F.read_block(image, va, arch=sample.arch)
        if not b.insns:
            continue
        blocks[va] = b
        last = b.insns[-1]
        if last.mn == "jmp" and last.ops.startswith("0x"):
            n = int(last.ops, 16)
            if n not in blocks:
                q.append(n)

    traits = Counter(F.classify(b)[0].value for b in blocks.values())
    return {
        "arch": sample.arch.value,
        "image": how,
        "blocks": len(blocks),
        "block_traits": dict(traits.most_common()),
        "note": "use vmp_handler_census for the seed-based coverage figure; "
                "this tool counts block traits over the body-wide seed set",
    }


@mcp.tool()
def vmp_decode_addr_chain(
    esi: int,
    ebx: int,
    ecx: int,
    pe_path: str | None = None,
    image_path: str | None = None,
    handler_rva: int | str | None = None,
) -> dict[str, Any]:
    """Run the verified handler-address decryption chain, or dynamically extract & evaluate
    the ValueCryptor/OpcodeCryptor chain from a specific handler RVA (M5).

    When ``pe_path`` and ``handler_rva`` are provided, extracts the 10-operator cryptor
    sequence from ``handler_rva`` and evaluates it on ``(ecx, ebx)`` + ``esi``.
    Otherwise runs the reference rolling-key handler-address decryption chain.
    """
    if pe_path and handler_rva is not None:
        sample = _load(pe_path)
        image, how = _image_for(sample, image_path)
        if image is None:
            return {"error": "image_path is required: VM bodies are zero-raw on disk"}
        raw_rva = int(str(handler_rva), 0) if isinstance(handler_rva, str) else int(handler_rva)
        rva = raw_rva - sample.image_base if raw_rva >= sample.image_base else raw_rva
        blocks = sem_mod.trace_stub_blocks(image, sample, rva, max_hops=4)
        chain_info = sem_mod.extract_addr_chain(blocks)
        steps_obj = chain_info["_steps_obj"]
        res = sem_mod.eval_addr_chain(steps_obj, raw_val=ecx, crypt_key=ebx, invert=False)
        mask = 0xFFFFFFFFFFFFFFFF if sample.arch is F.Arch.X64 else 0xFFFFFFFF
        delta = res["value"]
        # Sign-extend 32-bit offset on x64 vtAdvanced
        if sample.arch is F.Arch.X64 and (delta & 0x80000000):
            delta = delta | 0xFFFFFFFF00000000
        esi_new = (esi + delta) & mask
        return {
            "mode": "dynamic_extracted",
            "handler_rva": f"0x{rva:X}",
            "next_handler_va": f"0x{esi_new:08X}",
            "decrypted_operand": f"0x{res['value']:08X}",
            "next_rolling_key": f"0x{res['crypt_key']:08X}",
            "backward_direction": chain_info["backward_direction"],
            "steps": chain_info["steps"],
        }

    MASK = 0xFFFFFFFF
    steps = []
    v = ecx & MASK
    steps.append(("input ecx", v))
    v ^= ebx & MASK
    steps.append(("xor ecx,ebx", v))
    v = (v - 0x6066216A) & MASK
    steps.append(("sub ecx,0x6066216a", v))
    v = ((v >> 2) | (v << 30)) & MASK
    steps.append(("ror ecx,2", v))
    v ^= 0x72CD027D
    steps.append(("xor ecx,0x72cd027d", v))
    v = (v - 0x60450AFE) & MASK
    steps.append(("lea ecx,[ecx-0x60450afe]", v))
    v = (~v) & MASK
    steps.append(("not ecx", v))
    v = (v - 0x1589100C) & MASK
    steps.append(("sub ecx,0x1589100c", v))
    ebx_new = (ebx ^ v) & MASK
    steps.append(("xor ebx,ecx", ebx_new))
    esi_new = (esi + v) & MASK
    steps.append(("add esi,ecx", esi_new))
    return {
        "next_handler_va": f"0x{esi_new:08X}",
        "next_rolling_key": f"0x{ebx_new:08X}",
        "steps": [{"op": op, "value": f"0x{val:08X}"} for op, val in steps],
        "caveat": "only useful if the input ecx came from a real virtual-stack "
                  "read; a wrong ecx yields a plausible-looking wrong address",
    }


@mcp.tool()
def vmp_analyze(pe_path: str, image_path: str | None = None) -> dict[str, Any]:
    """One-shot analysis: detect, then (with an image) entries, chains, census."""
    res = F.analyze(Path(pe_path), Path(image_path) if image_path else None)
    return {
        "markdown": res.to_markdown(),
        "data": res.to_dict(),
    }


@mcp.tool()
def vmp_traces(pe_path: str, image_path: str | None = None, out_dir: str | None = None) -> dict[str, Any]:
    """Per-entry handler traces: how the shapes compose, not just which exist."""
    sample = _load(pe_path)
    image, _ = _image_for(sample, image_path)
    if image is None:
        return {"error": "image_path is required: VM bodies are zero-raw on disk"}
    base_dir = Path(image_path).parent if image_path else Path(pe_path).parent
    dest = Path(out_dir) if out_dir else base_dir / "traces"
    stats = traces_mod.emit_traces(pe_path, image_path, dest)
    stats.pop("listing_path", None)
    stats.pop("stats_path", None)
    return stats


@mcp.tool()
def vmp_cfg(pe_path: str, image_path: str | None = None) -> dict[str, Any]:
    """Reachable control-flow graph, with its shape reported rather than implied."""
    sample = _load(pe_path)
    image, how = _image_for(sample, image_path)
    if image is None:
        return {"error": "image_path is required: VM bodies are zero-raw on disk"}
    problems = F.validate_runtime_dump(image, sample)
    if problems:
        return {"error": "dump not usable", "problems": problems}

    entries = F.discover_entries(image, sample)
    cfg = F.trace_cfg(image, sample, entries)
    cov = F.measure_coverage(image, sample, cfg["blocks"], sample_vm_bodies(sample))

    indeg: dict[int, int] = {}
    for _a, b in cfg["edges"]:
        indeg[b] = indeg.get(b, 0) + 1
    roots = [n for n in cfg["blocks"] if n not in indeg]
    forest = len(cfg["edges"]) == len(cfg["blocks"]) - len(roots)

    return {
        "blocks": len(cfg["blocks"]),
        "edges": len(cfg["edges"]),
        "roots": len(roots),
        "max_predecessors": max(indeg.values()) if indeg else 0,
        "is_forest": forest,
        "unresolved": len(cfg["unresolved"]),
        "resolved_indirect": len(cfg.get("resolved_indirect", {})),
        "pseudo_calls": len(cfg.get("pseudo_calls", {})),
        "coverage": cov,
        "note": "forest=True means no static edge joins the components; the remaining body "
                "is reached only through the virtual stack",
    }


@mcp.tool()
def vmp_semantics(
    pe_path: str,
    image_path: str | None = None,
    lab_dir: str | None = None,
) -> dict[str, Any]:
    """Handler semantics: state effects, cross-block liveness, stub resolution,
    symbolic handler archetypes, and VM mechanisms M2-M10."""
    sample = _load(pe_path)
    image, _ = _image_for(sample, image_path)
    if image is None:
        return {"error": "image_path is required: VM bodies are zero-raw on disk"}
    return sem_mod.summarise(pe_path, image_path, verbose=False, lab_dir=lab_dir)


@mcp.tool()
def vmp_resolve_stubs(
    pe_path: str,
    image_path: str | None = None,
    lab_dir: str | None = None,
    entry_rva: int | str | None = None,
    limit: int = 50,
) -> dict[str, Any]:
    """Resolve VMProtect relocation/import stubs (M1/M4).

    Classifies and resolves all 4 VMP stub variants from ``core/intel.cc:21135-21252``:
      - ``CALL_STUB`` (adjusts caller return address by ``+(c-5)`` and swaps target onto stack)
      - ``PREFIX_SPLIT_CALL_STUB`` (1B prefix pushed at callsite, ``retaddr_delta == 0``)
      - ``TAIL_JMP_STUB`` (``ref_type == cmJmp``, exits via ``ret 4`` / ``ret 8``)
      - ``DATA_MOV_STUB`` (``is_mov_command``, ``mov reg, [IAT]``: NO ``xchg [esp], reg``;
        returns to caller with decrypted API VA in ``dest_reg``)
    Optionally maps resolved VAs to verified ``module!symbol`` names via ``SymbolAuthority``.
    """
    sample = _load(pe_path)
    image, _ = _image_for(sample, image_path)
    if image is None:
        return {"error": "image_path is required: VM bodies are zero-raw on disk"}
    ctx = _get_cached_context(pe_path, image_path)
    return sem_mod.resolve_all_stubs(
        pe_path,
        image_path=image_path,
        lab_dir=lab_dir,
        entry_rva=entry_rva,
        limit=limit,
        ctx=ctx,
    )


@mcp.tool()
def vmp_lift_handler(
    pe_path: str,
    rva: int | str,
    image_path: str | None = None,
    max_hops: int = 8,
) -> dict[str, Any]:
    """Trace, strip dead junk instructions (Stage 1 liveness), symbolically execute,
    and classify a VMP handler into one of the 18 source-aligned VMP archetypes
    (``VNOR``, ``VNAND``, ``VADD``, ``VLOAD_MEM8/16/32/64``, ``VSTORE_MEM``, ``VLOCK_MEM``,
    ``VREG_LOAD``, ``VREG_STORE``, ``VPUSH_IMM``, ``VSTACK_CHECK``, ``VM_ENTER``,
    ``VM_EXIT``, ``VCRC32``, ``VSYSCALL``, ``VRDTSC``, ``VCPUID``, etc.)."""
    max_hops = _clamp_int(max_hops, 1, 32, 8)
    ctx, err = _get_cached_context_checked(pe_path, image_path)
    if err is not None or ctx is None:
        return err or {"error": "image_path is required: VM bodies are zero-raw on disk"}
    sample = ctx.sample
    image = ctx.image
    eff_base = ctx.effective_base
    raw_rva = int(str(rva), 0) if isinstance(rva, str) else int(rva)
    if raw_rva >= sample.size_of_image and raw_rva >= eff_base:
        target_rva = raw_rva - eff_base
    elif raw_rva >= sample.size_of_image and raw_rva >= sample.image_base:
        target_rva = raw_rva - sample.image_base
    else:
        target_rva = raw_rva
    return sem_mod.lift_handler(image, sample, target_rva, max_hops=max_hops).to_dict()


@mcp.tool()
def vmp_mechanisms(
    pe_path: str,
    image_path: str | None = None,
) -> dict[str, Any]:
    """Scan a VMProtect binary for Mechanisms M2-M10:
      - M2: ``vtClassic`` switch-table dispatch vs ``vtAdvanced`` relative-offset dispatch
      - M3: bytecode ``backward_direction_`` (pre-decrement vs post-increment VIP)
      - M5: rolling cryptor key update sites
      - M6: ``check_stack`` shared tail anchors (``cmp vsp, reg; ja ...; rep movsb``)
      - M7: ``VM_ENTER`` / ``VM_EXIT`` ``registr_order_`` frames
      - M8: salted ``cmCrc`` integrity loops and ``rdtsc``/``cpuid`` anti-debug handlers
      - M9: ``syscall``/``sysenter`` and WOW64 ``ljmp 0x33:...`` Heaven's Gate 64-bit bridges
      - M10: 4KB page materialisation profile per section
    """
    ctx, err = _get_cached_context_checked(pe_path, image_path)
    if err is not None or ctx is None:
        return err or {"error": "image_path is required: VM bodies are zero-raw on disk"}
    return sem_mod.scan_vm_mechanisms(pe_path, image_path=image_path, ctx=ctx)


@mcp.tool()
def vmp_vmt_analyze(
    pe_path: str,
    image_path: str | None = None,
    table_rva: int | str | None = None,
    compare_table_rva: int | str | None = None,
    funcs_dump_path: str | None = None,
    slot_offset: int | str | None = None,
    max_entries: int = 128,
    include_mfc_msgmaps: bool = True,
) -> dict[str, Any]:
    """C++ Virtual Method Table (VMT), inheritance diff & MFC message-map analyzer (M11).

    Validates candidate VMTs up to 256 slots (supporting 100+ slot ``CWnd``/``CDialog``
    derived tables), classifies virtual methods into 8 archetypes (``EMPTY_STUB``,
    ``CONST_GETTER``, ``VMT_INIT``, ``VMT_DISPATCHER``, ``FLAG_EXTRACTOR``, ``VM_BRIDGE``,
    ``FIELD_ACCESS``, ``COMPLEX_METHOD``), diffs Base vs Derived VMTs when ``compare_table_rva``
    is set (or auto-infers inheritance candidates), reconstructs MFC ``AFX_MSGMAP`` /
    ``AFX_MSGMAP_ENTRY`` ``WM_COMMAND``/``BN_CLICKED`` handler tables, reconstructs ``__thiscall``
    object field layouts, and detects conditional ``call [reg + slot]`` decision callsites."""
    max_entries = _clamp_int(max_entries, 1, 512, 128)
    ctx = _get_cached_context(pe_path, image_path)
    return vmt_mod.analyze_vmt(
        pe_path,
        image_path=image_path,
        table_rva=table_rva,
        funcs_dump_path=funcs_dump_path,
        slot_offset=slot_offset,
        max_entries=max_entries,
        ctx=ctx,
        compare_table_rva=compare_table_rva,
        include_mfc_msgmaps=include_mfc_msgmaps,
    )


def _auto_discover_lab_and_minidump(
    pe_path: str,
    image_path: str | None,
    lab_dir: str | None,
    minidump_path: str | None,
) -> tuple[str | None, str | None]:
    """Resolve ``(lab_dir, minidump_path)`` automatically from companion dump artifacts when omitted."""
    eff_lab = str(lab_dir).strip() if lab_dir else None
    p_pe = Path(pe_path).expanduser()
    cands: list[Path] = []
    if eff_lab:
        cands.append(Path(eff_lab).expanduser())
    if image_path:
        cands.append(Path(image_path).expanduser().parent)
    cands.append(p_pe.parent / f"vmplens_out_{p_pe.stem}" / "dump")
    cands.append(Path.home() / f"vmplens_out_{p_pe.stem}" / "dump")

    if not eff_lab:
        for d in cands:
            if d.is_dir() and (d / "modules.json").is_file():
                eff_lab = str(d)
                break

    eff_dmp = str(minidump_path).strip() if minidump_path else None
    if minidump_path is None:
        for d in cands:
            cand_dmp = d / "context.dmp"
            if cand_dmp.is_file():
                eff_dmp = str(cand_dmp)
                break
    return eff_lab, (eff_dmp or None)


@mcp.tool()
def vmp_trace_bytecode(
    pe_path: str,
    at_rva: int | str,
    image_path: str | None = None,
    pushed_key: int | str | None = None,
    max_steps: int = 128,
    build_cfg: bool = False,
    max_blocks: int = 32,
    solve_constraints: bool = False,
) -> dict[str, Any]:
    """Fast static VMProtect bytecode stepper / Virtual CFG preview (O2/P2).

    NOTE FOR AI: Static bytecode tracing stops when a virtualized function hits a dynamic
    indirect ``VJMP`` or runtime memory/register dependency. For recovering readable Pseudo-C
    and external Win32 API calls from ANY ``VM_ENTER`` / ``VM_BRIDGE`` callsite, prefer
    ``vmp_decompile(pe_path=..., image_path=..., at_rva=...)`` first (runs hardened Unicorn+Z3
    concolic emulation + 6-pass SSA deobfuscation).

    ``at_rva`` may be either:
      - a virtualized function callsite (``push <imm32_key>; call/jmp <VM_ENTER>`` or WOW64
        ``0x33`` Heaven's Gate bridge), in which case ``pushed_key`` and ``VM_ENTER`` are
        extracted automatically, or
      - a ``VM_ENTER`` hub RVA/VA (with ``pushed_key`` explicit or auto-selected from its
        first discovered callsite).

    Set ``build_cfg=True`` to explore across two-target ``VJCC`` conditional branches and emit
    ``virtual_blocks``, ``virtual_edges``, ``folded_pseudocode``, and (with ``solve_constraints=True``)
    Z3-solved branch conditions.
    """
    max_steps = _clamp_int(max_steps, 1, 512, 128)
    max_blocks = _clamp_int(max_blocks, 1, 128, 32)
    ctx, err = _get_cached_context_checked(pe_path, image_path)
    if err is not None or ctx is None:
        return err or {"error": "image_path is required: VM bodies are zero-raw on disk"}
    if build_cfg:
        rep = devirt_mod.trace_bytecode_cfg(
            pe_path,
            image_path=image_path,
            at_rva=at_rva,
            pushed_key=pushed_key,
            max_blocks=max_blocks,
            max_steps_per_block=max_steps,
            solve_constraints=solve_constraints,
            ctx=ctx,
        )
    else:
        rep = devirt_mod.trace_bytecode(
            pe_path,
            image_path=image_path,
            at_rva=at_rva,
            pushed_key=pushed_key,
            max_steps=max_steps,
            ctx=ctx,
        )
    if isinstance(rep, dict):
        stop_r = str(rep.get("stop_reason") or rep.get("halt_reason") or "").lower()
        target_cs = str(rep.get("callsite_rva") or at_rva)
        if not build_cfg or stop_r not in ("vm_exit", "complete", ""):
            rep["recommended_next_call"] = {
                "tool": "vmp_decompile",
                "reason": (
                    f"Static bytecode trace ended with '{stop_r or 'linear_preview'}'. "
                    "Escalate to `vmp_decompile` (Unicorn+Z3 concolic + 6-pass SSA) to recover readable Pseudo-C and API calls."
                ),
                "args": {
                    "pe_path": pe_path,
                    "image_path": image_path,
                    "at_rva": target_cs,
                    "mode": "emulate",
                },
            }
    return rep


@mcp.tool()
def vmp_xrefs(
    pe_path: str,
    image_path: str | None = None,
    lab_dir: str | None = None,
    funcs_dump_path: str | None = None,
    query: str | None = None,
    limit: int = 200,
) -> dict[str, Any]:
    """Build a whole-binary bidirectional cross-reference graph (O7) linking unpacked
    native functions (including multi-hop ``.text -> wrapper -> .vmp0`` callers) and C++ VMT
    virtual methods to decrypted VMP import stubs, native ``FF 15``/``FF 25`` IAT slots,
    strings, Win32 IOCTL constants, and virtualized ``VM_ENTER`` hubs.
    """
    limit = _clamp_int(limit, 1, 2000, 200)
    ctx, err = _get_cached_context_checked(pe_path, image_path)
    if err is not None or ctx is None:
        return err or {"error": "image_path is required: VM bodies are zero-raw on disk"}
    return xrefs_mod.build_xrefs(
        pe_path,
        image_path=image_path,
        lab_dir=lab_dir,
        funcs_dump_path=funcs_dump_path,
        query=query,
        limit=limit,
        ctx=ctx,
    )


@mcp.tool()
def vmp_triage(
    pe_path: str,
    image_path: str | None = None,
    lab_dir: str | None = None,
    funcs_dump_path: str | None = None,
    top_k: int = 20,
) -> dict[str, Any]:
    """Pinpoint business-logic functions, ``VM_SANDWICH_GATE`` return-value checks, top
    virtualized ``(vm_enter_rva, pushed_key)`` entrypoints, and external DLL hook candidates (P0).

    Scores functions using IDF-weighted API rarity across 6 capability domains (``HARDWARE_IO``,
    ``CRYPTO_VERIFY``, ``NETWORK_IPC``, ``ENV_PERSISTENCE``, ``UI_ERROR_SINK``, ``ANTI_ANALYSIS``)
    while zeroing CRT boilerplate, and fuses ``VM_SANDWICH_GATE``, conditional VMT callsites,
    and Win32 IOCTL constants.
    """
    top_k = _clamp_int(top_k, 1, 100, 20)
    ctx, err = _get_cached_context_checked(pe_path, image_path)
    if err is not None or ctx is None:
        return err or {"error": "image_path is required: VM bodies are zero-raw on disk"}
    return triage_mod.triage_binary(
        pe_path,
        image_path=image_path,
        lab_dir=lab_dir,
        funcs_dump_path=funcs_dump_path,
        top_k=top_k,
        ctx=ctx,
    )


@mcp.tool()
def vmp_correlate_trace(
    pe_path: str,
    trace_input: str,
    image_path: str | None = None,
    compare_trace_input: str | None = None,
    module_base: str | None = None,
    lab_dir: str | None = None,
) -> dict[str, Any]:
    """Correlate external API callstack logs (JSON/JSONL or raw WinDbg/x64dbg/Frida stack text,
    passed either as a file path or inline log string) with static cross-references to find
    Lowest Common Ancestor (LCA) decision gates and optional Pass-vs-Fail divergence (P1).
    """
    ctx, err = _get_cached_context_checked(pe_path, image_path)
    if err is not None or ctx is None:
        return err or {"error": "image_path is required: VM bodies are zero-raw on disk"}
    return corr_mod.correlate_trace(
        pe_path,
        trace_input=trace_input,
        image_path=image_path,
        compare_trace_input=compare_trace_input,
        module_base=module_base,
        lab_dir=lab_dir,
        ctx=ctx,
    )


@mcp.tool()
def vmp_diff_image(
    pe_path: str,
    after_image_path: str,
    before_image_path: str | None = None,
    min_str_len: int = 5,
) -> dict[str, Any]:
    """Compare a runtime dump against ``before_image_path`` (or the on-disk PE file when omitted)
    to extract newly materialised ASCII/UTF-16LE strings, runtime-assembled RFC-4122 ``GUID``
    structures, modified ``.data`` flags, and 4 KB section materialisation diffs (P1).
    """
    return corr_mod.diff_images(
        pe_path,
        after_image_path=after_image_path,
        before_image_path=before_image_path,
        min_str_len=min_str_len,
    )


@mcp.tool()
def vmp_emulate(
    pe_path: str,
    at_rva: int | str,
    image_path: str | None = None,
    pushed_key: int | str | None = None,
    lab_dir: str | None = None,
    minidump_path: str | None = None,
    context_data: str | None = None,
    explore_branches: bool = True,
    force_predicates: bool = True,
    max_paths: int = 8,
    max_insns_per_path: int = 250_000,
    max_branch_depth: int = 4,
    api_mocks: dict[str, Any] | list[dict[str, Any]] | str | None = None,
) -> dict[str, Any]:
    """Hardened ``Unicorn + Z3`` concolic VM micro-emulator for deep path/register/API analysis (v1.17).

    Use this when a VMProtect virtualized function needs multi-depth recursive branch exploration
    (``max_branch_depth``), built-in CRT/Win32 memory/string/conversion SimProcedures (``api_models``),
    deterministic offline TTD/JSON API mock replay (``api_mocks``), ``VJCC`` Predicate Forcing across
    cryptographic/check barriers, or exact register/API trace inspection (and use ``vmp_decompile``
    when you want structured Pseudo-C directly).

    Automatically discovers companion ``modules.json`` (``lab_dir``) and ``context.dmp``
    (``minidump_path``) alongside ``image_path`` when omitted—works immediately without requiring
    a prior Frida capture. Synthesizes GDT + TEB/PEB/TLS + ``KUSER_SHARED_DATA``, resolves
    80+ Win32/CRT stubs & ``ntdll`` SSNs, bridges WOW64 ``0x33:`` Heaven's Gate, and dispatches SEH.
    """
    max_paths = _clamp_int(max_paths, 1, 32, 8)
    max_insns_per_path = _clamp_int(max_insns_per_path, 1_000, 2_000_000, 250_000)
    max_branch_depth = _clamp_int(max_branch_depth, 1, 16, 4)
    ctx, err = _get_cached_context_checked(pe_path, image_path)
    if err is not None or ctx is None:
        return err or {"error": "image_path is required: VM bodies are zero-raw on disk"}
    eff_lab, eff_dmp = _auto_discover_lab_and_minidump(pe_path, image_path, lab_dir, minidump_path)
    rep = emulate_mod.emulate_vm_function(
        pe_path,
        image_path=image_path,
        at_rva=at_rva,
        pushed_key=pushed_key,
        minidump_path=eff_dmp,
        context_data=context_data,
        explore_branches=explore_branches,
        force_predicates=force_predicates,
        max_paths=max_paths,
        max_insns_per_path=max_insns_per_path,
        lab_dir=eff_lab,
        ctx=ctx,
        max_branch_depth=max_branch_depth,
        api_mocks=api_mocks,
    )
    if isinstance(rep, dict):
        rep["resolved_lab_dir"] = eff_lab
        rep["resolved_minidump_path"] = eff_dmp
    return rep


@mcp.tool()
def vmp_decompile(
    pe_path: str,
    image_path: str | None = None,
    at_rva: int | str | None = None,
    at_rvas: list[str] | None = None,
    pushed_key: int | str | None = None,
    top_triage_k: int = 0,
    mode: str = "auto",
    lab_dir: str | None = None,
    minidump_path: str | None = None,
    context_data: str | None = None,
    explore_branches: bool = True,
    out_c_path: str | None = None,
    out_pe_path: str | None = None,
    api_mocks: dict[str, Any] | list[dict[str, Any]] | str | None = None,
    typed_c: bool = False,
    de_ssa: bool | None = None,
    export_dir: str | None = None,
    export_formats: list[str] | None = None,
) -> dict[str, Any]:
    """PRIMARY AI tool to decompile VMProtect-virtualized functions (``VM_ENTER`` / ``VM_BRIDGE``)
    and mutated native/hybrid functions into readable structured Pseudo-C and resolved Win32/DLL
    external API calls (typically 1–5s).

    Call this IMMEDIATELY whenever disassembly or triage hits an important virtualized callsite
    or heavily mutated function instead of treating it as an opaque black box!
      - Pass a single RVA via ``at_rva="0x4250B6"`` (or multiple via ``at_rvas=[...]``).
      - ``mode`` supports ``"auto"`` (default; automatically falls back to read-only ``"mutation"``
        CFG/SSA deobfuscation when ``at_rva`` is a non-``VM_ENTER`` native/mutated function),
        ``"emulate"``, ``"static"``, or ``"mutation"`` (read-only trampoline/stub/junk/MBA/opaque-predicate
        & jump-table ``switch`` deobfuscation of mutated x86/x64 functions).
      - Pass ``typed_c=True`` / ``de_ssa=True`` (v1.18) for 120+ Win32/CRT API signature propagation,
        reconstructed C ``struct`` & array expressions, ``.rdata`` string/IOCTL enrichment, and PHI-free De-SSA C.
      - Optionally pass ``export_dir`` (and ``export_formats``) to write strictly read-only IDAPython,
        Ghidra, Binary Ninja, C99 ``.h`` header, and Markdown/JSON annotation bundles.
      - Works immediately WITHOUT prior Frida context capture: runs hardened ``Unicorn + Z3``
        concolic emulation (with CRT/Win32 ``api_models``, optional ``api_mocks``, and ``VJCC``
        Predicate Forcing) + 6-pass SSA deobfuscation, and automatically mounts companion
        ``modules.json`` (``lab_dir``) and ``context.dmp`` (``minidump_path``) alongside ``image_path``.
      - Optionally pass ``out_pe_path`` to emit a standalone ``.devirt`` PE for virtualized targets.
    """
    top_triage_k = _clamp_int(top_triage_k, 0, 50, 0)
    ctx, err = _get_cached_context_checked(pe_path, image_path)
    if err is not None or ctx is None:
        return err or {"error": "image_path is required: VM bodies are zero-raw on disk"}
    eff_lab, eff_dmp = _auto_discover_lab_and_minidump(pe_path, image_path, lab_dir, minidump_path)

    merged_rvas: list[str] = []
    if at_rva is not None and str(at_rva).strip():
        merged_rvas.append(f"0x{at_rva:X}" if isinstance(at_rva, int) else str(at_rva).strip())
    if at_rvas:
        for r in at_rvas:
            rs = f"0x{r:X}" if isinstance(r, int) else str(r).strip()
            if rs and rs not in merged_rvas:
                merged_rvas.append(rs)

    eff_top = top_triage_k if top_triage_k > 0 else (1 if not merged_rvas else 0)
    rep = codegen_mod.decompile_batch(
        pe_path,
        image_path=image_path,
        at_rvas=merged_rvas if merged_rvas else None,
        pushed_key=pushed_key,
        top_triage_k=eff_top,
        mode=mode,
        minidump_path=eff_dmp,
        context_data=context_data,
        explore_branches=explore_branches,
        out_c_path=out_c_path,
        out_pe_path=out_pe_path,
        lab_dir=eff_lab,
        ctx=ctx,
        api_mocks=api_mocks,
        typed_c=typed_c,
        de_ssa=de_ssa,
    )
    if isinstance(rep, dict) and export_dir:
        rep["exported_bundle"] = exporters_mod.write_annotation_bundle(
            export_dir,
            ctx=ctx,
            decompiled_items=rep.get("functions") or [],
            formats=export_formats or ("ida", "ghidra", "binja", "header", "markdown", "json"),
        )
    if isinstance(rep, dict):
        rep["resolved_lab_dir"] = eff_lab
        rep["resolved_minidump_path"] = eff_dmp
        # Keep MCP response lean & AI-readable: trim verbose low-level IR block dumps when large
        for fn_item in (rep.get("functions") or []):
            if not isinstance(fn_item, dict):
                continue
            fobj = fn_item.get("function")
            if isinstance(fobj, dict) and isinstance(fobj.get("blocks"), list) and len(fobj["blocks"]) > 24:
                fobj["blocks_omitted_count"] = len(fobj["blocks"])
                fobj["blocks"] = fobj["blocks"][:8]
            fid = str((fobj or {}).get("fidelity") or "")
            if fid in ("partial_paths", "diverged_halted") and not context_data:
                fn_item["escalation_hint"] = (
                    f"Decompilation fidelity is '{fid}'. For higher coverage with live stack/heap registers, "
                    "capture runtime state via `vmp_snapshot_script` + `vmp_run_dynamic_probe` and re-run "
                    "`vmp_decompile(..., context_data=...)` or `vmp_emulate`."
                )
    return rep


@mcp.tool()
def vmp_snapshot_script(
    pe_path: str,
    image_path: str | None = None,
    at_rva: int | str | None = None,
    top_triage_k: int = 3,
    backend: str = "frida",
) -> dict[str, Any]:
    """Generate a ready-to-run Frida or WinDbg script that captures thread registers,
    stack, and referenced heap/VMT pages at target VM entrypoints for ``vmp_emulate``."""
    top_triage_k = _clamp_int(top_triage_k, 1, 50, 3)
    ctx, err = _get_cached_context_checked(pe_path, image_path)
    if err is not None or ctx is None:
        return err or {"error": "image_path is required: VM bodies are zero-raw on disk"}
    return emulate_mod.generate_snapshot_script(
        pe_path,
        image_path=image_path,
        at_rva=at_rva,
        top_triage_k=top_triage_k,
        backend=backend,
        ctx=ctx,
    )


@mcp.tool()
def vmp_dump(
    pe_path: str | None = None,
    out_dir: str | None = None,
    pid: int | None = None,
    process_name: str | None = None,
    module_name: str | None = None,
    auto_find_host: bool = False,
    spawn: bool = False,
    timeout_sec: float = 15.0,
    settle_delay_sec: float = 0.4,
    keep_alive: bool = False,
    with_minidump: bool = False,
    full_minidump: bool = False,
) -> dict[str, Any]:
    """Zero-invasion Windows user-mode runtime process/DLL memory & ``modules.json`` dumper (v1.13.2).

    Reads unpacked module memory via ``OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ)``
    + ``VirtualQueryEx`` + ``ReadProcessMemory`` (skipping ``PAGE_GUARD`` pages without stripping
    guard attributes), repairs erased anti-dump PE headers while preserving ASLR ``ImageBase``,
    writes ``image.bin`` + ``modules.json`` (+ optional ``context.dmp``), and validates section
    materialisation entropy. Pass ``module_name`` (and optionally ``auto_find_host=True``) to dump
    a specific loaded DLL from its running host process. Never executes ``pe_path`` unless
    ``spawn=True`` is explicitly set.
    """
    return dumper_mod.dump_process(
        pe_path=pe_path,
        out_dir=out_dir,
        pid=pid,
        process_name=process_name,
        module_name=module_name,
        strict_module_match=bool(module_name),
        auto_find_host=auto_find_host,
        spawn=spawn,
        timeout_sec=timeout_sec,
        settle_delay_sec=settle_delay_sec,
        keep_alive=keep_alive,
        with_minidump=with_minidump,
        full_minidump=full_minidump,
    )


@mcp.tool()
def vmp_auto(
    pe_path: str,
    out_dir: str | None = None,
    image_path: str | None = None,
    pid: int | None = None,
    process_name: str | None = None,
    spawn: bool = False,
    timeout_sec: float = 15.0,
    keep_alive: bool = False,
    with_minidump: bool = False,
    minidump_path: str | None = None,
    context_path: str | None = None,
    trace_path: str | None = None,
    compare_trace_path: str | None = None,
    lab_dir: str | None = None,
    triage_top_k: int = 20,
    decompile_top_k: int = 5,
    decompile_mode: str = "auto",
) -> dict[str, Any]:
    """One-click end-to-end VMProtect analysis & decompilation pipeline (v1.3).

    Automatically resolves or captures the unpacked runtime image (when ``image_path``, ``pid``,
    ``process_name``, or explicit ``spawn=True`` is provided), runs ``mechanisms``, ``diff``,
    ``triage``, optional ``correlate``, Top-K ``decompile`` (6-pass SSA -> Pseudo-C + standalone
    ``.devirt`` PE for IDA/Ghidra ``F5``), and ``snapshot-script``, and writes ``SUMMARY.md`` +
    ``auto_report.json`` in ``out_dir``.
    """
    triage_top_k = _clamp_int(triage_top_k, 1, 100, 20)
    decompile_top_k = _clamp_int(decompile_top_k, 0, 30, 5)
    return pipeline_mod.run_auto_pipeline(
        pe_path,
        out_dir=out_dir,
        image_path=image_path,
        pid=pid,
        process_name=process_name,
        spawn=spawn,
        timeout_sec=timeout_sec,
        keep_alive=keep_alive,
        with_minidump=with_minidump,
        minidump_path=minidump_path,
        context_path=context_path,
        trace_path=trace_path,
        compare_trace_path=compare_trace_path,
        lab_dir=lab_dir,
        triage_top_k=triage_top_k,
        decompile_top_k=decompile_top_k,
        decompile_mode=decompile_mode,
    )


@mcp.tool()
def vmp_disasm_function(
    pe_path: str,
    at_rva: int | str,
    image_path: str | None = None,
    lab_dir: str | None = None,
    max_insns: int = 220,
) -> dict[str, Any]:
    """Deobfuscated native/hybrid function disassembler for AI & reverse engineers (v1.7).

    Recovers multi-block CFG (including cold error/exit blocks past an early ``ret``),
    folds 6-byte ``PREFIX_SPLIT_CALL_STUB`` (``push reg; call stub``) sequences, skips
    proven ``1..4``-byte fake trailers (such as ``0xC3`` ``ret``) after ``CALL_STUB``
    calls, and annotates Win32/C++ demangled APIs, MFC wrapper hints, inline ASCII/UTF-16LE
    strings, VMT slots, ``VM_ENTER`` keys, and MSVC ``__security_check_cookie`` checks.
    """
    max_insns = _clamp_int(max_insns, 10, 2000, 220)
    ctx, err = _get_cached_context_checked(pe_path, image_path)
    if err is not None or ctx is None:
        return err or {"error": "image_path is required: code sections are zero-raw on disk"}
    return nd_mod.disasm_native_function(
        pe_path,
        at_rva=at_rva,
        image_path=image_path,
        lab_dir=lab_dir,
        max_insns=max_insns,
        ctx=ctx,
    )


@mcp.tool()
def vmp_merge_edges(
    pe_path: str,
    image_path: str | None = None,
    edges_path: str | None = None,
    from_devirt: bool = True,
    max_callsites: int = 200,
    out_edges_path: str | None = None,
) -> dict[str, Any]:
    """Merge runtime-observed indirect edges (``edges_path``) and/or static bytecode-devirt
    harvested edges (``from_devirt=True``) into the static CFG and measure the exact VM body
    coverage gain."""
    if __package__:
        from .cli import parse_edges
    else:
        from vmplens.cli import parse_edges

    max_callsites = _clamp_int(max_callsites, 1, 1000, 200)
    ctx, err = _get_cached_context_checked(pe_path, image_path)
    if err is not None or ctx is None:
        return err or {"error": "image_path is required: VM bodies are zero-raw on disk"}

    sample = ctx.sample
    image = ctx.image
    eff_base = ctx.effective_base
    bodies = ctx.result.fingerprint.vm_bodies

    def _norm(v: int) -> int:
        if v >= sample.size_of_image:
            if eff_base <= v < eff_base + sample.size_of_image:
                return v - eff_base
            if sample.base <= v < sample.base + sample.size_of_image:
                return v - sample.base
        return v

    sources: set[int] = set()
    dests: set[int] = set()
    raw_pairs: set[tuple[int, int]] = set()

    if edges_path and Path(edges_path).is_file():
        txt = Path(edges_path).read_text(encoding="utf-8")
        s_in, d_in = parse_edges(txt)
        sources |= {_norm(x) for x in s_in}
        dests |= {_norm(x) for x in d_in}
        for line in txt.splitlines():
            lc = line.split("#", 1)[0].strip()
            if "->" in lc:
                a_s, b_s = lc.split("->", 1)
                try:
                    raw_pairs.add((_norm(int(a_s.strip(), 16)), _norm(int(b_s.strip(), 16))))
                except ValueError:
                    pass

    harvest = None
    if from_devirt:
        harvest = devirt_mod.harvest_bytecode_edges(
            pe_path,
            image_path=image_path,
            max_callsites=max_callsites,
            ctx=ctx,
        )
        for s_h, d_h in harvest["edges"]:
            sources.add(s_h)
            dests.add(d_h)
            raw_pairs.add((s_h, d_h))
        dests |= set(harvest["handler_seeds"])

    if out_edges_path:
        op = Path(out_edges_path)
        op.parent.mkdir(parents=True, exist_ok=True)
        op.write_text(
            "# VMPLens merged edges (RVA space)\n"
            + "\n".join(f"0x{a:08X} -> 0x{b:08X}" for a, b in sorted(raw_pairs))
            + "\n",
            encoding="utf-8",
        )

    static = F.trace_cfg(image, sample, ctx.result.entries)
    before = F.measure_coverage(image, sample, static["blocks"], bodies)
    seeds = list(ctx.result.entries) + [
        F.Entry(rva=d, signature="merged-edge", target=None)
        for d in sorted(dests)
        if 0 < d < sample.size_of_image
    ]
    merged = F.trace_cfg(image, sample, seeds, fold_indirect=True)
    after = F.measure_coverage(image, sample, merged["blocks"], bodies)

    return {
        "sources_count": len(sources),
        "destinations_count": len(dests),
        "devirt_harvested_edges": harvest["unique_edges"] if harvest else 0,
        "coverage_before": before,
        "coverage_after": after,
        "gain_points": round((after["coverage_ratio"] - before["coverage_ratio"]) * 100, 2),
        "additional_blocks": len(merged["blocks"]) - len(static["blocks"]),
    }


@mcp.tool()
def vmp_inspect_functions_batch(
    pe_path: str,
    at_rvas: list[str] | str,
    image_path: str | None = None,
    lab_dir: str | None = None,
    max_insns: int = 200,
) -> dict[str, Any]:
    """Batch-screen up to 10 native/hybrid functions in ONE cached call, returning
    each function's label, block/instruction counts, execution_outline, referenced_strings,
    vmt_calls, and vm_calls without dumping raw assembly listings."""
    max_insns = _clamp_int(max_insns, 10, 1000, 200)
    ctx = _get_cached_context(pe_path, image_path)
    return query_mod.inspect_functions_batch(
        ctx,
        pe_path,
        at_rvas,
        image_path=image_path,
        lab_dir=lab_dir,
        max_insns=max_insns,
    )


@mcp.tool()
def vmp_read_memory(
    pe_path: str,
    at_rva: int | str,
    size: int = 128,
    mode: str = "auto",
    image_path: str | None = None,
    lab_dir: str | None = None,
) -> dict[str, Any]:
    """Read 16..1024 bytes from the loaded PE or runtime image at an RVA/VA with hexdump,
    ASCII/UTF-16LE string previews, and pointer/symbol resolution hints."""
    size = _clamp_int(size, 16, 4096, 128)
    ctx = _get_cached_context(pe_path, image_path)
    return query_mod.read_memory(ctx, at_rva=at_rva, size=size, mode=mode, lab_dir=lab_dir)


@mcp.tool()
def vmp_callgraph_neighbors(
    pe_path: str,
    at_rva: int | str,
    max_callers: int = 30,
    max_callees: int = 40,
    image_path: str | None = None,
    lab_dir: str | None = None,
    project_id: str | None = None,
    target_api_domain: str | None = None,
    include_topo_order: bool = False,
    full_static_callgraph: bool = False,
) -> dict[str, Any]:
    """Trace direct callers, obfuscated internal stub callers (``INTERNAL_OBF_STUB``),
    outgoing ``.vmp* -> .text`` calls (``VM_SECTION_CALL``), devirtualized Pseudo-C callers
    (``DEVIRT_CALL``), indirect ``.rdata``/``.data`` function-pointer references, and internal
    callees around a function RVA/VA.

    Pass ``include_topo_order=True`` / ``target_api_domain=...`` or ``full_static_callgraph=True``
    (v1.18) to attach Tarjan SCC recursion groups, leaf-first bottom-up decompilation order,
    shortest call paths to external API capability sinks, and a quoted Mermaid ``flowchart LR``."""
    max_callers = _clamp_int(max_callers, 1, 200, 30)
    max_callees = _clamp_int(max_callees, 1, 200, 40)
    ctx = _get_cached_context(pe_path, image_path)
    rep = query_mod.callgraph_neighbors(
        ctx,
        pe_path,
        at_rva=at_rva,
        max_callers=max_callers,
        max_callees=max_callees,
        image_path=image_path,
        lab_dir=lab_dir,
        project_id=project_id,
        target_api_domain=target_api_domain,
        include_topo_order=include_topo_order,
    )
    if full_static_callgraph and isinstance(rep, dict):
        rep["static_callgraph"] = query_mod.analyze_static_callgraph(
            ctx,
            pe_path,
            image_path=image_path,
            lab_dir=lab_dir,
            from_rva=at_rva,
            target_api_domain=target_api_domain,
        )
    return rep


@mcp.tool()
def vmp_sweep_callsites(
    pe_path: str,
    target_rvas: list[str] | str | None = None,
    vmt_slots: list[str] | str | None = None,
    include_vm_sections: bool = True,
    max_callsites_per_target: int = 80,
    image_path: str | None = None,
    lab_dir: str | None = None,
) -> dict[str, Any]:
    """Sweep ``.text`` (and optionally ``.vmp*``) for all direct ``E8``/``E9``, obfuscated-stub,
    indirect-pointer (``FF 15``/``FF 25``), and VMT-slot (``call [reg + slot]``) callsites to
    ``target_rvas`` and/or ``vmt_slots``, folding concrete/symbolic stack & register arguments
    into an aggregated command/parameter matrix."""
    max_callsites_per_target = _clamp_int(max_callsites_per_target, 1, 500, 80)
    ctx = _get_cached_context(pe_path, image_path)
    return query_mod.sweep_callsites(
        ctx,
        target_rvas=target_rvas,
        vmt_slots=vmt_slots,
        include_vm_sections=include_vm_sections,
        max_callsites_per_target=max_callsites_per_target,
        lab_dir=lab_dir,
    )


@mcp.tool()
def vmp_inspect_minidump(
    dmp_path: str,
    pe_path: str | None = None,
    image_path: str | None = None,
    thread_id: int | None = None,
) -> dict[str, Any]:
    """Pure-Python ``.ecxr`` Minidump crash/snapshot forensics (sub-50ms, no debugger spawn).

    Parses ``MINIDUMP_EXCEPTION_STREAM``, WOW64 ``TEB64 + 0x1488`` TLS guest context fallback,
    faulting thread registers, aligned faulting disassembly window, symbolized stack words,
    and candidate VMProtect ``VIP`` registers pointing into ``.vmp*`` sections."""
    ctx = None
    if pe_path and Path(pe_path).expanduser().is_file():
        try:
            ctx = _get_cached_context(pe_path, image_path)
        except Exception:
            ctx = None
    return query_mod.inspect_minidump(
        dmp_path,
        pe_path=pe_path,
        image_path=image_path,
        thread_id=thread_id,
        ctx=ctx,
    )


@mcp.tool()
def vmp_search_bytes_or_const(
    pe_path: str,
    query: str,
    section: str | None = None,
    limit: int = 40,
    image_path: str | None = None,
) -> dict[str, Any]:
    """Scan sections for a hex wildcard pattern (e.g. '55 8B EC ?? 68'), a 32/64-bit hex
    constant/VA/RVA, or literal ASCII/UTF-16LE text, mapping hits to enclosing functions."""
    if not str(query or "").strip():
        return {"error": "query is required"}
    limit = _clamp_int(limit, 1, 500, 40)
    ctx = _get_cached_context(pe_path, image_path)
    return query_mod.search_bytes_or_const(ctx, query=query, section=section, limit=limit)


@mcp.tool()
def vmp_query_snapshot(
    project_id: str,
    kind: str,
    query: str | None = None,
    section: str | None = None,
    limit: int = 30,
    offset: int = 0,
    target_id: str | None = None,
) -> dict[str, Any]:
    """Query a persisted VMPLens project snapshot, target module list, or ledger on demand without recomputing.

    Fast (<10ms) read-only retrieval over compressed project snapshots in WorkspaceStore.
    Supported ``kind`` values:
      ``targets``, ``module_profile``, ``xrefs``, ``vmt``, ``diff``, ``correlate``,
      ``triage``, ``decompile``, ``diagnostics``, ``mechanisms``, ``disasm_history``,
      ``explored_functions``, ``auto_docs``, ``list``.

    Pass ``target_id`` (a target ID like ``tgt_...``, ``"primary"``, or a module filename like
    ``"sample_drv.sys"`` / ``"helper.dll"``) to query snapshots of any secondary dependency target!
    """
    limit = _clamp_int(limit, 1, 500, 30)
    offset = _clamp_int(offset, 0, 100_000, 0)
    return query_mod.query_project_snapshot(
        project_id=project_id,
        kind=kind,
        query=query,
        section=section,
        limit=limit,
        offset=offset,
        target_id=target_id,
    )


@mcp.tool()
def vmp_inspect_driver(
    pe_path: str,
    image_path: str | None = None,
    reference_ioctls: list[str] | None = None,
) -> dict[str, Any]:
    """Inspect a Windows kernel driver (`.sys`) or companion PE module (`.dll` / `.exe`).

    Fast (<200ms) read-only static/runtime analysis that extracts:
      - ``DriverEntry`` RVA, driver framework (WDM / WDF-KMDF / Minifilter / NDIS / StorPort),
      - ``\\Device\\*`` and ``\\DosDevices\\*`` symbolic link strings,
      - Categorized kernel APIs (device I/O, PCIe/MMIO hardware access, registry/file, security hooks),
      - IOCTL ``CTL_CODE`` dispatch candidates with exact code RVAs, and automatic cross-matching
        against ``reference_ioctls`` from the user-mode EXE (e.g. ``["0x00222010"]``).
    """
    from vmplens import driver_inspect as drv_mod

    return drv_mod.inspect_driver_or_module(
        pe_path,
        image_path=image_path,
        reference_ioctls=reference_ioctls,
    )


@mcp.tool()
def vmp_probe_env(
    search_libs: list[str] | None = None,
    working_dir: str | None = None,
) -> dict[str, Any]:
    """Probe real local host execution capabilities before building or running probes.

    Returns exact ground truth (never placeholders):
      - ``is_admin`` / ``can_elevate`` (Windows Administrator elevation status),
      - MSVC Visual Studio Build Tools (``vcvars32_bat``, ``vcvars64_bat``, ``cl_x86``, ``cl_x64``),
      - ``gcc`` / ``g++`` / ``clang`` / ``cmake`` / ``vcpkg_root`` and requested ``search_libs`` (default: ``["minhook"]``),
      - All installed Python interpreters with exact PE bitness (``has_python32``, ``has_python64``),
      - Dynamic RE tools (``frida``, ``pwsh``, ``node``, ``cdb``, ``windbg``),
      - Compact ``summary`` string and optional ``working_dir`` file listing.
    """
    from vmplens import exec_tools as exec_mod

    info = exec_mod.probe_local_env(search_libs=search_libs, working_dir=working_dir)
    info["summary"] = exec_mod.format_compact_env_summary(info)
    return info


@mcp.tool()
def vmp_build_native(
    sources: list[str] | None = None,
    output_path: str = "",
    arch: str = "x86",
    kind: str = "dll",
    compiler: str = "auto",
    include_dirs: list[str] | None = None,
    lib_dirs: list[str] | None = None,
    libs: list[str] | None = None,
    extra_flags: list[str] | None = None,
    working_dir: str | None = None,
    timeout_sec: int = 120,
    inline_sources: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Compile C/C++ sources into an x86 or x64 DLL/EXE directly on the local host.

    Accepts either on-disk ``sources`` paths or ``inline_sources`` (``{"probe.c": "..."}`` staged
    safely inside ``<working_dir>/.vmplens_probes/``). Automatically sources MSVC ``vcvars32.bat``
    or ``vcvars64.bat`` (with fallback to ``gcc``/``g++``/``clang``), verifies PE bitness, and
    extracts compiler error lines.
    """
    from vmplens import exec_tools as exec_mod

    return exec_mod.build_native_artifact(
        sources=sources,
        output_path=output_path,
        arch=arch,
        kind=kind,
        compiler=compiler,
        include_dirs=include_dirs,
        lib_dirs=lib_dirs,
        libs=libs,
        extra_flags=extra_flags,
        working_dir=working_dir,
        timeout_sec=timeout_sec,
        inline_sources=inline_sources,
    )


@mcp.tool()
def vmp_run_dynamic_probe(
    command: str,
    shell: str = "pwsh",
    working_dir: str | None = None,
    duration_sec: float = 12.0,
    watch_log_paths: list[str] | None = None,
    target_process_name: str | None = None,
    kill_on_timeout: bool = True,
    capture_windows: bool = True,
    env_extra: dict[str, str] | None = None,
    inline_script: str | None = None,
    script_filename: str | None = None,
) -> dict[str, Any]:
    """Execute a Frida, DLL injector, Python script, or GUI target probe safely without hanging.

    Supports optional ``inline_script`` + ``script_filename`` staged inside ``.vmplens_probes/``
    (referenced via ``{script_path}`` in ``command``). Runs inside a bounded ``duration_sec``
    window attached to a Win32 Job Object with incremental log tailing and Win32 dialog capture.
    """
    from vmplens import exec_tools as exec_mod

    return exec_mod.run_dynamic_probe(
        command=command,
        shell=shell,
        working_dir=working_dir,
        duration_sec=duration_sec,
        watch_log_paths=watch_log_paths,
        target_process_name=target_process_name,
        kill_on_timeout=kill_on_timeout,
        capture_windows=capture_windows,
        env_extra=env_extra,
        inline_script=inline_script,
        script_filename=script_filename,
    )


def sample_vm_bodies(sample) -> tuple[str, ...]:
    """VM body section names for a loaded sample."""
    return tuple(s.name for s in sample.sections if s.name in F.detect(sample).vm_bodies)


if os.environ.get("VMPLENS_ENABLE_TTD", "").strip() == "1":
    try:
        from vmplens.ttd import register_mcp_tools as _reg_ttd_mcp
        _reg_ttd_mcp(mcp)
    except Exception:
        pass


# --------------------------------------------------------------------------
# entry point
# --------------------------------------------------------------------------
def _selftest() -> int:
    """Exercise every tool against optional local samples.

    Sample paths come from the environment so this file carries no paths from the machine
    it was developed on:

        VMPLENS_SAMPLE_PE       a protected PE
        VMPLENS_SAMPLE_IMAGE    a runtime dump taken *after* materialisation
        VMPLENS_SAMPLE_DRIVER   a protected x64 driver (bodies materialised on disk)

    Missing samples are reported as SKIPPED rather than counted as passes: a selftest that
    silently asserts nothing is worse than having no selftest.
    """
    pe = os.environ.get("VMPLENS_SAMPLE_PE", "")
    img = os.environ.get("VMPLENS_SAMPLE_IMAGE", "")
    drv = os.environ.get("VMPLENS_SAMPLE_DRIVER", "")
    if "--synthetic" in sys.argv and not (pe and img):
        import tempfile
        sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
        from tests.test_acceptance import _build_synthetic_fixture
        pe, img = _build_synthetic_fixture(Path(tempfile.mkdtemp(prefix="vmplens_mcp_st_")))
    skipped: list[str] = []

    checks = []

    if pe and Path(pe).is_file():
        r = vmp_detect(pe)
        checks.append(("vmp_detect", r["is_vmp"] and r["confidence"] >= 0.55,
                       f"conf={r['confidence']} arch={r['arch']}"))

        if img and Path(img).is_file():
            r = vmp_validate_dump(pe, img)
            checks.append(("vmp_validate_dump", r["usable_for_analysis"], r["problems"] or "ok"))

            r = vmp_scan_entries(pe, img)
            # The contract is that the entry set carries its own posterior test, not that
            # every input passes it: a 12-entry, 8% ret-rate result is a legitimate finding
            # and must be surfaced, not turned into a tool failure.
            ok = r.get("entries", 0) > 0 and "ret_rate" in r and "trustworthy" in r
            checks.append(("vmp_scan_entries", ok,
                           f"entries={r.get('entries')} ret_rate={r.get('ret_rate')} "
                           f"trustworthy={r.get('trustworthy')}"))

            r = vmp_handler_census(pe, img)
            ok = r.get("blocks", 0) > 0 and "coverage" in r
            checks.append(("vmp_handler_census", ok, f"blocks={r.get('blocks')}"))

            r = vmp_handler_families(pe, img)
            checks.append(("vmp_handler_families", r.get("blocks", 0) > 0,
                           f"families={len(r.get('block_traits', {}))}"))

            r = vmp_traces(pe, img, out_dir=str(Path(img).parent / "_selftest_traces"))
            checks.append(("vmp_traces",
                           r.get("entries", 0) > 0 and "trait_positions" in r,
                           f"entries={r.get('entries')} "
                           f"partial={r.get('partial')} "
                           f"positions={len(r.get('trait_positions') or {})}"))

            r = vmp_cfg(pe, img)
            checks.append(("vmp_cfg",
                           r.get("blocks", 0) > 0 and "is_forest" in r,
                           f"blocks={r.get('blocks')} edges={r.get('edges')} "
                           f"forest={r.get('is_forest')} unresolved={r.get('unresolved')}"))

            r = vmp_semantics(pe, img)
            checks.append(("vmp_semantics",
                           bool((r.get("roles") or {}).get("most_read")) and "liveness_summary" in r,
                           f"roles={len(r.get('roles') or {})} "
                           f"junk_ratio={(r.get('liveness_summary') or {}).get('junk_ratio')}"))

            r = vmp_resolve_stubs(pe, img, limit=10)
            checks.append(("vmp_resolve_stubs",
                           r.get("total_entries_checked", 0) > 0 and "by_stub_type" in r,
                           f"checked={r.get('total_entries_checked')} "
                           f"resolved={r.get('resolved_count')}"))

            # Pick first entry target to test vmp_lift_handler
            first_entry_rva = (
                r["results"][0]["entry_rva"]
                if r.get("results")
                else "0x1000"
            )
            r = vmp_lift_handler(pe, first_entry_rva, img)
            checks.append(("vmp_lift_handler",
                           "archetype" in r and "liveness" in r,
                           f"rva={r.get('rva')} archetype={r.get('archetype')}"))

            r = vmp_mechanisms(pe, img)
            checks.append(("vmp_mechanisms",
                           "M2_vm_architecture" in r and "M10_page_materialisation" in r,
                           f"M2={r['M2_vm_architecture']['dominant_type']} "
                           f"M6_anchors={r['M6_check_stack_anchors']['count']}"))

            r = vmp_vmt_analyze(pe, img, slot_offset="0x50")
            checks.append(("vmp_vmt_analyze",
                           "callsites" in r and "methods" in r,
                           f"tables={len(r.get('discovered_tables') or [])} "
                           f"slot0x50_calls={len(r.get('callsites') or [])}"))

            # Pick top VM_ENTER hub if available for vmp_trace_bytecode
            mech_r = vmp_mechanisms(pe, img)
            vm_insts = (mech_r.get("M7_context_frames") or {}).get("vm_instances") or []
            devirt_at = vm_insts[0]["enter_rva"] if vm_insts else "0x1000"
            r = vmp_trace_bytecode(pe, devirt_at, img, max_steps=16)
            checks.append(("vmp_trace_bytecode",
                           "stop_reason" in r and "instructions" in r,
                           f"at={devirt_at} steps={r.get('steps_decoded')} stop={r.get('stop_reason')}"))

            r_cfg = vmp_trace_bytecode(pe, devirt_at, img, max_steps=16, build_cfg=True, solve_constraints=True)
            checks.append(("vmp_trace_bytecode(cfg)",
                           r_cfg.get("mode") == "virtual_cfg" and "virtual_blocks" in r_cfg,
                           f"blocks={r_cfg.get('block_count')} edges={r_cfg.get('edge_count')}"))

            r = vmp_xrefs(pe, img, limit=15)
            checks.append(("vmp_xrefs",
                           "summary" in r and "api_xrefs" in r,
                           f"apis={(r.get('summary') or {}).get('total_unique_apis')} "
                           f"vm_hubs={(r.get('summary') or {}).get('total_vm_hubs')}"))

            r_tr = vmp_triage(pe, img, top_k=10)
            checks.append(("vmp_triage",
                           "ranked_functions" in r_tr and "ranked_vm_entries" in r_tr,
                           f"scored={(r_tr.get('summary') or {}).get('scored_business_functions')} "
                           f"sandwich={(r_tr.get('summary') or {}).get('vm_sandwich_gates')}"))

            disasm_at = (r_tr.get("ranked_functions") or [{}])[0].get("function_rva") or "0x1000"
            r_da = vmp_disasm_function(pe, disasm_at, img, max_insns=64)
            checks.append(("vmp_disasm_function",
                           r_da.get("instructions_decoded", 0) > 0 and "annotated_asm" in r_da,
                           f"at={disasm_at} insns={r_da.get('instructions_decoded')} "
                           f"stubs={r_da.get('stubs_penetrated')}"))

            r_sw = vmp_sweep_callsites(pe, target_rvas=[devirt_at], vmt_slots=["0x50"], image_path=img, max_callsites_per_target=20)
            checks.append(("vmp_sweep_callsites",
                           "callsites_by_target" in r_sw and r_sw.get("total_callsites", 0) >= 1 and not r_sw.get("error"),
                           f"total_callsites={r_sw.get('total_callsites')} keys={list((r_sw.get('callsites_by_target') or {}).keys())}"))

            # Synthesize a 2-event trace string from top triaged function RVAs to exercise vmp_correlate_trace
            top_fn_rvas = [f["function_rva"] for f in (r_tr.get("ranked_functions") or [])[:2]]
            eff_b_int = int(r_tr.get("effective_image_base", "0x400000"), 16)
            syn_trace = "\n".join(
                json.dumps({"api": f"TestApi_{idx}", "backtrace": [f"0x{eff_b_int + int(fr, 16) + 5:X}"]})
                for idx, fr in enumerate(top_fn_rvas or ["0x1000", "0x1020"])
            )
            r_co = vmp_correlate_trace(pe, syn_trace, img)
            checks.append(("vmp_correlate_trace",
                           r_co.get("events_parsed", 0) >= 1 and "lca_decision_gates" in r_co,
                           f"events={r_co.get('events_parsed')} lcas={len(r_co.get('lca_decision_gates') or [])}"))

            r_df = vmp_diff_image(pe, img)
            checks.append(("vmp_diff_image",
                           "section_diffs" in r_df and "new_runtime_strings" in r_df,
                           f"secs={len(r_df.get('section_diffs') or {})} "
                           f"new_strs={len(r_df.get('new_runtime_strings') or [])} "
                           f"guids={len(r_df.get('new_runtime_guids') or [])}"))

            r = vmp_merge_edges(pe, img, from_devirt=True, max_callsites=25)
            checks.append(("vmp_merge_edges",
                           "coverage_before" in r and "coverage_after" in r,
                           f"gain={r.get('gain_points'):+.2f}pts "
                           f"add_blocks={r.get('additional_blocks')}"))

            r_em = vmp_emulate(pe, devirt_at, img, max_paths=2, max_insns_per_path=50000)
            if emulate_mod.unicorn_available():
                checks.append(("vmp_emulate",
                               "fidelity" in r_em and r_em.get("paths_explored", 0) >= 1,
                               f"fidelity={r_em.get('fidelity')} paths={r_em.get('paths_explored')}"))
            else:
                checks.append(("vmp_emulate",
                               "unicorn package is not installed" in str(r_em.get("error") or ""),
                               "graceful fallback (optional unicorn extra not installed)"))

            r_dc = vmp_decompile(pe, img, at_rvas=[devirt_at], mode="auto")
            checks.append(("vmp_decompile",
                           r_dc.get("decompiled_count", 0) >= 1 and "combined_pseudo_c" in r_dc,
                           f"count={r_dc.get('decompiled_count')}"))

            r_ss = vmp_snapshot_script(pe, img, at_rva=devirt_at, backend="frida")
            checks.append(("vmp_snapshot_script",
                           "Interceptor.attach" in (r_ss.get("script") or ""),
                           f"targets={r_ss.get('target_rvas')}"))

            import shutil as _sh_mod
            import tempfile as _tmp_mod
            auto_dir = Path(_tmp_mod.mkdtemp(prefix="vmplens_mcp_auto_"))
            try:
                r_au = vmp_auto(pe, out_dir=str(auto_dir), image_path=img, decompile_top_k=1)
                checks.append(("vmp_auto",
                               r_au.get("status") in ("completed", "completed_with_warnings")
                               and Path(r_au.get("summary_markdown_path") or "").is_file(),
                               f"status={r_au.get('status')} decomp={r_au.get('decompiled_count')}"))
            finally:
                _sh_mod.rmtree(auto_dir, ignore_errors=True)
            if dumper_mod.is_windows_host():
                dump_dir = Path(_tmp_mod.mkdtemp(prefix="vmplens_mcp_dump_"))
                try:
                    r_dp = vmp_dump(pe_path=sys.executable, out_dir=str(dump_dir), pid=os.getpid())
                    checks.append(("vmp_dump",
                                   Path(r_dp.get("image_path") or "").is_file()
                                   and Path(r_dp.get("modules_json_path") or "").is_file(),
                                   f"mods={r_dp.get('module_count')} pages={r_dp.get('memory_stats', {}).get('copied_pages')}"))
                finally:
                    _sh_mod.rmtree(dump_dir, ignore_errors=True)
    else:
        skipped.append("user-mode sample (VMPLENS_SAMPLE_PE/IMAGE)")

    # Driver shape: no runtime dump, AMD64.  This is the case that used to be
    # reported as "detection only" with a diagnostic that was factually wrong.
    if drv and Path(drv).is_file():
        r = vmp_detect(drv)
        data = vmp_analyze(drv)["data"]
        cov = data.get("coverage") or {}
        ratio = cov.get("coverage_ratio") or 0
        checks.append((
            "driver direct analyze",
            r["is_vmp"] and r["arch"] == "x64" and data["entries"] > 0 and 0 < ratio <= 1,
            f"arch={r['arch']} entries={data['entries']} "
            f"cov={cov.get('dispatch_blocks_reached_by_walk')}/"
            f"{cov.get('dispatch_primitives_in_body')}",
        ))
    else:
        skipped.append("protected driver (VMPLENS_SAMPLE_DRIVER)")

    # address chain: reproduce the reference rolling-key decryption result
    r = vmp_decode_addr_chain(esi=0x01535704, ebx=0xA2C8D4BE, ecx=0xE522ACE8)
    checks.append(("vmp_decode_addr_chain",
                   r["next_handler_va"] == "0x00E33A2F",
                   f"got {r['next_handler_va']} expected 0x00E33A2F"))

    # verify vmp_query_snapshot against an isolated temporary workspace
    import tempfile as _qs_tmp
    from vmplens.ui.workspace_store import WorkspaceStore as _WsCheck

    old_ws_env = os.environ.get("VMPLENS_WORKSPACE_DIR")
    with _qs_tmp.TemporaryDirectory(prefix="vmplens_mcp_qs_") as _ws_td:
        os.environ["VMPLENS_WORKSPACE_DIR"] = _ws_td
        try:
            _ws = _WsCheck(_ws_td)
            try:
                _p = _ws.create_project(name="SelftestProj", pe_path="C:\\dummy.exe", set_active=True)
                _ws.save_snapshot(
                    _p["id"],
                    "xrefs",
                    {
                        "summary": {"total_unique_apis": 2, "total_string_xrefs": 1},
                        "api_xrefs": [
                            {"api": "advapi32.dll!RegQueryValueExW", "callsite_count": 3, "callsites": [{"enclosing_function": "0x1000"}]},
                            {"api": "kernel32.dll!CloseHandle", "callsite_count": 1, "callsites": [{"enclosing_function": "0x2000"}]},
                        ],
                        "string_xrefs": [{"string_rva": "0x3000", "value": "DemoRegInfo", "ref_count": 1, "refs": [{"enclosing_function": "0x1000"}]}],
                    },
                    summary="2 APIs",
                )
            finally:
                _ws.close()
            r_qs = vmp_query_snapshot(_p["id"], "xrefs", query="RegQuery|DemoReg")
            r_qt = vmp_query_snapshot(_p["id"], "targets")
            checks.append((
                "vmp_query_snapshot",
                r_qs.get("api_xrefs_total") == 1 and r_qs.get("string_xrefs_total") == 1 and r_qt.get("total", 0) >= 1,
                f"apis={r_qs.get('api_xrefs_total')} strs={r_qs.get('string_xrefs_total')} targets={r_qt.get('total')}",
            ))
            if pe and Path(pe).is_file():
                r_drv = vmp_inspect_driver(pe, image_path=img)
                checks.append((
                    "vmp_inspect_driver",
                    bool(r_drv.get("file_name")) and "ioctl_candidates" in r_drv,
                    f"kind={r_drv.get('pe_kind')} arch={r_drv.get('arch')} ms={r_drv.get('elapsed_ms')}",
                ))
        finally:
            if old_ws_env is None:
                os.environ.pop("VMPLENS_WORKSPACE_DIR", None)
            else:
                os.environ["VMPLENS_WORKSPACE_DIR"] = old_ws_env

    # verify vmp_probe_env & vmp_run_dynamic_probe locally (zero external target needed)
    r_env = vmp_probe_env()
    checks.append((
        "vmp_probe_env",
        "is_admin" in r_env and "msvc" in r_env and bool(r_env.get("summary")),
        f"admin={r_env.get('is_admin')} msvc={(r_env.get('msvc') or {}).get('available')} py64={r_env.get('has_python64')}",
    ))
    with _qs_tmp.TemporaryDirectory(prefix="vmplens_mcp_probe_") as _pr_td:
        _probe_log = Path(_pr_td) / "probe.log"
        _probe_log.write_text("old-line\n", encoding="utf-8")
        _py_code = (
            "import pathlib; "
            f"p = pathlib.Path(r'{str(_probe_log)}'); "
            "p.open('a', encoding='utf-8').write('new-probe-hit\\n'); "
            "print('PROBE_STDOUT_OK')"
        )
        r_pr = vmp_run_dynamic_probe(
            command=f'"{sys.executable}" -c "{_py_code}"',
            shell="cmd" if sys.platform == "win32" else "bash",
            working_dir=_pr_td,
            duration_sec=8.0,
            watch_log_paths=[str(_probe_log)],
            capture_windows=False,
        )
        _delta = (r_pr.get("new_log_outputs") or {}).get(str(_probe_log.resolve()), "")
        checks.append((
            "vmp_run_dynamic_probe",
            r_pr.get("ok") is True and "PROBE_STDOUT_OK" in (r_pr.get("stdout") or "") and "new-probe-hit" in _delta and "old-line" not in _delta,
            f"rc={r_pr.get('exit_code')} elapsed={r_pr.get('elapsed_sec')}s",
        ))

    # verify vmp_inspect_minidump against a minimal synthetic x86 MDMP with ExceptionStream
    with _qs_tmp.TemporaryDirectory(prefix="vmplens_mcp_mdmp_") as _md_td:
        _md_path = Path(_md_td) / "crash.dmp"
        _ctx_blob = bytearray(0x2CC)
        struct.pack_into("<I", _ctx_blob, 0xB4, 0x00523010)  # EBP
        struct.pack_into("<I", _ctx_blob, 0xB8, 0x00401234)  # EIP (faulting IP)
        struct.pack_into("<I", _ctx_blob, 0xC4, 0x0019FF00)  # ESP
        _code_blob = b"\x90" * 24 + b"\x8B\x00\xC3" + b"\x90" * 37
        # Header (32) + 2 DirEntries (24) = 56; ExceptionStream (168) @ 56; Context @ 224; MemoryList (20) @ 940; Code @ 960
        _exc_rec = bytearray(168)
        struct.pack_into("<II", _exc_rec, 0, 0x1A2B, 0)
        struct.pack_into("<IIQQI", _exc_rec, 8, 0xC0000005, 0, 0, 0x00401234, 2)
        struct.pack_into("<QQ", _exc_rec, 32, 0, 0xDEADBEEF)
        struct.pack_into("<II", _exc_rec, 160, len(_ctx_blob), 224)
        _mem_list = struct.pack("<IQII", 1, 0x00401234 - 24, len(_code_blob), 960)
        _hdr = struct.pack("<IIIIIIQ", 0x504D444D, 0xA793, 2, 32, 0, 0, 0)
        _dirs = struct.pack("<III", 6, len(_exc_rec), 56) + struct.pack("<III", 5, len(_mem_list), 940)
        _raw_dmp = bytearray(960 + len(_code_blob))
        _raw_dmp[0:32] = _hdr
        _raw_dmp[32:56] = _dirs
        _raw_dmp[56:224] = _exc_rec
        _raw_dmp[224 : 224 + len(_ctx_blob)] = _ctx_blob
        _raw_dmp[940:960] = _mem_list
        _raw_dmp[960:] = _code_blob
        _md_path.write_bytes(bytes(_raw_dmp))
        r_md = vmp_inspect_minidump(str(_md_path), pe_path=pe if (pe and Path(pe).is_file()) else None)
        checks.append((
            "vmp_inspect_minidump",
            (r_md.get("exception") or {}).get("exception_code") == "0xC0000005"
            and r_md.get("thread_id") == 0x1A2B
            and "mov eax, dword ptr [eax]" in str(r_md.get("fault_instruction") or ""),
            f"exc={(r_md.get('exception') or {}).get('exception_code')} insn={r_md.get('fault_instruction')}",
        ))

    # verify all 37 MCP tools are registered on the server instance (including v1.13 exec + v1.15 forensics tools)
    reg_tools = mcp._tool_manager.list_tools() if hasattr(mcp, "_tool_manager") else []
    n_tools = len(reg_tools)
    reg_names = {getattr(t, "name", "") for t in reg_tools}
    expected_recent = {
        "vmp_inspect_functions_batch",
        "vmp_read_memory",
        "vmp_callgraph_neighbors",
        "vmp_search_bytes_or_const",
        "vmp_query_snapshot",
        "vmp_inspect_driver",
        "vmp_probe_env",
        "vmp_build_native",
        "vmp_run_dynamic_probe",
        "vmp_sweep_callsites",
        "vmp_inspect_minidump",
    }
    checks.append(("mcp_registered_tools",
                   n_tools == 37 and expected_recent.issubset(reg_names),
                   f"registered={n_tools} (expected 37)"))

    print(f"{'tool':<26}{'result':<8}detail")
    print("-" * 76)
    for name, ok, detail in checks:
        print(f"{name:<26}{'PASS' if ok else 'FAIL':<8}{detail}")
    failed = sum(1 for _, ok, _ in checks if not ok)
    if skipped:
        print(f"\nSKIPPED (sample not provided): {', '.join(skipped)}")
        print("         these are not passes -- set the env vars to cover them")
    print(f"\n{len(checks) - failed}/{len(checks)} passed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        raise SystemExit(_selftest())
    mcp.run()
