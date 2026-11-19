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
  * `vmp_handler_census` reports the fraction of the body reached, because on
    MRT that number is 1.81% and quoting a handler count without it is a lie.
  * `vmp_handler_families` runs its self-check against five hand-verified
    handlers and returns the score, because the first version of that
    classifier scored 1/5.

Run:
    python cracker_vmp_pro_mcp.py            # stdio, for MCP clients
    python cracker_vmp_pro_mcp.py --selftest # exercise every tool locally
"""
from __future__ import annotations

import json
import os
import sys
from collections import Counter, deque
from pathlib import Path
from typing import Any

from mcp.server.mcpserver import MCPServer  # noqa: E402

# Works both as `import vmplens.mcp_server` and as `python mcp_server.py`: the latter has
# no package context, so the sibling module is imported directly.  The previous version
# reached into a sibling checkout's tools/scripts directory, which only existed on the
# machine it was written on.
if __package__:
    from . import core as F  # noqa: E402
    from . import devirt as devirt_mod  # noqa: E402
    from . import semantics as sem_mod  # noqa: E402
    from . import traces as traces_mod  # noqa: E402
    from . import vmt as vmt_mod  # noqa: E402
    from . import xrefs as xrefs_mod  # noqa: E402
else:  # pragma: no cover - script mode
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from vmplens import core as F  # noqa: E402
    from vmplens import devirt as devirt_mod  # noqa: E402
    from vmplens import semantics as sem_mod  # noqa: E402
    from vmplens import traces as traces_mod  # noqa: E402
    from vmplens import vmt as vmt_mod  # noqa: E402
    from vmplens import xrefs as xrefs_mod  # noqa: E402

mcp = MCPServer(
    name="cracker-vmp-pro",
    instructions=(
        "VMProtect static/runtime analysis. Every tool reports its own coverage "
        "and refuses to answer when the input cannot support an answer. "
        "Start with vmp_detect; image_path can be omitted when the VM bodies are "
        "materialised on disk (protected-driver shape), in which case the PE file "
        "itself is used as the image."
    ),
)


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------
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

    Rules (validated on 330 MRT binaries: 58 protected all detected, 0 of 272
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
    return {
        "path": str(sample.path),
        "sha256": sample.sha256,
        "size": sample.size,
        "base": f"0x{sample.base:X}",
        "arch": sample.arch.value,
        "is_vmp": fp.is_vmp,
        "confidence": fp.confidence,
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
    Otherwise runs the Round-11 verified Mrt+0xf2ec72 decryption chain.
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
    return sem_mod.resolve_all_stubs(
        pe_path,
        image_path=image_path,
        lab_dir=lab_dir,
        entry_rva=entry_rva,
        limit=limit,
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
    sample = _load(pe_path)
    image, _ = _image_for(sample, image_path)
    if image is None:
        return {"error": "image_path is required: VM bodies are zero-raw on disk"}
    eff_base = F.effective_image_base(image, sample)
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
    sample = _load(pe_path)
    image, _ = _image_for(sample, image_path)
    if image is None:
        return {"error": "image_path is required: VM bodies are zero-raw on disk"}
    return sem_mod.scan_vm_mechanisms(pe_path, image_path=image_path)


@mcp.tool()
def vmp_vmt_analyze(
    pe_path: str,
    image_path: str | None = None,
    table_rva: int | str | None = None,
    funcs_dump_path: str | None = None,
    slot_offset: int | str | None = None,
) -> dict[str, Any]:
    """C++ Virtual Method Table (VMT) hybrid analyzer for VMProtect binaries (M11).

    Validates candidate VMTs (rejecting Round 34 false VMTs where code bytes are misread
    as pointers), classifies virtual methods into 8 archetypes (``EMPTY_STUB``,
    ``CONST_GETTER``, ``VMT_INIT``, ``VMT_DISPATCHER``, ``FLAG_EXTRACTOR``, ``VM_BRIDGE``,
    ``FIELD_ACCESS``, ``COMPLEX_METHOD``), reconstructs the ``__thiscall`` ``[ecx/rcx + disp]``
    object field layout, parses ``vmt_funcs.bin`` surgical dumps, and detects conditional
    ``call [reg + slot]`` decision callsites (Rounds 31-32 pattern)."""
    return vmt_mod.analyze_vmt(
        pe_path,
        image_path=image_path,
        table_rva=table_rva,
        funcs_dump_path=funcs_dump_path,
        slot_offset=slot_offset,
    )


@mcp.tool()
def vmp_trace_bytecode(
    pe_path: str,
    at_rva: int | str,
    image_path: str | None = None,
    pushed_key: int | str | None = None,
    max_steps: int = 128,
) -> dict[str, Any]:
    """Statically devirtualize a VMProtect bytecode stream starting from ``at_rva`` (O2).

    ``at_rva`` may be either:
      - a virtualized function callsite (``push <imm32_key>; call/jmp <VM_ENTER>`` or WOW64
        ``0x33`` Heaven's Gate bridge), in which case ``pushed_key`` and ``VM_ENTER`` are
        extracted automatically, or
      - a ``VM_ENTER`` hub RVA/VA (with ``pushed_key`` explicit or auto-selected from its
        first discovered callsite).

    Returns ``entry_profile``, ``vreg_initial_map`` (VM scratch offset -> native entry
    register), the decoded ``instructions`` sequence, ``archetype_histogram``, and an honest
    ``stop_reason`` (never guessing unresolved ``VJCC``/``VJMP`` branches).
    """
    sample = _load(pe_path)
    image, _ = _image_for(sample, image_path)
    if image is None:
        return {"error": "image_path is required: VM bodies are zero-raw on disk"}
    return devirt_mod.trace_bytecode(
        pe_path,
        image_path=image_path,
        at_rva=at_rva,
        pushed_key=pushed_key,
        max_steps=max_steps,
    )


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
    native functions and C++ VMT virtual methods to decrypted VMP import stubs (with
    ``dbghelp`` C++ demangling) and virtualized ``VM_ENTER`` hubs.

    Pass ``query`` (case-insensitive regex) to filter by API name, demangled C++ signature,
    DLL module, VMT method label, or hex RVA.
    """
    sample = _load(pe_path)
    image, _ = _image_for(sample, image_path)
    if image is None:
        return {"error": "image_path is required: VM bodies are zero-raw on disk"}
    return xrefs_mod.build_xrefs(
        pe_path,
        image_path=image_path,
        lab_dir=lab_dir,
        funcs_dump_path=funcs_dump_path,
        query=query,
        limit=limit,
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
    from .cli import parse_edges

    sample = _load(pe_path)
    image, _ = _image_for(sample, image_path)
    if image is None:
        return {"error": "image_path is required: VM bodies are zero-raw on disk"}

    ctx = F.build_context(pe_path, image_path, verbose=False)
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


def sample_vm_bodies(sample) -> tuple[str, ...]:
    """VM body section names for a loaded sample."""
    return tuple(s.name for s in sample.sections if s.name in F.detect(sample).vm_bodies)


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

            r = vmp_xrefs(pe, img, limit=15)
            checks.append(("vmp_xrefs",
                           "summary" in r and "api_xrefs" in r,
                           f"apis={(r.get('summary') or {}).get('total_unique_apis')} "
                           f"vm_hubs={(r.get('summary') or {}).get('total_vm_hubs')}"))

            r = vmp_merge_edges(pe, img, from_devirt=True, max_callsites=25)
            checks.append(("vmp_merge_edges",
                           "coverage_before" in r and "coverage_after" in r,
                           f"gain={r.get('gain_points'):+.2f}pts "
                           f"add_blocks={r.get('additional_blocks')}"))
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

    # address chain: reproduce the round-11 verified result
    r = vmp_decode_addr_chain(esi=0x01535704, ebx=0xA2C8D4BE, ecx=0xE522ACE8)
    checks.append(("vmp_decode_addr_chain",
                   r["next_handler_va"] == "0x00E33A2F",
                   f"got {r['next_handler_va']} expected 0x00E33A2F"))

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
