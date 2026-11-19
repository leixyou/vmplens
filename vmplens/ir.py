"""Turn the reachable handler subgraph into a linear IR plus aggregate statistics.

The unit is the *cluster* (a distinct handler shape), not the block: one binary produced
3,617 distinct shapes across 1,392 entries, so most handlers are re-used and a line per
shape with a member count is both smaller and more informative than a per-block listing.

Everything produced here is a description of what the walk reached.  ``coverage`` travels
with the output for that reason: on the reference sample the walk reaches 36% of the
dispatch sites, so the listing is a sample of the handler layer, not a census of it.
"""
from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

from . import core
from . import semantics

IMM = re.compile(r"-?0x[0-9a-fA-F]+|-?\d+")

VOCABULARY = {
    "ENTRY": "nop; jmp",
    "TERM": "ret / retn",
    "DISPATCH": "xchg [esp], reg; jmp",
    "VIP_INC": "lea reg, [reg + 1]",
    "ADDR_ARITH": "lea reg, [reg + imm]",
    "PUSH_JMP": "push reg; jmp",
    "PUSH_RET": "push reg; ret",
    "RETADDR_PATCH": "push reg ... [esp+4] read/write",
    "VSTACK": "virtual stack bookkeeping",
    "RETADDR_READ": "capture the native return address (chain head)",
    "RETADDR_WRITE": "write a modified return address back (chain middle)",
    "RETADDR_PATCH": "legacy combined retaddr value",
    "VLOAD": "mov reg, [reg + disp]; jmp",
    "VPUSH_IMM": "mov reg, imm; jmp",
    "ALU": "arithmetic",
    "CMP": "comparison",
    "FLAGS": "flags materialisation",
    "JCC": "conditional branch",
    "JUNK": "filler",
    "UNKNOWN": "not yet classified",
}


def _immediates(block, skip_control: bool = True) -> list[str]:
    """Immediates that carry data rather than control flow.

    The trailing ``jmp 0x...`` of a handler is a transfer, not an operand.  Counting it
    made jump targets look like VIP step keys (0x4DA614 and 0x522326 appeared as if they
    were arithmetic constants), so control transfers are excluded here and reported via
    ``successor`` instead.
    """
    out = []
    for ins in block.insns:
        if skip_control and (ins.mn == "jmp" or ins.mn.startswith("j") or ins.mn == "call"):
            continue
        out.extend(IMM.findall(ins.ops or ""))
    return out


def _successor(block) -> str:
    for ins in reversed(block.insns):
        if ins.mn == "jmp":
            m = re.search(r"0x[0-9a-f]+", ins.ops or "")
            return m.group(0) if m else f"indirect:{ins.ops}"
        if ins.mn == "ret":
            return "ret"
        if ins.mn.startswith("j"):
            return f"cond:{ins.ops}"
    return block.end_reason or "?"


def _render(trait: str, block, reason: str) -> str:
    if trait == "ENTRY":
        return "ENTRY"
    if trait == "TERM":
        return "HALT"
    if trait == "DISPATCH":
        reg = ""
        for ins in block.insns:
            if ins.mn == "xchg":
                m = re.search(r"\[esp\],\s*(\w+)", ins.ops or "")
                if m:
                    reg = m.group(1)
                    break
        return f"DISPATCH via {reg}" if reg else "DISPATCH"
    if trait == "VIP_INC":
        return f"VIP += {reason}" if reason else "VIP +="
    if trait == "ADDR_ARITH":
        return f"ADDR {reason}" if reason else "ADDR"
    if trait == "PUSH_JMP":
        return f"PUSH {reason.replace('push ', '')}" if reason else "PUSH"
    if trait == "PUSH_RET":
        return f"RET {reason}"
    if trait == "RETADDR_READ":
        return "RETADDR read"
    if trait == "RETADDR_WRITE":
        return "RETADDR write"
    if trait == "RETADDR_PATCH":
        return "VPOP return address"
    if trait == "VSTACK":
        return "VSTACK adjust"
    if trait == "VLOAD":
        return "VLOAD operand"
    if trait == "VPUSH_IMM":
        return "VPUSH constant"
    if trait == "ALU":
        return "ALU"
    if trait == "CMP":
        return "CMP"
    if trait == "FLAGS":
        return "FLAGS materialise"
    if trait == "JCC":
        return "JCC"
    if trait == "JUNK":
        return "NOP"
    return "?"


def emit_ir(
    pe_path: str | Path,
    image_path: str | Path | None,
    out_dir: str | Path,
    verbose: bool = False,
) -> dict[str, Any]:
    """Emit ``ir_listing.txt`` and ``ir_stats.json``; return the statistics dict."""
    pe_path = Path(pe_path)
    img_path = Path(image_path) if image_path is not None else None
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    result = core.analyze(pe_path, img_path, verbose=verbose)
    coverage = result.coverage or {}

    traits: Counter = Counter()
    archetypes: Counter = Counter()
    vip_deltas: Counter = Counter()
    dispatch_regs: Counter = Counter()
    push_regs: Counter = Counter()
    successor_kinds: Counter = Counter()
    lines: list[dict] = []

    for c in result.clusters:
        trait = getattr(c.trait, "name", str(c.trait))
        traits[trait] += 1
        rep = c.representative
        succ = _successor(rep)
        lift = semantics.lift_handler_blocks(rep, sample=result.sample, start_rva=rep.entry)
        archetypes[lift.archetype] += 1

        if trait == "ADDR_ARITH":
            for imm in _immediates(rep):
                vip_deltas[imm] += len(c.members)
        if trait == "DISPATCH":
            for ins in rep.insns:
                if ins.mn == "xchg":
                    m = re.search(r"\[esp\],\s*(\w+)", ins.ops or "")
                    if m:
                        dispatch_regs[m.group(1)] += len(c.members)
                        break
        if trait == "PUSH_JMP":
            m = re.match(r"push\s+(\w+)", c.reason or "")
            if m:
                push_regs[m.group(1)] += len(c.members)
        successor_kinds[succ.split(":")[0] if ":" in succ else "direct"] += 1

        lines.append({
            "addr": f"0x{rep.entry:X}",
            "trait": trait,
            "ir": _render(trait, rep, c.reason or ""),
            "members": len(c.members),
            "succ": succ,
        })

    lines.sort(key=lambda x: -x["members"])

    listing = out_dir / "ir_listing.txt"
    with listing.open("w", encoding="utf-8") as fh:
        fh.write("# VMPLens IR over the reachable handler subgraph\n")
        fh.write(f"# clusters={len(lines)} coverage={coverage.get('coverage_ratio')}\n")
        fh.write("# NOTE: coverage < 1 means this describes the reachable part only.\n")
        fh.write(f"# {'addr':<10} {'members':>7}  {'trait':<14} ir / successor\n")
        for ln in lines:
            fh.write(f"{ln['addr']:<10} {ln['members']:>7}  {ln['trait']:<14} "
                     f"{ln['ir']:<28} -> {ln['succ']}\n")

    stats = {
        "clusters": len(lines),
        "coverage": coverage,
        "traits": dict(traits),
        "handler_archetypes": dict(archetypes),
        "top_vip_deltas": vip_deltas.most_common(12),
        "dispatch_registers": dispatch_regs.most_common(8),
        "push_registers": push_regs.most_common(8),
        "successor_kinds": dict(successor_kinds),
        "vocabulary": VOCABULARY,
    }
    (out_dir / "ir_stats.json").write_text(json.dumps(stats, indent=2), encoding="utf-8")
    stats["listing_path"] = str(listing)
    stats["stats_path"] = str(out_dir / "ir_stats.json")
    return stats
