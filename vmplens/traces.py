"""Per-entry handler traces: how the shapes compose, not just which shapes exist.

``ir.py`` answers "what handler shapes are there".  This answers the next question: for
each entry, in what order do they occur?  That is the first step from a shape inventory
toward program structure.

Two products:

``ir_traces.txt``
    one line per entry: the ordered trait sequence its chain walks, plus how the chain
    ended.  A chain that stops at ``DISPATCH`` or a conditional branch is marked, so a
    partial trace is never mistaken for a complete one.

``ir_traces_stats.json``
    plus two aggregates that carry actual meaning:

    * **n-grams** -- which trait pairs/triples recur.  A VM instruction usually appears as
      a fixed micro-sequence (advance the pointer, fetch the operand, compute, dispatch),
      so the frequent n-grams are candidate instruction templates.
    * **VIP key binding** -- for every address-arithmetic handler, which traits follow it.
      The step keys were extracted earlier but never tied to anything; this says what a
      key advances *toward*.
"""
from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from . import core

IMM = re.compile(r"0x[0-9a-fA-F]+")


def _trait_map(clusters) -> dict[int, str]:
    """address -> trait name, for every block the clusters saw."""
    out: dict[int, str] = {}
    for c in clusters:
        name = getattr(c.trait, "name", str(c.trait))
        out[c.representative.entry] = name
        for m in c.members:
            out.setdefault(m, name)
    return out


def _sequence(chain, traits: dict[int, str]) -> list[str]:
    seq = []
    for va in chain.path:
        name = traits.get(va)
        if name is None:
            continue
        if seq and seq[-1] == name:
            continue          # collapse runs of the same shape
        seq.append(name)
    return seq


def _vip_keys(clusters) -> dict[int, str]:
    """address-arithmetic block -> its step constant, read from the instruction itself."""
    out: dict[int, str] = {}
    for c in clusters:
        if getattr(c.trait, "name", "") != "ADDR_ARITH":
            continue
        for ins in c.representative.insns:
            if ins.mn in ("lea", "add"):
                imms = IMM.findall(ins.ops or "")
                if imms:
                    out[c.representative.entry] = imms[-1]
                    break
    return out


def emit_traces(
    pe_path: str | Path,
    image_path: str | Path | None,
    out_dir: str | Path,
    verbose: bool = False,
) -> dict[str, Any]:
    pe_path = Path(pe_path)
    img_path = Path(image_path) if image_path is not None else None
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    result = core.analyze(pe_path, img_path, verbose=verbose)
    traits = _trait_map(result.clusters)
    vip = _vip_keys(result.clusters)
    coverage = result.coverage or {}

    traces = []
    for ch in result.chains:
        seq = _sequence(ch, traits)
        if not seq:
            continue
        traces.append({
            "entry": f"0x{ch.entry:X}",
            "seq": seq,
            "end": ch.end_reason,
            "complete": ch.end_reason in ("ret",),
        })

    listing = out_dir / "ir_traces.txt"
    with listing.open("w", encoding="utf-8") as fh:
        fh.write("# VMPLens handler traces per entry\n")
        fh.write(f"# entries={len(traces)} coverage={coverage.get('coverage_ratio')}\n")
        fh.write("# 'partial' = the chain stopped at a dispatch or branch, not a return\n")
        for t in traces:
            flag = "" if t["complete"] else f"  [partial: {t['end']}]"
            fh.write(f"{t['entry']:<12} {' > '.join(t['seq'])}{flag}\n")

    # ---- aggregates -------------------------------------------------------
    bigrams = Counter()
    trigrams = Counter()
    for t in traces:
        s = t["seq"]
        for i in range(len(s) - 1):
            bigrams[(s[i], s[i + 1])] += 1
        for i in range(len(s) - 2):
            trigrams[tuple(s[i:i + 3])] += 1

    # Where each trait occurs inside a chain (head / middle / tail).
    #
    # This is what made two separate findings possible without ad-hoc scripts: RETADDR_*
    # split into read-at-head and write-in-middle, and VPOP turned out to be a chain
    # prologue (71 of 72 sit immediately after ENTRY) rather than a mid-chain return.
    # Keeping it in the product means the next such question is answered by the tool.
    position: dict[str, Counter] = defaultdict(Counter)
    for t in traces:
        seq = t["seq"]
        for i, name in enumerate(seq):
            if i == 0 or name == "ENTRY":
                continue
            slot = "head" if i == 1 else ("tail" if i == len(seq) - 1 else "middle")
            position[name][slot] += 1

    # VIP key -> traits that follow it in the same chain
    key_followers: dict[str, Counter] = defaultdict(Counter)
    for ch in result.chains:
        seq_addrs = list(ch.path)
        for i, va in enumerate(seq_addrs):
            k = vip.get(va)
            if not k:
                continue
            for follow in seq_addrs[i + 1:i + 3]:
                name = traits.get(follow)
                if name:
                    key_followers[k][name] += 1

    stats = {
        "entries": len(traces),
        "complete": sum(1 for t in traces if t["complete"]),
        "partial": sum(1 for t in traces if not t["complete"]),
        "coverage": coverage,
        "length_histogram": dict(sorted(Counter(len(t["seq"]) for t in traces).items())),
        "top_traces": [
            {"seq": list(seq), "count": n}
            for seq, n in Counter(tuple(t["seq"]) for t in traces).most_common(10)
        ],
        "top_bigrams": [{"a": a, "b": b, "count": n} for (a, b), n in bigrams.most_common(15)],
        "top_trigrams": [
            {"seq": list(s), "count": n} for s, n in trigrams.most_common(12)
        ],
        "trait_positions": {t: dict(c) for t, c in position.items()},
        "vip_key_followers": {
            k: dict(v.most_common(6)) for k, v in sorted(
                key_followers.items(), key=lambda kv: -sum(kv[1].values())
            )[:12]
        },
        "listing_path": str(listing),
    }
    (out_dir / "ir_traces_stats.json").write_text(
        json.dumps(stats, indent=2), encoding="utf-8")
    stats["stats_path"] = str(out_dir / "ir_traces_stats.json")
    return stats
