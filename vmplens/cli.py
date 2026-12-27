"""VMPLens command line front end.

    python -m vmplens detect   PE
    python -m vmplens entries  PE --image IMG
    python -m vmplens census   PE --image IMG
    python -m vmplens ir       PE --image IMG --out DIR
    python -m vmplens vjcc     PE --image IMG

``--image`` is a runtime dump.  It is required for everything except ``detect`` because
the protected sections are all zeros on disk: analysing the file alone can report that a
binary is packed but cannot describe its handlers.  ``vmp_validate_dump``-style checks run
first, so a dump taken before the packer's loader ran is reported as unusable instead of
being analysed into a confident zero.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

from . import __version__, core, ir


def _load(pe: str, image: str | None):
    result = core.analyze(Path(pe), Path(image) if image else None, verbose=False)
    return result


def _print_coverage(cov: dict) -> None:
    if not cov:
        print("coverage: (not measured)")
        return
    print(f"coverage: {cov.get('coverage_ratio')} of dispatch sites "
          f"({cov.get('dispatch_blocks_reached_by_walk')}"
          f"/{cov.get('dispatch_primitives_in_body')})")
    if cov.get("coverage_ratio", 1.0) < 1.0:
        print("          handler counts below describe the reachable part only")


def cmd_detect(args) -> int:
    from . import profiles as _profiles

    r = _load(args.pe, args.image)
    fp = r.fingerprint
    prof, prof_ev = _profiles.classify_vmp_version(r.sample)
    print(f"file        : {args.pe}")
    print(f"is_vmp      : {fp.is_vmp}   confidence {fp.confidence:.2f}")
    print(f"vmp profile : {prof.generation.value} ({prof.display_name})")
    print(f"vm bodies   : {', '.join(fp.vm_bodies) if fp.vm_bodies else '(none)'}")
    if fp.signals:
        print("signals     :")
        for s in fp.signals:
            print(f"   {s}")
    if getattr(args, "out", None):
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        payload = r.to_dict()
        payload["vmp_profile"] = prof.to_dict()
        payload["vmp_profile_evidence"] = prof_ev
        out_p.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(f"\nwrote {out_p}")
    return 0


def cmd_entries(args) -> int:
    r = _load(args.pe, args.image)
    print(f"entries: {len(r.entries)}")
    for e in r.entries[: args.limit]:
        tgt = f"0x{e.target:X}" if e.target else "-"
        print(f"   0x{e.rva:08X}  {e.signature:<16} -> {tgt}")
    if len(r.entries) > args.limit:
        print(f"   ... {len(r.entries) - args.limit} more")
    return 0


def cmd_census(args) -> int:
    r = _load(args.pe, args.image)
    traits = Counter(getattr(c.trait, "name", str(c.trait)) for c in r.clusters)
    compounds = [c for c in r.clusters if "compound" in (c.reason or "")]
    print(f"clusters    : {len(r.clusters)}  (distinct handler shapes)")
    print(f"chains      : {len(r.chains)}")
    if compounds:
        share = 100 * len(compounds) / max(1, len(r.clusters))
        print(f"compounds   : {len(compounds)} ({share:.1f}%) "
              f"-- blocks doing two or three operations, labelled by dominant component")
    _print_coverage(r.coverage or {})
    print("\ntraits:")
    for t, n in traits.most_common():
        print(f"   {t:<14} {n}")
    regs = r.registers
    if regs:
        print(f"\nVIP candidates : {regs.vip}")
        print(f"VSP candidates : {regs.vsp}")
        print(f"indirect       : {regs.indirect}")
    return 0


def cmd_ir(args) -> int:
    stats = ir.emit_ir(args.pe, args.image, args.out, verbose=False)
    print(f"clusters={stats['clusters']}  coverage={stats['coverage'].get('coverage_ratio')}")
    print(f"listing: {stats['listing_path']}")
    print(f"stats  : {stats['stats_path']}")
    print("\ntop traits:")
    for t, n in sorted(stats["traits"].items(), key=lambda kv: -kv[1])[:8]:
        print(f"   {t:<14} {n}")
    deltas = stats.get("top_vip_deltas") or []
    if deltas:
        print("\ntop VIP deltas (weighted by members):")
        for d, n in deltas[:8]:
            print(f"   {d:<14} x{n}")
    return 0


def cmd_traces(args) -> int:
    from . import traces as traces_mod

    stats = traces_mod.emit_traces(args.pe, args.image, args.out, verbose=False)
    print(f"entries={stats['entries']}  complete={stats['complete']} "
          f"partial={stats['partial']}")
    print(f"coverage={stats['coverage'].get('coverage_ratio')}")
    print(f"listing: {stats['listing_path']}")
    print(f"stats  : {stats['stats_path']}")
    print("\nlength histogram:", stats["length_histogram"])
    print("\nmost common traces:")
    for t in stats["top_traces"][:5]:
        print(f"   x{t['count']:<5} {' > '.join(t['seq'])}")
    print("\nmost common transitions:")
    for b in stats["top_bigrams"][:8]:
        print(f"   {b['a']:<16} > {b['b']:<16} x{b['count']}")
    return 0


def cmd_cfg(args) -> int:
    from pathlib import Path as _P

    r = _load(args.pe, args.image)
    image = core.resolve_image(r.sample, args.image)
    cfg = core.trace_cfg(image, r.sample, r.entries)
    cov = core.measure_coverage(
        image, r.sample, cfg["blocks"], r.fingerprint.vm_bodies)

    out = _P(args.out)
    out.mkdir(parents=True, exist_ok=True)
    edges_path = out / "cfg_edges.txt"
    with edges_path.open("w", encoding="utf-8") as fh:
        fh.write("# VMPLens reachable control-flow graph\n")
        fh.write(f"# blocks={len(cfg['blocks'])} edges={len(cfg['edges'])} "
                 f"coverage={cov.get('coverage_ratio')}\n")
        fh.write("# 'unresolved' blocks transfer through a value that only exists at run time\n")
        for a, b in cfg["edges"]:
            fh.write(f"0x{a:08X} -> 0x{b:08X}\n")
        for a in sorted(cfg["unresolved"]):
            fh.write(f"0x{a:08X} -> <unresolved>\n")

    # graph shape: a DAG is what an IR wants; cycles mean dispatch loops
    succ: dict[int, list[int]] = {}
    for a, b in cfg["edges"]:
        succ.setdefault(a, []).append(b)
    indeg: dict[int, int] = {b: 0 for _, b in cfg["edges"]}
    for _, b in cfg["edges"]:
        indeg[b] = indeg.get(b, 0)
    for a, bs in succ.items():
        for b in bs:
            indeg[b] = indeg.get(b, 0) + 1
    roots = [n for n in cfg["blocks"] if indeg.get(n, 0) == 0]

    print(f"blocks            : {len(cfg['blocks'])}")
    print(f"edges             : {len(cfg['edges'])}")
    print(f"unresolved        : {len(cfg['unresolved'])}  (indirect transfers)")
    print(f"resolved_indirect : {len(cfg.get('resolved_indirect', {}))}")
    print(f"pseudo_calls      : {len(cfg.get('pseudo_calls', {}))}")
    print(f"roots             : {len(roots)}  (no incoming edge)")
    print(f"coverage          : {cov.get('coverage_ratio')}")
    print(f"edges file        : {edges_path}")
    return 0


def cmd_semantics(args) -> int:
    from . import semantics as sem

    report = sem.summarise(args.pe, args.image, verbose=False)
    print(f"clusters : {report['clusters']}")
    cov = report["coverage"]
    cov_ratio = cov.get("coverage_ratio") if isinstance(cov, dict) else cov
    print(f"coverage : {cov_ratio}")
    liv = report.get("liveness_summary") or {}
    if liv:
        print(f"liveness : {liv.get('live_chain_insns')}/{liv.get('total_chain_insns')} live "
              f"(junk_ratio={liv.get('junk_ratio')})")
    stubs = report.get("stub_resolution") or {}
    if stubs:
        print(f"stubs    : {stubs.get('resolved')}/{stubs.get('checked')} resolved "
              f"({stubs.get('by_stub_type')})")
    archs = (report.get("handler_archetypes") or {}).get("counts") or {}
    if archs:
        print(f"archetypes: {archs}")
    print("\n=== VM register roles, derived from handler effects ===")
    for key, value in report["roles"].items():
        print(f"  {key:<20} {value}")
    print("\n=== dominant effect per trait ===")
    for t, items in report["per_trait_top_effects"].items():
        n = report["per_trait_blocks"].get(t, 0)
        print(f"  {t} (n={n}):")
        for eff, cnt in items[:3]:
            print(f"      x{cnt:<5} {eff}")
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    path = out / "semantics.json"
    path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"\nwrote {path}")
    return 0


def parse_edges(text: str) -> tuple[set[int], set[int]]:
    """Parse ``SRC -> DST`` hex lines into source and destination sets.

    Split out so the format contract is unit-testable without launching an analysis.  Lines
    that do not contain an arrow or do not parse are skipped rather than raising: an edge
    dump produced by an external debugger commonly has headers and partial lines.
    """
    dests: set[int] = set()
    sources: set[int] = set()
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if "->" not in line:
            continue
        a, b = line.split("->", 1)
        try:
            src, dst = int(a.strip(), 16), int(b.strip(), 16)
        except ValueError:
            continue
        sources.add(src)
        dests.add(dst)
    return sources, dests


def cmd_merge_edges(args) -> int:
    """Recompute coverage with runtime-observed and/or bytecode-devirt edges merged into the static graph."""
    from pathlib import Path as _P
    from . import devirt as devirt_mod

    ctx = core.build_context(args.pe, args.image, verbose=False)
    r = ctx.result
    image = ctx.image
    eff_base = ctx.effective_base
    bodies = r.fingerprint.vm_bodies

    sources: set[int] = set()
    dests: set[int] = set()
    raw_pairs: set[tuple[int, int]] = set()

    if args.edges:
        s_in, d_in = parse_edges(_P(args.edges).read_text(encoding="utf-8"))
        # Auto-normalize full VAs to RVAs if needed
        def _norm(v: int) -> int:
            if v >= r.sample.size_of_image:
                if eff_base <= v < eff_base + r.sample.size_of_image:
                    return v - eff_base
                if r.sample.base <= v < r.sample.base + r.sample.size_of_image:
                    return v - r.sample.base
            return v
        sources |= {_norm(x) for x in s_in}
        dests |= {_norm(x) for x in d_in}
        for line in _P(args.edges).read_text(encoding="utf-8").splitlines():
            line_c = line.split("#", 1)[0].strip()
            if "->" in line_c:
                a_s, b_s = line_c.split("->", 1)
                try:
                    raw_pairs.add((_norm(int(a_s.strip(), 16)), _norm(int(b_s.strip(), 16))))
                except ValueError:
                    pass

    harvest_info = None
    if getattr(args, "from_devirt", False):
        harvest_info = devirt_mod.harvest_bytecode_edges(
            args.pe,
            image_path=args.image,
            max_callsites=getattr(args, "max_callsites", 300),
            ctx=ctx,
        )
        for s_h, d_h in harvest_info["edges"]:
            sources.add(s_h)
            dests.add(d_h)
            raw_pairs.add((s_h, d_h))
        dests |= set(harvest_info["handler_seeds"])

    if not args.edges and not getattr(args, "from_devirt", False):
        print("error: specify --edges FILE and/or --from-devirt")
        return 1

    if getattr(args, "out_edges", None):
        out_ep = _P(args.out_edges)
        out_ep.parent.mkdir(parents=True, exist_ok=True)
        txt = "# VMPLens merged edges (RVA space)\n" + "\n".join(
            f"0x{a:08X} -> 0x{b:08X}" for a, b in sorted(raw_pairs)
        ) + "\n"
        out_ep.write_text(txt, encoding="utf-8")

    static = core.trace_cfg(image, r.sample, r.entries)
    before = core.measure_coverage(image, r.sample, static["blocks"], bodies)

    seeds = list(r.entries) + [
        core.Entry(rva=d, signature="merged-edge", target=None)
        for d in sorted(dests)
        if 0 < d < r.sample.size_of_image
    ]
    merged = core.trace_cfg(image, r.sample, seeds, fold_indirect=True)
    after = core.measure_coverage(image, r.sample, merged["blocks"], bodies)

    print(f"edges in file  : {len(dests)} destinations from {len(sources)} sources")
    if harvest_info:
        print(f"devirt harvest : {harvest_info['unique_edges']} edges from "
              f"{harvest_info['traced_callsites']} virtualized callsites")
    print(f"coverage before: {before['coverage_ratio']:.4f} "
          f"({before['dispatch_blocks_reached_by_walk']}/{before['dispatch_primitives_in_body']})")
    print(f"coverage after : {after['coverage_ratio']:.4f} "
          f"({after['dispatch_blocks_reached_by_walk']}/{after['dispatch_primitives_in_body']})")
    gain = (after["coverage_ratio"] - before["coverage_ratio"]) * 100
    print(f"gain           : {gain:+.2f} points, "
          f"{len(merged['blocks']) - len(static['blocks'])} additional blocks")
    if before.get("vt_advanced_coverage_ratio") is not None and after.get("vt_advanced_coverage_ratio") is not None:
        vt_gain = (after["vt_advanced_coverage_ratio"] - before["vt_advanced_coverage_ratio"]) * 100
        comb_gain = (after["combined_coverage_ratio"] - before["combined_coverage_ratio"]) * 100
        print(f"vtAdvanced cov : {before['vt_advanced_coverage_ratio']:.4f} "
              f"({before['vt_advanced_dispatch_reached']}/{before['vt_advanced_dispatch_in_body']}) -> "
              f"{after['vt_advanced_coverage_ratio']:.4f} "
              f"({after['vt_advanced_dispatch_reached']}/{after['vt_advanced_dispatch_in_body']}) "
              f"({vt_gain:+.2f} pts)")
        print(f"combined cov   : {before['combined_coverage_ratio']:.4f} -> "
              f"{after['combined_coverage_ratio']:.4f} ({comb_gain:+.2f} pts)")
    if gain <= 0 and (after.get("vt_advanced_dispatch_reached", 0) <= before.get("vt_advanced_dispatch_reached", 0)):
        print("note: no gain -- those destinations were already reachable statically")
    if getattr(args, "out_edges", None):
        print(f"wrote edges    : {args.out_edges}")
    return 0


def cmd_vjcc(args) -> int:
    r = _load(args.pe, args.image)
    image = core.resolve_image(r.sample, args.image)
    idiom = core.learn_vjcc_idiom(image, r.sample, r.chains)
    mapped = core.map_vjcc(image, r.sample, idiom, r.fingerprint.vm_bodies)
    print(f"ground-truth sites : {idiom.get('ground_truth_sites')}")
    print(f"dominant share     : {idiom.get('dominant_share')}")
    print(f"trustworthy        : {idiom.get('trustworthy')}")
    print(f"inferred           : {mapped.get('inferred')}")
    print(f"note               : {mapped.get('note')}")
    return 0


def cmd_resolve(args) -> int:
    from . import semantics as sem

    rep = sem.resolve_all_stubs(
        args.pe,
        image_path=args.image,
        lab_dir=args.lab,
        entry_rva=args.entry,
        limit=args.limit,
    )
    print(f"checked          : {rep['total_entries_checked']}")
    print(f"resolved         : {rep['resolved_count']}")
    print(f"by_stub_type     : {rep['by_stub_type']}")
    if rep.get("inferred_module_bases"):
        print(f"inferred_modules : {len(rep['inferred_module_bases'])} ASLR DLL bases inferred")
    for r in rep["results"][: min(15, len(rep["results"]))]:
        sym_str = ""
        if r.get("symbol"):
            sym = r["symbol"]
            s_lbl = sym.get("symbol") or ""
            if s_lbl and "!" not in s_lbl and sym.get("module"):
                s_lbl = f"{sym['module']}!{s_lbl}"
            if sym.get("demangled"):
                s_lbl += f" ({sym['demangled']})"
            sym_str = f" [{sym.get('kind')}: {s_lbl}]"
        reg_str = f" -> {r['dest_reg']}" if r.get("dest_reg") else ""
        print(
            f"   {r['entry_rva']:<10} {r['stub_type']:<24} "
            f"target={r.get('target_va') or '-'}{reg_str} "
            f"delta={r['retaddr_delta']:+d}{sym_str}"
        )
    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(rep, indent=2), encoding="utf-8")
        print(f"\nwrote {out_p}")
    return 0


def cmd_lift(args) -> int:
    from . import semantics as sem

    sample = core.load_sample(args.pe)
    image = core.resolve_image(sample, args.image)
    eff_base = core.effective_image_base(image, sample)
    raw_at = int(str(args.at), 0)
    if raw_at >= sample.size_of_image and raw_at >= eff_base:
        rva = raw_at - eff_base
    elif raw_at >= sample.size_of_image and raw_at >= sample.image_base:
        rva = raw_at - sample.image_base
    else:
        rva = raw_at
    res = sem.lift_handler(image, sample, rva, max_hops=args.hops)
    d = res.to_dict()
    print(f"rva        : {d['rva']}")
    print(f"archetype  : {d['archetype']}  (confidence={d['confidence']})")
    print(f"formula    : {d['formula']}")
    liv = d["liveness"]
    print(f"liveness   : {liv['live_insns']}/{liv['total_insns']} live "
          f"(junk_ratio={liv['junk_ratio']})")
    print("surviving  :")
    for line in liv["surviving_preview"]:
        print(f"   {line}")
    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(d, indent=2), encoding="utf-8")
        print(f"\nwrote {out_p}")
    return 0


def cmd_mechanisms(args) -> int:
    from . import semantics as sem

    rep = sem.scan_vm_mechanisms(args.pe, image_path=args.image)
    m2 = rep["M2_vm_architecture"]
    m3 = rep["M3_bytecode_direction"]
    m6 = rep["M6_check_stack_anchors"]
    m7 = rep["M7_context_frames"]
    m8 = rep["M8_crc32_integrity"]
    m9 = rep["M9_syscall_and_heavens_gate"]
    print(f"sample             : {rep['sample']} ({rep['arch']})")
    if rep.get("vmp_profile"):
        vp = rep["vmp_profile"]
        print(f"VMP version profile: {vp.get('generation')} ({vp.get('display_name')})")
    print(f"M2 architecture    : {m2['dominant_type']} "
          f"(vtClassic={m2['vtClassic_count']}, vtAdvanced={m2['vtAdvanced_count']}, "
          f"vtTableRel={m2.get('vtTableRel_count', 0)})")
    print(f"M3 VIP direction   : backward={m3['backward_pre_decrement_count']} "
          f"forward={m3['forward_post_increment_count']}")
    print(f"M6 check_stack     : {m6['count']} anchor sites")
    print(f"M7 context frames  : VM_ENTER={m7['vm_enter_count']} "
          f"(callsites={m7.get('total_virtualized_callsites', 0)}) "
          f"VM_EXIT={m7['vm_exit_count']}")
    for vi in (m7.get("vm_instances") or [])[:5]:
        print(f"   hub {vi['enter_rva']:<10} ({vi['arch']}) callers={vi['caller_count']:<4} "
              f"vip={vi.get('pcode_reg')} vsp={vi.get('vsp_reg')} "
              f"crypt={vi.get('crypt_reg')} jmp={vi.get('jmp_reg')} "
              f"h1={vi.get('first_handler_rva')}")
    print(f"M8 CRC32 / anti-dbg: crc32={m8['count']} anti_debug={m8['anti_debug_count']}")
    print(f"M9 syscall / 0x33  : syscall={m9['syscall_count']} "
          f"heavens_gate={m9['heavens_gate_0x33_count']}")
    print("M10 page profile   :")
    for s_name, st in rep["M10_page_materialisation"].items():
        print(f"   {s_name:<10} pages={st['total_pages']:<5} "
              f"mat={st['materialised_ratio']:.2f} "
              f"(high_ent={st['high_entropy_pages']}, plain={st['plain_code_pages']}, "
              f"zero={st['zero_pages']})")
    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(rep, indent=2), encoding="utf-8")
        print(f"\nwrote {out_p}")
    return 0


def cmd_vmt(args) -> int:
    from . import vmt as vmt_mod

    rep = vmt_mod.analyze_vmt(
        args.pe,
        image_path=args.image,
        table_rva=args.table,
        funcs_dump_path=args.funcs_dump,
        slot_offset=args.slot,
        max_entries=args.max_entries,
        compare_table_rva=args.compare_table,
        include_mfc_msgmaps=not args.no_mfc,
    )
    if rep.get("inferred_dump_base"):
        print(f"dump_base   : {rep['inferred_dump_base']} (effective_image_base={rep.get('effective_image_base')})")
    val = rep.get("validation")
    if val:
        print(f"validation  : is_valid={val['is_valid']} ({val['reason']})")
    print(f"methods     : {rep['method_count']}  archetypes={rep['archetype_counts']}")
    for m in rep["methods"][:16]:
        print(f"   [{m['index']:>2}] {m['va']} ({m['slot_offset']})  "
              f"{m['archetype']:<16} {m['summary']}")
    td = rep.get("table_diff")
    if td and td.get("ok"):
        print(
            f"table_diff  : base={td['base_table_rva']} ({td['base_entry_count']} slots) vs "
            f"derived={td['derived_table_rva']} ({td['derived_entry_count']} slots) -> "
            f"shared={td['shared_slot_count']} overridden={td['overridden_count']} extended={td['extended_count']}"
        )
        for ov in (td.get("overridden_slots") or [])[:12]:
            print(f"   override [{ov['index']:>2}] {ov['slot_offset']}: {ov['base_rva']} -> {ov['derived_rva']}")
    mfc = rep.get("mfc_message_maps") or []
    if mfc:
        total_ent = sum(int(mp.get("entry_count") or 0) for mp in mfc)
        print(f"mfc_msgmaps : {len(mfc)} map(s) ({total_ent} routed handlers)")
        for mp in mfc[:6]:
            v_tag = f" vmt={mp['associated_vmt_rva']}" if mp.get("associated_vmt_rva") else ""
            print(f"   map {mp['msgmap_rva']} (base={mp.get('base_map_or_getter') or '-'}{v_tag}, entries={mp['entry_count']}):")
            for ent in (mp.get("entries") or [])[:6]:
                vm_s = f" -> vm={ent['vm_target_rva']} key={ent.get('pushed_key')}" if ent.get("vm_target_rva") else ""
                print(
                    f"      {ent['message_name']:<14} code={ent['notify_code']:<18} "
                    f"id={ent['control_id_display']:<16} -> {ent['handler_rva']} [{ent['handler_kind']}]{vm_s}"
                )
    if rep["object_layout"]:
        print(f"object fields ({len(rep['object_layout'])}):")
        for f in rep["object_layout"][:16]:
            print(f"   {f['offset']:<8} r={f['reads']} w={f['writes']} "
                  f"cmp={f['comparisons']} methods={f['method_indices']}")
    if rep["callsites"]:
        print(f"callsites   : {len(rep['callsites'])} "
              f"(conditional_decisions={len(rep['conditional_decision_callsites'])})")
        for c in rep["conditional_decision_callsites"][:10]:
            print(f"   {c['va']} ({c['rva']}): {c['condition_mnemonic']} -> {c['call_insn']}")
    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(rep, indent=2), encoding="utf-8")
        print(f"\nwrote {out_p}")
    return 0


def cmd_sweep_callsites(args) -> int:
    from . import query_ops as q_mod

    ctx = core.build_context(args.pe, args.image, verbose=False)
    rep = q_mod.sweep_callsites(
        ctx,
        target_rvas=args.targets,
        vmt_slots=args.vmt_slots,
        include_vm_sections=not args.no_vm_sections,
        max_callsites_per_target=args.limit,
        lab_dir=args.lab,
    )
    if rep.get("error"):
        print(f"error: {rep['error']}")
        return 1
    print(f"sample       : {Path(args.pe).name} ({rep['arch']})  total_callsites={rep['total_callsites']}")
    for tgt_k, mat in (rep.get("argument_matrix") or {}).items():
        print(f"matrix [{tgt_k}]:")
        for arg_k, vals in mat.items():
            top_s = ", ".join(f"{v['value']}(x{v['count']})" for v in vals[:8])
            print(f"   {arg_k:<8}: {top_s}")
    for tgt_k, sites in (rep.get("callsites_by_target") or {}).items():
        print(f"\ncallsites -> {tgt_k} ({len(sites)}):")
        for cs in sites[:18]:
            reg_s = [f"{k}={v}" for k, v in (cs.get("register_args") or {}).items()]
            stk_s = [f"arg{i}={v}" for i, v in enumerate(cs.get("stack_args") or [])]
            args_s = ", ".join(reg_s + stk_s)
            print(
                f"   {cs['callsite_rva']:<10} ({cs['section']}, fn={cs.get('enclosing_function') or '-'}) "
                f"[{cs['call_kind']}] {args_s}"
            )
    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(rep, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"\nwrote {out_p}")
    return 0


def cmd_minidump(args) -> int:
    from . import query_ops as q_mod

    rep = q_mod.inspect_minidump(
        args.dmp,
        pe_path=args.pe,
        image_path=args.image,
        thread_id=args.thread_id,
    )
    if rep.get("error"):
        print(f"error: {rep['error']}")
        return 1
    print(f"minidump     : {rep.get('dmp_path')} ({rep.get('arch')})  thread_id={rep.get('thread_id')}")
    exc = rep.get("exception")
    if exc:
        print(
            f"exception    : {exc.get('exception_code')} ({exc.get('exception_name')}) "
            f"@ {exc.get('exception_address')} (tid={exc.get('thread_id')})"
        )
        if exc.get("access_operation"):
            print(f"access_viol  : {exc.get('access_operation')} @ {exc.get('access_target_va')}")
    if rep.get("ip_symbol"):
        print(f"fault_symbol : {rep['ip_symbol']}")
    if rep.get("fault_instruction"):
        print(f"fault_insn   : {rep['fault_instruction']}")
    vips = rep.get("candidate_vm_vip_registers") or []
    if vips:
        print("vm_vip_cands : " + ", ".join(f"{v['register']}={v['va']} ({v['section']}+{v['rva']})" for v in vips))
    if rep.get("disassembly_window"):
        print("\ndisassembly:")
        for ln in rep["disassembly_window"]:
            print(f"   {ln}")
    if rep.get("stack_preview"):
        print("\nstack_words:")
        for sw in rep["stack_preview"][:12]:
            sym_t = f" -> {sw['symbol']}" if sw.get("symbol") else ""
            print(f"   {sw['offset']:<8} {sw['stack_va']}: {sw['value']}{sym_t}")
    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(rep, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"\nwrote {out_p}")
    return 0


def cmd_devirt(args) -> int:
    from . import devirt as devirt_mod

    if getattr(args, "cfg", False):
        rep = devirt_mod.trace_bytecode_cfg(
            args.pe,
            image_path=args.image,
            at_rva=args.at,
            pushed_key=args.key,
            max_blocks=getattr(args, "max_blocks", 32),
            max_steps_per_block=args.steps,
            solve_constraints=getattr(args, "solve", False),
        )
        print(f"sample       : {rep['sample']} ({rep['arch']})  mode=virtual_cfg")
        print(f"vm_enter_rva : {rep['vm_enter_rva']}  callsite={rep.get('callsite_rva')}  key={rep.get('pushed_key')}")
        print(f"virtual_cfg  : blocks={rep['block_count']}  edges={rep['edge_count']}  is_complete={rep['is_complete']}")
        print(f"stop_summary : {rep.get('stop_summary')}")
        for line in (rep.get("folded_pseudocode") or [])[:40]:
            print(f"   {line}")
        if args.out:
            out_p = Path(args.out)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(json.dumps(rep, indent=2), encoding="utf-8")
            print(f"\nwrote {out_p}")
        return 0

    rep = devirt_mod.trace_bytecode(
        args.pe,
        image_path=args.image,
        at_rva=args.at,
        pushed_key=args.key,
        max_steps=args.steps,
    )
    print(f"sample       : {rep['sample']} ({rep['arch']})")
    print(f"vm_enter_rva : {rep['vm_enter_rva']}  callsite={rep.get('callsite_rva')}  key={rep.get('pushed_key')}")
    print(f"steps_decoded: {rep['steps_decoded']}  stop_reason={rep['stop_reason']}")
    if rep.get("vreg_initial_map"):
        print(f"vreg_map     : {rep['vreg_initial_map']}")
    print(f"histogram    : {rep.get('archetype_histogram')}")
    if rep.get("folded_statements"):
        print(f"folded_ir    : {len(rep['folded_statements'])} statements")
    for ins in rep["instructions"][: min(25, len(rep["instructions"]))]:
        ops_s = ins.get("folded_ir") or " ".join(ins.get("vreg_ops") or ins.get("immediates") or [])
        print(
            f"   [{ins['step']:>2}] {ins['handler_rva']:<10} {ins['archetype']:<18} "
            f"vip={ins.get('vip_rva_after') or '-':<10} (-{ins['bytecode_bytes_consumed']}B) {ops_s}"
        )
    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(rep, indent=2), encoding="utf-8")
        print(f"\nwrote {out_p}")
    return 0


def cmd_xrefs(args) -> int:
    from . import xrefs as xrefs_mod

    rep = xrefs_mod.build_xrefs(
        args.pe,
        image_path=args.image,
        lab_dir=args.lab,
        funcs_dump_path=args.funcs_dump,
        query=args.query,
        limit=args.limit,
    )
    s = rep["summary"]
    print(f"functions    : {s['discovered_code_functions']} (vmt_labeled={s['vmt_labeled_functions']})")
    print(f"apis         : {s['matched_apis']}/{s['total_unique_apis']} unique APIs "
          f"({s['total_api_callsites']} callsites)")
    print(f"vm_hubs      : {s['matched_vm_hubs']}/{s['total_vm_hubs']} hubs "
          f"({s['total_vm_callsites']} virtualized callsites)")
    print(f"strings/ioctl: strings={s.get('matched_strings', 0)}/{s.get('total_string_xrefs', 0)}  "
          f"ioctls={s.get('matched_constants', 0)}/{s.get('total_ioctl_constants', 0)}")
    for a in rep["api_xrefs"][:15]:
        dem = f" ({a['demangled']})" if a.get("demangled") else ""
        print(f"   x{a['callsite_count']:<4} {a['api']}{dem}  {a['stub_types']}")
    if args.query:
        if rep.get("string_xrefs"):
            print("\nmatched string xrefs:")
            for st in rep["string_xrefs"][:15]:
                refs_s = ", ".join(
                    f"{r.get('enclosing_function') or r.get('insn_rva')}"
                    for r in (st.get("refs") or [])[:4]
                )
                print(f"   {st['string_rva']:<10} ({st['encoding']}) {st['value']!r}  refs=[{refs_s}]")
        if rep.get("function_xrefs"):
            print("\nmatched functions:")
            for fn in rep["function_xrefs"][:12]:
                print(f"   {fn['function_rva']:<10} ({fn['label']}) apis={len(fn.get('api_calls') or [])} "
                      f"vm={len(fn.get('vm_calls') or [])} strs={len(fn.get('strings') or [])}")
        if rep.get("vm_xrefs"):
            print("\nmatched vm hubs:")
            for vh in rep["vm_xrefs"][:8]:
                print(f"   {vh['vm_enter_rva']:<10} ({vh['arch']}, {vh['section']}) callers={vh['caller_count']}")
    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(rep, indent=2), encoding="utf-8")
        print(f"\nwrote {out_p}")
    return 0


def cmd_disasm(args) -> int:
    from . import native_disasm as nd_mod

    rep = nd_mod.disasm_native_function(
        args.pe,
        at_rva=args.at,
        image_path=args.image,
        lab_dir=args.lab,
        max_insns=args.max_insns,
    )
    print(f"sample       : {rep['sample']} ({rep['arch']})  base={rep['effective_image_base']}")
    print(
        f"function     : {rep['function_rva']} ({rep['label']})  blocks={rep['blocks_recovered']}  "
        f"insns={rep['instructions_decoded']}  stubs={rep['stubs_penetrated']}  "
        f"fake_trailers_skipped={rep['fake_trailers_skipped']}  prefix_splits_folded={rep['prefix_splits_folded']}"
    )
    if rep.get("execution_outline"):
        print("\nexecution outline:")
        for line in rep["execution_outline"][:20]:
            print(f"   {line}")
    print("\n" + rep["annotated_asm"])
    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(rep, indent=2), encoding="utf-8")
        print(f"\nwrote {out_p}")
    return 0


def cmd_triage(args) -> int:
    from . import triage as triage_mod

    rep = triage_mod.triage_binary(
        args.pe,
        image_path=args.image,
        lab_dir=args.lab,
        funcs_dump_path=args.funcs_dump,
        top_k=args.top,
    )
    s = rep["summary"]
    print(f"sample       : {rep['sample']} ({rep['arch']})  base={rep['effective_image_base']}")
    print(f"functions    : {s['scored_business_functions']}/{s['discovered_functions']} scored  "
          f"sandwich_gates={s['vm_sandwich_gates']}  return_gates={s['vm_return_gates']}  "
          f"vmt_gates={s['conditional_vmt_gates']}")
    print(f"domains      : {s['domain_function_counts']}")
    if rep["ranked_functions"]:
        print("\ntop business-logic candidate functions:")
        for fn in rep["ranked_functions"][: min(12, len(rep["ranked_functions"]))]:
            pats = ",".join(fn["patterns"][:3]) if fn["patterns"] else "-"
            doms = ",".join(fn["domains"][:3]) if fn["domains"] else "-"
            vm_cnt = len(fn.get("vm_calls") or [])
            print(f"   {fn['function_rva']:<10} score={fn['triage_score']:<7.2f} "
                  f"vm={vm_cnt:<2} [{doms}] {pats}")
    if rep["ranked_vm_entries"]:
        print("\ntop virtualized entrypoints:")
        for vc in rep["ranked_vm_entries"][: min(8, len(rep["ranked_vm_entries"]))]:
            print(f"   callsite={vc['callsite_rva']:<10} hub={vc['vm_enter_rva']:<10} "
                  f"key={vc['pushed_key']} caller={vc.get('caller_function') or '-'} "
                  f"score={vc['triage_score']:.2f}")
    if rep["recommended_external_hooks"]:
        print("\nrecommended external DLL hooks:")
        for hk in rep["recommended_external_hooks"][:8]:
            print(f"   {hk['api']:<40} [{hk['domain']}] df={hk['distinct_caller_functions']} "
                  f"prio={hk['priority_score']:.2f}")
    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(rep, indent=2), encoding="utf-8")
        print(f"\nwrote {out_p}")
    return 0


def cmd_correlate(args) -> int:
    from . import correlate as corr_mod

    rep = corr_mod.correlate_trace(
        args.pe,
        trace_input=args.trace,
        image_path=args.image,
        compare_trace_input=args.compare_trace,
        module_base=args.base,
        lab_dir=args.lab,
    )
    print(f"sample       : {rep['sample']} ({rep['arch']})")
    print(f"session_base : {rep['trace_session_base']}  events={rep['events_parsed']}")
    lcas = rep.get("lca_decision_gates") or []
    print(f"lca_gates    : {len(lcas)}")
    for g in lcas[:8]:
        print(f"   {g['function_rva']:<10} ({g['label']}) apis={g['distinct_apis_reached']} "
              f"depth={g['avg_callstack_depth']} vm_calls={len(g.get('vm_calls_in_function') or [])}")
    diff = rep.get("differential")
    if diff:
        print(f"divergence   : last_shared={diff.get('last_shared_function')} "
              f"only_primary={diff.get('only_in_primary_functions')[:5]} "
              f"only_compare={diff.get('only_in_compare_functions')[:5]}")
    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(rep, indent=2), encoding="utf-8")
        print(f"\nwrote {out_p}")
    return 0


def cmd_diff(args) -> int:
    from . import correlate as corr_mod

    rep = corr_mod.diff_images(
        args.pe,
        after_image_path=args.image,
        before_image_path=args.before_image,
        min_str_len=args.min_len,
    )
    print(f"sample       : {rep['sample']}")
    print(f"compare      : {rep['before_source']} -> {rep['after_source']}")
    for s_name, st in rep["section_diffs"].items():
        print(f"   {s_name:<10} pages={st['total_pages']:<5} new={st['newly_materialised_pages']:<5} "
              f"modified={st['modified_existing_pages']:<5} unchanged={st['unchanged_pages']}")
    print(f"new_guids    : {len(rep['new_runtime_guids'])}")
    for g in rep["new_runtime_guids"][:8]:
        print(f"   {g['section']} {g['rva']}: {g['guid']}")
    print(f"new_strings  : {len(rep['new_runtime_strings'])}")
    for s_it in rep["new_runtime_strings"][:10]:
        print(f"   {s_it['section']} {s_it['rva']} ({s_it['encoding']}): {s_it['value'][:70]}")
    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(rep, indent=2), encoding="utf-8")
        print(f"\nwrote {out_p}")
    return 0


def cmd_emulate(args) -> int:
    from . import emulate as emu_mod

    rep = emu_mod.emulate_vm_function(
        args.pe,
        image_path=args.image,
        at_rva=args.at,
        pushed_key=args.key,
        minidump_path=args.minidump,
        context_data=args.context,
        explore_branches=not args.no_explore,
        force_predicates=not args.no_force,
        max_paths=args.max_paths,
        max_insns_per_path=args.max_insns,
        max_branch_depth=getattr(args, "max_branch_depth", 4),
        api_mocks=getattr(args, "api_mocks", None),
    )
    if rep.get("error"):
        print(f"error: {rep['error']}")
        return 1
    print(f"sample       : {rep['sample']} ({rep['arch']})  fidelity={rep['fidelity']}")
    print(f"vm_enter_rva : {rep['vm_enter_rva']}  callsite={rep.get('callsite_rva')}  key={rep.get('pushed_key')}")
    print(f"paths        : {rep['paths_explored']}  unique_handler_edges={rep['unique_handler_edges']}")
    if rep.get("crypto_signals"):
        print(f"crypto       : {rep['crypto_signals']}")
    if rep.get("divergence_alerts"):
        print(f"divergence   : {rep['divergence_alerts']}")
    for pr in rep.get("path_runs") or []:
        print(
            f"   [{pr['path_id']:<12}] mode={pr['exploration_mode']:<18} "
            f"stop={pr['stop_reason']:<20} ret={pr.get('return_value') or '-':<10} "
            f"handlers={pr['handlers_visited']} insns={pr['instructions_executed']}"
        )
    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(rep, indent=2), encoding="utf-8")
        print(f"\nwrote {out_p}")
    return 0


def cmd_decompile(args) -> int:
    from . import codegen as cg_mod
    from . import exporters as exp_mod

    at_list = [x.strip() for x in args.at.split(",") if x.strip()] if args.at else None
    top_k = args.top_triage if args.top_triage > 0 else (1 if not at_list else 0)
    use_typed = bool(getattr(args, "typed", False))
    use_de_ssa = True if getattr(args, "de_ssa", False) else None
    rep = cg_mod.decompile_batch(
        args.pe,
        image_path=args.image,
        at_rvas=at_list,
        pushed_key=args.key,
        top_triage_k=top_k,
        mode=args.mode,
        minidump_path=args.minidump,
        context_data=args.context,
        explore_branches=not args.no_explore,
        out_c_path=args.out_c,
        out_pe_path=args.out_pe,
        api_mocks=getattr(args, "api_mocks", None),
        typed_c=use_typed,
        de_ssa=use_de_ssa,
    )
    print(f"sample       : {rep['sample']} ({rep['arch']})  decompiled={rep['decompiled_count']}")
    if rep.get("devirt_pe"):
        dp = rep["devirt_pe"]
        print(f"devirt_pe    : {dp['out_pe_path']}  section={dp['devirt_section_rva']} "
              f"patched_callsites={len(dp['patched_callsites'])}")
    if getattr(args, "export_dir", None):
        ctx = core.build_context(args.pe, args.image, verbose=False)
        fmts = [x.strip() for x in (getattr(args, "export_formats", "") or "").split(",") if x.strip()]
        bundle = exp_mod.write_annotation_bundle(
            args.export_dir,
            ctx=ctx,
            decompiled_items=rep.get("functions") or [],
            formats=fmts or ("ida", "ghidra", "binja", "header", "markdown", "json"),
        )
        rep["exported_bundle"] = bundle
        print(f"export_bundle: {args.export_dir} ({len(bundle)} files)")
    print("\n" + rep["combined_pseudo_c"].rstrip())
    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(rep, indent=2), encoding="utf-8")
        print(f"\nwrote {out_p}")
    return 0


def cmd_deobfuscate(args) -> int:
    from . import exporters as exp_mod
    from . import mutation as mut_mod

    use_typed = bool(getattr(args, "typed", False))
    use_de_ssa = bool(getattr(args, "de_ssa", False) or use_typed)
    rep = mut_mod.deobfuscate_mutated_function(
        args.pe,
        args.at,
        image_path=args.image,
        lab_dir=args.lab,
        func_name=args.name,
        max_insns=args.max_insns,
        max_blocks=args.max_blocks,
        typed_c=use_typed,
        de_ssa=use_de_ssa,
    )
    fn_info = rep.get("function") or {}
    st = rep.get("deobfuscation_stats") or {}
    print(f"function     : {fn_info.get('name')} @ {fn_info.get('entry_rva')} ({fn_info.get('arch')})  fidelity={rep.get('fidelity')}")
    print(
        f"instructions : raw={st.get('raw_insns')} -> live={st.get('surviving_insns')} -> ssa_ir={st.get('optimized_ir_insns')}  "
        f"reduction={st.get('reduction_ratio', 0.0) * 100:.1f}%"
    )
    print(
        f"cfg_folding  : jmps={st.get('jmp_chains_folded')}  trampolines={st.get('trampolines_folded')}  "
        f"opaque_preds={st.get('opaque_branches_folded')}  stubs={st.get('stubs_penetrated')}  "
        f"jump_tables={st.get('jump_tables_recovered', 0)}"
    )
    c_out = (rep.get("typed_pseudo_c") or rep["pseudo_c"]) if use_typed else rep["pseudo_c"]
    clean_rep = {k: v for k, v in rep.items() if not k.startswith("_")}
    if getattr(args, "export_dir", None):
        ctx = core.build_context(args.pe, args.image, verbose=False)
        fmts = [x.strip() for x in (getattr(args, "export_formats", "") or "").split(",") if x.strip()]
        bundle = exp_mod.write_annotation_bundle(
            args.export_dir,
            ctx=ctx,
            decompiled_items=[clean_rep],
            formats=fmts or ("ida", "ghidra", "binja", "header", "markdown", "json"),
        )
        clean_rep["exported_bundle"] = bundle
        print(f"export_bundle: {args.export_dir} ({len(bundle)} files)")
    print("\n" + c_out.rstrip())
    if getattr(args, "out_c", None):
        out_cp = Path(args.out_c)
        out_cp.parent.mkdir(parents=True, exist_ok=True)
        out_cp.write_text(c_out, encoding="utf-8")
        print(f"\nwrote {out_cp}")
    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(clean_rep, indent=2), encoding="utf-8")
        print(f"\nwrote {out_p}")
    return 0


def cmd_callgraph(args) -> int:
    from . import query_ops as q_mod

    ctx = core.build_context(args.pe, args.image, verbose=False)
    rep = q_mod.analyze_static_callgraph(
        ctx,
        args.pe,
        image_path=args.image,
        lab_dir=args.lab,
        from_rva=args.from_rva,
        target_api_domain=args.domain,
        max_depth=args.max_depth,
        max_nodes=args.max_nodes,
    )
    print(f"sample       : {Path(args.pe).name} ({ctx.sample.arch.value})")
    print(
        f"callgraph    : nodes={rep.get('node_count', len(rep.get('nodes') or []))}  "
        f"edges={rep.get('edge_count', len(rep.get('edges') or []))}  "
        f"sccs={len(rep.get('strongly_connected_components') or [])}  "
        f"topo_order={len(rep.get('bottom_up_order') or [])}  "
        f"sink_paths={len(rep.get('paths_to_sinks') or [])}"
    )
    for p in (rep.get("paths_to_sinks") or [])[:10]:
        chain = " -> ".join(str(x) for x in (p.get("path") or []))
        print(f"   [{p.get('domain') or '-'}] {p.get('sink') or ''}: {chain}")
    if getattr(args, "out_mermaid", None) and rep.get("mermaid_graph"):
        out_mp = Path(args.out_mermaid)
        out_mp.parent.mkdir(parents=True, exist_ok=True)
        out_mp.write_text(rep["mermaid_graph"], encoding="utf-8")
        print(f"\nwrote {out_mp}")
    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(rep, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"\nwrote {out_p}")
    return 0


def cmd_snapshot_script(args) -> int:
    from . import emulate as emu_mod

    rep = emu_mod.generate_snapshot_script(
        args.pe,
        image_path=args.image,
        at_rva=args.at,
        top_triage_k=args.top_triage,
        backend=args.backend,
    )
    print(f"backend      : {rep['backend']}  targets={rep['target_rvas']}")
    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(rep["script"], encoding="utf-8")
        print(f"wrote script : {out_p}")
    else:
        print("\n" + rep["script"].rstrip())
    return 0


def cmd_dump(args) -> int:
    from . import dumper as dump_mod

    rep = dump_mod.dump_process(
        pe_path=args.pe,
        out_dir=args.out,
        pid=args.pid,
        process_name=args.process_name,
        module_name=getattr(args, "module", None),
        strict_module_match=bool(getattr(args, "module", None)),
        auto_find_host=bool(getattr(args, "auto_find_host", False)),
        spawn=args.spawn,
        timeout_sec=args.timeout,
        settle_delay_sec=args.settle_delay,
        keep_alive=args.keep_alive,
        with_minidump=args.with_minidump,
        full_minidump=args.full_minidump,
    )
    pm = rep["primary_module"]
    ms = rep["memory_stats"]
    print(f"mode         : {rep['acquisition_mode']}  pid={rep['pid']}  arch={rep['arch']}")
    print(f"module       : {pm['name']}  base={pm['base']}  size=0x{pm['size']:X}")
    print(f"pages        : copied={ms['copied_pages']}  guard_skipped={ms['skipped_guard_pages']}  "
          f"uncommitted={ms['uncommitted_pages']}")
    print(f"image        : {rep['image_path']}")
    print(f"modules_json : {rep['modules_json_path']} ({rep['module_count']} modules)")
    if (rep.get("minidump") or {}).get("ok"):
        print(f"minidump     : {rep['minidump']['minidump_path']} ({rep['minidump']['mode']})")
    if rep.get("validation_problems"):
        print("warnings     :")
        for vp in rep["validation_problems"]:
            print(f"   {vp}")
    return 0 if rep["ok"] else 2


def cmd_auto(args) -> int:
    from . import pipeline as pipe_mod

    rep = pipe_mod.run_auto_pipeline(
        args.pe,
        out_dir=args.out,
        image_path=args.image,
        pid=args.pid,
        process_name=args.process_name,
        spawn=args.spawn,
        timeout_sec=args.timeout,
        keep_alive=args.keep_alive,
        with_minidump=args.with_minidump,
        full_minidump=args.full_minidump,
        minidump_path=args.minidump,
        context_path=args.context,
        trace_path=args.trace,
        compare_trace_path=args.compare_trace,
        lab_dir=args.lab,
        triage_top_k=args.top_triage,
        decompile_top_k=args.top_decompile,
        decompile_mode=args.mode,
    )
    print(f"status       : {rep['status']} ({rep['elapsed_sec']}s)")
    print(f"sample       : {rep['sample']} ({rep['arch']})  vmp={rep['is_vmp']} (conf={rep['confidence']:.2f})")
    if rep.get("effective_image_base"):
        print(f"base         : {rep['effective_image_base']}  source={rep.get('image_source')}")
    if rep["status"] != "needs_runtime_image":
        print(f"diff         : new_strings={rep.get('new_runtime_strings_count', 0)}  "
              f"new_guids={rep.get('new_runtime_guids_count', 0)}")
        print(f"decompiled   : {rep.get('decompiled_count', 0)} VM function(s)")
        if rep.get("devirt_pe_path"):
            print(f"devirt_pe    : {rep['devirt_pe_path']}")
        if rep.get("decompiled_c_path"):
            print(f"pseudo_c     : {rep['decompiled_c_path']}")
    print(f"summary_md   : {rep['summary_markdown_path']}")
    print(f"out_dir      : {rep['out_dir']}")
    if rep.get("warnings"):
        print("diagnostics  :")
        for w in rep["warnings"]:
            print(f"   {w}")
    return 0


def cmd_diagnostics(args) -> int:
    from . import diagnostics as diag_mod

    decomp_obj = None
    if args.decomp_json:
        decomp_obj = json.loads(Path(args.decomp_json).read_text(encoding="utf-8"))

    rep = diag_mod.build_diagnostics_report(
        args.pe,
        image_path=args.image,
        lab_dir=args.lab,
        minidump_path=args.minidump,
        decomp_rep=decomp_obj,
        run_sample_decompile_if_missing=args.with_decompile,
    )
    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(rep, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"sample       : {rep['sample']} ({rep['arch']})  base={rep['effective_image_base']}")
    print(f"defect_tags  : {', '.join(rep['defect_tags'])}")
    bs = rep["blindspots"]
    print(f"stubs        : {bs['stub_resolution_resolved']}/{bs['stub_resolution_checked']} resolved  "
          f"incomplete_hubs={len(bs['incomplete_vm_hubs'])}")
    if rep["decompilation_audit"]:
        print(f"decompiled   : {len(rep['decompilation_audit'])} audited function(s)")
    for rec in rep["recommendations"]:
        print(f"action       : {rec}")
    return 0


def cmd_ui(args) -> int:
    from . import exec_tools
    from .ui import launch_ui, run_selfcheck

    if getattr(args, "elevate", False) and exec_tools.can_elevate_windows():
        relaunch_args = ["-m", "vmplens", "ui"]
        if args.pe:
            relaunch_args.append(args.pe)
        if args.image:
            relaunch_args.extend(["--image", args.image])
        if getattr(args, "project", None):
            relaunch_args.extend(["--project", args.project])
        if args.host and args.host != "127.0.0.1":
            relaunch_args.extend(["--host", args.host])
        if args.port:
            relaunch_args.extend(["--port", str(args.port)])
        if args.browser:
            relaunch_args.append("--browser")
        if args.no_open:
            relaunch_args.append("--no-open")
        ok, detail = exec_tools.relaunch_elevated_windows(relaunch_args)
        if ok:
            print(f"VMPLens UI: relaunched with Windows Administrator privileges ({detail}).")
            return 0
        print(f"VMPLens UI: elevation failed ({detail}); continuing with standard privileges.")

    if args.selfcheck:
        res = run_selfcheck(initial_pe=args.pe, initial_image=args.image)
        ping_ms = res["ping"]["ping_ms"]
        wpid = res["worker"]["worker_pid"]
        ins_txt = ""
        if res.get("inspect"):
            ins = res["inspect"]
            ins_txt = f"  inspect_ms={ins['inspect_ms']}  vmp={ins['fingerprint']['is_vmp']}"
        print(f"selfcheck    : ok=True  ping_ms={ping_ms}  worker_pid={wpid}{ins_txt}")
        return 0

    open_mode = "none" if args.no_open else ("browser" if args.browser else "app")
    return launch_ui(
        host=args.host,
        port=args.port,
        open_mode=open_mode,
        initial_pe=args.pe,
        initial_image=args.image,
        initial_project=getattr(args, "project", None),
    )


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="vmplens",
                                description="Static analysis for VMProtect binaries.")
    p.add_argument("--version", action="version", version=f"vmplens {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(sp, need_image=False):
        sp.add_argument("pe", help="protected PE file")
        sp.add_argument("--image", required=need_image, default=None,
                        help="runtime dump of the loaded image (optional for on-disk VM bodies)")

    sp = sub.add_parser("detect", help="fingerprint only")
    common(sp, need_image=False)
    sp.add_argument("--out", default=None, help="optional JSON output file")
    sp.set_defaults(func=cmd_detect)

    for name, fn, hlp in (("entries", cmd_entries, "list VM entries"),
                          ("census", cmd_census, "handler shapes + coverage"),
                          ("vjcc", cmd_vjcc, "learn this sample's vJCC idiom")):
        sp = sub.add_parser(name, help=hlp)
        common(sp)
        if name == "entries":
            sp.add_argument("--limit", type=int, default=20)
        sp.set_defaults(func=fn)

    sp = sub.add_parser("ir", help="emit the IR listing")
    common(sp)
    sp.add_argument("--out", required=True, help="output directory")
    sp.set_defaults(func=cmd_ir)

    sp = sub.add_parser("traces", help="per-entry handler traces and n-grams")
    common(sp)
    sp.add_argument("--out", required=True, help="output directory")
    sp.set_defaults(func=cmd_traces)

    sp = sub.add_parser("cfg", help="reachable control-flow graph over the handler subgraph")
    common(sp)
    sp.add_argument("--out", required=True, help="output directory")
    sp.set_defaults(func=cmd_cfg)

    sp = sub.add_parser("semantics", help="handler effects and VM register roles")
    common(sp)
    sp.add_argument("--out", required=True, help="output directory")
    sp.set_defaults(func=cmd_semantics)

    sp = sub.add_parser("merge-edges", help="recompute coverage with runtime-observed and/or bytecode-devirt edges")
    common(sp)
    sp.add_argument("--edges", default=None, help="file of SRC -> DST hex lines")
    sp.add_argument("--from-devirt", action="store_true", help="also harvest edges by statically devirtualizing VM callsites")
    sp.add_argument("--max-callsites", type=int, default=300, help="max VM callsites to devirtualize when --from-devirt is set")
    sp.add_argument("--out-edges", default=None, help="optional output path to save combined SRC -> DST edges")
    sp.set_defaults(func=cmd_merge_edges)

    sp = sub.add_parser("resolve", help="resolve VMP relocation/import stubs (M1/M4)")
    common(sp)
    sp.add_argument("--lab", default=None, help="lab directory containing modules.json and DLLs")
    sp.add_argument("--entry", default=None, help="single entry RVA/VA to resolve")
    sp.add_argument("--limit", type=int, default=50, help="max entries to resolve in batch mode")
    sp.add_argument("--out", default=None, help="optional JSON output file")
    sp.set_defaults(func=cmd_resolve)

    sp = sub.add_parser("lift", help="symbolically lift and classify a VM handler (M5-M9)")
    common(sp)
    sp.add_argument("--at", required=True, help="handler RVA or VA to lift")
    sp.add_argument("--hops", type=int, default=8, help="max basic-block hops to follow")
    sp.add_argument("--out", default=None, help="optional JSON output file")
    sp.set_defaults(func=cmd_lift)

    sp = sub.add_parser("mechanisms", help="scan binary for VMP mechanisms M2-M10")
    common(sp)
    sp.add_argument("--out", default=None, help="optional JSON output file")
    sp.set_defaults(func=cmd_mechanisms)

    sp = sub.add_parser("vmt", help="C++ Virtual Method Table, inheritance diff & MFC message-map analyzer (M11)")
    common(sp)
    sp.add_argument("--table", default=None, help="candidate VMT RVA or VA to validate and analyze")
    sp.add_argument("--compare-table", default=None, help="optional derived/second VMT RVA or VA for slot override diffing")
    sp.add_argument("--funcs-dump", default=None, help="surgical dump file (vmt_funcs.bin format)")
    sp.add_argument("--slot", default=None, help="VMT slot byte offset (e.g. 0x50) to scan callsites for")
    sp.add_argument("--max-entries", type=int, default=128, help="maximum VMT slots to inspect (default: 128, max: 256)")
    sp.add_argument("--no-mfc", action="store_true", help="skip scanning AFX_MSGMAP / AFX_MSGMAP_ENTRY routing tables")
    sp.add_argument("--out", default=None, help="optional JSON output file")
    sp.set_defaults(func=cmd_vmt)

    sp = sub.add_parser("sweep-callsites", help="cross-section callsite & argument/command-matrix sweeper (v1.15)")
    common(sp)
    sp.add_argument("--targets", default=None, help="comma-separated target function RVAs/VAs (e.g. 0x1213D0,0x6280)")
    sp.add_argument("--vmt-slots", default=None, help="comma-separated VMT slot byte offsets (e.g. 0x40,0x50)")
    sp.add_argument("--no-vm-sections", action="store_true", help="do not scan .vmp* sections for outgoing calls")
    sp.add_argument("--lab", default=None, help="optional lab directory containing modules.json and DLLs")
    sp.add_argument("--limit", type=int, default=80, help="max callsites collected per target (default: 80)")
    sp.add_argument("--out", default=None, help="optional JSON output file")
    sp.set_defaults(func=cmd_sweep_callsites)

    sp = sub.add_parser("minidump", help="pure-Python .ecxr Minidump exception, register, stack & VIP forensics (v1.15)")
    sp.add_argument("dmp", help="Windows .dmp / .mdmp Minidump file")
    sp.add_argument("--pe", default=None, help="optional companion PE file for symbol/section mapping")
    sp.add_argument("--image", default=None, help="optional runtime dump image")
    sp.add_argument("--thread-id", type=lambda s: int(s, 0), default=None, help="optional explicit thread ID (defaults to faulting thread)")
    sp.add_argument("--out", default=None, help="optional JSON output file")
    sp.set_defaults(func=cmd_minidump)

    sp = sub.add_parser("devirt", help="statically trace & devirtualize a VMProtect bytecode stream (O2/P2)")
    common(sp)
    sp.add_argument("--at", required=True, help="virtualized callsite RVA/VA or VM_ENTER hub RVA/VA")
    sp.add_argument("--key", default=None, help="explicit pushed_key hex/int when --at is a VM_ENTER hub")
    sp.add_argument("--steps", type=int, default=128, help="max bytecode instructions to decode (or per-block in --cfg mode)")
    sp.add_argument("--cfg", action="store_true", help="reconstruct multi-block Virtual CFG across two-target VJCC branches")
    sp.add_argument("--max-blocks", type=int, default=32, help="max virtual basic blocks in --cfg mode")
    sp.add_argument("--solve", action="store_true", help="solve VJCC branch conditions via Z3 when available")
    sp.add_argument("--out", default=None, help="optional JSON output file")
    sp.set_defaults(func=cmd_devirt)

    sp = sub.add_parser("xrefs", help="bidirectional API + VM_ENTER + VMT + string/IOCTL cross-reference graph (O7)")
    common(sp)
    sp.add_argument("--lab", default=None, help="lab directory containing modules.json and DLLs")
    sp.add_argument("--funcs-dump", default=None, help="optional surgical VMT dump for VMT method labels")
    sp.add_argument("--query", default=None, help="case-insensitive regex filter on API, C++ signature, or RVA")
    sp.add_argument("--limit", type=int, default=200, help="max matched items to return")
    sp.add_argument("--out", default=None, help="optional JSON output file")
    sp.set_defaults(func=cmd_xrefs)

    sp = sub.add_parser("disasm", help="deobfuscated native/hybrid function disassembler with inline stub/API/string/VMT annotations (v1.7)")
    common(sp)
    sp.add_argument("--at", required=True, help="target native function RVA or VA")
    sp.add_argument("--lab", default=None, help="optional directory containing modules.json and DLLs")
    sp.add_argument("--max-insns", type=int, default=220, help="maximum instructions to decode across CFG blocks")
    sp.add_argument("--out", default=None, help="optional JSON output file")
    sp.set_defaults(func=cmd_disasm)

    sp = sub.add_parser("triage", help="rank business-logic functions, VM-Sandwich gates, VM entrypoints & external hooks (P0)")
    common(sp)
    sp.add_argument("--lab", default=None, help="lab directory containing modules.json and DLLs")
    sp.add_argument("--funcs-dump", default=None, help="optional surgical VMT dump for VMT method labels")
    sp.add_argument("--top", type=int, default=20, help="top K ranked items to return")
    sp.add_argument("--out", default=None, help="optional JSON output file")
    sp.set_defaults(func=cmd_triage)

    sp = sub.add_parser("correlate", help="correlate external API callstack logs & locate LCA decision gates (P1)")
    common(sp)
    sp.add_argument("--trace", required=True, help="JSON/JSONL or plain-text WinDbg/x64dbg/Frida stack trace file")
    sp.add_argument("--compare-trace", default=None, help="optional second trace file for Pass-vs-Fail divergence")
    sp.add_argument("--base", default=None, help="optional explicit runtime module base hex (auto-inferred if omitted)")
    sp.add_argument("--lab", default=None, help="optional lab directory containing modules.json and DLLs")
    sp.add_argument("--out", default=None, help="optional JSON output file")
    sp.set_defaults(func=cmd_correlate)

    sp = sub.add_parser("diff", help="diff runtime dump against on-disk PE or earlier dump for new strings/GUIDs/flags (P1)")
    common(sp, need_image=True)
    sp.add_argument("--before-image", default=None, help="optional baseline runtime dump (defaults to on-disk PE)")
    sp.add_argument("--min-len", type=int, default=5, help="minimum string length to extract")
    sp.add_argument("--out", default=None, help="optional JSON output file")
    sp.set_defaults(func=cmd_diff)

    sp = sub.add_parser("emulate", help="hardened Unicorn+Z3 concolic VM micro-emulator (v1.2)")
    common(sp)
    sp.add_argument("--at", required=True, help="virtualized callsite RVA/VA or VM_ENTER hub RVA/VA")
    sp.add_argument("--key", default=None, help="explicit pushed_key hex/int when --at is a VM_ENTER hub")
    sp.add_argument("--minidump", default=None, help="optional Windows .dmp Minidump file for real stack/heap/TEB")
    sp.add_argument("--context", default=None, help="optional JSON context snapshot file")
    sp.add_argument("--api-mocks", default=None, help="optional JSON file or inline JSON for deterministic offline API mock replay")
    sp.add_argument("--no-explore", action="store_true", help="run single concrete seed path only")
    sp.add_argument("--no-force", action="store_true", help="disable VJCC predicate forcing on crypto barriers")
    sp.add_argument("--max-paths", type=int, default=8, help="max concolic/forced paths to explore")
    sp.add_argument("--max-branch-depth", type=int, default=4, help="max recursive concolic branch depth (default: 4)")
    sp.add_argument("--max-insns", type=int, default=250000, help="max instructions per Unicorn path")
    sp.add_argument("--out", default=None, help="optional JSON output file")
    sp.set_defaults(func=cmd_emulate)

    sp = sub.add_parser("decompile", help="SSA-optimize & decompile VM functions to Pseudo-C and/or .devirt PE (v1.2)")
    common(sp)
    sp.add_argument("--at", default=None, help="comma-separated callsite or VM_ENTER RVAs/VAs")
    sp.add_argument("--key", default=None, help="explicit pushed_key when single --at is a VM_ENTER hub")
    sp.add_argument("--top-triage", type=int, default=0, help="automatically decompile top K VM entrypoints from triage")
    sp.add_argument("--mode", choices=("auto", "emulate", "static", "mutation"), default="auto", help="frontend extraction mode")
    sp.add_argument("--minidump", default=None, help="optional Windows .dmp Minidump file")
    sp.add_argument("--context", default=None, help="optional JSON context snapshot file")
    sp.add_argument("--api-mocks", default=None, help="optional JSON file or inline JSON for deterministic offline API mock replay")
    sp.add_argument("--no-explore", action="store_true", help="disable multi-branch concolic exploration")
    sp.add_argument("--typed", action="store_true", help="emit typed, struct/array-recovered, De-SSA Pseudo-C (v1.18)")
    sp.add_argument("--de-ssa", action="store_true", help="eliminate SSA PHI comments into clean C edge assignments (v1.18)")
    sp.add_argument("--export-dir", default=None, help="optional output directory for read-only IDA/Ghidra/Binja/C99/Markdown annotation bundle (v1.18)")
    sp.add_argument("--export-formats", default="ida,ghidra,binja,header,markdown,json", help="comma-separated formats for --export-dir")
    sp.add_argument("--out-c", default=None, help="output path for combined Pseudo-C (.c) file")
    sp.add_argument("--out-pe", default=None, help="output path for standalone .devirt PE (ready for IDA/Ghidra F5)")
    sp.add_argument("--out", default=None, help="optional JSON report output file")
    sp.set_defaults(func=cmd_decompile)

    sp = sub.add_parser("deobfuscate", help="read-only CFG/SSA deobfuscator & Pseudo-C lifter for mutated native/hybrid functions (v1.17)")
    common(sp)
    sp.add_argument("--at", required=True, help="target mutated native/hybrid function RVA or VA")
    sp.add_argument("--lab", default=None, help="optional directory containing modules.json and DLLs")
    sp.add_argument("--name", default=None, help="optional symbol name for emitted Pseudo-C function")
    sp.add_argument("--max-insns", type=int, default=800, help="maximum instructions to decode across CFG blocks (default: 800)")
    sp.add_argument("--max-blocks", type=int, default=128, help="maximum basic blocks to recover (default: 128)")
    sp.add_argument("--typed", action="store_true", help="emit typed, struct/array-recovered, De-SSA Pseudo-C (v1.18)")
    sp.add_argument("--de-ssa", action="store_true", help="eliminate SSA PHI comments into clean C edge assignments (v1.18)")
    sp.add_argument("--export-dir", default=None, help="optional output directory for read-only IDA/Ghidra/Binja/C99/Markdown annotation bundle (v1.18)")
    sp.add_argument("--export-formats", default="ida,ghidra,binja,header,markdown,json", help="comma-separated formats for --export-dir")
    sp.add_argument("--out-c", default=None, help="optional output path for deobfuscated Pseudo-C (.c) file")
    sp.add_argument("--out", default=None, help="optional JSON report output file")
    sp.set_defaults(func=cmd_deobfuscate)

    sp = sub.add_parser("callgraph", help="unified static call-graph, Tarjan SCC, bottom-up order & sink-path analyzer (v1.18)")
    common(sp)
    sp.add_argument("--from-rva", default=None, help="optional root function RVA/VA for sink-path search")
    sp.add_argument("--domain", default=None, help="optional target capability domain filter (e.g. HARDWARE_IO, CRYPTO_VERIFY)")
    sp.add_argument("--max-depth", type=int, default=6, help="maximum call-path search depth (default: 6)")
    sp.add_argument("--max-nodes", type=int, default=256, help="maximum call-graph nodes to include (default: 256)")
    sp.add_argument("--lab", default=None, help="optional directory containing modules.json and DLLs")
    sp.add_argument("--out-mermaid", default=None, help="optional output path for Mermaid flowchart (.mmd)")
    sp.add_argument("--out", default=None, help="optional JSON report output file")
    sp.set_defaults(func=cmd_callgraph)

    sp = sub.add_parser("snapshot-script", help="generate Frida or WinDbg context-capture script for target VM gates (v1.2)")
    common(sp)
    sp.add_argument("--at", default=None, help="target RVA/VA (defaults to top triage VM entrypoints)")
    sp.add_argument("--top-triage", type=int, default=3, help="number of top triage VM entrypoints to hook")
    sp.add_argument("--backend", choices=("frida", "windbg"), default="frida", help="script backend")
    sp.add_argument("--out", default=None, help="optional output script file")
    sp.set_defaults(func=cmd_snapshot_script)

    sp = sub.add_parser("dump", help="zero-invasion Win32 runtime module & modules.json dumper (v1.3)")
    sp.add_argument("pe", nargs="?", default=None, help="optional on-disk PE file (for header repair & entropy validation)")
    sp.add_argument("--pid", type=int, default=None, help="attach read-only to running process ID")
    sp.add_argument("--process-name", default=None, help="attach read-only to running process matching exe name")
    sp.add_argument("--module", default=None, help="specific loaded DLL/module filename to dump from host process (strict match)")
    sp.add_argument("--auto-find-host", action="store_true", help="automatically find a running process hosting PE/--module")
    sp.add_argument("--spawn", action="store_true", help="explicitly launch PE, poll until unpacked, dump, and terminate")
    sp.add_argument("--timeout", type=float, default=15.0, help="max seconds to poll for unpacking when --spawn is used")
    sp.add_argument("--settle-delay", type=float, default=0.4, help="extra settle seconds after entropy threshold is met")
    sp.add_argument("--keep-alive", action="store_true", help="do not terminate child process started via --spawn")
    sp.add_argument("--with-minidump", action="store_true", help="also write context.dmp (threads + stacks + indirect heap)")
    sp.add_argument("--full-minidump", action="store_true", help="write full-memory context.dmp via dbghelp")
    sp.add_argument("--out", default=None, help="output directory (defaults to ./vmplens_dump_<stem>)")
    sp.set_defaults(func=cmd_dump)

    sp = sub.add_parser("auto", help="one-click end-to-end automated dump, triage, diff & decompilation pipeline (v1.3)")
    common(sp, need_image=False)
    sp.add_argument("--pid", type=int, default=None, help="capture runtime dump from running process ID")
    sp.add_argument("--process-name", default=None, help="capture runtime dump from running process name")
    sp.add_argument("--spawn", action="store_true", help="explicitly launch PE, poll until unpacked, dump, and auto-terminate")
    sp.add_argument("--timeout", type=float, default=15.0, help="max seconds to wait for unpacking when --spawn is set")
    sp.add_argument("--keep-alive", action="store_true", help="keep spawned process alive after dumping")
    sp.add_argument("--with-minidump", action="store_true", help="also capture context.dmp for deep Unicorn heap/stack mounting")
    sp.add_argument("--full-minidump", action="store_true", help="capture full-memory context.dmp when dumping")
    sp.add_argument("--minidump", default=None, help="existing Windows .dmp Minidump file")
    sp.add_argument("--context", default=None, help="existing JSON context snapshot file")
    sp.add_argument("--trace", default=None, help="optional runtime API callstack trace file for LCA correlation")
    sp.add_argument("--compare-trace", default=None, help="optional comparison trace file for Pass-vs-Fail diff")
    sp.add_argument("--lab", default=None, help="optional directory containing modules.json and DLLs")
    sp.add_argument("--top-triage", type=int, default=20, help="top K business functions to rank in triage")
    sp.add_argument("--top-decompile", type=int, default=5, help="top K virtualized entrypoints to decompile & recompile")
    sp.add_argument("--mode", choices=("auto", "emulate", "static"), default="auto", help="decompiler frontend mode")
    sp.add_argument("--out", default=None, help="output directory (defaults to ./vmplens_out_<stem>)")
    sp.set_defaults(func=cmd_auto)

    sp = sub.add_parser("diagnostics", help="black-box engine defect & blind-spot telemetry report (v1.6)")
    common(sp, need_image=False)
    sp.add_argument("--lab", default=None, help="optional directory containing modules.json and DLLs")
    sp.add_argument("--minidump", default=None, help="optional Windows .dmp Minidump file")
    sp.add_argument("--decomp-json", default=None, help="optional existing decompile.json to audit")
    sp.add_argument("--with-decompile", action="store_true", help="run top-2 sample decompilation audit when --decomp-json is omitted")
    sp.add_argument("--out", default=None, help="optional JSON output file (diagnostics.json)")
    sp.set_defaults(func=cmd_diagnostics)

    sp = sub.add_parser("ui", help="launch non-blocking graphical workbench (v1.9)")
    sp.add_argument("pe", nargs="?", default=None, help="optional initial PE file to pre-load (<10ms header inspect)")
    sp.add_argument("--image", default=None, help="optional runtime dump image to pre-bind")
    sp.add_argument("--project", default=None, help="optional saved project name or ID to open directly")
    sp.add_argument("--host", default="127.0.0.1", help="loopback bind address (default: 127.0.0.1)")
    sp.add_argument("--port", type=int, default=0, help="TCP port (0 selects a free ephemeral port)")
    sp.add_argument("--browser", action="store_true", help="open in regular browser tab instead of standalone --app window")
    sp.add_argument("--no-open", action="store_true", help="start server without launching a window")
    sp.add_argument("--elevate", action="store_true", help="relaunch with Windows Administrator (UAC) privileges for full dynamic probing/injection")
    sp.add_argument("--selfcheck", action="store_true", help="run startup + fast-inspect + worker health check and exit")
    sp.set_defaults(func=cmd_ui)

    try:
        from .ttd import register_cli_subcommands as _reg_ttd_cli
        _reg_ttd_cli(sub)
    except Exception:
        pass

    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except core.PeLoadError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
