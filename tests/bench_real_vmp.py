"""Layer 4 optional real-sample multi-version benchmark gate (env-var gated).

Runs VMPLens across a user-supplied directory of locally compiled VMProtect benchmark
binaries without embedding any machine-specific paths or third-party targets inside the
open-source repository.

Usage:
    set VMPLENS_BENCH_DIR=/path/to/local/vmp_bench
    python tests/bench_real_vmp.py

Expected optional ``bench_manifest.json`` inside ``VMPLENS_BENCH_DIR`` (a JSON list of objects):
    [
      {
        "label": "VMP 3.11.0 x64",
        "pe": "demo_x64_vmp311.exe",
        "image": "out_x64_vmp311/dump/image.bin",
        "fn_rva": "0x148F",
        "vmt_rva": "0x17418",
        "expect_profile": "vmp_38_plus_table_rel",
        "expect_m2": "vtTableRel",
        "min_devirt_steps": 32,
        "max_emu_sec": 1.0
      }
    ]
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from vmplens import core, correlate, devirt, emulate, semantics, triage, vmt


def run_benchmark(bench_dir: Path, manifest_path: Path) -> int:
    entries = json.loads(manifest_path.read_text(encoding="utf-8"))
    failures: list[str] = []

    for item in entries:
        label = str(item["label"])
        pe = bench_dir / item["pe"]
        img = (bench_dir / item["image"]) if item.get("image") else None
        fn_rva = int(str(item.get("fn_rva", "0")), 0)
        vmt_rva = int(str(item.get("vmt_rva", "0")), 0)

        if not pe.is_file():
            print(f"  SKIP  {label}: missing {pe.name}")
            continue

        sample = core.load_sample(pe)
        fp = core.detect(sample)
        ctx = core.build_context(pe, img, verbose=False)
        mech = semantics.scan_vm_mechanisms(pe, image_path=img, ctx=ctx)
        prof_gen = str((mech.get("vmp_profile") or {}).get("generation") or "")
        m2 = str(mech["M2_vm_architecture"]["dominant_type"])
        m6 = int(mech["M6_check_stack_anchors"]["count"])
        m7 = int(mech["M7_context_frames"]["vm_enter_count"])

        res_st = semantics.resolve_all_stubs(pe, image_path=img, limit=50, ctx=ctx)
        res_ok = res_st["resolved_count"]
        res_cand = res_st.get("import_stub_candidates", res_st["total_entries_checked"])

        dev_steps = 0
        dt_dev = 0.0
        if fn_rva:
            t0 = time.perf_counter()
            cfg = devirt.trace_bytecode_cfg(
                pe, image_path=img, at_rva=fn_rva, max_blocks=8, max_steps_per_block=64, solve_constraints=False, ctx=ctx
            )
            dt_dev = time.perf_counter() - t0
            dev_steps = sum(b["steps_decoded"] for b in (cfg.get("virtual_blocks") or []))

        dt_emu = 0.0
        if fn_rva and emulate.unicorn_available():
            t1 = time.perf_counter()
            emulate.emulate_vm_function(
                pe,
                image_path=img,
                at_rva=fn_rva,
                explore_branches=False,
                force_predicates=False,
                max_paths=1,
                max_insns_per_path=3000,
                ctx=ctx,
            )
            dt_emu = time.perf_counter() - t1

        vmt_rank = -1
        if vmt_rva:
            disc = vmt.discover_vmts(ctx.image, ctx.sample, min_entries=4, max_tables=20)
            rvas = [d.table_rva for d in disc]
            vmt_rank = (rvas.index(vmt_rva) + 1) if vmt_rva in rvas else -1

        tri = triage.triage_binary(pe, image_path=img, top_k=5, preview_devirt_top=0, ctx=ctx)
        n_tri = len(tri.get("ranked_functions") or [])
        n_guids = len(correlate.diff_images(pe, img).get("new_runtime_guids") or []) if img is not None else 0

        print(
            f"  {label:16s} | det={fp.is_vmp}/{fp.confidence:.2f} | prof={prof_gen:21s} | "
            f"M2={m2:10s} M6={m6:2d} M7={m7:2d} | res={res_ok}/{res_cand} | "
            f"devirt={dev_steps:2d}@{dt_dev:.2f}s | emu={dt_emu:.2f}s | vmt#{vmt_rank} | tri={n_tri} | guids={n_guids}"
        )

        if not fp.is_vmp:
            failures.append(f"{label}: detect returned False")
        if item.get("expect_profile") and prof_gen != item["expect_profile"]:
            failures.append(f"{label}: profile={prof_gen}, expected {item['expect_profile']}")
        if item.get("expect_m2") and m2 != item["expect_m2"]:
            failures.append(f"{label}: M2={m2}, expected {item['expect_m2']}")
        if item.get("min_devirt_steps") and dev_steps < int(item["min_devirt_steps"]):
            failures.append(f"{label}: devirt steps={dev_steps} < {item['min_devirt_steps']}")
        if item.get("max_emu_sec") and dt_emu > float(item["max_emu_sec"]):
            failures.append(f"{label}: emu={dt_emu:.2f}s > {item['max_emu_sec']}s")
        if vmt_rva and item.get("expect_vmt_rank") and vmt_rank != int(item["expect_vmt_rank"]):
            failures.append(f"{label}: vmt_rank={vmt_rank}, expected {item['expect_vmt_rank']}")

    if failures:
        print("\nBENCHMARK REGRESSIONS:")
        for f in failures:
            print(f"  FAIL  {f}")
        return 1
    print("\nAll Layer-4 real-VMP benchmark gates PASSED.")
    return 0


def main() -> int:
    raw_dir = os.environ.get("VMPLENS_BENCH_DIR", "").strip()
    if not raw_dir:
        print("SKIP: set VMPLENS_BENCH_DIR (and optional VMPLENS_BENCH_MANIFEST) to run Layer-4 real-VMP benchmark.")
        return 0
    bdir = Path(raw_dir)
    manifest = Path(os.environ.get("VMPLENS_BENCH_MANIFEST", str(bdir / "bench_manifest.json")))
    if not manifest.is_file():
        print(f"SKIP: manifest not found at {manifest}")
        return 0
    return run_benchmark(bdir, manifest)


if __name__ == "__main__":
    raise SystemExit(main())
