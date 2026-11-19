"""End-to-end acceptance: run every CLI command and assert the output is real.

The unit tests pin individual rules; this pins the pipeline.  It launches the CLI as a
subprocess for each command, so it also catches import errors, argument wiring and
path handling that an in-process call would miss.

Requires the optional samples:

    VMPLENS_SAMPLE_PE      a protected PE
    VMPLENS_SAMPLE_IMAGE   a runtime dump taken after materialisation

Without them every case is reported SKIPPED, not passed -- the same rule the MCP selftest
follows.

Run:  python tests/test_acceptance.py
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PE = os.environ.get("VMPLENS_SAMPLE_PE", "")
IMG = os.environ.get("VMPLENS_SAMPLE_IMAGE", "")

results: list[tuple[str, bool, str]] = []


def run(args: list[str], timeout: int = 1800) -> tuple[int, str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT)
    p = subprocess.run([sys.executable, "-m", "vmplens", *args],
                       capture_output=True, text=True, timeout=timeout, env=env,
                       cwd=str(ROOT))
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def check(name: str, ok: bool, detail: str = "") -> None:
    results.append((name, ok, detail))
    print(f"  {'PASS' if ok else 'FAIL'}  {name:<28} {detail}")


def main() -> int:
    print("=== VMPLens acceptance ===")
    if not (PE and IMG and Path(PE).is_file() and Path(IMG).is_file()):
        print("SKIPPED: set VMPLENS_SAMPLE_PE and VMPLENS_SAMPLE_IMAGE to run")
        print("         these are not passes -- the pipeline is untested without samples")
        return 0

    tmp = Path(tempfile.mkdtemp(prefix="vmplens_acc_"))

    # 1. detect needs no image
    rc, out = run(["detect", PE])
    check("detect", rc == 0 and "is_vmp" in out and "confidence" in out,
          out.strip().splitlines()[1] if len(out.strip().splitlines()) > 1 else "")

    # 2. entries
    rc, out = run(["entries", PE, "--image", IMG, "--limit", "3"])
    check("entries", rc == 0 and "entries:" in out,
          [l for l in out.splitlines() if l.startswith("entries:")][:1] or "")

    # 3. census -- must disclose coverage and compounds
    rc, out = run(["census", PE, "--image", IMG])
    has_cov = "coverage:" in out
    has_traits = "traits:" in out
    check("census", rc == 0 and has_cov and has_traits,
          "coverage disclosed" if has_cov else "coverage missing")

    # 4. ir -- two artefacts
    ir_dir = tmp / "ir"
    rc, out = run(["ir", PE, "--image", IMG, "--out", str(ir_dir)])
    listing = ir_dir / "ir_listing.txt"
    stats = ir_dir / "ir_stats.json"
    ok = rc == 0 and listing.is_file() and stats.is_file()
    n = len(listing.read_text(encoding="utf-8").splitlines()) if listing.is_file() else 0
    check("ir", ok, f"listing_lines={n}")

    # 5. traces -- the sequence view
    tr_dir = tmp / "traces"
    rc, out = run(["traces", PE, "--image", IMG, "--out", str(tr_dir)])
    tstats = tr_dir / "ir_traces_stats.json"
    ok = rc == 0 and tstats.is_file()
    detail = ""
    if ok:
        d = json.loads(tstats.read_text(encoding="utf-8"))
        ok = d.get("entries", 0) > 0 and "trait_positions" in d
        detail = f"entries={d.get('entries')} partial={d.get('partial')}"
    check("traces", ok, detail)

    # 6. cfg -- forest property must be reported
    cfg_dir = tmp / "cfg"
    rc, out = run(["cfg", PE, "--image", IMG, "--out", str(cfg_dir)])
    edges = cfg_dir / "cfg_edges.txt"
    ok = rc == 0 and edges.is_file() and "roots" in out
    check("cfg", ok, next((l.strip() for l in out.splitlines() if l.startswith("edges")), ""))

    # 7. semantics -- roles derived from effects
    sem_dir = tmp / "sem"
    rc, out = run(["semantics", PE, "--image", IMG, "--out", str(sem_dir)])
    sem = sem_dir / "semantics.json"
    ok = rc == 0 and sem.is_file() and "most_read" in out
    check("semantics", ok, "roles printed" if "most_read" in out else "")

    # 8. vjcc -- must refuse or report with a reason
    rc, out = run(["vjcc", PE, "--image", IMG])
    check("vjcc", rc == 0 and "trustworthy" in out,
          next((l.strip() for l in out.splitlines() if "trustworthy" in l), ""))

    # 9. merge-edges -- consumes an edge file; gain may be zero, that is a valid answer
    edge_file = tmp / "edges.txt"
    edge_file.write_text("# synthetic\n0x00151570 -> 0x00431234\n", encoding="utf-8")
    rc, out = run(["merge-edges", PE, "--image", IMG, "--edges", str(edge_file)])
    check("merge-edges", rc == 0 and "coverage before" in out and "coverage after" in out,
          next((l.strip() for l in out.splitlines() if l.startswith("gain")), ""))

    # 10. resolve -- M1/M4 relocation & import stub resolution
    rc, out = run(["resolve", PE, "--image", IMG, "--limit", "10"])
    check("resolve", rc == 0 and "by_stub_type" in out,
          next((l.strip() for l in out.splitlines() if l.startswith("resolved")), ""))

    # 11. mechanisms -- M2-M10 whole-binary mechanism profile
    rc, out = run(["mechanisms", PE, "--image", IMG])
    check("mechanisms", rc == 0 and "M2 architecture" in out and "M10 page profile" in out,
          next((l.strip() for l in out.splitlines() if l.startswith("M2 architecture")), ""))

    # 12. vmt -- M11 C++ VMT callsite & table analysis
    rc, out = run(["vmt", PE, "--image", IMG, "--slot", "0x50"])
    check("vmt", rc == 0 and "methods" in out,
          next((l.strip() for l in out.splitlines() if l.startswith("methods")), ""))

    # 13. devirt -- O2 static bytecode stream devirtualizer
    mech_json = tmp / "mech.json"
    run(["mechanisms", PE, "--image", IMG, "--out", str(mech_json)])
    devirt_at = "0x1000"
    if mech_json.is_file():
        md = json.loads(mech_json.read_text(encoding="utf-8"))
        insts = (md.get("M7_context_frames") or {}).get("vm_instances") or []
        if insts:
            devirt_at = insts[0]["enter_rva"]
    rc, out = run(["devirt", PE, "--image", IMG, "--at", devirt_at, "--steps", "16"])
    check("devirt", rc == 0 and "steps_decoded:" in out and "stop_reason=" in out,
          next((l.strip() for l in out.splitlines() if l.startswith("steps_decoded:")), ""))

    # 14. xrefs -- O7 bidirectional API + VM_ENTER cross-reference graph
    rc, out = run(["xrefs", PE, "--image", IMG, "--limit", "15"])
    check("xrefs", rc == 0 and "apis" in out and "vm_hubs" in out,
          next((l.strip() for l in out.splitlines() if l.startswith("apis")), ""))

    passed = sum(1 for _, ok, _ in results if ok)
    print(f"\n{passed}/{len(results)} passed")
    print(f"artefacts under {tmp}")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
