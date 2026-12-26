"""End-to-end acceptance: run every CLI command and assert the output is real.

The unit tests pin individual rules; this pins the pipeline.  It launches the CLI as a
subprocess for each command, so it also catches import errors, argument wiring and
path handling that an in-process call would miss.

Requires the optional samples:

    VMPLENS_SAMPLE_PE      a protected PE
    VMPLENS_SAMPLE_IMAGE   a runtime dump taken after materialisation

Without them every case is reported SKIPPED, not passed -- the same rule the MCP selftest
follows -- unless ``--synthetic`` is passed to build a self-contained synthetic protected PE
and runtime dump fixture on the fly for CI / offline pipeline verification.

Run:
    python tests/test_acceptance.py
    python tests/test_acceptance.py --synthetic
"""
from __future__ import annotations

import json
import os
import struct
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# Step 19 imports `vmplens.emulate` in-process: when launched as `python tests/test_acceptance.py`
# (the documented invocation) `sys.path[0]` is `tests/`, not the repo root, so make ROOT importable
# exactly like the pytest rootdir conftest would (otherwise the run aborts at step 19 with exit 1).
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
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


def _build_synthetic_fixture(tmp: Path) -> tuple[str, str]:
    """Create a valid zero-raw `.text` + `.vmp0` PE32 and materialised runtime dump."""
    vsize_vmp = 0x110000  # >1 MiB zero-raw VM body -> triggers high-confidence VMP fingerprint
    size_of_image = 0x3000 + vsize_vmp

    pe_buf = bytearray(0x800)
    pe_buf[0:2] = b"MZ"
    struct.pack_into("<I", pe_buf, 0x3C, 0x80)
    pe_buf[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", pe_buf, 0x84, 0x014C, 3, 0, 0, 0, 0xE0, 0x0102)
    struct.pack_into("<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII", pe_buf, 0x98,
                     0x10B, 14, 0, 0x1000, 0x1000, 0, 0x3000, 0x1000, 0x2000,
                     0x400000, 0x1000, 0x200, 6, 0, 0, 0, 6, 0,
                     0, size_of_image, 0x400, 0, 3, 0, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    sec_off = 0x98 + 0xE0
    secs = [
        (b".text\x00\x00\x00", 0x1000, 0x1000, 0, 0, 0x60000020),        # zero-raw `.text`!
        (b".data\x00\x00\x00", 0x1000, 0x2000, 0x200, 0x400, 0xC0000040),
        (b".vmp0\x00\x00\x00", vsize_vmp, 0x3000, 0, 0, 0xE0000020),     # >1 MiB zero-raw `.vmp0`!
    ]
    for idx, (nm, vs, va, rs, rp, ch) in enumerate(secs):
        off = sec_off + idx * 40
        pe_buf[off : off + 8] = nm
        struct.pack_into("<IIIIIIHHI", pe_buf, off + 8, vs, va, rs, rp, 0, 0, 0, 0, ch)

    pe_path = tmp / "synth_protected.exe"
    pe_path.write_bytes(bytes(pe_buf))

    dump = bytearray(size_of_image)
    dump[:0x400] = pe_buf[:0x400]
    # Fill `.text` and full `.vmp0` background with deterministic high-entropy bytes so `validate_runtime_dump` passes
    block4k = bytes(((i * 73 + (i >> 3) * 19 + 41) & 0xFF) for i in range(0x1000))
    dump[0x1000:0x2000] = block4k
    for off_v in range(0x3000, size_of_image, 0x1000):
        end_v = min(size_of_image, off_v + 0x1000)
        dump[off_v:end_v] = block4k[: end_v - off_v]

    # `.text` function at 0x1000 with `90 E9` import stub call, `IOCTL` cmp, and `VM_ENTER` call + `test al, al; jnz`
    dump[0x1000:0x1003] = bytes.fromhex("55 8BEC")
    dump[0x1003:0x1008] = bytes.fromhex("3D 80400700")  # cmp eax, 0x00074080
    dump[0x1008:0x100A] = b"\x90\xe9"
    struct.pack_into("<i", dump, 0x100A, 0x3100 - (0x1008 + 6))
    dump[0x1010] = 0x68
    struct.pack_into("<I", dump, 0x1011, 0x404200)
    dump[0x1015] = 0xE8
    struct.pack_into("<i", dump, 0x1016, 0x3400 - (0x1010 + 10))
    dump[0x101A:0x1020] = bytes.fromhex("84C0 7501 90 C3")

    # Second VM_ENTER callsite at 0x1040 so `min_callers=2` discovers 0x3400
    dump[0x1040:0x1043] = bytes.fromhex("55 8BEC")
    dump[0x1043] = 0x68
    struct.pack_into("<I", dump, 0x1044, 0x404200)
    dump[0x1048] = 0xE8
    struct.pack_into("<i", dump, 0x1049, 0x3400 - (0x1043 + 10))
    dump[0x104D:0x104F] = bytes.fromhex("5D C3")

    # VMP `CALL_STUB` at 0x3100 + decrypted table at 0x2800 (`.data`)
    dump[0x3100:0x310F] = bytes.fromhex("50 8344240401 A1 00284000 870424 C3")
    struct.pack_into("<I", dump, 0x2800, 0x76001234)

    # Extra `90 E9` entries -> handler-like chains in `.vmp0` so census/ir/traces/semantics have rich shapes
    dump[0x1060:0x1062] = b"\x90\xe9"
    struct.pack_into("<i", dump, 0x1062, 0x3200 - (0x1060 + 6))
    dump[0x3200:0x320C] = bytes.fromhex("8B4500 034504 894504 870424 C3")

    # VM_ENTER at 0x3400 -> VPUSH_IMM at 0x3600 -> VM_EXIT at 0x3700
    vm_enter = bytes.fromhex(
        "50 51 52 53 55 56 57 9C B9 00000000 51 8B6C2428 01CD 89E7 81ECC0000000 "
        "89EB 8D35 00354000 83ED04 8B4500 31D8 31C3 01C6 FFE6"
    )
    dump[0x3400 : 0x3400 + len(vm_enter)] = vm_enter
    h_push = bytes.fromhex(
        "83ED04 8B4500 31D8 35 11111111 31C3 83EF04 8907 "
        "8D35 00364000 83ED04 8B4500 31D8 31C3 01C6 FFE6"
    )
    dump[0x3600 : 0x3600 + len(h_push)] = h_push
    dump[0x3700:0x3710] = bytes.fromhex("89FC 59 9D 5F 5E 5D 5B 5A 59 58 C20400")

    k0 = 0x404200
    struct.pack_into("<I", dump, 0x41FC, 0x100 ^ k0)
    k1 = k0 ^ 0x100
    struct.pack_into("<I", dump, 0x41F8, (0xABCD1234 ^ 0x11111111) ^ k1)
    k2 = k1 ^ 0xABCD1234
    struct.pack_into("<I", dump, 0x41F4, 0x100 ^ k2)

    # `.data` runtime strings & RFC-4122 GUID for `diff`
    dump[0x2040:0x2058] = b"RuntimeMaterialisedStr\x00\x00"
    dump[0x2080:0x2090] = uuid.UUID("d3b07384-d113-4ec6-a7dc-e09f12345678").bytes_le

    img_path = tmp / "synth_dump.bin"
    img_path.write_bytes(bytes(dump))
    return str(pe_path), str(img_path)


def main() -> int:
    print("=== VMPLens acceptance ===")
    use_synth = "--synthetic" in sys.argv
    tmp = Path(tempfile.mkdtemp(prefix="vmplens_acc_"))

    if use_synth:
        pe_target, img_target = _build_synthetic_fixture(tmp)
        print(f"mode: synthetic fixture ({pe_target})")
    elif PE and IMG and Path(PE).is_file() and Path(IMG).is_file():
        pe_target, img_target = PE, IMG
    else:
        print("SKIPPED: set VMPLENS_SAMPLE_PE and VMPLENS_SAMPLE_IMAGE (or pass --synthetic) to run")
        print("         these are not passes -- the pipeline is untested without samples")
        return 0

    # 1. detect needs no image
    rc, out = run(["detect", pe_target])
    check("detect", rc == 0 and "is_vmp" in out and "confidence" in out,
          out.strip().splitlines()[1] if len(out.strip().splitlines()) > 1 else "")

    # 2. entries
    rc, out = run(["entries", pe_target, "--image", img_target, "--limit", "3"])
    check("entries", rc == 0 and "entries:" in out,
          next((l for l in out.splitlines() if l.startswith("entries:")), ""))

    # 3. census -- must disclose coverage and traits
    rc, out = run(["census", pe_target, "--image", img_target])
    has_cov = "coverage:" in out
    has_traits = "traits:" in out
    check("census", rc == 0 and has_cov and has_traits,
          "coverage disclosed" if has_cov else "coverage missing")

    # 4. ir -- two artefacts
    ir_dir = tmp / "ir"
    rc, out = run(["ir", pe_target, "--image", img_target, "--out", str(ir_dir)])
    listing = ir_dir / "ir_listing.txt"
    stats = ir_dir / "ir_stats.json"
    ok = rc == 0 and listing.is_file() and stats.is_file()
    n = len(listing.read_text(encoding="utf-8").splitlines()) if listing.is_file() else 0
    check("ir", ok, f"listing_lines={n}")

    # 5. traces -- the sequence view
    tr_dir = tmp / "traces"
    rc, out = run(["traces", pe_target, "--image", img_target, "--out", str(tr_dir)])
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
    rc, out = run(["cfg", pe_target, "--image", img_target, "--out", str(cfg_dir)])
    edges = cfg_dir / "cfg_edges.txt"
    ok = rc == 0 and edges.is_file() and "roots" in out
    check("cfg", ok, next((l.strip() for l in out.splitlines() if l.startswith("edges")), ""))

    # 7. semantics -- roles derived from effects
    sem_dir = tmp / "sem"
    rc, out = run(["semantics", pe_target, "--image", img_target, "--out", str(sem_dir)])
    sem = sem_dir / "semantics.json"
    ok = rc == 0 and sem.is_file() and "most_read" in out
    check("semantics", ok, "roles printed" if "most_read" in out else "")

    # 8. vjcc -- must refuse or report with a reason
    rc, out = run(["vjcc", pe_target, "--image", img_target])
    check("vjcc", rc == 0 and "trustworthy" in out,
          next((l.strip() for l in out.splitlines() if "trustworthy" in l), ""))

    # 9. merge-edges -- consumes an edge file and/or --from-devirt
    edge_file = tmp / "edges.txt"
    edge_file.write_text("# synthetic\n0x00151570 -> 0x00431234\n", encoding="utf-8")
    rc, out = run(["merge-edges", pe_target, "--image", img_target, "--edges", str(edge_file)])
    check("merge-edges", rc == 0 and "coverage before" in out and "coverage after" in out,
          next((l.strip() for l in out.splitlines() if l.startswith("gain")), ""))

    # 10. resolve -- M1/M4 relocation & import stub resolution
    rc, out = run(["resolve", pe_target, "--image", img_target, "--limit", "10"])
    check("resolve", rc == 0 and "by_stub_type" in out,
          next((l.strip() for l in out.splitlines() if l.startswith("resolved")), ""))

    # 11. mechanisms -- M2-M10 whole-binary mechanism profile
    mech_json = tmp / "mech.json"
    rc, out = run(["mechanisms", pe_target, "--image", img_target, "--out", str(mech_json)])
    check("mechanisms", rc == 0 and "M2 architecture" in out and "M10 page profile" in out,
          next((l.strip() for l in out.splitlines() if l.startswith("M2 architecture")), ""))

    # 12. vmt -- M11 C++ VMT callsite & table analysis
    rc, out = run(["vmt", pe_target, "--image", img_target, "--slot", "0x50"])
    check("vmt", rc == 0 and "methods" in out,
          next((l.strip() for l in out.splitlines() if l.startswith("methods")), ""))

    # 13. devirt -- O2 static bytecode stream devirtualizer
    devirt_at = "0x1000"
    if mech_json.is_file():
        md = json.loads(mech_json.read_text(encoding="utf-8"))
        insts = (md.get("M7_context_frames") or {}).get("vm_instances") or []
        if insts:
            devirt_at = insts[0]["enter_rva"]
    rc, out = run(["devirt", pe_target, "--image", img_target, "--at", devirt_at, "--steps", "16"])
    check("devirt", rc == 0 and "steps_decoded:" in out and "stop_reason=" in out,
          next((l.strip() for l in out.splitlines() if l.startswith("steps_decoded:")), ""))

    # 14. devirt --cfg --solve -- P2 Virtual CFG builder
    rc, out = run(["devirt", pe_target, "--image", img_target, "--at", devirt_at, "--steps", "16", "--cfg", "--solve"])
    check("devirt --cfg", rc == 0 and "virtual_cfg" in out and "blocks=" in out,
          next((l.strip() for l in out.splitlines() if l.startswith("virtual_cfg")), ""))

    # 15. xrefs -- O7 bidirectional API + VM_ENTER + string/IOCTL cross-reference graph
    rc, out = run(["xrefs", pe_target, "--image", img_target, "--limit", "15"])
    check("xrefs", rc == 0 and "apis" in out and "vm_hubs" in out,
          next((l.strip() for l in out.splitlines() if l.startswith("apis")), ""))

    # 16. triage -- P0 business-logic triage engine
    tri_json = tmp / "triage.json"
    rc, out = run(["triage", pe_target, "--image", img_target, "--top", "10", "--out", str(tri_json)])
    check("triage", rc == 0 and "functions" in out and tri_json.is_file(),
          next((l.strip() for l in out.splitlines() if l.startswith("functions")), ""))

    # 17. correlate -- P1 callstack LCA & trace correlation
    trace_file = tmp / "trace.jsonl"
    trace_file.write_text(
        json.dumps({"api": "DeviceIoControl", "backtrace": ["0x40100E"]}) + "\n"
        + json.dumps({"api": "MessageBoxW", "backtrace": ["0x40101A"]}) + "\n",
        encoding="utf-8",
    )
    rc, out = run(["correlate", pe_target, "--image", img_target, "--trace", str(trace_file)])
    check("correlate", rc == 0 and "lca_gates" in out and "events=" in out,
          next((l.strip() for l in out.splitlines() if l.startswith("session_base")), ""))

    # 18. diff -- P1 runtime dump vs disk PE image differ
    rc, out = run(["diff", pe_target, "--image", img_target])
    check("diff", rc == 0 and "new_guids" in out and "new_strings" in out,
          next((l.strip() for l in out.splitlines() if l.startswith("new_guids")), ""))

    # 19. emulate -- v1.2 hardened Unicorn+Z3 concolic micro-emulator
    from vmplens import emulate as _emu_check
    rc, out = run(["emulate", pe_target, "--image", img_target, "--at", devirt_at, "--max-paths", "2"])
    if _emu_check.unicorn_available():
        check("emulate", rc == 0 and "fidelity=" in out and "paths" in out,
              next((l.strip() for l in out.splitlines() if l.startswith("paths")), ""))
    else:
        check("emulate", rc == 1 and "unicorn package is not installed" in out,
              "graceful fallback (optional unicorn extra not installed)")

    # 20. decompile -- v1.2 6-pass SSA optimizer -> Pseudo-C + Keystone `.devirt` PE
    out_c = tmp / "devirt.c"
    out_pe = tmp / "synth_devirt.exe"
    rc, out = run(["decompile", pe_target, "--image", img_target, "--top-triage", "1",
                   "--out-c", str(out_c), "--out-pe", str(out_pe)])
    check("decompile", rc == 0 and out_c.is_file() and out_pe.is_file() and "return" in out,
          f"c_bytes={out_c.stat().st_size if out_c.is_file() else 0} pe={out_pe.is_file()}")

    # 21. snapshot-script -- v1.2 Frida / WinDbg context capture script generator
    snap_js = tmp / "capture.js"
    rc, out = run(["snapshot-script", pe_target, "--image", img_target, "--backend", "frida", "--out", str(snap_js)])
    check("snapshot-script", rc == 0 and snap_js.is_file() and "Interceptor.attach" in snap_js.read_text(encoding="utf-8"),
          next((l.strip() for l in out.splitlines() if l.startswith("backend")), ""))

    # 22. dump -- v1.3 zero-invasion Win32 runtime module & modules.json dumper
    if sys.platform == "win32":
        dump_dir = tmp / "live_dump"
        rc, out = run(["dump", sys.executable, "--pid", str(os.getpid()), "--out", str(dump_dir)])
        check("dump", rc == 0 and (dump_dir / "image.bin").is_file() and (dump_dir / "modules.json").is_file(),
              next((l.strip() for l in out.splitlines() if l.startswith("modules_json")), ""))
    else:
        check("dump", True, "skipped on non-win32 host")

    # 23. auto -- v1.3 one-click end-to-end automated pipeline (+ v1.6 diagnostics.json + v1.7 AI_CONTEXT.md)
    auto_dir = tmp / "auto_out"
    rc, out = run(["auto", pe_target, "--image", img_target, "--top-decompile", "1", "--out", str(auto_dir)])
    check("auto", rc == 0 and (auto_dir / "SUMMARY.md").is_file() and (auto_dir / "auto_report.json").is_file()
          and (auto_dir / "diagnostics.json").is_file() and (auto_dir / "AI_CONTEXT.md").is_file(),
          next((l.strip() for l in out.splitlines() if l.startswith("status")), ""))

    # 24. ui --selfcheck -- v1.5 non-blocking workbench server + fast inspect + isolated worker health
    rc, out = run(["ui", pe_target, "--image", img_target, "--selfcheck"])
    check("ui --selfcheck", rc == 0 and "selfcheck    : ok=True" in out,
          next((l.strip() for l in out.splitlines() if l.startswith("selfcheck")), ""))

    # 25. diagnostics -- v1.6 black-box engine defect & blind-spot telemetry report
    diag_json = tmp / "diag_cli.json"
    rc, out = run(["diagnostics", pe_target, "--image", img_target, "--with-decompile", "--out", str(diag_json)])
    check("diagnostics", rc == 0 and diag_json.is_file() and "defect_tags  :" in out,
          next((l.strip() for l in out.splitlines() if l.startswith("defect_tags")), ""))

    # 26. disasm -- v1.7 deobfuscated native/hybrid function disassembler
    disasm_json = tmp / "disasm_cli.json"
    rc, out = run(["disasm", pe_target, "--image", img_target, "--at", "0x1000", "--out", str(disasm_json)])
    check("disasm", rc == 0 and disasm_json.is_file() and "function     :" in out,
          next((l.strip() for l in out.splitlines() if l.startswith("function")), ""))

    # 27. sweep-callsites -- v1.15 cross-section callsite & argument/command-matrix sweeper
    sweep_json = tmp / "sweep_cli.json"
    rc, out = run(["sweep-callsites", pe_target, "--image", img_target, "--targets", devirt_at, "--out", str(sweep_json)])
    check("sweep-callsites", rc == 0 and sweep_json.is_file() and "total_callsites=" in out,
          next((l.strip() for l in out.splitlines() if l.startswith("sample")), ""))

    passed = sum(1 for _, ok, _ in results if ok)
    print(f"\n{passed}/{len(results)} passed")
    print(f"artefacts under {tmp}")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
