"""Wave 2 regression tests: dead features fixed, RegionSetImage, LIEF RVA, xrefs, vmt, driver_inspect, diagnostics."""

from __future__ import annotations

import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.test_acceptance import _build_synthetic_fixture  # noqa: E402
from vmplens import core, diagnostics, driver_inspect, dumper, namer, native_disasm, query_ops, vmt, xrefs  # noqa: E402
from vmplens.ui import worker as ui_worker  # noqa: E402


class TestWave2DeadFeaturesAndCoreFixes(unittest.TestCase):
    def test_cfg_auto_action_works_in_ui_worker(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vmplens_cfg_auto_") as td:
            pe_p, img_p = _build_synthetic_fixture(Path(td))
            fake_static = {"virtual_blocks": [{"block_id": "B0"}], "is_complete": True}
            with mock.patch("vmplens.devirt.trace_bytecode_cfg", return_value=dict(fake_static)):
                res = ui_worker._handle_action(
                    "cfg_auto",
                    {"pe_path": str(pe_p), "image_path": str(img_p), "at_rva": "0x1000"},
                    emit_progress=lambda _p, _m: None,
                )
            self.assertEqual(res["engine_used"], "devirt_cfg")

            # When static fails/incomplete, automatically falls back to emulate
            with mock.patch("vmplens.devirt.trace_bytecode_cfg", return_value={"virtual_blocks": [], "is_complete": False}):
                with mock.patch("vmplens.emulate.emulate_vm_function", return_value={"virtual_blocks": [{"block_id": "E0"}], "ok": True}):
                    res_fb = ui_worker._handle_action(
                        "cfg_auto",
                        {"pe_path": str(pe_p), "image_path": str(img_p), "at_rva": "0x1000"},
                        emit_progress=lambda _p, _m: None,
                    )
            self.assertEqual(res_fb["engine_used"], "emulate")

    def test_driver_inspect_actually_reads_runtime_image_dump(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vmplens_drv_img_") as td:
            pe_p, img_p = _build_synthetic_fixture(Path(td))
            # Embed a Device path + IOCTL CMP only inside runtime image.bin (not in on-disk zero-raw PE!)
            img_bytes = bytearray(Path(img_p).read_bytes())
            marker = "\\Device\\VmplensRuntimeOnlyDev\x00".encode("utf-16le")
            img_bytes[0x1200 : 0x1200 + len(marker)] = marker
            # x86 `cmp dword ptr [esp + 8], 0x00222058` -> 81 7C 24 08 58 20 22 00 (tests SIB byte!)
            sib_ioctl = b"\x81\x7c\x24\x08" + struct.pack("<I", 0x00222058)
            img_bytes[0x1300 : 0x1300 + len(sib_ioctl)] = sib_ioctl
            Path(img_p).write_bytes(bytes(img_bytes))

            prof = driver_inspect.inspect_driver_or_module(pe_p, image_path=img_p)
            self.assertIn(r"\Device\VmplensRuntimeOnlyDev", prof.get("device_names") or [])
            codes = {c["code"] for c in (prof.get("ioctl_candidates") or [])}
            self.assertIn("0x00222058", codes)

    def test_analysis_context_has_profile_and_devirt_call_schema_fixed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vmplens_qops_") as td:
            td_p = Path(td)
            pe_p, img_p = _build_synthetic_fixture(td_p)
            ctx = core.build_context(pe_p, img_p, verbose=False)
            self.assertIsNotNone(ctx.profile)

            # Verify `_load_decompile_callers_for_rva` parses real codegen.py nested schema and rejects prefix collisions
            out_dir = td_p / f"vmplens_out_{Path(pe_p).stem}"
            out_dir.mkdir(parents=True, exist_ok=True)
            (out_dir / "decompile.json").write_text(
                json.dumps(
                    {
                        "functions": [
                            {
                                "function": {
                                    "name": "vmp_sub_1420",
                                    "callsite_rva": "0x1420",
                                    "vm_enter_rva": "0x3000",
                                },
                                "pseudo_c": "int vmp_sub_1420() { return 0x100040; }",
                                "frontend_telemetry": {
                                    "external_calls": [{"api": "sub_1000", "target_va": f"0x{ctx.effective_base + 0x1000:X}"}]
                                },
                            },
                            {
                                "function": {
                                    "name": "vmp_sub_other",
                                    "callsite_rva": "0x1500",
                                    "vm_enter_rva": "0x3000",
                                },
                                "pseudo_c": "int vmp_sub_other() { return 0x100040; }",
                                "frontend_telemetry": {"external_calls": []},
                            },
                        ]
                    }
                ),
                encoding="utf-8",
            )
            hits = query_ops._load_decompile_callers_for_rva(ctx, 0x1000)
            self.assertEqual(len(hits), 1, f"Expected exact match without 0x100040 false positive: {hits}")
            self.assertEqual(hits[0]["caller_function"], "vmp_sub_1420")
            self.assertEqual(hits[0]["callsite_rva"], "0x1420")
            self.assertEqual(hits[0]["vm_enter_rva"], "0x3000")

    def test_region_set_image_multi_region_stitch_and_target_dll_base_voting(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vmplens_regset_") as td:
            td_p = Path(td)
            # Host app.exe has 4 regions at 0x00400000; target foo.dll has 2 contiguous regions at 0x10000000
            regs = []
            for i in range(4):
                b = 0x00400000 + i * 0x1000
                (td_p / f"private_{b:08x}.bin").write_bytes(b"E" * 0x1000)
                regs.append({"base": b, "alloc": 0x00400000, "size": 0x1000, "module": r"C:\app\host.exe"})
            (td_p / "private_10001000.bin").write_bytes(b"A" * 0x1000)
            (td_p / "private_10002000.bin").write_bytes(b"B" * 0x1000)
            regs.append({"base": 0x10001000, "alloc": 0x10000000, "size": 0x1000, "module": r"C:\app\foo.dll"})
            regs.append({"base": 0x10002000, "alloc": 0x10000000, "size": 0x1000, "module": r"C:\app\foo.dll"})
            (td_p / "regions.json").write_text(json.dumps(regs), encoding="utf-8")

            fake_sample = core.SampleIdentity(
                path=td_p / "foo.dll",
                sha256="0" * 64,
                size=0x3000,
                base=0x10000000,
                sections=(core.Section(".text", 0x1000, 0x2000, 0x400, 0x2000),),
                arch=core.Arch.X86,
            )
            rsi = core.RegionSetImage.from_path(td_p, fake_sample)
            self.assertEqual(rsi.image_base, 0x10000000, "Target DLL base was hijacked by host.exe!")
            stitched = core.section_bytes(rsi, fake_sample.sections[0])
            self.assertEqual(len(stitched), 0x2000)
            self.assertEqual(stitched[:4], b"AAAA")
            self.assertEqual(stitched[0x1000:0x1004], b"BBBB")

    def test_in_vmp_excludes_zero_raw_dot_text(self) -> None:
        sample = core.SampleIdentity(
            path=Path("packed.exe"),
            sha256="0" * 64,
            size=0x10000,
            base=0x400000,
            sections=(
                core.Section(".text", 0x1000, 0x5000, 0, 0),
                core.Section(".vmp0", 0x6000, 0x5000, 0, 0),
            ),
            arch=core.Arch.X86,
        )
        self.assertFalse(sample.in_vmp(0x1000), "Zero-raw .text must NOT be treated as a VMP section")
        self.assertTrue(sample.in_vmp(0x6000))
        self.assertEqual([s.name for s in sample.vmp_sections], [".vmp0"])

    def test_xrefs_filter_handles_invalid_regex_and_vmt_ignores_local_ebp_call(self) -> None:
        rep = {
            "api_xrefs": [{"api": "foo.dll!operator[]", "module": "foo.dll", "callsites": [], "stub_types": []}],
            "function_xrefs": [],
            "vm_xrefs": [],
            "string_xrefs": [],
            "constant_xrefs": [],
            "summary": {},
        }
        filtered = xrefs.filter_xrefs_report(rep, query="operator[]")
        self.assertEqual(len(filtered["api_xrefs"]), 1)

        # vmt._extract_this_accesses must NOT treat `call dword ptr [ebp - 4]` as a VMT dispatch!
        insns = [
            (0x1000, "mov", "eax, dword ptr [ecx + 0x10]", 3),
            (0x1003, "call", "dword ptr [ebp - 4]", 3),
            (0x1006, "ret", "", 1),
        ]
        _fe, slots, _consts, _rp = vmt._extract_this_accesses(insns, core.Arch.X86)
        self.assertEqual(slots, [])

        # native_disasm._VMT_CALL_RE must match x64 r8 and r9
        self.assertIsNotNone(native_disasm._VMT_CALL_RE.match("qword ptr [r8 + 0x50]"))
        self.assertIsNotNone(native_disasm._VMT_CALL_RE.match("qword ptr [r9 + 0x18]"))

    def test_diagnostics_reports_failed_keystone_assembly_as_false(self) -> None:
        decomp = {
            "functions": [
                {
                    "function": {"name": "vmp_sub_1", "fidelity": "complete"},
                    "pseudo_c": "int vmp_sub_1(){return 0;}",
                    "native_recompilation": {"assembler_error": "KS_ERR_ASM_MNEMONICFAIL", "machine_code_size": 0},
                }
            ]
        }
        auds, _ = diagnostics._audit_decompiled_functions(decomp)
        self.assertEqual(len(auds), 1)
        self.assertFalse(auds[0]["native_recompilation_ok"])

    def test_dumper_header_repair_preserves_headers_over_4kb(self) -> None:
        # Build a disk PE with SizeOfHeaders=0x2000 and first section at RVA 0x2000
        disk = bytearray(0x3000)
        disk[0:2] = b"MZ"
        struct.pack_into("<I", disk, 0x3C, 0x80)
        disk[0x80:0x84] = b"PE\x00\x00"
        struct.pack_into("<HHIIIHH", disk, 0x84, 0x8664, 1, 0, 0, 0, 0xF0, 0x22)
        opt = 0x98
        struct.pack_into("<H", disk, opt, 0x20B)
        struct.pack_into("<Q", disk, opt + 24, 0x140000000)
        struct.pack_into("<I", disk, opt + 56, 0x5000)
        struct.pack_into("<I", disk, opt + 60, 0x2000)
        sec_off = opt + 0xF0
        disk[sec_off : sec_off + 8] = b".text\x00\x00\x00"
        struct.pack_into("<IIII", disk, sec_off + 8, 0x1000, 0x2000, 0x1000, 0x2000)
        disk[0x1500:0x1508] = b"HDR_TAIL"

        wiped_dump = bytearray(0x3000)
        info = dumper.repair_and_rebase_pe_header(wiped_dump, 0x140000000, bytes(disk))
        self.assertTrue(info["header_repaired"])
        self.assertEqual(bytes(wiped_dump[0x1500:0x1508]), b"HDR_TAIL")


if __name__ == "__main__":
    unittest.main(verbosity=2)
