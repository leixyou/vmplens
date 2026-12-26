"""Regression tests for VMPLens v1.15 static & crash forensics enhancements:
  1. Pure-Python `.ecxr` Minidump exception forensics & WOW64 `TEB64 + 0x1488` TLS guest context fallback
  2. Cross-section callgraph (`INTERNAL_OBF_STUB`, `VM_SECTION_CALL`, `DEVIRT_CALL`) & Callsite Argument/Command Matrix sweeper
  3. 256-slot C++ VMT inheritance diffing & x86/x64 MFC `AFX_MSGMAP` / `AFX_MSGMAP_ENTRY` handler reconstruction
"""

from __future__ import annotations

import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from vmplens import core, driver_inspect, emulate, query_ops, vmt  # noqa: E402
from vmplens.ui.workspace_store import WorkspaceStore  # noqa: E402


def _make_pe32_with_sections(tmp: Path, name: str, dump_mutator) -> tuple[str, str]:
    """Create a synthetic PE32 (`.text`, `.rdata`, `.vmp0`) and materialised runtime dump."""
    vsize_vmp = 0x20000
    size_of_image = 0x4000 + vsize_vmp  # .text=0x1000, .rdata=0x2000(size 0x2000), .vmp0=0x4000

    pe_buf = bytearray(0x800)
    pe_buf[0:2] = b"MZ"
    struct.pack_into("<I", pe_buf, 0x3C, 0x80)
    pe_buf[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", pe_buf, 0x84, 0x014C, 3, 0, 0, 0, 0xE0, 0x0102)
    struct.pack_into(
        "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
        pe_buf,
        0x98,
        0x10B, 14, 0, 0x1000, 0x2000, 0, 0x1000, 0x1000, 0x2000,
        0x400000, 0x1000, 0x200, 6, 0, 0, 0, 6, 0,
        0, size_of_image, 0x400, 0, 2, 0, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
    )
    sec_off = 0x98 + 0xE0
    secs = [
        (b".text\x00\x00\x00", 0x1000, 0x1000, 0, 0, 0x60000020),
        (b".rdata\x00\x00", 0x2000, 0x2000, 0x200, 0x400, 0x40000040),
        (b".vmp0\x00\x00\x00", vsize_vmp, 0x4000, 0, 0, 0xE0000020),
    ]
    for idx, (nm, vs, va, rs, rp, ch) in enumerate(secs):
        off = sec_off + idx * 40
        pe_buf[off : off + 8] = nm
        struct.pack_into("<IIIIIIHHI", pe_buf, off + 8, vs, va, rs, rp, 0, 0, 0, 0, ch)

    pe_path = tmp / f"{name}.exe"
    pe_path.write_bytes(bytes(pe_buf))

    dump = bytearray(size_of_image)
    dump[:0x400] = pe_buf[:0x400]
    ent_page = bytes(((i * 73 + (i >> 3) * 19 + 41) & 0xFF) for i in range(0x1000))
    dump[0x1000:0x2000] = b"\xCC" * 0x1000
    for off_v in range(0x4000, size_of_image, 0x1000):
        dump[off_v : min(size_of_image, off_v + 0x1000)] = ent_page[: min(0x1000, size_of_image - off_v)]

    dump_mutator(dump)
    img_path = tmp / f"{name}_dump.bin"
    img_path.write_bytes(bytes(dump))
    return str(pe_path), str(img_path)


def _make_pe64_on_disk(tmp: Path, name: str, mutator) -> str:
    """Create an unpacked on-disk PE32+ (`.text` @ 0x1000, `.rdata` @ 0x2000)."""
    size_of_image = 0x4000
    buf = bytearray(size_of_image)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", buf, 0x84, 0x8664, 2, 0, 0, 0, 0xF0, 0x0022)
    # PE32+ OptionalHeader (240 bytes)
    struct.pack_into("<HBBIIIIIQIIHHHHHHIIIIHHQQQQII", buf, 0x98,
                     0x20B, 14, 0, 0x1000, 0x2000, 0, 0x1000, 0x1000,
                     0x140000000, 0x1000, 0x200, 6, 0, 0, 0, 6, 0,
                     0, size_of_image, 0x400, 0, 2, 0,
                     0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    sec_off = 0x98 + 0xF0
    secs = [
        (b".text\x00\x00\x00", 0x1000, 0x1000, 0x1000, 0x1000, 0x60000020),
        (b".rdata\x00\x00", 0x2000, 0x2000, 0x2000, 0x2000, 0x40000040),
    ]
    for idx, (nm, vs, va, rs, rp, ch) in enumerate(secs):
        off = sec_off + idx * 40
        buf[off : off + 8] = nm
        struct.pack_into("<IIIIIIHHI", buf, off + 8, vs, va, rs, rp, 0, 0, 0, 0, ch)

    buf[0x1000:0x2000] = b"\xCC" * 0x1000
    mutator(buf)
    out = tmp / f"{name}_x64.exe"
    out.write_bytes(bytes(buf))
    return str(out)


class TestMinidumpForensics(unittest.TestCase):
    def test_exception_stream_overrides_post_crash_thread0_and_detects_vip(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vmplens_v115_mdmp_") as td:
            td_p = Path(td)
            pe_path, img_path = _make_pe32_with_sections(td_p, "crash_app", lambda d: None)

            # Thread 0 context (post-crash wait frame @ 0x77001234 — MUST NOT be chosen!)
            ctx_wait = bytearray(0x2CC)
            struct.pack_into("<I", ctx_wait, 0xB8, 0x77001234)  # EIP
            struct.pack_into("<I", ctx_wait, 0xC4, 0x0018F000)  # ESP

            # Faulting Thread 0x2222 context in ExceptionStream: EIP=0x00401204, EBP=0x00404810 (.vmp0 VIP!)
            ctx_fault = bytearray(0x2CC)
            struct.pack_into("<I", ctx_fault, 0xAC, 0x0000002A)  # ECX = bad ptr / value
            struct.pack_into("<I", ctx_fault, 0xB0, 0x12345678)  # EAX
            struct.pack_into("<I", ctx_fault, 0xB4, 0x00404810)  # EBP -> inside .vmp0 (0x4000..0x24000)
            struct.pack_into("<I", ctx_fault, 0xB8, 0x00401204)  # EIP
            struct.pack_into("<I", ctx_fault, 0xC4, 0x0019FF00)  # ESP

            # Code slice @ 0x004011EC..0x0040122C (faulting instruction at 0x00401204: `89 01` -> mov [ecx], eax)
            code_start = 0x00401204 - 24
            code_bytes = b"\x90" * 24 + b"\x89\x01\xC3" + b"\x90" * 37
            # Stack slice @ 0x0019FF00 containing return address into crash_app.exe+0x1050
            stack_bytes = struct.pack("<IIII", 0x00401050, 0x00404810, 0xDEADC0DE, 0)

            # Build MDMP with Streams: 3 (ThreadList), 6 (Exception), 5 (MemoryList)
            raw = bytearray(1836)
            struct.pack_into("<IIIIIIQ", raw, 0, 0x504D444D, 0xA793, 3, 32, 0, 0, 0)
            struct.pack_into("<III", raw, 32, 3, 52, 68)
            struct.pack_into("<III", raw, 44, 6, 168, 120)
            struct.pack_into("<III", raw, 56, 5, 36, 1720)

            # Thread[0] tid=0x1111
            struct.pack_into("<I", raw, 68, 1)
            struct.pack_into("<IIIIQ", raw, 72, 0x1111, 0, 0, 0, 0x7EFDD000)
            struct.pack_into("<QII", raw, 96, 0x0018E000, 0, 0)
            struct.pack_into("<II", raw, 112, len(ctx_wait), 288)

            # ExceptionStream tid=0x2222, code=0xC0000005, WRITE(1) @ 0xBAADF00D (ExceptionInformation @ erva + 40 = 160)
            struct.pack_into("<II", raw, 120, 0x2222, 0)
            struct.pack_into("<IIQQII", raw, 128, 0xC0000005, 0, 0, 0x00401204, 2, 0)
            struct.pack_into("<QQ", raw, 160, 1, 0xBAADF00D)
            struct.pack_into("<II", raw, 280, len(ctx_fault), 1004)

            raw[288:1004] = ctx_wait
            raw[1004:1720] = ctx_fault

            struct.pack_into("<I", raw, 1720, 2)
            struct.pack_into("<QII", raw, 1724, code_start, len(code_bytes), 1756)
            struct.pack_into("<QII", raw, 1740, 0x0019FF00, len(stack_bytes), 1820)
            raw[1756:1820] = code_bytes
            raw[1820:1836] = stack_bytes

            dmp_p = td_p / "crash_ecxr.dmp"
            dmp_p.write_bytes(bytes(raw))

            # 1. load_minidump_context prefers ExceptionStream over Thread[0]
            mdmp = emulate.load_minidump_context(dmp_p)
            self.assertEqual(mdmp.thread_id, 0x2222)
            self.assertEqual(mdmp.registers["eip"], 0x00401204)
            self.assertIsNotNone(mdmp.exception)
            self.assertEqual(mdmp.exception["exception_code"], "0xC0000005")
            self.assertEqual(mdmp.exception["access_operation"], "write")
            self.assertEqual(mdmp.exception["access_target_va"], "0xBAADF00D")

            # 2. fast_minidump_summary & inspect_attachment
            fast = emulate.fast_minidump_summary(dmp_p)
            self.assertEqual(fast["arch"], "x86")
            self.assertEqual(fast["exception"]["exception_code"], "0xC0000005")

            att = driver_inspect.inspect_attachment(dmp_p)
            self.assertEqual(att["format"], "MINIDUMP")
            self.assertIn("0xC0000005", att["summary_line"])

            # 3. query_ops.inspect_minidump resolves faulting instruction, stack symbol & .vmp0 VIP
            rep = query_ops.inspect_minidump(dmp_p, pe_path=pe_path, image_path=img_path)
            self.assertEqual(rep["thread_id"], 0x2222)
            self.assertIn("mov dword ptr [ecx], eax", rep["fault_instruction"])
            self.assertEqual(rep["stack_preview"][0]["symbol"], "crash_app.exe+0x1050")
            vip_regs = {v["register"]: v for v in rep["candidate_vm_vip_registers"]}
            self.assertIn("ebp", vip_regs)
            self.assertEqual(vip_regs["ebp"]["section"], ".vmp0")
            self.assertEqual(vip_regs["ebp"]["rva"], "0x4810")

    def test_wow64_teb64_tls_slot1_guest_context_fallback(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vmplens_v115_wow64_") as td:
            dmp_p = Path(td) / "wow64_taskmgr.dmp"
            # 64-bit CONTEXT (1232 bytes): Rip inside wow64cpu.dll, Teb=0x300000
            ctx64 = bytearray(1232)
            struct.pack_into("<Q", ctx64, 0x98, 0x000000000008E000)  # Rsp
            struct.pack_into("<Q", ctx64, 0xF8, 0x0000000077F01000)  # Rip

            # TEB64+0x1488 (TlsSlots[1]) -> 0x00302000
            tls_slot1_ptr = struct.pack("<Q", 0x00302000)
            # At 0x00302000: [4B header + 0x2CC WOW64_CONTEXT]
            wow_ctx = bytearray(4 + 0x2CC)
            struct.pack_into("<I", wow_ctx, 4 + 0x00, 0x0001003F)    # ContextFlags (WOW64 x86)
            struct.pack_into("<I", wow_ctx, 4 + 0xAC, 0x12345678)    # ECX
            struct.pack_into("<I", wow_ctx, 4 + 0xB8, 0x00401550)    # Guest 32-bit EIP!
            struct.pack_into("<I", wow_ctx, 4 + 0xC4, 0x0019FE00)    # Guest 32-bit ESP!

            # Header(32) + 2 Dirs(24) = 56; ThreadList(52) @ 56; ctx64(1232) @ 108; MemList(36) @ 1340; mem @ 1376
            raw = bytearray(1376 + 8 + len(wow_ctx))
            struct.pack_into("<IIIIIIQ", raw, 0, 0x504D444D, 0xA793, 2, 32, 0, 0, 0)
            struct.pack_into("<III", raw, 32, 3, 52, 56)
            struct.pack_into("<III", raw, 44, 5, 36, 1340)

            struct.pack_into("<I", raw, 56, 1)
            struct.pack_into("<IIIIQ", raw, 60, 0x3333, 0, 0, 0, 0x00300000)  # Teb = 0x300000
            struct.pack_into("<QII", raw, 84, 0x0008D000, 0, 0)
            struct.pack_into("<II", raw, 100, len(ctx64), 108)
            raw[108 : 108 + len(ctx64)] = ctx64

            struct.pack_into("<I", raw, 1340, 2)
            struct.pack_into("<QII", raw, 1344, 0x00300000 + 0x1488, 8, 1376)
            struct.pack_into("<QII", raw, 1360, 0x00302000, len(wow_ctx), 1384)
            raw[1376:1384] = tls_slot1_ptr
            raw[1384:] = wow_ctx

            dmp_p.write_bytes(bytes(raw))
            mdmp = emulate.load_minidump_context(dmp_p)
            self.assertEqual(mdmp.arch, core.Arch.X86)
            self.assertEqual(mdmp.registers["eip"], 0x00401550)
            self.assertEqual(mdmp.registers["esp"], 0x0019FE00)
            self.assertEqual(mdmp.registers["ecx"], 0x12345678)


class TestCallsiteSweeperAndCrossSectionGraph(unittest.TestCase):
    def test_sweep_callsites_matrix_and_cross_section_callers(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vmplens_v115_sweep_") as td:
            td_p = Path(td)

            def _populate(d: bytearray) -> None:
                # Target dispatcher function at 0x1500
                d[0x1500:0x1506] = bytes.fromhex("55 8BEC 5D C2 0800")

                # Caller 1 at 0x1100 (.text): push 0x20; push 0xAA; mov ecx, 0x1001; call 0x1500
                c1 = bytearray(bytes.fromhex("55 8BEC 6A 20 68 AA000000 B9 01100000 E8 00000000 5D C3"))
                e8_off1 = 15
                struct.pack_into("<i", c1, e8_off1 + 1, 0x1500 - (0x1100 + e8_off1 + 5))
                d[0x1100 : 0x1100 + len(c1)] = c1

                # Obfuscated internal stub in .vmp0 at 0x4900: jmp 0x1500
                d[0x4900] = 0xE9
                struct.pack_into("<i", d, 0x4901, 0x1500 - (0x4900 + 5))

                # Caller 2 at 0x1140 (.text): push 0x10; push 0xBB; mov ecx, 0x1001; call 0x4900 (obf stub -> 0x1500)
                c2 = bytearray(bytes.fromhex("55 8BEC 6A 10 68 BB000000 B9 01100000 E8 00000000 5D C3"))
                e8_off2 = 15
                struct.pack_into("<i", c2, e8_off2 + 1, 0x4900 - (0x1140 + e8_off2 + 5))
                d[0x1140 : 0x1140 + len(c2)] = c2

                # Outgoing callsite in .vmp0 at 0x5200: push 0x30; push 0xAA; mov ecx, 0x1002; call 0x1500
                c3 = bytearray(bytes.fromhex("6A 30 68 AA000000 B9 02100000 E8 00000000 C3"))
                e8_off3 = 12
                struct.pack_into("<i", c3, e8_off3 + 1, 0x1500 - (0x5200 + e8_off3 + 5))
                d[0x5200 : 0x5200 + len(c3)] = c3

                # VMT slot +0x40 callsite at 0x1180 (.text): push 0x77; mov ecx, esi; call dword ptr [eax + 0x40]
                c4 = bytes.fromhex("55 8BEC 6A 77 8BCE FF50 40 5D C3")
                d[0x1180 : 0x1180 + len(c4)] = c4

            pe_path, img_path = _make_pe32_with_sections(td_p, "sweep_app", _populate)
            ctx = core.build_context(pe_path, img_path, verbose=False)

            ws = WorkspaceStore(td_p / "ws")
            try:
                proj = ws.create_project(name="SweepProj", pe_path=pe_path, image_path=img_path, set_active=True)
                ws.save_snapshot(
                    proj["id"],
                    "decompile",
                    {
                        "functions": [
                            {
                                "function": "vmp_fn_1010",
                                "callsite_rva": "0x1010",
                                "vm_enter_rva": "0x4200",
                                "pseudo_c": "int vmp_fn_1010() { return sub_1500(0x1001, 0xCC); }",
                            }
                        ]
                    },
                    summary="1 fn",
                )

                cg_rep = query_ops.callgraph_neighbors(
                    ctx,
                    pe_path,
                    at_rva="0x1500",
                    image_path=img_path,
                    project_id=proj["id"],
                    workspace=ws,
                )
                edge_kinds = {c["edge_kind"] for c in cg_rep["callers"]}
                self.assertIn("DIRECT_CALL", edge_kinds)
                self.assertIn("INTERNAL_OBF_STUB", edge_kinds)
                self.assertIn("VM_SECTION_CALL", edge_kinds)
                self.assertIn("DEVIRT_CALL", edge_kinds)
            finally:
                ws.close()

            sw = query_ops.sweep_callsites(ctx, target_rvas=["0x1500"], vmt_slots=["0x40"])
            self.assertNotIn("error", sw)
            hits_1500 = sw["callsites_by_target"]["0x1500"]
            self.assertEqual(len(hits_1500), 3)
            call_kinds = {h["call_kind"] for h in hits_1500}
            self.assertEqual(call_kinds, {"DIRECT_CALL", "OBF_STUB_CALL"})
            self.assertTrue(any(h["is_vm_section"] and h["section"] == ".vmp0" for h in hits_1500))

            mat_1500 = sw["argument_matrix"]["0x1500"]
            ecx_counts = {it["value"]: it["count"] for it in mat_1500["ecx"]}
            arg0_counts = {it["value"]: it["count"] for it in mat_1500["stack_arg[0]"]}
            self.assertEqual(ecx_counts.get("0x1001"), 2)
            self.assertEqual(ecx_counts.get("0x1002"), 1)
            self.assertEqual(arg0_counts.get("0xAA"), 2)
            self.assertEqual(arg0_counts.get("0xBB"), 1)

            hits_vmt = sw["callsites_by_target"]["vmt+0x40"]
            self.assertEqual(len(hits_vmt), 1)
            self.assertEqual(hits_vmt[0]["stack_args"][0], "0x77")


class TestVmtDiffAndMfcMessageMaps(unittest.TestCase):
    def test_105_slot_base_and_derived_vmt_diff_and_x86_mfc_msgmap(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vmplens_v115_vmt_") as td:
            td_p = Path(td)

            def _populate(d: bytearray) -> None:
                base_va = 0x400000
                # Default base method stubs at 0x1000 + idx*4 (`33 C0 C3` -> xor eax, eax; ret)
                for i in range(110):
                    rva_m = 0x1000 + i * 4
                    d[rva_m : rva_m + 3] = b"\x33\xC0\xC3"

                # Derived override at 0x1600 (`GetMessageMap` -> mov eax, 0x402600; ret)
                d[0x1600:0x1606] = b"\xB8" + struct.pack("<I", base_va + 0x2600) + b"\xC3"
                # Derived override at 0x1610 (native button handler `mov eax, 1; ret`)
                d[0x1610:0x1616] = b"\xB8\x01\x00\x00\x00\xC3"
                # Derived override at 0x1620 (VM_BRIDGE: `push 0x404200; jmp 0x4500`)
                d[0x1620] = 0x68
                struct.pack_into("<I", d, 0x1621, 0x404200)
                d[0x1625] = 0xE9
                struct.pack_into("<i", d, 0x1626, 0x4500 - (0x1625 + 5))

                # 105-slot Base VMT at 0x2000 (.rdata)
                for s in range(105):
                    struct.pack_into("<I", d, 0x2000 + s * 4, base_va + 0x1000 + s * 4)

                # 108-slot Derived VMT at 0x2200 (.rdata):
                # Overrides slot 12 (GetMessageMap -> 0x1600), slot 98 (-> 0x1610), slot 104 (-> 0x1620 VM_BRIDGE)
                for s in range(105):
                    struct.pack_into("<I", d, 0x2200 + s * 4, base_va + 0x1000 + s * 4)
                struct.pack_into("<I", d, 0x2200 + 12 * 4, base_va + 0x1600)
                struct.pack_into("<I", d, 0x2200 + 98 * 4, base_va + 0x1610)
                struct.pack_into("<I", d, 0x2200 + 104 * 4, base_va + 0x1620)
                for s in range(105, 108):
                    struct.pack_into("<I", d, 0x2200 + s * 4, base_va + 0x1000 + s * 4)

                # MFC AFX_MSGMAP at 0x2600 (.rdata): { pfnGetBaseMap=0x401000, lpEntries=0x402620 }
                struct.pack_into("<II", d, 0x2600, base_va + 0x1000, base_va + 0x2620)
                # AFX_MSGMAP_ENTRY[0] @ 0x2620: WM_COMMAND (0x111), BN_CLICKED (0), ID=0x3EC..0x3EC, nSig=57, pfn=0x401610
                struct.pack_into("<IIIIII", d, 0x2620, 0x0111, 0, 0x03EC, 0x03EC, 57, base_va + 0x1610)
                # AFX_MSGMAP_ENTRY[1] @ 0x2638: WM_COMMAND (0x111), EN_CHANGE (0x300), ID=0x3ED..0x3ED, nSig=57, pfn=0x401620 (VM_BRIDGE)
                struct.pack_into("<IIIIII", d, 0x2638, 0x0111, 0x0300, 0x03ED, 0x03ED, 57, base_va + 0x1620)
                # Terminator @ 0x2650: all zeros

            pe_path, img_path = _make_pe32_with_sections(td_p, "mfc_dlg", _populate)
            rep = vmt.analyze_vmt(
                pe_path,
                image_path=img_path,
                table_rva="0x2000",
                compare_table_rva="0x2200",
                max_entries=140,
                include_mfc_msgmaps=True,
            )
            self.assertEqual(rep["method_count"], 105, "105-slot CWnd base VMT must not be truncated at 64")
            td_res = rep["table_diff"]
            self.assertIsNotNone(td_res)
            self.assertTrue(td_res["ok"])
            self.assertEqual(td_res["base_entry_count"], 105)
            self.assertEqual(td_res["derived_entry_count"], 108)
            self.assertEqual(td_res["shared_slot_count"], 102)
            self.assertEqual(td_res["overridden_count"], 3)
            self.assertEqual(td_res["extended_count"], 3)
            ov_indices = [o["index"] for o in td_res["overridden_slots"]]
            self.assertEqual(ov_indices, [12, 98, 104])

            mfc = rep["mfc_message_maps"]
            self.assertEqual(len(mfc), 1)
            self.assertEqual(mfc[0]["msgmap_rva"], "0x2600")
            self.assertEqual(mfc[0]["associated_vmt_rva"], "0x2200")
            by_id = {e["control_id"]: e for e in mfc[0]["entries"]}
            self.assertEqual(by_id[0x3EC]["message_name"], "WM_COMMAND")
            self.assertIn("BN_CLICKED", by_id[0x3EC]["notify_code"])
            self.assertEqual(by_id[0x3EC]["handler_kind"], "NATIVE")
            self.assertEqual(by_id[0x3ED]["notify_code"], "EN_CHANGE")
            self.assertEqual(by_id[0x3ED]["handler_kind"], "VM_BRIDGE")
            self.assertEqual(by_id[0x3ED]["vm_target_rva"], "0x4500")
            self.assertEqual(by_id[0x3ED]["pushed_key"], "0x00404200")

    def test_x64_mfc_msgmap_32byte_entries(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vmplens_v115_mfc64_") as td:
            base_va = 0x140000000

            def _populate64(b: bytearray) -> None:
                b[0x1100:0x1104] = b"\x31\xC0\xC3\x90"  # GetBaseMap / handler1
                b[0x1120:0x1124] = b"\xB8\x01\x00\x00"
                b[0x1124:0x1126] = b"\x00\xC3"
                # AFX_MSGMAP64 @ 0x2400: { pfnGetBaseMap (Q), lpEntries (Q) }
                struct.pack_into("<QQ", b, 0x2400, base_va + 0x1100, base_va + 0x2420)
                # Entry 0 (32 bytes): WM_INITDIALOG (0x110), code=0, id=0, last=0, nSig=12, pfn=base+0x1100
                struct.pack_into("<IIIIQQ", b, 0x2420, 0x0110, 0, 0, 0, 12, base_va + 0x1100)
                # Entry 1 (32 bytes): WM_COMMAND (0x111), BN_CLICKED (0), id=0x401, last=0x401, nSig=57, pfn=base+0x1120
                struct.pack_into("<IIIIQQ", b, 0x2440, 0x0111, 0, 0x0401, 0x0401, 57, base_va + 0x1120)

            pe64 = _make_pe64_on_disk(Path(td), "mfc64", _populate64)
            sample = core.load_sample(pe64)
            image = core.resolve_image(sample, None)
            eff_base = core.effective_image_base(image, sample)
            maps = vmt.scan_mfc_message_maps(image, sample, eff_base)
            self.assertEqual(len(maps), 1)
            self.assertEqual(maps[0]["entry_count"], 2)
            self.assertEqual(maps[0]["entries"][0]["message_name"], "WM_INITDIALOG")
            self.assertEqual(maps[0]["entries"][1]["control_id"], 0x401)
            self.assertEqual(maps[0]["entries"][1]["handler_rva"], "0x1120")


if __name__ == "__main__":
    unittest.main(verbosity=2)
