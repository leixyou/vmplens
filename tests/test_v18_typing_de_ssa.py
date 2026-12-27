"""v1.18.0 Track B Tests: Type/Struct/Array Inference, Binary Enrichment & De-SSA Pseudo-C."""

from __future__ import annotations

from pathlib import Path
import struct
import tempfile
import unittest

from vmplens import api_models, codegen, core, emulate, exporters, optimizer, typing_pass


def _build_synthetic_pe(
    tmp_dir: Path,
    *,
    text_code: bytes = b"\x8b\x41\x08\x89\x41\x0c\xc3",
    rdata_payload: bytes = b"",
    is_64: bool = False,
) -> Path:
    """Create a minimal valid PE32/PE32+ image with `.text` (0x1000) and `.rdata` (0x2000)."""
    dos = bytearray(0x80)
    dos[:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)

    pe_sig = b"PE\x00\x00"
    machine = 0x8664 if is_64 else 0x014C
    opt_size = 0xF0 if is_64 else 0xE0
    coff = struct.pack("<HHIIIHH", machine, 2, 0, 0, 0, opt_size, 0x0102)

    opt = bytearray(opt_size)
    struct.pack_into("<H", opt, 0, 0x20B if is_64 else 0x10B)
    struct.pack_into("<I", opt, 16, 0x1000)  # AddressOfEntryPoint
    if is_64:
        struct.pack_into("<Q", opt, 24, 0x140000000)
    else:
        struct.pack_into("<I", opt, 28, 0x400000)
    struct.pack_into("<I", opt, 32, 0x1000)  # SectionAlignment
    struct.pack_into("<I", opt, 36, 0x200)   # FileAlignment
    struct.pack_into("<I", opt, 56, 0x4000)  # SizeOfImage
    struct.pack_into("<I", opt, 60, 0x200)   # SizeOfHeaders
    struct.pack_into("<I", opt, 108 if is_64 else 92, 16)  # NumberOfRvaAndSizes

    text_raw = text_code.ljust(0x200, b"\xcc")
    rdata_raw = rdata_payload.ljust(0x400, b"\x00")

    sh_text = struct.pack(
        "<8sIIIIIIHHI",
        b".text\x00\x00\x00",
        0x1000,
        0x1000,
        len(text_raw),
        0x200,
        0,
        0,
        0,
        0,
        0x60000020,
    )
    sh_rdata = struct.pack(
        "<8sIIIIIIHHI",
        b".rdata\x00\x00",
        0x1000,
        0x2000,
        len(rdata_raw),
        0x400,
        0,
        0,
        0,
        0,
        0x40000040,
    )

    headers = (dos + pe_sig + coff + opt + sh_text + sh_rdata).ljust(0x200, b"\x00")
    pe_path = tmp_dir / ("synth64.exe" if is_64 else "synth32.exe")
    pe_path.write_bytes(bytes(headers + text_raw + rdata_raw))
    return pe_path


class TestV18TypingAndDeSsa(unittest.TestCase):
    def test_api_prototype_db_coverage_and_signature_propagation(self) -> None:
        self.assertGreaterEqual(len(typing_pass.API_PROTOTYPE_DB), 120)
        for sem_api in api_models.SUPPORTED_SEMANTIC_APIS:
            proto = typing_pass.lookup_api_prototype(sem_api)
            self.assertIsNotNone(proto, f"Missing API prototype for api_models entry: {sem_api}")

        # Verify decorated DLL/stdcall/imp/Zw lookups normalize cleanly
        p_cfw = typing_pass.lookup_api_prototype("kernel32.dll!CreateFileW@28")
        self.assertIsNotNone(p_cfw)
        assert p_cfw is not None
        self.assertEqual(p_cfw.return_type, "HANDLE")
        self.assertEqual(p_cfw.params[0], ("LPCWSTR", "pwzFileName"))

        p_zw = typing_pass.lookup_api_prototype("ntdll.dll!__imp_ZwQueryInformationProcess@20")
        self.assertIsNotNone(p_zw)
        assert p_zw is not None
        self.assertEqual(p_zw.return_type, "NTSTATUS")

        # Forward & backward type + collision-free semantic variable naming propagation
        b0 = optimizer.VirBlock(
            "B0",
            [
                optimizer.VirInsn(
                    "CALL_EXT",
                    dst="call_ret_1",
                    args=["kernel32.dll!CreateFileW", "ecx_0", 0x80000000, 1, 0, 3, 0x80, 0],
                    bits=32,
                ),
                optimizer.VirInsn(
                    "CALL_EXT",
                    dst="call_ret_2",
                    args=["kernel32.dll!DeviceIoControl", "call_ret_1", 0x222004, "edx_0", 16, "arg0_0", 32, "arg1_0", 0],
                    bits=32,
                ),
                optimizer.VirInsn(
                    "CALL_EXT",
                    dst="call_ret_3",
                    args=["ntdll.dll!NtQueryInformationProcess", "call_ret_1", 7, "arg0_0", 4, 0],
                    bits=32,
                ),
                optimizer.VirInsn(
                    "CALL_EXT",
                    dst="call_ret_4",
                    args=["kernel32.dll!CloseHandle", "call_ret_1"],
                    bits=32,
                ),
                optimizer.VirInsn("RET", args=["call_ret_3"], bits=32),
            ],
        )
        fn = optimizer.VirFunction(
            name="vmp_probe_device",
            arch=core.Arch.X86,
            vm_enter_rva=0x3000,
            callsite_rva=0x1100,
            pushed_key=0xAABBCCDD,
            blocks=[b0],
            structured_ast=[{"kind": "block", "block_id": "B0"}],
        )

        tinfo = typing_pass.infer_function_types(fn)
        td = tinfo.to_dict()
        self.assertEqual(td["return_type"], "NTSTATUS")
        param_map = {p["orig_var"]: (p["c_type"], p["name"]) for p in td["params"]}
        self.assertEqual(param_map["ecx_0"][0], "LPCWSTR")
        self.assertEqual(param_map["edx_0"][0], "PVOID")
        self.assertEqual(param_map["arg0_0"][0], "PVOID")
        self.assertEqual(param_map["arg1_0"][0], "DWORD *")
        self.assertEqual(td["locals"]["call_ret_1"], {"name": "hFile", "c_type": "HANDLE"})
        self.assertEqual(td["locals"]["call_ret_3"], {"name": "status", "c_type": "NTSTATUS"})
        # Collision-free naming for the two BOOL return values (`bOk`, `bOk_2`)
        self.assertNotEqual(td["locals"]["call_ret_2"]["name"], td["locals"]["call_ret_4"]["name"])

        c_typed = codegen.emit_pseudo_c(fn, typed=True, de_ssa=True, type_info=tinfo)
        self.assertIn("NTSTATUS __thiscall vmp_probe_device(", c_typed)
        self.assertIn("LPCWSTR pwzFileName", c_typed)
        self.assertIn("HANDLE hFile;", c_typed)
        self.assertIn("hFile = CreateFileW(", c_typed)
        self.assertIn("DeviceIoControl(hFile,", c_typed)
        self.assertIn("status = NtQueryInformationProcess(hFile,", c_typed)
        self.assertIn("return status;", c_typed)

    def test_struct_layout_padding_and_vmt_integration(self) -> None:
        b0 = optimizer.VirBlock(
            "B0",
            [
                optimizer.VirInsn("BINOP", dst="t_f8", subop="+", args=["ecx_0", 0x8], bits=32),
                optimizer.VirInsn("LOAD", dst="v_cur", args=["t_f8"], bits=32),
                optimizer.VirInsn("BINOP", dst="v_nxt", subop="+", args=["v_cur", "edx_0"], bits=32),
                optimizer.VirInsn("BINOP", dst="t_f14", subop="+", args=["ecx_0", 0x14], bits=32),
                optimizer.VirInsn("STORE", args=["t_f14", "v_nxt"], bits=32),
                optimizer.VirInsn("CALL_VMT", dst="v_res", args=["ecx_0", 0x18], bits=32),
                optimizer.VirInsn("RET", args=["v_res"], bits=32),
            ],
        )
        fn = optimizer.VirFunction(
            name="vmp_vmt_dispatch",
            arch=core.Arch.X86,
            vm_enter_rva=0x4000,
            callsite_rva=0x1200,
            pushed_key=0x12345678,
            blocks=[b0],
            structured_ast=[{"kind": "block", "block_id": "B0"}],
        )
        vmt_rep = {
            "arch": "x86",
            "methods": [
                {"index": 0, "rva": "0x1500", "dispatched_slots": ["+0x0", "+0x18"]},
            ],
            "object_layout": [
                {"offset": "+0x1C", "offset_int": 0x1C, "access_widths": [4]},
            ],
        }

        tinfo = typing_pass.infer_function_types(fn, vmt_rep=vmt_rep)
        self.assertEqual(len(tinfo.structs), 2)
        vt_struct = next(s for s in tinfo.structs if s.is_vtable)
        obj_struct = next(s for s in tinfo.structs if not s.is_vtable)
        self.assertEqual(obj_struct.total_size, 0x20)

        vt_decl = vt_struct.format_c_decl()
        obj_decl = obj_struct.format_c_decl()
        self.assertIn("_pad_0x4[20]", vt_decl)
        self.assertIn("*slot_0x18)(void *this_ptr)", vt_decl)
        self.assertIn(f"{vt_struct.name} *vtable;", obj_decl)
        self.assertIn("uint8_t _pad_0x4[4];", obj_decl)
        self.assertIn("uint32_t field_8;", obj_decl)
        self.assertIn("uint8_t _pad_0xC[8];", obj_decl)
        self.assertIn("uint32_t field_14;", obj_decl)
        self.assertIn("uint8_t _pad_0x18[4];", obj_decl)
        self.assertIn("uint32_t field_1C;", obj_decl)

        c_typed = codegen.emit_pseudo_c(fn, typed=True, de_ssa=True, vmt_rep=vmt_rep, type_info=tinfo)
        self.assertIn("typedef struct vmp_vmt_dispatch_this_vtbl_t {", c_typed)
        self.assertIn("typedef struct vmp_vmt_dispatch_this_t {", c_typed)
        self.assertIn("vmp_vmt_dispatch_this_t *this_ptr", c_typed)
        self.assertIn("this_ptr->field_14 = (this_ptr->field_8 + edx);", c_typed)
        self.assertIn("this_ptr->vtable->slot_0x18(this_ptr);", c_typed)
        # Elided pointer-offset temporaries `t_f8` and `t_f14` must NOT clutter local declarations
        self.assertNotIn("t_f8", c_typed)
        self.assertNotIn("t_f14", c_typed)

    def test_strided_array_indexing_and_signedness_upgrade(self) -> None:
        b_hdr = optimizer.VirBlock(
            "B0",
            [
                optimizer.VirInsn("PHI", dst="i_1", args=[("__entry__", 0), ("B1", "i_2")], bits=32),
                optimizer.VirInsn("PHI", dst="acc_1", args=[("__entry__", 0), ("B1", "acc_2")], bits=32),
                optimizer.VirInsn("BR_COND", subop="<s", args=["i_1", "edx_0", "B1", "B2"], bits=32),
            ],
        )
        b_body = optimizer.VirBlock(
            "B1",
            [
                optimizer.VirInsn("BINOP", dst="t_off", subop="*", args=["i_1", 4], bits=32),
                optimizer.VirInsn("BINOP", dst="t_ptr", subop="+", args=["ecx_0", "t_off"], bits=32),
                optimizer.VirInsn("LOAD", dst="elem", args=["t_ptr"], bits=32),
                optimizer.VirInsn("INTRINSIC", dst="q_elem", subop="sdiv_const", args=["elem", 3], bits=32),
                optimizer.VirInsn("BINOP", dst="acc_2", subop="+", args=["acc_1", "q_elem"], bits=32),
                optimizer.VirInsn("BINOP", dst="i_2", subop="+", args=["i_1", 1], bits=32),
                optimizer.VirInsn("JMP", args=["B0"], bits=32),
            ],
        )
        b_exit = optimizer.VirBlock(
            "B2",
            [
                optimizer.VirInsn("RET", args=["acc_1"], bits=32),
            ],
        )
        fn = optimizer.VirFunction(
            name="vmp_sum_signed_array",
            arch=core.Arch.X86,
            vm_enter_rva=0x5000,
            callsite_rva=0x1300,
            pushed_key=None,
            blocks=[b_hdr, b_body, b_exit],
        )
        fn.recompute_cfg_links()
        optimizer._pass6_structure_control_flow(fn)

        tinfo = typing_pass.infer_function_types(fn)
        self.assertTrue(tinfo.var_types["i_1"].is_signed)
        self.assertTrue(tinfo.var_types["edx_0"].is_signed)
        self.assertEqual(tinfo.var_types["edx_0"].render(), "int32_t")
        self.assertIn(tinfo.var_types["ecx_0"].render(), ("uint32_t *", "int32_t *"))

        c_typed = codegen.emit_pseudo_c(fn, typed=True, de_ssa=True, type_info=tinfo)
        self.assertNotIn("phi(", c_typed.lower())
        self.assertIn("pArr[idx]", c_typed)
        self.assertIn("while (idx < edx)", c_typed)
        self.assertNotIn("((int32_t)idx)", c_typed)
        self.assertIn("/ 3)", c_typed)

    def test_rdata_ascii_utf16le_strings_and_win32_ioctl_ntstatus_annotations(self) -> None:
        ascii_s = b"Software\\VMPLens\\Policy\x00"
        pad_to_0x40 = ascii_s.ljust(0x40, b"\x00")
        utf16_s = "\\\\.\\VmpGuardDrv".encode("utf-16le") + b"\x00\x00"
        rdata_blob = pad_to_0x40 + utf16_s

        with tempfile.TemporaryDirectory() as td:
            pe_path = _build_synthetic_pe(Path(td), rdata_payload=rdata_blob)
            ctx = core.build_context(pe_path, verbose=False)

            b0 = optimizer.VirBlock(
                "B0",
                [
                    optimizer.VirInsn(
                        "CALL_EXT",
                        dst="h_dev",
                        args=["kernel32.dll!CreateFileW", 0x402040, 0xC0000000, 0, 0, 3, 0, 0],
                        bits=32,
                    ),
                    optimizer.VirInsn(
                        "BR_COND",
                        subop="==",
                        args=["h_dev", 0xFFFFFFFF, "B_err", "B_ok"],
                        bits=32,
                    ),
                ],
            )
            b_err = optimizer.VirBlock(
                "B_err",
                [
                    optimizer.VirInsn("RET", args=[0xC0000022], bits=32),
                ],
            )
            b_ok = optimizer.VirBlock(
                "B_ok",
                [
                    optimizer.VirInsn(
                        "CALL_EXT",
                        dst="reg_st",
                        args=["advapi32.dll!RegOpenKeyExA", 0x80000002, 0x402000, 0, 0x20019, "ecx_0"],
                        bits=32,
                    ),
                    optimizer.VirInsn(
                        "CALL_EXT",
                        dst="buf_p",
                        args=["kernel32.dll!VirtualAlloc", 0, 0x1000, 0x3000, 0x40],
                        bits=32,
                    ),
                    optimizer.VirInsn(
                        "CALL_EXT",
                        dst="io_ok",
                        args=["kernel32.dll!DeviceIoControl", "h_dev", 0x222004, "buf_p", 0x10, "buf_p", 0x10, "edx_0", 0],
                        bits=32,
                    ),
                    optimizer.VirInsn("RET", args=[0], bits=32),
                ],
            )
            fn = optimizer.VirFunction(
                name="vmp_driver_handshake",
                arch=core.Arch.X86,
                vm_enter_rva=0x3100,
                callsite_rva=0x1010,
                pushed_key=None,
                blocks=[b0, b_err, b_ok],
            )
            fn.recompute_cfg_links()
            optimizer._pass6_structure_control_flow(fn)

            tinfo = typing_pass.infer_function_types(fn, ctx=ctx)
            c_typed = codegen.emit_pseudo_c(fn, typed=True, de_ssa=True, ctx=ctx, type_info=tinfo)

            self.assertIn('L"\\\\\\\\.\\\\VmpGuardDrv" /* 0x402040 */', c_typed)
            self.assertIn('"Software\\\\VMPLens\\\\Policy" /* 0x402000 */', c_typed)
            self.assertIn("GENERIC_READ|GENERIC_WRITE", c_typed)
            self.assertIn("INVALID_HANDLE_VALUE", c_typed)
            self.assertIn("STATUS_ACCESS_DENIED", c_typed)
            self.assertIn("HKEY_LOCAL_MACHINE", c_typed)
            self.assertIn("MEM_COMMIT|MEM_RESERVE", c_typed)
            self.assertIn("PAGE_EXECUTE_READWRITE", c_typed)
            self.assertIn("CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)", c_typed)

    def test_de_ssa_zero_phi_on_diamonds_asymmetric_if_and_cyclic_loop_swaps(self) -> None:
        # 1. Asymmetric `if` with critical edge B0 -> B2 directly feeding a join PHI
        fn_asym = optimizer.VirFunction(
            name="asym_phi_fn",
            arch=core.Arch.X86,
            vm_enter_rva=0x1000,
            callsite_rva=None,
            pushed_key=None,
            blocks=[
                optimizer.VirBlock(
                    "B0",
                    [optimizer.VirInsn("BR_COND", subop=">u", args=["ecx_0", 10, "B1", "B2"], bits=32)],
                ),
                optimizer.VirBlock(
                    "B1",
                    [
                        optimizer.VirInsn("BINOP", dst="v_then", subop="+", args=["ecx_0", 99], bits=32),
                        optimizer.VirInsn("JMP", args=["B2"], bits=32),
                    ],
                ),
                optimizer.VirBlock(
                    "B2",
                    [
                        optimizer.VirInsn("PHI", dst="res_m", args=[("B1", "v_then"), ("B0", 7)], bits=32),
                        optimizer.VirInsn("RET", args=["res_m"], bits=32),
                    ],
                ),
            ],
        )
        fn_asym.recompute_cfg_links()
        optimizer._pass6_structure_control_flow(fn_asym)

        snap_before = [(b.block_id, [(i.op, i.dst, i.subop, list(i.args)) for i in b.insns]) for b in fn_asym.blocks]
        c_asym = codegen.emit_pseudo_c(fn_asym, de_ssa=True)
        snap_after = [(b.block_id, [(i.op, i.dst, i.subop, list(i.args)) for i in b.insns]) for b in fn_asym.blocks]
        self.assertEqual(snap_before, snap_after, "emit_pseudo_c(de_ssa=True) must never mutate fn.blocks")
        self.assertNotIn("phi(", c_asym.lower())
        self.assertIn("v_then = ecx_0 + 0x63;", c_asym)
        self.assertIn("res_m = v_then;", c_asym)
        self.assertIn("res_m = 7;", c_asym)

        # 2. Cyclic 2-PHI swap `(a_1, b_1) = (b_1, a_1)` inside a `while` loop -> staged via `__phi_tmp_`
        fn_swap = optimizer.VirFunction(
            name="cyclic_swap_loop",
            arch=core.Arch.X86,
            vm_enter_rva=0x2000,
            callsite_rva=None,
            pushed_key=None,
            blocks=[
                optimizer.VirBlock(
                    "B0",
                    [
                        optimizer.VirInsn("PHI", dst="i_1", args=[("__entry__", 0), ("B1", "i_2")], bits=32),
                        optimizer.VirInsn("PHI", dst="a_1", args=[("__entry__", "ecx_0"), ("B1", "b_1")], bits=32),
                        optimizer.VirInsn("PHI", dst="b_1", args=[("__entry__", "edx_0"), ("B1", "a_1")], bits=32),
                        optimizer.VirInsn("BR_COND", subop="<u", args=["i_1", 5, "B1", "B2"], bits=32),
                    ],
                ),
                optimizer.VirBlock(
                    "B1",
                    [
                        optimizer.VirInsn("BINOP", dst="i_2", subop="+", args=["i_1", 1], bits=32),
                        optimizer.VirInsn("JMP", args=["B0"], bits=32),
                    ],
                ),
                optimizer.VirBlock(
                    "B2",
                    [optimizer.VirInsn("RET", args=["a_1"], bits=32)],
                ),
            ],
        )
        fn_swap.recompute_cfg_links()
        optimizer._pass6_structure_control_flow(fn_swap)
        c_swap = codegen.emit_pseudo_c(fn_swap, typed=True, de_ssa=True)
        self.assertNotIn("phi(", c_swap.lower())
        self.assertIn("__phi_tmp_0", c_swap)
        self.assertIn("__phi_tmp_1", c_swap)

        # 3. Single-block `do_while` self-loop whose PHI var `x_1` is read in the loop condition
        fn_dw = optimizer.VirFunction(
            name="do_while_phi_cond",
            arch=core.Arch.X86,
            vm_enter_rva=0x2500,
            callsite_rva=None,
            pushed_key=None,
            blocks=[
                optimizer.VirBlock(
                    "B0",
                    [
                        optimizer.VirInsn("PHI", dst="x_1", args=[("__entry__", "ecx_0"), ("B0", "x_2")], bits=32),
                        optimizer.VirInsn("BINOP", dst="x_2", subop="+", args=["x_1", 1], bits=32),
                        optimizer.VirInsn("BR_COND", subop="<u", args=["x_1", 4, "B0", "B1"], bits=32),
                    ],
                ),
                optimizer.VirBlock(
                    "B1",
                    [optimizer.VirInsn("RET", args=["x_2"], bits=32)],
                ),
            ],
        )
        fn_dw.recompute_cfg_links()
        optimizer._pass6_structure_control_flow(fn_dw)
        c_dw = codegen.emit_pseudo_c(fn_dw, de_ssa=True)
        self.assertNotIn("phi(", c_dw.lower())
        self.assertIn("do {", c_dw)
        self.assertIn("x_1 = ecx_0;", c_dw)
        self.assertIn("x_1 = x_2;", c_dw)

    def test_track_a_switch_intrinsics_short_circuit_and_native_recompile_equivalence(self) -> None:
        # Build a VirFunction with `SWITCH` + critical-edge join `PHI` + all `INTRINSIC` ops
        b_sw = optimizer.VirBlock(
            "B0",
            [
                optimizer.VirInsn(
                    "SWITCH",
                    args=["ecx_0", "B_def", (10, "B_c10"), (20, "B_c20"), (30, "B_join")],
                    bits=32,
                ),
            ],
        )
        b_c10 = optimizer.VirBlock(
            "B_c10",
            [
                optimizer.VirInsn("INTRINSIC", dst="r_rol", subop="rol", args=["edx_0", 4], bits=32),
                optimizer.VirInsn("INTRINSIC", dst="r_bsw", subop="bswap", args=["r_rol"], bits=32),
                optimizer.VirInsn("JMP", args=["B_join"], bits=32),
            ],
        )
        b_c20 = optimizer.VirBlock(
            "B_c20",
            [
                optimizer.VirInsn("INTRINSIC", dst="r_ror", subop="ror", args=["edx_0", 8], bits=32),
                optimizer.VirInsn("INTRINSIC", dst="r_bf", subop="bitfield", args=["r_ror", 4, 8], bits=32),
                optimizer.VirInsn("INTRINSIC", dst="r_div", subop="udiv_const", args=["r_bf", 5], bits=32),
                optimizer.VirInsn("JMP", args=["B_join"], bits=32),
            ],
        )
        b_def = optimizer.VirBlock(
            "B_def",
            [
                optimizer.VirInsn("INTRINSIC", dst="r_bs16", subop="bswap", args=["edx_0"], bits=16),
                optimizer.VirInsn("JMP", args=["B_join"], bits=32),
            ],
        )
        b_join = optimizer.VirBlock(
            "B_join",
            [
                optimizer.VirInsn(
                    "PHI",
                    dst="out_v",
                    args=[("B_c10", "r_bsw"), ("B_c20", "r_div"), ("B0", 0x777), ("B_def", "r_bs16")],
                    bits=32,
                ),
                optimizer.VirInsn("RET", args=["out_v"], bits=32),
            ],
        )
        fn_sw = optimizer.VirFunction(
            name="switch_intrinsic_fn",
            arch=core.Arch.X86,
            vm_enter_rva=0x6000,
            callsite_rva=None,
            pushed_key=None,
            blocks=[b_sw, b_c10, b_c20, b_def, b_join],
        )
        fn_sw.recompute_cfg_links()
        optimizer._pass6_structure_control_flow(fn_sw)

        c_typed_sw = codegen.emit_pseudo_c(fn_sw, typed=True, de_ssa=True)
        self.assertNotIn("phi(", c_typed_sw.lower())
        self.assertIn("switch (", c_typed_sw)
        self.assertIn("case 0xA:", c_typed_sw)
        self.assertIn("case 0x14:", c_typed_sw)
        self.assertIn("case 0x1E:", c_typed_sw)
        self.assertIn("default:", c_typed_sw)
        self.assertIn("rol32(", c_typed_sw)
        self.assertIn("ror32(", c_typed_sw)
        self.assertIn("bswap32(", c_typed_sw)
        self.assertIn("bswap16(", c_typed_sw)
        self.assertIn("& 0xFF)", c_typed_sw)
        self.assertIn("/ 5)", c_typed_sw)
        self.assertIn("0x777", c_typed_sw)

        # Also test AST `cond_expr` (`&&` / `||`), `else if` flattening, `break`, and `continue`
        fn_ast = optimizer.VirFunction(
            name="ast_nodes_fn",
            arch=core.Arch.X86,
            vm_enter_rva=0x6100,
            callsite_rva=None,
            pushed_key=None,
            blocks=[
                optimizer.VirBlock("B0", [optimizer.VirInsn("RET", args=[1], bits=32)]),
                optimizer.VirBlock("B1", [optimizer.VirInsn("RET", args=[2], bits=32)]),
                optimizer.VirBlock("B2", [optimizer.VirInsn("RET", args=[0], bits=32)]),
            ],
            structured_ast=[
                {
                    "kind": "while",
                    "block_id": "B0",
                    "header_block_id": None,
                    "lhs": 1,
                    "op": "!=",
                    "rhs": 0,
                    "bits": 32,
                    "body": [
                        {
                            "kind": "if",
                            "block_id": None,
                            "lhs": "ecx_0",
                            "op": ">u",
                            "rhs": 0,
                            "bits": 32,
                            "cond_expr": {
                                "kind": "logic",
                                "op": "&&",
                                "left": {"kind": "cmp", "lhs": "ecx_0", "op": ">u", "rhs": 0, "bits": 32},
                                "right": {
                                    "kind": "logic",
                                    "op": "||",
                                    "left": {"kind": "cmp", "lhs": "edx_0", "op": "== ", "rhs": 1, "bits": 32},
                                    "right": {"kind": "cmp", "lhs": "edx_0", "op": "==", "rhs": 2, "bits": 32},
                                },
                            },
                            "then": [{"kind": "continue"}],
                            "else": [
                                {
                                    "kind": "if",
                                    "block_id": None,
                                    "lhs": "ecx_0",
                                    "op": "==",
                                    "rhs": 0,
                                    "bits": 32,
                                    "then": [{"kind": "break"}],
                                    "else": [{"kind": "block", "block_id": "B1"}],
                                }
                            ],
                        }
                    ],
                },
                {"kind": "block", "block_id": "B2"},
            ],
        )
        c_ast = codegen.emit_pseudo_c(fn_ast, typed=True, de_ssa=True)
        self.assertIn("&& (", c_ast)
        self.assertIn("||", c_ast)
        self.assertIn("continue;", c_ast)
        self.assertIn("} else if (", c_ast)
        self.assertIn("break;", c_ast)

        # Assemble via Keystone & execute in Unicorn to prove native `SWITCH` + `INTRINSIC` equivalence!
        native = codegen.compile_vir_to_native(fn_sw, func_va=0x10000000)
        if codegen.keystone_available() and emulate.unicorn_available():
            self.assertIsNone(native["assembler_error"])
            raw_code = native["_raw_bytes"]
            self.assertGreater(len(raw_code), 16)

            import unicorn as uc
            import unicorn.x86_const as ucx

            def _exec_x86(sel: int, val: int) -> int:
                mu = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_32)
                mu.mem_map(0x10000000, 0x10000)
                mu.mem_map(0x20000000, 0x10000)
                mu.mem_write(0x10000000, raw_code)
                # Put sentinel return address `0x1000F000` on stack
                sp0 = 0x20008000
                mu.mem_write(sp0, struct.pack("<I", 0x1000F000))
                mu.reg_write(ucx.UC_X86_REG_ESP, sp0)
                mu.reg_write(ucx.UC_X86_REG_ECX, sel & 0xFFFFFFFF)
                mu.reg_write(ucx.UC_X86_REG_EDX, val & 0xFFFFFFFF)
                mu.emu_start(0x10000000, 0x1000F000, count=2000)
                return int(mu.reg_read(ucx.UC_X86_REG_EAX)) & 0xFFFFFFFF

            val_in = 0x12345678
            rol4 = ((val_in << 4) | (val_in >> 28)) & 0xFFFFFFFF
            exp_10 = struct.unpack("<I", struct.pack(">I", rol4))[0]
            ror8 = ((val_in >> 8) | (val_in << 24)) & 0xFFFFFFFF
            exp_20 = ((ror8 >> 4) & 0xFF) // 5
            exp_def = ((val_in & 0xFF) << 8) | ((val_in >> 8) & 0xFF)

            self.assertEqual(_exec_x86(10, val_in), exp_10)
            self.assertEqual(_exec_x86(20, val_in), exp_20)
            self.assertEqual(_exec_x86(30, val_in), 0x777)
            self.assertEqual(_exec_x86(99, val_in), exp_def)

    def test_backward_compatibility_of_default_emit_pseudo_c(self) -> None:
        b0 = optimizer.VirBlock(
            "B0",
            [
                optimizer.VirInsn("BR_COND", subop="==", args=["ecx_0", 1, "B1", "B2"], bits=32),
            ],
        )
        b1 = optimizer.VirBlock(
            "B1",
            [
                optimizer.VirInsn("CALL_EXT", dst="r1", args=["kernel32.dll!GetLastError"], bits=32),
                optimizer.VirInsn("JMP", args=["B3"], bits=32),
            ],
        )
        b2 = optimizer.VirBlock(
            "B2",
            [
                optimizer.VirInsn("LOAD", dst="r2", args=["edx_0"], bits=32),
                optimizer.VirInsn("JMP", args=["B3"], bits=32),
            ],
        )
        b3 = optimizer.VirBlock(
            "B3",
            [
                optimizer.VirInsn("PHI", dst="m_out", args=[("B1", "r1"), ("B2", "r2")], bits=32),
                optimizer.VirInsn("RET", args=["m_out"], bits=32),
            ],
        )
        fn = optimizer.VirFunction(
            name="legacy_compat_fn",
            arch=core.Arch.X86,
            vm_enter_rva=0x2000,
            callsite_rva=0x1000,
            pushed_key=0x55AA55AA,
            blocks=[b0, b1, b2, b3],
            fidelity="ttd_multi_trace_cfg",
            structured_ast=[
                {
                    "kind": "if",
                    "block_id": "B0",
                    "lhs": "ecx_0",
                    "op": "==",
                    "rhs": 1,
                    "bits": 32,
                    "then": [{"kind": "block", "block_id": "B1"}],
                    "else": [
                        {
                            "kind": "if",
                            "block_id": None,
                            "lhs": "ecx_0",
                            "op": "==",
                            "rhs": 2,
                            "bits": 32,
                            "then": [{"kind": "block", "block_id": "B2"}],
                            "else": [{"kind": "block", "block_id": "B3"}],
                        }
                    ],
                }
            ],
        )
        c_default = codegen.emit_pseudo_c(fn)
        self.assertIn("uint32_t __thiscall legacy_compat_fn(uint32_t ecx_0, uint32_t edx_0)", c_default)
        self.assertIn("/* phi(B1:r1, B2:r2) */", c_default)
        self.assertIn("kernel32_dll__GetLastError(); // kernel32.dll!GetLastError", c_default)
        self.assertIn("*(uint32_t*)(edx_0)", c_default)
        self.assertEqual(c_default.count("} else {"), 2)

    def test_decompile_vm_function_and_batch_typed_contracts_and_struct_dedup(self) -> None:
        # Function 1 @ 0x1000: `mov eax, [ecx+8]; add eax, [ecx+0x10]; ret`
        fn1_bytes = b"\x8b\x41\x08\x03\x41\x10\xc3"
        # Function 2 @ 0x1020: `mov eax, [ecx+0xC]; mov [ecx+0x14], eax; ret`
        fn2_bytes = fn1_bytes.ljust(0x20, b"\xcc") + b"\x8b\x41\x0c\x89\x41\x14\xc3"

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            pe_path = _build_synthetic_pe(td_p, text_code=fn2_bytes)
            out_c = td_p / "typed_batch.c"

            d1_default = codegen.decompile_vm_function(pe_path, at_rva=0x1000, mode="mutation")
            self.assertIn("typed_pseudo_c", d1_default)
            self.assertIn("type_info", d1_default)
            self.assertIn("reconstructed_structs", d1_default)
            self.assertGreaterEqual(len(d1_default["reconstructed_structs"]), 1)
            # Default `pseudo_c` remains untyped while `typed_pseudo_c` carries reconstructed struct types
            self.assertIn("*(uint32_t*)", d1_default["pseudo_c"])
            self.assertIn("->field_8", d1_default["typed_pseudo_c"])
            self.assertIn("->field_10", d1_default["typed_pseudo_c"])

            batch_rep = codegen.decompile_batch(
                pe_path,
                at_rvas=[0x1000, 0x1020],
                mode="mutation",
                out_c_path=out_c,
                typed_c=True,
            )
            self.assertEqual(batch_rep["decompiled_count"], 2)
            self.assertTrue(out_c.is_file())
            combined_c = batch_rep["combined_pseudo_c"]
            self.assertEqual(combined_c, out_c.read_text(encoding="utf-8"))
            self.assertGreaterEqual(len(batch_rep["reconstructed_structs"]), 2)
            for st_d in batch_rep["reconstructed_structs"]:
                # Each distinct struct typedef must appear ONCE at top of combined_pseudo_c (no duplicate typedefs!)
                self.assertEqual(combined_c.count(f"typedef struct {st_d['name']} {{"), 1)

            # Verify seamless cross-track integration with Track C `exporters.py`
            hdr_text = exporters.export_c_header(batch_rep["functions"])
            self.assertIn("field_8", hdr_text)
            self.assertIn("field_14", hdr_text)
            rep_bundle = exporters.export_static_report(None, batch_rep["functions"])
            self.assertIn("field_8", rep_bundle["markdown"])
            self.assertEqual(rep_bundle["summary"]["metrics"]["function_count"], 2)

    def test_mixed_width_field_access_const_vmt_receiver_and_local_zero_suffix_vars(self) -> None:
        """Regression tests for verifier audit B1 (mixed-width struct offset), B2 (const/non-struct CALL_VMT),
        and B3 (locally defined `*_0` SSA vars excluded from entry parameters), verified with `cc -fsyntax-only`."""
        import shutil
        import subprocess

        # B1 + B2 + B3 combined in an x64 function:
        # - `a_0 = 0x11` is defined locally in B0 (must NOT become a parameter!)
        # - `[rcx_0 + 0x10]` is written as 32-bit in B_c0 and as 64-bit in B_c1 (`field_10` is 64-bit;
        #   32-bit access must emit `*(uint32_t*)(&pObj->field_10) = ...` with ZERO undeclared temporaries!)
        # - `CALL_VMT` on constant `0x14000D252` (and on non-struct `rdx_0`) must emit `vmt_call(...)`,
        #   never `0x14000D252->vtable->...`!
        b0 = optimizer.VirBlock(
            "B0",
            [
                optimizer.VirInsn("ASSIGN", dst="a_0", args=[0x11], bits=64),
                optimizer.VirInsn("BINOP", dst="t_f0", subop="+", args=["rcx_0", 0x0], bits=64),
                optimizer.VirInsn("LOAD", dst="hdr_v", args=["t_f0"], bits=32),
                optimizer.VirInsn("BR_COND", subop="==", args=["hdr_v", "a_0", "B_c0", "B_c1"], bits=32),
            ],
        )
        b_c0 = optimizer.VirBlock(
            "B_c0",
            [
                optimizer.VirInsn("BINOP", dst="t5041", subop="+", args=["rcx_0", 0x10], bits=64),
                optimizer.VirInsn("STORE", args=["t5041", 0x12345678], bits=32),
                optimizer.VirInsn("BINOP", dst="t5042", subop="+", args=["rcx_0", 0x10], bits=64),
                optimizer.VirInsn("LOAD", dst="lo32", args=["t5042"], bits=32),
                optimizer.VirInsn("CALL_VMT", dst="v_const", args=[0x14000D252, 0], bits=64),
                optimizer.VirInsn("BINOP", dst="r0", subop="+", args=["v_const", "lo32"], bits=64),
                optimizer.VirInsn("RET", args=["r0"], bits=64),
            ],
        )
        b_c1 = optimizer.VirBlock(
            "B_c1",
            [
                optimizer.VirInsn("BINOP", dst="t5080", subop="+", args=["rcx_0", 0x10], bits=64),
                optimizer.VirInsn("STORE", args=["t5080", "a_0"], bits=64),
                optimizer.VirInsn("CALL_VMT", dst="v_nonst", args=["rdx_0", 8], bits=64),
                optimizer.VirInsn("RET", args=["v_nonst"], bits=64),
            ],
        )
        fn = optimizer.VirFunction(
            name="vmp_audit_b1_b2_b3",
            arch=core.Arch.X64,
            vm_enter_rva=0x7000,
            callsite_rva=0x1400,
            pushed_key=None,
            blocks=[b0, b_c0, b_c1],
        )
        fn.recompute_cfg_links()
        optimizer._pass6_structure_control_flow(fn)

        # B3 check on both `_collect_entry_params` (untyped) and `infer_function_types` (typed)
        untyped_params = [nm for _ty, nm in codegen._collect_entry_params(fn)]
        self.assertEqual(untyped_params, ["rcx_0", "rdx_0"])
        self.assertNotIn("a_0", untyped_params)

        tinfo = typing_pass.infer_function_types(fn)
        typed_param_origs = [orig for _ct, _sem, orig in tinfo.params]
        self.assertEqual(typed_param_origs, ["rcx_0", "rdx_0"])
        self.assertNotIn("a_0", typed_param_origs)

        c_untyped = codegen.emit_pseudo_c(fn)
        c_typed = codegen.emit_pseudo_c(fn, typed=True, de_ssa=True, type_info=tinfo)

        # B1 checks: zero undeclared `t5041`/`t5042`/`t5080`, clean `&pObj->field_10` 32-bit view + `pObj->field_10` 64-bit view
        self.assertNotIn("t5041", c_typed)
        self.assertNotIn("t5042", c_typed)
        self.assertNotIn("t5080", c_typed)
        self.assertIn("*(uint32_t*)(&pObj->field_10) = 0x12345678;", c_typed)
        self.assertIn("pObj->field_10 = a_0;", c_typed)

        # B2 checks: constant/non-vtable receiver uses `vmt_call(...)`, never `0x14000D252->vtable`
        self.assertNotIn("0x14000D252->vtable", c_typed)
        self.assertIn("vmt_call(0x14000D252, 0)", c_typed)

        # Compile BOTH untyped and typed Pseudo-C with host C99 compiler (`cc -fsyntax-only`) if available!
        cc_bin = shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
        if cc_bin:
            preamble = (
                "#include <stdint.h>\n"
                "#include <stdbool.h>\n"
                "#define __fastcall\n"
                "#define __thiscall\n"
                "#define __stdcall\n"
                "#define __cdecl\n"
                "extern uint64_t vmt_call(uint64_t recv, uint64_t slot);\n"
            )
            for label, src in (("untyped", c_untyped), ("typed", c_typed)):
                proc = subprocess.run(
                    [cc_bin, "-x", "c", "-std=c99", "-fsyntax-only", "-"],
                    input=(preamble + src).encode("utf-8"),
                    capture_output=True,
                    check=False,
                )
                self.assertEqual(
                    proc.returncode,
                    0,
                    f"C99 syntax/semantic check failed for {label}:\n{proc.stderr.decode('utf-8', errors='ignore')}\n{src}",
                )


if __name__ == "__main__":
    unittest.main()
