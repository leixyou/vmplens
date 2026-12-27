"""v1.18.0 Track C Test Suite: Unified Static Call-Graph Analysis & Read-Only Exporters.

Verifies:
  1. Tarjan SCC mutual & self-recursion detection (`strongly_connected_components`, `is_recursive`).
  2. Leaf-first bottom-up topological decompilation order (`bottom_up_order`) across condensed SCC DAGs.
  3. Shortest static call paths (`paths_to_sinks`) to capability domains (`HARDWARE_IO`, `CRYPTO_VERIFY`,
     `UI_ERROR_SINK`) and `callgraph_neighbors(..., target_api_domain=..., include_topo_order=True)`.
  4. Valid Mermaid `flowchart LR` generation with strictly quoted node labels.
  5. `export_c_header` struct & prototype deduplication, Win32 fallback typedefs, VMT vtable generation,
     and graceful handling when optional `type_info` / `typed_pseudo_c` fields are omitted.
  6. `ast.parse()` syntactic validity of IDAPython, Ghidra, and Binary Ninja scripts + `export_static_report`
     and `write_annotation_bundle`.
  7. Strict read-only policy enforcement: ZERO binary-patching APIs appear anywhere in `vmplens/exporters.py`
     or in any generated IDE script / header / report.
"""

from __future__ import annotations

import ast
import json
from pathlib import Path
import re
import struct
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from vmplens import core, exporters, query_ops  # noqa: E402


_FORBIDDEN_PATCH_TOKENS = (
    "patch_byte",
    "patch_word",
    "patch_dword",
    "patch_qword",
    "put_byte",
    "setBytes",
    "setByte",
    "bv.write",
)


def _rel_e8(call_rva: int, target_rva: int) -> bytes:
    return b"\xe8" + struct.pack("<i", target_rva - (call_rva + 5))


def _ff15_iat(iat_va: int) -> bytes:
    return b"\xff\x15" + struct.pack("<I", iat_va)


def _build_callgraph_test_pe(tmp_dir: Path) -> Path:
    """Build a self-contained x86 PE32 (pure `struct.pack_into`) with standard PE imports,
    an acyclic call chain to high-interest API sinks, a 2-node mutual recursion cycle,
    and a 1-node self-recursive function."""
    image_base = 0x400000
    size_of_image = 0x4000

    # Header (0x400 bytes) + `.text` (0x1000 bytes @ RVA 0x1000) + `.rdata` (0x1000 bytes @ RVA 0x2000)
    pe_buf = bytearray(0x2400)
    pe_buf[0:2] = b"MZ"
    struct.pack_into("<I", pe_buf, 0x3C, 0x80)
    pe_buf[0x80:0x84] = b"PE\x00\x00"
    # COFF FileHeader: Machine=I386, NumberOfSections=2, SizeOfOptionalHeader=0xE0, Characteristics=0x0102
    struct.pack_into("<HHIIIHH", pe_buf, 0x84, 0x014C, 2, 0, 0, 0, 0xE0, 0x0102)
    # OptionalHeader32 (starts at 0x98, DataDirectory starts at 0x98 + 96 = 0xF8)
    struct.pack_into(
        "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
        pe_buf,
        0x98,
        0x10B, 14, 0, 0x1000, 0x1000, 0, 0x1000, 0x1000, 0x2000,
        image_base, 0x1000, 0x200, 6, 0, 0, 0, 6, 0,
        0, size_of_image, 0x400, 0, 3, 0, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
    )
    # DataDirectory[1] = Import Table @ RVA 0x2000, size 80 bytes; DataDirectory[12] = IAT @ RVA 0x2140, size 36 bytes
    struct.pack_into("<II", pe_buf, 0x98 + 96 + 1 * 8, 0x2000, 80)
    struct.pack_into("<II", pe_buf, 0x98 + 96 + 12 * 8, 0x2140, 36)

    sec_off = 0x98 + 0xE0
    secs = [
        (b".text\x00\x00\x00", 0x1000, 0x1000, 0x1000, 0x400, 0x60000020),
        (b".rdata\x00\x00", 0x1000, 0x2000, 0x1000, 0x1400, 0x40000040),
    ]
    for idx, (nm, vs, va, rs, rp, ch) in enumerate(secs):
        off = sec_off + idx * 40
        pe_buf[off : off + 8] = nm
        struct.pack_into("<IIIIIIHHI", pe_buf, off + 8, vs, va, rs, rp, 0, 0, 0, 0, ch)

    # Populate `.rdata` (file offset 0x1400 == RVA 0x2000) with 3 DLL Import Descriptors + IAT
    rdata_file = 0x1400
    imports_spec = [
        (b"KERNEL32.dll\x00", b"DeviceIoControl\x00", 0x2100, 0x2200, 0x2140, 0x2300),
        (b"USER32.dll\x00", b"MessageBoxW\x00", 0x2110, 0x2220, 0x2150, 0x2320),
        (b"bcrypt.dll\x00", b"BCryptVerifySignature\x00", 0x2120, 0x2240, 0x2160, 0x2340),
    ]
    for idx, (dll_b, fn_b, ilt_rva, dll_rva, iat_rva, ibn_rva) in enumerate(imports_spec):
        struct.pack_into("<IIIII", pe_buf, rdata_file + idx * 20, ilt_rva, 0, 0, dll_rva, iat_rva)
        struct.pack_into("<II", pe_buf, rdata_file + (ilt_rva - 0x2000), ibn_rva, 0)
        struct.pack_into("<II", pe_buf, rdata_file + (iat_rva - 0x2000), ibn_rva, 0)
        pe_buf[rdata_file + (dll_rva - 0x2000) : rdata_file + (dll_rva - 0x2000) + len(dll_b)] = dll_b
        ibn_off = rdata_file + (ibn_rva - 0x2000)
        struct.pack_into("<H", pe_buf, ibn_off, 0)
        pe_buf[ibn_off + 2 : ibn_off + 2 + len(fn_b)] = fn_b

    iat_vas = {
        "DeviceIoControl": image_base + 0x2140,
        "MessageBoxW": image_base + 0x2150,
        "BCryptVerifySignature": image_base + 0x2160,
    }

    # Layout inside `.text` (RVA 0x1000..0x1FFF, file offset 0x400..0x13FF):
    #   0x1000 (root_entry): calls mid_dispatcher (0x1040) and mutual_a (0x1100)
    #   0x1040 (mid_dispatcher): calls leaf_hw (0x1080) and leaf_ui (0x10C0)
    #   0x1080 (leaf_hw): calls IAT KERNEL32!DeviceIoControl (HARDWARE_IO)
    #   0x10C0 (leaf_ui): calls IAT USER32!MessageBoxW (UI_ERROR_SINK)
    #   0x1100 (mutual_a): calls mutual_b (0x1140)  <-> 2-function Tarjan SCC cycle!
    #   0x1140 (mutual_b): calls mutual_a (0x1100) and leaf_crypto (0x1180)
    #   0x1180 (leaf_crypto): calls IAT bcrypt!BCryptVerifySignature (CRYPTO_VERIFY)
    #   0x11C0 (self_rec): calls self_rec (0x11C0)  <- 1-function self-recursive SCC!
    code = bytearray(b"\xcc" * 0x1000)

    def _put_fn(fn_rva: int, body: bytes) -> None:
        off = fn_rva - 0x1000
        full = b"\x55\x8b\xec" + body + b"\x5d\xc3"
        code[off : off + len(full)] = full

    _put_fn(0x1000, _rel_e8(0x1003, 0x1040) + _rel_e8(0x1008, 0x1100))
    _put_fn(0x1040, _rel_e8(0x1043, 0x1080) + _rel_e8(0x1048, 0x10C0))
    _put_fn(0x1080, _ff15_iat(iat_vas["DeviceIoControl"]))
    _put_fn(0x10C0, _ff15_iat(iat_vas["MessageBoxW"]))
    _put_fn(0x1100, _rel_e8(0x1103, 0x1140))
    _put_fn(0x1140, _rel_e8(0x1143, 0x1100) + _rel_e8(0x1148, 0x1180))
    _put_fn(0x1180, _ff15_iat(iat_vas["BCryptVerifySignature"]))
    _put_fn(0x11C0, _rel_e8(0x11C3, 0x11C0))

    pe_buf[0x400 : 0x400 + 0x1000] = code

    final_pe = tmp_dir / "callgraph_fixture.exe"
    final_pe.write_bytes(bytes(pe_buf))
    return final_pe


def _sample_decompiled_items() -> list[dict[str, Any]]:
    struct_dev = {
        "name": "DeviceCtx",
        "total_size": 0x18,
        "fields": [
            {"offset": 0x0, "size": 4, "c_type": "void*", "name": "vtable"},
            {"offset": 0x8, "size": 4, "c_type": "HANDLE", "name": "hDevice"},
            {"offset": 0x10, "size": 4, "c_type": "DWORD", "name": "ioctlCode"},
        ],
    }
    # Duplicate `DeviceCtx` with fewer fields on second function to test deduplication keeps richest struct
    struct_dev_partial = {
        "name": "DeviceCtx",
        "total_size": 0x0C,
        "fields": [
            {"offset": 0x8, "size": 4, "c_type": "HANDLE", "name": "hDevice"},
        ],
    }
    return [
        {
            "function": {
                "name": "vmp_send_ioctl",
                "arch": "x86",
                "vm_enter_rva": "0x3400",
                "callsite_rva": "0x1040",
                "pushed_key": "0x12345678",
                "fidelity": "static_complete",
                "initial_ir_insns": 120,
                "optimized_ir_insns": 15,
                "ir_reduction_ratio": 0.875,
            },
            "pseudo_c": "uint32_t __thiscall vmp_send_ioctl(uint32_t ecx_0) {\n    return 1;\n}\n",
            "typed_pseudo_c": "BOOL __thiscall vmp_send_ioctl(DeviceCtx* this_ptr) {\n    return DeviceIoControl(this_ptr->hDevice, 0x222000, 0, 0, 0, 0, 0, 0);\n}\n",
            "type_info": {
                "func_name": "vmp_send_ioctl",
                "calling_conv": "__thiscall",
                "return_type": "BOOL",
                "params": [{"type": "DeviceCtx*", "name": "this_ptr"}],
                "prototype": "BOOL __thiscall vmp_send_ioctl(DeviceCtx* this_ptr)",
                "structs": [struct_dev],
                "const_annotations": [{"value": "0x222000", "decoded": "FILE_DEVICE_UNKNOWN, fn=0x800, METHOD_BUFFERED"}],
            },
            "reconstructed_structs": [struct_dev],
        },
        {
            # Duplicate struct + explicit type_info
            "function": {
                "name": "vmp_close_ctx",
                "arch": "x86",
                "vm_enter_rva": "0x3400",
                "callsite_rva": "0x1080",
                "fidelity": "concolic_complete",
                "initial_ir_insns": 60,
                "optimized_ir_insns": 8,
            },
            "pseudo_c": "uint32_t __thiscall vmp_close_ctx(uint32_t ecx_0) {\n    return 0;\n}\n",
            "type_info": {
                "func_name": "vmp_close_ctx",
                "prototype": "NTSTATUS __thiscall vmp_close_ctx(DeviceCtx* this_ptr);",
                "structs": [struct_dev_partial],
            },
        },
        {
            # Legacy item with NO `type_info`, NO `typed_pseudo_c`, NO `reconstructed_structs`
            "function": {
                "name": "vmp_legacy_check",
                "arch": "x86",
                "vm_enter_rva": "0x3500",
                "callsite_rva": "0x10C0",
                "fidelity": "partial_paths",
                "initial_ir_insns": 40,
                "optimized_ir_insns": 10,
            },
            "pseudo_c": "uint32_t __cdecl vmp_legacy_check(uint32_t arg0_0) {\n    return (arg0_0 ^ 0x5A);\n}\n",
        },
    ]


class TestV18StaticCallgraphAndExporters(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory(prefix="vmplens_v18_track_c_")
        cls.tmp_path = Path(cls._tmp.name)
        cls.pe_path = _build_callgraph_test_pe(cls.tmp_path)
        cls.ctx = core.build_context(cls.pe_path, verbose=False)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def test_tarjan_scc_detects_mutual_and_self_recursion(self) -> None:
        rep = query_ops.analyze_static_callgraph(self.ctx, self.pe_path)
        rec_sccs = rep["recursive_components"]
        rec_node_sets = [set(s["nodes"]) for s in rec_sccs]
        self.assertIn({"0x1100", "0x1140"}, rec_node_sets, f"Missing mutual recursion SCC in {rec_sccs}")
        self.assertIn({"0x11C0"}, rec_node_sets, f"Missing self-recursion SCC in {rec_sccs}")
        self.assertGreaterEqual(rep["summary"]["recursive_scc_count"], 2)

        # Acyclic nodes must NOT be marked recursive
        scc_by_node = {n: s for s in rep["strongly_connected_components"] for n in s["nodes"]}
        for acyclic_fn in ("0x1000", "0x1040", "0x1080", "0x10C0", "0x1180"):
            self.assertFalse(scc_by_node[acyclic_fn]["is_recursive"], f"{acyclic_fn} falsely marked recursive")

    def test_bottom_up_topological_order_places_callees_before_callers(self) -> None:
        rep = query_ops.analyze_static_callgraph(self.ctx, self.pe_path)
        order: list[str] = rep["bottom_up_order"]
        pos = {nid: idx for idx, nid in enumerate(order)}

        for expected in ("0x1000", "0x1040", "0x1080", "0x10C0", "0x1100", "0x1140", "0x1180", "0x11C0"):
            self.assertIn(expected, pos)

        # Leaf callees strictly precede mid callers, which strictly precede root entry!
        self.assertLess(pos["0x1080"], pos["0x1040"])
        self.assertLess(pos["0x10C0"], pos["0x1040"])
        self.assertLess(pos["0x1040"], pos["0x1000"])
        self.assertLess(pos["0x1180"], pos["0x1140"])
        self.assertLess(pos["0x1100"], pos["0x1000"])
        self.assertLess(pos["0x1140"], pos["0x1000"])

    def test_shortest_paths_to_api_domains_and_callgraph_neighbors_extension(self) -> None:
        rep_hw = query_ops.analyze_static_callgraph(
            self.ctx,
            self.pe_path,
            from_rva="0x1000",
            target_api_domain="HARDWARE_IO",
        )
        paths_hw = rep_hw["paths_to_sinks"]
        self.assertEqual(len(paths_hw), 1)
        self.assertEqual(paths_hw[0]["domain"], "HARDWARE_IO")
        self.assertIn("DeviceIoControl", paths_hw[0]["sink_api"])
        self.assertEqual(paths_hw[0]["hop_count"], 3)
        self.assertEqual(paths_hw[0]["path"][:3], ["0x1000", "0x1040", "0x1080"])

        rep_crypto = query_ops.analyze_static_callgraph(
            self.ctx,
            self.pe_path,
            from_rva=0x1000,
            target_api_domain="CRYPTO_VERIFY",
        )
        paths_cr = rep_crypto["paths_to_sinks"]
        self.assertEqual(len(paths_cr), 1)
        self.assertIn("BCryptVerifySignature", paths_cr[0]["sink_api"])
        self.assertEqual(paths_cr[0]["path"][:4], ["0x1000", "0x1100", "0x1140", "0x1180"])

        # Verify backward-compatible `callgraph_neighbors` + new optional flags
        nb_default = query_ops.callgraph_neighbors(self.ctx, str(self.pe_path), "0x1040")
        self.assertEqual(nb_default["function_rva"], "0x1040")
        self.assertNotIn("bottom_up_order", nb_default)

        nb_ext = query_ops.callgraph_neighbors(
            self.ctx,
            str(self.pe_path),
            "0x1000",
            target_api_domain="UI_ERROR_SINK",
            include_topo_order=True,
        )
        self.assertIn("bottom_up_order", nb_ext)
        self.assertEqual(len(nb_ext["paths_to_sinks"]), 1)
        self.assertIn("MessageBoxW", nb_ext["paths_to_sinks"][0]["sink_api"])

    def test_mermaid_flowchart_syntax_has_quoted_labels(self) -> None:
        rep = query_ops.analyze_static_callgraph(self.ctx, self.pe_path, from_rva="0x1000")
        mm = rep["mermaid_graph"]
        lines = [ln.strip() for ln in mm.splitlines() if ln.strip()]
        self.assertEqual(lines[0], "flowchart LR")
        node_decl_re = re.compile(r'^[A-Za-z0-9_]+\["[^"]+"\]$')
        edge_re = re.compile(r'^[A-Za-z0-9_]+\s+-->(\|"[^"]+"\|)?\s+[A-Za-z0-9_]+$')
        for ln in lines[1:]:
            self.assertTrue(
                node_decl_re.match(ln) or edge_re.match(ln),
                f"Invalid or unquoted Mermaid line: {ln!r}",
            )

    def test_c_header_deduplicates_structs_vtables_and_handles_missing_type_info(self) -> None:
        vmt_rep = {
            "arch": "x86",
            "validation": {"table_rva": "0x2400"},
            "methods": [
                {"index": 0, "rva": "0x1500", "slot_offset": "0x0", "archetype": "CONST_GETTER", "summary": "returns 1"},
                {"index": 1, "rva": "0x1520", "slot_offset": "0x4", "archetype": "FIELD_ACCESS", "summary": "reads +0x8"},
            ],
            "object_layout": [{"offset_int": 8, "access_widths": [4]}],
        }
        hdr = exporters.export_c_header(_sample_decompiled_items(), vmt_rep=vmt_rep, header_guard="TEST_VMP_HDR_H")
        self.assertIn("#ifndef TEST_VMP_HDR_H", hdr)
        self.assertIn("#define TEST_VMP_HDR_H", hdr)
        self.assertIn("#include <stdint.h>", hdr)
        self.assertIn("#include <stdbool.h>", hdr)
        self.assertIn("typedef int32_t NTSTATUS;", hdr)

        # `DeviceCtx` must be defined once (not duplicated!) and retain the richer 3-field layout (`ioctlCode` + `_pad_0x4`)
        self.assertEqual(len(re.findall(r"typedef struct DeviceCtx \{", hdr)), 1)
        self.assertIn("ioctlCode;", hdr)
        self.assertIn("_pad_0x4[0x4];", hdr)
        self.assertIn("typedef struct VmtTable_2400_vtbl {", hdr)
        self.assertIn("slot_0x4", hdr)
        self.assertIn("BOOL __thiscall vmp_send_ioctl(DeviceCtx* this_ptr);", hdr)
        self.assertIn("NTSTATUS __thiscall vmp_close_ctx(DeviceCtx* this_ptr);", hdr)
        self.assertIn("uint32_t __cdecl vmp_legacy_check(uint32_t arg0_0);", hdr)

    def test_c_header_and_ide_c_types_decl_compile_with_cc_across_all_win32_typedefs(self) -> None:
        """Regression for Bug C1: `export_c_header` and standalone IDE `C_TYPES_DECL` cover every
        `typing_pass._WIN32_TYPEDEF_META` alias + `wchar_t` and pass `cc -fsyntax-only`."""
        import shutil
        import subprocess
        from vmplens import typing_pass

        all_fields = [
            {"offset": idx * 8, "size": 8, "c_type": alias, "name": f"f_{alias.lower()}"}
            for idx, alias in enumerate(sorted(typing_pass._WIN32_TYPEDEF_META))
        ]
        all_fields.append({"offset": len(all_fields) * 8, "size": 8, "c_type": "wchar_t*", "name": "f_wstr"})

        rich_items = [
            *_sample_decompiled_items(),
            {
                "function": {"name": "vmp_all_win32_types", "arch": "x64", "callsite_rva": "0x1800"},
                "type_info": {
                    "func_name": "vmp_all_win32_types",
                    "prototype": (
                        "NTSTATUS __fastcall vmp_all_win32_types("
                        "AllWin32Struct* ctx, UINT u, HKEY hk, SOCKET s, "
                        "BCRYPT_KEY_HANDLE bkh, HCRYPTPROV hcp, ULONG_PTR up, wchar_t wc)"
                    ),
                    "structs": [{"name": "AllWin32Struct", "fields": all_fields}],
                },
            },
        ]
        vmt_rep = {
            "arch": "x64",
            "validation": {"table_rva": "0x2400"},
            "methods": [{"index": 0, "rva": "0x1500", "slot_offset": "0x0", "archetype": "CONST_GETTER"}],
        }

        hdr = exporters.export_c_header(rich_items, vmt_rep=vmt_rep)
        self.assertIn("#include <stddef.h>", hdr)
        for alias in typing_pass._WIN32_TYPEDEF_META:
            self.assertIn(alias, hdr)

        # Extract standalone `C_TYPES_DECL` from generated Ghidra script via AST and compile BOTH with `cc -fsyntax-only`
        ghidra_py = exporters.export_ghidra_script(rich_items, vmt_rep=vmt_rep)
        mod_ast = ast.parse(ghidra_py)
        c_types_decl = ""
        for node in mod_ast.body:
            if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "C_TYPES_DECL" for t in node.targets):
                c_types_decl = ast.literal_eval(node.value)
        self.assertIn("typedef void* HANDLE;", c_types_decl)
        self.assertIn("AllWin32Struct", c_types_decl)

        cc_bin = shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
        if cc_bin:
            hdr_file = self.tmp_path / "verify_vmplens_types.h"
            hdr_file.write_text(hdr, encoding="utf-8")
            res_h = subprocess.run(
                [cc_bin, "-x", "c", "-std=c99", "-fsyntax-only", str(hdr_file)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_h.returncode, 0, f"cc -fsyntax-only failed on header:\n{res_h.stderr}")

            ide_c_file = self.tmp_path / "verify_ide_types.c"
            ide_c_file.write_text(c_types_decl + "\n", encoding="utf-8")
            res_ide = subprocess.run(
                [cc_bin, "-x", "c", "-std=c99", "-fsyntax-only", str(ide_c_file)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_ide.returncode, 0, f"cc -fsyntax-only failed on standalone C_TYPES_DECL:\n{res_ide.stderr}")

    def test_ide_scripts_ast_parse_cleanly_and_bundle_writes_all_formats(self) -> None:
        items = _sample_decompiled_items()
        stubs_rep = {
            "results": [
                {
                    "entry_rva": "0x3100",
                    "resolved": True,
                    "stub_type": "CALL_STUB",
                    "symbol": {"module": "KERNEL32.dll", "name": "DeviceIoControl"},
                }
            ]
        }
        vmt_rep = {
            "arch": "x86",
            "validation": {"table_rva": "0x2400"},
            "methods": [{"index": 0, "rva": "0x1500", "slot_offset": "0x0", "archetype": "CONST_GETTER", "summary": "ret 1"}],
        }

        ida_py = exporters.export_ida_script(items, stubs_rep=stubs_rep, vmt_rep=vmt_rep, image_base=0x400000)
        ghidra_py = exporters.export_ghidra_script(items, stubs_rep=stubs_rep, vmt_rep=vmt_rep)
        binja_py = exporters.export_binja_script(items, stubs_rep=stubs_rep, vmt_rep=vmt_rep)

        # Every generated script must be valid Python 3 syntax
        ast.parse(ida_py, filename="vmplens_annotate_ida.py")
        ast.parse(ghidra_py, filename="vmplens_annotate_ghidra.py")
        ast.parse(binja_py, filename="vmplens_annotate_binja.py")

        # Expected read-only annotation APIs are present
        self.assertIn("ida_nalt.get_imagebase()", ida_py)
        self.assertIn("ida_name.set_name", ida_py)
        self.assertIn("ida_typeinf.idc_parse_types", ida_py)
        self.assertIn("idc.SetType", ida_py)
        self.assertIn("ida_funcs.set_func_cmt", ida_py)
        self.assertIn("ida_bytes.set_cmt", ida_py)

        self.assertIn("toAddr(", ghidra_py)
        self.assertIn("createLabel(", ghidra_py)
        self.assertIn("setPlateComment(", ghidra_py)
        self.assertIn("setEOLComment(", ghidra_py)
        self.assertIn("CParser", ghidra_py)

        self.assertIn("parse_types_from_string", binja_py)
        self.assertIn("define_user_type", binja_py)
        self.assertIn("define_user_symbol", binja_py)
        self.assertIn("set_comment_at", binja_py)

        # Verify `write_annotation_bundle` & `export_static_report`
        out_bundle_dir = self.tmp_path / "bundle_out"
        written = exporters.write_annotation_bundle(
            out_bundle_dir,
            ctx=self.ctx,
            decompiled_items=items,
            stubs_rep=stubs_rep,
            vmt_rep=vmt_rep,
        )
        self.assertEqual(set(written.keys()), {"ida", "ghidra", "binja", "header", "markdown", "json"})
        for fmt_k, f_path in written.items():
            p = Path(f_path)
            self.assertTrue(p.is_file(), f"Missing exported file for {fmt_k}: {p}")
            self.assertGreater(p.stat().st_size, 64)

        md_txt = Path(written["markdown"]).read_text(encoding="utf-8")
        self.assertIn("```mermaid\nflowchart LR", md_txt)
        self.assertIn("vmp_send_ioctl", md_txt)
        js_obj = json.loads(Path(written["json"]).read_text(encoding="utf-8"))
        self.assertEqual(js_obj["metrics"]["function_count"], 3)

    def test_strict_zero_binary_patching_apis_in_source_and_outputs(self) -> None:
        items = _sample_decompiled_items()
        exporters_src = (REPO_ROOT / "vmplens" / "exporters.py").read_text(encoding="utf-8")
        ida_py = exporters.export_ida_script(items)
        ghidra_py = exporters.export_ghidra_script(items)
        binja_py = exporters.export_binja_script(items)
        c_hdr = exporters.export_c_header(items)
        rep = exporters.export_static_report(self.ctx, items)

        for label, blob in (
            ("vmplens/exporters.py", exporters_src),
            ("ida_script", ida_py),
            ("ghidra_script", ghidra_py),
            ("binja_script", binja_py),
            ("c_header", c_hdr),
            ("markdown_report", rep["markdown"]),
        ):
            for forbidden in _FORBIDDEN_PATCH_TOKENS:
                self.assertNotIn(
                    forbidden,
                    blob,
                    f"Forbidden binary-patching API {forbidden!r} found in {label}!",
                )


if __name__ == "__main__":
    unittest.main(verbosity=2)
