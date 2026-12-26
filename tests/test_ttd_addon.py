"""Unit & end-to-end regression suite for the standalone ``vmplens.ttd`` subpackage
and the two minimal core interoperability fixes (``codegen.py`` synthetic VSP
formatting + ``exec_tools.py`` MSVC ``/utf-8`` default).

Run via either ``pytest tests/test_ttd_addon.py`` or ``python tests/test_ttd_addon.py``.
"""

from __future__ import annotations

import ast
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from vmplens import cli, codegen, core, driver_inspect, emulate, exec_tools, optimizer  # noqa: E402
from vmplens.ui import copilot_tools, llm_client  # noqa: E402
from vmplens.ttd import (  # noqa: E402
    align_trace_timelines,
    audit_hardware_and_driver,
    backward_slice,
    bootstrap_ttd_runtime,
    diff_ttd_traces,
    extract_vm_context,
    inspect_runtime_status,
    lift_ttd_steps_to_vir,
    lift_ttd_trace_to_pseudo_c,
)
from vmplens.ttd import mcp_server as ttd_mcp_server  # noqa: E402


class TestTtdAddonAndCoreFixes(unittest.TestCase):
    def test_core_modules_have_zero_top_level_ttd_coupling(self) -> None:
        """Core ``vmplens/*.py`` modules must never import ``vmplens.ttd`` at module import time."""
        pkg_dir = REPO_ROOT / "vmplens"
        for py_file in sorted(pkg_dir.glob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8-sig"), filename=str(py_file))
            for node in tree.body:
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertFalse(
                            alias.name.startswith("vmplens.ttd"),
                            f"{py_file.name} imports {alias.name} at top level",
                        )
                elif isinstance(node, ast.ImportFrom):
                    mod = node.module or ""
                    self.assertFalse(
                        mod == "ttd" or mod.startswith("vmplens.ttd"),
                        f"{py_file.name} imports from {mod} at top level",
                    )

    def test_mcp_servers_default_isolation_and_ttd_selftest(self) -> None:
        """Default ``vmplens.mcp_server`` exposes 37 tools; ``vmplens.ttd.mcp_server`` exposes 5 tools."""
        env = dict(os.environ)
        env.pop("VMPLENS_ENABLE_TTD", None)
        env["PYTHONPATH"] = str(REPO_ROOT)

        core_proc = subprocess.run(
            [sys.executable, "-m", "vmplens.mcp_server", "--selftest", "--synthetic"],
            env=env,
            capture_output=True,
            text=True,
            timeout=90,
            check=False,
        )
        self.assertEqual(core_proc.returncode, 0, core_proc.stdout + "\n" + core_proc.stderr)
        self.assertIn("registered=37", core_proc.stdout)
        self.assertIn("vmp_sweep_callsites", core_proc.stdout)
        self.assertIn("vmp_inspect_minidump", core_proc.stdout)

        ttd_tools = ttd_mcp_server.mcp._tool_manager.list_tools()
        ttd_names = {t.name for t in ttd_tools}
        self.assertEqual(len(ttd_tools), 7)
        self.assertEqual(
            ttd_names,
            {
                "ttd_bootstrap_env",
                "ttd_audit_hardware",
                "ttd_record",
                "ttd_backward_slice",
                "ttd_query_and_context",
                "ttd_lift_to_pseudo_c",
                "ttd_diff_traces",
            },
        )
        self.assertEqual(ttd_mcp_server._selftest(), 0)

    def test_codegen_formats_synthetic_vsp_slots_as_stack_offsets(self) -> None:
        """``emit_pseudo_c`` formats synthetic Unicorn ``0x13FFxx`` VSP addresses as ``(esp_0 - 0x...)``
        while keeping genuine global addresses untouched."""
        synth_slot = emulate.INITIAL_SP_VA - 0xF0  # 0x13FF10
        blk = optimizer.VirBlock(
            block_id="B0",
            insns=[
                optimizer.VirInsn(op="STORE", args=[synth_slot, "ecx_0"], bits=32),
                optimizer.VirInsn(op="LOAD", dst="v1", args=[synth_slot], bits=32),
                optimizer.VirInsn(op="LOAD", dst="v2", args=[0x403020], bits=32),
                optimizer.VirInsn(op="BINOP", dst="v3", subop="+", args=["v1", "v2"], bits=32),
                optimizer.VirInsn(op="RET", args=["v3"], bits=32),
            ],
        )
        fn = optimizer.VirFunction(
            name="vmp_sub_test",
            arch=core.Arch.X86,
            vm_enter_rva=0x1000,
            callsite_rva=0x2000,
            pushed_key=0x12345678,
            blocks=[blk],
        )
        c_src = codegen.emit_pseudo_c(fn)
        self.assertIn("(esp_0 - 0xF0)", c_src)
        self.assertNotIn("0x13FF10", c_src)
        self.assertIn("0x403020", c_src)

    @unittest.skipUnless(sys.platform == "win32", "Windows MSVC /utf-8 & WinDbg runtime test")
    def test_exec_tools_msvc_utf8_and_hermetic_ttd_runtime(self) -> None:
        """Verify ``build_native_artifact`` handles UTF-8 C++ comments cleanly and ``_runtime/`` is ready."""
        boot = bootstrap_ttd_runtime(compile_helper=True)
        self.assertTrue(boot["ok"])
        st = inspect_runtime_status()
        self.assertTrue(st["ready"])
        self.assertTrue(Path(st["cdb_exe"]).is_file())
        self.assertTrue(Path(st["ttd_exe"]).is_file())
        self.assertTrue(st["wow64_ready"])
        self.assertTrue(st["js_provider_ready"])
        self.assertTrue(Path(st["helper_exe"]).is_file())

        with tempfile.TemporaryDirectory(prefix="vmplens_utf8_") as td:
            td_p = Path(td)
            src_c = td_p / "utf8_comment_probe.c"
            out_exe = td_p / "utf8_comment_probe.exe"
            src_c.write_text(
                "// 中文单行注释末尾紧跟换行测试：若缺少 /utf-8 在 CP936 下可能吞掉下一行！\n"
                "int main(void) {\n"
                "    int ok_val = 39;\n"
                "    return ok_val - 39;\n"
                "}\n",
                encoding="utf-8",
            )
            bld = exec_tools.build_native_artifact([str(src_c)], str(out_exe), arch="x64", kind="exe")
            if str(bld.get("compiler", "")).startswith("msvc"):
                self.assertTrue(bld["ok"], f"MSVC build failed: {bld}")
                self.assertTrue(out_exe.is_file())

    def test_ttd_slicer_time_window_predicate_and_helper_sha256_cache(self) -> None:
        from vmplens.ttd import ensure_native_helper, slicer

        pred = slicer._build_time_window_pred("c", "1A:10", "2B:FF")
        self.assertIn("c.TimeStart.Sequence > 0x1A", pred)
        self.assertIn("c.TimeStart.Sequence < 0x2B", pred)
        if sys.platform == "win32":
            hlp = ensure_native_helper()
            self.assertTrue(hlp["ok"], f"TTD native helper compile failed: {hlp}")
            self.assertTrue(Path(hlp["helper_exe"]).is_file())
            self.assertTrue(Path(hlp["helper_exe"]).with_suffix(".sha256").is_file())

    def test_ui_copilot_ttd_wiring_and_cli_primitives(self) -> None:
        """Verify all 7 CLI primitives, .run attachment metadata, and Copilot TTD permission/prompt wiring."""
        # 1. All 7 orthogonal CLI subcommands exist on `vmplens.cli ttd`
        parser = cli.build_parser()
        for subcmd in ("bootstrap", "audit", "record", "query", "slice", "lift", "diff"):
            with self.assertRaises(SystemExit) as cm:
                parser.parse_args(["ttd", subcmd, "--help"])
            self.assertEqual(cm.exception.code, 0)

        # 2. Copilot two-tier TTD tool separation: query/slice/audit/lift/diff are read_only; record is exec-only
        self.assertTrue(copilot_tools.is_exec_tier_tool("ttd_record"))
        for ro_tool in (
            "ttd_audit_hardware",
            "ttd_query_and_context",
            "ttd_backward_slice",
            "ttd_lift_to_pseudo_c",
            "ttd_diff_traces",
        ):
            self.assertFalse(copilot_tools.is_exec_tier_tool(ro_tool))

        ro_names = {
            s["name"]
            for s in copilot_tools.get_tool_schemas(
                enable_tools=True,
                execution_mode="read_only",
                is_windows=True,
            )
        }
        self.assertIn("ttd_audit_hardware", ro_names)
        self.assertIn("ttd_query_and_context", ro_names)
        self.assertIn("ttd_backward_slice", ro_names)
        self.assertIn("ttd_lift_to_pseudo_c", ro_names)
        self.assertIn("ttd_diff_traces", ro_names)
        self.assertNotIn("ttd_record", ro_names)

        ex_names = {
            s["name"]
            for s in copilot_tools.get_tool_schemas(
                enable_tools=True,
                execution_mode="exec",
                is_windows=True,
            )
        }
        self.assertIn("ttd_record", ex_names)

        # 3. Dummy .run + .idx trace attachment metadata & Copilot system-prompt auto-discovery
        with tempfile.TemporaryDirectory(prefix="vmplens_ttd_prompt_") as td:
            td_p = Path(td)
            fake_run = td_p / "sample_trace.run"
            fake_idx = td_p / "sample_trace.idx"
            fake_run.write_bytes(b"TTD_DUMMY_HEADER" + b"\x00" * 128)
            fake_idx.write_bytes(b"IDX" * 16)

            att = driver_inspect.inspect_attachment(fake_run)
            self.assertEqual(att["format"], "TTD_TRACE")
            self.assertIn("indexed=True", att["summary_line"])

            prompt = llm_client.build_copilot_system_prompt(
                context_markdown="",
                pe_path=None,
                image_path=None,
                lab_dir=str(td_p),
                project_id="proj_ttd_demo",
                enable_tools=True,
                execution_mode="read_only",
                user_text="帮我查一下弹窗里的状态码 39 是从哪计算的",
            )
            self.assertIn("sample_trace.run", prompt)
            self.assertIn("indexed=True", prompt)
            self.assertIn("ttd_query_and_context", prompt)
            self.assertIn("ttd_backward_slice", prompt)
            self.assertIn("ttd_lift_to_pseudo_c", prompt)
            self.assertIn("ttd_diff_traces", prompt)

    def test_wave4_ttd_slicer_x64_support_and_negative_sink_index(self) -> None:
        """Verify x64 Win64 fastcall, CS_MODE_64 qword load (8B), backtick hex, high heap ptrs, and sink_index=-1."""
        from unittest import mock
        from vmplens.ttd import slicer

        # Build synthetic x64 machine code:
        #   0x00007FF700010000: 48 8B 41 18   mov rax, qword ptr [rcx + 0x18]
        #   0x00007FF700010004: 48 89 02      mov qword ptr [rdx], rax
        # Pad 28 bytes of NOPs before it so `w_ip - 32` aligns cleanly.
        code_base = 0x00007FF70000FFE4
        w_ip = 0x00007FF700010004
        code_raw = (b"\x90" * 28) + bytes.fromhex("48 8B 41 18 48 89 02") + (b"\x90" * 20)

        def _fmt_db(base: int, data: bytes) -> str:
            lines: list[str] = []
            for off in range(0, len(data), 16):
                chunk = data[off : off + 16]
                va = base + off
                va_s = f"{(va >> 32):08x}`{(va & 0xFFFFFFFF):08x}"
                hx = " ".join(f"{b:02x}" for b in chunk)
                lines.append(f"{va_s}  {hx}  ................")
            return "\n".join(lines)

        buf_va = 0x0000022012345000
        origin_va = 0x0000022099887018  # rcx=0x0000022099887000 + 0x18
        msg_bytes = "Error Code=39\x00".encode("utf-16le").ljust(64, b"\x00")
        page_bytes = b"\x27" * 512

        def _fake_wds(_run_path, commands, **_kwargs):
            joined = "\n".join(commands)
            if 'TTD.Calls("user32!MessageBoxW")' in joined:
                sec = (
                    "[0x0]\n    TimeStart        : 100:10\n"
                    "[0x1]\n    TimeStart        : 200:20\n"
                )
                return {"ok": True, "sections": [sec], "module_bases": {"app": "00007ff7`00000000"}}
            if commands[0].startswith("!tt 200:20\nr") and len(commands) == 3:
                # Win64 fastcall: arg 1 (lpText) is in RDX!
                r_sec = (
                    "rax=0000000000000000 rbx=0000000000000000 rcx=0000000000000000\n"
                    f"rdx={buf_va:016x} rsi=0000000000000000 rdi=0000000000000000\n"
                    "rip=00007ff811223344 rsp=000000a0012ff800 rbp=000000a0012ff880\n"
                    "r8=00000220aabbcc10 r9=0000000000000000\n"
                )
                dq_sec = "000000a0`012ff800  00007ff7`00001000 00000000`00000000\n"
                return {"ok": True, "sections": [r_sec, "", dq_sec], "module_bases": {}}
            if f"db 0x{buf_va:X}" in joined:
                return {"ok": True, "sections": [_fmt_db(buf_va, msg_bytes)], "module_bases": {}}
            if f'TTD.Memory(0x{buf_va + 22:X}' in joined and '"w"' in joined:
                sec = (
                    "[0x0]\n"
                    "    TimeStart        : 180:50\n"
                    f"    IP               : 00007ff7`00010004\n"
                    f"    Address          : {(buf_va + 22) >> 32:08x}`{(buf_va + 22) & 0xFFFFFFFF:08x}\n"
                    "    Size             : 0x8\n"
                    "    Value            : 0x00390033\n"
                )
                return {"ok": True, "sections": [sec], "module_bases": {"app": "00007ff7`00000000"}}
            if commands[0].startswith("!tt 180:50\nr"):
                r_sec = (
                    "rax=0000000000390033 rbx=0000000000000000 "
                    f"rcx={(origin_va - 0x18):016x}\n"
                    f"rdx={(buf_va + 22):016x} rsi=0000000000000000 rdi=0000000000000000\n"
                    f"rip={w_ip:016x} rsp=000000a0012ff700 rbp=000000a0012ff780\n"
                )
                db_sec = _fmt_db(code_base, code_raw)
                dq_sec = "000000a0`012ff700  00007ff7`00001000 00000000`00000027\n"
                return {"ok": True, "sections": [r_sec, db_sec, "", dq_sec], "module_bases": {}}
            if f'TTD.Memory(0x{origin_va:X}' in joined:
                # 0 prior writes to origin_va, 1 read at 180:4F -> heap origin found!
                r_ev = (
                    "[0x0]\n"
                    "    TimeStart        : 180:4F\n"
                    "    IP               : 00007ff7`00010000\n"
                    f"    Address          : {origin_va >> 32:08x}`{origin_va & 0xFFFFFFFF:08x}\n"
                    "    Size             : 0x8\n"
                    "    Value            : 0x00390033\n"
                )
                return {"ok": True, "sections": ["", r_ev], "module_bases": {}}
            if commands[0].startswith("!tt 180:4F\nr") or commands[0].startswith("!tt 200:20\nr"):
                r_sec = (
                    "rax=0000000000000000 rbx=0000000000000000 rcx=0000000000000000\n"
                    "rip=00007ff700010000 rsp=000000a0012ff700 r8=00000220aabbcc10\n"
                )
                return {"ok": True, "sections": [r_sec], "module_bases": {}}
            if commands[0].startswith("!tt 200:20") and len(commands) > 1 and commands[1].startswith("db "):
                secs = [""]
                for c in commands[1:]:
                    m_a = c.split()[1]
                    secs.append(_fmt_db(int(m_a, 16), page_bytes))
                return {"ok": True, "sections": secs, "module_bases": {}}
            return {"ok": True, "sections": ["", ""], "module_bases": {}}

        with mock.patch.object(slicer, "ensure_trace_indexed", return_value={"ok": True}), \
             mock.patch.object(slicer.runtime_env, "run_hermetic_wds", side_effect=_fake_wds):
            res = backward_slice(
                "fake_x64.run",
                sink_call="user32!MessageBoxW",
                call_index=-1,
                match_utf16="39",
            )
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["sink"]["position"], "200:20")  # -1 picked last call!
            self.assertEqual(res["sink"]["buffer_va"], f"0x{buf_va:X}")
            orig = res["origin"]
            self.assertEqual(orig["status"], "HEAP_OR_MMIO_FIELD_ORIGIN_FOUND")
            self.assertEqual(orig["origin_address"], f"0x{origin_va:X}")
            self.assertEqual(orig["origin_size"], 8)  # qword = 8 bytes (NOT 2!)
            self.assertIn("qword ptr", orig["origin_read_instruction"].lower())

            # extract_vm_context on x64 captures high 64-bit pointer in r8
            ctx_res = extract_vm_context("fake_x64.run", "200:20")
            self.assertTrue(ctx_res["ok"], ctx_res)
            bases = {int(p["base"], 16) for p in ctx_res["context_data"]["memory_pages"]}
            self.assertIn(0x00000220AABBC000, bases)

    def test_p0a_trace_lifter_synthetic_vmp_compression_and_ext_call(self) -> None:
        """Verify synthetic VMP junk evaporation, VSP store forwarding, heap read, and ext CALL_EXT."""
        from vmplens.ttd.trace_lifter import TraceEvent

        mod_base = 0x00EF0000
        sp0 = 0x009BEF18
        # Sequence:
        # 1. movzx dx, byte ptr [ecx]       (66 0F B6 11)   heap read 0x0224AA2F -> 0x27
        # 2. shld eax, ebp, 0xAA            (0F A4 E8 AA)   VMP junk!
        # 3. sal ax, cl                     (66 D3 F0)      VMP junk!
        # 4. mov word ptr [edi], dx         (66 89 17)      VSP store @ 0x9BEFFC
        # 5. movzx eax, word ptr [edi]      (0F B7 07)      VSP load @ 0x9BEFFC -> forwarded!
        # 6. mov dword ptr [esp+0xE8], eax  (89 84 24 E8 00 00 00) escaping arg store @ 0x9BF000
        # 7. External API call to user32!MessageBoxW returning 1
        base_regs = {"eax": 0x88, "ebx": 0x1234, "ecx": 0x0224AA2F, "edx": 0xFFF90000, "esi": 0x0168BE8E, "edi": 0x009BEFFC, "ebp": 0x011908C9, "esp": sp0, "efl": 0x206}
        r_after1 = {**base_regs, "edx": 0xFFF90027}
        r_after2 = {**r_after1, "eax": 0x22004}
        r_after3 = {**r_after2, "eax": 0x20000}
        r_after5 = {**r_after3, "eax": 0x27}
        events = [
            TraceEvent(kind="insn", pos="204:1", ip=mod_base + 0x2A08D0, raw_bytes=bytes.fromhex("660fb611"), regs=base_regs, regs_after=r_after1, mem_ea=0x0224AA2F, mem_val=0x27),
            TraceEvent(kind="insn", pos="204:2", ip=mod_base + 0x2A08D4, raw_bytes=bytes.fromhex("0fa4e8aa"), regs=r_after1, regs_after=r_after2),
            TraceEvent(kind="insn", pos="204:3", ip=mod_base + 0x2A08D8, raw_bytes=bytes.fromhex("66d3f0"), regs=r_after2, regs_after=r_after3),
            TraceEvent(kind="insn", pos="204:4", ip=mod_base + 0x2A08DB, raw_bytes=bytes.fromhex("668917"), regs=r_after3, regs_after=r_after3, mem_ea=0x009BEFFC, mem_val=0x27),
            TraceEvent(kind="insn", pos="204:5", ip=mod_base + 0x2A08DE, raw_bytes=bytes.fromhex("0fb707"), regs=r_after3, regs_after=r_after5, mem_ea=0x009BEFFC, mem_val=0x27),
            TraceEvent(kind="insn", pos="204:6", ip=mod_base + 0x2A08E1, raw_bytes=bytes.fromhex("898424e8000000"), regs=r_after5, regs_after=r_after5, mem_ea=0x009BF000, mem_val=0x27),
            TraceEvent(kind="ext_call", pos="204:7", ret_pos="204:8", ip=0x76B40340, api_symbol="USER32!MessageBoxW", regs=r_after5, stack_args=[0x1000, 0, 0x229EDA8, 0, 0x30], ret_val=1, regs_after={**r_after5, "eax": 1}),
        ]
        fn_raw, lmeta = lift_ttd_steps_to_vir(
            events,
            arch=core.Arch.X86,
            module_base=mod_base,
            module_size=0x1000000,
            entry_rva=0x2A08D0,
            immutable_va_ranges=[(mod_base + 0x100000, mod_base + 0x900000)],
        )
        optimizer._pass4_forward_memory_stores(fn_raw)
        optimizer._pass5_eliminate_dead_code(fn_raw)
        fn_opt = optimizer.optimize_vir(fn_raw)
        c_src = codegen.emit_pseudo_c(fn_opt)
        self.assertEqual(len(lmeta["heap_memory_accesses"]), 1)
        self.assertEqual(lmeta["heap_memory_accesses"][0]["va"], "0x224AA2F")
        self.assertIn("0x9BF000", c_src)
        self.assertIn("USER32!MessageBoxW", c_src)
        self.assertNotIn("0xAA", c_src)  # shld VMP junk vaporized!

    def test_p0b_trace_diff_alignment_branch_and_data_divergence(self) -> None:
        """Verify ASLR-immune sequence alignment, lockstep branch diff, data diff, and byte-level memory diff."""
        from vmplens.ttd.trace_diff import (
            decode_eflags_diff,
            diff_memory_windows,
            find_first_data_divergence,
            find_first_divergent_step,
        )

        tl_a = [
            {"pos": "100:1", "kind": "rva", "key": "rva:0x7958B9"},
            {"pos": "200:1B", "kind": "rva", "key": "rva:0x762D89"},
            {"pos": "204:23ED", "kind": "rva", "key": "rva:0x2A08D0"},
            {"pos": "20E:2080", "kind": "call", "key": "call:USER32!MessageBoxW"},
        ]
        tl_b = [
            {"pos": "90:1", "kind": "rva", "key": "rva:0x7958B9"},
            {"pos": "181:25D5", "kind": "rva", "key": "rva:0x762D89"},
            {"pos": "1DE:2715", "kind": "rva", "key": "rva:0x762D89"},
        ]
        al = align_trace_timelines(tl_a, tl_b)
        self.assertEqual(al["last_common_anchor"]["event_key"], "rva:0x762D89")
        self.assertEqual(al["last_common_anchor"]["pos_a"], "200:1B")
        self.assertEqual(al["last_common_anchor"]["pos_b"], "181:25D5")
        self.assertIn("call:USER32!MessageBoxW", al["only_in_trace_a"])

        # Lockstep control + data divergence across different ASLR bases
        sa = [
            {"pos": "200:1B", "ext": False, "ip": 0x1652D89, "rva": 0x762D89, "regs": {"eax": 0x0224AA2D, "edx": 0x0, "efl": 0x246}},
            {"pos": "200:1C", "ext": False, "ip": 0x1652D8D, "rva": 0x762D8D, "regs": {"eax": 0x0224AA2D, "edx": 0x0, "efl": 0x246}},
            {"pos": "200:1D", "ext": False, "ip": 0x11908D0, "rva": 0x2A08D0, "regs": {"eax": 0x0224AA2D, "edx": 0x0, "efl": 0x246}},
        ]
        sb = [
            {"pos": "181:25D5", "ext": False, "ip": 0x2652D89, "rva": 0x762D89, "regs": {"eax": 0x028AD9C5, "edx": 0x0, "efl": 0x246}},
            {"pos": "181:25D6", "ext": False, "ip": 0x2652D8D, "rva": 0x762D8D, "regs": {"eax": 0x028AD9C5, "edx": 0x1, "efl": 0x202}},
            {"pos": "181:25D7", "ext": False, "ip": 0x2190900, "rva": 0x2A0900, "regs": {"eax": 0x028AD9C5, "edx": 0x1, "efl": 0x202}},
        ]
        dd = find_first_data_divergence(sa, sb)
        self.assertIsNotNone(dd)
        self.assertEqual(dd["producer_rva"], "0x762D89")
        cd = find_first_divergent_step(sa, sb)
        self.assertIsNotNone(cd)
        self.assertEqual(cd["branch_rva"], "0x762D8D")
        self.assertEqual(cd["trace_a_next_rva"], "0x2A08D0")
        self.assertEqual(cd["trace_b_next_rva"], "0x2A0900")
        self.assertIn("ZF: 1 -> 0", decode_eflags_diff(0x246, 0x202))
        mdiffs = diff_memory_windows(bytes([0x00, 0x01, 0x27]), bytes([0x01, 0x01, 0x27]))
        self.assertEqual(mdiffs, [{"offset": "+0x0", "trace_a": "0x00", "trace_b": "0x01"}])

    def test_p1c_slicer_arithmetic_taint_and_control_dependence_pivot(self) -> None:
        """Verify Rule A2 arithmetic taint propagation and Rule E controlling-branch pivot."""
        import capstone
        from vmplens.ttd import slicer

        md32 = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        # Rule A2: mov al, byte ptr [esi] (8A 06); xor al, 0x5A (34 5A); add al, 3 (04 03)
        arith_insns = list(md32.disasm(bytes.fromhex("8a06345a0403"), 0x401000))
        tr = slicer._trace_local_reg_to_mem_load(arith_insns, "al", {"esi": 0x0224AA2F}, False, follow_arithmetic=True)
        self.assertTrue(tr["found"], tr)
        self.assertEqual(tr["mem_va"], 0x0224AA2F)
        self.assertEqual(tr["load_sz"], 1)
        self.assertGreaterEqual(len(tr["arith_ops"]), 2)

        # Rule E: cmp byte ptr [ecx], 0 (80 39 00); jne +5 (75 05); mov dword ptr [ebp-4], 0x27 (C7 45 FC 27 00 00 00)
        ctrl_insns = list(md32.disasm(bytes.fromhex("8039007505c745fc27000000"), 0x402000))
        # Reverse-executed steps prior to `mov [ebp-4], 0x27`: index 0 = jne, index 1 = cmp
        rev_steps = [
            {"pos": "100:2", "ip": ctrl_insns[1].address, "regs": {"ecx": 0x0224AA2D}, "insn": ctrl_insns[1]},
            {"pos": "100:1", "ip": ctrl_insns[0].address, "regs": {"ecx": 0x0224AA2D}, "insn": ctrl_insns[0]},
        ]
        piv = slicer._find_controlling_branch_operand(rev_steps, False)
        self.assertIsNotNone(piv)
        self.assertEqual(piv["cond_address"], 0x0224AA2D)
        self.assertEqual(piv["cond_size"], 1)
        self.assertIn("jne", piv["branch_insn"].lower())


if __name__ == "__main__":
    unittest.main(verbosity=2)
