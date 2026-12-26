"""Automated tests for ``vmplens.exec_tools`` (host probing, native MSVC/GCC build, bounded dynamic probe)."""

from __future__ import annotations

import os
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from vmplens import exec_tools as E  # noqa: E402


class TestExecTools(unittest.TestCase):
    def test_probe_local_env_and_compact_summary(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vmplens_env_") as td:
            (Path(td) / "sample_note.txt").write_text("hello", encoding="utf-8")
            info = E.probe_local_env(working_dir=td, force_refresh=True)
            self.assertIn("is_admin", info)
            self.assertIsInstance(info["is_admin"], bool)
            self.assertIn("msvc", info)
            self.assertIn("python_runtimes", info)
            self.assertTrue(info["has_python64"] or info["has_python32"])
            self.assertTrue(info["working_dir_exists"])
            names = [e["name"] for e in info["working_dir_entries"]]
            self.assertIn("sample_note.txt", names)

            summary = E.format_compact_env_summary(info)
            self.assertIn("进程权限", summary)
            self.assertIn("C/C++ 编译器", summary)
            self.assertLess(len(summary), 1200)

    def test_build_native_artifact_x86_and_x64_plus_error_extraction(self) -> None:
        info = E.probe_local_env()
        msvc_ok = bool((info.get("msvc") or {}).get("available"))
        gnu_ok = bool((info.get("compilers") or {}).get("gcc") or (info.get("compilers") or {}).get("clang"))
        if not (msvc_ok or gnu_ok):
            self.skipTest("No native C compiler installed on this host")

        with tempfile.TemporaryDirectory(prefix="vmplens_build_test_") as td:
            td_p = Path(td)
            src_ok = td_p / "tiny_dll.c"
            src_ok.write_text(
                "#include <windows.h>\n"
                "__declspec(dllexport) int __stdcall AddVals(int a, int b) { return a + b; }\n"
                "BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID p) { (void)h; (void)r; (void)p; return TRUE; }\n",
                encoding="utf-8",
            )

            out_x86 = td_p / "out" / "tiny_x86.dll"
            r86 = E.build_native_artifact(
                sources=[str(src_ok)],
                output_path=str(out_x86),
                arch="x86",
                kind="dll",
                working_dir=td,
            )
            self.assertTrue(r86["ok"], msg=f"x86 build failed: {r86}")
            self.assertTrue(out_x86.is_file())
            self.assertEqual(r86["pe_bitness"], 32)
            self.assertGreater(r86["output_size"], 512)

            out_x64 = td_p / "out" / "tiny_x64.dll"
            r64 = E.build_native_artifact(
                sources=[str(src_ok)],
                output_path=str(out_x64),
                arch="x64",
                kind="dll",
                working_dir=td,
            )
            self.assertTrue(r64["ok"], msg=f"x64 build failed: {r64}")
            self.assertTrue(out_x64.is_file())
            self.assertEqual(r64["pe_bitness"], 64)

            # Broken C file must fail cleanly and extract compiler errors
            src_bad = td_p / "broken.c"
            src_bad.write_text("int main(void) { return UNDEFINED_SYMBOL_XYZ; }\n", encoding="utf-8")
            r_bad = E.build_native_artifact(
                sources=[str(src_bad)],
                output_path=str(td_p / "broken.exe"),
                arch="x86",
                kind="exe",
                working_dir=td,
            )
            self.assertFalse(r_bad["ok"])
            self.assertNotEqual(r_bad["exit_code"], 0)
            self.assertTrue(len(r_bad["errors_extracted"]) >= 1)

    def test_run_dynamic_probe_incremental_log_and_bounded_timeout_cleanup(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vmplens_probe_test_") as td:
            log_file = Path(td) / "hook.log"
            log_file.write_text("stale_before_probe\n", encoding="utf-8")

            # 1) Short script that appends to log and exits normally
            script_ok = Path(td) / "ok_probe.py"
            script_ok.write_text(
                "import pathlib, sys\n"
                f"p = pathlib.Path(r'{str(log_file)}')\n"
                "with p.open('a', encoding='utf-8') as f:\n"
                "    f.write('[222058] seen=39 -> 9\\n')\n"
                "print('DYNAMIC_PROBE_DONE')\n",
                encoding="utf-8",
            )
            r_ok = E.run_dynamic_probe(
                command=[sys.executable, str(script_ok)],
                working_dir=td,
                duration_sec=8.0,
                watch_log_paths=[str(log_file)],
                capture_windows=False,
            )
            self.assertTrue(r_ok["ok"])
            self.assertFalse(r_ok["timed_out"])
            self.assertEqual(r_ok["exit_code"], 0)
            self.assertIn("DYNAMIC_PROBE_DONE", r_ok["stdout"])
            delta = (r_ok["new_log_outputs"] or {}).get(str(log_file.resolve()), "")
            self.assertIn("[222058] seen=39 -> 9", delta)
            self.assertNotIn("stale_before_probe", delta)

            # 2) Long-running child must terminate cleanly at duration_sec without hanging
            script_hang = Path(td) / "hang_probe.py"
            script_hang.write_text(
                "import sys, time\n"
                "print('STARTED_LONG', flush=True)\n"
                "time.sleep(60)\n",
                encoding="utf-8",
            )
            r_hang = E.run_dynamic_probe(
                command=[sys.executable, str(script_hang)],
                working_dir=td,
                duration_sec=1.2,
                kill_on_timeout=True,
                capture_windows=True,
            )
            self.assertTrue(r_hang["timed_out"])
            self.assertTrue(r_hang["process_tree_terminated"])
            self.assertIn("STARTED_LONG", r_hang["stdout"])
            self.assertLess(r_hang["elapsed_sec"], 8.0)

            # 3) shell="cmd" with multiple embedded double-quoted arguments on Windows
            if sys.platform == "win32":
                r_cmd = E.run_dynamic_probe(
                    command=f'"{sys.executable}" -c "print(\'CMD_QUOTES_OK\')"',
                    shell="cmd",
                    working_dir=td,
                    duration_sec=8.0,
                    capture_windows=False,
                )
                self.assertTrue(r_cmd["ok"], msg=f"cmd quoted probe failed: {r_cmd}")
                self.assertIn("CMD_QUOTES_OK", r_cmd["stdout"])

    def test_stage_probe_file_and_inline_sources_and_script(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vmplens_inline_stage_") as td:
            td_p = Path(td)

            # 1) Reject path traversal and disallowed binary extensions
            for bad_name in ("../escape.py", r"sub\nested.py", "sub/nested.py", "payload.exe", ""):
                with self.assertRaises(ValueError):
                    E.stage_probe_file(td_p, bad_name, "print(1)", allowed_exts=E._ALLOWED_SCRIPT_EXTS)

            # 2) Inline script staging + {script_path} substitution in run_dynamic_probe
            r_inline = E.run_dynamic_probe(
                command=f'"{sys.executable}" "{{script_path}}"',
                shell="cmd" if sys.platform == "win32" else "bash",
                working_dir=td,
                duration_sec=8.0,
                inline_script="import pathlib\nprint('INLINE_SCRIPT_OK', pathlib.Path(__file__).parent.name)\n",
                script_filename="verify_probe.py",
                capture_windows=False,
            )
            self.assertTrue(r_inline["ok"], msg=f"inline probe failed: {r_inline}")
            self.assertIn("INLINE_SCRIPT_OK .vmplens_probes", r_inline["stdout"])
            self.assertTrue((td_p / ".vmplens_probes" / "verify_probe.py").is_file())

            # 3) Unsafe inline_sources filename rejected cleanly before invoking compiler
            r_bad_src = E.build_native_artifact(
                inline_sources={"../escape.c": "int main(void){return 0;}"},
                arch="x86",
                kind="exe",
                working_dir=td,
            )
            self.assertFalse(r_bad_src["ok"])
            self.assertIn("Unsafe probe filename", r_bad_src["error"])

            # 4) Valid inline_sources compiles inside .vmplens_probes/ when host compiler exists
            info = E.probe_local_env()
            has_cc = bool(
                (info.get("msvc") or {}).get("available")
                or (info.get("compilers") or {}).get("gcc")
                or (info.get("compilers") or {}).get("clang")
            )
            if has_cc:
                r_c = E.build_native_artifact(
                    inline_sources={
                        "inline_math.c": (
                            "__declspec(dllexport) int MulTwo(int x) { return x * 2; }\n"
                            if sys.platform == "win32"
                            else "int MulTwo(int x) { return x * 2; }\n"
                        )
                    },
                    output_path=str(td_p / "out" / "inline_math.dll"),
                    arch="x64",
                    kind="dll",
                    working_dir=td,
                )
                self.assertTrue(r_c["ok"], msg=f"inline build failed: {r_c}")
                self.assertTrue((td_p / ".vmplens_probes" / "inline_math.c").is_file())
                self.assertTrue((td_p / "out" / "inline_math.dll").is_file())


if __name__ == "__main__":
    unittest.main(verbosity=2)
