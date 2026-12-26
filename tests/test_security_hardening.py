"""Wave 1 security hardening, deadlock prevention & PE-load exception regression suite."""

from __future__ import annotations

import http.client
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from vmplens import cli, core, exec_tools  # noqa: E402
from vmplens.ttd import recorder as ttd_recorder  # noqa: E402
from vmplens.ttd import slicer as ttd_slicer  # noqa: E402
from vmplens.ui import copilot_tools, llm_config, llm_transport, win_dialog  # noqa: E402
from vmplens.ui.server import COOKIE_NAME, JobSupervisor, WorkbenchServer  # noqa: E402
from vmplens.ui.workspace_store import WorkspaceStore  # noqa: E402


class TestWave1SecurityAndDeadlockHardening(unittest.TestCase):
    def test_ttd_wds_script_injection_rejected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vmplens_wds_inj_") as td:
            fake_run = Path(td) / "trace.run"
            fake_idx = Path(td) / "trace.idx"
            fake_run.write_bytes(b"TTD" + b"\x00" * 64)
            fake_idx.write_bytes(b"IDX" + b"\x00" * 64)

            with mock.patch("vmplens.ttd.runtime_env.run_hermetic_wds") as m_wds:
                # 1. `.shell` injection via calls
                r1 = ttd_slicer.query_ttd_trace(fake_run, calls=['user32!MessageBoxW"); .shell calc.exe; //'])
                self.assertFalse(r1["ok"])
                self.assertIn("Invalid TTD", r1["error"])

                # 2. Newline injection via position
                r2 = ttd_slicer.query_ttd_trace(fake_run, position="10:20\n.shell whoami")
                self.assertFalse(r2["ok"])

                # 3. Injection via memory_ranges
                r3 = ttd_slicer.query_ttd_trace(
                    fake_run,
                    memory_ranges=[{"start": "0x1000; .shell calc", "end": "0x2000", "mode": "rw"}],
                )
                self.assertFalse(r3["ok"])

                # 4. Injection via memory mode
                r4 = ttd_slicer.query_ttd_trace(
                    fake_run,
                    memory_ranges=[{"start": "0x1000", "end": "0x2000", "mode": 'rw"); .shell calc'}],
                )
                self.assertFalse(r4["ok"])

                # 5. Injection via backward_slice sink_call & extract_vm_context position
                r5 = ttd_slicer.backward_slice(fake_run, sink_call='user32!MessageBoxW"); .shell calc')
                self.assertFalse(r5["ok"])
                r6 = ttd_slicer.extract_vm_context(fake_run, "10:20; .shell calc")
                self.assertFalse(r6["ok"])

                m_wds.assert_not_called()

    def test_build_native_blocks_batch_injection_and_output_traversal(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vmplens_bld_sec_") as td:
            td_p = Path(td)
            src = td_p / "ok.c"
            src.write_text("int main(void) { return 0; }\n", encoding="utf-8")

            # 1. Relative path escaping working_dir rejected
            r_esc = exec_tools.build_native_artifact(
                sources=[str(src)],
                output_path="../outside_escape.exe",
                working_dir=td,
            )
            self.assertFalse(r_esc["ok"])
            self.assertIn("outside", r_esc["error"].lower() + " " + ("escaping" if "escaping" in r_esc["error"].lower() else ""))

            # 2. Newline injection in extra_flags rejected
            r_nl = exec_tools.build_native_artifact(
                sources=[str(src)],
                output_path="safe.exe",
                extra_flags=["/O2\r\ncalc.exe"],
                working_dir=td,
            )
            self.assertFalse(r_nl["ok"])

            # 3. `&` shell metacharacter in extra_flags MUST NOT execute shell commands (no build.cmd!)
            marker_file = td_p / "pwned_marker.txt"
            r_inj = exec_tools.build_native_artifact(
                sources=[str(src)],
                output_path="safe.exe",
                extra_flags=[f'/DTEST_VAL=1&echo PWNED>"{marker_file}"'],
                working_dir=td,
            )
            self.assertFalse(marker_file.exists(), "Shell command injection executed via extra_flags!")
            _ = r_inj

    def test_ttd_recorder_template_security_and_x64_fixes(self) -> None:
        tpl = ttd_recorder._HELPER_CPP_TEMPLATE
        # 1. Absolute System32 icacls path & read-only (R), no Users:(F)
        self.assertIn("GetSystemDirectoryW", tpl)
        self.assertIn("CreateProcessW(icaclsPath,", tpl)
        self.assertIn("*S-1-5-32-545:(R)", tpl)
        self.assertNotIn("*S-1-5-32-545:(F)", tpl)
        # 2. x64 RIP-relative displacement computed as -23 (not hardcoded -22)
        self.assertNotIn("dispCounter = -22;", tpl)
        self.assertIn("counterVa - (LONGLONG)(codeVa + cur + 4)", tpl)
        # 3. ModRM + SIB decoder in MeasureSafePrologue & std::wstring outErr replacement
        self.assertIn("BYTE sib = p[7];", tpl)
        self.assertIn("std::wstring outErr(g_cfg.outRun);", tpl)
        self.assertNotIn("wcscpy_s(dot, 8", tpl)
        # 4. INI newline injection & non-.run output rejected in Python
        with tempfile.TemporaryDirectory(prefix="vmplens_rec_ini_") as td:
            fake_exe = Path(td) / "app.exe"
            fake_exe.write_bytes(b"MZ" + b"\x00" * 64)
            with mock.patch("vmplens.ttd.runtime_env.bootstrap_ttd_runtime", return_value={"ok": True, "ttd_exe": "TTD.exe", "helper_exe": "h.exe", "runtime_dir": td}):
                with mock.patch("vmplens.exec_tools.is_admin", return_value=True):
                    r_bad_nl = ttd_recorder.record_ttd_trace(
                        fake_exe,
                        Path(td) / "out.run",
                        window_title_substr="foo\nexePath=C:\\evil.exe",
                    )
                    self.assertFalse(r_bad_nl["ok"])
                    r_bad_ext = ttd_recorder.record_ttd_trace(
                        fake_exe,
                        Path(td) / "out.txt",
                    )
                    self.assertFalse(r_bad_ext["ok"])

    def test_lief_pe_load_raises_pe_load_error_not_system_exit(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vmplens_bad_pe_") as td:
            bad = Path(td) / "corrupt.exe"
            bad.write_bytes(b"NOT_A_VALID_PE_FILE")
            with self.assertRaises(core.PeLoadError):
                core.LiefPe.load(bad)
            with self.assertRaises(ValueError):
                core.LiefPe.load(Path(td) / "missing.exe")
            # CLI main still catches PeLoadError and exits with code 2 cleanly
            rc = cli.main(["detect", str(bad)])
            self.assertEqual(rc, 2)

    def test_llm_config_blocks_key_exfiltration_and_arbitrary_env_vars(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vmplens_llm_sec_") as td:
            store = llm_config.LlmConfigStore(Path(td) / "llm_config.json")
            secret = "sk-real-secret-998877"
            store.upsert_profile(
                {
                    "id": "my_prof",
                    "name": "My DeepSeek",
                    "provider": "openai_compat",
                    "base_url": "https://api.deepseek.com/v1",
                    "api_key": secret,
                    "model": "deepseek-chat",
                }
            )

            # Same destination -> inherits saved secret
            same_cand = store.resolve_candidate_profile(
                {
                    "id": "my_prof",
                    "provider": "openai_compat",
                    "base_url": "https://api.deepseek.com/v1",
                    "api_key": "",
                    "model": "deepseek-chat",
                }
            )
            assert same_cand is not None
            self.assertEqual(same_cand.api_key, secret)

            # Changed base_url host -> MUST NOT inherit saved secret!
            evil_cand = store.resolve_candidate_profile(
                {
                    "id": "my_prof",
                    "provider": "openai_compat",
                    "base_url": "https://attacker.invalid/v1",
                    "api_key": "",
                    "model": "deepseek-chat",
                }
            )
            assert evil_cand is not None
            self.assertEqual(evil_cand.api_key, "")

            # Changed proxy_url -> MUST NOT inherit saved secret!
            proxy_cand = store.resolve_candidate_profile(
                {
                    "id": "my_prof",
                    "provider": "openai_compat",
                    "base_url": "https://api.deepseek.com/v1",
                    "proxy_url": "http://attacker-proxy.invalid:8080",
                    "api_key": "",
                    "model": "deepseek-chat",
                }
            )
            assert proxy_cand is not None
            self.assertEqual(proxy_cand.api_key, "")

            # Disallowed URL scheme rejected
            with self.assertRaises(ValueError):
                store.resolve_candidate_profile(
                    {"id": "bad_scheme", "base_url": "file:///etc/passwd", "model": "x"}
                )

            # Arbitrary non-LLM host env var (AWS_SECRET_ACCESS_KEY / GITHUB_TOKEN) MUST NOT resolve
            with mock.patch.dict(
                os.environ,
                {"AWS_SECRET_ACCESS_KEY": "aws-super-secret", "GITHUB_TOKEN": "ghp_secret123"},
                clear=False,
            ):
                p_aws = llm_config.LlmProfile(id="p1", name="P1", api_key="", api_key_env="AWS_SECRET_ACCESS_KEY")
                self.assertEqual(p_aws.resolve_api_key(), ("", "none"))
                p_gh = llm_config.LlmProfile(id="p2", name="P2", api_key="", api_key_env="GITHUB_TOKEN")
                self.assertEqual(p_gh.resolve_api_key(), ("", "none"))

            # Transport blocks file:// scheme
            with self.assertRaises(llm_transport.LlmTransportError):
                llm_transport._validate_transport_url("file:///C:/Windows/win.ini")

    def test_read_local_file_blocks_extended_prefix_and_unc(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vmplens_sandbox_") as td:
            td_p = Path(td)
            ws = WorkspaceStore(workspace_dir=td_p / "ws_internal")
            try:
                (ws.root_dir / "secret.json").write_text('{"api_key":"leak"}', encoding="utf-8")
                (td_p / "ok.txt").write_text("hello safe\n", encoding="utf-8")

                disp = copilot_tools.CopilotToolDispatcher(
                    enable_tools=True,
                    execution_mode="read_only",
                    lab_dir=str(td_p),
                    workspace=ws,
                )
                # Allowed normal file works
                res_ok, ok_flag, _ = disp.dispatch("read_local_file", {"path": str(td_p / "ok.txt")})
                self.assertTrue(ok_flag)
                self.assertIn("hello safe", res_ok["content"])

                # Reading inside workspace.root_dir (even though under lab_dir) is blocked!
                res_ws, ok_ws, _ = disp.dispatch("read_local_file", {"path": str(ws.root_dir / "secret.json")})
                self.assertFalse(ok_ws)
                self.assertIn("Access denied", res_ws["error"])

                if sys.platform == "win32":
                    # Windows \\?\ extended-length prefix MUST NOT bypass ~/.vmplens or workspace denylist!
                    ext_home = "\\\\?\\" + str((Path.home() / ".vmplens" / "llm_config.json").resolve())
                    res_ext, ok_ext, _ = disp.dispatch("read_local_file", {"path": ext_home})
                    self.assertFalse(ok_ext)
                    self.assertIn("Access denied", res_ext["error"])

                    ext_ws = "\\\\?\\" + str((ws.root_dir / "secret.json").resolve())
                    res_ext_ws, ok_ext_ws, _ = disp.dispatch("read_local_file", {"path": ext_ws})
                    self.assertFalse(ok_ext_ws)
                    self.assertIn("Access denied", res_ext_ws["error"])

                    res_unc, ok_unc, _ = disp.dispatch("read_local_file", {"path": r"\\attacker\share\file.txt"})
                    self.assertFalse(ok_unc)
                    self.assertIn("Access denied", res_unc["error"])

                    with self.assertRaises(ValueError):
                        win_dialog.reveal_in_explorer(r"\\attacker\share\file.txt")
            finally:
                ws.close()

    def test_sse_iter_does_not_hold_lock_across_yield(self) -> None:
        sup = JobSupervisor()
        try:
            gen = sup.iter_sse_events("nonexistent-job-id", timeout_sec=5.0)
            ev_name, ev_data = next(gen)
            self.assertEqual(ev_name, "done")
            self.assertIn("Unknown job_id", ev_data["error"])

            # Now test a queued/running job where consumer pauses right after receiving first event
            with sup._cond:
                from vmplens.ui.server import JobRecord
                jb = JobRecord(job_id="j_lock_test", action="ping_worker", params={}, status="running")
                sup._jobs["j_lock_test"] = jb
                jb.events.append({"event": "progress", "data": {"pct": 10}})

            gen2 = sup.iter_sse_events("j_lock_test", timeout_sec=5.0)
            first_ev = next(gen2)
            self.assertEqual(first_ev[0], "progress")

            # While generator is paused (simulating blocked TCP write), status_snapshot MUST NOT deadlock!
            done_flag = threading.Event()

            def _probe() -> None:
                snap = sup.status_snapshot()
                self.assertIn("worker_alive", snap)
                done_flag.set()

            t = threading.Thread(target=_probe, daemon=True)
            t.start()
            self.assertTrue(done_flag.wait(timeout=1.5), "JobSupervisor deadlocked while SSE consumer paused!")
            gen2.close()
        finally:
            sup.shutdown()

    def test_workbench_cookie_isolation_csp_boot_escape_and_relaunch_guard(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vmplens_srv_sec_") as td:
            td_p = Path(td)
            srv = WorkbenchServer(
                "127.0.0.1",
                0,
                initial_project='</script><img src=x onerror=alert(1)>',
                workspace_dir=td_p / "ws",
                llm_config_path=td_p / "llm.json",
                log_path=td_p / "jobs.jsonl",
                ai_chat_log_path=td_p / "chats.jsonl",
            )
            srv.start_background(prewarm=False)
            try:
                # 1. GET / with master token returns CSP, escaped boot JSON, and non-master asset cookie
                with urllib.request.urlopen(srv.app_url, timeout=5.0) as resp:
                    html = resp.read().decode("utf-8")
                    csp = resp.headers.get("Content-Security-Policy") or ""
                    set_cookie = resp.headers.get("Set-Cookie") or ""
                self.assertIn("script-src 'self' 'nonce-", csp)
                self.assertNotIn("</script><img", html)
                self.assertIn("\\u003c/script\\u003e", html)
                self.assertIn(f"{COOKIE_NAME}=", set_cookie)
                self.assertNotIn(srv.session_token, set_cookie, "Master session token leaked into Set-Cookie!")

                cookie_val = set_cookie.split(";", 1)[0]

                # 2. Cookie alone works for /assets/app.js, but is REJECTED on GET /api/ping and POST /api/projects
                conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=3.0)
                conn.request("GET", "/assets/app.js", headers={"Cookie": cookie_val})
                r_css = conn.getresponse()
                r_css.read()
                self.assertEqual(r_css.status, 200)

                conn.request("GET", "/api/ping", headers={"Cookie": cookie_val})
                r_api_get = conn.getresponse()
                r_api_get.read()
                self.assertEqual(r_api_get.status, 403)

                conn.request(
                    "POST",
                    f"/api/projects?token={srv.session_token}",
                    body=b'{"name":"x"}',
                    headers={"Cookie": cookie_val, "Content-Type": "application/json"},
                )
                r_api_post_q = conn.getresponse()
                r_api_post_q.read()
                self.assertEqual(r_api_post_q.status, 403, "POST must require X-VMPLens-Token header, not query/cookie")

                # 3. GET / with asset cookie alone MUST NOT embed master session_token in HTML
                conn.request("GET", "/", headers={"Cookie": cookie_val})
                r_reload = conn.getresponse()
                reload_html = r_reload.read().decode("utf-8")
                self.assertEqual(r_reload.status, 200)
                self.assertNotIn(srv.session_token, reload_html)

                # 4. /api/system/relaunch-elevated blocks flag injection like --host=0.0.0.0
                with mock.patch("vmplens.exec_tools.is_admin", return_value=False), mock.patch(
                    "vmplens.exec_tools.can_elevate_windows", return_value=True
                ), mock.patch("vmplens.exec_tools.relaunch_elevated_windows") as m_rel:
                    conn.request(
                        "POST",
                        "/api/system/relaunch-elevated",
                        body=json.dumps({"pe_path": "--host=0.0.0.0"}).encode("utf-8"),
                        headers={"X-VMPLens-Token": srv.session_token, "Content-Type": "application/json"},
                    )
                    r_el = conn.getresponse()
                    r_el.read()
                    self.assertEqual(r_el.status, 400)
                    m_rel.assert_not_called()
                conn.close()
            finally:
                srv.stop()


if __name__ == "__main__":
    unittest.main(verbosity=2)
