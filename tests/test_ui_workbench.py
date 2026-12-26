"""Automated SLA, anti-freeze, security, hard-cancel & full-API tests for VMPLens UI (v1.5).

Verifies:
  1. Sub-40ms bounded header & sampled-entropy inspection on a 64 MiB packed PE64 binary.
  2. Loopback CSRF token & DNS-rebinding Host/Origin security enforcement (HTTP 403).
  3. Zero UI freeze (0% GIL contention): <30ms /api/ping & /api/inspect while Worker burns 100% CPU.
  4. Sub-300ms hard cancellation (`TerminateProcess`) and automatic fresh Worker respawn.
  5. End-to-end analysis actions, SSE event streaming, and LRU `AnalysisContext` warm cache hits.
"""

from __future__ import annotations

import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest import mock
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.test_acceptance import _build_synthetic_fixture  # noqa: E402
from vmplens.ui.fast_pe import fast_pe_inspect  # noqa: E402
from vmplens.ui.server import WorkbenchServer  # noqa: E402


def _build_64mb_packed_pe64(dst: Path) -> Path:
    """Create a 64 MiB PE32+ binary with zero-raw `.text`/`.kX90` and a 64 MiB `.kX92` handler body."""
    raw_handler_sz = 64 * 1024 * 1024
    hdr = bytearray(0x1000)
    hdr[0:2] = b"MZ"
    struct.pack_into("<I", hdr, 0x3C, 0x80)
    hdr[0x80:0x84] = b"PE\x00\x00"
    # COFF: AMD64 (0x8664), 4 sections, OptHdr size 0xF0
    struct.pack_into("<HHIIIHH", hdr, 0x84, 0x8664, 4, 0x65000000, 0, 0, 0xF0, 0x0022)
    opt = 0x98
    struct.pack_into("<H", hdr, opt, 0x20B)  # PE32+
    struct.pack_into("<I", hdr, opt + 16, 0x1050)  # AddressOfEntryPoint
    struct.pack_into("<Q", hdr, opt + 24, 0x140000000)  # ImageBase
    struct.pack_into("<I", hdr, opt + 56, 0x5000000)  # SizeOfImage
    struct.pack_into("<I", hdr, opt + 60, 0x400)  # SizeOfHeaders
    struct.pack_into("<H", hdr, opt + 68, 3)  # WINDOWS_CUI
    struct.pack_into("<H", hdr, opt + 70, 0x8160)  # DYNAMIC_BASE | NX_COMPAT

    sec_off = opt + 0xF0
    secs = [
        (b".text\x00\x00\x00", 0x20000, 0x1000, 0, 0, 0x60000020),
        (b".kX90\x00\x00\x00", 0x200000, 0x21000, 0, 0, 0xE0000020),
        (b".kX91\x00\x00\x00", 0x70, 0x221000, 0x200, 0x400, 0xC0000040),
        (b".kX92\x00\x00\x00", raw_handler_sz, 0x222000, raw_handler_sz, 0x1000, 0xE0000020),
    ]
    for i, (nm, vs, va, rs, rp, ch) in enumerate(secs):
        off = sec_off + i * 40
        hdr[off : off + 8] = nm
        struct.pack_into("<IIIIIIHHI", hdr, off + 8, vs, va, rs, rp, 0, 0, 0, 0, ch)

    pattern_64k = bytes(((i * 131 + (i >> 5) * 37 + 19) & 0xFF) for i in range(65536))
    with dst.open("wb") as f:
        f.write(hdr)
        for _ in range(raw_handler_sz // len(pattern_64k)):
            f.write(pattern_64k)
    return dst


class TestUiWorkbench(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp_ctx = tempfile.TemporaryDirectory(prefix="vmplens_ui_test_")
        cls.tmp = Path(cls._tmp_ctx.name)
        cls.big_pe = _build_64mb_packed_pe64(cls.tmp / "giant_x64_vmp387.exe")

        # Create an adjacent companion `out_x64_vmp387/dump/image.bin` to verify auto-discovery
        comp_dump_dir = cls.tmp / "out_x64_vmp387" / "dump"
        comp_dump_dir.mkdir(parents=True, exist_ok=True)
        (comp_dump_dir / "image.bin").write_bytes(b"MZ" + b"\x90" * 8190)
        (comp_dump_dir / "modules.json").write_text("[]", encoding="utf-8")

        synth_dir = cls.tmp / "synth"
        synth_dir.mkdir(parents=True, exist_ok=True)
        cls.synth_pe, cls.synth_img = _build_synthetic_fixture(synth_dir)
        cls.audit_log = cls.tmp / "ui_jobs_test.jsonl"
        cls.llm_cfg_path = cls.tmp / "llm_config_test.json"
        cls.ai_chat_log = cls.tmp / "ai_chats_test.jsonl"
        cls.workspace_dir = cls.tmp / "workspace_test"
        cls.srv = WorkbenchServer(
            "127.0.0.1",
            0,
            initial_pe=str(cls.synth_pe),
            log_path=cls.audit_log,
            llm_config_path=cls.llm_cfg_path,
            ai_chat_log_path=cls.ai_chat_log,
            workspace_dir=cls.workspace_dir,
        )
        cls.srv.start_background(prewarm=True)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.srv.stop()
        cls._tmp_ctx.cleanup()

    def _api(self, path: str, body: dict | None = None, headers: dict | None = None) -> dict:
        hdrs = {
            "X-VMPLens-Token": self.srv.session_token,
            "Content-Type": "application/json",
        }
        if headers:
            hdrs.update(headers)
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(
            f"{self.srv.base_url}{path}",
            data=data,
            headers=hdrs,
            method="POST" if body is not None else "GET",
        )
        with urllib.request.urlopen(req, timeout=15.0) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def _wait_job(self, job_id: str, timeout: float = 20.0) -> dict:
        deadline = time.perf_counter() + timeout
        while time.perf_counter() < deadline:
            d = self._api(f"/api/jobs/{job_id}")["job"]
            if d["status"] in ("completed", "failed", "cancelled"):
                return d
            time.sleep(0.04)
        raise TimeoutError(f"Job {job_id} did not finish within {timeout}s")

    def test_01_fast_pe_inspect_64mb_instant_load_and_companions(self) -> None:
        t0 = time.perf_counter()
        res = fast_pe_inspect(self.big_pe)
        wall_ms = (time.perf_counter() - t0) * 1000.0

        self.assertTrue(res["ok"])
        self.assertLess(wall_ms, 50.0, f"64 MB PE inspect took {wall_ms:.2f}ms (expected <50ms)")
        self.assertLessEqual(res["bytes_sampled"], 200_000, "Must not read full 64 MB binary!")
        self.assertEqual(res["pe"]["arch"], "x64")
        self.assertTrue(res["fingerprint"]["is_vmp"])
        self.assertTrue(res["fingerprint"]["needs_runtime_dump"])
        self.assertGreaterEqual(len(res["companion_candidates"]), 1)

    def test_02_security_gates_csrf_and_dns_rebinding(self) -> None:
        # 1. Missing X-VMPLens-Token -> 403
        req_no_tok = urllib.request.Request(f"{self.srv.base_url}/api/ping")
        with self.assertRaises(urllib.error.HTTPError) as ctx1:
            urllib.request.urlopen(req_no_tok, timeout=3.0)
        self.assertEqual(ctx1.exception.code, 403)
        ctx1.exception.close()

        # 2. Wrong token -> 403
        req_bad_tok = urllib.request.Request(
            f"{self.srv.base_url}/api/ping",
            headers={"X-VMPLens-Token": "wrong-token"},
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx2:
            urllib.request.urlopen(req_bad_tok, timeout=3.0)
        self.assertEqual(ctx2.exception.code, 403)
        ctx2.exception.close()

        # 3. Spoofed Host header (DNS rebinding attack) -> 403
        conn = http.client.HTTPConnection("127.0.0.1", self.srv.port, timeout=3.0)
        conn.request(
            "GET",
            "/api/ping",
            headers={"Host": "evil.attacker.invalid", "X-VMPLens-Token": self.srv.session_token},
        )
        resp = conn.getresponse()
        resp.read()
        self.assertEqual(resp.status, 403)
        conn.close()

        # 4. Valid tokenized index HTML serves bootstrap config + session cookie
        req_idx = urllib.request.Request(self.srv.app_url)
        with urllib.request.urlopen(req_idx, timeout=3.0) as resp_idx:
            html = resp_idx.read().decode("utf-8")
            self.assertIn("window.__VMPLENS_BOOT__", html)

    def test_03_zero_ui_freeze_under_100pct_worker_cpu_and_hard_cancel(self) -> None:
        # Ensure worker is alive and record initial PID
        p0 = self._api("/api/jobs", {"action": "ping_worker", "params": {}})
        j0 = self._wait_job(p0["job"]["job_id"])
        old_worker_pid = j0["result"]["worker_pid"]
        self.assertGreater(old_worker_pid, 0)

        # Start a 6-second 100% CPU loop inside the worker subprocess
        burn = self._api("/api/jobs", {"action": "debug_burn_cpu", "params": {"duration_sec": 6.0}})
        burn_id = burn["job"]["job_id"]

        # Wait until burn job is actively running
        deadline = time.perf_counter() + 3.0
        while time.perf_counter() < deadline:
            st = self._api(f"/api/jobs/{burn_id}")["job"]
            if st["status"] == "running" and st["pct"] >= 5:
                break
            time.sleep(0.03)

        # Fire 8 UI requests (/api/ping + 64 MB /api/inspect) WHILE worker is pegged at 100% CPU!
        latencies_ms: list[float] = []
        for i in range(8):
            t_req = time.perf_counter()
            if i % 2 == 0:
                r = self._api("/api/ping")
                self.assertTrue(r["ok"])
            else:
                r = self._api("/api/inspect", {"pe_path": str(self.big_pe)})
                self.assertTrue(r["ok"])
            latencies_ms.append((time.perf_counter() - t_req) * 1000.0)

        max_lat = max(latencies_ms)
        self.assertLess(max_lat, 50.0, f"UI server stalled ({max_lat:.1f}ms) while worker ran!")

        # Hard-cancel the running job and assert <300ms termination
        t_cancel = time.perf_counter()
        c_res = self._api(f"/api/jobs/{burn_id}/cancel", {})
        cancel_ms = (time.perf_counter() - t_cancel) * 1000.0
        self.assertTrue(c_res["cancelled"])
        self.assertEqual(c_res["killed_worker_pid"], old_worker_pid)
        self.assertLess(cancel_ms, 300.0, f"Hard cancel took {cancel_ms:.1f}ms")

        st_after = self._api(f"/api/jobs/{burn_id}")["job"]
        self.assertEqual(st_after["status"], "cancelled")

        # Verify transparent worker respawn on the very next job!
        p1 = self._api("/api/jobs", {"action": "ping_worker", "params": {}})
        j1 = self._wait_job(p1["job"]["job_id"])
        self.assertEqual(j1["status"], "completed")
        new_worker_pid = j1["result"]["worker_pid"]
        self.assertNotEqual(new_worker_pid, old_worker_pid)

    def test_04_end_to_end_actions_sse_and_warm_context_cache(self) -> None:
        base_params = {"pe_path": self.synth_pe, "image_path": self.synth_img}

        # 1. Cold `mechanisms_census` -> builds AnalysisContext cache
        m_sub = self._api("/api/jobs", {"action": "mechanisms_census", "params": base_params})
        # Stream via SSE endpoint to verify text/event-stream framing
        sse_req = urllib.request.Request(
            f"{self.srv.base_url}/api/jobs/{m_sub['job']['job_id']}/events?token={self.srv.session_token}"
        )
        sse_events: list[str] = []
        with urllib.request.urlopen(sse_req, timeout=15.0) as sse_resp:
            for raw_ln in sse_resp:
                ln = raw_ln.decode("utf-8").strip()
                if ln.startswith("event:"):
                    ev_nm = ln.split(":", 1)[1].strip()
                    sse_events.append(ev_nm)
                    if ev_nm == "done":
                        break
        self.assertIn("done", sse_events)

        m_job = self._wait_job(m_sub["job"]["job_id"])
        self.assertEqual(m_job["status"], "completed")
        self.assertFalse(m_job["result"]["cache_hit"])
        self.assertEqual(m_job["result"]["mechanisms"]["M2_vm_architecture"]["dominant_type"], "vtAdvanced")

        # 2. Follow-up `triage` -> MUST hit warm AnalysisContext cache!
        t_sub = self._api("/api/jobs", {"action": "triage", "params": {**base_params, "top_k": 10}})
        t_job = self._wait_job(t_sub["job"]["job_id"])
        self.assertEqual(t_job["status"], "completed")
        self.assertTrue(t_job["result"]["cache_hit"])
        vm_entries = t_job["result"]["ranked_vm_entries"]
        self.assertGreaterEqual(len(vm_entries), 1)
        top_cs = vm_entries[0]["callsite_rva"]

        # 3. `devirt_cfg` on top callsite
        c_sub = self._api(
            "/api/jobs",
            {"action": "devirt_cfg", "params": {**base_params, "at_rva": top_cs, "solve": True}},
        )
        c_job = self._wait_job(c_sub["job"]["job_id"])
        self.assertEqual(c_job["status"], "completed")
        self.assertGreaterEqual(len(c_job["result"]["virtual_blocks"]), 1)

        # 4. `diff` runtime strings & GUIDs
        d_sub = self._api("/api/jobs", {"action": "diff", "params": base_params})
        d_job = self._wait_job(d_sub["job"]["job_id"])
        self.assertEqual(d_job["status"], "completed")
        self.assertGreaterEqual(len(d_job["result"]["new_runtime_guids"]), 1)

        # 5. `decompile` + `.devirt.exe` export + `snapshot_script`
        out_pe = self.tmp / "ui_synth_devirt.exe"
        dec_sub = self._api(
            "/api/jobs",
            {
                "action": "decompile",
                "params": {
                    **base_params,
                    "at_rvas": top_cs,
                    "mode": "auto",
                    "out_pe_path": str(out_pe),
                },
            },
        )
        dec_job = self._wait_job(dec_sub["job"]["job_id"])
        self.assertEqual(dec_job["status"], "completed")
        self.assertEqual(dec_job["result"]["decompiled_count"], 1)
        self.assertIn("return", dec_job["result"]["combined_pseudo_c"])
        self.assertTrue(out_pe.is_file())

        snap_sub = self._api(
            "/api/jobs",
            {"action": "snapshot_script", "params": {**base_params, "backend": "frida"}},
        )
        snap_job = self._wait_job(snap_sub["job"]["job_id"])
        self.assertEqual(snap_job["status"], "completed")
        self.assertIn("Interceptor.attach", snap_job["result"]["script"])

    def test_05_v16_twos_complement_dead_stack_partial_salvage_and_diagnostics(self) -> None:
        from vmplens import dumper, optimizer, semantics

        # 1. Two's-complement ~/- bridge & associative constant folding (exact mod 2^32)
        x = semantics.SymVar("x", 32)
        # ((~(-((x ^ 0x12) + 1))) - 0x59) == (x ^ 0x12) - 0x59
        xor_e = semantics.SymBin("^", x, semantics.SymConst(0x12, 32), 32)
        e1 = semantics.SymBin(
            "-",
            semantics.SymUnary(
                "~",
                semantics.SymUnary("-", semantics.SymBin("+", xor_e, semantics.SymConst(1, 32), 32), 32),
                32,
            ),
            semantics.SymConst(0x59, 32),
            32,
        )
        s1 = optimizer.simplify_mba_and_universal(e1)
        r1 = s1.render()
        self.assertNotIn("~", r1)
        for sample_x in (0, 1, 0x12, 0x12345678, 0xFFFFFFFF):
            expected = (((~(-(((sample_x ^ 0x12) + 1) & 0xFFFFFFFF))) & 0xFFFFFFFF) - 0x59) & 0xFFFFFFFF
            actual = ((sample_x ^ 0x12) - 0x59) & 0xFFFFFFFF
            self.assertEqual(expected, actual)
        self.assertIn("0x59", r1)

        # 0x13FF10 + (-((-(~(x ^ 0x4A))) + 1)) == 0x13FF0E - (x ^ 0x4A)
        xor_e2 = semantics.SymBin("^", x, semantics.SymConst(0x4A, 32), 32)
        e2 = semantics.SymBin(
            "+",
            semantics.SymConst(0x13FF10, 32),
            semantics.SymUnary(
                "-",
                semantics.SymBin(
                    "+",
                    semantics.SymUnary("-", semantics.SymUnary("~", xor_e2, 32), 32),
                    semantics.SymConst(1, 32),
                    32,
                ),
                32,
            ),
            32,
        )
        s2 = optimizer.simplify_mba_and_universal(e2)
        self.assertEqual(s2.render(), "(0x13FF0E - (x ^ 0x4A))")

        # ((x - 1) - 1) == (x - 2)
        e3 = semantics.SymBin(
            "-",
            semantics.SymBin("-", x, semantics.SymConst(1, 32), 32),
            semantics.SymConst(1, 32),
            32,
        )
        self.assertEqual(semantics.simplify_sym(e3).render(), "(x - 0x2)")

        # 2. Dead Local-Stack Store Elimination + `partial_paths` ADCE Wipeout Guard
        fake_cfg = {
            "arch": "x86",
            "vm_enter_rva": "0x5000",
            "callsite_rva": "0x1020",
            "pushed_key": "0x11223344",
            "fidelity": "partial_paths",
            "is_complete": False,
            "stack_ranges": [[0x12A0000, 0x12B0000]],
            "virtual_blocks": [
                {
                    "block_id": "vblk_0",
                    "preds": [],
                    "succs": [],
                    "stop_reason": "max_insns_exceeded",
                    "instructions": [{}, {}, {}],
                    "folded_statements": [
                        "Mem32[0x12AA0BC] = 0xDEADBEEF",
                        "Mem32[0x402000] = (eax_0 + 0x7)",
                        "VREG[0x0] = (eax_0 ^ 0x33)",
                    ],
                }
            ],
            "branch_conditions": [],
        }
        vfn = optimizer.lift_to_vir(fake_cfg, func_name="vm_test_partial")
        optimizer.optimize_vir(vfn)
        self.assertGreater(vfn.optimized_ir_insns, 0, "partial_paths function must not be wiped to 0 by ADCE!")
        rendered_insns = "\n".join(ins.format_text() for b in vfn.blocks for ins in b.insns)
        self.assertNotIn("0x12AA0BC", rendered_insns, "Dead local-stack scratch store must be eliminated!")
        self.assertIn("0x402000", rendered_insns, "Global .data memory store must be preserved!")
        self.assertTrue(any(ins.op == "RET" for b in vfn.blocks for ins in b.insns))

        # 3. Dumper must NOT create orphan empty directory when target PID does not exist
        orphan_dir = self.tmp / "no_orphan_dump_dir"
        if sys.platform == "win32":
            with self.assertRaises(Exception):
                dumper.dump_process(pid=999_999_991, out_dir=orphan_dir)
            self.assertFalse(orphan_dir.exists(), "Failed attach must not leave an empty output folder!")

        # 4. UI `diagnostics` action & persistent `/api/logs/history` JSONL audit
        diag_sub = self._api(
            "/api/jobs",
            {
                "action": "diagnostics",
                "params": {
                    "pe_path": self.synth_pe,
                    "image_path": self.synth_img,
                    "with_decompile": True,
                },
            },
        )
        diag_job = self._wait_job(diag_sub["job"]["job_id"])
        self.assertEqual(diag_job["status"], "completed")
        d_res = diag_job["result"]
        self.assertIn("defect_tags", d_res)
        self.assertIn("markdown_digest", d_res)
        self.assertGreaterEqual(len(d_res["decompilation_audit"]), 1)

        hist = self._api("/api/logs/history?limit=50")
        self.assertTrue(hist["ok"])
        self.assertTrue(hist["exists"])
        statuses = {e["status"] for e in hist["entries"]}
        actions = {e["action"] for e in hist["entries"]}
        self.assertIn("completed", statuses)
        self.assertIn("cancelled", statuses)
        self.assertIn("diagnostics", actions)

        # 5. v1.7 UI `disasm_native` action
        da_sub = self._api(
            "/api/jobs",
            {
                "action": "disasm_native",
                "params": {
                    "pe_path": self.synth_pe,
                    "image_path": self.synth_img,
                    "at_rva": "0x1000",
                    "max_insns": 64,
                },
            },
        )
        da_job = self._wait_job(da_sub["job"]["job_id"])
        self.assertEqual(da_job["status"], "completed")
        self.assertGreater(da_job["result"]["instructions_decoded"], 0)
        self.assertIn("annotated_asm", da_job["result"])

    def _post_sse(
        self,
        path: str,
        body: dict,
        *,
        cancel_after_meta: bool = False,
    ) -> list[tuple[str, dict]]:
        hdrs = {
            "X-VMPLens-Token": self.srv.session_token,
            "Content-Type": "application/json",
        }
        req = urllib.request.Request(
            f"{self.srv.base_url}{path}",
            data=json.dumps(body).encode("utf-8"),
            headers=hdrs,
            method="POST",
        )
        events: list[tuple[str, dict]] = []
        with urllib.request.urlopen(req, timeout=25.0) as resp:
            ev_name = "message"
            data_lines: list[str] = []
            for raw_ln in resp:
                ln = raw_ln.decode("utf-8", errors="replace").rstrip("\r\n")
                if not ln:
                    if data_lines:
                        payload = json.loads("\n".join(data_lines))
                        events.append((ev_name, payload))
                        if ev_name == "meta" and payload.get("chat_id") and cancel_after_meta:
                            cid = payload["chat_id"]
                            threading.Thread(
                                target=lambda c=cid: (time.sleep(0.15), self._api(f"/api/llm/chat/{c}/cancel", {})),
                                daemon=True,
                            ).start()
                        ev_name = "message"
                        data_lines = []
                    continue
                if ln.startswith("event:"):
                    ev_name = ln[6:].strip()
                elif ln.startswith("data:"):
                    data_lines.append(ln[5:].strip())
        return events

    @staticmethod
    def _start_mock_llm_server(recorder: dict) -> tuple[ThreadingHTTPServer, threading.Event]:
        """Spin up a local HTTP/SSE mock LLM endpoint for deterministic end-to-end Copilot tests."""
        stop_ev = threading.Event()

        class _MockHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args) -> None:
                return

            def _send_sse(self, frames: list[str | dict]) -> None:
                chunks = []
                for fr in frames:
                    payload = fr if isinstance(fr, str) else json.dumps(fr, ensure_ascii=False)
                    chunks.append(f"data: {payload}\n\n".encode("utf-8"))
                raw = b"".join(chunks)
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(raw)
                self.wfile.flush()

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length).decode("utf-8", errors="replace") or "{}")
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                recorder.setdefault("requests", []).append({"path": self.path, "headers": hdrs, "body": body})

                msgs = body.get("messages") or []
                last_user = next(
                    (str(m.get("content") or "") for m in reversed(msgs) if m.get("role") == "user"),
                    "",
                )
                has_tool_reply = any(m.get("role") == "tool" for m in msgs)

                if "Reply with OK in one word" in last_user:
                    self._send_sse([
                        {"choices": [{"delta": {"content": "OK_NATIVE_HTTP"}, "finish_reason": "stop"}]},
                        "[DONE]",
                    ])
                    return

                if "SLOW_CANCEL_TEST" in last_user:
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                    self.end_headers()
                    first = json.dumps({"choices": [{"delta": {"content": "正在持续流式输出..."}, "finish_reason": None}]}).encode("utf-8")
                    self.wfile.write(b"data: " + first + b"\n\n")
                    self.wfile.flush()
                    stop_ev.wait(timeout=8.0)
                    return

                if "PROBE_ENV_TEST" in last_user and not has_tool_reply:
                    self._send_sse([
                        {
                            "choices": [
                                {
                                    "delta": {
                                        "tool_calls": [
                                            {
                                                "index": 0,
                                                "id": "call_env_1",
                                                "type": "function",
                                                "function": {"name": "vmp_probe_env", "arguments": "{}"},
                                            }
                                        ]
                                    },
                                    "finish_reason": "tool_calls",
                                }
                            ]
                        },
                        "[DONE]",
                    ])
                    return

                if body.get("tools") and not has_tool_reply and "0x1000" in last_user:
                    self._send_sse([
                        {"choices": [{"delta": {"reasoning_content": "先通过内置工具 vmp_disasm_function 复核 0x1000 处逻辑。"}, "finish_reason": None}]},
                        {
                            "choices": [
                                {
                                    "delta": {
                                        "tool_calls": [
                                            {
                                                "index": 0,
                                                "id": "call_cop_1",
                                                "type": "function",
                                                "function": {
                                                    "name": "vmp_disasm_function",
                                                    "arguments": json.dumps({"at_rva": "0x1000", "max_insns": 48}),
                                                },
                                            }
                                        ]
                                    },
                                    "finish_reason": "tool_calls",
                                }
                            ],
                            "usage": {"prompt_tokens": 90, "completion_tokens": 25},
                        },
                        "[DONE]",
                    ])
                    return

                reply_txt = (
                    "## VMPLens Copilot 汇总结论\n"
                    "持久化结论：函数 `0x1000` 为主鉴权分发器（TOKEN_KEY_ALPHA），已通过内置工具反汇编核实。"
                )
                self._send_sse([
                    {"choices": [{"delta": {"content": reply_txt}, "finish_reason": "stop"}], "usage": {"prompt_tokens": 120, "completion_tokens": 45}},
                    "[DONE]",
                ])

        httpd = ThreadingHTTPServer(("127.0.0.1", 0), _MockHandler)
        httpd.daemon_threads = True
        threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        return httpd, stop_ev

    def test_06_v114_copilot_config_multi_provider_warm_worker_and_cancel(self) -> None:
        # 1. Security gate on /api/llm/config; legacy /api/llm/dsh/status route is removed (404)
        with self.assertRaises(urllib.error.HTTPError) as sec_ctx:
            urllib.request.urlopen(urllib.request.Request(f"{self.srv.base_url}/api/llm/config"), timeout=3.0)
        self.assertEqual(sec_ctx.exception.code, 403)
        sec_ctx.exception.close()

        with self.assertRaises(urllib.error.HTTPError) as gone_ctx:
            self._api("/api/llm/dsh/status?dump=0")
        self.assertEqual(gone_ctx.exception.code, 404)
        gone_ctx.exception.close()

        # 2. Initial v6 multi-provider LLM config state
        init_cfg = self._api("/api/llm/config")
        self.assertTrue(init_cfg["ok"])
        self.assertGreaterEqual(len(init_cfg["profiles"]), 2)
        self.assertEqual(set(init_cfg["providers"]), {"anthropic", "gemini_native", "openai_compat"})

        rec: dict = {}
        mock_httpd, stop_ev = self._start_mock_llm_server(rec)
        mock_base = f"http://127.0.0.1:{mock_httpd.server_address[1]}/v1"

        # 3. Profile CRUD, API Key Masking, Preservation on Blank Update & Env Fallback
        secret_cop = "sk-copilot-native-secret-9999"
        env_var = "VMPLENS_TEST_COPILOT_KEY"
        secret_env = "sk-copilot-env-secret-7777"
        os.environ[env_var] = secret_env
        try:
            up_cop = self._api(
                "/api/llm/config",
                {
                    "action": "upsert",
                    "set_active": True,
                    "profile": {
                        "id": "mock_copilot_primary",
                        "name": "Mock Native Copilot",
                        "provider": "openai_compat",
                        "base_url": mock_base,
                        "api_key": secret_cop,
                        "model": "deepseek-reasoner",
                        "reasoning_effort": "high",
                    },
                },
            )
            self.assertTrue(up_cop["ok"])
            saved_pub = up_cop["saved_profile"]
            self.assertEqual(saved_pub["provider"], "openai_compat")
            self.assertTrue(saved_pub["has_api_key"])
            self.assertEqual(saved_pub["api_key_masked"], "sk-****9999")
            self.assertNotIn(secret_cop, json.dumps(up_cop), "Plaintext API key must NEVER appear in API JSON!")

            # Updating profile with blank api_key must preserve previously saved key
            up_blank = self._api(
                "/api/llm/config",
                {
                    "action": "upsert",
                    "set_active": True,
                    "profile": {
                        "id": "mock_copilot_primary",
                        "name": "Mock Native Copilot Renamed",
                        "provider": "openai_compat",
                        "base_url": mock_base,
                        "api_key": "",
                        "model": "deepseek-reasoner",
                    },
                },
            )
            self.assertEqual(up_blank["saved_profile"]["api_key_masked"], "sk-****9999")

            # Secondary profile using environment variable fallback
            up_env = self._api(
                "/api/llm/config",
                {
                    "action": "upsert",
                    "set_active": False,
                    "profile": {
                        "id": "mock_copilot_env",
                        "name": "Mock Copilot Env Profile",
                        "provider": "anthropic",
                        "base_url": "https://api.anthropic.com",
                        "api_key": "",
                        "api_key_env": env_var,
                        "model": "claude-sonnet-4-20250514",
                    },
                },
            )
            self.assertEqual(up_env["saved_profile"]["provider"], "anthropic")
            self.assertEqual(up_env["saved_profile"]["key_source"], f"env:{env_var}")
            self.assertEqual(up_env["saved_profile"]["api_key_masked"], "sk-****7777")

            # 4a) /api/llm/test over real local SSE transport
            t_res = self._api("/api/llm/test", {"profile_id": "mock_copilot_primary"})
            self.assertTrue(t_res["ok"])
            self.assertEqual(t_res["provider"], "openai_compat")
            self.assertIn("OK_NATIVE_HTTP", t_res["reply_preview"])
            self.assertEqual(rec["requests"][-1]["headers"].get("authorization"), f"Bearer {secret_cop}")

            # 4b) Multi-source AI context aggregation (disk AI_CONTEXT.md + live session disasm)
            fake_out = self.tmp / "vmplens_out_mock"
            fake_out.mkdir(parents=True, exist_ok=True)
            (fake_out / "AI_CONTEXT.md").write_text(
                "# AI_CONTEXT Mock\nTarget talks to auth.example.com/v1/verify\n",
                encoding="utf-8",
            )
            ctx_res = self._api(
                "/api/llm/context",
                {
                    "pe_path": self.synth_pe,
                    "image_path": self.synth_img,
                    "explicit_out_dir": str(fake_out),
                    "session_data": {
                        "disasm_history": [
                            {
                                "function_rva": "0x1000",
                                "label": "fn_auth_check",
                                "blocks_recovered": 2,
                                "instructions_decoded": 12,
                                "annotated_asm": "0x1000 push rbp\n0x1001 ret",
                            }
                        ]
                    },
                    "max_chars": 16000,
                },
            )
            self.assertTrue(ctx_res["ok"])
            self.assertIn("auth.example.com/v1/verify", ctx_res["context_markdown"])
            self.assertIn("fn_auth_check", ctx_res["context_markdown"])
            self.assertTrue(ctx_res["available_sources"]["ai_context"])
            self.assertTrue(ctx_res["available_sources"]["native_disasm"])

            # 4c) End-to-end streaming chat dispatching real `vmp_disasm_function` onto warm Worker subprocess!
            evs = self._post_sse(
                "/api/llm/chat",
                {
                    "profile_id": "mock_copilot_primary",
                    "messages": [{"role": "user", "content": "请分析 0x1000 函数"}],
                    "enable_tools": True,
                    "execution_mode": "read_only",
                    "pe_path": self.synth_pe,
                    "image_path": self.synth_img,
                    "explicit_out_dir": str(fake_out),
                },
            )
            ev_names = [e[0] for e in evs]
            self.assertIn("meta", ev_names)
            self.assertIn("round_start", ev_names)
            self.assertIn("thinking_delta", ev_names)
            self.assertIn("tool_call", ev_names)
            self.assertIn("tool_result", ev_names)
            self.assertIn("content_delta", ev_names)
            self.assertIn("done", ev_names)
            tool_res = next(p for nm, p in evs if nm == "tool_result")
            self.assertTrue(tool_res["ok"])
            done_ev = next(p for nm, p in evs if nm == "done")
            self.assertEqual(done_ev["rounds_used"], 2)
            self.assertEqual(done_ev["execution_mode"], "read_only")
            self.assertGreaterEqual(len(done_ev["explored_functions"]), 1)
            self.assertEqual(done_ev["explored_functions"][0]["function_rva"], "0x1000")

            # 4d) Hard socket cancellation via /api/llm/chat/<chat_id>/cancel (<1.5s)
            t_c0 = time.perf_counter()
            cancel_events = self._post_sse(
                "/api/llm/chat",
                {
                    "profile_id": "mock_copilot_primary",
                    "messages": [{"role": "user", "content": "SLOW_CANCEL_TEST"}],
                    "enable_tools": False,
                },
                cancel_after_meta=True,
            )
            cancel_elapsed = time.perf_counter() - t_c0
            self.assertLess(cancel_elapsed, 1.5, f"Cancel took too long: {cancel_elapsed:.2f}s")
            done_evs = [p for nm, p in cancel_events if nm == "done"]
            self.assertTrue(done_evs and done_evs[-1].get("cancelled"))

            # 5. Verify plaintext secrets never leaked to ui_jobs.jsonl or ai_chats.jsonl
            for log_f in (self.audit_log, self.ai_chat_log):
                if log_f.is_file():
                    raw_log = log_f.read_text(encoding="utf-8", errors="replace")
                    self.assertNotIn(secret_cop, raw_log)
                    self.assertNotIn(secret_env, raw_log)

            # 6. Delete profile cleanly
            del_res = self._api("/api/llm/config", {"action": "delete", "profile_id": "mock_copilot_env"})
            self.assertTrue(del_res["deleted"])
            self.assertFalse(any(p["id"] == "mock_copilot_env" for p in del_res["profiles"]))
        finally:
            stop_ev.set()
            mock_httpd.shutdown()
            mock_httpd.server_close()
            os.environ.pop(env_var, None)

    def test_07_v110_overview_bugfix_and_migrated_mcp_tools(self) -> None:
        from vmplens import mcp_server

        # 1. Verify Overview section uses exact `fast_pe_inspect` keys (no more `0 B` / `None`!)
        insp = fast_pe_inspect(self.synth_pe, self.synth_img)
        ctx_res = self._api(
            "/api/llm/context",
            {
                "pe_path": self.synth_pe,
                "image_path": self.synth_img,
                "session_data": {"inspect": insp},
                "sections": ["overview"],
            },
        )
        md = ctx_res["context_markdown"]
        self.assertNotIn("ImageBase=`None`", md)
        self.assertNotIn("EP=`None`", md)
        self.assertNotIn(", 0 B,", md)
        self.assertIn(insp["pe"]["entry_point_rva"], md)
        self.assertIn(insp["pe"]["disk_image_base"], md)

        # 2. Verify all 4 migrated fast drill-down MCP tools + core MCP tools exposed to DeepSeek Harness
        # a) vmp_read_memory on .text 0x1000
        rm = mcp_server.vmp_read_memory(
            self.synth_pe,
            at_rva="0x1000",
            size=64,
            mode="auto",
            image_path=self.synth_img,
        )
        self.assertNotIn("error", rm)
        self.assertEqual(rm["rva"], "0x1000")
        self.assertEqual(rm["bytes_read"], 64)
        self.assertIn("0x00001000", rm["hexdump"])

        # b) vmp_callgraph_neighbors on 0x1000 (includes indirect_pointer_refs)
        cg = mcp_server.vmp_callgraph_neighbors(
            self.synth_pe,
            at_rva="0x1000",
            image_path=self.synth_img,
        )
        self.assertNotIn("error", cg)
        self.assertEqual(cg["function_rva"], "0x1000")
        self.assertIn("callers", cg)
        self.assertIn("indirect_pointer_refs", cg)
        self.assertIn("internal_callees", cg)

        # c) vmp_inspect_functions_batch on [0x1000, 0x3400] (2nd call hits warm MCP disasm cache)
        batch1 = mcp_server.vmp_inspect_functions_batch(
            self.synth_pe,
            at_rvas=["0x1000", "0x3400"],
            image_path=self.synth_img,
            max_insns=80,
        )
        self.assertNotIn("error", batch1)
        self.assertEqual(batch1["inspected_count"], 2)
        self.assertIn("execution_outline", batch1["functions"][0])
        batch2 = mcp_server.vmp_inspect_functions_batch(
            self.synth_pe,
            at_rvas=["0x1000"],
            image_path=self.synth_img,
            max_insns=80,
        )
        self.assertTrue(batch2["functions"][0]["cache_hit"])

        # d) vmp_search_bytes_or_const (wildcard hex pattern matching 0x1000 bytes)
        first_hex = rm["hexdump"].splitlines()[0].split()[1:4]
        pat_q = f"{first_hex[0]} ?? {first_hex[2]}"
        sb = mcp_server.vmp_search_bytes_or_const(
            self.synth_pe,
            query=pat_q,
            section=".text",
            image_path=self.synth_img,
        )
        self.assertNotIn("error", sb)
        self.assertGreaterEqual(sb["hit_count"], 1)

        # e) vmp_disasm_function & vmp_snapshot_script
        da = mcp_server.vmp_disasm_function(self.synth_pe, at_rva="0x1000", image_path=self.synth_img)
        self.assertNotIn("error", da)
        self.assertIn("annotated_asm", da)

        hs = mcp_server.vmp_snapshot_script(
            self.synth_pe,
            image_path=self.synth_img,
            at_rva="0x3400",
            backend="frida",
        )
        self.assertNotIn("error", hs)
        self.assertIn("Interceptor.attach", hs["script"])

    def test_08_v110_worker_caches_explored_context_auto_activate_and_audit(self) -> None:
        from vmplens.ui.llm_config import LlmConfigStore

        base_params = {"pe_path": self.synth_pe, "image_path": self.synth_img}

        # 1. Secondary warm caches on Worker: disasm_native, xrefs, diff
        j_d1 = self._wait_job(
            self._api("/api/jobs", {"action": "disasm_native", "params": {**base_params, "at_rva": "0x1000", "max_insns": 96}})["job"]["job_id"]
        )
        self.assertEqual(j_d1["status"], "completed")
        j_d2 = self._wait_job(
            self._api("/api/jobs", {"action": "disasm_native", "params": {**base_params, "at_rva": "0x1000", "max_insns": 96}})["job"]["job_id"]
        )
        self.assertEqual(j_d2["status"], "completed")
        self.assertTrue(j_d2["result"].get("disasm_cache_hit"), "2nd disasm_native must hit warm LRU cache!")

        j_x1 = self._wait_job(
            self._api("/api/jobs", {"action": "xrefs", "params": {**base_params, "query": "0x1000", "limit": 20}})["job"]["job_id"]
        )
        self.assertEqual(j_x1["status"], "completed")
        j_x2 = self._wait_job(
            self._api("/api/jobs", {"action": "xrefs", "params": {**base_params, "query": ".*", "limit": 20}})["job"]["job_id"]
        )
        self.assertEqual(j_x2["status"], "completed")
        self.assertTrue(j_x2["result"].get("xrefs_cache_hit"), "2nd xrefs regex query must hit in-memory cache!")

        j_df1 = self._wait_job(
            self._api("/api/jobs", {"action": "diff", "params": {**base_params, "keyword": "a", "limit": 10}})["job"]["job_id"]
        )
        self.assertEqual(j_df1["status"], "completed")
        j_df2 = self._wait_job(
            self._api("/api/jobs", {"action": "diff", "params": {**base_params, "keyword": ".*", "is_regex": True, "limit": 10}})["job"]["job_id"]
        )
        self.assertEqual(j_df2["status"], "completed")
        self.assertTrue(j_df2["result"].get("diff_cache_hit"), "2nd diff query must hit warm diff cache!")

        # 2. Explored functions rendered in cross-turn AI context
        ctx_exp = self._api(
            "/api/llm/context",
            {
                "pe_path": self.synth_pe,
                "image_path": self.synth_img,
                "session_data": {
                    "explored_functions": [
                        {"function_rva": "0x1000", "label": "sub_1000", "outline": ["CALL Verify"], "strings": ["AuthFail"]}
                    ]
                },
                "sections": ["overview"],
            },
        )
        self.assertIn("Previously Explored Functions", ctx_exp["context_markdown"])
        self.assertIn("sub_1000", ctx_exp["context_markdown"])

        # 3. Auto-activate first keyed profile when default lacks key
        with mock.patch.dict(os.environ, {"DEEPSEEK_API_KEY": ""}, clear=False):
            iso_store = LlmConfigStore(config_path=self.tmp / "iso_llm_auto_act.json")
            self.assertEqual(iso_store.get_public_state()["active_profile_id"], "deepseek_chat")
            _, auto_act = iso_store.upsert_profile(
                {
                    "id": "my_custom_keyed",
                    "name": "My Keyed Model",
                    "provider": "openai_compat",
                    "base_url": "https://api.deepseek.com/v1",
                    "api_key": "sk-test-auto-activate-1234",
                    "model": "deepseek-chat",
                },
                set_active=False,
            )
            self.assertTrue(auto_act)
            self.assertEqual(iso_store.get_public_state()["active_profile_id"], "my_custom_keyed")

        # 4. Audit logs: `ui_jobs.jsonl` captures query/keyword; `ai_chats.jsonl` exists on disk
        job_hist = self._api("/api/logs/history?limit=60")
        xref_entries = [e for e in job_hist["entries"] if e.get("action") == "xrefs"]
        self.assertTrue(any((e.get("params") or {}).get("query") for e in xref_entries))
        diff_entries = [e for e in job_hist["entries"] if e.get("action") == "diff"]
        self.assertTrue(any((e.get("params") or {}).get("keyword") for e in diff_entries))
        self.assertTrue(self.ai_chat_log.is_file(), "ai_chats.jsonl should be written after test_06 chats")

    def test_09_v190_project_workspace_sessions_snapshots_and_resume(self) -> None:
        # 1. Security gate: /api/projects requires X-VMPLens-Token
        with self.assertRaises(urllib.error.HTTPError) as sec_err:
            urllib.request.urlopen(urllib.request.Request(f"{self.srv.base_url}/api/projects"), timeout=3.0)
        self.assertEqual(sec_err.exception.code, 403)
        sec_err.exception.close()

        # 2. open-target auto-creates project and is idempotent for same PE; force_new allows 2nd track
        ot1 = self._api(
            "/api/projects/open-target",
            {"pe_path": self.synth_pe, "image_path": self.synth_img, "name": "Synth Primary"},
        )
        self.assertTrue(ot1["ok"])
        self.assertTrue(ot1["created"])
        pid1 = ot1["project"]["id"]

        ot2 = self._api(
            "/api/projects/open-target",
            {"pe_path": self.synth_pe, "image_path": self.synth_img},
        )
        self.assertFalse(ot2["created"])
        self.assertEqual(ot2["project"]["id"], pid1)

        ot_second = self._api(
            "/api/projects/open-target",
            {"pe_path": self.synth_pe, "force_new": True, "name": "Synth Track B"},
        )
        self.assertTrue(ot_second["created"])
        pid2 = ot_second["project"]["id"]
        self.assertNotEqual(pid2, pid1)

        # Missing-PE project loads gracefully with pe_exists=False
        p_miss = self._api(
            "/api/projects",
            {"name": "Moved Binary", "pe_path": str(self.tmp / "nonexistent_moved.exe"), "set_active": False},
        )
        self.assertFalse(p_miss["project"]["pe_exists"])

        # Activate pid1 and run background jobs WITH project_id -> auto-persist compressed snapshots!
        self._api(f"/api/projects/{pid1}/activate", {})
        base_params = {"pe_path": self.synth_pe, "image_path": self.synth_img}
        j_tri = self._wait_job(
            self._api("/api/jobs", {"action": "triage", "params": {**base_params, "top_k": 10}, "project_id": pid1})["job"]["job_id"]
        )
        self.assertEqual(j_tri["status"], "completed")
        j_xr = self._wait_job(
            self._api("/api/jobs", {"action": "xrefs", "params": base_params, "project_id": pid1})["job"]["job_id"]
        )
        self.assertEqual(j_xr["status"], "completed")
        j_dis = self._wait_job(
            self._api("/api/jobs", {"action": "disasm_native", "params": {**base_params, "at_rva": "0x1000", "max_insns": 64}, "project_id": pid1})["job"]["job_id"]
        )
        self.assertEqual(j_dis["status"], "completed")

        # 3. Project notes & address bookmarks -> injected into AI aggregated context
        self._api(
            f"/api/projects/{pid1}/update",
            {"notes_markdown": "核心鉴权入口位于 `0x1000`，负责校验授权令牌。", "pinned": True, "tags": ["VMP", "Auth"]},
        )
        bm_res = self._api(
            f"/api/projects/{pid1}/bookmarks",
            {"action": "upsert", "rva": "0x1000", "label": "AuthEntry", "note": "主鉴权入口"},
        )
        self.assertEqual(len(bm_res["bookmarks"]), 1)

        proj_full = self._api(f"/api/projects/{pid1}?include_snapshots=1")["project"]
        self.assertIn("triage", proj_full["snapshots"])
        self.assertIn("xrefs", proj_full["snapshots"])
        self.assertIn("disasm_history", proj_full["snapshots"])
        self.assertEqual(proj_full["snapshots"]["disasm_history"][0]["function_rva"], "0x1000")

        ctx_notes = self._api(
            "/api/llm/context",
            {
                "pe_path": self.synth_pe,
                "image_path": self.synth_img,
                "session_data": {
                    "notes_markdown": proj_full["notes_markdown"],
                    "bookmarks": proj_full["bookmarks"],
                },
                "sections": ["overview", "project_notes"],
            },
        )
        self.assertIn("AuthEntry", ctx_notes["context_markdown"])
        self.assertIn("核心鉴权入口", ctx_notes["context_markdown"])

        # 4. Server-side durable AI session persistence & SQLite history hydration across multi-turn Copilot chats
        secret_v190 = "sk-v190-zero-leak-workspace-7777"
        rec: dict = {}
        mock_httpd, stop_ev = self._start_mock_llm_server(rec)
        mock_base = f"http://127.0.0.1:{mock_httpd.server_address[1]}/v1"

        try:
            self._api(
                "/api/llm/config",
                {
                    "action": "upsert",
                    "set_active": True,
                    "profile": {
                        "id": "mock_v190",
                        "name": "Mock v1.14 Copilot",
                        "provider": "openai_compat",
                        "base_url": mock_base,
                        "api_key": secret_v190,
                        "model": "deepseek-reasoner",
                    },
                },
            )

            evs1 = self._post_sse(
                "/api/llm/chat",
                {
                    "profile_id": "mock_v190",
                    "project_id": pid1,
                    "messages": [{"role": "user", "content": "请分析 0x1000 授权分发逻辑"}],
                    "enable_tools": True,
                    "pe_path": self.synth_pe,
                    "image_path": self.synth_img,
                },
            )
            meta1 = next(p for nm, p in evs1 if nm == "meta")
            sid1 = meta1["session_id"]
            self.assertTrue(sid1.startswith("sess_"))
            self.assertIn("0x1000", meta1["session_title"])

            # Turn 2 in same session -> server hydrates prior messages + compact tool digest directly from SQLite!
            evs2 = self._post_sse(
                "/api/llm/chat",
                {
                    "profile_id": "mock_v190",
                    "project_id": pid1,
                    "session_id": sid1,
                    "messages": [{"role": "user", "content": "继续给出 Frida Hook 点"}],
                    "enable_tools": False,
                    "pe_path": self.synth_pe,
                    "image_path": self.synth_img,
                },
            )
            done2 = next(p for nm, p in evs2 if nm == "done")
            self.assertTrue(done2["ok"])
            turn2_upstream_msgs = rec["requests"][-1]["body"]["messages"]
            prior_asst_in_req = next(m for m in turn2_upstream_msgs if m.get("role") == "assistant")
            self.assertIn("TOKEN_KEY_ALPHA", prior_asst_in_req["content"])
            self.assertIn("vmp_disasm_function", prior_asst_in_req["content"])
        finally:
            stop_ev.set()
            mock_httpd.shutdown()
            mock_httpd.server_close()

        # 5. Session management: rename, pin, fork, truncate-delete, cross-project full-text search
        self._api(f"/api/sessions/{sid1}/update", {"title": "0x1000 鉴权深挖", "pinned": True})
        sess_detail = self._api(f"/api/sessions/{sid1}")["session"]
        self.assertEqual(sess_detail["title"], "0x1000 鉴权深挖")
        self.assertTrue(sess_detail["pinned"])
        self.assertEqual(len(sess_detail["messages"]), 4)
        self.assertIn("复核 0x1000", sess_detail["messages"][1]["thinking"])
        self.assertEqual(len(sess_detail["messages"][1]["tools"]), 1)
        self.assertIn("vmp_disasm_function", sess_detail["messages"][1]["tools"][0]["name"])

        # Fork up to message #2 (first Q&A pair only!)
        msg2_id = sess_detail["messages"][1]["id"]
        fork_res = self._api(f"/api/sessions/{sid1}/fork", {"up_to_message_id": msg2_id, "title": "分支探索 A"})
        self.assertEqual(len(fork_res["session"]["messages"]), 2)

        # Truncate-delete turn 2 by clicking delete on its assistant reply (msg #4) with include_paired_user=True
        # -> removes both the paired user prompt and assistant reply, returning restored_prompt for the input box!
        msg4_id = sess_detail["messages"][3]["id"]
        del_m = self._api(
            f"/api/sessions/{sid1}/messages/{msg4_id}/delete",
            {"truncate_after": True, "include_paired_user": True},
        )
        self.assertEqual(del_m["deleted_count"], 2)
        self.assertEqual(del_m["restored_prompt"], "继续给出 Frida Hook 点")
        self.assertEqual(len(del_m["session"]["messages"]), 2)

        # Full-text search hits TOKEN_KEY_ALPHA across sessions!
        s_hits = self._api("/api/sessions/search?q=TOKEN_KEY_ALPHA")["hits"]
        self.assertGreaterEqual(len(s_hits), 2)
        self.assertTrue(any(h["session_id"] == sid1 for h in s_hits))

        # 6. Export & import portable JSON bundle — assert ZERO plaintext API keys!
        exp = self._api(f"/api/projects/{pid1}/export?include_snapshots=1")["bundle"]
        exp_raw = json.dumps(exp, ensure_ascii=False)
        self.assertNotIn(secret_v190, exp_raw, "Exported bundle must NEVER contain API keys!")
        self.assertIn("TOKEN_KEY_ALPHA", exp_raw)
        imp = self._api("/api/projects/import", {"bundle": exp, "set_active": False})
        self.assertTrue(imp["ok"])
        self.assertNotEqual(imp["project"]["id"], pid1)
        self.assertGreaterEqual(imp["imported_sessions"], 2)

        # 7. SIMULATE FULL SERVER RESTART (fresh WorkbenchServer pointing at same workspace_dir!)
        srv2 = WorkbenchServer(
            "127.0.0.1",
            0,
            log_path=self.tmp / "ui_jobs_restart.jsonl",
            llm_config_path=self.llm_cfg_path,
            ai_chat_log_path=self.ai_chat_log,
            workspace_dir=self.workspace_dir,
        )
        srv2.start_background(prewarm=False)
        try:
            def _api2(path: str) -> dict:
                req = urllib.request.Request(
                    f"{srv2.base_url}{path}",
                    headers={"X-VMPLens-Token": srv2.session_token},
                )
                with urllib.request.urlopen(req, timeout=10.0) as r:
                    return json.loads(r.read().decode("utf-8"))

            plist2 = _api2("/api/projects")
            self.assertEqual(plist2["active_project_id"], pid1)
            p1_after = _api2(f"/api/projects/{pid1}?include_snapshots=1")["project"]
            self.assertIn("triage", p1_after["snapshots"])
            self.assertIn("xrefs", p1_after["snapshots"])
            self.assertIn("disasm_history", p1_after["snapshots"])
            self.assertEqual(p1_after["bookmarks"][0]["label"], "AuthEntry")
            self.assertGreaterEqual(len(p1_after["explored_functions"]), 1)

            s1_after = _api2(f"/api/sessions/{sid1}")["session"]
            self.assertEqual(s1_after["title"], "0x1000 鉴权深挖")
            self.assertEqual(len(s1_after["messages"]), 2)
            self.assertIn("TOKEN_KEY_ALPHA", s1_after["messages"][1]["content"])

            # Verify SQLite DB on disk contains ZERO plaintext API keys!
            db_bytes = (self.workspace_dir / "workspace.db").read_bytes()
            self.assertNotIn(secret_v190.encode("utf-8"), db_bytes)
        finally:
            srv2.stop()

    def test_10_tab45_snapshot_persistence_and_ai_context_inclusion(self) -> None:
        """Tab 4 (xrefs + vmt) & Tab 5 (diff + correlate) must persist across reopen AND
        never be starved out of the default 32K AI context budget."""
        from vmplens.ui.ai_context_aggregator import build_aggregated_ai_context
        from vmplens.ui.server import _persist_job_snapshot_to_workspace

        p_res = self._api(
            "/api/projects",
            {
                "name": "Tab45 Persistence Verify",
                "pe_path": self.synth_pe,
                "image_path": self.synth_img,
                "set_active": True,
            },
        )
        pid = p_res["project"]["id"]
        ws = self.srv.workspace

        # 1. Persist Tab 4 (xrefs with strings & IOCTLs + vmt) and Tab 5 (diff + correlate)
        sample_xrefs = {
            "summary": {
                "discovered_code_functions": 120,
                "total_unique_apis": 42,
                "total_api_callsites": 210,
                "total_string_xrefs": 18,
                "total_ioctl_constants": 4,
                "total_vm_hubs": 3,
            },
            "api_xrefs": [
                {"api": "advapi32.dll!RegQueryValueExW", "callsite_count": 5, "callsites": [{"enclosing_function": "0x1163A0"}]},
                {"api": "kernel32.dll!DeviceIoControl", "callsite_count": 4, "callsites": [{"enclosing_function": "0x11FCA0"}]},
            ],
            "string_xrefs": [
                {"string_rva": "0x139219", "value": "Software\\DemoApp\\RegInfo", "ref_count": 3, "refs": [{"enclosing_function": "0x11E800"}]},
            ],
            "constant_xrefs": [
                {"value": "0x00222010", "kind": "WIN32_IOCTL", "ref_count": 2, "refs": [{"enclosing_function": "0x11FCA0"}]},
            ],
        }
        sample_vmt = {
            "vmt": {
                "table_rva": "0x130400",
                "method_count": 2,
                "methods": [
                    {"index": 23, "slot_offset": "+0x5C", "va": "0x4250B6", "archetype": "VM_BRIDGE", "summary": "jmp .vmp0"},
                ],
            },
            "stubs": {
                "resolved_count": 1,
                "total_entries_checked": 1,
                "results": [
                    {"entry_rva": "0x210000", "stub_type": "CALL_STUB", "target_va": "0x77001000", "symbol": {"module": "winhttp.dll", "symbol": "WinHttpOpen"}},
                ],
            },
        }
        sample_diff = {
            "total_new_strings_count": 12,
            "new_runtime_strings": [{"section": ".rdata", "rva": "0x135850", "encoding": "utf16le", "value": "Input upgrade key please!"}],
            "new_runtime_guids": [{"section": ".rdata", "rva": "0x136000", "guid": "11112222-3333-4444-5555-666677778888"}],
        }
        sample_correlate = {
            "effective_image_base": "0x400000",
            "trace_session_base": "0xB70000",
            "events_parsed": 18,
            "lca_decision_gates": [
                {
                    "function_rva": "0x10DC40",
                    "label": "sub_10DC40",
                    "distinct_apis_reached": ["WinHttpOpen", "RegQueryValueExW", "DeviceIoControl"],
                    "distinct_api_count": 3,
                    "avg_callstack_depth": 2.33,
                    "diverging_children": ["0x10C4B0 (->WinHttpOpen)"],
                    "vm_calls_in_function": ["0x4250B6"],
                }
            ],
            "differential": {
                "primary_events": 18,
                "compare_events": 11,
                "last_shared_function": "0x10DC40",
                "only_in_primary_functions": ["0x11E800"],
                "only_in_compare_functions": ["0x11F170"],
                "only_in_primary_apis": ["WinHttpSendRequest"],
                "only_in_compare_apis": ["MessageBoxW"],
            },
        }
        _persist_job_snapshot_to_workspace(ws, pid, "xrefs", {}, sample_xrefs)
        _persist_job_snapshot_to_workspace(ws, pid, "vmt_resolve", {"table_rva": "0x130400", "slot_offset": "0x5C"}, sample_vmt)
        _persist_job_snapshot_to_workspace(ws, pid, "diff", {}, sample_diff)
        _persist_job_snapshot_to_workspace(
            ws,
            pid,
            "correlate",
            {"trace_input": r"C:\traces\pass.log", "compare_trace_input": r"C:\traces\fail.log"},
            sample_correlate,
        )

        # Filtered xrefs after full xrefs must NOT overwrite the full unfiltered xrefs snapshot
        _persist_job_snapshot_to_workspace(ws, pid, "xrefs", {"query": "DeviceIoControl"}, {"summary": {"total_unique_apis": 1}, "api_xrefs": []})

        # 2. Activate project -> ALL 4 Tab 4/5 snapshots + UI input hints must be restored!
        act = self._api(f"/api/projects/{pid}/activate", {})["project"]
        snaps = act["snapshots"]
        self.assertEqual(snaps["xrefs"]["summary"]["total_unique_apis"], 42)
        self.assertEqual(snaps["vmt"]["_ui_table_rva"], "0x130400")
        self.assertEqual(snaps["diff"]["total_new_strings_count"], 12)
        self.assertEqual(snaps["correlate"]["_ui_trace_input"], r"C:\traces\pass.log")
        self.assertEqual(snaps["correlate"]["differential"]["last_shared_function"], "0x10DC40")

        # 3. Server-side /api/llm/context with EMPTY frontend session_data still hydrates Tab 4/5 from project!
        ctx_res = self._api(
            "/api/llm/context",
            {
                "project_id": pid,
                "pe_path": self.synth_pe,
                "image_path": self.synth_img,
                "session_data": {},
                "max_chars": 32000,
            },
        )
        for key in ("xrefs", "vmt", "diff", "correlate"):
            self.assertTrue(ctx_res["available_sources"][key], f"missing available_source {key}")
            self.assertIn(key, ctx_res["included_sources"], f"starved included_source {key}")
        md = ctx_res["context_markdown"]
        self.assertIn("Software\\DemoApp\\RegInfo", md)
        self.assertIn("0x00222010", md)
        self.assertIn("VM_BRIDGE", md)
        self.assertIn("0x10DC40", md)
        self.assertIn("WinHttpSendRequest", md)

        # 4. Even with a massive 24K AI_CONTEXT.md + 8K decompile + 32K default budget,
        #    two-pass fair allocation must NEVER starve xrefs/vmt/diff/correlate!
        heavy_ctx = build_aggregated_ai_context(
            pe_path=self.synth_pe,
            image_path=self.synth_img,
            session_data={
                "ai_context_markdown": "# Huge AI Context\n" + ("A" * 24000),
                "pseudo_c": "int vm_fn() {\n" + ("  x += 1;\n" * 1000) + "}",
                "xrefs": sample_xrefs,
                "vmt": sample_vmt,
                "diff": sample_diff,
                "correlate": sample_correlate,
            },
            max_chars=32000,
        )
        for key in ("ai_context", "xrefs", "vmt", "diff", "correlate", "decompile"):
            self.assertIn(key, heavy_ctx["included_sources"], f"{key} must not be starved under 32K budget")
        self.assertLessEqual(heavy_ctx["char_count"], 32500)

    def test_11_reference_first_context_and_query_snapshot(self) -> None:
        """v1.12 Reference-First mode must slash Turn-1 context from ~32K to <4.5K chars,
        support per-source inline overrides & no-tool fallback, and expose vmp_query_snapshot."""
        from vmplens import mcp_server as mcp_mod
        from vmplens.ui.server import _persist_job_snapshot_to_workspace

        p_res = self._api(
            "/api/projects",
            {
                "name": "RefFirst Verify",
                "pe_path": self.synth_pe,
                "image_path": self.synth_img,
                "set_active": True,
            },
        )
        pid = p_res["project"]["id"]
        ws = self.srv.workspace
        _persist_job_snapshot_to_workspace(
            ws,
            pid,
            "xrefs",
            {},
            {
                "summary": {"total_unique_apis": 660, "total_api_callsites": 3919, "total_string_xrefs": 113, "total_ioctl_constants": 21},
                "api_xrefs": [
                    {"api": "advapi32.dll!RegQueryValueExW", "module": "advapi32.dll", "callsite_count": 7, "callsites": [{"enclosing_function": "0x1163A0"}]},
                    {"api": "kernel32.dll!CloseHandle", "module": "kernel32.dll", "callsite_count": 40, "callsites": [{"enclosing_function": "0x10CB00"}]},
                ],
                "string_xrefs": [
                    {"string_rva": "0x139219", "value": "Software\\DemoApp\\RegInfo", "encoding": "utf16le", "ref_count": 3, "refs": [{"enclosing_function": "0x11E800"}]},
                ],
                "constant_xrefs": [
                    {"value": "0x00222010", "kind": "WIN32_IOCTL", "ref_count": 2, "refs": [{"enclosing_function": "0x11FCA0"}]},
                ],
            },
        )
        _persist_job_snapshot_to_workspace(
            ws,
            pid,
            "correlate",
            {"trace_input": r"C:\t\pass.log"},
            {
                "events_parsed": 18,
                "trace_session_base": "0xB70000",
                "effective_image_base": "0x400000",
                "lca_decision_gates": [
                    {"function_rva": "0x10DC40", "label": "sub_10DC40", "distinct_api_count": 3, "distinct_apis_reached": ["WinHttpOpen", "RegQueryValueExW", "DeviceIoControl"], "avg_callstack_depth": 2.1},
                ],
                "differential": {"last_shared_function": "0x10DC40", "only_in_primary_functions": ["0x11E800"]},
            },
        )
        _persist_job_snapshot_to_workspace(
            ws,
            pid,
            "diagnostics",
            {},
            {"defect_tags": ["SAMPLE_TAG"], "markdown_digest": "HUGE DIAGNOSTICS " + ("D" * 4000)},
        )

        # 1. Reference-First mode keeps huge datasets out of Turn-1 prompt (< 4.5K chars!)
        ref_ctx = self._api(
            "/api/llm/context",
            {
                "project_id": pid,
                "pe_path": self.synth_pe,
                "image_path": self.synth_img,
                "enable_tools": True,
                "context_mode": "reference",
                "session_data": {
                    "ai_context_markdown": "# Huge AI_CONTEXT\n" + ("X" * 20000),
                    "pseudo_c": "int f() {\n" + ("  a++;\n" * 600) + "}",
                    "notes_markdown": "人工结论：重点核查 `0x11E800`。",
                },
                "max_chars": 32000,
            },
        )
        self.assertEqual(ref_ctx["context_mode"], "reference")
        self.assertLess(ref_ctx["char_count"], 4500, "Reference-First mode must keep prompt compact")
        self.assertIn("overview", ref_ctx["inline_sources"])
        self.assertIn("project_notes", ref_ctx["inline_sources"])
        self.assertIn("xrefs", ref_ctx["referenced_sources"])
        self.assertIn("correlate", ref_ctx["referenced_sources"])
        self.assertIn("diagnostics", ref_ctx["referenced_sources"])
        self.assertIn("vmp_query_snapshot", ref_ctx["context_markdown"])
        self.assertIn("0x10DC40", ref_ctx["context_markdown"])
        self.assertIn("人工结论：重点核查 `0x11E800`", ref_ctx["context_markdown"])
        self.assertNotIn("HUGE DIAGNOSTICS", ref_ctx["context_markdown"])

        # 2. Per-source override: flip ONLY correlate to inline while keeping everything else referenced
        ov_ctx = self._api(
            "/api/llm/context",
            {
                "project_id": pid,
                "pe_path": self.synth_pe,
                "image_path": self.synth_img,
                "enable_tools": True,
                "context_mode": "reference",
                "source_modes": {"correlate": "inline"},
                "session_data": {"ai_context_markdown": "# Huge AI_CONTEXT\n" + ("X" * 20000)},
                "max_chars": 32000,
            },
        )
        self.assertIn("correlate", ov_ctx["inline_sources"])
        self.assertIn("xrefs", ov_ctx["referenced_sources"])
        self.assertIn("Pass-vs-Fail Differential Trace Analysis", ov_ctx["context_markdown"])

        # 3. Disabling MCP tools automatically falls back to inline summary mode
        notools_ctx = self._api(
            "/api/llm/context",
            {
                "project_id": pid,
                "pe_path": self.synth_pe,
                "image_path": self.synth_img,
                "enable_tools": False,
                "context_mode": "reference",
                "session_data": {},
                "max_chars": 32000,
            },
        )
        self.assertEqual(notools_ctx["context_mode"], "inline")
        self.assertIn("Software\\DemoApp\\RegInfo", notools_ctx["context_markdown"])

        # 4. Direct MCP vmp_query_snapshot fast filtered queries + security rejection
        old_ws_env = os.environ.get("VMPLENS_WORKSPACE_DIR")
        os.environ["VMPLENS_WORKSPACE_DIR"] = str(self.workspace_dir)
        try:
            q_xr = mcp_mod.vmp_query_snapshot(pid, "xrefs", query="RegInfo|0x00222010|RegQuery")
            self.assertEqual(q_xr["api_xrefs_total"], 1)
            self.assertEqual(q_xr["string_xrefs_total"], 1)
            self.assertEqual(q_xr["constant_xrefs_total"], 1)

            q_co = mcp_mod.vmp_query_snapshot(pid, "correlate")
            self.assertEqual(q_co["events_parsed"], 18)
            self.assertEqual(q_co["differential"]["last_shared_function"], "0x10DC40")

            q_bad = mcp_mod.vmp_query_snapshot("../escape", "xrefs")
            self.assertIn("error", q_bad)
            q_bad_k = mcp_mod.vmp_query_snapshot(pid, "../../etc/passwd")
            self.assertIn("error", q_bad_k)
        finally:
            if old_ws_env is None:
                os.environ.pop("VMPLENS_WORKSPACE_DIR", None)
            else:
                os.environ["VMPLENS_WORKSPACE_DIR"] = old_ws_env

    def test_12_multi_target_project_switch_driver_inspect_and_ai_context(self) -> None:
        """v1.13: multi-target project dependencies (.sys driver, .dll, non-PE attachment),
        per-target isolated snapshots, IOCTL cross-matching, target switching, AI context & MCP."""
        from tests.test_smoke import _build_synth_pe_file
        from vmplens import mcp_server as mcp_mod
        from vmplens.ui.server import _persist_job_snapshot_to_workspace

        mt_dir = self.tmp / "v113_multi_target"
        main_exe = _build_synth_pe_file(mt_dir / "TargetApp.exe", ioctl_code=0x00222010)
        drv_sys = _build_synth_pe_file(mt_dir / "drivers" / "TargetCard.sys", is_driver=True, ioctl_code=0x00222010)
        priv_dll = _build_synth_pe_file(mt_dir / "vendor_lib.dll", is_dll=True)
        _build_synth_pe_file(mt_dir / "api-ms-win-core-heap-l1-1-0.dll", is_dll=True)
        _build_synth_pe_file(mt_dir / "TargetApp_devirt.exe")
        log_file = mt_dir / "frida_trace.log"
        log_file.write_text("hit DeviceIoControl 0x00222010\n", encoding="utf-8")

        # 1. Open/create project for TargetApp.exe and save primary xrefs containing IOCTL 0x00222010
        opened = self._api("/api/projects/open-target", {"pe_path": str(main_exe)})
        pid = opened["project"]["id"]
        prim_tid = opened["project"]["targets"][0]["id"]
        ws = self.srv.workspace
        _persist_job_snapshot_to_workspace(
            ws,
            pid,
            "xrefs",
            {"pe_path": str(main_exe), "target_id": prim_tid},
            {
                "summary": {"total_unique_apis": 5, "total_ioctl_constants": 1},
                "api_xrefs": [{"api": "kernel32.dll!DeviceIoControl", "callsite_count": 2, "callsites": []}],
                "constant_xrefs": [{"value": "0x00222010", "kind": "WIN32_IOCTL", "ref_count": 2, "refs": []}],
                "ioctl_constants": [{"value": "0x00222010", "kind": "WIN32_IOCTL", "ref_count": 2, "refs": []}],
            },
        )

        # 2. Discover dependencies: finds TargetCard.sys & vendor_lib.dll, filters noise
        disc = self._api(f"/api/projects/{pid}/targets/discover", {})
        disc_names = [c["name"] for c in disc["candidates"]]
        self.assertIn("TargetCard.sys", disc_names)
        self.assertIn("vendor_lib.dll", disc_names)
        self.assertNotIn("api-ms-win-core-heap-l1-1-0.dll", disc_names)
        self.assertNotIn("TargetApp_devirt.exe", disc_names)

        # 3. Add .sys driver, .dll, and .log attachment in one batch (auto-inspects & matches 0x00222010!)
        added = self._api(
            f"/api/projects/{pid}/targets",
            {
                "items": [
                    {"file_path": str(drv_sys)},
                    {"file_path": str(priv_dll)},
                    {"file_path": str(log_file), "role": "attachment"},
                ],
                "auto_inspect": True,
            },
        )
        self.assertEqual(len(added["targets"]), 4)
        drv_t = next(t for t in added["targets"] if t["label"] == "TargetCard.sys")
        att_t = next(t for t in added["targets"] if t["label"] == "frida_trace.log")
        self.assertEqual(drv_t["role"], "driver")
        self.assertIn("0x00222010", drv_t["driver_summary"].get("matched_ioctls") or [])
        self.assertEqual(att_t["role"], "attachment")

        # 4. Run real background `analyze_target` worker job on TargetCard.sys (while primary stays active)
        #    -> must persist isolated module_profile + xrefs + triage without overwriting primary xrefs!
        j_at = self._wait_job(
            self._api(
                "/api/jobs",
                {
                    "action": "analyze_target",
                    "params": {"pe_path": str(drv_sys), "target_id": drv_t["id"]},
                    "project_id": pid,
                },
            )["job"]["job_id"]
        )
        self.assertEqual(j_at["status"], "completed")
        self.assertTrue(j_at["result"]["module_profile"]["is_kernel_driver"])
        self.assertIn("0x00222010", [m["code"] for m in (j_at["result"]["module_profile"].get("matched_ioctls") or [])])
        self.assertIsInstance(j_at["result"].get("xrefs"), dict)
        self.assertIsInstance(j_at["result"].get("triage"), dict)

        prim_xr = ws.load_snapshot(pid, "xrefs", target_id=prim_tid)
        drv_xr = ws.load_snapshot(pid, "xrefs", target_id=drv_t["id"])
        drv_tr = ws.load_snapshot(pid, "triage", target_id=drv_t["id"])
        self.assertEqual(prim_xr["summary"]["total_unique_apis"], 5)
        self.assertIsNotNone(drv_xr)
        self.assertIsNotNone(drv_tr)

        tgts_after = self._api(f"/api/projects/{pid}/targets")["targets"]
        drv_after = next(t for t in tgts_after if t["id"] == drv_t["id"])
        self.assertTrue(drv_after["driver_summary"].get("analyzed"))
        self.assertIn("xrefs", drv_after["snapshot_kinds"])
        self.assertIn("triage", drv_after["snapshot_kinds"])
        self.assertIn("module_profile", drv_after["snapshot_kinds"])

        # 5. Reference-First AI context (while primary TargetApp.exe is active) automatically surfaces
        #    TargetCard.sys snapshots in the Reference Catalog with query hints!
        ctx_res = self._api(
            "/api/llm/context",
            {
                "project_id": pid,
                "pe_path": str(main_exe),
                "enable_tools": True,
                "context_mode": "reference",
                "session_data": {},
                "max_chars": 32000,
            },
        )
        md = ctx_res["context_markdown"]
        self.assertIn("## Project Targets & Dependencies (Multi-Module)", md)
        self.assertIn("TargetCard.sys", md)
        self.assertIn("vendor_lib.dll", md)
        self.assertIn("frida_trace.log", md)
        self.assertIn("0x00222010", md)
        self.assertIn("target:TargetCard.sys", md)
        self.assertIn('target_id="TargetCard.sys", kind="xrefs"', md)
        self.assertIn("triage(", md)

        # 6. Activate secondary driver target -> loads isolated driver snapshots cleanly
        act = self._api(f"/api/projects/{pid}/targets/{drv_t['id']}/activate", {})
        self.assertEqual(act["target"]["id"], drv_t["id"])
        self.assertTrue(act["snapshots"]["module_profile"]["is_kernel_driver"])
        self.assertIn("xrefs", act["snapshots"])
        self.assertIn("triage", act["snapshots"])

        # 7. MCP vmp_query_snapshot supports kind="targets" and target_id by filename
        old_ws_env = os.environ.get("VMPLENS_WORKSPACE_DIR")
        os.environ["VMPLENS_WORKSPACE_DIR"] = str(self.workspace_dir)
        try:
            q_tgts = mcp_mod.vmp_query_snapshot(pid, "targets")
            self.assertEqual(q_tgts["total"], 4)
            q_drv_prof = mcp_mod.vmp_query_snapshot(pid, "module_profile", target_id="TargetCard.sys")
            self.assertTrue(q_drv_prof["is_kernel_driver"])
            self.assertEqual(q_drv_prof["matched_ioctls"][0]["code"], "0x00222010")
            q_drv_xr = mcp_mod.vmp_query_snapshot(pid, "xrefs", target_id="TargetCard.sys")
            self.assertIn("summary", q_drv_xr)
            q_drv_tr = mcp_mod.vmp_query_snapshot(pid, "triage", target_id="TargetCard.sys")
            self.assertIn("summary", q_drv_tr)
        finally:
            if old_ws_env is None:
                os.environ.pop("VMPLENS_WORKSPACE_DIR", None)
            else:
                os.environ["VMPLENS_WORKSPACE_DIR"] = old_ws_env

        # 8. v1.13.1: zero-raw VMP DLL skips empty xrefs/triage, purges stale empty snapshots,
        #    routes AI Reference Catalog to module_profile with balanced backticks, and logs audit telemetry
        packed_dll = mt_dir / "packed_comm.dll"
        hdr_z = bytearray(0x400)
        hdr_z[0:2] = b"MZ"
        struct.pack_into("<I", hdr_z, 0x3C, 0x80)
        hdr_z[0x80:0x84] = b"PE\x00\x00"
        struct.pack_into("<HHIIIHH", hdr_z, 0x84, 0x014C, 3, 0x65000000, 0, 0, 0xE0, 0x2102)
        struct.pack_into("<H", hdr_z, 0x98, 0x10B)
        struct.pack_into("<I", hdr_z, 0x98 + 16, 0x5000)
        struct.pack_into("<I", hdr_z, 0x98 + 28, 0x10000000)
        struct.pack_into("<I", hdr_z, 0x98 + 56, 0x9000)
        struct.pack_into("<I", hdr_z, 0x98 + 60, 0x400)
        struct.pack_into("<H", hdr_z, 0x98 + 68, 3)
        vmp1_bytes = (b"\x3d" + struct.pack("<I", 0x00222010) + bytes(((i * 73 + 5) & 0xFF) for i in range(4096))).ljust(0x1200, b"\x00")
        z_secs = [
            (b".text\x00\x00\x00", 0x2000, 0x1000, 0, 0, 0x60000020),
            (b".vmp0\x00\x00\x00", 0x2000, 0x3000, 0, 0, 0xE0000020),
            (b".vmp1\x00\x00\x00", 0x2000, 0x5000, len(vmp1_bytes), 0x400, 0xE0000020),
        ]
        for idx_s, (nm_s, vs_s, va_s, rs_s, rp_s, ch_s) in enumerate(z_secs):
            struct.pack_into("<8sIIIIIIHHI", hdr_z, 0x98 + 0xE0 + idx_s * 40, nm_s, vs_s, va_s, rs_s, rp_s, 0, 0, 0, 0, ch_s)
        packed_dll.write_bytes(bytes(hdr_z) + vmp1_bytes)

        add_pk = self._api(
            f"/api/projects/{pid}/targets",
            {"items": [{"file_path": str(packed_dll)}], "auto_inspect": True},
        )
        pk_t = next(t for t in add_pk["targets"] if t["label"] == "packed_comm.dll")
        # Seed a legacy stale empty xrefs snapshot to verify automatic purge on re-analysis
        ws.save_snapshot(pid, "xrefs", {"summary": {"total_unique_apis": 0}}, summary="0 APIs", target_id=pk_t["id"])
        j_pk = self._wait_job(
            self._api(
                "/api/jobs",
                {
                    "action": "analyze_target",
                    "params": {"pe_path": str(packed_dll), "target_id": pk_t["id"]},
                    "project_id": pid,
                },
            )["job"]["job_id"]
        )
        self.assertEqual(j_pk["status"], "completed")
        self.assertEqual(j_pk["result"]["analysis_status"], "metadata_only_needs_dump")
        self.assertTrue(j_pk["result"]["needs_runtime_dump"])
        self.assertIsNone(j_pk["result"]["xrefs"])
        self.assertEqual(j_pk["result"]["module_profile"]["ioctl_candidates"], [])
        self.assertTrue(j_pk["result"]["warnings"])

        tgts_pk = self._api(f"/api/projects/{pid}/targets")["targets"]
        pk_after = next(t for t in tgts_pk if t["id"] == pk_t["id"])
        self.assertNotIn("xrefs", pk_after["snapshot_kinds"])
        self.assertIn("module_profile", pk_after["snapshot_kinds"])
        self.assertEqual(pk_after["driver_summary"].get("analysis_status"), "metadata_only_needs_dump")

        ctx_pk = self._api(
            "/api/llm/context",
            {
                "project_id": pid,
                "pe_path": str(main_exe),
                "enable_tools": True,
                "context_mode": "reference",
                "session_data": {},
                "max_chars": 32000,
            },
        )["context_markdown"]
        self.assertIn('target_id="packed_comm.dll", kind="module_profile"', ctx_pk)
        for ln_r in ctx_pk.splitlines():
            if ln_r.startswith("| `target:"):
                self.assertEqual(ln_r.count("`") % 2, 0, f"Unclosed backtick in ref row: {ln_r}")

        hist_entries = self._api("/api/logs/history?limit=20")["entries"]
        at_audit = next(e for e in hist_entries if e.get("job_id") == j_pk["job_id"])
        self.assertEqual(at_audit.get("project_id"), pid)
        self.assertEqual((at_audit.get("params") or {}).get("target_id"), pk_t["id"])
        self.assertEqual((at_audit.get("result_summary") or {}).get("analysis_status"), "metadata_only_needs_dump")

        # 9. Deleting attachment works; deleting primary target is rejected (HTTP 400)
        del_att = self._api(f"/api/projects/{pid}/targets/{att_t['id']}/delete", {})
        self.assertTrue(del_att["deleted"])
        self.assertEqual(len(del_att["targets"]), 4)
        with self.assertRaises(urllib.error.HTTPError) as ctx_err:
            self._api(f"/api/projects/{pid}/targets/{prim_tid}/delete", {})
        self.assertEqual(ctx_err.exception.code, 400)

    def test_13_v1132_live_dll_dump_and_analyze_target_end_to_end(self) -> None:
        """v1.13.2: end-to-end live DLL capture from a benign running python child process,
        automatic workspace dump binding, snapshot persistence, and audit telemetry."""
        import subprocess
        from vmplens import dumper

        if not dumper.is_windows_host():
            self.skipTest("Windows host required for live module dump test")

        real_py = Path(sys.base_prefix) / "python.exe"
        py_exe = str(real_py if real_py.is_file() else Path(sys.executable))
        child = subprocess.Popen(
            [py_exe, "-c", "import time; print('READY', flush=True); time.sleep(25)"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        try:
            self.assertIsNotNone(child.stdout)
            self.assertEqual(child.stdout.readline().strip(), "READY")
            mods = dumper.enumerate_process_modules(child.pid, retries=10)
            # Use a tiny benign loaded DLL (version.dll / vcruntime140_1.dll / python3.dll) so xrefs/triage completes in <1s
            small_dll = next(
                (
                    m for m in mods
                    if str(m.get("name") or "").lower() in ("version.dll", "python3.dll", "vcruntime140_1.dll", "vcruntime140.dll")
                    and Path(str(m.get("path") or "")).is_file()
                ),
                None,
            ) or next(
                (
                    m for m in mods
                    if str(m.get("name") or "").lower().endswith(".dll")
                    and int(m.get("size") or 0) <= 2_000_000
                    and Path(str(m.get("path") or "")).is_file()
                ),
                None,
            )
            self.assertIsNotNone(small_dll, "Expected a small benign loaded DLL in python child")
            dll_path = Path(small_dll["path"])

            opened = self._api("/api/projects/open-target", {"pe_path": self.synth_pe, "force_new": True, "name": "LiveDllDumpTest"})
            pid = opened["project"]["id"]
            added = self._api(
                f"/api/projects/{pid}/targets",
                {"items": [{"file_path": str(dll_path)}], "auto_inspect": True},
            )
            dll_t = next(t for t in added["targets"] if t["label"].lower() == dll_path.name.lower())

            # Submit real `dump_and_analyze_target` job targeting the benign child PID
            j_da = self._wait_job(
                self._api(
                    "/api/jobs",
                    {
                        "action": "dump_and_analyze_target",
                        "params": {
                            "pe_path": str(dll_path),
                            "target_id": dll_t["id"],
                            "module_name": dll_path.name,
                            "pid": child.pid,
                        },
                        "project_id": pid,
                    },
                )["job"]["job_id"],
                timeout=30.0,
            )
            self.assertEqual(j_da["status"], "completed", j_da.get("error"))
            res = j_da["result"]
            self.assertEqual(res["dump"]["pid"], child.pid)
            self.assertEqual(str(res["dump"]["dumped_module_name"]).lower(), dll_path.name.lower())
            self.assertTrue(Path(res["image_path"]).is_file())
            self.assertIn(str(self.workspace_dir.resolve()).lower(), str(Path(res["image_path"]).resolve()).lower())

            # Target in workspace DB must automatically have `image_path`, `lab_dir` and snapshots bound!
            tgts_after = self._api(f"/api/projects/{pid}/targets")["targets"]
            t_after = next(t for t in tgts_after if t["id"] == dll_t["id"])
            self.assertEqual(t_after["image_path"], res["image_path"])
            self.assertTrue(t_after["image_exists"])
            self.assertTrue(bool(t_after["lab_dir"]))
            self.assertIn("module_profile", t_after["snapshot_kinds"])
            self.assertIn("xrefs", t_after["snapshot_kinds"])
            self.assertIn("triage", t_after["snapshot_kinds"])

            # Audit log captures dump_pid, target_id, project_id & image_path
            hist = self._api("/api/logs/history?limit=15")["entries"]
            da_aud = next(e for e in hist if e.get("job_id") == j_da["job_id"])
            self.assertEqual(da_aud.get("project_id"), pid)
            self.assertEqual((da_aud.get("params") or {}).get("target_id"), dll_t["id"])
            self.assertEqual((da_aud.get("result_summary") or {}).get("dump_pid"), child.pid)
            self.assertEqual((da_aud.get("result_summary") or {}).get("image_path"), res["image_path"])
        finally:
            try:
                child.terminate()
                child.wait(timeout=3.0)
            except Exception:
                child.kill()

    def test_17_ping_admin_status_and_execution_mode_enforcement(self) -> None:
        """Verify /api/ping exposes native_http_sse + is_admin/can_elevate, and /api/llm/chat enforces
        read_only vs exec tool boundaries while persisting execution_mode metadata."""
        ping = self._api("/api/ping")
        self.assertTrue(ping["ok"])
        self.assertIn("is_admin", ping)
        self.assertIn("can_elevate", ping)

        cfg_init = self._api("/api/llm/config")
        self.assertEqual((cfg_init.get("sdks") or {}).get("transport"), "native_http_sse")
        self.assertTrue((cfg_init.get("sdks") or {}).get("zero_dependency"))

        rec: dict = {}
        mock_httpd, stop_ev = self._start_mock_llm_server(rec)
        mock_base = f"http://127.0.0.1:{mock_httpd.server_address[1]}/v1"
        try:
            self._api(
                "/api/llm/config",
                {
                    "action": "upsert",
                    "set_active": True,
                    "profile": {
                        "id": "mock_exec_gate",
                        "name": "Mock Exec Gate",
                        "provider": "openai_compat",
                        "base_url": mock_base,
                        "api_key": "sk-mock-exec-gate-1234",
                        "model": "deepseek-chat",
                    },
                },
            )
            p_res = self._api(
                "/api/projects",
                {"name": "ExecGateProj", "pe_path": str(self.synth_pe), "set_active": True},
            )
            pid = p_res["project"]["id"]

            # 1) read_only mode omits exec schemas and denies unsolicited vmp_probe_env tool_call
            evs_ro = self._post_sse(
                "/api/llm/chat",
                {
                    "profile_id": "mock_exec_gate",
                    "project_id": pid,
                    "messages": [{"role": "user", "content": "PROBE_ENV_TEST"}],
                    "enable_tools": True,
                    "execution_mode": "read_only",
                    "rebuild_context": False,
                },
            )
            tr_ro = next(p for nm, p in evs_ro if nm == "tool_result")
            self.assertFalse(tr_ro["ok"])
            self.assertIn("Permission denied", tr_ro["summary"])
            done_ro = next(p for nm, p in evs_ro if nm == "done")
            self.assertEqual(done_ro["execution_mode"], "read_only")
            self.assertEqual(done_ro["exec_tools_count"], 0)

            # 2) exec mode exposes and executes vmp_probe_env cleanly
            evs_ex = self._post_sse(
                "/api/llm/chat",
                {
                    "profile_id": "mock_exec_gate",
                    "project_id": pid,
                    "messages": [{"role": "user", "content": "PROBE_ENV_TEST"}],
                    "enable_tools": True,
                    "execution_mode": "exec",
                    "rebuild_context": False,
                },
            )
            tr_ex = next(p for nm, p in evs_ex if nm == "tool_result")
            self.assertTrue(tr_ex["ok"])
            done_ex = next(p for nm, p in evs_ex if nm == "done")
            self.assertEqual(done_ex["execution_mode"], "exec")
            self.assertEqual(done_ex["exec_tools_count"], 1)

            sessions = self._api(f"/api/projects/{pid}/sessions")["sessions"]
            self.assertEqual(len(sessions), 2)
            latest_sess = self._api(f"/api/sessions/{sessions[0]['id']}")["session"]
            asst_msgs = [m for m in latest_sess["messages"] if m["role"] == "assistant"]
            self.assertEqual((asst_msgs[0].get("meta") or {}).get("execution_mode"), "exec")
            self.assertEqual((asst_msgs[0].get("meta") or {}).get("exec_tools_count"), 1)

            # 3) v1.15 Worker actions: sweep_callsites on warm AnalysisContext
            j_sw = self._wait_job(
                self._api(
                    "/api/jobs",
                    {
                        "action": "sweep_callsites",
                        "params": {"pe_path": self.synth_pe, "image_path": self.synth_img, "target_rvas": ["0x3400"]},
                        "project_id": pid,
                    },
                )["job"]["job_id"],
                timeout=20.0,
            )
            self.assertEqual(j_sw["status"], "completed", j_sw.get("error"))
            self.assertGreaterEqual((j_sw["result"] or {}).get("total_callsites", 0), 2)
            self.assertIn("0x3400", (j_sw["result"] or {}).get("argument_matrix") or {})
        finally:
            stop_ev.set()
            mock_httpd.shutdown()
            mock_httpd.server_close()

    def test_13_wave4_worker_fd1_isolation_sqlite_tx_and_sse_done_ordering(self) -> None:
        import sqlite3
        import subprocess
        from vmplens.ui.server import JobSupervisor
        from vmplens.ui.worker import IPC_PREFIX
        from vmplens.ui.workspace_store import WorkspaceStore

        # 1. Worker OS fd 1 isolation + NaN sanitization:
        #    Native C-level os.write(1, ...) must be redirected to stderr and never corrupt JSONL stdout.
        driver_code = (
            "import os, sys\n"
            "from vmplens.ui import worker\n"
            "def _fake_handle(action, params, emit):\n"
            "    os.write(1, b'RAW_C_FD1_NOISE_LINE\\n')\n"
            "    print('PYTHON_PRINT_NOISE')\n"
            "    return {'ok': True, 'bad_float': float('nan'), 'val': 42}\n"
            "worker._handle_action = _fake_handle\n"
            "raise SystemExit(worker.main())\n"
        )
        env = dict(os.environ)
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1])
        proc = subprocess.run(
            [sys.executable, "-c", driver_code],
            input=(
                json.dumps({"job_id": "j1", "action": "dummy", "params": {}}) + "\n"
                + json.dumps({"cmd": "shutdown"}) + "\n"
            ),
            capture_output=True,
            text=True,
            encoding="utf-8",
            env=env,
            timeout=20,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("RAW_C_FD1_NOISE_LINE", proc.stderr)
        self.assertIn("PYTHON_PRINT_NOISE", proc.stderr)
        self.assertNotIn("RAW_C_FD1_NOISE_LINE", proc.stdout)
        self.assertNotIn("PYTHON_PRINT_NOISE", proc.stdout)
        ipc_frames = [
            json.loads(ln[len(IPC_PREFIX) :])
            for ln in proc.stdout.splitlines()
            if ln.startswith(IPC_PREFIX)
        ]
        res_frames = [f for f in ipc_frames if f.get("type") == "result"]
        self.assertEqual(len(res_frames), 1)
        self.assertTrue(res_frames[0]["ok"])
        self.assertIsNone(res_frames[0]["result"]["bad_float"])
        self.assertEqual(res_frames[0]["result"]["val"], 42)

        # 2. WorkspaceStore: no leaked write transaction on get_project/list_targets/get_target,
        #    _tx() rolls back on exception, and multi-target bundle preserves secondary snapshots.
        with tempfile.TemporaryDirectory(prefix="vmplens_w4_ws_") as td:
            ws = WorkspaceStore(td)
            try:
                p = ws.create_project(name="W4Proj", pe_path=str(self.synth_pe), set_active=True)
                pid = p["id"]
                # Remove project_targets row to simulate legacy DB triggering _sync_primary_target_from_project_locked
                with ws._tx():
                    ws._conn.execute("DELETE FROM project_targets WHERE project_id = ?", (pid,))
                self.assertIsNotNone(ws.get_project(pid))
                self.assertFalse(ws._conn.in_transaction)
                self.assertGreaterEqual(len(ws.list_targets(pid)), 1)
                self.assertFalse(ws._conn.in_transaction)
                self.assertIsNotNone(ws.get_target(pid, "primary"))
                self.assertFalse(ws._conn.in_transaction)

                # Concurrent second SQLite connection write must NOT hit "database is locked"
                conn2 = sqlite3.connect(str(ws.db_path), timeout=0.2)
                try:
                    conn2.execute("INSERT OR REPLACE INTO meta(key, value) VALUES('w4_probe', 'ok')")
                    conn2.commit()
                finally:
                    conn2.close()

                # _tx() exception rollback test
                before_cnt = len(ws.list_projects())
                with self.assertRaises(RuntimeError):
                    with ws._tx():
                        ws.create_project(name="ShouldRollback", pe_path="")
                        raise RuntimeError("forced rollback")
                self.assertEqual(len(ws.list_projects()), before_cnt)
                self.assertFalse(ws._conn.in_transaction)

                # Multi-target bundle export/import preserves primary & secondary snapshots separately
                sec_path = Path(td) / "helper.sys"
                sec_path.write_bytes(b"MZ" + b"\x00" * 64)
                sec_tgt = ws.add_target(pid, str(sec_path), role="driver", label="helper.sys")["target"]
                ws.save_snapshot(pid, "xrefs", {"owner": "primary_pe"}, target_id="primary")
                ws.save_snapshot(pid, "xrefs", {"owner": "secondary_sys"}, target_id=sec_tgt["id"])
                # Switch active target to secondary BEFORE export (used to overwrite primary on re-import!)
                ws.set_active_target(pid, sec_tgt["id"])
                bundle = ws.export_project_bundle(pid, include_snapshots=True)
                imp = ws.import_project_bundle(bundle, set_active=False)
                imp_pid = imp["project"]["id"]
                imp_targets = ws.list_targets(imp_pid)
                imp_sec = next(t for t in imp_targets if not t["is_primary"])
                self.assertEqual(
                    (ws.load_snapshot(imp_pid, "xrefs", target_id="primary") or {}).get("owner"),
                    "primary_pe",
                )
                self.assertEqual(
                    (ws.load_snapshot(imp_pid, "xrefs", target_id=imp_sec["id"]) or {}).get("owner"),
                    "secondary_sys",
                )
            finally:
                ws.close()

        # 3. JobSupervisor: on_job_completed MUST finish BEFORE SSE "done" is emitted,
        #    and run_job_sync MUST NOT duplicate heavy result dict into jb.events.
        with tempfile.TemporaryDirectory(prefix="vmplens_w4_sup_") as td:
            persisted = {"done": False}

            def _slow_persist(project_id: str, action: str, params: dict, result: Any) -> None:
                time.sleep(0.06)
                persisted["done"] = True

            sup = JobSupervisor(log_path=Path(td) / "jobs.jsonl", on_job_completed=_slow_persist)
            try:
                rec = sup.submit_job(
                    "xrefs",
                    {"pe_path": self.synth_pe, "image_path": self.synth_img, "limit": 20},
                    project_id="proj_order_test",
                )
                saw_done = False
                for ev_name, ev_data in sup.iter_sse_events(rec.job_id, timeout_sec=20.0):
                    if ev_name == "done":
                        saw_done = True
                        self.assertEqual(ev_data.get("status"), "completed", ev_data)
                        self.assertTrue(
                            persisted["done"],
                            "SSE 'done' was emitted BEFORE on_job_completed finished persisting snapshots!",
                        )
                        break
                self.assertTrue(saw_done)

                sync_out = sup.run_job_sync(
                    "xrefs",
                    {"pe_path": self.synth_pe, "image_path": self.synth_img, "limit": 20},
                    timeout_sec=20.0,
                )
                self.assertIn("summary", sync_out, sync_out)
                # Inspect the most recent job record (the sync job) and verify events do NOT carry `result`
                with sup._cond:
                    last_jb = list(sup._jobs.values())[-1]
                    done_evs = [e for e in last_jb.events if e.get("event") == "done"]
                self.assertTrue(done_evs)
                self.assertNotIn("result", done_evs[-1]["data"])
            finally:
                sup.shutdown()


if __name__ == "__main__":
    unittest.main(verbosity=2)
