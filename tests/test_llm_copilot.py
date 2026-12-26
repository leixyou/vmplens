"""End-to-end protocol, reasoning-signature, permission-boundary, and hard-cancel tests
for VMPLens zero-dependency Copilot (``llm_transport``, ``copilot_tools``, ``llm_client``)."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
from typing import Any, Callable
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from vmplens.ui.copilot_tools import CopilotToolDispatcher, get_tool_schemas  # noqa: E402
from vmplens.ui.llm_client import prepare_history_messages, run_chat_stream, test_connection  # noqa: E402
from vmplens.ui.llm_config import LlmProfile  # noqa: E402
from vmplens.ui.llm_transport import (  # noqa: E402
    _sanitize_gemini_schema,
    resolve_anthropic_url,
    resolve_gemini_url,
    resolve_openai_url,
)


class _MockSseServer:
    """Deterministic local HTTP/SSE server for testing all 3 LLM streaming protocols."""

    def __init__(self, handler_fn: Callable[[str, dict[str, str], dict[str, Any], BaseHTTPRequestHandler], None]) -> None:
        self.requests: list[dict[str, Any]] = []
        outer = self

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length).decode("utf-8", errors="replace")
                body = json.loads(raw) if raw else {}
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                outer.requests.append({"path": self.path, "headers": hdrs, "body": body})
                handler_fn(self.path, hdrs, body, self)

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self._httpd.daemon_threads = True
        self._thread = threading.Thread(target=self._httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self._thread.start()

    @property
    def port(self) -> int:
        return int(self._httpd.server_address[1])

    def close(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()


def _write_sse_frames(handler: BaseHTTPRequestHandler, frames: list[tuple[str | None, str | dict[str, Any]]]) -> None:
    chunks: list[bytes] = []
    for ev_name, data in frames:
        payload = data if isinstance(data, str) else json.dumps(data, ensure_ascii=False)
        block = (f"event: {ev_name}\n" if ev_name else "") + f"data: {payload}\n\n"
        chunks.append(block.encode("utf-8"))
    raw = b"".join(chunks)
    handler.send_response(200)
    handler.send_header("Content-Type", "text/event-stream; charset=utf-8")
    handler.send_header("Content-Length", str(len(raw)))
    handler.send_header("Connection", "close")
    handler.end_headers()
    handler.wfile.write(raw)
    handler.wfile.flush()


class TestUrlResolversAndSchemaSanitizer(unittest.TestCase):
    def test_url_resolvers_and_gemini_schema_sanitizer(self) -> None:
        self.assertEqual(resolve_openai_url("https://api.deepseek.com/v1"), "https://api.deepseek.com/v1/chat/completions")
        self.assertEqual(resolve_openai_url("http://127.0.0.1:11434"), "http://127.0.0.1:11434/v1/chat/completions")
        self.assertEqual(resolve_anthropic_url("https://api.anthropic.com"), "https://api.anthropic.com/v1/messages")
        self.assertEqual(resolve_anthropic_url("https://api.deepseek.com/anthropic"), "https://api.deepseek.com/anthropic/v1/messages")
        self.assertEqual(
            resolve_gemini_url("https://generativelanguage.googleapis.com/v1beta", "models/gemini-2.5-pro", stream=True),
            "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse",
        )
        cleaned = _sanitize_gemini_schema({
            "$schema": "http://json-schema.org/draft-07/schema#",
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "x": {"type": ["string", "null"], "default": "abc"},
            },
        })
        self.assertNotIn("additionalProperties", cleaned)
        self.assertNotIn("$schema", cleaned)
        self.assertEqual(cleaned["properties"]["x"], {"type": "string", "nullable": True})


class TestCopilotProtocolsAndSignatures(unittest.TestCase):
    def test_openai_compat_400_clamp_reasoning_content_and_utf8_tool_loop(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vmplens_cop_oai_") as td:
            td_p = Path(td)
            (td_p / "artifact_note.txt").write_text("ENTRY_RVA=0x1000\nMODE=HYBRID\n", encoding="utf-8")

            def _handle(path: str, hdrs: dict[str, str], body: dict[str, Any], h: BaseHTTPRequestHandler) -> None:
                # 1st attempt has out-of-range max_tokens=65536 -> trigger adaptive 8192 clamp retry
                if int(body.get("max_tokens") or 0) > 8192:
                    err_b = json.dumps({"error": {"message": "Invalid max_tokens value 65536; valid range [1, 8192]"}}).encode("utf-8")
                    h.send_response(400)
                    h.send_header("Content-Type", "application/json")
                    h.send_header("Content-Length", str(len(err_b)))
                    h.end_headers()
                    h.wfile.write(err_b)
                    return

                has_tool_reply = any(m.get("role") == "tool" for m in body.get("messages") or [])
                if not has_tool_reply:
                    _write_sse_frames(
                        h,
                        [
                            (None, {"choices": [{"delta": {"reasoning_content": "先读取本地分析摘要，"}, "finish_reason": None}]}),
                            (None, {"choices": [{"delta": {"reasoning_content": "核实入口 RVA。"}, "finish_reason": None}]}),
                            (
                                None,
                                {
                                    "choices": [
                                        {
                                            "delta": {
                                                "tool_calls": [
                                                    {
                                                        "index": 0,
                                                        "id": "call_oai_1",
                                                        "type": "function",
                                                        "function": {"name": "read_local_file", "arguments": '{"path": '},
                                                    }
                                                ]
                                            },
                                            "finish_reason": None,
                                        }
                                    ]
                                },
                            ),
                            (
                                None,
                                {
                                    "choices": [
                                        {
                                            "delta": {
                                                "tool_calls": [
                                                    {"index": 0, "function": {"arguments": '"artifact_note.txt"}'}}
                                                ]
                                            },
                                            "finish_reason": "tool_calls",
                                        }
                                    ],
                                    "usage": {"prompt_tokens": 100, "completion_tokens": 30},
                                },
                            ),
                            (None, "[DONE]"),
                        ],
                    )
                else:
                    _write_sse_frames(
                        h,
                        [
                            (None, {"choices": [{"delta": {"reasoning_content": "摘要确认 0x1000。"}, "finish_reason": None}]}),
                            (None, {"choices": [{"delta": {"content": "中文结论：入口位于 `0x1000`（HYBRID）。"}, "finish_reason": "stop"}], "usage": {"prompt_tokens": 140, "completion_tokens": 25}}),
                            (None, "[DONE]"),
                        ],
                    )

            srv = _MockSseServer(_handle)
            try:
                prof = LlmProfile(
                    id="oai_test",
                    name="DeepSeek Reasoner Mock",
                    provider="openai_compat",
                    base_url=f"http://127.0.0.1:{srv.port}/v1",
                    api_key="sk-oai-mock-1234",
                    model="deepseek-reasoner",
                    max_tokens=65536,
                    reasoning_effort="high",
                )
                events: list[tuple[str, dict[str, Any]]] = []
                history = [
                    {"role": "user", "content": "上一轮问题"},
                    {
                        "role": "assistant",
                        "content": "上一轮回答",
                        "thinking": "旧轮次思考不应作为 reasoning_content 原样回传",
                        "tools": [{"name": "vmp_triage", "arguments": {}, "ok": True, "summary": "top=5"}],
                    },
                    {"role": "user", "content": "请读取 artifact_note.txt 确认入口"},
                ]
                res = run_chat_stream(
                    profile=prof,
                    history_messages=history,
                    context_markdown="# Snapshots",
                    enable_tools=True,
                    execution_mode="read_only",
                    lab_dir=str(td_p),
                    cancel_event=threading.Event(),
                    emit=lambda ev, data: events.append((ev, data)),
                )
                self.assertTrue(res["ok"])
                self.assertEqual(res["rounds_used"], 2)
                self.assertEqual(res["tool_calls_count"], 1)
                self.assertEqual(res["usage"]["input_tokens"], 240)
                self.assertEqual(res["usage"]["output_tokens"], 55)

                # Request #0 got HTTP 400; Request #1 succeeded at max_tokens=8192; Request #2 is Round 2
                self.assertEqual(len(srv.requests), 3)
                self.assertEqual(srv.requests[1]["body"]["max_tokens"], 8192)
                r2_msgs = srv.requests[2]["body"]["messages"]

                # Prior historical assistant turn has tool digest in content, NO stale reasoning_content
                hist_asst = next(m for m in r2_msgs if m.get("role") == "assistant" and "上一轮回答" in (m.get("content") or ""))
                self.assertNotIn("reasoning_content", hist_asst)
                self.assertIn("vmp_triage", hist_asst["content"])

                # Intra-turn Round-1 assistant message MUST preserve reasoning_content before tool response!
                loop_asst = next(m for m in r2_msgs if m.get("role") == "assistant" and m.get("tool_calls"))
                self.assertEqual(loop_asst["reasoning_content"], "先读取本地分析摘要，核实入口 RVA。")
                tool_msg = next(m for m in r2_msgs if m.get("role") == "tool")
                self.assertIn("ENTRY_RVA=0x1000", tool_msg["content"])

                final_txt = "".join(d["text"] for nm, d in events if nm == "content_delta")
                self.assertIn("中文结论：入口位于 `0x1000`（HYBRID）。", final_txt)
            finally:
                srv.close()

    def test_anthropic_thinking_signature_and_redacted_thinking_preserved_on_round2(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vmplens_cop_anth_") as td:
            td_p = Path(td)
            (td_p / "note.txt").write_text("SIG_OK=1\n", encoding="utf-8")

            def _handle(path: str, hdrs: dict[str, str], body: dict[str, Any], h: BaseHTTPRequestHandler) -> None:
                msgs = body.get("messages") or []
                is_round2 = any(
                    isinstance(m.get("content"), list)
                    and any(b.get("type") == "tool_result" for b in m["content"] if isinstance(b, dict))
                    for m in msgs
                )
                if not is_round2:
                    _write_sse_frames(
                        h,
                        [
                            ("message_start", {"type": "message_start", "message": {"usage": {"input_tokens": 80}}}),
                            ("content_block_start", {"type": "content_block_start", "index": 0, "content_block": {"type": "thinking", "thinking": ""}}),
                            ("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": "核查签名回传"}}),
                            ("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": {"type": "signature_delta", "signature": "anth_sig_ed25519_xyz"}}),
                            ("content_block_start", {"type": "content_block_start", "index": 1, "content_block": {"type": "redacted_thinking", "data": "enc_blob_99"}}),
                            ("content_block_start", {"type": "content_block_start", "index": 2, "content_block": {"type": "tool_use", "id": "toolu_01", "name": "read_local_file", "input": {}}}),
                            ("content_block_delta", {"type": "content_block_delta", "index": 2, "delta": {"type": "input_json_delta", "partial_json": '{"path":"note.txt"}'}}),
                            ("message_delta", {"type": "message_delta", "delta": {"stop_reason": "tool_use"}, "usage": {"output_tokens": 22}}),
                        ],
                    )
                else:
                    _write_sse_frames(
                        h,
                        [
                            ("message_start", {"type": "message_start", "message": {"usage": {"input_tokens": 110}}}),
                            ("content_block_start", {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}),
                            ("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "Anthropic 签名闭环验证成功。"}}),
                            ("message_delta", {"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 14}}),
                        ],
                    )

            srv = _MockSseServer(_handle)
            try:
                prof = LlmProfile(
                    id="anth_test",
                    name="Claude Mock",
                    provider="anthropic",
                    base_url=f"http://127.0.0.1:{srv.port}/anthropic",
                    api_key="sk-ant-mock-9999",
                    model="claude-sonnet-4-20250514",
                    reasoning_effort="medium",
                )
                events: list[tuple[str, dict[str, Any]]] = []
                res = run_chat_stream(
                    profile=prof,
                    history_messages=[{"role": "user", "content": "读取 note.txt"}],
                    context_markdown="",
                    enable_tools=True,
                    execution_mode="read_only",
                    lab_dir=str(td_p),
                    cancel_event=threading.Event(),
                    emit=lambda ev, data: events.append((ev, data)),
                )
                self.assertTrue(res["ok"])
                self.assertEqual(srv.requests[0]["path"], "/anthropic/v1/messages")
                self.assertEqual(srv.requests[0]["headers"].get("x-api-key"), "sk-ant-mock-9999")

                r2_msgs = srv.requests[1]["body"]["messages"]
                asst_blocks = r2_msgs[1]["content"]
                self.assertEqual(asst_blocks[0], {"type": "thinking", "thinking": "核查签名回传", "signature": "anth_sig_ed25519_xyz"})
                self.assertEqual(asst_blocks[1], {"type": "redacted_thinking", "data": "enc_blob_99"})
                self.assertEqual(asst_blocks[2]["type"], "tool_use")
                self.assertEqual(r2_msgs[2]["content"][0]["type"], "tool_result")
                self.assertIn("SIG_OK=1", r2_msgs[2]["content"][0]["content"])
            finally:
                srv.close()

    def test_gemini_native_thought_signature_preserved_on_round2(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vmplens_cop_gem_") as td:
            td_p = Path(td)
            (td_p / "gem.txt").write_text("GEMINI_OK=42\n", encoding="utf-8")

            def _handle(path: str, hdrs: dict[str, str], body: dict[str, Any], h: BaseHTTPRequestHandler) -> None:
                contents = body.get("contents") or []
                has_fn_resp = any(
                    any("functionResponse" in p for p in (c.get("parts") or []) if isinstance(p, dict))
                    for c in contents
                )
                if not has_fn_resp:
                    _write_sse_frames(
                        h,
                        [
                            (
                                None,
                                {
                                    "candidates": [
                                        {
                                            "content": {
                                                "role": "model",
                                                "parts": [
                                                    {"text": "准备读取 gem.txt", "thought": True},
                                                    {
                                                        "functionCall": {"name": "read_local_file", "args": {"path": "gem.txt"}},
                                                        "thoughtSignature": "gemini_thought_sig_v1_777",
                                                    },
                                                ],
                                            },
                                            "finishReason": "STOP",
                                        }
                                    ],
                                    "usageMetadata": {"promptTokenCount": 50, "candidatesTokenCount": 15},
                                },
                            )
                        ],
                    )
                else:
                    _write_sse_frames(
                        h,
                        [
                            (
                                None,
                                {
                                    "candidates": [
                                        {
                                            "content": {"role": "model", "parts": [{"text": "Gemini 读取结果：42"}]},
                                            "finishReason": "STOP",
                                        }
                                    ],
                                    "usageMetadata": {"promptTokenCount": 70, "candidatesTokenCount": 10},
                                },
                            )
                        ],
                    )

            srv = _MockSseServer(_handle)
            try:
                prof = LlmProfile(
                    id="gem_test",
                    name="Gemini Mock",
                    provider="gemini_native",
                    base_url=f"http://127.0.0.1:{srv.port}/v1beta",
                    api_key="AIzaMockGeminiKey",
                    model="gemini-2.5-pro",
                )
                ping = test_connection(prof)
                self.assertTrue(ping["ok"])

                srv.requests.clear()
                res = run_chat_stream(
                    profile=prof,
                    history_messages=[{"role": "user", "content": "查看 gem.txt"}],
                    context_markdown="",
                    enable_tools=True,
                    execution_mode="read_only",
                    lab_dir=str(td_p),
                    cancel_event=threading.Event(),
                    emit=lambda _e, _d: None,
                )
                self.assertTrue(res["ok"])
                self.assertEqual(res["rounds_used"], 2)
                self.assertEqual(srv.requests[0]["headers"].get("x-goog-api-key"), "AIzaMockGeminiKey")

                r2_contents = srv.requests[1]["body"]["contents"]
                model_turn = r2_contents[1]
                self.assertEqual(model_turn["role"], "model")
                fc_part = next(p for p in model_turn["parts"] if "functionCall" in p)
                self.assertEqual(fc_part["thoughtSignature"], "gemini_thought_sig_v1_777")
            finally:
                srv.close()


class TestPermissionBoundariesMaxRoundsAndHardCancel(unittest.TestCase):
    def test_two_tier_permission_gating_and_read_local_file_sandbox(self) -> None:
        # 1. enable_tools=False -> zero schemas & rejected dispatch
        self.assertEqual(get_tool_schemas(enable_tools=False, execution_mode="exec"), [])
        d_off = CopilotToolDispatcher(enable_tools=False, execution_mode="exec")
        res_off, ok_off, _ = d_off.dispatch("vmp_probe_env", {})
        self.assertFalse(ok_off)
        self.assertIn("disabled", res_off["error"])

        # 2. read_only omits and hard-blocks exec tools
        ro_names = {s["name"] for s in get_tool_schemas(enable_tools=True, execution_mode="read_only", is_windows=True)}
        for exec_nm in ("vmp_probe_env", "vmp_build_native", "vmp_run_dynamic_probe", "ttd_record"):
            self.assertNotIn(exec_nm, ro_names)

        with tempfile.TemporaryDirectory(prefix="vmplens_sandbox_proj_") as proj_td, tempfile.TemporaryDirectory(
            prefix="vmplens_sandbox_outside_"
        ) as out_td:
            proj_p = Path(proj_td)
            outside_p = Path(out_td)
            secret_cfg = outside_p / "custom_llm_config.json"
            secret_cfg.write_text('{"api_key": "sk-top-secret"}', encoding="utf-8")
            outside_note = outside_p / "outside.txt"
            outside_note.write_text("outside", encoding="utf-8")
            fake_bin = proj_p / "sample.exe"
            fake_bin.write_bytes(b"MZ" + b"\x00" * 64)
            valid_c = proj_p / "decompiled.c"
            valid_c.write_text("int sub_1000(void) {\n    return 7;\n}\n", encoding="utf-8")

            d_ro = CopilotToolDispatcher(
                enable_tools=True,
                execution_mode="read_only",
                lab_dir=str(proj_p),
            )
            for exec_nm in ("vmp_probe_env", "vmp_build_native", "vmp_run_dynamic_probe", "ttd_record"):
                r_blk, ok_blk, _ = d_ro.dispatch(exec_nm, {})
                self.assertFalse(ok_blk)
                if sys.platform == "win32" or exec_nm != "ttd_record":
                    self.assertIn("Permission denied", r_blk["error"])

            # Sandbox blocks ~/.vmplens, VMPLENS_LLM_CONFIG, outside dirs, and binary files
            vmplens_home_cfg = Path.home() / ".vmplens" / "llm_config.json"
            r_home, ok_home, _ = d_ro.dispatch("read_local_file", {"path": str(vmplens_home_cfg)})
            self.assertFalse(ok_home)
            self.assertIn("prohibited", r_home["error"])

            with mock.patch.dict(os.environ, {"VMPLENS_LLM_CONFIG": str(secret_cfg)}, clear=False):
                r_cfg, ok_cfg, _ = d_ro.dispatch("read_local_file", {"path": str(secret_cfg)})
                self.assertFalse(ok_cfg)
                self.assertIn("prohibited", r_cfg["error"])

            r_out, ok_out, _ = d_ro.dispatch("read_local_file", {"path": str(outside_note)})
            self.assertFalse(ok_out)
            self.assertIn("outside", r_out["error"])

            r_bin, ok_bin, _ = d_ro.dispatch("read_local_file", {"path": str(fake_bin)})
            self.assertFalse(ok_bin)
            self.assertIn("binary", r_bin["error"])

            r_ok, ok_read, _ = d_ro.dispatch("read_local_file", {"path": "decompiled.c"})
            self.assertTrue(ok_read)
            self.assertIn("return 7;", r_ok["content"])

            # 3. exec mode unlocks vmp_probe_env and tracks exec_tools_count; read_only exposes v1.15 forensics tools
            ro_schemas = {s["name"] for s in get_tool_schemas(enable_tools=True, execution_mode="read_only")}
            self.assertIn("vmp_sweep_callsites", ro_schemas)
            self.assertIn("vmp_inspect_minidump", ro_schemas)
            self.assertNotIn("vmp_probe_env", ro_schemas)
            d_ex = CopilotToolDispatcher(enable_tools=True, execution_mode="exec", lab_dir=str(proj_p))
            r_env, ok_env, _ = d_ex.dispatch("vmp_probe_env", {"working_dir": str(proj_p)})
            self.assertTrue(ok_env)
            self.assertIn("is_admin", r_env)
            self.assertEqual(d_ex.exec_tools_count, 1)

    def test_max_agent_rounds_cap_and_sub_500ms_hard_socket_cancel(self) -> None:
        # 1. max_agent_rounds cap stops infinite tool loops cleanly
        def _loop_forever(_path: str, _hdrs: dict[str, str], _body: dict[str, Any], h: BaseHTTPRequestHandler) -> None:
            _write_sse_frames(
                h,
                [
                    (
                        None,
                        {
                            "choices": [
                                {
                                    "delta": {
                                        "tool_calls": [
                                            {
                                                "index": 0,
                                                "id": "call_loop",
                                                "type": "function",
                                                "function": {"name": "read_local_file", "arguments": '{"path":"missing.txt"}'},
                                            }
                                        ]
                                    },
                                    "finish_reason": "tool_calls",
                                }
                            ]
                        },
                    ),
                    (None, "[DONE]"),
                ],
            )

        srv_loop = _MockSseServer(_loop_forever)
        try:
            prof_loop = LlmProfile(
                id="loop_p",
                name="Loop",
                provider="openai_compat",
                base_url=f"http://127.0.0.1:{srv_loop.port}/v1",
                api_key="sk-loop",
                model="deepseek-chat",
            )
            res_cap = run_chat_stream(
                profile=prof_loop,
                history_messages=[{"role": "user", "content": "loop"}],
                context_markdown="",
                enable_tools=True,
                max_agent_rounds=2,
                cancel_event=threading.Event(),
                emit=lambda _e, _d: None,
            )
            self.assertTrue(res_cap["ok"])
            self.assertEqual(res_cap["rounds_used"], 2)
            self.assertEqual(res_cap["finish_reason"], "max_rounds_reached")
        finally:
            srv_loop.close()

        # 2. Hard socket cancellation (<0.5s) while upstream SSE stream is stalled
        stream_started = threading.Event()
        server_stop = threading.Event()

        def _stall_sse(_path: str, _hdrs: dict[str, str], _body: dict[str, Any], h: BaseHTTPRequestHandler) -> None:
            h.send_response(200)
            h.send_header("Content-Type", "text/event-stream")
            h.end_headers()
            first = json.dumps({"choices": [{"delta": {"content": "开始输出..."}, "finish_reason": None}]}).encode("utf-8")
            h.wfile.write(b"data: " + first + b"\n\n")
            h.wfile.flush()
            stream_started.set()
            server_stop.wait(timeout=8.0)

        srv_stall = _MockSseServer(_stall_sse)
        try:
            prof_stall = LlmProfile(
                id="stall_p",
                name="Stall",
                provider="openai_compat",
                base_url=f"http://127.0.0.1:{srv_stall.port}/v1",
                api_key="sk-stall",
                model="deepseek-chat",
            )
            cancel_ev = threading.Event()
            abort_hooks: list[Callable[[], None]] = []

            def _canceller() -> None:
                stream_started.wait(timeout=3.0)
                time.sleep(0.05)
                t_abort = time.perf_counter()
                cancel_ev.set()
                for hk in list(abort_hooks):
                    hk()
                self._abort_call_ms = (time.perf_counter() - t_abort) * 1000.0

            t = threading.Thread(target=_canceller, daemon=True)
            t.start()
            t0 = time.perf_counter()
            res_cancel = run_chat_stream(
                profile=prof_stall,
                history_messages=[{"role": "user", "content": "stall"}],
                context_markdown="",
                enable_tools=False,
                cancel_event=cancel_ev,
                abort_hooks=abort_hooks,
                emit=lambda _e, _d: None,
            )
            elapsed_after_start = time.perf_counter() - t0
            self.assertTrue(res_cancel["cancelled"])
            self.assertEqual(res_cancel["finish_reason"], "cancelled")
            self.assertLess(elapsed_after_start, 0.5, f"Hard socket cancel took {elapsed_after_start:.3f}s")
        finally:
            server_stop.set()
            srv_stall.close()

    def test_prepare_history_messages_ensures_leading_user_and_bounds_budget(self) -> None:
        msgs = [
            {"role": "assistant", "content": "孤立前导助手消息应被移除"},
            {"role": "user", "content": "X" * 500},
            {"role": "assistant", "content": "Y" * 500},
            {"role": "user", "content": "最新问题必须保留"},
        ]
        out = prepare_history_messages(msgs, max_chars=600)
        self.assertEqual(out[0]["role"], "user")
        self.assertEqual(out[-1]["content"], "最新问题必须保留")

    def test_wave4_gemini_schema_truncation_non_sse_error_and_safe_cancel(self) -> None:
        from vmplens.ui import copilot_tools, llm_transport

        # 1. Every single TOOL_SPEC (including exec + Windows TTD tools) passes Gemini schema validation:
        #    zero empty-properties `object` nodes and zero disallowed OpenAPI keywords.
        all_schemas = copilot_tools.get_tool_schemas(
            enable_tools=True, execution_mode="exec", is_windows=True
        )
        self.assertGreaterEqual(len(all_schemas), 15)

        def _assert_valid_gemini_schema(node: Any, path: str) -> None:
            if isinstance(node, dict):
                for bad_k in ("additionalProperties", "$schema", "default"):
                    self.assertNotIn(bad_k, node, f"Disallowed keyword {bad_k} at {path}")
                if node.get("type") == "object":
                    props = node.get("properties")
                    self.assertIsInstance(props, dict, f"object without properties at {path}")
                    self.assertGreater(len(props), 0, f"object with empty properties at {path}")
                for k, v in node.items():
                    _assert_valid_gemini_schema(v, f"{path}.{k}")
            elif isinstance(node, list):
                for idx, item in enumerate(node):
                    _assert_valid_gemini_schema(item, f"{path}[{idx}]")

        for sc in all_schemas:
            san = llm_transport._sanitize_gemini_schema(sc["parameters"])
            _assert_valid_gemini_schema(san, sc["name"])

        # 2. Gemini Round-2 giant raw_obj MUST be bounded to MAX_GEMINI_TOOL_RESPONSE_CHARS
        giant_raw = {"blob": "A" * 100_000}
        bounded = llm_transport._bound_gemini_tool_response(
            {"name": "vmp_triage", "raw_obj": giant_raw, "content": "B" * 50_000}
        )
        self.assertLessEqual(
            len(json.dumps(bounded, ensure_ascii=False)),
            llm_transport.MAX_GEMINI_TOOL_RESPONSE_CHARS + 128,
        )

        # 3. Non-SSE HTTP 200 application/json error body MUST raise LlmTransportError
        def _json_200_err(_path: str, _hdrs: dict[str, str], _body: dict[str, Any], h: BaseHTTPRequestHandler) -> None:
            payload = json.dumps({"error": {"code": "rate_limit", "message": "upstream quota exceeded"}}).encode("utf-8")
            h.send_response(200)
            h.send_header("Content-Type", "application/json")
            h.send_header("Content-Length", str(len(payload)))
            h.end_headers()
            h.wfile.write(payload)

        srv_err = _MockSseServer(_json_200_err)
        try:
            prof_err = LlmProfile(
                id="err200",
                name="Err200",
                provider="openai_compat",
                base_url=f"http://127.0.0.1:{srv_err.port}/v1",
                api_key="sk-test",
                model="deepseek-chat",
            )
            with self.assertRaises(llm_transport.LlmTransportError) as cm:
                llm_transport.stream_turn(
                    prof_err,
                    api_key="sk-test",
                    system_prompt="",
                    history_messages=[{"role": "user", "content": "hi"}],
                    loop_steps=[],
                    tool_schemas=[],
                    cancel_event=threading.Event(),
                )
            self.assertIn("quota exceeded", str(cm.exception))
        finally:
            srv_err.close()

        # 4. OpenAI streaming repeated full tool name across chunks must NOT double-concatenate
        def _repeat_name_sse(_path: str, _hdrs: dict[str, str], _body: dict[str, Any], h: BaseHTTPRequestHandler) -> None:
            h.send_response(200)
            h.send_header("Content-Type", "text/event-stream")
            h.end_headers()
            chunks = [
                {"choices": [{"delta": {"tool_calls": [{"index": 0, "id": "c1", "function": {"name": "vmp_triage", "arguments": "{\"top_k\":"}}]}, "finish_reason": None}]},
                {"choices": [{"delta": {"tool_calls": [{"index": 0, "function": {"name": "vmp_triage", "arguments": "5}"}}]}, "finish_reason": None}]},
                {"choices": [{"delta": {}, "finish_reason": "tool_calls"}]},
            ]
            for ch in chunks:
                h.wfile.write(b"data: " + json.dumps(ch).encode("utf-8") + b"\n\n")
            h.wfile.write(b"data: [DONE]\n\n")
            h.wfile.flush()

        srv_rep = _MockSseServer(_repeat_name_sse)
        try:
            prof_rep = LlmProfile(
                id="rep",
                name="Rep",
                provider="openai_compat",
                base_url=f"http://127.0.0.1:{srv_rep.port}/v1",
                api_key="sk-test",
                model="deepseek-chat",
            )
            turn = llm_transport.stream_turn(
                prof_rep,
                api_key="sk-test",
                system_prompt="",
                history_messages=[{"role": "user", "content": "hi"}],
                loop_steps=[],
                tool_schemas=[],
                cancel_event=threading.Event(),
            )
            self.assertEqual(len(turn.tool_calls), 1)
            self.assertEqual(turn.tool_calls[0].name, "vmp_triage")
            self.assertEqual(turn.tool_calls[0].arguments, {"top_k": 5})
        finally:
            srv_rep.close()

        # 5. _force_abort_http_response only calls shutdown(), never _real_close() or close()
        calls_seen: list[str] = []

        class _FakeSock:
            def shutdown(self, how: int) -> None:
                calls_seen.append(f"shutdown:{how}")

            def close(self) -> None:
                calls_seen.append("close")

            def _real_close(self) -> None:
                calls_seen.append("_real_close")

        class _FakeResp:
            def __init__(self) -> None:
                self._sock = _FakeSock()

        llm_transport._force_abort_http_response(_FakeResp())
        self.assertEqual(len(calls_seen), 1)
        self.assertTrue(calls_seen[0].startswith("shutdown:"))
        self.assertNotIn("close", calls_seen)
        self.assertNotIn("_real_close", calls_seen)


if __name__ == "__main__":
    unittest.main(verbosity=2)
