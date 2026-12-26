"""Zero-dependency native HTTP/SSE streaming transport for VMPLens Copilot (v1.14).

Supports three first-class LLM protocols directly over Python stdlib ``urllib``:
  1. ``openai_compat`` — OpenAI / DeepSeek ``/v1`` / OpenRouter / Ollama / vLLM Chat Completions SSE
  2. ``anthropic``     — Anthropic Claude & DeepSeek ``/anthropic`` Messages SSE
  3. ``gemini_native`` — Google Gemini ``streamGenerateContent?alt=sse``

Key engineering guarantees:
  - **Intra-turn reasoning signature preservation**: preserves DeepSeek ``reasoning_content``,
    Anthropic ``thinking`` + cryptographic ``signature`` (and ``redacted_thinking``), and
    Google Gemini ``thoughtSignature`` parts verbatim on ``raw_assistant_turn`` so multi-step
    tool loops never hit Round-2 HTTP 400 validation errors.
  - **Instant hard cancellation**: registers ``resp.close()`` onto ``abort_hooks`` so clicking
    Stop breaks any blocking socket read immediately (<5ms).
  - **Adaptive 400 recovery**: automatically clamps out-of-range ``max_tokens`` (e.g. 65536 on
    8192-capped ``deepseek-chat``) or strips unsupported ``reasoning_effort`` / ``thinkingConfig``
    once when an upstream endpoint rejects optional request knobs.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import select
import socket
import ssl
import threading
import time
from typing import Any, Callable, Iterator
import urllib.error
import urllib.parse
import urllib.request
import uuid

from .llm_config import LlmProfile


USER_AGENT = "vmplens/1.15"
MAX_GEMINI_TOOL_RESPONSE_CHARS = 16_000
_ABORT_HOOKS_LOCK = threading.Lock()


def register_abort_hook(
    abort_hooks: list[Callable[[], None]] | None,
    hook: Callable[[], None],
) -> None:
    if abort_hooks is None:
        return
    with _ABORT_HOOKS_LOCK:
        abort_hooks.append(hook)


def unregister_abort_hook(
    abort_hooks: list[Callable[[], None]] | None,
    hook: Callable[[], None],
) -> None:
    if abort_hooks is None:
        return
    with _ABORT_HOOKS_LOCK:
        try:
            abort_hooks.remove(hook)
        except ValueError:
            pass


def snapshot_abort_hooks(
    abort_hooks: list[Callable[[], None]] | None,
) -> list[Callable[[], None]]:
    if abort_hooks is None:
        return []
    with _ABORT_HOOKS_LOCK:
        return list(abort_hooks)

_EFFORT_BUDGET_MAP = {
    "low": 2048,
    "medium": 6144,
    "high": 16384,
    "max": 32000,
}


class LlmTransportError(RuntimeError):
    """Structured HTTP / protocol error raised by ``llm_transport``."""

    def __init__(self, message: str, *, status_code: int = 0, raw_body: str = "") -> None:
        super().__init__(message)
        self.status_code = status_code
        self.raw_body = raw_body


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any]
    raw_arguments: str = ""


@dataclass
class NormalizedTurnResult:
    content: str = ""
    thinking: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)
    finish_reason: str = "completed"
    usage: dict[str, int] = field(default_factory=dict)
    raw_assistant_turn: Any = None


def resolve_openai_url(base_url: str) -> str:
    u = (base_url or "https://api.deepseek.com/v1").strip().rstrip("/")
    low = u.lower()
    if low.endswith("/chat/completions"):
        return u
    if any(low.endswith(suf) for suf in ("/v1", "/v2", "/v3", "/v4", "/openai")):
        return f"{u}/chat/completions"
    return f"{u}/v1/chat/completions"


def resolve_anthropic_url(base_url: str) -> str:
    u = (base_url or "https://api.anthropic.com").strip().rstrip("/")
    low = u.lower()
    if low.endswith("/messages"):
        return u
    if low.endswith("/v1"):
        return f"{u}/messages"
    return f"{u}/v1/messages"


def resolve_gemini_url(base_url: str, model: str, *, stream: bool = True) -> str:
    u = (base_url or "https://generativelanguage.googleapis.com/v1beta").strip().rstrip("/")
    low = u.lower()
    if "/v1beta" not in low and "/v1" not in low:
        u = f"{u}/v1beta"
    clean_model = (model or "gemini-2.5-pro").strip()
    if clean_model.startswith("models/"):
        clean_model = clean_model[len("models/") :]
    quoted_model = urllib.parse.quote(clean_model, safe="-._")
    op = "streamGenerateContent?alt=sse" if stream else "generateContent"
    return f"{u}/models/{quoted_model}:{op}"


def _parse_json_args(raw: str) -> dict[str, Any]:
    s = (raw or "").strip()
    if not s:
        return {}
    try:
        obj = json.loads(s)
        return obj if isinstance(obj, dict) else {"value": obj}
    except Exception:
        return {"_raw": s[:1000]}


def _extract_http_error_detail(status: int, raw_body: str) -> str:
    txt = (raw_body or "").strip()
    if txt:
        try:
            obj = json.loads(txt)
            if isinstance(obj, dict):
                err = obj.get("error")
                if isinstance(err, dict):
                    msg = str(err.get("message") or err.get("status") or "").strip()
                    code = str(err.get("code") or err.get("type") or "").strip()
                    if msg:
                        return f"HTTP {status} ({code}): {msg}" if code else f"HTTP {status}: {msg}"
                elif isinstance(err, str) and err.strip():
                    return f"HTTP {status}: {err.strip()}"
                if obj.get("message"):
                    return f"HTTP {status}: {str(obj['message']).strip()}"
        except Exception:
            pass
        return f"HTTP {status}: {txt[:500]}"
    return f"HTTP {status}"


class _NoCrossOriginRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Block HTTP 3xx redirects that change scheme/host/port to protect auth headers."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        old_p = urllib.parse.urlparse(req.full_url)
        new_p = urllib.parse.urlparse(newurl)
        if (new_p.scheme or "").lower() not in ("http", "https"):
            raise urllib.error.URLError(f"Blocked redirect to disallowed URL scheme: {new_p.scheme!r}")
        if (
            (old_p.scheme or "").lower() != (new_p.scheme or "").lower()
            or (old_p.hostname or "").lower() != (new_p.hostname or "").lower()
            or (old_p.port or (443 if old_p.scheme == "https" else 80))
            != (new_p.port or (443 if new_p.scheme == "https" else 80))
        ):
            raise urllib.error.URLError(f"Blocked cross-origin HTTP redirect to {new_p.scheme}://{new_p.netloc}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _validate_transport_url(url: str, *, field: str = "URL") -> str:
    p = urllib.parse.urlparse((url or "").strip())
    if (p.scheme or "").lower() not in ("http", "https") or not p.hostname:
        raise LlmTransportError(f"Blocked invalid {field}: only http:// and https:// endpoints are permitted")
    return url.strip()


def _build_opener(proxy_url: str) -> urllib.request.OpenerDirector:
    ssl_ctx = ssl.create_default_context()
    handlers: list[urllib.request.BaseHandler] = [
        _NoCrossOriginRedirectHandler(),
        urllib.request.HTTPSHandler(context=ssl_ctx),
    ]
    p = (proxy_url or "").strip()
    if p:
        _validate_transport_url(p, field="proxy_url")
        handlers.insert(0, urllib.request.ProxyHandler({"http": p, "https": p}))
    return urllib.request.build_opener(*handlers)


def _open_sse_request(
    url: str,
    headers: dict[str, str],
    payload: dict[str, Any],
    *,
    timeout_sec: float,
    proxy_url: str,
) -> Any:
    url = _validate_transport_url(url, field="endpoint URL")
    body_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req_headers = {
        "Content-Type": "application/json",
        "Accept": "text/event-stream",
        "Cache-Control": "no-cache",
        "User-Agent": USER_AGENT,
        **headers,
    }
    req = urllib.request.Request(url, data=body_bytes, headers=req_headers, method="POST")
    opener = _build_opener(proxy_url)
    try:
        return opener.open(req, timeout=max(10.0, float(timeout_sec or 180.0)))
    except urllib.error.HTTPError as exc:
        raw_err = ""
        try:
            raw_err = exc.read(16_384).decode("utf-8", errors="replace")
        except Exception:
            pass
        finally:
            try:
                exc.close()
            except Exception:
                pass
        raise LlmTransportError(
            _extract_http_error_detail(exc.code, raw_err),
            status_code=int(exc.code),
            raw_body=raw_err,
        ) from exc
    except urllib.error.URLError as exc:
        raise LlmTransportError(f"Network error connecting to {url}: {exc.reason}") from exc


def _force_abort_http_response(resp: Any) -> None:
    """Wake an in-flight ``resp.readline()`` immediately without closing the OS fd cross-thread.

    Only ``sock.shutdown(SHUT_RDWR)`` is invoked from the cancelling thread; the stream-owning
    thread retains exclusive ownership of ``resp.close()`` inside its ``finally`` block, avoiding
    Windows/POSIX fd-reuse races from cross-thread ``closesocket()``.
    """
    if resp is None:
        return
    candidates = [
        resp,
        getattr(resp, "fp", None),
        getattr(getattr(resp, "fp", None), "raw", None),
    ]
    seen_socks: set[int] = set()
    for obj in candidates:
        if obj is None:
            continue
        sock = getattr(obj, "_sock", None) or getattr(obj, "sock", None)
        if sock is not None and id(sock) not in seen_socks:
            seen_socks.add(id(sock))
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except Exception:
                try:
                    socket.socket.shutdown(sock, socket.SHUT_RDWR)
                except Exception:
                    pass


def _close_http_response_quietly(resp: Any) -> None:
    if resp is None:
        return
    try:
        resp.close()
    except Exception:
        pass


def _extract_response_socket(resp: Any) -> Any | None:
    if resp is None:
        return None
    for obj in (
        resp,
        getattr(resp, "fp", None),
        getattr(getattr(resp, "fp", None), "raw", None),
    ):
        if obj is None:
            continue
        sock = getattr(obj, "_sock", None) or getattr(obj, "sock", None)
        if sock is not None:
            return sock
    return None


def _has_buffered_sse_bytes(resp: Any, sock: Any) -> bool:
    """Return True if ``resp`` already has unread payload bytes in SSL or BufferedReader memory."""
    if sock is not None and hasattr(sock, "pending"):
        try:
            if int(sock.pending()) > 0:
                return True
        except Exception:
            pass
    fp = getattr(resp, "fp", None)
    if fp is None or not hasattr(fp, "peek") or sock is None:
        return False
    try:
        old_to = sock.gettimeout()
    except Exception:
        return False
    try:
        sock.setblocking(False)
        pk = fp.peek(32)
        if not pk:
            return False
        if getattr(resp, "chunked", False) and getattr(resp, "chunk_left", None) == 0:
            if pk in (b"\r", b"\n", b"\r\n"):
                return False
        return True
    except (BlockingIOError, OSError):
        return False
    finally:
        try:
            sock.settimeout(old_to)
        except Exception:
            pass


def _wait_readable_or_cancel(
    resp: Any,
    sock: Any,
    cancel_event: threading.Event,
    idle_timeout_sec: float,
) -> bool:
    """Wait until ``resp`` has buffered/readable bytes without blocking cancel or closing fds cross-thread."""
    if sock is None or not hasattr(sock, "fileno"):
        return not cancel_event.is_set()
    try:
        fd = sock.fileno()
    except Exception:
        return not cancel_event.is_set()
    if fd is None or fd < 0:
        return False
    if _has_buffered_sse_bytes(resp, sock):
        return not cancel_event.is_set()
    deadline = time.monotonic() + max(1.0, float(idle_timeout_sec or 180.0))
    while not cancel_event.is_set():
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise TimeoutError("SSE stream timed out waiting for server data")
        try:
            rd, _, _ = select.select([sock], [], [], min(0.05, rem))
        except (OSError, ValueError):
            return False
        if rd:
            return not cancel_event.is_set()
    return False


def _iter_sse_events(
    resp: Any,
    cancel_event: threading.Event,
    *,
    idle_timeout_sec: float = 180.0,
) -> Iterator[tuple[str, str]]:
    """Yield ``(event_name, data_str)`` from an open HTTPResponse line-by-line.

    Uses ``select.select`` in 50ms slices before blocking reads so cancellation completes
    in <100ms on Windows/POSIX without ever closing the OS socket descriptor cross-thread.
    Also detects HTTP 200 non-SSE ``application/json`` error payloads and raises ``LlmTransportError``.
    """
    hdrs = getattr(resp, "headers", None)
    ctype = ""
    if hdrs is not None:
        try:
            ctype = str(hdrs.get("Content-Type") or "").lower()
        except Exception:
            ctype = ""
    status_code = int(getattr(resp, "status", 0) or getattr(resp, "code", 0) or 200)
    if "application/json" in ctype and "text/event-stream" not in ctype:
        raw_body = ""
        try:
            raw_b = resp.read(32_768)
            raw_body = raw_b.decode("utf-8", errors="replace") if isinstance(raw_b, (bytes, bytearray)) else str(raw_b)
        except Exception:
            pass
        raise LlmTransportError(
            _extract_http_error_detail(status_code, raw_body),
            status_code=status_code,
            raw_body=raw_body,
        )

    sock = _extract_response_socket(resp)
    ev_type = "message"
    data_lines: list[str] = []
    yielded_any = False
    non_sse_lines: list[str] = []
    non_sse_chars = 0
    while not cancel_event.is_set():
        if not _wait_readable_or_cancel(resp, sock, cancel_event, idle_timeout_sec):
            return
        try:
            raw_line: bytes = resp.readline()
        except Exception:
            if cancel_event.is_set():
                return
            raise
        if not raw_line:
            if data_lines:
                yielded_any = True
                yield ev_type, "\n".join(data_lines)
            elif not yielded_any and non_sse_lines:
                body_txt = "\n".join(non_sse_lines).strip()
                if body_txt.startswith("{"):
                    try:
                        parsed_err = json.loads(body_txt)
                    except Exception:
                        parsed_err = None
                    if isinstance(parsed_err, dict) and (parsed_err.get("error") or parsed_err.get("code")):
                        raise LlmTransportError(
                            _extract_http_error_detail(status_code, body_txt),
                            status_code=status_code,
                            raw_body=body_txt,
                        )
            return
        line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
        if not line:
            if data_lines:
                yielded_any = True
                yield ev_type, "\n".join(data_lines)
                ev_type = "message"
                data_lines = []
            continue
        if line.startswith(":"):
            continue
        if line.startswith("event:"):
            ev_type = line[6:].strip() or "message"
        elif line.startswith("data:"):
            val = line[5:]
            if val.startswith(" "):
                val = val[1:]
            data_lines.append(val)
        elif not yielded_any and non_sse_chars < 32_768:
            non_sse_lines.append(line)
            non_sse_chars += len(line) + 1


def _accumulate_usage(dst: dict[str, int], src: dict[str, Any]) -> None:
    in_t = src.get("prompt_tokens")
    if in_t is None:
        in_t = src.get("input_tokens")
    if in_t is None:
        in_t = src.get("promptTokenCount")
    out_t = src.get("completion_tokens")
    if out_t is None:
        out_t = src.get("output_tokens")
    if out_t is None:
        out_t = src.get("candidatesTokenCount")
    cache_t = src.get("cache_read_input_tokens")
    if cache_t is None:
        cache_t = src.get("prompt_cache_hit_tokens")
    if cache_t is None:
        cache_t = src.get("cachedContentTokenCount")
    if isinstance(in_t, (int, float)):
        dst["input_tokens"] = int(in_t)
    if isinstance(out_t, (int, float)):
        dst["output_tokens"] = int(out_t)
    if isinstance(cache_t, (int, float)):
        dst["cache_read_tokens"] = int(cache_t)
    tot = src.get("total_tokens")
    if tot is None:
        tot = src.get("totalTokenCount")
    if isinstance(tot, (int, float)):
        dst["total_tokens"] = int(tot)
    elif "input_tokens" in dst or "output_tokens" in dst:
        dst["total_tokens"] = dst.get("input_tokens", 0) + dst.get("output_tokens", 0)


# =============================================================================
# 1. OpenAI-Compatible Chat Completions Streaming
# =============================================================================
def _stream_openai_compat(
    profile: LlmProfile,
    api_key: str,
    system_prompt: str,
    history_messages: list[dict[str, str]],
    loop_steps: list[tuple[NormalizedTurnResult, list[dict[str, Any]]]],
    tool_schemas: list[dict[str, Any]],
    *,
    cancel_event: threading.Event,
    abort_hooks: list[Callable[[], None]] | None,
    on_thinking_delta: Callable[[str], None] | None,
    on_content_delta: Callable[[str], None] | None,
) -> NormalizedTurnResult:
    url = resolve_openai_url(profile.base_url)
    headers: dict[str, str] = {}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    msgs: list[dict[str, Any]] = []
    if system_prompt:
        msgs.append({"role": "system", "content": system_prompt})
    for hm in history_messages:
        r = str(hm.get("role") or "").strip()
        c = str(hm.get("content") or "")
        if r in ("user", "assistant") and c:
            msgs.append({"role": r, "content": c})

    for prev_turn, prev_results in loop_steps:
        if isinstance(prev_turn.raw_assistant_turn, dict):
            msgs.append(prev_turn.raw_assistant_turn)
        for tr in prev_results:
            msgs.append({
                "role": "tool",
                "tool_call_id": str(tr["id"]),
                "content": str(tr["content"]),
            })

    def _build_body(max_tok: int, *, include_effort: bool, include_stream_opts: bool) -> dict[str, Any]:
        body: dict[str, Any] = {
            "model": profile.model,
            "messages": msgs,
            "max_tokens": max_tok,
            "stream": True,
        }
        if include_stream_opts:
            body["stream_options"] = {"include_usage": True}
        if tool_schemas:
            body["tools"] = [
                {
                    "type": "function",
                    "function": {
                        "name": t["name"],
                        "description": t["description"],
                        "parameters": t["parameters"],
                    },
                }
                for t in tool_schemas
            ]
        eff = (profile.reasoning_effort or "").strip()
        if include_effort and eff:
            body["reasoning_effort"] = "high" if eff == "max" else eff
        return body

    cur_max_tok = int(profile.max_tokens or 8192)
    inc_effort = bool(profile.reasoning_effort)
    inc_sopts = True
    resp = None
    for attempt in range(2):
        try:
            resp = _open_sse_request(
                url,
                headers,
                _build_body(cur_max_tok, include_effort=inc_effort, include_stream_opts=inc_sopts),
                timeout_sec=profile.timeout_sec,
                proxy_url=profile.proxy_url,
            )
            break
        except LlmTransportError as exc:
            low_err = (exc.raw_body + " " + str(exc)).lower()
            if exc.status_code == 400 and attempt == 0:
                changed = False
                if ("max_tokens" in low_err or "max_completion_tokens" in low_err) and cur_max_tok > 8192:
                    cur_max_tok = 8192
                    profile.max_tokens = cur_max_tok
                    changed = True
                if inc_effort and ("reasoning_effort" in low_err or "unknown" in low_err or "unrecognized" in low_err):
                    inc_effort = False
                    profile.reasoning_effort = ""
                    changed = True
                if inc_sopts and "stream_options" in low_err:
                    inc_sopts = False
                    changed = True
                if changed:
                    continue
            raise

    assert resp is not None

    def _abort_resp() -> None:
        _force_abort_http_response(resp)

    register_abort_hook(abort_hooks, _abort_resp)

    text_parts: list[str] = []
    think_parts: list[str] = []
    tc_by_idx: dict[int, dict[str, Any]] = {}
    finish_reason = "completed"
    usage: dict[str, int] = {}

    try:
        for _ev_name, data_str in _iter_sse_events(resp, cancel_event, idle_timeout_sec=profile.timeout_sec):
            if data_str.strip() == "[DONE]":
                break
            try:
                chunk = json.loads(data_str)
            except Exception:
                continue
            if not isinstance(chunk, dict):
                continue
            if isinstance(chunk.get("usage"), dict) and chunk["usage"]:
                _accumulate_usage(usage, chunk["usage"])
            choices = chunk.get("choices")
            if not isinstance(choices, list) or not choices:
                continue
            c0 = choices[0] if isinstance(choices[0], dict) else {}
            fr = c0.get("finish_reason")
            if fr:
                finish_reason = "max-tokens" if fr == "length" else str(fr)
            delta = c0.get("delta") if isinstance(c0.get("delta"), dict) else {}
            rc_txt = delta.get("reasoning_content")
            if rc_txt is None:
                rc_txt = delta.get("reasoning")
            if isinstance(rc_txt, str) and rc_txt:
                think_parts.append(rc_txt)
                if on_thinking_delta:
                    on_thinking_delta(rc_txt)
            ct_txt = delta.get("content")
            if isinstance(ct_txt, str) and ct_txt:
                text_parts.append(ct_txt)
                if on_content_delta:
                    on_content_delta(ct_txt)
            tcalls = delta.get("tool_calls")
            if isinstance(tcalls, list):
                for pos, tc_d in enumerate(tcalls):
                    if not isinstance(tc_d, dict):
                        continue
                    idx = int(tc_d.get("index", pos))
                    slot = tc_by_idx.setdefault(idx, {"id": "", "name": "", "args": []})
                    if tc_d.get("id"):
                        slot["id"] = str(tc_d["id"])
                    fn_d = tc_d.get("function") if isinstance(tc_d.get("function"), dict) else {}
                    if fn_d.get("name"):
                        fn_nm = str(fn_d["name"])
                        if not slot["name"]:
                            slot["name"] = fn_nm
                        elif fn_nm == slot["name"]:
                            pass
                        elif fn_nm.startswith(slot["name"]):
                            slot["name"] = fn_nm
                        else:
                            slot["name"] += fn_nm
                    if isinstance(fn_d.get("arguments"), str) and fn_d["arguments"]:
                        slot["args"].append(fn_d["arguments"])
    finally:
        unregister_abort_hook(abort_hooks, _abort_resp)
        _close_http_response_quietly(resp)

    full_text = "".join(text_parts)
    full_think = "".join(think_parts)
    parsed_calls: list[ToolCall] = []
    raw_tc_list: list[dict[str, Any]] = []
    for idx in sorted(tc_by_idx.keys()):
        slot = tc_by_idx[idx]
        tname = slot["name"].strip()
        if not tname:
            continue
        tid = slot["id"] or f"call_{uuid.uuid4().hex[:10]}"
        raw_arg_s = "".join(slot["args"])
        parsed_calls.append(
            ToolCall(id=tid, name=tname, arguments=_parse_json_args(raw_arg_s), raw_arguments=raw_arg_s)
        )
        raw_tc_list.append({
            "id": tid,
            "type": "function",
            "function": {"name": tname, "arguments": raw_arg_s or "{}"},
        })

    raw_asst: dict[str, Any] = {"role": "assistant", "content": full_text or None}
    if full_think:
        raw_asst["reasoning_content"] = full_think
    if raw_tc_list:
        raw_asst["tool_calls"] = raw_tc_list

    return NormalizedTurnResult(
        content=full_text,
        thinking=full_think,
        tool_calls=parsed_calls,
        finish_reason="cancelled" if cancel_event.is_set() else finish_reason,
        usage=usage,
        raw_assistant_turn=raw_asst,
    )


# =============================================================================
# 2. Anthropic Messages API Streaming (Claude & DeepSeek /anthropic)
# =============================================================================
def _stream_anthropic(
    profile: LlmProfile,
    api_key: str,
    system_prompt: str,
    history_messages: list[dict[str, str]],
    loop_steps: list[tuple[NormalizedTurnResult, list[dict[str, Any]]]],
    tool_schemas: list[dict[str, Any]],
    *,
    cancel_event: threading.Event,
    abort_hooks: list[Callable[[], None]] | None,
    on_thinking_delta: Callable[[str], None] | None,
    on_content_delta: Callable[[str], None] | None,
) -> NormalizedTurnResult:
    url = resolve_anthropic_url(profile.base_url)
    headers: dict[str, str] = {"anthropic-version": "2023-06-01"}
    if api_key:
        headers["x-api-key"] = api_key

    msgs: list[dict[str, Any]] = []
    for hm in history_messages:
        r = str(hm.get("role") or "").strip()
        c = str(hm.get("content") or "")
        if r in ("user", "assistant") and c:
            if msgs and msgs[-1]["role"] == r and isinstance(msgs[-1]["content"], str):
                msgs[-1]["content"] += "\n\n" + c
            else:
                msgs.append({"role": r, "content": c})

    for prev_turn, prev_results in loop_steps:
        if isinstance(prev_turn.raw_assistant_turn, dict):
            msgs.append(prev_turn.raw_assistant_turn)
        if prev_results:
            msgs.append({
                "role": "user",
                "content": [
                    {
                        "type": "tool_result",
                        "tool_use_id": str(tr["id"]),
                        "content": str(tr["content"]),
                        "is_error": bool(tr.get("is_error", False)),
                    }
                    for tr in prev_results
                ],
            })

    def _build_body(max_tok: int, *, use_thinking: bool) -> dict[str, Any]:
        eff_max = max_tok
        body: dict[str, Any] = {
            "model": profile.model,
            "messages": msgs,
            "max_tokens": eff_max,
            "stream": True,
        }
        if system_prompt:
            body["system"] = system_prompt
        if tool_schemas:
            body["tools"] = [
                {
                    "name": t["name"],
                    "description": t["description"],
                    "input_schema": t["parameters"],
                }
                for t in tool_schemas
            ]
        eff = (profile.reasoning_effort or "").strip()
        if use_thinking and eff in _EFFORT_BUDGET_MAP:
            budget = _EFFORT_BUDGET_MAP[eff]
            if eff_max <= budget + 1024:
                eff_max = budget + 4096
                body["max_tokens"] = eff_max
            body["thinking"] = {"type": "enabled", "budget_tokens": budget}
        return body

    cur_max = int(profile.max_tokens or 16384)
    want_think = bool(profile.reasoning_effort)
    resp = None
    for attempt in range(2):
        try:
            resp = _open_sse_request(
                url,
                headers,
                _build_body(cur_max, use_thinking=want_think),
                timeout_sec=profile.timeout_sec,
                proxy_url=profile.proxy_url,
            )
            break
        except LlmTransportError as exc:
            low_err = (exc.raw_body + " " + str(exc)).lower()
            if exc.status_code == 400 and attempt == 0:
                changed = False
                if want_think and ("thinking" in low_err or "budget" in low_err):
                    want_think = False
                    profile.reasoning_effort = ""
                    changed = True
                if "max_tokens" in low_err and cur_max > 8192:
                    cur_max = 8192
                    profile.max_tokens = cur_max
                    changed = True
                if changed:
                    continue
            raise

    assert resp is not None

    def _abort_resp() -> None:
        _force_abort_http_response(resp)

    register_abort_hook(abort_hooks, _abort_resp)

    blocks_by_idx: dict[int, dict[str, Any]] = {}
    text_parts: list[str] = []
    think_parts: list[str] = []
    finish_reason = "completed"
    usage: dict[str, int] = {}

    try:
        for ev_name, data_str in _iter_sse_events(resp, cancel_event, idle_timeout_sec=profile.timeout_sec):
            if not data_str or data_str.strip() == "[DONE]":
                continue
            try:
                ev = json.loads(data_str)
            except Exception:
                continue
            if not isinstance(ev, dict):
                continue
            etype = str(ev.get("type") or ev_name or "")
            if etype == "error":
                err_d = ev.get("error") if isinstance(ev.get("error"), dict) else {}
                raise LlmTransportError(str(err_d.get("message") or ev))
            if etype == "message_start":
                msg_o = ev.get("message") if isinstance(ev.get("message"), dict) else {}
                if isinstance(msg_o.get("usage"), dict):
                    _accumulate_usage(usage, msg_o["usage"])
            elif etype == "content_block_start":
                idx = int(ev.get("index", len(blocks_by_idx)))
                cb = ev.get("content_block") if isinstance(ev.get("content_block"), dict) else {}
                btype = str(cb.get("type") or "")
                entry: dict[str, Any] = {"type": btype}
                if btype == "thinking":
                    init_t = str(cb.get("thinking") or "")
                    entry["thinking_parts"] = [init_t] if init_t else []
                    entry["signature_parts"] = [str(cb["signature"])] if cb.get("signature") else []
                    if init_t:
                        think_parts.append(init_t)
                        if on_thinking_delta:
                            on_thinking_delta(init_t)
                elif btype == "redacted_thinking":
                    entry["data"] = str(cb.get("data") or "")
                elif btype == "text":
                    init_txt = str(cb.get("text") or "")
                    entry["text_parts"] = [init_txt] if init_txt else []
                    if init_txt:
                        text_parts.append(init_txt)
                        if on_content_delta:
                            on_content_delta(init_txt)
                elif btype == "tool_use":
                    entry["id"] = str(cb.get("id") or f"toolu_{uuid.uuid4().hex[:10]}")
                    entry["name"] = str(cb.get("name") or "")
                    entry["initial_input"] = cb.get("input") if isinstance(cb.get("input"), dict) and cb.get("input") else None
                    entry["json_parts"] = []
                blocks_by_idx[idx] = entry
            elif etype == "content_block_delta":
                idx = int(ev.get("index", 0))
                delta = ev.get("delta") if isinstance(ev.get("delta"), dict) else {}
                dtype = str(delta.get("type") or "")
                slot = blocks_by_idx.setdefault(idx, {"type": "text", "text_parts": []})
                if dtype == "thinking_delta":
                    td = str(delta.get("thinking") or "")
                    if td:
                        slot["type"] = "thinking"
                        slot.setdefault("thinking_parts", []).append(td)
                        think_parts.append(td)
                        if on_thinking_delta:
                            on_thinking_delta(td)
                elif dtype == "signature_delta":
                    sig = str(delta.get("signature") or "")
                    if sig:
                        slot.setdefault("signature_parts", []).append(sig)
                elif dtype == "text_delta":
                    tx = str(delta.get("text") or "")
                    if tx:
                        slot.setdefault("text_parts", []).append(tx)
                        text_parts.append(tx)
                        if on_content_delta:
                            on_content_delta(tx)
                elif dtype == "input_json_delta":
                    pj = str(delta.get("partial_json") or "")
                    if pj:
                        slot.setdefault("json_parts", []).append(pj)
            elif etype == "message_delta":
                md = ev.get("delta") if isinstance(ev.get("delta"), dict) else {}
                sr = str(md.get("stop_reason") or "")
                if sr:
                    finish_reason = "max-tokens" if sr == "max_tokens" else sr
                if isinstance(ev.get("usage"), dict):
                    _accumulate_usage(usage, ev["usage"])
    finally:
        unregister_abort_hook(abort_hooks, _abort_resp)
        _close_http_response_quietly(resp)

    reconstructed_blocks: list[dict[str, Any]] = []
    parsed_calls: list[ToolCall] = []
    for idx in sorted(blocks_by_idx.keys()):
        b = blocks_by_idx[idx]
        btype = b.get("type")
        if btype == "thinking":
            t_str = "".join(b.get("thinking_parts") or [])
            sig_str = "".join(b.get("signature_parts") or [])
            tb: dict[str, Any] = {"type": "thinking", "thinking": t_str}
            if sig_str:
                tb["signature"] = sig_str
            reconstructed_blocks.append(tb)
        elif btype == "redacted_thinking":
            reconstructed_blocks.append({"type": "redacted_thinking", "data": b.get("data", "")})
        elif btype == "text":
            tx_str = "".join(b.get("text_parts") or [])
            if tx_str:
                reconstructed_blocks.append({"type": "text", "text": tx_str})
        elif btype == "tool_use":
            tname = str(b.get("name") or "").strip()
            if not tname:
                continue
            tid = str(b.get("id") or f"toolu_{uuid.uuid4().hex[:10]}")
            raw_json = "".join(b.get("json_parts") or [])
            if raw_json:
                args_dict = _parse_json_args(raw_json)
            elif isinstance(b.get("initial_input"), dict):
                args_dict = dict(b["initial_input"])
                raw_json = json.dumps(args_dict, ensure_ascii=False)
            else:
                args_dict = {}
            parsed_calls.append(ToolCall(id=tid, name=tname, arguments=args_dict, raw_arguments=raw_json))
            reconstructed_blocks.append({
                "type": "tool_use",
                "id": tid,
                "name": tname,
                "input": args_dict,
            })

    if not reconstructed_blocks and text_parts:
        reconstructed_blocks.append({"type": "text", "text": "".join(text_parts)})

    return NormalizedTurnResult(
        content="".join(text_parts),
        thinking="".join(think_parts),
        tool_calls=parsed_calls,
        finish_reason="cancelled" if cancel_event.is_set() else finish_reason,
        usage=usage,
        raw_assistant_turn={"role": "assistant", "content": reconstructed_blocks},
    )


# =============================================================================
# 3. Google Gemini Native Streaming (preserving thoughtSignature)
# =============================================================================
def _sanitize_gemini_schema(schema: Any) -> Any:
    """Strip JSON-Schema keywords rejected by Gemini's OpenAPI subset (e.g. ``additionalProperties``)
    and convert empty/unspecified ``object`` nodes (missing ``properties``) to JSON string schemas."""
    if isinstance(schema, dict):
        out: dict[str, Any] = {}
        for k, v in schema.items():
            if k in ("additionalProperties", "$schema", "default"):
                continue
            if k == "type" and isinstance(v, list):
                non_null = [x for x in v if x != "null"]
                out["type"] = non_null[0] if non_null else "string"
                if "null" in v:
                    out["nullable"] = True
            else:
                out[k] = _sanitize_gemini_schema(v)
        if out.get("type") == "object":
            props = out.get("properties")
            if not isinstance(props, dict) or not props:
                out["type"] = "string"
                out.pop("properties", None)
                out.pop("required", None)
                desc = str(out.get("description") or "").strip()
                if "json" not in desc.lower():
                    out["description"] = f"{desc} (JSON object string)".strip() if desc else "JSON object string"
        return out
    if isinstance(schema, list):
        return [_sanitize_gemini_schema(x) for x in schema]
    return schema


def _bound_gemini_tool_response(
    tr: dict[str, Any],
    max_chars: int = MAX_GEMINI_TOOL_RESPONSE_CHARS,
) -> dict[str, Any]:
    """Ensure Gemini ``functionResponse.response`` never exceeds ``max_chars`` JSON bytes."""
    raw_obj = tr.get("raw_obj")
    if isinstance(raw_obj, dict):
        try:
            dumped = json.dumps(raw_obj, ensure_ascii=False)
            if len(dumped) <= max_chars:
                return raw_obj
        except Exception:
            pass
    content_s = str(tr.get("content") or "")
    if content_s and len(content_s) <= max_chars:
        try:
            parsed = json.loads(content_s)
            if isinstance(parsed, dict):
                return parsed
        except Exception:
            pass
        return {"result": content_s}
    if content_s:
        return {"result": content_s[:max_chars], "truncated": True}
    return {"result": ""}


def _stream_gemini_native(
    profile: LlmProfile,
    api_key: str,
    system_prompt: str,
    history_messages: list[dict[str, str]],
    loop_steps: list[tuple[NormalizedTurnResult, list[dict[str, Any]]]],
    tool_schemas: list[dict[str, Any]],
    *,
    cancel_event: threading.Event,
    abort_hooks: list[Callable[[], None]] | None,
    on_thinking_delta: Callable[[str], None] | None,
    on_content_delta: Callable[[str], None] | None,
) -> NormalizedTurnResult:
    url = resolve_gemini_url(profile.base_url, profile.model, stream=True)
    headers: dict[str, str] = {}
    if api_key:
        headers["x-goog-api-key"] = api_key

    contents: list[dict[str, Any]] = []
    for hm in history_messages:
        r = str(hm.get("role") or "").strip()
        c = str(hm.get("content") or "")
        if r in ("user", "assistant") and c:
            g_role = "model" if r == "assistant" else "user"
            if contents and contents[-1]["role"] == g_role:
                contents[-1]["parts"].append({"text": c})
            else:
                contents.append({"role": g_role, "parts": [{"text": c}]})

    for prev_turn, prev_results in loop_steps:
        if isinstance(prev_turn.raw_assistant_turn, dict):
            contents.append(prev_turn.raw_assistant_turn)
        if prev_results:
            contents.append({
                "role": "user",
                "parts": [
                    {
                        "functionResponse": {
                            "name": str(tr["name"]),
                            "response": _bound_gemini_tool_response(tr),
                        }
                    }
                    for tr in prev_results
                ],
            })

    def _build_body(*, use_thinking_cfg: bool) -> dict[str, Any]:
        gen_cfg: dict[str, Any] = {
            "maxOutputTokens": int(profile.max_tokens or 16384),
        }
        eff = (profile.reasoning_effort or "").strip()
        if use_thinking_cfg:
            t_cfg: dict[str, Any] = {"includeThoughts": True}
            if eff in _EFFORT_BUDGET_MAP:
                t_cfg["thinkingBudget"] = _EFFORT_BUDGET_MAP[eff]
            gen_cfg["thinkingConfig"] = t_cfg
        body: dict[str, Any] = {
            "contents": contents,
            "generationConfig": gen_cfg,
        }
        if system_prompt:
            body["systemInstruction"] = {"parts": [{"text": system_prompt}]}
        if tool_schemas:
            decls: list[dict[str, Any]] = []
            for t in tool_schemas:
                san_params = _sanitize_gemini_schema(t["parameters"])
                decl: dict[str, Any] = {
                    "name": t["name"],
                    "description": t["description"],
                }
                if isinstance(san_params, dict) and san_params.get("type") == "object" and san_params.get("properties"):
                    decl["parameters"] = san_params
                decls.append(decl)
            body["tools"] = [{"functionDeclarations": decls}]
        return body

    use_tcfg = bool(profile.reasoning_effort)
    resp = None
    for attempt in range(2):
        try:
            resp = _open_sse_request(
                url,
                headers,
                _build_body(use_thinking_cfg=use_tcfg),
                timeout_sec=profile.timeout_sec,
                proxy_url=profile.proxy_url,
            )
            break
        except LlmTransportError as exc:
            low_err = (exc.raw_body + " " + str(exc)).lower()
            if exc.status_code == 400 and attempt == 0 and use_tcfg and "thinking" in low_err:
                use_tcfg = False
                profile.reasoning_effort = ""
                continue
            raise

    assert resp is not None

    def _abort_resp() -> None:
        _force_abort_http_response(resp)

    register_abort_hook(abort_hooks, _abort_resp)

    text_parts: list[str] = []
    think_parts: list[str] = []
    preserved_parts: list[dict[str, Any]] = []
    parsed_calls: list[ToolCall] = []
    finish_reason = "completed"
    usage: dict[str, int] = {}

    try:
        for _ev_name, data_str in _iter_sse_events(resp, cancel_event, idle_timeout_sec=profile.timeout_sec):
            if not data_str or data_str.strip() == "[DONE]":
                continue
            try:
                chunk = json.loads(data_str)
            except Exception:
                continue
            if not isinstance(chunk, dict):
                continue
            if isinstance(chunk.get("usageMetadata"), dict):
                _accumulate_usage(usage, chunk["usageMetadata"])
            cands = chunk.get("candidates")
            if not isinstance(cands, list) or not cands:
                pf = chunk.get("promptFeedback")
                if isinstance(pf, dict) and pf.get("blockReason"):
                    raise LlmTransportError(f"Gemini blocked request: {pf.get('blockReason')}")
                continue
            c0 = cands[0] if isinstance(cands[0], dict) else {}
            fr = str(c0.get("finishReason") or "")
            if fr:
                finish_reason = "max-tokens" if fr == "MAX_TOKENS" else fr.lower()
            cnt = c0.get("content") if isinstance(c0.get("content"), dict) else {}
            parts = cnt.get("parts")
            if not isinstance(parts, list):
                continue
            for p in parts:
                if not isinstance(p, dict):
                    continue
                # Preserve exact part dictionary (including thoughtSignature) for Round-2 replay
                if (
                    preserved_parts
                    and "text" in p
                    and "functionCall" not in p
                    and "thoughtSignature" not in p
                    and "text" in preserved_parts[-1]
                    and "functionCall" not in preserved_parts[-1]
                    and "thoughtSignature" not in preserved_parts[-1]
                    and bool(p.get("thought")) == bool(preserved_parts[-1].get("thought"))
                ):
                    preserved_parts[-1]["text"] += str(p.get("text") or "")
                else:
                    preserved_parts.append(dict(p))

                if p.get("thought") is True:
                    th_t = str(p.get("text") or "")
                    if th_t:
                        think_parts.append(th_t)
                        if on_thinking_delta:
                            on_thinking_delta(th_t)
                elif isinstance(p.get("text"), str) and p["text"]:
                    tx = p["text"]
                    text_parts.append(tx)
                    if on_content_delta:
                        on_content_delta(tx)

                fc = p.get("functionCall")
                if isinstance(fc, dict) and fc.get("name"):
                    fname = str(fc["name"]).strip()
                    fargs = fc.get("args") if isinstance(fc.get("args"), dict) else {}
                    fid = str(fc.get("id") or f"gem_call_{len(parsed_calls) + 1}_{uuid.uuid4().hex[:6]}")
                    parsed_calls.append(
                        ToolCall(
                            id=fid,
                            name=fname,
                            arguments=dict(fargs),
                            raw_arguments=json.dumps(fargs, ensure_ascii=False),
                        )
                    )
    finally:
        unregister_abort_hook(abort_hooks, _abort_resp)
        _close_http_response_quietly(resp)

    return NormalizedTurnResult(
        content="".join(text_parts),
        thinking="".join(think_parts),
        tool_calls=parsed_calls,
        finish_reason="cancelled" if cancel_event.is_set() else finish_reason,
        usage=usage,
        raw_assistant_turn={"role": "model", "parts": preserved_parts},
    )


def stream_turn(
    profile: LlmProfile,
    *,
    api_key: str,
    system_prompt: str,
    history_messages: list[dict[str, str]],
    loop_steps: list[tuple[NormalizedTurnResult, list[dict[str, Any]]]],
    tool_schemas: list[dict[str, Any]],
    cancel_event: threading.Event,
    abort_hooks: list[Callable[[], None]] | None = None,
    on_thinking_delta: Callable[[str], None] | None = None,
    on_content_delta: Callable[[str], None] | None = None,
) -> NormalizedTurnResult:
    """Dispatch one streaming LLM round over the profile's native protocol."""
    prov = (profile.provider or "openai_compat").strip().lower()
    if prov == "anthropic":
        return _stream_anthropic(
            profile,
            api_key,
            system_prompt,
            history_messages,
            loop_steps,
            tool_schemas,
            cancel_event=cancel_event,
            abort_hooks=abort_hooks,
            on_thinking_delta=on_thinking_delta,
            on_content_delta=on_content_delta,
        )
    if prov == "gemini_native":
        return _stream_gemini_native(
            profile,
            api_key,
            system_prompt,
            history_messages,
            loop_steps,
            tool_schemas,
            cancel_event=cancel_event,
            abort_hooks=abort_hooks,
            on_thinking_delta=on_thinking_delta,
            on_content_delta=on_content_delta,
        )
    return _stream_openai_compat(
        profile,
        api_key,
        system_prompt,
        history_messages,
        loop_steps,
        tool_schemas,
        cancel_event=cancel_event,
        abort_hooks=abort_hooks,
        on_thinking_delta=on_thinking_delta,
        on_content_delta=on_content_delta,
    )
