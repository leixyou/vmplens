"""Native zero-dependency LLM Copilot loop for VMPLens Workbench (v1.14).

Drives multi-round binary analysis directly over ``llm_transport`` (``openai_compat``,
``anthropic``, ``gemini_native``) and ``copilot_tools`` (sharing the warm
``WorkerSupervisor`` ``AnalysisContext`` cache and SQLite ``WorkspaceStore``).
"""

from __future__ import annotations

import os
from pathlib import Path
import re
import sys
import threading
import time
from typing import Any, Callable
import uuid

from .. import exec_tools
from .copilot_tools import (
    CopilotToolDispatcher,
    get_tool_schemas,
    normalize_execution_mode,
    serialize_tool_output,
    summarize_tool_result,
)
from .llm_config import LlmProfile, VALID_PROVIDERS, _is_loopback_base_url
from .llm_transport import LlmTransportError, NormalizedTurnResult, stream_turn


DEFAULT_MAX_ROUNDS = 20
MAX_HISTORY_CHARS = 48_000


def sdk_capabilities() -> dict[str, Any]:
    """Report native HTTP/SSE Copilot transport and optional host capabilities."""
    return {
        "transport": "native_http_sse",
        "protocols": sorted(VALID_PROVIDERS),
        "zero_dependency": True,
        "ttd_supported": sys.platform == "win32",
        "is_admin": exec_tools.is_admin(),
    }


def discover_companion_ttd_traces(
    pe_path: str | None,
    image_path: str | None,
    lab_dir: str | None,
    context_markdown: str = "",
    user_text: str = "",
) -> list[Path]:
    """Locate existing WinDbg TTD ``.run`` traces in target/lab directories or prompt references."""
    found: list[tuple[float, Path]] = []
    seen: set[str] = set()

    def _add_run(p: Path) -> None:
        try:
            if not p.is_file() or p.suffix.lower() != ".run":
                return
            rp = p.resolve()
            k = os.path.normcase(str(rp))
            if k in seen:
                return
            seen.add(k)
            found.append((rp.stat().st_mtime, rp))
        except OSError:
            pass

    scan_dirs: list[Path] = []
    for raw_d in (
        Path(lab_dir).expanduser() if lab_dir else None,
        Path(image_path).expanduser().parent if image_path else None,
        Path(image_path).expanduser().parent.parent
        if (image_path and Path(image_path).expanduser().parent.name.lower() == "dump")
        else None,
        Path(pe_path).expanduser().parent if pe_path else None,
    ):
        if raw_d and raw_d.is_dir():
            scan_dirs.append(raw_d)

    for d in scan_dirs:
        try:
            for child in d.iterdir():
                if child.suffix.lower() == ".run":
                    _add_run(child)
        except OSError:
            continue

    for m in re.finditer(r"`([^`\r\n]+?\.run)`", context_markdown or "", re.IGNORECASE):
        _add_run(Path(m.group(1).strip()))

    for m_u in re.finditer(r"([A-Za-z]:[\\/][^\s\"'`<>|]+?\.run|\b[\w.\-/\\]+?\.run)", user_text or "", re.IGNORECASE):
        cand_u = Path(m_u.group(1).strip())
        if not cand_u.is_absolute():
            for d in scan_dirs:
                _add_run(d / cand_u)
        else:
            _add_run(cand_u)

    found.sort(key=lambda item: item[0], reverse=True)
    return [p for _, p in found[:6]]


def build_copilot_system_prompt(
    *,
    context_markdown: str,
    pe_path: str | None,
    image_path: str | None,
    lab_dir: str | None,
    project_id: str | None,
    enable_tools: bool,
    execution_mode: str = "read_only",
    user_text: str = "",
) -> str:
    """Build a focused, protocol-neutral system prompt for the VMPLens Copilot."""
    eff_mode = normalize_execution_mode(execution_mode)
    sections: list[str] = [
        "你是 VMPLens 内置二进制逆向与程序分析助手。请严格基于实证（具体 RVA/VA、反编译伪 C、导入符号、字符串、交叉引用或 TTD 时间坐标 `Seq:Step`），使用精炼清晰的中文 Markdown 作答。"
    ]

    target_lines: list[str] = []
    if project_id:
        target_lines.append(f"- `project_id`: `{project_id}`")
    if pe_path:
        target_lines.append(f"- `pe_path`: `{pe_path}`")
    if image_path:
        target_lines.append(f"- `image_path`: `{image_path}`")
    if lab_dir:
        target_lines.append(f"- `lab_dir`: `{lab_dir}`")

    seen_dmp: set[str] = set()
    for d_cand in (
        Path(lab_dir).expanduser() if lab_dir else None,
        Path(image_path).expanduser().parent if image_path else None,
        Path(pe_path).expanduser().parent if pe_path else None,
    ):
        if not d_cand or not d_cand.is_dir():
            continue
        try:
            for child in d_cand.iterdir():
                if child.is_file() and child.suffix.lower() in (".dmp", ".mdmp"):
                    rp_d = child.resolve()
                    kd = os.path.normcase(str(rp_d))
                    if kd not in seen_dmp and len(seen_dmp) < 4:
                        seen_dmp.add(kd)
                        role_note = "（`vmp_decompile`/`vmp_emulate` 自动挂载，亦可用 `vmp_inspect_minidump` 秒级取证）" if child.name.lower() == "context.dmp" else "（可用 `vmp_inspect_minidump` 提取 `.ecxr` 异常现场/寄存器/候选 VIP）"
                        target_lines.append(f"- `minidump_path`: `{rp_d}`{role_note}")
        except OSError:
            continue

    ttd_traces = discover_companion_ttd_traces(pe_path, image_path, lab_dir, context_markdown, user_text)
    if ttd_traces:
        trace_desc = ", ".join(f"`{tp}` (indexed={tp.with_suffix('.idx').is_file()})" for tp in ttd_traces)
        target_lines.append(f"- `ttd_traces`: {trace_desc}")

    if target_lines:
        sections.append("【当前会话绑定目标（工具调用若省略路径将自动带入）】\n" + "\n".join(target_lines))

    if enable_tools:
        tool_rules = [
            "【分析工具使用准则】",
            "- 下方 `Available Analysis Artifacts & Snapshots` 列出的快照，请按需调用 `vmp_query_snapshot`（或 `read_local_file`）定向检索，无需一次性全量读取无关数据。",
            "- 遇到 `VM_ENTER` / `VM_BRIDGE` / `.vmp*` 虚拟化入口：优先调用 `vmp_decompile(at_rva=\"0x...\")` 获取 Unicorn+Z3 符号仿真与 6-Pass SSA 去混淆后的伪 C，不要未经反编译就直接猜测虚拟化逻辑。",
            "- 遇到内部协议分发器、日志/状态汇点或虚表槽调用：调用 `vmp_sweep_callsites` 一次性跨 `.text` 与 `.vmp*` 穷举全部调用点并提取命令码/实参矩阵；遇到 C++/MFC 程序可调用 `vmp_vmt_analyze` 对比基类/派生类虚表槽重写并提取 `AFX_MSGMAP`（`WM_COMMAND`/`BN_CLICKED`）控件事件路由；遇到 `.dmp` 崩溃或快照可调用 `vmp_inspect_minidump` 直接还原 `.ecxr` 异常与候选 `VIP`。",
            "- 若存在 `.run` TTD 时间旅行录像或伴随 `.sys` 驱动：可先用 `ttd_audit_hardware` 识别 MMIO 与防蓝屏红线（`do_not_bare_probe=True` 严禁裸调），再用 `ttd_query_and_context` 定位汇点、`ttd_backward_slice`（已内置算术污点穿透与常量赋值控制依赖转折）反向追踪报错码/门禁源头；若有两条对比录像（如 Fail vs Pass），优先调用 `ttd_diff_traces` 自动定位第一分叉点与活跃指针内存逐字节差分；如需将真实 VMP/原生 TTD 执行片段直接压缩为去混淆伪 C（绕开 Unicorn 外部依赖模拟限制），调用 `ttd_lift_to_pseudo_c`。",
        ]
        if eff_mode == "exec":
            env_sum = exec_tools.format_compact_env_summary()
            tool_rules.append(
                "- **当前模式：`exec`（分析 + 本地验证）**：已额外开放 `vmp_probe_env`、`vmp_build_native`（支持 `inline_sources` 一步写入 `.vmplens_probes/` 并编译 x86/x64 DLL/EXE）、`vmp_run_dynamic_probe`（支持 `inline_script`、Win32 Job Object 超时自动清理与弹窗文本抓取）及 `ttd_record`。"
            )
            if env_sum:
                tool_rules.append("【本机工具链摘要】\n" + env_sum)
        else:
            tool_rules.append(
                "- **当前模式：`read_only`（只读分析）**：仅开放只读静态/反编译/快照/TTD查询工具，不执行本机编译或进程启动。如需给出动态验证方案，请提供清晰可复现的脚本或提示用户切换至 `⚡ 分析 + 本地验证` 模式。"
            )
        sections.append("\n".join(tool_rules))
    else:
        sections.append("【当前模式：纯上下文问答】未启用工具调用，请仅依据下方已汇总的分析情报回答。")

    ctx = (context_markdown or "").strip()
    if ctx:
        sections.append("【VMPLens 预提取分析情报】\n" + ctx)

    return "\n\n".join(sections)


def _format_prior_tool_digest(tools_list: Any) -> str:
    if not isinstance(tools_list, list) or not tools_list:
        return ""
    items: list[str] = []
    for t in tools_list[:8]:
        if not isinstance(t, dict) or not t.get("name"):
            continue
        nm = str(t["name"])
        args = t.get("arguments") if isinstance(t.get("arguments"), dict) else {}
        key_arg = args.get("at_rva") or args.get("kind") or args.get("query") or args.get("path") or ""
        arg_tag = f"({key_arg})" if key_arg else ""
        st = "ok" if t.get("ok", True) else "err"
        summ = str(t.get("summary") or "")[:60]
        items.append(f"{nm}{arg_tag}->{st}" + (f":{summ}" if summ else ""))
    if not items:
        return ""
    more = f" (+{len(tools_list) - len(items)} more)" if len(tools_list) > len(items) else ""
    return f"\n\n[本轮已调工具记录: {'; '.join(items)}{more}]"


def prepare_history_messages(
    raw_messages: list[dict[str, Any]],
    *,
    max_chars: int = MAX_HISTORY_CHARS,
) -> list[dict[str, str]]:
    """Normalize conversation history into protocol-neutral ``user``/``assistant`` text turns,
    preserving compact digests of prior tool calls while bounding total history size."""
    cleaned: list[dict[str, str]] = []
    for m in raw_messages or []:
        if not isinstance(m, dict):
            continue
        role = str(m.get("role") or "").strip().lower()
        if role not in ("user", "assistant"):
            continue
        if role == "assistant" and m.get("error") and not m.get("content"):
            continue
        content = str(m.get("content") or "").strip()
        if role == "assistant":
            digest = _format_prior_tool_digest(m.get("tools"))
            if digest:
                content = (content + digest).strip()
        if not content:
            continue
        cleaned.append({"role": role, "content": content})

    if not cleaned:
        return []

    # Always keep the latest user message intact; trim oldest turns in pairs if over max_chars
    latest = cleaned[-1]
    prior = cleaned[:-1]
    kept_rev: list[dict[str, str]] = []
    used = len(latest["content"])
    for msg in reversed(prior):
        c_len = len(msg["content"])
        if used + c_len > max_chars and kept_rev:
            break
        kept_rev.append(msg)
        used += c_len
    kept = list(reversed(kept_rev))
    # Ensure history starts with a user message for strict alternating APIs (Anthropic/Gemini)
    while kept and kept[0]["role"] != "user":
        kept.pop(0)
    kept.append(latest)
    return kept


def _merge_usage_totals(acc: dict[str, int], step_usage: dict[str, int]) -> dict[str, int]:
    out = dict(acc)
    for k in ("input_tokens", "output_tokens", "cache_read_tokens", "total_tokens"):
        if k in step_usage:
            out[k] = out.get(k, 0) + int(step_usage[k])
    if ("input_tokens" in out or "output_tokens" in out) and "total_tokens" not in step_usage:
        out["total_tokens"] = out.get("input_tokens", 0) + out.get("output_tokens", 0)
    return out


def test_connection(
    profile: LlmProfile,
    *,
    _stream_fn: Callable[..., NormalizedTurnResult] | None = None,
) -> dict[str, Any]:
    """Verify direct HTTP/SSE connectivity and authentication against ``profile``."""
    t0 = time.perf_counter()
    api_key, key_src = profile.resolve_api_key()
    if not api_key and not _is_loopback_base_url(profile.base_url):
        return {
            "ok": False,
            "error": f"未配置 API Key（请填写密钥或设置环境变量 {profile.api_key_env or 'DEEPSEEK_API_KEY'}）",
            "provider": profile.provider,
            "model": profile.model,
            "sdk_backend": f"native_http ({profile.provider})",
            "key_source": key_src,
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 1),
        }

    probe_prof = LlmProfile(
        id=profile.id,
        name=profile.name,
        provider=profile.provider,
        base_url=profile.base_url,
        api_key=profile.api_key,
        api_key_env=profile.api_key_env,
        model=profile.model,
        max_tokens=min(256, max(64, profile.max_tokens)),
        timeout_sec=min(45, max(15, profile.timeout_sec)),
        proxy_url=profile.proxy_url,
        reasoning_effort="",
    )
    fn = _stream_fn or stream_turn
    try:
        res = fn(
            probe_prof,
            api_key=api_key,
            system_prompt="Reply briefly.",
            history_messages=[{"role": "user", "content": "Reply with OK in one word."}],
            loop_steps=[],
            tool_schemas=[],
            cancel_event=threading.Event(),
        )
        preview = (res.content or res.thinking or "").strip()[:120] or "(connected)"
        return {
            "ok": True,
            "provider": profile.provider,
            "model": profile.model,
            "key_source": key_src,
            "sdk_backend": f"native_http ({profile.provider})",
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 1),
            "reply_preview": preview,
        }
    except Exception as exc:
        return {
            "ok": False,
            "error": str(exc),
            "provider": profile.provider,
            "model": profile.model,
            "key_source": key_src,
            "sdk_backend": f"native_http ({profile.provider})",
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 1),
        }


test_connection.__test__ = False  # type: ignore[attr-defined]


def run_chat_stream(
    *,
    profile: LlmProfile,
    history_messages: list[dict[str, Any]],
    context_markdown: str,
    enable_tools: bool,
    supervisor: Any = None,
    workspace: Any = None,
    project_id: str | None = None,
    pe_path: str | None = None,
    image_path: str | None = None,
    lab_dir: str | None = None,
    explicit_out_dir: str | None = None,
    cancel_event: threading.Event,
    emit: Callable[[str, dict[str, Any]], None],
    max_agent_rounds: int = DEFAULT_MAX_ROUNDS,
    session_id: str | None = None,
    execution_mode: str = "read_only",
    abort_hooks: list[Callable[[], None]] | None = None,
    _stream_fn: Callable[..., NormalizedTurnResult] | None = None,
) -> dict[str, Any]:
    """Stream one multi-round VMPLens Copilot turn directly over native HTTP/SSE."""
    _ = session_id
    t0 = time.perf_counter()
    eff_mode = normalize_execution_mode(execution_mode)
    max_rounds = max(1, min(40, int(max_agent_rounds or DEFAULT_MAX_ROUNDS)))
    api_key, key_src = profile.resolve_api_key()
    sdk_backend = f"native_http ({profile.provider})"

    if not api_key and not _is_loopback_base_url(profile.base_url):
        err = f"未配置 API Key（请在「⚙️ 模型配置」填写密钥或设置环境变量 {profile.api_key_env or 'DEEPSEEK_API_KEY'}）"
        emit("error", {"error": err})
        return {"ok": False, "error": err, "sdk_backend": sdk_backend, "key_source": key_src}

    norm_history = prepare_history_messages(history_messages)
    if not norm_history or norm_history[-1]["role"] != "user":
        err = "Empty user message"
        emit("error", {"error": err})
        return {"ok": False, "error": err, "sdk_backend": sdk_backend, "key_source": key_src}

    sys_prompt = build_copilot_system_prompt(
        context_markdown=context_markdown,
        pe_path=pe_path,
        image_path=image_path,
        lab_dir=lab_dir,
        project_id=project_id,
        enable_tools=enable_tools,
        execution_mode=eff_mode,
        user_text=norm_history[-1]["content"],
    )
    schemas = get_tool_schemas(enable_tools=enable_tools, execution_mode=eff_mode)
    dispatcher = CopilotToolDispatcher(
        enable_tools=enable_tools,
        execution_mode=eff_mode,
        pe_path=pe_path,
        image_path=image_path,
        lab_dir=lab_dir,
        explicit_out_dir=explicit_out_dir,
        project_id=project_id,
        workspace=workspace,
        supervisor=supervisor,
        cancel_event=cancel_event,
        abort_hooks=abort_hooks,
    )

    fn = _stream_fn or stream_turn
    loop_steps: list[tuple[NormalizedTurnResult, list[dict[str, Any]]]] = []
    usage_totals: dict[str, int] = {}
    tools_used: dict[str, int] = {}
    tool_calls_count = 0
    rounds_used = 0
    finish_reason = "completed"

    try:
        for round_idx in range(1, max_rounds + 1):
            if cancel_event.is_set():
                finish_reason = "cancelled"
                break

            rounds_used = round_idx
            emit(
                "round_start",
                {
                    "round": round_idx,
                    "max_rounds": max_rounds,
                    "tool_calls_so_far": tool_calls_count,
                },
            )

            if round_idx > 1:
                # Visually separate multi-round reasoning blocks
                pass

            turn = fn(
                profile,
                api_key=api_key,
                system_prompt=sys_prompt,
                history_messages=norm_history,
                loop_steps=loop_steps,
                tool_schemas=schemas,
                cancel_event=cancel_event,
                abort_hooks=abort_hooks,
                on_thinking_delta=lambda txt: emit("thinking_delta", {"text": txt}),
                on_content_delta=lambda txt: emit("content_delta", {"text": txt}),
            )

            if turn.usage:
                usage_totals = _merge_usage_totals(usage_totals, turn.usage)
            finish_reason = turn.finish_reason

            if cancel_event.is_set():
                finish_reason = "cancelled"
                break

            if not turn.tool_calls:
                break

            if turn.thinking:
                emit("thinking_delta", {"text": "\n"})
            if turn.content and round_idx < max_rounds:
                emit("content_delta", {"text": "\n\n"})

            step_results: list[dict[str, Any]] = []
            for tc in turn.tool_calls:
                if cancel_event.is_set():
                    finish_reason = "cancelled"
                    break
                tid = tc.id or f"call_{uuid.uuid4().hex[:8]}"
                tool_calls_count += 1
                tools_used[tc.name] = tools_used.get(tc.name, 0) + 1
                emit("tool_call", {"id": tid, "name": tc.name, "arguments": tc.arguments})

                res_obj, is_ok, elapsed = dispatcher.dispatch(tc.name, tc.arguments)
                summary = summarize_tool_result(res_obj)
                emit(
                    "tool_result",
                    {
                        "id": tid,
                        "name": tc.name,
                        "elapsed_sec": elapsed,
                        "ok": is_ok,
                        "summary": summary,
                    },
                )
                step_results.append({
                    "id": tid,
                    "name": tc.name,
                    "content": serialize_tool_output(res_obj),
                    "raw_obj": res_obj if isinstance(res_obj, dict) else {"result": res_obj},
                    "is_error": not is_ok,
                })

            if cancel_event.is_set():
                finish_reason = "cancelled"
                break

            loop_steps.append((turn, step_results))
        else:
            finish_reason = "max_rounds_reached"

    except LlmTransportError as exc:
        if cancel_event.is_set():
            finish_reason = "cancelled"
        else:
            err_msg = str(exc)
            emit("error", {"error": err_msg})
            return {
                "ok": False,
                "error": err_msg,
                "provider": profile.provider,
                "model": profile.model,
                "sdk_backend": sdk_backend,
                "key_source": key_src,
                "rounds_used": rounds_used,
                "tool_calls_count": tool_calls_count,
                "exec_tools_count": dispatcher.exec_tools_count,
                "tools_used": tools_used,
                "execution_mode": eff_mode,
                "explored_functions": dispatcher.explored_functions,
                "usage": usage_totals,
            }
    except Exception as exc:
        if cancel_event.is_set():
            finish_reason = "cancelled"
        else:
            err_msg = f"{type(exc).__name__}: {exc}"
            emit("error", {"error": err_msg})
            return {
                "ok": False,
                "error": err_msg,
                "provider": profile.provider,
                "model": profile.model,
                "sdk_backend": sdk_backend,
                "key_source": key_src,
                "rounds_used": rounds_used,
                "tool_calls_count": tool_calls_count,
                "exec_tools_count": dispatcher.exec_tools_count,
                "tools_used": tools_used,
                "execution_mode": eff_mode,
                "explored_functions": dispatcher.explored_functions,
                "usage": usage_totals,
            }

    cancelled_flag = bool(cancel_event.is_set() or finish_reason == "cancelled")
    done_payload: dict[str, Any] = {
        "ok": True,
        "cancelled": cancelled_flag,
        "provider": profile.provider,
        "model": profile.model,
        "sdk_backend": sdk_backend,
        "key_source": key_src,
        "rounds_used": rounds_used,
        "tool_calls_count": tool_calls_count,
        "exec_tools_count": dispatcher.exec_tools_count,
        "tools_used": tools_used,
        "finish_reason": "cancelled" if cancelled_flag else finish_reason,
        "explored_functions": dispatcher.explored_functions,
        "elapsed_sec": round(time.perf_counter() - t0, 2),
        "usage": usage_totals,
        "execution_mode": eff_mode,
    }
    emit("done", done_payload)
    return done_payload


__all__ = [
    "DEFAULT_MAX_ROUNDS",
    "build_copilot_system_prompt",
    "discover_companion_ttd_traces",
    "normalize_execution_mode",
    "prepare_history_messages",
    "run_chat_stream",
    "sdk_capabilities",
    "test_connection",
]
