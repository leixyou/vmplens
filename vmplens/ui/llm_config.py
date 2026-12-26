"""Multi-protocol zero-dependency LLM configuration store for VMPLens UI (v1.14).

Stores user LLM profiles locally at ``~/.vmplens/llm_config.json`` (overridable via
``VMPLENS_LLM_CONFIG`` for tests). Supports three native streaming protocols directly
without any external SDK or Node runtime:
  - ``openai_compat`` (DeepSeek ``/v1``, OpenAI, OpenRouter, Ollama, vLLM, custom relays)
  - ``anthropic`` (Claude official ``api.anthropic.com`` & DeepSeek ``/anthropic`` Messages API)
  - ``gemini_native`` (Google Gemini ``generativelanguage.googleapis.com`` native SSE)

Security & compatibility guarantees:
  - ``to_public_dict()`` NEVER returns plaintext API keys to browser clients; keys are
    masked (e.g. ``sk-****9f2a``) alongside ``has_api_key`` and ``key_source``.
  - Updating a profile with an empty or masked key placeholder preserves the previously
    saved key intact.
  - Legacy v1..v5 ``llm_config.json`` files (including ``deepseek_harness`` profiles)
    migrate transparently to v6 while preserving every saved ``api_key``, ``base_url``,
    and ``model``.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import json
import os
from pathlib import Path
import re
import threading
from typing import Any, Mapping
from urllib.parse import urlparse
import uuid


VALID_PROVIDERS = frozenset({"openai_compat", "anthropic", "gemini_native"})
VALID_REASONING_EFFORTS = ("", "low", "medium", "high", "max")
CONFIG_VERSION = 6

DEFAULT_OPENAI_BASE_URL = "https://api.deepseek.com/v1"
DEFAULT_ANTHROPIC_BASE_URL = "https://api.anthropic.com"
DEFAULT_GEMINI_BASE_URL = "https://generativelanguage.googleapis.com/v1beta"
DEFAULT_MODEL = "deepseek-chat"
DEFAULT_MAX_TOKENS = 8192
MAX_ALLOWED_TOKENS = 256000


def _is_loopback_base_url(url: str) -> bool:
    try:
        host = (urlparse(url).hostname or "").strip().lower()
        return host in ("127.0.0.1", "localhost", "::1")
    except Exception:
        return False


def mask_api_key(key: str) -> str:
    """Mask an API key for safe display in browser UI or audit logs."""
    k = (key or "").strip()
    if not k:
        return ""
    if len(k) <= 8:
        return "*" * len(k)
    return f"{k[:3]}****{k[-4:]}"


def _looks_like_masked_placeholder(val: str) -> bool:
    s = (val or "").strip()
    return bool(s) and ("****" in s or set(s) == {"*"})


def _sanitize_profile_id(raw: str) -> str:
    s = re.sub(r"[^a-zA-Z0-9_-]+", "_", (raw or "").strip()).strip("_").lower()
    return s[:48] or f"llm_{uuid.uuid4().hex[:8]}"


def _clamp_int(val: Any, default: int, lo: int, hi: int) -> int:
    try:
        return max(lo, min(hi, int(val)))
    except (TypeError, ValueError):
        return default


def _norm_reasoning_effort(val: Any) -> str:
    s = str(val or "").strip().lower()
    return s if s in VALID_REASONING_EFFORTS else ""


def infer_provider_and_defaults(
    raw_provider: str,
    raw_base_url: str,
    raw_model: str,
    raw_key_env: str = "",
    *,
    legacy_dsh_provider: str = "",
) -> tuple[str, str, str, str]:
    """Normalize ``(provider, base_url, model, api_key_env)`` across fresh and migrated profiles."""
    prov = (raw_provider or "").strip().lower()
    dsh_prov = (legacy_dsh_provider or "").strip().lower()
    url = (raw_base_url or "").strip().rstrip("/")
    url_low = url.lower()
    mod = (raw_model or "").strip()
    mod_low = mod.lower()
    key_env = (raw_key_env or "").strip()

    if prov not in VALID_PROVIDERS:
        if (
            dsh_prov == "google"
            or "generativelanguage.googleapis.com" in url_low
            or (not url and mod_low.startswith("gemini-"))
        ):
            prov = "gemini_native"
        elif (
            dsh_prov == "anthropic"
            or "api.anthropic.com" in url_low
            or url_low.endswith("/anthropic")
            or "/anthropic/" in url_low
            or (not url and mod_low.startswith("claude-"))
        ):
            prov = "anthropic"
        else:
            prov = "openai_compat"

    if prov == "gemini_native":
        if not url or url_low in ("https://api.deepseek.com/v1", "https://api.deepseek.com/anthropic"):
            url = DEFAULT_GEMINI_BASE_URL
        if not mod:
            mod = "gemini-2.5-pro"
        if not key_env or key_env == "DEEPSEEK_API_KEY":
            key_env = "GEMINI_API_KEY"
    elif prov == "anthropic":
        if not url:
            url = DEFAULT_ANTHROPIC_BASE_URL
        if not mod:
            mod = "deepseek-flash" if "deepseek.com" in url_low else "claude-sonnet-4-20250514"
        if not key_env:
            key_env = "DEEPSEEK_API_KEY" if "deepseek.com" in url_low else "ANTHROPIC_API_KEY"
    else:
        if not url:
            url = DEFAULT_OPENAI_BASE_URL
        if not mod:
            mod = DEFAULT_MODEL
        if not key_env:
            key_env = "" if _is_loopback_base_url(url) else "DEEPSEEK_API_KEY"

    return prov, url, mod, key_env


PROVIDER_PRESETS: tuple[dict[str, Any], ...] = (
    {
        "preset_id": "deepseek_chat",
        "name": "DeepSeek · Chat (OpenAI 兼容)",
        "provider": "openai_compat",
        "base_url": DEFAULT_OPENAI_BASE_URL,
        "model": "deepseek-chat",
        "api_key_env": "DEEPSEEK_API_KEY",
        "max_tokens": 8192,
        "timeout_sec": 180,
        "reasoning_effort": "",
        "description": "推荐默认：直连 DeepSeek 官方 /v1/chat/completions，快速工具钻取与伪 C 分析",
    },
    {
        "preset_id": "deepseek_reasoner",
        "name": "DeepSeek · Reasoner (深度思考)",
        "provider": "openai_compat",
        "base_url": DEFAULT_OPENAI_BASE_URL,
        "model": "deepseek-reasoner",
        "api_key_env": "DEEPSEEK_API_KEY",
        "max_tokens": 32768,
        "timeout_sec": 300,
        "reasoning_effort": "high",
        "description": "直连 DeepSeek 深度推理模型（完整保留轮内 reasoning_content 与多步工具调用）",
    },
    {
        "preset_id": "deepseek_anthropic",
        "name": "DeepSeek · Anthropic Messages 端点",
        "provider": "anthropic",
        "base_url": "https://api.deepseek.com/anthropic",
        "model": "deepseek-chat",
        "api_key_env": "DEEPSEEK_API_KEY",
        "max_tokens": 16384,
        "timeout_sec": 240,
        "reasoning_effort": "",
        "description": "通过 DeepSeek 官方 Anthropic Messages 兼容端点调用",
    },
    {
        "preset_id": "anthropic_claude",
        "name": "Anthropic · Claude Sonnet / Opus",
        "provider": "anthropic",
        "base_url": DEFAULT_ANTHROPIC_BASE_URL,
        "model": "claude-sonnet-4-20250514",
        "api_key_env": "ANTHROPIC_API_KEY",
        "max_tokens": 16384,
        "timeout_sec": 240,
        "reasoning_effort": "",
        "description": "直连 Anthropic Messages API（支持扩展思考签名回传与多步工具调用）",
    },
    {
        "preset_id": "gemini_native",
        "name": "Google · Gemini Native",
        "provider": "gemini_native",
        "base_url": DEFAULT_GEMINI_BASE_URL,
        "model": "gemini-2.5-pro",
        "api_key_env": "GEMINI_API_KEY",
        "max_tokens": 32768,
        "timeout_sec": 240,
        "reasoning_effort": "",
        "description": "直连 Google Gemini 原生 SSE 接口（自动保留 thoughtSignature 函数调用签名）",
    },
    {
        "preset_id": "openai_custom_relay",
        "name": "OpenAI / Ollama / 自定义反代",
        "provider": "openai_compat",
        "base_url": "http://127.0.0.1:11434/v1",
        "model": "qwen2.5-coder:32b",
        "api_key_env": "OPENAI_API_KEY",
        "max_tokens": 8192,
        "timeout_sec": 240,
        "reasoning_effort": "",
        "description": "适用于 OpenAI 官方、OpenRouter、本地 Ollama / vLLM 或任意 OpenAI 兼容中转站",
    },
)


import urllib.parse as _urlparse

_ALLOWED_LLM_ENV_EXACT = frozenset({
    "DEEPSEEK_API_KEY",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "CLAUDE_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "OPENROUTER_API_KEY",
    "GROQ_API_KEY",
    "MISTRAL_API_KEY",
    "XAI_API_KEY",
    "TOGETHER_API_KEY",
    "FIREWORKS_API_KEY",
    "COHERE_API_KEY",
    "MOONSHOT_API_KEY",
    "DASHSCOPE_API_KEY",
    "ZHIPU_API_KEY",
    "SILICONFLOW_API_KEY",
    "ARK_API_KEY",
    "MINIMAX_API_KEY",
    "AZURE_OPENAI_API_KEY",
    "OLLAMA_API_KEY",
    "VLLM_API_KEY",
    "LLM_API_KEY",
})
_ALLOWED_LLM_ENV_PREFIXES = (
    "DEEPSEEK_",
    "OPENAI_",
    "ANTHROPIC_",
    "CLAUDE_",
    "GEMINI_",
    "GOOGLE_AI_",
    "GOOGLE_API_",
    "OPENROUTER_",
    "GROQ_",
    "MISTRAL_",
    "XAI_",
    "TOGETHER_",
    "FIREWORKS_",
    "COHERE_",
    "MOONSHOT_",
    "DASHSCOPE_",
    "ZHIPU_",
    "SILICONFLOW_",
    "VOLC_",
    "ARK_",
    "MINIMAX_",
    "AZURE_OPENAI_",
    "OLLAMA_",
    "VLLM_",
    "LLM_",
    "VMPLENS_",
)


def is_allowed_api_key_env(env_name: str) -> bool:
    """Return True only for recognized LLM API key environment variable names.

    Prevents exfiltrating unrelated host secrets (e.g. ``AWS_SECRET_ACCESS_KEY``,
    ``GITHUB_TOKEN``, ``DATABASE_URL``) via ``/api/llm/test``.
    """
    n = (env_name or "").strip()
    if not n:
        return False
    u = n.upper()
    if u in _ALLOWED_LLM_ENV_EXACT:
        return True
    if any(u.startswith(pref) for pref in _ALLOWED_LLM_ENV_PREFIXES) and (
        u.endswith("_API_KEY") or u.endswith("_KEY") or u.endswith("_TOKEN")
    ):
        return True
    return False


def _endpoint_origin(raw_url: str) -> tuple[str, str, int]:
    """Return normalized ``(scheme, host, port)`` for endpoint change detection."""
    s = (raw_url or "").strip()
    if not s:
        return ("", "", 0)
    p = _urlparse.urlparse(s)
    scheme = (p.scheme or "").lower()
    host = (p.hostname or "").lower()
    if p.port is not None:
        port = int(p.port)
    elif scheme == "https":
        port = 443
    elif scheme == "http":
        port = 80
    else:
        port = 0
    return (scheme, host, port)


def _same_endpoint_destination(existing: "LlmProfile", candidate: "LlmProfile") -> bool:
    """Return True only when ``base_url`` and ``proxy_url`` keep the same destination host/port."""
    if _endpoint_origin(existing.base_url) != _endpoint_origin(candidate.base_url):
        return False
    if _endpoint_origin(existing.proxy_url) != _endpoint_origin(candidate.proxy_url):
        return False
    return True


def _validate_http_url(raw_url: str, *, field: str, allow_empty: bool = False) -> str:
    s = (raw_url or "").strip()
    if not s:
        if allow_empty:
            return ""
        raise ValueError(f"{field} is required")
    p = _urlparse.urlparse(s)
    if (p.scheme or "").lower() not in ("http", "https") or not p.hostname:
        raise ValueError(f"Invalid {field}: only http:// and https:// URLs with a valid host are allowed")
    return s


@dataclass
class LlmProfile:
    """Single direct-HTTP LLM profile."""

    id: str
    name: str
    provider: str = "openai_compat"
    base_url: str = DEFAULT_OPENAI_BASE_URL
    api_key: str = ""
    api_key_env: str = "DEEPSEEK_API_KEY"
    model: str = DEFAULT_MODEL
    max_tokens: int = DEFAULT_MAX_TOKENS
    timeout_sec: int = 180
    proxy_url: str = ""
    reasoning_effort: str = ""

    def resolve_api_key(self) -> tuple[str, str]:
        """Return ``(key, source)`` checking saved key first, then allowlisted env var."""
        saved = (self.api_key or "").strip()
        if saved and not _looks_like_masked_placeholder(saved):
            return saved, "saved"
        env_name = (self.api_key_env or "").strip()
        if env_name and is_allowed_api_key_env(env_name):
            env_val = (os.environ.get(env_name) or "").strip()
            if env_val:
                return env_val, f"env:{env_name}"
        return "", "none"

    def to_storage_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_public_dict(self) -> dict[str, Any]:
        key, src = self.resolve_api_key()
        return {
            "id": self.id,
            "name": self.name,
            "provider": self.provider if self.provider in VALID_PROVIDERS else "openai_compat",
            "base_url": self.base_url,
            "api_key_env": self.api_key_env,
            "model": self.model,
            "max_tokens": self.max_tokens,
            "timeout_sec": self.timeout_sec,
            "proxy_url": self.proxy_url,
            "reasoning_effort": _norm_reasoning_effort(self.reasoning_effort),
            "has_api_key": bool(key) or _is_loopback_base_url(self.base_url),
            "api_key_masked": mask_api_key(key) if key else "",
            "key_source": src,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "LlmProfile":
        raw_prov = str(data.get("provider") or "").strip()
        legacy_dsh_prov = str(data.get("dsh_provider") or "").strip()
        raw_url = str(data.get("base_url") or "").strip()
        raw_mod = str(data.get("model") or "").strip()
        raw_env = str(data.get("api_key_env") or "").strip()
        prov, base_url, model, key_env = infer_provider_and_defaults(
            raw_prov,
            raw_url,
            raw_mod,
            raw_env,
            legacy_dsh_provider=legacy_dsh_prov,
        )
        raw_effort = data.get("reasoning_effort")
        if raw_effort is None:
            raw_effort = data.get("dsh_reasoning_effort")
        raw_name = str(data.get("name") or "").strip()
        if raw_name:
            # Strip legacy "DeepSeek Harness · " / " + dsh-po" branding on migrated profiles
            raw_name = raw_name.replace("DeepSeek Harness · ", "DeepSeek · ").replace(" + dsh-po", "").strip()
        return cls(
            id=_sanitize_profile_id(str(data.get("id") or raw_name or "deepseek_chat")),
            name=raw_name or f"{prov}: {model}",
            provider=prov,
            base_url=base_url,
            api_key=str(data.get("api_key") or "").strip(),
            api_key_env=key_env,
            model=model,
            max_tokens=_clamp_int(data.get("max_tokens"), DEFAULT_MAX_TOKENS, 256, MAX_ALLOWED_TOKENS),
            timeout_sec=_clamp_int(data.get("timeout_sec"), 180, 15, 1800),
            proxy_url=str(data.get("proxy_url") or "").strip(),
            reasoning_effort=_norm_reasoning_effort(raw_effort),
        )


def _default_profiles() -> list[LlmProfile]:
    return [
        LlmProfile(
            id="deepseek_chat",
            name="DeepSeek · Chat (OpenAI 兼容)",
            provider="openai_compat",
            base_url=DEFAULT_OPENAI_BASE_URL,
            api_key="",
            api_key_env="DEEPSEEK_API_KEY",
            model="deepseek-chat",
            max_tokens=8192,
            timeout_sec=180,
        ),
        LlmProfile(
            id="deepseek_reasoner",
            name="DeepSeek · Reasoner (深度思考)",
            provider="openai_compat",
            base_url=DEFAULT_OPENAI_BASE_URL,
            api_key="",
            api_key_env="DEEPSEEK_API_KEY",
            model="deepseek-reasoner",
            max_tokens=32768,
            timeout_sec=300,
            reasoning_effort="high",
        ),
    ]


_UNTOUCHED_LEGACY_TEMPLATE_IDS = frozenset({
    "dsh_deepseek_flash",
    "dsh_deepseek_pro",
    "gemini_4_carbon",
    "gemini_4_neon",
    "ollama_local",
})


def default_config_path() -> Path:
    env_p = (os.environ.get("VMPLENS_LLM_CONFIG") or "").strip()
    if env_p:
        return Path(env_p).expanduser().resolve()
    return Path.home() / ".vmplens" / "llm_config.json"


class LlmConfigStore:
    """Thread-safe local JSON store for direct-HTTP LLM profiles."""

    def __init__(self, config_path: str | Path | None = None) -> None:
        self.path = Path(config_path).expanduser().resolve() if config_path else default_config_path()
        self._lock = threading.Lock()
        self._active_id: str = ""
        self._profiles: dict[str, LlmProfile] = {}
        self._load_locked()

    def _load_locked(self) -> None:
        self._profiles.clear()
        self._active_id = ""
        migrated = False
        if self.path.is_file():
            try:
                raw = json.loads(self.path.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    stored_ver = _clamp_int(raw.get("version"), 1, 0, 99)
                    if stored_ver < CONFIG_VERSION:
                        migrated = True
                    raw_profiles = raw.get("profiles") or []
                    if isinstance(raw_profiles, list):
                        for item in raw_profiles:
                            if not isinstance(item, dict):
                                continue
                            orig_prov = str(item.get("provider") or "").strip()
                            orig_id = str(item.get("id") or "").strip()
                            has_saved_key = bool(str(item.get("api_key") or "").strip())
                            if (
                                stored_ver < CONFIG_VERSION
                                and not has_saved_key
                                and orig_id in _UNTOUCHED_LEGACY_TEMPLATE_IDS
                            ):
                                migrated = True
                                continue
                            if orig_prov not in VALID_PROVIDERS:
                                migrated = True
                            p = LlmProfile.from_dict(item)
                            self._profiles[p.id] = p
                    self._active_id = str(raw.get("active_profile_id") or "").strip()
            except Exception:
                self._profiles.clear()
                self._active_id = ""

        if not self._profiles:
            for p in _default_profiles():
                self._profiles[p.id] = p
        if self._active_id not in self._profiles:
            keyed = next((pid for pid, pr in self._profiles.items() if pr.resolve_api_key()[0]), None)
            self._active_id = keyed or next(iter(self._profiles.keys()))
            migrated = True
        if migrated and self.path.is_file():
            try:
                self._save_locked()
            except OSError:
                pass

    def _save_locked(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "version": CONFIG_VERSION,
            "active_profile_id": self._active_id,
            "profiles": [p.to_storage_dict() for p in self._profiles.values()],
        }
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        tmp.replace(self.path)

    def get_public_state(self) -> dict[str, Any]:
        with self._lock:
            return {
                "config_path": str(self.path),
                "active_profile_id": self._active_id,
                "profiles": [p.to_public_dict() for p in self._profiles.values()],
                "presets": [dict(pr) for pr in PROVIDER_PRESETS],
                "providers": sorted(VALID_PROVIDERS),
                "reasoning_efforts": list(VALID_REASONING_EFFORTS),
            }

    def get_profile(self, profile_id: str | None = None) -> LlmProfile | None:
        with self._lock:
            pid = (profile_id or "").strip() or self._active_id
            p = self._profiles.get(pid)
            if p is None and self._profiles:
                p = next(iter(self._profiles.values()))
            return LlmProfile(**asdict(p)) if p is not None else None

    def upsert_profile(
        self,
        data: dict[str, Any],
        *,
        set_active: bool = False,
        clear_api_key: bool = False,
    ) -> tuple[LlmProfile, bool]:
        with self._lock:
            pid = _sanitize_profile_id(str(data.get("id") or data.get("name") or ""))
            existing = self._profiles.get(pid)
            merged = dict(data)
            merged["id"] = pid
            incoming_key = str(merged.get("api_key") or "").strip()
            candidate = LlmProfile.from_dict({**merged, "api_key": ""})
            _validate_http_url(candidate.base_url, field="base_url")
            _validate_http_url(candidate.proxy_url, field="proxy_url", allow_empty=True)
            if clear_api_key:
                merged["api_key"] = ""
            elif (not incoming_key or _looks_like_masked_placeholder(incoming_key)) and existing is not None:
                # Security: never carry over a saved secret if base_url or proxy_url changed destination!
                if _same_endpoint_destination(existing, candidate):
                    merged["api_key"] = existing.api_key
                else:
                    merged["api_key"] = ""

            prof = LlmProfile.from_dict(merged)
            self._profiles[prof.id] = prof

            auto_activated = False
            if set_active or not self._active_id or self._active_id not in self._profiles:
                self._active_id = prof.id
            elif self._active_id != prof.id:
                cur_active = self._profiles.get(self._active_id)
                cur_ready = bool(
                    cur_active
                    and (cur_active.resolve_api_key()[0] or _is_loopback_base_url(cur_active.base_url))
                )
                new_ready = bool(prof.resolve_api_key()[0] or _is_loopback_base_url(prof.base_url))
                if not cur_ready and new_ready:
                    self._active_id = prof.id
                    auto_activated = True

            self._save_locked()
            return LlmProfile(**asdict(prof)), auto_activated

    def delete_profile(self, profile_id: str) -> bool:
        with self._lock:
            pid = (profile_id or "").strip()
            if pid not in self._profiles:
                return False
            del self._profiles[pid]
            if not self._profiles:
                for p in _default_profiles():
                    self._profiles[p.id] = p
            if self._active_id not in self._profiles:
                self._active_id = next(iter(self._profiles.keys()))
            self._save_locked()
            return True

    def set_active(self, profile_id: str) -> bool:
        with self._lock:
            pid = (profile_id or "").strip()
            if pid not in self._profiles:
                return False
            self._active_id = pid
            self._save_locked()
            return True

    def resolve_candidate_profile(
        self,
        raw_profile: dict[str, Any] | None,
        *,
        profile_id: str | None = None,
        clear_api_key: bool = False,
    ) -> LlmProfile | None:
        if not raw_profile:
            return self.get_profile(profile_id)
        with self._lock:
            pid = _sanitize_profile_id(str(raw_profile.get("id") or profile_id or ""))
            existing = self._profiles.get(pid)
            merged = dict(raw_profile)
            merged["id"] = pid
            incoming_key = str(merged.get("api_key") or "").strip()
            candidate = LlmProfile.from_dict({**merged, "api_key": ""})
            _validate_http_url(candidate.base_url, field="base_url")
            _validate_http_url(candidate.proxy_url, field="proxy_url", allow_empty=True)
            if clear_api_key:
                merged["api_key"] = ""
            elif (not incoming_key or _looks_like_masked_placeholder(incoming_key)) and existing is not None:
                # Security: prevent `/api/llm/test` from sending a stored API key to an attacker host/proxy!
                if _same_endpoint_destination(existing, candidate):
                    merged["api_key"] = existing.api_key
                else:
                    merged["api_key"] = ""
            return LlmProfile.from_dict(merged)
