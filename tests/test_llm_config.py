"""Unit tests for multi-protocol zero-dependency ``LlmConfigStore`` (v1.14 / config v6)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from vmplens.ui.llm_config import (
    CONFIG_VERSION,
    DEFAULT_ANTHROPIC_BASE_URL,
    DEFAULT_GEMINI_BASE_URL,
    DEFAULT_OPENAI_BASE_URL,
    LlmConfigStore,
    LlmProfile,
    PROVIDER_PRESETS,
    VALID_PROVIDERS,
    mask_api_key,
)


class TestFreshStore(unittest.TestCase):
    def test_missing_file_yields_v6_multi_provider_defaults(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = LlmConfigStore(Path(td) / "llm_config.json")
            state = store.get_public_state()
            self.assertEqual(state["active_profile_id"], "deepseek_chat")
            self.assertGreaterEqual(len(state["profiles"]), 2)
            for p in state["profiles"]:
                self.assertIn(p["provider"], VALID_PROVIDERS)
                self.assertNotIn("api_key", p)
            preset_providers = {pr["provider"] for pr in PROVIDER_PRESETS}
            self.assertEqual(preset_providers, {"openai_compat", "anthropic", "gemini_native"})


class TestLegacyMigration(unittest.TestCase):
    def test_v2_openai_and_untouched_template_profiles_migrate_preserving_keys(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "llm_config.json"
            secret = "sk-legacy-saved-key-9876"
            cfg_path.write_text(
                json.dumps(
                    {
                        "version": 2,
                        "active_profile_id": "deepseek_chat",
                        "profiles": [
                            {
                                "id": "deepseek_chat",
                                "name": "DeepSeek Chat",
                                "provider": "openai_compat",
                                "base_url": "https://proxy.example/v1",
                                "api_key": secret,
                                "model": "deepseek-chat",
                            },
                            {
                                "id": "gemini_4_carbon",
                                "name": "Gemini 4 Carbon (Native)",
                                "provider": "gemini_native",
                                "base_url": DEFAULT_GEMINI_BASE_URL,
                                "api_key": "",
                                "model": "gemini-2.5-pro",
                            },
                        ],
                    }
                ),
                encoding="utf-8",
            )
            store = LlmConfigStore(cfg_path)
            prof = store.get_profile("deepseek_chat")
            self.assertIsNotNone(prof)
            assert prof is not None
            self.assertEqual(prof.provider, "openai_compat")
            self.assertEqual(prof.api_key, secret)
            self.assertEqual(prof.base_url, "https://proxy.example/v1")
            self.assertEqual(prof.model, "deepseek-chat")

            # Untouched keyless legacy template is pruned during migration
            state = store.get_public_state()
            ids = [p["id"] for p in state["profiles"]]
            self.assertIn("deepseek_chat", ids)
            self.assertNotIn("gemini_4_carbon", ids)
            self.assertNotIn(secret, json.dumps(state))
            persisted = json.loads(cfg_path.read_text(encoding="utf-8"))
            self.assertEqual(persisted["version"], CONFIG_VERSION)

    def test_v5_deepseek_harness_profiles_migrate_to_exact_native_protocols(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "llm_config.json"
            cfg_path.write_text(
                json.dumps(
                    {
                        "version": 5,
                        "active_profile_id": "dsh_anth",
                        "profiles": [
                            {
                                "id": "dsh_v1",
                                "name": "DeepSeek Harness · OpenAI + dsh-po",
                                "provider": "deepseek_harness",
                                "base_url": "https://api.deepseek.com/v1",
                                "api_key": "sk-v1-key-1111",
                                "model": "deepseek-reasoner",
                                "dsh_provider": "deepseek-official",
                                "dsh_reasoning_effort": "high",
                            },
                            {
                                "id": "dsh_anth",
                                "name": "DeepSeek Harness · Anthropic + dsh-po",
                                "provider": "deepseek_harness",
                                "base_url": "https://api.deepseek.com/anthropic",
                                "api_key": "sk-anth-key-2222",
                                "model": "deepseek-chat",
                                "dsh_provider": "deepseek-official",
                            },
                            {
                                "id": "dsh_gemini",
                                "name": "Gemini Saved",
                                "provider": "deepseek_harness",
                                "base_url": DEFAULT_GEMINI_BASE_URL,
                                "api_key": "AIzaSyTestGemini3333",
                                "model": "gemini-2.5-pro",
                                "dsh_provider": "google",
                            },
                            {
                                "id": "dsh_deepseek_flash",
                                "name": "Untouched Legacy Template",
                                "provider": "deepseek_harness",
                                "base_url": "https://api.deepseek.com/anthropic",
                                "api_key": "",
                                "model": "deepseek-flash",
                            },
                        ],
                    }
                ),
                encoding="utf-8",
            )
            store = LlmConfigStore(cfg_path)

            p_v1 = store.get_profile("dsh_v1")
            assert p_v1 is not None
            self.assertEqual(p_v1.provider, "openai_compat")
            self.assertEqual(p_v1.base_url, DEFAULT_OPENAI_BASE_URL)
            self.assertEqual(p_v1.api_key, "sk-v1-key-1111")
            self.assertEqual(p_v1.reasoning_effort, "high")
            self.assertNotIn("Harness", p_v1.name)
            self.assertNotIn("dsh-po", p_v1.name)

            p_anth = store.get_profile("dsh_anth")
            assert p_anth is not None
            self.assertEqual(p_anth.provider, "anthropic")
            self.assertEqual(p_anth.base_url, "https://api.deepseek.com/anthropic")
            self.assertEqual(p_anth.api_key, "sk-anth-key-2222")

            p_gem = store.get_profile("dsh_gemini")
            assert p_gem is not None
            self.assertEqual(p_gem.provider, "gemini_native")
            self.assertEqual(p_gem.base_url, DEFAULT_GEMINI_BASE_URL)
            self.assertEqual(p_gem.api_key, "AIzaSyTestGemini3333")
            self.assertEqual(p_gem.api_key_env, "GEMINI_API_KEY")

            pub_ids = [p["id"] for p in store.get_public_state()["profiles"]]
            self.assertNotIn("dsh_deepseek_flash", pub_ids)

    def test_corrupt_file_falls_back_to_defaults(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "llm_config.json"
            cfg_path.write_text("{corrupt json", encoding="utf-8")
            store = LlmConfigStore(cfg_path)
            prof = store.get_profile()
            self.assertIsNotNone(prof)
            assert prof is not None
            self.assertEqual(prof.provider, "openai_compat")


class TestRoundTripAndSecrets(unittest.TestCase):
    def test_profile_round_trip_key_preservation_and_masking(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "llm_config.json"
            with mock.patch.dict(os.environ, {"DEEPSEEK_API_KEY": ""}, clear=False):
                store = LlmConfigStore(cfg_path)
                secret = "sk-ant-secret-4321"
                saved, auto_act = store.upsert_profile(
                    {
                        "id": "claude_sonnet",
                        "name": "Claude Sonnet",
                        "provider": "anthropic",
                        "base_url": DEFAULT_ANTHROPIC_BASE_URL,
                        "api_key": secret,
                        "model": "claude-sonnet-4-20250514",
                        "reasoning_effort": "medium",
                    },
                    set_active=False,
                )
                self.assertTrue(auto_act)
                self.assertEqual(saved.provider, "anthropic")
                self.assertEqual(saved.reasoning_effort, "medium")

                # Blank or masked key update preserves original secret intact
                saved2, _ = store.upsert_profile(
                    {
                        "id": "claude_sonnet",
                        "name": "Claude Sonnet v2",
                        "provider": "anthropic",
                        "base_url": DEFAULT_ANTHROPIC_BASE_URL,
                        "api_key": "",
                        "model": "claude-sonnet-4-20250514",
                        "reasoning_effort": "high",
                    },
                    set_active=True,
                )
                self.assertEqual(saved2.api_key, secret)
                self.assertEqual(saved2.reasoning_effort, "high")

                saved3, _ = store.upsert_profile(
                    {
                        "id": "claude_sonnet",
                        "name": "Claude Sonnet v3",
                        "provider": "anthropic",
                        "api_key": mask_api_key(secret),
                        "model": "claude-sonnet-4-20250514",
                    },
                    set_active=True,
                )
                self.assertEqual(saved3.api_key, secret)

                # Explicit clear_api_key wipes saved secret
                cleared, _ = store.upsert_profile(
                    {"id": "claude_sonnet", "name": "Claude Cleared", "provider": "anthropic"},
                    clear_api_key=True,
                )
                self.assertEqual(cleared.api_key, "")

    def test_env_key_fallback_and_loopback_keyless_ready(self) -> None:
        env_var = "VMPLENS_TEST_NATIVE_KEY"
        os.environ[env_var] = "sk-env-native-9999"
        try:
            p = LlmProfile(id="env_p", name="Env", api_key="", api_key_env=env_var)
            k, src = p.resolve_api_key()
            self.assertEqual(k, "sk-env-native-9999")
            self.assertEqual(src, f"env:{env_var}")
            pub = p.to_public_dict()
            self.assertEqual(pub["api_key_masked"], mask_api_key("sk-env-native-9999"))
            self.assertNotIn("sk-env-native-9999", json.dumps(pub))
        finally:
            os.environ.pop(env_var, None)

        local_p = LlmProfile(
            id="ollama",
            name="Local Ollama",
            provider="openai_compat",
            base_url="http://127.0.0.1:11434/v1",
            api_key="",
            api_key_env="",
        )
        self.assertTrue(local_p.to_public_dict()["has_api_key"])


if __name__ == "__main__":
    unittest.main()
