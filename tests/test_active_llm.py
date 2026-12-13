import pytest

from app.config import get_settings
from app.llm.active_llm import (
    ProviderId,
    _normalize_provider,
    assert_llm_ready,
    llm_is_configured,
    resolve_active_llm_config,
    try_resolve_active_llm_config,
)
from app.user_config_store import UserLLMConfig, save_user_llm_config


def _reload():
    get_settings.cache_clear()


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("Claude", ProviderId.ANTHROPIC),
        ("anthropic", ProviderId.ANTHROPIC),
        ("GPT", ProviderId.OPENAI),
        ("chatgpt", ProviderId.OPENAI),
        ("deepseek", ProviderId.DEEPSEEK),
        ("mystery", None),
        ("", None),
        (None, None),
    ],
)
def test_normalize_provider(raw, expected):
    assert _normalize_provider(raw) == expected


def test_nothing_configured():
    assert try_resolve_active_llm_config() is None
    assert llm_is_configured() is False
    with pytest.raises(RuntimeError, match="No LLM configured"):
        resolve_active_llm_config()
    with pytest.raises(RuntimeError, match="offline"):
        assert_llm_ready()


def test_sentinel_env_override(monkeypatch):
    monkeypatch.setenv("SENTINEL_PROVIDER", "claude")
    monkeypatch.setenv("SENTINEL_API_KEY", "test-key")
    monkeypatch.setenv("SENTINEL_MODEL", "analyst-model")
    _reload()
    cfg = resolve_active_llm_config()
    assert cfg.provider == ProviderId.ANTHROPIC
    assert cfg.model == "analyst-model"
    # Chat model falls back to the analyst model when not set.
    assert cfg.chat_model == "analyst-model"


def test_env_override_without_model_is_ignored(monkeypatch):
    monkeypatch.setenv("SENTINEL_API_KEY", "test-key")
    _reload()
    assert llm_is_configured() is False


def test_saved_config_file_is_used():
    save_user_llm_config(
        UserLLMConfig(provider="openai", api_key="file-key", model="gpt-x", chat_model="gpt-chat")
    )
    cfg = resolve_active_llm_config()
    assert cfg.provider == ProviderId.OPENAI
    assert cfg.api_key == "file-key"
    assert cfg.chat_model == "gpt-chat"
    assert cfg.openai_compatible_base_url() == "https://api.openai.com/v1"


def test_env_override_beats_saved_config(monkeypatch):
    save_user_llm_config(UserLLMConfig(provider="openai", api_key="file-key", model="gpt-x"))
    monkeypatch.setenv("SENTINEL_PROVIDER", "deepseek")
    monkeypatch.setenv("SENTINEL_API_KEY", "env-key")
    monkeypatch.setenv("SENTINEL_MODEL", "deepseek-reasoner")
    _reload()
    cfg = resolve_active_llm_config()
    assert cfg.provider == ProviderId.DEEPSEEK
    assert cfg.api_key == "env-key"


def test_legacy_deepseek_env(monkeypatch):
    monkeypatch.setenv("DEEPSEEK_API_KEY", "legacy-key")
    _reload()
    cfg = resolve_active_llm_config()
    assert cfg.provider == ProviderId.DEEPSEEK
    assert cfg.model == "deepseek-reasoner"
    assert cfg.chat_model == "deepseek-chat"
    assert cfg.openai_compatible_base_url() == "https://api.deepseek.com"


def test_custom_api_base_is_trimmed(monkeypatch):
    monkeypatch.setenv("SENTINEL_PROVIDER", "openai")
    monkeypatch.setenv("SENTINEL_API_KEY", "k")
    monkeypatch.setenv("SENTINEL_MODEL", "m")
    monkeypatch.setenv("SENTINEL_API_BASE", " https://proxy.example/v1/ ")
    _reload()
    assert resolve_active_llm_config().openai_compatible_base_url() == "https://proxy.example/v1"
