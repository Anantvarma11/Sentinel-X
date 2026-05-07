"""Resolve the active LLM: env overrides → saved config → legacy DeepSeek .env."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from app.config import Settings, get_settings
from app.user_config_store import UserLLMConfig, load_user_llm_config


class ProviderId(str, Enum):
    ANTHROPIC = "anthropic"
    OPENAI = "openai"
    DEEPSEEK = "deepseek"


@dataclass(frozen=True)
class ActiveLLMConfig:
    provider: ProviderId
    api_key: str
    api_base: str | None
    model: str
    chat_model: str
    timeout_seconds: float
    max_tokens: int
    temperature: float

    def openai_compatible_base_url(self) -> str:
        """Base URL for OpenAI SDK (OpenAI + DeepSeek)."""
        if self.api_base and self.api_base.strip():
            return self.api_base.strip().rstrip("/")
        if self.provider == ProviderId.DEEPSEEK:
            return "https://api.deepseek.com"
        return "https://api.openai.com/v1"


def clear_active_llm_cache() -> None:
    """Reserved for future caching; call after saving config for consistency."""
    return


def _normalize_provider(raw: str | None) -> ProviderId | None:
    if not raw:
        return None
    v = raw.strip().lower()
    if v in ("claude", "anthropic"):
        return ProviderId.ANTHROPIC
    if v in ("gpt", "openai", "chatgpt"):
        return ProviderId.OPENAI
    if v in ("deepseek",):
        return ProviderId.DEEPSEEK
    try:
        return ProviderId(v)
    except ValueError:
        return None


def _from_settings_override(s: Settings) -> ActiveLLMConfig | None:
    key = (s.sentinel_api_key or "").strip()
    if not key:
        return None
    prov = _normalize_provider(s.sentinel_provider) or ProviderId.DEEPSEEK
    model = (s.sentinel_model or "").strip()
    chat = (s.sentinel_chat_model or "").strip() or model
    if not model:
        return None
    base = (s.sentinel_api_base or "").strip() or None
    return ActiveLLMConfig(
        provider=prov,
        api_key=key,
        api_base=base,
        model=model,
        chat_model=chat,
        timeout_seconds=s.sentinel_timeout_seconds,
        max_tokens=s.sentinel_max_tokens,
        temperature=s.sentinel_temperature,
    )


def _from_user_file(u: UserLLMConfig) -> ActiveLLMConfig:
    chat = (u.chat_model or "").strip() or u.model
    return ActiveLLMConfig(
        provider=ProviderId(u.provider),
        api_key=u.api_key.strip(),
        api_base=u.api_base.strip() if u.api_base else None,
        model=u.model.strip(),
        chat_model=chat,
        timeout_seconds=u.timeout_seconds,
        max_tokens=u.max_tokens,
        temperature=u.temperature,
    )


def _from_legacy_deepseek(s: Settings) -> ActiveLLMConfig | None:
    key = (s.deepseek_api_key or "").strip()
    if not key:
        return None
    chat = (s.deepseek_chat_model or "").strip() or (s.deepseek_model or "").strip()
    model = (s.deepseek_model or "").strip()
    if not model:
        return None
    base = (s.deepseek_api_base or "").strip() or None
    return ActiveLLMConfig(
        provider=ProviderId.DEEPSEEK,
        api_key=key,
        api_base=base,
        model=model,
        chat_model=chat or model,
        timeout_seconds=s.deepseek_timeout_seconds,
        max_tokens=s.deepseek_max_tokens,
        temperature=s.deepseek_temperature,
    )


def resolve_active_llm_config() -> ActiveLLMConfig:
    """Single source of truth for pipeline + HTTP startup."""
    s = get_settings()
    cfg = _from_settings_override(s)
    if cfg is None:
        loaded = load_user_llm_config()
        if loaded is not None:
            cfg = _from_user_file(loaded)
    if cfg is None:
        cfg = _from_legacy_deepseek(s)

    if cfg is None:
        raise RuntimeError(
            "No LLM configured. Run: sentinel-x configure\n"
            "Or set SENTINEL_API_KEY + SENTINEL_MODEL (+ SENTINEL_PROVIDER), "
            "or legacy DEEPSEEK_API_KEY + DEEPSEEK_MODEL in .env."
        )
    return cfg


def try_resolve_active_llm_config() -> ActiveLLMConfig | None:
    """Return active cloud LLM config, or None if nothing usable is configured."""
    try:
        cfg = resolve_active_llm_config()
    except RuntimeError:
        return None
    if not cfg.api_key.strip() or not cfg.model.strip():
        return None
    return cfg


def llm_is_configured() -> bool:
    return try_resolve_active_llm_config() is not None


def assert_llm_ready() -> None:
    """Require a non-empty vendor API configuration (raises if missing)."""
    c = try_resolve_active_llm_config()
    if c is None:
        raise RuntimeError(
            "No LLM configured. Run: sentinel-x configure\n"
            "Or use offline/heuristic mode: export SENTINEL_OFFLINE=true "
            "or rely on SENTINEL_HEURISTIC_FALLBACK (default: true) for analyze."
        )
