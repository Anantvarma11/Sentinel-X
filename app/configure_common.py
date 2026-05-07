"""Shared LLM provider defaults for CLI and TUI configure flows."""

from __future__ import annotations

PROVIDER_DEFAULTS: dict[str, dict[str, str]] = {
    "anthropic": {
        "hint": "Get a key at https://console.anthropic.com",
        "model": "claude-sonnet-4-20250514",
        "chat_model": "claude-3-5-haiku-20241022",
        "api_base": "",
    },
    "openai": {
        "hint": "Get a key at https://platform.openai.com/api-keys",
        "model": "gpt-4o-mini",
        "chat_model": "gpt-4o-mini",
        "api_base": "https://api.openai.com/v1",
    },
    "deepseek": {
        "hint": "Get a key at https://platform.deepseek.com",
        "model": "deepseek-reasoner",
        "chat_model": "deepseek-chat",
        "api_base": "https://api.deepseek.com",
    },
}
