"""
Dispatch completions to the configured vendor (Claude / GPT / DeepSeek).

All agents call `chat_completion_json`; chat calls `chat_completion_text` / `chat_completion_text_stream`.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any

from app.llm.active_llm import ActiveLLMConfig, ProviderId, assert_llm_ready, resolve_active_llm_config
from app.llm.providers.anthropic_provider import AnthropicLLMProvider
from app.llm.providers.openai_compat import OpenAICompatibleProvider


def _make_provider(cfg: ActiveLLMConfig) -> AnthropicLLMProvider | OpenAICompatibleProvider:
    if cfg.provider == ProviderId.ANTHROPIC:
        return AnthropicLLMProvider(cfg)
    return OpenAICompatibleProvider(cfg)


async def chat_completion_json(system_prompt: str, user_prompt: str) -> dict[str, Any]:
    assert_llm_ready()
    cfg = resolve_active_llm_config()
    return await _make_provider(cfg).complete_json(system_prompt, user_prompt)


async def chat_completion_text(
    messages: list[dict[str, str]],
    *,
    max_tokens: int | None = None,
    temperature: float | None = None,
) -> str:
    assert_llm_ready()
    cfg = resolve_active_llm_config()
    return await _make_provider(cfg).complete_chat(
        messages,
        max_tokens=max_tokens,
        temperature=temperature,
    )


async def chat_completion_text_stream(
    messages: list[dict[str, str]],
    *,
    max_tokens: int | None = None,
    temperature: float | None = None,
) -> AsyncIterator[str]:
    assert_llm_ready()
    cfg = resolve_active_llm_config()
    async for chunk in _make_provider(cfg).stream_chat(
        messages,
        max_tokens=max_tokens,
        temperature=temperature,
    ):
        yield chunk
