"""
Anthropic Messages API — Claude models.

Same method names as OpenAICompatibleProvider so the router can swap implementations cleanly.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any

from anthropic import APIConnectionError, APIStatusError, AsyncAnthropic, RateLimitError

from app.llm.active_llm import ActiveLLMConfig
from app.llm.json_utils import parse_json_object
from app.logging_config import get_logger

log = get_logger("sentinel.llm.anthropic")


def _anthropic_text_blocks(content: Any) -> str:
    parts: list[str] = []
    for block in content or []:
        btype = getattr(block, "type", None)
        if btype == "text":
            parts.append(getattr(block, "text", "") or "")
    return "".join(parts).strip()


def _split_system_and_messages(messages: list[dict[str, str]]) -> tuple[str | None, list[dict[str, str]]]:
    system_chunks: list[str] = []
    out: list[dict[str, str]] = []
    for m in messages:
        role = m.get("role", "")
        content = m.get("content", "")
        if role == "system":
            system_chunks.append(content)
        elif role in ("user", "assistant"):
            out.append({"role": role, "content": content})
    system = "\n\n".join(system_chunks).strip() if system_chunks else None
    return system, out


class AnthropicLLMProvider:
    def __init__(self, cfg: ActiveLLMConfig) -> None:
        self._cfg = cfg
        self._client = AsyncAnthropic(
            api_key=cfg.api_key,
            timeout=cfg.timeout_seconds,
        )

    async def complete_json(self, system_prompt: str, user_prompt: str) -> dict[str, Any]:
        try:
            resp = await self._client.messages.create(
                model=self._cfg.model,
                max_tokens=self._cfg.max_tokens,
                temperature=self._cfg.temperature,
                system=system_prompt,
                messages=[{"role": "user", "content": user_prompt}],
            )
        except (APIConnectionError, APIStatusError, RateLimitError):
            log.warning("Anthropic completion failed", exc_info=True)
            raise

        text = _anthropic_text_blocks(resp.content)
        if not text:
            raise ValueError("Empty completion from Anthropic")
        try:
            return parse_json_object(text)
        except Exception:
            log.warning("Non-JSON Anthropic output (snippet): %s", text[:500])
            raise

    async def complete_chat(
        self,
        messages: list[dict[str, str]],
        *,
        max_tokens: int | None,
        temperature: float | None,
    ) -> str:
        system, msgs = _split_system_and_messages(messages)
        model = self._cfg.chat_model or self._cfg.model
        kwargs: dict[str, Any] = {
            "model": model,
            "max_tokens": max_tokens if max_tokens is not None else self._cfg.max_tokens,
            "messages": msgs,
        }
        if system:
            kwargs["system"] = system
        if temperature is not None:
            kwargs["temperature"] = temperature
        else:
            kwargs["temperature"] = self._cfg.temperature

        try:
            resp = await self._client.messages.create(**kwargs)
        except (APIConnectionError, APIStatusError, RateLimitError):
            log.warning("Anthropic chat failed", exc_info=True)
            raise

        text = _anthropic_text_blocks(resp.content)
        if not text:
            raise ValueError("Empty Anthropic chat completion")
        return text

    async def stream_chat(
        self,
        messages: list[dict[str, str]],
        *,
        max_tokens: int | None,
        temperature: float | None,
    ) -> AsyncIterator[str]:
        system, msgs = _split_system_and_messages(messages)
        model = self._cfg.chat_model or self._cfg.model
        kwargs: dict[str, Any] = {
            "model": model,
            "max_tokens": max_tokens if max_tokens is not None else self._cfg.max_tokens,
            "messages": msgs,
        }
        if system:
            kwargs["system"] = system
        if temperature is not None:
            kwargs["temperature"] = temperature
        else:
            kwargs["temperature"] = self._cfg.temperature

        try:
            async with self._client.messages.stream(**kwargs) as stream:
                async for text in stream.text_stream:
                    if text:
                        yield text
        except (APIConnectionError, APIStatusError, RateLimitError):
            log.warning("Anthropic streaming chat failed", exc_info=True)
            raise
