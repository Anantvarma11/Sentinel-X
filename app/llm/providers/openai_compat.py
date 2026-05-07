"""
OpenAI Chat Completions API — used for OpenAI GPT and DeepSeek (same SDK shape).

Import pattern mirrors Anthropic: construct async client from resolved ActiveLLMConfig.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any

from openai import APIConnectionError, APIStatusError, AsyncOpenAI, RateLimitError

from app.llm.active_llm import ActiveLLMConfig, ProviderId
from app.llm.json_utils import parse_json_object
from app.logging_config import get_logger

log = get_logger("sentinel.llm.openai_compat")


class OpenAICompatibleProvider:
    """GPT or DeepSeek via `openai.AsyncOpenAI`."""

    def __init__(self, cfg: ActiveLLMConfig) -> None:
        if cfg.provider not in (ProviderId.OPENAI, ProviderId.DEEPSEEK):
            raise ValueError("OpenAICompatibleProvider expects openai or deepseek")
        self._cfg = cfg
        self._client = AsyncOpenAI(
            api_key=cfg.api_key,
            base_url=cfg.openai_compatible_base_url(),
            timeout=cfg.timeout_seconds,
        )

    async def complete_json(self, system_prompt: str, user_prompt: str) -> dict[str, Any]:
        try:
            resp = await self._client.chat.completions.create(
                model=self._cfg.model,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                temperature=self._cfg.temperature,
                max_tokens=self._cfg.max_tokens,
            )
        except (APIConnectionError, APIStatusError, RateLimitError):
            log.warning("OpenAI-compatible completion failed", exc_info=True)
            raise

        content = (resp.choices[0].message.content or "").strip()
        if not content:
            raise ValueError("Empty completion from OpenAI-compatible provider")
        try:
            return parse_json_object(content)
        except Exception:
            log.warning("Non-JSON model output (snippet): %s", content[:500])
            raise

    async def complete_chat(
        self,
        messages: list[dict[str, str]],
        *,
        max_tokens: int | None,
        temperature: float | None,
    ) -> str:
        model = self._cfg.chat_model or self._cfg.model
        try:
            resp = await self._client.chat.completions.create(
                model=model,
                messages=messages,
                temperature=self._cfg.temperature if temperature is None else temperature,
                max_tokens=max_tokens if max_tokens is not None else self._cfg.max_tokens,
            )
        except (APIConnectionError, APIStatusError, RateLimitError):
            log.warning("OpenAI-compatible chat failed", exc_info=True)
            raise

        content = (resp.choices[0].message.content or "").strip()
        if not content:
            raise ValueError("Empty chat completion")
        return content

    async def stream_chat(
        self,
        messages: list[dict[str, str]],
        *,
        max_tokens: int | None,
        temperature: float | None,
    ) -> AsyncIterator[str]:
        model = self._cfg.chat_model or self._cfg.model
        try:
            stream = await self._client.chat.completions.create(
                model=model,
                messages=messages,
                temperature=self._cfg.temperature if temperature is None else temperature,
                max_tokens=max_tokens if max_tokens is not None else self._cfg.max_tokens,
                stream=True,
            )
        except (APIConnectionError, APIStatusError, RateLimitError):
            log.warning("OpenAI-compatible streaming chat failed", exc_info=True)
            raise

        async for chunk in stream:
            choices = getattr(chunk, "choices", None) or []
            if not choices:
                continue
            delta = getattr(choices[0], "delta", None)
            piece = getattr(delta, "content", None) if delta is not None else None
            if piece:
                yield piece
