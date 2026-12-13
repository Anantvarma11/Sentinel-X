import asyncio

import httpx
import openai
import pytest

from app.llm.active_llm import ActiveLLMConfig, ProviderId
from app.llm.providers.anthropic_provider import AnthropicLLMProvider
from app.llm.providers.openai_compat import OpenAICompatibleProvider
from app.llm.router import _make_provider, chat_completion_json
from app.llm.vendor_errors import (
    classify_vendor_failure,
    format_vendor_failure_banner,
    should_fallback_to_heuristic,
    suggested_http_status,
)


def _cfg(provider: ProviderId) -> ActiveLLMConfig:
    return ActiveLLMConfig(
        provider=provider,
        api_key="test-key",
        api_base=None,
        model="m",
        chat_model="m",
        timeout_seconds=5.0,
        max_tokens=16,
        temperature=0.0,
    )


@pytest.mark.parametrize(
    ("provider", "cls"),
    [
        (ProviderId.ANTHROPIC, AnthropicLLMProvider),
        (ProviderId.OPENAI, OpenAICompatibleProvider),
        (ProviderId.DEEPSEEK, OpenAICompatibleProvider),
    ],
)
def test_router_picks_provider_class(provider, cls):
    assert isinstance(_make_provider(_cfg(provider)), cls)


def test_openai_compatible_provider_rejects_anthropic():
    with pytest.raises(ValueError):
        OpenAICompatibleProvider(_cfg(ProviderId.ANTHROPIC))


def test_router_refuses_without_configuration():
    with pytest.raises(RuntimeError, match="No LLM configured"):
        asyncio.run(chat_completion_json("system", "user"))


def _status_error(code: int, message: str = "error") -> openai.APIStatusError:
    request = httpx.Request("POST", "https://api.example.test/v1/chat/completions")
    response = httpx.Response(code, request=request)
    return openai.APIStatusError(message, response=response, body=None)


def test_plain_exception_is_not_a_vendor_failure():
    exc = ValueError("boom")
    assert classify_vendor_failure(exc) is None
    assert should_fallback_to_heuristic(exc) is False


@pytest.mark.parametrize(
    ("code", "kind", "falls_back"),
    [
        (402, "insufficient_balance", True),
        (401, "authentication", True),
        (403, "permission", True),
        (429, "rate_limit", True),
        (500, "unknown_http", False),
    ],
)
def test_classify_vendor_status_codes(code, kind, falls_back):
    exc = _status_error(code)
    vf = classify_vendor_failure(exc)
    assert vf is not None
    assert vf.kind == kind
    assert should_fallback_to_heuristic(exc) is falls_back


def test_insufficient_balance_detected_from_message_in_cause_chain():
    try:
        try:
            raise RuntimeError("Insufficient Balance on account")
        except RuntimeError as inner:
            raise ValueError("graph failed") from inner
    except ValueError as outer:
        vf = classify_vendor_failure(outer)
    assert vf is not None and vf.kind == "insufficient_balance"


def test_failure_banner_and_http_status():
    exc = _status_error(402)
    assert "insufficient balance" in format_vendor_failure_banner(exc).lower()
    assert suggested_http_status(exc) == 402
