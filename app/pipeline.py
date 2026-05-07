"""Shared async entry points for HTTP API and CLI."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator
from typing import Any

from app.config import Settings, get_settings
from app.graph.workflow import get_compiled_graph
from app.llm.active_llm import assert_llm_ready, llm_is_configured
from app.llm.vendor_errors import (
    classify_vendor_failure,
    format_vendor_failure_banner,
    should_fallback_to_heuristic,
)
from app.llm.prompts import CHAT_ASSISTANT_SYSTEM
from app.llm.router import chat_completion_text, chat_completion_text_stream
from app.pipeline_offline import run_analysis_offline
from app.logging_config import get_logger
from app.services.network_snapshot_core import format_network_block
from app.storage.sqlite_store import (
    format_session_recall_for_prompt,
    normalize_session_id,
    record_analysis_run,
    record_session_turn,
)

log = get_logger("sentinel.pipeline")

_OFFLINE_CHAT = """\
I'm running in **offline mode** (no cloud LLM API key on this machine).

What I can do now:
- Run **`sentinel-x analyze "…"`** — heuristic multi-agent triage works without a vendor key when fallback is enabled.
- Run **`sentinel-x configure`** — add Claude, GPT, or DeepSeek for full reasoning and this chat.

Quick checks: **`sentinel-x doctor`** · **`sentinel-x history`** (saved analyses)

Tell me your scenario anyway — I'll give short generic guidance, but prefer `analyze` for structured risk + actions.
"""


def _use_offline_analysis() -> bool:
    s = get_settings()
    return bool(s.sentinel_offline) or (
        bool(s.sentinel_heuristic_fallback) and not llm_is_configured()
    )


def _with_session_recall(
    network_snapshot: dict[str, Any],
    settings: Settings,
    session_id: str | None,
) -> dict[str, Any]:
    ctx = dict(network_snapshot)
    sid = normalize_session_id(session_id)
    if not sid or not settings.sentinel_session_memory_enabled:
        return ctx
    recall = format_session_recall_for_prompt(settings, sid)
    if recall:
        ctx["session_recall"] = recall
    return ctx


async def run_analysis(
    query: str,
    network_snapshot: dict[str, Any],
    *,
    session_id: str | None = None,
) -> dict[str, Any]:
    settings = get_settings()
    ctx = _with_session_recall(network_snapshot, settings, session_id)
    sid = normalize_session_id(session_id)

    if _use_offline_analysis():
        out = await run_analysis_offline(query, ctx)
        mode = "offline"
    else:
        assert_llm_ready()
        graph = get_compiled_graph()
        initial: dict[str, Any] = {
            "query": query.strip(),
            "agent_outputs": {},
            "network_snapshot": ctx,
        }
        try:
            result = await graph.ainvoke(initial)
        except Exception as exc:
            if (
                settings.sentinel_fallback_on_vendor_error
                and settings.sentinel_heuristic_fallback
                and not settings.sentinel_offline
                and should_fallback_to_heuristic(exc)
            ):
                log.warning("Vendor LLM analyze failed; falling back to offline heuristics", exc_info=True)
                out = await run_analysis_offline(query, ctx)
                out["mode"] = "offline_fallback"
                out["analysis"] = format_vendor_failure_banner(exc) + "\n\n" + out["analysis"]
                mode = "offline_fallback"
            else:
                raise
        else:
            analysis = str(result.get("final_response") or "").strip()
            risk = str(result.get("risk_score") or "UNKNOWN").upper()
            actions = list(result.get("actions") or [])
            out = {
                "analysis": analysis,
                "risk": risk,
                "actions": actions,
                "network_context": ctx,
                "mode": "llm",
            }
            mode = "llm"

    if settings.sentinel_db_enabled:
        await asyncio.to_thread(
            record_analysis_run,
            settings,
            mode=mode,
            query=query.strip(),
            risk=out["risk"],
            analysis_text=out["analysis"],
            network_snapshot=out.get("network_context"),
            session_id=sid,
        )

    if sid and settings.sentinel_session_memory_enabled:
        await asyncio.to_thread(
            record_session_turn,
            settings,
            session_id=sid,
            kind="analyze",
            query=query.strip(),
            risk=out["risk"],
            actions=out["actions"],
            excerpt=out["analysis"][:8000],
        )

    return out


async def run_chat_turn(
    message: str,
    *,
    history: list[tuple[str, str]],
    network_snapshot: dict[str, Any],
    session_id: str | None = None,
) -> str:
    """history: (role, content) with role in user|assistant."""
    settings = get_settings()
    sid = normalize_session_id(session_id)
    snap = _with_session_recall(network_snapshot, settings, sid)

    if settings.sentinel_offline or not llm_is_configured():
        text = _OFFLINE_CHAT.strip()
        if sid and settings.sentinel_session_memory_enabled:
            await asyncio.to_thread(
                record_session_turn,
                settings,
                session_id=sid,
                kind="chat",
                query=message.strip(),
                risk="OFFLINE",
                actions=[],
                excerpt=text[:8000],
            )
        return text

    assert_llm_ready()
    sys_content = CHAT_ASSISTANT_SYSTEM + format_network_block(snap)
    messages: list[dict[str, str]] = [{"role": "system", "content": sys_content}]
    for role, content in history[-24:]:
        if role not in ("user", "assistant"):
            continue
        messages.append({"role": role, "content": content})
    messages.append({"role": "user", "content": message.strip()})
    try:
        reply = await chat_completion_text(messages)
    except Exception as exc:
        if (
            settings.sentinel_fallback_on_vendor_error
            and settings.sentinel_heuristic_fallback
            and not settings.sentinel_offline
            and should_fallback_to_heuristic(exc)
        ):
            log.warning("Vendor LLM chat failed; returning offline guidance", exc_info=True)
            vf = classify_vendor_failure(exc)
            prefix = f"_{vf.summary}_\n\n" if vf else ""
            reply = prefix + _OFFLINE_CHAT.strip()
        else:
            raise

    if sid and settings.sentinel_session_memory_enabled:
        await asyncio.to_thread(
            record_session_turn,
            settings,
            session_id=sid,
            kind="chat",
            query=message.strip(),
            risk="CHAT",
            actions=[],
            excerpt=reply[:8000],
        )
    return reply


async def run_chat_turn_stream(
    message: str,
    *,
    history: list[tuple[str, str]],
    network_snapshot: dict[str, Any],
    session_id: str | None = None,
) -> AsyncGenerator[str, None]:
    settings = get_settings()
    sid = normalize_session_id(session_id)
    snap = _with_session_recall(network_snapshot, settings, sid)

    if settings.sentinel_offline or not llm_is_configured():
        text = _OFFLINE_CHAT.strip()
        if sid and settings.sentinel_session_memory_enabled:
            await asyncio.to_thread(
                record_session_turn,
                settings,
                session_id=sid,
                kind="chat",
                query=message.strip(),
                risk="OFFLINE",
                actions=[],
                excerpt=text[:8000],
            )
        yield text
        return

    assert_llm_ready()
    sys_content = CHAT_ASSISTANT_SYSTEM + format_network_block(snap)
    messages: list[dict[str, str]] = [{"role": "system", "content": sys_content}]
    for role, content in history[-24:]:
        if role not in ("user", "assistant"):
            continue
        messages.append({"role": role, "content": content})
    messages.append({"role": "user", "content": message.strip()})

    buf: list[str] = []
    try:
        async for chunk in chat_completion_text_stream(messages):
            buf.append(chunk)
            yield chunk
    except Exception as exc:
        if (
            settings.sentinel_fallback_on_vendor_error
            and settings.sentinel_heuristic_fallback
            and not settings.sentinel_offline
            and should_fallback_to_heuristic(exc)
        ):
            log.warning("Vendor LLM chat stream failed; returning offline guidance", exc_info=True)
            vf = classify_vendor_failure(exc)
            prefix = f"_{vf.summary}_\n\n" if vf else ""
            fallback = prefix + _OFFLINE_CHAT.strip()
            buf.append(fallback)
            yield fallback
        else:
            raise
    finally:
        full = "".join(buf)
        if sid and settings.sentinel_session_memory_enabled and full.strip():
            await asyncio.to_thread(
                record_session_turn,
                settings,
                session_id=sid,
                kind="chat",
                query=message.strip(),
                risk="CHAT",
                actions=[],
                excerpt=full[:8000],
            )
