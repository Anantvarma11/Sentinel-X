"""
LangGraph assembly: AEGIS → parallel specialists (ARGUS, NETRA, conditional VIRUS)
→ RISKOS → STRYX → FINAL.

Parallelism is implemented via asyncio.gather inside the specialists node so the
graph stays a simple linear chain while still executing independent I/O-bound
work concurrently.
"""

from __future__ import annotations

import asyncio
from typing import Any

from langgraph.graph import END, START, StateGraph

from app.agents import (
    run_aegis,
    run_argus,
    run_netra,
    run_riskos,
    run_stryx,
    run_virus,
)
from app.graph.state import SentinelState
from app.logging_config import get_logger
from app.narrative import compose_final_report

log = get_logger("sentinel.workflow")

_compiled = None


def _nw(state: SentinelState) -> dict[str, Any] | None:
    snap = state.get("network_snapshot")
    return snap if isinstance(snap, dict) else None


async def node_aegis(state: SentinelState) -> dict[str, Any]:
    payload = await run_aegis(state["query"], network_snapshot=_nw(state))
    needs = bool(payload.get("needs_malware_analysis"))
    return {
        "needs_malware_analysis": needs,
        "agent_outputs": {"AEGIS": payload},
    }


async def node_specialists(state: SentinelState) -> dict[str, Any]:
    q = state["query"]
    nw = _nw(state)
    need_virus = bool(state.get("needs_malware_analysis"))

    async def _virus_branch() -> dict[str, Any]:
        if need_virus:
            return await run_virus(q, network_snapshot=nw)
        return {
            "agent": "VIRUS",
            "skipped": True,
            "reason": "Query not malware-related — VIRUS bypassed per AEGIS routing.",
        }

    argus_o, netra_o, virus_o = await asyncio.gather(
        run_argus(q, network_snapshot=nw),
        run_netra(q, network_snapshot=nw),
        _virus_branch(),
    )
    log.info(
        "Specialists completed (VIRUS active=%s)",
        need_virus,
    )
    return {
        "agent_outputs": {
            "ARGUS": argus_o,
            "NETRA": netra_o,
            "VIRUS": virus_o,
        },
    }


async def node_riskos(state: SentinelState) -> dict[str, Any]:
    merged = dict(state.get("agent_outputs", {}))
    risk = await run_riskos(merged)
    disagreement_summary = risk.get("disagreement_detail") or ""
    severity = str(risk.get("severity", "MEDIUM"))
    return {
        "agent_outputs": {"RISKOS": risk},
        "risk_score": severity,
        "disagreement_summary": disagreement_summary,
    }


async def node_stryx(state: SentinelState) -> dict[str, Any]:
    merged = dict(state.get("agent_outputs", {}))
    riskos = merged.get("RISKOS") or {}
    stryx_out = await run_stryx(
        state["query"],
        riskos,
        merged,
        network_snapshot=_nw(state),
    )
    actions = list(stryx_out.get("actions") or [])
    return {
        "agent_outputs": {"STRYX": stryx_out},
        "actions": actions,
    }


async def node_final(state: SentinelState) -> dict[str, Any]:
    """Compose operator-facing narrative and persist FINAL bookkeeping."""
    merged = dict(state.get("agent_outputs", {}))
    nw = _nw(state)
    riskos = merged.get("RISKOS") or {}
    disc = state.get("disagreement_summary") or riskos.get("disagreement_detail")

    final_text = compose_final_report(
        state["query"],
        merged,
        str(state.get("risk_score", "UNKNOWN")),
        str(disc) if disc else None,
        nw,
        mode_label="AEGIS orchestration",
    )
    log.info("FINAL narrative assembled (%d chars)", len(final_text))
    return {
        "agent_outputs": {"FINAL": {"agent": "FINAL", "narrative": final_text}},
        "final_response": final_text,
    }


def build_graph() -> StateGraph:
    graph = StateGraph(SentinelState)
    graph.add_node("aegis", node_aegis)
    graph.add_node("specialists", node_specialists)
    graph.add_node("riskos", node_riskos)
    graph.add_node("stryx", node_stryx)
    graph.add_node("final", node_final)

    graph.add_edge(START, "aegis")
    graph.add_edge("aegis", "specialists")
    graph.add_edge("specialists", "riskos")
    graph.add_edge("riskos", "stryx")
    graph.add_edge("stryx", "final")
    graph.add_edge("final", END)
    return graph


def get_compiled_graph():
    global _compiled
    if _compiled is None:
        _compiled = build_graph().compile()
    return _compiled
