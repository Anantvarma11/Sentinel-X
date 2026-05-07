"""
AEGIS — orchestrator.

Plans specialist coverage, flags malware relevance for conditional VIRUS routing,
and seeds structured context downstream. Requires a configured LLM (see `sentinel-x configure`).
"""

from __future__ import annotations

import json
from typing import Any

from app.agents.heuristics import is_malware_related
from app.llm.router import chat_completion_json
from app.llm.prompts import AEGIS_SYSTEM
from app.llm.active_llm import resolve_active_llm_config
from app.logging_config import get_logger
from app.services.network_snapshot_core import format_network_block

log = get_logger("sentinel.aegis")


async def run_aegis(
    query: str,
    *,
    network_snapshot: dict[str, Any] | None = None,
) -> dict[str, Any]:
    active = resolve_active_llm_config()
    heuristic_malware = is_malware_related(query)
    ms = network_snapshot.get("malware_scan") if isinstance(network_snapshot, dict) else None
    clam_positive = isinstance(ms, dict) and int(ms.get("infected_count") or 0) > 0
    yr = network_snapshot.get("yara_scan") if isinstance(network_snapshot, dict) else None
    yara_positive = isinstance(yr, dict) and int(yr.get("match_count") or 0) > 0
    hints = json.dumps(
        {
            "keyword_malware_cues_detected": heuristic_malware,
            "clamav_positive_in_context": clam_positive,
            "yara_matches_in_context": yara_positive,
        },
        indent=2,
    )
    user_blob = (
        f"User query:\n{query}\n\nNon-authoritative heuristic cue:\n{hints}"
        f"{format_network_block(network_snapshot)}"
    )

    data = await chat_completion_json(AEGIS_SYSTEM, user_blob)

    model_malware = bool(data.get("needs_malware_analysis"))
    needs_malware = model_malware or heuristic_malware or clam_positive or yara_positive

    routing_notes = (
        str(data.get("routing_notes") or "").strip()
        or (
            "Parallel TI + network specialists; VIRUS engaged when malware semantics "
            "or heuristic cues indicate host compromise relevance."
        )
    )

    raw_plan = data.get("plan")
    if isinstance(raw_plan, dict):
        plan = {
            "ARGUS": bool(raw_plan.get("ARGUS", True)),
            "NETRA": bool(raw_plan.get("NETRA", True)),
            "VIRUS": bool(raw_plan.get("VIRUS", needs_malware)),
            "RISKOS": bool(raw_plan.get("RISKOS", True)),
            "STRYX": bool(raw_plan.get("STRYX", True)),
        }
        plan["VIRUS"] = plan["VIRUS"] or needs_malware
    else:
        plan = _default_plan(needs_malware)

    payload = {
        "agent": "AEGIS",
        "plan": plan,
        "needs_malware_analysis": needs_malware,
        "routing_notes": routing_notes,
        "llm_meta": {
            "provider": active.provider.value,
            "agent_model_required": True,
        },
    }
    log.info("AEGIS plan: %s", json.dumps(plan))
    return payload


def _default_plan(needs_malware: bool) -> dict[str, bool]:
    return {
        "ARGUS": True,
        "NETRA": True,
        "VIRUS": needs_malware,
        "RISKOS": True,
        "STRYX": True,
    }
