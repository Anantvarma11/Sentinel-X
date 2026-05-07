"""VIRUS — malware behavior and host compromise indicators."""

from __future__ import annotations

import json
from typing import Any

from app.agents.heuristics import MALWARE_TERMS, coarse_signal_strength
from app.llm.router import chat_completion_json
from app.llm.prompts import VIRUS_SYSTEM
from app.llm.schema_utils import norm_band
from app.logging_config import get_logger
from app.services.network_snapshot_core import format_network_block

log = get_logger("sentinel.virus")


def _heuristic_virus(query: str, network_snapshot: dict[str, Any] | None = None) -> dict[str, Any]:
    q = query.lower()
    persistence = any(
        x in q
        for x in (
            "persistence",
            "registry run key",
            "scheduled task",
            "cron",
            "startup",
            "service install",
        )
    )
    priv_esc = any(
        x in q
        for x in (
            "privilege escalation",
            "token",
            "uac bypass",
            "sudo",
            "local admin",
        )
    )

    behavior_band = coarse_signal_strength(query, MALWARE_TERMS)
    ms = network_snapshot.get("malware_scan") if isinstance(network_snapshot, dict) else None
    yr = network_snapshot.get("yara_scan") if isinstance(network_snapshot, dict) else None
    clam_positive = isinstance(ms, dict) and int(ms.get("infected_count") or 0) > 0
    yara_positive = isinstance(yr, dict) and int(yr.get("match_count") or 0) > 0
    scan_positive = clam_positive or yara_positive
    if scan_positive and behavior_band in ("NONE", "LOW"):
        behavior_band = "HIGH"

    return {
        "agent": "VIRUS",
        "persistence_indicators": persistence,
        "privilege_escalation_indicators": priv_esc,
        "behavioral_band": behavior_band,
        "malware_scan_positive": scan_positive,
        "clamav_positive": clam_positive,
        "yara_positive": yara_positive,
        "summary": "",
    }


async def run_virus(
    query: str,
    *,
    network_snapshot: dict[str, Any] | None = None,
) -> dict[str, Any]:
    seed = _heuristic_virus(query, network_snapshot)
    hints = {
        "deterministic_persistence_flag": seed["persistence_indicators"],
        "deterministic_privesc_flag": seed["privilege_escalation_indicators"],
        "deterministic_behavior_band_seed": seed["behavioral_band"],
        "clamav_positive_in_context": seed["clamav_positive"],
        "yara_matches_in_context": seed["yara_positive"],
        "any_security_tool_hit": seed["malware_scan_positive"],
    }
    user = (
        f"User query:\n{query}\n\nSeed_hints JSON:\n{json.dumps(hints, indent=2)}"
        f"{format_network_block(network_snapshot)}"
    )

    data = await chat_completion_json(VIRUS_SYSTEM, user)

    if "persistence_indicators" in data:
        seed["persistence_indicators"] = bool(data["persistence_indicators"])
    if "privilege_escalation_indicators" in data:
        seed["privilege_escalation_indicators"] = bool(data["privilege_escalation_indicators"])
    seed["behavioral_band"] = norm_band(
        data.get("behavioral_band"),
        str(seed["behavioral_band"]),
    )
    sm = data.get("summary")
    seed["summary"] = (
        sm.strip()
        if isinstance(sm, str) and sm.strip()
        else "VIRUS structured assessment; see behavioral indicators."
    )

    log.info("VIRUS output: %s", seed)
    return seed
