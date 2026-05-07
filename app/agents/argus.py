"""ARGUS — threat intelligence style signals from the query text."""

from __future__ import annotations

import json
from typing import Any

from app.agents.heuristics import (
    TI_TERMS,
    coarse_signal_strength,
    extract_domains,
    extract_ips,
)
from app.llm.router import chat_completion_json
from app.llm.prompts import ARGUS_SYSTEM
from app.llm.schema_utils import norm_band
from app.logging_config import get_logger
from app.services.network_snapshot_core import format_network_block

log = get_logger("sentinel.argus")


def _heuristic_argus(query: str) -> dict[str, Any]:
    ips = extract_ips(query)
    domains = extract_domains(query)
    patterns: list[str] = []
    q_low = query.lower()
    if "apt" in q_low or "ttps" in q_low:
        patterns.append("possible_campaign_or_ttp_language")
    if "cve-" in q_low:
        patterns.append("cve_reference_detected")
    if ips:
        patterns.append("ipv4_literals_present_for_reputation_lookup")
    if domains:
        patterns.append("fqdn_literals_present_for_reputation_lookup")

    ti_band = coarse_signal_strength(query, TI_TERMS)
    if ips or domains:
        rank = {"low": 0, "medium": 1, "high": 2, "critical": 3}
        rev = {v: k for k, v in rank.items()}
        boosted = min(3, rank.get(ti_band, 0) + 1)
        ti_band = rev[boosted]

    return {
        "agent": "ARGUS",
        "ip_candidates": ips[:16],
        "domain_candidates": domains[:16],
        "known_pattern_hits": patterns,
        "reputation_focus": ti_band,
        "summary": "",
    }


async def run_argus(
    query: str,
    *,
    network_snapshot: dict[str, Any] | None = None,
) -> dict[str, Any]:
    base = _heuristic_argus(query)
    hints = {
        "ip_candidates": base["ip_candidates"],
        "domain_candidates": base["domain_candidates"],
        "deterministic_pattern_tags": base["known_pattern_hits"],
        "deterministic_reputation_seed": base["reputation_focus"],
    }
    user = (
        f"User query:\n{query}\n\nIOC_hints JSON:\n{json.dumps(hints, indent=2)}"
        f"{format_network_block(network_snapshot)}"
    )

    data = await chat_completion_json(ARGUS_SYSTEM, user)

    kh = data.get("known_pattern_hits")
    if isinstance(kh, list):
        merged = list(dict.fromkeys([*base["known_pattern_hits"], *[str(x) for x in kh]]))
        base["known_pattern_hits"] = merged[:24]

    base["reputation_focus"] = norm_band(data.get("reputation_focus"), str(base["reputation_focus"]))
    sm = data.get("summary")
    base["summary"] = (
        sm.strip()
        if isinstance(sm, str) and sm.strip()
        else "ARGUS structured assessment; see pattern tags and reputation_focus."
    )

    log.info("ARGUS output: %s", base)
    return base
