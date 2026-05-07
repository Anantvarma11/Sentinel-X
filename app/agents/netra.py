"""NETRA — log / traffic anomaly heuristics."""

from __future__ import annotations

import json
from typing import Any

from app.agents.heuristics import NETWORK_TERMS, coarse_signal_strength
from app.llm.router import chat_completion_json
from app.llm.prompts import NETRA_SYSTEM
from app.llm.schema_utils import norm_band
from app.logging_config import get_logger
from app.services.network_snapshot_core import format_network_block

log = get_logger("sentinel.netra")


def _heuristic_netra(query: str) -> dict[str, Any]:
    q = query.lower()
    anomalies: list[str] = []
    if "brute force" in q or "failed login" in q or "auth failure" in q:
        anomalies.append("brute_force_pattern_language")
    if "scan" in q or "port" in q:
        anomalies.append("recon_or_scan_language")
    if "spike" in q or "surge" in q or "ddos" in q:
        anomalies.append("volume_anomaly_language")

    net_band = coarse_signal_strength(query, NETWORK_TERMS)
    return {
        "agent": "NETRA",
        "anomalies": anomalies,
        "traffic_anomaly_band": net_band,
        "summary": "",
    }


async def run_netra(
    query: str,
    *,
    network_snapshot: dict[str, Any] | None = None,
) -> dict[str, Any]:
    seed = _heuristic_netra(query)
    hints = {
        "deterministic_anomaly_tags": seed["anomalies"],
        "deterministic_traffic_band_seed": seed["traffic_anomaly_band"],
    }
    user = (
        f"User query:\n{query}\n\nSeed_hints JSON:\n{json.dumps(hints, indent=2)}"
        f"{format_network_block(network_snapshot)}"
    )

    data = await chat_completion_json(NETRA_SYSTEM, user)

    an = data.get("anomalies")
    if isinstance(an, list):
        merged = list(dict.fromkeys([*seed["anomalies"], *[str(x) for x in an]]))
        seed["anomalies"] = merged[:24]

    seed["traffic_anomaly_band"] = norm_band(
        data.get("traffic_anomaly_band"),
        str(seed["traffic_anomaly_band"]),
    )
    sm = data.get("summary")
    seed["summary"] = (
        sm.strip()
        if isinstance(sm, str) and sm.strip()
        else "NETRA structured assessment; see anomalies and traffic_anomaly_band."
    )

    log.info("NETRA output: %s", seed)
    return seed
