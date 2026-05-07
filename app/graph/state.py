"""
Graph state for Sentinel-X.

Core fields match the specification; extra keys support routing, disagreement
resolution, and API response shaping without bloating the public contract.
"""

from __future__ import annotations

from typing import Annotated, Any, NotRequired, TypedDict


def _merge_outputs(
    left: dict[str, Any] | None, right: dict[str, Any] | None
) -> dict[str, Any]:
    merged: dict[str, Any] = {}
    if left:
        merged.update(left)
    if right:
        merged.update(right)
    return merged


class SentinelState(TypedDict):
    """Primary LangGraph state."""

    query: str
    agent_outputs: Annotated[dict[str, Any], _merge_outputs]
    risk_score: NotRequired[str]
    final_response: NotRequired[str]
    # Routing / orchestration (internal)
    needs_malware_analysis: NotRequired[bool]
    disagreement_summary: NotRequired[str]
    actions: NotRequired[list[str]]
    # Public egress snapshot (geo/ASN); see disclaimer inside payload — not LAN telemetry.
    network_snapshot: NotRequired[dict[str, Any]]
