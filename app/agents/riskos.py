"""
RISKOS — fusion, severity, confidence, and disagreement handling.

When specialists materially disagree, we apply a conservative posture (elevated
severity floor) while lowering stated confidence so operators know to verify.
"""

from __future__ import annotations

from typing import Any

from app.logging_config import get_logger

log = get_logger("sentinel.riskos")

_BAND_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
_SEVERITY_LABELS = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]


def _band_to_ord(val: str | None) -> int | None:
    if not val:
        return None
    return _BAND_ORDER.get(str(val).lower())


def _compute_disagreement(signals: list[tuple[str, int]]) -> tuple[bool, str]:
    """Detect divergence across agents; return flag and human-readable rationale."""
    if len(signals) < 2:
        return False, ""
    values = [v for _, v in signals]
    spread = max(values) - min(values)
    if spread >= 2:
        hi = [name for name, v in signals if v == max(values)]
        lo = [name for name, v in signals if v == min(values)]
        note = (
            f"Material disagreement: {', '.join(hi)} elevated vs {', '.join(lo)} "
            f"more benign — escalate for corroboration."
        )
        return True, note
    return False, ""


async def run_riskos(agent_outputs: dict[str, Any]) -> dict[str, Any]:
    argus = agent_outputs.get("ARGUS") or {}
    netra = agent_outputs.get("NETRA") or {}
    virus = agent_outputs.get("VIRUS") or {}

    signals: list[tuple[str, int]] = []
    if isinstance(argus, dict):
        r = _band_to_ord(argus.get("reputation_focus"))
        if r is not None:
            signals.append(("ARGUS", r))
    if isinstance(netra, dict):
        r = _band_to_ord(netra.get("traffic_anomaly_band"))
        if r is not None:
            signals.append(("NETRA", r))

    virus_skipped = isinstance(virus, dict) and virus.get("skipped")
    if isinstance(virus, dict) and not virus_skipped:
        r = _band_to_ord(virus.get("behavioral_band"))
        if r is not None:
            signals.append(("VIRUS", r))

    if not signals:
        fused_ord = 1
        disagreement = False
        disagreement_note = ""
    else:
        fused_ord = max(v for _, v in signals)
        disagreement, disagreement_note = _compute_disagreement(signals)
        # Conservative reconciliation: disagreement widens exposure assumption.
        if disagreement:
            fused_ord = min(3, fused_ord + 1)

    confidence = 0.88
    if disagreement:
        confidence -= 0.12
    if virus_skipped:
        confidence -= 0.05

    severity = _SEVERITY_LABELS[fused_ord]

    out = {
        "agent": "RISKOS",
        "severity": severity,
        "confidence": round(max(0.35, min(0.97, confidence)), 3),
        "signals_used": [{"agent": n, "ordinal": v} for n, v in signals],
        "disagreement": disagreement,
        "disagreement_detail": disagreement_note or None,
        "virus_skipped": bool(virus_skipped),
        "summary": (
            "Fused ordinal threat posture from available specialists with "
            "conservative bump when agents diverge."
        ),
    }
    log.info("RISKOS output: %s", out)
    return out
