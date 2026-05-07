"""Rule-based actions when no cloud LLM is available."""

from __future__ import annotations

from typing import Any

_GUARD = (
    "Hold conflicting verdict as provisional: require secondary evidence "
    "(packet capture, auth logs, EDR timeline) before destructive response."
)


def build_offline_actions(
    query: str,
    riskos: dict[str, Any],
    agent_outputs: dict[str, Any],
) -> list[str]:
    severity = str(riskos.get("severity", "MEDIUM")).upper()
    disagreement = bool(riskos.get("disagreement"))

    actions: list[str] = [
        "Preserve artifacts (queries, log excerpts, hashes) with timestamps.",
        "Open a tracking ticket with current heuristic severity and confidence.",
    ]
    if disagreement:
        actions.insert(1, _GUARD)

    if severity in ("HIGH", "CRITICAL"):
        actions.extend(
            [
                "Isolate or segment affected hosts pending human validation.",
                "Rotate credentials mentioned in scope or adjacent systems.",
                "Hunt related IOCs in SIEM/EDR using literals extracted from the query.",
            ]
        )
    else:
        actions.extend(
            [
                "Schedule corroborating log review within your SLA.",
                "Validate firewall/WAF posture against patterns described.",
            ]
        )

    virus = agent_outputs.get("VIRUS")
    if isinstance(virus, dict) and virus.get("persistence_indicators"):
        actions.append("Review autoruns, scheduled tasks, and services on affected hosts.")
    if isinstance(virus, dict) and virus.get("privilege_escalation_indicators"):
        actions.append("Audit privileged sessions around the reported window.")

    netra = agent_outputs.get("NETRA")
    if isinstance(netra, dict) and netra.get("anomalies"):
        actions.append("Tune detections for scan/brute-force language if logs confirm.")

    argus = agent_outputs.get("ARGUS")
    if isinstance(argus, dict) and (argus.get("ip_candidates") or argus.get("domain_candidates")):
        actions.append("Enrich extracted IOCs via your TI feeds and policy.")

    actions.append(
        "Add a cloud LLM key (`sentinel-x configure`) for deeper reasoning — "
        "offline mode uses heuristics only."
    )
    actions.append(f"Re-evaluate with more context: {query[:240]!r}")
    return actions
