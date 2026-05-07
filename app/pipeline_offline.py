"""Heuristic analysis path — no vendor API calls."""

from __future__ import annotations

from typing import Any

from app.agents.aegis import _default_plan
from app.agents.argus import _heuristic_argus
from app.agents.heuristics import is_malware_related
from app.agents.netra import _heuristic_netra
from app.agents.riskos import run_riskos
from app.agents.stryx_offline import build_offline_actions
from app.agents.virus import _heuristic_virus
from app.narrative import compose_final_report


async def run_analysis_offline(query: str, network_snapshot: dict[str, Any]) -> dict[str, Any]:
    q = query.strip()
    ms = network_snapshot.get("malware_scan") if isinstance(network_snapshot, dict) else None
    clam_hits = isinstance(ms, dict) and int(ms.get("infected_count") or 0) > 0
    yr = network_snapshot.get("yara_scan") if isinstance(network_snapshot, dict) else None
    yara_hits = isinstance(yr, dict) and int(yr.get("match_count") or 0) > 0
    needs_malware = is_malware_related(q) or clam_hits or yara_hits

    aegis = {
        "agent": "AEGIS",
        "plan": _default_plan(needs_malware),
        "needs_malware_analysis": needs_malware,
        "routing_notes": "Offline mode: routing from keyword heuristics only (no cloud LLM).",
        "llm_meta": {"mode": "offline_heuristic"},
    }

    argus = _heuristic_argus(q)
    argus["summary"] = (
        "Offline TI-style triage from query literals and keyword bands — "
        "not a substitute for live threat intel feeds."
    )

    netra = _heuristic_netra(q)
    netra["summary"] = (
        "Offline network narrative cues from text — no packet/log ingestion in this mode."
    )

    if needs_malware:
        virus = _heuristic_virus(q, network_snapshot)
        virus["summary"] = (
            "Offline malware-behavior heuristics from narrative"
            + (" + ClamAV positives in context." if clam_hits else "")
            + (" + YARA rule matches in context." if yara_hits else "")
            + " — integrate EDR for ground truth."
        )
    else:
        virus = {
            "agent": "VIRUS",
            "skipped": True,
            "reason": "Query not malware-related — VIRUS skipped in offline routing.",
        }

    merged: dict[str, Any] = {
        "AEGIS": aegis,
        "ARGUS": argus,
        "NETRA": netra,
        "VIRUS": virus,
    }

    riskos = await run_riskos(merged)
    merged["RISKOS"] = riskos

    actions = build_offline_actions(q, riskos, merged)
    merged["STRYX"] = {
        "agent": "STRYX",
        "actions": actions,
        "summary": "Offline rule-based response list.",
    }

    risk = str(riskos.get("severity", "MEDIUM")).upper()
    disagreement = riskos.get("disagreement_detail") or None

    narrative = compose_final_report(
        q,
        merged,
        risk,
        disagreement,
        network_snapshot,
        mode_label="offline heuristics",
    )

    return {
        "analysis": narrative,
        "risk": risk,
        "actions": actions,
        "network_context": network_snapshot,
        "mode": "offline",
    }
