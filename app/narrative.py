"""Assemble the operator-facing report text (shared by LangGraph FINAL node and offline pipeline)."""

from __future__ import annotations

from typing import Any


def compose_final_report(
    query: str,
    agent_outputs: dict[str, Any],
    risk_score: str,
    disagreement_summary: str | None,
    network_snapshot: dict[str, Any] | None,
    *,
    mode_label: str = "AEGIS orchestration",
) -> str:
    aegis = agent_outputs.get("AEGIS") or {}
    argus = agent_outputs.get("ARGUS") or {}
    netra = agent_outputs.get("NETRA") or {}
    virus = agent_outputs.get("VIRUS") or {}
    riskos = agent_outputs.get("RISKOS") or {}

    lines: list[str] = [
        f"Sentinel-X assessment ({mode_label})",
        "",
        f"Operator query: {query}",
        "",
    ]
    if network_snapshot:
        lines.extend(
            [
                "Observed public egress context (see disclaimer in payload — not a LAN scan):",
                f"- IP observed toward API: {network_snapshot.get('observed_ip')!s} "
                f"(source={network_snapshot.get('ip_source')!s})",
                f"- Note: {network_snapshot.get('note') or 'enrichment attached'}",
                "",
            ]
        )
        probe = network_snapshot.get("probe_scan") if isinstance(network_snapshot.get("probe_scan"), dict) else {}
        ms = network_snapshot.get("malware_scan") if isinstance(network_snapshot.get("malware_scan"), dict) else {}
        yr = network_snapshot.get("yara_scan") if isinstance(network_snapshot.get("yara_scan"), dict) else {}
        tool_bits: list[str] = []
        if probe.get("enabled"):
            tool_bits.append("port/interface probes (probe_scan JSON)")
        if int(ms.get("infected_count") or 0) > 0:
            tool_bits.append("ClamAV detections (malware_scan JSON)")
        if int(yr.get("match_count") or 0) > 0:
            tool_bits.append("YARA rule matches (yara_scan JSON)")
        if tool_bits:
            lines.extend(
                [
                    "Automated security tools reported signals: " + "; ".join(tool_bits) + ".",
                    "See the structured JSON blocks in the saved/network context — with an AI analyst enabled, ask for a plain-language explanation of severity and what to do next.",
                    "",
                ]
            )

    lines.extend(
        [
            "Specialist highlights:",
            f"- ARGUS: {argus.get('summary', '')}",
            f"- NETRA: {netra.get('summary', '')}",
        ]
    )
    if isinstance(virus, dict) and virus.get("skipped"):
        lines.append(f"- VIRUS: skipped ({virus.get('reason', 'policy')})")
    else:
        lines.append(f"- VIRUS: {virus.get('summary', '') if isinstance(virus, dict) else virus}")

    lines.extend(
        [
            "",
            f"Fused risk: {risk_score} (confidence {riskos.get('confidence', 'n/a')}).",
        ]
    )
    disc = disagreement_summary or riskos.get("disagreement_detail")
    if disc:
        lines.extend(["", f"Disagreement handling: {disc}"])

    lines.extend(
        [
            "",
            "AEGIS routing notes:",
            str(aegis.get("routing_notes", "")),
        ]
    )

    return "\n".join(lines)
