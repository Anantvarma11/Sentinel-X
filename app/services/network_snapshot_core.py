"""Shared network snapshot assembly (no HTTP framework imports)."""

from __future__ import annotations

import ipaddress
import json
from typing import Any

from app.config import Settings
from app.services.network_intel import enrich_public_ip
from app.logging_config import get_logger

log = get_logger("sentinel.network_snapshot")

DISCLAIMER = (
    "The `enrichment` field (when present) describes public egress metadata only — geo/ISP/ASN from an external "
    "database. It does not describe LAN discovery. Separately, this same JSON object may include "
    "`host_posture`, `probe_scan` (listeners, TCP probes, optional nmap), `malware_scan` (optional ClamAV), "
    "and `yara_scan` (optional YARA via sentinel-x-ai[security]) when enabled — operator-configured evidence for "
    "the AI to interpret; not implicit authorization to probe third parties."
)


async def assemble_network_snapshot(
    settings: Settings,
    *,
    observed_ip: str | None,
    ip_source: str,
    skip_public_lookup: bool,
) -> dict[str, Any]:
    """Build the JSON snapshot passed to agents from a resolved IP + policy flags."""
    snap: dict[str, Any] = {
        "disclaimer": DISCLAIMER,
        "observed_ip": observed_ip,
        "ip_source": ip_source,
        "enrichment": None,
    }

    if observed_ip is None:
        snap["note"] = "No public egress IP available; agents rely on query text (and any overrides you supply)."
        return snap

    try:
        addr = ipaddress.ip_address(observed_ip)
    except ValueError:
        snap["note"] = "Observed value is not a valid IP address."
        return snap

    if not addr.is_global:
        snap["note"] = (
            "Observed address is not globally routable (private/loopback/link-local). "
            "ASN/ISP enrichment is not applicable."
        )
        return snap

    if skip_public_lookup or not settings.public_ip_lookup_enabled:
        snap["note"] = "Public ASN/ISP enrichment skipped by flag or configuration."
        return snap

    snap["enrichment"] = await enrich_public_ip(observed_ip)
    return snap


def format_network_block(snapshot: dict[str, Any] | None) -> str:
    """Serialize snapshot for LLM user prompts."""
    if not snapshot:
        return ""
    return (
        "\n\nObserved_client_and_host_context (JSON; read disclaimers / notes inside each block):\n"
        f"{json.dumps(snapshot, indent=2, default=str)}"
    )
