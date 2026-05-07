"""CLI/local snapshot: egress probe + optional override (no Starlette Request)."""

from __future__ import annotations

import ipaddress
from typing import Any

from app.config import Settings
from app.services.egress_probe import probe_public_ipv4
from app.services.host_posture import merge_host_posture
from app.services.network_snapshot_core import assemble_network_snapshot
from app.services.probe_scan import merge_probe_scan
from app.services.malware_scan import merge_malware_scan
from app.services.yara_scan import merge_yara_scan
from app.logging_config import get_logger

log = get_logger("sentinel.cli_network")


async def build_cli_network_snapshot(
    settings: Settings,
    *,
    public_ip_override: str | None,
    skip_public_lookup: bool,
    offline_network: bool,
    include_local_host_scan: bool = True,
) -> dict[str, Any]:
    """
    offline_network: no external HTTP (no ipify, no ipwho) — snapshot is query-only context.
    """
    ip: str | None = None
    source = "unknown"

    if public_ip_override:
        o = public_ip_override.strip()
        try:
            ipaddress.ip_address(o)
            ip = o
            source = "cli_override"
        except ValueError:
            log.warning("Ignoring invalid --public-ip")

    if ip is None and not offline_network:
        probed = await probe_public_ipv4()
        if probed:
            ip = probed
            source = "local_egress_probe_ipify"

    # Offline or probe failed: still assemble (notes enrichment path)
    skip_enrich = skip_public_lookup or offline_network
    snap = await assemble_network_snapshot(
        settings,
        observed_ip=ip,
        ip_source=source,
        skip_public_lookup=skip_enrich,
    )
    skip_local = not include_local_host_scan
    snap = merge_host_posture(snap, settings, skipped_by_request=skip_local)
    snap = await merge_probe_scan(snap, settings, skipped_by_request=skip_local)
    snap = await merge_malware_scan(snap, settings, skipped_by_request=skip_local)
    return await merge_yara_scan(snap, settings, skipped_by_request=skip_local)
