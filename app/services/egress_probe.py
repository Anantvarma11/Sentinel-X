"""Discover this machine's public IPv4 via a minimal egress probe (optional)."""

from __future__ import annotations

import ipaddress

import httpx

from app.logging_config import get_logger

log = get_logger("sentinel.egress_probe")

_IPIFY = "https://api.ipify.org"
_IPIFY_JSON = "https://api.ipify.org?format=json"


async def probe_public_ipv4(timeout_seconds: float = 8.0) -> str | None:
    """
    Best-effort public IPv4 as seen by ipify. No auth; respect corporate policies.
    """
    async with httpx.AsyncClient(timeout=timeout_seconds) as client:
        try:
            r = await client.get(_IPIFY_JSON)
            r.raise_for_status()
            data = r.json()
            ip = str(data.get("ip", "")).strip()
            ipaddress.ip_address(ip)
            return ip
        except (httpx.HTTPError, ValueError, KeyError, TypeError):
            log.debug("ipify JSON probe failed; trying plain body", exc_info=True)

        try:
            r = await client.get(_IPIFY)
            r.raise_for_status()
            ip = r.text.strip()
            ipaddress.ip_address(ip)
            return ip
        except (httpx.HTTPError, ValueError):
            log.warning("Could not determine public egress IP (offline-network or connectivity)")
            return None
