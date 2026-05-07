"""
Best-effort enrichment for the client's *public* egress IP.

Browsers cannot expose the user's LAN for scanning; this uses the address your
server sees (or the client supplies explicitly) and calls a public geo/ASN API.
"""

from __future__ import annotations

from typing import Any

import httpx

from app.logging_config import get_logger

log = get_logger("sentinel.network_intel")


async def enrich_public_ip(ip: str, *, timeout_seconds: float = 10.0) -> dict[str, Any]:
    """
    Resolve ISP/geo/ASN hints via ipwho.is (HTTPS, no API key for basic use).

    Rate limits and availability are governed by the third-party service; handle
    failures gracefully at call sites.
    """
    url = f"https://ipwho.is/{ip}"
    try:
        async with httpx.AsyncClient(timeout=timeout_seconds) as client:
            resp = await client.get(url)
            resp.raise_for_status()
            payload = resp.json()
    except (httpx.HTTPError, ValueError) as exc:
        log.warning("Public IP enrichment failed for %s", ip, exc_info=True)
        return {"success": False, "provider": "ipwho.is", "error": str(exc)}

    if not payload.get("success"):
        return {
            "success": False,
            "provider": "ipwho.is",
            "error": payload.get("message") or "lookup_unsuccessful",
            "raw": payload,
        }

    return {
        "success": True,
        "provider": "ipwho.is",
        "ip": payload.get("ip"),
        "continent": payload.get("continent"),
        "country": payload.get("country"),
        "region": payload.get("region"),
        "city": payload.get("city"),
        "isp": payload.get("isp"),
        "org": payload.get("org"),
        "asn": payload.get("asn"),
    }
