"""HTTP request–based client IP resolution (FastAPI / Starlette)."""

from __future__ import annotations

import ipaddress
from typing import Any

from starlette.requests import Request

from app.config import Settings
from app.services.network_snapshot_core import assemble_network_snapshot
from app.logging_config import get_logger

log = get_logger("sentinel.http_network")


def resolve_observed_ip(
    request: Request,
    override: str | None,
    *,
    trust_forwarded_for: bool,
) -> tuple[str | None, str]:
    if override:
        o = override.strip()
        try:
            ipaddress.ip_address(o)
            return o, "client_supplied_override"
        except ValueError:
            log.warning("Ignoring invalid public_ip_override")
            return None, "invalid_override"

    if trust_forwarded_for:
        xff = request.headers.get("x-forwarded-for") or request.headers.get("X-Forwarded-For")
        if xff:
            first = xff.split(",")[0].strip()
            try:
                ipaddress.ip_address(first)
                return first, "forwarded_for_header"
            except ValueError:
                pass

    if request.client and request.client.host:
        host = request.client.host.strip()
        try:
            ipaddress.ip_address(host)
            return host, "direct_transport_peer"
        except ValueError:
            pass

    return None, "unknown"


async def build_network_snapshot(
    request: Request,
    settings: Settings,
    *,
    public_ip_override: str | None,
    skip_public_lookup: bool,
) -> dict[str, Any]:
    ip, source = resolve_observed_ip(
        request,
        public_ip_override,
        trust_forwarded_for=settings.trust_forwarded_for,
    )
    return await assemble_network_snapshot(
        settings,
        observed_ip=ip,
        ip_source=source,
        skip_public_lookup=skip_public_lookup,
    )
