"""
Local network/host/port probes for analyst context (stdlib + psutil; optional nmap).

Feeds structured results into the same JSON blob agents consume (`probe_scan`).
This is not a substitute for enterprise vuln scanning — operators must comply with policy.
"""

from __future__ import annotations

import asyncio
import shutil
import subprocess
from datetime import datetime, timezone
from typing import Any

import psutil

from app.config import Settings

DEFAULT_TCP_PORTS: list[int] = [
    21,
    22,
    23,
    25,
    53,
    80,
    110,
    135,
    139,
    143,
    443,
    445,
    993,
    995,
    1433,
    3306,
    3389,
    5432,
    5900,
    6379,
    8080,
    8443,
    9200,
    27017,
]


def _parse_port_csv(raw: str) -> list[int]:
    ports: list[int] = []
    for part in raw.split(","):
        p = part.strip()
        if not p:
            continue
        try:
            n = int(p)
            if 1 <= n <= 65535:
                ports.append(n)
        except ValueError:
            continue
    return sorted(set(ports))[:512]


def _parse_tcp_targets(raw: str, *, max_hosts: int = 24) -> list[str]:
    hosts: list[str] = []
    for part in raw.split(","):
        h = part.strip()
        if not h or len(h) > 253:
            continue
        if h not in hosts:
            hosts.append(h)
        if len(hosts) >= max_hosts:
            break
    return hosts


def _nmap_argv(profile: str, target: str) -> list[str]:
    p = (profile or "fast").strip().lower()
    if p == "service":
        core = ["-sT", "-sV", "-T4", "--top-ports", "1000", "--open", "-Pn"]
    elif p == "vuln":
        core = ["-sT", "-sV", "-T4", "--top-ports", "200", "--open", "-Pn", "--script", "vuln"]
    else:
        core = ["-sT", "-T4", "-F", "--open", "-Pn"]
    return ["nmap", *core, target.strip()]
    if not laddr:
        return "", None
    ip = getattr(laddr, "ip", None)
    port = getattr(laddr, "port", None)
    if ip is not None:
        return str(ip), int(port) if port is not None else None
    try:
        return str(laddr[0]), int(laddr[1]) if len(laddr) > 1 else None
    except (IndexError, TypeError, ValueError):
        return str(laddr), None


def collect_interfaces() -> list[dict[str, Any]]:
    try:
        stats = psutil.net_if_stats()
        addrs = psutil.net_if_addrs()
    except Exception as exc:
        return [{"error": str(exc)}]

    rows: list[dict[str, Any]] = []
    for name, addr_list in addrs.items():
        up = None
        try:
            if name in stats:
                up = bool(stats[name].isup)
        except Exception:
            pass
        addresses: list[dict[str, Any]] = []
        for a in addr_list:
            addresses.append(
                {
                    "family": str(a.family),
                    "address": a.address,
                    "netmask": getattr(a, "netmask", None) or "",
                }
            )
        rows.append({"interface": name, "is_up": up, "addresses": addresses})
    return sorted(rows, key=lambda r: r["interface"])


def collect_listeners() -> list[dict[str, Any]]:
    seen: set[tuple[str, int]] = set()
    out: list[dict[str, Any]] = []
    try:
        for c in psutil.net_connections(kind="inet"):
            if c.status != psutil.CONN_LISTEN:
                continue
            ip, port = _laddr_ip_port(c.laddr)
            if port is None:
                continue
            key = (ip, port)
            if key in seen:
                continue
            seen.add(key)
            out.append(
                {
                    "local_ip": ip,
                    "port": port,
                    "pid": c.pid,
                    "family": str(c.family),
                }
            )
    except (PermissionError, NotImplementedError, AttributeError, OSError, psutil.Error):
        return []

    return sorted(out, key=lambda r: (r["local_ip"], r["port"]))[:400]


async def _tcp_connect_ports(host: str, ports: list[int], *, timeout: float, concurrency: int) -> dict[str, Any]:
    sem = asyncio.Semaphore(concurrency)

    async def one(port: int) -> tuple[int, bool]:
        async with sem:
            try:
                conn = asyncio.open_connection(host, port)
                _reader, writer = await asyncio.wait_for(conn, timeout=timeout)
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
                return port, True
            except Exception:
                return port, False

    pairs = await asyncio.gather(*(one(p) for p in ports))
    open_ports = sorted({p for p, ok in pairs if ok})
    return {
        "host": host,
        "method": "asyncio_tcp_connect",
        "ports_checked": len(ports),
        "tcp_open": open_ports,
    }


def run_nmap_scan(target: str, *, timeout_sec: int, profile: str) -> dict[str, Any]:
    if not shutil.which("nmap"):
        return {"skipped": True, "reason": "nmap not found in PATH"}
    cmd = _nmap_argv(profile, target)
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            encoding="utf-8",
            errors="replace",
        )
        out = proc.stdout or ""
        err = proc.stderr or ""
        return {
            "profile": profile,
            "command": cmd,
            "returncode": proc.returncode,
            "stdout_tail": out[-60000:] if len(out) > 60000 else out,
            "stderr_tail": err[-4000:] if len(err) > 4000 else err,
        }
    except subprocess.TimeoutExpired:
        return {"error": "timeout", "command": cmd}
    except Exception as exc:
        return {"error": str(exc), "command": cmd}


def run_nmap_tcp_fast(target: str, *, timeout_sec: int) -> dict[str, Any]:
    """Backward-compatible wrapper — uses fast profile."""
    return run_nmap_scan(target, timeout_sec=timeout_sec, profile="fast")


async def build_probe_report(settings: Settings) -> dict[str, Any]:
    if not settings.sentinel_probe_scan_enabled:
        return {
            "enabled": False,
            "note": "Set SENTINEL_PROBE_SCAN_ENABLED=true to run local probes.",
        }

    ports = _parse_port_csv(settings.sentinel_probe_localhost_ports)
    if not ports:
        ports = list(DEFAULT_TCP_PORTS)

    report: dict[str, Any] = {
        "enabled": True,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "scope": "operator_host_local_probes",
        "note": (
            "Interfaces + listening sockets from psutil; localhost TCP connect sweep; "
            "optional extra TCP targets via SENTINEL_PROBE_TCP_TARGETS; optional nmap with profile. "
            "Only probe hosts/networks you are legally authorized to test."
        ),
        "interfaces": collect_interfaces(),
        "listening_sockets": collect_listeners(),
    }

    report["localhost_tcp"] = await _tcp_connect_ports(
        "127.0.0.1",
        ports,
        timeout=settings.sentinel_probe_connect_timeout_seconds,
        concurrency=int(settings.sentinel_probe_max_concurrency),
    )

    if settings.sentinel_probe_ipv6_localhost:
        try:
            report["localhost_tcp_ipv6"] = await _tcp_connect_ports(
                "::1",
                ports[: min(len(ports), 128)],
                timeout=settings.sentinel_probe_connect_timeout_seconds,
                concurrency=int(settings.sentinel_probe_max_concurrency),
            )
        except Exception as exc:
            report["localhost_tcp_ipv6"] = {"error": str(exc)}

    targets = _parse_tcp_targets(settings.sentinel_probe_tcp_targets)
    if targets:
        report["tcp_targets_note"] = (
            "TCP connect probes against configured targets — confirm authorization before enabling in production."
        )
        chunks = await asyncio.gather(
            *(
                _tcp_connect_ports(
                    host,
                    ports,
                    timeout=settings.sentinel_probe_connect_timeout_seconds,
                    concurrency=int(settings.sentinel_probe_max_concurrency),
                )
                for host in targets
            )
        )
        report["tcp_connect_extra_hosts"] = list(chunks)

    if settings.sentinel_nmap_enabled:
        target = (settings.sentinel_nmap_target or "").strip()
        if target:
            profile = (settings.sentinel_nmap_profile or "fast").strip().lower()
            if profile not in ("fast", "service", "vuln"):
                profile = "fast"
            report["nmap"] = await asyncio.to_thread(
                run_nmap_scan,
                target,
                timeout_sec=int(settings.sentinel_nmap_timeout_seconds),
                profile=profile,
            )
        else:
            report["nmap"] = {"skipped": True, "reason": "SENTINEL_NMAP_TARGET empty"}

    return report


async def merge_probe_scan(
    snapshot: dict[str, Any],
    settings: Settings,
    *,
    skipped_by_request: bool = False,
) -> dict[str, Any]:
    out = dict(snapshot)
    if skipped_by_request:
        out["probe_scan"] = {
            "enabled": False,
            "reason": "skipped_per_request",
            "note": "Probe scan omitted for this request (same toggle as host posture in UI/API).",
        }
        return out
    try:
        out["probe_scan"] = await build_probe_report(settings)
    except Exception as exc:
        out["probe_scan"] = {"enabled": True, "error": str(exc), "partial": True}
    return out


def format_probe_scan_markdown(probe: dict[str, Any] | None) -> str:
    """Human-readable summary for CLI/TUI (full JSON still lives in network_context)."""
    if not probe:
        return ""
    if probe.get("reason") == "skipped_per_request":
        return "## Probe scan report\n\n_Skipped for this run (API/UI opted out of local probes)._"
    if not probe.get("enabled"):
        return ""

    lines = [
        "## Probe scan report",
        "",
        f"_Generated (UTC): `{probe.get('generated_at_utc', '')}`_",
        "",
    ]

    loc = probe.get("localhost_tcp") or {}
    if isinstance(loc, dict) and loc.get("tcp_open") is not None:
        open_p = loc.get("tcp_open") or []
        lines.append(
            f"**Localhost TCP (`127.0.0.1`):** checked `{loc.get('ports_checked', '?')}` ports "
            f"— **open:** {', '.join(str(p) for p in open_p) or '_none in probe set_'}",
        )
        lines.append("")

    lst = probe.get("listening_sockets") or []
    if isinstance(lst, list):
        lines.append(f"**Listening sockets (sample):** `{len(lst)}` row(s) captured.")
        for row in lst[:24]:
            lines.append(f"- `{row.get('local_ip')}:{row.get('port')}` (pid {row.get('pid')})")
        if len(lst) > 24:
            lines.append(f"- _… {len(lst) - 24} more (see JSON / inspect full)_")
        lines.append("")

    ifaces = probe.get("interfaces") or []
    if isinstance(ifaces, list):
        lines.append(f"**Interfaces:** `{len(ifaces)}`")
        lines.append("")

    extras = probe.get("tcp_connect_extra_hosts") or []
    if isinstance(extras, list) and extras:
        lines.append("**Additional TCP connect probes** _(configured targets — authorization required)_")
        for row in extras[:16]:
            if not isinstance(row, dict):
                continue
            host = row.get("host", "?")
            open_p = row.get("tcp_open") or []
            lines.append(
                f"- `{host}`: open **{', '.join(str(p) for p in open_p) or '_none in probe set_'}** "
                f"({row.get('ports_checked', '?')} ports checked)",
            )
        lines.append("")

    nm = probe.get("nmap")
    if isinstance(nm, dict) and not nm.get("skipped") and not nm.get("error"):
        tail = str(nm.get("stdout_tail") or "")
        snippet = tail[-8000:] if len(tail) > 8000 else tail
        prof = nm.get("profile", "")
        prof_note = f" _(profile: `{prof}`)_" if prof else ""
        lines.append(f"### nmap (optional){prof_note}")
        lines.append("")
        lines.append("```")
        lines.append(snippet.strip() or "(empty)")
        lines.append("```")
        lines.append("")
    elif isinstance(nm, dict) and nm.get("error"):
        lines.append(f"_nmap: {nm.get('error')}_")
        lines.append("")

    lines.append(
        "_Agents receive the full structured `probe_scan` object in context JSON alongside host posture._",
    )
    return "\n".join(lines)
