"""
Read-only local host summary for analyst context (psutil).

This is genuine machine-local telemetry: CPU/memory/disk/listeners/conns aggregates.
It is not a penetration test, CVE scan, or malware sweep — those need separate tools
and often elevated privileges.
"""

from __future__ import annotations

from datetime import datetime, timezone
import platform as py_platform
import sys
from typing import Any

import psutil

from app.config import Settings


def _safe_platform() -> str:
    try:
        return py_platform.platform()
    except Exception:
        return "unknown"


def _safe_hostname() -> str:
    try:
        return py_platform.node()
    except Exception:
        return "unknown"


def collect_host_posture(settings: Settings) -> dict[str, Any]:
    if not settings.sentinel_host_scan_enabled:
        return {
            "collected": False,
            "reason": "SENTINEL_HOST_SCAN_ENABLED=false",
        }

    note = (
        "Host posture snapshot only (resource + socket summaries). "
        "Does not inspect file contents, kernel modules, browser data, or neighbor hosts."
    )

    boot_iso: str | None
    try:
        boot_iso = datetime.fromtimestamp(psutil.boot_time(), tz=timezone.utc).isoformat()
    except Exception:
        boot_iso = None
        note += " Boot time blocked by OS policy."

    try:
        vm = psutil.virtual_memory()
        memory_percent_used = round(vm.percent, 2)
        memory_available_gb = round(vm.available / (1024**3), 2)
    except Exception:
        memory_percent_used = None
        memory_available_gb = None
        note += " Memory metrics blocked."

    try:
        swap = psutil.swap_memory()
        swap_percent_used = round(getattr(swap, "percent", 0.0) or 0.0, 2)
    except Exception:
        swap_percent_used = None
        note += " Swap metrics blocked."

    try:
        cpu_logical = psutil.cpu_count(logical=True)
    except Exception:
        cpu_logical = None

    disks: list[dict[str, Any]] = []
    try:
        seen_dev: set[str] = set()
        # Windows: include non-local partitions so removable/network volumes appear; POSIX keeps noise lower.
        disk_all = sys.platform == "win32"
        for part in psutil.disk_partitions(all=disk_all):
            dev = getattr(part, "device", "") or ""
            if dev in seen_dev:
                continue
            try:
                usage = psutil.disk_usage(part.mountpoint)
            except OSError:
                continue
            seen_dev.add(dev)
            disks.append(
                {
                    "mountpoint": part.mountpoint,
                    "fstype": part.fstype,
                    "total_gb": round(usage.total / (1024**3), 2),
                    "used_percent": usage.percent,
                }
            )
            if len(disks) >= 12:
                break
    except Exception:
        note += " Disk layout unavailable."

    conn_status_counts: dict[str, int] = {}
    listening_ports: list[int] = []
    try:
        for c in psutil.net_connections(kind="inet"):
            st = getattr(c, "status", None)
            if st:
                conn_status_counts[st] = conn_status_counts.get(st, 0) + 1
            if st == psutil.CONN_LISTEN:
                addr = getattr(c, "laddr", None)
                if addr and getattr(addr, "port", None) is not None:
                    listening_ports.append(int(addr.port))
    except (PermissionError, NotImplementedError, OSError, psutil.Error):
        # psutil.AccessDenied is not a PermissionError; on macOS the message is often only "(pid=…)".
        note += " Socket details truncated (OS denied full connection table)."

    listening_ports = sorted(set(listening_ports))[:48]

    return {
        "collected": True,
        "scope": "local_read_only_summary",
        "note": note,
        "platform": _safe_platform(),
        "hostname": _safe_hostname(),
        "boot_time_utc": boot_iso,
        "cpu_logical": cpu_logical,
        "memory_percent_used": memory_percent_used,
        "memory_available_gb": memory_available_gb,
        "swap_percent_used": swap_percent_used,
        "disk_partitions_sample": disks,
        "tcp_udp_connection_status_counts": conn_status_counts,
        "listening_tcp_udp_ports_sample": listening_ports,
    }


def merge_host_posture(
    snapshot: dict[str, Any],
    settings: Settings,
    *,
    skipped_by_request: bool = False,
) -> dict[str, Any]:
    """Attach `host_posture` for inclusion in `format_network_block` JSON."""
    out = dict(snapshot)
    if skipped_by_request:
        out["host_posture"] = {
            "collected": False,
            "reason": "skipped_per_request",
            "note": "Local host posture omitted for this request (operator chose narrative-only context).",
        }
        return out
    out["host_posture"] = collect_host_posture(settings)
    return out
