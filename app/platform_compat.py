"""
Cross-platform behavior notes (Windows, macOS, Linux, *BSD).

psutil uses OS-specific privileges for socket/process tables; errors are normalized where possible.
"""

from __future__ import annotations

import re

_PID_ONLY_MSG = re.compile(r"^\(pid=\d+\)$")


def looks_like_psutil_pid_only_error(message: str) -> bool:
    """True when str(exc) is only '(pid=12345)' — common for AccessDenied with empty msg."""
    return bool(message and _PID_ONLY_MSG.fullmatch(message.strip()))


def psutil_network_table_denied_markdown() -> str:
    """User-facing explanation when net_connections / listeners cannot be read."""
    return (
        "**`psutil.AccessDenied`** — The OS refused access to the network connection/listener "
        "table. That happens on **macOS** without sufficient privacy rights for the terminal host, "
        "on **Windows** when non-admin sessions cannot enumerate some sockets, and on **hardened Linux** "
        "profiles. Python may show only a bare `(pid=…)` line.\n\n"
        "**Mitigations:** grant your terminal/app the permissions your OS expects (e.g. macOS "
        "**Privacy & Security → Full Disk Access** for Terminal or your IDE); run elevated only if "
        "your policy allows; turn **off** the **Local host scan** switch in Analyze for narrative-only runs; or set "
        "`SENTINEL_HOST_SCAN_ENABLED=false` / `SENTINEL_PROBE_SCAN_ENABLED=false`."
    )
