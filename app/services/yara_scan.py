"""
Optional YARA file scanning via yara-python (install: pip install 'sentinel-x-ai[security]').

Requires libyara on the system. Compiled rules + explicit scan roots only.
"""

from __future__ import annotations

import asyncio
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.config import Settings

_MAX_PATHS = 12
def _parse_paths(raw: str) -> list[Path]:
    out: list[Path] = []
    for part in raw.split(","):
        p = part.strip()
        if not p:
            continue
        try:
            expanded = Path(p).expanduser().resolve(strict=False)
        except (OSError, ValueError):
            continue
        out.append(expanded)
        if len(out) >= _MAX_PATHS:
            break
    seen: set[str] = set()
    uniq: list[Path] = []
    for x in out:
        k = str(x)
        if k in seen:
            continue
        seen.add(k)
        uniq.append(x)
    return uniq


def _collect_rule_files(paths: list[Path]) -> list[str]:
    files: list[str] = []
    seen: set[str] = set()
    for p in paths:
        if not p.exists():
            continue
        if p.is_file() and p.suffix.lower() in (".yar", ".yara"):
            s = str(p)
            if s not in seen:
                seen.add(s)
                files.append(s)
        elif p.is_dir():
            for child in p.rglob("*"):
                if child.is_file() and child.suffix.lower() in (".yar", ".yara"):
                    s = str(child)
                    if s not in seen:
                        seen.add(s)
                        files.append(s)
    return sorted(files)


def run_yara_scan(
    rule_paths: list[Path],
    scan_roots: list[Path],
    *,
    max_files: int,
    timeout_sec: float,
    max_file_bytes: int,
) -> dict[str, Any]:
    try:
        import yara
    except ImportError:
        return {
            "enabled": True,
            "skipped": True,
            "reason": "yara-python not installed — pip install 'sentinel-x-ai[security]' (needs libyara)",
        }

    rule_files = _collect_rule_files(rule_paths)
    if not rule_files:
        return {
            "enabled": True,
            "skipped": True,
            "reason": "no .yar/.yara rules found under SENTINEL_YARA_RULES paths",
        }

    try:
        rules = yara.compile(filepaths=rule_files)
    except Exception as exc:
        return {"enabled": True, "error": f"YARA compile failed: {exc}", "rules_tried": rule_files[:24]}

    deadline = time.monotonic() + timeout_sec
    matches_out: list[dict[str, Any]] = []
    scanned = 0
    partial = False

    def scan_one(fp: Path) -> None:
        nonlocal scanned
        if scanned >= max_files:
            return
        if time.monotonic() > deadline:
            return
        try:
            if fp.stat().st_size > max_file_bytes:
                return
        except OSError:
            return
        scanned += 1
        try:
            hit_list = rules.match(str(fp))
        except Exception:
            return
        for m in hit_list:
            matches_out.append(
                {
                    "rule": m.rule,
                    "path": str(fp),
                    "tags": list(getattr(m, "tags", ()) or ()),
                }
            )

    for root in scan_roots:
        if time.monotonic() > deadline:
            partial = True
            break
        if not root.exists():
            continue
        if root.is_file():
            scan_one(root)
            if scanned >= max_files:
                partial = True
            continue
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            if time.monotonic() > deadline:
                partial = True
                break
            dirnames[:] = [d for d in dirnames if not d.startswith(".")]
            for fn in filenames:
                if scanned >= max_files:
                    partial = True
                    break
                scan_one(Path(dirpath) / fn)
            if partial and scanned >= max_files:
                break

    return {
        "enabled": True,
        "engine": "yara-python",
        "rules_loaded": len(rule_files),
        "files_scanned": scanned,
        "match_count": len(matches_out),
        "matches": matches_out[:200],
        "partial": partial,
        "note": "YARA matches are pattern hits — verify context; not proof of malicious intent alone.",
    }


async def merge_yara_scan(
    snapshot: dict[str, Any],
    settings: Settings,
    *,
    skipped_by_request: bool = False,
) -> dict[str, Any]:
    out = dict(snapshot)
    if skipped_by_request:
        out["yara_scan"] = {
            "enabled": False,
            "reason": "skipped_per_request",
            "note": "Local scans omitted (same toggle as host posture / probes).",
        }
        return out

    if not settings.sentinel_yara_enabled:
        out["yara_scan"] = {
            "enabled": False,
            "note": "Set SENTINEL_YARA_ENABLED=true plus rules and scan paths (see README).",
        }
        return out

    rule_roots = _parse_paths(settings.sentinel_yara_rules)
    if not rule_roots:
        out["yara_scan"] = {
            "enabled": True,
            "skipped": True,
            "reason": "SENTINEL_YARA_RULES empty",
        }
        return out

    scan_raw = (settings.sentinel_yara_scan_paths or "").strip() or (settings.sentinel_clamav_paths or "").strip()
    scan_roots = _parse_paths(scan_raw)
    if not scan_roots:
        out["yara_scan"] = {
            "enabled": True,
            "skipped": True,
            "reason": "set SENTINEL_YARA_SCAN_PATHS or SENTINEL_CLAMAV_PATHS for files to scan",
        }
        return out

    block = await asyncio.to_thread(
        run_yara_scan,
        rule_roots,
        scan_roots,
        max_files=int(settings.sentinel_yara_max_files),
        timeout_sec=float(settings.sentinel_yara_timeout_seconds),
        max_file_bytes=int(settings.sentinel_yara_max_file_mb * 1024 * 1024),
    )
    out["yara_scan"] = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        **block,
    }
    return out


def format_yara_scan_markdown(yr: dict[str, Any] | None) -> str:
    if not yr:
        return ""
    if yr.get("reason") == "skipped_per_request":
        return "## YARA scan\n\n_Skipped for this run._"
    if not yr.get("enabled") and yr.get("note"):
        return ""
    if yr.get("skipped"):
        return f"## YARA scan\n\n_{yr.get('reason') or 'skipped'}_"
    if yr.get("error"):
        return f"## YARA scan\n\n_Error: `{yr.get('error')}`_"

    n = int(yr.get("match_count") or 0)
    lines = [
        "## YARA scan",
        "",
        f"_Rules files loaded:_ `{yr.get('rules_loaded', '?')}` · _Files scanned:_ `{yr.get('files_scanned', '?')}` · _Matches:_ **{n}**",
        "",
    ]
    if yr.get("partial"):
        lines.append("_Scan stopped early (timeout or max files)._")
        lines.append("")
    if n > 0:
        for row in (yr.get("matches") or [])[:40]:
            lines.append(f"- **{row.get('rule')}** · `{row.get('path')}` · tags `{row.get('tags')}`")
        lines.append("")
        lines.append("_Matches need analyst judgment — rules can overlap benign files._")
    else:
        lines.append("_No rule matches in scanned files._")
    lines.append("")
    return "\n".join(lines)
