"""
Local SQLite audit trail for analyses (no cloud DB).

Schema (v2+):
- analysis_runs — one row per analyze (narrative + metadata).
- sentinel_schema_meta — Sentinel-X catalog metadata (e.g. schema_version).
- sentinel_context_parts — normalized JSON fragments keyed by part name per analysis_run_id
  (egress_core, host_posture, probe_scan, malware_scan, yara_scan). Legacy rows may still
  use analysis_runs.network_snapshot_json until backfilled.
- session_turns — optional chat/analyze recall keyed by session_id.
"""

from __future__ import annotations

import json
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from platformdirs import user_data_dir

from app.config import Settings

# Normalized snapshot fragments stored per analysis_run_id (see sentinel_context_parts).
CONTEXT_PART_HOST_POSTURE = "host_posture"
CONTEXT_PART_PROBE_SCAN = "probe_scan"
CONTEXT_PART_MALWARE_SCAN = "malware_scan"
CONTEXT_PART_YARA_SCAN = "yara_scan"
CONTEXT_PART_EGRESS_CORE = "egress_core"

_SCHEMA_VERSION_KEY = "schema_version"
_CURRENT_SCHEMA_VERSION = "2"


def default_db_path(*, ensure_parent: bool = True) -> Path:
    base = Path(user_data_dir("sentinel-x", appauthor=False))
    if ensure_parent:
        base.mkdir(parents=True, exist_ok=True)
    return base / "sentinel.db"


def resolved_db_path(settings: Settings, *, ensure_parent: bool = True) -> Path | None:
    if not settings.sentinel_db_enabled:
        return None
    raw = (settings.sentinel_db_path or "").strip()
    if raw:
        p = Path(raw).expanduser()
        if ensure_parent:
            p.parent.mkdir(parents=True, exist_ok=True)
        return p
    return default_db_path(ensure_parent=ensure_parent)


def _connect(path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(path, timeout=30)
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS analysis_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            mode TEXT NOT NULL,
            query TEXT NOT NULL,
            risk TEXT NOT NULL,
            analysis_text TEXT NOT NULL,
            network_snapshot_json TEXT
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS session_turns (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            session_id TEXT NOT NULL,
            created_at TEXT NOT NULL,
            kind TEXT NOT NULL,
            query TEXT NOT NULL,
            risk TEXT NOT NULL,
            actions_json TEXT NOT NULL,
            excerpt TEXT NOT NULL
        )
        """
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_session_turns_session ON session_turns (session_id, id DESC)"
    )
    _migrate_analysis_runs(conn)
    _migrate_sentinel_context_schema(conn)
    conn.commit()
    return conn


def _migrate_analysis_runs(conn: sqlite3.Connection) -> None:
    """Add columns introduced after first release (SQLite ALTER)."""
    cols = {row[1] for row in conn.execute("PRAGMA table_info(analysis_runs)").fetchall()}
    if "session_id" not in cols:
        conn.execute("ALTER TABLE analysis_runs ADD COLUMN session_id TEXT")


def _migrate_sentinel_context_schema(conn: sqlite3.Connection) -> None:
    """Dedicated Sentinel-X tables for structured context (v2+)."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS sentinel_schema_meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS sentinel_context_parts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            analysis_run_id INTEGER NOT NULL,
            part TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            FOREIGN KEY (analysis_run_id) REFERENCES analysis_runs(id) ON DELETE CASCADE,
            UNIQUE (analysis_run_id, part)
        )
        """
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_sentinel_context_parts_run ON sentinel_context_parts (analysis_run_id)"
    )
    row = conn.execute(
        "SELECT value FROM sentinel_schema_meta WHERE key = ?",
        (_SCHEMA_VERSION_KEY,),
    ).fetchone()
    if row is None:
        conn.execute(
            "INSERT INTO sentinel_schema_meta (key, value) VALUES (?, ?)",
            (_SCHEMA_VERSION_KEY, _CURRENT_SCHEMA_VERSION),
        )
        _backfill_sentinel_context_parts(conn)


def _split_network_snapshot_for_storage(snap: dict[str, Any]) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    """Peel tool blocks into named parts; remainder is egress_core."""
    part_keys = (
        CONTEXT_PART_HOST_POSTURE,
        CONTEXT_PART_PROBE_SCAN,
        CONTEXT_PART_MALWARE_SCAN,
        CONTEXT_PART_YARA_SCAN,
    )
    parts: dict[str, dict[str, Any]] = {}
    for k in part_keys:
        v = snap.get(k)
        if isinstance(v, dict):
            parts[k] = v
    core = {k: v for k, v in snap.items() if k not in part_keys}
    return core, parts


def _merge_context_parts(core: dict[str, Any], rows: list[tuple[str, str]]) -> dict[str, Any]:
    out = dict(core)
    for part, payload in rows:
        try:
            parsed = json.loads(payload)
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, dict):
            out[part] = parsed
    return out


def _load_network_context_from_db(conn: sqlite3.Connection, run_id: int, legacy_json: str | None) -> dict[str, Any] | None:
    cur = conn.execute(
        """
        SELECT part, payload_json FROM sentinel_context_parts
        WHERE analysis_run_id = ?
        ORDER BY part
        """,
        (run_id,),
    )
    part_rows = [(str(r[0]), str(r[1])) for r in cur.fetchall()]
    if part_rows:
        core_row = next((p for p in part_rows if p[0] == CONTEXT_PART_EGRESS_CORE), None)
        core: dict[str, Any] = {}
        if core_row:
            try:
                c = json.loads(core_row[1])
                core = c if isinstance(c, dict) else {}
            except json.JSONDecodeError:
                core = {}
        other = [p for p in part_rows if p[0] != CONTEXT_PART_EGRESS_CORE]
        return _merge_context_parts(core, other)

    if legacy_json:
        try:
            parsed = json.loads(legacy_json)
            return parsed if isinstance(parsed, dict) else {"_parse_error": True, "raw": legacy_json[:2000]}
        except json.JSONDecodeError:
            return {"_parse_error": True, "raw": legacy_json[:2000]}
    return None


def _persist_context_parts(conn: sqlite3.Connection, run_id: int, network_snapshot: dict[str, Any]) -> None:
    core, parts = _split_network_snapshot_for_storage(network_snapshot)
    conn.execute(
        """
        INSERT INTO sentinel_context_parts (analysis_run_id, part, payload_json)
        VALUES (?, ?, ?)
        """,
        (run_id, CONTEXT_PART_EGRESS_CORE, json.dumps(core, default=str)),
    )
    for name, blob in parts.items():
        conn.execute(
            """
            INSERT INTO sentinel_context_parts (analysis_run_id, part, payload_json)
            VALUES (?, ?, ?)
            """,
            (run_id, name, json.dumps(blob, default=str)),
        )


def _backfill_sentinel_context_parts(conn: sqlite3.Connection) -> None:
    """One-time: split legacy network_snapshot_json rows into sentinel_context_parts."""
    cur = conn.execute(
        """
        SELECT ar.id, ar.network_snapshot_json FROM analysis_runs ar
        WHERE ar.network_snapshot_json IS NOT NULL AND TRIM(ar.network_snapshot_json) != ''
        AND NOT EXISTS (
            SELECT 1 FROM sentinel_context_parts p WHERE p.analysis_run_id = ar.id LIMIT 1
        )
        """
    )
    for run_id, raw in cur.fetchall():
        if not raw:
            continue
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if not isinstance(parsed, dict):
            continue
        try:
            _persist_context_parts(conn, int(run_id), parsed)
            conn.execute(
                "UPDATE analysis_runs SET network_snapshot_json = NULL WHERE id = ?",
                (int(run_id),),
            )
        except sqlite3.IntegrityError:
            continue


def read_sentinel_schema_version(settings: Settings) -> str | None:
    """Return recorded Sentinel-X SQLite schema version, or None if DB missing/uninitialized."""
    path = resolved_db_path(settings, ensure_parent=False)
    if path is None or not path.is_file():
        return None
    conn = _connect(path)
    try:
        row = conn.execute(
            "SELECT value FROM sentinel_schema_meta WHERE key = ?",
            (_SCHEMA_VERSION_KEY,),
        ).fetchone()
        return str(row[0]) if row else None
    finally:
        conn.close()


_SESSION_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,199}$")


def normalize_session_id(raw: str | None) -> str | None:
    if raw is None:
        return None
    s = raw.strip()
    if not s or not _SESSION_ID_RE.match(s):
        return None
    return s


def record_session_turn(
    settings: Settings,
    *,
    session_id: str,
    kind: str,
    query: str,
    risk: str,
    actions: list[str],
    excerpt: str,
) -> None:
    if not settings.sentinel_session_memory_enabled:
        return
    path = resolved_db_path(settings, ensure_parent=True)
    if path is None:
        return
    sid = normalize_session_id(session_id)
    if not sid:
        return
    conn = _connect(path)
    try:
        conn.execute(
            """
            INSERT INTO session_turns (session_id, created_at, kind, query, risk, actions_json, excerpt)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                sid,
                datetime.now(timezone.utc).isoformat(),
                kind[:32],
                query[:10000],
                risk[:64],
                json.dumps(actions, default=str)[:50000],
                excerpt[:8000],
            ),
        )
        conn.commit()
    finally:
        conn.close()


def format_session_recall_for_prompt(settings: Settings, session_id: str, *, limit: int = 8) -> str:
    if not settings.sentinel_session_memory_enabled:
        return ""
    sid = normalize_session_id(session_id)
    if not sid:
        return ""
    path = resolved_db_path(settings, ensure_parent=False)
    if path is None or not path.is_file():
        return ""
    conn = _connect(path)
    try:
        cur = conn.execute(
            """
            SELECT created_at, kind, query, risk, actions_json, excerpt
            FROM session_turns
            WHERE session_id = ?
            ORDER BY id DESC
            LIMIT ?
            """,
            (sid, limit),
        )
        rows = list(reversed(cur.fetchall()))
    finally:
        conn.close()

    if not rows:
        return ""

    lines: list[str] = [
        "Prior turns in this session (short recall for continuity — operator-verified facts win):",
    ]
    for created_at, kind, q, risk, actions_json, excerpt in rows:
        aq = q.replace("\n", " ").strip()[:240]
        lines.append(f"- [{kind}] ({risk}) Q: {aq}")
        try:
            acts = json.loads(actions_json)
            if isinstance(acts, list) and acts:
                lines.append(f"  Actions: {'; '.join(str(a) for a in acts[:5])}")
        except json.JSONDecodeError:
            pass
        ex = excerpt.replace("\n", " ").strip()[:320]
        if ex:
            lines.append(f"  Summary: {ex}")
    return "\n".join(lines)


def record_analysis_run(
    settings: Settings,
    *,
    mode: str,
    query: str,
    risk: str,
    analysis_text: str,
    network_snapshot: dict[str, Any] | None,
    session_id: str | None = None,
) -> None:
    path = resolved_db_path(settings, ensure_parent=True)
    if path is None:
        return
    conn = _connect(path)
    try:
        cur = conn.execute(
            """
            INSERT INTO analysis_runs (
                created_at, mode, query, risk, analysis_text, network_snapshot_json, session_id
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                datetime.now(timezone.utc).isoformat(),
                mode,
                query[:10000],
                risk[:32],
                analysis_text[:500000],
                None,
                session_id[:200] if session_id else None,
            ),
        )
        run_id = int(cur.lastrowid)
        if network_snapshot:
            _persist_context_parts(conn, run_id, network_snapshot)
        conn.commit()
    finally:
        conn.close()


def list_recent_analyses(settings: Settings, *, limit: int = 10) -> list[dict[str, Any]]:
    path = resolved_db_path(settings, ensure_parent=False)
    if path is None or not path.is_file():
        return []
    conn = _connect(path)
    try:
        cur = conn.execute(
            """
            SELECT id, created_at, mode, query, risk, session_id
            FROM analysis_runs ORDER BY id DESC LIMIT ?
            """,
            (limit,),
        )
        rows = cur.fetchall()
        return [
            {
                "id": r[0],
                "created_at": r[1],
                "mode": r[2],
                "query": r[3],
                "risk": r[4],
                "session_id": r[5],
            }
            for r in rows
        ]
    finally:
        conn.close()


def fetch_analysis_run(settings: Settings, run_id: int) -> dict[str, Any] | None:
    """Full row for `sentinel-x inspect` including analysis text and snapshot JSON."""
    path = resolved_db_path(settings, ensure_parent=False)
    if path is None or not path.is_file():
        return None
    conn = _connect(path)
    try:
        cur = conn.execute(
            """
            SELECT id, created_at, mode, query, risk, analysis_text, network_snapshot_json, session_id
            FROM analysis_runs WHERE id = ?
            """,
            (run_id,),
        )
        row = cur.fetchone()
        if row is None:
            return None
        raw_snap = row[6]
        sess_raw = row[7]
        rid = int(row[0])
        snap = _load_network_context_from_db(conn, rid, raw_snap)
        return {
            "id": row[0],
            "created_at": row[1],
            "mode": row[2],
            "query": row[3],
            "risk": row[4],
            "analysis": row[5],
            "network_context": snap,
            "session_id": sess_raw if isinstance(sess_raw, str) and sess_raw.strip() else None,
        }
    finally:
        conn.close()


def list_sessions_overview(settings: Settings, *, limit: int = 20) -> list[dict[str, Any]]:
    """Distinct session ids with activity stats (session_turns table)."""
    path = resolved_db_path(settings, ensure_parent=False)
    if path is None or not path.is_file():
        return []
    conn = _connect(path)
    try:
        cur = conn.execute(
            """
            SELECT session_id, MAX(created_at) AS last_at, COUNT(*) AS turn_count
            FROM session_turns
            GROUP BY session_id
            ORDER BY MAX(id) DESC
            LIMIT ?
            """,
            (limit,),
        )
        rows = cur.fetchall()
        return [
            {"session_id": r[0], "last_at": r[1], "turn_count": r[2]}
            for r in rows
        ]
    finally:
        conn.close()


def fetch_session_turns_rows(
    settings: Settings,
    session_id: str,
    *,
    limit: int = 100,
) -> list[dict[str, Any]]:
    sid = normalize_session_id(session_id)
    if not sid:
        return []
    path = resolved_db_path(settings, ensure_parent=False)
    if path is None or not path.is_file():
        return []
    conn = _connect(path)
    try:
        cur = conn.execute(
            """
            SELECT id, created_at, kind, query, risk, actions_json, excerpt
            FROM session_turns
            WHERE session_id = ?
            ORDER BY id ASC
            LIMIT ?
            """,
            (sid, limit),
        )
        out: list[dict[str, Any]] = []
        for row in cur.fetchall():
            acts: Any = []
            try:
                parsed = json.loads(row[5])
                if isinstance(parsed, list):
                    acts = parsed
            except json.JSONDecodeError:
                pass
            out.append(
                {
                    "id": row[0],
                    "created_at": row[1],
                    "kind": row[2],
                    "query": row[3],
                    "risk": row[4],
                    "actions": acts,
                    "excerpt": row[6],
                }
            )
        return out
    finally:
        conn.close()
