import json

import pytest

from app.config import get_settings
from app.storage.sqlite_store import (
    _merge_context_parts,
    _split_network_snapshot_for_storage,
    fetch_analysis_run,
    fetch_session_turns_rows,
    format_session_recall_for_prompt,
    list_recent_analyses,
    list_sessions_overview,
    normalize_session_id,
    read_sentinel_schema_version,
    record_analysis_run,
    record_session_turn,
    resolved_db_path,
)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("case-42", "case-42"),
        ("  prod.incident_1 ", "prod.incident_1"),
        ("-starts-with-dash", None),
        ("has space", None),
        ("", None),
        (None, None),
        ("x" * 201, None),
    ],
)
def test_normalize_session_id(raw, expected):
    assert normalize_session_id(raw) == expected


def test_db_path_honours_setting(settings, isolated_env):
    assert resolved_db_path(settings) == isolated_env / "data" / "sentinel.db"


def test_db_disabled(monkeypatch):
    monkeypatch.setenv("SENTINEL_DB_ENABLED", "false")
    get_settings.cache_clear()
    s = get_settings()
    assert resolved_db_path(s) is None
    record_analysis_run(s, mode="offline", query="q", risk="LOW", analysis_text="t", network_snapshot=None)
    assert list_recent_analyses(s) == []


def test_split_and_merge_snapshot_round_trip():
    snap = {
        "observed_ip": None,
        "note": "offline",
        "probe_scan": {"enabled": True},
        "malware_scan": {"infected_count": 0},
        "host_posture": "not-a-dict-so-stays-in-core",
    }
    core, parts = _split_network_snapshot_for_storage(snap)
    assert set(parts) == {"probe_scan", "malware_scan"}
    assert "probe_scan" not in core
    merged = _merge_context_parts(core, [(k, json.dumps(v)) for k, v in parts.items()])
    assert merged == {k: v for k, v in snap.items() if k != "host_posture"}


def test_record_list_and_fetch_analysis(settings):
    snapshot = {"observed_ip": "203.0.113.9", "probe_scan": {"enabled": True, "listeners": []}}
    record_analysis_run(
        settings,
        mode="offline",
        query="first",
        risk="LOW",
        analysis_text="report one",
        network_snapshot=snapshot,
        session_id="s1",
    )
    record_analysis_run(
        settings,
        mode="llm",
        query="second",
        risk="HIGH",
        analysis_text="report two",
        network_snapshot=None,
    )

    rows = list_recent_analyses(settings, limit=10)
    assert [r["query"] for r in rows] == ["second", "first"]

    first = fetch_analysis_run(settings, rows[1]["id"])
    assert first["analysis"] == "report one"
    assert first["session_id"] == "s1"
    assert first["network_context"] == snapshot

    second = fetch_analysis_run(settings, rows[0]["id"])
    assert second["network_context"] is None
    assert second["session_id"] is None

    assert fetch_analysis_run(settings, 9999) is None
    assert read_sentinel_schema_version(settings) == "2"


def test_session_turns_and_recall(settings):
    for i in range(3):
        record_session_turn(
            settings,
            session_id="case-7",
            kind="chat",
            query=f"question {i}",
            risk="MEDIUM",
            actions=[f"action {i}"],
            excerpt=f"excerpt {i}",
        )
    record_session_turn(
        settings, session_id="bad id", kind="chat", query="ignored", risk="LOW", actions=[], excerpt=""
    )

    turns = fetch_session_turns_rows(settings, "case-7")
    assert [t["query"] for t in turns] == ["question 0", "question 1", "question 2"]
    assert turns[0]["actions"] == ["action 0"]

    overview = list_sessions_overview(settings)
    assert overview == [
        {"session_id": "case-7", "last_at": overview[0]["last_at"], "turn_count": 3}
    ]

    recall = format_session_recall_for_prompt(settings, "case-7", limit=2)
    assert "question 0" not in recall
    assert "question 1" in recall and "question 2" in recall
    assert "Actions: action 2" in recall


def test_session_memory_disabled(monkeypatch):
    monkeypatch.setenv("SENTINEL_SESSION_MEMORY_ENABLED", "false")
    get_settings.cache_clear()
    s = get_settings()
    record_session_turn(s, session_id="x", kind="chat", query="q", risk="LOW", actions=[], excerpt="")
    assert format_session_recall_for_prompt(s, "x") == ""
