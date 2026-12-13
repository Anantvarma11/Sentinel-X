import asyncio

from app.agents.riskos import run_riskos
from app.agents.stryx_offline import build_offline_actions
from app.pipeline import run_analysis
from app.pipeline_offline import run_analysis_offline
from app.storage.sqlite_store import fetch_session_turns_rows, list_recent_analyses


def test_riskos_takes_highest_band_without_disagreement():
    out = asyncio.run(
        run_riskos(
            {
                "ARGUS": {"reputation_focus": "medium"},
                "NETRA": {"traffic_anomaly_band": "high"},
                "VIRUS": {"skipped": True},
            }
        )
    )
    assert out["severity"] == "HIGH"
    assert out["disagreement"] is False
    assert out["virus_skipped"] is True


def test_riskos_bumps_severity_and_lowers_confidence_on_disagreement():
    out = asyncio.run(
        run_riskos(
            {
                "ARGUS": {"reputation_focus": "low"},
                "NETRA": {"traffic_anomaly_band": "high"},
                "VIRUS": {"behavioral_band": "low"},
            }
        )
    )
    assert out["disagreement"] is True
    assert out["severity"] == "CRITICAL"
    assert out["confidence"] < 0.88
    assert "NETRA" in out["disagreement_detail"]


def test_riskos_with_no_signals_defaults_to_medium():
    out = asyncio.run(run_riskos({}))
    assert out["severity"] == "MEDIUM"
    assert out["signals_used"] == []


def test_offline_actions_escalate_for_high_severity():
    actions = build_offline_actions(
        "ssh brute force", {"severity": "HIGH", "disagreement": True}, {}
    )
    assert any("Isolate" in a for a in actions)
    assert any("provisional" in a for a in actions)
    assert actions[-1].startswith("Re-evaluate with more context")


def test_offline_actions_for_low_severity():
    actions = build_offline_actions("routine check", {"severity": "LOW"}, {})
    assert not any("Isolate" in a for a in actions)
    assert any("Schedule corroborating log review" in a for a in actions)


def test_offline_analysis_skips_virus_for_non_malware_query():
    out = asyncio.run(run_analysis_offline("SSH brute force spikes from 203.0.113.4", {}))
    assert out["mode"] == "offline"
    assert out["risk"] in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
    assert "VIRUS: skipped" in out["analysis"]
    assert "203.0.113.4" in out["analysis"]
    assert out["actions"]


def test_offline_analysis_routes_malware_queries_to_virus():
    out = asyncio.run(run_analysis_offline("ransomware dropper with persistence", {}))
    assert "VIRUS: skipped" not in out["analysis"]
    assert "Offline malware-behavior heuristics" in out["analysis"]


def test_clamav_hit_in_context_forces_malware_path():
    snapshot = {"malware_scan": {"infected_count": 1}}
    out = asyncio.run(run_analysis_offline("quarterly review of downloads folder", snapshot))
    assert "ClamAV positives" in out["analysis"]


def test_run_analysis_without_key_uses_offline_and_records_history(settings):
    out = asyncio.run(run_analysis("SSH brute force on bastion", {}, session_id="case-1"))
    assert out["mode"] == "offline"

    runs = list_recent_analyses(settings)
    assert len(runs) == 1
    assert runs[0]["mode"] == "offline"
    assert runs[0]["session_id"] == "case-1"

    turns = fetch_session_turns_rows(settings, "case-1")
    assert len(turns) == 1
    assert turns[0]["kind"] == "analyze"


def test_run_analysis_recalls_previous_session_turns():
    asyncio.run(run_analysis("first look at SSH brute force", {}, session_id="case-2"))
    out = asyncio.run(run_analysis("follow-up", {}, session_id="case-2"))
    assert "first look at SSH brute force" in out["network_context"]["session_recall"]
