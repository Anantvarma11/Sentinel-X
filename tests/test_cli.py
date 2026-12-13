"""CLI smoke tests through Typer's CliRunner (offline, no API key, no network)."""

import json

from typer.testing import CliRunner

from app.cli import app

runner = CliRunner()


def test_version():
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert result.stdout.strip()


def test_doctor_without_key_reports_offline_mode():
    result = runner.invoke(app, ["doctor"])
    assert result.exit_code == 0, result.output
    assert "no API key" in result.output
    assert "heuristics" in result.output


def test_doctor_fails_when_no_key_and_fallback_disabled(monkeypatch):
    from app.config import get_settings

    monkeypatch.setenv("SENTINEL_HEURISTIC_FALLBACK", "false")
    get_settings.cache_clear()
    result = runner.invoke(app, ["doctor"])
    assert result.exit_code == 1


def test_history_empty():
    result = runner.invoke(app, ["history", "--json"])
    assert result.exit_code == 0
    assert json.loads(result.stdout) == []


def test_analyze_json_then_history_and_inspect():
    result = runner.invoke(
        app,
        [
            "analyze",
            "SSH brute force spikes from 203.0.113.4",
            "--json",
            "--offline-network",
            "--no-local-scan",
            "--session",
            "cli-case",
        ],
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["mode"] == "offline"
    assert payload["risk"] in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
    assert payload["actions"]
    assert payload["network_context"]["observed_ip"] is None

    history = json.loads(runner.invoke(app, ["history", "--json"]).stdout)
    assert len(history) == 1
    run_id = history[0]["id"]

    inspected = runner.invoke(app, ["inspect", str(run_id), "--json"])
    assert inspected.exit_code == 0
    record = json.loads(inspected.stdout)
    assert record["query"] == "SSH brute force spikes from 203.0.113.4"
    assert record["session_id"] == "cli-case"

    sessions = json.loads(runner.invoke(app, ["sessions", "--json"]).stdout)
    assert sessions[0]["session_id"] == "cli-case"

    turns = json.loads(runner.invoke(app, ["sessions", "--show", "cli-case", "--json"]).stdout)
    assert len(turns["turns"]) == 1


def test_inspect_missing_run():
    result = runner.invoke(app, ["inspect", "12345"])
    assert result.exit_code == 1


def test_sessions_rejects_invalid_id():
    result = runner.invoke(app, ["sessions", "--show", "bad id"])
    assert result.exit_code == 1


def test_graph_compiles():
    from app.graph.workflow import get_compiled_graph

    assert get_compiled_graph() is not None


def test_version_reads_installed_package_metadata():
    from importlib.metadata import version

    result = runner.invoke(app, ["version"])
    assert result.stdout.strip() == version("sentinel-x-ai")
