from pathlib import Path

from app.services.malware_scan import _parse_paths as parse_clamav_paths
from app.services.probe_scan import _nmap_argv, _parse_port_csv, _parse_tcp_targets
from app.user_config_store import UserLLMConfig, load_user_llm_config, save_user_llm_config, config_path


def test_parse_port_csv_dedupes_sorts_and_drops_invalid():
    assert _parse_port_csv("443, 22,22,abc,0,70000,80,") == [22, 80, 443]


def test_parse_tcp_targets_dedupes_and_caps():
    assert _parse_tcp_targets("a.example, b.example ,a.example,,") == ["a.example", "b.example"]
    many = ",".join(f"host{i}" for i in range(50))
    assert len(_parse_tcp_targets(many, max_hosts=5)) == 5


def test_nmap_profiles_use_connect_scan():
    fast = _nmap_argv("fast", " 192.0.2.10 ")
    assert fast[0] == "nmap" and fast[-1] == "192.0.2.10"
    assert "-F" in fast and "-sT" in fast

    service = _nmap_argv("SERVICE", "192.0.2.10")
    assert "-sV" in service and "--script" not in service

    vuln = _nmap_argv("vuln", "192.0.2.10")
    assert vuln[vuln.index("--script") + 1] == "vuln"

    assert _nmap_argv("unknown", "x") == _nmap_argv("fast", "x")


def test_clamav_paths_are_resolved_and_deduped(tmp_path: Path):
    raw = f"{tmp_path}, {tmp_path}/, ,{tmp_path}/sub"
    assert parse_clamav_paths(raw) == [tmp_path.resolve(), (tmp_path / "sub").resolve()]


def test_user_config_round_trip():
    assert load_user_llm_config() is None
    saved = save_user_llm_config(UserLLMConfig(provider="anthropic", api_key="k", model="m"))
    assert saved == config_path()
    loaded = load_user_llm_config()
    assert loaded is not None and loaded.provider == "anthropic" and loaded.model == "m"


def test_corrupt_user_config_is_ignored():
    path = config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("{not json", encoding="utf-8")
    assert load_user_llm_config() is None
