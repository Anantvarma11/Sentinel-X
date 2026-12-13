from app.config import Settings, get_settings


def test_defaults_are_local_first(settings: Settings):
    assert settings.sentinel_offline is False
    assert settings.sentinel_heuristic_fallback is True
    assert settings.sentinel_fallback_on_vendor_error is True
    assert settings.sentinel_db_enabled is True
    # Active scanning and file scanners are opt-in.
    assert settings.sentinel_nmap_enabled is False
    assert settings.sentinel_clamav_enabled is False
    assert settings.sentinel_yara_enabled is False


def test_env_overrides(monkeypatch):
    monkeypatch.setenv("SENTINEL_OFFLINE", "true")
    monkeypatch.setenv("SENTINEL_NMAP_PROFILE", "service")
    monkeypatch.setenv("SENTINEL_PROBE_MAX_CONCURRENCY", "5")
    get_settings.cache_clear()
    s = get_settings()
    assert s.sentinel_offline is True
    assert s.sentinel_nmap_profile == "service"
    assert s.sentinel_probe_max_concurrency == 5


def test_dotenv_file_in_working_directory_is_read(isolated_env):
    (isolated_env / ".env").write_text("SENTINEL_HOST_SCAN_ENABLED=false\n", encoding="utf-8")
    get_settings.cache_clear()
    assert get_settings().sentinel_host_scan_enabled is False


def test_get_settings_is_cached():
    assert get_settings() is get_settings()
