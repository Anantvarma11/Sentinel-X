"""Shared fixtures: every test runs offline, with no API keys and a throwaway SQLite file."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from app import user_config_store
from app.config import get_settings


@pytest.fixture(autouse=True)
def isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Strip real keys/config so tests never touch a vendor API or the user's files."""
    for key in list(os.environ):
        upper = key.upper()
        if upper.startswith(("SENTINEL_", "DEEPSEEK_")) or upper in (
            "PUBLIC_IP_LOOKUP_ENABLED",
            "TRUST_FORWARDED_FOR",
        ):
            monkeypatch.delenv(key, raising=False)

    # Settings read `.env` from the working directory; run from an empty temp dir.
    monkeypatch.chdir(tmp_path)

    # Saved wizard config lives under the OS config dir; point it at the temp dir.
    cfg_dir = tmp_path / "config"
    monkeypatch.setattr(user_config_store, "config_dir", lambda: cfg_dir)

    monkeypatch.setenv("SENTINEL_DB_PATH", str(tmp_path / "data" / "sentinel.db"))
    monkeypatch.setenv("PUBLIC_IP_LOOKUP_ENABLED", "false")

    get_settings.cache_clear()
    yield tmp_path
    get_settings.cache_clear()


@pytest.fixture
def settings():
    get_settings.cache_clear()
    return get_settings()
