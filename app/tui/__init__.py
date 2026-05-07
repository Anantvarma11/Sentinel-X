"""Full-screen Textual UI for Sentinel-X (`sentinel-x tui`)."""

from __future__ import annotations


def run_tui() -> None:
    from app.tui.sentinel_app import SentinelTuiApp

    SentinelTuiApp().run()
