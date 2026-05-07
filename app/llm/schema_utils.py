"""Normalize model-produced enums so downstream fusion stays stable."""

from __future__ import annotations

from typing import Any

_BANDS = frozenset({"low", "medium", "high", "critical"})


def norm_band(value: Any, fallback: str) -> str:
    s = str(value or "").strip().lower()
    return s if s in _BANDS else fallback
