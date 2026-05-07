"""Extract JSON objects from model output (shared across providers)."""

from __future__ import annotations

import json
import re
from typing import Any

_JSON_FENCE = re.compile(r"```(?:json)?\s*([\s\S]*?)```", re.IGNORECASE)


def strip_json_payload(raw: str) -> str:
    text = raw.strip()
    m = _JSON_FENCE.search(text)
    if m:
        return m.group(1).strip()
    return text


def parse_json_object(raw: str) -> dict[str, Any]:
    return json.loads(strip_json_payload(raw))
