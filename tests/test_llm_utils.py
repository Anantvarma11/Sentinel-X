import json

import pytest

from app.llm.json_utils import parse_json_object, strip_json_payload
from app.llm.schema_utils import norm_band


def test_strip_json_payload_plain_text_is_unchanged():
    assert strip_json_payload('  {"a": 1}  ') == '{"a": 1}'


def test_parse_json_object_from_fenced_block():
    raw = 'Here you go:\n```json\n{"severity": "high", "items": [1, 2]}\n```\nThanks'
    assert parse_json_object(raw) == {"severity": "high", "items": [1, 2]}


def test_parse_json_object_from_unlabelled_fence():
    assert parse_json_object('```\n{"ok": true}\n```') == {"ok": True}


def test_parse_json_object_rejects_invalid_json():
    with pytest.raises(json.JSONDecodeError):
        parse_json_object("not json at all")


@pytest.mark.parametrize(
    ("value", "expected"),
    [("HIGH", "high"), (" critical ", "critical"), ("bogus", "medium"), (None, "medium")],
)
def test_norm_band(value, expected):
    assert norm_band(value, "medium") == expected
