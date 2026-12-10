from tripwire.llm import LLMError, LLMResult, _parse_json

import pytest


def test_parse_json_plain_and_fenced():
    assert _parse_json('{"a": 1}') == {"a": 1}
    assert _parse_json('```json\n{"a": 2}\n```') == {"a": 2}


def test_parse_json_rejects_non_object():
    with pytest.raises(LLMError):
        _parse_json("[1, 2]")
    with pytest.raises(LLMError):
        _parse_json("not json")


def test_cost_uses_price_table():
    r = LLMResult({}, "claude-sonnet-5-5", "claude", 1_000_000, 100_000, 0.1)
    assert r.cost_usd == pytest.approx(2.0 + 1.0)
    assert LLMResult({}, "unknown-model", "claude", 10, 10, 0.1).cost_usd == 0.0
