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


def test_validate_normalises_enums_and_rejects_bad_output():
    from tripwire.agents import SIGNAL_SCHEMA
    from tripwire.llm import validate

    ok = validate({"risk": "High", "signal": "s", "indicators": "user:U1"}, SIGNAL_SCHEMA)
    assert ok["risk"] == "high" and ok["indicators"] == ["user:U1"]
    with pytest.raises(LLMError):
        validate({"risk": "severe", "signal": "s", "indicators": []}, SIGNAL_SCHEMA)
    with pytest.raises(LLMError):
        validate({"signal": "s", "indicators": []}, SIGNAL_SCHEMA)


def test_cost_uses_price_table():
    r = LLMResult({}, "claude-sonnet-5-5", "claude", 1_000_000, 100_000, 0.1)
    assert r.cost_usd == pytest.approx(2.0 + 1.0)
    assert LLMResult({}, "unknown-model", "claude", 10, 10, 0.1).cost_usd == 0.0
