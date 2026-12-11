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


class FakeAPIError(Exception):
    """Stands in for an SDK error carrying an HTTP status (anthropic status_code / genai code)."""

    def __init__(self, status: int, msg: str = "") -> None:
        super().__init__(f"{status} {msg}")
        self.status_code = status


OK = {"risk": "low", "signal": "s", "indicators": []}


def _llm(tmp_path, monkeypatch, claude=None, gemini=None):
    from tripwire import llm as llm_mod
    from tripwire.llm import LLM, SpendLedger

    monkeypatch.setattr(llm_mod, "RETRY_DELAYS_S", (0, 0))
    monkeypatch.setattr(llm_mod.time, "sleep", lambda s: None)
    llm = LLM.__new__(LLM)  # no real clients: vendor calls are stubbed
    llm._claude, llm._gemini = (object() if claude else None), (object() if gemini else None)
    llm.disabled, llm._exhausted = set(), {"claude": 0, "gemini": 0}
    llm.ledger = SpendLedger(25, tmp_path / "spend.json")
    if claude:
        llm._call_claude = claude
    if gemini:
        llm._call_gemini = gemini
    return llm


def _gemini_ok(*a):
    return LLMResult(dict(OK), "gemini-2.5-flash", "gemini", 10, 10, 0.1)


def test_classify_uses_type_and_status_not_free_text():
    import httpx
    from tripwire.llm import LLMOutputError, classify

    assert classify(FakeAPIError(503, "UNAVAILABLE")) == "transient"
    assert classify(FakeAPIError(429, "per minute")) == "transient"
    assert classify(FakeAPIError(429, "quotaId': 'GenerateRequestsPerDayPerProjectPerModel'")) == "hard_limit"
    assert classify(FakeAPIError(400, "You have reached your specified API usage limits.")) == "hard_limit"
    assert classify(FakeAPIError(400, "INVALID_ARGUMENT request timeout field")) == "fatal"
    assert classify(httpx.ReadTimeout("slow")) == "transient"
    # model text with numbers or words that look like errors must not trigger a retry
    assert classify(LLMOutputError('model did not return JSON: {"amount": 500, "note": "overloaded"')) == "fatal"
    assert classify(RuntimeError("503 UNAVAILABLE")) == "fatal"  # no status, unknown type


def test_account_limit_switches_vendor_off_for_the_run(tmp_path, monkeypatch):
    from tripwire.agents import SIGNAL_SCHEMA

    calls = {"claude": 0}

    def claude(*a):
        calls["claude"] += 1
        raise FakeAPIError(400, "You have reached your specified API usage limits.")

    llm = _llm(tmp_path, monkeypatch, claude=claude, gemini=_gemini_ok)
    first = llm.complete_json(system="s", user="u", schema=SIGNAL_SCHEMA, prefer="claude")
    assert first.vendor == "gemini" and first.fallback_from == "claude"
    for _ in range(2):  # Claude is off now: routed straight to Gemini, not counted as a fallback
        r = llm.complete_json(system="s", user="u", schema=SIGNAL_SCHEMA, prefer="claude")
        assert r.vendor == "gemini" and r.fallback_from is None
    assert calls["claude"] == 1 and llm.disabled == {"claude"}


def test_transient_errors_are_retried_and_bad_requests_are_not(tmp_path, monkeypatch):
    from tripwire.agents import SIGNAL_SCHEMA

    seq = iter([FakeAPIError(503, "UNAVAILABLE"), FakeAPIError(429, "retryDelay': '2s'")])

    def flaky(*a):
        err = next(seq, None)
        if err:
            raise err
        return _gemini_ok()

    llm = _llm(tmp_path, monkeypatch, gemini=flaky)
    assert llm.complete_json(system="s", user="u", schema=SIGNAL_SCHEMA, prefer="gemini").vendor == "gemini"

    n = {"calls": 0}

    def bad(*a):
        n["calls"] += 1
        raise FakeAPIError(400, "INVALID_ARGUMENT")

    llm._call_gemini = bad
    with pytest.raises(LLMError):
        llm.complete_json(system="s", user="u", schema=SIGNAL_SCHEMA, prefer="gemini")
    assert n["calls"] == 1


def test_unusable_output_is_not_retried_but_is_charged(tmp_path, monkeypatch):
    from tripwire.agents import SIGNAL_SCHEMA
    from tripwire.llm import LLMOutputError

    n = {"calls": 0}

    def truncated(*a):
        n["calls"] += 1
        raise LLMOutputError('model did not return JSON: {"amount": 500', cost_usd=0.01)

    llm = _llm(tmp_path, monkeypatch, gemini=truncated)
    with pytest.raises(LLMError):
        llm.complete_json(system="s", user="u", schema=SIGNAL_SCHEMA, prefer="gemini")
    assert n["calls"] == 1 and llm.ledger.total == pytest.approx(0.01)


def test_daily_quota_and_persistent_failures_end_in_vendor_limit(tmp_path, monkeypatch):
    from tripwire.agents import SIGNAL_SCHEMA
    from tripwire.llm import MAX_EXHAUSTED_CALLS, VendorLimitReached

    daily = lambda *a: (_ for _ in ()).throw(FakeAPIError(429, "quotaId': 'RequestsPerDay'"))
    llm = _llm(tmp_path, monkeypatch, gemini=daily)
    with pytest.raises(VendorLimitReached):
        llm.complete_json(system="s", user="u", schema=SIGNAL_SCHEMA, prefer="gemini")

    down = lambda *a: (_ for _ in ()).throw(FakeAPIError(503, "UNAVAILABLE"))
    llm = _llm(tmp_path, monkeypatch, gemini=down)
    for _ in range(MAX_EXHAUSTED_CALLS - 1):
        with pytest.raises(LLMError) as e:
            llm.complete_json(system="s", user="u", schema=SIGNAL_SCHEMA, prefer="gemini")
        assert not isinstance(e.value, VendorLimitReached)
    with pytest.raises(VendorLimitReached):
        llm.complete_json(system="s", user="u", schema=SIGNAL_SCHEMA, prefer="gemini")


def test_spend_cap_is_not_swallowed_by_fallback(tmp_path, monkeypatch):
    from tripwire.agents import SIGNAL_SCHEMA
    from tripwire.llm import SpendCapReached

    llm = _llm(tmp_path, monkeypatch, claude=_gemini_ok, gemini=_gemini_ok)
    llm.ledger.cap = 0.0
    with pytest.raises(SpendCapReached):
        llm.complete_json(system="s", user="u", schema=SIGNAL_SCHEMA, prefer="gemini")


def test_same_gemini_model_for_both_tiers_needs_one_price(monkeypatch):
    from tripwire import llm as llm_mod

    monkeypatch.setitem(llm_mod.GEMINI_MODELS, "smart", llm_mod.GEMINI_MODELS["fast"])
    for k in ("GEMINI_FAST_IN", "GEMINI_FAST_OUT", "GEMINI_SMART_IN", "GEMINI_SMART_OUT"):
        monkeypatch.delenv(k, raising=False)
    prices = llm_mod._build_prices()  # same model, same table price: fine
    assert prices[llm_mod.GEMINI_MODELS["fast"]] == llm_mod.GEMINI_PRICES["gemini-2.5-flash"]
    monkeypatch.setenv("GEMINI_SMART_OUT", "10")
    with pytest.raises(ValueError):
        llm_mod._build_prices()
