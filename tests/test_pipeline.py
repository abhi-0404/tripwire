"""Offline tests for the pipeline's case logic and scoring (no network: fake LLM and AMP)."""

import asyncio
from types import SimpleNamespace

from tripwire.llm import LLMResult
from tripwire.pipeline import ANALYST_DELAY, Row, Runner, score_run


def _res(data):
    return LLMResult(data, "fake", "claude", 10, 5, 0.01)


class FakeLLM:
    def __init__(self, action="block"):
        self.action = action
        self.case_calls = 0

    def complete_json(self, *, system, user, schema, tier="fast", prefer="claude", max_tokens=0):
        if "action" in schema["properties"]:
            self.case_calls += 1
            return _res({"action": self.action, "confidence": 0.9, "reasoning": "r", "plan": ["p"], "evidence": []})
        return _res({"risk": "high", "signal": "s", "indicators": ["user:U1"]})


class FakeAmp:
    def user_history(self, *a):
        return []

    def record_decision(self, *a):
        pass


def ev(eid, ts, typ="login_failed", user="U1", attack=None, step=None):
    return {"event_id": eid, "ts": ts, "user_id": user, "channel": "login", "type": typ, "attack_id": attack,
            "attack_step": step}


def test_open_case_reuses_decision_and_queues_analyst():
    events = [ev("E1", "2026-11-01T00:00:00Z"), ev("E2", "2026-11-01T00:05:00Z"),
              ev("E3", "2026-11-01T00:10:00Z", typ="login_success")]
    llm = FakeLLM("block")
    r = Runner("isolated", "t", llm, FakeAmp(), events, None, verbose=False)
    for e in events:
        r.rows.append(asyncio.run(r.handle(SimpleNamespace(event_id=e["event_id"], route="login", score=0.5,
                                                           reasons=["x"]))))
    assert [x.action for x in r.rows] == ["block", "block", "block"]
    assert [x.inherited for x in r.rows] == [False, True, False]  # different type -> fresh decision
    assert llm.case_calls == 2
    assert len(r.pending) == 1 and r.pending[0][1] == "U1"
    assert r.pending[0][0] - 1793491200.0 == ANALYST_DELAY  # 2026-11-01T00:00Z + delay


def test_score_run_steps_and_false_positives():
    events = [ev("A1", "2026-11-01T00:00:00Z", attack="X1", step=1),
              ev("A2", "2026-11-01T01:00:00Z", attack="X1", step=2),
              ev("A5", "2026-11-01T05:00:00Z", attack="X1", step=5),
              ev("B1", "2026-11-01T02:00:00Z", user="U2")]
    truth = {"attacks": [{"attack_id": "X1", "campaign": "C1", "wave": 1, "user_id": "U1",
                          "steps": [{"event_id": "A1"}, {"event_id": "A2"}, {"event_id": "A5"}],
                          "takeover_event_id": "A5"}]}
    rows = [Row("A1", "", "U1", "", "login", 0.5, "low", "", action="allow"),
            Row("A2", "", "U1", "", "login", 0.5, "high", "", action="step_up"),
            Row("A5", "", "U1", "", "txn", 0.5, "high", "", action="block"),
            Row("B1", "", "U2", "", "login", 0.5, "high", "", action="block")]
    sc = score_run(rows, events, truth, None)
    a = sc["attacks"][0]
    assert (a["first_intervention_step"], a["first_block_step"]) == (2, 5)
    assert a["intervened_before_takeover"] is True
    assert a["blocked_before_takeover"] is False  # the only block is on the takeover event itself
    assert (sc["intervened_before_takeover"], sc["blocked_before_takeover"]) == (1, 0)
    assert sc["false_positive_events"] == ["B1"] and sc["false_positive_users"] == ["U2"]


def test_blocking_unlabelled_bystander_spray_is_not_a_false_positive():
    events = [ev("A5", "2026-11-01T05:00:00Z", attack="X1", step=5),
              ev("S1", "2026-11-01T00:00:00Z", user="U3")]  # attacker spray on a bystander, no label
    truth = {"attacks": [{"attack_id": "X1", "campaign": "C1", "wave": 1, "user_id": "U1",
                          "steps": [{"event_id": "A5"}], "stuffing_event_ids": ["S1"],
                          "takeover_event_id": "A5"}]}
    rows = [Row("S1", "", "U3", "", "login", 0.5, "high", "", action="block")]
    sc = score_run(rows, events, truth, None)
    assert sc["n_false_blocks"] == 0 and sc["false_positive_events"] == []
    assert sc["bystander_spray_stopped"] == ["S1"]


def test_step_up_is_never_inherited():
    events = [ev("E1", "2026-11-01T00:00:00Z"), ev("E2", "2026-11-01T00:05:00Z")]
    llm = FakeLLM("step_up")
    r = Runner("isolated", "t", llm, FakeAmp(), events, None, verbose=False)
    for e in events:
        r.rows.append(asyncio.run(r.handle(SimpleNamespace(event_id=e["event_id"], route="login", score=0.5,
                                                           reasons=["x"]))))
    assert llm.case_calls == 2 and not any(x.inherited for x in r.rows)


def test_replay_uses_own_case_notes_plus_recorded_meko_context():
    events = [ev("E1", "2026-11-01T00:00:00Z", typ="login_success"),
              ev("E2", "2026-11-01T00:10:00Z", typ="sim_swap_request")]
    seen = []

    class SpyLLM(FakeLLM):
        def complete_json(self, *, system, user, schema, **kw):
            if "action" in schema["properties"]:
                seen.append(user)
            return super().complete_json(system=system, user=user, schema=schema, **kw)

    r = Runner("replay", "t", SpyLLM("monitor"), FakeAmp(), events, None, verbose=False)
    r.replay = {"E2": ["[confirmed playbook 0.70] CREW fp-mx7"]}
    for e in events:
        r.rows.append(asyncio.run(r.handle(SimpleNamespace(event_id=e["event_id"], route="login", score=0.5,
                                                           reasons=["x"]))))
    assert r.replay_misses == 1                   # E1 escalated here but had no recorded retrieval
    assert r.rows[1].meko_context == ["[confirmed playbook 0.70] CREW fp-mx7"]
    assert r.rows[1].pattern_hits == 1
    assert "login_success: monitor" in seen[1]  # the replay run's OWN case note, not the live run's
    assert "CREW fp-mx7" in seen[1]
