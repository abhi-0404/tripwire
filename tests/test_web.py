"""Tests for the Tripwire dashboard API (src/web/app.py)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from fastapi.testclient import TestClient  # noqa: E402

from web import app as web_app  # noqa: E402

client = TestClient(web_app.app)


def _runs() -> list[dict]:
    r = client.get("/api/runs")
    assert r.status_code == 200
    return r.json()


def _need_runs(n: int) -> list[dict]:
    runs = _runs()
    if len(runs) < n:
        pytest.skip(f"needs {n} run files in runs/")
    return runs


def test_index_served():
    r = client.get("/")
    assert r.status_code == 200
    assert "Tripwire" in r.text


def test_list_runs_shape_and_order():
    runs = _runs()
    assert isinstance(runs, list)
    for s in runs:
        assert {"run_id", "mode", "n_case_decisions", "total_tokens", "mtime"} <= set(s)
        assert not s["run_id"].startswith(("meko_budget", "llm_spend", "amp"))
    mtimes = [s["mtime"] for s in runs]
    assert mtimes == sorted(mtimes, reverse=True)


def test_get_run_with_timelines():
    run_id = _need_runs(1)[0]["run_id"]
    r = client.get(f"/api/runs/{run_id}")
    assert r.status_code == 200
    body = r.json()
    assert body["run_id"] == run_id
    assert "rows" in body and "events" in body and "timelines" in body
    for att in body["score"]["attacks"]:
        steps = body["timelines"][att["attack_id"]]
        assert [s["step"] for s in steps][-1] == 5
        for s in steps:
            for e in s["events"]:
                assert e["event_id"] in body["events"] or not body["events"]


@pytest.mark.parametrize(
    "bad",
    ["../pyproject", "..%2f..%2fpyproject", "nope", "meko_budget", "llm_spend", "amp"],
)
def test_bad_run_id_rejected(bad):
    r = client.get(f"/api/runs/{bad}")
    assert r.status_code in (400, 404)


def test_compare_two_runs():
    runs = _need_runs(2)
    a, b = runs[0]["run_id"], runs[1]["run_id"]
    r = client.get("/api/compare", params={"a": a, "b": b})
    assert r.status_code == 200
    body = r.json()
    assert body["a"]["run_id"] == a and body["b"]["run_id"] == b
    assert isinstance(body["attacks"], list)
    for att in body["attacks"]:
        assert "attack_id" in att and "a" in att and "b" in att
    assert "n_false_positives" in body["a"]["totals"]


def test_compare_rejects_unknown():
    runs = _need_runs(1)
    r = client.get("/api/compare", params={"a": runs[0]["run_id"], "b": "../x"})
    assert r.status_code == 404


def test_explanations_object_and_string(tmp_path, monkeypatch):
    import json

    runs = tmp_path / "runs"
    runs.mkdir()
    run = {
        "run_id": "replay-x",
        "mode": "replay",
        "replay_from": "shared-y",
        "event_store": "LocalStore",
        "rows": [{"event_id": "E1"}, {"event_id": "E2"}],
        "score": {"attacks": [], "n_attacks": 0},
    }
    (runs / "replay-x.json").write_text(json.dumps(run), encoding="utf-8")
    expl = {"E1": {"headline": "h", "what_we_did": "blocked"}, "E2": "plain text"}
    (runs / "replay-x.explanations.json").write_text(json.dumps(expl), encoding="utf-8")
    monkeypatch.setattr(web_app, "RUNS_DIR", runs)
    monkeypatch.setattr(web_app, "RECORDED_DIR", tmp_path / "no-recorded")
    r = client.get("/api/runs/replay-x")
    assert r.status_code == 200
    body = r.json()
    assert body["explanations"]["E1"]["headline"] == "h"
    assert body["explanations"]["E2"] == "plain text"
    listed = client.get("/api/runs").json()
    assert [s["run_id"] for s in listed] == ["replay-x"]
    assert listed[0]["mode"] == "replay" and listed[0]["event_store"] == "LocalStore"


def test_fresh_clone_shows_recorded_runs(tmp_path, monkeypatch):
    """With no runs/ folder (a fresh clone), the committed demo/recorded runs are served."""
    monkeypatch.setattr(web_app, "RUNS_DIR", tmp_path / "missing")
    ids = {r["run_id"] for r in _runs()}
    assert {"shared-20261211-053512-e250", "isolated-20261211-052540-4427"} <= ids
    shared = client.get("/api/runs/shared-20261211-053512-e250").json()
    assert shared["score"]["blocked_before_takeover"] == 3 and shared["score"]["n_false_blocks"] == 0
