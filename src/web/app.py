"""Tripwire dashboard backend (FastAPI + one static HTML page).

Run it from the project root:

    uv run uvicorn web.app:app --app-dir src --host 127.0.0.1 --port 8765

then open http://127.0.0.1:8765/
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse

ROOT = Path(__file__).resolve().parents[2]
RUNS_DIR = ROOT / "runs"
# Committed copies of the headline runs, so a fresh clone shows the demo without API keys.
RECORDED_DIR = ROOT / "demo" / "recorded"
DATA_DIR = ROOT / "data"
STATIC_DIR = Path(__file__).resolve().parent / "static"

app = FastAPI(title="Tripwire dashboard")

_run_cache: dict[str, tuple[float, dict[str, Any]]] = {}
_static_cache: dict[str, Any] = {}


def _load_run_file(path: Path) -> dict[str, Any] | None:
    """Load a run json, or None when the file is not a run file."""
    try:
        mtime = path.stat().st_mtime
    except OSError:
        return None
    hit = _run_cache.get(str(path))
    if hit and hit[0] == mtime:
        return hit[1]
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or "run_id" not in data or "rows" not in data:
        return None
    _run_cache[str(path)] = (mtime, data)
    return data


def _run_files() -> dict[str, Path]:
    """Map run_id -> file path for every valid run file on disk (recorded first, live runs win)."""
    out: dict[str, Path] = {}
    for d in (RECORDED_DIR, RUNS_DIR):
        if not d.is_dir():
            continue
        for p in d.glob("*.json"):
            if p.name.endswith(".explanations.json"):
                continue
            data = _load_run_file(p)
            if data is not None and isinstance(data.get("run_id"), str):
                out[data["run_id"]] = p
    return out


def _get_run(run_id: str) -> tuple[dict[str, Any], Path]:
    path = _run_files().get(run_id)
    data = _load_run_file(path) if path else None
    if path is None or data is None:
        raise HTTPException(status_code=404, detail="unknown run_id")
    return data, path


def _ground_truth() -> dict[str, Any]:
    hit = _static_cache.get("gt")
    if hit is None:
        try:
            hit = json.loads((DATA_DIR / "ground_truth.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            hit = {"attacks": []}
        _static_cache["gt"] = hit
    return hit


def _events() -> dict[str, dict[str, Any]]:
    hit = _static_cache.get("events")
    if hit is None:
        hit = {}
        try:
            with (DATA_DIR / "events.jsonl").open(encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        e = json.loads(line)
                    except ValueError:
                        continue
                    if "event_id" in e:
                        hit[e["event_id"]] = e
        except OSError:
            pass
        _static_cache["events"] = hit
    return hit


def _avg_first_block(score: dict[str, Any]) -> float | None:
    steps = [
        a["first_block_step"]
        for a in (score or {}).get("attacks", [])
        if a.get("first_block_step") is not None
    ]
    return round(sum(steps) / len(steps), 2) if steps else None


def _summary(data: dict[str, Any], path: Path) -> dict[str, Any]:
    score = data.get("score") or {}
    total = data.get("total") or {}
    return {
        "run_id": data["run_id"],
        "mode": data.get("mode"),
        "replay_from": data.get("replay_from"),
        "event_store": data.get("event_store"),
        "users": data.get("users"),
        "n_case_decisions": data.get("n_case_decisions"),
        "total_tokens": (total.get("input_tokens") or 0) + (total.get("output_tokens") or 0),
        "total_cost_usd": total.get("cost_usd"),
        "meko_calls": data.get("meko_calls"),
        "stopped_before_takeover": score.get("blocked_before_takeover", score.get("stopped_before_takeover")),
        "intervened_before_takeover": score.get("intervened_before_takeover"),
        "n_attacks": score.get("n_attacks"),
        "avg_first_block_step": _avg_first_block(score),
        "n_false_positives": score.get("n_false_positives"),
        "n_false_blocks": score.get("n_false_blocks"),
        "n_false_step_ups": score.get("n_false_step_ups"),
        "mtime": path.stat().st_mtime,
    }


@app.get("/")
def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html", media_type="text/html")


@app.get("/api/runs")
def list_runs() -> list[dict[str, Any]]:
    out = []
    for path in _run_files().values():
        data = _load_run_file(path)
        if data is not None:
            out.append(_summary(data, path))
    out.sort(key=lambda s: s["mtime"], reverse=True)
    return out


@app.get("/api/runs/{run_id}")
def get_run(run_id: str) -> dict[str, Any]:
    data, path = _get_run(run_id)
    result = dict(data)
    result["avg_first_block_step"] = _avg_first_block(data.get("score") or {})

    expl: dict[str, Any] = {}
    ep = path.with_name(path.stem + ".explanations.json")
    if ep.is_file():
        try:
            loaded = json.loads(ep.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                # values are either a plain string or an object with headline etc.
                expl = {
                    str(k): (v if isinstance(v, (dict, str)) else str(v))
                    for k, v in loaded.items()
                }
        except (OSError, ValueError):
            pass
    result["explanations"] = expl

    gt = {a["attack_id"]: a for a in _ground_truth().get("attacks", [])}
    rows = {r["event_id"] for r in data.get("rows", []) if "event_id" in r}
    events = _events()
    needed: set[str] = set(rows)
    timelines: dict[str, list[dict[str, Any]]] = {}
    for att in (data.get("score") or {}).get("attacks", []):
        g = gt.get(att.get("attack_id"))
        if not g:
            continue
        by_step: dict[int, list[dict[str, Any]]] = {}
        for s in g.get("steps", []):
            by_step.setdefault(s["step"], []).append(
                {"event_id": s["event_id"], "ts": s.get("ts"), "selected": s["event_id"] in rows}
            )
            needed.add(s["event_id"])
        timelines[att["attack_id"]] = [
            {"step": step, "is_takeover": step == 5, "events": evs}
            for step, evs in sorted(by_step.items())
        ]
    result["timelines"] = timelines
    result["events"] = {eid: events[eid] for eid in needed if eid in events}
    return result


def _attack_map(data: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {a["attack_id"]: a for a in (data.get("score") or {}).get("attacks", [])}


def _totals(data: dict[str, Any]) -> dict[str, Any]:
    t = data.get("total") or {}
    score = data.get("score") or {}
    return {
        "tokens": (t.get("input_tokens") or 0) + (t.get("output_tokens") or 0),
        "cost_usd": t.get("cost_usd"),
        "meko_calls": data.get("meko_calls"),
        "stopped_before_takeover": score.get("blocked_before_takeover", score.get("stopped_before_takeover")),
        "intervened_before_takeover": score.get("intervened_before_takeover"),
        "n_attacks": score.get("n_attacks"),
        "avg_first_block_step": _avg_first_block(score),
        "n_false_positives": score.get("n_false_positives"),
        "n_false_blocks": score.get("n_false_blocks"),
        "n_false_step_ups": score.get("n_false_step_ups"),
    }


def _attack_view(x: dict[str, Any] | None) -> dict[str, Any] | None:
    if x is None:
        return None
    return {
        "first_block_step": x.get("first_block_step"),
        "first_intervention_step": x.get("first_intervention_step"),
        "stopped_before_takeover": x.get("blocked_before_takeover", x.get("stopped_before_takeover")),
    }


@app.get("/api/compare")
def compare(a: str, b: str) -> dict[str, Any]:
    da, _ = _get_run(a)
    db, _ = _get_run(b)
    ma, mb = _attack_map(da), _attack_map(db)
    attacks = []
    for aid in sorted(set(ma) | set(mb)):
        ref = ma.get(aid) or mb.get(aid) or {}
        attacks.append(
            {
                "attack_id": aid,
                "campaign": ref.get("campaign"),
                "wave": ref.get("wave"),
                "user_id": ref.get("user_id"),
                "a": _attack_view(ma.get(aid)),
                "b": _attack_view(mb.get(aid)),
            }
        )
    return {
        "a": {"run_id": a, "mode": da.get("mode"), "totals": _totals(da)},
        "b": {"run_id": b, "mode": db.get("mode"), "totals": _totals(db)},
        "attacks": attacks,
        "false_positives": {
            "a": (da.get("score") or {}).get("false_positive_events", []),
            "b": (db.get("score") or {}).get("false_positive_events", []),
        },
    }
