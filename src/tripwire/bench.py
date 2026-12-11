"""Benchmark: same inputs, N runs per mode, tokens / latency / cost / quality.

  uv run python -m tripwire.bench --replay-from <live shared run id> --runs 10

Modes compared (all on the accounts of the recorded live run):
  isolated   no shared context at all
  broadcast  "passing context the usual way": every team signal and playbook pasted into every prompt
  replay     Meko shared memory: the case agent gets exactly the context Meko returned in the recorded
             live run; every LLM call is live. (Live Meko calls are rationed on the free tier, so retrieval
             is replayed; the live run itself is reported alongside.)
Quality: attacks BLOCKED before the takeover step (first block step < 5), mean first block step (lower is
earlier, 6 = never blocked), and false positives (legitimate events stepped-up or blocked).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import statistics
import time
from typing import Any

from .config import ROOT, RUNS_DIR, write_json_atomic
from .pipeline import run

TAKEOVER_STEP = 5


def metrics(res: dict[str, Any]) -> dict[str, Any]:
    attacks = res["score"]["attacks"]
    steps = [a["first_block_step"] or 6 for a in attacks]
    wave2 = [a["first_block_step"] or 6 for a in attacks if a["wave"] == 2 and a["campaign"] == "C1"]
    case = res["usage"].get("case-agent", {})
    ctx = [r.get("context_tokens_est", 0) for r in res["rows"] if r.get("confidence") is not None]
    t = res["total"]
    return {
        "run_id": res["run_id"],
        "total_tokens": t["input_tokens"] + t["output_tokens"],
        "case_tokens": case.get("input_tokens", 0) + case.get("output_tokens", 0),
        "case_decisions": res["n_case_decisions"],
        "tokens_per_decision": (case.get("input_tokens", 0) + case.get("output_tokens", 0)) / max(1, res["n_case_decisions"]),
        "context_tokens_mean": sum(ctx) / max(1, len(ctx)),
        "context_tokens_max": max(ctx or [0]),
        "llm_latency_s": t["latency_s"],
        "latency_per_decision_s": case.get("latency_s", 0) / max(1, res["n_case_decisions"]),
        "wall_s": res["wall_s"],
        "cost_usd": t["cost_usd"],
        "blocked_before_takeover": res["score"].get("blocked_before_takeover", sum(s < TAKEOVER_STEP for s in steps)),
        "n_attacks": len(attacks),
        "mean_first_block_step": sum(steps) / max(1, len(steps)),
        "wave2_mean_first_block_step": (sum(wave2) / len(wave2)) if wave2 else None,
        "false_positives": res["score"]["n_false_positives"],
        "replay_misses": res.get("replay_misses"),
        "false_blocks": res["score"].get("n_false_blocks"),  # None for runs scored before the split
    }


def agg(xs: list[float | None]) -> dict[str, float | None]:
    vals = [x for x in xs if x is not None]
    if not vals:
        return {"mean": None, "sd": None}
    return {"mean": statistics.fmean(vals), "sd": statistics.pstdev(vals) if len(vals) > 1 else 0.0}


async def bench(replay_from: str, n: int, modes: list[str]) -> dict[str, Any]:
    recorded = json.loads((RUNS_DIR / f"{replay_from}.json").read_text(encoding="utf-8"))
    if recorded.get("aborted"):
        raise SystemExit(f"{replay_from} aborted early ({recorded['aborted']}); record a complete shared run first")
    users = set(recorded["users"]) if recorded.get("users") else None
    per_mode: dict[str, list[dict[str, Any]]] = {m: [] for m in modes}
    stopped = None
    progress = RUNS_DIR / f"benchmark-progress-{replay_from}.json"
    for i in range(n):
        if stopped:
            break
        for m in modes:
            try:
                res = await run(m, users, replay_from=replay_from if m == "replay" else None, verbose=False,
                                run_id=f"bench-{m}-{i:02d}-{time.strftime('%H%M%S')}")
            except Exception as exc:  # setup failure: record and move on
                print(f"run {i + 1}/{n} {m}: FAILED {type(exc).__name__}: {exc}", flush=True)
                continue
            if res.get("aborted"):
                # A partial run is not comparable: stop if it was the spend cap, otherwise skip it.
                print(f"run {i + 1}/{n} {m}: aborted ({res['aborted']}), excluded", flush=True)
                # Limits that outlast the retries (spend cap, quota, account limit) will fail every later run too.
                if any(s in res["aborted"] for s in ("SpendCapReached", "RESOURCE_EXHAUSTED", "usage limits",
                                                     "not configured; gemini: ClientError: 429")):
                    stopped = res["aborted"]
                    break
                continue
            per_mode[m].append(metrics(res))
            r = per_mode[m][-1]
            print(f"run {i + 1}/{n} {m:<9} tokens={r['total_tokens']:>7} "
                  f"blocked={r['blocked_before_takeover']}/{r['n_attacks']} "
                  f"first_block={r['mean_first_block_step']:.2f} fp={r['false_positives']} "
                  f"${r['cost_usd']:.3f}", flush=True)
            write_json_atomic(progress, {"per_run": per_mode, "stopped": stopped})
    if stopped:
        print("STOPPED:", stopped)
    keys = ["total_tokens", "case_tokens", "tokens_per_decision", "context_tokens_mean", "context_tokens_max",
            "llm_latency_s", "latency_per_decision_s", "wall_s", "cost_usd", "blocked_before_takeover",
            "mean_first_block_step", "wave2_mean_first_block_step", "false_positives", "false_blocks", "case_decisions"]
    summary = {m: {k: agg([r[k] for r in rs]) for k in keys} | {"runs": len(rs)} for m, rs in per_mode.items()}
    live = {"run_id": replay_from, **metrics(recorded), "meko_calls": recorded.get("meko_calls")}
    return {"replay_from": replay_from, "users": sorted(users) if users else None, "runs_requested": n,
            "stopped_early": stopped, "summary": summary, "live_shared_run": live, "per_run": per_mode}


def fmt(v: dict[str, float | None], digits: int = 0) -> str:
    if v["mean"] is None:
        return "-"
    return f"{v['mean']:,.{digits}f} ± {v['sd']:,.{digits}f}"


def markdown(b: dict[str, Any]) -> str:
    s = b["summary"]
    modes = list(s)
    rows = [("Runs", lambda m: str(s[m]["runs"])),
            ("Total tokens per run", lambda m: fmt(s[m]["total_tokens"])),
            ("Case-agent tokens per decision", lambda m: fmt(s[m]["tokens_per_decision"])),
            ("Context tokens per decision (mean)", lambda m: fmt(s[m]["context_tokens_mean"])),
            ("Context tokens per decision (max)", lambda m: fmt(s[m]["context_tokens_max"])),
            ("Case-agent latency per decision (s)", lambda m: fmt(s[m]["latency_per_decision_s"], 2)),
            ("Cost per run (USD)", lambda m: fmt(s[m]["cost_usd"], 3)),
            ("Attacks blocked before takeover", lambda m: fmt(s[m]["blocked_before_takeover"], 2)),
            ("Mean first-block step (lower is earlier)", lambda m: fmt(s[m]["mean_first_block_step"], 2)),
            ("Quiet wave-2 attacks: mean first-block step", lambda m: fmt(s[m]["wave2_mean_first_block_step"], 2)),
            ("Legitimate events blocked (false blocks)", lambda m: fmt(s[m]["false_blocks"], 2)),
            ("Legitimate events challenged or blocked", lambda m: fmt(s[m]["false_positives"], 2))]
    out = [f"| Metric | {' | '.join(modes)} |", f"|---|{'---|' * len(modes)}"]
    out += [f"| {name} | {' | '.join(f(m) for m in modes)} |" for name, f in rows]
    red = ""
    def ok(m: str, k: str) -> bool:
        return m in s and bool(s[m][k]["mean"])
    if all(ok(m, k) for m in ("broadcast", "replay") for k in ("context_tokens_mean", "total_tokens")):
        factor = s["broadcast"]["context_tokens_mean"]["mean"] / s["replay"]["context_tokens_mean"]["mean"]
        tot = s["broadcast"]["total_tokens"]["mean"] / s["replay"]["total_tokens"]["mean"]
        red = (f"\nContext reduction factor (broadcast / Meko retrieval): **{factor:.1f}x** per decision; "
               f"total tokens **{tot:.2f}x**.\n")
    live = b["live_shared_run"]
    return ("\n".join(out) + "\n" + red +
            f"\nLive Meko run `{live['run_id']}`: {live['total_tokens']:,} tokens, blocked "
            f"{live['blocked_before_takeover']}/{live['n_attacks']} before takeover, mean first-block step "
            f"{live['mean_first_block_step']:.2f}, {live['false_blocks']} false blocks, {live['false_positives']} legitimate events challenged or blocked, "
            f"{live['meko_calls']} Meko calls.\n" + (f"\nNote: stopped early: {b['stopped_early']}\n" if b["stopped_early"] else ""))


def main(argv: list[str] | None = None) -> int:
    from .pipeline import utf8_stdout

    utf8_stdout()
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--replay-from", required=True)
    p.add_argument("--runs", type=int, default=10)
    p.add_argument("--modes", default="isolated,broadcast,replay")
    a = p.parse_args(argv)
    b = asyncio.run(bench(a.replay_from, a.runs, a.modes.split(",")))
    stamp = time.strftime("%Y%m%d-%H%M%S")
    (RUNS_DIR / f"benchmark-{stamp}.json").write_text(json.dumps(b, indent=2), encoding="utf-8")
    md = markdown(b)
    (ROOT / "docs" / "benchmark-results.md").write_text(
        f"# Benchmark results ({stamp})\n\nAccounts: {', '.join(b['users'] or ['all'])}\n\n" + md, encoding="utf-8")
    print(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
