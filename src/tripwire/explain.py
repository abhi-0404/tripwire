"""Explain decisions and write an audit report from a run's decision traces.

  uv run python -m tripwire.explain <run_id> [--max 12] [--no-artifact]

- explainer agent: one plain-English explanation per intervention (step_up/block), written for a
  non-technical reader (target: understood in under 2 minutes), saved to runs/<run_id>.explanations.json
- audit report: markdown built from the trace data (decisions, evidence, recalled context, learned playbooks,
  token spend), saved to docs/audit/<run_id>.md and, for shared runs, stored in Meko with artifact_put
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import json
from collections import Counter
from pathlib import Path
from typing import Any

from .config import ROOT, RUNS_DIR, Settings
from .llm import LLM
from .meko_client import MekoClient
from .memory import SIGNALS_PACK

EXPLAIN_SCHEMA = {
    "type": "object",
    "properties": {
        "headline": {"type": "string"},
        "what_happened": {"type": "string"},
        "why": {"type": "string"},
        "what_the_team_remembered": {"type": "string"},
        "what_we_did": {"type": "string"},
    },
    "required": ["headline", "what_happened", "why", "what_the_team_remembered", "what_we_did"],
    "additionalProperties": False,
}

EXPLAIN_SYSTEM = """You explain an automated fraud decision to a non-technical reader (a bank auditor or a customer
support lead). They must understand it in under 2 minutes. Use plain words, no jargon (say "device" not
"fingerprint" unless quoting an identifier, say "network" not "ASN"). Be faithful: use only the facts given;
never invent. Fields:
- headline: one sentence: decision + the single most important reason
- what_happened: 1-2 sentences: the event on the account
- why: 2-3 sentences: the evidence that drove the decision
- what_the_team_remembered: 1-2 sentences on what earlier signals or confirmed attacker playbooks (from shared
  memory) contributed; say plainly "nothing from shared memory" if the context is empty
- what_we_did: 1 sentence: the action and next steps"""


def _load(run_id: str) -> dict[str, Any]:
    return json.loads((RUNS_DIR / f"{run_id}.json").read_text(encoding="utf-8"))


def explain_rows(llm: LLM, run: dict[str, Any], max_n: int) -> dict[str, dict[str, Any]]:
    rows = [r for r in run["rows"] if r["action"] in ("step_up", "block") and not r.get("inherited")]
    # Prefer decisions that used shared memory (playbooks first), then the rest in time order.
    rows.sort(key=lambda r: (-(r.get("pattern_hits") or 0), -len(r.get("recalled") or []), r["ts"]))
    out: dict[str, dict[str, Any]] = {}
    for r in rows[:max_n]:
        payload = {k: r.get(k) for k in ("ts", "user_id", "type", "route", "risk", "signal", "indicators", "action",
                                         "confidence", "reasoning", "plan", "evidence", "context")}
        res = llm.complete_json(system=EXPLAIN_SYSTEM, user=json.dumps(payload, default=str), schema=EXPLAIN_SCHEMA,
                                tier="smart", prefer="claude", max_tokens=2000)
        out[r["event_id"]] = {**res.data, "model": res.model, "cost_usd": round(res.cost_usd, 6)}
    return out


def audit_report(run: dict[str, Any], explanations: dict[str, dict[str, Any]]) -> str:
    sc, tot = run["score"], run["total"]
    actions = Counter(r["action"] for r in run["rows"])
    lines = [
        f"# Tripwire audit report: {run['run_id']}",
        "",
        f"- Mode: **{run['mode']}**" + (f" (Meko context replayed from {run['replay_from']})" if run.get("replay_from") else ""),
        f"- Meko conversation (trace root): `{run.get('conversation_id') or 'n/a'}`",
        f"- Event store: {run.get('event_store', 'AmpStore')}",
        f"- Events reviewed by agents: {run['n_selected']}; escalated to the case agent: {run['n_escalated']}; "
        f"case decisions: {run['n_case_decisions']}",
        f"- Actions: " + ", ".join(f"{k} {v}" for k, v in sorted(actions.items())),
        f"- Attacks blocked before takeover: **{sc.get('blocked_before_takeover', '?')}/{sc['n_attacks']}** "
        f"(any intervention: {sc.get('intervened_before_takeover', sc.get('stopped_before_takeover'))}); "
        f"false blocks: **{sc.get('n_false_blocks', '?')}**; legitimate events challenged or blocked: "
        f"{sc['n_false_positives']} on {len(sc['false_positive_users'])} accounts",
        f"- LLM: {tot['calls']} calls, {tot['input_tokens']} input / {tot['output_tokens']} output tokens, "
        f"${tot['cost_usd']:.4f}; Meko calls: {run['meko_calls']}",
        "",
        "## Attacks",
        "",
        "| Attack | Crew | Wave | Account | First intervention | First block | Blocked before takeover |",
        "|---|---|---|---|---|---|---|",
    ]
    for a in sc["attacks"]:
        lines.append(f"| {a['attack_id']} | {a['campaign']} | {a['wave']} | {a['user_id']} | "
                     f"{a['first_intervention_action'] or '-'} at step {a['first_intervention_step'] or '-'} | "
                     f"step {a['first_block_step'] or '-'} | {'yes' if a.get('blocked_before_takeover') else 'NO'} |")
    if run.get("learned_patterns"):
        lines += ["", "## Playbooks learned from analyst-confirmed cases", ""]
        for p in run["learned_patterns"]:
            lines += [f"### {p['title']} (from account {p['user_id']})", "", p["playbook"], "",
                      f"Indicators: {', '.join(p['indicators'])}", "", f"Early warning: {p['early_warning']}", ""]
    lines += ["", "## Decision walkthroughs", ""]
    by_id = {r["event_id"]: r for r in run["rows"]}
    for eid, ex in explanations.items():
        r = by_id[eid]
        lines += [
            f"### {r['ts']} {r['user_id']} {r['type']}: {r['action'].upper()}",
            "",
            f"**{ex['headline']}**",
            "",
            f"- What happened: {ex['what_happened']}",
            f"- Why: {ex['why']}",
            f"- What the team remembered: {ex['what_the_team_remembered']}",
            f"- What we did: {ex['what_we_did']}",
            f"- Trace: Meko message `{r.get('message_id') or 'n/a'}`, signal memory `{r.get('memory_id') or 'n/a'}`, "
            f"{len(r.get('recalled') or [])} recalled team signals, {r.get('pattern_hits') or 0} confirmed playbooks",
            "",
        ]
    fps = set(sc["false_positive_events"])
    if fps:
        lines += ["## False positives (legitimate activity that was challenged)", ""]
        for eid in sorted(fps):
            r = by_id[eid]
            lines.append(f"- {r['ts']} {r['user_id']} {r['type']}: {r['action']} ({r['reasoning'][:200]})")
    return "\n".join(lines) + "\n"


async def store_artifact(run: dict[str, Any], report: str) -> Any:
    async with MekoClient(Settings.from_env()) as meko:
        return await meko.call(
            "artifact_put", filename=f"tripwire-audit-{run['run_id']}.md",
            content_base64=base64.b64encode(report.encode("utf-8")).decode(), content_type="text/markdown",
            conversation_id=run["conversation_id"], datapack_id=SIGNALS_PACK, agent_id="explainer-agent",
        )


def main(argv: list[str] | None = None) -> int:
    from .pipeline import utf8_stdout

    utf8_stdout()
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("run_id")
    p.add_argument("--max", type=int, default=12)
    p.add_argument("--no-artifact", action="store_true")
    a = p.parse_args(argv)
    run = _load(a.run_id)
    llm = LLM(Settings.from_env())
    ex = explain_rows(llm, run, a.max)
    (RUNS_DIR / f"{a.run_id}.explanations.json").write_text(json.dumps(ex, indent=2), encoding="utf-8")
    report = audit_report(run, ex)
    out = ROOT / "docs" / "audit" / f"{a.run_id}.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(report, encoding="utf-8")
    print(f"{len(ex)} explanations; report -> {out.relative_to(ROOT)}")
    if run["mode"] == "shared" and run.get("conversation_id") and not a.no_artifact:
        res = asyncio.run(store_artifact(run, report))
        print("stored in Meko:", json.dumps(res)[:300])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
