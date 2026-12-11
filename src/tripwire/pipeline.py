"""Run Tripwire over the event stream in one of two modes and score it against ground truth.

  isolated (Run A): agents keep only their own in-process notes; no Meko at all. Analyst confirmations
                    stay in case management and never reach the agents.
  shared   (Run B): risk signals go to Meko memory; the case agent recalls the team's signals from this
                    run and confirmed attacker playbooks; analyst-confirmed cases become playbooks
                    (pattern-writer agent) that are promoted into shared knowledge. Every decision is a
                    Meko trace.

The analyst is simulated: about ANALYST_DELAY after a block, it confirms the case if the account really
was attacked (ground truth), exactly as a human reviewer would after investigating.

CLI:  uv run python -m tripwire.pipeline --mode shared --attack A01
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import time
import uuid
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from .agents import DecisionOut, SignalOut, run_case_agent, run_pattern_writer, run_signal_agent
from .amp import AmpStore, open_store
from .config import ROOT, RUNS_DIR, Settings
from .datagen import public_view, read_events
from .llm import LLM, LLMResult
from .meko_client import MekoClient
from .memory import SharedMemory
from .prefilter import Prefilter

ESCALATE = {"medium", "high"}
INTERVENE = {"step_up", "block"}
ANALYST_DELAY = 6 * 3600      # analyst confirms a blocked case about 6 h later
OPEN_CASE_WINDOW = 30 * 60    # same event type on an account with an open intervention reuses the decision


def epoch(ts: str) -> float:
    return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()


@dataclass
class Usage:
    calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0
    latency_s: float = 0.0
    fallbacks: int = 0
    models: set[str] = field(default_factory=set)

    def add(self, r: LLMResult) -> None:
        self.calls += 1
        self.input_tokens += r.input_tokens
        self.output_tokens += r.output_tokens
        self.cost_usd += r.cost_usd
        self.latency_s += r.latency_s
        self.fallbacks += int(r.fallback_from is not None)
        self.models.add(r.model)

    def merge(self, other: "Usage") -> None:
        self.calls += other.calls
        self.input_tokens += other.input_tokens
        self.output_tokens += other.output_tokens
        self.cost_usd += other.cost_usd
        self.latency_s += other.latency_s
        self.fallbacks += other.fallbacks
        self.models |= other.models


@dataclass
class Row:
    event_id: str
    ts: str
    user_id: str
    type: str
    route: str
    prefilter_score: float
    risk: str
    signal: str
    indicators: list[str] = field(default_factory=list)
    action: str = "allow"
    confidence: float | None = None
    reasoning: str = ""
    plan: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    recalled: list[str] = field(default_factory=list)
    context: list[str] = field(default_factory=list)  # exactly what the case agent was shown as context
    meko_context: list[str] | None = None  # the part of `context` retrieved from Meko (None: no Meko lookup)
    watchlist: list[str] = field(default_factory=list)  # confirmed playbooks the signal agent was shown
    context_tokens_est: int = 0
    pattern_hits: int = 0
    inherited: bool = False
    memory_id: str | None = None
    message_id: str | None = None


def score_run(rows: list[Row], events: list[dict[str, Any]], truth: dict[str, Any], users: set[str] | None) -> dict[str, Any]:
    by_id = {e["event_id"]: e for e in events}
    acted = {r.event_id: r for r in rows if r.action in INTERVENE}
    attacks = []
    for a in truth["attacks"]:
        if users and a["user_id"] not in users:
            continue
        ordered = sorted({s["event_id"] for s in a["steps"]}, key=lambda i: by_id[i]["ts"])
        takeover_ts = by_id[a["takeover_event_id"]]["ts"]
        first = next((acted[e] for e in ordered if e in acted), None)
        first_block = next((acted[e] for e in ordered if e in acted and acted[e].action == "block"), None)
        attacks.append({
            "attack_id": a["attack_id"], "campaign": a["campaign"], "wave": a["wave"], "user_id": a["user_id"],
            "first_intervention_step": by_id[first.event_id]["attack_step"] if first else None,
            "first_intervention_action": first.action if first else None,
            "first_block_step": by_id[first_block.event_id]["attack_step"] if first_block else None,
            # step_up or block before the takeover event
            "intervened_before_takeover": bool(first and by_id[first.event_id]["ts"] < takeover_ts),
            # block before the takeover event (the stricter, headline metric)
            "blocked_before_takeover": bool(first_block and by_id[first_block.event_id]["ts"] < takeover_ts),
        })
        attacks[-1]["stopped_before_takeover"] = attacks[-1]["intervened_before_takeover"]  # older readers
    # Spray attempts on bystander accounts carry no label in the data (so agents cannot read it) but are
    # attacker traffic: acting on them is correct, not a false positive.
    attacker_traffic = {e for a in truth["attacks"] for e in a.get("stuffing_event_ids", [])}
    fps = [r.event_id for r in rows if r.action in INTERVENE and by_id[r.event_id].get("attack_id") is None
           and r.event_id not in attacker_traffic]
    fp_users = sorted({by_id[e]["user_id"] for e in fps})
    false_blocks = [e for e in fps if acted[e].action == "block"]
    return {
        "attacks": attacks,
        "intervened_before_takeover": sum(a["intervened_before_takeover"] for a in attacks),
        "blocked_before_takeover": sum(a["blocked_before_takeover"] for a in attacks),
        "stopped_before_takeover": sum(a["intervened_before_takeover"] for a in attacks),  # older readers
        "n_attacks": len(attacks),
        "false_positive_events": fps,
        "n_false_positives": len(fps),
        "false_positive_users": fp_users,
        "false_block_events": false_blocks,      # legitimate activity blocked (harmful)
        "n_false_blocks": len(false_blocks),
        "n_false_step_ups": len(fps) - len(false_blocks),  # legitimate activity challenged (friction)
        "bystander_spray_stopped": sorted(e for e in acted if e in attacker_traffic),
    }


class Runner:
    def __init__(self, mode: str, run_id: str, llm: LLM, amp: AmpStore, events: list[dict[str, Any]],
                 mem: SharedMemory | None, verbose: bool) -> None:
        self.mode, self.run_id, self.llm, self.amp, self.mem, self.verbose = mode, run_id, llm, amp, mem, verbose
        self.by_id = {e["event_id"]: e for e in events}
        self.notes: dict[tuple[str, str], list[str]] = defaultdict(list)  # (agent, user) -> own notes
        self.case_notes: dict[str, list[str]] = defaultdict(list)         # user -> case agent's own decisions
        self.open_case: dict[str, tuple[str, str, float, Row]] = {}       # user -> (action, type, epoch, row)
        self.pending: list[tuple[float, str]] = []                        # (due epoch, user) analyst queue
        self.reviewed: set[str] = set()
        self.pattern_cache: dict[str, tuple[int, list[str]]] = {}         # user -> (patterns version, lines)
        self.patterns_version = 0
        self.learned: list[dict[str, Any]] = []
        self.usage: dict[str, Usage] = defaultdict(Usage)
        self.rows: list[Row] = []
        self.broadcast_log: list[str] = []  # broadcast mode: all team signals, pasted into every prompt
        self.replay: dict[str, list[str]] | None = None  # replay mode: event_id -> recorded Meko context
        self.replay_watch: dict[str, list[str]] = {}       # replay mode: event_id -> recorded watchlist
        self.playbook_texts: list[str] = []                # broadcast mode: playbooks pasted to signal agents
        self.watchlist: list[str] = []
        self.watch_version = 0
        self.watch_attempts = 0
        self.replay_misses = 0

    # ------------------------------------------------------------- analyst loop
    async def process_due(self, now: float) -> None:
        due = sorted(p for p in self.pending if p[0] <= now)
        self.pending = [p for p in self.pending if p[0] > now]
        for _, uid in due:
            await self.analyst_review(uid)

    async def analyst_review(self, uid: str) -> None:
        case_rows = [r for r in self.rows if r.user_id == uid and r.risk in ESCALATE]
        confirmed = any(self.by_id[r.event_id].get("attack_id") for r in case_rows)
        if self.verbose:
            print(f"    analyst review {uid}: {'CONFIRMED account takeover' if confirmed else 'false alarm'}")
        if not confirmed or self.mode in ("isolated", "replay"):  # replay: playbooks arrive via recorded context
            return  # isolated mode: confirmation stays in case management, agents never see it
        facts = []
        for r in case_rows:
            pub = public_view(self.by_id[r.event_id])
            facts.append({k: pub.get(k) for k in ("ts", "type", "ip", "asn", "country", "city", "device_fp",
                                                  "payee", "amount")} | {"signal": r.signal})
        pattern, res = await asyncio.to_thread(run_pattern_writer, self.llm, uid, facts)
        self.usage["pattern-writer"].add(res)
        text = (f"CONFIRMED ATTACKER PLAYBOOK: {pattern['title']}. {pattern['playbook']} "
                f"Indicators: {', '.join(pattern['indicators'])}. Early warning: {pattern['early_warning']}")
        if not self.mem:  # broadcast mode: the playbook is pasted into every later prompt instead
            self.broadcast_log.append(text)
            self.playbook_texts.append(text)
            self.learned.append({"user_id": uid, "memory_id": None, **pattern})
            return
        mem_id = await self.mem.learn_pattern(text, {"source_account": uid, "indicators": pattern["indicators"]})
        await self.mem.trace(
            "analyst", input=f"Analyst review of blocked case on {uid} ({len(case_rows)} escalated events)",
            output=f"CONFIRMED ATO. Learned pattern: {pattern['title']}",
            reasoning=pattern["playbook"], plan=["Confirm the case", "Write the attacker playbook",
                                                  "Promote it to shared knowledge"],
            metadata={"user_id": uid, "pattern_memory_id": mem_id, "indicators": pattern["indicators"]},
        )
        self.patterns_version += 1
        self.watch_attempts = 0  # a new playbook always earns fresh watchlist lookups
        self.learned.append({"user_id": uid, "memory_id": mem_id, **pattern})
        if self.verbose:
            print(f"    learned pattern: {pattern['title']} | {', '.join(pattern['indicators'])}")

    # ------------------------------------------------------------- team watchlist
    async def current_watchlist(self, event_id: str) -> list[str]:
        """Confirmed playbooks fanned out to the signal agents.

        shared: read from Meko (knowledgebase_search on the patterns datapack) once per new playbook;
        broadcast: the playbook texts pasted in; replay: exactly what the recorded live run used.
        """
        if self.replay is not None:
            return list(self.replay_watch.get(event_id, []))
        if self.mode == "broadcast":
            return list(self.playbook_texts)
        if not self.mem or not self.patterns_version:
            return []
        if self.watch_version < self.patterns_version and self.watch_attempts < 3:
            hits = await self.mem.recall_patterns(
                "signal-agents", "confirmed attacker playbook: attacker-owned device fingerprints, mule payees, networks",
                limit=5, min_score=0.0)
            self.watch_attempts += 1
            if hits:
                self.watchlist = [h.text for h in hits]
                self.watch_version, self.watch_attempts = self.patterns_version, 0
        return list(self.watchlist)

    # ------------------------------------------------------------- one event
    async def handle(self, s: Any) -> Row:
        ev = public_view(self.by_id[s.event_id])
        uid, now = ev["user_id"], epoch(ev["ts"])
        await self.process_due(now)
        watchlist = await self.current_watchlist(s.event_id)
        sig: SignalOut = await asyncio.to_thread(run_signal_agent, self.llm, s.route, ev, s.reasons,
                                                 self.notes[(s.route, uid)], watchlist)
        self.usage[f"{s.route}-agent"].add(sig.llm)
        self.notes[(s.route, uid)].append(f"{ev['ts']} {ev['type']}: {sig.risk} - {sig.signal}")
        row = Row(s.event_id, ev["ts"], uid, ev["type"], s.route, s.score, sig.risk, sig.signal, sig.indicators)
        row.watchlist = watchlist
        if sig.risk not in ESCALATE:
            return row

        oc = self.open_case.get(uid)
        if oc and oc[0] == "block" and oc[1] == ev["type"] and now - oc[2] <= OPEN_CASE_WINDOW:
            # Only a block is reused (nothing can escalate past it); the reuse is still recorded and traced.
            row.action, row.inherited = "block", True
            row.reasoning = f"Same activity on an account already blocked by decision {oc[3].event_id}."
            row.plan = ["Keep the account blocked", "Attach this event to the open case"]
            if self.mem:
                row.message_id = await self.mem.trace(
                    "case-agent", input=f"{ev['type']} on {uid} at {ev['ts']} (repeat activity)",
                    output="BLOCK (open case)", reasoning=row.reasoning, plan=row.plan,
                    metadata={"event_id": s.event_id, "user_id": uid, "action": "block",
                              "open_case_event": oc[3].event_id, "run_id": self.run_id})
            await asyncio.to_thread(self.amp.record_decision, self.run_id, s.event_id, self.mode, "case-agent",
                                    {"action": "block", "reasoning": row.reasoning, "plan": row.plan}, sig.risk,
                                    row.message_id)
            return row

        context = list(self.case_notes[uid][-5:])
        meko_lines: list[str] = []
        if self.mem:
            row.memory_id = await self.mem.add_signal(
                f"{s.route}-agent",
                f"[{s.route}-agent] {sig.signal} Indicators: {', '.join(sig.indicators)}. (event {s.event_id} at {ev['ts']})",
                {"event_id": s.event_id, "user_id": uid, "risk": sig.risk, "indicators": sig.indicators})
            query = f"{sig.signal} {' '.join(sig.indicators)}"
            for h in await self.mem.recall_signals("case-agent", query, limit=5):
                if h.id != row.memory_id and h.text:
                    meko_lines.append(f"[team signal {h.score:.2f}] {h.text}")
                    row.recalled.append(h.id)
            if self.patterns_version:
                cached = self.pattern_cache.get(uid)
                if not cached or cached[0] < self.patterns_version or not cached[1]:
                    hits = await self.mem.recall_patterns("case-agent", query, limit=3)
                    cached = (self.patterns_version, [f"[confirmed playbook {h.score:.2f}] {h.text}" for h in hits if h.text])
                    if cached[1]:  # never cache a miss: a later, more specific event may match
                        self.pattern_cache[uid] = cached
                meko_lines += cached[1]
                row.pattern_hits = len(cached[1])
            row.meko_context = meko_lines
        if self.replay is not None:
            # Replay mode: the run's own case notes + exactly the Meko context recorded in the live run.
            if s.event_id in self.replay:
                meko_lines = list(self.replay[s.event_id])
            else:
                self.replay_misses += 1  # escalated here but not in the live run: no recorded retrieval
            row.meko_context = meko_lines
            row.pattern_hits = sum(1 for c in meko_lines if c.startswith("[confirmed playbook"))
        context += meko_lines
        if self.mode == "broadcast":
            # "Passing context the usual way": every escalated team signal so far goes into the prompt.
            context += self.broadcast_log
        row.context = context
        row.context_tokens_est = sum(len(c) for c in context) // 4
        history = await asyncio.to_thread(self.amp.user_history, uid, ev["ts"], 8)
        dec: DecisionOut = await asyncio.to_thread(run_case_agent, self.llm, ev, sig, history, context)
        self.usage["case-agent"].add(dec.llm)
        row.action, row.confidence, row.reasoning = dec.action, dec.confidence, dec.reasoning
        row.plan, row.evidence = dec.plan, dec.evidence
        self.case_notes[uid].append(f"{ev['ts']} {ev['type']}: {dec.action} ({dec.reasoning[:160]})")
        self.broadcast_log.append(f"[{s.route}-agent on {uid} at {ev['ts']}] {sig.signal} "
                                  f"Indicators: {', '.join(sig.indicators)}. Case decision: {dec.action}.")
        if dec.action in INTERVENE:
            self.open_case[uid] = (dec.action, ev["type"], now, row)
        if dec.action == "block" and uid not in self.reviewed:
            self.reviewed.add(uid)
            self.pending.append((now + ANALYST_DELAY, uid))
        if self.mem:
            row.message_id = await self.mem.trace(
                "case-agent",
                input=f"{ev['type']} on {uid} at {ev['ts']} | {s.route}-agent ({sig.risk}): {sig.signal}",
                output=f"{dec.action.upper()} (confidence {dec.confidence:.2f})",
                reasoning=dec.reasoning, plan=dec.plan,
                metadata={"event_id": s.event_id, "user_id": uid, "action": dec.action, "evidence": dec.evidence,
                          "recalled_memory_ids": row.recalled, "pattern_hits": row.pattern_hits,
                          "signal_memory_id": row.memory_id, "run_id": self.run_id},
            )
        await asyncio.to_thread(self.amp.record_decision, self.run_id, s.event_id, self.mode, "case-agent",
                                dec.as_dict(), sig.risk, row.message_id)
        return row


async def run(mode: str, users: set[str] | None = None, run_id: str | None = None, keep_patterns: bool = False,
              data_dir: Path = ROOT / "data", verbose: bool = True, replay_from: str | None = None) -> dict[str, Any]:
    assert mode in ("isolated", "shared", "broadcast", "replay")
    replay: dict[str, list[str]] | None = None
    if mode == "replay":
        if not replay_from:
            raise ValueError("replay mode needs replay_from=<shared run id>")
        recorded = json.loads((RUNS_DIR / f"{replay_from}.json").read_text(encoding="utf-8"))
        if recorded.get("mode") != "shared":
            raise ValueError("replay_from must name a live shared run")
        replay = {r["event_id"]: r["meko_context"] for r in recorded["rows"] if r.get("meko_context") is not None}
        if not replay:
            raise ValueError("recorded run has no meko_context (recorded before replay support); run a new shared run")
        users = users or (set(recorded["users"]) if recorded.get("users") else None)
    run_id = run_id or f"{mode}-{time.strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:4]}"
    settings = Settings.from_env()
    llm = LLM(settings)
    events = read_events(data_dir / "events.jsonl")
    truth = json.loads((data_dir / "ground_truth.json").read_text(encoding="utf-8"))
    by_id = {e["event_id"]: e for e in events}
    selected = Prefilter().select(public_view(e) for e in events)
    if users:
        selected = [s for s in selected if by_id[s.event_id]["user_id"] in users]

    amp = open_store()
    amp.ensure_schema()
    amp.load_events(events)
    t_start = time.perf_counter()
    meko_ctx = MekoClient(settings) if mode == "shared" else None
    meko_before = meko_ctx.budget.used if meko_ctx else 0
    async with (meko_ctx or _Null()) as meko:
        mem = SharedMemory(meko, run_id) if meko else None
        if mem:
            await mem.start(f"Tripwire {run_id}")
            if not keep_patterns:
                await mem.use_fresh_patterns_pack()
        runner = Runner(mode, run_id, llm, amp, events, mem, verbose)
        aborted: str | None = None
        runner.replay = replay
        if replay is not None:
            runner.replay_watch = {r["event_id"]: r.get("watchlist") or [] for r in recorded["rows"]}
        try:
            for s in selected:
                try:
                    row = await runner.handle(s)
                except Exception as exc:  # quota, budget, spend cap, vendor or store failure: keep what we have
                    aborted = f"{type(exc).__name__} at {s.event_id}: {str(exc)[:300]}"
                    print(f"ABORTED: {aborted}")
                    break
                runner.rows.append(row)
                if verbose:
                    extra = ""
                    if mem and row.recalled:
                        extra += f" recalled={len(row.recalled)}"
                    if row.pattern_hits:
                        extra += f" playbooks={row.pattern_hits}"
                    if row.inherited:
                        extra += " (open case)"
                    print(f"{row.ts} {row.user_id} {row.type:<22} {row.route:<7} risk={row.risk:<6} -> "
                          f"{row.action.upper():<7}{extra}")
            if mem and not aborted and os.environ.get("TRIPWIRE_SKIP_TOKEN_TRACKING") != "1":
                try:  # reporting only: a failure here must not void a completed run
                    for agent, u in runner.usage.items():
                        await mem.track_tokens(f"{agent}:total", {"input_tokens": u.input_tokens,
                                                                  "output_tokens": u.output_tokens,
                                                                  "model": ",".join(sorted(u.models))})
                except Exception as exc:
                    print(f"token tracking skipped: {type(exc).__name__}: {str(exc)[:200]}", flush=True)
        except Exception as exc:
            aborted = aborted or f"{type(exc).__name__} after the event loop: {str(exc)[:300]}"
        finally:
            if mem and not keep_patterns:
                try:
                    await mem.drop_patterns_pack()
                except Exception as exc:  # best effort: never hide the original error
                    print(f"WARNING: temporary patterns datapack {mem.patterns_pack} not deleted: {exc}")
    try:
        amp.close()
    except Exception:
        pass

    total = Usage()
    for u in runner.usage.values():
        total.merge(u)
    rows = runner.rows
    result = {
        "run_id": run_id, "mode": mode, "users": sorted(users) if users else None,
        "conversation_id": mem.cid if mem else None, "replay_from": replay_from if replay else None,
        "event_store": type(amp).__name__, "aborted": aborted, "replay_misses": runner.replay_misses,
        "n_selected": len(selected), "n_escalated": sum(r.risk in ESCALATE for r in rows),
        "n_case_decisions": runner.usage["case-agent"].calls,
        "wall_s": round(time.perf_counter() - t_start, 1),
        "meko_calls": (meko_ctx.budget.used - meko_before) if meko_ctx else 0,
        "usage": {k: {**asdict(v), "models": sorted(v.models)} for k, v in runner.usage.items()},
        "total": {**asdict(total), "models": sorted(total.models)},
        "learned_patterns": runner.learned,
        "score": score_run(rows, events, truth, users),
        "rows": [asdict(r) for r in rows],
    }
    RUNS_DIR.mkdir(exist_ok=True)
    (RUNS_DIR / f"{run_id}.json").write_text(json.dumps(result, indent=2, default=str), encoding="utf-8")
    return result


class _Null:
    async def __aenter__(self):
        return None

    async def __aexit__(self, *exc):
        return None


def summarize(res: dict[str, Any]) -> str:
    sc, t = res["score"], res["total"]
    lines = [f"run {res['run_id']}  selected={res['n_selected']}  case decisions={res['n_case_decisions']}  "
             f"wall={res['wall_s']}s  meko_calls={res['meko_calls']}",
             f"LLM calls={t['calls']} tokens in/out={t['input_tokens']}/{t['output_tokens']} "
             f"cost=${t['cost_usd']:.4f} fallbacks={t['fallbacks']}  patterns learned={len(res['learned_patterns'])}"]
    for a in sc["attacks"]:
        lines.append(f"  {a['attack_id']} {a['campaign']} wave{a['wave']}: first {a['first_intervention_action']} at "
                     f"step {a['first_intervention_step']}, first block at step {a['first_block_step']}, "
                     f"blocked before takeover={a['blocked_before_takeover']}")
    lines.append(f"  blocked before takeover: {sc['blocked_before_takeover']}/{sc['n_attacks']} "
                 f"(any intervention: {sc['intervened_before_takeover']}); false blocks: {sc['n_false_blocks']}, "
                 f"step-ups on legitimate activity: {sc['n_false_step_ups']} ({len(sc['false_positive_users'])} accounts)")
    if res.get("aborted"):
        lines.append(f"  ABORTED (partial results): {res['aborted']}")
    return "\n".join(lines)


def utf8_stdout() -> None:
    """LLM text can contain characters cp1252 cannot print when output is redirected on Windows."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass


def main(argv: list[str] | None = None) -> int:
    utf8_stdout()
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--mode", choices=["isolated", "shared", "broadcast", "replay"], default="shared")
    p.add_argument("--replay-from", help="replay mode: run id of a live shared run whose Meko context is replayed")
    p.add_argument("--attack", action="append", help="limit to the victim(s) of these attack ids (dev slices)")
    p.add_argument("--user", action="append", help="limit to these user ids")
    p.add_argument("--keep-patterns", action="store_true", help="use the persistent patterns datapack (demo)")
    args = p.parse_args(argv)
    users: set[str] = set(args.user or [])
    if args.attack:
        truth = json.loads((ROOT / "data" / "ground_truth.json").read_text(encoding="utf-8"))
        users |= {a["user_id"] for a in truth["attacks"] if a["attack_id"] in args.attack}
    res = asyncio.run(run(args.mode, users or None, keep_patterns=args.keep_patterns, replay_from=args.replay_from))
    print("\n" + summarize(res))
    print(f"saved runs/{res['run_id']}.json")
    return 1 if res.get("aborted") else 0


if __name__ == "__main__":
    raise SystemExit(main())
