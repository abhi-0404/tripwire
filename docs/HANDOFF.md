# Handoff

## Status (2026-12-11, end of Week 0)
Concept: **Tripwire**, theme 03 "Remember the Attacker", solo, Claude + Gemini, Meko Cloud.
Week 0 is done except AMP Postgres (needs approval). Next is Week 1: the thin vertical slice.

## What exists
| Path | What |
|---|---|
| `docs/hackathon-brief.md`, `docs/plan.md`, `research/findings.md` | Brief, plan, Meko research (with live-verified facts) |
| `src/tripwire/config.py` | Settings from `.env` (values never printed) |
| `src/tripwire/meko_client.py` | MCP client for Meko Cloud plus a persistent call budget (`runs/meko_budget.json`) |
| `src/tripwire/memory.py` | SharedMemory: conversation per run, add_signal, recall (context_search), promote, learn_pattern, trace + track_token_usage. Not yet exercised end to end |
| `src/tripwire/llm.py` | Claude (haiku/sonnet 5.5) + Gemini behind `complete_json`, with usage, cost and vendor fallback |
| `src/tripwire/datagen.py`, `geo.py` | Seeded synthetic stream: 2,007 events, 300 users, 8 ATO attacks (C1 x7 over 2 waves, C2 x1), ring R1 |
| `src/tripwire/prefilter.py` | Deterministic risk scoring, selects 137/2,007 (6.8%) events |
| `data/events.jsonl`, `data/ground_truth.json` | Seed-7 data |
| `research/meko_spike.py`, `meko_roundtrip.py`, `llm_smoke.py` | Live spikes (use real quota) |
| `tests/` | 25 tests passing; `audit-log.md` has A-001 to A-005 |

Meko datapacks: tripwire-signals `01e4e749-94ef-40b4-b70b-3722b84102bc`, tripwire-patterns `d0a406d3-0c93-4e49-b949-cfc2e58b8eea`.

## Key design decisions
- Meko `agent_id` does not isolate search, so the baseline (Run A) keeps per-agent memory in process, with no Meko retrieval.
- The prefilter already selects most attack steps, so **"caught" means the case agent decided step-up/block**, not "prefilter selected it". The metric is the attack step at which the first block decision happens (Run A vs Run B).

## Blocked on the user
1. GEMINI_API_KEY in `.env` is malformed (519 chars). Re-copy it; until then, Gemini agents fall back to Claude Haiku.
2. Approval to create AMP Postgres in Meko (`amp_cluster_create`, 0.5 vCPU free tier, public endpoint limited to the user's IP), and to add `psycopg[binary]` (one-time download).

## Next steps (Week 1)
Pipeline: prefilter, then a routed signal agent (Haiku), memory.add_signal, then a case agent (Sonnet) with recall, deciding allow/step-up/block, then trace. Run it on attack A01 only, live, and check the Meko portal.

## How to run
```
uv sync
uv run pytest tests/ -q
uv run python -m tripwire.datagen --seed 7 --out data/
uv run python research/llm_smoke.py        # live, about $0.003
uv run python research/meko_spike.py       # live, free calls only
```
