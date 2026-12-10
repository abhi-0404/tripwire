# Tripwire: agents that remember the attacker

Account takeover happens in steps: password guessing, a login from a new device, a SIM swap or email change
through support, a new payee with small test transfers, then the cash-out. Each step looks harmless on its own,
and fraud gets through when the systems watching each channel do not share what they see.

Tripwire is a team of fraud agents (login, device, support, transactions, case, pattern-writer, explainer) that
share one context layer through **Meko**. Every risk signal becomes team memory; every block a human analyst
confirms becomes a reusable **attacker playbook** promoted into shared knowledge; every decision is a Meko
trace that a non-engineer can read. When the same crew comes back quietly (no password spraying, fresh IP
addresses), the team that remembers recognises their devices and mule accounts and blocks at the first login.

Built for ContextCon (theme 03, "Remember the Attacker"), with the evidence themes 07 (auditability) and
08 (token efficiency) ask for.

## What is in the box

- `src/tripwire/datagen.py`: seeded synthetic bank event stream (about 2,000 events, 300 accounts), with 8
  planted account takeovers: crew C1 attacks loudly in wave 1 and quietly in wave 2; crew C2 is a control;
  a 6-account device ring; legitimate "bait" behaviour (travel, new phones, resets). Synthetic data only.
- `src/tripwire/prefilter.py`: cheap deterministic risk rules; only about 6% of events reach the agents.
- `src/tripwire/agents.py`: signal agents (Gemini 2.5 Flash, Claude Haiku 5.5), case agent and
  pattern-writer (Claude Sonnet 5.5).
- `src/tripwire/memory.py`: the Meko layer: signals, run-scoped recall, promoted playbooks, traces, tokens.
- `src/tripwire/amp.py`: AMP Postgres inside the Meko datapack (raw events, decisions), SQLite fallback.
- `src/tripwire/pipeline.py`: runs the team in `isolated`, `shared`, `broadcast` or `replay` mode and scores
  it against ground truth.
- `src/tripwire/explain.py`: plain-English decision explanations and an audit report stored as a Meko artifact.
- `src/tripwire/bench.py`: N runs per mode: tokens, latency, cost, quality.
- `src/web/`: the demo dashboard.

See [docs/architecture.md](docs/architecture.md) for the design and how each Meko feature is used.

## Setup

Requirements: Python 3.12, [uv](https://docs.astral.sh/uv/), a Meko Cloud account
(<https://cloud.mekodata.ai>), an Anthropic API key, optionally a Gemini API key.

```
uv sync
cp .env.example .env      # then fill in the keys
```

`.env`:

| Variable | Purpose |
|---|---|
| `MEKO_API_KEY` | Meko Cloud API key (`mko_tkn_...`, Settings > API Keys) |
| `ANTHROPIC_API_KEY` | Claude (case agent, pattern-writer, explainer, support and txn agents) |
| `GEMINI_API_KEY` | Gemini (login and device agents); without it they fall back to Claude |
| `AMP_HOST`, `AMP_PORT`, `AMP_USER`, `AMP_PASSWORD` | AMP Postgres endpoint (see below) |
| `MEKO_SIGNALS_PACK`, `MEKO_PATTERNS_PACK` | datapack ids (defaults are ours; set your own) |
| `MEKO_CALL_BUDGET`, `LLM_SPEND_CAP_USD` | hard caps on metered Meko calls and LLM spend |

Create the two datapacks and the AMP database once (ids and connection details are appended to `.env`;
passwords are never printed):

```
uv run python -m tripwire.setup_meko --amp <your-public-ip>
```

## Run

```
uv run pytest tests/ -q                                       # offline tests
uv run python -m tripwire.datagen --seed 7 --out data/        # regenerate the stream (already committed)
uv run python -m tripwire.pipeline --mode isolated --attack A01 --attack A05    # baseline slice
uv run python -m tripwire.pipeline --mode shared   --attack A01 --attack A05    # with Meko
uv run python -m tripwire.explain <run_id>                    # explanations + audit report (+ Meko artifact)
uv run python -m tripwire.bench --replay-from <shared run id> --runs 10
uv run uvicorn web.app:app --app-dir src --port 8765          # dashboard at http://127.0.0.1:8765
```

Each run writes `runs/<run_id>.json` (decisions, recalled context, scores, token use) and records its
decisions in AMP Postgres and its traces in Meko.

## Results

See [docs/results.md](docs/results.md) for the latest measured results and
[docs/benchmark-results.md](docs/benchmark-results.md) for the multi-run benchmark and methodology.

## Disclaimer

Synthetic data only. A hackathon prototype, not a production fraud system.
