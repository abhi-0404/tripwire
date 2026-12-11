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

- `src/tripwire/datagen.py`: seeded synthetic bank event stream (2,120 events, 300 accounts). It has 8 planted
  account takeovers: crew C1 attacks loudly in wave 1 and quietly in wave 2, and crew C2 is a control. There is
  also a 6-account device ring.
  - Hard negatives: legitimate customers who get a new phone, then a SIM swap, then pay a new payee.
  - Customers on VPN or cloud desktops, and travellers.
  - Tests check that no label leaks into what the agents see, and that no fingerprint shape, network or country
    appears only on attacks. Synthetic data only.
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

## Try it without any keys

The headline runs are committed in `demo/recorded/`, so the dashboard works on a fresh clone:

```
uv sync
uv run uvicorn web.app:app --app-dir src --port 8765          # open http://127.0.0.1:8765
```

Pick `isolated-20261211-052540-4427` and `shared-20261211-053512-e250` to compare the team without and with
shared memory. Click any decision to see its trace and plain-English explanation.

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
| `GEMINI_API_KEY` | Gemini (login and device agents); without it they fall back to Claude. A comma-separated list is allowed: the first valid key is used, and keys are never rotated around quotas |
| `GEMINI_FAST_MODEL`, `GEMINI_SMART_MODEL` | Gemini models (defaults `gemini-2.5-flash`, `gemini-3.8-flash`) |
| `TRIPWIRE_DISABLE_CLAUDE`, `TRIPWIRE_DISABLE_GEMINI` | `1` skips that vendor (for example when its account limit is reached) |
| `TRIPWIRE_FORCE_LOCAL_STORE` | `1` uses SQLite instead of AMP Postgres |
| `TRIPWIRE_SKIP_TOKEN_TRACKING` | `1` skips the end-of-run `track_token_usage` calls (saves Meko quota) |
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
uv run python -m tripwire.pipeline --mode isolated --attack A01 --attack A05 --attack A07 --user U0241   # baseline
uv run python -m tripwire.pipeline --mode shared   --attack A01 --attack A05 --attack A07 --user U0241   # with Meko (about 90 calls)
uv run python -m tripwire.explain <run_id>                    # explanations + audit report (+ Meko artifact)
uv run python -m tripwire.bench --replay-from <shared run id> --runs 10
uv run uvicorn web.app:app --app-dir src --port 8765          # dashboard at http://127.0.0.1:8765
```

Each run writes `runs/<run_id>.json` (decisions, recalled context, scores, token use) and records its
decisions in AMP Postgres and its traces in Meko.

## Results

These are live runs on the same events and prompts. In both, wave 1 (A01) is blocked at step 3, and the team
learns its playbook from that case:

| Quiet wave-2 attack (same crew) | Without shared memory | With Meko shared memory |
|---|---|---|
| A05 | challenged (step-up) from step 3, never blocked | **blocked at step 2** (the attacker's first login) |
| A07 | blocked at step 4 | **blocked at step 2** |
| Legitimate customers blocked | 0 | 0 |

Without shared memory, the quiet attacker looks like a customer replacing a phone. With it, the device agent
recognises a device family from a confirmed playbook at the very first login. A legitimate customer doing the
same new phone, SIM swap, new payee sequence is stepped up, never blocked.

Details: [docs/results.md](docs/results.md). Multi-run benchmark and methodology:
[docs/benchmark-results.md](docs/benchmark-results.md). The benchmark is currently partial (1 round).

## Disclaimer

Synthetic data only. A hackathon prototype, not a production fraud system.
