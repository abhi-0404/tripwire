# Benchmark results

**Status: partial.** One full round completed (isolated and broadcast; replay did not complete). Rounds 2-10 all aborted when the Claude API key reached its account usage limit. A later Gemini-only attempt produced no complete run (503 "high demand", then truncated answers). Re-run with a working Claude key:

```powershell
uv run python -m tripwire.bench --replay-from shared-20261211-053512-e250 --runs 10
```

## Method
- **Data:** synthetic stream, seed 7 (2,120 events). The surface cues were removed, so no fingerprint shape, ASN or country appears only on attacks (audit log A-016, A-020).
- **Accounts:** attacks A01 (loud, wave 1), A05 and A07 (quiet, wave 2, same crew), plus U0241. U0241 is a legitimate customer who gets a new phone, then a SIM swap, then a new payee: a hard negative.
- **Modes, all on the same events, prompts and models:**
  - `isolated`: no shared memory; each agent sees only its own case notes.
  - `broadcast`: every confirmed playbook and team note is pasted into every prompt (the "no retrieval" baseline).
  - `replay`: live LLM calls with exactly the Meko context recorded per event in the live shared run `shared-20261211-053512-e250`. This repeats the Meko condition without spending Meko quota.
- **Metrics:**
  - "Blocked before takeover": a block on any attack step earlier than the takeover event.
  - "First-block step": 1-5; 6 means never blocked.
  - "False blocks": blocks on legitimate events. Attacker spray on bystander accounts does not count (A-018).

## Results (1 round: signal agents on Gemini 2.5 Flash and Claude Haiku 5.5, case agent Claude Sonnet 5.5)

| Metric | isolated | broadcast |
|---|---|---|
| Attacks blocked before takeover | 2 of 3 | 3 of 3 |
| Mean first-block step (lower is earlier) | 4.00 | 2.00 |
| Quiet wave-2 attacks: mean first-block step | 4.50 | 2.00 |
| Legitimate events blocked (false blocks) | 0 | 0 |
| Legitimate events challenged or blocked | 4 | 4 |
| Context tokens per case decision (mean) | 121 | 1,508 |
| Case-agent tokens per decision | 2,874 | 5,349 |
| Total tokens per run | 94,821 | 171,216 |
| Cost per run (USD) | 0.217 | 0.367 |

**Live Meko run** `shared-20261211-053512-e250`:
- 148,322 tokens.
- 3 of 3 attacks blocked before takeover; mean first-block step 2.33.
- 0 false blocks; 4 legitimate events challenged.
- 90 Meko calls.

## Reading it
- Shared team knowledge is what stops the quiet attacks early. Whether it is pasted (broadcast) or retrieved from Meko (live), both block wave 2 at step 2; without it, they are blocked at step 4, or only at the takeover itself (step 5).
- Context size per case decision, measured:
  - No memory: 121 tokens.
  - Live Meko retrieval: 883 on average, 1,611 at the peak.
  - Pasting everything (broadcast): 1,508 on average, 3,328 at the peak.

  So Meko sends about 1.7x less context on average and about 2x less at the peak, on a slice with only 3 confirmed cases. Broadcast grows with every confirmed case, while retrieval stays bounded by the top-k limit. The replay rows will give the like-for-like figure from the same run.
- n = 1: these are directional, not statistically meaningful. The 10-run table replaces this file when the benchmark is re-run.

Raw data: `runs/benchmark-20261211-055158.json`; log `runs/bench-final.log`.
