# Results

All numbers come from live runs on the final data (seed 7, commit 47b0859 or later) and the final prompts (commit d723093 or later). Earlier runs used data with label leaks and are not comparable (audit log A-016, A-020).

## Headline: memory stops the quiet attacks early

| | No shared memory (`isolated-20261211-052540-4427`) | Meko shared memory (`shared-20261211-053512-e250`) |
|---|---|---|
| A01: loud, wave 1, the team learns from it | first block at step 3 | first block at step 3 |
| A05: quiet, wave 2, same crew | challenged (step-up) from step 3, **never blocked** | **blocked at step 2** |
| A07: quiet, wave 2, same crew | blocked at step 4 | **blocked at step 2** |
| False blocks on legitimate customers | 0 | 0 |
| Legitimate events challenged (step-up) | 10 on 3 accounts | 4 on 1 account |
| Context tokens per case decision (mean) | 124 | 883 |

Step 2 is the attacker's first successful login. Step 5 is the cash-out (the takeover).

Both modes challenged (stepped up) every attack before the takeover. The difference memory makes is a **block** at the attacker's first login, instead of a block later or none. The step-up rows above cover different slices (3 legitimate accounts vs 1). On the same 4-account slice, the benchmark round had 4 challenged legitimate events in both isolated and broadcast mode.

The isolated run also covered A06 and two more legitimate customers with a new phone, then an identity change, then a new payee:
- A06 is crew C2, on new infrastructure. It was blocked at step 3.
- The two extra customers were never blocked.

## Why it works
1. **A01 is noisy.** Password spraying from a hosting network gets it caught at step 3.
2. **The analyst confirms.** That confirmation is simulated here from ground truth. The pattern writer then turns the case into a playbook: device family `fp-a3f`, AS9009, net 203.0.113. The playbook is promoted to the shared `tripwire-patterns` datapack.
3. **The watchlist fans out.** Each new playbook goes from Meko (one `knowledgebase_search` per new version) to every signal agent.
4. **Wave 2 comes back quietly:** no spray, a residential ISP, a new phone. Without memory this looks like a customer replacing a phone. The device agent now sees a device in the attacker's family at the first login, and the case agent blocks it.
5. **Legitimate customers are still treated fairly.** A customer with a new phone, then a SIM swap, then a new payee is stepped up, not blocked. Memory blocks the attacker's infrastructure, not the behaviour pattern.

## Meko features exercised
- **Signals as memory:** `memory_add`, scoped to the run by conversation id.
- **Recall:** `memory_search` with `run_id`.
- **Playbooks:** `memory_promote` into a separate datapack, with recall through `knowledgebase_search`.
- **Decision traces:** `conversation_add_message` with reasoning and plan, one per decision.
- **Audit report:** stored as an artifact (`artifact_put`).
- **Token tracking:** `track_token_usage`.
- **System of record:** AMP Postgres.

Audit report for the headline run: [audit/shared-20261211-053512-e250.md](audit/shared-20261211-053512-e250.md). It has 12 plain-English explanations, and a copy is stored in Meko as an artifact.

## Benchmark
See [benchmark-results.md](benchmark-results.md). It is **partial (1 round)** because the Claude key reached its account limit. Re-run it with a working key.

## Limits
- The data is synthetic, with one seed and a small slice of 3 attacks. Meko quota allowed one final live shared run (766 of 779 calls used).
- The analyst confirmation is simulated from ground truth.
- n = 1 per mode until the 10-run benchmark is re-run.
