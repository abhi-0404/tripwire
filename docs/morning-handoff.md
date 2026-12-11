# Morning handoff (overnight run, 2026-12-11)

## TL;DR
- **Tripwire works end to end:** synthetic bank stream, prefilter, signal agents (Gemini and Claude), case agent, Meko shared memory, decision traces, analyst confirmation, playbooks promoted to a shared datapack, an explainer, an audit artifact in Meko, a dashboard and a benchmark.
- **Headline (live runs, same data and prompts):** with Meko shared memory, both quiet wave-2 attacks (A05, A07) are **blocked at step 2** (the attacker's first login). Without shared memory, A05 is only challenged (step-up from step 3), **never blocked**, and A07 is blocked at step 4. Both modes challenged every attack before the takeover; the difference is a block at the first login versus later or never. Both modes have **0 false blocks**.
- **Tests:** 67 passed (`uv run pytest tests/ -q`). Three independent Opus reviewer passes ran; every high finding is fixed (audit log A-012 to A-029).
- **Budgets:**
  - Meko: 766 of the 779-call cap used. Only 13 calls are left, so **no more live shared runs are possible without new credits**.
  - LLM: $5.27 of the $25 code cap (a lower bound: until the latest fix, calls that returned unusable output were not charged to the ledger). The Claude key itself is blocked by its own console limit (see "Waiting for you").
- **Nothing pushed.** All work is in local commits on `main`.

## What was built and verified

| Part | Where | Verified by |
|---|---|---|
| Synthetic stream (2,120 events, 8 attacks, 1 ring, hard negatives) | `src/tripwire/datagen.py`, `data/` | test_datagen (label-leak and surface-cue tests) |
| Prefilter (6.5% of events reach agents) | `src/tripwire/prefilter.py` | test_prefilter |
| Signal, case, pattern-writer and explainer agents | `src/tripwire/agents.py`, `explain.py` | live runs |
| Meko memory, run scoping, playbook promote, traces, artifact | `src/tripwire/memory.py`, `meko_client.py` | live runs (see the Meko portal) |
| AMP Postgres system of record, SQLite fallback | `src/tripwire/amp.py` | test_store, live runs |
| Modes: isolated, shared, broadcast, replay | `src/tripwire/pipeline.py` | test_pipeline, live runs |
| Benchmark | `src/tripwire/bench.py` | see Benchmark below |
| Dashboard | `src/web/` | test_web (13 tests). **Not yet looked at in a browser.** |
| Budget guards (Meko call cap, LLM $ cap) | `meko_client.CallBudget`, `llm.SpendLedger` | ledgers in `runs/` |
| Provider fallback (Claude and Gemini) | `src/tripwire/llm.py` | test_llm; 1 live fallback in the final run, which continued fine |

## Results so far (live)

The final live shared run, `shared-20261211-053512-e250`, covers attacks A01, A05 and A07, plus U0241. U0241 is a legitimate customer with a new phone, then a SIM swap, then a new payee.

| | Isolated (`isolated-20261211-052540-4427`) | Shared with Meko (`shared-20261211-053512-e250`) |
|---|---|---|
| A01 (loud, wave 1) | first block step 3 | first block step 3 (it teaches the team) |
| A05 (quiet, wave 2) | challenged (step-up) from step 3, **never blocked** | **blocked at step 2** |
| A07 (quiet, wave 2) | blocked at step 4 | **blocked at step 2** |
| False blocks on legitimate customers | 0 | 0 |

The isolated run also covered A06 (blocked at step 3) and two more hard-negative customers. It had 10 step-ups on 3 legitimate accounts.

Shared run: 90 Meko calls, 3 playbooks learned, $0.32 of LLM spend.

## Benchmark
**Partial: 1 round.** Details are in [benchmark-results.md](benchmark-results.md).

| Metric | Isolated | Broadcast | Replay |
|---|---|---|---|
| Attacks blocked before takeover | 2 of 3 | 3 of 3 | did not complete |
| Quiet wave-2 attacks, mean first-block step | 4.5 | 2 | did not complete |
| False blocks | 0 | 0 | did not complete |
| Context tokens per decision | 121 | 1,508 | did not complete |

The live Meko run averaged 883 context tokens per decision.

**What stopped it:**
1. The Claude key reached its account limit (A-025).
2. The Gemini-only fallback then failed:
   - `gemini-2.5-pro` was retired (A-026).
   - Gemini thinking tokens cut the JSON answer off. Fixed by leaving room in the output limit.
   - Gemini 503 "high demand" persisted through the retries.

**Fixes now in place:**
- A vendor is switched off after an account limit.
- Temporary errors and rate limits are retried with backoff, on the same key.
- The benchmark stops cleanly on limits that outlast the retries.

To finish, run with a working Claude key: `uv run python -m tripwire.bench --replay-from shared-20261211-053512-e250 --runs 10`. Expected cost is about $8-12.

## Exact commands
```powershell
cd d:\personal\hackathons\contextcon
uv sync
uv run pytest tests/ -q                                            # 67 tests, offline
uv run python -m tripwire.pipeline --mode isolated --attack A01 --attack A05 --attack A07 --user U0241   # baseline, no Meko
uv run python -m tripwire.pipeline --mode shared   --attack A01 --attack A05 --attack A07 --user U0241   # with Meko (about 90 calls)
uv run python -m tripwire.explain shared-20261211-053512-e250      # explanations, audit report and Meko artifact
uv run python -m tripwire.bench --replay-from shared-20261211-053512-e250 --runs 10
uv run uvicorn web.app:app --app-dir src --host 127.0.0.1 --port 8765   # dashboard at http://127.0.0.1:8765
```
- Set `TRIPWIRE_FORCE_LOCAL_STORE=1` to use SQLite instead of AMP Postgres (for example if your IP changed).
- Set `TRIPWIRE_SKIP_TOKEN_TRACKING=1` to save about 6 Meko calls per shared run.

## Decisions made overnight (please review)
1. **Data validity over pretty numbers.** The reviewer found label leaks and surface cues: mule ids literally named MULE, attacker-only fingerprint shapes, countries and ASNs. All were removed, and that made the no-memory baseline honest. Earlier results (before commit 47b0859) are not comparable and should not be quoted.
2. **Block rule.** The rule "block on new device, then identity change, then new payee" produced false blocks on legitimate phone replacements. It now blocks only with unfamiliar access (new country, hosting network or failed-login burst). A phone replacement on the customer's usual network gets a step-up.
3. **Smaller final slice to respect the Meko cap.** The final shared run covers 3 attacks and 1 hard negative, not the larger slice, because only 104 calls were left.
4. **The scorer counts blocking an attacker's spray on a bystander account as correct, not a false positive.**
5. **Gemini keys:** only the first working key is used; a key is skipped only when invalid. Keys are never rotated to get around quotas.

## Waiting for you
1. **Meko credits.** Ask on the Meko Discord for more quota. It is needed for any further live shared run, the demo recording live, and a full-stream run.
2. **Claude key: BLOCKER.** The current key hit its own console usage limit (about $5 spent; "You will regain access on 2027-01-01"). The one completed benchmark round ran before the limit, on Claude and Gemini. A Gemini-only retry (`TRIPWIRE_DISABLE_CLAUDE=1`) produced no complete run. Put the new key with the $25 cap in `.env` as ANTHROPIC_API_KEY. The code also enforces `LLM_SPEND_CAP_USD=25`. With the new key, re-run the benchmark to get the Claude numbers that match the live run.
   - Google retired `gemini-2.5-pro`; the smart tier now uses `gemini-3.8-flash` (audit log A-026).
3. **Look at the dashboard in a browser** (command above) before recording.
4. **AMP allow list** is tied to your current public IP. If it changes, re-run `uv run python -m tripwire.setup_meko --amp <new ip>`, or use the SQLite fallback.
5. **Public GitHub repo:** say when to create and push it. The headline runs are now committed in `demo/recorded/`, after a scan for emails, keys and the AMP password. The dashboard serves them on a fresh clone with no keys (see the README section "Try it without any keys").
6. **Two stale audit reports** in `docs/audit/` come from the old data (`shared-20261211-032435-ae69.md`, `shared-20261211-043319-a2ab.md`). OK to delete?
7. **HackerEarth:** registration, demo video (<5 min, storyboard in `demo/script.md`) and submission, due Jan 17, 2027, 11:59 PM PT.
