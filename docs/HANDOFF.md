# Handoff

## Status (2026-12-11, after the overnight run)
**Tripwire** (theme 03 "Remember the Attacker"; solo; Claude and Gemini; Meko Cloud and AMP Postgres) works end to end. It has been verified live, and 67 offline tests pass.

Full status, decisions and open items are in [morning-handoff.md](morning-handoff.md). Numbers are in [results.md](results.md) and [benchmark-results.md](benchmark-results.md).

## Headline
On the quiet wave-2 attacks, the agents behave very differently with and without Meko shared memory:
- **With memory:** both attacks are blocked at step 2, the attacker's first login.
- **Without memory:** one is only challenged (step-up), never blocked, and the other is blocked at step 4.

Both modes had 0 false blocks on legitimate customers who show the same new-phone, SIM-swap, new-payee sequence.

## Blockers (user)
1. **Claude key:** it reached its own console usage limit. Put the new key in `.env`, then finish the benchmark (`uv run python -m tripwire.bench --replay-from shared-20261211-053512-e250 --runs 10`). It currently holds 1 round.
2. **Meko quota:** 766 of 779 calls used. Ask for Discord credits before any new live shared run.
3. **Browser check:** look at the dashboard before recording the demo video.
4. **Publishing:** the public repo is live at https://github.com/abhi-0404/tripwire (created and pushed 2026-12-11). Still to do: submit on HackerEarth (due Jan 17, 2027).

## Where things are
| Path | What |
|---|---|
| `src/tripwire/` | datagen, prefilter, agents, llm (fallback, retry, caps), memory (Meko), amp (Postgres and SQLite), pipeline, explain, bench, setup_meko |
| `src/web/` | FastAPI dashboard |
| `tests/` | 67 offline tests; `tests/audit-log.md` holds A-001 to A-029 |
| `docs/audit/` | Explainer reports (the current one is `shared-20261211-053512-e250.md`) |
| `runs/` (gitignored) | Run files, ledgers (`meko_budget.json`, `llm_spend.json`), logs |
| `demo/script.md` | 4:30 video storyboard with the current run ids |

## How to run
See the "Exact commands" section of [morning-handoff.md](morning-handoff.md).
