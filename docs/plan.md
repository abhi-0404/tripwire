# ContextCon 2026 plan: "Tripwire" - agents that remember the attacker

## Context
- Hackathon: ContextCon (Yugabyte / Meko on HackerEarth). Submit by **Jan 17, 2027, 11:59 PM PT** (about 5 weeks from Dec 11, 2026). Deliverables: demo video under 5 min, public GitHub repo with setup instructions, optional docs (architecture, how Meko is used, metrics).
- Rule: Meko must be the context layer. Judging: Use of Meko 30% (conversations, memory, learnings, knowledge, artifacts, decision traces, **Postgres/AMP inside the context**, sharing), Impact 25%, Technical 20%, Innovation 15%, Presentation 10%.
- Grand prize text: "collective memory in action: agents that learn, share and improve over time". Special award: "Best use of shared memory" ("agents that build on each other's learning, with a clear decision-trace story").
- Chosen concept (user): **Theme 03 Remember the Attacker**, solo, LLMs = Claude API + Gemini API. Designed so the same build also scores on Theme 07 (auditability) and 08 (token efficiency) evidence.
- Workspace `d:\personal\hackathons\contextcon` is empty, not a git repo.

## Constraints found in research
- Windows: the Meko local binary is not supported, so we use **Meko Cloud** (`https://mcp.mekodata.ai/mcp`, Bearer `mko_tkn_...` + User-Agent header). REST at `https://api.mekodata.ai/api/v1` (60 req/min).
- No Python SDK: call Meko MCP tools through the Python `mcp` client (streamable HTTP).
- Tools we use: `datapack_create`, `knowledgebase_upload_document`, `context_search`, `memory_add`, `memory_search`, `memory_promote`, `conversation_create`, `conversation_add_message` (reasoning + plan = decision trace), `track_token_usage`, `artifact_put/get`, `selflearning_*` (Cloud only), plus AMP Postgres (public endpoint with an IP allow list).
- Free tier is small and does not renew (about 500 turns and 500 searches; the docs disagree). Design rule: **a deterministic pre-filter scores the ~2,000 events, and only risky events (about 5-10%) reach LLM agents and Meko.** Keep a call-budget counter, and ask for extra credits on the Meko Discord early.

## Solution
Synthetic bank event stream (about 2,000 events, 300 users, 6-8 planted account-takeover attempts plus 1 fraud ring), stored in **AMP Postgres** as the system of record.

Agents (each one's `agent_id` is traced in Meko; models split across vendors):
1. **Login agent** (Gemini Flash): credential stuffing, impossible travel.
2. **Device agent** (Gemini Flash): new device or fingerprint reuse across accounts.
3. **Support-channel agent** (Claude Haiku 5.5): suspicious reset or SIM-swap requests.
4. **Transaction agent** (Claude Haiku 5.5): small test transactions, then a cash-out.
5. **Case agent** (Claude Sonnet 5.5): runs `context_search` over the shared risk memory and the attacker-pattern KB, decides allow / step-up / block, and writes the reasoning and plan as a trace.
6. **Analyst-explainer agent** (Claude Sonnet 5.5): turns a trace into a plain-English "why" readable in 2 minutes, and writes the audit report as an artifact.

Meko layout: datapack `signals` (raw risk memories, private, then promoted) and datapack `patterns` (confirmed attacker playbooks as KB plus promoted learnings), kept separate as the brief asks. A human analyst confirms cases in the UI, and confirming promotes the pattern so every agent catches the next attempt earlier.

**Wow moment (the demo spine):** replay the same stream twice.
- Run A (agents isolated, no shared memory) vs Run B (shared Meko memory).
- Then Wave 2: a second attack campaign reusing a confirmed playbook. Run B catches it at step 1-2 instead of step 5.
- Results table: attacks caught before takeover, steps early, false positives, tokens, latency, cost (10+ runs each).
- Click any block to see the "explain this decision" trace.

## Repo layout
```
src/tripwire/  meko_client.py (MCP wrapper + call budget) llm.py (Claude/Gemini behind one interface)
               agents/ (login, device, support, txn, case, explainer) prefilter.py pipeline.py
               amp.py (Postgres) metrics.py
src/web/       FastAPI + one-page dashboard (live timeline, A/B table, trace viewer)
data/gen_events.py (seeded synthetic stream + planted attacks + ground truth)
tests/         unit (prefilter, generator ground truth, metrics) + offline Meko fake + 1 live smoke test
docs/          hackathon-brief.md, plan.md, architecture.md, HANDOFF.md
research/findings.md   demo/ (script, recorded backup)   tests/audit-log.md
```
Python with uv. Proposed deps (check on disk first with find-dep.ps1, ask before adding): `mcp`, `anthropic`, `google-genai`, `psycopg[binary]`, `fastapi`, `uvicorn`, `pydantic`, `pytest`. Secrets live in `.env` (gitignored), with `.env.example` committed.

## Milestones (the deadline is the anchor)
| Week | Dates | Output |
|---|---|---|
| 0 | Dec 11-14 | Phase 1 docs (brief, findings, plan). Meko account + API key + AMP (user). Prove `context_search`/`memory_add` from Python. Run real calls to check free-tier numbers. |
| 1 | Dec 15-21 | Thin vertical slice: generator, prefilter, 1 agent, case agent, Meko memory + trace, CLI output for one attack. |
| 2 | Dec 22-28 | All 6 agents, 2 datapacks, AMP Postgres, promote-on-confirm, Run A vs Run B harness. |
| 3 | Dec 29-Jan 4 | Dashboard (timeline, A/B table, trace explainer), metrics over 10+ runs, Wave 2 learning. |
| 4 | Jan 5-11 | Test, audit and rebuild loops; reviewer pass; edge cases (budget exhaustion, provider outage fallback, Meko timeout gives cached replay). |
| 5 | Jan 12-17 | Demo video (<5 min), README/architecture/metrics docs, public repo (with permission), submit by Jan 16 for buffer. |

## Agent team routing
- Opus: lead, architect, reviewer, debugger.
- Sonnet: researcher, builder (parallel: generator+prefilter / Meko+LLM clients / dashboard), tester.
- Haiku: doc-writer.
- Each M/L step gets a reviewer pass and a real test run. Bugs go to `tests/audit-log.md` with root cause, then a rebuild.

## Risks and fallbacks
- Meko quota runs out: prefilter plus a budget counter, request Discord credits, cache recorded runs for the demo.
- AMP is unavailable or blocked by the IP allow list: fall back to local SQLite. We keep Meko memory/KB/traces either way, but lose some "Postgres inside context" points.
- One LLM provider fails: the llm.py interface switches agents to the other vendor.
- Theme fit: we deliver every 03 outcome (2,000-event stream, signals-only memories, detection results, 3+ trace walkthroughs, with-vs-without comparison).

## Needs from the user (I will ask before each)
1. Create the Meko Cloud account and API key (and AMP), put keys in `.env`: ANTHROPIC_API_KEY, GEMINI_API_KEY, MEKO_API_KEY.
2. Approve adding the Python dependencies listed above.
3. Later: `git init`, create the public GitHub repo, register on HackerEarth, submit.

## Verification
- `uv run pytest tests/` (unit + offline Meko fake) passes.
- Live smoke test: one planted attack end to end with real Meko. Confirm in the Meko portal that memories, the promoted learning, the conversation trace with reasoning, token usage and the artifact all appear.
- `uv run python -m tripwire.bench --runs 10`: produces the A/B results table. Run B must catch at least as many attacks earlier, with no more false positives.
- Dashboard run locally (started only on request, stopped after). Dry-run the demo script against the recorded backup.
