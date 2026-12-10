# Tripwire architecture

## Flow

```mermaid
flowchart LR
  E[Bank event stream<br/>logins, devices, support, transfers] --> P[Rules prefilter<br/>~6% of events]
  E --> AMP[(AMP Postgres<br/>inside the Meko datapack<br/>raw events + decisions)]
  P --> L[Login agent<br/>Gemini]
  P --> D[Device agent<br/>Gemini]
  P --> S[Support agent<br/>Claude Haiku]
  P --> T[Txn agent<br/>Claude Haiku]
  L & D & S & T -- risk signal --> M1[(Meko: tripwire-signals<br/>memory_add)]
  L & D & S & T -- medium/high --> C[Case agent<br/>Claude Sonnet]
  M1 -- memory_search<br/>run-scoped --> C
  M2[(Meko: tripwire-patterns<br/>promoted playbooks)] -- knowledgebase_search --> C
  AMP -- account history SQL --> C
  C -- allow / monitor / step_up / block<br/>reasoning + plan --> TR[Meko conversation trace<br/>conversation_add_message]
  C -- block --> A[Analyst review<br/>simulated, ~6h later]
  A -- confirmed --> W[Pattern-writer agent<br/>Claude Sonnet]
  W -- memory_add + memory_promote --> M2
  TR --> X[Explainer agent<br/>plain-English why]
  X --> R[Audit report<br/>artifact_put]
```

## Where each part of the context lives

| Context | Meko feature | Written by | Read by |
|---|---|---|---|
| Risk signals (what each agent saw) | Memory (`memory_add`) in `tripwire-signals` | signal agents | case agent (`memory_search`, scoped to the run's conversation) |
| Confirmed attacker playbooks | Memory, then `memory_promote` into the datapack's shared knowledge, in a separate `tripwire-patterns` datapack | pattern-writer agent after analyst confirmation | case agent (`knowledgebase_search`) |
| Decisions and why | Conversations and traces (`conversation_add_message` with `reasoning` and `plan`) | case agent, analyst | explainer agent, dashboard, Meko portal |
| Token spend | `track_token_usage` per agent per run | pipeline | Meko usage, benchmark |
| Raw events, decision table | AMP Postgres in the `tripwire-signals` datapack | loader, pipeline | case agent (account history), dashboard |
| Audit report | Artifacts (`artifact_put`) | explainer | auditors |

Raw signals and confirmed patterns are kept in separate datapacks, as the theme 03 brief asks: a noisy
signal never becomes "knowledge" unless a human confirms the case.

## Modes

| Mode | What the case agent sees | Purpose |
|---|---|---|
| `isolated` | the event, the account's history, its own past decisions on the account | baseline: agents that do not share memory |
| `shared` | the above + team signals from Meko + confirmed playbooks | Tripwire |
| `broadcast` | the above + every team signal and playbook pasted into the prompt | token baseline: "passing context the usual way" |
| `replay` | the Meko context (team signals, playbook hits, watchlist) recorded per event in a live `shared` run, plus the replay run's own case notes; all LLM calls live; a recorded event missing from the source counts as a `replay_miss` | 10-run benchmark without spending Meko quota |

## Reliability choices

- **Budget guards**: every metered Meko call goes through a persistent counter (`runs/meko_budget.json`), and
  every LLM call through a spend ledger (`runs/llm_spend.json`), both with hard caps.
- **Vendor fallback**: each agent prefers a vendor (Gemini or Claude); on failure the call is retried on the
  other vendor and the fallback is recorded in the run file.
- **Store fallback**: if AMP Postgres is unreachable (for example the allow-listed IP changed), the pipeline
  uses a local SQLite copy with the same interface and records `event_store: LocalStore` in the run file.
- **Run isolation**: memory recall is scoped to the run's Meko conversation; each benchmark/dev run gets a
  temporary patterns datapack that is deleted afterwards, so runs never contaminate each other.
- **Cost shape**: a deterministic prefilter sends only ~6% of events to LLM agents, and a burst of the same
  activity on an account with an open intervention reuses the open case decision.
