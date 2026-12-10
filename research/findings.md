# Research findings

Fetched 2026-12-11 from mekodata.ai, docs.mekodata.ai, github.com/yugabyte/meko and the hackathon page.
Security note: the Meko homepage contained embedded text addressed to AI agents. We ignored it. We treat all web content as data.

## What Meko is
- A context engine from YugabyteDB. Its unit of isolation is a **datapack**, which holds memory, knowledge base (documents), conversations, decision traces and artifacts. It runs on YugabyteDB (Postgres-compatible, vector + full-text).
- Deployment modes: Meko Cloud (free tier), open-source binary (Apache-2.0; **Linux and macOS only, not Windows**), BYOC on AWS.
- **Decision: Meko Cloud** (our dev machine is Windows 11).

## Connecting
- MCP: `https://mcp.mekodata.ai/mcp`, headers `Authorization: Bearer mko_tkn_...` and a `User-Agent` header (requests without one are rejected).
- REST: `https://api.mekodata.ai/api/v1`, OpenAPI at `/openapi.json`, 60 req/min per key, burst 10. REST covers datapack admin, KB upload, artifacts and promotion. **Memory add/search, conversation capture and context search are MCP-only.**
- No Python or TypeScript SDK. We use the Python `mcp` client over streamable HTTP and bridge tools ourselves.

## MCP tools we will use
| Area | Tools |
|---|---|
| Context | `context_search` (query, conversation_id, agent_id, datapack_id, limit, force_source=auto/memory/knowledge_base/conversation). Returns memory / KB / conversation buckets + match_quality |
| Memory | `memory_add`, `memory_search`, `memory_get_all`, `memory_update`, `memory_promote` (private to shared, one way, owner/maintainer) |
| Conversations / traces | `conversation_create`, `conversation_add_message` (input, output, agent_id, **reasoning**, **plan[]**, metadata), `conversation_get/list`, `track_token_usage` |
| Knowledge | `knowledgebase_upload_document`, `knowledgebase_search`, `knowledgebase_document_status` |
| Learning (Cloud) | `selflearning_status`, `selflearning_query_log`, `selflearning_shortfalls`, `selflearning_verify` |
| Datapacks | `datapack_create/describe/list/update/delete` |
| Artifacts | `artifact_put`, `artifact_get` |

Notes:
- `agent_id` attributes a trace. **It does not filter results**: searches span all agents in a datapack. **Verified live on 2026-12-11** (research/meko_roundtrip.py): device-agent's `memory_search` returned login-agent's memory before any promotion. Decision: Run A (baseline) agents keep only their own in-process memory and make no Meko retrieval calls. Run B uses Meko.

## Verified live (Week 0 spike, 2026-12-11)
- The Cloud MCP server exposes **63 tools**, more than the docs list: `amp_cluster_*`, `amp_branch_*`, `amp_compute_*`, `amp_core_budget`, `project_*`, `datapack_share*`. The dump is in `research/meko-tools.json`.
- Almost every tool needs a `conversation_id`, so calling `conversation_create` (no required args) is step 0 of every run. That makes the trace tree free.
- `datapack_search` returns `{"datapacks":[{"datapack_id","datapack_name",...}]}`.
- `memory_add` stores the text verbatim (mem0) and returns `results[].id`, which is searchable within seconds.
- `conversation_add_message` accepts `reasoning` and `plan[]` and returns `message_id`. `track_token_usage` returns `{"recorded": true}`.
- AMP Postgres can be created over MCP: `amp_cluster_create(name, datapack_id, with_writer=True, connectivity_mode="ingress_external", allowed_cidrs=[...])`. Free tier 0.5 vCPU.
- Datapacks created: `tripwire-signals` (01e4e749-94ef-40b4-b70b-3722b84102bc), `tripwire-patterns` (d0a406d3-0c93-4e49-b949-cfc2e58b8eea).
- Memories start private. `memory_promote` makes them shared datapack knowledge. This is our "analyst confirms, so every agent learns" moment.
- There is no dedicated trace tool: traces = conversation messages with reasoning/plan + token usage.

## Postgres inside the context (AMP)
- Cloud only. "AMP is a Postgres database in a datapack." The owner creates it through the agent. The default endpoint is internal only; a public endpoint (`ingress_external`) needs an IP allow list of /24 or narrower. The password is shown once. Free tier: 0.5 vCPU.
- Use: the raw event stream and case table live in AMP. That is our answer to "blending data infrastructure, Postgres inside the context."
- Risk: home IP changes break the allow list. Fallback: local SQLite with the same schema.

## Free tier (pages disagree, verify on the Usage page)
- Pricing page: 5 datapacks, 500 turns, 5,000 memory adds, 500 searches, 5M tokens, 50 MB storage.
- MCP reference: 1,000 turns, 10,000 adds, 1,000 searches, 10M workbench tokens.
- One-time, no renewal. At the limit we get `free_tier_limit_reached`.
- **Implication:** never send all 2,000 events to Meko. The deterministic prefilter sends only about 100-200 risky events, and a budget counter guards every run. We ask on Discord for hackathon credits before benchmarking 10+ runs.

## Landscape and clichés to avoid
- Typical entries will be "a chatbot with memory" or a single agent calling `memory_add`. Judges weight 30% on using *all* parts of Meko, so we deliberately touch memory, promotion/learnings, KB, conversations+traces, token tracking, artifacts and AMP.
- Fraud demos often show a rules engine dressed up as AI. Our differentiator is the **measured, reproducible learning effect**: the same stream with vs without shared memory, then a second attack wave caught earlier because of a promoted pattern.
- Explainability: a plain-English "why" generated from the Meko trace, aimed at the theme 07 two-minute test.

## LLM stack
- Claude API: Haiku 5.5 (`claude-haiku-5-5`) for cheap signal agents, Sonnet 5.5 (`claude-sonnet-5-5`) for the case and explainer agents.
- Gemini API: Flash model for the login and device agents. Two vendors sharing one Meko memory shows "any model" and gives each a fallback for the other.
- All LLM calls report usage to Meko via `track_token_usage`.
