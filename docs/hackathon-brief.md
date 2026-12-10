# ContextCon 2026: Hackathon brief

Source: https://www.hackerearth.com/lp/challenges/contextcon (fetched 2026-12-11).
Community page: https://www.hackerearth.com/community/challenges/hackathon/contextcon-remember-everything/

## Organizer
Yugabyte (YugabyteDB), hosted on HackerEarth. Theme line: "Context is the king!". Support: support@hackerearth.com.

## Key dates
| Item | Date |
|---|---|
| Registration opens / build begins | Nov 7, 2026 (no close date stated) |
| **Submission deadline** | **Jan 17, 2027, 11:59 PM PT** (= Jan 18, 07:59 UTC) |
| Judging | Jan 18-24, 2027 (Yugabyte experts) |
| Final Demo Day | TBD (finalists demo live, online) |
| Winners | Feb 2027 |

Discrepancy: the community page shows the event window ending Jan 17, 1:30-5:30 PM UTC. **Our internal deadline is Jan 16, 2027** to be safe.

## Rules
- Worldwide, 18+, free, online. Solo or teams of 1-4. We are **solo**.
- **Every project must use Meko as its context layer.** Any model, any MCP client.
- No stated banned tools, originality or prior-work rules.

## Deliverables
1. Recorded demo video, **under 5 minutes** (link).
2. Public / open-source GitHub repo **with setup instructions**.
3. Documentation (optional): architecture, how Meko is used, token or relevance metrics.

## Judging
| Criterion | Weight | Text |
|---|---|---|
| Use of Meko | 30% | All parts of context: conversations, memory, learning, knowledge, artifacts, decision tracing. Postgres inside the context. Sharing context and collaboration. |
| Impact & usefulness | 25% | A real problem, solved for real users. |
| Technical execution | 20% | Working demo, code quality, architecture. |
| Innovation | 15% | A fresh take on multi-agent memory and shared context. |
| Presentation | 10% | Clear demo video and documentation. |

## Prizes ($10,000 total, open to all themes)
- Grand prize $4,000: "collective memory in action: agents that learn, share and improve over time."
- Runner-up $2,500, second runner-up $1,500.
- Best use of shared memory $1,000: "agents that build on each other's learning, with a clear decision-trace story."
- People's choice $1,000: community vote.

## Themes
01 Coding agents (one memory, every agent) | 02 Agentic support (never solve it twice) | **03 Fraud (remember the attacker), our pick** | 04 Marketing | 05 Financial planning | 06 Medical records | 07 Auditability (any domain) | 08 Token efficiency (any domain).

### Theme 03 expected outcomes (our checklist)
- [ ] Synthetic event stream (up to about 2,000 events) of logins, devices, transactions and resets, with planted takeover attempts.
- [ ] Save only risk signals and confirmed patterns as memories.
- [ ] Multi-agent detection system sharing memory through Meko.
- [ ] Detection results: attacks caught before takeover, false positives, how many steps early.
- [ ] Trace walkthroughs for at least 3 decisions.
- [ ] Encouraged: comparison against the same agents without shared memory.

Meko features named for 03: collective memory, hybrid retrieval, knowledge base, decision traces, separate datapacks (raw signals vs confirmed patterns).

### Bonus evidence from themes 07 and 08 (same build)
- 07: traces for 10+ decisions, an "explain this decision" walkthrough for a non-technical reader (2-minute test), an audit report from trace data.
- 08: 10+ baseline vs Meko runs, with total tokens, latency, cost and a quality score.

## Links
- Meko Cloud signup: https://cloud.mekodata.ai/signup
- Docs: https://docs.mekodata.ai (full text: https://docs.mekodata.ai/llms-full.txt)
- Repo: https://github.com/yugabyte/meko (Apache-2.0)
- Discord (credits, help): https://mekodata.ai/discord/
