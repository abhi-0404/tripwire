# Demo video script (target 4:30, hard limit 5:00)

Setup before recording: dashboard running (`uv run uvicorn web.app:app --app-dir src --port 8765`), pickers set
to the headline isolated run and the headline shared run (see docs/results.md), Meko portal open on the shared
run's conversation in a second tab, browser zoom 110%.

## 0:00-0:30 The problem
- "Account takeover is a relay race. Password guessing, a login from a new phone, a SIM swap through support,
  a small test payment, then the cash-out. Each step alone looks normal, and each is watched by a different
  system that does not share what it saw."
- Show the attack race row for one attack: five step chips.

## 0:30-1:15 The team and its shared memory
- Architecture diagram (docs/architecture.md): login and device agents on Gemini, support and transaction
  agents on Claude Haiku, a case agent on Claude Sonnet, all sharing one Meko context.
- One sentence per Meko feature: signals as memory, confirmed playbooks promoted to shared knowledge in a
  separate datapack, every decision a trace, raw events in Postgres (AMP) inside the same datapack.

## 1:15-2:30 Wave 1: loud attack, the team learns
- Click A01 (wave 1). Password spraying from a hosting network: everyone catches it.
- Show the analyst confirmation and the learned playbook card: "attacker-owned device family fp-mx7, mule
  payee ACCT-MULE-12".
- Point out: the playbook is written by an agent but only after a human confirmed the case. Noise never
  becomes knowledge.

## 2:30-3:30 Wave 2: the same crew comes back quietly
- Click A05: no password spraying, home-ISP address, a city in the victim's own country.
- Without shared memory: the agents see "a new phone", allow it, and block only later (show the chip row).
- With Meko: the device agent's watchlist (from shared knowledge) flags the fp-mx7 device at the first login,
  and the case agent blocks it. Show the decision trace panel: the recalled playbook line, the reasoning and the
  plain-English explanation. "Anyone can answer why the agent did that in under two minutes."
- Control: crew C2 (new infrastructure) is caught the same way in both modes. Memory helps where it should,
  not everywhere.

## 3:30-4:10 Proof, not anecdotes
- Benchmark table (docs/benchmark-results.md): 10 runs per mode on the same inputs: attacks blocked before
  takeover, first-block step, false positives, tokens, cost.
- Token chart: pasting all team context into every prompt grows with every decision; Meko retrieval stays flat.

## 4:10-4:30 Close
- Meko portal: the run's trace tree, the promoted playbook in the patterns datapack, the audit report artifact.
- "Tripwire: agents that remember the attacker. Every agent learns from every confirmed case."
