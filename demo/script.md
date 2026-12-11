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
- Show the analyst confirmation and the learned playbook card (run `shared-20261211-053512-e250`): "device
  family fp-a3f, AS9009, net 203.0.113, password reset after a new-device login".
- Point out: the playbook is written by an agent but only after a human confirmed the case. Noise never
  becomes knowledge.

## 2:30-3:30 Wave 2: the same crew comes back quietly
- Click A05: no password spraying, home-ISP address, a city in the victim's own country.
- Without shared memory (`isolated-20261211-052540-4427`): the agents see "a customer replacing a phone".
  A05 is challenged (step-up) from step 3 but **never blocked**; A07 is blocked only at step 4 (show the chip rows).
- With Meko (`shared-20261211-053512-e250`): the device agent's watchlist (from shared knowledge) flags the
  fp-a3f device family at the first login, and the case agent **blocks both at step 2**. Show the decision trace
  panel: the recalled playbook line, the reasoning and the plain-English explanation. "Anyone can answer why the
  agent did that in under two minutes."
- The honest part: a legitimate customer (U0241) does the same new phone, SIM swap, new payee sequence. Both
  modes step them up and never block them (0 false blocks). Memory blocks the attacker, not the pattern.

## 3:30-4:10 Proof, not anecdotes
- Benchmark table (docs/benchmark-results.md): attacks blocked before takeover, first-block step, false
  blocks, tokens, cost per mode on the same inputs. NOTE: today it holds 1 completed round (the Claude key hit
  its account limit); re-run the 10-run benchmark with the new key before recording.
- Token chart: pasting all team context into every prompt grows with every decision; Meko retrieval stays flat.

## 4:10-4:30 Close
- Meko portal: the run's trace tree, the promoted playbook in the patterns datapack, the audit report artifact.
- "Tripwire: agents that remember the attacker. Every agent learns from every confirmed case."
