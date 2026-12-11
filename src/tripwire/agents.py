"""Tripwire agents: four signal agents (one per channel) and the case agent.

Signal agents are cheap ("fast" tier) and turn one risky event into a short risk signal with
concrete indicators. The case agent ("smart" tier) decides allow / monitor / step_up / block
from the signal, the user's recent raw history (AMP Postgres) and recalled context.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from .llm import LLM, LLMResult, Vendor

SIGNAL_SCHEMA = {
    "type": "object",
    "properties": {
        "risk": {"type": "string", "enum": ["low", "medium", "high"]},
        "signal": {"type": "string"},
        "indicators": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["risk", "signal", "indicators"],
    "additionalProperties": False,
}

DECISION_SCHEMA = {
    "type": "object",
    "properties": {
        "action": {"type": "string", "enum": ["allow", "monitor", "step_up", "block"]},
        "confidence": {"type": "number"},
        "reasoning": {"type": "string"},
        "plan": {"type": "array", "items": {"type": "string"}},
        "evidence": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["action", "confidence", "reasoning", "plan", "evidence"],
    "additionalProperties": False,
}

FOCUS = {
    "login": "credential stuffing, password spraying, logins from hosting/proxy networks, impossible travel",
    "device": "new or unfamiliar device fingerprints, one fingerprint used on several accounts",
    "support": "password resets, SIM swaps and email changes that follow suspicious access",
    "txn": "new payees, small test transfers, large transfers to recently added payees (cash-out)",
}

# Agent roster: which vendor each signal agent prefers (two vendors share one memory).
VENDOR: dict[str, Vendor] = {"login": "gemini", "device": "gemini", "support": "claude", "txn": "claude"}

SIGNAL_SYSTEM = """You are the {route} detection agent in a bank's account-takeover defence team.
Your focus: {focus}.
You see one event that a rules prefilter marked as possibly risky, its rule reasons, your own recent notes
about this account, and the team watchlist: confirmed attacker playbooks from shared memory (may be empty).
Device fingerprints look like fp-<8 hex>. The first 3 hex characters after fp- are the device family (the
hardware or emulator profile): fp-a3f74922 and fp-a3f6fa2b are both family fp-a3f; a family token always has
exactly 3 hex characters.
Judge conservatively: most events are benign. But if the event carries an identifier the watchlist marks as
attacker-owned (same device fingerprint or fingerprint family, same mule payee), rate it high and say which
playbook it matches.
Return:
- risk: low | medium | high
- signal: one sentence a teammate can act on, naming the account and the concrete indicators
- indicators: short machine-friendly tokens such as "asn:AS64500", "net24:192.0.2",
  "fp:fp-3c9e01a7", "payee:ACCT-1029384", "user:U0001" (only those present in the event)."""

CASE_SYSTEM = """You are the case agent in a bank's account-takeover (ATO) defence team. You decide what to do
about the current event for this account:
- allow: benign
- monitor: slightly unusual, no customer friction
- step_up: suspicious, require strong re-authentication before continuing
- block: account takeover is likely in progress; freeze sessions and the action
ATO usually unfolds as: credential stuffing -> login from new device/network -> identity change via support
(reset, SIM swap, email change) -> new payee + small test transfers -> large cash-out.
Use the account's recent history and any recalled team context.
Device fingerprints look like fp-<8 hex>. The first 3 hex characters after fp- are the device family (the
hardware or emulator profile): fp-a3f74922 and fp-a3f6fa2b are both family fp-a3f; a family token always has
exactly 3 hex characters.
Strength of evidence:
- A device fingerprint (or fingerprint family) or mule payee from a CONFIRMED attacker playbook is attacker-owned:
  legitimate customers never share them, and attackers reuse them while rotating IPs. If one appears, BLOCK,
  even if the network differs. Step-up is not enough: SMS step-up is defeated by the SIM swap that follows.
- An IP range or ASN from a confirmed playbook is weaker (shared, rotating): step_up unless other evidence adds up.
- With no confirmed-attacker link, judge the account's own sequence. BLOCK when it shows a takeover in progress
  from UNFAMILIAR access: a new device that also came with a new country, a hosting/proxy network, or a burst of
  failed logins, followed by an identity change (reset, SIM swap, email change) and then a new payee or money
  movement. If the new device came from the customer's usual country and kind of network (a customer replacing
  a phone), the same sequence is STEP_UP with out-of-band verification, not block. STEP_UP also when there are
  one or two unusual signals that a legitimate customer could explain (travel, a new phone, a first payment to a
  new payee). ALLOW or MONITOR ordinary activity. Friction on legitimate customers is
  costly, but letting a cash-out through is worse.
Return action, confidence (0-1), reasoning (2-3 plain-English sentences a non-engineer can follow),
plan (2-4 short imperative steps), evidence (the specific facts or memory snippets you relied on)."""


PATTERN_SCHEMA = {
    "type": "object",
    "properties": {
        "title": {"type": "string"},
        "playbook": {"type": "string"},
        "indicators": {"type": "array", "items": {"type": "string"}},
        "early_warning": {"type": "string"},
    },
    "required": ["title", "playbook", "indicators", "early_warning"],
    "additionalProperties": False,
}

PATTERN_SYSTEM = """You are the pattern-writer agent. A fraud analyst has just CONFIRMED an account-takeover case.
Device fingerprints look like fp-<8 hex>. The first 3 hex characters after fp- are the device family (the
hardware or emulator profile): fp-a3f74922 and fp-a3f6fa2b are both family fp-a3f; a family token always has
exactly 3 hex characters.
Turn the case into a reusable attacker playbook other agents can recognise next time, even when the attacker
is quieter (no failed-login burst, different IP addresses).
Return:
- title: short name for the pattern
- playbook: 2-4 sentences: the sequence of steps and the infrastructure the attacker reused
- indicators: reusable infrastructure tokens, generalised where it helps (e.g. "fp-prefix:fp-3c9",
  "payee:ACCT-1029384", "asn:AS64500", "net24:192.0.2"). Do not include the victim's own normal devices.
- early_warning: one sentence on which EARLY step to act on, and with which action, if these indicators reappear.
Fraud-team practice: device fingerprints (and fingerprint families) and mule payee accounts used in a confirmed
takeover are ATTACKER-OWNED. Attackers rotate IP addresses and networks cheaply but reuse devices and mule
accounts, and legitimate customers never share them. So a reappearance of those identifiers on a new-device login
or payee warrants BLOCK, not just step-up (step-up by SMS is defeated by the SIM swap that usually follows).
IPs and networks alone are weaker evidence (shared, rotating) and warrant step-up."""


@dataclass
class SignalOut:
    route: str
    risk: str
    signal: str
    indicators: list[str]
    llm: LLMResult


@dataclass
class DecisionOut:
    action: str
    confidence: float
    reasoning: str
    plan: list[str]
    evidence: list[str]
    llm: LLMResult

    def as_dict(self) -> dict[str, Any]:
        return {"action": self.action, "confidence": self.confidence, "reasoning": self.reasoning,
                "plan": self.plan, "evidence": self.evidence}


def run_signal_agent(llm: LLM, route: str, event: dict[str, Any], reasons: list[str], notes: list[str],
                     watchlist: list[str] | None = None) -> SignalOut:
    user = json.dumps({"event": event, "prefilter_reasons": reasons, "your_recent_notes": notes[-5:],
                       "team_watchlist": watchlist or []}, default=str)
    res = llm.complete_json(
        system=SIGNAL_SYSTEM.format(route=route, focus=FOCUS[route]), user=user, schema=SIGNAL_SCHEMA,
        tier="fast", prefer=VENDOR.get(route, "claude"), max_tokens=1500,
    )
    d = res.data
    return SignalOut(route, d["risk"], d["signal"], list(d.get("indicators", [])), res)


def run_pattern_writer(llm: LLM, user_id: str, case_rows: list[dict[str, Any]]) -> tuple[dict[str, Any], LLMResult]:
    user = json.dumps({"account": user_id, "confirmed_case_events": case_rows}, default=str)
    res = llm.complete_json(system=PATTERN_SYSTEM, user=user, schema=PATTERN_SCHEMA, tier="smart",
                            prefer="claude", max_tokens=3000)
    return res.data, res


def run_case_agent(llm: LLM, event: dict[str, Any], signal: SignalOut, history: list[dict[str, Any]],
                   context: list[str]) -> DecisionOut:
    user = json.dumps({
        "current_event": event,
        "signal": {"from": f"{signal.route}-agent", "risk": signal.risk, "text": signal.signal,
                   "indicators": signal.indicators},
        "account_recent_history": history,
        "recalled_context": context,
    }, default=str)
    res = llm.complete_json(system=CASE_SYSTEM, user=user, schema=DECISION_SCHEMA, tier="smart",
                            prefer="claude", max_tokens=3000)
    d = res.data
    return DecisionOut(d["action"], float(d.get("confidence", 0)), d["reasoning"], list(d.get("plan", [])),
                       list(d.get("evidence", [])), res)
