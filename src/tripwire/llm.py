"""One interface over Claude and Gemini, with JSON output, usage accounting and vendor fallback.

Every agent asks for a *tier* ("fast" or "smart") and a preferred vendor. If the preferred
vendor fails (bad key, outage, quota), the call is retried on the other vendor and the
result records that a fallback happened, so metrics stay honest.
"""

from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass, field
from typing import Any, Literal

import anthropic

from pathlib import Path

from .config import RUNS_DIR, Settings, read_json, write_json_atomic

Vendor = Literal["claude", "gemini"]
Tier = Literal["fast", "smart"]

CLAUDE_MODELS: dict[Tier, str] = {"fast": "claude-haiku-5-5", "smart": "claude-sonnet-5-5"}
GEMINI_MODELS: dict[Tier, str] = {
    "fast": os.environ.get("GEMINI_FAST_MODEL", "gemini-2.5-flash"),
    # gemini-2.5-pro was retired (404, 2026-12-11); 3.8 flash is the strongest model that answers.
    "smart": os.environ.get("GEMINI_SMART_MODEL", "gemini-3.8-flash"),
}
# Account-level limits that will not clear within a run (not rate limits, which are transient).
HARD_LIMIT_MARKERS = re.compile(r"reached your specified API usage limits|credit balance is too low", re.I)
# Transient errors worth a short retry on the SAME key: server overload/5xx, timeouts, and per-minute
# rate limits (429). Waiting respects the limit; keys are never rotated to get around a quota.
TRANSIENT_MARKERS = re.compile(r"\b(429|500|502|503|504|529)\b|RESOURCE_EXHAUSTED|rate_limit|UNAVAILABLE|"
                               r"overloaded|InternalServerError|ServerError|Timeout|timed out|ConnectionError|"
                               r"APIConnectionError", re.I)
GEMINI_THINKING_HEADROOM = int(os.environ.get("GEMINI_THINKING_HEADROOM", "12000"))
RETRY_DELAYS_S =tuple(float(x) for x in os.environ.get("TRIPWIRE_RETRY_DELAYS", "3,8,20,45").split(","))
# USD per 1M tokens (input, output). Claude: first-party list prices. Gemini: env-tunable estimate.
PRICES: dict[str, tuple[float, float]] = {
    "claude-haiku-5-5": (0.10, 0.50),
    "claude-sonnet-5-5": (2.00, 10.00),
    GEMINI_MODELS["fast"]: (float(os.environ.get("GEMINI_FAST_IN", "0.30")), float(os.environ.get("GEMINI_FAST_OUT", "2.50"))),
    GEMINI_MODELS["smart"]: (float(os.environ.get("GEMINI_SMART_IN", "1.25")), float(os.environ.get("GEMINI_SMART_OUT", "10.0"))),
}


class LLMError(RuntimeError):
    pass


class SpendCapReached(LLMError):
    pass


class SpendLedger:
    """Cumulative LLM spend across processes (runs/llm_spend.json); refuses calls past the cap."""

    def __init__(self, cap_usd: float, path: Path = RUNS_DIR / "llm_spend.json") -> None:
        self.cap = cap_usd
        self.path = path

    @property
    def total(self) -> float:
        return float(read_json(self.path, {}).get("total_usd", 0.0))

    def check(self) -> None:
        if self.total >= self.cap:
            raise SpendCapReached(f"LLM spend cap ${self.cap:.2f} reached (see {self.path})")

    def add(self, usd: float) -> None:
        data = read_json(self.path, {})
        data["total_usd"] = round(float(data.get("total_usd", 0.0)) + usd, 6)
        data["calls"] = int(data.get("calls", 0)) + 1
        write_json_atomic(self.path, data)


def validate(data: dict[str, Any], schema: dict[str, Any]) -> dict[str, Any]:
    """Check required keys and enum values (normalising case); raise LLMError so the caller can fall back."""
    props = schema.get("properties", {})
    for key in schema.get("required", []):
        if key not in data:
            raise LLMError(f"missing key {key!r}")
    for key, spec in props.items():
        if key in data and "enum" in spec:
            val = str(data[key]).strip().lower()
            if val not in spec["enum"]:
                raise LLMError(f"{key}={data[key]!r} not in {spec['enum']}")
            data[key] = val
        if key in data and spec.get("type") == "array" and not isinstance(data[key], list):
            data[key] = [data[key]] if data[key] else []
    return data


@dataclass
class LLMResult:
    data: dict[str, Any]
    model: str
    vendor: Vendor
    input_tokens: int
    output_tokens: int
    latency_s: float
    fallback_from: Vendor | None = None
    errors: list[str] = field(default_factory=list)

    @property
    def cost_usd(self) -> float:
        p_in, p_out = PRICES.get(self.model, (0.0, 0.0))
        return (self.input_tokens * p_in + self.output_tokens * p_out) / 1_000_000


def _parse_json(text: str) -> dict[str, Any]:
    text = text.strip()
    if text.startswith("```"):
        text = text.strip("`").removeprefix("json").strip()
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise LLMError(f"model did not return JSON: {text[:200]}") from exc
    if not isinstance(data, dict):
        raise LLMError("model returned JSON that is not an object")
    return data


class LLM:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self._claude = anthropic.Anthropic(api_key=settings.anthropic_api_key) if settings.anthropic_api_key else None
        # GEMINI_API_KEY may hold several comma-separated keys. We use the first key that authenticates;
        # a key is skipped only when it is rejected as invalid, never to get around rate limits
        # (a 429 falls back to Claude instead).
        self._gemini_keys = [k.strip() for k in (settings.gemini_api_key or "").split(",") if k.strip()]
        self._gemini = None
        self._next_gemini_client()
        self.ledger = SpendLedger(float(os.environ.get("LLM_SPEND_CAP_USD", "25")))
        # A vendor whose account limit is reached stays off for this process (no retry on every call).
        self.disabled: set[Vendor] = {v for v in ("claude", "gemini")
                                      if os.environ.get(f"TRIPWIRE_DISABLE_{v.upper()}") == "1"}

    def _next_gemini_client(self) -> None:
        self._gemini = None
        while self._gemini_keys:
            key = self._gemini_keys.pop(0)
            if 30 <= len(key) <= 60:
                from google import genai

                self._gemini = genai.Client(api_key=key)
                return

    def available(self, vendor: Vendor) -> bool:
        if vendor in self.disabled:
            return False
        return (self._claude if vendor == "claude" else self._gemini) is not None

    def _call_with_retry(self, vendor: Vendor, *args: Any) -> LLMResult:
        """Retry only transient server-side errors (overload, 5xx, timeouts), with backoff.
        Account limits, invalid keys and bad requests fail at once."""
        call = self._call_claude if vendor == "claude" else self._call_gemini
        for delay in (*RETRY_DELAYS_S, None):
            try:
                return call(*args)
            except Exception as exc:
                if delay is None or not TRANSIENT_MARKERS.search(f"{type(exc).__name__} {exc}"):
                    raise
                time.sleep(delay)
        raise AssertionError("unreachable")

    def complete_json(
        self,
        *,
        system: str,
        user: str,
        schema: dict[str, Any],
        tier: Tier = "fast",
        prefer: Vendor = "claude",
        max_tokens: int = 4000,
    ) -> LLMResult:
        self.ledger.check()
        order: list[Vendor] = [prefer, "gemini" if prefer == "claude" else "claude"]
        errors: list[str] = []
        for vendor in order:
            while self.available(vendor):
                try:
                    result = self._call_with_retry(vendor, system, user, schema, tier, max_tokens)
                    self.ledger.add(result.cost_usd)  # paid for even if the output turns out invalid
                    result.data = validate(result.data, schema)
                except Exception as exc:  # vendor failure or invalid output: try the other one
                    msg = str(exc)
                    errors.append(f"{vendor}: {type(exc).__name__}: {msg[:160]}")
                    if vendor == "gemini" and ("API_KEY_INVALID" in msg or "PERMISSION_DENIED" in msg):
                        self._next_gemini_client()  # invalid key: try the next configured key
                        continue
                    if HARD_LIMIT_MARKERS.search(msg):
                        self.disabled.add(vendor)
                    break
                result.errors = errors
                result.fallback_from = prefer if vendor != prefer else None
                return result
            else:
                errors.append(f"{vendor}: not configured")
        raise LLMError("; ".join(errors))

    def _call_claude(self, system: str, user: str, schema: dict[str, Any], tier: Tier, max_tokens: int) -> LLMResult:
        assert self._claude
        model = CLAUDE_MODELS[tier]
        t0 = time.perf_counter()
        resp = self._claude.messages.create(
            model=model,
            max_tokens=max_tokens,
            system=system,
            messages=[{"role": "user", "content": user}],
            output_config={"effort": "low" if tier == "fast" else "medium", "format": {"type": "json_schema", "schema": schema}},
        )
        latency = time.perf_counter() - t0
        if resp.stop_reason == "refusal":
            raise LLMError("claude refused")
        text = next((b.text for b in resp.content if b.type == "text"), "")
        return LLMResult(_parse_json(text), model, "claude", resp.usage.input_tokens, resp.usage.output_tokens, latency)

    def _call_gemini(self, system: str, user: str, schema: dict[str, Any], tier: Tier, max_tokens: int) -> LLMResult:
        assert self._gemini
        from google.genai import types

        model = GEMINI_MODELS[tier]
        t0 = time.perf_counter()
        resp = self._gemini.models.generate_content(
            model=model,
            contents=user,
            config=types.GenerateContentConfig(
                system_instruction=system,
                response_mime_type="application/json",
                response_json_schema=schema,
                # On Gemini thinking models the limit includes thinking tokens: leave room for both,
                # or the JSON answer is cut off (billing is for tokens used, not the limit).
                max_output_tokens=max_tokens + GEMINI_THINKING_HEADROOM,
            ),
        )
        latency = time.perf_counter() - t0
        usage = resp.usage_metadata
        return LLMResult(
            _parse_json(resp.text or ""),
            model,
            "gemini",
            int(getattr(usage, "prompt_token_count", 0) or 0),
            int(getattr(usage, "candidates_token_count", 0) or 0) + int(getattr(usage, "thoughts_token_count", 0) or 0),
            latency,
        )
