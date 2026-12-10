"""Live smoke test of tripwire.llm: one JSON call per tier, preferring Gemini (falls back to Claude).

Run: uv run python research/llm_smoke.py
"""

from tripwire.config import Settings
from tripwire.llm import LLM

SCHEMA = {
    "type": "object",
    "properties": {"risk": {"type": "string", "enum": ["low", "medium", "high"]}, "reason": {"type": "string"}},
    "required": ["risk", "reason"],
    "additionalProperties": False,
}

llm = LLM(Settings.from_env())
print("gemini available:", llm.available("gemini"))
for tier, prefer in [("fast", "gemini"), ("fast", "claude"), ("smart", "claude")]:
    r = llm.complete_json(
        system="You are a fraud signal analyst. Reply in JSON.",
        user="37 failed logins from a Tor exit node in 4 minutes on one account, then a success from a new device.",
        schema=SCHEMA,
        tier=tier,
        prefer=prefer,
    )
    print(f"{tier}/{prefer}: {r.vendor} {r.model} {r.data} in={r.input_tokens} out={r.output_tokens} "
          f"{r.latency_s:.2f}s fallback_from={r.fallback_from} cost=${r.cost_usd:.6f} errors={r.errors}")
