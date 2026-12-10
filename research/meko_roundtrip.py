"""Week 0 spike 2: prove the memory isolation -> promotion -> shared retrieval loop.

Run: uv run python research/meko_roundtrip.py
About 10 metered Meko calls. Creates datapacks tripwire-signals / tripwire-patterns if missing.
Results are written to research/meko-roundtrip.json.
"""

import asyncio
import json
import time
from pathlib import Path

from tripwire.config import Settings
from tripwire.meko_client import MekoClient

OUT = Path(__file__).with_name("meko-roundtrip.json")
PACKS = {
    "tripwire-signals": "Tripwire: raw fraud risk signals written by detection agents.",
    "tripwire-patterns": "Tripwire: analyst-confirmed account-takeover playbooks shared by all agents.",
}


def ids(result: object) -> str:
    return json.dumps(result, default=str)[:600]


async def main() -> None:
    log: dict[str, object] = {}
    async with MekoClient(Settings.from_env()) as meko:
        conv = await meko.call("conversation_create", agent_id="tripwire-spike", title="Week 0 roundtrip")
        log["conversation_create"] = conv
        cid = conv.get("conversation_id") or conv.get("id") if isinstance(conv, dict) else None
        print("conversation:", ids(conv))
        assert cid, "no conversation id returned"

        existing = await meko.call("datapack_list", conversation_id=cid, query="tripwire")
        log["datapack_list"] = existing
        print("datapacks:", ids(existing))
        names = json.dumps(existing)
        pack_ids: dict[str, str] = {}
        for name, desc in PACKS.items():
            if name not in names:
                created = await meko.call("datapack_create", name=name, description=desc, conversation_id=cid)
                log[f"create:{name}"] = created
                print("created", name, ids(created))
        found = await meko.call("datapack_search", query="tripwire", conversation_id=cid)
        log["datapack_search"] = found
        print("search:", ids(found))
        rows = found.get("datapacks", found.get("items", [])) if isinstance(found, dict) else found
        for row in rows or []:
            if isinstance(row, dict) and row.get("name") in PACKS:
                pack_ids[row["name"]] = row.get("id") or row.get("datapack_id")
        log["pack_ids"] = pack_ids
        dp = pack_ids.get("tripwire-signals")
        print("pack ids:", pack_ids)

        fact = ("Risk signal: account U0042 had 37 failed logins from IP 185.220.101.7 (Tor exit) "
                "within 4 minutes, then a success from a new device fingerprint fp-9c1e.")
        added = await meko.call("memory_add", text=fact, conversation_id=cid, agent_id="login-agent", datapack_id=dp)
        log["memory_add"] = added
        print("memory_add:", ids(added))
        time.sleep(8)  # mem0 extraction is asynchronous

        q = "failed logins from Tor exit node followed by new device"
        own = await meko.call("memory_search", query=q, agent_id="login-agent", datapack_id=dp, conversation_id=cid)
        other = await meko.call("memory_search", query=q, agent_id="device-agent", datapack_id=dp, conversation_id=cid)
        log["search_own"], log["search_other_before_promote"] = own, other
        print("login-agent sees:", ids(own))
        print("device-agent sees (before promote):", ids(other))

        ctx = await meko.call("context_search", query=q, agent_id="device-agent", datapack_id=dp,
                              conversation_id=cid, limit=5)
        log["context_search_other"] = ctx
        print("device-agent context_search:", ids(ctx))

        msg = await meko.call(
            "conversation_add_message", conversation_id=cid, agent_id="tripwire-spike",
            input="Spike: verify isolation and promotion", output="Isolation checked",
            reasoning="Testing whether agent memories are private until promoted.",
            plan=["Write login-agent memory", "Search as device-agent", "Record outcome"], datapack_id=dp)
        log["conversation_add_message"] = msg
        tok = await meko.call("track_token_usage", conversation_id=cid, name="spike", input_tokens=10,
                              output_tokens=5, model="none", datapack_id=dp)
        log["track_token_usage"] = tok
        print("trace + tokens:", ids(msg), ids(tok))
        log["budget_used"] = meko.budget.used

    OUT.write_text(json.dumps(log, indent=2, default=str), encoding="utf-8")
    print("budget used so far:", log["budget_used"])


if __name__ == "__main__":
    asyncio.run(main())
