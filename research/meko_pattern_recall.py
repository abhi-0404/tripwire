"""Debug A-006: is a promoted pattern recallable via context_search / knowledgebase_search, and when?

Run: uv run python research/meko_pattern_recall.py
Uses the persistent tripwire-patterns datapack. About 8 metered calls.
"""

import asyncio
import json
import time

from tripwire.config import Settings
from tripwire.meko_client import MekoClient
from tripwire.memory import PATTERNS_PACK, SharedMemory

PATTERN = ("CONFIRMED ATTACKER PLAYBOOK: Mule-payee cash-out crew. Attackers log in from a new device whose "
           "fingerprint starts with fp-mx7, change identity via SIM swap, add payee ACCT-MULE-12 and cash out. "
           "Indicators: fp-prefix:fp-mx7, payee:ACCT-MULE-12, asn:AS9009, net24:203.0.113.")
QUERY = ("Account U0021 logged in from new device fp-mx7-4c21d0 via residential ISP AS55836 in Surabaya. "
         "fp:fp-mx7-4c21d0 asn:AS55836 user:U0021")


def show(label, res):
    s = json.dumps(res, default=str)
    print(f"--- {label}: {len(s)} chars\n{s[:900]}")


async def main() -> None:
    async with MekoClient(Settings.from_env()) as m:
        mem = SharedMemory(m, "debug-a006")
        await mem.start("A-006 pattern recall debug")
        mid = await mem.learn_pattern(PATTERN, {"debug": True}, promote=False)
        print("added memory", mid)
        time.sleep(5)
        show("context_search before promote", await m.call(
            "context_search", query=QUERY, conversation_id=mem.cid, agent_id="case-agent",
            datapack_id=PATTERNS_PACK, limit=3))
        show("promote", await m.call("memory_promote", conversation_id=mem.cid, memory_ids=[mid],
                                     agent_id="pattern-writer", datapack_id=PATTERNS_PACK))
        for wait in (5, 30):
            time.sleep(wait)
            show(f"context_search {wait}s after promote", await m.call(
                "context_search", query=QUERY, conversation_id=mem.cid, agent_id="case-agent",
                datapack_id=PATTERNS_PACK, limit=3))
        show("knowledgebase_search", await m.call(
            "knowledgebase_search", query=QUERY, conversation_id=mem.cid, datapack_id=PATTERNS_PACK, limit=3))


asyncio.run(main())
