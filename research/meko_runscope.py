"""Check whether memory_search(run_id=<conversation id>) scopes recall to one run. 3 metered calls."""

import asyncio
import json
import sys

from tripwire.config import RUNS_DIR, Settings
from tripwire.meko_client import MekoClient
from tripwire.memory import SIGNALS_PACK


async def main(run_file: str) -> None:
    old_cid = json.loads((RUNS_DIR / run_file).read_text(encoding="utf-8"))["conversation_id"]
    async with MekoClient(Settings.from_env()) as m:
        cid = (await m.call("conversation_create", agent_id="tripwire-spike", title="run scope test",
                            datapack_id=SIGNALS_PACK))["id"]
        q = "SIM swap request after login from new device on account U0291"
        for label, rid in [("old run", old_cid), ("new empty run", cid)]:
            r = await m.call("memory_search", query=q, agent_id="case-agent", datapack_id=SIGNALS_PACK,
                             conversation_id=cid, run_id=rid, limit=5)
            rows = r.get("results", []) if isinstance(r, dict) else []
            print(f"{label}: {len(rows)} hits", [x.get("memory", "")[:70] for x in rows[:2]])


asyncio.run(main(sys.argv[1]))
