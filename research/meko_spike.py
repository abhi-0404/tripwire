"""Week 0 spike: connect to Meko Cloud, dump real tool schemas, list datapacks.

Run: uv run python research/meko_spike.py
Writes research/meko-tools.json. Makes no metered calls.
"""

import asyncio
import json
from pathlib import Path

from tripwire.config import Settings
from tripwire.meko_client import MekoClient

OUT = Path(__file__).with_name("meko-tools.json")


async def main() -> None:
    async with MekoClient(Settings.from_env()) as meko:
        tools = await meko.list_tools()
        OUT.write_text(json.dumps(tools, indent=2), encoding="utf-8")
        print(f"{len(tools)} tools -> {OUT.name}")
        for t in tools:
            print(" -", t["name"])
        packs = await meko.call("datapack_list")
        print("datapack_list:", json.dumps(packs, indent=2)[:2000])


if __name__ == "__main__":
    asyncio.run(main())
