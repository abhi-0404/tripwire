"""Create (or inspect) the Tripwire AMP Postgres cluster in the signals datapack.

Run: uv run python research/amp_setup.py <public-ip>
Secrets (passwords) are written to .env and runs/amp.json (gitignored), never printed.
"""

import asyncio
import json
import sys

from tripwire.config import ROOT, RUNS_DIR, Settings
from tripwire.meko_client import MekoClient
from tripwire.memory import SIGNALS_PACK

SECRET_KEYS = ("password", "secret", "token", "dsn", "connection_string", "uri", "url")


def redact(obj):
    if isinstance(obj, dict):
        return {k: ("***" if any(s in k.lower() for s in SECRET_KEYS) else redact(v)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact(v) for v in obj]
    return obj


async def main(ip: str) -> None:
    RUNS_DIR.mkdir(exist_ok=True)
    async with MekoClient(Settings.from_env()) as meko:
        conv = await meko.call("conversation_create", agent_id="tripwire-setup", title="AMP setup", datapack_id=SIGNALS_PACK)
        cid = conv["id"]
        existing = await meko.call("amp_cluster_list", datapack_id=SIGNALS_PACK, conversation_id=cid)
        print("existing clusters:", json.dumps(redact(existing))[:800])
        budget = await meko.call("amp_core_budget", conversation_id=cid)
        print("core budget:", json.dumps(redact(budget))[:400])
        if "tripwire" in json.dumps(existing):
            print("cluster exists; not creating")
            return
        created = await meko.call(
            "amp_cluster_create", name="tripwire", datapack_id=SIGNALS_PACK, with_writer=True,
            connectivity_mode="ingress_external", allowed_cidrs=[f"{ip}/32"], conversation_id=cid,
        )
        (RUNS_DIR / "amp.json").write_text(json.dumps(created, indent=2), encoding="utf-8")
        print("created:", json.dumps(redact(created), indent=2)[:2000])
        pw = None
        stack = [created]
        while stack:
            cur = stack.pop()
            if isinstance(cur, dict):
                for k, v in cur.items():
                    if "password" in k.lower() and isinstance(v, str) and v:
                        pw = v
                    else:
                        stack.append(v)
            elif isinstance(cur, list):
                stack.extend(cur)
        if pw:
            env = ROOT / ".env"
            text = env.read_text(encoding="utf-8-sig")
            if not text.endswith("\n"):
                text += "\n"
            env.write_text(text + f"AMP_PASSWORD={pw}\n", encoding="utf-8")
            print("AMP_PASSWORD saved to .env")
        else:
            print("no password in response (see runs/amp.json)")


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1]))
