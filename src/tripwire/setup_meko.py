"""One-time Meko setup: datapacks (and optionally AMP Postgres) for a fresh account.

  uv run python -m tripwire.setup_meko                 # create tripwire-signals / tripwire-patterns if missing
  uv run python -m tripwire.setup_meko --amp <your-ip> # also create AMP Postgres, open only to <your-ip>/32

Datapack ids and AMP connection details are appended to .env. Passwords are never printed.
"""

from __future__ import annotations

import argparse
import asyncio
import uuid

from .config import ROOT, Settings
from .meko_client import MekoClient

PACKS = {
    "MEKO_SIGNALS_PACK": ("tripwire-signals", "Tripwire: raw fraud risk signals written by detection agents."),
    "MEKO_PATTERNS_PACK": ("tripwire-patterns", "Tripwire: analyst-confirmed account-takeover playbooks shared by all agents."),
}


def append_env(lines: dict[str, str]) -> None:
    env = ROOT / ".env"
    text = env.read_text(encoding="utf-8-sig") if env.exists() else ""
    existing = {ln.split("=", 1)[0].strip() for ln in text.splitlines() if "=" in ln}
    new = [f"{k}={v}" for k, v in lines.items() if k not in existing]
    if new:
        env.write_text(text.rstrip("\n") + ("\n" if text else "") + "\n".join(new) + "\n", encoding="utf-8")


async def main_async(amp_ip: str | None) -> None:
    async with MekoClient(Settings.from_env()) as m:
        cid = (await m.call("conversation_create", agent_id="tripwire-setup", title="Tripwire setup"))["id"]
        found = await m.call("datapack_search", query="tripwire", conversation_id=cid)
        by_name = {d["datapack_name"]: d["datapack_id"] for d in found.get("datapacks", [])}
        ids: dict[str, str] = {}
        for env_key, (name, desc) in PACKS.items():
            if name not in by_name:
                try:
                    res = await m.call("datapack_create", name=name, description=desc, conversation_id=cid)
                except Exception:  # names are unique platform-wide: fall back to a suffixed name
                    res = await m.call("datapack_create", name=f"{name}-{uuid.uuid4().hex[:6]}", description=desc,
                                       conversation_id=cid)
                by_name[name] = res["datapack_id"]
            ids[env_key] = by_name[name]
            print(f"{env_key}={ids[env_key]}")
        append_env(ids)
        if amp_ip:
            created = await m.call(
                "amp_cluster_create", name="tripwire", datapack_id=ids["MEKO_SIGNALS_PACK"], with_writer=True,
                connectivity_mode="ingress_external", allowed_cidrs=[f"{amp_ip}/32"], conversation_id=cid,
            )
            comp = await m.call("amp_compute_list", cluster_id=created["id"],
                                branch_id=created["default_branch"]["branch_id"],
                                datapack_id=ids["MEKO_SIGNALS_PACK"], conversation_id=cid)
            host, port = comp[0]["address"].rsplit(":", 1)
            append_env({"AMP_HOST": host, "AMP_PORT": port, "AMP_USER": comp[0].get("login_user", "admin"),
                         "AMP_PASSWORD": created["cloud_admin_password"]})
            print(f"AMP Postgres created at {host}:{port} (password saved to .env; DNS may take a few minutes)")


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--amp", metavar="PUBLIC_IP", help="also create AMP Postgres reachable only from this IP")
    asyncio.run(main_async(p.parse_args().amp))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
