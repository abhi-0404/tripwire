"""Thin async wrapper over the Meko Cloud MCP server.

Meko has no Python SDK, so we speak MCP (streamable HTTP) directly. Every tool call
goes through a persistent budget counter because free-tier allowances do not renew.
"""

from __future__ import annotations

import json
from contextlib import AsyncExitStack
from pathlib import Path
from typing import Any

from mcp import ClientSession
from mcp.client.streamable_http import create_mcp_http_client, streamable_http_client

from .config import RUNS_DIR, Settings

USER_AGENT = "tripwire/0.1 (meko-mcp-client)"

# Tools that consume free-tier allowance. Listing/describing is treated as free.
METERED_PREFIXES = ("memory_", "context_search", "conversation_", "knowledgebase_", "track_token_usage", "artifact_")


class BudgetExceeded(RuntimeError):
    pass


class MekoError(RuntimeError):
    pass


class CallBudget:
    """Counts metered Meko calls across processes in runs/meko_budget.json."""

    def __init__(self, limit: int, path: Path = RUNS_DIR / "meko_budget.json") -> None:
        self.limit = limit
        self.path = path

    def _read(self) -> dict[str, int]:
        if self.path.exists():
            return json.loads(self.path.read_text(encoding="utf-8"))
        return {}

    @property
    def used(self) -> int:
        return sum(self._read().values())

    def charge(self, tool: str) -> None:
        if not tool.startswith(METERED_PREFIXES):
            return
        counts = self._read()
        if sum(counts.values()) >= self.limit:
            raise BudgetExceeded(f"Meko call budget of {self.limit} reached (see {self.path})")
        counts[tool] = counts.get(tool, 0) + 1
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(counts, indent=2, sort_keys=True), encoding="utf-8")


class MekoClient:
    """Usage: async with MekoClient(settings) as meko: await meko.call("datapack_list")."""

    def __init__(self, settings: Settings, budget: CallBudget | None = None) -> None:
        if not settings.meko_api_key:
            raise MekoError("MEKO_API_KEY is not set (.env)")
        self.settings = settings
        self.budget = budget or CallBudget(settings.meko_call_budget)
        self._stack = AsyncExitStack()
        self.session: ClientSession | None = None

    async def __aenter__(self) -> "MekoClient":
        http = create_mcp_http_client(
            headers={"Authorization": f"Bearer {self.settings.meko_api_key}", "User-Agent": USER_AGENT},
        )
        await self._stack.enter_async_context(http)
        read, write, _ = await self._stack.enter_async_context(
            streamable_http_client(self.settings.meko_mcp_url, http_client=http)
        )
        self.session = await self._stack.enter_async_context(ClientSession(read, write))
        await self.session.initialize()
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self._stack.aclose()

    async def list_tools(self) -> list[dict[str, Any]]:
        assert self.session
        result = await self.session.list_tools()
        return [
            {"name": t.name, "description": t.description, "input_schema": t.inputSchema}
            for t in result.tools
        ]

    async def call(self, tool: str, **args: Any) -> Any:
        """Call a Meko tool; returns structured content, parsed JSON text, or raw text."""
        assert self.session
        self.budget.charge(tool)
        clean = {k: v for k, v in args.items() if v is not None}
        result = await self.session.call_tool(tool, clean)
        text = "\n".join(getattr(c, "text", "") for c in result.content if getattr(c, "type", "") == "text")
        if result.isError:
            raise MekoError(f"{tool} failed: {text[:500]}")
        if result.structuredContent is not None:
            return result.structuredContent
        try:
            return json.loads(text)
        except (json.JSONDecodeError, ValueError):
            return text
