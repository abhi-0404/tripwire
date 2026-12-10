"""Shared-context layer for Tripwire agents, backed by Meko.

- signals datapack: risk signals written by detection agents (memory_add). Recall is scoped to the
  current run's conversation (memory_search run_id=<conversation id>), so benchmark runs never leak
  into each other.
- patterns datapack: analyst-confirmed attacker playbooks, stored then promoted into the datapack's
  shared knowledge, recalled with knowledgebase_search (promoted memories leave mem0, see audit A-006). Benchmark runs use a fresh temporary patterns
  datapack that is deleted afterwards; demo runs can keep it.
Every write and decision hangs off one Meko conversation per run, so a run is one trace tree.
"""

from __future__ import annotations

import json
import os
import uuid
from dataclasses import dataclass
from typing import Any

from .llm import LLMResult
from .meko_client import MekoClient

SIGNALS_PACK = os.environ.get("MEKO_SIGNALS_PACK", "01e4e749-94ef-40b4-b70b-3722b84102bc")
PATTERNS_PACK = os.environ.get("MEKO_PATTERNS_PACK", "d0a406d3-0c93-4e49-b949-cfc2e58b8eea")


@dataclass
class Hit:
    id: str
    text: str
    score: float
    source: str  # "memory" | "knowledge_base" | "conversation"
    agent_id: str | None = None


def _hits(bucket: Any, source: str) -> list[Hit]:
    out: list[Hit] = []
    rows = bucket.get("results", bucket) if isinstance(bucket, dict) else bucket
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        out.append(
            Hit(
                id=str(row.get("id") or row.get("document_id") or ""),
                text=str(row.get("memory") or row.get("chunk_text") or row.get("text") or row.get("content") or ""),
                score=float(row.get("score") or row.get("rerank_score") or row.get("raw_similarity_score") or 0.0),
                source=source,
                agent_id=row.get("agent_id"),
            )
        )
    return out


def _first_id(res: Any) -> str | None:
    rows = res.get("results", []) if isinstance(res, dict) else []
    return str(rows[0]["id"]) if rows and isinstance(rows[0], dict) and "id" in rows[0] else None


class SharedMemory:
    def __init__(self, meko: MekoClient, run_id: str, patterns_pack: str = PATTERNS_PACK) -> None:
        self.meko = meko
        self.run_id = run_id
        self.patterns_pack = patterns_pack
        self.temp_patterns_pack = False
        self.conversation_id: str | None = None

    async def start(self, title: str) -> str:
        conv = await self.meko.call(
            "conversation_create", agent_id="tripwire-orchestrator", run_id=self.run_id, title=title,
            datapack_id=SIGNALS_PACK,
        )
        self.conversation_id = str(conv["id"])
        return self.conversation_id

    @property
    def cid(self) -> str:
        if not self.conversation_id:
            raise RuntimeError("SharedMemory.start() was not called")
        return self.conversation_id

    async def use_fresh_patterns_pack(self) -> str:
        res = await self.meko.call(
            "datapack_create", name=f"tripwire-patterns-{self.run_id}-{uuid.uuid4().hex[:6]}",
            description=f"Tripwire confirmed attacker playbooks for run {self.run_id} (temporary).",
            conversation_id=self.cid,
        )
        self.patterns_pack = str(res["datapack_id"])
        self.temp_patterns_pack = True
        return self.patterns_pack

    async def drop_patterns_pack(self) -> None:
        if self.temp_patterns_pack:
            await self.meko.call("datapack_delete", datapack_id=self.patterns_pack, conversation_id=self.cid)
            self.temp_patterns_pack = False

    async def add_signal(self, agent_id: str, text: str, metadata: dict[str, Any] | None = None) -> str | None:
        res = await self.meko.call(
            "memory_add", text=text, conversation_id=self.cid, agent_id=agent_id,
            datapack_id=SIGNALS_PACK, metadata=json.dumps(metadata or {}, sort_keys=True),
        )
        return _first_id(res)

    async def recall_signals(self, agent_id: str, query: str, limit: int = 5) -> list[Hit]:
        """Team signals written earlier in THIS run (any agent)."""
        res = await self.meko.call(
            "memory_search", query=query, agent_id=agent_id, datapack_id=SIGNALS_PACK, conversation_id=self.cid,
            run_id=self.cid, limit=limit,
        )
        return _hits(res, "memory")

    async def recall_patterns(self, agent_id: str, query: str, limit: int = 3, min_score: float = 0.3) -> list[Hit]:
        """Confirmed playbooks promoted into the patterns datapack's knowledge base.

        Verified live (audit A-006): once promoted, a memory leaves mem0 and context_search no longer
        returns it, while knowledgebase_search does (hybrid match + rerank), immediately.
        """
        res = await self.meko.call(
            "knowledgebase_search", query=query, conversation_id=self.cid, agent_id=agent_id,
            datapack_id=self.patterns_pack, limit=limit,
        )
        hits = [h for h in _hits(res, "knowledge_base") if h.score >= min_score]
        return sorted(hits, key=lambda h: h.score, reverse=True)

    async def learn_pattern(self, text: str, metadata: dict[str, Any], promote: bool = True) -> str | None:
        """Store a confirmed attacker playbook in the patterns datapack, then promote it to shared knowledge."""
        res = await self.meko.call(
            "memory_add", text=text, conversation_id=self.cid, agent_id="pattern-writer",
            datapack_id=self.patterns_pack, metadata=json.dumps(metadata, sort_keys=True),
        )
        mem_id = _first_id(res)
        if mem_id and promote:
            await self.meko.call("memory_promote", conversation_id=self.cid, memory_ids=[mem_id],
                                 agent_id="pattern-writer", datapack_id=self.patterns_pack)
        return mem_id

    async def trace(
        self, agent_id: str, input: str, output: str, reasoning: str, plan: list[str],
        metadata: dict[str, Any] | None = None,
    ) -> str | None:
        msg = await self.meko.call(
            "conversation_add_message", conversation_id=self.cid, agent_id=agent_id, input=input, output=output,
            reasoning=reasoning, plan=(plan or ["Review the event"])[:4], datapack_id=SIGNALS_PACK,
            metadata=json.dumps(metadata or {}, sort_keys=True, default=str),
        )
        return msg.get("message_id") if isinstance(msg, dict) else None

    async def track_tokens(self, name: str, llm_totals: dict[str, Any]) -> None:
        await self.meko.call(
            "track_token_usage", conversation_id=self.cid, name=name, input_tokens=llm_totals["input_tokens"],
            output_tokens=llm_totals["output_tokens"], model=llm_totals.get("model"), datapack_id=SIGNALS_PACK,
        )


def as_llm_totals(r: LLMResult) -> dict[str, Any]:
    return {"input_tokens": r.input_tokens, "output_tokens": r.output_tokens, "model": r.model}
