"""Settings loaded from the environment and an optional .env file (values never logged)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RUNS_DIR = ROOT / "runs"


def load_dotenv(path: Path = ROOT / ".env") -> None:
    """Minimal .env reader: KEY=VALUE lines; existing env vars win."""
    if not path.exists():
        return
    for raw in path.read_text(encoding="utf-8-sig").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


@dataclass(frozen=True)
class Settings:
    meko_api_key: str
    meko_mcp_url: str
    anthropic_api_key: str
    gemini_api_key: str
    meko_call_budget: int

    @classmethod
    def from_env(cls) -> "Settings":
        load_dotenv()
        return cls(
            meko_api_key=os.environ.get("MEKO_API_KEY", ""),
            meko_mcp_url=os.environ.get("MEKO_MCP_URL", "https://mcp.mekodata.ai/mcp"),
            anthropic_api_key=os.environ.get("ANTHROPIC_API_KEY", ""),
            gemini_api_key=os.environ.get("GEMINI_API_KEY", ""),
            meko_call_budget=int(os.environ.get("MEKO_CALL_BUDGET", "400")),
        )
