"""Settings loaded from the environment and an optional .env file (values never logged)."""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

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


def read_json(path: Path, default: Any) -> Any:
    """Read a small JSON state file, tolerating a concurrent writer (retry on a half-written file)."""
    for _ in range(5):
        if not path.exists():
            return default
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            time.sleep(0.05)
    return default


def write_json_atomic(path: Path, data: Any) -> None:
    """Write via a temp file and os.replace so readers never see a partial file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + f".{os.getpid()}.tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
    for _ in range(20):
        try:
            os.replace(tmp, path)
            return
        except PermissionError:  # Windows: target briefly open by another process
            time.sleep(0.05)
    os.replace(tmp, path)


# Load .env at import so module-level settings (datapack ids, Gemini models) see it.
load_dotenv()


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
