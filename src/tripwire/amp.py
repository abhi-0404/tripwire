"""AMP Postgres (inside the Meko datapack): the system of record for raw events and decisions.

Agents never get raw tables dumped into their prompt; the case agent asks for one user's
recent history through `user_history`, which keeps prompts small.
"""

from __future__ import annotations

import hashlib
import json
import os
from typing import Any

import psycopg

from .config import load_dotenv
from .datagen import public_view

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    event_id TEXT PRIMARY KEY, ts TIMESTAMPTZ NOT NULL, user_id TEXT NOT NULL, channel TEXT NOT NULL,
    type TEXT NOT NULL, ip TEXT, asn TEXT, country TEXT, city TEXT, device_fp TEXT,
    amount DOUBLE PRECISION, payee TEXT, details TEXT
);
CREATE INDEX IF NOT EXISTS events_user_ts ON events (user_id, ts);
CREATE TABLE IF NOT EXISTS decisions (
    run_id TEXT NOT NULL, event_id TEXT NOT NULL, mode TEXT NOT NULL, agent TEXT NOT NULL,
    risk TEXT, action TEXT, confidence DOUBLE PRECISION, reasoning TEXT, plan JSONB, evidence JSONB,
    meko_message_id TEXT, created_at TIMESTAMPTZ DEFAULT now(), PRIMARY KEY (run_id, event_id)
);
"""

COLUMNS = ("event_id", "ts", "user_id", "channel", "type", "ip", "asn", "country", "city", "device_fp",
           "amount", "payee", "details")


class AmpStore:
    def __init__(self, dsn_kwargs: dict[str, Any] | None = None) -> None:
        load_dotenv()
        self.kw = dsn_kwargs or dict(
            host=os.environ["AMP_HOST"], port=int(os.environ.get("AMP_PORT", "5432")),
            user=os.environ.get("AMP_USER", "admin"), password=os.environ["AMP_PASSWORD"],
            dbname=os.environ.get("AMP_DB", "postgres"), sslmode="require", connect_timeout=20,
        )
        self.conn = psycopg.connect(**self.kw, autocommit=True)

    def close(self) -> None:
        self.conn.close()

    def ensure_schema(self) -> None:
        self.conn.execute(SCHEMA)

    def load_events(self, events: list[dict[str, Any]]) -> int:
        """Bulk load the public view of events; reloads only when the dataset fingerprint changes."""
        fingerprint = hashlib.sha256(
            json.dumps([public_view(e) for e in events], sort_keys=True, default=str).encode()
        ).hexdigest()
        self.conn.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT)")
        row = self.conn.execute("SELECT value FROM meta WHERE key = 'events_fingerprint'").fetchone()
        if row and row[0] == fingerprint:
            return 0
        with self.conn.cursor() as cur:
            cur.execute("TRUNCATE events")
            with cur.copy(f"COPY events ({', '.join(COLUMNS)}) FROM STDIN") as copy:
                for ev in events:
                    pub = public_view(ev)
                    copy.write_row([pub.get(c) for c in COLUMNS])
            cur.execute("INSERT INTO meta (key, value) VALUES ('events_fingerprint', %s) "
                        "ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value", (fingerprint,))
        return len(events)

    def user_history(self, user_id: str, before_ts: str, limit: int = 8) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT ts, channel, type, ip, asn, country, city, device_fp, amount, payee FROM events "
            "WHERE user_id = %s AND ts < %s ORDER BY ts DESC LIMIT %s",
            (user_id, before_ts, limit),
        ).fetchall()
        keys = ("ts", "channel", "type", "ip", "asn", "country", "city", "device_fp", "amount", "payee")
        out = []
        for r in reversed(rows):
            d = {k: v for k, v in zip(keys, r) if v is not None}
            d["ts"] = r[0].strftime("%Y-%m-%dT%H:%M:%SZ")
            out.append(d)
        return out

    def record_decision(self, run_id: str, event_id: str, mode: str, agent: str, d: dict[str, Any],
                        risk: str | None, message_id: str | None) -> None:
        self.conn.execute(
            "INSERT INTO decisions (run_id, event_id, mode, agent, risk, action, confidence, reasoning, plan, "
            "evidence, meko_message_id) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) "
            "ON CONFLICT (run_id, event_id) DO UPDATE SET action = EXCLUDED.action",
            (run_id, event_id, mode, agent, risk, d.get("action"), d.get("confidence"), d.get("reasoning"),
             json.dumps(d.get("plan", [])), json.dumps(d.get("evidence", [])), message_id),
        )


class LocalStore:
    """SQLite fallback with the same interface, used only when AMP is unreachable (logged in the run file)."""

    def __init__(self, path: str | None = None) -> None:
        import sqlite3

        from .config import RUNS_DIR

        RUNS_DIR.mkdir(exist_ok=True)
        self.conn = sqlite3.connect(path or str(RUNS_DIR / "local_events.sqlite"), check_same_thread=False)

    def close(self) -> None:
        self.conn.close()

    def ensure_schema(self) -> None:
        self.conn.executescript(
            "CREATE TABLE IF NOT EXISTS events (event_id TEXT PRIMARY KEY, ts TEXT, user_id TEXT, channel TEXT, "
            "type TEXT, ip TEXT, asn TEXT, country TEXT, city TEXT, device_fp TEXT, amount REAL, payee TEXT, "
            "details TEXT);"
            "CREATE INDEX IF NOT EXISTS events_user_ts ON events (user_id, ts);"
            "CREATE TABLE IF NOT EXISTS decisions (run_id TEXT, event_id TEXT, mode TEXT, agent TEXT, risk TEXT, "
            "action TEXT, confidence REAL, reasoning TEXT, plan TEXT, evidence TEXT, meko_message_id TEXT, "
            "PRIMARY KEY (run_id, event_id));"
            "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);"
        )

    def load_events(self, events: list[dict[str, Any]]) -> int:
        fingerprint = hashlib.sha256(
            json.dumps([public_view(e) for e in events], sort_keys=True, default=str).encode()
        ).hexdigest()
        row = self.conn.execute("SELECT value FROM meta WHERE key = 'events_fingerprint'").fetchone()
        if row and row[0] == fingerprint:
            return 0
        self.conn.execute("DELETE FROM events")
        self.conn.executemany(
            f"INSERT INTO events ({', '.join(COLUMNS)}) VALUES ({', '.join('?' for _ in COLUMNS)})",
            [[public_view(e).get(c) for c in COLUMNS] for e in events],
        )
        self.conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('events_fingerprint', ?)", (fingerprint,))
        self.conn.commit()
        return len(events)

    def user_history(self, user_id: str, before_ts: str, limit: int = 8) -> list[dict[str, Any]]:
        keys = ("ts", "channel", "type", "ip", "asn", "country", "city", "device_fp", "amount", "payee")
        rows = self.conn.execute(
            f"SELECT {', '.join(keys)} FROM events WHERE user_id = ? AND ts < ? ORDER BY ts DESC LIMIT ?",
            (user_id, before_ts, limit),
        ).fetchall()
        return [{k: v for k, v in zip(keys, r) if v is not None} for r in reversed(rows)]

    def record_decision(self, run_id: str, event_id: str, mode: str, agent: str, d: dict[str, Any],
                        risk: str | None, message_id: str | None) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO decisions VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (run_id, event_id, mode, agent, risk, d.get("action"), d.get("confidence"), d.get("reasoning"),
             json.dumps(d.get("plan", [])), json.dumps(d.get("evidence", [])), message_id),
        )
        self.conn.commit()


def open_store() -> "AmpStore | LocalStore":
    """AMP Postgres inside the Meko datapack; local SQLite only if AMP is unreachable."""
    if os.environ.get("TRIPWIRE_FORCE_LOCAL_STORE") == "1":
        return LocalStore()
    try:
        return AmpStore()
    except Exception as exc:  # network, allow-list (IP changed), credentials
        print(f"WARNING: AMP Postgres unreachable ({type(exc).__name__}: {str(exc)[:120]}); using local SQLite")
        return LocalStore()
