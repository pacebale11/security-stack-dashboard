"""SQLite storage: your stack, what is known about it, and what you were told."""
from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from .catalog import watch_for

SCHEMA = """
CREATE TABLE IF NOT EXISTS tools (id INTEGER PRIMARY KEY, name TEXT NOT NULL, version TEXT NOT NULL DEFAULT '',
    env TEXT NOT NULL DEFAULT '', cpe TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS records (watch TEXT, key TEXT, data TEXT NOT NULL, first_seen TEXT NOT NULL,
    PRIMARY KEY (watch, key));
CREATE TABLE IF NOT EXISTS checks (watch TEXT PRIMARY KEY, first_ok TEXT, last_ok TEXT, note TEXT NOT NULL DEFAULT '',
    error TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS handled (key TEXT PRIMARY KEY, at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS alerted (key TEXT PRIMARY KEY, at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""


def stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Store:
    def __init__(self, path: str | Path):
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        self.revision = 0  # goes up with every change, so results can be cached
        with self.write() as db:
            db.executescript(SCHEMA)

    @contextmanager
    def write(self):
        with self._lock:
            with self._db:
                yield self._db
            self.revision += 1

    def _rows(self, sql: str, *args) -> list[dict]:
        with self._lock:
            return [dict(r) for r in self._db.execute(sql, args)]

    # ---- tools
    def tools(self) -> list[dict]:
        rows = self._rows("SELECT * FROM tools ORDER BY name COLLATE NOCASE, env, version, id")
        return [{**r, "watch": watch_for(r["name"], r["cpe"]).key} for r in rows]

    def save_tool(self, tool: dict, tool_id: int | None = None) -> int | None:
        """Returns the id, or None if there is no such tool."""
        values = (tool["name"], tool["version"], tool["env"], tool["cpe"])
        with self.write() as db:
            if tool_id is None:
                return db.execute("INSERT INTO tools (name, version, env, cpe) VALUES (?,?,?,?)", values).lastrowid
            cur = db.execute("UPDATE tools SET name=?, version=?, env=?, cpe=? WHERE id=?", (*values, tool_id))
            return tool_id if cur.rowcount else None

    def delete_tool(self, tool_id: int) -> bool:
        with self.write() as db:
            gone = db.execute("DELETE FROM tools WHERE id=?", (tool_id,)).rowcount > 0
        used = {t["watch"] for t in self.tools()}
        with self.write() as db:
            for row in db.execute("SELECT watch FROM checks").fetchall():
                if row["watch"] not in used:
                    db.execute("DELETE FROM records WHERE watch=?", (row["watch"],))
                    db.execute("DELETE FROM checks WHERE watch=?", (row["watch"],))
        return gone

    # ---- what the sources said
    def records(self) -> dict[str, dict[str, dict]]:
        out: dict[str, dict[str, dict]] = {}
        for r in self._rows("SELECT * FROM records"):
            out.setdefault(r["watch"], {})[r["key"]] = {**json.loads(r["data"]), "first_seen": r["first_seen"]}
        return out

    def save_check(self, watch: str, found: dict[str, dict], rejected: set[str], note: str = "") -> None:
        now = stamp()
        with self.write() as db:
            db.executemany("INSERT INTO records VALUES (?,?,?,?) ON CONFLICT (watch, key) DO UPDATE SET data=excluded.data",
                           [(watch, k, json.dumps(r), now) for k, r in found.items()])
            db.executemany("DELETE FROM records WHERE watch=? AND key=?", [(watch, k) for k in rejected])
            db.execute("INSERT INTO checks VALUES (?,?,?,?,'') ON CONFLICT (watch) DO UPDATE SET "
                       "first_ok=COALESCE(first_ok, excluded.first_ok), last_ok=excluded.last_ok, note=excluded.note, error=''",
                       (watch, now, now, note))

    def save_error(self, watch: str, error: str) -> None:
        with self.write() as db:
            db.execute("INSERT INTO checks (watch, error) VALUES (?,?) ON CONFLICT (watch) DO UPDATE SET error=excluded.error",
                       (watch, error[:300]))

    def checks(self) -> dict[str, dict]:
        return {r["watch"]: r for r in self._rows("SELECT * FROM checks")}

    # ---- marks
    def marks(self, table: str) -> dict[str, str]:
        assert table in ("handled", "alerted")
        return {r["key"]: r["at"] for r in self._rows(f"SELECT * FROM {table}")}

    def mark(self, table: str, keys: list[str], on: bool = True) -> None:
        assert table in ("handled", "alerted")
        with self.write() as db:
            if on:
                db.executemany(f"INSERT OR REPLACE INTO {table} VALUES (?,?)", [(k, stamp()) for k in keys])
            else:
                db.executemany(f"DELETE FROM {table} WHERE key=?", [(k,) for k in keys])

    def get(self, key: str, default=None):
        rows = self._rows("SELECT value FROM meta WHERE key=?", key)
        return json.loads(rows[0]["value"]) if rows else default

    def set(self, key: str, value) -> None:
        with self.write() as db:
            db.execute("INSERT OR REPLACE INTO meta VALUES (?,?)", (key, json.dumps(value)))
