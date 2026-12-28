"""The MCP server's own state (SQLite, stored next to the audit log).

* ``fishbones`` — Agent-DLC Stage 1 diagnoses, scoped per (scope, agent_id) and
  versioned: every save writes a new version; nothing is overwritten. The scope is the
  workspace (``ws:<id>``); the column keeps its historical name ``tenant_id``. Launchpad has no
  native fishbone object, so the MCP server owns it.
* ``locations`` — which project an agent or job lives in, learned from list and create
  calls. Strictly a hint: every lookup is re-checked against the caller's live projects.
"""

import json
import sqlite3
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

_SCHEMA = """
CREATE TABLE IF NOT EXISTS fishbones (
  tenant_id TEXT NOT NULL, agent_id TEXT NOT NULL, version INTEGER NOT NULL,
  data TEXT NOT NULL, user_id TEXT NOT NULL, person_id TEXT, created_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, agent_id, version)
);
CREATE TABLE IF NOT EXISTS locations (
  kind TEXT NOT NULL, id TEXT NOT NULL, tenant_id TEXT NOT NULL,
  project_id TEXT NOT NULL, updated_at TEXT NOT NULL,
  PRIMARY KEY (kind, id, tenant_id)
);
"""


class Store:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._db.executescript(_SCHEMA)
        self._lock = threading.Lock()

    @staticmethod
    def _now() -> str:
        return datetime.now(UTC).isoformat()

    # ── locations ───────────────────────────────────────────────────────────
    def remember(self, kind: str, rid: str, tenant_id: str, project_id: str) -> None:
        with self._lock:
            self._db.execute(
                "INSERT INTO locations VALUES (?,?,?,?,?) ON CONFLICT(kind,id,tenant_id) "
                "DO UPDATE SET project_id=excluded.project_id, updated_at=excluded.updated_at",
                (kind, rid, tenant_id, project_id, self._now()),
            )

    def location(self, kind: str, rid: str, tenant_id: str) -> str | None:
        with self._lock:
            row = self._db.execute(
                "SELECT project_id FROM locations WHERE kind=? AND id=? AND tenant_id=?",
                (kind, rid, tenant_id),
            ).fetchone()
        return row[0] if row else None

    # ── fishbones ───────────────────────────────────────────────────────────
    def save_fishbone(
        self,
        tenant_id: str,
        agent_id: str,
        data: dict[str, Any],
        user_id: str,
        person_id: str | None,
    ) -> int:
        with self._lock:
            row = self._db.execute(
                "SELECT COALESCE(MAX(version),0) FROM fishbones WHERE tenant_id=? AND agent_id=?",
                (tenant_id, agent_id),
            ).fetchone()
            version = int(row[0]) + 1
            self._db.execute(
                "INSERT INTO fishbones VALUES (?,?,?,?,?,?,?)",
                (
                    tenant_id,
                    agent_id,
                    version,
                    json.dumps(data, ensure_ascii=False),
                    user_id,
                    person_id,
                    self._now(),
                ),
            )
        return version

    def get_fishbone(
        self, tenant_id: str, agent_id: str, version: int | None = None
    ) -> dict[str, Any] | None:
        sql = (
            "SELECT version, data, user_id, created_at FROM fishbones "
            "WHERE tenant_id=? AND agent_id=? "
        )
        args: tuple[Any, ...] = (tenant_id, agent_id)
        if version is not None:
            sql += "AND version=?"
            args += (int(version),)
        else:
            sql += "ORDER BY version DESC LIMIT 1"
        with self._lock:
            row = self._db.execute(sql, args).fetchone()
            if not row:
                return None
            versions = self._db.execute(
                "SELECT COUNT(*) FROM fishbones WHERE tenant_id=? AND agent_id=?",
                (tenant_id, agent_id),
            ).fetchone()[0]
        return {
            "version": row[0],
            "data": json.loads(row[1]),
            "saved_by": row[2],
            "saved_at": row[3],
            "versions": versions,
        }
