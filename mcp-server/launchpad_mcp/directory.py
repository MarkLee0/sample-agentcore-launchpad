"""Resolve the passed-through user in Launchpad.

In assertion mode (preferred), ``from_backend`` calls ``GET /api/me/access`` directly
as the user so the backend returns the person's live identity and MCP-narrowed project
permissions.

In legacy service-account mode, ``launchpad_mcp.sync`` (run as root on a timer with
administrator credentials the MCP process cannot read) writes ``directory.json`` with
every active SSO account's IdP id, subject, and effective access
(``/api/users/{id}/access``). The caller's user header matches ``external_subject``.
"""

import json
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from launchpad_mcp.config import Tenant


@dataclass(frozen=True)
class ProjectAccess:
    id: str
    name: str
    department_id: str | None
    status: str
    is_workspace_default: bool
    permissions: frozenset[str]


@dataclass(frozen=True)
class Person:
    user_id: str
    username: str
    email: str
    # workspace id -> project id -> access
    access: dict[str, dict[str, ProjectAccess]] = field(default_factory=dict)

    def projects_for(
        self, tenant: Tenant | None, workspace: str = "default"
    ) -> list[ProjectAccess]:
        """Active projects this person can access.

        When ``tenant`` is set, only active projects belonging to ``tenant.department_id``
        in ``tenant.workspace`` are returned. When ``tenant`` is None (optional tenant
        mapping disabled), all active projects in ``workspace`` are returned.
        """
        ws = tenant.workspace if tenant is not None else workspace
        rows = self.access.get(ws, {}).values()
        if tenant is not None:
            out = [
                p
                for p in rows
                if p.department_id == tenant.department_id and p.status == "active"
            ]
        else:
            out = [p for p in rows if p.status == "active"]
        return sorted(out, key=lambda p: (not p.is_workspace_default, p.name))


class Directory:
    def __init__(self, path: Path, idp_id: str = ""):
        self.path, self.idp_id = path, idp_id
        self._lock = threading.Lock()
        self._mtime: float | None = None
        self._by_subject: dict[str, list[Person]] = {}
        self.generated_at: str | None = None

    def _load(self) -> None:
        try:
            mtime = self.path.stat().st_mtime
        except FileNotFoundError:
            self._by_subject, self.generated_at, self._mtime = {}, None, None
            return
        if mtime == self._mtime:
            return
        raw = json.loads(self.path.read_text("utf-8"))
        index: dict[str, list[Person]] = {}
        for u in raw.get("users") or []:
            if u.get("status") != "active" or not u.get("external_subject"):
                continue
            if self.idp_id and u.get("external_idp_id") != self.idp_id:
                continue
            access: dict[str, dict[str, ProjectAccess]] = {}
            for ws in u.get("workspaces") or []:
                access[ws["workspace_id"]] = {
                    p["id"]: ProjectAccess(
                        p["id"],
                        p.get("name") or p["id"],
                        p.get("department_id"),
                        p.get("status") or "active",
                        bool(p.get("is_workspace_default")),
                        frozenset(p.get("permissions") or []),
                    )
                    for p in ws.get("projects") or []
                }
            person = Person(u["id"], u.get("username") or "", u.get("email") or "", access)
            index.setdefault(str(u["external_subject"]), []).append(person)
        self._by_subject, self._mtime = index, mtime
        self.generated_at = raw.get("generated_at")

    def lookup(self, user_id: str) -> tuple[Person | None, str | None]:
        """Return (person, None) or (None, reason): 'not_found' | 'ambiguous' | 'no_directory'."""
        with self._lock:
            self._load()
            if self.generated_at is None and not self._by_subject:
                return None, "no_directory"
            found = self._by_subject.get(user_id) or []
            if len(found) > 1:
                return None, "ambiguous"
            return (found[0], None) if found else (None, "not_found")


async def from_backend(
    backend: Any, trail: Any, workspace: str
) -> tuple[Person | None, str | None]:
    """Resolve the caller's signed assertion against the backend right now
    (``GET /api/me/access``, keys already narrowed for MCP): returns
    ``(None, 'not_found')`` when the console has no such active member account."""
    from launchpad_mcp.backend import BackendError

    try:
        body = await backend.request(
            trail, "GET", "/api/me/access", workspace=workspace, project=None
        )
    except BackendError as exc:
        if exc.status == 401:
            return None, "not_found"
        raise
    access: dict[str, dict[str, ProjectAccess]] = {}
    for ws in (body or {}).get("workspaces") or []:
        access[ws["workspace_id"]] = {
            p["id"]: ProjectAccess(
                p["id"],
                p.get("name") or p["id"],
                p.get("department_id"),
                p.get("status") or "active",
                bool(p.get("is_workspace_default")),
                frozenset(p.get("permissions") or []),
            )
            for p in ws.get("projects") or []
        }
    return (
        Person(str(body.get("user_id") or ""), str(body.get("username") or ""), "", access),
        None,
    )
