"""The signed-in person's live Launchpad access.

``from_backend`` calls ``GET /api/me/access`` as the person (a signed user assertion),
so the backend answers with the live account and MCP-narrowed project permissions:
an account disabled or promoted to administrator after sign-in is refused right there.
"""

from dataclasses import dataclass, field
from typing import Any

from launchpad_mcp.audit import Trail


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

    def projects_for(self, workspace: str) -> list[ProjectAccess]:
        """Active projects this person can access in ``workspace``, default first."""
        rows = [p for p in self.access.get(workspace, {}).values() if p.status == "active"]
        return sorted(rows, key=lambda p: (not p.is_workspace_default, p.name))


async def from_backend(
    backend: Any, trail: Trail, workspace: str
) -> tuple[Person | None, str | None]:
    """``(person, None)``, or ``(None, 'not_found')`` when the console refuses the
    assertion (no such active member account)."""
    from launchpad_mcp.backend import BackendError

    try:
        body = await backend.request(
            trail, "GET", "/api/me/access", workspace=workspace, project=None
        )
    except BackendError as exc:
        if exc.status in (401, 403):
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
