"""Directory and membership sync — run as root by ``launchpad-mcp-sync.timer``.

It signs in with the console administrator credentials (``/etc/launchpad-auth.env``,
root-only; the MCP service user cannot read them) and:

1. reconciles tenant project memberships from the optional CSV (``memberships.csv``),
   touching only memberships previously created by this sync;
2. writes ``directory.json`` with every active SSO account's IdP id, subject, and
   effective project access (``GET /api/users/{id}/access``) for legacy service-account
   mode (assertion mode queries ``GET /api/me/access`` live and does not need it).

    python -m launchpad_mcp.sync          # run once (the timer runs it every 5 minutes)
"""

import csv
import json
import os
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

COOKIE = "launchpad_session"
PLATFORM_ROLES = ("admin", "steward")
BULK_LIMIT = 200  # backend users_service.BULK_LIMIT


def env_file(path: str) -> dict[str, str]:
    out = {}
    for line in Path(path).read_text("utf-8").splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, _, v = line.partition("=")
            out[k.strip()] = v.strip()
    return out


def write_atomic(path: Path, data: Any, group_gid: int | None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".directory-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False)
        os.chmod(tmp, 0o640)
        if group_gid is not None:
            os.chown(tmp, 0, group_gid)
        os.replace(tmp, path)
    except Exception:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def read_memberships(path: Path) -> set[tuple[str, str]]:
    """Read ``user_sub,tenant_id`` rows (SSO provider ``sub`` = ``external_subject``)."""
    with path.open(encoding="utf-8-sig", newline="") as fh:
        return {
            ((r.get("user_sub") or "").strip(), (r.get("tenant_id") or "").strip())
            for r in csv.DictReader(fh)
            if (r.get("user_sub") or "").strip() and (r.get("tenant_id") or "").strip()
        }


def pending_subjects(desired: set[tuple[str, str]], accounts: dict) -> set[str]:
    return {sub for sub, _ in desired if sub not in accounts}


def plan_memberships(
    desired: set[tuple[str, str]],
    accounts: dict[str, tuple[str, set[str]]],
    tenants: dict[str, dict],
    owned: set[tuple[str, str]],
):
    """Compute adds and removes to reconcile the CSV, touching only sync-managed rows.

    ``owned`` holds ``(user_id, project_id)`` pairs added by a previous run. Memberships
    granted manually in the console are never removed (and never adopted); listed users
    without a console account yet wait for their first SSO login. Returns
    ``(adds {project: [user_ids]}, removes [(project, user)], new_owned)``.
    """
    want: set[tuple[str, str]] = set()
    for sub, tid in desired:
        pid = (tenants.get(tid) or {}).get("default_project")
        if pid and sub in accounts:
            want.add((accounts[sub][0], pid))
    current = {(uid, pid) for uid, projects in accounts.values() for pid in projects}
    adds: dict[str, list[str]] = {}
    new_owned = {pair for pair in owned if pair in current}
    for uid, pid in sorted(want - current):
        adds.setdefault(pid, []).append(uid)
        new_owned.add((uid, pid))
    removes = sorted((pid, uid) for uid, pid in (new_owned - want))
    new_owned -= {(uid, pid) for pid, uid in removes}
    return adds, removes, new_owned


class Admin:
    def __init__(self, base: str, user: str, password: str):
        self.c = httpx.Client(base_url=base, timeout=60.0)
        r = self.c.post("/api/auth/login", json={"username": user, "password": password})
        r.raise_for_status()
        # Prod marks the cookie Secure; this hop is plain HTTP on loopback, so send it explicitly.
        self.c.headers["Cookie"] = f"{COOKIE}={r.cookies[COOKIE]}"

    def get(self, path: str, **params: Any) -> Any:
        r = self.c.get(path, params=params or None)
        r.raise_for_status()
        return r.json()

    def send(self, method: str, path: str, body: Any, workspace: str | None = None) -> Any:
        headers = {"X-Workspace": workspace} if workspace else {}
        r = self.c.request(method, path, json=body, headers=headers)
        if r.status_code >= 400:
            raise RuntimeError(f"{method} {path}: {r.status_code} {r.text[:300]}")
        return r.json() if r.content else None

    def users(self) -> list[dict[str, Any]]:
        out, offset = [], 0
        while True:
            page = self.get("/api/users", status="active", limit=200, offset=offset)
            out += page.get("items") or []
            offset += len(page.get("items") or [])
            if not page.get("items") or offset >= int(page.get("total") or 0):
                return out


def run() -> int:
    auth = env_file(os.environ.get("LAUNCHPAD_AUTH_ENV", "/etc/launchpad-auth.env"))
    mcp = env_file(os.environ.get("LAUNCHPAD_MCP_ENV", "/etc/launchpad-mcp.env"))
    base = mcp.get("LAUNCHPAD_MCP_BACKEND_URL", "http://127.0.0.1:8000")
    state = Path(mcp.get("LAUNCHPAD_MCP_STATE_DIR", "/var/lib/launchpad-mcp"))
    directory = Path(mcp.get("LAUNCHPAD_MCP_DIRECTORY_FILE", str(state / "directory.json")))
    tenants_file = Path(
        mcp.get("LAUNCHPAD_MCP_TENANTS_FILE", "/etc/launchpad-mcp/tenants.json")
    )
    admin = Admin(base, auth["LAUNCHPAD_AUTH_USERNAME"], auth["LAUNCHPAD_AUTH_PASSWORD"])

    users = admin.users()
    tenants = json.loads(tenants_file.read_text("utf-8")) if tenants_file.exists() else {}

    # 0 - tenant memberships from the maintained CSV (before writing the directory
    # snapshot so the snapshot immediately reflects new memberships)
    members_file = Path(
        mcp.get("LAUNCHPAD_MCP_MEMBERS_FILE", "/etc/launchpad-mcp/memberships.csv")
    )
    owned_file = state / "sync-memberships.json"
    if members_file.exists():
        desired = read_memberships(members_file)
        owned = (
            set(map(tuple, json.loads(owned_file.read_text("utf-8"))))
            if owned_file.exists()
            else set()
        )
        accounts = {
            u["external_subject"]: (u["id"], {p["id"] for p in u.get("projects") or []})
            for u in users
            if u.get("source") == "sso"
            and u.get("external_subject")
            # administrators and stewards hold no project membership (backend refuses)
            and u.get("role") not in PLATFORM_ROLES
        }
        adds, removes, owned = plan_memberships(desired, accounts, tenants, owned)
        # Read-only until a human upgrades the user's project role in the console
        role = mcp.get("LAUNCHPAD_MCP_MEMBER_ROLE", "viewer")
        for pid, uids in adds.items():
            ws = next(
                (
                    t.get("workspace") or "default"
                    for t in tenants.values()
                    if t.get("default_project") == pid
                ),
                "default",
            )
            for i in range(0, len(uids), BULK_LIMIT):
                admin.send(
                    "POST",
                    "/api/users/bulk/projects",
                    {"user_ids": uids[i : i + BULK_LIMIT], "project_id": pid, "role_key": role},
                    workspace=ws,
                )
        for pid, uid in removes:
            admin.send("DELETE", f"/api/projects/{pid}/members/{uid}", None)
        write_atomic(owned_file, sorted(owned), None)
        print(
            f"memberships: +{sum(map(len, adds.values()))} -{len(removes)} "
            f"(waiting for first login: {len(pending_subjects(desired, accounts))})"
        )
        if adds or removes:
            users = admin.users()

    # 1 - directory snapshot (used only when running in legacy service-account mode)
    rows = []
    for u in users:
        if u.get("source") != "sso" or not u.get("external_subject"):
            continue
        access = admin.get(f"/api/users/{u['id']}/access")
        rows.append(
            {
                "id": u["id"],
                "username": u["username"],
                "email": u.get("email") or "",
                "status": u.get("status"),
                "external_idp_id": u.get("external_idp_id"),
                "external_subject": u.get("external_subject"),
                "workspaces": [
                    {
                        "workspace_id": w["workspace_id"],
                        "projects": [
                            {
                                k: p.get(k)
                                for k in (
                                    "id",
                                    "name",
                                    "department_id",
                                    "status",
                                    "is_workspace_default",
                                    "permissions",
                                )
                            }
                            for p in w.get("projects") or []
                        ],
                    }
                    for w in access.get("workspaces") or []
                ],
            }
        )
    try:
        import grp

        gid = grp.getgrnam("launchpad-mcp").gr_gid
    except (ImportError, KeyError):
        gid = None
    write_atomic(directory, {"generated_at": datetime.now(UTC).isoformat(), "users": rows}, gid)
    print(f"directory: {len(rows)} SSO account(s)")
    return 0


if __name__ == "__main__":
    sys.exit(run())
