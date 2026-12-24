"""Provision tenants as Launchpad departments (tenant = department), idempotently.

    python -m launchpad_mcp.provision tenants.csv            # dry run: what would change
    python -m launchpad_mcp.provision tenants.csv --apply    # create + write tenants.json

CSV: ``tenant_id,tenant_name`` (other columns are ignored). For each tenant it ensures
department ``<prefix><tenant_id>`` and one default project ``<prefix><tenant_id>-main``
bound to the workspace, then writes the tenant map the MCP server reads. Existing
departments and projects are left untouched (names included). Run as root (reads console
administrator credentials from /etc/launchpad-auth.env).
"""

import argparse
import csv
import os
import re
import sys
from pathlib import Path

from launchpad_mcp.sync import Admin, env_file
from launchpad_mcp.tenants import write_tenants

ID = re.compile(r"^[A-Za-z0-9._-]{1,32}$")


def _valid_id(value: str) -> bool:
    return bool(ID.match(value)) and value not in (".", "..") and ".." not in value


def tenants_from_csv(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    with path.open(encoding="utf-8-sig", newline="") as fh:
        for row in csv.DictReader(fh):
            tid = (row.get("tenant_id") or "").strip()
            name = (row.get("tenant_name") or tid).strip()[:64]
            if not _valid_id(tid):
                raise ValueError(f"invalid tenant_id {tid!r}")
            if out.get(tid, name) != name:
                raise ValueError(f"tenant {tid} has conflicting names")
            out[tid] = name
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="Provision tenants as Launchpad departments.")
    ap.add_argument("csv", type=Path)
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--prefix", default="t-")
    ap.add_argument("--workspace", default="default")
    ap.add_argument("--out", type=Path, default=Path("/etc/launchpad-mcp/tenants.json"))
    a = ap.parse_args()
    tenants = tenants_from_csv(a.csv)
    auth = env_file(os.environ.get("LAUNCHPAD_AUTH_ENV", "/etc/launchpad-auth.env"))
    admin = Admin(
        os.environ.get("LAUNCHPAD_MCP_BACKEND_URL", "http://127.0.0.1:8000"),
        auth["LAUNCHPAD_AUTH_USERNAME"],
        auth["LAUNCHPAD_AUTH_PASSWORD"],
    )
    depts = {d["id"] for d in admin.get("/api/departments").get("departments") or []}
    projects = {p["id"] for p in admin.get("/api/projects").get("projects") or []}
    plan, mapping = [], {}
    for tid, name in sorted(
        tenants.items(), key=lambda kv: (0, int(kv[0])) if kv[0].isdigit() else (1, kv[0])
    ):
        dept, proj = f"{a.prefix}{tid}", f"{a.prefix}{tid}-main"
        if dept not in depts:
            plan.append(
                (
                    "POST",
                    "/api/departments",
                    {"id": dept, "name": name, "description": f"tenant {tid}"},
                )
            )
        if proj not in projects:
            plan.append(
                (
                    "POST",
                    "/api/projects",
                    {
                        "id": proj,
                        "name": f"{name}"[:64],
                        "department_id": dept,
                        "workspaces": [a.workspace],
                        "description": f"tenant {tid} default project",
                    },
                )
            )
        mapping[tid] = {
            "name": name,
            "department_id": dept,
            "workspace": a.workspace,
            "default_project": proj,
        }
    print(f"{len(tenants)} tenant(s); {len(plan)} change(s) to make")
    for method, path, body in plan:
        print(f"  {method} {path} {body['id']}")
    if not a.apply:
        print("dry run - re-run with --apply")
        return 0
    for method, path, body in plan:
        admin.send(method, path, body)
    write_tenants(mapping, a.out)
    print(f"applied; {len(mapping)} tenant(s) -> {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
