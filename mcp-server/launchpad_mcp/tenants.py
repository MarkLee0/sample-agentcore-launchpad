"""Import the tenant mapping (tenant_id -> department_id) into tenants.json.

    python -m launchpad_mcp.tenants tenants.csv [--out /etc/launchpad-mcp/tenants.json]

CSV header: ``tenant_id,tenant_name,department_id[,workspace][,default_project]``.
The file is replaced atomically; the MCP server picks it up on the next request without
a restart. Identifiers are validated here; department existence is verified in Launchpad.
"""

import argparse
import csv
import json
import os
import re
import sys
import tempfile
from pathlib import Path

ID = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def _valid_id(value: str) -> bool:
    return bool(ID.match(value)) and value not in (".", "..") and ".." not in value


def load(path: Path) -> dict[str, dict]:
    out: dict[str, dict] = {}
    with path.open(encoding="utf-8-sig", newline="") as fh:
        for n, row in enumerate(csv.DictReader(fh), start=2):
            tid = (row.get("tenant_id") or "").strip()
            dept = (row.get("department_id") or "").strip()
            if not _valid_id(tid) or not _valid_id(dept):
                raise ValueError(f"line {n}: tenant_id / department_id invalid")
            if tid in out:
                raise ValueError(f"line {n}: duplicate tenant_id {tid}")
            workspace = (row.get("workspace") or "default").strip() or "default"
            if not _valid_id(workspace):
                raise ValueError(f"line {n}: workspace invalid")
            entry = {
                "name": (row.get("tenant_name") or tid).strip(),
                "department_id": dept,
                "workspace": workspace,
            }
            default_project = (row.get("default_project") or "").strip()
            if default_project:
                if not _valid_id(default_project):
                    raise ValueError(f"line {n}: default_project invalid")
                entry["default_project"] = default_project
            out[tid] = entry
    return out


def write_tenants(mapping: dict[str, dict], dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=dest.parent, prefix=".tenants-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(mapping, fh, ensure_ascii=False, indent=1)
        os.chmod(tmp, 0o640)
        try:
            import grp

            os.chown(tmp, 0, grp.getgrnam("launchpad-mcp").gr_gid)
        except (ImportError, KeyError, PermissionError):
            pass
        os.replace(tmp, dest)
    except Exception:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def main() -> int:
    ap = argparse.ArgumentParser(description="Import tenant -> department CSV into tenants.json.")
    ap.add_argument("csv", type=Path)
    ap.add_argument("--out", type=Path, default=Path("/etc/launchpad-mcp/tenants.json"))
    a = ap.parse_args()
    tenants = load(a.csv)
    write_tenants(tenants, a.out)
    print(f"{len(tenants)} tenant(s) -> {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
