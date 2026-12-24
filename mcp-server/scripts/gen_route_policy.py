"""Snapshot the backend's route policy into ``launchpad_mcp/data/route_policy.json``.

Run with the BACKEND's environment (it imports ``app.core.route_policy`` and
``app.core.billing_policy``):

    uv run --directory ../backend python ../mcp-server/scripts/gen_route_policy.py

The MCP server uses the snapshot at runtime to enforce, per call, the console
permission required for each route. ``tests/test_contract.py`` regenerates it into a
temp path and fails when the committed copy is stale.
"""

import argparse
import json
import pathlib
import sys

from app.core import billing_policy, route_policy

DEFAULT_DEST = pathlib.Path(__file__).resolve().parents[1] / "launchpad_mcp/data/route_policy.json"


def build_snapshot() -> dict:
    routes = {}
    for (method, path), role in sorted(route_policy.ROUTE_POLICY.items()):
        key = (method, path)
        scope = (
            "hub"
            if key in route_policy.WORKSPACE_EXEMPT
            else "workspace"
            if key in route_policy.PROJECT_EXEMPT
            else "project"
        )
        bill = billing_policy.BILLING.get(key)
        billing = (
            f"billable:{bill.source}"
            if isinstance(bill, billing_policy.Billable)
            else "free"
            if bill is not None
            else "-"
        )
        routes[f"{method} {path}"] = {"role": role, "scope": scope, "billing": billing}
    return {"routes": routes}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Snapshot backend route policy.")
    ap.add_argument("--out", type=pathlib.Path, default=DEFAULT_DEST)
    args = ap.parse_args(argv)
    payload = build_snapshot()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(payload, indent=1, sort_keys=True) + "\n", "utf-8")
    print(args.out, len(payload["routes"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
