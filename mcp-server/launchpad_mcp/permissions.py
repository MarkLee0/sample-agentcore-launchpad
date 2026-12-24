"""Console permission mapping from the backend's route-policy role string.

In assertion mode, the backend itself authorizes the end user and strips all
``NEVER_GRANTED`` keys. The MCP server also checks the end user's effective project keys
before forwarding a call, which provides immediate, readable refusals in both assertion
mode and legacy service-account mode.
"""

MEMBER = "member"

# Decisions a human makes in the console; never granted via MCP.
NEVER_GRANTED = frozenset({
    "criteria.sign", "release.sign", "waiver.approve", "golden.admit", "judge.calibrate",
    "promotion.approve", "mcp.approve", "agents.delete", "identity.manage",
})

# Exact permission keys required by the catalog's routes (enforced by tests/test_contract.py).
SERVICE_ACCOUNT_KEYS = frozenset({
    "project.use", "project.write", "agents.deploy", "agents.import", "agents.convert",
    "eval.run", "criteria.manage", "promotion.request", "memory.manage",
})


def required(role: str) -> str | None:
    """Return the permission key a route needs, MEMBER for any member, or None if forbidden."""
    if role == MEMBER:
        return MEMBER
    for prefix in ("perm:", "pperm:"):
        if role.startswith(prefix):
            return role[len(prefix):]
    if role == "infra":
        # Single-project workspaces require project.write; multi-project requires admin.
        return "project.write"
    return None


def allowed(role: str, keys: frozenset[str]) -> bool:
    need = required(role)
    return need is not None and (need == MEMBER or need in keys)
