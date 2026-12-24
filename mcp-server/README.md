# Launchpad Companion MCP Server

Standalone Python process exposing two Streamable HTTP MCP endpoints over the AgentCore
Launchpad console `/api`:

| Entry | Server name | Scope |
|---|---|---|
| `/mcp/platform` | `launchpad-platform` | Everyday platform operations: agents, chat, knowledge bases, registry, memory, observability, budgets, and user issues |
| `/mcp/adlc` | `launchpad-adlc` | Agent-DLC workflow: Stage 1 fishbone diagnosis -> criteria & golden set -> candidate -> evaluation -> calibration -> release gate -> release -> continuous watch, tracked per `agent_id` |
| `/mcp` | alias of `/mcp/adlc` | Kept for backward compatibility |

## Authentication & Per-User Assertions

1. **Gateway authentication (inbound to MCP server)**:
   - `Authorization: Bearer <token>` authenticates the calling MCP gateway or host
     (`LAUNCHPAD_MCP_TOKENS`, comma-separated for zero-downtime rotation, each >= 32 chars).
   - Lifecycle/discovery methods (`initialize`, `ping`, `tools/list`, and `notifications/*`)
     require only the bearer token so gateways can discover and cache tool schemas.
   - `tools/call` requests must also include the end-user identity header
     (default `X-User-Id`, configurable via `LAUNCHPAD_MCP_USER_HEADER`) and optional
     email header (default `X-User-Email`, `LAUNCHPAD_MCP_EMAIL_HEADER`).

2. **User assertions (outbound from MCP server to Launchpad backend — recommended)**:
   - Configure `LAUNCHPAD_MCP_ASSERTION_KEY_FILE` (Ed25519 private key PEM),
     `LAUNCHPAD_MCP_ASSERTION_KID`, and `LAUNCHPAD_MCP_IDP_ID`.
   - Configure the matching public key on the Launchpad backend via
     `LAUNCHPAD_MCP_ASSERTION_KEYS={"<kid>":"<base64url-raw-ed25519-pub>"}` and
     `LAUNCHPAD_MCP_ASSERTION_IDPS=["<sso-provider-id>"]` (see backend `services/mcp_assertion.py`).
   - On every backend request, the MCP server signs a short-lived (60 s, single-use `jti`)
     `X-Launchpad-Assertion` JWT naming the end user. The backend resolves the user's SSO
     account directly, authorizes and audits as that person, blocks administrator/steward
     accounts, and strips all human-decision permissions (`criteria.sign`, `release.sign`,
     `waiver.approve`, `golden.admit`, `judge.calibrate`, `promotion.approve`,
     `mcp.approve`, `agents.delete`, `identity.manage`).
   - On the reverse proxy (nginx), strip `X-Launchpad-Assertion` on public `/api` traffic
     so external clients cannot forge assertions (automated by `deploy/assertion-setup.sh`).
   - A legacy fallback mode using a console service account + synced `directory.json` is
     retained only for rollback when `LAUNCHPAD_MCP_ASSERTION_KEY_FILE` is unset.

## Optional Tenant / Department Mapping & Sync

Multi-tenant department isolation is **optional**:

- **Unconfigured (`LAUNCHPAD_MCP_TENANTS_FILE` unset)**: `X-Tenant-Id` is not required;
  each user sees all active projects they belong to in `LAUNCHPAD_MCP_DEFAULT_WORKSPACE`
  (default `"default"`).
- **Configured (`LAUNCHPAD_MCP_TENANTS_FILE=/etc/launchpad-mcp/tenants.json`)**: callers
  must pass the tenant header (default `X-Tenant-Id`, configurable via
  `LAUNCHPAD_MCP_TENANT_HEADER`). Each tenant maps to a Launchpad `department_id` (and
  optional `workspace` and `default_project`); unknown tenants receive `403`, and callers
  can only access active projects in their tenant's department.

Helper CLIs (run as root on the host when using tenant isolation):

```bash
# Import an existing tenant -> department CSV
sudo .venv/bin/python -m launchpad_mcp.tenants tenants.csv --out /etc/launchpad-mcp/tenants.json

# Or idempotently provision departments + default projects in Launchpad and write tenants.json
sudo .venv/bin/python -m launchpad_mcp.provision tenants.csv           # dry run
sudo .venv/bin/python -m launchpad_mcp.provision tenants.csv --apply   # apply

# Reconcile optional memberships.csv (user_sub,tenant_id) and refresh directory.json
sudo systemctl start launchpad-mcp-sync
```

`tenants.csv` format for `launchpad_mcp.tenants`:
`tenant_id,tenant_name,department_id[,workspace][,default_project]`.

## Contract Guarantees (`tests/test_contract.py`)

- Every declared op in `launchpad_mcp/catalog.py` exists in `data/route_policy.json`,
  and `test_snapshot_is_fresh` verifies the snapshot matches `../backend` with no
  working-tree side effects.
- Every op is classified as `platform` or `adlc` in the in-repo `route-classes.md` /
  `data/route_classes.json` (never `console`, `excluded`, or administrator-only), and
  `/action` routes allow only their explicitly opened actions.
- Human-decision routes never execute via MCP; tools return console deep links instead,
  and `run_release_gate` returns the release sign-off link only when the verdict is `PASS`.

## Runtime State

Under `/var/lib/launchpad-mcp/` (or `LAUNCHPAD_MCP_STATE_DIR`):
- `audit.jsonl`: one JSON line per tool call or HTTP refusal (caller token id, user,
  optional tenant/department, project, resolved Launchpad user, tool, redacted arguments,
  backend calls, outcome, duration).
- `store.db`: SQLite store holding versioned Agent-DLC Stage 1 fishbone diagnoses and
  agent/job -> project lookup hints.
- `directory.json`: SSO directory snapshot written by `launchpad_mcp.sync` (used only in
  legacy service-account fallback mode).

## Development, Snapshots & Deployment

```bash
# Run lint and offline unit + contract tests
cd mcp-server
uv sync --frozen
uv run --frozen ruff check .
uv run --frozen pytest -q

# Regenerate route_classes.json from in-repo route-classes.md (or verify with --check)
uv run --frozen python scripts/extract_route_classes.py --check

# Regenerate backend snapshots (run on Linux with backend's uv environment)
uv run --directory ../backend python ../mcp-server/scripts/gen_route_policy.py
uv run --directory ../backend python ../mcp-server/scripts/gen_openapi.py

# Host installation (idempotent systemd + nginx setup, then enable Ed25519 assertions)
sudo bash mcp-server/deploy/install.sh https://<console-url> [<sso-provider-id>]
sudo bash mcp-server/deploy/assertion-setup.sh <sso-provider-id>
```

To add a tool, declare it in `launchpad_mcp/catalog.py` (and classify any newly opened
route in `route-classes.md`, then re-run `scripts/extract_route_classes.py` and
`scripts/gen_openapi.py`). `tests/test_contract.py` fails immediately if a route is
unknown, console-only, or requires an unauthorized permission.
