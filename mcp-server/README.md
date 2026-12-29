# Launchpad Companion MCP Server

Standalone Python process exposing two Streamable HTTP MCP endpoints over the AgentCore
Launchpad console `/api`:

| Entry | Server name | Scope |
|---|---|---|
| `/mcp/platform` | `launchpad-platform` | Everyday platform operations: agents, chat, knowledge bases, registry, memory, observability, budgets, and user issues |
| `/mcp/adlc` | `launchpad-adlc` | Agent-DLC workflow: Stage 1 fishbone diagnosis -> criteria & golden set -> candidate -> evaluation -> calibration -> release gate -> release -> continuous watch, tracked per `agent_id` |
| `/mcp` | alias of `/mcp/adlc` | Kept for backward compatibility |

Deployment, the identity model, CloudFront settings and client setup (AWS Quick, Kiro):
[docs/mcp.md](../docs/mcp.md) ([中文](../docs/mcp.zh-CN.md)).

## How clients connect

- **Quick, Kiro IDE and other OAuth-capable MCP clients**: enter only the MCP URL
  (for example `https://launchpad.example.com/mcp/platform`). The client discovers the
  authorization server, registers itself, and opens a browser where the person approves
  the client and signs in to the Launchpad console as usual.
- **Kiro Web, CI and scripts**: open `https://<host>/mcp/tokens`, sign in through the
  console, create a personal access token (PAT, at most 90 days), and send it as
  `Authorization: Bearer <pat>`.

Administrator and steward accounts can never be used through MCP; they get a clear
"use a role account" message at sign-in.

## Endpoints

| Path | Purpose |
|---|---|
| `/mcp/platform`, `/mcp/adlc`, `/mcp` | MCP (every request, including `initialize` and `tools/list`, needs a bearer token) |
| `/.well-known/oauth-protected-resource` (+ `/mcp/platform`, `/mcp/adlc`, `/mcp`) | RFC 9728 protected-resource metadata |
| `/.well-known/oauth-authorization-server` | RFC 8414 authorization-server metadata |
| `/mcp/oauth/register` | RFC 7591 dynamic client registration (public `none` and confidential `client_secret_post` clients; redirect URIs must be https or loopback http) |
| `/mcp/oauth/authorize` | Authorization endpoint: PKCE `S256` required; shows a consent page, then hands off to the console |
| `/mcp/oauth/callback` | Return from the console hand-off; exchanges the console's `lp_code`, then redirects to the client with its code |
| `/mcp/oauth/token` | `authorization_code` (with PKCE verifier) and `refresh_token` grants |
| `/mcp/oauth/revoke` | RFC 7009 token revocation |
| `/mcp/tokens` | PAT page: list, create (shown once), revoke |
| `/healthz` | Liveness |

A request to an MCP entry without a valid token gets `401` with
`WWW-Authenticate: Bearer resource_metadata="<base>/.well-known/oauth-protected-resource<path>"`
(plus `error="invalid_token"` when a token was sent but is unknown, expired, revoked or
for another resource).

## Sign-in hand-off with the console

People sign in at the console only; this server never sees a password.

1. `/mcp/oauth/authorize` (or `/mcp/tokens`) stores a pending sign-in, sets a browser
   cookie bound to it, and (after the person approves the client) redirects the browser
   to `<console>/api/auth/mcp-authorize?request_id=<rid>&redirect_uri=<base>/mcp/oauth/callback`.
2. The console signs the person in if needed, refuses administrator and steward
   accounts, and redirects back with a one-time `lp_code` (60 s).
3. `/mcp/oauth/callback` checks the browser cookie and the pending sign-in, then calls
   `POST <backend>/api/auth/mcp-authorize/exchange` with a signed exchange JWT (no
   cookie). The console answers with the person's `uid`, `username`, `role`, `email`,
   `account_source`, and SSO link (`external_idp_id`, `external_subject`).

The backend must list `<base>/mcp/oauth/callback` in
`LAUNCHPAD_MCP_AUTHORIZE_REDIRECT_URIS` (`deploy/assertion-setup.sh` writes it).

## Outbound: per-user assertions

On every backend request the server signs a short-lived (60 s, single-use `jti`)
`X-Launchpad-Assertion` JWT naming the person: `uid` for a local console account, or
`idp` + `sub` for an SSO account. The backend resolves the account, authorizes and
audits as that person, refuses administrator/steward accounts, and strips every
human-decision permission (`criteria.sign`, `release.sign`, `waiver.approve`,
`golden.admit`, `judge.calibrate`, `promotion.approve`, `mcp.approve`, `agents.delete`,
`identity.manage`). The person's projects are read live from `GET /api/me/access` on
each tool call, so an account disabled or promoted after sign-in stops working at once.

Configure the matching public key on the backend with
`LAUNCHPAD_MCP_ASSERTION_KEYS={"<kid>":"<base64url-raw-ed25519-pub>"}`, and list SSO
providers whose people may be named in `LAUNCHPAD_MCP_ASSERTION_IDPS`. On the reverse
proxy, strip `X-Launchpad-Assertion` from public `/api` traffic so external clients
cannot forge assertions (`deploy/assertion-setup.sh` does all of this; it adds
`proxy_set_header X-Launchpad-Assertion "";` to every nginx location that serves `/api`,
using `deploy/nginx-assertion-strip.awk`).

## Security model

- Tokens (access, refresh, PAT), authorization codes, client secrets and page cookies
  are opaque random values; `store.db` keeps only their sha256.
- Access tokens last 1 h, refresh tokens 30 d, PATs at most 90 d. Refresh tokens rotate:
  the used one is revoked, and presenting a revoked one revokes its whole family
  (including live access tokens). A second use of an authorization code does the same.
- Every token is bound to this server's base URL (`LAUNCHPAD_MCP_PUBLIC_URL`) and to the
  RFC 8707 `resource` the client asked for: a token for `/mcp/platform` does not work on
  `/mcp/adlc`; the base URL works on every entry.
- An OAuth sign-in needs the person's explicit approval of the named client on a
  consent page (frame-busting headers), and completes only in the browser that started
  it, so a crafted link cannot hand a token to a client the person never saw.
- PAT page forms carry a CSRF token; its session cookie is scoped to `/mcp/tokens`.
- Dynamic client registration is open (clients register without credentials) but bounded:
  each client IP may register `LAUNCHPAD_MCP_DCR_RATE` times per window (`429` with
  `Retry-After` beyond that), and at `LAUNCHPAD_MCP_DCR_MAX_CLIENTS` clients the server
  first deletes clients older than `LAUNCHPAD_MCP_DCR_PRUNE_DAYS` that no live token,
  unused authorization code or pending sign-in refers to, then answers `503
  temporarily_unavailable` if still full. The client IP is the first `X-Forwarded-For`
  hop only when the request comes from loopback (nginx on the host), else the peer
  address. The limit lives in process memory and resets on restart.
- No shared secret, service account or administrator credential exists on this host.

## Configuration (environment)

| Variable | Default | Meaning |
|---|---|---|
| `LAUNCHPAD_MCP_PUBLIC_URL` | required | This server's base URL (`https://host[:port]`, no path; http only on loopback) |
| `LAUNCHPAD_MCP_CONSOLE_URL` | required | Console as the browser sees it |
| `LAUNCHPAD_MCP_BACKEND_URL` | `http://127.0.0.1:8000` | Console API, server to server |
| `LAUNCHPAD_MCP_ASSERTION_KEY_FILE` | required | Ed25519 private key (PEM) |
| `LAUNCHPAD_MCP_ASSERTION_KID` | required | Key id the backend knows the public key by |
| `LAUNCHPAD_MCP_DEFAULT_WORKSPACE` | `default` | Workspace every call is made in; also the partition of the server's own state |
| `LAUNCHPAD_MCP_ACCESS_TOKEN_TTL` | `3600` | Seconds |
| `LAUNCHPAD_MCP_REFRESH_TOKEN_TTL` | `2592000` | Seconds (30 d) |
| `LAUNCHPAD_MCP_AUTH_CODE_TTL` | `60` | Seconds |
| `LAUNCHPAD_MCP_LOGIN_TTL` | `600` | Seconds a pending sign-in waits for the console |
| `LAUNCHPAD_MCP_PAT_MAX_DAYS` | `90` | Longest PAT lifetime (at most 90) |
| `LAUNCHPAD_MCP_DCR_RATE` | `10/600` | Client registrations allowed per client IP, as `count/seconds` (sliding window) |
| `LAUNCHPAD_MCP_DCR_MAX_CLIENTS` | `5000` | Most registered OAuth clients `store.db` holds |
| `LAUNCHPAD_MCP_DCR_PRUNE_DAYS` | `30` | Age after which an unused client may be pruned to make room |
| `LAUNCHPAD_MCP_STATE_DIR` | `/var/lib/launchpad-mcp` | Holds `audit.jsonl` and `store.db` |
| `LAUNCHPAD_MCP_AUDIT_FILE`, `LAUNCHPAD_MCP_STORE_FILE` | under the state dir | Override either file |
| `LAUNCHPAD_MCP_HOST`, `LAUNCHPAD_MCP_PORT` | `127.0.0.1`, `8100` | Listen address (loopback behind nginx) |
| `LAUNCHPAD_MCP_ALLOWED_HOSTS` | empty | Comma-separated `Host` values for DNS-rebinding protection |
| `LAUNCHPAD_MCP_MAX_UPLOAD_BYTES` | `10485760` | Largest upload |

## Contract Guarantees (`tests/test_contract.py`)

- Every declared op in `launchpad_mcp/catalog.py` exists in `data/route_policy.json`,
  and `test_snapshot_is_fresh` verifies the snapshot matches `../backend` with no
  working-tree side effects.
- Every op is classified as `platform` or `adlc` in the in-repo `route-classes.md` /
  `data/route_classes.json` (never `console`, `excluded`, or administrator-only), and
  `/action` routes allow only their explicitly opened actions.
- Every tool's `inputSchema` is a valid JSON Schema Draft 7 document.
- Human-decision routes never execute via MCP; tools return console deep links instead,
  and `run_release_gate` returns the release sign-off link only when the verdict is `PASS`.

## Runtime State

Under `/var/lib/launchpad-mcp/` (or `LAUNCHPAD_MCP_STATE_DIR`):
- `audit.jsonl`: one JSON line per tool call (token id and kind, OAuth client, console
  uid and username, workspace, project, tool, redacted arguments, backend calls,
  outcome, duration), per refused request, per sign-in / token event, and per refused
  (`oauth.register_refused`) or pruned (`oauth.clients_pruned`) client registration.
  Never a token or code value.
- `store.db`: SQLite store holding versioned Agent-DLC Stage 1 fishbone diagnoses,
  agent/job -> project lookup hints (both per workspace), OAuth clients, pending
  sign-ins, and token hashes.

## Development, Snapshots & Deployment

```bash
# Run lint and offline unit + contract tests (the console is faked; no AWS)
cd mcp-server
uv sync --frozen
uv run --frozen ruff check .
uv run --frozen pytest -q

# Regenerate route_classes.json from in-repo route-classes.md (or verify with --check)
uv run --frozen python scripts/extract_route_classes.py --check

# Regenerate backend snapshots (run on Linux with backend's uv environment)
uv run --directory ../backend python ../mcp-server/scripts/gen_route_policy.py
uv run --directory ../backend python ../mcp-server/scripts/gen_openapi.py

# Host installation (idempotent systemd + nginx setup), then the signing key
sudo bash mcp-server/deploy/install.sh https://<mcp-host> https://<console-url>
sudo bash mcp-server/deploy/assertion-setup.sh [<sso-provider-id> ...]
# Check routing, metadata and the assertion strip through the public origin (no credentials)
bash mcp-server/deploy/verify.sh https://<mcp-host>
```

To add a tool, declare it in `launchpad_mcp/catalog.py` (and classify any newly opened
route in `route-classes.md`, then re-run `scripts/extract_route_classes.py` and
`scripts/gen_openapi.py`). `tests/test_contract.py` fails immediately if a route is
unknown, console-only, or requires an unauthorized permission.
