# Launchpad MCP server

[中文](mcp.zh-CN.md)

## What it is

`mcp-server/` is a standalone Python process that exposes the Launchpad console API as
two remote [Model Context Protocol](https://modelcontextprotocol.io/) servers over
Streamable HTTP (`mcp-server/launchpad_mcp/server.py`):

| Entry | Server name | Scope |
|---|---|---|
| `/mcp/platform` | `launchpad-platform` | Everyday platform operations: agents, chat, knowledge bases, registry, memory, observability, budgets, user issues |
| `/mcp/adlc` | `launchpad-adlc` | The Agent-DLC workflow, from the Stage 1 fishbone diagnosis to release and watch, tracked per `agent_id` |
| `/mcp` | alias of `/mcp/adlc` | Kept for backward compatibility |

The two entries list 70 tools between them (`tests/test_oauth.py::test_tools_list_is_70_over_both_entries_with_a_base_token`).

Every caller is a person with a console account. A person signs in once through the
console (OAuth 2.1 with PKCE, for clients that support it) or creates a personal access
token (PAT) for clients that only send a header. The server then calls the console API
**as that person**, with that person's projects and permissions, minus the decisions a
person must make in the console. No shared secret, service account or administrator
credential exists on the host (`mcp-server/README.md`, "Security model").

The tool catalogue, the route classes and the configuration reference are in
[mcp-server/README.md](../mcp-server/README.md). The console side of the hand-off
(`/api/auth/mcp-authorize`, `X-Launchpad-Assertion`) is in
[api.md → Console Accounts API](api.md#console-accounts-api).

## Architecture

```mermaid
flowchart LR
  subgraph Clients
    Q[AWS Quick]
    K[Kiro IDE / CLI]
    W[Kiro Web, CI, scripts]
    B[Person's browser]
  end
  CF[CloudFront<br/>TLS, origin key header]
  subgraph Host[Launchpad host]
    N[nginx :80]
    M[launchpad-mcp<br/>127.0.0.1:8100<br/>store.db, audit.jsonl]
    BE[launchpad-backend<br/>127.0.0.1:8000]
    FE[console frontend]
  end
  Q -- OAuth bearer --> CF
  K -- OAuth bearer --> CF
  W -- PAT bearer --> CF
  B -- consent, console sign-in, PAT page --> CF
  CF --> N
  N -- "/mcp*, /.well-known/oauth-*" --> M
  N -- "/api/*, /v1/* (X-Launchpad-Assertion cleared)" --> BE
  N -- "/" --> FE
  M -- "X-Launchpad-Assertion per call, sign-in exchange" --> BE
```

- nginx routes by prefix. `location /mcp` and `location /.well-known/oauth-` go to the
  MCP server; the console's `location ~ ^/(api|v1)/` goes to the backend. The regex
  location matches neither MCP prefix, so `/api/*` is unchanged.
- The MCP server reaches the backend on loopback only
  (`LAUNCHPAD_MCP_BACKEND_URL`, default `http://127.0.0.1:8000`). Its systemd unit allows
  `localhost` and denies every other address (`deploy/launchpad-mcp.service.in`), so it
  cannot reach the instance metadata endpoint.
- The MCP server never forwards a client's headers to the backend: it builds each
  backend request's headers itself (`launchpad_mcp/backend.py`, `request()`).

### The nginx configuration the scripts produce

`deploy/install.sh` adds the two MCP locations after `client_max_body_size 64m;`, and
`deploy/assertion-setup.sh` adds the strip line to every location that serves `/api`.
On a site laid out like the workshop template
(`docs/workshop3/static/infrastructure/workshop-ec2.yaml`) the result is:

```nginx
server {
  listen 80 default_server;
  if ($http_x_launchpad_origin_key != "<origin key>") { return 403; }
  client_max_body_size 64m;
  location /.well-known/oauth- {
    proxy_pass http://127.0.0.1:8100;
    proxy_http_version 1.1;
    proxy_buffering off;
    proxy_read_timeout 300s;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto https;
    proxy_set_header X-Forwarded-For $remote_addr;
  }
  location /mcp {
    proxy_pass http://127.0.0.1:8100;
    proxy_http_version 1.1;
    proxy_buffering off;
    proxy_read_timeout 300s;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto https;
    proxy_set_header X-Forwarded-For $remote_addr;
  }
  location ~ ^/(api|v1)/ {
    proxy_set_header X-Launchpad-Assertion "";
    proxy_pass http://127.0.0.1:8000;
    proxy_http_version 1.1;
    proxy_buffering off;
    proxy_read_timeout 3600s;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto https;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
  }
  location / {
    root /home/ubuntu/agentcore_launchpad/frontend/dist;
    try_files $uri /index.html;
  }
}
```

| Request path | nginx location | Reaches |
|---|---|---|
| `/mcp`, `/mcp/platform`, `/mcp/adlc` | `/mcp` | MCP server (MCP entries) |
| `/mcp/oauth/register`, `/authorize`, `/callback`, `/token`, `/revoke` | `/mcp` | MCP server (OAuth) |
| `/mcp/tokens` | `/mcp` | MCP server (PAT page) |
| `/.well-known/oauth-authorization-server` | `/.well-known/oauth-` | MCP server (RFC 8414 metadata) |
| `/.well-known/oauth-protected-resource[/mcp/platform\|/mcp/adlc\|/mcp]` | `/.well-known/oauth-` | MCP server (RFC 9728 metadata) |
| `/api/*`, `/v1/*` | `~ ^/(api\|v1)/` | backend, `X-Launchpad-Assertion` cleared |
| anything else | `/` | console frontend files |

> [!NOTE]
> nginx's `proxy_set_header` is inherited from the server level only by a location that
> sets no `proxy_set_header` of its own, and every proxying location here sets some. So
> the strip line has to be inside each location, which is what
> `deploy/nginx-assertion-strip.awk` checks and adds.

## Identity at each hop

| Hop | Caller | Credential | Checked by | Failure |
|---|---|---|---|---|
| Client → MCP entry (`/mcp/platform`, `/mcp/adlc`, `/mcp`) | An MCP client acting for one person | `Authorization: Bearer <token>`: an OAuth access token (1 h) or a PAT (at most 90 days); opaque, only its sha256 is stored | `launchpad_mcp/identity.py` `authenticate()`: known, not revoked, not expired, issued for this public URL and for this entry's resource | `401` with `WWW-Authenticate: Bearer resource_metadata="<origin>/.well-known/oauth-protected-resource<entry>"`, plus `error="invalid_token"` when a token was sent. Codes: `auth.missing_token`, `auth.bad_token`, `auth.revoked_token`, `auth.expired_token`, `auth.wrong_audience` |
| Browser → MCP sign-in (`/mcp/oauth/authorize`, `/mcp/oauth/callback`) | The person | The `lp_mcp_flow` cookie (`Path=/mcp/oauth`, HttpOnly, SameSite=Lax) bound to one pending sign-in | `launchpad_mcp/oauth.py`: registered client and redirect URI, PKCE `S256`, consent click, same browser at the callback | A `400` page, or a redirect to the client with `error=access_denied` / `invalid_request` / `invalid_target` |
| Browser → PAT page (`/mcp/tokens`) | The person | The `lp_mcp_page` cookie (`Path=/mcp/tokens`) and a CSRF token in each form | `launchpad_mcp/oauth.py` | Redirect to the console sign-in; `403` without the CSRF token |
| Browser → console (`/api/auth/mcp-authorize`) | The person | The console session cookie (password or SSO sign-in) | Backend `routers/auth.py` `mcp_authorize_start()`: `request_id` format, exact `redirect_uri` match, role | `302` to `/login?next=…` when signed out; `400 auth.mcp_authorize_invalid`; `403 auth.mcp_privileged` for `admin` / `steward`; `404` when the hand-off is off |
| MCP server → console exchange (`POST /api/auth/mcp-authorize/exchange`) | The MCP server | An EdDSA JWT (`typ: launchpad-mcp-exchange+jwt`, 60 s) carrying the one-time `lp_code`; no cookie | Backend `services/mcp_assertion.py` `verify_exchange()` and the `lp_code` store (`services/mcp_authorize.py`) | `400 auth.mcp_exchange_invalid` (the code is burned on the first attempt); `403 auth.mcp_privileged` |
| MCP server → console API (every tool call) | The MCP server, naming the person | `X-Launchpad-Assertion`: an EdDSA JWT (`typ: launchpad-mcp+jwt`, at most 60 s, single-use `jti`) naming `uid` (local account) or `idp` + `sub` (SSO account) | Backend `services/mcp_assertion.py` `verify()`, `routers/auth.py` `_assertion_identity()`, `core/route_policy.py` | `401 auth.required` (bad, replayed or forged assertion, unknown or disabled account, `admin` / `steward`); `403 auth.mcp_console_only` on a console-only route |
| Internet → `/api/*` with an `X-Launchpad-Assertion` | Anyone | The header they sent | nginx clears it before the backend sees it | The request is treated as having no assertion (`401 auth.required` without a session) |

## Sign-in sequence

The MCP client needs only the URL. Everything below is discovered from the server.

```mermaid
sequenceDiagram
  autonumber
  participant C as MCP client
  participant B as Person's browser
  participant M as MCP server
  participant L as Console (backend + login page)
  C->>M: POST /mcp/platform (no token)
  M-->>C: 401 WWW-Authenticate: Bearer resource_metadata=...
  C->>M: GET /.well-known/oauth-protected-resource/mcp/platform
  C->>M: GET /.well-known/oauth-authorization-server
  C->>M: POST /mcp/oauth/register (DCR, RFC 7591)
  M-->>C: client_id
  C->>B: open /mcp/oauth/authorize (PKCE S256, resource, state)
  B->>M: GET /mcp/oauth/authorize
  M-->>B: consent page (client name, redirect host) + lp_mcp_flow cookie
  B->>M: POST /mcp/oauth/authorize (approve)
  M-->>B: redirect to /api/auth/mcp-authorize?request_id&redirect_uri
  B->>L: GET /api/auth/mcp-authorize
  L-->>B: 302 /login?next=... (when signed out)
  B->>L: console sign-in (password or SSO), then the same URL again
  L-->>B: 302 <origin>/mcp/oauth/callback?lp_code&request_id
  B->>M: GET /mcp/oauth/callback (with lp_mcp_flow cookie)
  M->>L: POST /api/auth/mcp-authorize/exchange (signed exchange JWT)
  L-->>M: uid, username, role, email, SSO link
  M-->>B: redirect to the client's redirect_uri?code&state
  B->>C: authorization code
  C->>M: POST /mcp/oauth/token (code + code_verifier)
  M-->>C: access token (1 h) + refresh token (30 d, rotating)
  C->>M: POST /mcp/platform (Bearer)
  M->>L: /api/... with X-Launchpad-Assertion (per backend call)
```

Details: the `lp_code` lives 60 s and is single-use; a pending sign-in waits 600 s
(`LAUNCHPAD_MCP_LOGIN_TTL`); a refresh token rotates on use, and presenting a used one
revokes its whole family (`mcp-server/README.md`, "Security model"). An `admin` or
`steward` account is refused at the console step and again at the callback, with a
"use a role (member) account" message.

## Install and upgrade

Prerequisites: the console runs in prod mode under systemd behind nginx
([agent-runbook-prod.md §3](agent-runbook-prod.md#3-shape-b--systemd-reference-the-us-east-1-box)),
and the public origin is HTTPS. The scripts work on the checkout they sit in, at any path
(the reference host: `/home/ubuntu/agentcore_launchpad`); `sudo LAUNCHPAD_APP=<path> bash ...`
overrides it. They run the uv on `PATH`, else `/usr/local/bin/uv`, else
`/home/ubuntu/.local/bin/uv`, and stop with a message when none exists.

```bash
cd /home/ubuntu/agentcore_launchpad   # the reference host's checkout
# 1. dependencies, system user, /etc/launchpad-mcp.env, systemd unit, nginx locations
sudo bash mcp-server/deploy/install.sh https://<public-host> https://<public-host>
# 2. signing key, nginx strip, backend trust; restarts the backend, then the MCP server
sudo bash mcp-server/deploy/assertion-setup.sh [<sso-provider-id> ...]
# 3. from any machine: PASS/FAIL per check, no credentials
bash mcp-server/deploy/verify.sh https://<public-host>
```

The first argument of `install.sh` is the MCP server's public base URL (the OAuth issuer
and token audience, `https://host` with no path); the second is the console URL as a
browser sees it. Behind one nginx they are the same origin.

What each script writes:

| File | Written by | Content |
|---|---|---|
| `/etc/launchpad-mcp.env` (0600, root) | `install.sh`, `assertion-setup.sh` | `LAUNCHPAD_MCP_PUBLIC_URL`, `LAUNCHPAD_MCP_CONSOLE_URL`, `LAUNCHPAD_MCP_BACKEND_URL=http://127.0.0.1:8000`, `LAUNCHPAD_MCP_STATE_DIR=/var/lib/launchpad-mcp`, `LAUNCHPAD_MCP_HOST=127.0.0.1`, `LAUNCHPAD_MCP_PORT=8100`, then `LAUNCHPAD_MCP_ASSERTION_KEY_FILE=/etc/launchpad-mcp/assertion.key`, `LAUNCHPAD_MCP_ASSERTION_KID=<kid>` |
| `/etc/launchpad-mcp/assertion.key` (root:launchpad-mcp 0640) | `assertion-setup.sh` | Ed25519 private key, generated on the host and never printed. The kid is the first 12 hex characters of the sha256 of the public key |
| `/etc/launchpad-backend-mcp.env` (0600) | `assertion-setup.sh` | `LAUNCHPAD_MCP_ASSERTION_KEYS={"<kid>":"<public key>"}`, `LAUNCHPAD_MCP_ASSERTION_IDPS=[…]`, `LAUNCHPAD_MCP_AUTHORIZE_REDIRECT_URIS=["<public-url>/mcp/oauth/callback"]` |
| `/etc/systemd/system/launchpad-backend.service.d/mcp-assertion.conf` | `assertion-setup.sh` | `EnvironmentFile=/etc/launchpad-backend-mcp.env`: the same drop-in pattern as the runbook's `public-base-url.conf` and `models.conf` |
| `/etc/systemd/system/launchpad-mcp.service`, `/etc/logrotate.d/launchpad-mcp` | `install.sh` | Rendered from `mcp-server/deploy/launchpad-mcp.service.in` with the checkout path (every run) / a copy of `deploy/launchpad-mcp.logrotate` |
| `/etc/nginx/sites-available/launchpad` | both | The two MCP locations; the strip line in every `/api` location. A `.bak-<UTC stamp>` copy is kept before each change |

Both scripts are idempotent: a second run changes no file (checked by hashing the site
file and both env files across two runs, see the U4 handover). `assertion-setup.sh`
keeps an existing key, so re-running it does not change the kid. It refuses to restart
the backend while `scripts/inflight.py` reports work that a restart would fail (exit
`67`; re-run when it finishes).

`assertion-setup.sh` changes nginx **before** it writes the backend's trust file: the
backend never trusts the key while a public `/api` location still passes the header
through. If a location serving `/api` cannot be fixed automatically (for example a
one-line `location … { … }` block), the script stops with exit `65` and names the line.
`install.sh` repeats the check when the key is already configured, so a rebuilt site
file that lost the strip line stops the upgrade instead of going unnoticed.

`LAUNCHPAD_MCP_ASSERTION_IDPS` lists the console SSO providers whose people may be
named. Pass each provider's id to `assertion-setup.sh`; it is the `<id>` in the
provider's SP entity ID `https://<console>/api/auth/saml/<id>/metadata`
([sso-identity-center.md](sso-identity-center.md#1-create-the-provider-in-the-console)).
Local console accounts need no provider id.

**Upgrade.** After the console's update recipe has fast-forwarded the checkout, re-run
`install.sh` with the same two URLs when the delta touched `mcp-server/`. It runs
`uv sync --frozen --no-dev`, reinstalls the unit, checks the nginx strip and restarts
the MCP server. The runbook's [MCP server section](agent-runbook-prod.md#8-mcp-server)
lists the restart order and rollback.

### What `verify.sh` checks

| Check | Pass condition | Proves |
|---|---|---|
| `POST` each MCP entry without a token | `401` and `WWW-Authenticate` naming that entry's metadata URL | `/mcp*` reaches the MCP server; RFC 9728 discovery works |
| `GET /mcp/platform` with a bad bearer | `401` with `error="invalid_token"` | the `Authorization` header survives CloudFront and nginx on a `GET` |
| `GET` both metadata documents (four protected-resource paths) | `200`, `resource` and `issuer` equal the origin | `/.well-known/oauth-*` reaches the MCP server and `LAUNCHPAD_MCP_PUBLIC_URL` matches the origin |
| A second metadata `GET` | `X-Cache` is not `Hit…` | the edge does not cache it |
| `GET /mcp/oauth/authorize` with no client | `400` "Unknown client_id" | the OAuth paths reach the MCP server |
| `PUT` `/mcp/oauth/{register,callback,token,revoke}` and `/mcp/tokens` | the MCP server's `404 {"error": "not_found"}` | each path reaches the MCP server (and CloudFront allows `PUT`) |
| `GET /api/health` | `200` | `/api` still reaches the backend |
| `GET /api/auth/mcp-authorize` with the callback URL, signed out | `302` to `/login?next=…` | the hand-off is on, the callback is allow-listed, query strings reach the backend |
| `GET /api/me/access` with a forged `X-Launchpad-Assertion` | `401`, as without it | the forged header is not honoured |
| As root on the host: `nginx -T` through `nginx-assertion-strip.awk` | every location serving `/api` clears the header | the header is stripped, not just rejected |

The script needs no credentials and writes nothing on the backend; each `401` from an
MCP entry adds one `refused` line to `audit.jsonl`. Without root on the host the last
check is `SKIP`: from outside, "stripped" and "rejected" both read `401`.

## CloudFront

The MCP paths need what the console's `/api` paths need: no edge caching, every viewer
header forwarded (the MCP clients send `Authorization`), every HTTP method, and the
query string (`/mcp/oauth/authorize`, `/mcp/oauth/callback`).

| Setting | Value | Source |
|---|---|---|
| Path patterns | `/mcp*` and `/.well-known/oauth-*` | [CacheBehavior](https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_CacheBehavior.html) |
| Cache policy | `Managed-CachingDisabled`, `4135ea2d-6df8-44a3-9df3-4b5a84be39ad` (TTL 0; nothing in the cache key) | [Managed cache policies](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/using-managed-cache-policies.html) |
| Origin request policy | `Managed-AllViewer`, `216adef6-5c7f-47e4-b989-5492eafa07d3` (all headers, cookies and query strings) | [Managed origin request policies](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/using-managed-origin-request-policies.html) |
| Allowed methods | `GET, HEAD, OPTIONS, PUT, POST, PATCH, DELETE` | [CacheBehavior](https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_CacheBehavior.html) |
| Viewer protocol policy | `redirect-to-https` | as the default behaviour of the workshop template |
| Origin | the existing Launchpad origin, so its origin key header is added | [Custom origin headers](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/add-origin-custom-headers.html) |

Why `AllViewer` and not `AllViewerExceptHostHeader`: CloudFront removes the
`Authorization` header by default. One of the three ways AWS lists to keep it is "Use an
origin request policy that forwards all viewer headers to the origin. CloudFront provides
a managed origin request policy for this use case, called **Managed-AllViewer**"
([Configure CloudFront to forward the Authorization header](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/add-origin-custom-headers.html#add-origin-custom-headers-forward-authorization)).
`AllViewerExceptHostHeader` also forwards every header except `Host`, but AWS describes it
as "intended for use with Amazon API Gateway, AWS Lambda function URL, and Lambda Web
Function origins", and it replaces `Host` with the origin's domain name. The MCP server
builds every URL from `LAUNCHPAD_MCP_PUBLIC_URL`, so either works for it, but the
origin's domain would no longer match `LAUNCHPAD_MCP_ALLOWED_HOSTS` if you set it.
Matching the default behaviour keeps one rule for the whole site: the workshop template
uses `Managed-AllViewer`; a box that uses `Managed-AllViewerAndCloudFrontHeaders-2022-06`
for the client-IP header ([runbook](agent-runbook-prod.md#registration-and-sign-in-hardening-public-console))
can use that policy here too, since it also forwards all viewer headers.

> [!NOTE]
> When the distribution's default behaviour (`*`) already uses `CachingDisabled` with an
> all-viewer origin request policy and allows every method, as the workshop template
> does, `/mcp*` and `/.well-known/oauth-*` already get the right treatment and no new
> behaviour is needed. Check first (read-only):

```bash
aws cloudfront get-distribution-config --id <DISTRIBUTION_ID> \
  --query 'DistributionConfig.{default:DefaultCacheBehavior.{cache:CachePolicyId,origin:OriginRequestPolicyId,methods:AllowedMethods.Items},behaviors:CacheBehaviors.Items[].{path:PathPattern,cache:CachePolicyId,origin:OriginRequestPolicyId}}'
```

If you need the behaviours, either use the console or the CLI. Neither step was applied
to any distribution while writing this page.

Console: open the distribution, **Behaviors → Create behavior**, then set **Path
pattern** `/mcp*`, **Origin** the existing origin, **Viewer protocol policy** Redirect
HTTP to HTTPS, **Allowed HTTP methods** GET, HEAD, OPTIONS, PUT, POST, PATCH, DELETE,
**Cache policy** CachingDisabled, **Origin request policy** AllViewer. Save, and repeat
for `/.well-known/oauth-*`.

CLI (needs `jq`; it removes any older behaviour with the same two patterns before
adding them, so a second run produces the same configuration):

```bash
DIST=<DISTRIBUTION_ID>
aws cloudfront get-distribution-config --id "$DIST" > dist.json
ETAG="$(jq -r .ETag dist.json)"
jq '
  .DistributionConfig as $d
  | def b(p): {PathPattern: p, TargetOriginId: $d.DefaultCacheBehavior.TargetOriginId,
      ViewerProtocolPolicy: "redirect-to-https",
      AllowedMethods: {Quantity: 7,
        Items: ["GET","HEAD","OPTIONS","PUT","POST","PATCH","DELETE"],
        CachedMethods: {Quantity: 2, Items: ["GET","HEAD"]}},
      CachePolicyId: "4135ea2d-6df8-44a3-9df3-4b5a84be39ad",
      OriginRequestPolicyId: "216adef6-5c7f-47e4-b989-5492eafa07d3",
      Compress: false};
    $d
  | .CacheBehaviors.Items = ([b("/mcp*"), b("/.well-known/oauth-*")]
      + [(.CacheBehaviors.Items // [])[]
         | select(.PathPattern != "/mcp*" and .PathPattern != "/.well-known/oauth-*")])
  | .CacheBehaviors.Quantity = (.CacheBehaviors.Items | length)' dist.json > new-config.json
# review new-config.json, then:
aws cloudfront update-distribution --id "$DIST" --if-match "$ETAG" \
  --distribution-config file://new-config.json
aws cloudfront wait distribution-deployed --id "$DIST"
bash mcp-server/deploy/verify.sh https://<public-host>
```

> [!WARNING]
> The origin's response timeout also applies to MCP tool calls. The workshop template
> sets `OriginReadTimeout: 60`, so a tool call that takes longer than 60 s gets a `504`
> from CloudFront, while nginx allows 300 s and AWS Quick allows 5 minutes
> ([Quick limitations](https://docs.aws.amazon.com/quick/latest/userguide/mcp-integration.md)).
> The reference box's value: TBD.

## Connect from AWS Quick

Quick discovers the authorization server from the `401` challenge (RFC 9728) and
registers itself through Dynamic Client Registration when the authorization server
offers it, "regardless of the authentication method that you choose"
([MCP integration](https://docs.aws.amazon.com/quick/latest/userguide/mcp-integration.md)).
This server offers DCR, so no client ID or secret is entered.

1. In the AWS Quick console, choose **Customize**, then the **Connectors** tab.
2. Choose **Create**, then **Cloud connector**, then **Model Context Protocol (MCP)**.
3. Enter a **Name**, and as **MCP server endpoint** `https://<public-host>/mcp/platform`
   (or `https://<public-host>/mcp/adlc`). **Connection type**: Public network.
4. Choose **Next**, select **User authentication**, and continue. The browser shows the
   consent page, then the console sign-in.
5. Review the discovered actions and publish. Share the connector if needed; each
   person who uses it signs in as themselves.

Create one connector per entry. Quick registers at most 100 tools per connection; the
two entries list 70 tools between them.

## Connect from Kiro

**Kiro IDE and Kiro CLI** sign in with OAuth. Kiro "handles the browser-based OAuth flow
automatically", and "most servers use Dynamic Client Registration (DCR) and need no extra
configuration" ([Kiro MCP configuration](https://kiro.dev/docs/mcp/configuration/)). In
`~/.kiro/settings/mcp.json` (user level) or `.kiro/settings/mcp.json` (workspace):

```json
{
  "mcpServers": {
    "launchpad-platform": { "url": "https://<public-host>/mcp/platform" },
    "launchpad-adlc": { "url": "https://<public-host>/mcp/adlc" }
  }
}
```

With no `oauthScopes`, Kiro requests `openid, email, profile, offline_access`; this
server records the requested scope and does not restrict tools by it
(`launchpad_mcp/oauth.py`, `authorize()`). In Kiro CLI, `/mcp auth` forces a new sign-in
and `/mcp logout` removes the stored credentials (same page).

**Kiro Web, CI and scripts** send a PAT. Kiro Web connects remote servers "with a URL
and optional headers, such as an Authorization header that uses a secret. The oauth
settings in mcp.json aren't used" ([Kiro MCP](https://kiro.dev/docs/mcp/)). Create a PAT
on the [PAT page](#pat-page), then:

```json
{
  "mcpServers": {
    "launchpad-platform": {
      "url": "https://<public-host>/mcp/platform",
      "headers": { "Authorization": "Bearer ${LAUNCHPAD_MCP_PAT}" }
    }
  }
}
```

Use the `${VARIABLE}` reference rather than the token itself, and never commit the
file with a token in it (same page, security best practices). Where Kiro Web stores the
secret: TBD.

## PAT page

`https://<public-host>/mcp/tokens` signs the person in through the console (the same
hand-off as OAuth), then lists their PATs with name, creation and expiry date. A person
can create one (name and lifetime in days, at most `LAUNCHPAD_MCP_PAT_MAX_DAYS`, 90 by
default and never more than 90) and revoke any of their own. A new token is shown once.
A PAT works on every entry. `admin` and `steward` accounts get a `403` page with the
"use a role account" text (`tests/test_oauth.py::test_pat_page_refuses_an_admin_with_a_clear_message`).

## Security boundary

- **Human decisions stay in the console.** Requests through the MCP never hold
  `criteria.sign`, `release.sign`, `waiver.approve`, `golden.admit`, `judge.calibrate`,
  `promotion.approve`, `mcp.approve`, `agents.delete` or `identity.manage`
  (`MCP_FORBIDDEN`, backend `services/mcp_assertion.py`). Tools for those steps return
  console links instead (`console_links` in `launchpad_mcp/engine.py`), and
  `run_release_gate` returns the sign-off link only when the verdict is `PASS`.
  Console-only routes answer `403 auth.mcp_console_only`.
- **Administrators and stewards are refused**, at sign-in (console and MCP callback) and
  on every assertion (`401`, journaled `auth.mcp_privileged_refused`). Use a member
  account.
- **One credential per request.** The backend rejects a request that carries both an
  `X-Launchpad-Assertion` and a session cookie (`routers/auth.py` `resolve_identity()`),
  and the sign-in exchange ignores cookies.
- **Tokens are bound** to `LAUNCHPAD_MCP_PUBLIC_URL` and to the RFC 8707 resource: a
  token issued for `/mcp/platform` is refused on `/mcp/adlc`; one issued for the base URL
  works on both.
- **Assertions cannot come from outside.** nginx clears `X-Launchpad-Assertion` on every
  location that serves `/api`; an assertion lives at most 60 s, is single-use, and is
  signed by a key that exists only on the host.
- **Live access.** The person's projects are read from `GET /api/me/access` on each tool
  call, so disabling or promoting an account takes effect on the next call.
- **Client registration is open but bounded.** DCR needs no credentials, so the MCP server
  limits `POST /mcp/oauth/register` per client IP (`LAUNCHPAD_MCP_DCR_RATE`, default
  `10/600`: 10 per 10 minutes, sliding window; beyond it `429 too_many_requests` with
  `Retry-After`) and caps registered clients (`LAUNCHPAD_MCP_DCR_MAX_CLIENTS`, default
  5000). At the cap it first deletes, in one transaction, clients older than
  `LAUNCHPAD_MCP_DCR_PRUNE_DAYS` (default 30) that no live token, unused authorization
  code or pending sign-in refers to; if still full it answers `503
  temporarily_unavailable`. The client IP is the first `X-Forwarded-For` hop only when
  the immediate peer is loopback (nginx on the host), else the peer address. The nginx
  locations `install.sh` writes set `X-Forwarded-For $remote_addr` (it adds the line to
  blocks from an older install), so a client cannot choose its own key. Behind
  CloudFront that address is the edge's, so callers behind one edge share a bucket. The
  limit is kept in process memory and resets when the server restarts.

## Audit

| Where | What | Source |
|---|---|---|
| `/var/lib/launchpad-mcp/audit.jsonl` | One JSON line per tool call (token id and kind, OAuth client, console uid and username, workspace, project, tool, redacted arguments, backend calls, outcome, duration), per refused request, and per sign-in or token event: `oauth.client_registered`, `oauth.register_refused` (reason `rate_limited` or `client_cap`, client IP, `client_name` cut to 64 characters), `oauth.clients_pruned`, `signin.completed`, `signin.refused`, `token.issued`, `token.refresh_reuse`, `token.revoked`, `pat.created`, `pat.revoked`. Never a token or code value | `launchpad_mcp/audit.py`, `launchpad_mcp/oauth.py` |
| Rotation | weekly, 26 kept, compressed (`deploy/launchpad-mcp.logrotate`) | |
| Console audit journal | `auth.mcp_authorize_issued`, `auth.mcp_authorize_refused`, `auth.mcp_exchange_ok`, `auth.mcp_exchange_refused`, `auth.mcp_privileged_refused`; every change a tool call makes is journaled under the person's own account | backend `routers/auth.py` |

Console rows written during a tool call carry the person's name and id, but no marker
that the call came through the MCP: no audit writer on this branch reads the
assertion's `act` claim. Correlate with `audit.jsonl` by user, time and route.

```bash
sudo tail -n 20 /var/lib/launchpad-mcp/audit.jsonl | python3 -m json.tool --json-lines
sudo journalctl -u launchpad-mcp --since "10 min ago" -q
```

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `launchpad-mcp` does not start; journal says `LAUNCHPAD_MCP_ASSERTION_KEY_FILE is not set` | `assertion-setup.sh` was not run | Run it |
| `verify.sh`: `/api/auth/mcp-authorize -> 404` | The backend did not load `/etc/launchpad-backend-mcp.env` (no keys or no redirect URI) | `systemctl cat launchpad-backend \| grep mcp-assertion`, then restart the backend |
| `verify.sh`: `/api/auth/mcp-authorize -> 400` | `LAUNCHPAD_MCP_PUBLIC_URL` differs from the origin people use, so the callback is not allow-listed (exact match, no trailing-slash leniency) | Re-run `install.sh` with the right URL, then `assertion-setup.sh` |
| Metadata `resource` / `issuer` names another host | Same as above | Same as above |
| Sign-in ends on "Sign-in failed" at `/mcp/oauth/callback` | Started in one browser and finished in another, or two sign-ins at once in one browser (one `lp_mcp_flow` cookie per browser) | Start again in one browser |
| "Use a role (member) account" | The account is `admin` or `steward` | Sign in with a member account |
| Tool calls answer 401 for an SSO account right after sign-in | Its provider id is not in `LAUNCHPAD_MCP_ASSERTION_IDPS` | `assertion-setup.sh <provider-id> …` |
| A pending sign-in fails after a backend restart | `lp_code`s live in the backend process | Sign in again |
| `GET` requests with a token answer 401 `auth.missing_token` through CloudFront | The behaviour drops `Authorization` | Use an all-viewer origin request policy ([CloudFront](#cloudfront)) |
| Long tool calls end with `504` | CloudFront origin response timeout | See the warning in [CloudFront](#cloudfront) |
| Quick: "Creation failed" at publish | A tool `inputSchema` is not JSON Schema Draft 7 (Quick's check) | This server's schemas pass Draft 7 (`tests/test_contract.py::test_input_schema_is_json_schema_draft_7`); after a schema change, delete and recreate the connector |
| Every request to the instance answers 403 | nginx demands the origin key header that only CloudFront adds | Test through the CloudFront URL |
| `install.sh` exits 65 "public /api forwards X-Launchpad-Assertion" | The site file lost the strip line (for example it was regenerated) | Re-run `assertion-setup.sh` |

## Known limitations

- `lp_code`s and the assertion `jti` cache are per backend process
  (`services/mcp_authorize.py` `CODES`, `services/mcp_assertion.py`), so restarting the
  backend drops pending sign-ins; people start the sign-in again.
- The MCP token store is SQLite (`/var/lib/launchpad-mcp/store.db`), so run a single MCP
  server instance.
- SSO accounts need their IdP id in `LAUNCHPAD_MCP_ASSERTION_IDPS`.
- `backend/tests/test_greenlight_isolation.py` and one
  `test_webhook_safety.py::test_odd_numeric_hosts_are_judged_by_what_they_resolve_to`
  case fail on macOS only (Linux `/proc` and `getaddrinfo` behaviour), on `main` as well.
- Frontend `tsc` reports an upstream `A2ADemo.tsx` / `a2aDemo.ts` file-name case clash on
  case-insensitive file systems.
- The DCR rate limit lives in the MCP server's process memory: it is per process and
  resets on restart.
- Loopback redirect URIs are matched exactly, port included.
