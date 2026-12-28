# Launchpad MCP: company identity and departments without a fork

The generic MCP server ([mcp.md](mcp.md)) knows one kind of caller: a person with a
console account, signed in through the console. This page shows how to put a company
identity provider (IdP) and a department structure back in front of it using
configuration only, so the sample stays unforked.

## What was removed, and why

The first version of the server (PR #2) carried company-specific adapters. They were
deleted from `mcp-server/` on this branch (U3, commit `cc76f8d5`):

| Removed | What it did | What replaced it |
|---|---|---|
| `launchpad_mcp/tenants.py`, `TenantMap`, `LAUNCHPAD_MCP_TENANTS_FILE` | Mapped a tenant header from the calling platform to a workspace, imported from CSV | One workspace per server (`LAUNCHPAD_MCP_DEFAULT_WORKSPACE`); people get their projects from the console |
| `launchpad_mcp/directory.py`, `LAUNCHPAD_MCP_DIRECTORY_FILE` | Looked the end user up in a `directory.json` file | `launchpad_mcp/people.py`: the person and their projects are read live from `GET /api/me/access` |
| `launchpad_mcp/sync.py`, `deploy/launchpad-mcp-sync.{service,timer}` | A root job every 5 minutes that read the console administrator's credentials from `/etc/launchpad-auth.env`, reconciled memberships from a CSV and rewrote `directory.json` | Console accounts and memberships, kept by the console itself (users, SSO, SCIM) |
| `launchpad_mcp/provision.py` | Created a department's projects with administrator credentials | Console departments and projects, created by an administrator in the console |
| Static bearer tokens (`LAUNCHPAD_MCP_TOKENS`), `X-User-Id` / `X-Tenant-Id` / `X-User-Email` headers, a fixed `LAUNCHPAD_MCP_IDP_ID`, the service-account login fallback (`LAUNCHPAD_MCP_SERVICE_USER` / `_PASSWORD`) | Trusted the calling platform's shared token and believed whichever user id it put in a header | Each person signs in through OAuth or creates a PAT; the server signs an assertion naming that person only (`uid`, or `idp` + `sub`) |

The facts in the middle column come from the U1 baseline of PR #2
(`mcp-server/` at `085eb835`). The reasons follow from them:

- The adapters held standing administrator credentials on the host and a shared secret
  that let a caller name any user. The generic server holds neither: "No shared secret,
  service account or administrator credential exists on this host"
  (`mcp-server/README.md`).
- A copied directory or membership list goes stale between sync runs. Reading
  `/api/me/access` on each call means a disabled or promoted account stops working at
  once.
- Tenant and directory files encoded one company's structure. The console already has
  that structure (SSO providers, departments, projects), so the server reads it instead.

`install.sh` deletes the removed settings from `/etc/launchpad-mcp.env` and the sync
timer from systemd when it upgrades a PR #2 host.

> [!NOTE]
> Fishbone diagnoses saved under a PR #2 tenant scope are not migrated: the store's
> partition key is now `ws:<workspace>` (U3 decision 10).

## Pattern 1: a company gateway in front

Put a gateway that validates the company's own token in front of the public origin,
and let it pass the request on unchanged. The gateway decides who may reach the MCP
server at all; the Launchpad bearer token (OAuth or PAT) still decides which person the
request acts as.

```mermaid
flowchart LR
  C[MCP client] -->|company token + Launchpad bearer| G[Company gateway]
  G -->|validated: forward| CF[CloudFront / nginx]
  CF --> M[Launchpad MCP server]
  M -->|X-Launchpad-Assertion| BE[Console backend]
```

Rules for the gateway:

| Rule | Why |
|---|---|
| Forward `Authorization`, the query string and every method to `/mcp*` and `/.well-known/oauth-*` | The MCP server reads the bearer token from `Authorization` (`bearer_methods_supported: ["header"]`) and the OAuth flow uses query strings |
| Carry the company token in a header other than `Authorization` | `Authorization` carries the Launchpad token; the MCP server accepts one bearer per request |
| Do not cache | See [mcp.md → CloudFront](mcp.md#cloudfront) |
| Let the browser legs through for people who passed the company sign-in: `/mcp/oauth/authorize`, `/mcp/oauth/callback`, `/mcp/tokens`, `/api/auth/mcp-authorize`, `/login` | The consent page, the console sign-in and the PAT page run in the person's browser |
| Never add `X-Launchpad-Assertion` | nginx clears it on `/api`; the MCP server signs its own |

Which gateway product does this, and how to configure it: TBD (none was tested with
this server).

## Pattern 2: SSO console accounts, so `idp` + `sub` resolves

When people sign in to the console through the company IdP, the MCP server names them
by `idp` + `sub` instead of `uid`: it uses that form whenever the sign-in exchange
returns both `external_idp_id` and `external_subject` (U3 decision 5). The backend
resolves the pair exactly as an SSO sign-in does
(`users.external_idp_id`, `users.external_subject`; backend
`services/sso_mapping.py`).

1. Set up console SSO: [IAM Identity Center](sso-identity-center.md) or
   [Keycloak](sso-keycloak.md). Accounts are created at first sign-in, or pushed by SCIM
   from IdPs that support it (Entra ID, Okta, Authentik; see
   [sso-identity-center.md → Provisioning (SCIM)](sso-identity-center.md#provisioning-scim-and-sign-out)).
2. Allow the provider for MCP assertions: pass its id (the `<id>` in
   `https://<console>/api/auth/saml/<id>/metadata`) to `assertion-setup.sh`:

   ```bash
   sudo bash mcp-server/deploy/assertion-setup.sh <provider-id>
   ```

   It writes `LAUNCHPAD_MCP_ASSERTION_IDPS=["<provider-id>"]` for the backend. An
   assertion naming another provider is refused (`401`).
3. Optionally set the console's sign-in page to **Single sign-on only**, so the MCP
   sign-in also goes through the IdP.

With SCIM, a user pushed with `active: false` has the console account disabled (backend
`services/sso_scim.py`), and the next MCP tool call fails, because the server reads
`/api/me/access` on every call and the backend refuses assertions for disabled accounts.

## Pattern 3: departments and projects

Map the company's structure onto Launchpad's own: departments for organisational
units, projects for teams or products, and project membership for who may do what
([architecture.md → Projects](architecture.md#projects--the-data-and-permission-boundary-inside-a-workspace),
[api.md](api.md)). The MCP server needs no mapping file: every tool call runs with the
person's live project memberships, minus the human-decision permissions
([mcp.md → Security boundary](mcp.md#security-boundary)).

| Company concept | Launchpad concept | Kept by |
|---|---|---|
| Employee | Console account (local, or SSO-linked) | Users page, SSO, SCIM |
| Business unit | Department (with department administrators and budget) | Console, administrators |
| Team or product | Project in a department | Console, department administrators |
| Team membership and role | Project membership and permissions | Console; SSO group mappings where configured ([sso-identity-center.md → Map groups](sso-identity-center.md#4-map-groups-then-enable)) |

Administrators and stewards cannot use the MCP at all, so give operators who also want
MCP access a separate member account.
