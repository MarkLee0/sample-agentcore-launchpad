"""OAuth 2.1 authorization server, protected-resource metadata and the PAT page.

Quick and Kiro IDE are given only the MCP URL. A request without a token gets a 401
whose ``WWW-Authenticate`` points at the RFC 9728 metadata; from there the client finds
the RFC 8414 metadata, registers itself (RFC 7591), and runs the authorization-code flow
with PKCE S256. People sign in at the Launchpad console, never here:

  client -> GET  /mcp/oauth/authorize    consent page (client name + redirect host)
  person -> POST /mcp/oauth/authorize    approve -> 302 console C2 step 1
  console -> GET /mcp/oauth/callback     lp_code -> C2 step 2 exchange (server to server)
                                         -> one-time auth code -> 302 to the client
  client -> POST /mcp/oauth/token        code + PKCE verifier -> access + refresh token

``/mcp/tokens`` is a small page (signed in through the same hand-off, cookie for that
page only) where a person lists, creates and revokes personal access tokens (PATs) for
Kiro Web and CI.

Every pending sign-in is bound to the browser that started it (an HttpOnly cookie), so a
link to the console hand-off cannot complete a sign-in someone else started; an OAuth
sign-in also needs the person's explicit approval of the named client, so a link to
``authorize`` cannot hand a token to a client the person never saw.
"""

import base64
import hashlib
import hmac
import html
import ipaddress
import json
import math
import re
import threading
import time
from collections import deque
from collections.abc import Callable
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from launchpad_mcp.audit import AuditLog
from launchpad_mcp.backend import Backend, BackendError
from launchpad_mcp.config import Settings, is_loopback
from launchpad_mcp.identity import ENTRY_PATHS, normalize_resource, resources
from launchpad_mcp.tokens import ACCESS, PAT, REFRESH, AuthStore, new_secret

PRIVILEGED_ROLES = frozenset({"admin", "steward"})
PRIVILEGED_MESSAGE = (
    "Administrator and steward accounts cannot be used through MCP. "
    "Sign in to the console with a role (member) account and try again."
)
FLOW_COOKIE = "lp_mcp_flow"
PAGE_COOKIE = "lp_mcp_page"
PAGE_TTL_S = 1800
MAX_BODY = 64 << 10
MAX_REDIRECT_URIS = 10
CHALLENGE_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")
VERIFIER_RE = re.compile(r"^[A-Za-z0-9._~-]{43,128}$")
REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")
AUTH_METHODS = ("none", "client_secret_post")
GRANTS = ("authorization_code", "refresh_token")
IDENTITY_FIELDS = ("uid", "username", "role", "email", "account_source",
                   "external_idp_id", "external_subject")
PAGE_HEADERS = {
    "cache-control": "no-store",
    "x-frame-options": "DENY",
    "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'; "
                               "frame-ancestors 'none'",
    "referrer-policy": "no-referrer",
}


class _Reply:
    def __init__(self, status: int, body: bytes, headers: dict[str, str],
                 cookies: list[str] | None = None):
        self.status, self.body, self.headers, self.cookies = status, body, headers, cookies or []

    async def send(self, send: Callable) -> None:
        raw = [(k.encode(), v.encode()) for k, v in self.headers.items()]
        raw += [(b"set-cookie", c.encode()) for c in self.cookies]
        raw.append((b"content-length", str(len(self.body)).encode()))
        await send({"type": "http.response.start", "status": self.status, "headers": raw})
        await send({"type": "http.response.body", "body": self.body})


def json_reply(status: int, body: dict[str, Any], **headers: str) -> _Reply:
    return _Reply(status, json.dumps(body).encode(),
                  {"content-type": "application/json", "cache-control": "no-store", **headers})


def _page(status: int, title: str, inner: str, cookies: list[str] | None = None) -> _Reply:
    doc = (
        "<!doctype html><html><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        f"<title>{html.escape(title)}</title><style>"
        "body{font-family:system-ui,sans-serif;max-width:44rem;margin:3rem auto;padding:0 1rem}"
        "table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid #ddd;"
        "padding:.4rem;text-align:left}code{word-break:break-all;background:#f4f4f4;"
        "padding:.2rem}.warn{color:#a40000}</style></head><body>"
        f"<h1>{html.escape(title)}</h1>{inner}</body></html>"
    )
    return _Reply(status, doc.encode(), {"content-type": "text/html; charset=utf-8",
                                         **PAGE_HEADERS}, cookies)


def _message(status: int, title: str, text: str) -> _Reply:
    return _page(status, title, f"<p class='warn'>{html.escape(text)}</p>")


def redirect(location: str, cookies: list[str] | None = None, status: int = 302) -> _Reply:
    return _Reply(status, b"", {"location": location, "cache-control": "no-store"}, cookies)


def with_query(uri: str, params: dict[str, str | None]) -> str:
    parts = urlsplit(uri)
    query = parse_qsl(parts.query, keep_blank_values=True)
    query += [(k, v) for k, v in params.items() if v is not None]
    return urlunsplit(parts._replace(query=urlencode(query)))


def s256(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def valid_redirect_uri(uri: Any) -> bool:
    """https, or http on a loopback host (RFC 8252); no fragment."""
    if not isinstance(uri, str) or not uri or len(uri) > 2000:
        return False
    parts = urlsplit(uri)
    if parts.fragment or not parts.hostname:
        return False
    return parts.scheme == "https" or (parts.scheme == "http" and is_loopback(parts.hostname))


def client_ip(peer: str | None, headers: dict[str, str]) -> str:
    """The address a request came from. The first ``X-Forwarded-For`` hop is used only
    when the immediate peer is loopback (the reverse proxy on this host) and it parses as
    an IP; otherwise the peer address, so a remote caller cannot pick its own key."""
    if is_loopback(peer):
        first = headers.get("x-forwarded-for", "").split(",")[0].strip()
        try:
            return str(ipaddress.ip_address(first))
        except ValueError:
            pass
    return peer or "unknown"


class SlidingWindow:
    """At most ``count`` hits per key within the last ``seconds``.

    shortcut: in-process memory, so the limit is per server process and resets on
    restart, and every hit sweeps idle keys (cost grows with the addresses active in one
    window); fine for the single instance ``store.db`` already requires, move it into the
    store (or the proxy) if the server ever runs more than one process.
    """

    def __init__(self, count: int, seconds: int):
        self.count, self.seconds = count, seconds
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def hit(self, key: str, now: float | None = None) -> int:
        """Record a hit; 0 when allowed, else the whole seconds until one is allowed."""
        now = time.monotonic() if now is None else now
        with self._lock:
            for k in [k for k, q in self._hits.items() if q[-1] <= now - self.seconds]:
                del self._hits[k]  # idle keys, so memory follows the active callers only
            hits = self._hits.setdefault(key, deque())
            while hits and hits[0] <= now - self.seconds:
                hits.popleft()
            if len(hits) >= self.count:
                return max(1, math.ceil(hits[0] + self.seconds - now))
            hits.append(now)
            return 0


def _cookies(headers: dict[str, str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for part in headers.get("cookie", "").split(";"):
        name, _, value = part.strip().partition("=")
        if name:
            out[name] = value
    return out


class OAuth:
    def __init__(self, settings: Settings, store: AuthStore, backend: Backend, audit: AuditLog):
        self.settings, self.store, self.backend, self.audit = settings, store, backend, audit
        self.base = settings.public_url
        self.callback_url = self.base + "/mcp/oauth/callback"
        self.secure = self.base.startswith("https://")
        self.dcr_limit = SlidingWindow(*settings.dcr_rate)

    # ── routing ─────────────────────────────────────────────────────────────
    def routes(self) -> dict[tuple[str, str], Callable]:
        r: dict[tuple[str, str], Callable] = {
            ("GET", "/.well-known/oauth-authorization-server"): self.as_metadata,
            ("POST", "/mcp/oauth/register"): self.register,
            ("GET", "/mcp/oauth/authorize"): self.authorize,
            ("POST", "/mcp/oauth/authorize"): self.approve,
            ("GET", "/mcp/oauth/callback"): self.callback,
            ("POST", "/mcp/oauth/token"): self.token,
            ("POST", "/mcp/oauth/revoke"): self.revoke,
            ("GET", "/mcp/tokens"): self.tokens_page,
            ("POST", "/mcp/tokens"): self.tokens_action,
        }
        for suffix in ("", *ENTRY_PATHS):
            r[("GET", "/.well-known/oauth-protected-resource" + suffix)] = self.pr_metadata
        return r

    def handles(self, path: str) -> bool:
        return path.startswith(("/.well-known/oauth-", "/mcp/oauth/")) or path == "/mcp/tokens"

    async def __call__(self, scope: dict, receive: Callable, send: Callable) -> None:
        path = scope.get("path", "").rstrip("/") or "/"
        handler = self.routes().get((scope.get("method", "GET"), path))
        if handler is None:
            await json_reply(404, {"error": "not_found"}).send(send)
            return
        headers = {
            k.decode("latin-1").lower(): v.decode("latin-1")
            for k, v in scope.get("headers") or []
        }
        query = dict(parse_qsl(scope.get("query_string", b"").decode("latin-1")))
        body = b""
        if scope.get("method") == "POST":
            body = await _read(receive, MAX_BODY)
            if body is None:
                await json_reply(413, {"error": "request.too_large"}).send(send)
                return
        peer = (scope.get("client") or (None, None))[0]
        reply = await handler(path=path, query=query, headers=headers, body=body,
                              ip=client_ip(peer, headers))
        await reply.send(send)

    def resource_metadata_url(self, path: str) -> str:
        suffix = path.rstrip("/") if path.rstrip("/") in ENTRY_PATHS else ""
        return f"{self.base}/.well-known/oauth-protected-resource{suffix}"

    # ── metadata ────────────────────────────────────────────────────────────
    async def pr_metadata(self, path: str, **_: Any) -> _Reply:
        suffix = path[len("/.well-known/oauth-protected-resource"):]
        return json_reply(200, {
            "resource": self.base + suffix,
            "authorization_servers": [self.base],
            "bearer_methods_supported": ["header"],
            "resource_name": "AgentCore Launchpad MCP",
        })

    async def as_metadata(self, **_: Any) -> _Reply:
        b = self.base
        return json_reply(200, {
            "issuer": b,
            "authorization_endpoint": f"{b}/mcp/oauth/authorize",
            "token_endpoint": f"{b}/mcp/oauth/token",
            "registration_endpoint": f"{b}/mcp/oauth/register",
            "revocation_endpoint": f"{b}/mcp/oauth/revoke",
            "response_types_supported": ["code"],
            "grant_types_supported": list(GRANTS),
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": list(AUTH_METHODS),
            "revocation_endpoint_auth_methods_supported": list(AUTH_METHODS),
        })

    # ── RFC 7591 dynamic client registration ────────────────────────────────
    async def register(self, body: bytes, ip: str, **_: Any) -> _Reply:
        def bad(text: str, error: str = "invalid_client_metadata") -> _Reply:
            return json_reply(400, {"error": error, "error_description": text})

        try:
            doc = json.loads(body or b"{}")
        except ValueError:
            doc = None
        raw_name = doc.get("client_name") if isinstance(doc, dict) else None
        audit_name = raw_name[:64] if isinstance(raw_name, str) else None
        wait = self.dcr_limit.hit(ip)
        if wait:
            self.audit.event("oauth.register_refused", reason="rate_limited", ip=ip,
                             client_name=audit_name)
            return json_reply(429, {
                "error": "too_many_requests",
                "error_description": "Too many client registrations from this address; "
                                     "retry later."}, **{"retry-after": str(wait)})
        if not isinstance(doc, dict):
            return bad("The body must be a JSON object.")
        uris = doc.get("redirect_uris")
        if not isinstance(uris, list) or not 1 <= len(uris) <= MAX_REDIRECT_URIS:
            return bad(f"redirect_uris must list 1-{MAX_REDIRECT_URIS} URIs.",
                       "invalid_redirect_uri")
        if not all(valid_redirect_uri(u) for u in uris):
            return bad("Every redirect URI must be https, or http on a loopback host.",
                       "invalid_redirect_uri")
        method = doc.get("token_endpoint_auth_method") or "none"
        if method not in AUTH_METHODS:
            return bad(f"token_endpoint_auth_method must be one of {list(AUTH_METHODS)}.")
        grants = doc.get("grant_types") or list(GRANTS)
        if (not isinstance(grants, list) or "authorization_code" not in grants
                or not set(grants) <= set(GRANTS)):
            return bad(f"grant_types must include authorization_code, within {list(GRANTS)}.")
        if (doc.get("response_types") or ["code"]) != ["code"]:
            return bad("response_types must be [\"code\"].")
        name = doc.get("client_name") or "MCP client"
        if not isinstance(name, str) or len(name) > 200:
            return bad("client_name must be a string of at most 200 characters.")
        name = "".join(ch for ch in name if ch.isprintable()).strip() or "MCP client"
        if not self._room_for_a_client():
            self.audit.event("oauth.register_refused", reason="client_cap", ip=ip,
                             client_name=name[:64])
            return json_reply(503, {
                "error": "temporarily_unavailable",
                "error_description": "This server holds the most client registrations it "
                                     "allows; retry later or ask its operator."})
        client, secret = self.store.add_client(method, uris, grants, name)
        self.audit.event("oauth.client_registered", client_id=client.client_id, name=name,
                         auth_method=method, redirect_uris=uris)
        out = {
            "client_id": client.client_id,
            "client_id_issued_at": int(time.time()),
            "client_name": name,
            "redirect_uris": uris,
            "grant_types": grants,
            "response_types": ["code"],
            "token_endpoint_auth_method": method,
        }
        if secret:
            out |= {"client_secret": secret, "client_secret_expires_at": 0}
        return json_reply(201, out)

    def _room_for_a_client(self) -> bool:
        """Below the client cap, pruning stale registrations first when at it."""
        cap = self.settings.dcr_max_clients
        if self.store.count_clients() < cap:
            return True
        cutoff = time.time() - self.settings.dcr_prune_days * 86400
        pruned = self.store.prune_clients(cutoff)
        if pruned:
            self.audit.event("oauth.clients_pruned", count=pruned)
        return self.store.count_clients() < cap

    # ── authorization endpoint ──────────────────────────────────────────────
    def _flow_cookie(self, value: str, max_age: int) -> str:
        secure = "; Secure" if self.secure else ""
        # shortcut: one flow cookie per browser, so a second sign-in started in the same
        # browser before the first returns makes the first fail; name it per request if
        # parallel sign-ins become a real need.
        return (f"{FLOW_COOKIE}={value}; Path=/mcp/oauth; Max-Age={max_age}; HttpOnly; "
                f"SameSite=Lax{secure}")

    def _console_hop(self, request_id: str) -> str:
        return with_query(self.settings.console_url + "/api/auth/mcp-authorize",
                          {"request_id": request_id, "redirect_uri": self.callback_url})

    async def authorize(self, query: dict[str, str], **_: Any) -> _Reply:
        client = self.store.client(query.get("client_id"))
        redirect_uri = query.get("redirect_uri") or ""
        if client is None:
            return _message(400, "Sign-in failed", "Unknown client_id.")
        if redirect_uri not in client.redirect_uris:
            # Never redirect to an unregistered URI (RFC 6749 4.1.2.1).
            return _message(400, "Sign-in failed",
                            "redirect_uri is not registered for this client.")
        state = query.get("state")

        def fail(error: str, text: str) -> _Reply:
            return redirect(with_query(redirect_uri, {"error": error,
                                                      "error_description": text,
                                                      "state": state}))

        if query.get("response_type") != "code":
            return fail("unsupported_response_type", "response_type must be code.")
        if "authorization_code" not in client.grant_types:
            return fail("unauthorized_client", "This client may not use authorization_code.")
        if query.get("code_challenge_method") != "S256":
            return fail("invalid_request", "PKCE with code_challenge_method=S256 is required.")
        challenge = query.get("code_challenge") or ""
        if not CHALLENGE_RE.match(challenge):
            return fail("invalid_request", "code_challenge must be a base64url SHA-256.")
        resource = normalize_resource(query.get("resource") or self.base)
        if resource not in resources(self.settings):
            return fail("invalid_target", "resource does not name this MCP server.")
        browser = new_secret()
        request_id = self.store.add_pending(
            "oauth", browser,
            {"client_id": client.client_id, "redirect_uri": redirect_uri, "state": state,
             "code_challenge": challenge, "resource": resource,
             "scope": query.get("scope")},
            self.settings.login_ttl_s,
        )
        host = urlsplit(redirect_uri).netloc
        inner = (
            f"<p><b>{html.escape(client.name)}</b> asks to use AgentCore Launchpad as you, "
            f"through MCP. After you sign in to the console, it receives a token at "
            f"<code>{html.escape(host)}</code>.</p>"
            "<p>Approve only if you started this from that application.</p>"
            "<form method='post' action='/mcp/oauth/authorize'>"
            f"<input type='hidden' name='request_id' value='{html.escape(request_id)}'>"
            "<button name='decision' value='approve'>Continue to sign in</button> "
            "<button name='decision' value='deny'>Cancel</button></form>"
        )
        cookie = self._flow_cookie(browser, self.settings.login_ttl_s)
        return _page(200, "Authorize MCP access", inner, [cookie])

    async def approve(self, headers: dict[str, str], body: bytes, **_: Any) -> _Reply:
        form = dict(parse_qsl(body.decode("utf-8", "replace")))
        request_id = form.get("request_id") or ""
        browser = _cookies(headers).get(FLOW_COOKIE)
        found = self.store.pending(request_id, browser) if REQUEST_ID_RE.match(request_id) else None
        if found is None or found[0] != "oauth":
            return _message(400, "Sign-in failed",
                            "This sign-in expired or was started in another browser. "
                            "Start again from your application.")
        data = found[1]
        if form.get("decision") != "approve":
            self.store.take_pending(request_id, browser)
            return redirect(with_query(data["redirect_uri"], {
                "error": "access_denied", "error_description": "The user cancelled.",
                "state": data.get("state")}), status=303)
        self.store.approve_pending(request_id)
        return redirect(self._console_hop(request_id), status=303)

    # ── console hand-off return ─────────────────────────────────────────────
    async def callback(self, query: dict[str, str], headers: dict[str, str], **_: Any) -> _Reply:
        request_id = query.get("request_id") or ""
        lp_code = query.get("lp_code") or ""
        browser = _cookies(headers).get(FLOW_COOKIE)
        found = (self.store.take_pending(request_id, browser)
                 if REQUEST_ID_RE.match(request_id) else None)
        clear = self._flow_cookie("", 0)
        if found is None:
            self.audit.event("signin.refused", reason="unknown_request")
            return _message(400, "Sign-in failed",
                            "This sign-in expired or was started in another browser. "
                            "Start again.")
        kind, data, approved = found

        def refuse(error: str, text: str, status: int = 400) -> _Reply:
            self.audit.event("signin.refused", kind=kind, reason=error,
                             client_id=data.get("client_id"))
            if kind == "oauth":
                return redirect(with_query(data["redirect_uri"], {
                    "error": "access_denied", "error_description": text,
                    "state": data.get("state")}), [clear])
            reply = _message(status, "Sign-in refused", text)
            reply.cookies.append(clear)
            return reply

        if kind == "oauth" and not approved:
            return refuse("not_approved", "The sign-in was not approved.")
        if not lp_code or len(lp_code) > 512:
            return refuse("no_code", "The console returned no sign-in code. Start again.")
        try:
            result = await self.backend.exchange(lp_code, request_id, self.callback_url)
        except BackendError as exc:
            if exc.code == "auth.mcp_privileged":
                return refuse("privileged", PRIVILEGED_MESSAGE, 403)
            return refuse(exc.code, "The console did not accept the sign-in. Start again.")
        if result.get("role") in PRIVILEGED_ROLES:
            return refuse("privileged", PRIVILEGED_MESSAGE, 403)
        identity = {k: result.get(k) for k in IDENTITY_FIELDS}
        identity["uid"] = str(identity["uid"])
        self.audit.event("signin.completed", kind=kind, uid=identity["uid"],
                         username=identity.get("username"), client_id=data.get("client_id"))
        if kind == "pat":
            value, _csrf = self.store.add_page_session(identity, PAGE_TTL_S)
            secure = "; Secure" if self.secure else ""
            page = (f"{PAGE_COOKIE}={value}; Path=/mcp/tokens; Max-Age={PAGE_TTL_S}; "
                    f"HttpOnly; SameSite=Lax{secure}")
            return redirect(self.base + "/mcp/tokens", [clear, page])
        code = self.store.add_code(data["client_id"], data["redirect_uri"],
                                   data["code_challenge"], data["resource"], identity,
                                   self.settings.auth_code_ttl_s)
        return redirect(with_query(data["redirect_uri"],
                                   {"code": code, "state": data.get("state")}), [clear])

    # ── token endpoint ──────────────────────────────────────────────────────
    def _client_auth(self, form: dict[str, str]):
        client = self.store.client(form.get("client_id"))
        if client is None or not client.secret_ok(form.get("client_secret")):
            return None
        return client

    def _issue_pair(self, client, family: str, resource: str,
                    identity: dict[str, Any]) -> _Reply:
        s = self.settings
        common = {"family": family, "client_id": client.client_id, "audience": self.base,
                  "resource": resource, "identity": identity}
        access, row = self.store.issue(ACCESS, ttl=s.access_token_ttl_s, **common)
        out = {"access_token": access, "token_type": "Bearer",
               "expires_in": s.access_token_ttl_s}
        if "refresh_token" in client.grant_types:
            out["refresh_token"], _ = self.store.issue(
                REFRESH, ttl=s.refresh_token_ttl_s, **common)
        self.audit.event("token.issued", token_id=row.id, uid=identity.get("uid"),
                         client_id=client.client_id, family=family)
        return json_reply(200, out, pragma="no-cache")

    async def token(self, body: bytes, **_: Any) -> _Reply:
        form = dict(parse_qsl(body.decode("utf-8", "replace")))

        def err(error: str, text: str, status: int = 400) -> _Reply:
            return json_reply(status, {"error": error, "error_description": text})

        client = self._client_auth(form)
        if client is None:
            return err("invalid_client", "Unknown client or bad client credentials.", 401)
        grant = form.get("grant_type")
        if grant not in client.grant_types:
            return err("unsupported_grant_type" if grant not in GRANTS
                       else "unauthorized_client", "This grant is not allowed.")
        wanted = form.get("resource")
        if grant == "authorization_code":
            code = self.store.take_code(form.get("code") or "")  # consumed even on failure
            if code is None or code["client_id"] != client.client_id:
                return err("invalid_grant", "The code is unknown, used or expired.")
            if form.get("redirect_uri") != code["redirect_uri"]:
                return err("invalid_grant", "redirect_uri does not match the authorization.")
            verifier = form.get("code_verifier") or ""
            if not VERIFIER_RE.match(verifier) or not hmac.compare_digest(
                s256(verifier), code["code_challenge"]
            ):
                return err("invalid_grant", "PKCE verification failed.")
            if wanted and normalize_resource(wanted) != code["resource"]:
                return err("invalid_target", "resource does not match the authorization.")
            return self._issue_pair(client, code["family"], code["resource"],
                                    code["identity"])
        row = self.store.lookup(form.get("refresh_token") or "")
        if row is None or row.kind != REFRESH or row.client_id != client.client_id:
            return err("invalid_grant", "The refresh token is not valid.")
        if row.revoked_at is not None or not self.store.revoke_once(row.id):
            # A rotated refresh token came back: assume it leaked and end the family.
            self.store.revoke_family(row.family)
            self.audit.event("token.refresh_reuse", family=row.family, uid=row.uid,
                             client_id=client.client_id)
            return err("invalid_grant", "The refresh token was already used.")
        if row.expires_at <= time.time():
            return err("invalid_grant", "The refresh token has expired.")
        if wanted and normalize_resource(wanted) != row.resource:
            return err("invalid_target", "resource does not match the authorization.")
        return self._issue_pair(client, row.family, row.resource, row.identity)

    async def revoke(self, body: bytes, **_: Any) -> _Reply:
        form = dict(parse_qsl(body.decode("utf-8", "replace")))
        client = self._client_auth(form)
        if client is None:
            return json_reply(401, {"error": "invalid_client"})
        row = self.store.lookup(form.get("token") or "")
        if row is not None and row.client_id == client.client_id:
            if row.kind == REFRESH:
                self.store.revoke_family(row.family)
            else:
                self.store.revoke_once(row.id)
            self.audit.event("token.revoked", token_id=row.id, kind=row.kind,
                             client_id=client.client_id)
        return json_reply(200, {})  # RFC 7009: same answer for any token

    # ── /mcp/tokens (personal access tokens) ────────────────────────────────
    def _session(self, headers: dict[str, str]):
        return self.store.page_session(_cookies(headers).get(PAGE_COOKIE))

    async def tokens_page(self, headers: dict[str, str], **_: Any) -> _Reply:
        session = self._session(headers)
        if session is None:
            browser = new_secret()
            request_id = self.store.add_pending("pat", browser, {}, self.settings.login_ttl_s)
            return redirect(self._console_hop(request_id),
                            [self._flow_cookie(browser, self.settings.login_ttl_s)])
        identity, csrf = session
        return self._render_tokens(identity, csrf)

    def _render_tokens(self, identity: dict[str, Any], csrf: str, created: str | None = None,
                       note: str | None = None, status: int = 200) -> _Reply:
        esc = html.escape
        rows = []
        for t in self.store.pats(str(identity["uid"])):
            expired = " (expired)" if t.expires_at <= time.time() else ""
            rows.append(
                f"<tr><td>{esc(t.name or '')}</td><td>{_day(t.created_at)}</td>"
                f"<td>{_day(t.expires_at)}{expired}</td><td>"
                "<form method='post' action='/mcp/tokens'>"
                f"<input type='hidden' name='csrf' value='{esc(csrf)}'>"
                f"<input type='hidden' name='id' value='{esc(t.id)}'>"
                "<button name='action' value='revoke'>Revoke</button></form></td></tr>"
            )
        shown = (
            "<p><b>Your new token (shown once; copy it now):</b><br>"
            f"<code>{esc(created)}</code></p>" if created else ""
        )
        noted = f"<p class='warn'>{esc(note)}</p>" if note else ""
        table = (
            "<table><tr><th>Name</th><th>Created</th><th>Expires</th><th></th></tr>"
            + "".join(rows) + "</table>" if rows else "<p>No active tokens.</p>"
        )
        inner = (
            f"<p>Signed in as <b>{esc(str(identity.get('username') or identity['uid']))}</b>. "
            "Use a token as <code>Authorization: Bearer &lt;token&gt;</code> on "
            f"<code>{esc(self.base)}/mcp/platform</code> or <code>/mcp/adlc</code>.</p>"
            f"{noted}{shown}{table}<h2>New token</h2>"
            "<form method='post' action='/mcp/tokens'>"
            f"<input type='hidden' name='csrf' value='{esc(csrf)}'>"
            "<label>Name <input name='name' maxlength='80' required></label> "
            f"<label>Expires in days <input name='days' type='number' min='1' "
            f"max='{self.settings.pat_max_days}' value='30' required></label> "
            "<button name='action' value='create'>Create</button></form>"
        )
        return _page(status, "Launchpad MCP personal access tokens", inner)

    async def tokens_action(self, headers: dict[str, str], body: bytes, **_: Any) -> _Reply:
        session = self._session(headers)
        if session is None:
            return redirect(self.base + "/mcp/tokens", status=303)
        identity, csrf = session
        form = dict(parse_qsl(body.decode("utf-8", "replace")))
        if not hmac.compare_digest(form.get("csrf") or "", csrf):
            return _message(403, "Request refused", "The form expired. Reload the page.")
        uid = str(identity["uid"])
        if form.get("action") == "revoke":
            if self.store.revoke_pat(uid, form.get("id") or ""):
                self.audit.event("pat.revoked", token_id=form.get("id"), uid=uid)
            return redirect(self.base + "/mcp/tokens", status=303)
        if form.get("action") != "create":
            return self._render_tokens(identity, csrf, note="Unknown action.", status=400)
        name = "".join(ch for ch in (form.get("name") or "") if ch.isprintable()).strip()
        try:
            days = int(form.get("days") or "")
        except ValueError:
            days = 0
        if not 1 <= len(name) <= 80 or not 1 <= days <= self.settings.pat_max_days:
            return self._render_tokens(
                identity, csrf, status=400,
                note=f"Give a name (1-80 characters) and 1-{self.settings.pat_max_days} days.")
        value, row = self.store.issue(
            PAT, family=new_secret(), client_id=None, audience=self.base, resource=self.base,
            identity=identity, ttl=days * 86400, name=name)
        self.audit.event("pat.created", token_id=row.id, uid=uid, name=name, days=days)
        return self._render_tokens(identity, csrf, created=value)


def _day(ts: float) -> str:
    return time.strftime("%Y-%m-%d", time.gmtime(ts))


async def _read(receive: Callable, limit: int) -> bytes | None:
    buf = bytearray()
    more = True
    while more:
        msg = await receive()
        if msg.get("type") == "http.disconnect":
            break
        buf.extend(msg.get("body", b""))
        if len(buf) > limit:
            return None
        more = bool(msg.get("more_body", False))
    return bytes(buf)
