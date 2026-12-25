"""A fake Launchpad console implementing the C1 user assertion and the C2 sign-in
hand-off exactly as the interface contract states, plus the few API routes the tool
tests call. The MCP server reaches it server to server through ``httpx.ASGITransport``;
tests drive its browser side with a separate ``TestClient``."""

import base64
import json
import re
import secrets
import time
from urllib.parse import urlencode

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse, Response
from starlette.routing import Route
from starlette.testclient import TestClient

from launchpad_mcp import catalog, config
from launchpad_mcp.backend import Backend
from launchpad_mcp.server import build

BASE = "https://mcp.example.com"
CONSOLE = "https://console.example.com"
CALLBACK = BASE + "/mcp/oauth/callback"
KID = "k1"
KEY = Ed25519PrivateKey.generate()
ACCEPT = {"Accept": "application/json, text/event-stream"}
DEV = ["project.use", "project.write", "agents.deploy", "eval.run", "criteria.manage"]
RID_RE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")
PRIVILEGED = {"admin", "steward"}


def _project(pid, perms, default=False):
    return {"id": pid, "name": pid.upper(), "department_id": "d1", "status": "active",
            "is_workspace_default": default, "permissions": perms}


def users():
    def u(uid, name, role="member", idp=None, sub=None):
        return {"uid": uid, "username": name, "role": role, "email": f"{name}@example.com",
                "account_source": "sso" if idp else "local", "external_idp_id": idp,
                "external_subject": sub, "active": True}

    return {
        "alice": u("u-alice", "alice"),
        "bob": u("u-bob", "bob", idp="corp-idp", sub="sub-bob"),
        "root": u("u-root", "root", role="admin"),
        "stew": u("u-stew", "stew", role="steward"),
    }


PROJECTS = {
    "u-alice": [_project("p1", DEV, default=True), _project("p2", DEV),
                _project("viewer-p", [])],
    "u-bob": [_project("p1", ["project.use"], default=True)],
}
AGENTS = {
    "p1": [{"id": "a1", "name": "one", "status": "active"}],
    "p2": [{"id": "a2", "name": "two", "status": "active"}],
    "viewer-p": [{"id": "a3", "name": "three", "status": "active"}],
}
GATE = {"a1": "PASS", "a2": "BLOCKED"}
RELEASE = {
    "a1": {"release_mode": "gated", "records": [],
           "criteria_set": {"status": "published", "signed_by": "bob"}},
    "a2": {"release_mode": "gated", "records": [],
           "criteria_set": {"status": "published", "signed_by": None}},
}
WATCH = {
    "a1": {"config": {"enabled": True}, "runs": []},
    "a2": {"config": None, "series": [], "alerts": [], "runs": []},
}


def _unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


class FakeConsole:
    """State shared by the console's browser routes and its API."""

    def __init__(self):
        self.users = users()
        self.redirect_uris = [CALLBACK]
        self.codes: dict[str, dict] = {}
        self.jtis: set[str] = set()
        self.assertions: list[dict] = []
        self.requests: list[Request] = []
        self.audit: list[dict] = []
        self.exchange_headers: list[dict] = []
        self.app = Starlette(routes=[
            Route("/api/auth/mcp-authorize", self.authorize),
            Route("/api/auth/mcp-authorize/exchange", self.exchange, methods=["POST"]),
            Route("/api/{rest:path}", self.api, methods=["GET", "POST", "PUT", "PATCH",
                                                         "DELETE"]),
        ])

    def by_uid(self, uid):
        return next((u for u in self.users.values() if u["uid"] == uid), None)

    def _jwt(self, token: str, typ: str, aud: str) -> dict | None:
        try:
            head_b, body_b, sig_b = token.split(".")
            head, claims = json.loads(_unb64(head_b)), json.loads(_unb64(body_b))
            KEY.public_key().verify(_unb64(sig_b), f"{head_b}.{body_b}".encode())
        except Exception:  # noqa: BLE001 - any malformed token is simply invalid
            return None
        now = time.time()
        if (head.get("alg") != "EdDSA" or head.get("typ") != typ or head.get("kid") != KID
                or claims.get("iss") != "launchpad-mcp" or claims.get("aud") != aud
                or not claims["iat"] - 30 <= now <= claims["exp"] + 30
                or claims["exp"] - claims["iat"] > 60
                or claims.get("jti") in self.jtis):
            return None
        self.jtis.add(claims["jti"])
        return claims

    # C2 step 1 (browser)
    async def authorize(self, request: Request) -> Response:
        rid = request.query_params.get("request_id", "")
        uri = request.query_params.get("redirect_uri", "")
        if not self.redirect_uris or uri not in self.redirect_uris or not RID_RE.match(rid):
            return JSONResponse({"code": "not_found"}, 404)
        user = self.users.get(request.cookies.get("console_session", ""))
        if user is None:
            here = f"/api/auth/mcp-authorize?{urlencode({'request_id': rid, 'redirect_uri': uri})}"
            return RedirectResponse(f"/login?{urlencode({'next': here})}", 302)
        if user["role"] in PRIVILEGED:
            self.audit.append({"action": "auth.mcp_privileged", "uid": user["uid"]})
            return JSONResponse({"code": "auth.mcp_privileged",
                                 "message": "Use a role account to sign in to MCP."}, 403)
        code = base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode()
        self.codes[code] = {"uid": user["uid"], "rid": rid, "uri": uri, "exp": time.time() + 60}
        return RedirectResponse(f"{uri}?{urlencode({'lp_code': code, 'request_id': rid})}", 302)

    # C2 step 2 (server to server)
    async def exchange(self, request: Request) -> Response:
        self.exchange_headers.append(dict(request.headers))
        bad = JSONResponse({"code": "auth.mcp_exchange_invalid", "message": "invalid"}, 400)
        if "cookie" in request.headers:
            return bad
        body = await request.json()
        claims = self._jwt(str(body.get("exchange") or ""), "launchpad-mcp-exchange+jwt",
                           "launchpad-mcp-exchange")
        if claims is None:
            return bad
        row = self.codes.pop(str(claims.get("lp_code")), None)  # consumed on first attempt
        if (row is None or row["exp"] < time.time() or row["rid"] != claims.get("request_id")
                or row["uri"] != claims.get("redirect_uri")):
            return bad
        user = self.by_uid(row["uid"])
        if user is None or not user["active"]:
            return bad
        if user["role"] in PRIVILEGED:
            return JSONResponse({"code": "auth.mcp_privileged", "message": "role account"}, 403)
        return JSONResponse({k: user[k] for k in (
            "uid", "username", "role", "email", "account_source", "external_idp_id",
            "external_subject")})

    def _person(self, request: Request):
        claims = self._jwt(request.headers.get("x-launchpad-assertion", ""),
                           "launchpad-mcp+jwt", "launchpad-via-mcp")
        if claims is None:
            return None
        self.assertions.append(claims)
        local = "uid" in claims
        sso = "idp" in claims or "sub" in claims
        if local == sso:  # exactly one form
            return None
        if local:
            user = self.by_uid(claims["uid"])
        else:
            user = next((u for u in self.users.values()
                         if (u["external_idp_id"], u["external_subject"])
                         == (claims.get("idp"), claims.get("sub"))), None)
        if user is None or not user["active"] or user["role"] in PRIVILEGED:
            return None
        return user

    async def api(self, request: Request) -> Response:
        self.requests.append(request)
        user = self._person(request)
        if user is None:
            return JSONResponse({"code": "auth.required", "message": "x"}, 401)
        path, proj, method = request.url.path, request.headers.get("x-project"), request.method
        if path == "/api/me/access":
            return JSONResponse({"user_id": user["uid"], "username": user["username"],
                                 "workspaces": [{"workspace_id": "default",
                                                 "projects": PROJECTS.get(user["uid"], [])}]})
        if path == "/api/agents" and method == "GET":
            return JSONResponse({"agents": AGENTS.get(proj, [])})
        if path.startswith("/api/agents/") and path.endswith("/release/gate"):
            aid = path.split("/")[3]
            return JSONResponse({"status": "decided",
                                 "report": {"verdict": GATE[aid], "criteria": []}})
        if path.startswith("/api/agents/") and path.endswith(("/release", "/watch")):
            aid = path.split("/")[3]
            return JSONResponse((RELEASE if path.endswith("/release") else WATCH)[aid])
        if path.startswith("/api/agents/") and method == "GET":
            aid = path.split("/")[3]
            if any(a["id"] == aid for a in AGENTS.get(proj, [])):
                return JSONResponse({"agent": {"id": aid}})
            return JSONResponse({"code": "agent.not_found", "message": "x"}, 404)
        if path == "/api/agents" and method == "POST":
            return JSONResponse({"agent": {"id": "a9"}, "job_id": "j9"}, 202)
        if path == "/api/eval/runs" and method == "POST":
            return JSONResponse({"code": "run.cost_confirm_required", "message": "confirm",
                                 "detail": {"usd": 1}}, 409)
        if path.endswith("/publish"):
            return JSONResponse({"code": "auth.mcp_console_only", "message": "console"}, 403)
        return JSONResponse({"ok": True, "path": path})


def make_settings(tmp_path, **overrides) -> config.Settings:
    key_file = tmp_path / "assertion.key"
    if not key_file.exists():
        key_file.write_bytes(KEY.private_bytes(Encoding.PEM, PrivateFormat.PKCS8,
                                               NoEncryption()))
    values = dict(
        public_url=BASE, backend_url="http://console", console_url=CONSOLE,
        audit_file=tmp_path / "audit.jsonl", store_file=tmp_path / "store.db",
        host="127.0.0.1", port=0, allowed_hosts=(), max_upload_bytes=1 << 20,
        assertion_key_file=key_file, assertion_kid=KID,
    )
    values.update(overrides)
    return config.Settings(**values)


class World:
    def __init__(self, tmp_path, **overrides):
        self.console = FakeConsole()
        self.settings = make_settings(tmp_path, **overrides)
        from launchpad_mcp.assertion import Signer

        backend = Backend(
            self.settings.backend_url,
            Signer(self.settings.assertion_key_file, KID),
            transport=httpx.ASGITransport(app=self.console.app),
        )
        self.asgi, self.app = build(self.settings, backend)

    def audit(self) -> list[dict]:
        path = self.settings.audit_file
        if not path.exists():
            return []
        return [json.loads(x) for x in path.read_text("utf-8").splitlines()]

    def pat(self, username="alice", days=30) -> str:
        """A PAT issued straight into the store, for tests that are not about sign-in."""
        u = self.console.users[username]
        identity = {k: u[k] for k in ("uid", "username", "role", "email", "account_source",
                                      "external_idp_id", "external_subject")}
        value, _ = self.app.auth.issue("pat", family="f-" + username, client_id=None,
                                       audience=BASE, resource=BASE, identity=identity,
                                       ttl=days * 86400, name="test")
        return value


@pytest.fixture
def world(tmp_path):
    return World(tmp_path)


@pytest.fixture
def mcp(world):
    with TestClient(world.asgi, base_url=BASE) as client:
        yield client


def browser(world, username: str | None) -> TestClient:
    client = TestClient(world.console.app, base_url=CONSOLE)
    if username:
        client.cookies.set("console_session", username)
    return client


def rpc(client, entry, method, params, token=None, extra=None):
    headers = {**ACCEPT, **({"Authorization": f"Bearer {token}"} if token else {}),
               **(extra or {})}
    body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    return client.post(f"/mcp/{entry}".rstrip("/"), json=body, headers=headers)


def call(client, entry, tool, args, token) -> dict:
    resp = rpc(client, entry, "tools/call", {"name": tool, "arguments": args}, token)
    assert resp.status_code == 200, resp.text
    result = resp.json()["result"]
    return result.get("structuredContent") or json.loads(result["content"][0]["text"])


def total_tools() -> int:
    return sum(len(catalog.BY_ENTRY[e]) for e in catalog.BOTH)
