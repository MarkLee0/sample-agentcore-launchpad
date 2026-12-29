"""How to reach the companion MCP server (routers/mcp_connect.py): read-only, every
signed-in account's; the MCP URLs come from the allow-listed sign-in return URL, and only
an administrator sees the backend-side setup (key ids, never a key)."""

import base64
import json
from datetime import UTC, datetime, timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient

from app.core.config import Settings, get_settings
from app.core.db import DEFAULT_WORKSPACE_ID, SessionLocal
from app.main import create_app
from app.routers.mcp_connect import mcp_base_url
from app.services import users as users_service

ADMIN = {"username": "operator", "password": "s3cret-pass"}
PEER = ("127.0.0.1", 4321)
PASSWORD = "sufficient-pass"
ORIGIN = "https://lp.example.com"
PUB = base64.urlsafe_b64encode(Ed25519PrivateKey.generate().public_key().public_bytes(
    Encoding.Raw, PublicFormat.Raw)).rstrip(b"=").decode()


def _env(monkeypatch, *, uris=(f"{ORIGIN}/mcp/oauth/callback",), keys=True, idps=()):
    monkeypatch.setenv("LAUNCHPAD_AUTH_USERNAME", ADMIN["username"])
    monkeypatch.setenv("LAUNCHPAD_AUTH_PASSWORD", ADMIN["password"])
    if keys:
        monkeypatch.setenv("LAUNCHPAD_MCP_ASSERTION_KEYS", json.dumps({"k1": PUB}))
    else:
        monkeypatch.delenv("LAUNCHPAD_MCP_ASSERTION_KEYS", raising=False)
    monkeypatch.setenv("LAUNCHPAD_MCP_ASSERTION_IDPS", json.dumps(list(idps)))
    monkeypatch.setenv("LAUNCHPAD_MCP_AUTHORIZE_REDIRECT_URIS", json.dumps(list(uris)))
    get_settings.cache_clear()


@pytest.fixture
def make_app(monkeypatch):
    def build(**kw):
        _env(monkeypatch, **kw)
        return create_app()
    yield build
    get_settings.cache_clear()


def _member(username: str = "dev1") -> None:
    db = SessionLocal()
    try:
        user, _ = users_service.create_user(
            db, username=username, email=f"{username}@example.com", role="member",
            password=PASSWORD, workspaces=[DEFAULT_WORKSPACE_ID], created_by="test")
        user.expires_at = datetime.now(UTC) + timedelta(days=7)
        db.commit()
    finally:
        db.close()


def _client(app, username: str, password: str) -> TestClient:
    c = TestClient(app, client=PEER)
    res = c.post("/api/auth/login", json={"username": username, "password": password})
    assert res.status_code == 200, res.text
    return c


def test_a_member_gets_the_mcp_urls_and_may_sign_in(make_app):
    app = make_app()
    _member()
    body = _client(app, "dev1", PASSWORD).get("/api/mcp/connect").json()
    assert body["enabled"] is True
    assert body["base_url"] == ORIGIN
    assert [e["url"] for e in body["entries"]] == [
        f"{ORIGIN}/mcp/platform", f"{ORIGIN}/mcp/adlc", f"{ORIGIN}/mcp"]
    assert body["tokens_url"] == f"{ORIGIN}/mcp/tokens"
    assert body["metadata_url"] == f"{ORIGIN}/.well-known/oauth-authorization-server"
    assert body["you"] == {"username": "dev1", "can_sign_in": True}
    assert "setup" not in body  # the backend-side setup is the administrators'


def test_the_built_in_admin_is_told_it_cannot_sign_in_and_sees_the_setup(make_app):
    app = make_app(idps=["corp-idp"])
    body = _client(app, ADMIN["username"], ADMIN["password"]).get("/api/mcp/connect").json()
    assert body["you"]["can_sign_in"] is False
    assert body["sso_accounts"] is True
    assert body["setup"] == {
        "assertion_key_ids": ["k1"], "assertion_enabled": True,
        "redirect_uris": [f"{ORIGIN}/mcp/oauth/callback"], "sso_providers": ["corp-idp"]}
    assert PUB not in json.dumps(body)  # a key id, never the key


def test_off_without_a_key_or_a_return_url(make_app):
    for kw in ({"keys": False}, {"uris": ()}):
        app = make_app(**kw)
        body = _client(app, ADMIN["username"], ADMIN["password"]).get("/api/mcp/connect").json()
        assert body["enabled"] is False
        assert body["entries"] == [] and body["base_url"] is None and body["tokens_url"] is None


def test_signed_out_is_refused(make_app):
    app = make_app()
    assert TestClient(app, client=PEER).get("/api/mcp/connect").status_code == 401


@pytest.mark.parametrize("uris,want", [
    ([f"{ORIGIN}/mcp/oauth/callback"], ORIGIN),
    (["https://other.example/cb", f"{ORIGIN}/mcp/oauth/callback"], ORIGIN),
    ([f"{ORIGIN}/prefix/mcp/oauth/callback"], None),  # the MCP server sits at the origin root
    (["ftp://x.example/mcp/oauth/callback"], None),
    (["https://x.example/oauth/callback"], None),
    ([], None),
])
def test_the_base_url_comes_from_the_allow_listed_return_url(uris, want):
    assert mcp_base_url(Settings(mcp_authorize_redirect_uris=uris)) == want
