"""The MCP sign-in hand-off (services/mcp_authorize.py): a console session becomes a
one-time code for an allow-listed redirect URI, which the MCP server trades once, with
a token signed by its key, for the person — never an administrator or a steward."""

import base64
import json
import secrets
import time
from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qs, urlsplit

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.core.config import get_settings
from app.core.db import DEFAULT_WORKSPACE_ID, SessionLocal
from app.main import create_app
from app.models.ledger import AuditEvent
from app.routers import auth
from app.services import mcp_assertion, mcp_authorize
from app.services import users as users_service

ADMIN = {"username": "operator", "password": "s3cret-pass"}
PEER = ("127.0.0.1", 4321)
IDP = "corp-idp"
CALLBACK = "https://mcp.example.com/oauth/callback"
OTHER_CALLBACK = "https://mcp.example.com/oauth/callback2"
WITH_QUERY = "https://mcp.example.com/cb?tenant=t1"
PASSWORD = "sufficient-pass"
KEY = Ed25519PrivateKey.generate()
PUB = base64.urlsafe_b64encode(
    KEY.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).rstrip(b"=").decode()


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def exchange_token(code: str, rid: str, uri: str = CALLBACK, *, key=KEY,
                   header: dict | None = None, **over) -> str:
    now = int(time.time())
    claims = {"iss": "launchpad-mcp", "aud": mcp_assertion.EXCHANGE_AUDIENCE,
              "iat": now, "exp": now + 60, "jti": secrets.token_urlsafe(16),
              "lp_code": code, "request_id": rid, "redirect_uri": uri, **over}
    head = header or {"alg": "EdDSA", "typ": mcp_assertion.EXCHANGE_TYP, "kid": "k1"}
    signing = f"{_b64(json.dumps(head).encode())}.{_b64(json.dumps(claims).encode())}"
    return f"{signing}.{_b64(key.sign(signing.encode()))}"


def _env(monkeypatch, *, uris=(CALLBACK, OTHER_CALLBACK, WITH_QUERY), keys=True):
    monkeypatch.setenv("LAUNCHPAD_AUTH_USERNAME", ADMIN["username"])
    monkeypatch.setenv("LAUNCHPAD_AUTH_PASSWORD", ADMIN["password"])
    if keys:
        monkeypatch.setenv("LAUNCHPAD_MCP_ASSERTION_KEYS", json.dumps({"k1": PUB}))
    else:
        monkeypatch.delenv("LAUNCHPAD_MCP_ASSERTION_KEYS", raising=False)
    monkeypatch.setenv("LAUNCHPAD_MCP_ASSERTION_IDPS", json.dumps([IDP]))
    monkeypatch.setenv("LAUNCHPAD_MCP_AUTHORIZE_REDIRECT_URIS", json.dumps(list(uris)))
    get_settings.cache_clear()


@pytest.fixture
def app(monkeypatch):
    _env(monkeypatch)
    yield create_app()
    get_settings.cache_clear()


def _user(username: str, *, role: str = "member", sso: str | None = None) -> str:
    db = SessionLocal()
    try:
        member = role not in users_service.PLATFORM_ROLES
        user, _ = users_service.create_user(
            db, username=username, email=f"{username}@example.com", role=role,
            password=PASSWORD, workspaces=[DEFAULT_WORKSPACE_ID] if member else [],
            created_by="test")
        if sso:
            user.external_idp_id, user.external_subject = IDP, sso
        user.expires_at = datetime.now(UTC) + timedelta(days=7)
        db.commit()
        return user.id
    finally:
        db.close()


def _client(app, username: str | None = None, password: str = PASSWORD) -> TestClient:
    c = TestClient(app, client=PEER)
    if username is not None:
        res = c.post("/api/auth/login", json={"username": username, "password": password})
        assert res.status_code == 200, res.text
    return c


def rid() -> str:
    return secrets.token_urlsafe(24)


def _authorize(c: TestClient, request_id: str, uri: str = CALLBACK):
    return c.get("/api/auth/mcp-authorize",
                 params={"request_id": request_id, "redirect_uri": uri},
                 follow_redirects=False)


def _code(c: TestClient, request_id: str, uri: str = CALLBACK) -> str:
    res = _authorize(c, request_id, uri)
    assert res.status_code == 302, res.text
    location = res.headers["location"]
    assert location.startswith(uri)
    query = parse_qs(urlsplit(location).query)
    assert query["request_id"] == [request_id]
    return query["lp_code"][0]


def _exchange(app, token: str):
    with TestClient(app, client=PEER) as c:
        return c.post("/api/auth/mcp-authorize/exchange", json={"exchange": token})


def _journal(action: str, user_id: str | None = None) -> list[AuditEvent]:
    db = SessionLocal()
    try:
        query = select(AuditEvent).where(AuditEvent.action == action)
        if user_id is not None:
            query = query.where(AuditEvent.actor_user_id == user_id)
        return list(db.scalars(query).all())
    finally:
        db.close()


# ── the feature switch ─────────────────────────────────────────────────────────

@pytest.mark.parametrize("variant", ["no_uris", "no_keys"])
def test_off_without_redirect_uris_or_a_key(monkeypatch, variant):
    _env(monkeypatch, **({"uris": ()} if variant == "no_uris" else {"keys": False}))
    try:
        app = create_app()
        with TestClient(app, client=PEER) as c:
            assert _authorize(c, rid()).status_code == 404
            res = c.post("/api/auth/mcp-authorize/exchange", json={"exchange": "x"})
            assert res.status_code == 404
    finally:
        get_settings.cache_clear()


# ── the browser leg ────────────────────────────────────────────────────────────

@pytest.mark.parametrize("request_id", ["a" * 16, "b" * 128, "A-z_0" * 4])
def test_a_signed_out_browser_signs_in_first_and_comes_back(app, request_id):
    _user("comer")
    with _client(app) as c:
        res = _authorize(c, request_id)
        assert res.status_code == 302
        login = urlsplit(res.headers["location"])
        assert login.path == "/login" and not login.netloc  # same origin
        back = parse_qs(login.query)["next"][0]
        assert urlsplit(back).path == "/api/auth/mcp-authorize"
        assert parse_qs(urlsplit(back).query) == {
            "request_id": [request_id], "redirect_uri": [CALLBACK]}
        assert c.post("/api/auth/login",
                      json={"username": "comer", "password": PASSWORD}).status_code == 200
        again = c.get(back, follow_redirects=False)
        assert again.status_code == 302 and again.headers["location"].startswith(CALLBACK)


@pytest.mark.parametrize("request_id", [
    "a" * 15, "b" * 129, "has space here!!", "x" * 15 + ".", "", "é" * 20,
])
def test_a_malformed_request_id_is_refused(app, request_id):
    _user(f"rid-{secrets.token_hex(3)}")
    with _client(app) as c:
        res = _authorize(c, request_id)
    assert res.status_code == 400 and res.json()["code"] == "auth.mcp_authorize_invalid"


@pytest.mark.parametrize("uri", [
    "https://evil.example/cb", CALLBACK + "/", CALLBACK + "?x=1", CALLBACK.upper(),
    "http://mcp.example.com/oauth/callback", " " + CALLBACK, "",
])
def test_only_an_exactly_allow_listed_redirect_uri_is_accepted(app, uri):
    name = f"uri-{secrets.token_hex(3)}"
    _user(name)
    with _client(app, name) as c:
        res = _authorize(c, rid(), uri)
    assert res.status_code == 400 and res.json()["code"] == "auth.mcp_authorize_invalid"
    assert "location" not in res.headers


def test_an_mcp_assertion_is_not_a_browser_session(app):
    uid = _user("asserted")
    now = int(time.time())
    claims = {"iss": "launchpad-mcp", "aud": "launchpad-via-mcp", "uid": uid, "iat": now,
              "exp": now + 60, "jti": secrets.token_urlsafe(16)}
    head = {"alg": "EdDSA", "typ": mcp_assertion.TYP, "kid": "k1"}
    signing = f"{_b64(json.dumps(head).encode())}.{_b64(json.dumps(claims).encode())}"
    token = f"{signing}.{_b64(KEY.sign(signing.encode()))}"
    with _client(app) as c:
        res = c.get("/api/auth/mcp-authorize",
                    params={"request_id": rid(), "redirect_uri": CALLBACK},
                    headers={mcp_assertion.HEADER: token}, follow_redirects=False)
    assert res.status_code == 302 and urlsplit(res.headers["location"]).path == "/login"


def test_a_redirect_uri_with_a_query_keeps_it(app):
    _user("querier")
    with _client(app, "querier") as c:
        res = _authorize(c, "q" * 20, WITH_QUERY)
    query = parse_qs(urlsplit(res.headers["location"]).query)
    assert query["tenant"] == ["t1"] and query["request_id"] == ["q" * 20]
    assert len(query["lp_code"][0]) >= 43  # 32 random bytes, base64url


def test_the_built_in_admin_is_refused_and_journaled(app):
    before = len(_journal("auth.mcp_authorize_refused"))
    with _client(app, ADMIN["username"], ADMIN["password"]) as c:
        res = _authorize(c, rid())
    assert res.status_code == 403 and res.json()["code"] == "auth.mcp_privileged"
    rows = _journal("auth.mcp_authorize_refused")
    assert len(rows) == before + 1 and rows[-1].outcome == "refused"


@pytest.mark.parametrize("role", ["admin", "steward"])
def test_administrators_and_stewards_are_refused_and_journaled(app, role):
    uid = _user(f"boss-{role}", role=role)
    with _client(app, f"boss-{role}") as c:
        res = _authorize(c, rid())
    assert res.status_code == 403 and res.json()["code"] == "auth.mcp_privileged"
    rows = _journal("auth.mcp_authorize_refused", uid)
    assert len(rows) == 1 and rows[0].outcome == "refused"
    assert not _journal("auth.mcp_authorize_issued", uid)


# ── the exchange ───────────────────────────────────────────────────────────────

def test_a_local_account_is_handed_over_once(app):
    uid = _user("local-dev")
    request_id = rid()
    with _client(app, "local-dev") as c:
        code = _code(c, request_id)
    res = _exchange(app, exchange_token(code, request_id))
    assert res.status_code == 200, res.text
    assert res.json() == {
        "uid": uid, "username": "local-dev", "role": "member",
        "email": "local-dev@example.com", "account_source": "local",
        "external_idp_id": None, "external_subject": None,
    }
    assert len(_journal("auth.mcp_authorize_issued", uid)) == 1
    assert len(_journal("auth.mcp_exchange_ok", uid)) == 1
    again = _exchange(app, exchange_token(code, request_id))
    assert again.status_code == 400 and again.json()["code"] == "auth.mcp_exchange_invalid"


def test_an_sso_account_carries_its_identity_provider_link(app):
    uid = _user("sso-dev", sso="sub-42")
    request_id = rid()
    # an SSO account has no password login: the cookie its SSO callback would set
    db = SessionLocal()
    try:
        user = db.get(users_service.User, uid)
        cookie = auth._issue(user.username, int(time.time()) + 600, get_settings(),
                             user_id=uid, stamp=auth.account_stamp(user))
    finally:
        db.close()
    with _client(app) as c:
        c.cookies.set(auth.COOKIE_NAME, cookie)
        code = _code(c, request_id)
    body = _exchange(app, exchange_token(code, request_id)).json()
    assert body["uid"] == uid and body["account_source"] == "sso"
    assert (body["external_idp_id"], body["external_subject"]) == (IDP, "sub-42")


def test_the_code_is_stored_only_as_its_hash(app):
    _user("hashed")
    request_id = rid()
    with _client(app, "hashed") as c:
        code = _code(c, request_id)
    rows = mcp_authorize.CODES._rows
    assert code not in rows and mcp_authorize._digest(code) in rows


def test_an_expired_code_fails():
    code = mcp_authorize.CODES.issue("u1", "r" * 16, CALLBACK, now=time.time() - 61)
    assert mcp_authorize.CODES.take(code) is None
    fresh = mcp_authorize.CODES.issue("u1", "r" * 16, CALLBACK)
    assert mcp_authorize.CODES.take(fresh) is not None
    assert mcp_authorize.CODES.take(fresh) is None


def test_an_expired_code_fails_at_the_exchange(app):
    uid = _user("late")
    request_id = rid()
    code = mcp_authorize.CODES.issue(uid, request_id, CALLBACK, now=time.time() - 61)
    res = _exchange(app, exchange_token(code, request_id))
    assert res.status_code == 400 and res.json()["code"] == "auth.mcp_exchange_invalid"


@pytest.mark.parametrize("mismatch", ["request_id", "redirect_uri"])
def test_a_code_is_bound_to_its_request_and_burned_by_a_wrong_attempt(app, mismatch):
    name = f"bound-{mismatch}"
    _user(name)
    request_id = rid()
    with _client(app, name) as c:
        code = _code(c, request_id)
    wrong = (exchange_token(code, rid()) if mismatch == "request_id"
             else exchange_token(code, request_id, OTHER_CALLBACK))
    res = _exchange(app, wrong)
    assert res.status_code == 400 and res.json()["code"] == "auth.mcp_exchange_invalid"
    right = _exchange(app, exchange_token(code, request_id))
    assert right.status_code == 400  # consumed by the failed attempt


def test_a_replayed_exchange_jti_fails(app):
    _user("replayer")
    first, second = rid(), rid()
    with _client(app, "replayer") as c:
        code1, code2 = _code(c, first), _code(c, second)
    jti = secrets.token_urlsafe(16)
    assert _exchange(app, exchange_token(code1, first, jti=jti)).status_code == 200
    res = _exchange(app, exchange_token(code2, second, jti=jti))
    assert res.status_code == 400 and res.json()["code"] == "auth.mcp_exchange_invalid"


@pytest.mark.parametrize("forgery", [
    "unknown_key", "unknown_kid", "assertion_typ", "assertion_aud", "other_issuer",
    "too_long", "expired", "alg_none", "no_jti", "not_a_jwt",
])
def test_a_forged_exchange_fails_and_burns_the_code(app, forgery):
    name = f"forged-{forgery}"
    _user(name)
    request_id = rid()
    with _client(app, name) as c:
        code = _code(c, request_id)
    now = int(time.time())
    token = {
        "unknown_key": exchange_token(code, request_id, key=Ed25519PrivateKey.generate()),
        "unknown_kid": exchange_token(code, request_id, header={
            "alg": "EdDSA", "typ": mcp_assertion.EXCHANGE_TYP, "kid": "k9"}),
        "assertion_typ": exchange_token(code, request_id, header={
            "alg": "EdDSA", "typ": mcp_assertion.TYP, "kid": "k1"}),
        "assertion_aud": exchange_token(code, request_id, aud="launchpad-via-mcp"),
        "other_issuer": exchange_token(code, request_id, iss="someone"),
        "too_long": exchange_token(code, request_id, exp=now + 3600),
        "expired": exchange_token(code, request_id, iat=now - 300, exp=now - 240),
        "alg_none": exchange_token(code, request_id, header={
            "alg": "none", "typ": mcp_assertion.EXCHANGE_TYP, "kid": "k1"}),
        "no_jti": exchange_token(code, request_id, jti=""),
        "not_a_jwt": code,
    }[forgery]
    res = _exchange(app, token)
    assert res.status_code == 400 and res.json()["code"] == "auth.mcp_exchange_invalid"
    if forgery != "not_a_jwt":
        assert _exchange(app, exchange_token(code, request_id)).status_code == 400


def test_an_exchange_token_is_not_an_assertion(app):
    """The two token kinds differ in `typ` and `aud`: neither stands in for the other
    (the other direction is `assertion_typ` / `assertion_aud` above)."""
    uid = _user("crossed")
    request_id = rid()
    with _client(app, "crossed") as c:
        code = _code(c, request_id)
    token = exchange_token(code, request_id)
    assert mcp_assertion.verify(token, get_settings()) is None
    assert _exchange(app, token).status_code == 200
    assert _journal("auth.mcp_exchange_ok", uid)


def test_an_account_promoted_after_the_code_is_refused_at_the_exchange(app):
    uid = _user("promoted")
    request_id = rid()
    with _client(app, "promoted") as c:
        code = _code(c, request_id)
    db = SessionLocal()
    try:
        db.get(users_service.User, uid).role = "steward"
        db.commit()
    finally:
        db.close()
    res = _exchange(app, exchange_token(code, request_id))
    assert res.status_code == 403 and res.json()["code"] == "auth.mcp_privileged"
    rows = _journal("auth.mcp_exchange_refused", uid)
    assert len(rows) == 1 and rows[0].outcome == "refused"
    assert not _journal("auth.mcp_exchange_ok", uid)


def test_an_account_disabled_after_the_code_is_refused(app):
    uid = _user("disabled-later")
    request_id = rid()
    with _client(app, "disabled-later") as c:
        code = _code(c, request_id)
    db = SessionLocal()
    try:
        db.get(users_service.User, uid).status = users_service.STATUS_DISABLED
        db.commit()
    finally:
        db.close()
    res = _exchange(app, exchange_token(code, request_id))
    assert res.status_code == 400 and res.json()["code"] == "auth.mcp_exchange_invalid"
    assert _journal("auth.mcp_exchange_refused", uid)


def test_the_exchange_reads_no_cookie(app):
    """A browser session of another account does not change who the code names."""
    uid = _user("named")
    _user("bystander")
    request_id = rid()
    with _client(app, "named") as c:
        code = _code(c, request_id)
    with _client(app, "bystander") as other:
        res = other.post("/api/auth/mcp-authorize/exchange",
                         json={"exchange": exchange_token(code, request_id)})
    assert res.status_code == 200 and res.json()["uid"] == uid
