"""Optional Ed25519 user assertions from a companion MCP server (services/mcp_assertion.py):
who a signed request is, and that it never reaches a human decision or an administrator's
route whatever the person holds in a browser."""

import base64
import json
import secrets
import threading
import time
from datetime import UTC, datetime, timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.core import route_policy
from app.core.config import Settings, get_settings
from app.core.db import DEFAULT_WORKSPACE_ID, SessionLocal
from app.main import create_app
from app.models.projects import ProjectMember
from app.routers.auth import Identity, _assertion_identity
from app.services import access, mcp_assertion
from app.services import users as users_service
from tests.conftest import TEST_PROJECT

ADMIN = {"username": "operator", "password": "s3cret-pass"}
PEER = ("127.0.0.1", 4321)
IDP = "corp-idp"
KEY = Ed25519PrivateKey.generate()
PUB = base64.urlsafe_b64encode(
    KEY.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).rstrip(b"=").decode()


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def sign(sub: str, *, key=KEY, header: dict | None = None, **over) -> str:
    now = int(time.time())
    claims = {"iss": "launchpad-mcp", "aud": "launchpad-via-mcp", "idp": IDP, "sub": sub,
              "iat": now, "nbf": now, "exp": now + 60, "jti": secrets.token_urlsafe(16),
              "act": {"sub": "launchpad-mcp", "tool": "t.op"}, **over}
    head = header or {"alg": "EdDSA", "typ": mcp_assertion.TYP, "kid": "k1"}
    signing = f"{_b64(json.dumps(head).encode())}.{_b64(json.dumps(claims).encode())}"
    return f"{signing}.{_b64(key.sign(signing.encode()))}"


def settings(**over) -> Settings:
    return Settings(mcp_assertion_keys={"k1": PUB}, mcp_assertion_idps=[IDP], **over)


# ── the token ─────────────────────────────────────────────────────────────────

def test_a_valid_assertion_names_its_person():
    claims = mcp_assertion.verify(sign("user_a"), settings())
    assert claims is not None and (claims.idp, claims.subject) == (IDP, "user_a")
    assert claims.actor["tool"] == "t.op"


@pytest.mark.parametrize("case", [
    "tampered", "other_key", "unknown_kid", "alg_none", "alg_hs256", "typ", "iss", "aud",
    "idp", "expired", "not_yet", "too_long", "no_jti", "short_jti", "empty_sub",
    "exp_before_iat", "future_iat", "nbf_after_exp", "nan_exp", "inf_exp", "bool_exp",
    "oversized", "padded_segment", "invalid_b64_char", "garbage",
])
def test_bad_assertions_are_refused(case):
    now = int(time.time())
    good = sign("user_a")
    head, payload, sig = good.split(".")
    token = {
        "tampered": good[:-4] + ("AAAA" if not good.endswith("AAAA") else "BBBB"),
        "other_key": sign("user_a", key=Ed25519PrivateKey.generate()),
        "unknown_kid": sign("user_a", header={"alg": "EdDSA", "typ": mcp_assertion.TYP,
                                              "kid": "k2"}),
        "alg_none": sign("user_a", header={"alg": "none", "typ": mcp_assertion.TYP,
                                           "kid": "k1"}),
        "alg_hs256": sign("user_a", header={"alg": "HS256", "typ": mcp_assertion.TYP,
                                            "kid": "k1"}),
        "typ": sign("user_a", header={"alg": "EdDSA", "typ": "JWT", "kid": "k1"}),
        "iss": sign("user_a", iss="someone"),
        "aud": sign("user_a", aud="launchpad"),
        "idp": sign("user_a", idp="other-idp"),
        "expired": sign("user_a", iat=now - 300, nbf=now - 300, exp=now - 240),
        "not_yet": sign("user_a", nbf=now + 120, exp=now + 150),
        "too_long": sign("user_a", exp=now + 3600),
        "no_jti": sign("user_a", jti=""),
        "short_jti": sign("user_a", jti="short-jti"),
        "empty_sub": sign(""),
        "exp_before_iat": sign("user_a", iat=now + 10, nbf=now, exp=now + 5),
        "future_iat": sign("user_a", iat=now + 600, nbf=now, exp=now + 660),
        "nbf_after_exp": sign("user_a", iat=now, nbf=now + 20, exp=now + 10),
        "nan_exp": sign("user_a", iat=float("nan"), nbf=float("nan"), exp=float("nan")),
        "inf_exp": sign("user_a", iat=float("inf"), nbf=now, exp=float("inf")),
        "bool_exp": sign("user_a", exp=True),
        "oversized": sign("user_a", extra="x" * mcp_assertion.MAX_TOKEN_BYTES),
        "padded_segment": f"{head}=.{payload}.{sig}",
        "invalid_b64_char": f"{head}!{payload}.{sig}",
        "garbage": "not.a.token",
    }[case]
    assert mcp_assertion.verify(token, settings()) is None


def test_clock_skew_within_leeway_is_accepted_and_beyond_is_refused():
    moment = 1_700_000_000.0
    slightly_ahead = sign("user_a", iat=moment + 25, nbf=moment + 25, exp=moment + 85)
    slightly_behind = sign("user_a", iat=moment - 85, nbf=moment - 85, exp=moment - 25)
    too_ahead = sign("user_a", iat=moment + 31, nbf=moment + 31, exp=moment + 91)
    too_behind = sign("user_a", iat=moment - 91, nbf=moment - 91, exp=moment - 31)
    assert mcp_assertion.verify(slightly_ahead, settings(), now=moment) is not None
    assert mcp_assertion.verify(slightly_behind, settings(), now=moment) is not None
    assert mcp_assertion.verify(too_ahead, settings(), now=moment) is None
    assert mcp_assertion.verify(too_behind, settings(), now=moment) is None


def test_key_rotation_accepts_multiple_keys_and_ignores_malformed_key():
    key2 = Ed25519PrivateKey.generate()
    pub2_padded = base64.urlsafe_b64encode(
        key2.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()
    cfg = Settings(
        mcp_assertion_keys={"k1": PUB, "k2": pub2_padded, "broken": "not-a-valid-key!"},
        mcp_assertion_idps=[IDP],
    )
    tok1 = sign("user_a", key=KEY, header={"alg": "EdDSA", "typ": mcp_assertion.TYP, "kid": "k1"})
    tok2 = sign("user_a", key=key2, header={"alg": "EdDSA", "typ": mcp_assertion.TYP, "kid": "k2"})
    tok_bad = sign("user_a", key=KEY,
                   header={"alg": "EdDSA", "typ": mcp_assertion.TYP, "kid": "broken"})
    assert mcp_assertion.verify(tok1, cfg) is not None
    assert mcp_assertion.verify(tok2, cfg) is not None
    assert mcp_assertion.verify(tok_bad, cfg) is None


def test_an_assertion_is_used_once():
    token = sign("user_a")
    assert mcp_assertion.verify(token, settings()) is not None
    assert mcp_assertion.verify(token, settings()) is None


def test_seen_cache_evicts_expired_out_of_order_and_enforces_capacity():
    seen = mcp_assertion._Seen(capacity=2)
    # Longer-lived token inserted first; shorter-lived inserted second.
    assert seen.first_use("long-lived", expires=200.0, now=100.0)
    assert seen.first_use("short-lived", expires=110.0, now=100.0)
    # At t=120, short-lived is expired while long-lived is still active.
    assert seen.first_use("third", expires=150.0, now=120.0)
    # long-lived must NOT have been evicted behind short-lived.
    assert not seen.first_use("long-lived", expires=200.0, now=120.0)
    # Inserting a fourth at capacity evicts the earliest-expiring ("third", 150.0).
    assert seen.first_use("fourth", expires=180.0, now=120.0)
    assert not seen.first_use("long-lived", expires=200.0, now=120.0)


def test_seen_cache_is_thread_safe_under_concurrent_replay():
    seen = mcp_assertion._Seen(capacity=100)
    barrier = threading.Barrier(8)
    results: list[bool] = []
    lock = threading.Lock()

    def worker():
        barrier.wait()
        accepted = seen.first_use("shared-jti-00000000", expires=200.0, now=100.0)
        with lock:
            results.append(accepted)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count(True) == 1
    assert results.count(False) == 7


def test_off_until_a_key_is_configured():
    assert mcp_assertion.verify(sign("user_a"), Settings()) is None


# ── what such a request may do ─────────────────────────────────────────────────

def test_identity_never_holds_a_human_decision_key():
    person = Identity(username="a", role="operator",
                      permissions=frozenset({"release.sign", "eval.run"}))
    via = Identity(username="a", role="operator",
                   permissions=frozenset({"release.sign", "eval.run"}), via_mcp=True)
    assert person.can("release.sign") and not via.can("release.sign")
    assert via.can("eval.run")


def test_every_console_only_route_is_classified_for_the_mcp():
    roles = {role for role in route_policy.ROUTE_POLICY.values()}
    refused = {r for r in roles if route_policy.console_only_for_mcp(r)}
    assert route_policy.ADMIN in refused
    for key in mcp_assertion.MCP_FORBIDDEN:
        for role in roles:
            if key in role.split("+") or role.endswith(f":{key}"):
                assert role in refused, role
    assert not route_policy.console_only_for_mcp(route_policy.MEMBER)
    assert not route_policy.console_only_for_mcp("perm:eval.run")


# ── end to end through the app ─────────────────────────────────────────────────

@pytest.fixture
def app(monkeypatch):
    monkeypatch.setenv("LAUNCHPAD_AUTH_USERNAME", ADMIN["username"])
    monkeypatch.setenv("LAUNCHPAD_AUTH_PASSWORD", ADMIN["password"])
    monkeypatch.setenv("LAUNCHPAD_MCP_ASSERTION_KEYS", json.dumps({"k1": PUB}))
    monkeypatch.setenv("LAUNCHPAD_MCP_ASSERTION_IDPS", json.dumps([IDP]))
    get_settings.cache_clear()
    yield create_app()
    get_settings.cache_clear()


def _sso_user(username: str, sub: str, *, role: str = "member",
              project_role: str = "biz_owner", expires_days: int = 7) -> str:
    db = SessionLocal()
    try:
        member = role not in users_service.PLATFORM_ROLES
        user, _ = users_service.create_user(
            db, username=username, email=f"{username}@example.com", role=role,
            password="sufficient-pass", workspaces=[DEFAULT_WORKSPACE_ID] if member else [],
            created_by="test")
        user.external_idp_id, user.external_subject = IDP, sub
        user.expires_at = datetime.now(UTC) + timedelta(days=expires_days)
        if member:  # the grant made it an `inherit` member of the default project
            row = db.get(ProjectMember, (TEST_PROJECT, user.id)) or ProjectMember(
                project_id=TEST_PROJECT, user_id=user.id)
            row.role_key = project_role
            db.add(row)
        db.commit()
        return user.id
    finally:
        db.close()


def _call(app, method: str, path: str, token: str, **kw):
    headers = {mcp_assertion.HEADER: token, "X-Project": TEST_PROJECT, **kw.pop("headers", {})}
    with TestClient(app, client=PEER) as c:
        return c.request(method, path, headers=headers, **kw)


def test_the_person_is_the_caller_with_narrowed_keys(app):
    _sso_user("bizzy", "user_biz")
    status = _call(app, "GET", "/api/auth/status", sign("user_biz")).json()
    assert status["authenticated"] and status["username"] == "bizzy"
    assert "criteria.sign" not in status["permissions"]
    access_view = _call(app, "GET", "/api/me/access", sign("user_biz")).json()
    keys = {k for w in access_view["workspaces"] for p in w["projects"]
            if p["id"] == TEST_PROJECT for k in p["permissions"]}
    assert "criteria.manage" in keys
    assert not keys & mcp_assertion.MCP_FORBIDDEN


def test_actor_cannot_spoof_via_field():
    _sso_user("spoof", "user_spoof")
    token = sign("user_spoof", act={"via": "browser", "tool": "t.op"})
    identity = _assertion_identity(token, settings(), None)
    assert identity is not None
    assert identity.via_mcp is True
    assert identity.actor is not None and identity.actor["via"] == "mcp"
    assert identity.actor["tool"] == "t.op"


def test_a_project_scope_through_the_mcp_drops_the_decision_keys():
    uid = _sso_user("bizzy2", "user_biz2")
    via = Identity(username="bizzy2", role="member", user_id=uid, via_mcp=True)
    plain = Identity(username="bizzy2", role="member", user_id=uid)
    db = SessionLocal()
    try:
        narrowed = access.resolve_project(db, via, DEFAULT_WORKSPACE_ID, TEST_PROJECT, "POST")
        full = access.resolve_project(db, plain, DEFAULT_WORKSPACE_ID, TEST_PROJECT, "POST")
    finally:
        db.close()
    assert full.can("criteria.sign") and not narrowed.can("criteria.sign")
    assert narrowed.can("criteria.manage") and not narrowed.bypass


def test_signing_and_admin_routes_are_console_only(app):
    _sso_user("bizzy3", "user_biz3")
    res = _call(app, "POST", "/api/criteria-sets/lin1/sign", sign("user_biz3"), json={})
    assert res.status_code == 403 and res.json()["code"] == "auth.mcp_console_only"
    admin_res = _call(app, "GET", "/api/users", sign("user_biz3"))
    assert admin_res.status_code == 403 and admin_res.json()["code"] == "auth.mcp_console_only"


@pytest.mark.parametrize("role", ["admin", "steward"])
def test_administrators_are_refused(app, role):
    _sso_user(f"boss-{role}", f"user_{role}", role=role)
    res = _call(app, "GET", "/api/me/access", sign(f"user_{role}"))
    assert res.status_code == 401


def test_unknown_disabled_expired_and_mixed_credentials_are_refused(app):
    uid = _sso_user("gone", "user_gone")
    _sso_user("expired-user", "user_expired", expires_days=-1)
    assert _call(app, "GET", "/api/me/access", sign("user_nobody")).status_code == 401
    assert _call(app, "GET", "/api/me/access", sign("user_expired")).status_code == 401
    with TestClient(app, client=PEER) as c:
        c.cookies.set("launchpad_session", "anything")
        mixed = c.get("/api/me/access", headers={mcp_assertion.HEADER: sign("user_gone")})
    assert mixed.status_code == 401
    db = SessionLocal()
    try:
        db.get(users_service.User, uid).status = users_service.STATUS_DISABLED
        db.commit()
    finally:
        db.close()
    assert _call(app, "GET", "/api/me/access", sign("user_gone")).status_code == 401


def test_the_header_is_ignored_when_the_feature_is_off(monkeypatch):
    monkeypatch.setenv("LAUNCHPAD_AUTH_USERNAME", ADMIN["username"])
    monkeypatch.setenv("LAUNCHPAD_AUTH_PASSWORD", ADMIN["password"])
    monkeypatch.delenv("LAUNCHPAD_MCP_ASSERTION_KEYS", raising=False)
    get_settings.cache_clear()
    try:
        _sso_user("offline", "user_off")
        res = _call(create_app(), "GET", "/api/me/access", sign("user_off"))
        assert res.status_code == 401 and res.json()["code"] == "auth.required"
    finally:
        get_settings.cache_clear()


# ── the local form: `uid` names a `users.id` ───────────────────────────────────

def sign_uid(uid, *, key=KEY, **over) -> str:
    """An assertion in the local form (no `idp` / `sub` unless `over` adds them)."""
    now = int(time.time())
    claims = {"iss": "launchpad-mcp", "aud": "launchpad-via-mcp", "uid": uid,
              "iat": now, "nbf": now, "exp": now + 60, "jti": secrets.token_urlsafe(16),
              "act": {"sub": "launchpad-mcp", "tool": "t.op"}, **over}
    head = {"alg": "EdDSA", "typ": mcp_assertion.TYP, "kid": "k1"}
    signing = f"{_b64(json.dumps(head).encode())}.{_b64(json.dumps(claims).encode())}"
    return f"{signing}.{_b64(key.sign(signing.encode()))}"


def test_the_local_form_names_a_user_id():
    claims = mcp_assertion.verify(sign_uid("u" * 64), settings())
    assert claims is not None and claims.uid == "u" * 64
    assert claims.idp is None and claims.subject is None


@pytest.mark.parametrize("case", [
    "uid_and_idp", "uid_and_sub", "uid_and_both", "neither", "empty_uid", "long_uid",
    "int_uid", "null_uid",
])
def test_the_person_is_named_in_exactly_one_form(case):
    now = int(time.time())
    token = {
        "uid_and_idp": sign_uid("abc", idp=IDP),
        "uid_and_sub": sign_uid("abc", sub="user_a"),
        "uid_and_both": sign("user_a", uid="abc"),
        "neither": _sign_claims(
            {"iss": "launchpad-mcp", "aud": "launchpad-via-mcp", "iat": now, "nbf": now,
             "exp": now + 60, "jti": secrets.token_urlsafe(16)}),
        "empty_uid": sign_uid(""),
        "long_uid": sign_uid("u" * 65),
        "int_uid": sign_uid(12345),
        "null_uid": sign_uid(None),
    }[case]
    assert mcp_assertion.verify(token, settings()) is None


def test_a_refused_form_does_not_burn_its_jti():
    """The jti is consumed only by an assertion that passes every check."""
    jti = secrets.token_urlsafe(16)
    assert mcp_assertion.verify(sign_uid("abc", idp=IDP, jti=jti), settings()) is None
    assert mcp_assertion.verify(sign_uid("abc", jti=jti), settings()) is not None
    assert mcp_assertion.verify(sign_uid("abc", jti=jti), settings()) is None


def _sign_claims(claims: dict) -> str:
    head = {"alg": "EdDSA", "typ": mcp_assertion.TYP, "kid": "k1"}
    signing = f"{_b64(json.dumps(head).encode())}.{_b64(json.dumps(claims).encode())}"
    return f"{signing}.{_b64(KEY.sign(signing.encode()))}"


def _local_user(username: str, *, role: str = "member", project_role: str = "developer",
                expires_days: int = 7) -> str:
    """A local account (no identity-provider link) — the form PR #1 could not name."""
    db = SessionLocal()
    try:
        member = role not in users_service.PLATFORM_ROLES
        user, _ = users_service.create_user(
            db, username=username, email=f"{username}@example.com", role=role,
            password="sufficient-pass", workspaces=[DEFAULT_WORKSPACE_ID] if member else [],
            created_by="test")
        assert user.external_idp_id is None and user.external_subject is None
        user.expires_at = datetime.now(UTC) + timedelta(days=expires_days)
        if member:
            row = db.get(ProjectMember, (TEST_PROJECT, user.id)) or ProjectMember(
                project_id=TEST_PROJECT, user_id=user.id)
            row.role_key = project_role
            db.add(row)
        db.commit()
        return user.id
    finally:
        db.close()


def test_a_local_developer_reads_its_project_and_cannot_sign(app):
    uid = _local_user("dev-local")
    status = _call(app, "GET", "/api/auth/status", sign_uid(uid)).json()
    assert status["authenticated"] and status["username"] == "dev-local"
    access_view = _call(app, "GET", "/api/me/access", sign_uid(uid)).json()
    keys = {k for w in access_view["workspaces"] for p in w["projects"]
            if p["id"] == TEST_PROJECT for k in p["permissions"]}
    assert {"project.use", "project.write"} <= keys
    assert not keys & mcp_assertion.MCP_FORBIDDEN
    agents = _call(app, "GET", "/api/agents", sign_uid(uid))
    assert agents.status_code == 200, agents.text
    res = _call(app, "POST", "/api/criteria-sets/lin1/sign", sign_uid(uid), json={})
    assert res.status_code == 403 and res.json()["code"] == "auth.mcp_console_only"


def test_an_sso_account_can_also_be_named_by_its_id(app):
    uid = _sso_user("sso-by-id", "user_sso_by_id")
    status = _call(app, "GET", "/api/auth/status", sign_uid(uid)).json()
    assert status["authenticated"] and status["username"] == "sso-by-id"


def test_unknown_disabled_and_expired_local_accounts_are_refused(app):
    uid = _local_user("dev-gone")
    _expired = _local_user("dev-expired", expires_days=-1)
    assert _call(app, "GET", "/api/me/access", sign_uid("0" * 32)).status_code == 401
    assert _call(app, "GET", "/api/me/access", sign_uid(_expired)).status_code == 401
    # the row-less built-in admin has no users.id to name
    assert _call(app, "GET", "/api/me/access",
                 sign_uid("builtin-admin")).status_code == 401
    assert _call(app, "GET", "/api/me/access", sign_uid(ADMIN["username"])).status_code == 401
    db = SessionLocal()
    try:
        db.get(users_service.User, uid).status = users_service.STATUS_DISABLED
        db.commit()
    finally:
        db.close()
    assert _call(app, "GET", "/api/me/access", sign_uid(uid)).status_code == 401


@pytest.mark.parametrize("role", ["admin", "steward"])
def test_privileged_local_accounts_are_refused_and_journaled(app, role):
    from app.models.ledger import AuditEvent

    uid = _local_user(f"boss-local-{role}", role=role)
    res = _call(app, "GET", "/api/me/access", sign_uid(uid))
    assert res.status_code == 401
    db = SessionLocal()
    try:
        rows = db.scalars(select(AuditEvent).where(
            AuditEvent.action == "auth.mcp_privileged_refused",
            AuditEvent.actor_user_id == uid)).all()
    finally:
        db.close()
    assert len(rows) == 1 and rows[0].outcome == "refused"
