"""The OAuth path a client such as Quick or Kiro IDE runs given only the MCP URL, and the
PAT page, against the fake console's C2 hand-off (conftest.py)."""

import base64
import hashlib
import re
import secrets
import time
from urllib.parse import parse_qs, urlsplit

import pytest
from conftest import BASE, CALLBACK, CONSOLE, World, browser, call, rpc, total_tools
from starlette.testclient import TestClient

from launchpad_mcp import identity as identity_mod
from launchpad_mcp import oauth as oauth_mod

CLIENT_CB = "http://127.0.0.1:33418/callback"


def pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


def query(url: str) -> dict[str, str]:
    return {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}


def path_qs(url: str) -> str:
    parts = urlsplit(url)
    return parts.path + ("?" + parts.query if parts.query else "")


def register(mcp, redirect_uris=(CLIENT_CB,), method="none") -> dict:
    resp = mcp.post("/mcp/oauth/register", json={
        "client_name": "Kiro IDE", "redirect_uris": list(redirect_uris),
        "token_endpoint_auth_method": method,
        "grant_types": ["authorization_code", "refresh_token"]})
    assert resp.status_code == 201, resp.text
    return resp.json()


def start(mcp, client, challenge, redirect_uri=CLIENT_CB, **extra):
    params = {"response_type": "code", "client_id": client["client_id"],
              "redirect_uri": redirect_uri, "code_challenge": challenge,
              "code_challenge_method": "S256", "state": "st-1", **extra}
    return mcp.get("/mcp/oauth/authorize", params=params, follow_redirects=False)


def approve(mcp, page) -> str:
    """Click "Continue" on the consent page; returns the console hand-off URL."""
    rid = re.search(r"name='request_id' value='([^']+)'", page.text).group(1)
    resp = mcp.post("/mcp/oauth/authorize", data={"request_id": rid, "decision": "approve"},
                    follow_redirects=False)
    assert resp.status_code == 303, resp.text
    return resp.headers["location"]


def console_hop(world, hop: str, username: str):
    assert hop.startswith(CONSOLE + "/api/auth/mcp-authorize?")
    assert query(hop)["redirect_uri"] == CALLBACK
    return browser(world, username).get(path_qs(hop), follow_redirects=False)


def sign_in(world, mcp, client, username="alice", **extra) -> tuple[str, str]:
    """authorize -> consent -> console -> callback; returns (code, verifier)."""
    verifier, challenge = pkce()
    page = start(mcp, client, challenge, **extra)
    assert page.status_code == 200 and "Kiro IDE" in page.text
    back = console_hop(world, approve(mcp, page), username)
    assert back.status_code == 302 and back.headers["location"].startswith(CALLBACK)
    done = mcp.get(path_qs(back.headers["location"]), follow_redirects=False)
    assert done.status_code == 302, done.text
    q = query(done.headers["location"])
    assert done.headers["location"].startswith(CLIENT_CB) and q["state"] == "st-1"
    return q["code"], verifier


def exchange(mcp, client, code, verifier, redirect_uri=CLIENT_CB, **extra):
    return mcp.post("/mcp/oauth/token", data={
        "grant_type": "authorization_code", "client_id": client["client_id"], "code": code,
        "code_verifier": verifier, "redirect_uri": redirect_uri,
        **({"client_secret": client["client_secret"]} if "client_secret" in client else {}),
        **extra})


def refresh(mcp, client, token):
    return mcp.post("/mcp/oauth/token", data={
        "grant_type": "refresh_token", "client_id": client["client_id"],
        "refresh_token": token})


def tokens(world, mcp, username="alice", **extra) -> tuple[dict, dict]:
    client = register(mcp)
    code, verifier = sign_in(world, mcp, client, username, **extra)
    resp = exchange(mcp, client, code, verifier)
    assert resp.status_code == 200, resp.text
    return client, resp.json()


def test_full_oauth_path_from_only_the_url(world, mcp):
    # 1. the client knows only the URL: the 401 points at the resource metadata
    first = rpc(mcp, "platform", "initialize", {})
    assert first.status_code == 401
    meta_url = re.search(r'resource_metadata="([^"]+)"', first.headers["www-authenticate"])[1]
    prm = mcp.get(path_qs(meta_url)).json()
    assert prm["resource"] == BASE + "/mcp/platform" and prm["authorization_servers"] == [BASE]
    asm = mcp.get("/.well-known/oauth-authorization-server").json()
    assert asm["issuer"] == BASE and asm["code_challenge_methods_supported"] == ["S256"]
    assert asm["grant_types_supported"] == ["authorization_code", "refresh_token"]
    assert asm["token_endpoint_auth_methods_supported"] == ["none", "client_secret_post"]
    assert asm["registration_endpoint"] == BASE + "/mcp/oauth/register"
    for suffix in ("", "/mcp/adlc", "/mcp"):
        doc = mcp.get("/.well-known/oauth-protected-resource" + suffix).json()
        assert doc["resource"] == BASE + suffix
    # 2. DCR -> authorize -> console hand-off -> callback -> token
    client, grant = tokens(world, mcp, resource=BASE + "/mcp/platform")
    assert grant["token_type"] == "Bearer" and grant["expires_in"] == 3600
    access = grant["access_token"]
    # 3. MCP with the token
    init = {"protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "kiro", "version": "1"}}
    assert rpc(mcp, "platform", "initialize", init, access).status_code == 200
    tools = rpc(mcp, "platform", "tools/list", {}, access).json()["result"]["tools"]
    assert len(tools) == 39
    me = call(mcp, "platform", "whoami", {}, access)
    assert me["ok"] and me["uid"] == "u-alice" and me["token_kind"] == "access"
    # 4. outbound: C1 local form, act without tenant, no cookie on the exchange
    claims = world.console.assertions[-1]
    assert claims["uid"] == "u-alice" and "idp" not in claims and "sub" not in claims
    assert claims["act"]["sub"] == "launchpad-mcp" and "tenant" not in claims["act"]
    assert claims["act"]["tool"] == "whoami"
    assert all("cookie" not in h for h in world.console.exchange_headers)
    # The token is for /mcp/platform only (RFC 8707 resource)
    assert rpc(mcp, "adlc", "tools/list", {}, access).status_code == 401
    events = [r["event"] for r in world.audit() if "event" in r]
    assert {"oauth.client_registered", "signin.completed", "token.issued"} <= set(events)
    assert not any(grant["access_token"] in line or grant["refresh_token"] in line
                   for line in world.settings.audit_file.read_text().splitlines())


def test_an_sso_person_is_named_by_idp_and_sub(world, mcp):
    _, grant = tokens(world, mcp, username="bob")
    me = call(mcp, "adlc", "whoami", {}, grant["access_token"])
    assert me["ok"] and me["username"] == "bob" and me["account_source"] == "sso"
    claims = world.console.assertions[-1]
    assert (claims["idp"], claims["sub"]) == ("corp-idp", "sub-bob") and "uid" not in claims


def test_tools_list_is_70_over_both_entries_with_a_base_token(world, mcp):
    _, grant = tokens(world, mcp)
    n = sum(len(rpc(mcp, e, "tools/list", {}, grant["access_token"]).json()["result"]["tools"])
            for e in ("platform", "adlc"))
    assert n == total_tools() == 70


def test_pkce_mismatch_is_refused_and_burns_the_code(world, mcp):
    client = register(mcp)
    code, verifier = sign_in(world, mcp, client)
    wrong = exchange(mcp, client, code, pkce()[0])
    assert wrong.status_code == 400 and wrong.json()["error"] == "invalid_grant"
    again = exchange(mcp, client, code, verifier)
    assert again.status_code == 400 and again.json()["error"] == "invalid_grant"


def test_plain_or_missing_pkce_is_refused(world, mcp):
    client = register(mcp)
    verifier, challenge = pkce()
    for extra in ({"code_challenge_method": "plain", "code_challenge": verifier},
                  {"code_challenge_method": "", "code_challenge": challenge},
                  {"code_challenge": ""}):
        resp = start(mcp, client, challenge, **extra)
        assert resp.status_code == 302
        q = query(resp.headers["location"])
        assert q["error"] == "invalid_request" and q["state"] == "st-1"


def test_wrong_redirect_uri(world, mcp):
    client = register(mcp)
    _, challenge = pkce()
    page = start(mcp, client, challenge, redirect_uri="https://evil.example.com/cb")
    assert page.status_code == 400 and "location" not in page.headers
    code, verifier = sign_in(world, mcp, client)
    resp = exchange(mcp, client, code, verifier, redirect_uri="http://127.0.0.1:1/other")
    assert resp.status_code == 400 and resp.json()["error"] == "invalid_grant"


def test_registration_accepts_only_https_or_loopback_http(mcp):
    for uri in ("http://example.com/cb", "http://10.0.0.1/cb", "ftp://127.0.0.1/cb",
                "https://example.com/cb#frag", "kiro://callback", ""):
        resp = mcp.post("/mcp/oauth/register", json={"redirect_uris": [uri]})
        assert resp.status_code == 400, uri
        assert resp.json()["error"] == "invalid_redirect_uri"
    ok = ["https://quick.example.com/oauth/cb", "http://localhost:8080/cb",
          "http://[::1]:9000/cb", "http://127.0.0.1/cb"]
    assert mcp.post("/mcp/oauth/register", json={"redirect_uris": ok}).status_code == 201
    bad_method = mcp.post("/mcp/oauth/register", json={
        "redirect_uris": ok, "token_endpoint_auth_method": "client_secret_basic"})
    assert bad_method.status_code == 400
    assert mcp.post("/mcp/oauth/register", json={
        "redirect_uris": ok, "grant_types": ["client_credentials"]}).status_code == 400


def test_confidential_client_must_present_its_secret(world, mcp):
    client = register(mcp, method="client_secret_post")
    assert client["client_secret"]
    code, verifier = sign_in(world, mcp, client)
    no_secret = {k: v for k, v in client.items() if k != "client_secret"}
    assert exchange(mcp, no_secret, code, verifier).status_code == 401
    code, verifier = sign_in(world, mcp, client)
    assert exchange(mcp, {**client, "client_secret": "x" * 43}, code,
                    verifier).status_code == 401
    code, verifier = sign_in(world, mcp, client)
    assert exchange(mcp, client, code, verifier).status_code == 200


def test_refresh_rotation_and_family_revoke(world, mcp):
    client, first = tokens(world, mcp)
    second = refresh(mcp, client, first["refresh_token"])
    assert second.status_code == 200
    second = second.json()
    assert second["refresh_token"] != first["refresh_token"]
    assert rpc(mcp, "platform", "tools/list", {}, second["access_token"]).status_code == 200
    # a refresh token is not a bearer token
    as_bearer = rpc(mcp, "platform", "tools/list", {}, second["refresh_token"])
    assert as_bearer.status_code == 401 and as_bearer.json()["error"] == "auth.bad_token"
    # the rotated refresh token comes back: the whole family ends
    reuse = refresh(mcp, client, first["refresh_token"])
    assert reuse.status_code == 400 and reuse.json()["error"] == "invalid_grant"
    assert refresh(mcp, client, second["refresh_token"]).status_code == 400
    for access in (first["access_token"], second["access_token"]):
        resp = rpc(mcp, "platform", "tools/list", {}, access)
        assert resp.status_code == 401 and resp.json()["error"] == "auth.revoked_token"
    assert any(r.get("event") == "token.refresh_reuse" for r in world.audit())


def test_a_client_without_the_refresh_grant_gets_no_refresh_token(world, mcp):
    resp = mcp.post("/mcp/oauth/register", json={"client_name": "Kiro IDE",
                                                 "redirect_uris": [CLIENT_CB],
                                                 "grant_types": ["authorization_code"]})
    client = resp.json()
    code, verifier = sign_in(world, mcp, client)
    grant = exchange(mcp, client, code, verifier).json()
    assert "refresh_token" not in grant and grant["access_token"]


def test_refresh_needs_the_same_client(world, mcp):
    client, grant = tokens(world, mcp)
    other = register(mcp)
    resp = refresh(mcp, other, grant["refresh_token"])
    assert resp.status_code == 400 and resp.json()["error"] == "invalid_grant"
    assert refresh(mcp, client, grant["refresh_token"]).status_code == 200


def test_a_reused_code_revokes_what_it_issued(world, mcp):
    client = register(mcp)
    code, verifier = sign_in(world, mcp, client)
    grant = exchange(mcp, client, code, verifier).json()
    assert exchange(mcp, client, code, verifier).status_code == 400
    assert rpc(mcp, "platform", "tools/list", {}, grant["access_token"]).status_code == 401


def test_expired_access_token_gets_401_with_metadata(world, mcp, monkeypatch):
    _, grant = tokens(world, mcp)
    later = time.time() + 3601
    monkeypatch.setattr(identity_mod.time, "time", lambda: later)
    resp = rpc(mcp, "adlc", "tools/list", {}, grant["access_token"])
    assert resp.status_code == 401 and resp.json()["error"] == "auth.expired_token"
    assert resp.headers["www-authenticate"] == (
        f'Bearer resource_metadata="{BASE}/.well-known/oauth-protected-resource/mcp/adlc", '
        'error="invalid_token"')


def test_resource_binding(world, mcp, tmp_path):
    client = register(mcp)
    _, challenge = pkce()
    resp = start(mcp, client, challenge, resource="https://other.example.com/mcp")
    assert query(resp.headers["location"])["error"] == "invalid_target"
    code, verifier = sign_in(world, mcp, client)  # bound to the base URL
    wrong = exchange(mcp, client, code, verifier, resource=BASE + "/mcp/adlc")
    assert wrong.status_code == 400 and wrong.json()["error"] == "invalid_target"
    _, grant = tokens(world, mcp)
    # the same store served under another base URL refuses this server's tokens
    moved = World(tmp_path, public_url="https://mcp2.example.com")
    with TestClient(moved.asgi, base_url="https://mcp2.example.com") as other:
        resp = rpc(other, "platform", "tools/list", {}, grant["access_token"])
        assert resp.status_code == 401 and resp.json()["error"] == "auth.wrong_audience"


def test_revoke_endpoint(world, mcp):
    client, grant = tokens(world, mcp)
    resp = mcp.post("/mcp/oauth/revoke", data={"client_id": client["client_id"],
                                               "token": grant["refresh_token"]})
    assert resp.status_code == 200
    assert rpc(mcp, "platform", "tools/list", {}, grant["access_token"]).status_code == 401
    assert refresh(mcp, client, grant["refresh_token"]).status_code == 400
    unknown = mcp.post("/mcp/oauth/revoke", data={"client_id": client["client_id"],
                                                  "token": "nope"})
    assert unknown.status_code == 200


def test_admin_hand_off_is_refused_with_a_clear_message(world, mcp):
    client = register(mcp)
    for username in ("root", "stew"):
        _, challenge = pkce()
        hop = approve(mcp, start(mcp, client, challenge))
        refused = console_hop(world, hop, username)
        assert refused.status_code == 403 and refused.json()["code"] == "auth.mcp_privileged"
        assert "role account" in refused.json()["message"]
    assert [a["uid"] for a in world.console.audit] == ["u-root", "u-stew"]
    # promoted between the console step and the exchange: the client gets the reason
    _, challenge = pkce()
    back = console_hop(world, approve(mcp, start(mcp, client, challenge)), "alice")
    world.console.users["alice"]["role"] = "admin"
    done = mcp.get(path_qs(back.headers["location"]), follow_redirects=False)
    q = query(done.headers["location"])
    assert q["error"] == "access_denied" and q["error_description"] == oauth_mod.PRIVILEGED_MESSAGE
    assert "role (member) account" in q["error_description"]


def test_a_hand_off_completes_only_in_the_browser_that_approved_it(world, mcp):
    client = register(mcp)
    _, challenge = pkce()
    back = console_hop(world, approve(mcp, start(mcp, client, challenge)), "alice")
    other_browser = TestClient(world.asgi, base_url=BASE)  # no lifespan: OAuth routes only
    resp = other_browser.get(path_qs(back.headers["location"]), follow_redirects=False)
    assert resp.status_code == 400 and "another browser" in resp.text


def test_no_code_without_the_persons_approval(world, mcp):
    client = register(mcp)
    _, challenge = pkce()
    page = start(mcp, client, challenge)
    rid = re.search(r"name='request_id' value='([^']+)'", page.text).group(1)
    hop = f"{CONSOLE}/api/auth/mcp-authorize?request_id={rid}&redirect_uri={CALLBACK}"
    back = console_hop(world, hop, "alice")  # skipped the consent click
    done = mcp.get(path_qs(back.headers["location"]), follow_redirects=False)
    assert query(done.headers["location"])["error"] == "access_denied"
    assert "code" not in query(done.headers["location"])
    cancel = start(mcp, client, challenge)
    rid = re.search(r"name='request_id' value='([^']+)'", cancel.text).group(1)
    resp = mcp.post("/mcp/oauth/authorize", data={"request_id": rid, "decision": "deny"},
                    follow_redirects=False)
    assert query(resp.headers["location"])["error"] == "access_denied"
    assert page.headers["x-frame-options"] == "DENY"


def test_a_forged_or_replayed_lp_code_is_refused(world, mcp):
    client = register(mcp)
    _, challenge = pkce()
    back = console_hop(world, approve(mcp, start(mcp, client, challenge)), "alice")
    forged = back.headers["location"].replace("lp_code=", "lp_code=x")
    done = mcp.get(path_qs(forged), follow_redirects=False)
    assert query(done.headers["location"])["error"] == "access_denied"
    replay = mcp.get(path_qs(back.headers["location"]), follow_redirects=False)
    assert replay.status_code == 400  # the pending sign-in is gone


# ── personal access tokens ──────────────────────────────────────────────────

def pat_sign_in(world, mcp, username="alice"):
    hop = mcp.get("/mcp/tokens", follow_redirects=False)
    assert hop.status_code == 302
    back = console_hop(world, hop.headers["location"], username)
    if back.status_code != 302:
        return back
    done = mcp.get(path_qs(back.headers["location"]), follow_redirects=False)
    if done.status_code != 302:
        return done
    assert done.headers["location"] == BASE + "/mcp/tokens"
    return mcp.get("/mcp/tokens")


def csrf(page) -> str:
    return re.search(r"name='csrf' value='([^']+)'", page.text).group(1)


def test_pat_create_use_revoke(world, mcp):
    page = pat_sign_in(world, mcp)
    assert page.status_code == 200 and "alice" in page.text and "No active tokens" in page.text
    made = mcp.post("/mcp/tokens", data={"action": "create", "name": "ci", "days": "30",
                                         "csrf": csrf(page)})
    pat = re.search(r"<code>(lpmcp_pat_[^<]+)</code>", made.text).group(1)
    assert rpc(mcp, "platform", "tools/list", {}, pat).status_code == 200
    assert call(mcp, "adlc", "whoami", {}, pat)["uid"] == "u-alice"
    listed = mcp.get("/mcp/tokens")
    assert "ci" in listed.text and pat not in listed.text  # shown once only
    tid = re.search(r"name='id' value='([^']+)'", listed.text).group(1)
    gone = mcp.post("/mcp/tokens", data={"action": "revoke", "id": tid, "csrf": csrf(listed)},
                    follow_redirects=False)
    assert gone.status_code == 303
    assert rpc(mcp, "platform", "tools/list", {}, pat).status_code == 401
    assert {"pat.created", "pat.revoked"} <= {r.get("event") for r in world.audit()}


def test_pat_limits_and_csrf(world, mcp, monkeypatch):
    page = pat_sign_in(world, mcp)
    for days in ("91", "0", "x"):
        resp = mcp.post("/mcp/tokens", data={"action": "create", "name": "ci", "days": days,
                                             "csrf": csrf(page)})
        assert resp.status_code == 400
    no_csrf = mcp.post("/mcp/tokens", data={"action": "create", "name": "ci", "days": "1"})
    assert no_csrf.status_code == 403
    made = mcp.post("/mcp/tokens", data={"action": "create", "name": "ci", "days": "1",
                                         "csrf": csrf(page)})
    pat = re.search(r"<code>(lpmcp_pat_[^<]+)</code>", made.text).group(1)
    later = time.time() + 86401
    monkeypatch.setattr(identity_mod.time, "time", lambda: later)
    resp = rpc(mcp, "platform", "tools/list", {}, pat)
    assert resp.status_code == 401 and resp.json()["error"] == "auth.expired_token"


def test_pat_page_refuses_an_admin_with_a_clear_message(world, mcp):
    refused = pat_sign_in(world, mcp, "root")
    assert refused.status_code == 403 and "role account" in refused.json()["message"]
    world.console.users["alice"]["role"] = "steward"
    hop = mcp.get("/mcp/tokens", follow_redirects=False)
    world.console.users["alice"]["role"] = "member"
    back = console_hop(world, hop.headers["location"], "alice")
    world.console.users["alice"]["role"] = "steward"
    done = mcp.get(path_qs(back.headers["location"]), follow_redirects=False)
    assert done.status_code == 403 and "role (member) account" in done.text


def test_a_pat_cookie_from_elsewhere_signs_nobody_in(mcp):
    mcp.cookies.set("lp_mcp_page", "forged", domain="mcp.example.com", path="/mcp/tokens")
    assert mcp.get("/mcp/tokens", follow_redirects=False).status_code == 302
    assert mcp.post("/mcp/tokens", data={"action": "create"},
                    follow_redirects=False).status_code == 303


@pytest.mark.parametrize("uri", [CALLBACK + "x", "https://mcp.example.com/other"])
def test_console_refuses_an_unlisted_hand_off_uri(world, uri):
    resp = browser(world, "alice").get("/api/auth/mcp-authorize",
                                       params={"request_id": "r" * 20, "redirect_uri": uri},
                                       follow_redirects=False)
    assert resp.status_code == 404  # the fake keeps the C2 rule the server relies on


# ── DCR rate limit and client cap ───────────────────────────────────────────
def dcr(client, name="Kiro IDE", headers=None):
    return client.post("/mcp/oauth/register", headers=headers or {}, json={
        "client_name": name, "redirect_uris": [CLIENT_CB]})


def from_ip(world, ip: str) -> TestClient:
    return TestClient(world.asgi, base_url=BASE, client=(ip, 50000))  # OAuth routes only


def refusals(world) -> list[dict]:
    return [r for r in world.audit() if r.get("event") == "oauth.register_refused"]


def test_dcr_rate_limit_answers_429_with_retry_after(tmp_path):
    world = World(tmp_path, dcr_rate=(3, 600))
    caller = from_ip(world, "203.0.113.7")
    assert [dcr(caller).status_code for _ in range(3)] == [201, 201, 201]
    over = dcr(caller, name="x" * 150)
    assert over.status_code == 429 and over.json()["error"] == "too_many_requests"
    assert 1 <= int(over.headers["retry-after"]) <= 600
    (row,) = refusals(world)
    assert row["reason"] == "rate_limited" and row["ip"] == "203.0.113.7"
    assert row["client_name"] == "x" * 64 and "redirect_uris" not in row
    assert world.app.auth.count_clients() == 3


def test_dcr_rate_limit_is_per_address(tmp_path):
    world = World(tmp_path, dcr_rate=(2, 600))
    first = from_ip(world, "203.0.113.7")
    assert [dcr(first).status_code for _ in range(3)] == [201, 201, 429]
    assert dcr(from_ip(world, "198.51.100.9")).status_code == 201


def test_dcr_retry_after_counts_down_to_the_oldest_hit():
    window = oauth_mod.SlidingWindow(2, 600)
    assert window.hit("a", now=1000.0) == 0 and window.hit("a", now=1100.0) == 0
    assert window.hit("a", now=1200.0) == 400  # the hit at 1000 leaves at 1600
    assert window.hit("a", now=1599.5) == 1
    assert window.hit("a", now=1600.0) == 0  # 1000 left the window


def test_dcr_spoofed_forwarded_for_from_a_remote_peer_is_ignored(tmp_path):
    world = World(tmp_path, dcr_rate=(2, 600))
    remote = from_ip(world, "203.0.113.7")
    codes = [dcr(remote, headers={"X-Forwarded-For": f"10.0.0.{i}"}).status_code
             for i in range(3)]
    assert codes == [201, 201, 429]
    assert refusals(world)[0]["ip"] == "203.0.113.7"


def test_dcr_forwarded_for_from_the_local_proxy_is_used(tmp_path):
    world = World(tmp_path, dcr_rate=(1, 600))
    proxy = from_ip(world, "127.0.0.1")
    hop = {"X-Forwarded-For": "198.51.100.9, 127.0.0.1"}
    assert dcr(proxy, headers=hop).status_code == 201
    assert dcr(proxy, headers=hop).status_code == 429
    assert refusals(world)[0]["ip"] == "198.51.100.9"
    assert dcr(proxy, headers={"X-Forwarded-For": "203.0.113.7"}).status_code == 201
    # A first hop that is not an IP falls back to the peer.
    assert dcr(proxy, headers={"X-Forwarded-For": "evil, 1.2.3.4"}).status_code == 201
    assert dcr(proxy, headers={"X-Forwarded-For": "junk"}).status_code == 429
    assert refusals(world)[-1]["ip"] == "127.0.0.1"


def _age_clients(world, days: float) -> None:
    world.app.auth._db.execute("UPDATE oauth_clients SET created_at = ?",
                               (time.time() - days * 86400,))


def test_dcr_cap_prunes_only_stale_clients_without_live_rows(tmp_path):
    world = World(tmp_path, dcr_max_clients=4, dcr_prune_days=30)
    auth = world.app.auth
    with TestClient(world.asgi, base_url=BASE) as mcp:
        tokened, pending, coded, idle = (register(mcp) for _ in range(4))
        _, challenge = pkce()
        assert start(mcp, pending, challenge).status_code == 200  # a pending sign-in
        auth.add_code(coded["client_id"], CLIENT_CB, challenge, BASE, {"uid": "u-alice"}, 60)
        auth.issue("refresh", family="f1", client_id=tokened["client_id"], audience=BASE,
                   resource=BASE, identity={"uid": "u-alice"}, ttl=3600)
        _age_clients(world, 31)
        fresh = register(mcp)  # at the cap: the idle stale client makes room
        kept = {c["client_id"] for c in (tokened, pending, coded, fresh)}
        assert auth.client(idle["client_id"]) is None
        assert all(auth.client(cid) for cid in kept) and auth.count_clients() == 4
        assert {"event": "oauth.clients_pruned", "count": 1}.items() <= world.audit()[-2].items()
        # Nothing prunable now: a recent client and three held by live rows.
        full = dcr(mcp, name="Quick")
        assert full.status_code == 503 and full.json()["error"] == "temporarily_unavailable"
        assert refusals(world)[-1]["reason"] == "client_cap"
        assert refusals(world)[-1]["client_name"] == "Quick"
        assert auth.count_clients() == 4


def test_dcr_cap_keeps_young_clients_and_refuses_with_503(tmp_path):
    world = World(tmp_path, dcr_max_clients=2, dcr_prune_days=30)
    with TestClient(world.asgi, base_url=BASE) as mcp:
        register(mcp)
        register(mcp)
        _age_clients(world, 29)  # unused but younger than the prune age
        resp = dcr(mcp)
        assert resp.status_code == 503 and resp.json()["error"] == "temporarily_unavailable"
        assert world.app.auth.count_clients() == 2


def test_dcr_cap_ignores_expired_and_revoked_rows(tmp_path):
    world = World(tmp_path, dcr_max_clients=1, dcr_prune_days=30)
    auth = world.app.auth
    with TestClient(world.asgi, base_url=BASE) as mcp:
        old = register(mcp)
        _, row = auth.issue("access", family="f2", client_id=old["client_id"], audience=BASE,
                            resource=BASE, identity={"uid": "u-alice"}, ttl=3600)
        auth.revoke_once(row.id)
        auth.add_code(old["client_id"], CLIENT_CB, "c" * 43, BASE, {"uid": "u-alice"}, -1)
        _age_clients(world, 31)
        assert dcr(mcp).status_code == 201
        assert auth.client(old["client_id"]) is None
