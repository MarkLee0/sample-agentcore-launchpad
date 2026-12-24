"""Offline tests: both MCP entries over a fake Launchpad backend (httpx.MockTransport)."""

import json

import httpx
import pytest
from starlette.testclient import TestClient

from launchpad_mcp import catalog, config
from launchpad_mcp.backend import Backend
from launchpad_mcp.server import build

TOKEN = "t" * 40
IDENT = {
    "X-User-Id": "sub-alice",
    "X-Tenant-Id": "tenant-alpha",
    "X-User-Email": "alice@example.com",
}
AUTH = {"Authorization": f"Bearer {TOKEN}", **IDENT}
ACCEPT = {"Accept": "application/json, text/event-stream"}
DEV = ["project.use", "project.write", "agents.deploy", "eval.run", "criteria.manage"]


def directory(tmp_path):
    def project(pid, perms, dept="dept-alpha", default=False):
        return {
            "id": pid,
            "name": pid.upper(),
            "department_id": dept,
            "status": "active",
            "is_workspace_default": default,
            "permissions": perms,
        }

    users = [
        {
            "id": "u1",
            "username": "alice",
            "email": "alice@example.com",
            "status": "active",
            "external_idp_id": "corp-idp",
            "external_subject": "sub-alice",
            "workspaces": [
                {
                    "workspace_id": "default",
                    "projects": [
                        project("p1", DEV, default=True),
                        project("p2", DEV),
                        project("viewer-p", []),
                        project("other", DEV, dept="dept-beta"),
                    ],
                }
            ],
        },
    ]
    path = tmp_path / "directory.json"
    path.write_text(json.dumps({"generated_at": "now", "users": users}), "utf-8")
    return path


AGENTS = {
    "p1": [{"id": "a1", "name": "one", "status": "active"}],
    "p2": [{"id": "a2", "name": "two", "status": "active"}],
    "viewer-p": [{"id": "a3", "name": "three", "status": "active"}],
    "other": [{"id": "a4", "name": "four", "status": "active"}],
}
GATE = {"a1": "PASS", "a2": "BLOCKED"}
# Like the backend: both views always respond, even with nothing configured.
RELEASE = {
    "a1": {
        "release_mode": "gated",
        "records": [],
        "criteria_set": {"status": "published", "signed_by": "bob"},
    },
    "a2": {
        "release_mode": "gated",
        "records": [],
        "criteria_set": {"status": "published", "signed_by": None},
    },
}
WATCH = {
    "a1": {"config": {"enabled": True}, "runs": []},
    "a2": {"config": None, "series": [], "alerts": [], "runs": []},
}


def fake(seen):
    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        path, proj = req.url.path, req.headers.get("X-Project")
        if path == "/api/auth/login":
            # Like prod: Secure cookie, which a jar would not send back over plain HTTP.
            return httpx.Response(
                200,
                json={"ok": True},
                headers={"set-cookie": "launchpad_session=sess1; Path=/; HttpOnly; Secure"},
            )
        if req.headers.get("cookie") != "launchpad_session=sess1" and path != "/api/openapi.json":
            return httpx.Response(401, json={"code": "auth.required", "message": "x"})
        if path == "/api/openapi.json":
            return httpx.Response(200, json={"paths": {}})
        if path == "/api/agents" and req.method == "GET":
            return httpx.Response(200, json={"agents": AGENTS.get(proj, [])})
        if path.startswith("/api/agents/") and path.endswith("/release/gate"):
            aid = path.split("/")[3]
            return httpx.Response(
                200, json={"status": "decided", "report": {"verdict": GATE[aid], "criteria": []}}
            )
        if path.startswith("/api/agents/") and path.endswith(("/release", "/watch")):
            aid = path.split("/")[3]
            table = RELEASE if path.endswith("/release") else WATCH
            return httpx.Response(200, json=table[aid])
        if path.startswith("/api/agents/") and req.method == "GET":
            aid = path.split("/")[3]
            mine = any(a["id"] == aid for a in AGENTS.get(proj, []))
            return (
                httpx.Response(200, json={"agent": {"id": aid}})
                if mine
                else httpx.Response(404, json={"code": "agent.not_found", "message": "x"})
            )
        if path == "/api/agents" and req.method == "POST":
            return httpx.Response(202, json={"agent": {"id": "a9"}, "job_id": "j9"})
        if path == "/api/eval/runs" and req.method == "POST":
            return httpx.Response(
                409,
                json={
                    "code": "run.cost_confirm_required",
                    "message": "confirm",
                    "detail": {"usd": 1},
                },
            )
        return httpx.Response(200, json={"ok": True, "path": path})

    return httpx.MockTransport(handler)


@pytest.fixture
def world(tmp_path):
    tenants = tmp_path / "tenants.json"
    tenants.write_text(
        json.dumps({"tenant-alpha": {"name": "Alpha Corp", "department_id": "dept-alpha"}}),
        "utf-8",
    )
    settings = config.Settings(
        tokens=(TOKEN,),
        backend_url="http://backend",
        service_user="svc",
        service_password="pw",
        console_url="https://console.example.com",
        tenants_file=tenants,
        directory_file=directory(tmp_path),
        idp_id="corp-idp",
        audit_file=tmp_path / "audit.jsonl",
        store_file=tmp_path / "store.db",
        host="127.0.0.1",
        port=0,
        allowed_hosts=(),
        max_upload_bytes=1 << 20,
    )
    seen: list[httpx.Request] = []
    asgi, _ = build(settings, Backend("http://backend", "svc", "pw", transport=fake(seen)))
    with TestClient(asgi) as client:
        yield client, seen, settings.audit_file


def rpc(client, entry, method, params, headers=AUTH):
    body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    return client.post(f"/mcp/{entry}", json=body, headers={**ACCEPT, **headers})


def call(client, entry, tool, args, headers=AUTH) -> dict:
    resp = rpc(client, entry, "tools/call", {"name": tool, "arguments": args}, headers)
    assert resp.status_code == 200, resp.text
    result = resp.json()["result"]
    return result.get("structuredContent") or json.loads(result["content"][0]["text"])


def audit(path) -> list[dict]:
    return [json.loads(x) for x in path.read_text("utf-8").splitlines()]


def test_refusals_at_http_layer(world):
    client, seen, log = world
    assert rpc(client, "adlc", "tools/list", {}, IDENT).status_code == 401
    bad = {**AUTH, "X-Tenant-Id": "tenant-unknown"}
    assert rpc(client, "adlc", "tools/list", {}, bad).status_code == 403
    assert [r["error_code"] for r in audit(log)] == ["auth.missing_token", "tenant.unknown"]
    assert not [r for r in seen if r.url.path.startswith("/api/agents")]


def test_gateway_discovery_needs_only_the_bearer(world):
    """MCP puts only the bearer on every request: initialize / tools/list come without a
    user; a tools/call without one is refused before anything runs."""
    client, seen, log = world
    bearer = {"Authorization": f"Bearer {TOKEN}"}
    init = {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "gateway", "version": "1"},
    }
    assert rpc(client, "platform", "initialize", init, bearer).status_code == 200
    note = client.post(
        "/mcp/platform",
        headers={**ACCEPT, **bearer},
        json={"jsonrpc": "2.0", "method": "notifications/initialized"},
    )
    assert note.status_code == 202
    tools = rpc(client, "platform", "tools/list", {}, bearer).json()["result"]["tools"]
    assert {t["name"] for t in tools} == set(catalog.BY_ENTRY[catalog.PLATFORM])
    kb = next(t for t in tools if t["name"] == "list_knowledge_bases")
    assert "enum" not in kb["inputSchema"]["properties"]["project_id"]
    called = rpc(client, "platform", "tools/call", {"name": "whoami", "arguments": {}}, bearer)
    assert called.status_code == 403 and called.json()["error"] == "identity.missing"
    assert rpc(client, "platform", "tools/list", {}, {}).status_code == 401
    assert [r["error_code"] for r in audit(log)] == ["identity.missing", "auth.missing_token"]
    assert not [r for r in seen if r.url.path.startswith("/api/agents")]


def test_optional_tenant_mapping_and_custom_headers(tmp_path):
    """When tenants_file is None, X-Tenant-Id is optional and all active workspace
    projects are visible; identity header names are configurable."""
    settings = config.Settings(
        tokens=(TOKEN,),
        backend_url="http://backend",
        service_user="svc",
        service_password="pw",
        console_url="https://console.example.com",
        tenants_file=None,
        directory_file=directory(tmp_path),
        idp_id="corp-idp",
        audit_file=tmp_path / "audit.jsonl",
        store_file=tmp_path / "store.db",
        host="127.0.0.1",
        port=0,
        allowed_hosts=(),
        max_upload_bytes=1 << 20,
        user_header="X-Custom-User",
        tenant_header="X-Custom-Org",
        email_header="X-Custom-Email",
    )
    seen: list[httpx.Request] = []
    asgi, _ = build(settings, Backend("http://backend", "svc", "pw", transport=fake(seen)))
    custom = {
        "Authorization": f"Bearer {TOKEN}",
        "X-Custom-User": "sub-alice",
        "X-Custom-Email": "alice@example.com",
    }
    with TestClient(asgi) as client:
        me = call(client, "platform", "whoami", {}, headers=custom)
        assert me["ok"] and me["tenant_id"] is None
        assert set(me["projects"]) == {"p1", "p2", "viewer-p", "other"}


def test_tools_list_per_entry_with_department_isolation(world):
    client, _, _ = world
    for entry in catalog.BOTH:
        tools = rpc(client, entry, "tools/list", {}).json()["result"]["tools"]
        assert {t["name"] for t in tools} == set(catalog.BY_ENTRY[entry])
    tools = rpc(client, "platform", "tools/list", {}).json()["result"]["tools"]
    kb = next(t for t in tools if t["name"] == "list_knowledge_bases")
    # Same list for every caller (gateways cache it): no per-caller enum ...
    assert "enum" not in kb["inputSchema"]["properties"]["project_id"]
    # ... and the other department's project is still refused at call time
    other = call(client, "platform", "list_knowledge_bases", {"project_id": "other"})
    assert other["ok"] is False


def test_progress_counts_only_signed_criteria_and_an_enabled_watch(world):
    client, _, _ = world
    tools = rpc(client, "adlc", "tools/list", {}).json()["result"]["tools"]
    schema = next(t for t in tools if t["name"] == "get_adlc_progress")["inputSchema"]
    assert set(schema["properties"]) == {"agent_id"} and schema["required"] == ["agent_id"]
    done = {
        a: {
            r["stage"]: r["done"]
            for r in call(client, "adlc", "get_adlc_progress", {"agent_id": a})["stages"]
        }
        for a in ("a1", "a2")
    }
    assert done["a1"]["2. Criteria"] and done["a1"]["8. Watch"]
    assert not done["a2"]["2. Criteria"] and not done["a2"]["8. Watch"]


def test_unknown_person_is_told_to_open_an_account(world):
    client, _, _ = world
    stranger = {**AUTH, "X-User-Id": "sub-nobody"}
    me = call(client, "adlc", "whoami", {}, stranger)
    assert me["launchpad_account"] is None and "console.example.com" in me["next_step"]
    out = call(client, "platform", "list_agents", {}, stranger)
    assert out["ok"] is False and "sign in" in out["next_step"].lower()


def test_list_agents_walks_every_project_and_audits_the_person(world):
    client, _, log = world
    out = call(client, "platform", "list_agents", {})
    assert {(a["agent_id"], a["project_id"]) for a in out["agents"]} == {
        ("a1", "p1"),
        ("a2", "p2"),
        ("a3", "viewer-p"),
    }
    row = audit(log)[-1]
    assert row["person"] == "alice" and row["tenant_id"] == "tenant-alpha"


def test_agent_project_is_found_and_used(world):
    client, seen, _ = world
    out = call(client, "platform", "get_agent", {"operation": "detail", "agent_id": "a2"})
    assert out["ok"] and out["project_id"] == "p2"
    assert seen[-1].headers["X-Project"] == "p2"


def test_end_user_permission_is_enforced(world):
    client, seen, _ = world
    out = call(
        client,
        "platform",
        "update_agent",
        {"operation": "redeploy", "agent_id": "a3", "body": {}, "confirm": True},
    )
    assert out["ok"] is False and "agents.deploy" in out["summary"]
    assert not [r for r in seen if r.url.path.endswith("/redeploy")]


def test_writes_need_confirmation(world):
    client, seen, _ = world
    args = {"operation": "create", "project_id": "p1", "body": {"name": "x"}}
    out = call(client, "platform", "create_agent", args)
    assert out["needs_confirmation"] and not [
        r for r in seen if r.method == "POST" and r.url.path == "/api/agents"
    ]
    out = call(client, "platform", "create_agent", {**args, "confirm": True})
    assert out["ok"] and out["data"]["job_id"] == "j9"
    job = call(client, "platform", "get_job_status", {"job_id": "j9"})
    assert job["project_id"] == "p1"


def test_cost_confirmation_is_handed_back(world):
    client, _, _ = world
    out = call(
        client,
        "adlc",
        "run_evaluation",
        {"operation": "create", "agent_id": "a1", "body": {}},
    )
    assert out["ok"] is False and out["needs_confirmation"] and out["detail"] == {"usd": 1}


def test_signoff_link_only_on_pass(world):
    client, _, _ = world
    passed = call(client, "adlc", "run_release_gate", {"operation": "gate", "agent_id": "a1"})
    assert passed["console_links"][0]["label"] == "Release sign-off"
    blocked = call(client, "adlc", "run_release_gate", {"operation": "gate", "agent_id": "a2"})
    assert all(link["label"] != "Release sign-off" for link in blocked["console_links"])


def test_action_allow_list_and_path_traversal_safety(world):
    client, _, _ = world
    out = call(
        client,
        "adlc",
        "run_canary",
        {
            "operation": "action",
            "agent_id": "a1",
            "canary_id": "c1",
            "body": {"action": "complete"},
        },
    )
    assert out["ok"] is False
    for bad_id in ("../x", "..", ".", "a..b"):
        out = call(client, "platform", "get_agent", {"operation": "detail", "agent_id": bad_id})
        assert out["ok"] is False
        out_fb = call(client, "adlc", "get_fishbone", {"agent_id": bad_id})
        assert out_fb["ok"] is False
        out_prog = call(client, "adlc", "get_adlc_progress", {"agent_id": bad_id})
        assert out_prog["ok"] is False


def test_oversized_anonymous_request_is_rejected_with_413(tmp_path):
    settings = config.Settings(
        tokens=(TOKEN,),
        backend_url="http://backend",
        service_user="svc",
        service_password="pw",
        console_url="https://console.example.com",
        tenants_file=None,
        directory_file=directory(tmp_path),
        idp_id="corp-idp",
        audit_file=tmp_path / "audit.jsonl",
        store_file=tmp_path / "store.db",
        host="127.0.0.1",
        port=0,
        allowed_hosts=(),
        max_upload_bytes=128,
    )
    asgi, _ = build(settings, Backend("http://backend", "svc", "pw", transport=fake([])))
    with TestClient(asgi) as client:
        resp = client.post(
            "/mcp/platform",
            content=b"x" * 1024,
            headers={**ACCEPT, "Authorization": f"Bearer {TOKEN}"},
        )
        assert resp.status_code == 413
        assert resp.json()["error"] == "request.too_large"


def test_fishbone_is_versioned_per_agent_and_validates_inputs(world):
    client, _, _ = world
    fb = {
        "customer": "Alpha Corp",
        "date": "2026-11-20",
        "scenario": "Support triage",
        "audience": "External customers",
        "dimensions": {
            k: {"status": "open", "barriers": []}
            for k in ("cognition", "quality", "responsibility", "cost", "performance", "other")
        },
    }
    assert call(client, "adlc", "save_fishbone", {"agent_id": "a1", "fishbone": fb})["version"] == 1
    assert call(client, "adlc", "save_fishbone", {"agent_id": "a1", "fishbone": fb})["version"] == 2
    got = call(client, "adlc", "get_fishbone", {"agent_id": "a1"})
    assert got["version"] == 2 and got["versions"] == 2
    bad_ver = call(client, "adlc", "get_fishbone", {"agent_id": "a1", "version": "bad"})
    assert bad_ver["ok"] is False
    bad = {**fb, "dimensions": {"cognition": {"status": "open"}}}
    assert call(client, "adlc", "save_fishbone", {"agent_id": "a1", "fishbone": bad})["ok"] is False
