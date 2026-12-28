"""Offline tests: both MCP entries over the fake console (conftest.py), authenticated
with a personal access token issued straight into the store."""

import json

from conftest import ACCEPT, BASE, call, rpc, total_tools
from starlette.testclient import TestClient

from launchpad_mcp import catalog
from launchpad_mcp.engine import POLICY  # noqa: F401 - the policy snapshot must load


def test_every_mcp_request_needs_a_bearer_token(world, mcp):
    init = {"protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "gateway", "version": "1"}}
    for entry in ("platform", "adlc", ""):
        for method, params in (("initialize", init), ("tools/list", {})):
            resp = rpc(mcp, entry, method, params)
            assert resp.status_code == 401
            path = f"/mcp/{entry}".rstrip("/")
            assert resp.headers["www-authenticate"] == (
                f'Bearer resource_metadata="{BASE}/.well-known/oauth-protected-resource{path}"'
            )
    bad = rpc(mcp, "platform", "tools/list", {}, token="lpmcp_pat_nope")
    assert bad.status_code == 401 and 'error="invalid_token"' in bad.headers["www-authenticate"]
    codes = [r["error_code"] for r in world.audit() if r.get("event") == "refused"]
    assert codes[-1] == "auth.bad_token" and set(codes) == {"auth.missing_token",
                                                            "auth.bad_token"}
    assert not world.console.requests


def test_handshake_and_discovery_with_a_token(world, mcp):
    token = world.pat()
    init = {"protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "kiro", "version": "1"}}
    assert rpc(mcp, "platform", "initialize", init, token).status_code == 200
    note = mcp.post("/mcp/platform", headers={**ACCEPT, "Authorization": f"Bearer {token}"},
                    json={"jsonrpc": "2.0", "method": "notifications/initialized"})
    assert note.status_code == 202
    names = 0
    for entry in catalog.BOTH:
        tools = rpc(mcp, entry, "tools/list", {}, token).json()["result"]["tools"]
        assert {t["name"] for t in tools} == set(catalog.BY_ENTRY[entry])
        names += len(tools)
    assert names == total_tools() == 70
    kb = next(t for t in rpc(mcp, "platform", "tools/list", {}, token).json()["result"]["tools"]
              if t["name"] == "list_knowledge_bases")
    # Same list for every caller (clients cache it): no per-caller enum
    assert "enum" not in kb["inputSchema"]["properties"]["project_id"]


def test_whoami_names_the_signed_in_person(world, mcp):
    me = call(mcp, "platform", "whoami", {}, world.pat())
    assert me["ok"] and me["uid"] == "u-alice" and me["username"] == "alice"
    assert me["token_kind"] == "pat" and set(me["projects"]) == {"p1", "p2", "viewer-p"}
    assert "tenant_id" not in me


def test_other_projects_are_refused_at_call_time(world, mcp):
    out = call(mcp, "platform", "list_knowledge_bases",
               {"operation": "list", "project_id": "other"}, world.pat())
    assert out["ok"] is False and "not among your available projects" in out["summary"]


def test_progress_counts_only_signed_criteria_and_an_enabled_watch(world, mcp):
    token = world.pat()
    tools = rpc(mcp, "adlc", "tools/list", {}, token).json()["result"]["tools"]
    schema = next(t for t in tools if t["name"] == "get_adlc_progress")["inputSchema"]
    assert set(schema["properties"]) == {"agent_id"} and schema["required"] == ["agent_id"]
    done = {
        a: {r["stage"]: r["done"]
            for r in call(mcp, "adlc", "get_adlc_progress", {"agent_id": a}, token)["stages"]}
        for a in ("a1", "a2")
    }
    assert done["a1"]["2. Criteria"] and done["a1"]["8. Watch"]
    assert not done["a2"]["2. Criteria"] and not done["a2"]["8. Watch"]


def test_a_person_the_console_refuses_is_told_why(world, mcp):
    token = world.pat()
    world.console.users["alice"]["active"] = False  # disabled after the token was made
    me = call(mcp, "adlc", "whoami", {}, token)
    assert me["launchpad_account"] is None and "console.example.com" in me["next_step"]
    out = call(mcp, "platform", "list_agents", {}, token)
    assert out["ok"] is False and "administrator" in out["summary"]


def test_list_agents_walks_every_project_and_audits_the_person(world, mcp):
    out = call(mcp, "platform", "list_agents", {}, world.pat())
    assert {(a["agent_id"], a["project_id"]) for a in out["agents"]} == {
        ("a1", "p1"), ("a2", "p2"), ("a3", "viewer-p")}
    row = world.audit()[-1]
    assert row["person"] == "alice" and row["uid"] == "u-alice" and row["username"] == "alice"
    assert row["token_kind"] == "pat" and "tenant_id" not in row


def test_agent_project_is_found_and_used(world, mcp):
    out = call(mcp, "platform", "get_agent", {"operation": "detail", "agent_id": "a2"},
               world.pat())
    assert out["ok"] and out["project_id"] == "p2"
    assert world.console.requests[-1].headers["x-project"] == "p2"


def test_end_user_permission_is_enforced(world, mcp):
    out = call(mcp, "platform", "update_agent",
               {"operation": "redeploy", "agent_id": "a3", "body": {}, "confirm": True},
               world.pat())
    assert out["ok"] is False and "agents.deploy" in out["summary"]
    assert not [r for r in world.console.requests if r.url.path.endswith("/redeploy")]


def test_writes_need_confirmation(world, mcp):
    token = world.pat()
    args = {"operation": "create", "project_id": "p1", "body": {"name": "x"}}
    out = call(mcp, "platform", "create_agent", args, token)
    assert out["needs_confirmation"] and not [
        r for r in world.console.requests if r.method == "POST" and r.url.path == "/api/agents"]
    out = call(mcp, "platform", "create_agent", {**args, "confirm": True}, token)
    assert out["ok"] and out["data"]["job_id"] == "j9"
    job = call(mcp, "platform", "get_job_status", {"job_id": "j9"}, token)
    assert job["project_id"] == "p1"


def test_cost_confirmation_is_handed_back(world, mcp):
    out = call(mcp, "adlc", "run_evaluation",
               {"operation": "create", "agent_id": "a1", "body": {}}, world.pat())
    assert out["ok"] is False and out["needs_confirmation"] and out["detail"] == {"usd": 1}


def test_a_console_only_answer_comes_back_readable(world, mcp):
    out = call(mcp, "adlc", "manage_criteria",
               {"agent_id": "a1", "operation": "publish", "lineage_id": "l1"}, world.pat())
    assert out["ok"] is False


def test_signoff_link_only_on_pass(world, mcp):
    token = world.pat()
    passed = call(mcp, "adlc", "run_release_gate", {"operation": "gate", "agent_id": "a1"},
                  token)
    assert passed["console_links"][0]["label"] == "Release sign-off"
    blocked = call(mcp, "adlc", "run_release_gate", {"operation": "gate", "agent_id": "a2"},
                   token)
    assert all(link["label"] != "Release sign-off" for link in blocked["console_links"])


def test_action_allow_list_and_path_traversal_safety(world, mcp):
    token = world.pat()
    out = call(mcp, "adlc", "run_canary",
               {"operation": "action", "agent_id": "a1", "canary_id": "c1",
                "body": {"action": "complete"}}, token)
    assert out["ok"] is False
    for bad_id in ("../x", "..", ".", "a..b"):
        assert call(mcp, "platform", "get_agent",
                    {"operation": "detail", "agent_id": bad_id}, token)["ok"] is False
        assert call(mcp, "adlc", "get_fishbone", {"agent_id": bad_id}, token)["ok"] is False
        assert call(mcp, "adlc", "get_adlc_progress", {"agent_id": bad_id},
                    token)["ok"] is False


def test_oversized_request_is_rejected_with_413(tmp_path):
    from conftest import World

    w = World(tmp_path, max_upload_bytes=128)
    with TestClient(w.asgi, base_url=BASE) as client:
        resp = client.post("/mcp/platform", content=b"x" * 1024,
                           headers={**ACCEPT, "Authorization": f"Bearer {w.pat()}",
                                    "Content-Type": "application/json"})
        assert resp.status_code == 413


def test_fishbone_is_versioned_per_workspace_agent_and_validates_inputs(world, mcp):
    token = world.pat()
    fb = {
        "customer": "Alpha Corp", "date": "2026-11-20", "scenario": "Support triage",
        "audience": "External customers",
        "dimensions": {k: {"status": "open", "barriers": []} for k in (
            "cognition", "quality", "responsibility", "cost", "performance", "other")},
    }
    save = {"agent_id": "a1", "fishbone": fb}
    assert call(mcp, "adlc", "save_fishbone", save, token)["version"] == 1
    assert call(mcp, "adlc", "save_fishbone", save, token)["version"] == 2
    got = call(mcp, "adlc", "get_fishbone", {"agent_id": "a1"}, token)
    assert got["version"] == 2 and got["versions"] == 2 and got["saved_by"] == "u-alice"
    assert call(mcp, "adlc", "get_fishbone", {"agent_id": "a1", "version": "bad"},
                token)["ok"] is False
    bad = {**fb, "dimensions": {"cognition": {"status": "open"}}}
    assert call(mcp, "adlc", "save_fishbone", {"agent_id": "a1", "fishbone": bad},
                token)["ok"] is False


def test_unknown_paths_are_404(mcp):
    assert mcp.get("/elsewhere").status_code == 404
    assert json.loads(mcp.get("/healthz").text) == {"ok": True}
