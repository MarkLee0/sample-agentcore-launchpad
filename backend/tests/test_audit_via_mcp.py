"""A journal row written while the console handles a request the MCP server signed names
the channel as well as the person (`audit_events.via`, app/core/actor.py): `mcp
tool:<tool> request:<id>`. A browser session's rows carry none, and the marker never
outlives its request."""

import json

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, select, text

from app.core import actor as actor_mod
from app.core import db as db_mod
from app.core.db import DEFAULT_WORKSPACE_ID, SessionLocal
from app.core.project_scope import project_context
from app.models.ledger import AuditEvent
from app.services import audit as audit_svc
from app.services import mcp_assertion
from tests.conftest import TEST_PROJECT
from tests.test_mcp_assertion import ADMIN, PEER, _local_user, app, sign_uid  # noqa: F401
from tests.test_share_links import make_agent

ACT = {"sub": "launchpad-mcp", "tool": "rules.create", "op": "POST /api/agents/{id}/rules",
       "request": "req-42"}
RULE = {"pattern": "what is the leave policy", "answer": "25 days."}


@pytest.fixture(autouse=True)
def _no_channel():
    actor_mod.set_current_actor(None, None)
    actor_mod.set_current_via(None)
    yield
    actor_mod.set_current_actor(None, None)
    actor_mod.set_current_via(None)


def _mcp(client: TestClient, method: str, path: str, uid: str, act=None, **kw):
    headers = {mcp_assertion.HEADER: sign_uid(uid, act=act or ACT), "X-Project": TEST_PROJECT}
    return client.request(method, path, headers=headers, **kw)


def _browser(client: TestClient, username: str):
    res = client.post("/api/auth/login", json={"username": username,
                                               "password": "sufficient-pass"})
    assert res.status_code == 200, res.text
    return client


def _rows(**where) -> list[AuditEvent]:
    db = SessionLocal()
    try:
        with project_context(None):
            query = select(AuditEvent).order_by(AuditEvent.created_at)
            for column, value in where.items():
                query = query.where(getattr(AuditEvent, column) == value)
            return list(db.scalars(query))
    finally:
        db.close()


def test_a_row_written_during_an_mcp_call_names_the_channel(app):  # noqa: F811
    uid = _local_user("dev-mcp")
    agent = make_agent(project_id=TEST_PROJECT)
    with TestClient(app, client=PEER) as c:
        res = _mcp(c, "POST", f"/api/agents/{agent}/rules", uid, json=RULE)
    assert res.status_code == 201, res.text
    (row,) = _rows(action="rule.create")
    assert (row.actor, row.actor_user_id) == ("dev-mcp", uid)
    assert row.via == "mcp tool:rules.create request:req-42"


def test_the_same_action_from_a_browser_session_names_no_channel(app):  # noqa: F811
    _local_user("dev-web")
    agent = make_agent(project_id=TEST_PROJECT)
    with TestClient(app, client=PEER) as c:
        res = _browser(c, "dev-web").post(f"/api/agents/{agent}/rules", json=RULE,
                                          headers={"X-Project": TEST_PROJECT})
    assert res.status_code == 201, res.text
    (row,) = _rows(action="rule.create")
    assert row.actor == "dev-web" and row.via is None


def test_a_refusal_during_an_mcp_call_names_the_channel(app):  # noqa: F811
    uid = _local_user("sme-mcp", project_role="sme")  # project.use only: no write
    agent = make_agent(project_id=TEST_PROJECT)
    with TestClient(app, client=PEER) as c:
        res = _mcp(c, "POST", f"/api/agents/{agent}/rules", uid, json=RULE)
    assert res.status_code == 403 and res.json()["code"] == "auth.permission_required"
    (row,) = _rows(outcome="refused", actor="sme-mcp")
    assert row.action == "POST /api/agents/{agent_id}/rules"
    assert row.via == "mcp tool:rules.create request:req-42"


def test_the_channel_does_not_leak_into_the_next_request(app):  # noqa: F811
    uid = _local_user("dev-both")
    agent = make_agent(project_id=TEST_PROJECT)
    with TestClient(app, client=PEER) as c:
        assert _mcp(c, "POST", f"/api/agents/{agent}/rules", uid,
                    json=RULE).status_code == 201
        res = _browser(c, "dev-both").post(
            f"/api/agents/{agent}/rules", json={**RULE, "pattern": "another leave question"},
            headers={"X-Project": TEST_PROJECT})
        assert res.status_code == 201, res.text
    first, second = _rows(action="rule.create")
    assert first.via == "mcp tool:rules.create request:req-42"
    assert second.via is None
    assert actor_mod.current_via() is None  # nor into this test's own context


def test_the_marker_holds_only_safe_characters_and_cannot_forge_a_part(app):  # noqa: F811
    uid = _local_user("dev-odd")
    agent = make_agent(project_id=TEST_PROJECT)
    act = {"sub": "launchpad-mcp", "tool": "x request:forged\n<b>" + "t" * 200,
           "request": "r\"1;"}
    with TestClient(app, client=PEER) as c:
        assert _mcp(c, "POST", f"/api/agents/{agent}/rules", uid, act=act,
                    json=RULE).status_code == 201
    (row,) = _rows(action="rule.create")
    assert row.via.startswith("mcp tool:x_request:forged__b_tttt")
    assert row.via.endswith(" request:r_1_")
    assert row.via.count("request:") == 2 and row.via.count(" ") == 2
    assert len(row.via) <= actor_mod.VIA_MAX


def test_a_privileged_refusal_at_sign_in_names_the_channel(app):  # noqa: F811
    uid = _local_user("boss-mcp", role="admin")
    with TestClient(app, client=PEER) as c:
        assert _mcp(c, "GET", "/api/me/access", uid).status_code == 401
    (row,) = _rows(action="auth.mcp_privileged_refused", actor_user_id=uid)
    assert row.via == "mcp tool:rules.create request:req-42"


def test_the_audit_reads_and_exports_show_the_channel(app):  # noqa: F811
    audit_svc.record_audit_event(workspace_id=DEFAULT_WORKSPACE_ID, actor="dev-mcp",
                                 action="rule.create", project_id=TEST_PROJECT,
                                 via="mcp tool:rules.create request:req-42")
    with TestClient(app, client=PEER) as c:
        assert c.post("/api/auth/login", json=ADMIN).status_code == 200
        view = c.get(f"/api/projects/{TEST_PROJECT}/audit").json()["events"]
        export = c.get(f"/api/projects/{TEST_PROJECT}/audit/export",
                       params={"format": "jsonl"}).text
        journal = c.get("/api/audit", params={"project": TEST_PROJECT}).json()["events"]
    (shown,) = [e for e in view if e["action"] == "rule.create"]
    assert shown["via"] == "mcp tool:rules.create request:req-42"
    lines = [json.loads(line) for line in export.splitlines()]
    assert [e["via"] for e in lines if e["action"] == "rule.create"] == [shown["via"]]
    (listed,) = [e for e in journal if e["action"] == "rule.create"]
    assert listed["via"] == shown["via"]


def test_the_migration_adds_via_to_an_old_table(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'old.db'}")
    with engine.begin() as conn:
        conn.execute(text("CREATE TABLE audit_events (id VARCHAR(32) PRIMARY KEY, "
                          "actor VARCHAR(64), action VARCHAR(160))"))
        conn.execute(text("INSERT INTO audit_events VALUES ('a', 'x', 'y')"))
    db_mod._migrate_audit_via(engine)
    db_mod._migrate_audit_via(engine)  # idempotent
    assert "via" in {c["name"] for c in inspect(engine).get_columns("audit_events")}
    with engine.connect() as conn:
        assert conn.execute(text("SELECT via FROM audit_events")).scalar() is None
