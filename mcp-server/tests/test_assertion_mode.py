"""Assertion mode: every backend call is made as the end user (assertion.py); the
legacy service account and directory snapshot are not used."""

import base64
import json

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
)
from starlette.testclient import TestClient

from launchpad_mcp import assertion, config
from launchpad_mcp.server import build

TOKEN = "t" * 40
ACCEPT = {"Accept": "application/json, text/event-stream"}
KEY = Ed25519PrivateKey.generate()


def _claims(token: str) -> dict:
    head, body, sig = token.split(".")
    pad = lambda s: s + "=" * (-len(s) % 4)  # noqa: E731
    KEY.public_key().verify(base64.urlsafe_b64decode(pad(sig)), f"{head}.{body}".encode())
    return json.loads(base64.urlsafe_b64decode(pad(body)))


def fake(seen):
    def handler(req: httpx.Request) -> httpx.Response:
        assert "cookie" not in req.headers and req.url.path != "/api/auth/login"
        if req.url.path == "/api/openapi.json":
            return httpx.Response(401, json={"code": "auth.required", "message": "x"})
        claims = _claims(req.headers[assertion.HEADER])
        seen.append((req, claims))
        if claims["sub"] != "sub-alice":
            return httpx.Response(401, json={"code": "auth.required", "message": "x"})
        if req.url.path == "/api/me/access":
            return httpx.Response(
                200,
                json={
                    "user_id": "u1",
                    "username": "alice",
                    "workspaces": [
                        {
                            "workspace_id": "default",
                            "projects": [
                                {
                                    "id": "p1",
                                    "name": "P1",
                                    "department_id": "dept-alpha",
                                    "status": "active",
                                    "is_workspace_default": True,
                                    "permissions": ["project.use", "eval.run"],
                                }
                            ],
                        }
                    ],
                },
            )
        if req.url.path == "/api/agents":
            return httpx.Response(200, json={"agents": [{"id": "a1", "status": "active"}]})
        return httpx.Response(
            403, json={"code": "auth.mcp_console_only", "message": "console"}
        )

    return httpx.MockTransport(handler)


@pytest.fixture
def world(tmp_path):
    key_file = tmp_path / "assertion.key"
    key_file.write_bytes(KEY.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    tenants = tmp_path / "tenants.json"
    tenants.write_text(
        json.dumps({"tenant-alpha": {"name": "Alpha", "department_id": "dept-alpha"}})
    )
    settings = config.Settings(
        tokens=(TOKEN,),
        backend_url="http://backend",
        service_user="",
        service_password="",
        console_url="https://console.example.com",
        tenants_file=tenants,
        directory_file=tmp_path / "missing.json",
        idp_id="corp-idp",
        audit_file=tmp_path / "audit.jsonl",
        store_file=tmp_path / "store.db",
        host="127.0.0.1",
        port=0,
        allowed_hosts=(),
        max_upload_bytes=1 << 20,
        assertion_key_file=key_file,
        assertion_kid="k1",
    )
    seen: list = []
    asgi, app = build(settings)
    app.backend._client._transport = fake(seen)  # noqa: SLF001 - real client, faked I/O
    with TestClient(asgi) as client:
        yield client, seen


def call(client, tool, args, user="sub-alice"):
    headers = {
        **ACCEPT,
        "Authorization": f"Bearer {TOKEN}",
        "X-User-Id": user,
        "X-Tenant-Id": "tenant-alpha",
    }
    body = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": tool, "arguments": args},
    }
    result = client.post("/mcp/adlc", json=body, headers=headers).json()["result"]
    return result.get("structuredContent") or json.loads(result["content"][0]["text"])


def test_every_call_is_made_as_the_person_with_a_fresh_assertion(world):
    client, seen = world
    out = call(client, "list_projects", {})
    assert out["ok"] and [p["project_id"] for p in out["projects"]] == ["p1"]
    call(client, "get_adlc_progress", {"agent_id": "a1"})
    claims = [c for _, c in seen]
    assert {c["sub"] for c in claims} == {"sub-alice"}
    assert all(c["aud"] == "launchpad-via-mcp" and c["idp"] == "corp-idp" for c in claims)
    assert all(c["exp"] - c["iat"] == 60 for c in claims)
    assert len({c["jti"] for c in claims}) == len(claims)
    assert claims[0]["act"]["tenant"] == "tenant-alpha"


def test_an_unknown_person_is_told_to_open_an_account(world):
    client, _ = world
    out = call(client, "list_projects", {}, user="sub-nobody")
    assert out["ok"] is False and "administrator" in out["summary"].lower()


def test_a_console_only_answer_comes_back_readable(world):
    client, _ = world
    out = call(
        client,
        "manage_criteria",
        {"agent_id": "a1", "operation": "publish", "lineage_id": "l1"},
    )
    assert out["ok"] is False
