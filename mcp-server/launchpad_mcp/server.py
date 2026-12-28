"""The MCP server process: two MCP entries on one loopback port, behind a reverse proxy.

  /mcp/platform  launchpad-platform  everyday platform operations (agents, chat, KBs, ...)
  /mcp/adlc      launchpad-adlc      Agent-DLC evaluation, calibration, gate, and release
  /mcp           alias of /mcp/adlc  kept for compatibility

An ASGI guard runs first on every request: ``/healthz``, the OAuth / PAT endpoints
(``oauth.py``), and for the MCP entries the bearer token (``identity.py``). A missing or
bad token is audited and answered 401 with an RFC 9728 ``WWW-Authenticate`` pointer.
Stateless HTTP: every request carries its token.
"""

import json
from collections.abc import Callable
from contextlib import AsyncExitStack, asynccontextmanager
from pathlib import Path
from typing import Any

import mcp.types as types
import uvicorn
from mcp.server.lowlevel import Server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.server.transport_security import TransportSecuritySettings

from launchpad_mcp import catalog, config, engine, handlers, people
from launchpad_mcp.assertion import Signer, person_claims
from launchpad_mcp.audit import AuditLog, Trail
from launchpad_mcp.backend import Backend, BackendError
from launchpad_mcp.identity import AccessDenied, Caller, authenticate
from launchpad_mcp.oauth import OAuth
from launchpad_mcp.openapi import OpenApi
from launchpad_mcp.store import Store
from launchpad_mcp.tokens import AuthStore

INSTRUCTIONS = {
    catalog.PLATFORM: (
        "Launchpad everyday platform operations: create and update agents, chat, "
        "knowledge bases, registry, memory, observability, and budgets. Start with "
        "whoami / list_projects; follow each tool's next_step; ask the user before "
        "confirmed actions; use launchpad-adlc for evaluation and release governance."
    ),
    catalog.ADLC: (
        "Launchpad Agent-DLC workflow: diagnosis (fishbone) -> criteria & golden set -> "
        "candidate -> evaluation -> calibration -> release gate -> release -> watch, "
        "tracked per agent_id (get_adlc_progress). A sign-off link is only returned when "
        "the gate verdict is PASS; sign-offs, approvals, calibration verdicts, and "
        "golden-set admissions are completed by humans in the console -- never claim a "
        "human decision was completed. Confirm cost-bearing runs with the user first."
    ),
}
ENTRIES = {
    "/mcp/platform": catalog.PLATFORM,
    "/mcp/adlc": catalog.ADLC,
    "/mcp": catalog.ADLC,
}


class Guard:
    def __init__(self, app: Any, settings: config.Settings, auth: AuthStore, oauth: OAuth,
                 audit: AuditLog):
        self.app, self.settings, self.auth, self.oauth, self.audit = (
            app, settings, auth, oauth, audit
        )

    async def __call__(self, scope: dict, receive: Callable, send: Callable) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = scope.get("path", "")
        if path == "/healthz":
            await _json(send, 200, {"ok": True})
            return
        if self.oauth.handles(path):
            await self.oauth(scope, receive, send)
            return
        if path.rstrip("/") not in ENTRIES:
            await _json(send, 404, {"error": "not_found"})
            return
        headers = {
            k.decode("latin-1").lower(): v.decode("latin-1")
            for k, v in scope.get("headers") or []
        }
        authorization = headers.get("authorization")
        try:
            caller = authenticate(self.settings, self.auth, authorization, path)
        except AccessDenied as exc:
            self.audit.refused(exc.token_id, exc.code, path)
            challenge = f'Bearer resource_metadata="{self.oauth.resource_metadata_url(path)}"'
            if exc.code != "auth.missing_token":
                challenge += ', error="invalid_token"'
            await _json(send, 401, {"error": exc.code, "message": exc.message},
                        {"www-authenticate": challenge})
            return
        scope.setdefault("state", {})["caller"] = caller
        await self.app(scope, receive, send)


async def _json(
    send: Callable, status: int, body: dict[str, Any], headers: dict[str, str] | None = None
) -> None:
    data = json.dumps(body).encode()
    raw = [(k.encode(), v.encode()) for k, v in (headers or {}).items()]
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(data)).encode()),
                *raw,
            ],
        }
    )
    await send({"type": "http.response.body", "body": data})


class App:
    """Shared state of both MCP entries."""

    def __init__(self, settings: config.Settings, backend: Backend | None = None):
        self.settings = settings
        self.audit = AuditLog(settings.audit_file)
        self.store = Store(settings.store_file)
        self.auth = AuthStore(settings.store_file)
        self.backend = backend or Backend(
            settings.backend_url, Signer(settings.assertion_key_file, settings.assertion_kid)
        )
        self.oauth = OAuth(settings, self.auth, self.backend, self.audit)
        self._openapi = OpenApi(_openapi_snapshot())

    async def openapi(self) -> OpenApi:
        return self._openapi

    async def session(
        self, server: Server, entry: str, tool: str, args: dict[str, Any]
    ) -> engine.Session:
        caller: Caller | None = getattr(server.request_context.request.state, "caller", None)
        if caller is None:  # the guard never lets an unauthenticated request this far
            raise engine.ToolRefusal("A signed-in caller is required for tool calls.")
        who = {
            "token_id": caller.token_id,
            "token_kind": caller.token_kind,
            "client_id": caller.client_id,
            "uid": caller.uid,
            "username": caller.username,
            "workspace": caller.workspace,
            "entry": entry,
        }
        trail = Trail(tool, args, who, person=person_claims(caller.identity))
        person, reason = await people.from_backend(self.backend, trail, caller.workspace)
        projects = person.projects_for(caller.workspace) if person else []
        who["person"] = person.username if person else None
        return engine.Session(
            self.settings,
            self.backend,
            self.store,
            await self.openapi(),
            caller,
            person,
            reason,
            trail,
            entry,
            projects,
        )

    def build_server(self, entry: str) -> Server:
        server: Server = Server(f"launchpad-{entry}", instructions=INSTRUCTIONS[entry])
        tools = catalog.BY_ENTRY[entry]

        @server.list_tools()
        async def list_tools() -> list[types.Tool]:
            # Same tool list for every caller (gateways cache it): project_id carries
            # no enum and is checked against the caller's own projects at call time.
            api = await self.openapi()
            return [
                types.Tool(
                    name=t.name,
                    description=engine.tool_description(t),
                    inputSchema=engine.input_schema(t, api),
                )
                for t in tools.values()
            ]

        @server.call_tool(validate_input=False)
        async def call_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
            tool = tools.get(name)
            if tool is None:
                return {"ok": False, "summary": f"Unknown tool: {name}."}
            if arguments is not None and not isinstance(arguments, dict):
                return {"ok": False, "summary": "Tool arguments must be a JSON object."}
            args = dict(arguments or {})
            try:
                s = await self.session(server, entry, name, args)
            except engine.ToolRefusal as exc:
                return exc.result
            try:
                if tool.handler:
                    result = await handlers.HANDLERS[tool.handler](s, tool, args)
                else:
                    o = engine.pick_op(tool, args)
                    s.trail.who["operation"] = o.name
                    project = await engine.resolve_project(s, tool, args)
                    s.trail.who["project"] = project.id if project else None
                    result = await engine.run_op(s, tool, o, args, project)
            except engine.ToolRefusal as exc:
                self.audit.finish(s.trail, "declined")
                return exc.result
            except BackendError as exc:
                self.audit.finish(s.trail, "error", exc.code)
                return {
                    "ok": False,
                    "summary": exc.message,
                    "error_code": exc.code,
                    "detail": exc.detail,
                    "next_step": "Report this error to the user; do not retry blindly.",
                }
            except Exception:
                self.audit.finish(s.trail, "error", "mcp.internal")
                raise
            self.audit.finish(s.trail, "ok" if result.get("ok") else "declined")
            return result

        return server


def _openapi_snapshot() -> dict[str, Any] | None:
    """Committed OpenAPI snapshot (``scripts/gen_openapi.py``): the server has no console
    session of its own to fetch ``/api/openapi.json`` live."""
    path = Path(catalog.__file__).parent / "data/openapi.json"
    return json.loads(path.read_text("utf-8")) if path.exists() else None


def build(settings: config.Settings, backend: Backend | None = None) -> tuple[Any, App]:
    app = App(settings, backend)
    security = (
        TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=list(settings.allowed_hosts),
        )
        if settings.allowed_hosts
        else TransportSecuritySettings(enable_dns_rebinding_protection=False)
    )
    managers = {
        entry: StreamableHTTPSessionManager(
            app.build_server(entry),
            json_response=True,
            stateless=True,
            security_settings=security,
            max_request_body_size=settings.max_upload_bytes * 2,
        )
        for entry in catalog.BOTH
    }

    async def router(scope: dict, receive: Callable, send: Callable) -> None:
        if scope["type"] == "lifespan":
            await _lifespan(scope, receive, send)
            return
        entry = ENTRIES.get(scope.get("path", "").rstrip("/"))
        if entry is None:
            await _json(send, 404, {"error": "not_found"})
            return
        await managers[entry].handle_request(scope, receive, send)

    @asynccontextmanager
    async def running():
        async with AsyncExitStack() as stack:
            for m in managers.values():
                await stack.enter_async_context(m.run())
            yield
        await app.backend.close()

    async def _lifespan(scope: dict, receive: Callable, send: Callable) -> None:
        msg = await receive()
        ctx = running()
        await ctx.__aenter__()
        await send({"type": "lifespan.startup.complete"})
        while msg["type"] != "lifespan.shutdown":
            msg = await receive()
        await ctx.__aexit__(None, None, None)
        await send({"type": "lifespan.shutdown.complete"})

    return Guard(router, settings, app.auth, app.oauth, app.audit), app


def main() -> None:
    settings = config.load()
    asgi, _ = build(settings)
    uvicorn.run(
        asgi,
        host=settings.host,
        port=settings.port,
        proxy_headers=True,
        forwarded_allow_ips="127.0.0.1",
        log_level="info",
    )


if __name__ == "__main__":
    main()
