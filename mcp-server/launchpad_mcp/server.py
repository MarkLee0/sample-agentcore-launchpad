"""The MCP server process: two MCP entries on one loopback port, behind a reverse proxy.

  /mcp/platform  launchpad-platform  everyday platform operations (agents, chat, KBs, ...)
  /mcp/adlc      launchpad-adlc      Agent-DLC evaluation, calibration, gate, and release
  /mcp           alias of /mcp/adlc  kept for compatibility

An ASGI guard runs first on every request: bearer token, configurable identity headers,
and optional tenant -> department mapping; refusals are audited and answered with
401/403/413. Stateless HTTP: every request carries its token and identity.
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

from launchpad_mcp import catalog, config, directory, engine, handlers
from launchpad_mcp.assertion import Signer
from launchpad_mcp.audit import AuditLog, Trail
from launchpad_mcp.backend import Backend, BackendError
from launchpad_mcp.config import TenantMap
from launchpad_mcp.directory import Directory
from launchpad_mcp.identity import AccessDenied, Caller, check_bearer, resolve_caller
from launchpad_mcp.openapi import OpenApi
from launchpad_mcp.store import Store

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


class _BodyTooLarge(Exception):
    pass


class Guard:
    def __init__(
        self,
        app: Any,
        settings: config.Settings,
        tenants: TenantMap | None,
        audit: AuditLog,
    ):
        self.app, self.settings, self.tenants, self.audit = app, settings, tenants, audit

    async def __call__(self, scope: dict, receive: Callable, send: Callable) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = scope.get("path", "")
        if path == "/healthz":
            await _json(send, 200, {"ok": True})
            return
        headers = {
            k.decode("latin-1").lower(): v.decode("latin-1")
            for k, v in scope.get("headers") or []
        }
        tid = None
        user_h = self.settings.user_header.lower()
        tenant_h = self.settings.tenant_header.lower()
        email_h = self.settings.email_header.lower()
        try:
            tid = check_bearer(self.settings, headers.get("authorization"))
            if not headers.get(user_h) and not headers.get(tenant_h):
                # MCP standardizes only the bearer token on every request: a gateway runs
                # the handshake and tool discovery without an end user, and adds identity
                # headers when a user invokes a tool.
                body = await _body(receive, self.settings.max_upload_bytes * 2)
                if _needs_identity(body):
                    raise AccessDenied(
                        "identity.missing", f"{self.settings.user_header} is required"
                    )
                scope.setdefault("state", {})["caller"] = None
                await self.app(scope, _replay(body, receive), send)
                return
            caller = resolve_caller(self.settings, self.tenants, tid, headers)
        except _BodyTooLarge:
            self.audit.refused(
                tid,
                headers,
                "request.too_large",
                path,
                user_header=user_h,
                tenant_header=tenant_h,
                email_header=email_h,
            )
            await _json(
                send,
                413,
                {
                    "error": "request.too_large",
                    "message": "Request body exceeds maximum allowed size",
                },
            )
            return
        except AccessDenied as exc:
            self.audit.refused(
                tid,
                headers,
                exc.code,
                path,
                user_header=user_h,
                tenant_header=tenant_h,
                email_header=email_h,
            )
            await _json(
                send,
                401 if exc.code.startswith("auth.") else 403,
                {"error": exc.code, "message": exc.message},
            )
            return
        scope.setdefault("state", {})["caller"] = caller
        await self.app(scope, receive, send)


# JSON-RPC methods that carry no user action: lifecycle, liveness, and discovery.
ANONYMOUS_METHODS = frozenset({"initialize", "ping", "tools/list"})


def _needs_identity(body: bytes) -> bool:
    """True unless every message is lifecycle / discovery (or a notification).
    A GET / DELETE without a body has nothing to act on."""
    if not body.strip():
        return False
    try:
        doc = json.loads(body)
    except ValueError:
        return True
    messages = doc if isinstance(doc, list) else [doc]
    for m in messages:
        method = m.get("method") if isinstance(m, dict) else None
        if not isinstance(method, str):
            return True
        if method not in ANONYMOUS_METHODS and not method.startswith("notifications/"):
            return True
    return False


async def _body(receive: Callable, limit: int) -> bytes:
    """Read the full request body up to ``limit`` bytes, or raise ``_BodyTooLarge``."""
    buf = bytearray()
    more = True
    while more:
        msg = await receive()
        if msg.get("type") == "http.disconnect":
            break
        chunk = msg.get("body", b"")
        if len(buf) + len(chunk) > limit:
            raise _BodyTooLarge()
        buf.extend(chunk)
        more = bool(msg.get("more_body", False))
    return bytes(buf)


def _replay(body: bytes, receive: Callable) -> Callable:
    """Replay the already-read body once, then delegate to the real receive channel."""
    sent = False

    async def replay() -> dict:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return await receive()

    return replay


async def _json(send: Callable, status: int, body: dict[str, Any]) -> None:
    data = json.dumps(body).encode()
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(data)).encode()),
            ],
        }
    )
    await send({"type": "http.response.body", "body": data})


class App:
    """Shared state of both MCP entries."""

    def __init__(self, settings: config.Settings, backend: Backend | None = None):
        self.settings = settings
        self.audit = AuditLog(settings.audit_file)
        self.tenants = TenantMap(settings.tenants_file) if settings.tenants_file else None
        self.directory = Directory(settings.directory_file, settings.idp_id)
        self.store = Store(settings.store_file)
        signer = (
            Signer(settings.assertion_key_file, settings.assertion_kid, settings.idp_id)
            if settings.assertion_key_file
            else None
        )
        self.backend = backend or Backend(
            settings.backend_url,
            settings.service_user,
            settings.service_password,
            signer=signer,
        )
        self._openapi: OpenApi | None = None

    async def openapi(self) -> OpenApi:
        if self._openapi is None or not self._openapi.doc:
            try:
                self._openapi = OpenApi(await self.backend.openapi())
            except Exception:  # noqa: BLE001 - assertion mode has no session for live openapi
                self._openapi = OpenApi(_openapi_snapshot())
        return self._openapi

    async def session(
        self, server: Server, entry: str, tool: str, args: dict[str, Any]
    ) -> engine.Session:
        caller: Caller | None = getattr(server.request_context.request.state, "caller", None)
        if caller is None:
            raise engine.ToolRefusal(
                f"Caller identity ({self.settings.user_header}) is required for tool calls."
            )
        who = {
            "token_id": caller.token_id,
            "user_id": caller.user_id,
            "tenant_id": caller.tenant_id or None,
            "email": caller.email,
            "department_id": caller.department_id,
            "workspace": caller.workspace,
            "entry": entry,
        }
        trail = Trail(tool, args, who)
        if self.backend.signer is not None:
            # Backend resolves the live person and MCP-narrowed permissions directly.
            person, reason = await directory.from_backend(
                self.backend, trail, caller.workspace
            )
        else:
            person, reason = self.directory.lookup(caller.user_id)
        projects = person.projects_for(caller.tenant, caller.workspace) if person else []
        who.update(
            {
                "person_id": person.user_id if person else None,
                "person": person.username if person else None,
            }
        )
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
    """Committed OpenAPI snapshot (``scripts/gen_openapi.py``): in assertion mode the
    server has no console session to fetch ``/api/openapi.json`` live."""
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

    return Guard(router, settings, app.tenants, app.audit), app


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
