"""Turn a catalog tool call into backend calls.

One generic path serves every declared op: resolve the person and project, verify the
end user's console permission for the route, ask for confirmation where the op declares
it, validate and fill path parameters, send the request, remember where agents and jobs
live, and wrap the answer as ``{ok, summary, next_step, project_id, data, console_links}``.
``handlers.py`` adds the few tools that orchestrate several calls or use the MCP's own
SQLite store.
"""

import base64
import binascii
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from launchpad_mcp import catalog, permissions
from launchpad_mcp.audit import Trail
from launchpad_mcp.backend import Backend, BackendError
from launchpad_mcp.catalog import Op, Tool
from launchpad_mcp.config import Settings
from launchpad_mcp.directory import Person, ProjectAccess
from launchpad_mcp.identity import Caller
from launchpad_mcp.openapi import OpenApi
from launchpad_mcp.store import Store

POLICY = json.loads(
    (Path(catalog.__file__).parent / "data/route_policy.json").read_text("utf-8")
)["routes"]
ID_RE = re.compile(r"^[A-Za-z0-9._:@+\-]{1,200}$")
MAX_DATA = 60_000


def is_safe_id(value: Any) -> bool:
    """True when ``value`` is a safe single path segment with no traversal sequences."""
    return (
        isinstance(value, str)
        and bool(ID_RE.match(value))
        and value not in (".", "..")
        and ".." not in value
    )


def _safe_filename(raw: Any) -> str:
    name = Path(str(raw or "upload.bin")).name
    cleaned = "".join(ch for ch in name if ord(ch) >= 32 and ch not in "/\\").strip()[:200]
    if not cleaned or cleaned in (".", ".."):
        return "upload.bin"
    return cleaned


class ToolRefusal(Exception):
    """A call the MCP server declines with a readable answer (not an internal error)."""

    def __init__(self, summary: str, next_step: str | None = None, **extra: Any):
        super().__init__(summary)
        self.result = {"ok": False, "summary": summary, "next_step": next_step, **extra}


@dataclass
class Session:
    settings: Settings
    backend: Backend
    store: Store
    openapi: OpenApi
    caller: Caller
    person: Person | None
    person_reason: str | None
    trail: Trail
    entry: str
    projects: list[ProjectAccess] = field(default_factory=list)

    # ── people and projects ─────────────────────────────────────────────────
    def require_person(self) -> Person:
        if self.person is not None:
            return self.person
        url = self.settings.console_url
        if self.person_reason == "ambiguous":
            raise ToolRefusal(
                "Your identity maps to multiple Launchpad accounts and cannot be resolved.",
                "Contact a Launchpad administrator to resolve the duplicate accounts.",
            )
        if self.backend.signer is not None:
            raise ToolRefusal(
                "Launchpad rejected your account for MCP access: the account does not exist, "
                "is disabled or expired, or is an administrator account (administrators must "
                "use the console directly).",
                f"Sign in to {url} via SSO to activate your Launchpad member account; "
                "administrators should use a regular member account or the web console.",
                console=url,
                reason=self.person_reason,
            )
        raise ToolRefusal(
            "You do not have a Launchpad account yet, or it has not synced yet "
            "(usually within 5 minutes).",
            f"Sign in to {url} via SSO to activate your Launchpad account, then ask your "
            "department lead to add you to a project and try again.",
            console=url,
            reason=self.person_reason,
        )

    def project(self, project_id: str | None) -> ProjectAccess:
        self.require_person()
        if not self.projects:
            if self.caller.tenant is not None:
                raise ToolRefusal(
                    f"You have no available Launchpad projects under tenant "
                    f"'{self.caller.tenant.name}'.",
                    "Ask a department lead to add you to a project in Launchpad.",
                )
            raise ToolRefusal(
                f"You have no available Launchpad projects in workspace "
                f"'{self.caller.workspace}'.",
                "Ask a workspace or department lead to add you to a project in Launchpad.",
            )
        if project_id:
            for p in self.projects:
                if p.id == project_id:
                    return p
            raise ToolRefusal(
                f"Project '{project_id}' is not among your available projects.",
                "Call list_projects to view your available projects.",
            )
        default = self.caller.default_project
        for p in self.projects:
            if p.id == default:
                return p
        if len(self.projects) == 1:
            return self.projects[0]
        raise ToolRefusal(
            "You have multiple available projects; please specify project_id.",
            "Call list_projects and ask the user which project to use.",
            projects=[p.id for p in self.projects],
        )

    async def api(self, method: str, path: str, project: ProjectAccess | None, **kw) -> Any:
        return await self.backend.request(
            self.trail,
            method,
            path,
            workspace=self.caller.workspace,
            project=project.id if project else None,
            **kw,
        )

    async def agent_project(self, agent_id: str) -> ProjectAccess:
        self.require_person()
        scope = self.caller.scope_key
        known = self.store.location("agent", agent_id, scope)
        for p in self.projects:
            if p.id == known:
                return p
        for p in self.projects:  # not cached (or moved): search each project
            body = await self.api("GET", "/api/agents", p)
            for a in (body or {}).get("agents") or []:
                if a.get("id"):
                    self.store.remember("agent", a["id"], scope, p.id)
            if self.store.location("agent", agent_id, scope) == p.id:
                return p
        raise ToolRefusal(
            f"Agent '{agent_id}' was not found in your available projects.",
            "Call list_agents to verify the agent_id.",
        )

    async def job_project(self, job_id: str) -> ProjectAccess:
        self.require_person()
        scope = self.caller.scope_key
        known = self.store.location("job", job_id, scope)
        candidates = sorted(self.projects, key=lambda p: p.id != known)
        for p in candidates:
            try:
                await self.api("GET", f"/api/jobs/{job_id}", p)
            except BackendError as exc:
                if exc.status == 404:
                    continue
                raise
            self.store.remember("job", job_id, scope, p.id)
            return p
        raise ToolRefusal(f"Job '{job_id}' was not found in your available projects.")

    def remember_from(self, data: Any, project: ProjectAccess) -> None:
        if not isinstance(data, dict):
            return
        scope = self.caller.scope_key
        if isinstance(data.get("job_id"), str):
            self.store.remember("job", data["job_id"], scope, project.id)
        agent = data.get("agent")
        if isinstance(agent, dict) and isinstance(agent.get("id"), str):
            self.store.remember("agent", agent["id"], scope, project.id)


# ── input schemas ───────────────────────────────────────────────────────────

def _path_params(o: Op) -> list[str]:
    return re.findall(r"{(\w+)}", o.path)


def input_schema(tool: Tool, api: OpenApi) -> dict[str, Any]:
    props: dict[str, Any] = {}
    required: list[str] = []
    ops = () if tool.internal_ops else tool.ops
    if len(ops) > 1:
        props["operation"] = {
            "type": "string",
            "enum": [o.name for o in ops],
            "description": "; ".join(f"{o.name}: {o.desc}" for o in ops),
        }
        required.append("operation")
    if tool.project == "explicit":
        # No enum: a gateway caches tools/list across callers, so project_id is
        # validated against the caller's own projects at call time.
        props["project_id"] = {
            "type": "string",
            "description": (
                "Project ID from list_projects; may be omitted if only one project is available."
            ),
        }
    if tool.project == "agent":
        props["agent_id"] = {"type": "string", "description": "Agent ID from list_agents."}
        required.append("agent_id")
    if tool.project == "job":
        props["job_id"] = {
            "type": "string",
            "description": "Job ID returned by a deployment operation.",
        }
        required.append("job_id")
    skip = catalog.CONTEXT_PARAMS | {"agent_id", "job_id"}
    for o in ops:
        for name in _path_params(o):
            if name not in skip and name not in props:
                props[name] = {
                    "type": "string",
                    "description": "Used by "
                    + ", ".join(x.name for x in ops if name in _path_params(x)),
                }
    query_props: dict[str, Any] = {}
    bodies: list[dict[str, Any]] = []
    uploads = False
    for o in ops:
        query_props.update(
            {k: v for k, v in api.query_params(o.method, o.path).items() if k not in skip}
        )
        if o.method != "GET":
            _, schema = api.body_schema(o.method, o.path)
            if schema:
                bodies.append({**schema, "title": f"Request body for {o.name}"})
        uploads = uploads or bool(o.upload)
    if query_props or any(o.method == "GET" for o in ops):
        props["query"] = {
            "type": "object",
            "description": "Query parameters.",
            "properties": query_props,
        }
    if any(o.method != "GET" for o in ops):
        body: dict[str, Any] = {
            "type": "object",
            "description": "Request body (shape depends on operation).",
        }
        if len(bodies) == 1:
            body = bodies[0]
        elif bodies:
            body["anyOf"] = bodies
        props["body"] = body
    if any(o.confirm for o in ops):
        props["confirm"] = {
            "type": "boolean",
            "description": "Set to true only after the user explicitly confirms this action.",
        }
    if uploads:
        props["file_base64"] = {
            "type": "string",
            "description": "Base64-encoded file content to upload.",
        }
        props["file_name"] = {"type": "string", "description": "File name for the upload."}
    if tool.handler == "save_fishbone":
        props["fishbone"] = {
            "type": "object",
            "description": (
                "Fishbone diagnosis payload: customer, date, scenario, audience, and "
                "dimensions with keys cognition/quality/responsibility/cost/performance/other, "
                "each containing {status, barriers:[{text, evidence}], note}."
            ),
        }
        required.append("fishbone")
    if tool.handler == "get_fishbone":
        props["version"] = {
            "type": "integer",
            "description": "Version number; omit for the latest version.",
        }
    return {
        "type": "object",
        "properties": props,
        "required": required,
        "additionalProperties": False,
    }


def tool_description(tool: Tool) -> str:
    out = tool.desc
    if tool.links:
        out += " Console-only steps: " + "; ".join(link.label for link in tool.links) + "."
    if tool.note:
        out += f" ({tool.note})"
    return out


# ── generic op execution ────────────────────────────────────────────────────

def _fill(template: str, values: dict[str, str]) -> str | None:
    names = re.findall(r"{(\w+)}", template)
    if any(not values.get(n) for n in names):
        return None
    for n in names:
        template = template.replace("{" + n + "}", values[n])
    return template


def console_links(s: Session, tool: Tool, values: dict[str, str]) -> list[dict[str, str]]:
    out = []
    for link in tool.links:
        route = _fill(link.route, values) or link.route.split("?", 1)[0]
        out.append({"label": link.label, "url": s.settings.console_url + route})
    return out


def _truncate(data: Any) -> Any:
    text = json.dumps(data, ensure_ascii=False, default=str)
    if len(text) <= MAX_DATA:
        return data
    return {
        "truncated": True,
        "preview": text[:MAX_DATA],
        "hint": "Output exceeded size limit and was truncated; narrow the scope with query.",
    }


async def resolve_project(
    s: Session, tool: Tool, args: dict[str, Any]
) -> ProjectAccess | None:
    if tool.project == "none":
        return None
    if tool.project == "explicit":
        pid = args.get("project_id")
        if pid is not None and not is_safe_id(pid):
            raise ToolRefusal("A valid project_id is required.")
        return s.project(pid)
    key = "agent_id" if tool.project == "agent" else "job_id"
    rid = args.get(key)
    if not is_safe_id(rid):
        raise ToolRefusal(f"A valid {key} is required.")
    return await (s.agent_project(rid) if key == "agent_id" else s.job_project(rid))


async def run_op(
    s: Session,
    tool: Tool,
    o: Op,
    args: dict[str, Any],
    project: ProjectAccess | None,
) -> dict[str, Any]:
    route = POLICY[f"{o.method} {o.path}"]
    keys = project.permissions if project else frozenset()
    if not permissions.allowed(route["role"], keys):
        need = permissions.required(route["role"])
        raise ToolRefusal(
            f"You lack the '{need}' permission in project {project.id if project else '-'} "
            f"to run {tool.name}.{o.name}.",
            "Ask a department or project lead to update your project role.",
        )
    if o.confirm and args.get("confirm") is not True:
        raise ToolRefusal(
            f"'{o.desc}' requires explicit user confirmation before executing.",
            "Explain to the user what this step will do, then retry with confirm=true "
            "once they agree.",
            needs_confirmation=True,
        )
    body = args.get("body")
    if body is not None and not isinstance(body, dict):
        raise ToolRefusal("body must be a JSON object.")
    if o.actions is not None and (body or {}).get("action") not in o.actions:
        raise ToolRefusal(
            f"body.action must be one of: {', '.join(o.actions)}. "
            "Other actions are console-only."
        )
    values = {k: str(v) for k, v in args.items() if isinstance(v, (str, int)) and k != "body"}
    values["workspace_id"] = s.caller.workspace
    if project:
        values["project_id"] = project.id
    for name in _path_params(o):
        v = values.get(name)
        if not v:
            raise ToolRefusal(f"{tool.name}.{o.name} requires parameter '{name}'.")
        if not is_safe_id(v):
            raise ToolRefusal(f"Parameter '{name}' has an invalid value.")
    path = _fill(o.path, values)
    query = args.get("query") or {}
    if not isinstance(query, dict) or any(isinstance(v, (dict, list)) for v in query.values()):
        raise ToolRefusal("query must be an object with scalar values.")
    qp = s.openapi.query_params(o.method, o.path)
    if "agent_id" in qp and "agent_id" not in query and args.get("agent_id"):
        query = {**query, "agent_id": args["agent_id"]}  # scope lists to the agent
    kw: dict[str, Any] = {"params": query or None}
    if o.upload:
        raw = args.get("file_base64")
        if not isinstance(raw, str):
            raise ToolRefusal("file_base64 (base64-encoded file content) is required.")
        max_b64 = (s.settings.max_upload_bytes * 4 // 3) + 16
        if len(raw) > max_b64:
            raise ToolRefusal(
                f"File exceeds the {s.settings.max_upload_bytes >> 20} MB upload limit."
            )
        try:
            content = base64.b64decode(raw, validate=True)
        except (binascii.Error, ValueError):
            raise ToolRefusal("file_base64 is not valid base64.") from None
        if len(content) > s.settings.max_upload_bytes:
            raise ToolRefusal(
                f"File exceeds the {s.settings.max_upload_bytes >> 20} MB upload limit."
            )
        name = _safe_filename(args.get("file_name"))
        kw["files"] = {o.upload: (name, content)}
        kw["data"] = {k: str(v) for k, v in (body or {}).items()}
    elif o.method != "GET":
        kw["json"] = body if body is not None else {}
    try:
        data = await s.api(o.method, path, project, **kw)
    except BackendError as exc:
        if exc.code.endswith("confirm_required"):
            raise ToolRefusal(
                f"This step requires user confirmation ({exc.code}): {exc.message}",
                "Share the estimate or details with the user; once they agree, retry with "
                "the confirmation field in body (for example, confirm_cost=true).",
                detail=exc.detail,
                needs_confirmation=True,
            ) from None
        raise
    if project:
        s.remember_from(data, project)
    return {
        "ok": True,
        "summary": f"{o.desc}: completed.",
        "next_step": None,
        "project_id": project.id if project else None,
        "data": _truncate(data),
        "console_links": console_links(s, tool, values),
    }


def pick_op(tool: Tool, args: dict[str, Any]) -> Op:
    if len(tool.ops) == 1:
        return tool.ops[0]
    name = args.get("operation")
    for o in tool.ops:
        if o.name == name:
            return o
    raise ToolRefusal(
        f"operation must be one of: {', '.join(o.name for o in tool.ops)}."
    )
