"""Tools that go beyond a single declared op: identity views, the MCP-owned fishbone
store, the Agent-DLC progress card, and the release gate's PASS-only sign-off link."""

from typing import Any

from launchpad_mcp import catalog, engine
from launchpad_mcp.backend import BackendError
from launchpad_mcp.catalog import Tool
from launchpad_mcp.engine import Session, ToolRefusal

DIMENSIONS = ("cognition", "quality", "responsibility", "cost", "performance", "other")
STATUSES = ("confirmed", "empty", "open")


def _ok(summary: str, next_step: str | None = None, **data: Any) -> dict[str, Any]:
    return {"ok": True, "summary": summary, "next_step": next_step, **data}


def _require_agent_id(args: dict[str, Any]) -> str:
    agent_id = args.get("agent_id")
    if not engine.is_safe_id(agent_id):
        raise ToolRefusal("A valid agent_id is required.")
    return agent_id


async def whoami(s: Session, tool: Tool, args: dict[str, Any]) -> dict[str, Any]:
    c = s.caller
    base = {
        "user_id": c.user_id,
        "email": c.email,
        "tenant_id": c.tenant_id or None,
        "tenant_name": c.tenant.name if c.tenant else None,
        "department_id": c.department_id,
        "workspace": c.workspace,
        "entry": s.entry,
    }
    if s.person is None:
        try:
            s.require_person()
        except ToolRefusal as exc:
            return {**exc.result, **base, "launchpad_account": None}
    p = s.person
    scope_desc = f"tenant '{c.tenant.name}'" if c.tenant else f"workspace '{c.workspace}'"
    return _ok(
        f"Acting as {p.username} ({scope_desc}); {len(s.projects)} project(s) available.",
        "Call list_projects to choose a project." if len(s.projects) > 1 else None,
        **base,
        launchpad_account={"user_id": p.user_id, "username": p.username},
        projects=[x.id for x in s.projects],
        tools=sorted(catalog.BY_ENTRY[s.entry]),
        cannot=[
            "sign criteria",
            "sign off or block a release",
            "approve waivers",
            "finalize calibration verdicts",
            "admit golden-set samples",
            "delete agents",
            "create or delete outbound credentials",
        ],
    )


async def list_projects(s: Session, tool: Tool, args: dict[str, Any]) -> dict[str, Any]:
    s.require_person()
    default = s.caller.default_project
    rows = [
        {
            "project_id": p.id,
            "name": p.name,
            "default": p.id == default or (len(s.projects) == 1),
            "permissions": sorted(p.permissions),
        }
        for p in s.projects
    ]
    if not rows:
        s.project(None)  # raises the readable "no projects" refusal
    return _ok(f"{len(rows)} available project(s).", None, projects=rows)


async def list_agents(s: Session, tool: Tool, args: dict[str, Any]) -> dict[str, Any]:
    query = args.get("query")
    if query is not None and (
        not isinstance(query, dict)
        or any(isinstance(v, (dict, list)) for v in query.values())
    ):
        raise ToolRefusal("query must be an object with scalar values.")
    pid = args.get("project_id")
    if pid is not None:
        if not engine.is_safe_id(pid):
            raise ToolRefusal("A valid project_id is required.")
        targets = [s.project(pid)]
    else:
        s.require_person()
        targets = s.projects
    if not targets:
        s.project(None)
    rows = []
    for p in targets:
        body = await s.api("GET", "/api/agents", p, params=query or None)
        for a in (body or {}).get("agents") or []:
            if a.get("status") == "deleted":
                continue
            s.store.remember("agent", a["id"], s.caller.scope_key, p.id)
            rows.append(
                {
                    "agent_id": a.get("id"),
                    "project_id": p.id,
                    "name": a.get("display_name") or a.get("name"),
                    "status": a.get("status"),
                    "method": a.get("method"),
                    "version": a.get("version"),
                }
            )
    return _ok(f"Found {len(rows)} agent(s).", None, agents=rows)


def _check_fishbone(data: Any) -> None:
    if not isinstance(data, dict):
        raise ToolRefusal("fishbone must be an object.")
    for k in ("customer", "date", "scenario", "audience"):
        if not str(data.get(k) or "").strip():
            raise ToolRefusal(f"fishbone is missing required field '{k}'.")
    dims = data.get("dimensions")
    if not isinstance(dims, dict) or set(dims) != set(DIMENSIONS):
        raise ToolRefusal(
            "fishbone.dimensions must contain exactly: " + ", ".join(DIMENSIONS)
        )
    for k, d in dims.items():
        if not isinstance(d, dict) or d.get("status") not in STATUSES:
            raise ToolRefusal(
                f"Dimension '{k}' status must be one of: {' / '.join(STATUSES)}."
            )
        barriers = d.get("barriers") or []
        if not isinstance(barriers, list):
            raise ToolRefusal(f"Dimension '{k}' barriers must be a list.")
        if d["status"] == "confirmed" and not barriers:
            raise ToolRefusal(
                f"Dimension '{k}' is marked confirmed and must include at least one barrier."
            )
        if d["status"] == "empty" and barriers:
            raise ToolRefusal(
                f"Dimension '{k}' is marked empty and must not include barriers."
            )


async def save_fishbone(s: Session, tool: Tool, args: dict[str, Any]) -> dict[str, Any]:
    agent_id = _require_agent_id(args)
    await s.agent_project(agent_id)  # verify the agent belongs to the caller's projects
    data = args.get("fishbone")
    _check_fishbone(data)
    version = s.store.save_fishbone(
        s.caller.scope_key,
        agent_id,
        data,
        s.caller.user_id,
        s.person.user_id if s.person else None,
    )
    opened = [k for k, d in data["dimensions"].items() if d["status"] == "open"]
    return _ok(
        f"Saved fishbone diagnosis as version {version}.",
        (
            f"Dimensions still open: {', '.join(opened)}."
            if opened
            else "Next step: translate barriers into criteria with manage_criteria."
        ),
        version=version,
    )


async def get_fishbone(s: Session, tool: Tool, args: dict[str, Any]) -> dict[str, Any]:
    agent_id = _require_agent_id(args)
    version = args.get("version")
    if version is not None and (
        not isinstance(version, int) or isinstance(version, bool) or version < 1
    ):
        raise ToolRefusal("version must be a positive integer.")
    await s.agent_project(agent_id)
    row = s.store.get_fishbone(s.caller.scope_key, agent_id, version)
    if row is None:
        return _ok(
            "No fishbone diagnosis has been saved for this agent yet.",
            "Discuss launch barriers with the user, then call save_fishbone.",
            fishbone=None,
        )
    return _ok(f"Version {row['version']} of {row['versions']}.", None, **row)


async def _safe(s: Session, path: str, project, **kw) -> Any:
    try:
        return await s.api("GET", path, project, **kw)
    except BackendError as exc:
        return {"_error": exc.code}


async def adlc_progress(s: Session, tool: Tool, args: dict[str, Any]) -> dict[str, Any]:
    agent_id = _require_agent_id(args)
    p = await s.agent_project(agent_id)
    links = s.settings.console_url
    q = {"agent_id": agent_id}
    fishbone = s.store.get_fishbone(s.caller.scope_key, agent_id)
    release = await _safe(s, f"/api/agents/{agent_id}/release", p)
    golden = await _safe(s, "/api/golden-sets", p, params=q)
    runs = await _safe(s, "/api/eval/runs", p, params=q)
    tasks = await _safe(s, "/api/annotation-tasks", p, params=q)
    watch = await _safe(s, f"/api/agents/{agent_id}/watch", p)
    gate = await _safe(s, f"/api/agents/{agent_id}/release/gate", p)

    def items(body: Any, *keys: str) -> list:
        if isinstance(body, list):
            return body
        for k in keys:
            if isinstance((body or {}).get(k), list):
                return body[k]
        return []

    verdict = ((gate or {}).get("report") or {}).get("verdict")
    # The release view always responds; a criteria set counts once published and signed.
    cset = (release or {}).get("criteria_set") if isinstance(release, dict) else None
    # The watch view always responds too; only an enabled watch config counts.
    wcfg = (watch or {}).get("config") if isinstance(watch, dict) else None
    records = items(release, "records")
    stages = [
        ("1. Diagnosis", fishbone is not None, "save_fishbone"),
        (
            "2. Criteria",
            bool(cset) and cset.get("status") == "published" and bool(cset.get("signed_by")),
            "manage_criteria, then have an approver sign in the console",
        ),
        (
            "2. Golden set",
            bool(items(golden, "items", "golden_sets", "datasets")),
            "manage_golden_set",
        ),
        (
            "3. Candidate",
            bool((release or {}).get("pending")) or bool(records),
            "update_agent (launchpad-platform) to deploy a new candidate",
        ),
        (
            "4. Evaluation",
            any(
                r.get("status") == "completed"
                for r in items(runs, "runs", "items")
                if isinstance(r, dict)
            ),
            "run_evaluation",
        ),
        (
            "5. Calibration",
            bool(items(tasks, "tasks", "items")),
            "manage_calibration (required for judge criteria)",
        ),
        ("6. Release gate", verdict == "PASS", "run_release_gate"),
        (
            "7. Release",
            any(isinstance(r, dict) and r.get("decision") == "released" for r in records),
            "after gate PASS, have a release signer approve in the console",
        ),
        ("8. Watch", bool(wcfg) and bool(wcfg.get("enabled")), "manage_watch"),
    ]
    rows = [{"stage": n, "done": d, "how": h} for n, d, h in stages]
    todo = next((r for r in rows if not r["done"]), None)
    return _ok(
        f"Completed {sum(r['done'] for r in rows)}/{len(rows)} stages."
        + (f" Gate verdict: {verdict}." if verdict else ""),
        f"Next step: {todo['stage']} -> {todo['how']}" if todo else "All stages complete.",
        project_id=p.id,
        stages=rows,
        release_mode=(release or {}).get("release_mode"),
        console=f"{links}/v3/gate?agent={agent_id}",
        note=(
            "Sign-offs and verdicts in stages 2, 5, and 7 are completed by humans in the "
            "console; status is derived from current platform data for reference."
        ),
    )


async def release_gate(s: Session, tool: Tool, args: dict[str, Any]) -> dict[str, Any]:
    o = engine.pick_op(tool, args)
    project = await engine.resolve_project(s, tool, args)
    out = await engine.run_op(s, tool, o, args, project)
    if o.name != "gate":
        return out
    report = (out.get("data") or {}).get("report") or {}
    verdict = report.get("verdict")
    if verdict == "PASS":
        url = f"{s.settings.console_url}/v3/gate?agent={args['agent_id']}"
        out["console_links"].insert(0, {"label": "Release sign-off", "url": url})
        out["summary"] = "Release gate PASSED; candidate is ready for human sign-off."
        out["next_step"] = (
            "Send the sign-off link to someone with release.sign permission; "
            "the requester cannot sign off on their own release."
        )
    elif verdict:
        out["summary"] = f"Release gate did not pass ({verdict}); release is blocked."
        out["next_step"] = (
            "Inspect failing criteria in data.report.criteria, improve the agent, "
            "and deploy a new candidate."
        )
    else:
        out["summary"] = "Release gate evaluation is still in progress."
        out["next_step"] = "Check again in a few minutes."
    return out


HANDLERS = {
    "whoami": whoami,
    "list_projects": list_projects,
    "list_agents": list_agents,
    "save_fishbone": save_fishbone,
    "get_fishbone": get_fishbone,
    "adlc_progress": adlc_progress,
    "release_gate": release_gate,
}
