"""Declarative tool catalog for both MCP entries (launchpad-platform and launchpad-adlc).

A tool is a task-shaped group of backend operations. Everything a call needs -- which
project it runs in, which console permission the end user must hold, and which console
links to return -- is derived from these declarations plus two generated snapshots
(``data/route_policy.json`` and ``data/route_classes.json``). The engine contains no
per-tool branching except for the few ``handler`` tools that orchestrate multiple calls.

Adding a tool means adding a ``Tool(...)`` entry here. ``tests/test_contract.py`` then
verifies every op against the backend's route policy and the in-repo route classification
table (no console-only, excluded, or administrator routes; actions within the allowed set).

Project modes:
  none      no project (MCP-owned data or hub-level reads)
  explicit  caller passes project_id (validated against the caller's projects at call time)
  agent     caller passes agent_id; the MCP server resolves the agent's project
  job       caller passes job_id; the MCP server resolves the job's project
"""

from dataclasses import dataclass

PLATFORM, ADLC = "platform", "adlc"
BOTH = (PLATFORM, ADLC)


@dataclass(frozen=True)
class Op:
    name: str
    method: str
    path: str
    desc: str
    confirm: bool = False  # write operation the user must explicitly confirm (confirm=true)
    actions: tuple[str, ...] | None = None  # for /action routes: allowed body.action values
    upload: str | None = None  # multipart field name; file arrives as base64 in args


@dataclass(frozen=True)
class Link:
    label: str
    route: str  # console route; {agent_id}/{project_id}/... filled from call args


@dataclass(frozen=True)
class Tool:
    name: str
    desc: str
    entries: tuple[str, ...]
    project: str
    ops: tuple[Op, ...] = ()
    links: tuple[Link, ...] = ()
    handler: str | None = None  # special orchestration in handlers.py
    # Handler runs every op itself (summary view): caller does not choose an operation
    internal_ops: bool = False
    note: str = ""


def op(name, method, path, desc, **kw) -> Op:
    return Op(name, method, path, desc, **kw)


AGENT = "/api/agents/{agent_id}"
DETAIL = Link("Agent detail", "/v2/agents?view=detail&id={agent_id}")

TOOLS: tuple[Tool, ...] = (
    # ── common ───────────────────────────────────────────────────────────────
    Tool(
        "whoami",
        "Show the current caller identity, tenant/department scope, mapped Launchpad account, and allowed capabilities.",
        BOTH,
        "none",
        handler="whoami",
    ),
    Tool(
        "list_projects",
        "List Launchpad projects available to the current user (and default project). Use these IDs for project_id.",
        BOTH,
        "none",
        handler="list_projects",
    ),

    # ── platform: agents ─────────────────────────────────────────────────────
    Tool(
        "list_agents",
        "List agents; omit project_id to list across all available projects (each row includes project_id).",
        (PLATFORM,),
        "explicit",
        (op("list", "GET", "/api/agents", "List agents"),),
        handler="list_agents",
    ),
    Tool(
        "get_agent",
        "Inspect an agent's full state: spec, versions, story, network, identity, storage, MCP, invoke access, telemetry, prompt drift, and conversions.",
        (PLATFORM,),
        "agent",
        (
            op("detail", "GET", AGENT, "Agent detail (including spec)"),
            op("versions", "GET", f"{AGENT}/versions", "Versions and endpoints"),
            op("story", "GET", f"{AGENT}/story", "Lifecycle story and next steps"),
            op("network", "GET", f"{AGENT}/network", "Network configuration"),
            op("identity", "GET", f"{AGENT}/identity", "Identity configuration"),
            op("mcp", "GET", f"{AGENT}/mcp", "MCP server info"),
            op("invoke_access", "GET", f"{AGENT}/invoke-access", "Invoke access details"),
            op("telemetry", "GET", f"{AGENT}/telemetry", "Telemetry settings"),
            op("prompt_drift", "GET", f"{AGENT}/prompt-drift", "Check for AWS console prompt drift"),
            op("conversions", "GET", f"{AGENT}/conversions", "Conversion history"),
            op("storage", "GET", "/api/storage-mounts/agents/{agent_id}", "Storage mounts"),
            op("isolation", "GET", "/api/projects/{project_id}/isolation/agents/{agent_id}", "Project isolation status"),
            op("registry_record", "GET", "/api/registry/records/{record_id}", "Registry record"),
            op("gateway_policies", "GET", "/api/governance/gateways/{gateway_id}/policies", "Gateway Cedar policies"),
        ),
        (DETAIL,),
        note="Deleting an agent and editing inbound auth are console-only",
    ),
    Tool(
        "get_agent_source",
        "Inspect an agent's generated or uploaded source tree and file contents.",
        (PLATFORM,),
        "agent",
        (op("source", "GET", f"{AGENT}/source", "Source tree or file content (query.path)"),),
    ),
    Tool(
        "list_create_options",
        "List templates, models, knowledge bases, attachable tools, memories, credentials, network profiles, storage, sandbox, and gateways available before creating an agent.",
        (PLATFORM,),
        "explicit",
        (
            op("templates", "GET", "/api/agent-templates", "Built-in agent templates"),
            op("shared_templates", "GET", "/api/marketplace/templates", "Shared templates"),
            op("models", "GET", "/api/model-catalog", "Available models"),
            op("knowledge_bases", "GET", "/api/knowledge-bases", "Attachable knowledge bases"),
            op("tools", "GET", "/api/registry/attachables", "Attachable registry tools"),
            op("memories", "GET", "/api/memory/resources", "Memory resources"),
            op("connections", "GET", "/api/identity/connections", "Outbound connections"),
            op("oidc_sources", "GET", "/api/identity/connections/oidc-sources", "OIDC sources"),
            op("network_profiles", "GET", "/api/network-profiles", "Network profiles"),
            op("network_profile", "GET", "/api/network-profiles/{profile_id}", "Network profile detail"),
            op("storage", "GET", "/api/storage-mounts", "Storage mounts"),
            op("sandbox", "GET", "/api/custom-tools/sandbox", "Custom tool sandbox settings"),
            op("gateways", "GET", "/api/governance/gateways", "Gateways"),
        ),
    ),
    Tool(
        "precheck_agent_inputs",
        "Validate storage mounts, custom tool code, and skill sources before creating an agent.",
        (PLATFORM,),
        "explicit",
        (
            op("storage", "POST", "/api/storage-mounts/preflight", "Storage mount preflight"),
            op("custom_tool", "POST", "/api/custom-tools/check", "Custom tool static check"),
            op("skill", "POST", "/api/registry/skills/inspect", "Inspect skill source"),
        ),
        (Link("Approve custom tools", "/v2/agents?view=new"),),
    ),
    Tool(
        "create_agent",
        "Create and deploy an agent, returning job_id. Upload BYOC archives first with operation=upload (file_base64 + file_name).",
        (PLATFORM,),
        "explicit",
        (
            op("upload", "POST", "/api/agents/uploads", "Upload BYOC code archive", upload="file"),
            op("upload_status", "GET", "/api/agents/uploads/{upload_id}", "Check upload status"),
            op("import_skill", "POST", "/api/agent-skills/import", "Import agent skill"),
            op("create", "POST", "/api/agents", "Create agent (body is AgentSpec)", confirm=True),
        ),
    ),
    Tool(
        "create_agent_from_template",
        "Create an agent from a shared marketplace template.",
        (PLATFORM,),
        "explicit",
        (op("use", "POST", "/api/marketplace/templates/{template_id}/use", "Create from template", confirm=True),),
    ),
    Tool(
        "update_agent",
        "Redeploy an agent (body is the full AgentSpec) or adopt prompt edits from the AWS console. Gated agents deploy to candidate only; release via launchpad-adlc.",
        (PLATFORM,),
        "agent",
        (
            op("redeploy", "POST", f"{AGENT}/redeploy", "Redeploy agent", confirm=True),
            op("adopt_prompt", "POST", f"{AGENT}/prompt-drift/adopt", "Adopt AWS console prompt", confirm=True),
        ),
    ),
    Tool(
        "import_existing_agent",
        "Discover and import an existing AgentCore Runtime/Harness, or convert an imported agent to code.",
        (PLATFORM,),
        "explicit",
        (
            op("discover", "GET", "/api/agents/discovery", "Discover runtimes and harnesses"),
            op("import", "POST", "/api/agents/discovery/import", "Import discovered agent", confirm=True),
            op("convert", "POST", f"{AGENT}/convert", "Convert to code agent", confirm=True),
        ),
    ),
    Tool(
        "get_job_status",
        "Check deployment job progress and event log.",
        (PLATFORM, ADLC),
        "job",
        (op("job", "GET", "/api/jobs/{job_id}", "Job status and events"),),
    ),
    Tool(
        "compare_agent_versions",
        "List agent version snapshots, inspect a snapshot, or diff two snapshots.",
        (PLATFORM,),
        "agent",
        (
            op("list", "GET", f"{AGENT}/snapshots", "List snapshots"),
            op("diff", "GET", f"{AGENT}/snapshots/diff", "Diff snapshots (query.a / query.b)"),
            op("get", "GET", f"{AGENT}/snapshots/{{seq}}", "Get single snapshot"),
        ),
        (Link("Rollback snapshot", "/v2/agents?view=detail&id={agent_id}"),),
    ),
    Tool(
        "get_agent_logs",
        "Fetch runtime logs for an agent.",
        (PLATFORM,),
        "agent",
        (op("logs", "GET", f"{AGENT}/runtime-logs", "Runtime logs"),),
    ),
    Tool(
        "check_mcp_server_health",
        "Run a health check against an MCP server agent.",
        (PLATFORM,),
        "agent",
        (op("health", "POST", "/api/mcp-servers/{agent_id}/health", "MCP server health check"),),
        (DETAIL,),
    ),
    Tool(
        "chat_with_agent",
        "Talk to an agent. Prefer non-streaming invoke; pass session_id in body to continue a conversation.",
        (PLATFORM,),
        "agent",
        (
            op("invoke", "POST", f"{AGENT}/invoke", "Single-turn invoke (recommended)"),
            op("chat", "POST", "/api/chat/{agent_id}", "Streaming chat (returns event text)"),
            op("turn_events", "GET", "/api/chat/{agent_id}/turns/{turn_id}/events", "Events for a turn"),
        ),
    ),
    Tool(
        "stop_chat",
        "Stop an in-progress generation turn or terminate a chat session.",
        (PLATFORM,),
        "agent",
        (
            op("stop_turn", "POST", "/api/chat/{agent_id}/turns/{turn_id}/stop", "Stop current turn"),
            op("stop_session", "POST", "/api/chat/{agent_id}/sessions/{session_id}/stop", "Stop session"),
        ),
    ),
    Tool(
        "get_chat_history",
        "Read chat sessions, message history, session memory, traces, and suggested questions.",
        (PLATFORM,),
        "agent",
        (
            op("sessions", "GET", "/api/chat/{agent_id}/sessions", "List chat sessions"),
            op("history", "GET", "/api/chat/{agent_id}/history", "Chat message history"),
            op("memory", "GET", "/api/chat/{agent_id}/memory", "Session memory"),
            op("trace", "GET", "/api/traces/{session_id}", "Session trace"),
            op("suggested_questions", "GET", f"{AGENT}/suggested-questions", "Suggested questions (invokes model)"),
        ),
    ),
    Tool(
        "rate_answer",
        "Submit thumbs-up or thumbs-down feedback on an agent response.",
        (PLATFORM,),
        "agent",
        (op("feedback", "POST", "/api/chat/{agent_id}/feedback", "Submit answer feedback"),),
    ),
    Tool(
        "check_my_authorizations",
        "List and check outbound OAuth authorization grants and their status.",
        (PLATFORM,),
        "explicit",
        (
            op("grants", "GET", "/api/identity/grants", "List authorization grants"),
            op("status", "GET", "/api/identity/grants/{connection}/status", "Check grant status"),
        ),
        (Link("Revoke authorization", "/v3/connections"),),
    ),
    Tool(
        "get_agent_access",
        "Read API keys, key usage, and share links for an agent (read-only).",
        (PLATFORM,),
        "agent",
        (
            op("api_keys", "GET", "/api/apikeys", "List API keys"),
            op("key_usage", "GET", "/api/apikeys/{key_id}/usage", "API key usage"),
            op("share_links", "GET", f"{AGENT}/share-links", "List share links"),
        ),
        (DETAIL,),
        note="Creating or toggling API keys, share links, and channel links is console-only",
    ),

    # ── platform: knowledge bases, registry, identity, memory ────────────────
    Tool(
        "list_knowledge_bases",
        "List knowledge bases, inspect details and documents, or resolve a source link.",
        (PLATFORM,),
        "explicit",
        (
            op("list", "GET", "/api/knowledge-bases", "List knowledge bases"),
            op("get", "GET", "/api/knowledge-bases/{kb_id}", "Knowledge base detail"),
            op("documents", "GET", "/api/knowledge-bases/{kb_id}/data-sources/{ds_id}/documents", "List data-source documents"),
            op("source", "GET", "/api/knowledge-bases/source", "Resolve document source link"),
        ),
        (Link("Delete knowledge base or data source", "/v2/knowledge-bases"),),
    ),
    Tool(
        "create_knowledge_base",
        "Create a knowledge base, update its metadata, or attach a data source.",
        (PLATFORM,),
        "explicit",
        (
            op("create", "POST", "/api/knowledge-bases", "Create knowledge base", confirm=True),
            op("update", "PATCH", "/api/knowledge-bases/{kb_id}", "Update knowledge base"),
            op("add_data_source", "POST", "/api/knowledge-bases/{kb_id}/data-sources", "Add data source"),
        ),
    ),
    Tool(
        "upload_kb_files",
        "Upload a file to a knowledge base (file_base64 + file_name, subject to size limit), then run sync_knowledge_base to ingest.",
        (PLATFORM,),
        "explicit",
        (op("upload", "POST", "/api/knowledge-bases/{kb_id}/files", "Upload file to knowledge base", upload="files"),),
    ),
    Tool(
        "sync_knowledge_base",
        "Trigger knowledge base ingestion sync (billable).",
        (PLATFORM,),
        "explicit",
        (op("sync", "POST", "/api/knowledge-bases/{kb_id}/data-sources/{ds_id}/sync", "Sync data source", confirm=True),),
    ),
    Tool(
        "search_knowledge_base",
        "Run a retrieval test query against a knowledge base (billable).",
        (PLATFORM,),
        "explicit",
        (op("query", "POST", "/api/knowledge-bases/{kb_id}/query", "Query knowledge base"),),
    ),
    Tool(
        "search_registry",
        "List, search, and inspect registry records and live Agent Cards.",
        (PLATFORM,),
        "explicit",
        (
            op("list", "GET", "/api/registry/records", "List registry records"),
            op("search", "GET", "/api/registry/records/search", "Search registry records"),
            op("discoverable", "GET", "/api/registry/records/discoverable", "List discoverable records"),
            op("get", "GET", "/api/registry/records/{record_id}", "Registry record detail"),
            op("live_card", "GET", "/api/registry/records/{record_id}/live-agent-card", "Fetch live Agent Card"),
        ),
    ),
    Tool(
        "register_registry_record",
        "Create or edit a registry record and submit it for review (approval is console-only).",
        (PLATFORM,),
        "explicit",
        (
            op("create", "POST", "/api/registry/records", "Create registry record", confirm=True),
            op("update", "PUT", "/api/registry/records/{record_id}", "Update registry record"),
            op("submit", "POST", "/api/registry/records/{record_id}/action", "Submit for approval (action=submit)", actions=("submit",)),
        ),
        (Link("Approve / publish / disable", "/v3/registry"),),
    ),
    Tool(
        "import_skill",
        "Inspect skill source capabilities, parse a skill, import it into the registry, or reimport an existing record.",
        (PLATFORM,),
        "explicit",
        (
            op("capabilities", "GET", "/api/registry/skills/capabilities", "Supported skill sources"),
            op("inspect", "POST", "/api/registry/skills/inspect", "Inspect skill source"),
            op("import", "POST", "/api/registry/skills/import", "Import skill", confirm=True),
            op("reimport", "POST", "/api/registry/records/{record_id}/reimport", "Reimport skill", confirm=True),
        ),
    ),
    Tool(
        "try_a2a_agent",
        "Send a test prompt to the A2A demo agent (billable).",
        (PLATFORM,),
        "explicit",
        (op("ask", "POST", "/api/registry/a2a-demo", "Prompt A2A demo agent"),),
    ),
    Tool(
        "list_connections",
        "List outbound connections, templates, details, and gateway targets (read-only, no secrets).",
        (PLATFORM,),
        "explicit",
        (
            op("list", "GET", "/api/identity/connections", "List outbound connections"),
            op("templates", "GET", "/api/identity/connections/templates", "Connection templates"),
            op("get", "GET", "/api/identity/connections/{kind}/{name}", "Connection detail"),
            op("gateway_targets", "GET", "/api/identity/gateway-targets", "Gateway targets"),
        ),
        (Link("Create or delete credentials", "/v3/identity"),),
    ),
    Tool(
        "browse_memory",
        "Inspect memory overview, actors, sessions, short-term events, namespaces, long-term records, and semantic search.",
        (PLATFORM,),
        "explicit",
        (
            op("overview", "GET", "/api/memory/overview", "Memory overview"),
            op("actors", "GET", "/api/memory/actors", "List actors"),
            op("sessions", "GET", "/api/memory/sessions", "List memory sessions"),
            op("events", "GET", "/api/memory/events", "Short-term memory events"),
            op("namespaces", "GET", "/api/memory/namespaces", "Memory namespaces"),
            op("records", "GET", "/api/memory/records", "Long-term memory records"),
            op("search", "POST", "/api/memory/records/search", "Semantic search over memory records"),
        ),
    ),
    Tool(
        "manage_memory_resource",
        "List, inspect, create, and update managed memory resources.",
        (PLATFORM,),
        "explicit",
        (
            op("list", "GET", "/api/memory/resources", "List memory resources"),
            op("get", "GET", "/api/memory/resources/{memory_id}", "Memory resource detail"),
            op("create", "POST", "/api/memory/resources", "Create memory resource (billable)", confirm=True),
            op("update", "PUT", "/api/memory/resources/{memory_id}", "Update memory resource"),
        ),
        (Link("Delete or adopt memory", "/v2/memory"),),
    ),

    # ── platform: observability ──────────────────────────────────────────────
    Tool(
        "get_dashboard",
        "Read overview summary, observability dashboard, governance health, alerts, and announcements.",
        (PLATFORM,),
        "explicit",
        (
            op("overview", "GET", "/api/overview", "Workspace overview"),
            op("dashboard", "GET", "/api/observability/dashboard", "Observability dashboard"),
            op("governance_health", "GET", "/api/governance/health", "Governance health"),
            op("alerts", "GET", "/api/alerts", "Active alerts"),
            op("announcements", "GET", "/api/announcements", "Platform announcements"),
        ),
        (Link("Alert rules", "/v3/costs"),),
    ),
    Tool(
        "search_traces",
        "Search traces, sessions, and session transcripts.",
        (PLATFORM,),
        "explicit",
        (
            op("traces", "GET", "/api/observability/traces", "List traces"),
            op("trace", "GET", "/api/observability/traces/{trace_id}", "Trace detail"),
            op("sessions", "GET", "/api/observability/sessions", "List observed sessions"),
            op("session", "GET", "/api/observability/sessions/{session_id}", "Session detail"),
            op("transcript", "GET", "/api/observability/sessions/{session_id}/transcript", "Session transcript"),
        ),
    ),
    Tool(
        "get_budget",
        "Read personal budget status and project quotas.",
        (PLATFORM,),
        "explicit",
        (
            op("mine", "GET", "/api/budgets/me", "My budget status"),
            op("quotas", "GET", "/api/projects/{project_id}/quotas", "Project quotas"),
        ),
        (Link("Edit budgets", "/v3/costs"),),
    ),
    Tool(
        "review_user_issues",
        "Inspect intent clusters, negative feedback, and the issue inbox (run sync first to refresh).",
        (PLATFORM,),
        "explicit",
        (
            op("intents", "GET", "/api/intents", "Intent clusters"),
            op("feedback", "GET", "/api/feedback", "Negative feedback"),
            op("sync", "POST", "/api/issues/sync", "Sync issue inbox"),
            op("issues", "GET", "/api/issues", "List issues"),
            op("issue", "GET", "/api/issues/{issue_id}", "Issue detail"),
        ),
    ),
    Tool(
        "update_issue",
        "Create an issue, resolve it, reopen it, or record a fix action.",
        (PLATFORM,),
        "explicit",
        (
            op("create", "POST", "/api/issues", "Create issue"),
            op("resolve", "POST", "/api/issues/{issue_id}/resolve", "Resolve issue"),
            op("reopen", "POST", "/api/issues/{issue_id}/reopen", "Reopen issue"),
            op("fix", "POST", "/api/issues/{issue_id}/fixes", "Record fix action"),
        ),
    ),
    Tool(
        "manage_reviewer_links",
        "List or create external reviewer links (unauthenticated external access; confirm with user first).",
        (PLATFORM,),
        "agent",
        (
            op("list", "GET", f"{AGENT}/review-links", "List reviewer links"),
            op("create", "POST", f"{AGENT}/review-links", "Create reviewer link", confirm=True),
        ),
        (Link("Revoke reviewer link", "/v3/issues"),),
    ),

    # ── adlc: Agent-DLC stages 1-8 ───────────────────────────────────────────
    Tool(
        "save_fishbone",
        "Stage 1: Save a versioned fishbone diagnosis (cognition/quality/responsibility/cost/performance/other barriers) for an agent.",
        (ADLC,),
        "agent",
        handler="save_fishbone",
    ),
    Tool(
        "get_fishbone",
        "Stage 1: Read the fishbone diagnosis for an agent (latest version, or a specific version).",
        (ADLC,),
        "agent",
        handler="get_fishbone",
    ),
    Tool(
        "get_adlc_progress",
        "Summarize an agent's completion across Agent-DLC stages 1-8, including the next recommended step.",
        (ADLC,),
        "agent",
        (
            op("release", "GET", f"{AGENT}/release", "Release status"),
            op("gate", "GET", f"{AGENT}/release/gate", "Release gate report"),
            op("golden_sets", "GET", "/api/golden-sets", "Golden sets"),
            op("eval_runs", "GET", "/api/eval/runs", "Evaluation runs"),
            op("annotation_tasks", "GET", "/api/annotation-tasks", "Annotation tasks"),
            op("watch", "GET", f"{AGENT}/watch", "Continuous watch config"),
        ),
        handler="adlc_progress",
        internal_ops=True,
    ),
    Tool(
        "manage_criteria",
        "Stage 2: Manage criteria sets (list, create/edit/delete drafts, version, diff, publish, adopt template). Publishing does not sign; human sign-off is console-only.",
        (ADLC,),
        "agent",
        (
            op("list", "GET", "/api/criteria-sets", "List criteria sets"),
            op("create", "POST", "/api/criteria-sets", "Create criteria draft"),
            op("get", "GET", "/api/criteria-sets/{lineage_id}", "Criteria set detail"),
            op("update", "PUT", "/api/criteria-sets/{lineage_id}", "Update criteria draft"),
            op("delete", "DELETE", "/api/criteria-sets/{lineage_id}", "Delete criteria draft", confirm=True),
            op("diff", "GET", "/api/criteria-sets/{lineage_id}/diff", "Diff criteria versions"),
            op("new_version", "POST", "/api/criteria-sets/{lineage_id}/versions", "Start new version"),
            op("publish", "POST", "/api/criteria-sets/{lineage_id}/publish", "Publish criteria (awaiting sign-off)"),
            op("adopt_template", "POST", "/api/criteria-sets/{lineage_id}/adopt-template", "Adopt criteria template"),
        ),
        (Link("Criteria sign-off", "/v3/standards?view=criteria&agent={agent_id}&lineage={lineage_id}"),),
    ),
    Tool(
        "manage_golden_set",
        "Stage 2: Manage golden sets (list, create, inspect, add items, retire items, move splits). Freezing/seeding and deletion are console-only.",
        (ADLC,),
        "agent",
        (
            op("list", "GET", "/api/golden-sets", "List golden sets"),
            op("create", "POST", "/api/golden-sets", "Create golden set"),
            op("get", "GET", "/api/golden-sets/{dataset_id}", "Golden set detail"),
            op("add_items", "POST", "/api/golden-sets/{dataset_id}/items", "Add items"),
            op("retire", "POST", "/api/golden-sets/{dataset_id}/retire", "Retire items (changes gate denominator)", confirm=True),
            op("move", "POST", "/api/golden-sets/{dataset_id}/move", "Move item split", confirm=True),
        ),
        (Link("Seed / freeze / delete golden set", "/v3/standards?view=golden&golden={dataset_id}"),),
    ),
    Tool(
        "get_optimization_suggestions",
        "Stage 3: Inspect inputs, generate, list, and edit optimization recommendations from an evaluation run.",
        (ADLC,),
        "agent",
        (
            op("inputs", "GET", "/api/eval/runs/{run_id}/recommendation-inputs", "Recommendation inputs"),
            op("list", "GET", "/api/eval/runs/{run_id}/recommendations", "List recommendations"),
            op("create", "POST", "/api/eval/runs/{run_id}/recommendations", "Generate recommendations (billable)"),
            op("edit", "PUT", "/api/eval/runs/{run_id}/recommendations/{rec_id}/edit", "Edit recommendation"),
        ),
    ),
    Tool(
        "accept_suggestion",
        "Stage 3: Accept an optimization recommendation and deploy it as a candidate version (requires confirmation).",
        (ADLC,),
        "agent",
        (op("accept", "POST", "/api/eval/runs/{run_id}/recommendations/{rec_id}/accept", "Accept and deploy candidate", confirm=True),),
    ),
    Tool(
        "run_experiment",
        "Stage 3: Create optimization experiments and advance non-decision stages (promote and verdict are console-only).",
        (ADLC,),
        "agent",
        (
            op("list", "GET", "/api/experiments", "List experiments"),
            op("readiness", "GET", "/api/experiments/readiness", "Check experiment readiness"),
            op("providers", "GET", "/api/experiments/providers", "List optimization providers"),
            op("get", "GET", "/api/experiments/{exp_id}", "Experiment detail"),
            op("create", "POST", "/api/experiments", "Create experiment"),
            op("action", "POST", "/api/experiments/{exp_id}/action", "Advance experiment stage", actions=("abtest", "cleanup", "gateway", "recommend", "traffic")),
        ),
        (Link("Experiment verdict / promote", "/v3/experiments?view=detail&id={exp_id}"),),
    ),
    Tool(
        "estimate_eval_cost",
        "Stage 4: Estimate evaluation run cost. After user approval, pass confirm_cost=true in the run request.",
        (ADLC,),
        "agent",
        (op("estimate", "POST", "/api/eval/runs/estimate", "Estimate evaluation cost"),),
    ),
    Tool(
        "run_evaluation",
        "Stage 4: Create, rerun, stop, recheck, or delete an evaluation run.",
        (ADLC,),
        "agent",
        (
            op("create", "POST", "/api/eval/runs", "Create evaluation run (billable)"),
            op("rerun", "POST", "/api/eval/runs/{run_id}/rerun", "Rerun evaluation (billable)"),
            op("stop", "POST", "/api/eval/runs/{run_id}/stop", "Stop evaluation run"),
            op("recheck", "POST", "/api/eval/runs/{run_id}/recheck", "Recheck evaluation results"),
            op("delete", "DELETE", "/api/eval/runs/{run_id}", "Delete evaluation run", confirm=True),
        ),
    ),
    Tool(
        "get_evaluation_results",
        "Stage 4: Read evaluation runs, per-session results, per-criterion results, scorecards, comparisons, costs, and version ladder.",
        (ADLC,),
        "agent",
        (
            op("runs", "GET", "/api/eval/runs", "List evaluation runs"),
            op("run", "GET", "/api/eval/runs/{run_id}", "Evaluation run detail"),
            op("results", "GET", "/api/eval/runs/{run_id}/results", "Per-session results"),
            op("criteria", "GET", "/api/eval/runs/{run_id}/criteria", "Per-criterion results"),
            op("criteria_snapshot", "POST", "/api/eval/runs/{run_id}/criteria/snapshot", "Snapshot criterion results"),
            op("cost", "GET", "/api/eval/runs/{run_id}/cost", "Run cost"),
            op("compare_pair", "GET", "/api/eval/runs/compare-pair", "Compare two runs"),
            op("compare", "GET", "/api/eval/runs/compare", "Compare multiple runs"),
            op("scorecard", "GET", "/api/eval/scorecard", "Evaluation scorecard"),
            op("run_costs", "GET", "/api/eval/run-costs", "Evaluation cost summary"),
            op("ladder", "GET", f"{AGENT}/ladder", "Agent version ladder"),
        ),
    ),
    Tool(
        "pick_eval_sessions",
        "Stage 4: Discover log services, log groups, streams, sessions, and previews to pick evaluation samples.",
        (ADLC,),
        "agent",
        (
            op("log_streams", "GET", "/api/eval/agents/{agent_id}/log-streams", "Agent log streams"),
            op("log_services", "GET", "/api/eval/log-services", "Log services"),
            op("log_groups", "GET", "/api/eval/log-groups", "Log groups"),
            op("log_sessions", "GET", "/api/eval/log-sessions", "Log sessions"),
            op("previews", "POST", "/api/observability/session-previews", "Session previews"),
        ),
    ),
    Tool(
        "manage_dataset",
        "Stages 4 & 8: List, create, update, delete evaluation datasets, or build one from observed sessions.",
        (ADLC,),
        "explicit",
        (
            op("list", "GET", "/api/eval/datasets", "List datasets"),
            op("create", "POST", "/api/eval/datasets", "Create dataset"),
            op("update", "PUT", "/api/eval/datasets/{dataset_id}", "Update dataset"),
            op("delete", "DELETE", "/api/eval/datasets/{dataset_id}", "Delete dataset", confirm=True),
            op("from_sessions", "POST", "/api/eval/datasets/from-sessions", "Build dataset from sessions"),
        ),
    ),
    Tool(
        "manage_evaluator",
        "Stage 4: List, inspect, create, update, or delete custom evaluators.",
        (ADLC,),
        "explicit",
        (
            op("list", "GET", "/api/eval/evaluators", "List evaluators"),
            op("create", "POST", "/api/eval/evaluators", "Create evaluator"),
            op("get", "GET", "/api/eval/evaluators/{evaluator_id}", "Evaluator detail"),
            op("update", "PUT", "/api/eval/evaluators/{evaluator_id}", "Update evaluator"),
            op("delete", "DELETE", "/api/eval/evaluators/{evaluator_id}", "Delete evaluator", confirm=True),
        ),
    ),
    Tool(
        "manage_calibration",
        "Stage 5: Manage annotation tasks, inspect inter-annotator agreement, candidate runs, and calibration history. Final verdicts are console-only.",
        (ADLC,),
        "agent",
        (
            op("tasks", "GET", "/api/annotation-tasks", "List annotation tasks"),
            op("create_task", "POST", "/api/annotation-tasks", "Create annotation task"),
            op("task", "GET", "/api/annotation-tasks/{task_id}", "Annotation task detail"),
            op("delete_task", "DELETE", "/api/annotation-tasks/{task_id}", "Delete annotation task", confirm=True),
            op("agreement", "GET", "/api/annotation-tasks/{task_id}/agreement", "Inter-annotator agreement"),
            op("candidate_runs", "GET", "/api/calibration/candidate-runs", "Candidate calibration runs"),
            op("run_criteria", "GET", "/api/calibration/run-criteria/{run_id}", "Criteria in a run"),
            op("history", "GET", "/api/calibration/{criterion_key}", "Calibration history"),
        ),
        (Link("Adjudicate / calibration verdict", "/v3/standards?view=calibration&task={task_id}"),),
    ),
    Tool(
        "submit_labels",
        "Stage 5: Submit human annotation labels. Forward only labels explicitly provided by the human user; never synthesize AI labels.",
        (ADLC,),
        "agent",
        (op("labels", "POST", "/api/annotation-tasks/{task_id}/labels", "Submit human labels", confirm=True),),
    ),
    # Generating or revoking an annotation link requires judge.calibrate (a human-decision
    # key never granted via MCP), so only listing is exposed here.
    Tool(
        "manage_annotation_links",
        "Stage 5: List external annotation links. Generating or revoking links requires judge.calibrate in the console.",
        (ADLC,),
        "agent",
        (op("list", "GET", "/api/annotation-tasks/{task_id}/links", "List annotation links"),),
        (Link("Create / revoke annotation links", "/v3/standards?view=calibration&task={task_id}"),),
    ),
    Tool(
        "run_release_gate",
        "Stage 6: Inspect release policy, run gate evaluation, read gate report and scorecard. Returns a sign-off link only when verdict is PASS.",
        (ADLC,),
        "agent",
        (
            op("policy", "GET", "/api/release-policies/{workspace_id}", "Workspace release policy"),
            op("evaluate", "POST", f"{AGENT}/release/evaluate", "Run release gate evaluation (billable)"),
            op("status", "GET", f"{AGENT}/release", "Release status"),
            op("gate", "GET", f"{AGENT}/release/gate", "Release gate report"),
            op("scorecard", "GET", f"{AGENT}/scorecard", "Agent scorecard"),
        ),
        (Link("Migrate to live endpoint", "/v3/standards?view=release&agent={agent_id}"),),
        handler="release_gate",
    ),
    Tool(
        "check_mcp_tool_reviews",
        "Stages 6 & 8: Inspect MCP tool reviews and run drift checks (approval is console-only).",
        (ADLC,),
        "agent",
        (
            op("list", "GET", "/api/mcp-servers/{agent_id}/reviews", "List MCP tool reviews"),
            op("get", "GET", "/api/mcp-servers/{agent_id}/reviews/{review_id}", "Review detail"),
            op("check", "POST", "/api/mcp-servers/{agent_id}/reviews/check", "Check for tool drift"),
        ),
        (DETAIL,),
    ),
    Tool(
        "request_waiver",
        "Stage 7: Request a waiver for a failing criterion (approval is console-only and cannot be self-approved).",
        (ADLC,),
        "agent",
        (op("request", "POST", f"{AGENT}/waivers", "Request waiver", confirm=True),),
        (Link("Approve waiver", "/v3/standards?view=release&agent={agent_id}"),),
    ),
    Tool(
        "prepare_release",
        "Stage 7: Build release bundles, request cross-workspace promotions, track execution, and read release records.",
        (ADLC,),
        "agent",
        (
            op("bundles", "GET", f"{AGENT}/release-bundles", "List release bundles"),
            op("create_bundle", "POST", f"{AGENT}/release-bundles", "Create release bundle"),
            op("workspaces", "GET", "/api/workspaces", "List target workspaces"),
            op("promotions", "GET", "/api/promotions", "List promotions"),
            op("request_promotion", "POST", "/api/promotions", "Request promotion", confirm=True),
            op("promotion", "GET", "/api/promotions/{promotion_id}", "Promotion detail"),
            op("plan", "GET", "/api/promotions/{promotion_id}/plan", "Promotion plan"),
            op("execution", "GET", "/api/promotions/{promotion_id}/execution", "Promotion execution status"),
            op("records", "GET", "/api/release-records", "List release records"),
            op("record", "GET", "/api/release-records/{record_id}", "Release record detail"),
        ),
        (Link("Approve / execute / rollback promotion", "/v3/releases?id={promotion_id}"),),
    ),
    Tool(
        "run_canary",
        "Stage 7: Create a runtime canary and run setup/traffic/cleanup actions (advance, complete, and rollback are console-only).",
        (ADLC,),
        "agent",
        (
            op("list", "GET", "/api/runtime-canaries", "List runtime canaries"),
            op("create", "POST", "/api/runtime-canaries", "Create runtime canary", confirm=True),
            op("get", "GET", "/api/runtime-canaries/{canary_id}", "Runtime canary detail"),
            op("action", "POST", "/api/runtime-canaries/{canary_id}/action", "Run canary stage", actions=("cleanup", "setup", "traffic")),
        ),
        (Link("Advance / complete / rollback canary", "/v3/experiments?mode=canary&canary={canary_id}"),),
    ),
    Tool(
        "manage_watch",
        "Stage 8: Read or update continuous watch configuration, or trigger an immediate watch run.",
        (ADLC,),
        "agent",
        (
            op("get", "GET", f"{AGENT}/watch", "Get watch config"),
            op("update", "PUT", f"{AGENT}/watch", "Update watch config"),
            op("run", "POST", f"{AGENT}/watch/run", "Run watch now (billable)"),
        ),
    ),
    Tool(
        "manage_online_eval",
        "Stage 8: Manage continuous online evaluation configs, pause/resume, results, reports, and cost.",
        (ADLC,),
        "agent",
        (
            op("list", "GET", "/api/eval/online", "List online eval configs"),
            op("create", "POST", "/api/eval/online", "Create online eval config", confirm=True),
            op("get", "GET", "/api/eval/online/{config_id}", "Online eval detail"),
            op("update", "PATCH", "/api/eval/online/{config_id}", "Update online eval config"),
            op("delete", "DELETE", "/api/eval/online/{config_id}", "Delete online eval config", confirm=True),
            op("pause", "POST", "/api/eval/online/{config_id}/pause", "Pause online eval"),
            op("resume", "POST", "/api/eval/online/{config_id}/resume", "Resume online eval (billable)"),
            op("results", "GET", "/api/eval/online/{config_id}/results", "Online eval results"),
            op("reports", "GET", "/api/eval/online/{config_id}/reports", "Online eval report list"),
            op("report", "GET", "/api/eval/online/{config_id}/reports/{batch_id}", "Online eval report detail"),
            op("run_report", "POST", "/api/eval/online/{config_id}/reports", "Generate report now (billable)"),
            op("cost", "GET", "/api/eval/online/{config_id}/cost", "Online eval cost"),
        ),
    ),
    Tool(
        "manage_data_pipeline",
        "Stage 8: Manage feedback data pipelines (CRUD, run, and preview logs).",
        (ADLC,),
        "explicit",
        (
            op("list", "GET", "/api/eval/pipelines", "List data pipelines"),
            op("create", "POST", "/api/eval/pipelines", "Create data pipeline"),
            op("get", "GET", "/api/eval/pipelines/{pipeline_id}", "Data pipeline detail"),
            op("update", "PUT", "/api/eval/pipelines/{pipeline_id}", "Update data pipeline"),
            op("delete", "DELETE", "/api/eval/pipelines/{pipeline_id}", "Delete data pipeline", confirm=True),
            op("run", "POST", "/api/eval/pipelines/{pipeline_id}/run", "Run data pipeline"),
            op("preview_logs", "POST", "/api/eval/pipelines/preview-logs", "Preview pipeline logs"),
        ),
    ),
    Tool(
        "review_admission_queue",
        "Stage 8: Inspect golden-set admission candidates (admit, reject, and deduplicate are console-only).",
        (ADLC,),
        "agent",
        (
            op("list", "GET", "/api/admission", "List admission queue"),
            op("get", "GET", "/api/admission/{candidate_id}", "Admission candidate detail"),
        ),
        (Link("Admit / reject / mark duplicate", "/v3/standards?view=admission&agent={agent_id}"),),
    ),
    Tool(
        "score_session",
        "Stage 8: Score a production session (billable) and inspect online quality overview.",
        (ADLC,),
        "explicit",
        (
            op("evaluate", "POST", "/api/observability/sessions/{session_id}/evaluate", "Score session"),
            op("online_quality", "GET", "/api/overview/online-quality", "Online quality overview"),
        ),
    ),
    Tool(
        "manage_answer_rules",
        "Stage 8: Manage answer rules. Warning: writes modify live responses directly without going through the release gate; confirm every write with the user.",
        (ADLC,),
        "agent",
        (
            op("list", "GET", f"{AGENT}/rules", "List answer rules"),
            op("create", "POST", f"{AGENT}/rules", "Create answer rule", confirm=True),
            op("update", "PATCH", f"{AGENT}/rules/{{rule_id}}", "Update answer rule", confirm=True),
            op("delete", "DELETE", f"{AGENT}/rules/{{rule_id}}", "Delete answer rule", confirm=True),
            op("order", "PUT", f"{AGENT}/rules-order", "Reorder answer rules", confirm=True),
            op("enabled", "PUT", f"{AGENT}/rules-enabled", "Toggle answer rules master switch", confirm=True),
            op("test", "POST", f"{AGENT}/rules/test", "Test answer rule matching"),
        ),
    ),
)

BY_ENTRY: dict[str, dict[str, Tool]] = {
    entry: {t.name: t for t in TOOLS if entry in t.entries} for entry in BOTH
}
# Context path params the engine fills automatically; never requested from the caller.
CONTEXT_PARAMS = {"project_id", "workspace_id"}
