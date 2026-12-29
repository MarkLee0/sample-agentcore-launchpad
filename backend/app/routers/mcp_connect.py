"""How to reach this console's companion MCP server (``GET /api/mcp/connect``).

Read-only, hub-global, every signed-in account's: the Configure → MCP access page
shows the MCP entry URLs, the personal-access-token page and whether the caller may
sign in through MCP at all (administrators and stewards may not:
``services/mcp_assertion.py``). An administrator also sees whether the backend side is
configured (key ids, allow-listed return URLs, SSO providers), never a key itself.

Nothing here is configurable from the console on purpose: the signing key and the
return-URL allow list are set by ``mcp-server/deploy/assertion-setup.sh`` on the host,
so a console session can never widen who the backend trusts.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from fastapi import APIRouter, Request

from app.core.config import Settings, get_settings
from app.routers.auth import require_identity
from app.services import mcp_assertion, mcp_authorize
from app.services import users as users_service

router = APIRouter(tags=["mcp"])

CALLBACK_PATH = "/mcp/oauth/callback"
ENTRIES = (
    ("platform", "/mcp/platform"),
    ("adlc", "/mcp/adlc"),
    ("all", "/mcp"),
)


def mcp_base_url(settings: Settings) -> str | None:
    """The MCP server's public origin, read from the sign-in return URL the backend
    allow-lists (``<origin>/mcp/oauth/callback``); None when none is configured."""
    for uri in settings.mcp_authorize_redirect_uris:
        if not uri.endswith(CALLBACK_PATH):
            continue
        base = uri[: -len(CALLBACK_PATH)]
        parts = urlsplit(base)
        if parts.scheme in ("http", "https") and parts.netloc and not parts.path:
            return base
    return None


@router.get("/api/mcp/connect")
def mcp_connect(request: Request) -> dict[str, Any]:
    identity = require_identity(request)
    settings = get_settings()
    base = mcp_base_url(settings)
    enabled = mcp_authorize.enabled(settings) and base is not None
    privileged = identity.role in users_service.PLATFORM_ROLES or identity.user_id is None
    body: dict[str, Any] = {
        "enabled": enabled,
        "base_url": base if enabled else None,
        "entries": [
            {"name": name, "url": f"{base}{path}"} for name, path in ENTRIES
        ] if enabled else [],
        "tokens_url": f"{base}/mcp/tokens" if enabled else None,
        "metadata_url": f"{base}/.well-known/oauth-authorization-server" if enabled else None,
        "sso_accounts": bool(settings.mcp_assertion_idps),
        # whether THIS account can sign in through MCP (the hand-off refuses the others)
        "you": {"username": identity.username, "can_sign_in": not privileged},
    }
    if identity.is_admin:
        body["setup"] = {
            "assertion_key_ids": sorted(settings.mcp_assertion_keys),
            "assertion_enabled": mcp_assertion.enabled(settings),
            "redirect_uris": list(settings.mcp_authorize_redirect_uris),
            "sso_providers": list(settings.mcp_assertion_idps),
        }
    return body
