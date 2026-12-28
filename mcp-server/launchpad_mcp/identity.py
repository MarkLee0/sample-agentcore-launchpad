"""Caller authentication (HTTP layer, before any MCP message is read).

Every MCP request, including ``initialize`` and ``tools/list``, carries
``Authorization: Bearer <token>``: an OAuth access token this server issued
(``oauth.py``) or a personal access token (``/mcp/tokens``). Both are opaque; the
server looks up their sha256 in ``store.db``. A token is honoured only while it is
unexpired and unrevoked, only on this server (its audience is the public base URL),
and only on the MCP entry its RFC 8707 resource names (the base URL means every entry).

Whether the person still has an active member account is decided live per tool call by
the console itself (``people.from_backend``).
"""

import time
from dataclasses import dataclass
from typing import Any

from launchpad_mcp.config import Settings
from launchpad_mcp.tokens import ACCESS, PAT, AuthStore

ENTRY_PATHS = ("/mcp/platform", "/mcp/adlc", "/mcp")


class AccessDenied(Exception):
    def __init__(self, code: str, message: str, token_id: str | None = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.token_id = token_id


@dataclass(frozen=True)
class Caller:
    token_id: str  # the token's public row id: which token, never the token
    token_kind: str  # "access" (OAuth) or "pat"
    client_id: str | None
    identity: dict[str, Any]  # the console sign-in exchange result
    workspace: str = "default"

    @property
    def uid(self) -> str:
        return str(self.identity.get("uid") or "")

    @property
    def username(self) -> str:
        return str(self.identity.get("username") or "")

    @property
    def email(self) -> str:
        return str(self.identity.get("email") or "")

    @property
    def scope_key(self) -> str:
        """Partition key for MCP-owned state (fishbones and project location hints)."""
        return f"ws:{self.workspace}"


def resources(settings: Settings) -> set[str]:
    base = settings.public_url
    return {base, *(base + p for p in ENTRY_PATHS)}


def normalize_resource(value: str) -> str:
    return value.strip().rstrip("/")


def authenticate(
    settings: Settings, store: AuthStore, authorization: str | None, path: str
) -> Caller:
    scheme, _, presented = (authorization or "").partition(" ")
    presented = presented.strip()
    if scheme.lower() != "bearer" or not presented:
        raise AccessDenied("auth.missing_token", "Authorization: Bearer <token> is required")
    row = store.lookup(presented)
    if row is None or row.kind not in (ACCESS, PAT):
        raise AccessDenied("auth.bad_token", "The bearer token is not valid")
    if row.revoked_at is not None:
        raise AccessDenied("auth.revoked_token", "The bearer token was revoked", row.id)
    if row.expires_at <= time.time():
        raise AccessDenied("auth.expired_token", "The bearer token has expired", row.id)
    entry = settings.public_url + path.rstrip("/")
    if row.audience != settings.public_url or row.resource not in (settings.public_url, entry):
        raise AccessDenied(
            "auth.wrong_audience", "The bearer token was not issued for this resource", row.id
        )
    return Caller(row.id, row.kind, row.client_id, row.identity, settings.default_workspace)
