"""Caller authentication (HTTP layer, before any tool runs).

* The bearer token authenticates the *calling platform*; only a known token is served.
* Configurable identity headers (defaults: ``X-User-Id`` / ``X-Tenant-Id`` /
  ``X-User-Email``) name the *end user*, trusted because the token holder vouches for
  them. When tenant mapping is configured (``tenants_file``), the tenant header is
  required and must map to a department; when unconfigured, tenant mapping is optional
  and callers operate within their active projects in ``default_workspace``.
* Whether the user has an active Launchpad account is decided per tool call
  (``directory.py``), so an unknown user still receives a readable onboarding message.
"""

import hashlib
import hmac
import re
from dataclasses import dataclass

from launchpad_mcp.config import Settings, Tenant, TenantMap

_VALUE_RE = re.compile(r"^[A-Za-z0-9._@+\-]{1,128}$")


def _valid_value(value: str) -> bool:
    return bool(_VALUE_RE.match(value)) and value not in (".", "..") and ".." not in value


class AccessDenied(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class Caller:
    token_id: str  # first 8 hex chars of the token's sha256: which caller, never the token
    user_id: str
    tenant_id: str
    email: str
    tenant: Tenant | None
    workspace: str = "default"

    @property
    def scope_key(self) -> str:
        """Partition key for MCP-owned state (fishbones and project location hints)."""
        return self.tenant_id or f"ws:{self.workspace}"

    @property
    def department_id(self) -> str | None:
        return self.tenant.department_id if self.tenant else None

    @property
    def default_project(self) -> str | None:
        return self.tenant.default_project if self.tenant else None


def token_id(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()[:8]


def check_bearer(settings: Settings, authorization: str | None) -> str:
    scheme, _, presented = (authorization or "").partition(" ")
    if scheme.lower() != "bearer" or not presented.strip():
        raise AccessDenied("auth.missing_token", "Authorization: Bearer <token> is required")
    presented = presented.strip()
    matched = None
    for token in settings.tokens:  # constant time against every token
        if hmac.compare_digest(token.encode(), presented.encode()):
            matched = token
    if matched is None:
        raise AccessDenied("auth.bad_token", "The bearer token is not valid")
    return token_id(matched)


def resolve_caller(
    settings: Settings,
    tenants: TenantMap | None,
    tid: str,
    headers: dict[str, str],
) -> Caller:
    user_val = (headers.get(settings.user_header.lower()) or "").strip()
    tenant_val = (headers.get(settings.tenant_header.lower()) or "").strip()
    email = (headers.get(settings.email_header.lower()) or "").strip()

    if not user_val:
        raise AccessDenied("identity.missing", f"{settings.user_header} is required")
    if not _valid_value(user_val):
        raise AccessDenied("identity.invalid", f"{settings.user_header} has an invalid value")

    if email and (
        len(email) > 160
        or "@" not in email
        or any(ord(ch) < 32 or ch.isspace() for ch in email)
    ):
        raise AccessDenied("identity.invalid", f"{settings.email_header} has an invalid value")

    if tenants is not None:
        if not tenant_val:
            raise AccessDenied("identity.missing", f"{settings.tenant_header} is required")
        if not _valid_value(tenant_val):
            raise AccessDenied(
                "identity.invalid", f"{settings.tenant_header} has an invalid value"
            )
        tenant = tenants.get(tenant_val)
        if tenant is None:
            raise AccessDenied("tenant.unknown", "This tenant is not enabled for Launchpad")
        return Caller(tid, user_val, tenant_val, email, tenant, tenant.workspace)

    if tenant_val and not _valid_value(tenant_val):
        raise AccessDenied("identity.invalid", f"{settings.tenant_header} has an invalid value")
    return Caller(tid, user_val, tenant_val, email, None, settings.default_workspace)
