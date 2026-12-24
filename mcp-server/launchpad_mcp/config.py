"""Settings from the environment (an EnvironmentFile on the host, mode 0600).

Nothing secret has a default: a missing bearer token (or service-account password when
assertion mode is off) stops the server at startup instead of serving an open endpoint.
The optional tenant map and the user directory are files the server re-reads when they
change, so importing tenants or running a directory sync never needs a restart.
"""

import json
import os
import re
import threading
from dataclasses import dataclass
from pathlib import Path

_HEADER_RE = re.compile(r"^[A-Za-z0-9-]+$")


@dataclass(frozen=True)
class Tenant:
    """A caller-side tenant mapped to one Launchpad department (its projects are the
    tenant's business lines), in one workspace."""

    tenant_id: str
    name: str
    department_id: str
    workspace: str = "default"
    default_project: str | None = None


@dataclass(frozen=True)
class Settings:
    tokens: tuple[str, ...]
    backend_url: str
    service_user: str
    service_password: str
    console_url: str
    tenants_file: Path | None
    directory_file: Path
    # Console SSO provider whose subject matches the user header; "" = any SSO provider
    idp_id: str
    audit_file: Path
    store_file: Path
    host: str
    port: int
    allowed_hosts: tuple[str, ...]
    max_upload_bytes: int
    # User assertions (assertion.py): when set, every backend call is made as the
    # end user and the legacy service account is not used
    assertion_key_file: Path | None = None
    assertion_kid: str = ""
    # Configurable identity header names passed by the calling gateway
    user_header: str = "X-User-Id"
    tenant_header: str = "X-Tenant-Id"
    email_header: str = "X-User-Email"
    # Workspace used when optional tenant mapping (tenants_file) is not configured
    default_workspace: str = "default"


def _required(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise RuntimeError(f"{name} is not set")
    return value


def _header(name: str, default: str) -> str:
    value = os.environ.get(name, default).strip() or default
    if not _HEADER_RE.match(value):
        raise RuntimeError(f"{name} is not a valid HTTP header name: {value!r}")
    return value


class TenantMap:
    """``{"<tenantId>": {"name", "department_id", "workspace"?, "default_project"?}}``,
    re-read when the file changes (tenants.py writes it atomically)."""

    def __init__(self, path: Path):
        self.path = path
        self._lock = threading.Lock()
        self._mtime: float | None = None
        self._map: dict[str, Tenant] = {}

    def get(self, tenant_id: str) -> Tenant | None:
        with self._lock:
            try:
                mtime = self.path.stat().st_mtime
            except FileNotFoundError:
                return None
            if mtime != self._mtime:
                raw = json.loads(self.path.read_text("utf-8") or "{}")
                if not isinstance(raw, dict):
                    raise ValueError(f"{self.path} must contain a JSON object")
                self._map = {
                    str(tid): Tenant(
                        str(tid),
                        str(e.get("name") or tid),
                        str(e["department_id"]),
                        str(e.get("workspace") or "default"),
                        e.get("default_project") or None,
                    )
                    for tid, e in raw.items()
                }
                self._mtime = mtime
            return self._map.get(tenant_id)


def load() -> Settings:
    tokens = tuple(t.strip() for t in _required("LAUNCHPAD_MCP_TOKENS").split(",") if t.strip())
    key_file = os.environ.get("LAUNCHPAD_MCP_ASSERTION_KEY_FILE", "").strip()
    if any(len(t) < 32 for t in tokens):
        raise RuntimeError("every LAUNCHPAD_MCP_TOKENS entry must be at least 32 characters")
    state = Path(os.environ.get("LAUNCHPAD_MCP_STATE_DIR", "/var/lib/launchpad-mcp"))
    hosts = os.environ.get("LAUNCHPAD_MCP_ALLOWED_HOSTS", "")
    tenants_raw = os.environ.get("LAUNCHPAD_MCP_TENANTS_FILE", "").strip()
    port = int(os.environ.get("LAUNCHPAD_MCP_PORT", "8100"))
    if not (0 <= port <= 65535):
        raise RuntimeError(f"LAUNCHPAD_MCP_PORT out of range: {port}")
    max_upload = int(os.environ.get("LAUNCHPAD_MCP_MAX_UPLOAD_BYTES", str(10 << 20)))
    if max_upload <= 0:
        raise RuntimeError("LAUNCHPAD_MCP_MAX_UPLOAD_BYTES must be positive")
    return Settings(
        tokens=tokens,
        backend_url=os.environ.get("LAUNCHPAD_MCP_BACKEND_URL", "http://127.0.0.1:8000"),
        service_user=(
            os.environ.get("LAUNCHPAD_MCP_SERVICE_USER", "")
            if key_file
            else _required("LAUNCHPAD_MCP_SERVICE_USER")
        ),
        service_password=(
            os.environ.get("LAUNCHPAD_MCP_SERVICE_PASSWORD", "")
            if key_file
            else _required("LAUNCHPAD_MCP_SERVICE_PASSWORD")
        ),
        console_url=_required("LAUNCHPAD_MCP_CONSOLE_URL").rstrip("/"),
        tenants_file=Path(tenants_raw) if tenants_raw else None,
        directory_file=Path(
            os.environ.get("LAUNCHPAD_MCP_DIRECTORY_FILE", str(state / "directory.json"))
        ),
        idp_id=os.environ.get("LAUNCHPAD_MCP_IDP_ID", "").strip(),
        audit_file=Path(os.environ.get("LAUNCHPAD_MCP_AUDIT_FILE", str(state / "audit.jsonl"))),
        store_file=Path(os.environ.get("LAUNCHPAD_MCP_STORE_FILE", str(state / "store.db"))),
        host=os.environ.get("LAUNCHPAD_MCP_HOST", "127.0.0.1"),
        port=port,
        allowed_hosts=tuple(h.strip() for h in hosts.split(",") if h.strip()),
        max_upload_bytes=max_upload,
        assertion_key_file=Path(key_file) if key_file else None,
        assertion_kid=os.environ.get("LAUNCHPAD_MCP_ASSERTION_KID", "").strip(),
        user_header=_header("LAUNCHPAD_MCP_USER_HEADER", "X-User-Id"),
        tenant_header=_header("LAUNCHPAD_MCP_TENANT_HEADER", "X-Tenant-Id"),
        email_header=_header("LAUNCHPAD_MCP_EMAIL_HEADER", "X-User-Email"),
        default_workspace=(
            os.environ.get("LAUNCHPAD_MCP_DEFAULT_WORKSPACE", "default").strip() or "default"
        ),
    )
