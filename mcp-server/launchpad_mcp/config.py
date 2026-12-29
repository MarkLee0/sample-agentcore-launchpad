"""Settings from the environment (an EnvironmentFile on the host, mode 0600).

Nothing secret has a default: a missing assertion key stops the server at startup
instead of serving an endpoint that cannot act as anyone. The server's public base URL
is required too, because every token it issues is bound to it.
"""

import ipaddress
import os
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

LOOPBACK_HOSTS = frozenset({"localhost"})
PAT_MAX_DAYS_CAP = 90


@dataclass(frozen=True)
class Settings:
    # Public base URL of this server (scheme://host[:port], no path): the OAuth issuer
    # and the audience every token is bound to.
    public_url: str
    # Console API, server to server (user assertions and the sign-in exchange)
    backend_url: str
    # Console as the browser sees it (sign-in hand-off step 1, console links)
    console_url: str
    audit_file: Path
    store_file: Path
    host: str
    port: int
    allowed_hosts: tuple[str, ...]
    max_upload_bytes: int
    # Ed25519 key that signs user assertions and sign-in exchanges (assertion.py)
    assertion_key_file: Path
    assertion_kid: str
    # Workspace every call is made in; also the partition key of the MCP's own state
    default_workspace: str = "default"
    access_token_ttl_s: int = 3600
    refresh_token_ttl_s: int = 30 * 86400
    auth_code_ttl_s: int = 60
    login_ttl_s: int = 600
    pat_max_days: int = PAT_MAX_DAYS_CAP
    # Dynamic client registration (open by design): per-client-IP sliding window
    # (count, seconds), cap on registered clients, and the age after which a client
    # with no live token, code or pending sign-in may be pruned to make room.
    dcr_rate: tuple[int, int] = (10, 600)
    dcr_max_clients: int = 5000
    dcr_prune_days: int = 30


def is_loopback(host: str | None) -> bool:
    if not host:
        return False
    if host.lower() in LOOPBACK_HOSTS:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _required(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise RuntimeError(f"{name} is not set")
    return value


def _positive(name: str, default: int) -> int:
    value = int(os.environ.get(name, str(default)))
    if value <= 0:
        raise RuntimeError(f"{name} must be positive")
    return value


def _rate(name: str, default: str) -> tuple[int, int]:
    """``count/seconds``, both positive integers."""
    raw = os.environ.get(name, default).strip()
    count, _, seconds = raw.partition("/")
    try:
        value = (int(count), int(seconds))
    except ValueError:
        value = (0, 0)
    if value[0] <= 0 or value[1] <= 0:
        raise RuntimeError(f"{name} must be count/seconds with both positive: {raw!r}")
    return value


def public_base(raw: str) -> str:
    """Validate the public base URL: https (or http on loopback), no path/query."""
    url = raw.strip().rstrip("/")
    parts = urlsplit(url)
    secure = parts.scheme == "https" or (parts.scheme == "http" and is_loopback(parts.hostname))
    if not secure or not parts.hostname or parts.path or parts.query or parts.fragment:
        raise RuntimeError(
            f"LAUNCHPAD_MCP_PUBLIC_URL must be https://host[:port] (http only on loopback) "
            f"without a path: {raw!r}"
        )
    return url


def load() -> Settings:
    state = Path(os.environ.get("LAUNCHPAD_MCP_STATE_DIR", "/var/lib/launchpad-mcp"))
    hosts = os.environ.get("LAUNCHPAD_MCP_ALLOWED_HOSTS", "")
    port = int(os.environ.get("LAUNCHPAD_MCP_PORT", "8100"))
    if not (0 <= port <= 65535):
        raise RuntimeError(f"LAUNCHPAD_MCP_PORT out of range: {port}")
    pat_days = _positive("LAUNCHPAD_MCP_PAT_MAX_DAYS", PAT_MAX_DAYS_CAP)
    if pat_days > PAT_MAX_DAYS_CAP:
        raise RuntimeError(f"LAUNCHPAD_MCP_PAT_MAX_DAYS must be <= {PAT_MAX_DAYS_CAP}")
    return Settings(
        public_url=public_base(_required("LAUNCHPAD_MCP_PUBLIC_URL")),
        backend_url=os.environ.get("LAUNCHPAD_MCP_BACKEND_URL", "http://127.0.0.1:8000"),
        console_url=_required("LAUNCHPAD_MCP_CONSOLE_URL").rstrip("/"),
        audit_file=Path(os.environ.get("LAUNCHPAD_MCP_AUDIT_FILE", str(state / "audit.jsonl"))),
        store_file=Path(os.environ.get("LAUNCHPAD_MCP_STORE_FILE", str(state / "store.db"))),
        host=os.environ.get("LAUNCHPAD_MCP_HOST", "127.0.0.1"),
        port=port,
        allowed_hosts=tuple(h.strip() for h in hosts.split(",") if h.strip()),
        max_upload_bytes=_positive("LAUNCHPAD_MCP_MAX_UPLOAD_BYTES", 10 << 20),
        assertion_key_file=Path(_required("LAUNCHPAD_MCP_ASSERTION_KEY_FILE")),
        assertion_kid=_required("LAUNCHPAD_MCP_ASSERTION_KID"),
        default_workspace=(
            os.environ.get("LAUNCHPAD_MCP_DEFAULT_WORKSPACE", "default").strip() or "default"
        ),
        access_token_ttl_s=_positive("LAUNCHPAD_MCP_ACCESS_TOKEN_TTL", 3600),
        refresh_token_ttl_s=_positive("LAUNCHPAD_MCP_REFRESH_TOKEN_TTL", 30 * 86400),
        auth_code_ttl_s=_positive("LAUNCHPAD_MCP_AUTH_CODE_TTL", 60),
        login_ttl_s=_positive("LAUNCHPAD_MCP_LOGIN_TTL", 600),
        pat_max_days=pat_days,
        dcr_rate=_rate("LAUNCHPAD_MCP_DCR_RATE", "10/600"),
        dcr_max_clients=_positive("LAUNCHPAD_MCP_DCR_MAX_CLIENTS", 5000),
        dcr_prune_days=_positive("LAUNCHPAD_MCP_DCR_PRUNE_DAYS", 30),
    )
