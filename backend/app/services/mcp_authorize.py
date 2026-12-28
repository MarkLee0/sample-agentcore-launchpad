"""Sign-in hand-off from the console to a companion MCP server (one-time `lp_code`).

The browser of a signed-in person visits `GET /api/auth/mcp-authorize`; the console
answers with a 302 to the MCP server's allow-listed `redirect_uri` carrying a code
valid for 60 s, which the MCP server trades once, server to server, for the person's
identity (`POST /api/auth/mcp-authorize/exchange`, a token signed with its
`mcp_assertion_keys` key). Only the code's sha256 is held.

Codes live in this process (`CODES`), like the assertion `jti` cache: the console runs
one backend process, and a code outlives neither a restart nor 60 s.
"""

import hashlib
import re
import secrets
import threading
import time
from dataclasses import dataclass

from app.core.config import Settings
from app.services import mcp_assertion

CODE_TTL_S = 60
CODE_BYTES = 32
REQUEST_ID_RE = re.compile(r"[A-Za-z0-9_-]{16,128}")


def enabled(settings: Settings) -> bool:
    """On when a redirect URI is allow-listed and the MCP server's key is configured
    (without the key no exchange can ever verify)."""
    return bool(settings.mcp_authorize_redirect_uris) and mcp_assertion.enabled(settings)


def valid_request(settings: Settings, request_id: str, redirect_uri: str) -> bool:
    # exact string match: no normalisation, no prefix, no trailing-slash leniency
    return (
        REQUEST_ID_RE.fullmatch(request_id) is not None
        and redirect_uri in settings.mcp_authorize_redirect_uris
    )


@dataclass(frozen=True)
class Grant:
    user_id: str
    request_id: str
    redirect_uri: str
    expires: float


def _digest(code: str) -> str:
    return hashlib.sha256(code.encode("utf-8")).hexdigest()


class CodeStore:
    """Outstanding codes by sha256; each is taken at most once."""

    def __init__(self, capacity: int = 10_000):
        self._lock = threading.Lock()
        self._rows: dict[str, Grant] = {}
        self._capacity = max(1, capacity)

    def issue(
        self, user_id: str, request_id: str, redirect_uri: str, *, now: float | None = None
    ) -> str:
        moment = time.time() if now is None else now
        code = secrets.token_urlsafe(CODE_BYTES)
        with self._lock:
            for key in [k for k, g in self._rows.items() if g.expires <= moment]:
                del self._rows[key]
            # shortcut: at capacity the oldest outstanding code is dropped (O(n) purge
            # per issue); move to a ledger table if several processes ever serve /api
            while len(self._rows) >= self._capacity:
                del self._rows[next(iter(self._rows))]
            self._rows[_digest(code)] = Grant(
                user_id, request_id, redirect_uri, moment + CODE_TTL_S)
        return code

    def take(self, code: str, *, now: float | None = None) -> Grant | None:
        """The live grant behind `code`, removed whatever the caller does next."""
        moment = time.time() if now is None else now
        with self._lock:
            grant = self._rows.pop(_digest(code), None)
        return grant if grant is not None and grant.expires > moment else None


CODES = CodeStore()
