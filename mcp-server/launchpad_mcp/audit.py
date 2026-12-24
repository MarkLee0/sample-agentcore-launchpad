"""Call audit: one JSON line per tool call, recorded in this server.

A row records who (caller token id + the passed-through user and optional tenant),
what (tool, redacted arguments, every backend call with its status) and how it ended.
Long text arguments and sensitive fields (base64 uploads, secrets) are stored as length
plus sha256 prefix, never verbatim. Refused requests are audited too, without arguments.
Rotation is handled by logrotate (``copytruncate``); see ``deploy/``.
"""

import hashlib
import json
import os
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

MAX_INLINE = 200
_SENSITIVE_KEY_PARTS = ("base64", "password", "secret", "token")
_LOCK = threading.Lock()


def _is_sensitive_key(key: str | None) -> bool:
    if not key:
        return False
    lower = key.lower()
    return any(part in lower for part in _SENSITIVE_KEY_PARTS)


def redact(value: Any, *, key: str | None = None) -> Any:
    if isinstance(value, str) and (len(value) > MAX_INLINE or _is_sensitive_key(key)):
        digest = hashlib.sha256(value.encode()).hexdigest()[:12]
        return {"redacted": True, "length": len(value), "sha256": digest}
    if isinstance(value, dict):
        return {k: redact(v, key=str(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [redact(v, key=key) for v in value]
    return value


@dataclass
class Trail:
    """What one tool call did, filled while it runs."""

    tool: str
    args: dict[str, Any]
    who: dict[str, Any]
    request_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    started: float = field(default_factory=time.monotonic)
    calls: list[dict[str, Any]] = field(default_factory=list)

    def backend(self, method: str, path: str, status: int) -> None:
        self.calls.append({"method": method, "path": path, "status": status})


class AuditLog:
    def __init__(self, path: Path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)

    def write(self, row: dict[str, Any]) -> None:
        line = json.dumps(row, ensure_ascii=False, default=str) + "\n"
        with _LOCK:
            fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            try:
                os.write(fd, line.encode("utf-8"))
            finally:
                os.close(fd)

    def finish(self, trail: Trail, outcome: str, error_code: str | None = None) -> None:
        self.write({
            "ts": datetime.now(UTC).isoformat(),
            "request_id": trail.request_id,
            **trail.who,
            "tool": trail.tool,
            "args": redact(trail.args),
            "backend_calls": trail.calls,
            "outcome": outcome,
            "error_code": error_code,
            "duration_ms": int((time.monotonic() - trail.started) * 1000),
        })

    def refused(
        self,
        token_id: str | None,
        headers: dict[str, str],
        code: str,
        path: str,
        *,
        user_header: str = "x-user-id",
        tenant_header: str = "x-tenant-id",
        email_header: str = "x-user-email",
    ) -> None:
        self.write({
            "ts": datetime.now(UTC).isoformat(),
            "event": "refused",
            "token_id": token_id,
            "user_id": headers.get(user_header.lower()),
            "tenant_id": headers.get(tenant_header.lower()),
            "email": headers.get(email_header.lower()),
            "path": path,
            "error_code": code,
        })
