"""Optional Ed25519 user assertions from a companion MCP server.

An MCP server acting on behalf of an authenticated user signs, per request, a
short-lived JWT naming that user, sent as `X-Launchpad-Assertion`; the console
resolves the account as an SSO sign-in would, by `(idp, subject)`. The checks
follow RFC 7523 §3 (iss, aud, exp, bounded lifetime, one-time `jti`).

What such a request may do is narrower than a browser session of the same person
(`routers.auth.resolve_identity`, `services.access.resolve_project`,
`core.route_policy`): the human-decision keys (`MCP_FORBIDDEN`) are never granted,
administrators and stewards are refused, and console-only routes answer 403.

Off until `mcp_assertion_keys` is configured: the header is then ignored.
"""

import base64
import heapq
import json
import math
import threading
import time
from dataclasses import dataclass, field
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from app.core.config import Settings

HEADER = "x-launchpad-assertion"
TYP = "launchpad-mcp+jwt"
MAX_LIFETIME_S = 60
LEEWAY_S = 30
MAX_TOKEN_BYTES = 4096
# Decisions a person makes in the console; a request through the MCP never holds them.
MCP_FORBIDDEN = frozenset({
    "criteria.sign", "release.sign", "waiver.approve", "golden.admit", "judge.calibrate",
    "promotion.approve", "mcp.approve", "agents.delete", "identity.manage",
})


@dataclass(frozen=True)
class Claims:
    idp: str
    subject: str
    jti: str
    actor: dict[str, Any] = field(default_factory=dict)


def _b64(part: str, *, allow_padding: bool = False) -> bytes:
    raw = part.strip().rstrip("=") if allow_padding else part
    if not raw or "=" in raw or len(raw) % 4 == 1:
        raise ValueError("invalid base64url segment")
    padded = raw.encode("ascii") + b"=" * (-len(raw) % 4)
    return base64.b64decode(padded, altchars=b"-_", validate=True)


class _Seen:
    """`jti`s accepted and not yet expired (one process: the console runs one)."""

    def __init__(self, capacity: int = 100_000):
        self._lock = threading.Lock()
        self._rows: dict[str, float] = {}
        self._expiry: list[tuple[float, str]] = []
        self._capacity = max(1, capacity)

    def _purge_expired(self, now: float) -> None:
        while self._expiry and self._expiry[0][0] < now:
            exp, key = heapq.heappop(self._expiry)
            if self._rows.get(key) == exp:
                del self._rows[key]

    def first_use(self, jti: str, expires: float, now: float) -> bool:
        with self._lock:
            self._purge_expired(now)
            if jti in self._rows:
                return False
            while len(self._rows) >= self._capacity and self._expiry:
                exp, key = heapq.heappop(self._expiry)
                if self._rows.get(key) == exp:
                    del self._rows[key]
            self._rows[jti] = expires
            heapq.heappush(self._expiry, (expires, jti))
            return True


_SEEN = _Seen()


def enabled(settings: Settings) -> bool:
    return bool(settings.mcp_assertion_keys)


def _public_key(settings: Settings, kid: Any) -> Ed25519PublicKey | None:
    raw = settings.mcp_assertion_keys.get(kid) if isinstance(kid, str) else None
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        return Ed25519PublicKey.from_public_bytes(_b64(raw, allow_padding=True))
    except ValueError:
        return None


def verify(token: str | None, settings: Settings, *, now: float | None = None) -> Claims | None:
    """The claims of a valid assertion, else None (the caller answers 401)."""
    if not token or not enabled(settings) or len(token) > MAX_TOKEN_BYTES:
        return None
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        header = json.loads(_b64(parts[0]))
        claims = json.loads(_b64(parts[1]))
        signature = _b64(parts[2])
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(header, dict) or not isinstance(claims, dict):
        return None
    if header.get("alg") != "EdDSA" or header.get("typ") != TYP:
        return None  # one algorithm only: no `none`, no HMAC/RSA confusion
    key = _public_key(settings, header.get("kid"))
    if key is None:
        return None
    try:
        key.verify(signature, f"{parts[0]}.{parts[1]}".encode("ascii"))
    except InvalidSignature:
        return None
    moment = time.time() if now is None else now
    iat, nbf, exp = claims.get("iat"), claims.get("nbf", claims.get("iat")), claims.get("exp")
    if not all(
        isinstance(v, int | float) and not isinstance(v, bool) and math.isfinite(v)
        for v in (iat, nbf, exp)
    ):
        return None
    if (
        exp <= iat
        or exp - iat > MAX_LIFETIME_S
        or iat > moment + LEEWAY_S
        or exp < moment - LEEWAY_S
        or nbf > moment + LEEWAY_S
        or nbf > exp
    ):
        return None
    if claims.get("iss") != settings.mcp_assertion_issuer:
        return None
    if claims.get("aud") != settings.mcp_assertion_audience:
        return None
    idp, sub, jti = claims.get("idp"), claims.get("sub"), claims.get("jti")
    if not (isinstance(idp, str) and idp in settings.mcp_assertion_idps):
        return None
    if not (isinstance(sub, str) and 0 < len(sub) <= 255):
        return None
    if not (isinstance(jti, str) and 16 <= len(jti) <= 128):
        return None
    if not _SEEN.first_use(jti, float(exp) + LEEWAY_S, moment):
        return None  # replay
    actor = claims.get("act") if isinstance(claims.get("act"), dict) else {}
    return Claims(
        idp=idp,
        subject=sub,
        jti=jti,
        actor={k: v[:128] for k, v in actor.items() if isinstance(k, str) and isinstance(v, str)},
    )
