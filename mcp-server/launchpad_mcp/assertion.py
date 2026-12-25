"""Ed25519-signed JWTs this server sends to the Launchpad console.

* User assertions (``X-Launchpad-Assertion``, the backend's services/mcp_assertion.py):
  each backend call carries a fresh JWT naming the person who signed in, so the console
  authorizes, audits and owns data as that person; the backend never grants such a
  request a human-decision key or an administrator's route. The person is named in one
  of two forms: ``uid`` (a local console account) or ``idp`` + ``sub`` (an SSO account).
* Sign-in exchanges (``POST /api/auth/mcp-authorize/exchange``): trade the one-time
  ``lp_code`` the console handed the browser for the person's identity.

Lifetime 60 s, one-time ``jti``. The private key file is readable by this service only.
"""

import base64
import json
import secrets
import time
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key

HEADER = "X-Launchpad-Assertion"
TYP = "launchpad-mcp+jwt"
ISSUER = "launchpad-mcp"
AUDIENCE = "launchpad-via-mcp"
EXCHANGE_TYP = "launchpad-mcp-exchange+jwt"
EXCHANGE_AUDIENCE = "launchpad-mcp-exchange"
LIFETIME_S = 60


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def person_claims(identity: dict[str, Any]) -> dict[str, str]:
    """C1: ``idp`` + ``sub`` for an SSO account, else ``uid`` for a local one."""
    idp, sub = identity.get("external_idp_id"), identity.get("external_subject")
    if idp and sub:
        return {"idp": str(idp), "sub": str(sub)}
    uid = identity.get("uid")
    if not uid:
        raise ValueError("an identity needs a uid or an idp + sub")
    return {"uid": str(uid)}


class Signer:
    def __init__(self, key_file: Path, kid: str):
        key = load_pem_private_key(key_file.read_bytes(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise RuntimeError(f"{key_file} is not an Ed25519 private key")
        if not kid:
            raise RuntimeError("an assertion needs a key id")
        self._key, self.kid = key, kid

    def _jwt(self, typ: str, aud: str, claims: dict[str, Any], now: float | None) -> str:
        moment = int(time.time() if now is None else now)
        head = {"alg": "EdDSA", "typ": typ, "kid": self.kid}
        body = {"iss": ISSUER, "aud": aud, "iat": moment, "nbf": moment,
                "exp": moment + LIFETIME_S, "jti": secrets.token_urlsafe(16), **claims}
        compact = {"separators": (",", ":"), "ensure_ascii": False}
        signing = (f"{_b64(json.dumps(head, **compact).encode())}."
                   f"{_b64(json.dumps(body, **compact).encode())}")
        return f"{signing}.{_b64(self._key.sign(signing.encode('ascii')))}"

    def sign(
        self, person: dict[str, str], actor: dict[str, str], now: float | None = None
    ) -> str:
        """A user assertion; ``person`` comes from ``person_claims``."""
        act = {"sub": ISSUER, **{k: v for k, v in actor.items() if v}}
        return self._jwt(TYP, AUDIENCE, {**person, "act": act}, now)

    def exchange(
        self, lp_code: str, request_id: str, redirect_uri: str, now: float | None = None
    ) -> str:
        claims = {"lp_code": lp_code, "request_id": request_id, "redirect_uri": redirect_uri}
        return self._jwt(EXCHANGE_TYP, EXCHANGE_AUDIENCE, claims, now)
