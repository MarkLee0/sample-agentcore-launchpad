"""Per-request user assertions for the Launchpad backend (its services/mcp_assertion.py).

Each backend call carries a fresh Ed25519-signed JWT naming the person the gateway
vouched for, so the console authorizes, audits and owns data as that person; the
backend never grants such a request a human-decision key or an administrator's route.
Lifetime 60 s, one-time `jti`. The private key file is readable by this service only.
"""

import base64
import json
import secrets
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key

HEADER = "X-Launchpad-Assertion"
TYP = "launchpad-mcp+jwt"
ISSUER = "launchpad-mcp"
AUDIENCE = "launchpad-via-mcp"
LIFETIME_S = 60


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


class Signer:
    def __init__(self, key_file: Path, kid: str, idp: str):
        key = load_pem_private_key(key_file.read_bytes(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise RuntimeError(f"{key_file} is not an Ed25519 private key")
        if not kid or not idp:
            raise RuntimeError("an assertion needs a key id and the console identity provider")
        self._key, self.kid, self.idp = key, kid, idp

    def sign(self, subject: str, actor: dict[str, str], now: float | None = None) -> str:
        moment = int(time.time() if now is None else now)
        head = {"alg": "EdDSA", "typ": TYP, "kid": self.kid}
        claims = {"iss": ISSUER, "aud": AUDIENCE, "idp": self.idp, "sub": subject,
                  "iat": moment, "nbf": moment, "exp": moment + LIFETIME_S,
                  "jti": secrets.token_urlsafe(16),
                  "act": {"sub": ISSUER, **{k: v for k, v in actor.items() if v}}}
        compact = {"separators": (",", ":"), "ensure_ascii": False}
        signing = (f"{_b64(json.dumps(head, **compact).encode())}."
                   f"{_b64(json.dumps(claims, **compact).encode())}")
        return f"{signing}.{_b64(self._key.sign(signing.encode('ascii')))}"
