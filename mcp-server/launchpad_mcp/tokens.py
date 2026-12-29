"""OAuth clients, pending sign-ins, authorization codes, tokens and page sessions.

Lives in ``store.db`` next to the MCP's own state. Every secret this server hands out
(client secrets, authorization codes, access / refresh tokens, PATs, page cookies) is an
opaque random value, and only its sha256 is stored: a copy of the database names no
usable credential. Refresh tokens rotate; presenting a rotated (revoked) one revokes its
whole family, as does a second use of an authorization code.
"""

import hashlib
import hmac
import json
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_SCHEMA = """
CREATE TABLE IF NOT EXISTS oauth_clients (
  client_id TEXT PRIMARY KEY, secret_hash TEXT, auth_method TEXT NOT NULL,
  redirect_uris TEXT NOT NULL, grant_types TEXT NOT NULL, name TEXT NOT NULL,
  created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS oauth_pending (
  request_id TEXT PRIMARY KEY, kind TEXT NOT NULL, browser_hash TEXT NOT NULL,
  approved INTEGER NOT NULL DEFAULT 0, data TEXT NOT NULL, expires_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS oauth_codes (
  code_hash TEXT PRIMARY KEY, client_id TEXT NOT NULL, redirect_uri TEXT NOT NULL,
  code_challenge TEXT NOT NULL, resource TEXT NOT NULL, identity TEXT NOT NULL,
  family TEXT NOT NULL, used INTEGER NOT NULL DEFAULT 0, expires_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS tokens (
  token_hash TEXT PRIMARY KEY, id TEXT NOT NULL UNIQUE, kind TEXT NOT NULL,
  family TEXT NOT NULL, client_id TEXT, audience TEXT NOT NULL, resource TEXT NOT NULL,
  uid TEXT NOT NULL, identity TEXT NOT NULL, name TEXT, created_at REAL NOT NULL,
  expires_at REAL NOT NULL, revoked_at REAL
);
CREATE INDEX IF NOT EXISTS tokens_family ON tokens (family);
CREATE INDEX IF NOT EXISTS tokens_uid ON tokens (uid, kind);
CREATE TABLE IF NOT EXISTS page_sessions (
  session_hash TEXT PRIMARY KEY, csrf TEXT NOT NULL, identity TEXT NOT NULL,
  expires_at REAL NOT NULL
);
"""

ACCESS, REFRESH, PAT = "access", "refresh", "pat"
RETAIN_S = 86400  # expired rows are kept this long, then purged on the next write
PREFIX = {ACCESS: "lpmcp_at_", REFRESH: "lpmcp_rt_", PAT: "lpmcp_pat_"}


def digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def new_secret(prefix: str = "") -> str:
    return prefix + secrets.token_urlsafe(32)


@dataclass(frozen=True)
class Client:
    client_id: str
    secret_hash: str | None
    auth_method: str
    redirect_uris: tuple[str, ...]
    grant_types: tuple[str, ...]
    name: str

    def secret_ok(self, presented: str | None) -> bool:
        if self.auth_method == "none":
            return not presented
        return bool(presented) and hmac.compare_digest(
            digest(presented or ""), self.secret_hash or ""
        )


@dataclass(frozen=True)
class TokenRow:
    id: str
    kind: str
    family: str
    client_id: str | None
    audience: str
    resource: str
    uid: str
    identity: dict[str, Any]
    name: str | None
    created_at: float
    expires_at: float
    revoked_at: float | None


class AuthStore:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._db.executescript(_SCHEMA)
        self._lock = threading.Lock()

    # ── clients (RFC 7591) ──────────────────────────────────────────────────
    def add_client(
        self, auth_method: str, redirect_uris: list[str], grant_types: list[str], name: str
    ) -> tuple[Client, str | None]:
        client_id = "lpmcp_c_" + secrets.token_urlsafe(16)
        secret = new_secret() if auth_method != "none" else None
        client = Client(
            client_id, digest(secret) if secret else None, auth_method,
            tuple(redirect_uris), tuple(grant_types), name,
        )
        with self._lock:
            self._db.execute(
                "INSERT INTO oauth_clients VALUES (?,?,?,?,?,?,?)",
                (client_id, client.secret_hash, auth_method, json.dumps(redirect_uris),
                 json.dumps(grant_types), name, time.time()),
            )
        return client, secret

    def client(self, client_id: str | None) -> Client | None:
        if not client_id:
            return None
        with self._lock:
            row = self._db.execute(
                "SELECT client_id, secret_hash, auth_method, redirect_uris, grant_types, name "
                "FROM oauth_clients WHERE client_id=?",
                (client_id,),
            ).fetchone()
        if not row:
            return None
        return Client(row[0], row[1], row[2], tuple(json.loads(row[3])),
                      tuple(json.loads(row[4])), row[5])

    def count_clients(self) -> int:
        with self._lock:
            return self._db.execute("SELECT COUNT(*) FROM oauth_clients").fetchone()[0]

    def prune_clients(self, created_before: float) -> int:
        """Delete clients registered before ``created_before`` that no live token, unused
        authorization code or pending sign-in refers to, in one transaction."""
        now = time.time()
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                cur = self._db.execute(
                    "DELETE FROM oauth_clients WHERE created_at < ? "
                    "AND client_id NOT IN (SELECT client_id FROM tokens "
                    "  WHERE client_id IS NOT NULL AND revoked_at IS NULL AND expires_at > ?) "
                    "AND client_id NOT IN (SELECT client_id FROM oauth_codes "
                    "  WHERE used = 0 AND expires_at > ?) "
                    "AND client_id NOT IN (SELECT json_extract(data, '$.client_id') "
                    "  FROM oauth_pending WHERE expires_at > ? "
                    "  AND json_extract(data, '$.client_id') IS NOT NULL)",
                    (created_before, now, now, now),
                )
                self._db.execute("COMMIT")
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
        return cur.rowcount

    # ── pending sign-ins ────────────────────────────────────────────────────
    def add_pending(self, kind: str, browser: str, data: dict[str, Any], ttl: int) -> str:
        request_id = secrets.token_urlsafe(32)  # 43 chars of [A-Za-z0-9_-]
        with self._lock:
            self._db.execute(
                "INSERT INTO oauth_pending VALUES (?,?,?,?,?,?)",
                (request_id, kind, digest(browser), 0, json.dumps(data), time.time() + ttl),
            )
        return request_id

    def pending(self, request_id: str, browser: str | None) -> tuple[str, dict, bool] | None:
        """(kind, data, approved) of a live pending sign-in started by this browser."""
        with self._lock:
            row = self._db.execute(
                "SELECT kind, browser_hash, approved, data, expires_at FROM oauth_pending "
                "WHERE request_id=?",
                (request_id,),
            ).fetchone()
        if not row or row[4] < time.time() or not browser:
            return None
        if not hmac.compare_digest(row[1], digest(browser)):
            return None
        return row[0], json.loads(row[3]), bool(row[2])

    def approve_pending(self, request_id: str) -> None:
        with self._lock:
            self._db.execute(
                "UPDATE oauth_pending SET approved=1 WHERE request_id=?", (request_id,)
            )

    def take_pending(self, request_id: str, browser: str | None) -> tuple[str, dict, bool] | None:
        """Like ``pending`` but consumes it: a hand-off completes at most once."""
        found = self.pending(request_id, browser)
        with self._lock:
            self._db.execute("DELETE FROM oauth_pending WHERE request_id=?", (request_id,))
            self._db.execute("DELETE FROM oauth_pending WHERE expires_at < ?", (time.time(),))
        return found

    # ── authorization codes ─────────────────────────────────────────────────
    def add_code(
        self, client_id: str, redirect_uri: str, challenge: str, resource: str,
        identity: dict[str, Any], ttl: int,
    ) -> str:
        code = new_secret()
        with self._lock:
            self._db.execute(
                "INSERT INTO oauth_codes VALUES (?,?,?,?,?,?,?,?,?)",
                (digest(code), client_id, redirect_uri, challenge, resource,
                 json.dumps(identity), secrets.token_hex(16), 0, time.time() + ttl),
            )
            # Used codes stay a day so a late replay still ends what they issued.
            self._db.execute("DELETE FROM oauth_codes WHERE expires_at < ?",
                             (time.time() - RETAIN_S,))
        return code

    def take_code(self, code: str) -> dict[str, Any] | None:
        """Consume a code. A second use revokes every token issued from it."""
        h = digest(code)
        with self._lock:
            row = self._db.execute(
                "SELECT client_id, redirect_uri, code_challenge, resource, identity, family, "
                "used, expires_at FROM oauth_codes WHERE code_hash=?",
                (h,),
            ).fetchone()
            if not row:
                return None
            self._db.execute("UPDATE oauth_codes SET used=1 WHERE code_hash=?", (h,))
        if row[6]:
            self.revoke_family(row[5])
            return None
        if row[7] < time.time():
            return None
        return {"client_id": row[0], "redirect_uri": row[1], "code_challenge": row[2],
                "resource": row[3], "identity": json.loads(row[4]), "family": row[5]}

    # ── tokens ──────────────────────────────────────────────────────────────
    def issue(
        self, kind: str, *, family: str, client_id: str | None, audience: str, resource: str,
        identity: dict[str, Any], ttl: float, name: str | None = None,
    ) -> tuple[str, TokenRow]:
        value = new_secret(PREFIX[kind])
        now = time.time()
        row = TokenRow(secrets.token_hex(8), kind, family, client_id, audience, resource,
                       str(identity["uid"]), identity, name, now, now + ttl, None)
        with self._lock:
            self._db.execute(
                "INSERT INTO tokens VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (digest(value), row.id, kind, family, client_id, audience, resource, row.uid,
                 json.dumps(identity), name, now, row.expires_at, None),
            )
            self._db.execute("DELETE FROM tokens WHERE expires_at < ?", (now - RETAIN_S,))
        return value, row

    _COLS = ("SELECT id, kind, family, client_id, audience, resource, uid, identity, name, "
             "created_at, expires_at, revoked_at FROM tokens ")

    @staticmethod
    def _row(r: tuple) -> TokenRow:
        return TokenRow(r[0], r[1], r[2], r[3], r[4], r[5], r[6], json.loads(r[7]), r[8],
                        r[9], r[10], r[11])

    def lookup(self, value: str) -> TokenRow | None:
        with self._lock:
            row = self._db.execute(
                self._COLS + "WHERE token_hash=?", (digest(value),)
            ).fetchone()
        return self._row(row) if row else None

    def revoke_once(self, token_id: str) -> bool:
        """Revoke one token; False when it was already revoked (a concurrent use)."""
        with self._lock:
            cur = self._db.execute(
                "UPDATE tokens SET revoked_at=? WHERE id=? AND revoked_at IS NULL",
                (time.time(), token_id),
            )
        return cur.rowcount == 1

    def revoke_family(self, family: str) -> None:
        with self._lock:
            self._db.execute(
                "UPDATE tokens SET revoked_at=? WHERE family=? AND revoked_at IS NULL",
                (time.time(), family),
            )

    def pats(self, uid: str) -> list[TokenRow]:
        with self._lock:
            rows = self._db.execute(
                self._COLS + "WHERE uid=? AND kind=? AND revoked_at IS NULL "
                "ORDER BY created_at DESC",
                (uid, PAT),
            ).fetchall()
        return [self._row(r) for r in rows]

    def revoke_pat(self, uid: str, token_id: str) -> bool:
        with self._lock:
            cur = self._db.execute(
                "UPDATE tokens SET revoked_at=? WHERE id=? AND uid=? AND kind=? "
                "AND revoked_at IS NULL",
                (time.time(), token_id, uid, PAT),
            )
        return cur.rowcount == 1

    # ── page sessions (/mcp/tokens) ─────────────────────────────────────────
    def add_page_session(self, identity: dict[str, Any], ttl: int) -> tuple[str, str]:
        value, csrf = new_secret(), secrets.token_urlsafe(24)
        with self._lock:
            self._db.execute(
                "INSERT INTO page_sessions VALUES (?,?,?,?)",
                (digest(value), csrf, json.dumps(identity), time.time() + ttl),
            )
            self._db.execute("DELETE FROM page_sessions WHERE expires_at < ?", (time.time(),))
        return value, csrf

    def page_session(self, value: str | None) -> tuple[dict[str, Any], str] | None:
        if not value:
            return None
        with self._lock:
            row = self._db.execute(
                "SELECT csrf, identity, expires_at FROM page_sessions WHERE session_hash=?",
                (digest(value),),
            ).fetchone()
        if not row or row[2] < time.time():
            return None
        return json.loads(row[1]), row[0]
