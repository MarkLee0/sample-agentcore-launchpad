"""The Launchpad console API — as the end user (signed assertion) or service account.

With a ``Signer``, every call carries a fresh Ed25519 assertion naming the caller
(``assertion.py``): the backend authorizes, audits, and owns data as that user and
refuses human-decision keys and administrator routes.

Without a ``Signer`` (legacy fallback mode), the server signs in with
``POST /api/auth/login`` using a least-privileged service account, retains the session
cookie, and re-authenticates once on a 401. Every project-scoped request names the
workspace and project (``X-Workspace`` / ``X-Project``), so the backend's route policy,
project isolation, and budget gates apply identically to a console user.
"""

import asyncio
from typing import Any

import httpx

from launchpad_mcp.assertion import HEADER, Signer
from launchpad_mcp.audit import Trail

MAX_TEXT = 60_000  # a streamed (SSE) or non-JSON answer is returned as truncated text
COOKIE = "launchpad_session"


class BackendError(Exception):
    """A non-2xx answer, with the backend's error envelope when it sent one."""

    def __init__(self, status: int, code: str, message: str, detail: Any = None):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.detail = detail


class Backend:
    def __init__(
        self,
        base_url: str,
        user: str,
        password: str,
        transport: httpx.AsyncBaseTransport | None = None,
        signer: Signer | None = None,
    ):
        self._user, self._password = user, password
        self.signer = signer
        self._client = httpx.AsyncClient(base_url=base_url, timeout=120.0, transport=transport)
        self._login_lock = asyncio.Lock()
        self._login_gen = 0

    async def close(self) -> None:
        await self._client.aclose()

    async def _login(self, stale_gen: int) -> None:
        async with self._login_lock:
            if self._login_gen != stale_gen:
                return  # another request already refreshed the session cookie
            resp = await self._client.post(
                "/api/auth/login", json={"username": self._user, "password": self._password}
            )
            token = resp.cookies.get(COOKIE)
            if resp.status_code != 200 or not token:
                raise BackendError(
                    resp.status_code,
                    "mcp.service_login_failed",
                    "The MCP service account could not sign in to Launchpad.",
                )
            # Prod marks the session cookie Secure and this hop is plain HTTP on
            # loopback, so the jar would never send it back: send it explicitly.
            self._client.cookies.clear()
            self._client.headers["Cookie"] = f"{COOKIE}={token}"
            self._login_gen += 1

    async def openapi(self) -> dict[str, Any]:
        resp = await self._client.get("/api/openapi.json")
        resp.raise_for_status()
        return resp.json()

    async def request(
        self,
        trail: Trail,
        method: str,
        path: str,
        *,
        workspace: str,
        project: str | None,
        json: Any = None,
        params: dict[str, Any] | None = None,
        files: dict[str, tuple[str, bytes]] | None = None,
        data: dict[str, Any] | None = None,
    ) -> Any:
        headers = {"X-Workspace": workspace}
        if project:
            headers["X-Project"] = project
        gen = self._login_gen
        if self.signer is not None:
            who = trail.who
            headers[HEADER] = self.signer.sign(
                str(who.get("user_id") or ""),
                {
                    "tenant": str(who.get("tenant_id") or ""),
                    "tool": trail.tool,
                    "op": str(who.get("operation") or ""),
                    "request": trail.request_id,
                },
            )
        elif gen == 0:
            await self._login(0)
            gen = self._login_gen

        async def send() -> httpx.Response:
            return await self._client.request(
                method, path, json=json, params=params, headers=headers, files=files, data=data
            )

        resp = await send()
        if resp.status_code == 401 and self.signer is None:
            await self._login(gen)
            resp = await send()
        trail.backend(method, path, resp.status_code)
        if resp.status_code >= 400:
            try:
                body = resp.json()
            except ValueError:
                body = {}
            code = str(body.get("code") or f"http.{resp.status_code}")
            raise BackendError(
                resp.status_code,
                code,
                str(body.get("message") or resp.reason_phrase),
                body.get("detail"),
            )
        if not resp.content:
            return None
        if "application/json" in resp.headers.get("content-type", ""):
            return resp.json()
        return {"text": resp.text[:MAX_TEXT], "truncated": len(resp.text) > MAX_TEXT}
