"""The Launchpad console API, always as the end user (signed assertion).

Every call carries a fresh Ed25519 assertion naming the person who signed in
(``assertion.py``): the backend authorizes, audits, and owns data as that user and
refuses human-decision keys and administrator routes. Every project-scoped request names
the workspace and project (``X-Workspace`` / ``X-Project``), so the backend's route
policy, project isolation, and budget gates apply identically to a console user.
"""

from typing import Any

import httpx

from launchpad_mcp.assertion import HEADER, Signer
from launchpad_mcp.audit import Trail

MAX_TEXT = 60_000  # a streamed (SSE) or non-JSON answer is returned as truncated text
EXCHANGE_PATH = "/api/auth/mcp-authorize/exchange"


class BackendError(Exception):
    """A non-2xx answer, with the backend's error envelope when it sent one."""

    def __init__(self, status: int, code: str, message: str, detail: Any = None):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.detail = detail


def _error(resp: httpx.Response) -> BackendError:
    try:
        body = resp.json()
    except ValueError:
        body = {}
    if not isinstance(body, dict):
        body = {}
    return BackendError(
        resp.status_code,
        str(body.get("code") or f"http.{resp.status_code}"),
        str(body.get("message") or resp.reason_phrase),
        body.get("detail"),
    )


class Backend:
    def __init__(
        self,
        base_url: str,
        signer: Signer,
        transport: httpx.AsyncBaseTransport | None = None,
    ):
        self.signer = signer
        self._client = httpx.AsyncClient(base_url=base_url, timeout=120.0, transport=transport)

    async def close(self) -> None:
        await self._client.aclose()

    async def exchange(self, lp_code: str, request_id: str, redirect_uri: str) -> dict[str, Any]:
        """Sign-in hand-off step 2: no cookie, no user assertion; raises BackendError."""
        jwt = self.signer.exchange(lp_code, request_id, redirect_uri)
        resp = await self._client.post(EXCHANGE_PATH, json={"exchange": jwt})
        if resp.status_code != 200:
            raise _error(resp)
        body = resp.json()
        if not isinstance(body, dict) or not body.get("uid"):
            raise BackendError(502, "mcp.exchange_malformed", "The console answer had no uid.")
        return body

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
        headers[HEADER] = self.signer.sign(
            trail.person,
            {
                "tool": trail.tool,
                "op": str(trail.who.get("operation") or ""),
                "request": trail.request_id,
            },
        )
        resp = await self._client.request(
            method, path, json=json, params=params, headers=headers, files=files, data=data
        )
        trail.backend(method, path, resp.status_code)
        if resp.status_code >= 400:
            raise _error(resp)
        if not resp.content:
            return None
        if "application/json" in resp.headers.get("content-type", ""):
            return resp.json()
        return {"text": resp.text[:MAX_TEXT], "truncated": len(resp.text) > MAX_TEXT}
