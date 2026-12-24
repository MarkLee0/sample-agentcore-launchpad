"""Request shapes from the backend's OpenAPI document (``/api/openapi.json`` or snapshot).

Tool input schemas are built from it, so a tool's ``query`` and ``body`` schemas stay in
step with the backend without hand-editing the catalog. A schema too large to be useful
to a model (for instance, the full ``AgentSpec``) is replaced by a short pointer instead
of being inlined.
"""

import json
from typing import Any

MAX_SCHEMA_CHARS = 12_000
MAX_DEPTH = 6


class OpenApi:
    def __init__(self, doc: dict[str, Any] | None):
        self.doc = doc or {}
        self.components = (self.doc.get("components") or {}).get("schemas") or {}

    def _operation(self, method: str, path: str) -> dict[str, Any]:
        return ((self.doc.get("paths") or {}).get(path) or {}).get(method.lower()) or {}

    def _resolve(
        self, node: Any, depth: int = 0, seen: frozenset[str] = frozenset()
    ) -> Any:
        if isinstance(node, dict):
            ref = node.get("$ref")
            if ref:
                name = ref.rsplit("/", 1)[-1]
                if name in seen or depth >= MAX_DEPTH:
                    return {"type": "object", "description": f"{name} (nested schema omitted)"}
                return self._resolve(self.components.get(name, {}), depth + 1, seen | {name})
            return {
                k: self._resolve(v, depth, seen)
                for k, v in node.items()
                if k not in ("examples",)
            }
        if isinstance(node, list):
            return [self._resolve(v, depth, seen) for v in node]
        return node

    def query_params(self, method: str, path: str) -> dict[str, Any]:
        out = {}
        for p in self._operation(method, path).get("parameters") or []:
            if p.get("in") == "query":
                schema = self._resolve(p.get("schema") or {})
                if p.get("description"):
                    schema = {**schema, "description": p["description"]}
                out[p["name"]] = schema
        return out

    def body_schema(self, method: str, path: str) -> tuple[str | None, dict[str, Any] | None]:
        """Return ``(content_type, schema)`` of the request body, or ``(None, None)``."""
        content = (self._operation(method, path).get("requestBody") or {}).get("content") or {}
        for ctype in ("application/json", "multipart/form-data"):
            if ctype in content:
                schema = self._resolve(content[ctype].get("schema") or {})
                if len(json.dumps(schema, ensure_ascii=False)) > MAX_SCHEMA_CHARS:
                    title = schema.get("title") or "Request body"
                    schema = {
                        "type": "object",
                        "description": (
                            f"{title}: large schema; follow the Launchpad API docs "
                            f"(/api/docs, {method} {path})"
                        ),
                    }
                return ctype, schema
        return None, None
