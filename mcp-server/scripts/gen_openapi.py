"""Snapshot the backend's OpenAPI document into ``launchpad_mcp/data/openapi.json``.

Run with the BACKEND's environment (Linux: the backend imports ``fcntl``):

    uv run --directory ../backend python ../mcp-server/scripts/gen_openapi.py

In assertion mode the MCP server has no console session cookie to fetch the live
``/api/openapi.json``; tool input schemas are built from this snapshot instead. Only
the paths used by the catalog and the component schemas they reference are retained.
"""

import argparse
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.main import create_app  # noqa: E402

from launchpad_mcp import catalog  # noqa: E402

DEFAULT_DEST = ROOT / "launchpad_mcp/data/openapi.json"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Snapshot backend OpenAPI for catalog ops.")
    ap.add_argument("--out", type=pathlib.Path, default=DEFAULT_DEST)
    args = ap.parse_args(argv)

    doc = create_app().openapi()
    wanted = {(o.method.lower(), o.path) for t in catalog.TOOLS for o in t.ops}
    # Keep only the operation fields OpenApi reads (parameters and requestBody),
    # omitting unused response schemas and prose descriptions.
    keep_op_fields = ("parameters", "requestBody")
    paths = {
        p: {
            m: {k: v for k, v in v.items() if k in keep_op_fields}
            for m, v in item.items()
            if (m, p) in wanted
        }
        for p, item in doc.get("paths", {}).items()
    }
    paths = {p: item for p, item in paths.items() if item}
    schemas = doc.get("components", {}).get("schemas", {})
    keep: set[str] = set()
    todo = re.findall(r'"#/components/schemas/([^"]+)"', json.dumps(paths))
    while todo:
        name = todo.pop()
        if name in keep or name not in schemas:
            continue
        keep.add(name)
        todo += re.findall(r'"#/components/schemas/([^"]+)"', json.dumps(schemas[name]))
    out = {
        "openapi": doc.get("openapi"),
        "paths": paths,
        "components": {"schemas": {k: schemas[k] for k in sorted(keep)}},
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(
        json.dumps(out, indent=1, sort_keys=True, ensure_ascii=False) + "\n", "utf-8"
    )
    print(args.out, len(paths), len(keep))
    return 0


if __name__ == "__main__":
    sys.exit(main())
