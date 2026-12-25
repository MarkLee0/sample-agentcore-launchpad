"""Verify the catalog against the backend route policy and in-repo route classes.

These checks keep the companion MCP server aligned with the backend:
- every op is a real console route in ``data/route_policy.json``;
- none is console-only, excluded, or administrator-only;
- ``/action`` routes only allow explicitly permitted actions;
- the permission keys the catalog can use match ``permissions.SERVICE_ACCOUNT_KEYS``;
- every tool's ``inputSchema`` is a valid JSON Schema Draft 7 document;
- ``data/route_classes.json`` matches the in-repo ``route-classes.md`` source;
- ``data/route_policy.json`` matches ``../backend`` (regenerated into a temp path so
  running tests leaves no working-tree side effects).
"""

import json
import pathlib
import re
import subprocess
import sys

import pytest

from launchpad_mcp import catalog, permissions

MCP_ROOT = pathlib.Path(__file__).resolve().parents[1]
DATA = pathlib.Path(catalog.__file__).parent / "data"
POLICY = json.loads((DATA / "route_policy.json").read_text("utf-8"))["routes"]
CLASSES = json.loads((DATA / "route_classes.json").read_text("utf-8"))
BACKEND = pathlib.Path(__file__).resolve().parents[2] / "backend"


def ops():
    for tool in catalog.TOOLS:
        for o in tool.ops:
            yield tool, o


def classes_of(method: str, path: str) -> list[dict]:
    return [c for c in CLASSES if c["method"] == method and c["path"] == path]


@pytest.mark.parametrize("tool,o", list(ops()), ids=lambda x: getattr(x, "name", ""))
def test_op_is_a_real_route(tool, o):
    assert f"{o.method} {o.path}" in POLICY, f"{tool.name}.{o.name}: no such route"


@pytest.mark.parametrize("tool,o", list(ops()), ids=lambda x: getattr(x, "name", ""))
def test_op_is_classified_for_its_entry(tool, o):
    rows = classes_of(o.method, o.path)
    assert rows, f"{tool.name}.{o.name}: {o.method} {o.path} is not in route-classes.md"
    opened = [r for r in rows if r["class"] in ("platform", "adlc")]
    assert opened, f"{tool.name}.{o.name}: route is {rows[0]['class']} only"
    if o.actions is not None:
        allowed = {a for r in opened for a in (r["actions"] or [])}
        assert set(o.actions) <= allowed, f"{tool.name}.{o.name}: actions beyond {allowed}"
    else:
        assert all(r["actions"] is None for r in rows), (
            f"{tool.name}.{o.name}: an /action route needs an explicit actions list"
        )


@pytest.mark.parametrize("tool,o", list(ops()), ids=lambda x: getattr(x, "name", ""))
def test_no_administrator_route(tool, o):
    role = POLICY[f"{o.method} {o.path}"]["role"]
    assert permissions.required(role) is not None, f"{tool.name}.{o.name}: role {role}"


def test_path_params_are_safe_identifiers():
    for tool, o in ops():
        for name in re.findall(r"{(\w+)}", o.path):
            assert re.fullmatch(r"[a-z_]+", name), (tool.name, o.path)


def test_tool_names_unique_per_entry():
    for entry in catalog.BOTH:
        names = [t.name for t in catalog.TOOLS if entry in t.entries]
        assert len(names) == len(set(names)), entry


def test_service_account_keys_cover_the_catalog_and_nothing_else():
    needed = set()
    for _, o in ops():
        need = permissions.required(POLICY[f"{o.method} {o.path}"]["role"])
        needed |= {need} if need not in (permissions.MEMBER,) else set()
    assert permissions.SERVICE_ACCOUNT_KEYS == frozenset(needed) | {"project.use"}
    assert not permissions.SERVICE_ACCOUNT_KEYS & permissions.NEVER_GRANTED


def _required_flags(node, where="$"):
    """Draft 3 style ``required: true|false`` anywhere in a schema."""
    if isinstance(node, dict):
        if isinstance(node.get("required"), bool):
            yield where
        for k, v in node.items():
            yield from _required_flags(v, f"{where}.{k}")
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from _required_flags(v, f"{where}[{i}]")


@pytest.mark.parametrize("tool", catalog.TOOLS, ids=lambda t: t.name)
def test_input_schema_is_json_schema_draft_7(tool):
    # Quick refuses a Draft 3 schema (`required: true`); Draft 7 is what it accepts.
    from jsonschema import Draft7Validator

    from launchpad_mcp import engine, server
    from launchpad_mcp.openapi import OpenApi

    schema = engine.input_schema(tool, OpenApi(server._openapi_snapshot()))  # noqa: SLF001
    Draft7Validator.check_schema(schema)
    assert schema["type"] == "object"
    assert not list(_required_flags(schema)), tool.name


def test_route_classes_is_fresh():
    script = MCP_ROOT / "scripts/extract_route_classes.py"
    proc = subprocess.run(
        [sys.executable, str(script), "--check"],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout


@pytest.mark.skipif(not (BACKEND / ".venv").exists(), reason="backend venv not installed")
def test_snapshot_is_fresh(tmp_path):
    before = (DATA / "route_policy.json").read_text("utf-8")
    out_file = tmp_path / "route_policy.json"
    script = MCP_ROOT / "scripts/gen_route_policy.py"
    subprocess.run(
        [
            "uv",
            "run",
            "--no-sync",
            "--directory",
            str(BACKEND),
            "python",
            str(script),
            "--out",
            str(out_file),
        ],
        check=True,
        capture_output=True,
    )
    after = out_file.read_text("utf-8")
    assert after == before, "route_policy.json is stale: re-run scripts/gen_route_policy.py"


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
