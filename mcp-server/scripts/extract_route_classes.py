"""Generate or verify ``launchpad_mcp/data/route_classes.json`` from ``route-classes.md``.

``route-classes.md`` is the self-contained, in-repo classification table assigning each
console API route to ``platform``, ``adlc``, ``console``, or ``excluded`` (plus optional
allowed ``actions`` for ``/action`` routes). ``tests/test_contract.py`` validates the
tool catalog against ``route_classes.json`` and checks that the JSON matches
``route-classes.md``.

    uv run python scripts/extract_route_classes.py          # regenerate route_classes.json
    uv run python scripts/extract_route_classes.py --check  # fail if out of sync or invalid
"""

import argparse
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
DEFAULT_SRC = ROOT / "route-classes.md"
DEFAULT_DEST = ROOT / "launchpad_mcp/data/route_classes.json"
VALID_CLASSES = frozenset({"platform", "adlc", "console", "excluded"})
ROW = re.compile(
    r"^\|\s*(GET|POST|PUT|PATCH|DELETE)\s*\|\s*(\S+)\s*\|\s*(\S+)\s*\|\s*([^|]*?)\s*\|$"
)


def parse_table(src: pathlib.Path) -> list[dict]:
    out: list[dict] = []
    seen_entries: set[tuple[str, str, str]] = set()
    by_route: dict[tuple[str, str], list[tuple[str, list[str] | None]]] = {}

    for lineno, line in enumerate(src.read_text("utf-8").splitlines(), start=1):
        m = ROW.match(line)
        if not m:
            continue
        method, path, cls, actions_raw = m.groups()
        if cls not in VALID_CLASSES:
            raise ValueError(f"{src}:{lineno}: invalid class {cls!r}")
        key3 = (method, path, cls)
        if key3 in seen_entries:
            raise ValueError(f"{src}:{lineno}: duplicate classification for {key3}")
        seen_entries.add(key3)
        acts: list[str] | None = None
        cleaned = actions_raw.strip()
        if cleaned and cleaned != "-":
            acts = sorted(a.strip() for a in cleaned.split(",") if a.strip())
        by_route.setdefault((method, path), []).append((cls, acts))
        out.append({"method": method, "path": path, "class": cls, "actions": acts})

    # Verify split /action routes never share overlapping action names across classes.
    for route, entries in by_route.items():
        if len(entries) > 1:
            used: set[str] = set()
            for cls, acts in entries:
                if not acts:
                    raise ValueError(
                        f"route {route} has multiple classes ({cls}) without explicit actions"
                    )
                overlap = used & set(acts)
                if overlap:
                    raise ValueError(f"route {route} has overlapping actions: {sorted(overlap)}")
                used |= set(acts)

    return out


def render_json(rows: list[dict]) -> str:
    return json.dumps(rows, ensure_ascii=False, indent=1) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Generate or verify route_classes.json.")
    ap.add_argument("src", nargs="?", type=pathlib.Path, default=DEFAULT_SRC)
    ap.add_argument("--out", type=pathlib.Path, default=DEFAULT_DEST)
    ap.add_argument("--check", action="store_true", help="Exit non-zero if JSON is out of sync.")
    args = ap.parse_args(argv)

    rows = parse_table(args.src)
    rendered = render_json(rows)
    if args.check:
        current = args.out.read_text("utf-8") if args.out.exists() else ""
        if current != rendered:
            print(
                f"{args.out} is out of sync with {args.src}; "
                "run `uv run python scripts/extract_route_classes.py`",
                file=sys.stderr,
            )
            return 1
        print(f"OK: {args.out} matches {args.src} ({len(rows)} entries)")
        return 0

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(rendered, "utf-8")
    counts: dict[str, int] = {}
    for r in rows:
        counts[r["class"]] = counts.get(r["class"], 0) + 1
    print(args.out, len(rows), counts)
    return 0


if __name__ == "__main__":
    sys.exit(main())
