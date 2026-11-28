"""Write the public OpenAPI spec (only `/v1/*`) to docs/openapi.json.

    python scripts/export_openapi.py            # rewrite docs/openapi.json
    python scripts/export_openapi.py --check    # exit 1 if docs/openapi.json is out of date

tests/test_openapi.py fails when the committed file drifts from the app, so re-run this after
changing anything in the public API.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "openapi.json"


def render() -> str:
    """The public spec as committed: 2-space indent, trailing newline."""
    os.environ.setdefault("OPENRESOLVE_DATABASE_URL", "sqlite://")  # never touch a real DB
    os.environ["OPENRESOLVE_DEV_MODE"] = "1"  # build the app from the demo config; the spec does not depend on it
    sys.path.insert(0, str(ROOT))
    from openresolve.main import create_app

    return json.dumps(create_app(init=False).openapi(), indent=2, ensure_ascii=False) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="fail if docs/openapi.json is stale")
    args = parser.parse_args(argv)
    spec = render()
    if args.check:
        if not OUT.exists() or OUT.read_text() != spec:
            print(f"{OUT.relative_to(ROOT)} is out of date; run: python scripts/export_openapi.py",
                  file=sys.stderr)
            return 1
        return 0
    OUT.write_text(spec)
    print(f"wrote {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
