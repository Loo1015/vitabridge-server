#!/usr/bin/env python3
"""Exports (or verifies) the deterministic OpenAPI v1 contract snapshot.

Usage:
    python scripts/export_openapi.py          # write contracts/openapi.v1.json
    python scripts/export_openapi.py --check  # exit non-zero if snapshot drifted
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.config import Settings  # noqa: E402
from app.main import create_app  # noqa: E402

SNAPSHOT_PATH = ROOT / "contracts" / "openapi.v1.json"


def build_openapi_json() -> str:
    app = create_app(
        Settings(
            app_env="development",
            jwt_secret="openapi-export-placeholder-secret-32b",
            database_url="sqlite+aiosqlite:///:memory:",
            data_encryption_key="",
        )
    )
    return json.dumps(app.openapi(), indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Export or verify OpenAPI v1 snapshot.")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Do not write; exit with code 1 if contracts/openapi.v1.json is out of date.",
    )
    args = parser.parse_args()

    rendered = build_openapi_json()
    if args.check:
        if not SNAPSHOT_PATH.exists():
            print(f"Missing snapshot: {SNAPSHOT_PATH}", file=sys.stderr)
            return 1
        current = SNAPSHOT_PATH.read_text(encoding="utf-8")
        if current != rendered:
            print(
                "OpenAPI snapshot drifted! Run `python scripts/export_openapi.py` "
                "and verify additive-only compatibility with VitaBridge Android "
                "(VitaBridgeCloudClient.kt / VitaBridgeCloudPayloadBuilder.kt).",
                file=sys.stderr,
            )
            return 1
        print(f"OK: {SNAPSHOT_PATH.relative_to(ROOT)} is up to date.")
        return 0

    SNAPSHOT_PATH.parent.mkdir(parents=True, exist_ok=True)
    SNAPSHOT_PATH.write_text(rendered, encoding="utf-8", newline="\n")
    print(f"Wrote {SNAPSHOT_PATH.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
