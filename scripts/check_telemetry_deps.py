#!/usr/bin/env python3
"""Verify that every active runtime service binary crate in quadratic-agi depends on
`arkhe-telemetry`, and that non-HTTP daemons do not pull in `axum`.
"""

from __future__ import annotations

import pathlib
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent

RUNTIME_SERVICES: list[tuple[str, bool]] = [
    ("arkhe-jules/crates/arkhe-jules-daemon", False),
]


def main() -> int:
    errors: list[str] = []

    for rel_dir, is_http in RUNTIME_SERVICES:
        manifest_path = ROOT / rel_dir / "Cargo.toml"
        if not manifest_path.is_file():
            errors.append(f"missing manifest: {rel_dir}/Cargo.toml")
            continue

        data = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
        deps = data.get("dependencies", {})

        if "arkhe-telemetry" not in deps:
            errors.append(f"{rel_dir}: missing `arkhe-telemetry` dependency")
            continue

        telemetry_dep = deps["arkhe-telemetry"]
        features = (
            telemetry_dep.get("features", [])
            if isinstance(telemetry_dep, dict)
            else []
        )

        if not is_http:
            if "axum" in features:
                errors.append(
                    f"{rel_dir}: non-HTTP daemon must not enable `axum` feature on `arkhe-telemetry`"
                )
            if "axum" in deps:
                errors.append(
                    f"{rel_dir}: non-HTTP daemon must not depend on `axum`"
                )

        if "tracing-subscriber" in deps:
            errors.append(
                f"{rel_dir}: must use `arkhe-telemetry` instead of direct `tracing-subscriber` dependency"
            )

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    print(
        f"OK: verified arkhe-telemetry dependency contract across {len(RUNTIME_SERVICES)} runtime services."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
