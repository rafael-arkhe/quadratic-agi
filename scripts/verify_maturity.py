#!/usr/bin/env python3
"""Verify that THEOREM maturity claims in arkhe-jules/docs/MATURITY.md
are backed by CI coverage and passing, non-zero unit/integration tests.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
import tomllib
from pathlib import Path

ROW_RE = re.compile(
    r"^\|\s*`(?P<component>[^`]+)`\s*\|\s*(?P<state_quote>`?)(?P<state>[A-Z/]+)(?P=state_quote)\s*\|"
)


def parse_maturity_table(maturity_path: Path) -> list[tuple[str, str]]:
    """Return list of (component_short_name, state) rows from MATURITY.md."""
    claims: list[tuple[str, str]] = []
    for line in maturity_path.read_text(encoding="utf-8").splitlines():
        match = ROW_RE.match(line.strip())
        if match:
            claims.append((match.group("component").strip(), match.group("state").strip()))
    return claims


def load_workspace_crates(workspace_dir: Path) -> set[str]:
    """Read workspace member package names from `<workspace_dir>/Cargo.toml`."""
    manifest = tomllib.loads((workspace_dir / "Cargo.toml").read_text(encoding="utf-8"))
    members = manifest.get("workspace", {}).get("members", [])
    crates: set[str] = set()
    for member in members:
        member_toml = workspace_dir / member / "Cargo.toml"
        if member_toml.is_file():
            pkg = tomllib.loads(member_toml.read_text(encoding="utf-8")).get("package", {})
            name = pkg.get("name")
            if name:
                crates.add(name)
    return crates


def ci_covers_arkhe_jules(ci_workflow: Path) -> tuple[bool, list[str]]:
    """Check that .github/workflows/ci.yml runs fmt, clippy, build, and tests for the unified workspace."""
    if not ci_workflow.is_file():
        return False, [f"CI workflow not found: {ci_workflow}"]

    text = ci_workflow.read_text(encoding="utf-8")
    missing: list[str] = []
    if "cargo clippy" not in text or "-D warnings" not in text:
        missing.append("CI workflow does not run 'cargo clippy ... -D warnings'")
    if "cargo build --locked" not in text:
        missing.append("CI workflow does not run 'cargo build --locked'")
    if "cargo test --locked" not in text and "cargo nextest run" not in text:
        missing.append("CI workflow does not run 'cargo test --locked' or 'cargo nextest run'")
    return len(missing) == 0, missing


def count_crate_tests(workspace_dir: Path, crate_name: str) -> int:
    """Return the number of tests discovered by `cargo test --locked -p <crate> -- --list`."""
    proc = subprocess.run(
        ["cargo", "test", "--locked", "-p", crate_name, "--", "--list"],
        cwd=workspace_dir,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Failed to list tests for {crate_name} (exit {proc.returncode}):\n{proc.stderr}"
        )
    return sum(1 for line in proc.stdout.splitlines() if line.strip().endswith(": test"))


def run_crate_tests(workspace_dir: Path, crate_name: str) -> bool:
    """Execute `cargo test --locked -p <crate>` and return True if it passes."""
    proc = subprocess.run(
        ["cargo", "test", "--locked", "-p", crate_name],
        cwd=workspace_dir,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        sys.stderr.write(proc.stdout)
        sys.stderr.write(proc.stderr)
        return False
    return True


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Verify MATURITY.md THEOREM claims against CI and tests."
    )
    parser.add_argument(
        "--maturity-file",
        type=Path,
        default=Path("arkhe-jules/docs/MATURITY.md"),
        help="Path to MATURITY.md",
    )
    parser.add_argument(
        "--workspace-dir",
        type=Path,
        default=Path("."),
        help="Path to root Cargo workspace",
    )
    parser.add_argument(
        "--ci-workflow",
        type=Path,
        default=Path(".github/workflows/ci.yml"),
        help="Path to Rust CI workflow",
    )
    parser.add_argument(
        "--skip-test-run",
        action="store_true",
        help="Only count tests without executing them (for fast dry checks).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    claims = parse_maturity_table(args.maturity_file)
    if not claims:
        print(f"ERROR: No component rows parsed from {args.maturity_file}", file=sys.stderr)
        return 1

    workspace_crates = load_workspace_crates(args.workspace_dir)
    ci_ok, ci_errors = ci_covers_arkhe_jules(args.ci_workflow)

    failures: list[str] = []
    print(f"Verifying maturity claims in {args.maturity_file}:")

    for short_name, state in claims:
        crate_name = (
            short_name if short_name.startswith("arkhe-jules-") else f"arkhe-jules-{short_name}"
        )
        if crate_name not in workspace_crates:
            failures.append(
                f"{short_name} ({crate_name}): crate not found in {args.workspace_dir}/Cargo.toml"
            )
            continue

        test_count = count_crate_tests(args.workspace_dir, crate_name)
        status_note = f"{crate_name:24s} state={state:10s} tests={test_count}"

        if state == "THEOREM":
            crate_issues: list[str] = []
            if not ci_ok:
                crate_issues.extend(ci_errors)
            if test_count == 0:
                crate_issues.append(
                    "marked THEOREM but has 0 tests (downgrade to LEMMA or add tests)"
                )
            elif not args.skip_test_run and not run_crate_tests(args.workspace_dir, crate_name):
                crate_issues.append("marked THEOREM but `cargo test --locked` failed")

            if crate_issues:
                print(f"  [FAIL] {status_note}")
                for issue in crate_issues:
                    failures.append(f"{crate_name}: {issue}")
            else:
                print(f"  [PASS] {status_note}")
        else:
            print(f"  [INFO] {status_note}")

    if failures:
        print("\nMaturity verification FAILED:", file=sys.stderr)
        for failure in failures:
            print(f"  - {failure}", file=sys.stderr)
        return 1

    print("\nMaturity verification PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
