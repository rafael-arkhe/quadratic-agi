#!/usr/bin/env python3
"""Validate reprotest-allowlist.toml, discover Debian packages, and gate failures."""

from __future__ import annotations

import argparse
import datetime as dt
import sys
import tomllib
from pathlib import Path
from typing import Any

REQUIRED_FIELDS = ("name", "reason", "deadline", "issue", "owner")


def discover_debian_packages(packages_dir: Path) -> list[str]:
    """Return sorted directory names under packages_dir that contain debian/control."""
    if not packages_dir.is_dir():
        return []
    found: list[str] = []
    for entry in sorted(packages_dir.iterdir(), key=lambda p: p.name):
        if entry.is_dir() and (entry / "debian" / "control").is_file():
            found.append(entry.name)
    return found


def load_and_validate_allowlist(
    allowlist_path: Path,
    packages_dir: Path,
    today: dt.date,
) -> tuple[dict[str, dict[str, str]], list[str]]:
    """Parse and validate reprotest-allowlist.toml.

    Returns (active_entries_by_name, errors).
    """
    errors: list[str] = []
    entries: dict[str, dict[str, str]] = {}

    if not allowlist_path.is_file():
        return entries, [f"Allowlist file not found: {allowlist_path}"]

    try:
        with allowlist_path.open("rb") as fh:
            data: Any = tomllib.load(fh)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        return entries, [f"Failed to parse {allowlist_path}: {exc}"]

    if not isinstance(data, dict):
        return entries, [f"Invalid TOML root in {allowlist_path}: expected table"]

    raw_packages = data.get("package", [])
    if not isinstance(raw_packages, list):
        return entries, ["'package' must be an array of tables ([[package]])"]

    for idx, item in enumerate(raw_packages, start=1):
        prefix = f"[[package]] entry #{idx}"
        if not isinstance(item, dict):
            errors.append(f"{prefix}: expected table")
            continue

        entry: dict[str, str] = {}
        entry_valid = True
        for field in REQUIRED_FIELDS:
            value = item.get(field)
            if not isinstance(value, str) or not value.strip():
                errors.append(f"{prefix}: missing or empty required field '{field}'")
                entry_valid = False
            else:
                entry[field] = value.strip()

        if not entry_valid:
            continue

        name = entry["name"]
        if "/" in name or "\\" in name or name in {".", ".."} or ".." in name:
            errors.append(f"{prefix}: invalid package name '{name}'")
            continue

        if name in entries:
            errors.append(f"{prefix}: duplicate allowlist entry for package '{name}'")
            continue

        try:
            deadline = dt.date.fromisoformat(entry["deadline"])
        except ValueError:
            errors.append(
                f"{prefix} ({name}): invalid ISO deadline '{entry['deadline']}' (expected YYYY-MM-DD)"
            )
            continue

        if deadline < today:
            errors.append(
                f"{prefix} ({name}): allowlist deadline {deadline.isoformat()} expired "
                f"(today is {today.isoformat()}, issue={entry['issue']}, owner={entry['owner']})"
            )
            continue

        pkg_dir = packages_dir / name
        if not pkg_dir.is_dir():
            errors.append(
                f"{prefix} ({name}): package directory '{pkg_dir}' does not exist"
            )
            continue

        if not (pkg_dir / "debian" / "control").is_file():
            errors.append(
                f"{prefix} ({name}): package directory '{pkg_dir}' is missing debian/control"
            )
            continue

        entries[name] = entry

    return entries, errors


def parse_today(raw: str | None) -> dt.date:
    if raw is None:
        return dt.datetime.now(dt.timezone.utc).date()
    return dt.date.fromisoformat(raw)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate reprotest-allowlist.toml and gate reprotest failures."
    )
    parser.add_argument(
        "--allowlist",
        type=Path,
        default=Path("reprotest-allowlist.toml"),
        help="Path to reprotest-allowlist.toml (default: reprotest-allowlist.toml)",
    )
    parser.add_argument(
        "--packages-dir",
        type=Path,
        default=Path("packages"),
        help="Path to packages directory (default: packages)",
    )
    parser.add_argument(
        "--today",
        type=str,
        default=None,
        help="Override current UTC date (YYYY-MM-DD) for testing",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("validate", help="Validate reprotest-allowlist.toml")
    discover_parser = subparsers.add_parser(
        "discover", help="Print discovered Debian package names under packages/"
    )
    discover_parser.add_argument(
        "--fail-on-empty",
        "--require-packages",
        dest="fail_on_empty",
        action="store_true",
        help="Fail closed (exit 1) when zero Debian packages (packages/*/debian/control) are discovered",
    )
    check_parser = subparsers.add_parser(
        "check-failure",
        help="Gate a reprotest failure against active allowlist entries",
    )
    check_parser.add_argument(
        "--package",
        required=True,
        help="Name of the package that failed reprotest",
    )

    args = parser.parse_args(argv)

    if args.command == "discover":
        discovered = discover_debian_packages(args.packages_dir)
        if not discovered and args.fail_on_empty:
            print(
                f"ERROR: no Debian packages ({args.packages_dir}/*/debian/control) "
                f"discovered. Failing closed.",
                file=sys.stderr,
            )
            return 1
        for pkg in discovered:
            print(pkg)
        return 0

    try:
        today = parse_today(args.today)
    except ValueError as exc:
        print(f"ERROR: invalid --today date: {exc}", file=sys.stderr)
        return 2

    entries, errors = load_and_validate_allowlist(
        args.allowlist, args.packages_dir, today
    )
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    if args.command == "validate":
        print(
            f"OK: {args.allowlist} is valid ({len(entries)} active allowlist "
            f"{'entry' if len(entries) == 1 else 'entries'})."
        )
        return 0

    if args.command == "check-failure":
        pkg = args.package.strip()
        if pkg in entries:
            entry = entries[pkg]
            print(
                f"WARNING: reprotest failure for '{pkg}' is temporarily allowlisted "
                f"until {entry['deadline']} (issue={entry['issue']}, "
                f"owner={entry['owner']}): {entry['reason']}",
                file=sys.stderr,
            )
            return 0
        print(
            f"ERROR: reprotest failed for '{pkg}', which is not covered by an active "
            f"entry in {args.allowlist}.",
            file=sys.stderr,
        )
        return 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
