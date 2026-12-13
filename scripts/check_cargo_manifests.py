#!/usr/bin/env python3
"""Pre-merge guardrail for Cargo manifests and unresolved git conflict markers.

Validates:
1. Every Cargo.toml in the repository parses cleanly with Python 3.12+ tomllib
   (which rejects duplicate TOML keys, duplicate tables, and syntax errors).
2. Every Cargo workspace defines unique [package].name values across all
   resolved workspace members.
3. No tracked text file contains unresolved git merge conflict markers.

Uses only the Python 3.12+ standard library.
"""

from __future__ import annotations

import argparse
import fnmatch
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

SKIP_DIRS = frozenset(
    {
        ".git",
        "target",
        "node_modules",
        ".venv",
        "venv",
        ".lake",
        "dist",
        "build",
        ".next",
        "__pycache__",
        "archive",
    }
)

# Construct conflict marker patterns dynamically so this script does not contain
# literal 7-character conflict markers.
_LEFT_MARKER = "<" * 7
_MID_MARKER = "=" * 7
_BASE_MARKER = "|" * 7
_RIGHT_MARKER = ">" * 7

_CONFLICT_START_RE = re.compile(rf"^{re.escape(_LEFT_MARKER)}(?: .*)?$")
_CONFLICT_BASE_RE = re.compile(rf"^{re.escape(_BASE_MARKER)}(?: .*)?$")
_CONFLICT_MID_RE = re.compile(rf"^{re.escape(_MID_MARKER)}$")
_CONFLICT_END_RE = re.compile(rf"^{re.escape(_RIGHT_MARKER)}(?: .*)?$")


def iter_cargo_manifests(repo_root: Path) -> list[Path]:
    """Return all Cargo.toml paths under repo_root, skipping build/vendor dirs."""
    manifests: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(repo_root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        if "Cargo.toml" in filenames:
            manifests.append(Path(dirpath) / "Cargo.toml")
    return manifests


def expand_workspace_members(
    workspace_dir: Path,
    members: list[str],
    excludes: list[str],
) -> tuple[list[Path], list[str]]:
    """Expand [workspace].members globs relative to workspace_dir."""
    resolved: list[Path] = []
    errors: list[str] = []
    seen: set[Path] = set()

    def is_excluded(rel_posix: str) -> bool:
        for pat in excludes:
            norm = pat.rstrip("/")
            if fnmatch.fnmatch(rel_posix, norm) or rel_posix.startswith(norm + "/"):
                return True
        return False

    for pattern in members:
        norm_pattern = pattern.rstrip("/")
        if any(ch in norm_pattern for ch in "*?["):
            matches = sorted(workspace_dir.glob(norm_pattern))
            dir_matches = [m for m in matches if m.is_dir()]
            if not dir_matches:
                errors.append(
                    f"{workspace_dir / 'Cargo.toml'}: workspace member glob "
                    f"{pattern!r} matched no directories"
                )
                continue
            for match in dir_matches:
                rel_posix = match.relative_to(workspace_dir).as_posix()
                if is_excluded(rel_posix):
                    continue
                manifest = match / "Cargo.toml"
                if manifest.is_file() and manifest not in seen:
                    seen.add(manifest)
                    resolved.append(manifest)
        else:
            member_dir = workspace_dir / norm_pattern
            rel_posix = Path(norm_pattern).as_posix()
            if is_excluded(rel_posix):
                continue
            manifest = member_dir / "Cargo.toml"
            if not manifest.is_file():
                errors.append(
                    f"{workspace_dir / 'Cargo.toml'}: workspace member "
                    f"{pattern!r} is missing {manifest.relative_to(workspace_dir)}"
                )
                continue
            if manifest not in seen:
                seen.add(manifest)
                resolved.append(manifest)

    return resolved, errors


def check_manifests(repo_root: Path) -> tuple[list[str], int, int]:
    """Validate TOML syntax/uniqueness and workspace member package uniqueness."""
    manifests = iter_cargo_manifests(repo_root)
    parsed: dict[Path, dict] = {}
    errors: list[str] = []

    for manifest in manifests:
        rel = manifest.relative_to(repo_root).as_posix()
        try:
            raw = manifest.read_text(encoding="utf-8")
        except OSError as exc:
            errors.append(f"{rel}: failed to read file: {exc}")
            continue
        try:
            data = tomllib.loads(raw)
        except tomllib.TOMLDecodeError as exc:
            errors.append(f"{rel}: TOML parse error (invalid syntax or duplicate key): {exc}")
            continue
        parsed[manifest] = data

    workspace_count = 0
    for manifest, data in parsed.items():
        workspace = data.get("workspace")
        if not isinstance(workspace, dict):
            continue
        members = workspace.get("members")
        if not isinstance(members, list):
            continue
        workspace_count += 1
        excludes = workspace.get("exclude", [])
        if not isinstance(excludes, list):
            excludes = []

        workspace_dir = manifest.parent
        rel_ws = manifest.relative_to(repo_root).as_posix()
        member_manifests, expand_errors = expand_workspace_members(
            workspace_dir,
            [str(m) for m in members],
            [str(e) for e in excludes],
        )
        errors.extend(expand_errors)

        pkg_owners: dict[str, str] = {}
        # Include root package if this workspace manifest is also a package.
        root_pkg = data.get("package")
        if isinstance(root_pkg, dict) and isinstance(root_pkg.get("name"), str):
            pkg_owners[root_pkg["name"]] = rel_ws

        for member_manifest in member_manifests:
            rel_member = member_manifest.relative_to(repo_root).as_posix()
            member_data = parsed.get(member_manifest)
            if member_data is None:
                # Could happen if member was skipped or failed to parse above.
                try:
                    member_data = tomllib.loads(member_manifest.read_text(encoding="utf-8"))
                except (OSError, tomllib.TOMLDecodeError):
                    continue
            pkg = member_data.get("package")
            if not isinstance(pkg, dict) or not isinstance(pkg.get("name"), str):
                errors.append(
                    f"{rel_ws}: workspace member {rel_member} has no [package].name"
                )
                continue
            pkg_name = pkg["name"]
            if pkg_name in pkg_owners and pkg_owners[pkg_name] != rel_member:
                errors.append(
                    f"{rel_ws}: duplicate workspace package name {pkg_name!r} "
                    f"in {pkg_owners[pkg_name]} and {rel_member}"
                )
            else:
                pkg_owners[pkg_name] = rel_member

    return errors, len(manifests), workspace_count


def iter_tracked_files(repo_root: Path) -> list[Path]:
    """Return tracked files via git ls-files, falling back to os.walk."""
    if (repo_root / ".git").exists():
        proc = subprocess.run(
            ["git", "-C", str(repo_root), "ls-files", "-z"],
            capture_output=True,
            check=False,
        )
        if proc.returncode == 0:
            files: list[Path] = []
            for entry in proc.stdout.split(b"\x00"):
                if not entry:
                    continue
                rel_str = entry.decode("utf-8", errors="surrogateescape")
                parts = Path(rel_str).parts
                if any(part in SKIP_DIRS for part in parts):
                    continue
                path = repo_root / rel_str
                if path.is_file() and not path.is_symlink():
                    files.append(path)
            return files

    files = []
    for dirpath, dirnames, filenames in os.walk(repo_root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            path = Path(dirpath) / name
            if path.is_file() and not path.is_symlink():
                files.append(path)
    return files


def check_conflict_markers(repo_root: Path) -> tuple[list[str], int]:
    """Scan text files for unresolved git merge conflict markers."""
    files = iter_tracked_files(repo_root)
    errors: list[str] = []
    scanned = 0

    for path in files:
        try:
            with path.open("rb") as fh:
                head = fh.read(8192)
                if b"\x00" in head:
                    continue
                rest = fh.read()
        except OSError:
            continue

        try:
            text = (head + rest).decode("utf-8")
        except UnicodeDecodeError:
            continue

        scanned += 1
        rel = path.relative_to(repo_root).as_posix()
        in_conflict = False
        for lineno, line in enumerate(text.splitlines(), start=1):
            if _CONFLICT_START_RE.match(line):
                in_conflict = True
                errors.append(
                    f"{rel}:{lineno}: unresolved git conflict start marker ({_LEFT_MARKER})"
                )
            elif in_conflict and _CONFLICT_BASE_RE.match(line):
                errors.append(
                    f"{rel}:{lineno}: unresolved git conflict base marker ({_BASE_MARKER})"
                )
            elif in_conflict and _CONFLICT_MID_RE.match(line):
                errors.append(
                    f"{rel}:{lineno}: unresolved git conflict separator ({_MID_MARKER})"
                )
            elif _CONFLICT_END_RE.match(line):
                in_conflict = False
                errors.append(
                    f"{rel}:{lineno}: unresolved git conflict end marker ({_RIGHT_MARKER})"
                )

    return errors, scanned


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate Cargo.toml manifests, workspace uniqueness, and conflict markers."
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Repository root directory to validate (default: parent of scripts/).",
    )
    args = parser.parse_args(argv)
    repo_root = args.repo_root.resolve()

    manifest_errors, manifest_count, workspace_count = check_manifests(repo_root)
    conflict_errors, scanned_files = check_conflict_markers(repo_root)
    all_errors = manifest_errors + conflict_errors

    if all_errors:
        for err in all_errors:
            print(f"ERROR: {err}", file=sys.stderr)
        print(
            f"FAILED: {len(all_errors)} issue(s) found across "
            f"{manifest_count} Cargo.toml manifest(s), {workspace_count} workspace(s), "
            f"and {scanned_files} scanned file(s).",
            file=sys.stderr,
        )
        return 1

    print(
        f"OK: validated {manifest_count} Cargo.toml manifest(s) across "
        f"{workspace_count} workspace(s) and scanned {scanned_files} file(s) "
        "for conflict markers."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
