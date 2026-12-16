#!/usr/bin/env python3
"""Verifica se cada crate em `arkhe/crates/*/Cargo.toml` está declarada em
`workspace.members` ou `workspace.exclude` do `Cargo.toml` raiz.
"""

from __future__ import annotations

import fnmatch
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_WORKSPACE_DIR = ROOT
ARKHE_CRATES_SUBDIR = Path("arkhe") / "crates"


def _normalize_entry(entry: str) -> str:
    cleaned = entry.strip().replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned.rstrip("/")


def _find_duplicates(entries: list[str]) -> list[str]:
    seen: set[str] = set()
    duplicates: set[str] = set()
    for entry in entries:
        if entry in seen:
            duplicates.add(entry)
        else:
            seen.add(entry)
    return sorted(duplicates)


def validate_workspace_members(
    workspace_dir: Path,
) -> tuple[list[str], list[str], list[str], list[str], list[str]]:
    """Valida `workspace.members` e `workspace.exclude` no `Cargo.toml` raiz.

    Retorna `(all_crates, missing_crates, duplicate_members, duplicate_exclude, overlapping_entries)`.
    """
    manifest_path = workspace_dir / "Cargo.toml"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Manifesto do workspace não encontrado: {manifest_path}")

    data = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
    workspace = data.get("workspace", {})
    raw_members = workspace.get("members", [])
    raw_exclude = workspace.get("exclude", [])

    norm_members = [_normalize_entry(item) for item in raw_members]
    norm_exclude = [_normalize_entry(item) for item in raw_exclude]

    duplicate_members = _find_duplicates(norm_members)
    duplicate_exclude = _find_duplicates(norm_exclude)
    overlap_set = set(norm_members) & set(norm_exclude)

    declared_patterns = [*norm_members, *norm_exclude]

    crates_dir = workspace_dir / ARKHE_CRATES_SUBDIR
    all_crates: list[str] = []
    missing_crates: list[str] = []

    if crates_dir.is_dir():
        for crate_manifest in sorted(crates_dir.glob("*/Cargo.toml")):
            rel_path = crate_manifest.parent.relative_to(workspace_dir).as_posix()
            all_crates.append(rel_path)
            in_members = any(fnmatch.fnmatch(rel_path, pattern) for pattern in norm_members)
            in_exclude = any(fnmatch.fnmatch(rel_path, pattern) for pattern in norm_exclude)
            if in_members and in_exclude:
                overlap_set.add(rel_path)
            if not any(fnmatch.fnmatch(rel_path, pattern) for pattern in declared_patterns):
                missing_crates.append(rel_path)

    return (
        all_crates,
        missing_crates,
        duplicate_members,
        duplicate_exclude,
        sorted(overlap_set),
    )


def find_undeclared_crates(workspace_dir: Path) -> tuple[list[str], list[str]]:
    """Retorna `(all_crates, missing_crates)` como caminhos POSIX relativos ao workspace raiz."""
    all_crates, missing_crates, _, _, _ = validate_workspace_members(workspace_dir)
    return all_crates, missing_crates


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    workspace_dir = Path(args[0]) if args else DEFAULT_WORKSPACE_DIR

    try:
        (
            all_crates,
            missing_crates,
            duplicate_members,
            duplicate_exclude,
            overlapping_entries,
        ) = validate_workspace_members(workspace_dir)
    except (FileNotFoundError, tomllib.TOMLDecodeError) as exc:
        print(f"ERRO: {exc}", file=sys.stderr)
        return 1

    crates_display = workspace_dir / ARKHE_CRATES_SUBDIR
    manifest_display = workspace_dir / "Cargo.toml"
    has_errors = False

    if duplicate_members:
        has_errors = True
        print(
            f"ERRO: entrada(s) duplicada(s) em workspace.members em '{manifest_display}':",
            file=sys.stderr,
        )
        for entry in duplicate_members:
            print(f"  - {entry}", file=sys.stderr)

    if duplicate_exclude:
        has_errors = True
        print(
            f"ERRO: entrada(s) duplicada(s) em workspace.exclude em '{manifest_display}':",
            file=sys.stderr,
        )
        for entry in duplicate_exclude:
            print(f"  - {entry}", file=sys.stderr)

    if overlapping_entries:
        has_errors = True
        print(
            f"ERRO: sobreposição entre workspace.members e workspace.exclude em '{manifest_display}':",
            file=sys.stderr,
        )
        for entry in overlapping_entries:
            print(f"  - {entry}", file=sys.stderr)

    if missing_crates:
        has_errors = True
        print(
            f"ERRO: crate(s) em '{crates_display}' ausente(s) de "
            f"workspace.members ou workspace.exclude em '{manifest_display}':",
            file=sys.stderr,
        )
        for rel_path in missing_crates:
            print(f"  - {rel_path}", file=sys.stderr)

    if has_errors:
        return 1

    print(
        f"OK: todos os {len(all_crates)} membros de '{crates_display}' "
        f"estão declarados em '{manifest_display}' sem duplicatas ou sobreposições."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
