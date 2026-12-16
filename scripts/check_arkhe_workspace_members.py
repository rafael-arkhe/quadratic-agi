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


def _has_glob_magic(pattern: str) -> bool:
    return any(ch in pattern for ch in ("*", "?", "["))


def _find_duplicates(entries: list[str]) -> list[str]:
    seen: set[str] = set()
    duplicates: list[str] = []
    for entry in entries:
        if entry in seen and entry not in duplicates:
            duplicates.append(entry)
        seen.add(entry)
    return duplicates


def _resolve_member_dirs(
    workspace_dir: Path,
    norm_members: list[str],
    norm_exclude: list[str],
) -> list[Path]:
    resolved: list[Path] = []
    seen: set[Path] = set()
    ws_resolved = workspace_dir.resolve()

    for entry in norm_members:
        if _has_glob_magic(entry):
            for match in sorted(workspace_dir.glob(entry)):
                if not match.is_dir():
                    continue
                rel_posix = match.relative_to(workspace_dir).as_posix()
                if any(fnmatch.fnmatch(rel_posix, excl) for excl in norm_exclude):
                    continue
                candidate = match.resolve()
                if candidate != ws_resolved and candidate not in seen:
                    seen.add(candidate)
                    resolved.append(candidate)
        else:
            candidate = (workspace_dir / entry).resolve()
            if candidate != ws_resolved and candidate not in seen:
                seen.add(candidate)
                resolved.append(candidate)

    return resolved


def validate_workspace_structure(workspace_dir: Path) -> list[str]:
    """Valida a integridade estrutural de `[workspace]` em `Cargo.toml`.

    Verifica:
    1. Ausência de entradas duplicadas em `workspace.members` e `workspace.exclude`.
    2. Ausência de sobreposição entre `workspace.members` e `workspace.exclude`.
    3. Ausência de seção `[workspace]` aninhada em qualquer crate listada em `workspace.members`.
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

    errors: list[str] = []

    for dup in _find_duplicates(norm_members):
        errors.append(f"entrada duplicada em workspace.members: '{dup}'")

    for dup in _find_duplicates(norm_exclude):
        errors.append(f"entrada duplicada em workspace.exclude: '{dup}'")

    for overlap in sorted(set(norm_members) & set(norm_exclude)):
        errors.append(f"sobreposição entre workspace.members e workspace.exclude: '{overlap}'")

    ws_resolved = workspace_dir.resolve()
    for member_dir in _resolve_member_dirs(workspace_dir, norm_members, norm_exclude):
        member_manifest = member_dir / "Cargo.toml"
        if not member_manifest.is_file():
            continue
        member_data = tomllib.loads(member_manifest.read_text(encoding="utf-8"))
        if isinstance(member_data.get("workspace"), dict):
            try:
                rel_manifest = member_manifest.relative_to(ws_resolved).as_posix()
            except ValueError:
                rel_manifest = str(member_manifest)
            errors.append(f"membro declara [workspace] aninhado em '{rel_manifest}'")

    return errors


def find_undeclared_crates(workspace_dir: Path) -> tuple[list[str], list[str]]:
    """Retorna `(all_crates, missing_crates)` como caminhos POSIX relativos ao workspace raiz."""
    manifest_path = workspace_dir / "Cargo.toml"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Manifesto do workspace não encontrado: {manifest_path}")

    data = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
    workspace = data.get("workspace", {})
    raw_members = workspace.get("members", [])
    raw_exclude = workspace.get("exclude", [])

    declared_patterns = [_normalize_entry(item) for item in (*raw_members, *raw_exclude)]

    crates_dir = workspace_dir / ARKHE_CRATES_SUBDIR
    all_crates: list[str] = []
    missing_crates: list[str] = []

    if not crates_dir.is_dir():
        return all_crates, missing_crates

    for crate_manifest in sorted(crates_dir.glob("*/Cargo.toml")):
        rel_path = crate_manifest.parent.relative_to(workspace_dir).as_posix()
        all_crates.append(rel_path)
        if not any(fnmatch.fnmatch(rel_path, pattern) for pattern in declared_patterns):
            missing_crates.append(rel_path)

    return all_crates, missing_crates


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    workspace_dir = Path(args[0]) if args else DEFAULT_WORKSPACE_DIR

    try:
        structure_errors = validate_workspace_structure(workspace_dir)
        all_crates, missing_crates = find_undeclared_crates(workspace_dir)
    except (FileNotFoundError, tomllib.TOMLDecodeError) as exc:
        print(f"ERRO: {exc}", file=sys.stderr)
        return 1

    manifest_display = workspace_dir / "Cargo.toml"
    if structure_errors:
        print(
            f"ERRO: conflito(s) estrutural(is) no workspace em '{manifest_display}':",
            file=sys.stderr,
        )
        for err in structure_errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    crates_display = workspace_dir / ARKHE_CRATES_SUBDIR
    if missing_crates:
        print(
            f"ERRO: crate(s) em '{crates_display}' ausente(s) de "
            f"workspace.members ou workspace.exclude em '{manifest_display}':",
            file=sys.stderr,
        )
        for rel_path in missing_crates:
            print(f"  - {rel_path}", file=sys.stderr)
        return 1

    print(
        f"OK: todos os {len(all_crates)} membros de '{crates_display}' "
        f"estão declarados sem conflitos estruturais em '{manifest_display}'."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
