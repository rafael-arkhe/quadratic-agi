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
    duplicates: list[str] = []
    reported: set[str] = set()
    for entry in entries:
        if entry in seen and entry not in reported:
            reported.add(entry)
            duplicates.append(entry)
        seen.add(entry)
    return duplicates


def _has_glob_magic(pattern: str) -> bool:
    return any(ch in pattern for ch in "*?[")


def _load_workspace_lists(workspace_dir: Path) -> tuple[list[str], list[str]]:
    manifest_path = workspace_dir / "Cargo.toml"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Manifesto do workspace não encontrado: {manifest_path}")

    data = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
    workspace = data.get("workspace", {})
    if not isinstance(workspace, dict):
        workspace = {}
    raw_members = workspace.get("members", [])
    raw_exclude = workspace.get("exclude", [])

    members = (
        [_normalize_entry(item) for item in raw_members if isinstance(item, str)]
        if isinstance(raw_members, list)
        else []
    )
    exclude = (
        [_normalize_entry(item) for item in raw_exclude if isinstance(item, str)]
        if isinstance(raw_exclude, list)
        else []
    )
    return members, exclude


def _matches_any(rel_path: str, patterns: list[str]) -> bool:
    return any(fnmatch.fnmatch(rel_path, pattern) for pattern in patterns)


def _crate_declares_workspace(crate_manifest: Path) -> bool:
    data = tomllib.loads(crate_manifest.read_text(encoding="utf-8"))
    return isinstance(data.get("workspace"), dict)


def find_undeclared_crates(workspace_dir: Path) -> tuple[list[str], list[str]]:
    """Retorna `(all_crates, missing_crates)` como caminhos POSIX relativos ao workspace raiz."""
    members, exclude = _load_workspace_lists(workspace_dir)
    declared_patterns = [*members, *exclude]

    crates_dir = workspace_dir / ARKHE_CRATES_SUBDIR
    all_crates: list[str] = []
    missing_crates: list[str] = []

    if not crates_dir.is_dir():
        return all_crates, missing_crates

    for crate_manifest in sorted(crates_dir.glob("*/Cargo.toml")):
        rel_path = crate_manifest.parent.relative_to(workspace_dir).as_posix()
        all_crates.append(rel_path)
        if not _matches_any(rel_path, declared_patterns):
            missing_crates.append(rel_path)

    return all_crates, missing_crates


def validate_workspace_invariants(workspace_dir: Path) -> tuple[list[str], list[str]]:
    """Valida invariantes do workspace raiz para `arkhe/crates/*`.

    Retorna `(all_crates, errors)` verificando:
    1. Presença de cada crate em `arkhe/crates/*/Cargo.toml` em `members` ou `exclude`.
    2. Ausência de entradas duplicadas em `workspace.members` ou `workspace.exclude`.
    3. Ausência de interseção/sobreposição entre `workspace.members` e `workspace.exclude`.
    4. Proibição de `[workspace]` aninhado em crates declaradas como membros.
    5. Exigência de `[workspace]` em crates excluídas que mantêm `Cargo.lock` próprio.
    """
    members, exclude = _load_workspace_lists(workspace_dir)
    manifest_display = workspace_dir / "Cargo.toml"
    errors: list[str] = []

    for dup in _find_duplicates(members):
        errors.append(f"entrada duplicada em workspace.members de '{manifest_display}': {dup}")

    for dup in _find_duplicates(exclude):
        errors.append(f"entrada duplicada em workspace.exclude de '{manifest_display}': {dup}")

    direct_overlap = sorted(set(members) & set(exclude))
    for item in direct_overlap:
        errors.append(
            f"sobreposição entre workspace.members e workspace.exclude em '{manifest_display}': {item}"
        )
    reported_overlap = set(direct_overlap)

    crates_dir = workspace_dir / ARKHE_CRATES_SUBDIR
    all_crates: list[str] = []
    checked_member_manifests: set[Path] = set()
    checked_excluded_manifests: set[Path] = set()

    if crates_dir.is_dir():
        for crate_manifest in sorted(crates_dir.glob("*/Cargo.toml")):
            rel_path = crate_manifest.parent.relative_to(workspace_dir).as_posix()
            all_crates.append(rel_path)
            in_members = _matches_any(rel_path, members)
            in_exclude = _matches_any(rel_path, exclude)

            if not in_members and not in_exclude:
                errors.append(
                    f"crate em '{workspace_dir / ARKHE_CRATES_SUBDIR}' ausente de "
                    f"workspace.members ou workspace.exclude em '{manifest_display}': {rel_path}"
                )
                continue

            if in_members and in_exclude and rel_path not in reported_overlap:
                reported_overlap.add(rel_path)
                errors.append(
                    f"sobreposição entre workspace.members e workspace.exclude em "
                    f"'{manifest_display}': {rel_path}"
                )

            if in_members:
                checked_member_manifests.add(crate_manifest.resolve())
                if _crate_declares_workspace(crate_manifest):
                    errors.append(
                        f"membro '{rel_path}' declara [workspace] aninhado em "
                        f"'{rel_path}/Cargo.toml' (proibido para membros do workspace raiz)"
                    )

            if in_exclude:
                checked_excluded_manifests.add(crate_manifest.resolve())
                has_lockfile = (crate_manifest.parent / "Cargo.lock").is_file()
                if has_lockfile and not _crate_declares_workspace(crate_manifest):
                    errors.append(
                        f"crate excluída '{rel_path}' mantém Cargo.lock próprio, mas não "
                        f"declara [workspace] em '{rel_path}/Cargo.toml'"
                    )

    root_manifest_resolved = manifest_display.resolve()
    for entry in members:
        if _has_glob_magic(entry):
            continue
        member_manifest = workspace_dir / entry / "Cargo.toml"
        if not member_manifest.is_file():
            continue
        resolved = member_manifest.resolve()
        if resolved == root_manifest_resolved or resolved in checked_member_manifests:
            continue
        checked_member_manifests.add(resolved)
        if _crate_declares_workspace(member_manifest):
            errors.append(
                f"membro '{entry}' declara [workspace] aninhado em "
                f"'{entry}/Cargo.toml' (proibido para membros do workspace raiz)"
            )

    for entry in exclude:
        if _has_glob_magic(entry):
            continue
        excluded_manifest = workspace_dir / entry / "Cargo.toml"
        if not excluded_manifest.is_file():
            continue
        resolved = excluded_manifest.resolve()
        if resolved == root_manifest_resolved or resolved in checked_excluded_manifests:
            continue
        checked_excluded_manifests.add(resolved)
        has_lockfile = (excluded_manifest.parent / "Cargo.lock").is_file()
        if has_lockfile and not _crate_declares_workspace(excluded_manifest):
            errors.append(
                f"crate excluída '{entry}' mantém Cargo.lock próprio, mas não "
                f"declara [workspace] em '{entry}/Cargo.toml'"
            )

    return all_crates, errors


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    workspace_dir = Path(args[0]) if args else DEFAULT_WORKSPACE_DIR

    try:
        all_crates, errors = validate_workspace_invariants(workspace_dir)
    except (FileNotFoundError, tomllib.TOMLDecodeError) as exc:
        print(f"ERRO: {exc}", file=sys.stderr)
        return 1

    crates_display = workspace_dir / ARKHE_CRATES_SUBDIR
    if errors:
        print(
            f"ERRO: violações de invariantes do workspace em '{workspace_dir / 'Cargo.toml'}':",
            file=sys.stderr,
        )
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(
        f"OK: todos os {len(all_crates)} membros de '{crates_display}' "
        f"estão declarados sem conflitos em '{workspace_dir / 'Cargo.toml'}'."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
