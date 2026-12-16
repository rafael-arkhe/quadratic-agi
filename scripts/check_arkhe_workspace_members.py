#!/usr/bin/env python3
"""Verifica se cada crate em `arkhe/crates/*/Cargo.toml` está declarada em
`workspace.members` ou `workspace.exclude` do `Cargo.toml` raiz e valida
invariantes do workspace Cargo.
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


def _resolve_member_manifests(
    workspace_dir: Path,
    normalized_members: list[str],
    normalized_exclude: list[str],
) -> list[tuple[str, Path]]:
    root_manifest_resolved = (workspace_dir / "Cargo.toml").resolve()
    resolved: dict[str, Path] = {}
    ws_resolved = workspace_dir.resolve()
    for pattern in normalized_members:
        if _has_glob_magic(pattern):
            for candidate in sorted(workspace_dir.glob(pattern)):
                if not candidate.is_dir() or candidate.resolve() == ws_resolved:
                    continue
                rel_path = candidate.relative_to(workspace_dir).as_posix()
                if _matches_any(rel_path, normalized_exclude):
                    continue
                manifest = candidate / "Cargo.toml"
                if manifest.is_file() and manifest.resolve() != root_manifest_resolved:
                    resolved[rel_path] = manifest
        else:
            candidate = workspace_dir / pattern
            if candidate.resolve() == ws_resolved:
                continue
            manifest = candidate / "Cargo.toml"
            if manifest.is_file() and manifest.resolve() != root_manifest_resolved:
                resolved[pattern] = manifest
    return sorted(resolved.items())


def _resolve_excluded_manifests(
    workspace_dir: Path,
    normalized_exclude: list[str],
) -> list[tuple[str, Path]]:
    root_manifest_resolved = (workspace_dir / "Cargo.toml").resolve()
    resolved: dict[str, Path] = {}
    for pattern in normalized_exclude:
        if _has_glob_magic(pattern):
            for candidate in sorted(workspace_dir.glob(pattern)):
                if not candidate.is_dir():
                    continue
                rel_path = candidate.relative_to(workspace_dir).as_posix()
                manifest = candidate / "Cargo.toml"
                if manifest.is_file() and manifest.resolve() != root_manifest_resolved:
                    resolved[rel_path] = manifest
        else:
            manifest = workspace_dir / pattern / "Cargo.toml"
            if manifest.is_file() and manifest.resolve() != root_manifest_resolved:
                resolved[pattern] = manifest
    return sorted(resolved.items())


def _collect_workspace_structure_errors(
    workspace_dir: Path,
    normalized_members: list[str],
    normalized_exclude: list[str],
) -> list[str]:
    errors: list[str] = []

    duplicate_members = _find_duplicates(normalized_members)
    if duplicate_members:
        errors.append("Entradas duplicadas em workspace.members: " + ", ".join(duplicate_members))

    duplicate_exclude = _find_duplicates(normalized_exclude)
    if duplicate_exclude:
        errors.append("Entradas duplicadas em workspace.exclude: " + ", ".join(duplicate_exclude))

    overlap = sorted(set(normalized_members) & set(normalized_exclude))
    if overlap:
        errors.append(
            "sobreposição: entradas presentes simultaneamente em workspace.members e "
            "workspace.exclude: " + ", ".join(overlap)
        )

    nested_workspaces: list[str] = []
    for rel_path, member_manifest in _resolve_member_manifests(
        workspace_dir, normalized_members, normalized_exclude
    ):
        if _crate_declares_workspace(member_manifest):
            nested_workspaces.append(rel_path)

    if nested_workspaces:
        errors.append(
            "Membro(s) de workspace.members declaram tabela [workspace] própria: "
            + ", ".join(nested_workspaces)
        )

    for rel_path, excluded_manifest in _resolve_excluded_manifests(
        workspace_dir, normalized_exclude
    ):
        has_lockfile = (excluded_manifest.parent / "Cargo.lock").is_file()
        if has_lockfile and not _crate_declares_workspace(excluded_manifest):
            errors.append(
                f"crate excluída '{rel_path}' mantém Cargo.lock próprio, mas não "
                f"declara [workspace] em '{rel_path}/Cargo.toml'"
            )

    return errors


def validate_workspace_structure(workspace_dir: Path) -> list[str]:
    """Valida a integridade estrutural de `[workspace]` em `Cargo.toml`.

    Verifica:
    1. Ausência de entradas duplicadas em `workspace.members` e `workspace.exclude`.
    2. Ausência de sobreposição entre `workspace.members` e `workspace.exclude`.
    3. Ausência de seção `[workspace]` aninhada em qualquer crate listada em `workspace.members`.
    4. Exigência de `[workspace]` em crates excluídas que mantêm `Cargo.lock` próprio.
    """
    normalized_members, normalized_exclude = _load_workspace_lists(workspace_dir)
    return _collect_workspace_structure_errors(
        workspace_dir, normalized_members, normalized_exclude
    )


def _validate_workspace_config(
    workspace_dir: Path,
    normalized_members: list[str],
    normalized_exclude: list[str],
) -> None:
    errors = _collect_workspace_structure_errors(
        workspace_dir, normalized_members, normalized_exclude
    )
    if errors:
        raise ValueError("\n".join(errors))


def find_undeclared_crates(workspace_dir: Path) -> tuple[list[str], list[str]]:
    """Retorna `(all_crates, missing_crates)` como caminhos POSIX relativos ao workspace raiz."""
    normalized_members, normalized_exclude = _load_workspace_lists(workspace_dir)
    _validate_workspace_config(workspace_dir, normalized_members, normalized_exclude)

    declared_patterns = [*normalized_members, *normalized_exclude]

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
    normalized_members, normalized_exclude = _load_workspace_lists(workspace_dir)
    manifest_display = workspace_dir / "Cargo.toml"
    errors = _collect_workspace_structure_errors(
        workspace_dir, normalized_members, normalized_exclude
    )
    declared_patterns = [*normalized_members, *normalized_exclude]

    crates_dir = workspace_dir / ARKHE_CRATES_SUBDIR
    all_crates: list[str] = []
    if crates_dir.is_dir():
        for crate_manifest in sorted(crates_dir.glob("*/Cargo.toml")):
            rel_path = crate_manifest.parent.relative_to(workspace_dir).as_posix()
            all_crates.append(rel_path)
            if not _matches_any(rel_path, declared_patterns):
                errors.append(
                    f"crate em '{workspace_dir / ARKHE_CRATES_SUBDIR}' ausente de "
                    f"workspace.members ou workspace.exclude em '{manifest_display}': {rel_path}"
                )

    return all_crates, errors


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    workspace_dir = Path(args[0]) if args else DEFAULT_WORKSPACE_DIR

    try:
        all_crates, errors = validate_workspace_invariants(workspace_dir)
    except (FileNotFoundError, tomllib.TOMLDecodeError, ValueError) as exc:
        print(f"ERRO: {exc}", file=sys.stderr)
        return 1

    manifest_display = workspace_dir / "Cargo.toml"
    crates_display = workspace_dir / ARKHE_CRATES_SUBDIR
    if errors:
        print(
            f"ERRO: violações de invariantes do workspace em '{manifest_display}':",
            file=sys.stderr,
        )
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(
        f"OK: todos os {len(all_crates)} membros de '{crates_display}' "
        f"estão declarados sem conflitos estruturais em '{manifest_display}'."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
