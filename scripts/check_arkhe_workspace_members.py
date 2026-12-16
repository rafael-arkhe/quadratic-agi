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
    for entry in entries:
        if entry in seen and entry not in duplicates:
            duplicates.append(entry)
        seen.add(entry)
    return duplicates


def _resolve_member_manifests(
    workspace_dir: Path,
    normalized_members: list[str],
    normalized_exclude: list[str],
) -> list[tuple[str, Path]]:
    resolved: dict[str, Path] = {}
    ws_resolved = workspace_dir.resolve()
    for pattern in normalized_members:
        if any(ch in pattern for ch in "*?["):
            for candidate in sorted(workspace_dir.glob(pattern)):
                if not candidate.is_dir() or candidate.resolve() == ws_resolved:
                    continue
                rel_path = candidate.relative_to(workspace_dir).as_posix()
                if any(fnmatch.fnmatch(rel_path, excl) for excl in normalized_exclude):
                    continue
                manifest = candidate / "Cargo.toml"
                if manifest.is_file():
                    resolved[rel_path] = manifest
        else:
            candidate = workspace_dir / pattern
            if candidate.resolve() == ws_resolved:
                continue
            manifest = candidate / "Cargo.toml"
            if manifest.is_file():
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
            "Entradas presentes simultaneamente em workspace.members e workspace.exclude: "
            + ", ".join(overlap)
        )

    nested_workspaces: list[str] = []
    for rel_path, member_manifest in _resolve_member_manifests(
        workspace_dir, normalized_members, normalized_exclude
    ):
        member_data = tomllib.loads(member_manifest.read_text(encoding="utf-8"))
        if "workspace" in member_data:
            nested_workspaces.append(rel_path)

    if nested_workspaces:
        errors.append(
            "Membro(s) de workspace.members declaram tabela [workspace] própria: "
            + ", ".join(nested_workspaces)
        )

    return errors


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

    normalized_members = [_normalize_entry(item) for item in raw_members]
    normalized_exclude = [_normalize_entry(item) for item in raw_exclude]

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
    manifest_path = workspace_dir / "Cargo.toml"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Manifesto do workspace não encontrado: {manifest_path}")

    data = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
    workspace = data.get("workspace", {})
    raw_members = workspace.get("members", [])
    raw_exclude = workspace.get("exclude", [])

    normalized_members = [_normalize_entry(item) for item in raw_members]
    normalized_exclude = [_normalize_entry(item) for item in raw_exclude]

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
        if not any(fnmatch.fnmatch(rel_path, pattern) for pattern in declared_patterns):
            missing_crates.append(rel_path)

    return all_crates, missing_crates


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    workspace_dir = Path(args[0]) if args else DEFAULT_WORKSPACE_DIR

    try:
        all_crates, missing_crates = find_undeclared_crates(workspace_dir)
    except (FileNotFoundError, tomllib.TOMLDecodeError, ValueError) as exc:
        print(f"ERRO: {exc}", file=sys.stderr)
        return 1

    manifest_display = workspace_dir / "Cargo.toml"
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
