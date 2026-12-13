#!/usr/bin/env python3
"""Verifica se todas as dependências `path` em manifestos `Cargo.toml` ativos
apontam para diretórios existentes contendo um `Cargo.toml`.

Usa exclusivamente a biblioteca padrão do Python (`tomllib` e `pathlib`),
sem exigir acesso à rede ou compilação Rust.
"""

from __future__ import annotations

import argparse
import pathlib
import sys
import tomllib
from collections.abc import Iterator

ROOT = pathlib.Path(__file__).resolve().parent.parent

IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".venv",
        "archive",
        "node_modules",
        "target",
    }
)

DEPENDENCY_SECTIONS: tuple[str, ...] = (
    "dependencies",
    "dev-dependencies",
    "build-dependencies",
)


def iter_active_manifests(root: pathlib.Path) -> Iterator[pathlib.Path]:
    """Itera sobre todos os `Cargo.toml` ativos sob `root`, ignorando `archive/` e artefatos."""
    for path in sorted(root.rglob("Cargo.toml")):
        rel_parts = path.relative_to(root).parts[:-1]
        if any(part in IGNORED_DIRS for part in rel_parts):
            continue
        yield path


def _iter_path_deps_in_table(
    section_name: str, table: object
) -> Iterator[tuple[str, str, str]]:
    if not isinstance(table, dict):
        return
    for dep_name, spec in table.items():
        if isinstance(spec, dict) and isinstance(spec.get("path"), str):
            yield section_name, dep_name, spec["path"]


def iter_manifest_path_dependencies(
    data: dict[str, object],
) -> Iterator[tuple[str, str, str]]:
    """Extrai tuplas `(secao, dependencia, caminho)` para toda dependência com `path`."""
    for section in DEPENDENCY_SECTIONS:
        yield from _iter_path_deps_in_table(section, data.get(section))

    workspace = data.get("workspace")
    if isinstance(workspace, dict):
        yield from _iter_path_deps_in_table(
            "workspace.dependencies", workspace.get("dependencies")
        )

    targets = data.get("target")
    if isinstance(targets, dict):
        for cfg, target_table in targets.items():
            if not isinstance(target_table, dict):
                continue
            for section in DEPENDENCY_SECTIONS:
                yield from _iter_path_deps_in_table(
                    f"target.{cfg}.{section}", target_table.get(section)
                )

    patches = data.get("patch")
    if isinstance(patches, dict):
        for source, patch_table in patches.items():
            yield from _iter_path_deps_in_table(f"patch.{source}", patch_table)

    yield from _iter_path_deps_in_table("replace", data.get("replace"))


def check_manifests(root: pathlib.Path) -> tuple[int, list[str]]:
    """Valida todos os manifestos `Cargo.toml` ativos em `root`.

    Retorna `(quantidade_manifestos_verificados, lista_de_erros)`.
    """
    errors: list[str] = []
    manifest_count = 0

    for manifest_path in iter_active_manifests(root):
        manifest_count += 1
        rel_manifest = manifest_path.relative_to(root).as_posix()

        try:
            data = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as exc:
            errors.append(f"{rel_manifest}: erro ao ler/analisar TOML ({exc})")
            continue

        for section, dep_name, raw_path in iter_manifest_path_dependencies(data):
            target_dir = (manifest_path.parent / raw_path).resolve()
            if not target_dir.is_dir():
                errors.append(
                    f"{rel_manifest} [{section}] dependência `{dep_name}`: "
                    f"caminho ausente `{raw_path}` (diretório não encontrado)"
                )
            elif not (target_dir / "Cargo.toml").is_file():
                errors.append(
                    f"{rel_manifest} [{section}] dependência `{dep_name}`: "
                    f"caminho `{raw_path}` existe, mas não contém `Cargo.toml`"
                )

    return manifest_count, errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Valida que toda dependência com atributo `path` em manifestos "
            "`Cargo.toml` ativos aponta para um diretório existente com `Cargo.toml`."
        )
    )
    parser.add_argument(
        "--root",
        type=pathlib.Path,
        default=ROOT,
        help="Diretório raiz do repositório a inspecionar (padrão: raiz do projeto).",
    )
    args = parser.parse_args(argv)

    root = args.root.resolve()
    manifest_count, errors = check_manifests(root)

    if errors:
        for err in errors:
            print(f"ERRO: {err}", file=sys.stderr)
        return 1

    print(
        f"OK: validados {manifest_count} manifestos Cargo.toml ativos sem dependências `path` quebradas."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
