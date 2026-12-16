#!/usr/bin/env python3
"""Guarda bloqueante de workspace Cargo único.

Falha imediatamente caso o repositório contenha mais de um manifesto `Cargo.toml`
com tabela `[workspace]` ou caso o `[workspace]` não esteja localizado na raiz.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
import tomllib
from pathlib import Path

IGNORED_DIRS = {".git", "target", "node_modules", "__pycache__", ".venv", ".lake"}
WORKSPACE_RE = re.compile(r"^\s*\[workspace(?:\]|\.)", re.MULTILINE)


def has_workspace_table(manifest_path: Path) -> bool:
    """Detecta se um manifesto Cargo.toml declara uma tabela `[workspace]`."""
    text = manifest_path.read_text(encoding="utf-8", errors="replace")
    try:
        data = tomllib.loads(text)
        return "workspace" in data
    except Exception:
        return bool(WORKSPACE_RE.search(text))


def find_workspaces(repo_root: Path) -> list[str]:
    """Retorna caminhos relativos de todos os Cargo.toml contendo `[workspace]`."""
    found: list[str] = []
    for dirpath, dirnames, filenames in os.walk(repo_root):
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_DIRS)
        if "Cargo.toml" not in filenames:
            continue
        manifest_path = Path(dirpath) / "Cargo.toml"
        rel_path = manifest_path.relative_to(repo_root).as_posix()
        if has_workspace_table(manifest_path):
            found.append(rel_path)
    return sorted(found)


def load_allowed_exceptions(repo_root: Path) -> set[str]:
    """Lê exceções de workspace documentadas em `architecture-registry.toml`."""
    registry_path = repo_root / "architecture-registry.toml"
    if not registry_path.is_file():
        return set()
    data = tomllib.loads(registry_path.read_text(encoding="utf-8"))
    ws_entry = data.get("workspaces", {}).get("rafael-arkhe/quadratic-agi", {})
    allowed: set[str] = set()
    for exc in ws_entry.get("exceptions", []):
        rel_dir = str(exc.get("path", "")).strip().strip("/")
        if rel_dir:
            allowed.add(f"{rel_dir}/Cargo.toml")
    return allowed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Valida que o manifesto Cargo.toml raiz declara [workspace] e que "
            "não existem workspaces adicionais fora das exceções registradas."
        )
    )
    parser.add_argument(
        "--repo-root",
        default=".",
        help="Diretório raiz do repositório (padrão: diretório atual).",
    )
    args = parser.parse_args(argv)
    repo_root = Path(args.repo_root).resolve()

    workspaces = find_workspaces(repo_root)
    allowed_exceptions = load_allowed_exceptions(repo_root)
    unexpected = [ws for ws in workspaces if ws != "Cargo.toml" and ws not in allowed_exceptions]

    if "Cargo.toml" not in workspaces or unexpected:
        print(
            f"::error::Violação da política de workspace único: encontrados {len(workspaces)} "
            f"manifestos com [workspace]: {workspaces}. Não registrados: {unexpected}.",
            file=sys.stderr,
        )
        return 1

    print(
        f"OK: workspace Cargo raiz válido e {len(workspaces) - 1} exceção(ões) "
        f"documentada(s) em architecture-registry.toml."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
