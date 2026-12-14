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
from pathlib import Path

import tomllib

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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Valida que existe exatamente um manifesto Cargo.toml com [workspace] na raiz."
    )
    parser.add_argument(
        "--repo-root",
        default=".",
        help="Diretório raiz do repositório (padrão: diretório atual).",
    )
    args = parser.parse_args(argv)
    repo_root = Path(args.repo_root).resolve()

    workspaces = find_workspaces(repo_root)
    if len(workspaces) != 1 or workspaces[0] != "Cargo.toml":
        print(
            f"::error::Violação da política de workspace único: encontrados {len(workspaces)} "
            f"manifestos com [workspace]: {workspaces}. Esperado exatamente ['Cargo.toml'].",
            file=sys.stderr,
        )
        return 1

    print("OK: exatamente 1 manifesto Cargo.toml com [workspace] na raiz do repositório.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
