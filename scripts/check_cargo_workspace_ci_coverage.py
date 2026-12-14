#!/usr/bin/env python3
"""Guarda de cobertura de CI para workspaces Cargo.

Varre todos os arquivos `Cargo.toml` com seção `[workspace]` no repositório e
falha fechado se algum manifesto não estiver referenciado em pelo menos um
workflow ativo sob `.github/workflows/*.yml`.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path

IGNORED_DIRS = {".git", "target", "node_modules", "__pycache__", ".venv", ".lake"}
SELF_WORKFLOW = "cargo-workspace-ci-guard.yml"
WORKSPACE_HEADER_RE = re.compile(r"(?m)^\s*\[workspace\]\s*(?:#.*)?$")
CARGO_CMD_RE = re.compile(r"\bcargo\s+")


def discover_cargo_workspaces(repo_root: Path) -> list[str]:
    """Retorna caminhos relativos ordenados de todos os `Cargo.toml` com `[workspace]`."""
    workspaces: list[str] = []
    for dirpath, dirnames, filenames in os.walk(repo_root):
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_DIRS)
        if "Cargo.toml" not in filenames:
            continue
        manifest_path = Path(dirpath) / "Cargo.toml"
        text = manifest_path.read_text(encoding="utf-8", errors="replace")
        if WORKSPACE_HEADER_RE.search(text):
            workspaces.append(manifest_path.relative_to(repo_root).as_posix())
    return sorted(workspaces)


def load_workflow_texts(repo_root: Path) -> dict[str, str]:
    """Carrega o conteúdo de todos os workflows em `.github/workflows/*.y(a)ml`."""
    wf_dir = repo_root / ".github" / "workflows"
    if not wf_dir.is_dir():
        return {}
    texts: dict[str, str] = {}
    for pattern in ("*.yml", "*.yaml"):
        for wf_path in sorted(wf_dir.glob(pattern)):
            if wf_path.name == SELF_WORKFLOW:
                continue
            texts[wf_path.name] = wf_path.read_text(encoding="utf-8", errors="replace")
    return texts


def is_workspace_covered(manifest_rel: str, workflow_texts: dict[str, str]) -> list[str]:
    """Retorna lista de nomes de workflows que cobrem `manifest_rel`."""
    matched: list[str] = []
    if manifest_rel == "Cargo.toml":
        for wf_name, content in workflow_texts.items():
            if CARGO_CMD_RE.search(content):
                matched.append(wf_name)
        return matched

    workspace_dir = Path(manifest_rel).parent.as_posix()
    dir_pattern = re.compile(
        r"(?<![A-Za-z0-9_./-])" + re.escape(workspace_dir) + r"(?![A-Za-z0-9_.-])"
    )
    manifest_pattern = re.compile(
        r"(?<![A-Za-z0-9_./-])" + re.escape(manifest_rel) + r"(?![A-Za-z0-9_.-])"
    )
    for wf_name, content in workflow_texts.items():
        if manifest_pattern.search(content) or dir_pattern.search(content):
            matched.append(wf_name)
    return matched


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Valida que todos os arquivos Cargo.toml com [workspace] possuem "
            "cobertura em .github/workflows/*.yml."
        )
    )
    parser.add_argument(
        "--repo-root",
        default=".",
        help="Diretório raiz do repositório (padrão: diretório atual).",
    )
    args = parser.parse_args(argv)

    repo_root = Path(args.repo_root).resolve()
    workspaces = discover_cargo_workspaces(repo_root)
    workflow_texts = load_workflow_texts(repo_root)

    orphans: list[str] = []
    for manifest_rel in workspaces:
        matches = is_workspace_covered(manifest_rel, workflow_texts)
        if not matches:
            orphans.append(manifest_rel)

    if orphans:
        print(
            f"::error::Encontrados {len(orphans)} workspace(s) Cargo sem cobertura de CI:",
            file=sys.stderr,
        )
        for orphan in orphans:
            print(f"  - {orphan}", file=sys.stderr)
        return 1

    print(
        f"OK: todos os {len(workspaces)}/{len(workspaces)} workspaces Cargo "
        "possuem cobertura em .github/workflows/."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
