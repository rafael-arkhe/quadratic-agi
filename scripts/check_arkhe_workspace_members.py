#!/usr/bin/env python3
"""Verifica se cada crate em `arkhe/crates/*/Cargo.toml` está declarada em
`workspace.members` ou `workspace.exclude` do `Cargo.toml` raiz.
"""

from __future__ import annotations

import fnmatch
import sys
from pathlib import Path

import tomllib

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_WORKSPACE_DIR = ROOT
ARKHE_CRATES_SUBDIR = Path("arkhe") / "crates"


def _normalize_entry(entry: str) -> str:
    cleaned = entry.strip().replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned.rstrip("/")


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
        all_crates, missing_crates = find_undeclared_crates(workspace_dir)
    except (FileNotFoundError, tomllib.TOMLDecodeError) as exc:
        print(f"ERRO: {exc}", file=sys.stderr)
        return 1

    crates_display = workspace_dir / ARKHE_CRATES_SUBDIR
    if missing_crates:
        manifest_display = workspace_dir / "Cargo.toml"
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
        f"estão declarados em '{workspace_dir / 'Cargo.toml'}'."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
