#!/usr/bin/env python3
"""Verificador do registro arquitetural canônico Arkhe.

Falha fechado se qualquer `Cargo.toml` no repositório declarar um crate reservado
fora do par `(owner_repo, canonical_path)` registrado em `architecture-registry.toml`.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

IGNORED_DIRS = {".git", "target", "node_modules", "__pycache__", ".venv"}


def detect_repo_name(repo_root: Path) -> str:
    """Detecta o nome `owner/repo` a partir do remoto git ou do diretório raiz."""
    try:
        url = subprocess.check_output(
            ["git", "-C", str(repo_root), "remote", "get-url", "origin"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        match = re.search(r"github\.com[:/]([^/]+/[^/.]+?)(?:\.git)?$", url)
        if match:
            return match.group(1)
    except Exception:
        pass
    return f"rafael-arkhe/{repo_root.name}"


def load_registry(registry_path: Path) -> dict:
    """Carrega e valida o arquivo `architecture-registry.toml`."""
    if not registry_path.is_file():
        raise FileNotFoundError(f"Registro arquitetural ausente: {registry_path}")
    data = tomllib.loads(registry_path.read_text(encoding="utf-8"))
    reserved = data.get("reserved_crates")
    if not isinstance(reserved, dict) or not reserved:
        raise ValueError("Seção [reserved_crates] ausente ou vazia em architecture-registry.toml")
    for crate_name, entry in reserved.items():
        for field in ("owner_repo", "canonical_path", "min_rev"):
            if not isinstance(entry.get(field), str) or not entry[field].strip():
                raise ValueError(f"Crate reservado {crate_name!r} sem campo obrigatório {field!r}")
    return data


def scan_cargo_manifests(repo_root: Path) -> list[tuple[str, str]]:
    """Retorna lista de `(crate_name, relative_dir)` para todos os Cargo.toml."""
    found: list[tuple[str, str]] = []
    for dirpath, dirnames, filenames in os.walk(repo_root):
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_DIRS)
        if "Cargo.toml" not in filenames:
            continue
        manifest_path = Path(dirpath) / "Cargo.toml"
        rel_dir = Path(dirpath).relative_to(repo_root).as_posix()
        try:
            manifest = tomllib.loads(manifest_path.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            continue
        pkg = manifest.get("package")
        if isinstance(pkg, dict) and isinstance(pkg.get("name"), str):
            found.append((pkg["name"], rel_dir))
    return found


def validate_repository(repo_root: Path, repo_name: str, registry_path: Path) -> list[str]:
    """Executa a validação fail-closed do registro arquitetural."""
    errors: list[str] = []
    registry = load_registry(registry_path)
    reserved: dict[str, dict] = registry["reserved_crates"]
    manifests = scan_cargo_manifests(repo_root)

    seen_canonical: set[str] = set()
    for crate_name, rel_dir in manifests:
        if crate_name not in reserved:
            continue
        spec = reserved[crate_name]
        owner_repo = spec["owner_repo"]
        canonical_path = spec["canonical_path"]
        if repo_name != owner_repo:
            errors.append(
                f"Crate reservado {crate_name!r} proibido em {repo_name} ({rel_dir}/Cargo.toml); "
                f"proprietário canônico: {owner_repo}:{canonical_path}"
            )
        elif rel_dir != canonical_path:
            errors.append(
                f"Crate reservado {crate_name!r} fora do caminho canônico em {repo_name}: "
                f"encontrado em {rel_dir}/Cargo.toml, esperado em {canonical_path}/Cargo.toml"
            )
        else:
            seen_canonical.add(crate_name)

    for crate_name, spec in reserved.items():
        if spec["owner_repo"] == repo_name and crate_name not in seen_canonical:
            errors.append(
                f"Crate canônico {crate_name!r} ausente em {repo_name}:{spec['canonical_path']}/Cargo.toml"
            )

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Valida que crates reservados existem apenas em seu repositório e caminho canônico."
    )
    parser.add_argument(
        "--repo-root",
        default=".",
        help="Diretório raiz do repositório (padrão: diretório atual).",
    )
    parser.add_argument(
        "--repo",
        default=None,
        help="Identificador owner/repo (ex.: rafael-arkhe/arkhe-chain).",
    )
    parser.add_argument(
        "--registry",
        default=None,
        help="Caminho para architecture-registry.toml (padrão: <repo-root>/architecture-registry.toml).",
    )
    args = parser.parse_args(argv)

    repo_root = Path(args.repo_root).resolve()
    repo_name = args.repo or detect_repo_name(repo_root)
    registry_path = Path(args.registry).resolve() if args.registry else repo_root / "architecture-registry.toml"

    try:
        errors = validate_repository(repo_root, repo_name, registry_path)
    except Exception as exc:
        print(f"ERRO ao carregar registro arquitetural: {exc}", file=sys.stderr)
        return 1

    if errors:
        print(f"FALHA no registro arquitetural canônico ({repo_name}):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(f"OK: registro arquitetural canônico validado para {repo_name} (0 duplicatas reservadas).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
