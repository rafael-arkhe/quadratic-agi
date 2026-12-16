#!/usr/bin/env python3
"""Guarda de CI fail-closed para sincronização de pins Git entre repositórios Arkhe.

Garante que todas as declarações de dependência Git de `arkhe-verify-primitives`,
`arkhe-verify-core` e `arkhe-mmr` em arquivos `Cargo.toml` coincidam exatamente
com o commit canônico aprovado, bloqueando deriva criptográfica intra-repositório
ou entre repositórios.
"""

from __future__ import annotations

import argparse
import sys
import tomllib
from pathlib import Path

IGNORED_DIRS = {".git", "target", "node_modules", "__pycache__", ".venv", "archive", "vendor"}

DEFAULT_CANONICAL_PINS: dict[str, dict[str, str]] = {
    "arkhe-verify-primitives": {
        "repo": "rafael-arkhe/arkhe",
        "rev": "37a2638c314a9b3fd75c7a930ce3b08aca9f1803",
    },
    "arkhe-verify-core": {
        "repo": "rafael-arkhe/arkhe-chain",
        "rev": "e35055a005f960f3cf2e58d653cb85e0fa473611",
    },
    "arkhe-mmr": {
        "repo": "rafael-arkhe/arkhe",
        "rev": "37a2638c314a9b3fd75c7a930ce3b08aca9f1803",
    },
}


def iter_cargo_manifests(repo_root: Path) -> list[Path]:
    manifests: list[Path] = []
    for path in sorted(repo_root.rglob("Cargo.toml")):
        if any(part in IGNORED_DIRS for part in path.relative_to(repo_root).parts):
            continue
        manifests.append(path)
    return manifests


def _collect_dep_tables(data: dict) -> list[tuple[str, dict]]:
    tables: list[tuple[str, dict]] = []
    for key in ("dependencies", "dev-dependencies", "build-dependencies"):
        if isinstance(data.get(key), dict):
            tables.append((key, data[key]))
    workspace = data.get("workspace")
    if isinstance(workspace, dict) and isinstance(workspace.get("dependencies"), dict):
        tables.append(("workspace.dependencies", workspace["dependencies"]))
    target = data.get("target")
    if isinstance(target, dict):
        for cfg, cfg_table in target.items():
            if not isinstance(cfg_table, dict):
                continue
            for key in ("dependencies", "dev-dependencies", "build-dependencies"):
                if isinstance(cfg_table.get(key), dict):
                    tables.append((f"target.{cfg}.{key}", cfg_table[key]))
    patch = data.get("patch")
    if isinstance(patch, dict):
        for source, patch_table in patch.items():
            if isinstance(patch_table, dict):
                tables.append((f"patch.{source}", patch_table))
    return tables


def check_repo_pins(
    repo_root: Path,
    canonical_pins: dict[str, dict[str, str]] | None = None,
) -> tuple[list[str], dict[str, set[str]]]:
    expected = canonical_pins or DEFAULT_CANONICAL_PINS
    errors: list[str] = []
    observed: dict[str, set[str]] = {crate: set() for crate in expected}

    for manifest in iter_cargo_manifests(repo_root):
        rel = manifest.relative_to(repo_root)
        try:
            parsed = tomllib.loads(manifest.read_text(encoding="utf-8"))
        except Exception as exc:
            errors.append(f"{rel}: falha ao analisar Cargo.toml: {exc}")
            continue

        for section, table in _collect_dep_tables(parsed):
            for dep_key, spec in table.items():
                if not isinstance(spec, dict):
                    continue
                crate_name = spec.get("package", dep_key)
                if crate_name not in expected:
                    continue
                if "git" not in spec:
                    continue
                rev = spec.get("rev")
                expected_rev = expected[crate_name]["rev"]
                if not isinstance(rev, str) or rev.strip() != expected_rev:
                    errors.append(
                        f"{rel} [{section}].{dep_key} ({crate_name}): "
                        f"rev={rev!r} diverge do pin canônico {expected_rev!r}"
                    )
                else:
                    observed[crate_name].add(rev.strip())

    return errors, observed


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Valida sincronização de pins Git de crates criptográficos canônicos Arkhe."
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path("."),
        help="Raiz de um único repositório para validação.",
    )
    parser.add_argument(
        "--multi-repo",
        nargs="+",
        type=Path,
        default=None,
        help="Lista de raízes de repositórios para validação cruzada.",
    )
    args = parser.parse_args(argv)

    roots = args.multi_repo if args.multi_repo else [args.repo_root]
    all_errors: list[str] = []
    global_observed: dict[str, set[str]] = {crate: set() for crate in DEFAULT_CANONICAL_PINS}

    for root in roots:
        root_resolved = root.resolve()
        repo_errors, observed = check_repo_pins(root_resolved)
        for err in repo_errors:
            all_errors.append(f"[{root_resolved.name}] {err}")
        for crate, revs in observed.items():
            global_observed[crate].update(revs)

    for crate, revs in global_observed.items():
        if len(revs) > 1:
            all_errors.append(
                f"Divergência entre repositórios detectada para {crate}: {sorted(revs)}"
            )

    if all_errors:
        print("FALHA NA VERIFICAÇÃO DE PINS GIT CANÔNICOS:", file=sys.stderr)
        for err in all_errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print("OK: Todos os pins Git canônicos estão sincronizados sem divergência.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
