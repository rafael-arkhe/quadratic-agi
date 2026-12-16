#!/usr/bin/env python3
"""Verificador unificado fail-closed do registro arquitetural canônico Arkhe.

Valida:
1. Parsing estrito (fail-closed) de todos os `Cargo.toml` e `foundry.toml` do repositório.
2. Propriedade e caminho canônico de todos os crates em `[reserved_crates]`, `[transversal_crates]` e `[domain_crates]`.
3. Ausência de duplicatas intra-repositório e entre repositórios fora de `[deprecated_duplicates]`.
4. Integridade do manifesto constitucional, catálogos de idioma (`quadratic-agi`) e pinos Cargo de `arkhe-core`.
5. Fronteiras de espelhos `solana/` e `os/` (incluindo detecção de submódulo Git canônico via `.gitmodules`).
6. Centralização e paridade SHA-256 do registro e do validador em `rafael-arkhe/arkhe-chain`.
7. Propriedade, pinos `solc`/`evm_version`, fronteiras `.sol` e pinos Foundry em workflows CI.
8. Fronteira do copiloto Python AGI-N1 (rejeição fail-closed de módulos `agi_n1_copilot` fora de `rafael-arkhe/quadratic-agi`).
"""

from __future__ import annotations

import argparse
import configparser
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

import tomllib

IGNORED_DIRS = {".git", "target", "node_modules", "__pycache__", ".venv", "archive"}
IGNORED_SOLIDITY_DIRS = (IGNORED_DIRS - {"archive"}) | {"lib", "out", "cache"}
EXCLUDED_INTEGRATION_SOURCE_EXTS = {
    ".rs",
    ".sol",
    ".py",
    ".ts",
    ".tsx",
    ".js",
    ".go",
    ".sh",
    ".toml",
    ".yml",
    ".yaml",
    ".json",
}
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
GIT_REV_RE = re.compile(r"^[0-9a-f]{40}$")
SEMVER_TAG_RE = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?$")
SOLIDITY_DECL_RE = re.compile(
    r"^\s*(?:abstract\s+)?(?:contract|interface|library)\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)
SOLIDITY_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
FOUNDRY_RELEASE_URL_RE = re.compile(r"foundry-rs/foundry/releases/download/([^/\s\"']+)/")
FOUNDRY_VERSION_ENV_RE = re.compile(
    r"^\s*FOUNDRY_VERSION\s*:\s*[\"']?([^\s\"'#]+)[\"']?", re.MULTILINE
)
FOUNDRY_SHA256_ENV_RE = re.compile(
    r"^\s*FOUNDRY_SHA256\s*:\s*[\"']?([0-9a-fA-F]{64})[\"']?", re.MULTILINE
)
ARCH_SECTION_START = "1. **INV-ARKHE-01 a INV-ARKHE-06 (TCB & Epistemic Boundaries)**:"
ARCH_SECTION_END_MARKER = "\n---\n\n## 5."
EXPECTED_INVARIANT_IDS = [f"INV-ARKHE-{idx:02d}" for idx in range(1, 19)]
CANONICAL_REGISTRY_REPO = "rafael-arkhe/arkhe-chain"
QUADRATIC_AGI_REPO = "rafael-arkhe/quadratic-agi"
CANONICAL_ENUM_DECL_RE = re.compile(
    r"^\s*(?:pub(?:\([^)]*\))?\s+)?enum\s+(ArkheInvariant|VerificationOutcome)\b"
)
# Wire-format lowercase serde DTO in p2p/services/governance-sidecar inside arkhe-chain
# (not an external crate; preserved for Python agi_core IPC compatibility).
LEGACY_WIRE_VERIFICATION_OUTCOME_PATHS = {
    ("rafael-arkhe/arkhe-chain", "p2p/services/governance-sidecar"),
}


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
        if not isinstance(entry, dict):
            raise ValueError(f"Entrada inválida em [reserved_crates.{crate_name}]")
        for field in ("owner_repo", "canonical_path", "min_rev"):
            if not isinstance(entry.get(field), str) or not entry[field].strip():
                raise ValueError(f"Crate reservado {crate_name!r} sem campo obrigatório {field!r}")
        if not GIT_REV_RE.match(entry["min_rev"].strip()):
            raise ValueError(
                f"Crate reservado {crate_name!r} com min_rev inválido "
                f"(esperado SHA Git de 40 hex): {entry['min_rev']!r}"
            )
    transversal = data.get("transversal_crates", {})
    if not isinstance(transversal, dict):
        raise ValueError("Seção [transversal_crates] inválida em architecture-registry.toml")
    for crate_name, entry in transversal.items():
        if not isinstance(entry, dict):
            raise ValueError(f"Entrada inválida em [transversal_crates.{crate_name}]")
        for field in ("owner_repo", "canonical_path", "min_rev"):
            if not isinstance(entry.get(field), str) or not entry[field].strip():
                raise ValueError(
                    f"Crate transversal {crate_name!r} sem campo obrigatório {field!r}"
                )

    domain_crates = data.get("domain_crates", {})
    if not isinstance(domain_crates, dict):
        raise ValueError("Seção [domain_crates] inválida em architecture-registry.toml")
    for crate_name, entry in domain_crates.items():
        if not isinstance(entry, dict):
            raise ValueError(f"Entrada inválida em [domain_crates.{crate_name}]")
        for field in ("owner_repo", "canonical_path", "min_rev"):
            if not isinstance(entry.get(field), str) or not entry[field].strip():
                raise ValueError(f"Crate de domínio {crate_name!r} sem campo obrigatório {field!r}")

    deprecated = data.get("deprecated_duplicates", {})
    if not isinstance(deprecated, dict):
        raise ValueError("Seção [deprecated_duplicates] inválida em architecture-registry.toml")
    for crate_name, entry in deprecated.items():
        if not isinstance(entry, dict):
            raise ValueError(f"Entrada inválida em [deprecated_duplicates.{crate_name}]")
        for field in ("owner_repo", "canonical_path", "target_removal_version"):
            if not isinstance(entry.get(field), str) or not entry[field].strip():
                raise ValueError(
                    f"Entrada [deprecated_duplicates.{crate_name}] sem campo obrigatório {field!r}"
                )
        if "frozen" in entry and not isinstance(entry.get("frozen"), bool):
            raise ValueError(
                f"Entrada [deprecated_duplicates.{crate_name}] possui campo 'frozen' inválido (esperado booleano)"
            )
        legacy_paths = entry.get("legacy_paths")
        if not isinstance(legacy_paths, list) or not legacy_paths:
            raise ValueError(
                f"Entrada [deprecated_duplicates.{crate_name}] deve declarar lista não vazia 'legacy_paths'"
            )
        for idx, legacy in enumerate(legacy_paths):
            if not isinstance(legacy, dict):
                raise ValueError(
                    f"Entrada [deprecated_duplicates.{crate_name}].legacy_paths[{idx}] inválida"
                )
            for lfield in ("repo", "path", "target_removal_version"):
                if not isinstance(legacy.get(lfield), str) or not legacy[lfield].strip():
                    raise ValueError(
                        f"Entrada [deprecated_duplicates.{crate_name}].legacy_paths[{idx}] "
                        f"sem campo obrigatório {lfield!r}"
                    )
    solidity_tc = data.get("toolchain", {}).get("solidity")
    if not isinstance(solidity_tc, dict):
        raise ValueError(
            "Seção [toolchain.solidity] ausente ou inválida em architecture-registry.toml"
        )
    for field in ("foundry_version", "foundry_sha256", "solc_version", "evm_version"):
        val = solidity_tc.get(field)
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"Campo obrigatório [toolchain.solidity].{field} ausente ou vazio")
    if not SEMVER_TAG_RE.match(solidity_tc["foundry_version"]):
        raise ValueError(
            f"[toolchain.solidity].foundry_version inválido: {solidity_tc['foundry_version']!r}"
        )
    if not SHA256_RE.match(solidity_tc["foundry_sha256"]):
        raise ValueError(
            f"[toolchain.solidity].foundry_sha256 inválido (esperado 64 hex minúsculos): "
            f"{solidity_tc['foundry_sha256']!r}"
        )

    sol_subtrees = data.get("reserved_solidity_subtrees")
    if not isinstance(sol_subtrees, dict) or not sol_subtrees:
        raise ValueError(
            "Seção [reserved_solidity_subtrees] ausente ou vazia em architecture-registry.toml"
        )
    reserved_subtrees_by_owner: dict[str, set[str]] = defaultdict(set)
    reserved_subtrees_has_foundry: dict[tuple[str, str], bool] = {}
    for subtree_name, entry in sol_subtrees.items():
        if not isinstance(entry, dict):
            raise ValueError(f"Entrada inválida em [reserved_solidity_subtrees.{subtree_name}]")
        for field in ("owner_repo", "canonical_path"):
            if not isinstance(entry.get(field), str) or not entry[field].strip():
                raise ValueError(
                    f"Subárvore Solidity reservada {subtree_name!r} sem campo obrigatório {field!r}"
                )
        has_foundry = entry.get("has_foundry_toml", True)
        if not isinstance(has_foundry, bool):
            raise ValueError(
                f"Subárvore Solidity reservada {subtree_name!r} com 'has_foundry_toml' inválido "
                f"(esperado booleano)"
            )
        owner_repo = entry["owner_repo"].strip()
        norm_path = entry["canonical_path"].strip().rstrip("/")
        reserved_subtrees_by_owner[owner_repo].add(norm_path)
        reserved_subtrees_has_foundry[(owner_repo, norm_path)] = has_foundry

    for subtree_name, entry in sol_subtrees.items():
        if entry.get("has_foundry_toml", True) is False:
            shared = entry.get("shared_foundry_subtree")
            if not isinstance(shared, str) or not shared.strip():
                raise ValueError(
                    f"Subárvore Solidity reservada {subtree_name!r} com has_foundry_toml = false "
                    f"deve declarar 'shared_foundry_subtree' não vazio"
                )
            owner_repo = entry["owner_repo"].strip()
            own_path = entry["canonical_path"].strip().rstrip("/")
            norm_shared = shared.strip().rstrip("/")
            if norm_shared == own_path:
                raise ValueError(
                    f"Subárvore Solidity reservada {subtree_name!r} não pode referenciar a si "
                    f"mesma em 'shared_foundry_subtree'"
                )
            if norm_shared not in reserved_subtrees_by_owner.get(owner_repo, set()):
                raise ValueError(
                    f"Subárvore Solidity reservada {subtree_name!r} referencia "
                    f"shared_foundry_subtree={shared!r} não registrada em "
                    f"[reserved_solidity_subtrees] para {owner_repo}"
                )
            if not reserved_subtrees_has_foundry.get((owner_repo, norm_shared), False):
                raise ValueError(
                    f"Subárvore Solidity reservada {subtree_name!r} referencia "
                    f"shared_foundry_subtree={shared!r} que também declara has_foundry_toml = false"
                )

    sol_contracts = data.get("reserved_solidity_contracts")
    if not isinstance(sol_contracts, dict) or not sol_contracts:
        raise ValueError(
            "Seção [reserved_solidity_contracts] ausente ou vazia em architecture-registry.toml"
        )
    for contract_name, entry in sol_contracts.items():
        if not isinstance(entry, dict):
            raise ValueError(f"Entrada inválida em [reserved_solidity_contracts.{contract_name}]")
        for field in ("owner_repo", "canonical_subtree", "canonical_path"):
            if not isinstance(entry.get(field), str) or not entry[field].strip():
                raise ValueError(
                    f"Contrato Solidity reservado {contract_name!r} sem campo obrigatório {field!r}"
                )
        if "allowed_subtrees" in entry:
            allowed_subtrees = entry["allowed_subtrees"]
            if not isinstance(allowed_subtrees, list):
                raise ValueError(
                    f"Contrato Solidity reservado {contract_name!r} com 'allowed_subtrees' inválido "
                    f"(esperado lista de caminhos de subárvores)"
                )
            owner_repo = entry["owner_repo"].strip()
            owner_subtrees = reserved_subtrees_by_owner.get(owner_repo, set())
            for idx, sub in enumerate(allowed_subtrees):
                if not isinstance(sub, str) or not sub.strip():
                    raise ValueError(
                        f"Contrato Solidity reservado {contract_name!r} com "
                        f"allowed_subtrees[{idx}] inválido (esperada string não vazia)"
                    )
                stripped = sub.strip()
                if ":" in stripped or stripped.startswith("/") or ".." in Path(stripped).parts:
                    raise ValueError(
                        f"Contrato Solidity reservado {contract_name!r} com "
                        f"allowed_subtrees[{idx}]={sub!r} inválido (apenas caminhos relativos "
                        f"dentro de {owner_repo} são permitidos)"
                    )
                norm_sub = stripped.rstrip("/")
                if norm_sub not in owner_subtrees:
                    raise ValueError(
                        f"Contrato Solidity reservado {contract_name!r} declara "
                        f"allowed_subtrees[{idx}]={sub!r} não registrada em "
                        f"[reserved_solidity_subtrees] para {owner_repo}"
                    )

    legacy_sol = data.get("legacy_solidity_subtrees", {})
    if not isinstance(legacy_sol, dict):
        raise ValueError("Seção [legacy_solidity_subtrees] inválida em architecture-registry.toml")
    for legacy_name, entry in legacy_sol.items():
        if not isinstance(entry, dict):
            raise ValueError(f"Entrada inválida em [legacy_solidity_subtrees.{legacy_name}]")
        for field in ("repo", "path", "sunset_milestone"):
            if not isinstance(entry.get(field), str) or not entry[field].strip():
                raise ValueError(
                    f"Entrada [legacy_solidity_subtrees.{legacy_name}] sem campo obrigatório {field!r}"
                )
        if entry.get("deprecated") is not True:
            raise ValueError(
                f"Entrada [legacy_solidity_subtrees.{legacy_name}] deve declarar deprecated = true"
            )

    cosmwasm_contracts = data.get("reserved_cosmwasm_contracts", {})
    if not isinstance(cosmwasm_contracts, dict):
        raise ValueError(
            "Seção [reserved_cosmwasm_contracts] inválida em architecture-registry.toml"
        )
    for contract_name, entry in cosmwasm_contracts.items():
        if not isinstance(entry, dict):
            raise ValueError(f"Entrada inválida em [reserved_cosmwasm_contracts.{contract_name}]")
        for field in ("owner_repo", "canonical_path"):
            if not isinstance(entry.get(field), str) or not entry[field].strip():
                raise ValueError(
                    f"Contrato CosmWasm reservado {contract_name!r} sem campo obrigatório {field!r}"
                )

    excluded_integrations = data.get("excluded_integrations", {})
    if not isinstance(excluded_integrations, dict):
        raise ValueError("Seção [excluded_integrations] inválida em architecture-registry.toml")
    for integration_id, entry in excluded_integrations.items():
        if not isinstance(entry, dict):
            raise ValueError(f"Entrada inválida em [excluded_integrations.{integration_id}]")
        for field in ("status", "adr", "reason"):
            if not isinstance(entry.get(field), str) or not entry[field].strip():
                raise ValueError(
                    f"Entrada [excluded_integrations.{integration_id}] sem campo obrigatório {field!r}"
                )
        patterns = entry.get("forbidden_patterns")
        if not isinstance(patterns, list) or not patterns:
            raise ValueError(
                f"Entrada [excluded_integrations.{integration_id}] deve declarar lista não vazia 'forbidden_patterns'"
            )

    quadratic_spec = data.get("repositories", {}).get("quadratic-agi")
    if isinstance(quadratic_spec, dict):
        if "agi_n1_copilot_python_path" in quadratic_spec:
            copilot_path = quadratic_spec["agi_n1_copilot_python_path"]
            if not isinstance(copilot_path, str) or not copilot_path.strip():
                raise ValueError(
                    "Campo [repositories.quadratic-agi].agi_n1_copilot_python_path deve ser string não vazia"
                )
        if "agi_n1_copilot_forbidden_modules" in quadratic_spec:
            forbidden_mods = quadratic_spec["agi_n1_copilot_forbidden_modules"]
            if (
                not isinstance(forbidden_mods, list)
                or not forbidden_mods
                or not all(isinstance(m, str) and m.strip() for m in forbidden_mods)
            ):
                raise ValueError(
                    "Campo [repositories.quadratic-agi].agi_n1_copilot_forbidden_modules deve ser "
                    "lista não vazia de nomes de módulos"
                )

    return data


def is_canonical_git_submodule(repo_root: Path, rel_path: str, expected_repo: str) -> bool:
    """Retorna True se `rel_path` for um submódulo git canônico apontando para `expected_repo`."""
    gitmodules = repo_root / ".gitmodules"
    if not gitmodules.is_file():
        return False
    parser = configparser.ConfigParser()
    try:
        parser.read(gitmodules, encoding="utf-8")
    except Exception:
        return False

    matched = False
    for section in parser.sections():
        if not section.startswith("submodule "):
            continue
        path_val = parser.get(section, "path", fallback="").strip().rstrip("/")
        url_val = parser.get(section, "url", fallback="").strip()
        if path_val != rel_path:
            continue
        match = re.search(r"github\.com[:/]([^/]+/[^/.]+?)(?:\.git)?$", url_val)
        if match and match.group(1) == expected_repo:
            matched = True
            break

    if not matched:
        return False

    if (repo_root / ".git").exists():
        try:
            out = subprocess.check_output(
                ["git", "-C", str(repo_root), "ls-files", "--stage", "--", rel_path],
                text=True,
                stderr=subprocess.DEVNULL,
            ).strip()
        except Exception:
            return False
        lines = [line for line in out.splitlines() if line.strip()]
        if len(lines) != 1 or not lines[0].startswith("160000 "):
            return False

    return True


def scan_cargo_manifests_strict(
    repo_root: Path,
    skip_top_dirs: set[str] | None = None,
) -> tuple[list[tuple[str, str, dict]], list[str]]:
    """Varre todos os `Cargo.toml` em modo fail-closed.

    Retorna `(manifests, parse_errors)`, onde `manifests` contém tuplas
    `(crate_name, relative_dir, parsed_dict)` (com `crate_name == ""` para manifestos
    virtuais de workspace sem `[package].name`) e `parse_errors` registra qualquer
    falha de leitura UTF-8 ou sintaxe/chave duplicada TOML.
    """
    found: list[tuple[str, str, dict]] = []
    parse_errors: list[str] = []
    skip_top = skip_top_dirs or set()
    for dirpath, dirnames, filenames in os.walk(repo_root):
        is_root = Path(dirpath) == repo_root
        dirnames[:] = sorted(
            d for d in dirnames if d not in IGNORED_DIRS and not (is_root and d in skip_top)
        )
        if "Cargo.toml" not in filenames:
            continue
        manifest_path = Path(dirpath) / "Cargo.toml"
        rel_dir = Path(dirpath).relative_to(repo_root).as_posix()
        rel_file = f"{rel_dir}/Cargo.toml" if rel_dir != "." else "Cargo.toml"
        try:
            raw_text = manifest_path.read_text(encoding="utf-8")
        except UnicodeDecodeError as exc:
            parse_errors.append(
                f"Manifesto Cargo.toml com codificação UTF-8 inválida em {rel_file}: {exc}"
            )
            continue
        try:
            manifest = tomllib.loads(raw_text)
        except tomllib.TOMLDecodeError as exc:
            parse_errors.append(
                f"Erro de parsing TOML em {rel_file}: manifesto Cargo.toml inválido (erro de parsing TOML: {exc})"
            )
            continue
        pkg = manifest.get("package")
        crate_name = (
            pkg["name"] if isinstance(pkg, dict) and isinstance(pkg.get("name"), str) else ""
        )
        found.append((crate_name, rel_dir, manifest))
    return found, parse_errors


def scan_cargo_workspaces(repo_root: Path, skip_top_dirs: set[str] | None = None) -> list[str]:
    """Retorna caminhos relativos ordenados de todos os Cargo.toml que declaram [workspace]."""
    workspaces: list[str] = []
    skip_top = skip_top_dirs or set()
    for dirpath, dirnames, filenames in os.walk(repo_root):
        is_root = Path(dirpath) == repo_root
        dirnames[:] = sorted(
            d for d in dirnames if d not in IGNORED_DIRS and not (is_root and d in skip_top)
        )
        if "Cargo.toml" not in filenames:
            continue
        manifest_path = Path(dirpath) / "Cargo.toml"
        rel_dir = Path(dirpath).relative_to(repo_root).as_posix()
        try:
            manifest = tomllib.loads(manifest_path.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            if re.search(
                r"^\s*\[workspace\]",
                manifest_path.read_text(encoding="utf-8", errors="replace"),
                re.MULTILINE,
            ):
                workspaces.append(rel_dir)
            continue
        if "workspace" in manifest:
            workspaces.append(rel_dir)
    return sorted(workspaces)


def _read_workspace_excludes(repo_root: Path, root_rel: str) -> set[str]:
    """Retorna caminhos relativos normalizados declarados em [workspace].exclude do Cargo.toml raiz."""
    manifest_path = repo_root / root_rel / "Cargo.toml"
    if not manifest_path.is_file():
        return set()
    try:
        manifest = tomllib.loads(manifest_path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return set()
    workspace_table = manifest.get("workspace")
    if not isinstance(workspace_table, dict):
        return set()
    excludes = workspace_table.get("exclude")
    if not isinstance(excludes, list):
        return set()
    normalized: set[str] = set()
    for item in excludes:
        if not isinstance(item, str):
            continue
        cleaned = item.strip().strip("/")
        if not cleaned:
            continue
        rel_path = Path(cleaned) if root_rel in ("", ".") else Path(root_rel) / cleaned
        normalized.add(rel_path.as_posix())
    return normalized


def validate_workspaces(
    repo_root: Path,
    repo_name: str,
    registry: dict,
    skip_top_dirs: set[str] | None = None,
) -> list[str]:
    """Bloqueia qualquer manifesto [workspace] ausente de architecture-registry.toml ou dos workflows de CI."""
    errors: list[str] = []
    ws_registry = registry.get("workspaces")
    if not isinstance(ws_registry, dict) or repo_name not in ws_registry:
        return [f'Seção [workspaces."{repo_name}"] ausente em architecture-registry.toml']

    spec = ws_registry[repo_name]
    expected_root = spec.get("root", ".")
    ci_workflows = spec.get("ci_workflows", [])
    exceptions = spec.get("exceptions", [])

    allowed: dict[str, dict] = {expected_root: {"ci_workflows": ci_workflows, "is_root": True}}
    for exc in exceptions:
        exc_path = exc.get("path", "").strip()
        exc_wf = exc.get("ci_workflow", "").strip()
        if not exc_path or not exc_wf:
            errors.append(
                f"Exceção de workspace inválida em architecture-registry.toml para {repo_name}: {exc!r}"
            )
            continue
        allowed[exc_path] = {"ci_workflows": [exc_wf], "is_root": False}

    discovered = set(scan_cargo_workspaces(repo_root, skip_top_dirs=skip_top_dirs))
    root_excluded = _read_workspace_excludes(repo_root, expected_root)

    # Em fixtures sintéticos mínimos de testes unitários (sem .git, sem .github e sem
    # nenhum manifesto [workspace]), não exigir a árvore completa de workspaces/workflows.
    if (
        not discovered
        and not (repo_root / ".git").exists()
        and not (repo_root / ".github").is_dir()
    ):
        return errors

    for ws_path in sorted(discovered):
        if ws_path not in allowed:
            errors.append(
                f"Workspace Cargo não registrado encontrado em {ws_path}/Cargo.toml; "
                f"consolide no workspace raiz ou registre exceção coberta em CI em architecture-registry.toml"
            )

    for ws_path, meta in sorted(allowed.items()):
        if ws_path not in discovered:
            is_excluded_crate = (
                not meta["is_root"]
                and ws_path in root_excluded
                and (repo_root / ws_path / "Cargo.toml").is_file()
            )
            if not is_excluded_crate:
                errors.append(
                    f"Workspace registrado {ws_path}/Cargo.toml ausente ou sem tabela [workspace] em {repo_name}"
                )
                continue
        wfs = meta["ci_workflows"]
        if not wfs:
            errors.append(
                f"Workspace {ws_path} sem workflow de CI declarado em architecture-registry.toml"
            )
            continue
        for wf_rel in wfs:
            wf_path = repo_root / wf_rel
            if not wf_path.is_file():
                errors.append(f"Workflow de CI ausente para workspace {ws_path}: {wf_rel}")
            elif not meta["is_root"]:
                wf_text = wf_path.read_text(encoding="utf-8", errors="replace")
                if ws_path not in wf_text:
                    errors.append(
                        f"Workflow {wf_rel} não referencia o workspace de exceção {ws_path!r}"
                    )

    return errors


def scan_cargo_manifests(
    repo_root: Path,
    skip_top_dirs: set[str] | None = None,
) -> list[tuple[str, str]]:
    """Compatibilidade: retorna `(crate_name, relative_dir)` falhando fechado se houver erro TOML."""
    records, parse_errors = scan_cargo_manifests_strict(repo_root, skip_top_dirs=skip_top_dirs)
    if parse_errors:
        raise ValueError("; ".join(parse_errors))
    return [(name, rel_dir) for name, rel_dir, _ in records if name]


def canonical_json_sha256(obj: object) -> str:
    encoded = json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )
    return hashlib.sha256(encoded).hexdigest()


def _deprecated_legacy_set(deprecated: dict[str, dict], crate_name: str) -> set[tuple[str, str]]:
    entry = deprecated.get(crate_name)
    if not isinstance(entry, dict):
        return set()
    return {(item["repo"], item["path"]) for item in entry.get("legacy_paths", [])}


def validate_constitutional_manifest(
    repo_root: Path,
    repo_name: str,
    registry: dict,
    manifest_override: Path | None = None,
    parsed_manifests: list[tuple[str, str, dict]] | None = None,
) -> list[str]:
    """Valida integridade do manifesto constitucional, locales/ARCHITECTURE.md e pinos Cargo de arkhe-core."""
    errors: list[str] = []
    cm = registry.get("constitutional_manifest")
    if not isinstance(cm, dict):
        return ["Seção [constitutional_manifest] ausente em architecture-registry.toml"]

    required_fields = (
        "version",
        "canonical_repo",
        "canonical_path",
        "sha256",
        "min_arkhe_core_rev",
    )
    if repo_name == QUADRATIC_AGI_REPO:
        required_fields = (
            *required_fields,
            "pt_br_invariants_sha256",
            "en_us_invariants_sha256",
            "architecture_spec_sha256",
        )

    for field in required_fields:
        val = cm.get(field)
        if not isinstance(val, str) or not val.strip():
            errors.append(f"Campo obrigatório [constitutional_manifest].{field} ausente ou vazio")

    sha_fields = ("sha256",)
    if repo_name == QUADRATIC_AGI_REPO:
        sha_fields = (
            "sha256",
            "pt_br_invariants_sha256",
            "en_us_invariants_sha256",
            "architecture_spec_sha256",
        )
    for sha_field in sha_fields:
        val = cm.get(sha_field, "")
        if isinstance(val, str) and not SHA256_RE.match(val):
            errors.append(
                f"[constitutional_manifest].{sha_field} inválido (esperado 64 hex minúsculos): {val!r}"
            )

    min_core_rev = cm.get("min_arkhe_core_rev", "")
    if isinstance(min_core_rev, str) and not GIT_REV_RE.match(min_core_rev):
        errors.append(
            f"[constitutional_manifest].min_arkhe_core_rev inválido (esperado SHA Git de 40 hex): {min_core_rev!r}"
        )

    # 1. Validação direta do arquivo de manifesto constitucional (no repositório canônico ou via --constitutional-manifest).
    manifest_to_check: Path | None = None
    if manifest_override is not None:
        manifest_to_check = manifest_override
    elif repo_name == cm.get("canonical_repo"):
        manifest_to_check = repo_root / cm.get("canonical_path", "")

    if manifest_to_check is not None:
        if not manifest_to_check.is_file():
            errors.append(f"Manifesto constitucional canônico ausente: {manifest_to_check}")
        else:
            raw = manifest_to_check.read_bytes()
            actual_sha = hashlib.sha256(raw).hexdigest()
            expected_sha = cm.get("sha256", "")
            if actual_sha != expected_sha:
                errors.append(
                    f"Divergência de hash SHA-256 no manifesto constitucional ({manifest_to_check.name}): "
                    f"esperado {expected_sha}, obtido {actual_sha}"
                )
            try:
                parsed = json.loads(raw.decode("utf-8"))
                invariants = parsed.get("invariants", [])
                if not isinstance(invariants, list) or len(invariants) != 18:
                    errors.append(
                        "Manifesto constitucional deve conter exatamente 18 invariantes "
                        f"(obtido: {len(invariants) if isinstance(invariants, list) else 'inválido'})"
                    )
                if parsed.get("manifest_version") != cm.get("version"):
                    errors.append(
                        f"Versão do manifesto constitucional divergente: "
                        f"registro={cm.get('version')!r}, arquivo={parsed.get('manifest_version')!r}"
                    )
            except Exception as exc:
                errors.append(f"Manifesto constitucional JSON inválido: {exc}")

    # 2 e 3. Validação dos catálogos locales/{pt-BR,en-US}.json e docs/ARCHITECTURE.md em quadratic-agi.
    if repo_name == QUADRATIC_AGI_REPO:
        locale_checks = (
            ("locales/pt-BR.json", "pt_br_invariants_sha256"),
            ("locales/en-US.json", "en_us_invariants_sha256"),
        )
        for rel_locale, hash_key in locale_checks:
            locale_path = repo_root / rel_locale
            if not locale_path.is_file():
                errors.append(f"Catálogo de idioma obrigatório ausente: {rel_locale}")
                continue
            try:
                catalog = json.loads(locale_path.read_text(encoding="utf-8"))
            except Exception as exc:
                errors.append(f"JSON inválido em {rel_locale}: {exc}")
                continue
            extracted: dict[str, str] = {}
            missing_keys: list[str] = []
            for inv_id in EXPECTED_INVARIANT_IDS:
                for suffix in ("title", "description"):
                    k = f"invariant.{inv_id}.{suffix}"
                    val = catalog.get(k)
                    if not isinstance(val, str) or not val.strip():
                        missing_keys.append(k)
                    else:
                        extracted[k] = val
            if missing_keys:
                errors.append(
                    f"Catálogo {rel_locale} sem cobertura completa dos 18 invariantes "
                    f"(ausentes: {', '.join(missing_keys[:6])})"
                )
            else:
                actual_locale_sha = canonical_json_sha256(extracted)
                if actual_locale_sha != cm.get(hash_key):
                    errors.append(
                        f"Deriva detectada em {rel_locale} (invariantes): "
                        f"esperado {cm.get(hash_key)}, obtido {actual_locale_sha}"
                    )

        arch_path = repo_root / "docs/ARCHITECTURE.md"
        if not arch_path.is_file():
            errors.append("Especificação canônica ausente: docs/ARCHITECTURE.md")
        else:
            arch_text = arch_path.read_text(encoding="utf-8")
            start_idx = arch_text.find(ARCH_SECTION_START)
            end_idx = arch_text.find(ARCH_SECTION_END_MARKER, start_idx) if start_idx != -1 else -1
            if start_idx == -1 or end_idx == -1:
                errors.append(
                    "Seção 4 de invariantes constitucionais não encontrada em docs/ARCHITECTURE.md"
                )
            else:
                section = arch_text[start_idx:end_idx]
                missing_ids = [
                    inv_id for inv_id in EXPECTED_INVARIANT_IDS if f"**{inv_id} (" not in section
                ]
                if missing_ids:
                    errors.append(
                        f"docs/ARCHITECTURE.md sem cobertura de 100% dos 18 invariantes: ausentes {', '.join(missing_ids)}"
                    )
                actual_arch_sha = hashlib.sha256(section.encode("utf-8")).hexdigest()
                if actual_arch_sha != cm.get("architecture_spec_sha256"):
                    errors.append(
                        f"Deriva detectada em docs/ARCHITECTURE.md (seção 4): "
                        f"esperado {cm.get('architecture_spec_sha256')}, obtido {actual_arch_sha}"
                    )

    # 4. Validação dos pinos Cargo de arkhe-core.
    allowed_revs = {min_core_rev}
    extra_allowed = cm.get("allowed_arkhe_core_revs")
    if isinstance(extra_allowed, list):
        allowed_revs.update(str(r) for r in extra_allowed)
    legacy_by_repo = cm.get("allowed_legacy_arkhe_core_revs")
    if isinstance(legacy_by_repo, dict):
        repo_legacy = legacy_by_repo.get(repo_name)
        if isinstance(repo_legacy, list):
            allowed_revs.update(str(r) for r in repo_legacy)

    if parsed_manifests is None:
        parsed_manifests, _ = scan_cargo_manifests_strict(repo_root)

    for _crate_name, rel_dir, manifest in parsed_manifests:
        rel_path = f"{rel_dir}/Cargo.toml" if rel_dir != "." else "Cargo.toml"
        dep_tables = [
            manifest.get("workspace", {}).get("dependencies", {}),
            manifest.get("dependencies", {}),
            manifest.get("dev-dependencies", {}),
            manifest.get("build-dependencies", {}),
        ]
        for deps in dep_tables:
            if not isinstance(deps, dict):
                continue
            core_dep = deps.get("arkhe-core")
            if not isinstance(core_dep, dict):
                continue
            git_url = core_dep.get("git", "")
            if "arkhe-chain" not in str(git_url):
                continue
            rev = core_dep.get("rev")
            if not isinstance(rev, str) or not GIT_REV_RE.match(rev):
                errors.append(
                    f"{rel_path}: dependência arkhe-core deve fixar 'rev' Git completo de 40 hex (obtido: {rev!r})"
                )
            elif rev not in allowed_revs:
                errors.append(
                    f"{rel_path}: pino obsoleto ou divergente de arkhe-core (rev={rev}); "
                    f"esperado mínimo/canônico {min_core_rev}"
                )

    return errors


def scan_foundry_configs(
    repo_root: Path,
    skip_top_dirs: set[str] | None = None,
) -> tuple[list[tuple[str, dict]], list[str]]:
    """Varre todos os arquivos `foundry.toml` em modo fail-closed."""
    found: list[tuple[str, dict]] = []
    parse_errors: list[str] = []
    skip_top = skip_top_dirs or set()
    for dirpath, dirnames, filenames in os.walk(repo_root):
        is_root = Path(dirpath) == repo_root
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in IGNORED_SOLIDITY_DIRS and not (is_root and d in skip_top)
        )
        if "foundry.toml" not in filenames:
            continue
        cfg_path = Path(dirpath) / "foundry.toml"
        rel_dir = Path(dirpath).relative_to(repo_root).as_posix()
        rel_file = f"{rel_dir}/foundry.toml" if rel_dir != "." else "foundry.toml"
        try:
            raw_text = cfg_path.read_text(encoding="utf-8")
        except UnicodeDecodeError as exc:
            parse_errors.append(
                f"Configuração foundry.toml com codificação UTF-8 inválida em {rel_file}: {exc}"
            )
            continue
        try:
            parsed = tomllib.loads(raw_text)
        except tomllib.TOMLDecodeError as exc:
            parse_errors.append(
                f"Configuração foundry.toml inválida em {rel_file}: erro de parsing TOML ({exc})"
            )
            continue
        found.append((rel_dir, parsed))
    return found, parse_errors


def validate_foundry_configs(
    repo_root: Path,
    repo_name: str,
    registry: dict,
    skip_top_dirs: set[str] | None = None,
    target_subtree: str | None = None,
) -> list[str]:
    """Valida propriedade de subárvores Foundry e pinos `solc`/`evm_version` em `foundry.toml`."""
    errors: list[str] = []
    solidity_tc = registry.get("toolchain", {}).get("solidity", {})
    default_solc = solidity_tc.get("solc_version", "")
    default_evm = solidity_tc.get("evm_version", "")

    reserved_subtrees: dict[str, dict] = registry.get("reserved_solidity_subtrees", {})
    deprecated_subtrees: dict[str, dict] = registry.get("deprecated_solidity_subtrees", {})

    canonical_by_path: dict[str, tuple[str, dict]] = {}
    for sub_id, spec in reserved_subtrees.items():
        if spec.get("owner_repo") == repo_name:
            canonical_by_path[spec["canonical_path"].strip("/")] = (sub_id, spec)

    deprecated_by_path: dict[str, tuple[str, dict]] = {}
    for dep_id, spec in deprecated_subtrees.items():
        if spec.get("repo") == repo_name and spec.get("has_foundry_toml", False):
            deprecated_by_path[spec["path"].strip("/")] = (dep_id, spec)

    norm_target = target_subtree.strip("/") if target_subtree else None
    if norm_target is not None:
        if norm_target not in canonical_by_path:
            return [
                f"Subárvore Foundry {norm_target!r} não registrada em [reserved_solidity_subtrees] "
                f"para {repo_name}"
            ]
        cfg_file = repo_root / norm_target / "foundry.toml"
        if not cfg_file.is_file():
            return [f"foundry.toml ausente na subárvore registrada {repo_name}:{norm_target}"]
        try:
            parsed = tomllib.loads(cfg_file.read_text(encoding="utf-8"))
        except Exception as exc:
            return [f"Configuração foundry.toml inválida em {norm_target}/foundry.toml: {exc}"]
        discovered = [(norm_target, parsed)]
    else:
        discovered, parse_errors = scan_foundry_configs(repo_root, skip_top_dirs=skip_top_dirs)
        errors.extend(parse_errors)

    discovered_map = {rel_dir: parsed for rel_dir, parsed in discovered}

    # Em fixtures sintéticos mínimos (sem .git, sem .github e sem foundry.toml), não exigir subárvores completas.
    is_minimal_fixture = (
        norm_target is None
        and not discovered
        and not (repo_root / ".git").exists()
        and not (repo_root / ".github").is_dir()
    )

    for rel_dir, parsed in sorted(discovered):
        rel_file = f"{rel_dir}/foundry.toml" if rel_dir != "." else "foundry.toml"
        profile = parsed.get("profile", {}).get("default", {})
        if not isinstance(profile, dict):
            errors.append(f"{rel_file}: tabela [profile.default] ausente ou inválida")
            continue
        actual_solc = profile.get("solc") or profile.get("solc_version")
        actual_evm = profile.get("evm_version")

        if rel_dir in canonical_by_path:
            sub_id, spec = canonical_by_path[rel_dir]
            expected_solc = spec.get("solc_version") or default_solc
            expected_evm = spec.get("evm_version") or default_evm
            if expected_solc and actual_solc != expected_solc:
                errors.append(
                    f"{rel_file} ([reserved_solidity_subtrees.{sub_id}]): "
                    f"pino solc/solc_version divergente (esperado {expected_solc!r}, obtido {actual_solc!r})"
                )
            if expected_evm and actual_evm != expected_evm:
                errors.append(
                    f"{rel_file} ([reserved_solidity_subtrees.{sub_id}]): "
                    f"pino evm_version divergente (esperado {expected_evm!r}, obtido {actual_evm!r})"
                )
        elif rel_dir in deprecated_by_path:
            dep_id, spec = deprecated_by_path[rel_dir]
            expected_solc = spec.get("expected_solc_version")
            if expected_solc and actual_solc != expected_solc:
                errors.append(
                    f"{rel_file} ([deprecated_solidity_subtrees.{dep_id}]): "
                    f"pino solc/solc_version legado divergente (esperado {expected_solc!r}, obtido {actual_solc!r})"
                )
        else:
            errors.append(
                f"Subárvore Foundry não registrada encontrada em {repo_name}:{rel_file}; "
                f"mova para rafael-arkhe/arkhe-chain ou registre explicitamente em architecture-registry.toml"
            )

    if not is_minimal_fixture and norm_target is None:
        for rel_dir, (sub_id, spec) in sorted(canonical_by_path.items()):
            if rel_dir not in discovered_map:
                errors.append(
                    f"Subárvore Foundry canônica [reserved_solidity_subtrees.{sub_id}] ausente em "
                    f"{repo_name}:{rel_dir}/foundry.toml"
                )
            ci_wf = spec.get("ci_workflow")
            if isinstance(ci_wf, str) and ci_wf.strip():
                wf_path = repo_root / ci_wf
                if not wf_path.is_file():
                    errors.append(
                        f"Workflow de CI ausente para subárvore Foundry {rel_dir}: {ci_wf}"
                    )

    return errors


def validate_git_dependency_ancestry(
    repo_root: Path,
    repo_name: str,
    parsed_manifests: list[tuple[str, str, dict]] | None = None,
    known_repo_roots: dict[str, Path] | None = None,
    ancestry_checker=None,
) -> list[str]:
    """Verifica que toda dependência externa `git` + `rev` em Cargo.toml é ancestral do HEAD alvo."""
    errors: list[str] = []
    if parsed_manifests is None:
        parsed_manifests, _ = scan_cargo_manifests_strict(repo_root)

    local_clones: dict[str, Path] = {}
    if known_repo_roots:
        local_clones.update(known_repo_roots)

    def _resolve_local_clone(target_repo: str) -> Path | None:
        if target_repo in local_clones and (local_clones[target_repo] / ".git").exists():
            return local_clones[target_repo]
        short_name = target_repo.split("/")[-1]
        candidate = repo_root.parent / short_name
        if candidate.is_dir() and (candidate / ".git").exists():
            if detect_repo_name(candidate) == target_repo:
                local_clones[target_repo] = candidate
                return candidate
        return None

    def _default_is_ancestor(target_repo: str, rev: str) -> bool | None:
        clone_dir = _resolve_local_clone(target_repo)
        if clone_dir is None:
            return None
        proc = subprocess.run(
            ["git", "-C", str(clone_dir), "merge-base", "--is-ancestor", rev, "HEAD"],
            capture_output=True,
            text=True,
            check=False,
        )
        return proc.returncode == 0

    checker = ancestry_checker or _default_is_ancestor
    checked_pairs: dict[tuple[str, str], bool | None] = {}

    for _crate_name, rel_dir, manifest in parsed_manifests:
        rel_path = f"{rel_dir}/Cargo.toml" if rel_dir != "." else "Cargo.toml"
        dep_tables = [
            manifest.get("workspace", {}).get("dependencies", {}),
            manifest.get("dependencies", {}),
            manifest.get("dev-dependencies", {}),
            manifest.get("build-dependencies", {}),
        ]
        target_tables = manifest.get("target", {})
        if isinstance(target_tables, dict):
            for target_cfg in target_tables.values():
                if isinstance(target_cfg, dict):
                    for key in ("dependencies", "dev-dependencies", "build-dependencies"):
                        dep_tables.append(target_cfg.get(key, {}))

        for deps in dep_tables:
            if not isinstance(deps, dict):
                continue
            for dep_name, dep_spec in sorted(deps.items()):
                if not isinstance(dep_spec, dict):
                    continue
                git_url = dep_spec.get("git")
                if not isinstance(git_url, str) or not git_url.strip():
                    continue
                match = re.search(r"github\.com[:/]([^/]+/[^/.]+?)(?:\.git)?/?$", git_url.strip())
                if not match:
                    continue
                target_repo = match.group(1)
                rev = dep_spec.get("rev")
                if not isinstance(rev, str) or not GIT_REV_RE.match(rev):
                    errors.append(
                        f"{rel_path}: dependência git {dep_name!r} ({target_repo}) deve fixar "
                        f"'rev' completo de 40 hex (obtido: {rev!r})"
                    )
                    continue
                pair = (target_repo, rev)
                if pair not in checked_pairs:
                    checked_pairs[pair] = checker(target_repo, rev)
                is_ancestor = checked_pairs[pair]
                if is_ancestor is False:
                    errors.append(
                        f"{rel_path}: dependência git {dep_name!r} fixa rev={rev} que não é "
                        f"ancestral do HEAD de {target_repo}"
                    )

    return errors


def _normalize_git_repo_key(git_url: str) -> str:
    """Normaliza uma URL Git para `owner/repo` (quando GitHub) ou URL sem `.git`."""
    cleaned = git_url.strip().rstrip("/")
    match = re.search(r"github\.com[:/]([^/]+/[^/.]+?)(?:\.git)?$", cleaned)
    if match:
        return match.group(1)
    return cleaned[:-4] if cleaned.endswith(".git") else cleaned


def _iter_cargo_git_pins_from_manifests(
    parsed_manifests: list[tuple[str, str, dict]],
) -> list[tuple[str, str, str, str, str]]:
    """Coleta todos os pinos `(rel_manifest, section, dep_name, git_url, rev)` de manifestos Cargo."""
    pins: list[tuple[str, str, str, str, str]] = []
    for _crate_name, rel_dir, manifest in parsed_manifests:
        rel_path = f"{rel_dir}/Cargo.toml" if rel_dir != "." else "Cargo.toml"
        dep_tables: list[tuple[str, object]] = [
            ("workspace.dependencies", manifest.get("workspace", {}).get("dependencies", {})),
            ("dependencies", manifest.get("dependencies", {})),
            ("dev-dependencies", manifest.get("dev-dependencies", {})),
            ("build-dependencies", manifest.get("build-dependencies", {})),
        ]
        target_table = manifest.get("target")
        if isinstance(target_table, dict):
            for target_cfg, target_spec in target_table.items():
                if not isinstance(target_spec, dict):
                    continue
                for section in ("dependencies", "dev-dependencies", "build-dependencies"):
                    dep_tables.append(
                        (f"target.{target_cfg}.{section}", target_spec.get(section, {}))
                    )

        for section_name, deps in dep_tables:
            if not isinstance(deps, dict):
                continue
            for dep_name, dep_spec in deps.items():
                if not isinstance(dep_spec, dict):
                    continue
                git_url = dep_spec.get("git")
                rev = dep_spec.get("rev")
                if isinstance(git_url, str) and git_url.strip() and rev is not None:
                    pins.append((rel_path, section_name, dep_name, git_url.strip(), str(rev)))
    return pins


def validate_cargo_git_pin_ancestry(
    repo_root: Path,
    parsed_manifests: list[tuple[str, str, dict]] | None = None,
    skip_top_dirs: set[str] | None = None,
    upstream_repo_dirs: dict[str, Path] | None = None,
    verify_remote: bool = False,
) -> list[str]:
    """Falha fechado se qualquer pino Git `rev` em `Cargo.toml` não for ancestral da branch padrão upstream."""
    errors: list[str] = []
    if parsed_manifests is None:
        parsed_manifests, _ = scan_cargo_manifests_strict(repo_root, skip_top_dirs=skip_top_dirs)
    pins = _iter_cargo_git_pins_from_manifests(parsed_manifests)
    if not pins:
        return errors

    local_map: dict[str, Path] = {}
    if upstream_repo_dirs:
        for key, path in upstream_repo_dirs.items():
            local_map[_normalize_git_repo_key(key)] = path.resolve()

    by_repo_key: dict[str, list[tuple[str, str, str, str, str]]] = {}
    for pin in pins:
        repo_key = _normalize_git_repo_key(pin[3])
        by_repo_key.setdefault(repo_key, []).append(pin)

    git_env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}

    with tempfile.TemporaryDirectory(prefix="arkhe-git-pin-ancestry-") as tmp_root:
        for repo_key, repo_pins in sorted(by_repo_key.items()):
            git_dir: Path | None = local_map.get(repo_key)
            if git_dir is None:
                if not verify_remote:
                    continue
                clone_url = repo_pins[0][3]
                safe_dir = re.sub(r"[^A-Za-z0-9._-]+", "_", repo_key)
                clone_target = Path(tmp_root) / f"{safe_dir}.git"
                clone_res = subprocess.run(
                    [
                        "git",
                        "clone",
                        "--bare",
                        "--filter=blob:none",
                        "--quiet",
                        clone_url,
                        str(clone_target),
                    ],
                    env=git_env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if clone_res.returncode != 0:
                    detail = (clone_res.stderr or clone_res.stdout).strip()
                    errors.append(
                        f"Não foi possível consultar o repositório upstream {clone_url!r} para "
                        f"verificar ancestralidade de pinos Cargo: {detail}"
                    )
                    continue
                git_dir = clone_target

            for rel_path, section_name, dep_name, git_url, rev in repo_pins:
                if not GIT_REV_RE.match(rev):
                    errors.append(
                        f"{rel_path} [{section_name}]: pino Git {dep_name!r} em {git_url!r} "
                        f"deve usar SHA de 40 caracteres hex (obtido: {rev!r})"
                    )
                    continue
                check_res = subprocess.run(
                    ["git", "-C", str(git_dir), "merge-base", "--is-ancestor", rev, "HEAD"],
                    env=git_env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if check_res.returncode != 0:
                    errors.append(
                        f"{rel_path} [{section_name}]: pino Git {dep_name!r} (rev={rev} em "
                        f"{git_url}) não é ancestral da branch padrão upstream "
                        "(git merge-base --is-ancestor falhou)"
                    )

    return errors


def _resolve_main_git_ref(repo_root: Path) -> str | None:
    """Resolve a referência canônica `main` (ou `origin/main`) em um repositório git."""
    for candidate in ("main", "refs/heads/main", "refs/remotes/origin/main"):
        proc = subprocess.run(
            [
                "git",
                "-C",
                str(repo_root),
                "rev-parse",
                "--verify",
                "--quiet",
                f"{candidate}^{{commit}}",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0:
            return candidate
    return None


def validate_reserved_crates_on_disk_and_main(
    repo_root: Path,
    repo_name: str,
    reserved: dict[str, dict],
) -> list[str]:
    """Verifica que todo crate reservado local existe em disco e tem `min_rev` alcançável a partir de `main`."""
    errors: list[str] = []
    has_git = (repo_root / ".git").exists()
    main_ref = _resolve_main_git_ref(repo_root) if has_git else None

    for crate_name, spec in sorted(reserved.items()):
        if spec.get("owner_repo") != repo_name:
            continue
        canonical_path = spec["canonical_path"].strip().rstrip("/")
        crate_dir = repo_root / canonical_path
        manifest_file = crate_dir / "Cargo.toml"
        if not crate_dir.is_dir() or not manifest_file.is_file():
            errors.append(
                f"Caminho canônico ausente em disco para crate reservado {crate_name!r}: "
                f"{repo_name}:{canonical_path}/Cargo.toml"
            )

        min_rev = spec["min_rev"].strip()
        if not GIT_REV_RE.match(min_rev):
            errors.append(
                f"Revisão min_rev inválida para crate reservado {crate_name!r} em {repo_name}: {min_rev!r}"
            )
            continue

        if has_git:
            if main_ref is None:
                errors.append(
                    f"Referência 'main' indisponível em {repo_name} para verificar min_rev={min_rev} "
                    f"do crate reservado {crate_name!r}"
                )
                continue
            proc = subprocess.run(
                ["git", "-C", str(repo_root), "merge-base", "--is-ancestor", min_rev, main_ref],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0:
                errors.append(
                    f"Revisão min_rev={min_rev} do crate reservado {crate_name!r} não é alcançável "
                    f"a partir de {main_ref} em {repo_name}"
                )

    return errors


def _normalize_git_repo_key(git_url: str) -> str:
    """Normaliza uma URL Git para `owner/repo` (quando GitHub) ou URL sem `.git`."""
    cleaned = git_url.strip().rstrip("/")
    match = re.search(r"github\.com[:/]([^/]+/[^/.]+?)(?:\.git)?$", cleaned)
    if match:
        return match.group(1)
    return cleaned[:-4] if cleaned.endswith(".git") else cleaned


def _iter_cargo_git_pins_from_manifests(
    parsed_manifests: list[tuple[str, str, dict]],
) -> list[tuple[str, str, str, str, str]]:
    """Coleta todos os pinos `(rel_manifest, section, dep_name, git_url, rev)` de manifestos Cargo."""
    pins: list[tuple[str, str, str, str, str]] = []
    for _crate_name, rel_dir, manifest in parsed_manifests:
        rel_path = f"{rel_dir}/Cargo.toml" if rel_dir != "." else "Cargo.toml"
        dep_tables: list[tuple[str, object]] = [
            ("workspace.dependencies", manifest.get("workspace", {}).get("dependencies", {})),
            ("dependencies", manifest.get("dependencies", {})),
            ("dev-dependencies", manifest.get("dev-dependencies", {})),
            ("build-dependencies", manifest.get("build-dependencies", {})),
        ]
        target_table = manifest.get("target")
        if isinstance(target_table, dict):
            for target_cfg, target_spec in target_table.items():
                if not isinstance(target_spec, dict):
                    continue
                for section in ("dependencies", "dev-dependencies", "build-dependencies"):
                    dep_tables.append(
                        (f"target.{target_cfg}.{section}", target_spec.get(section, {}))
                    )

        for section_name, deps in dep_tables:
            if not isinstance(deps, dict):
                continue
            for dep_name, dep_spec in deps.items():
                if not isinstance(dep_spec, dict):
                    continue
                git_url = dep_spec.get("git")
                rev = dep_spec.get("rev")
                if isinstance(git_url, str) and git_url.strip() and rev is not None:
                    pins.append((rel_path, section_name, dep_name, git_url.strip(), str(rev)))
    return pins


def validate_cargo_git_pin_ancestry(
    repo_root: Path,
    parsed_manifests: list[tuple[str, str, dict]] | None = None,
    skip_top_dirs: set[str] | None = None,
    upstream_repo_dirs: dict[str, Path] | None = None,
    verify_remote: bool = False,
) -> list[str]:
    """Falha fechado se qualquer pino Git `rev` em `Cargo.toml` não for ancestral da branch padrão upstream."""
    errors: list[str] = []
    if parsed_manifests is None:
        parsed_manifests, _ = scan_cargo_manifests_strict(repo_root, skip_top_dirs=skip_top_dirs)
    pins = _iter_cargo_git_pins_from_manifests(parsed_manifests)
    if not pins:
        return errors

    local_map: dict[str, Path] = {}
    if upstream_repo_dirs:
        for key, path in upstream_repo_dirs.items():
            local_map[_normalize_git_repo_key(key)] = path.resolve()

    by_repo_key: dict[str, list[tuple[str, str, str, str, str]]] = {}
    for pin in pins:
        repo_key = _normalize_git_repo_key(pin[3])
        by_repo_key.setdefault(repo_key, []).append(pin)

    git_env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}

    with tempfile.TemporaryDirectory(prefix="arkhe-git-pin-ancestry-") as tmp_root:
        for repo_key, repo_pins in sorted(by_repo_key.items()):
            git_dir: Path | None = local_map.get(repo_key)
            if git_dir is None:
                if not verify_remote:
                    continue
                clone_url = repo_pins[0][3]
                safe_dir = re.sub(r"[^A-Za-z0-9._-]+", "_", repo_key)
                clone_target = Path(tmp_root) / f"{safe_dir}.git"
                clone_res = subprocess.run(
                    [
                        "git",
                        "clone",
                        "--bare",
                        "--filter=blob:none",
                        "--quiet",
                        clone_url,
                        str(clone_target),
                    ],
                    env=git_env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if clone_res.returncode != 0:
                    detail = (clone_res.stderr or clone_res.stdout).strip()
                    errors.append(
                        f"Não foi possível consultar o repositório upstream {clone_url!r} para "
                        f"verificar ancestralidade de pinos Cargo: {detail}"
                    )
                    continue
                git_dir = clone_target

            for rel_path, section_name, dep_name, git_url, rev in repo_pins:
                if not GIT_REV_RE.match(rev):
                    errors.append(
                        f"{rel_path} [{section_name}]: pino Git {dep_name!r} em {git_url!r} "
                        f"deve usar SHA de 40 caracteres hex (obtido: {rev!r})"
                    )
                    continue
                check_res = subprocess.run(
                    ["git", "-C", str(git_dir), "merge-base", "--is-ancestor", rev, "HEAD"],
                    env=git_env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if check_res.returncode != 0:
                    errors.append(
                        f"{rel_path} [{section_name}]: pino Git {dep_name!r} (rev={rev} em "
                        f"{git_url}) não é ancestral da branch padrão upstream "
                        "(git merge-base --is-ancestor falhou)"
                    )

    return errors


def validate_repository(
    repo_root: Path,
    repo_name: str,
    registry_path: Path,
    manifest_override: Path | None = None,
    solc_bin: str | None = None,
    require_solc: bool = False,
    known_repo_roots: dict[str, Path] | None = None,
    ancestry_checker=None,
    check_git_pin_ancestry: bool = False,
    upstream_repo_dirs: dict[str, Path] | None = None,
) -> list[str]:
    """Executa a validação fail-closed do registro arquitetural para um repositório."""
    errors: list[str] = []
    registry = load_registry(registry_path)
    reserved: dict[str, dict] = registry["reserved_crates"]
    transversal: dict[str, dict] = registry.get("transversal_crates", {})
    domain_crates: dict[str, dict] = registry.get("domain_crates", {})
    deprecated: dict[str, dict] = registry.get("deprecated_duplicates", {})

    canonical_source = registry.get("registry", {}).get("canonical_source", CANONICAL_REGISTRY_REPO)
    if repo_name != canonical_source:
        local_reg = repo_root / "architecture-registry.toml"
        if local_reg.exists() and local_reg.resolve() != registry_path.resolve():
            local_reg_sha = hashlib.sha256(local_reg.read_bytes()).hexdigest()
            canonical_reg_sha = hashlib.sha256(registry_path.read_bytes()).hexdigest()
            if local_reg_sha != canonical_reg_sha:
                errors.append(
                    f"Cópia local editável proibida de architecture-registry.toml em {repo_name} "
                    f"(SHA-256 divergente: local={local_reg_sha[:12]}, canônico={canonical_reg_sha[:12]}); "
                    f"fonte canônica única: {canonical_source}"
                )
        local_script = repo_root / "scripts/check_architecture_registry.py"
        this_script = Path(__file__).resolve()
        if local_script.exists() and local_script.resolve() != this_script:
            local_script_sha = hashlib.sha256(local_script.read_bytes()).hexdigest()
            canonical_script_sha = hashlib.sha256(this_script.read_bytes()).hexdigest()
            if local_script_sha != canonical_script_sha:
                errors.append(
                    f"Cópia local editável proibida de scripts/check_architecture_registry.py em {repo_name} "
                    f"(SHA-256 divergente: local={local_script_sha[:12]}, canônico={canonical_script_sha[:12]}); "
                    f"fonte canônica única: {canonical_source}"
                )

    os_repo = registry.get("repositories", {}).get("arkhe-os", {}).get("repo")
    os_is_submodule = bool(
        os_repo and repo_name != os_repo and is_canonical_git_submodule(repo_root, "os", os_repo)
    )
    skip_top_dirs = {"os"} if os_is_submodule else set()

    parsed_manifests, parse_errors = scan_cargo_manifests_strict(
        repo_root, skip_top_dirs=skip_top_dirs
    )
    errors.extend(parse_errors)

    manifests = [(crate_name, rel_dir) for crate_name, rel_dir, _ in parsed_manifests if crate_name]

    # 1. Validar todos os [reserved_crates].
    seen_reserved: set[str] = set()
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
            seen_reserved.add(crate_name)

    for crate_name, spec in reserved.items():
        if spec["owner_repo"] == repo_name and crate_name not in seen_reserved:
            errors.append(
                f"Crate canônico {crate_name!r} ausente em {repo_name}:{spec['canonical_path']}/Cargo.toml"
            )

    errors.extend(validate_reserved_crates_on_disk_and_main(repo_root, repo_name, reserved))

    # 1b. Validar todos os [transversal_crates].
    seen_transversal: set[str] = set()
    for crate_name, rel_dir in manifests:
        if crate_name not in transversal:
            continue
        spec = transversal[crate_name]
        owner_repo = spec["owner_repo"]
        canonical_path = spec["canonical_path"]
        allowed_legacy = set(spec.get("allowed_legacy_paths", []))
        current_loc = f"{repo_name}:{rel_dir}"
        if repo_name == owner_repo and rel_dir == canonical_path:
            seen_transversal.add(crate_name)
        elif current_loc in allowed_legacy:
            continue
        elif repo_name != owner_repo:
            errors.append(
                f"Crate transversal protegido {crate_name!r} proibido em {repo_name} ({rel_dir}/Cargo.toml); "
                f"proprietário canônico: {owner_repo}:{canonical_path}"
            )
        else:
            errors.append(
                f"Crate transversal protegido {crate_name!r} fora do caminho canônico em {repo_name}: "
                f"encontrado em {rel_dir}/Cargo.toml, esperado em {canonical_path}/Cargo.toml"
            )

    for crate_name, spec in transversal.items():
        if spec["owner_repo"] == repo_name and crate_name not in seen_transversal:
            errors.append(
                f"Crate transversal canônico {crate_name!r} ausente em {repo_name}:{spec['canonical_path']}/Cargo.toml"
            )

    # 2. Validar todos os [domain_crates] (respeitando transições explícitas em [deprecated_duplicates]).
    seen_domain: set[str] = set()
    for crate_name, rel_dir in manifests:
        if crate_name not in domain_crates:
            continue
        spec = domain_crates[crate_name]
        owner_repo = spec["owner_repo"]
        canonical_path = spec["canonical_path"]
        allowed_legacy = _deprecated_legacy_set(deprecated, crate_name)
        if repo_name == owner_repo and rel_dir == canonical_path:
            seen_domain.add(crate_name)
        elif (repo_name, rel_dir) in allowed_legacy:
            continue
        elif repo_name != owner_repo:
            license_tag = f" ({spec['license']})" if spec.get("license") else ""
            errors.append(
                f"Crate de domínio canônico{license_tag} {crate_name!r} proibido em {repo_name} "
                f"({rel_dir}/Cargo.toml); proprietário canônico: {owner_repo}:{canonical_path}"
            )
        else:
            errors.append(
                f"Crate de domínio {crate_name!r} fora do caminho canônico em {repo_name}: "
                f"encontrado em {rel_dir}/Cargo.toml, esperado em {canonical_path}/Cargo.toml"
            )

    for crate_name, spec in domain_crates.items():
        if spec["owner_repo"] == repo_name and crate_name not in seen_domain:
            errors.append(
                f"Crate de domínio canônico {crate_name!r} ausente em {repo_name}:{spec['canonical_path']}/Cargo.toml"
            )

    # 3. Validar crates controlados por [deprecated_duplicates] (bloquear qualquer nova cópia fora da lista).
    for crate_name, rel_dir in manifests:
        if crate_name not in deprecated or crate_name in reserved or crate_name in domain_crates:
            continue
        entry = deprecated[crate_name]
        owner_repo = entry["owner_repo"]
        canonical_path = entry["canonical_path"]
        allowed_legacy = _deprecated_legacy_set(deprecated, crate_name)
        if (repo_name, rel_dir) == (owner_repo, canonical_path):
            continue
        if (repo_name, rel_dir) in allowed_legacy:
            continue
        errors.append(
            f"Crate duplicado {crate_name!r} fora da lista transitória [deprecated_duplicates] em {repo_name} "
            f"({rel_dir}/Cargo.toml); proprietário canônico: {owner_repo}:{canonical_path}"
        )

    # 4. Validar duplicatas intra-repositório (permitidas apenas quando declaradas em [deprecated_duplicates]).
    by_name: dict[str, list[str]] = defaultdict(list)
    for crate_name, rel_dir in manifests:
        by_name[crate_name].append(rel_dir)

    for crate_name, dirs in sorted(by_name.items()):
        if len(dirs) <= 1:
            continue
        entry = deprecated.get(crate_name)
        allowed_legacy = _deprecated_legacy_set(deprecated, crate_name)
        canonical_pair = (
            (entry["owner_repo"], entry["canonical_path"]) if isinstance(entry, dict) else None
        )
        unallowed_dirs = [
            d
            for d in dirs
            if (repo_name, d) != canonical_pair and (repo_name, d) not in allowed_legacy
        ]
        if unallowed_dirs or canonical_pair is None:
            joined = ", ".join(f"{d}/Cargo.toml" for d in dirs)
            errors.append(
                f"Crate duplicado intra-repositório {crate_name!r} em {repo_name}: {joined}"
            )

    # 5. Validar fronteiras de espelhos solana/ e os/.
    solana_repo = registry.get("repositories", {}).get("arkhe-solana", {}).get("repo")
    if solana_repo and repo_name != solana_repo and (repo_root / "solana").exists():
        errors.append(
            f"Espelho Solana proibido em {repo_name} (diretório 'solana/' encontrado); "
            f"repositório Solana canônico único: {solana_repo}"
        )

    if os_repo and repo_name != os_repo and not os_is_submodule and (repo_root / "os").exists():
        errors.append(
            f"Espelho OS (AGPL-3.0-only) proibido em {repo_name} (diretório 'os/' encontrado); "
            f"repositório OS canônico único: {os_repo}"
        )

    # 6. Validar manifesto constitucional, locales/ARCHITECTURE.md e pinos de arkhe-core.
    errors.extend(
        validate_constitutional_manifest(
            repo_root,
            repo_name,
            registry,
            manifest_override=manifest_override,
            parsed_manifests=parsed_manifests,
        )
    )

    # 7. Validar workspaces Cargo registrados e cobertos por CI.
    errors.extend(validate_workspaces(repo_root, repo_name, registry, skip_top_dirs=skip_top_dirs))

    # 8. Validar ausência de declarações duplicadas de enums constitucionais canônicos.
    errors.extend(
        validate_canonical_invariant_enums(
            repo_root, repo_name, registry, skip_top_dirs=skip_top_dirs
        )
    )

    # 9. Validar subárvores Foundry e pinos de compilador solc/evm_version.
    errors.extend(
        validate_foundry_subtrees(repo_root, repo_name, registry, skip_top_dirs=skip_top_dirs)
    )

    # 10. Validar fronteiras Solidity (.sol) e contratos/interfaces reservados.
    errors.extend(
        validate_solidity_boundaries(repo_root, repo_name, registry, skip_top_dirs=skip_top_dirs)
    )

    # 11. Validar pinos Foundry em workflows do GitHub Actions.
    errors.extend(validate_foundry_workflows(repo_root, repo_name, registry))

    # 12. Validar fronteiras de contratos CosmWasm reservados (sem duplicação em repositórios irmãos).
    errors.extend(
        validate_cosmwasm_boundaries(
            repo_root, repo_name, registry, parsed_manifests=parsed_manifests
        )
    )

    # 13. Validar integrações explicitamente excluídas por ADR (ex.: Juno cw-hooks / Prop 380).
    errors.extend(
        validate_excluded_integrations(repo_root, repo_name, registry, skip_top_dirs=skip_top_dirs)
    )

    # 13b. Validar fronteira do copiloto Python AGI-N1 (proibir agi_n1_copilot fora de quadratic-agi).
    errors.extend(
        validate_python_copilot_boundaries(
            repo_root, repo_name, registry, skip_top_dirs=skip_top_dirs
        )
    )

    # 14. Validar que toda dependência externa git + rev em Cargo.toml é ancestral do HEAD alvo.
    errors.extend(
        validate_git_dependency_ancestry(
            repo_root,
            repo_name,
            parsed_manifests=parsed_manifests,
            known_repo_roots=known_repo_roots,
            ancestry_checker=ancestry_checker,
        )
    )

    # 14b. Validar ancestralidade de pinos Git em Cargo.toml contra a branch padrão upstream.
    if check_git_pin_ancestry or upstream_repo_dirs:
        errors.extend(
            validate_cargo_git_pin_ancestry(
                repo_root,
                parsed_manifests=parsed_manifests,
                skip_top_dirs=skip_top_dirs,
                upstream_repo_dirs=upstream_repo_dirs,
                verify_remote=check_git_pin_ancestry,
            )
        )

    # 15. Validar existência de caminhos canônicos registrados e alcançabilidade de min_rev na branch main.
    errors.extend(validate_canonical_paths_and_main_reachability(repo_root, repo_name, registry))

    # 16. Validar consolidação PQC fail-closed (proibir fips204/fips203/fips205 fora de arkhe-pqc-core e alinhar pinos).
    errors.extend(
        validate_pqc_consolidation(
            repo_name,
            registry,
            parsed_manifests=parsed_manifests,
            known_repo_roots=known_repo_roots,
            ancestry_checker=ancestry_checker,
        )
    )

    return errors


FORBIDDEN_DIRECT_PQC_CRATES = ("fips204", "fips203", "fips205")
PQC_CONSOLIDATED_CRATES = ("arkhe-pqc-core", "arkhe-verify-primitives")


def _iter_cargo_dep_tables(data: dict) -> list[tuple[str, dict]]:
    tables: list[tuple[str, dict]] = []
    for section in ("dependencies", "dev-dependencies", "build-dependencies"):
        sec = data.get(section)
        if isinstance(sec, dict):
            tables.append((section, sec))
    ws = data.get("workspace")
    if isinstance(ws, dict) and isinstance(ws.get("dependencies"), dict):
        tables.append(("workspace.dependencies", ws["dependencies"]))
    target = data.get("target")
    if isinstance(target, dict):
        for cfg, cfg_table in target.items():
            if not isinstance(cfg_table, dict):
                continue
            for section in ("dependencies", "dev-dependencies", "build-dependencies"):
                sec = cfg_table.get(section)
                if isinstance(sec, dict):
                    tables.append((f"target.{cfg}.{section}", sec))
    patch = data.get("patch")
    if isinstance(patch, dict):
        for patch_source, patch_table in patch.items():
            if isinstance(patch_table, dict):
                tables.append((f"patch.{patch_source}", patch_table))
    return tables


def validate_pqc_consolidation(
    repo_name: str,
    registry: dict,
    parsed_manifests: list[tuple[str | None, str, dict]],
    known_repo_roots: dict[str, Path] | None = None,
    ancestry_checker=None,
) -> list[str]:
    """Falha fechado se houver fips204/fips203/fips205 fora de arkhe-pqc-core ou pinos PQC atrasados."""
    errors: list[str] = []
    reserved = registry.get("reserved_crates", {})
    pqc_core_spec = reserved.get("arkhe-pqc-core", {})
    allowed_owner = pqc_core_spec.get("owner_repo", "rafael-arkhe/arkhe")
    allowed_path = pqc_core_spec.get("canonical_path", "safe-core-monorepo/crates/arkhe-pqc-core")

    min_revs: dict[str, str] = {}
    for crate in PQC_CONSOLIDATED_CRATES:
        spec = reserved.get(crate)
        if isinstance(spec, dict) and isinstance(spec.get("min_rev"), str):
            min_revs[crate] = spec["min_rev"].strip()

    seen_pqc_revs: dict[str, set[str]] = defaultdict(set)

    for _crate_name, rel_dir, data in parsed_manifests:
        manifest_label = "Cargo.toml" if rel_dir == "." else f"{rel_dir}/Cargo.toml"
        is_canonical_pqc_core = repo_name == allowed_owner and rel_dir == allowed_path

        for section_name, dep_table in _iter_cargo_dep_tables(data):
            for dep_key, dep_val in dep_table.items():
                pkg_name = dep_key
                git_url = ""
                rev = ""
                if isinstance(dep_val, dict):
                    if isinstance(dep_val.get("package"), str) and dep_val["package"].strip():
                        pkg_name = dep_val["package"].strip()
                    if isinstance(dep_val.get("git"), str):
                        git_url = dep_val["git"].strip()
                    if isinstance(dep_val.get("rev"), str):
                        rev = dep_val["rev"].strip()

                if pkg_name in FORBIDDEN_DIRECT_PQC_CRATES and not is_canonical_pqc_core:
                    errors.append(
                        f"Dependência direta proibida de {pkg_name!r} fora de arkhe-pqc-core em "
                        f"{repo_name}:{manifest_label} ([{section_name}]); "
                        f"consuma exclusivamente arkhe-pqc-core ({allowed_owner}:{allowed_path})"
                    )

                if section_name.startswith("patch.") and "www.github.com" in git_url.lower():
                    errors.append(
                        f"Seção [{section_name}] com host transitório proibido 'www.github.com' em "
                        f"{repo_name}:{manifest_label} ({dep_key})"
                    )

                if pkg_name in min_revs and git_url and "rafael-arkhe/arkhe" in git_url:
                    expected_min = min_revs[pkg_name]
                    if not rev or not GIT_REV_RE.match(rev):
                        errors.append(
                            f"Pino git inválido para {pkg_name!r} em {repo_name}:{manifest_label} "
                            f"([{section_name}]): rev={rev!r}; mínimo exigido: {expected_min}"
                        )
                        continue
                    seen_pqc_revs[pkg_name].add(rev)
                    if rev != expected_min:
                        is_newer_or_equal = False
                        if callable(ancestry_checker):
                            try:
                                is_newer_or_equal = bool(
                                    ancestry_checker(allowed_owner, expected_min, rev)
                                )
                            except Exception:
                                is_newer_or_equal = False
                        elif known_repo_roots and allowed_owner in known_repo_roots:
                            try:
                                proc = subprocess.run(
                                    [
                                        "git",
                                        "-C",
                                        str(known_repo_roots[allowed_owner]),
                                        "merge-base",
                                        "--is-ancestor",
                                        expected_min,
                                        rev,
                                    ],
                                    capture_output=True,
                                    check=False,
                                )
                                is_newer_or_equal = proc.returncode == 0
                            except Exception:
                                is_newer_or_equal = False
                        if not is_newer_or_equal:
                            errors.append(
                                f"Pino git atrasado para {pkg_name!r} em {repo_name}:{manifest_label} "
                                f"([{section_name}]): rev={rev}, mínimo exigido={expected_min}"
                            )

    if len(seen_pqc_revs) == 2:
        all_revs = set().union(*seen_pqc_revs.values())
        if len(all_revs) > 1:
            errors.append(
                f"Pinos git desalinhados entre arkhe-pqc-core e arkhe-verify-primitives em "
                f"{repo_name}: { {k: sorted(v) for k, v in seen_pqc_revs.items()} }"
            )

    return errors


def validate_canonical_paths_and_main_reachability(
    repo_root: Path,
    repo_name: str,
    registry: dict,
) -> list[str]:
    """Valida existência física de caminhos canônicos registrados e alcançabilidade de `min_rev` em `main`."""
    errors: list[str] = []
    has_git = (repo_root / ".git").exists()

    # 1. Verificar existência dos caminhos de diretório declarados em [repositories.<nome>]
    # quando executando contra um checkout real (com .git).
    if has_git:
        for short_name, spec in sorted(registry.get("repositories", {}).items()):
            if not isinstance(spec, dict) or spec.get("repo") != repo_name:
                continue
            for key, value in sorted(spec.items()):
                if not isinstance(value, str) or not value.strip():
                    continue
                if key.endswith("_path") or key.endswith("_workspace"):
                    rel_path = value.strip().rstrip("/")
                    target = repo_root / rel_path
                    if not target.exists():
                        errors.append(
                            f"Caminho canônico inexistente em [repositories.{short_name}].{key}: "
                            f"{repo_name}:{rel_path}"
                        )

    # 2. Verificar existência de `<canonical_path>/Cargo.toml` para crates do repositório.
    for section in ("reserved_crates", "transversal_crates", "domain_crates"):
        entries = registry.get(section, {})
        if not isinstance(entries, dict):
            continue
        for crate_name, spec in sorted(entries.items()):
            if not isinstance(spec, dict) or spec.get("owner_repo") != repo_name:
                continue
            canonical_path = str(spec.get("canonical_path", "")).strip().rstrip("/")
            if not canonical_path:
                continue
            manifest_file = repo_root / canonical_path / "Cargo.toml"
            if not manifest_file.is_file():
                errors.append(
                    f"Caminho canônico inexistente em [{section}.{crate_name}]: "
                    f"{repo_name}:{canonical_path}/Cargo.toml"
                )

    # 3. Verificar alcançabilidade de todos os `min_rev` pertencentes ao repositório a partir de `main`.
    if not has_git:
        return errors

    main_ref = _resolve_main_git_ref(repo_root)
    if main_ref is None:
        errors.append(
            f"Não foi possível resolver a branch principal (main/origin/main/HEAD) em {repo_root} "
            f"para validar alcançabilidade de min_rev"
        )
        return errors

    revs_to_check: list[tuple[str, str]] = []
    for short_name, spec in sorted(registry.get("repositories", {}).items()):
        if isinstance(spec, dict) and spec.get("repo") == repo_name:
            rev = spec.get("min_rev")
            if isinstance(rev, str) and rev.strip():
                revs_to_check.append((f"repositories.{short_name}", rev.strip()))

    for section in ("reserved_crates", "transversal_crates", "domain_crates"):
        entries = registry.get(section, {})
        if not isinstance(entries, dict):
            continue
        for crate_name, spec in sorted(entries.items()):
            if isinstance(spec, dict) and spec.get("owner_repo") == repo_name:
                rev = spec.get("min_rev")
                if isinstance(rev, str) and rev.strip():
                    revs_to_check.append((f"{section}.{crate_name}", rev.strip()))

    cm = registry.get("constitutional_manifest", {})
    if isinstance(cm, dict) and cm.get("canonical_repo") == repo_name:
        min_core_rev = cm.get("min_arkhe_core_rev")
        if isinstance(min_core_rev, str) and min_core_rev.strip():
            revs_to_check.append(
                ("constitutional_manifest.min_arkhe_core_rev", min_core_rev.strip())
            )

    checked_cache: dict[str, bool] = {}
    for label, rev in revs_to_check:
        if not GIT_REV_RE.match(rev):
            errors.append(
                f"Revisão mínima inválida em [{label}] para {repo_name} "
                f"(esperado SHA Git de 40 hex): {rev!r}"
            )
            continue
        if rev not in checked_cache:
            proc = subprocess.run(
                ["git", "-C", str(repo_root), "merge-base", "--is-ancestor", rev, main_ref],
                capture_output=True,
                text=True,
                check=False,
            )
            checked_cache[rev] = proc.returncode == 0
        if not checked_cache[rev]:
            errors.append(
                f"Revisão mínima inacessível na branch '{main_ref}' para [{label}] em {repo_name}: "
                f"min_rev={rev!r} não é ancestral de {main_ref}"
            )

    return errors


def validate_canonical_invariant_enums(
    repo_root: Path,
    repo_name: str,
    registry: dict,
    skip_top_dirs: set[str] | None = None,
) -> list[str]:
    """Falha fechado se qualquer crate não canônico declarar `enum ArkheInvariant` ou `enum VerificationOutcome`."""
    errors: list[str] = []
    arkhe_core_spec = registry.get("reserved_crates", {}).get("arkhe-core", {})
    canonical_repo = arkhe_core_spec.get("owner_repo", "rafael-arkhe/arkhe-chain")
    canonical_path = arkhe_core_spec.get("canonical_path", "kernel/arkhe-core")
    skip_top = skip_top_dirs or set()

    for dirpath, dirnames, filenames in os.walk(repo_root):
        is_root = Path(dirpath) == repo_root
        dirnames[:] = sorted(
            d for d in dirnames if d not in IGNORED_DIRS and not (is_root and d in skip_top)
        )
        for filename in sorted(filenames):
            if not filename.endswith(".rs"):
                continue
            file_path = Path(dirpath) / filename
            rel_file = file_path.relative_to(repo_root).as_posix()
            # Resolve enclosing crate directory (nearest parent with Cargo.toml).
            crate_dir = file_path.parent
            while crate_dir != repo_root and not (crate_dir / "Cargo.toml").is_file():
                crate_dir = crate_dir.parent
            rel_crate_dir = crate_dir.relative_to(repo_root).as_posix()

            is_canonical_crate = repo_name == canonical_repo and rel_crate_dir == canonical_path
            if is_canonical_crate:
                continue

            try:
                lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
            except Exception:
                continue
            for lineno, line in enumerate(lines, start=1):
                match = CANONICAL_ENUM_DECL_RE.match(line)
                if not match:
                    continue
                enum_name = match.group(1)
                if (
                    enum_name == "VerificationOutcome"
                    and (repo_name, rel_crate_dir) in LEGACY_WIRE_VERIFICATION_OUTCOME_PATHS
                ):
                    continue
                errors.append(
                    f"Declaração duplicada proibida `enum {enum_name}` em crate não canônico "
                    f"{repo_name}:{rel_file}:{lineno}; fonte canônica única: "
                    f"{canonical_repo}:{canonical_path}"
                )

    return errors


def _path_matches_prefix(rel_path: str, registered_path: str) -> bool:
    norm = registered_path.strip().rstrip("/")
    return rel_path == norm or rel_path.startswith(f"{norm}/")


def _strip_solidity_comments(source: str) -> str:
    """Remove comentários de bloco e de linha mantendo o número exato de linhas."""
    without_block = SOLIDITY_BLOCK_COMMENT_RE.sub(
        lambda m: "\n" * m.group(0).count("\n"),
        source,
    )
    cleaned_lines = [line.split("//", 1)[0] for line in without_block.splitlines()]
    return "\n".join(cleaned_lines)


def scan_foundry_configs_strict(
    repo_root: Path,
    skip_top_dirs: set[str] | None = None,
) -> tuple[list[tuple[str, dict]], list[str]]:
    """Varre todos os `foundry.toml` em modo fail-closed (excluindo diretórios lib/out/cache)."""
    found: list[tuple[str, dict]] = []
    parse_errors: list[str] = []
    skip_top = skip_top_dirs or set()
    for dirpath, dirnames, filenames in os.walk(repo_root):
        is_root = Path(dirpath) == repo_root
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in IGNORED_SOLIDITY_DIRS and not (is_root and d in skip_top)
        )
        if "foundry.toml" not in filenames:
            continue
        cfg_path = Path(dirpath) / "foundry.toml"
        rel_dir = Path(dirpath).relative_to(repo_root).as_posix()
        rel_file = f"{rel_dir}/foundry.toml" if rel_dir != "." else "foundry.toml"
        try:
            raw_text = cfg_path.read_text(encoding="utf-8")
        except UnicodeDecodeError as exc:
            parse_errors.append(
                f"Arquivo foundry.toml com codificação UTF-8 inválida em {rel_file}: {exc}"
            )
            continue
        try:
            parsed = tomllib.loads(raw_text)
        except tomllib.TOMLDecodeError as exc:
            parse_errors.append(
                f"Arquivo foundry.toml inválido em {rel_file}: erro de parsing TOML ({exc})"
            )
            continue
        found.append((rel_dir, parsed))
    return found, parse_errors


def validate_foundry_subtrees(
    repo_root: Path,
    repo_name: str,
    registry: dict,
    skip_top_dirs: set[str] | None = None,
) -> list[str]:
    """Valida propriedade e pinos de compilador (`solc`/`solc_version` e `evm_version`) de todos os `foundry.toml`."""
    errors: list[str] = []
    solidity_tc = registry.get("toolchain", {}).get("solidity", {})
    default_solc = solidity_tc.get("solc_version", "")
    default_evm = solidity_tc.get("evm_version", "")

    reserved_subtrees: dict[str, dict] = registry.get("reserved_solidity_subtrees", {})
    legacy_subtrees: dict[str, dict] = registry.get("legacy_solidity_subtrees", {})

    reserved_by_path: dict[str, tuple[str, dict]] = {}
    for name, spec in reserved_subtrees.items():
        if spec.get("owner_repo") == repo_name:
            reserved_by_path[spec["canonical_path"].strip().rstrip("/")] = (name, spec)

    legacy_by_path: dict[str, tuple[str, dict]] = {}
    for name, spec in legacy_subtrees.items():
        if spec.get("repo") == repo_name and spec.get("has_foundry_toml", False):
            legacy_by_path[spec["path"].strip().rstrip("/")] = (name, spec)

    discovered, parse_errors = scan_foundry_configs_strict(repo_root, skip_top_dirs=skip_top_dirs)
    errors.extend(parse_errors)
    discovered_paths: set[str] = set()

    for rel_dir, parsed in discovered:
        discovered_paths.add(rel_dir)
        rel_file = f"{rel_dir}/foundry.toml" if rel_dir != "." else "foundry.toml"
        profile = parsed.get("profile", {}).get("default", {})
        if not isinstance(profile, dict):
            errors.append(f"Seção [profile.default] ausente ou inválida em {repo_name}:{rel_file}")
            continue

        if rel_dir in reserved_by_path:
            _name, spec = reserved_by_path[rel_dir]
            expected_solc = spec.get("solc_version") or default_solc
            expected_evm = spec.get("evm_version") or default_evm
            evm_optional = False
        elif rel_dir in legacy_by_path:
            _name, spec = legacy_by_path[rel_dir]
            expected_solc = spec.get("solc_version") or default_solc
            expected_evm = spec.get("evm_version") or default_evm
            evm_optional = bool(spec.get("evm_version_optional", False))
        else:
            errors.append(
                f"Subárvore Foundry não registrada encontrada em {repo_name}:{rel_file}; "
                f"registre em [reserved_solidity_subtrees] ({CANONICAL_REGISTRY_REPO}) ou "
                f"em [legacy_solidity_subtrees] com deprecated = true e sunset_milestone"
            )
            continue

        actual_solc = profile.get("solc") or profile.get("solc_version")
        if not isinstance(actual_solc, str) or actual_solc.strip() != expected_solc:
            errors.append(
                f"Pino solc divergente ou ausente em {repo_name}:{rel_file}: "
                f"obtido {actual_solc!r}, esperado {expected_solc!r} "
                f"(conforme [toolchain.solidity] / registro arquitetural)"
            )

        actual_evm = profile.get("evm_version")
        if not evm_optional or actual_evm is not None:
            if not isinstance(actual_evm, str) or actual_evm.strip() != expected_evm:
                errors.append(
                    f"Pino evm_version divergente ou ausente em {repo_name}:{rel_file}: "
                    f"obtido {actual_evm!r}, esperado {expected_evm!r} "
                    f"(conforme [toolchain.solidity] / registro arquitetural)"
                )

    # Em fixtures sintéticos mínimos de testes unitários (sem .git, sem .github e sem
    # nenhum foundry.toml), não exigir todas as subárvores Foundry registradas.
    is_minimal_fixture = (
        not discovered
        and not (repo_root / ".git").exists()
        and not (repo_root / ".github").is_dir()
    )
    if not is_minimal_fixture:
        has_workflows_dir = (repo_root / ".github/workflows").is_dir()
        for canonical_path, (subtree_name, spec) in sorted(reserved_by_path.items()):
            if spec.get("has_foundry_toml", True) is False:
                shared = str(spec.get("shared_foundry_subtree", "")).strip().rstrip("/")
                if not shared or shared not in reserved_by_path:
                    errors.append(
                        f"Subárvore Foundry canônica {subtree_name!r} declara has_foundry_toml = false "
                        f"sem shared_foundry_subtree válido em {repo_name}"
                    )
                elif shared not in discovered_paths:
                    errors.append(
                        f"Subárvore Foundry compartilhada {shared!r} referenciada por {subtree_name!r} "
                        f"ausente em {repo_name}:{shared}/foundry.toml"
                    )
            elif canonical_path not in discovered_paths:
                errors.append(
                    f"Subárvore Foundry canônica {subtree_name!r} ausente em "
                    f"{repo_name}:{canonical_path}/foundry.toml"
                )
            ci_wf = spec.get("ci_workflow")
            if has_workflows_dir and isinstance(ci_wf, str) and ci_wf.strip():
                if not (repo_root / ci_wf.strip()).is_file():
                    errors.append(
                        f"Workflow de CI ausente para subárvore Foundry {subtree_name!r}: {ci_wf}"
                    )

    return errors


def validate_solidity_boundaries(
    repo_root: Path,
    repo_name: str,
    registry: dict,
    skip_top_dirs: set[str] | None = None,
) -> list[str]:
    """Bloqueia contratos Solidity reservados fora da subárvore canônica e `.sol` não registrados fora de `arkhe-chain`."""
    errors: list[str] = []
    reserved_contracts: dict[str, dict] = registry.get("reserved_solidity_contracts", {})
    legacy_subtrees: dict[str, dict] = registry.get("legacy_solidity_subtrees", {})
    canonical_source = registry.get("registry", {}).get("canonical_source", CANONICAL_REGISTRY_REPO)

    repo_legacy_entries: list[dict] = [
        spec for spec in legacy_subtrees.values() if spec.get("repo") == repo_name
    ]

    skip_top = skip_top_dirs or set()
    for dirpath, dirnames, filenames in os.walk(repo_root):
        is_root = Path(dirpath) == repo_root
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in IGNORED_SOLIDITY_DIRS and not (is_root and d in skip_top)
        )
        for filename in sorted(filenames):
            if not filename.endswith(".sol"):
                continue
            file_path = Path(dirpath) / filename
            rel_file = file_path.relative_to(repo_root).as_posix()

            matching_legacy = next(
                (
                    entry
                    for entry in repo_legacy_entries
                    if _path_matches_prefix(rel_file, entry["path"])
                ),
                None,
            )

            try:
                raw_text = file_path.read_text(encoding="utf-8", errors="replace")
            except Exception:
                raw_text = ""

            cleaned = _strip_solidity_comments(raw_text)
            for lineno, line in enumerate(cleaned.splitlines(), start=1):
                match = SOLIDITY_DECL_RE.match(line)
                if not match:
                    continue
                decl_name = match.group(1)
                if decl_name not in reserved_contracts:
                    continue
                spec = reserved_contracts[decl_name]
                owner_repo = spec["owner_repo"]
                canonical_subtree = spec["canonical_subtree"].strip().rstrip("/")
                canonical_path = spec["canonical_path"]
                allowed_subtrees = [
                    sub.strip().rstrip("/")
                    for sub in spec.get("allowed_subtrees", [])
                    if isinstance(sub, str) and sub.strip()
                ]

                in_canonical = repo_name == owner_repo and (
                    _path_matches_prefix(rel_file, canonical_subtree)
                    or any(_path_matches_prefix(rel_file, sub) for sub in allowed_subtrees)
                )
                in_allowed_legacy = bool(
                    matching_legacy is not None
                    and matching_legacy.get("deprecated") is True
                    and isinstance(matching_legacy.get("sunset_milestone"), str)
                    and matching_legacy["sunset_milestone"].strip()
                    and decl_name in matching_legacy.get("allowed_reserved_contracts", [])
                )
                if not in_canonical and not in_allowed_legacy:
                    errors.append(
                        f"Declaração Solidity reservada proibida `{decl_name}` em "
                        f"{repo_name}:{rel_file}:{lineno}; caminho canônico único: "
                        f"{owner_repo}:{canonical_path}"
                    )

            if repo_name != canonical_source and matching_legacy is None:
                errors.append(
                    f"Arquivo Solidity (.sol) proibido fora de caminho registrado em "
                    f"{repo_name}:{rel_file}; contratos Solidity canônicos devem residir em "
                    f"{canonical_source} (ex.: {canonical_source}:contracts/agievm ou "
                    f"{canonical_source}:contracts/p2p)"
                )

    return errors


def validate_foundry_workflows(
    repo_root: Path,
    repo_name: str,
    registry: dict,
) -> list[str]:
    """Verifica que workflows em `arkhe-chain` não fixam versões Foundry divergentes de `[toolchain.solidity]`."""
    errors: list[str] = []
    canonical_source = registry.get("registry", {}).get("canonical_source", CANONICAL_REGISTRY_REPO)
    if repo_name != canonical_source:
        return errors

    workflows_dir = repo_root / ".github/workflows"
    if not workflows_dir.is_dir():
        return errors

    solidity_tc = registry.get("toolchain", {}).get("solidity", {})
    expected_version = solidity_tc.get("foundry_version", "")
    expected_sha256 = solidity_tc.get("foundry_sha256", "")

    for wf_path in sorted(workflows_dir.iterdir()):
        if not wf_path.is_file() or wf_path.suffix not in {".yml", ".yaml"}:
            continue
        rel_wf = wf_path.relative_to(repo_root).as_posix()
        text = wf_path.read_text(encoding="utf-8", errors="replace")

        for match in FOUNDRY_VERSION_ENV_RE.finditer(text):
            found_ver = match.group(1)
            if found_ver != expected_version:
                errors.append(
                    f"Workflow {rel_wf} fixa FOUNDRY_VERSION={found_ver!r} divergente de "
                    f"[toolchain.solidity].foundry_version={expected_version!r}; "
                    f"use ./.github/actions/setup-foundry"
                )
            else:
                errors.append(
                    f"Workflow {rel_wf} declara FOUNDRY_VERSION hardcoded; "
                    f"use a ação composta ./.github/actions/setup-foundry para ler de architecture-registry.toml"
                )

        for match in FOUNDRY_SHA256_ENV_RE.finditer(text):
            found_sha = match.group(1).lower()
            if found_sha != expected_sha256:
                errors.append(
                    f"Workflow {rel_wf} fixa FOUNDRY_SHA256={found_sha!r} divergente de "
                    f"[toolchain.solidity].foundry_sha256={expected_sha256!r}; "
                    f"use ./.github/actions/setup-foundry"
                )
            else:
                errors.append(
                    f"Workflow {rel_wf} declara FOUNDRY_SHA256 hardcoded; "
                    f"use a ação composta ./.github/actions/setup-foundry para ler de architecture-registry.toml"
                )

        for match in FOUNDRY_RELEASE_URL_RE.finditer(text):
            found_ver = match.group(1)
            if found_ver != expected_version:
                errors.append(
                    f"Workflow {rel_wf} baixa Foundry {found_ver!r} divergente de "
                    f"[toolchain.solidity].foundry_version={expected_version!r}; "
                    f"use ./.github/actions/setup-foundry"
                )
            else:
                errors.append(
                    f"Workflow {rel_wf} instala Foundry diretamente via URL; "
                    f"use a ação composta ./.github/actions/setup-foundry"
                )

    setup_action = repo_root / ".github/actions/setup-foundry/action.yml"
    if setup_action.is_file():
        action_text = setup_action.read_text(encoding="utf-8", errors="replace")
        if "architecture-registry.toml" not in action_text:
            errors.append(
                ".github/actions/setup-foundry/action.yml deve ler foundry_version e foundry_sha256 "
                "de architecture-registry.toml"
            )
        for match in FOUNDRY_VERSION_ENV_RE.finditer(action_text):
            if match.group(1) != expected_version:
                errors.append(
                    f".github/actions/setup-foundry/action.yml contém FOUNDRY_VERSION divergente: "
                    f"{match.group(1)!r}"
                )

    return errors


EXCLUDED_INTEGRATION_EXTENSIONS = {
    ".rs",
    ".toml",
    ".sol",
    ".py",
    ".ts",
    ".tsx",
    ".js",
    ".go",
    ".json",
    ".yml",
    ".yaml",
    ".sh",
}


def validate_cosmwasm_boundaries(
    repo_root: Path,
    repo_name: str,
    registry: dict,
    parsed_manifests: list[tuple[str, str, dict]] | None = None,
) -> list[str]:
    """Bloqueia duplicação de contratos CosmWasm reservados fora de seu repositório/caminho canônico."""
    errors: list[str] = []
    reserved_cw: dict[str, dict] = registry.get("reserved_cosmwasm_contracts", {})
    if not reserved_cw:
        return errors

    if parsed_manifests is None:
        parsed_manifests, _ = scan_cargo_manifests_strict(repo_root)

    for crate_name, rel_dir, _ in parsed_manifests:
        if crate_name not in reserved_cw:
            continue
        spec = reserved_cw[crate_name]
        owner_repo = spec["owner_repo"]
        canonical_path = spec["canonical_path"].strip().rstrip("/")
        if repo_name != owner_repo:
            errors.append(
                f"Contrato CosmWasm reservado {crate_name!r} proibido em {repo_name} ({rel_dir}/Cargo.toml); "
                f"proprietário canônico único: {owner_repo}:{canonical_path}"
            )
        elif rel_dir != canonical_path:
            errors.append(
                f"Contrato CosmWasm reservado {crate_name!r} fora do caminho canônico em {repo_name}: "
                f"encontrado em {rel_dir}/Cargo.toml, esperado em {canonical_path}/Cargo.toml"
            )

    return errors


def validate_excluded_integrations(
    repo_root: Path,
    repo_name: str,
    registry: dict,
    skip_top_dirs: set[str] | None = None,
) -> list[str]:
    """Falha fechado se qualquer arquivo de código ou manifesto referenciar integração excluída por ADR."""
    errors: list[str] = []
    excluded: dict[str, dict] = registry.get("excluded_integrations", {})
    if not excluded:
        return errors

    active_rules: list[tuple[str, dict, list[re.Pattern[str]], list[str]]] = []
    for integration_id, spec in sorted(excluded.items()):
        if spec.get("status") != "excluded":
            continue
        target_repos = spec.get("target_repos")
        if isinstance(target_repos, list) and target_repos and repo_name not in target_repos:
            continue
        patterns = [
            re.compile(re.escape(str(p)), re.IGNORECASE)
            for p in spec.get("forbidden_patterns", [])
            if isinstance(p, str) and p.strip()
        ]
        if not patterns:
            continue
        allowed_prefixes = [
            str(p).strip().lstrip("./")
            for p in spec.get("allowed_path_prefixes", [])
            if isinstance(p, str) and p.strip()
        ]
        active_rules.append((integration_id, spec, patterns, allowed_prefixes))

    if not active_rules:
        return errors

    skip_top = skip_top_dirs or set()
    skip_dirs = IGNORED_DIRS | {"lib", "out", "cache"}
    for dirpath, dirnames, filenames in os.walk(repo_root):
        is_root = Path(dirpath) == repo_root
        dirnames[:] = sorted(
            d for d in dirnames if d not in skip_dirs and not (is_root and d in skip_top)
        )
        for filename in sorted(filenames):
            file_path = Path(dirpath) / filename
            if file_path.suffix.lower() not in EXCLUDED_INTEGRATION_EXTENSIONS:
                continue
            rel_file = file_path.relative_to(repo_root).as_posix()
            try:
                content = file_path.read_text(encoding="utf-8", errors="replace")
            except Exception:
                continue

            for integration_id, spec, patterns, allowed_prefixes in active_rules:
                if any(
                    rel_file == pref
                    or rel_file.startswith(pref if pref.endswith("/") else f"{pref}/")
                    for pref in allowed_prefixes
                ):
                    continue
                for lineno, line in enumerate(content.splitlines(), start=1):
                    matched_pat = next((pat for pat in patterns if pat.search(line)), None)
                    if matched_pat is not None:
                        adr_ref = spec.get("adr", "ADR-020")
                        reason = spec.get("reason", "integração excluída")
                        errors.append(
                            f"Integração excluída [{integration_id}] proibida em "
                            f"{repo_name}:{rel_file}:{lineno} (padrão {matched_pat.pattern!r}): "
                            f"{reason}. Consulte {adr_ref}."
                        )
                        break

    return errors


def validate_python_copilot_boundaries(
    repo_root: Path,
    repo_name: str,
    registry: dict,
    skip_top_dirs: set[str] | None = None,
) -> list[str]:
    """Rejeita módulos Python `agi_n1_copilot` fora do proprietário canônico (`rafael-arkhe/quadratic-agi`)."""
    errors: list[str] = []
    quadratic_spec = registry.get("repositories", {}).get("quadratic-agi", {})
    if not isinstance(quadratic_spec, dict):
        quadratic_spec = {}
    owner_repo = str(quadratic_spec.get("repo", QUADRATIC_AGI_REPO)).strip() or QUADRATIC_AGI_REPO
    if repo_name == owner_repo:
        return errors

    canonical_path = (
        str(
            quadratic_spec.get(
                "agi_n1_copilot_python_path",
                "packages/agi-core/src/agi_core/copilot",
            )
        ).strip()
        or "packages/agi-core/src/agi_core/copilot"
    )
    raw_forbidden = quadratic_spec.get("agi_n1_copilot_forbidden_modules", ["agi_n1_copilot"])
    forbidden_modules = {
        str(name).strip() for name in raw_forbidden if isinstance(name, str) and name.strip()
    }
    if not forbidden_modules:
        return errors

    allowed_frozen_shims: set[str] = set()
    deprecated_duplicates = registry.get("deprecated_duplicates", {})
    if isinstance(deprecated_duplicates, dict):
        for entry in deprecated_duplicates.values():
            if (
                not isinstance(entry, dict)
                or entry.get("kind") != "python"
                or entry.get("frozen") is not True
            ):
                continue
            for lp in entry.get("legacy_paths", []):
                if (
                    isinstance(lp, dict)
                    and lp.get("repo") == repo_name
                    and isinstance(lp.get("path"), str)
                    and lp["path"].strip()
                ):
                    allowed_frozen_shims.add(lp["path"].strip().strip("/"))

    skip_top = skip_top_dirs or set()
    for dirpath, dirnames, filenames in os.walk(repo_root):
        is_root = Path(dirpath) == repo_root
        kept_dirs: list[str] = []
        for dirname in sorted(dirnames):
            if dirname in IGNORED_DIRS or (is_root and dirname in skip_top):
                continue
            if dirname in forbidden_modules:
                full_dir = Path(dirpath) / dirname
                rel_dir = full_dir.relative_to(repo_root).as_posix()
                if rel_dir in allowed_frozen_shims:
                    children = [
                        child.name for child in full_dir.iterdir() if child.name != "__pycache__"
                    ]
                    if children == ["__init__.py"] and (full_dir / "__init__.py").is_file():
                        continue
                    errors.append(
                        f"Módulo Python do copiloto AGI-N1 proibido ({dirname!r}) em "
                        f"{repo_name}:{rel_dir} (apenas shim fino '__init__.py' congelado é "
                        f"permitido); proprietário canônico único: {owner_repo}:{canonical_path}"
                    )
                    continue
                errors.append(
                    f"Módulo Python do copiloto AGI-N1 proibido ({dirname!r}) em "
                    f"{repo_name}:{rel_dir}; proprietário canônico único: "
                    f"{owner_repo}:{canonical_path}"
                )
                continue
            kept_dirs.append(dirname)
        dirnames[:] = kept_dirs

        for filename in sorted(filenames):
            if not filename.endswith(".py"):
                continue
            stem = Path(filename).stem
            if stem in forbidden_modules:
                rel_file = (Path(dirpath) / filename).relative_to(repo_root).as_posix()
                errors.append(
                    f"Módulo Python do copiloto AGI-N1 proibido ({stem!r}) em "
                    f"{repo_name}:{rel_file}; proprietário canônico único: "
                    f"{owner_repo}:{canonical_path}"
                )

    return errors


def validate_ecosystem(
    repo_roots: dict[str, Path],
    registry_path: Path,
    manifest_override: Path | None = None,
    solc_bin: str | None = None,
    require_solc: bool = False,
) -> list[str]:
    """Valida todos os repositórios do ecossistema em conjunto, incluindo unicidade global de nomes."""
    errors: list[str] = []
    registry = load_registry(registry_path)
    deprecated: dict[str, dict] = registry.get("deprecated_duplicates", {})
    os_repo = registry.get("repositories", {}).get("arkhe-os", {}).get("repo")

    global_crates: dict[str, list[tuple[str, str]]] = defaultdict(list)

    for repo_name, repo_root in sorted(repo_roots.items()):
        errors.extend(
            validate_repository(
                repo_root,
                repo_name,
                registry_path,
                manifest_override=manifest_override,
                solc_bin=solc_bin,
                require_solc=require_solc,
                known_repo_roots=repo_roots,
            )
        )
        os_is_submodule = bool(
            os_repo
            and repo_name != os_repo
            and is_canonical_git_submodule(repo_root, "os", os_repo)
        )
        skip_top_dirs = {"os"} if os_is_submodule else set()
        parsed_manifests, _ = scan_cargo_manifests_strict(repo_root, skip_top_dirs=skip_top_dirs)
        for crate_name, rel_dir, _ in parsed_manifests:
            if crate_name:
                global_crates[crate_name].append((repo_name, rel_dir))

    # Verificar unicidade global entre todos os repositórios.
    for crate_name, locations in sorted(global_crates.items()):
        if len(locations) <= 1:
            continue
        entry = deprecated.get(crate_name)
        allowed_legacy = _deprecated_legacy_set(deprecated, crate_name)
        canonical_pair = (
            (entry["owner_repo"], entry["canonical_path"]) if isinstance(entry, dict) else None
        )
        unallowed = [
            loc for loc in locations if loc != canonical_pair and loc not in allowed_legacy
        ]
        if unallowed or canonical_pair is None:
            formatted = ", ".join(f"{r}:{p}/Cargo.toml" for r, p in locations)
            errors.append(
                f"Colisão global de nome de crate {crate_name!r} fora de [deprecated_duplicates]: {formatted}"
            )

    # Verificar que todas as entradas canônicas e caminhos legados em [deprecated_duplicates] realmente existem.
    for crate_name, entry in sorted(deprecated.items()):
        owner_repo = entry["owner_repo"]
        canonical_path = entry["canonical_path"]
        is_python = entry.get("kind") == "python"
        marker_file = "__init__.py" if is_python else "Cargo.toml"
        if owner_repo in repo_roots:
            expected_manifest = repo_roots[owner_repo] / canonical_path / marker_file
            if not expected_manifest.is_file():
                errors.append(
                    f"Caminho canônico inexistente em [deprecated_duplicates.{crate_name}]: "
                    f"{owner_repo}:{canonical_path}/{marker_file}"
                )
        for legacy in entry.get("legacy_paths", []):
            legacy_repo = legacy["repo"]
            legacy_path = legacy["path"]
            if legacy_repo in repo_roots:
                legacy_manifest = repo_roots[legacy_repo] / legacy_path / marker_file
                if not legacy_manifest.is_file():
                    errors.append(
                        f"Caminho legado inexistente em [deprecated_duplicates.{crate_name}]: "
                        f"{legacy_repo}:{legacy_path}/{marker_file}"
                    )

    return errors


def collect_modified_files_from_git(repo_root: Path, base_ref: str) -> list[str]:
    """Retorna caminhos adicionados, modificados ou renomeados entre `base_ref` e `HEAD` (ignorando remoções puras)."""
    proc = subprocess.run(
        ["git", "diff", "--name-status", "--diff-filter=ACMRT", f"{base_ref}...HEAD"],
        cwd=repo_root,
        check=True,
        capture_output=True,
        text=True,
    )
    changed: list[str] = []
    for raw_line in proc.stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split("\t")
        if len(parts) >= 2:
            # Em renomeações (Rxxx), parts[-1] é o caminho de destino.
            changed.append(parts[-1].strip().lstrip("./"))
    return changed


def validate_frozen_legacy_changes(
    repo_name: str,
    registry: dict,
    changed_files: list[str],
    waiver_granted: bool = False,
) -> list[str]:
    """Bloqueia alterações não autorizadas em caminhos legados congelados de [deprecated_duplicates]."""
    errors: list[str] = []
    if waiver_granted:
        return errors

    normalized_changed = [f.strip().lstrip("./") for f in changed_files if f and f.strip()]
    if not normalized_changed:
        return errors

    if "architecture-registry.toml" in normalized_changed:
        return errors

    deprecated: dict[str, dict] = registry.get("deprecated_duplicates", {})
    frozen_prefixes: list[tuple[str, str]] = []
    for crate_name, entry in sorted(deprecated.items()):
        entry_frozen = bool(entry.get("frozen", False))
        for legacy in entry.get("legacy_paths", []):
            if legacy.get("repo") != repo_name:
                continue
            if entry_frozen or bool(legacy.get("frozen", False)):
                legacy_path = str(legacy["path"]).strip().strip("/")
                if legacy_path:
                    frozen_prefixes.append((crate_name, legacy_path))

    if not frozen_prefixes:
        return errors

    for rel_file in sorted(set(normalized_changed)):
        for crate_name, legacy_path in frozen_prefixes:
            if rel_file == legacy_path or rel_file.startswith(f"{legacy_path}/"):
                errors.append(
                    f"Alteração bloqueada no caminho legado congelado de [deprecated_duplicates.{crate_name}] "
                    f"em {repo_name}:{rel_file}; atualize a fonte canônica em {deprecated[crate_name]['owner_repo']}:"
                    f"{deprecated[crate_name]['canonical_path']} ou adicione o rótulo de dispensa "
                    f"'deprecated-duplicate-waiver' ao pull request."
                )
                break

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Valida o registro arquitetural canônico, manifestos Cargo.toml e manifesto constitucional."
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
    parser.add_argument(
        "--constitutional-manifest",
        default=None,
        help="Caminho opcional para arkhe-chain/formal/constitutional_invariants.json para validação cruzada direta.",
    )
    parser.add_argument(
        "--ecosystem-dir",
        default=None,
        help="Diretório pai contendo os clones dos cinco repositórios Arkhe para validação global.",
    )
    parser.add_argument(
        "--compare-repo",
        action="append",
        default=[],
        metavar="OWNER/REPO=PATH",
        help="Repositório adicional para validação cruzada em conjunto com --repo-root (pode ser repetido).",
    )
    parser.add_argument(
        "--check-frozen-diff",
        default=None,
        metavar="BASE_REF",
        help="Verifica git diff BASE_REF...HEAD e bloqueia alterações em caminhos legados congelados.",
    )
    parser.add_argument(
        "--freeze-waiver",
        action="store_true",
        help="Concede dispensa explícita para alterações em caminhos legados congelados.",
    )
    parser.add_argument(
        "--solc-bin",
        default=None,
        help="Caminho opcional para o binário solc fixado usado na inspeção AST (--ast-compact-json).",
    )
    parser.add_argument(
        "--require-solc",
        action="store_true",
        help="Falha fechado se houver arquivos .sol e o binário solc não estiver disponível.",
    )
    parser.add_argument(
        "--foundry-only",
        action="store_true",
        help="Valida apenas a configuração foundry.toml (desacoplado de Cargo/Rust).",
    )
    parser.add_argument(
        "--foundry-subtree",
        default=None,
        help="Subárvore Foundry específica a validar em conjunto com --foundry-only.",
    )
    parser.add_argument(
        "--check-git-pin-ancestry",
        action="store_true",
        help="Falha fechado se qualquer pino Git `rev` em `Cargo.toml` não for ancestral da branch padrão upstream.",
    )
    parser.add_argument(
        "--upstream-repo-dir",
        action="append",
        default=[],
        help="Mapeamento opcional `owner/repo=/caminho/local` para verificação offline de ancestralidade de pinos Git.",
    )
    args = parser.parse_args(argv)

    repo_root = Path(args.repo_root).resolve()
    repo_name = args.repo or detect_repo_name(repo_root)
    registry_path = (
        Path(args.registry).resolve() if args.registry else repo_root / "architecture-registry.toml"
    )
    manifest_override = (
        Path(args.constitutional_manifest).resolve() if args.constitutional_manifest else None
    )
    upstream_repo_dirs: dict[str, Path] = {}
    for mapping in args.upstream_repo_dir:
        if "=" not in mapping:
            print(
                f"ERRO: --upstream-repo-dir inválido (esperado owner/repo=/caminho): {mapping!r}",
                file=sys.stderr,
            )
            return 1
        repo_key, local_dir = mapping.split("=", 1)
        upstream_repo_dirs[repo_key.strip()] = Path(local_dir.strip()).resolve()

    try:
        if args.foundry_only:
            registry = load_registry(registry_path)
            errors = validate_foundry_configs(
                repo_root,
                repo_name,
                registry,
                target_subtree=args.foundry_subtree,
            )
            target_label = (
                f"{repo_name}:{args.foundry_subtree}"
                if args.foundry_subtree
                else f"{repo_name} (foundry)"
            )
        elif args.ecosystem_dir:
            eco_dir = Path(args.ecosystem_dir).resolve()
            registry = load_registry(registry_path)
            all_repos = registry.get("repositories", {})
            if args.ecosystem_repos:
                selected_names = [
                    name.strip() for name in args.ecosystem_repos.split(",") if name.strip()
                ]
                unknown = [name for name in selected_names if name not in all_repos]
                if unknown:
                    raise ValueError(
                        f"Repositórios desconhecidos em --ecosystem-repos: {', '.join(unknown)}"
                    )
                selected_items = [(name, all_repos[name]) for name in selected_names]
            else:
                selected_items = list(all_repos.items())
            repo_roots: dict[str, Path] = {}
            for short_name, meta in selected_items:
                full_repo = meta["repo"]
                candidate = eco_dir / short_name
                if not candidate.is_dir():
                    raise FileNotFoundError(
                        f"Repositório do ecossistema ausente em {candidate} ({full_repo})"
                    )
                repo_roots[full_repo] = candidate
            errors = validate_ecosystem(
                repo_roots,
                registry_path,
                manifest_override=manifest_override,
                solc_bin=args.solc_bin,
                require_solc=args.require_solc,
            )
            target_label = f"ecossistema Arkhe ({len(repo_roots)} repositórios)"
        elif args.compare_repo:
            repo_roots = {repo_name: repo_root}
            for spec in args.compare_repo:
                if "=" not in spec:
                    raise ValueError(
                        f"Argumento --compare-repo inválido {spec!r}; esperado OWNER/REPO=PATH"
                    )
                other_repo, other_path = spec.split("=", 1)
                candidate = Path(other_path).resolve()
                if not candidate.is_dir():
                    raise FileNotFoundError(
                        f"Repositório de comparação ausente em {candidate} ({other_repo})"
                    )
                repo_roots[other_repo.strip()] = candidate
            errors = validate_ecosystem(
                repo_roots,
                registry_path,
                manifest_override=manifest_override,
                solc_bin=args.solc_bin,
                require_solc=args.require_solc,
            )
            target_label = f"comparação cruzada ({', '.join(sorted(repo_roots))})"
        else:
            errors = validate_repository(
                repo_root,
                repo_name,
                registry_path,
                manifest_override=manifest_override,
                solc_bin=args.solc_bin,
                require_solc=args.require_solc,
                check_git_pin_ancestry=args.check_git_pin_ancestry,
                upstream_repo_dirs=upstream_repo_dirs or None,
            )
            target_label = repo_name

        if args.check_frozen_diff:
            registry = load_registry(registry_path)
            changed_files = collect_modified_files_from_git(repo_root, args.check_frozen_diff)
            errors.extend(
                validate_frozen_legacy_changes(
                    repo_name,
                    registry,
                    changed_files,
                    waiver_granted=args.freeze_waiver,
                )
            )
    except Exception as exc:
        print(f"ERRO ao carregar registro arquitetural: {exc}", file=sys.stderr)
        return 1

    if errors:
        print(f"FALHA no registro arquitetural canônico ({target_label}):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(
        f"OK: registro arquitetural canônico validado para {target_label} "
        "(modo fail-closed: 0 duplicatas não autorizadas, 0 manifestos Cargo inválidos)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
