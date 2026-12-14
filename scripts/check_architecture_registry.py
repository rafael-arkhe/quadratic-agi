#!/usr/bin/env python3
"""Verificador do registro arquitetural canônico Arkhe.

Falha fechado se qualquer `Cargo.toml` no repositório contiver erro de sintaxe TOML,
declarar um crate reservado ou transversal fora do par `(owner_repo, canonical_path)`
registrado em `architecture-registry.toml`, ou violar o manifesto constitucional e os
pinos Cargo de `arkhe-core`.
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
from pathlib import Path

import tomllib

IGNORED_DIRS = {".git", "target", "node_modules", "__pycache__", ".venv", "archive"}
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
GIT_REV_RE = re.compile(r"^[0-9a-f]{40}$")
ARCH_SECTION_START = "1. **INV-ARKHE-01 a INV-ARKHE-06 (TCB & Epistemic Boundaries)**:"
ARCH_SECTION_END_MARKER = "\n---\n\n## 5."
EXPECTED_INVARIANT_IDS = [f"INV-ARKHE-{idx:02d}" for idx in range(1, 19)]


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
    transversal = data.get("transversal_crates", {})
    if not isinstance(transversal, dict):
        raise ValueError("Seção [transversal_crates] inválida em architecture-registry.toml")
    for crate_name, entry in transversal.items():
        for field in ("owner_repo", "canonical_path", "min_rev"):
            if not isinstance(entry.get(field), str) or not entry[field].strip():
                raise ValueError(f"Crate transversal {crate_name!r} sem campo obrigatório {field!r}")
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


def scan_cargo_manifests(
    repo_root: Path,
    skip_top_dirs: set[str] | None = None,
) -> tuple[list[tuple[str, str]], list[str]]:
    """Retorna `(manifests, parse_errors)` em modo fail-closed para todos os `Cargo.toml`."""
    found: list[tuple[str, str]] = []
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
        rel_manifest = manifest_path.relative_to(repo_root).as_posix()
        try:
            manifest = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
        except Exception as exc:
            parse_errors.append(f"Erro de parsing TOML em {rel_manifest}: {exc}")
            continue
        pkg = manifest.get("package")
        if isinstance(pkg, dict) and isinstance(pkg.get("name"), str):
            found.append((pkg["name"], rel_dir))
    return found, parse_errors


def canonical_json_sha256(obj: object) -> str:
    encoded = json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )
    return hashlib.sha256(encoded).hexdigest()


def _validate_manifest_file(manifest_path: Path, cm: dict, missing_label: str) -> list[str]:
    errors: list[str] = []
    if not manifest_path.is_file():
        return [f"{missing_label}: {manifest_path}"]
    raw = manifest_path.read_bytes()
    actual_sha = hashlib.sha256(raw).hexdigest()
    expected_sha = cm.get("sha256", "")
    if actual_sha != expected_sha:
        errors.append(
            f"Divergência de hash SHA-256 no manifesto constitucional ({manifest_path.name}): "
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
    return errors


def validate_constitutional_manifest(
    repo_root: Path,
    repo_name: str,
    registry: dict,
    manifest_override: Path | None = None,
    skip_top_dirs: set[str] | None = None,
) -> list[str]:
    """Valida integridade do manifesto constitucional, paridade de locales/ARCHITECTURE.md e pinos Cargo."""
    errors: list[str] = []
    cm = registry.get("constitutional_manifest")
    if not isinstance(cm, dict):
        return ["Seção [constitutional_manifest] ausente em architecture-registry.toml"]

    required_fields = (
        "version",
        "canonical_repo",
        "canonical_path",
        "sha256",
        "pt_br_invariants_sha256",
        "en_us_invariants_sha256",
        "architecture_spec_sha256",
        "min_arkhe_core_rev",
    )
    for field in required_fields:
        val = cm.get(field)
        if not isinstance(val, str) or not val.strip():
            errors.append(f"Campo obrigatório [constitutional_manifest].{field} ausente ou vazio")

    for sha_field in (
        "sha256",
        "pt_br_invariants_sha256",
        "en_us_invariants_sha256",
        "architecture_spec_sha256",
    ):
        val = cm.get(sha_field, "")
        if isinstance(val, str) and not SHA256_RE.match(val):
            errors.append(
                f"[constitutional_manifest].{sha_field} inválido (esperado 64 hex): {val!r}"
            )

    min_core_rev = cm.get("min_arkhe_core_rev", "")
    if isinstance(min_core_rev, str) and not GIT_REV_RE.match(min_core_rev):
        errors.append(
            f"[constitutional_manifest].min_arkhe_core_rev inválido (esperado SHA Git de 40 hex): {min_core_rev!r}"
        )

    # 1. Validação direta do arquivo de manifesto constitucional (no repositório canônico ou via flag).
    if manifest_override is not None:
        errors.extend(
            _validate_manifest_file(
                manifest_override, cm, "Manifesto constitucional informado ausente"
            )
        )
    elif repo_name == cm.get("canonical_repo"):
        manifest_path = repo_root / cm.get("canonical_path", "")
        errors.extend(
            _validate_manifest_file(
                manifest_path, cm, "Manifesto constitucional canônico ausente"
            )
        )

    # 2. Validação dos catálogos locales/{pt-BR,en-US}.json e docs/ARCHITECTURE.md em quadratic-agi.
    if repo_name == "rafael-arkhe/quadratic-agi":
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

    # 3. Validação da seção 4 de docs/ARCHITECTURE.md (18 invariantes + hash canônico).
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

    # 3. Validação dos pinos Cargo de arkhe-core apontando para arkhe-chain.
    allowed_revs = {min_core_rev}
    reserved_core_rev = registry.get("reserved_crates", {}).get("arkhe-core", {}).get("min_rev")
    if isinstance(reserved_core_rev, str) and GIT_REV_RE.match(reserved_core_rev):
        allowed_revs.add(reserved_core_rev)
    extra_allowed = cm.get("allowed_arkhe_core_revs")
    if isinstance(extra_allowed, list):
        allowed_revs.update(str(r) for r in extra_allowed)
    legacy_by_repo = cm.get("allowed_legacy_arkhe_core_revs")
    if isinstance(legacy_by_repo, dict):
        repo_legacy = legacy_by_repo.get(repo_name)
        if isinstance(repo_legacy, list):
            allowed_revs.update(str(r) for r in repo_legacy)

    skip_top = skip_top_dirs or set()
    for dirpath, dirnames, filenames in os.walk(repo_root):
        is_root = Path(dirpath) == repo_root
        dirnames[:] = sorted(
            d for d in dirnames if d not in IGNORED_DIRS and not (is_root and d in skip_top)
        )
        if "Cargo.toml" not in filenames:
            continue
        manifest_path = Path(dirpath) / "Cargo.toml"
        rel_path = manifest_path.relative_to(repo_root).as_posix()
        try:
            manifest = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
        except Exception:
            # Erro de parsing TOML já reportado em scan_cargo_manifests.
            continue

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


def validate_local_path_dependencies(
    repo_root: Path,
    workspace_dirs: tuple[str, ...] = ("arkhe", "arkhe-jules"),
) -> list[str]:
    """Valida que toda dependência local `path = "..."` nos manifestos Cargo aponta para diretório existente."""
    errors: list[str] = []
    for ws_dir_name in workspace_dirs:
        ws_root = repo_root / ws_dir_name
        if not ws_root.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(ws_root):
            dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_DIRS)
            if "Cargo.toml" not in filenames:
                continue
            manifest_path = Path(dirpath) / "Cargo.toml"
            rel_path = manifest_path.relative_to(repo_root).as_posix()
            try:
                manifest = tomllib.loads(manifest_path.read_text(encoding="utf-8", errors="replace"))
            except Exception as exc:
                errors.append(f"{rel_path}: falha ao interpretar Cargo.toml: {exc}")
                continue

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
                        dep_tables.append((f"target.{target_cfg}.{section}", target_spec.get(section, {})))

            for section_name, deps in dep_tables:
                if not isinstance(deps, dict):
                    continue
                for dep_name, dep_spec in deps.items():
                    if not isinstance(dep_spec, dict):
                        continue
                    dep_path = dep_spec.get("path")
                    if not isinstance(dep_path, str):
                        continue
                    resolved = (manifest_path.parent / dep_path).resolve()
                    if not resolved.is_dir():
                        errors.append(
                            f"{rel_path} [{section_name}]: dependência local {dep_name!r} "
                            f"aponta para diretório inexistente: path = {dep_path!r}"
                        )
    return errors


def _normalize_git_repo_key(git_url: str) -> str:
    """Normaliza uma URL Git para `owner/repo` (quando GitHub) ou URL sem `.git`."""
    cleaned = git_url.strip().rstrip("/")
    match = re.search(r"github\.com[:/]([^/]+/[^/.]+?)(?:\.git)?$", cleaned)
    if match:
        return match.group(1)
    return cleaned[:-4] if cleaned.endswith(".git") else cleaned


def _iter_cargo_git_pins(
    repo_root: Path,
    skip_top_dirs: set[str] | None = None,
) -> list[tuple[str, str, str, str, str]]:
    """Coleta todos os pinos `(rel_manifest, section, dep_name, git_url, rev)` de todos os `Cargo.toml`."""
    pins: list[tuple[str, str, str, str, str]] = []
    skip_top = skip_top_dirs or set()
    for dirpath, dirnames, filenames in os.walk(repo_root):
        is_root = Path(dirpath) == repo_root
        dirnames[:] = sorted(
            d for d in dirnames if d not in IGNORED_DIRS and not (is_root and d in skip_top)
        )
        if "Cargo.toml" not in filenames:
            continue
        manifest_path = Path(dirpath) / "Cargo.toml"
        rel_path = manifest_path.relative_to(repo_root).as_posix()
        try:
            manifest = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
        except Exception:
            continue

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
    skip_top_dirs: set[str] | None = None,
    upstream_repo_dirs: dict[str, Path] | None = None,
    verify_remote: bool = False,
) -> list[str]:
    """Falha fechado se qualquer pino Git `rev` em `Cargo.toml` não for ancestral da branch padrão upstream."""
    errors: list[str] = []
    pins = _iter_cargo_git_pins(repo_root, skip_top_dirs=skip_top_dirs)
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
    check_git_pin_ancestry: bool = False,
    upstream_repo_dirs: dict[str, Path] | None = None,
) -> list[str]:
    """Executa a validação fail-closed do registro arquitetural."""
    errors: list[str] = []
    registry = load_registry(registry_path)
    reserved: dict[str, dict] = registry["reserved_crates"]
    transversal: dict[str, dict] = registry.get("transversal_crates", {})
    os_repo = registry.get("repositories", {}).get("arkhe-os", {}).get("repo")
    os_is_submodule = bool(
        os_repo
        and repo_name != os_repo
        and is_canonical_git_submodule(repo_root, "os", os_repo)
    )
    skip_top_dirs = {"os"} if os_is_submodule else set()
    manifests, parse_errors = scan_cargo_manifests(repo_root, skip_top_dirs=skip_top_dirs)
    errors.extend(parse_errors)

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

    errors.extend(validate_constitutional_manifest(repo_root, repo_name, registry, manifest_override))
    errors.extend(validate_deprecated_adapters(repo_root, repo_name, registry))
    if check_git_pin_ancestry or upstream_repo_dirs:
        errors.extend(
            validate_cargo_git_pin_ancestry(
                repo_root,
                skip_top_dirs=skip_top_dirs,
                upstream_repo_dirs=upstream_repo_dirs,
                verify_remote=check_git_pin_ancestry,
            )
        )

    return errors


def validate_deprecated_adapters(repo_root: Path, repo_name: str, registry: dict) -> list[str]:
    """Valida que adaptadores de domínio depreciados delegam ao crate canônico registrado."""
    errors: list[str] = []
    domain_crates = registry.get("domain_crates", {})
    if not isinstance(domain_crates, dict):
        return errors

    for crate_name, spec in domain_crates.items():
        if not isinstance(spec, dict):
            continue
        if spec.get("owner_repo") != repo_name or not spec.get("deprecated"):
            continue
        sunset = spec.get("sunset_milestone")
        if not isinstance(sunset, str) or not sunset.strip():
            errors.append(
                f"Adaptador depreciado {crate_name!r} em architecture-registry.toml "
                "deve declarar 'sunset_milestone'"
            )
        delegates_to = spec.get("delegates_to")
        canonical_path = spec.get("canonical_path", "")
        crate_dir = repo_root / canonical_path
        if delegates_to == "arkhe-core" and crate_dir.is_dir():
            cargo_path = crate_dir / "Cargo.toml"
            if not cargo_path.is_file():
                errors.append(
                    f"Adaptador depreciado {crate_name!r} ausente em {canonical_path}/Cargo.toml"
                )
                continue
            try:
                manifest = tomllib.loads(cargo_path.read_text(encoding="utf-8"))
            except Exception as exc:
                errors.append(f"Cargo.toml inválido em {canonical_path}: {exc}")
                continue
            deps = manifest.get("dependencies", {})
            if not isinstance(deps, dict) or "arkhe-core" not in deps:
                errors.append(
                    f"Adaptador depreciado {crate_name!r} ({canonical_path}/Cargo.toml) "
                    "deve depender de 'arkhe-core'"
                )
            registry_rs = crate_dir / "src/registry.rs"
            if registry_rs.is_file():
                src = registry_rs.read_text(encoding="utf-8")
                if "arkhe_core::invariants" not in src:
                    errors.append(
                        f"Adaptador depreciado {crate_name!r} ({canonical_path}/src/registry.rs) "
                        "deve re-exportar tipos de arkhe_core::invariants"
                    )
                if re.search(r"\benum\s+ArkheInvariant\b", src):
                    errors.append(
                        f"Adaptador depreciado {crate_name!r} ({canonical_path}/src/registry.rs) "
                        "não pode definir cópia local de 'enum ArkheInvariant'"
                    )
                if re.search(r"\benum\s+VerificationOutcome\b", src):
                    errors.append(
                        f"Adaptador depreciado {crate_name!r} ({canonical_path}/src/registry.rs) "
                        "não pode definir cópia local de 'enum VerificationOutcome'"
                    )
            enforcement_rs = crate_dir / "src/enforcement.rs"
            if enforcement_rs.is_file():
                src = enforcement_rs.read_text(encoding="utf-8")
                if "arkhe_core::enforcement::applicable_invariants" not in src:
                    errors.append(
                        f"Adaptador depreciado {crate_name!r} ({canonical_path}/src/enforcement.rs) "
                        "deve delegar applicable_invariants para arkhe_core::enforcement::applicable_invariants"
                    )

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Valida que crates reservados e transversais existem apenas em seu repositório e caminho canônico."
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
        errors = validate_repository(
            repo_root,
            repo_name,
            registry_path,
            manifest_override,
            check_git_pin_ancestry=args.check_git_pin_ancestry,
            upstream_repo_dirs=upstream_repo_dirs or None,
        )
    except Exception as exc:
        print(f"ERRO ao carregar registro arquitetural: {exc}", file=sys.stderr)
        return 1

    if errors:
        print(f"FALHA no registro arquitetural canônico ({repo_name}):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(
        f"OK: registro arquitetural canônico e manifesto constitucional validados para {repo_name} "
        "(0 duplicatas não autorizadas, 0 manifestos Cargo inválidos)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
