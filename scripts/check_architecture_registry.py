#!/usr/bin/env python3
"""Verificador do registro arquitetural canônico Arkhe.

Falha fechado se qualquer `Cargo.toml` no repositório declarar um crate reservado
fora do par `(owner_repo, canonical_path)` registrado em `architecture-registry.toml`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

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


def canonical_json_sha256(obj: object) -> str:
    encoded = json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def validate_constitutional_manifest(
    repo_root: Path,
    repo_name: str,
    registry: dict,
    manifest_override: Path | None = None,
) -> list[str]:
    """Valida hash do manifesto constitucional, paridade de locales/ARCHITECTURE.md e pinos Cargo de arkhe-core."""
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
            errors.append(f"[constitutional_manifest].{sha_field} inválido (esperado 64 hex): {val!r}")

    min_core_rev = cm.get("min_arkhe_core_rev", "")
    if isinstance(min_core_rev, str) and not GIT_REV_RE.match(min_core_rev):
        errors.append(
            f"[constitutional_manifest].min_arkhe_core_rev inválido (esperado SHA Git de 40 hex): {min_core_rev!r}"
        )

    # 1. Validação direta do arquivo de manifesto constitucional (quando disponível localmente ou via flag).
    if manifest_override is not None:
        if not manifest_override.is_file():
            errors.append(f"Manifesto constitucional informado ausente: {manifest_override}")
        else:
            raw = manifest_override.read_bytes()
            actual_sha = hashlib.sha256(raw).hexdigest()
            if actual_sha != cm.get("sha256"):
                errors.append(
                    f"Divergência de hash SHA-256 no manifesto constitucional: "
                    f"registro={cm.get('sha256')}, arquivo={actual_sha}"
                )
            try:
                parsed = json.loads(raw.decode("utf-8"))
                if len(parsed.get("invariants", [])) != 18:
                    errors.append("Manifesto constitucional deve conter exatamente 18 invariantes")
                if parsed.get("manifest_version") != cm.get("version"):
                    errors.append(
                        f"Versão do manifesto constitucional divergente: "
                        f"registro={cm.get('version')!r}, arquivo={parsed.get('manifest_version')!r}"
                    )
            except Exception as exc:
                errors.append(f"Manifesto constitucional JSON inválido: {exc}")

    # 2. Validação dos catálogos locales/{pt-BR,en-US}.json (18 invariantes completos + hash canônico).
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
                f"Catálogo {rel_locale} sem cobertura completa dos 18 invariantes (ausentes: {', '.join(missing_keys[:6])})"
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
            errors.append("Seção 4 de invariantes constitucionais não encontrada em docs/ARCHITECTURE.md")
        else:
            section = arch_text[start_idx:end_idx]
            missing_ids = [inv_id for inv_id in EXPECTED_INVARIANT_IDS if f"**{inv_id} (" not in section]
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

    # 4. Validação dos pinos Cargo de arkhe-core (ex.: arkhe/Cargo.toml e arkhe-agi-p2p/Cargo.toml).
    allowed_revs = {min_core_rev}
    extra_allowed = cm.get("allowed_arkhe_core_revs")
    if isinstance(extra_allowed, list):
        allowed_revs.update(str(r) for r in extra_allowed)

    for dirpath, dirnames, filenames in os.walk(repo_root):
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_DIRS)
        if "Cargo.toml" not in filenames:
            continue
        manifest_path = Path(dirpath) / "Cargo.toml"
        rel_path = manifest_path.relative_to(repo_root).as_posix()
        try:
            manifest = tomllib.loads(manifest_path.read_text(encoding="utf-8", errors="replace"))
        except Exception:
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
            if re.search(r"^\s*\[workspace\]", manifest_path.read_text(encoding="utf-8", errors="replace"), re.MULTILINE):
                workspaces.append(rel_dir)
            continue
        if "workspace" in manifest:
            workspaces.append(rel_dir)
    return sorted(workspaces)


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
        return [
            f"Seção [workspaces.\"{repo_name}\"] ausente em architecture-registry.toml"
        ]

    spec = ws_registry[repo_name]
    expected_root = spec.get("root", ".")
    ci_workflows = spec.get("ci_workflows", [])
    exceptions = spec.get("exceptions", [])

    allowed: dict[str, dict] = {expected_root: {"ci_workflows": ci_workflows, "is_root": True}}
    for exc in exceptions:
        exc_path = exc.get("path", "").strip()
        exc_wf = exc.get("ci_workflow", "").strip()
        if not exc_path or not exc_wf:
            errors.append(f"Exceção de workspace inválida em architecture-registry.toml para {repo_name}: {exc!r}")
            continue
        allowed[exc_path] = {"ci_workflows": [exc_wf], "is_root": False}

    discovered = set(scan_cargo_workspaces(repo_root, skip_top_dirs=skip_top_dirs))

    for ws_path in sorted(discovered):
        if ws_path not in allowed:
            errors.append(
                f"Workspace Cargo não registrado encontrado em {ws_path}/Cargo.toml; "
                f"consolide no workspace raiz ou registre exceção coberta em CI em architecture-registry.toml"
            )

    for ws_path, meta in sorted(allowed.items()):
        if ws_path not in discovered:
            errors.append(
                f"Workspace registrado {ws_path}/Cargo.toml ausente ou sem tabela [workspace] em {repo_name}"
            )
            continue
        wfs = meta["ci_workflows"]
        if not wfs:
            errors.append(f"Workspace {ws_path} sem workflow de CI declarado em architecture-registry.toml")
            continue
        for wf_rel in wfs:
            wf_path = repo_root / wf_rel
            if not wf_path.is_file():
                errors.append(
                    f"Workflow de CI ausente para workspace {ws_path}: {wf_rel}"
                )
            elif not meta["is_root"]:
                wf_text = wf_path.read_text(encoding="utf-8", errors="replace")
                if ws_path not in wf_text:
                    errors.append(
                        f"Workflow {wf_rel} não referencia o workspace de exceção {ws_path!r}"
                    )

    return errors


def validate_repository(
    repo_root: Path,
    repo_name: str,
    registry_path: Path,
    manifest_override: Path | None = None,
) -> list[str]:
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

    errors.extend(validate_constitutional_manifest(repo_root, repo_name, registry, manifest_override))
    errors.extend(validate_workspaces(repo_root, repo_name, registry))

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
    parser.add_argument(
        "--constitutional-manifest",
        default=None,
        help="Caminho opcional para arkhe-chain/formal/constitutional_invariants.json para validação cruzada direta.",
    )
    args = parser.parse_args(argv)

    repo_root = Path(args.repo_root).resolve()
    repo_name = args.repo or detect_repo_name(repo_root)
    registry_path = Path(args.registry).resolve() if args.registry else repo_root / "architecture-registry.toml"
    manifest_override = Path(args.constitutional_manifest).resolve() if args.constitutional_manifest else None

    try:
        errors = validate_repository(repo_root, repo_name, registry_path, manifest_override)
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
        "(0 duplicatas reservadas, 18/18 invariantes alinhados)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
