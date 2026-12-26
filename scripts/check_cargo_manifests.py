#!/usr/bin/env python3
"""Valida manifestos `Cargo.toml` ativos e marcadores de conflito git não resolvidos.

Verificações executadas (exclusivamente com a biblioteca padrão do Python):
1. Análise estrita de TOML (`tomllib`) em cada `Cargo.toml` ativo, rejeitando
   chaves duplicadas ou sintaxe inválida.
2. Validação de todas as dependências `path` (apontando para diretórios
   existentes contendo um `Cargo.toml`).
3. Unicidade de nomes de pacotes (`[package].name`) entre membros de cada
   workspace Cargo ativo.
4. Varredura de marcadores de conflito git não resolvidos em arquivos de texto.
"""

from __future__ import annotations

import argparse
import os
import pathlib
import re
import subprocess
import sys
import tomllib
from collections.abc import Iterator
from fnmatch import fnmatch
from urllib.parse import parse_qs, urlsplit

ROOT = pathlib.Path(__file__).resolve().parent.parent

IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".venv",
        "__pycache__",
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

FORBIDDEN_DIRECT_DEPENDENCIES: frozenset[str] = frozenset({"fips204"})

# Montados dinamicamente para evitar que este script acione a própria regra.
_LEFT_MARKER = "<" * 7
_MID_MARKER = "=" * 7
_RIGHT_MARKER = ">" * 7
_BASE_MARKER = "|" * 7

_CONFLICT_START_RE = re.compile(rf"^{re.escape(_LEFT_MARKER)} .+$")
_CONFLICT_BASE_RE = re.compile(rf"^{re.escape(_BASE_MARKER)} .+$")
_CONFLICT_MID_RE = re.compile(rf"^{re.escape(_MID_MARKER)}$")
_CONFLICT_END_RE = re.compile(rf"^{re.escape(_RIGHT_MARKER)} .+$")


def iter_active_manifests(root: pathlib.Path) -> Iterator[pathlib.Path]:
    """Itera sobre todos os `Cargo.toml` ativos sob `root`, ignorando `archive/` e artefatos."""
    for path in sorted(root.rglob("Cargo.toml")):
        rel_parts = path.relative_to(root).parts[:-1]
        if any(part in IGNORED_DIRS for part in rel_parts):
            continue
        yield path


def iter_active_lockfiles(root: pathlib.Path) -> Iterator[pathlib.Path]:
    """Itera sobre todos os `Cargo.lock` ativos sob `root`, ignorando `archive/` e artefatos."""
    for path in sorted(root.rglob("Cargo.lock")):
        rel_parts = path.relative_to(root).parts[:-1]
        if any(part in IGNORED_DIRS for part in rel_parts):
            continue
        yield path


def _is_non_canonical_dot_git_url(url: str) -> bool:
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https", "ssh", "git"}:
        return False
    return parsed.path.rstrip("/").endswith(".git")


def _iter_git_urls_in_table(section_name: str, table: object) -> Iterator[tuple[str, str, str]]:
    if not isinstance(table, dict):
        return
    for dep_name, spec in table.items():
        if isinstance(spec, dict) and isinstance(spec.get("git"), str):
            yield section_name, dep_name, spec["git"]


def iter_manifest_git_urls(
    data: dict[str, object],
) -> Iterator[tuple[str, str, str]]:
    """Extrai tuplas `(secao, referencia, url_git)` de dependências e tabelas `[patch]`."""
    for section in DEPENDENCY_SECTIONS:
        yield from _iter_git_urls_in_table(section, data.get(section))

    workspace = data.get("workspace")
    if isinstance(workspace, dict):
        yield from _iter_git_urls_in_table("workspace.dependencies", workspace.get("dependencies"))

    targets = data.get("target")
    if isinstance(targets, dict):
        for cfg, target_table in targets.items():
            if not isinstance(target_table, dict):
                continue
            for section in DEPENDENCY_SECTIONS:
                yield from _iter_git_urls_in_table(
                    f"target.{cfg}.{section}", target_table.get(section)
                )

    patches = data.get("patch")
    if isinstance(patches, dict):
        for source, patch_table in patches.items():
            if isinstance(source, str):
                yield "patch", source, source
            yield from _iter_git_urls_in_table(f"patch.{source}", patch_table)

    yield from _iter_git_urls_in_table("replace", data.get("replace"))


def check_lockfile_git_repo_sha_uniqueness(
    lockfile: pathlib.Path | dict[str, object],
    *,
    lockfile_label: str = "Cargo.lock",
) -> list[str]:
    """Valida fail-closed que cada repositório-fonte git em `Cargo.lock` usa `<= 1` SHA e sem sufixo `.git`."""
    if isinstance(lockfile, pathlib.Path):
        label = lockfile_label
        try:
            lockfile_data: dict[str, object] = tomllib.loads(lockfile.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as exc:
            return [f"{label}: erro ao ler/analisar TOML ({exc})"]
    else:
        label = lockfile_label
        lockfile_data = lockfile

    errors: list[str] = []
    repo_shas: dict[str, dict[str, set[str]]] = {}
    reported_dot_git: set[tuple[str, str]] = set()

    raw_packages = lockfile_data.get("package", [])
    if not isinstance(raw_packages, list):
        return [f"{label}: seção `package` inválida no Cargo.lock"]

    for pkg in raw_packages:
        if not isinstance(pkg, dict):
            continue
        source = pkg.get("source")
        if not isinstance(source, str) or not source.startswith("git+"):
            continue

        pkg_name = str(pkg.get("name", "<desconhecido>"))
        raw_url = source[4:]
        parsed = urlsplit(raw_url)
        clean_path = parsed.path.rstrip("/")

        if clean_path.endswith(".git"):
            key = (pkg_name, source)
            if key not in reported_dot_git:
                reported_dot_git.add(key)
                errors.append(
                    f"{label}: pacote `{pkg_name}` usa URL git com sufixo `.git` não canônico "
                    f"({source}); remova `.git`"
                )
            canonical_path = clean_path[:-4]
        else:
            canonical_path = clean_path

        canonical_repo = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}{canonical_path}"
        sha = parsed.fragment.strip()
        if not sha:
            rev_values = parse_qs(parsed.query).get("rev", [])
            sha = rev_values[0].strip() if rev_values else ""
        if not sha:
            errors.append(
                f"{label}: pacote `{pkg_name}` referencia fonte git sem SHA fixado ({source})"
            )
            continue

        repo_shas.setdefault(canonical_repo, {}).setdefault(sha, set()).add(pkg_name)

    for canonical_repo, sha_map in sorted(repo_shas.items()):
        if len(sha_map) > 1:
            details = ", ".join(
                f"{sha} ({', '.join(sorted(pkgs))})" for sha, pkgs in sorted(sha_map.items())
            )
            errors.append(
                f"{label}: repositório git `{canonical_repo}` fixado em múltiplos SHAs "
                f"({len(sha_map)} > 1): {details}"
            )

    return errors


def _iter_path_deps_in_table(section_name: str, table: object) -> Iterator[tuple[str, str, str]]:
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
        yield from _iter_path_deps_in_table("workspace.dependencies", workspace.get("dependencies"))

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


def _iter_forbidden_deps_in_table(
    section_name: str,
    table: object,
) -> Iterator[tuple[str, str, str]]:
    if not isinstance(table, dict):
        return
    for dep_key, spec in table.items():
        pkg_name = spec.get("package") if isinstance(spec, dict) else None
        resolved_pkg = pkg_name if isinstance(pkg_name, str) else dep_key
        if (
            dep_key in FORBIDDEN_DIRECT_DEPENDENCIES
            or resolved_pkg in FORBIDDEN_DIRECT_DEPENDENCIES
        ):
            yield section_name, dep_key, resolved_pkg


def iter_forbidden_direct_dependencies(
    data: dict[str, object],
) -> Iterator[tuple[str, str, str]]:
    """Extrai tuplas `(secao, chave, pacote)` para dependências diretas proibidas (ex.: `fips204`)."""
    for section in DEPENDENCY_SECTIONS:
        yield from _iter_forbidden_deps_in_table(section, data.get(section))

    workspace = data.get("workspace")
    if isinstance(workspace, dict):
        yield from _iter_forbidden_deps_in_table(
            "workspace.dependencies", workspace.get("dependencies")
        )

    targets = data.get("target")
    if isinstance(targets, dict):
        for cfg, target_table in targets.items():
            if not isinstance(target_table, dict):
                continue
            for section in DEPENDENCY_SECTIONS:
                yield from _iter_forbidden_deps_in_table(
                    f"target.{cfg}.{section}", target_table.get(section)
                )

    patches = data.get("patch")
    if isinstance(patches, dict):
        for source, patch_table in patches.items():
            yield from _iter_forbidden_deps_in_table(f"patch.{source}", patch_table)

    yield from _iter_forbidden_deps_in_table("replace", data.get("replace"))


def _expand_workspace_members(
    workspace_dir: pathlib.Path,
    members: list[str],
    excludes: list[str],
) -> tuple[list[pathlib.Path], list[str]]:
    """Expande padrões de `[workspace].members` aplicando `[workspace].exclude`."""
    resolved: list[pathlib.Path] = []
    seen: set[pathlib.Path] = set()
    errors: list[str] = []

    norm_excludes = [e.rstrip("/") for e in excludes]

    def is_excluded(rel_posix: str) -> bool:
        return any(
            rel_posix == excl or rel_posix.startswith(f"{excl}/") or fnmatch(rel_posix, excl)
            for excl in norm_excludes
        )

    for pattern in members:
        norm_pattern = pattern.rstrip("/")
        if any(ch in norm_pattern for ch in "*?["):
            for match in sorted(workspace_dir.glob(norm_pattern)):
                if not match.is_dir():
                    continue
                rel_posix = match.relative_to(workspace_dir).as_posix()
                if is_excluded(rel_posix):
                    continue
                manifest = match / "Cargo.toml"
                if manifest.is_file() and manifest not in seen:
                    seen.add(manifest)
                    resolved.append(manifest)
        else:
            member_dir = workspace_dir / norm_pattern
            rel_posix = pathlib.Path(norm_pattern).as_posix()
            if is_excluded(rel_posix):
                continue
            manifest = member_dir / "Cargo.toml"
            if not manifest.is_file():
                errors.append(
                    f"{workspace_dir / 'Cargo.toml'}: membro de workspace "
                    f"{pattern!r} sem `{manifest.relative_to(workspace_dir)}`"
                )
                continue
            if manifest not in seen:
                seen.add(manifest)
                resolved.append(manifest)

    return resolved, errors


def _normalize_workspace_entry(entry: str) -> str:
    return pathlib.PurePosixPath(entry.replace("\\", "/")).as_posix()


def _has_glob_magic(pattern: str) -> bool:
    return any(char in pattern for char in ("*", "?", "["))


def _check_workspace_section(
    manifest_path: pathlib.Path,
    rel_manifest: str,
    data: dict[str, object],
) -> list[str]:
    workspace = data.get("workspace")
    if not isinstance(workspace, dict):
        return []

    errors: list[str] = []
    raw_members = workspace.get("members")
    raw_exclude = workspace.get("exclude")

    members = (
        [m for m in raw_members if isinstance(m, str)] if isinstance(raw_members, list) else []
    )
    excludes = (
        [e for e in raw_exclude if isinstance(e, str)] if isinstance(raw_exclude, list) else []
    )

    seen_members: set[str] = set()
    reported_duplicates: set[str] = set()
    normalized_members: list[tuple[str, str]] = []
    for raw_member in members:
        norm = _normalize_workspace_entry(raw_member)
        normalized_members.append((raw_member, norm))
        if norm in seen_members and norm not in reported_duplicates:
            reported_duplicates.add(norm)
            errors.append(f"{rel_manifest} [workspace.members]: membro duplicado `{raw_member}`")
        seen_members.add(norm)

    normalized_excludes = {_normalize_workspace_entry(e) for e in excludes}
    excluded_dirs: set[pathlib.Path] = set()
    for raw_excl in excludes:
        if _has_glob_magic(raw_excl):
            for matched in manifest_path.parent.glob(raw_excl):
                if matched.is_dir():
                    excluded_dirs.add(matched.resolve())
        else:
            excluded_dirs.add((manifest_path.parent / raw_excl).resolve())

    reported_overlaps: set[str] = set()
    resolved_member_dirs: list[tuple[str, pathlib.Path]] = []
    seen_member_dirs: set[pathlib.Path] = set()

    for raw_member, norm in normalized_members:
        if norm in normalized_excludes and norm not in reported_overlaps:
            reported_overlaps.add(norm)
            errors.append(
                f"{rel_manifest} [workspace]: membro `{raw_member}` também aparece em `exclude`"
            )

        if _has_glob_magic(raw_member):
            for matched in sorted(manifest_path.parent.glob(raw_member)):
                if not matched.is_dir():
                    continue
                resolved = matched.resolve()
                if resolved in excluded_dirs or resolved in seen_member_dirs:
                    continue
                seen_member_dirs.add(resolved)
                resolved_member_dirs.append((raw_member, resolved))
        else:
            resolved = (manifest_path.parent / raw_member).resolve()
            if resolved not in seen_member_dirs:
                seen_member_dirs.add(resolved)
                resolved_member_dirs.append((raw_member, resolved))

    manifest_resolved = manifest_path.resolve()
    for raw_member, member_dir in resolved_member_dirs:
        member_manifest = member_dir / "Cargo.toml"
        if not member_manifest.is_file() or member_manifest.resolve() == manifest_resolved:
            continue
        try:
            member_data = tomllib.loads(member_manifest.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError):
            continue
        if isinstance(member_data.get("workspace"), dict):
            errors.append(
                f"{rel_manifest} [workspace.members]: membro `{raw_member}` declara "
                f"`[workspace]` aninhado em `{raw_member}/Cargo.toml`"
            )

    return errors


def check_manifests(root: pathlib.Path) -> tuple[int, list[str]]:
    """Valida todos os manifestos `Cargo.toml` ativos em `root`.

    Retorna `(quantidade_manifestos_verificados, lista_de_erros)`.
    """
    errors: list[str] = []
    parsed: dict[pathlib.Path, dict[str, object]] = {}
    manifest_count = 0

    for manifest_path in iter_active_manifests(root):
        manifest_count += 1
        rel_manifest = manifest_path.relative_to(root).as_posix()

        try:
            data = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as exc:
            errors.append(f"{rel_manifest}: erro ao ler/analisar TOML ({exc})")
            continue

        parsed[manifest_path] = data
        errors.extend(_check_workspace_section(manifest_path, rel_manifest, data))

        for section, dep_key, resolved_pkg in iter_forbidden_direct_dependencies(data):
            errors.append(
                f"{rel_manifest} [{section}] dependência direta proibida `{dep_key}` "
                f"(pacote `{resolved_pkg}`): utilize `arkhe-pqc-core` como TCB PQC único"
            )

        for section, dep_ref, git_url in iter_manifest_git_urls(data):
            if _is_non_canonical_dot_git_url(git_url):
                errors.append(
                    f"{rel_manifest} [{section}] referência `{dep_ref}`: "
                    f"URL git com sufixo `.git` não canônico `{git_url}`; remova `.git`"
                )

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

    for manifest_path, data in parsed.items():
        workspace = data.get("workspace")
        if not isinstance(workspace, dict):
            continue
        members = workspace.get("members")
        if not isinstance(members, list):
            continue
        excludes = workspace.get("exclude", [])
        if not isinstance(excludes, list):
            excludes = []

        workspace_dir = manifest_path.parent
        rel_ws = manifest_path.relative_to(root).as_posix()
        member_manifests, expand_errors = _expand_workspace_members(
            workspace_dir,
            [str(m) for m in members],
            [str(e) for e in excludes],
        )
        errors.extend(expand_errors)

        pkg_owners: dict[str, str] = {}
        root_pkg = data.get("package")
        if isinstance(root_pkg, dict) and isinstance(root_pkg.get("name"), str):
            pkg_owners[root_pkg["name"]] = rel_ws

        for member_manifest in member_manifests:
            rel_member = member_manifest.relative_to(root).as_posix()
            member_data = parsed.get(member_manifest)
            if member_data is None:
                try:
                    member_data = tomllib.loads(member_manifest.read_text(encoding="utf-8"))
                except (OSError, tomllib.TOMLDecodeError):
                    continue
            pkg = member_data.get("package")
            if not isinstance(pkg, dict) or not isinstance(pkg.get("name"), str):
                errors.append(
                    f"{rel_ws}: membro de workspace {rel_member} não define [package].name"
                )
                continue
            pkg_name = pkg["name"]
            if pkg_name in pkg_owners and pkg_owners[pkg_name] != rel_member:
                errors.append(
                    f"{rel_ws}: nome de pacote duplicado {pkg_name!r} "
                    f"em {pkg_owners[pkg_name]} e {rel_member}"
                )
            else:
                pkg_owners[pkg_name] = rel_member

    for lockfile_path in iter_active_lockfiles(root):
        rel_lockfile = lockfile_path.relative_to(root).as_posix()
        errors.extend(
            check_lockfile_git_repo_sha_uniqueness(
                lockfile_path,
                lockfile_label=rel_lockfile,
            )
        )

    return manifest_count, errors


def iter_tracked_files(root: pathlib.Path) -> list[pathlib.Path]:
    """Retorna arquivos rastreados via `git ls-files`, com fallback para `os.walk`."""
    if (root / ".git").exists():
        proc = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z"],
            capture_output=True,
            check=False,
        )
        if proc.returncode == 0:
            files: list[pathlib.Path] = []
            for entry in proc.stdout.split(b"\x00"):
                if not entry:
                    continue
                rel_str = entry.decode("utf-8", errors="surrogateescape")
                parts = pathlib.Path(rel_str).parts
                if any(part in IGNORED_DIRS for part in parts):
                    continue
                path = root / rel_str
                if path.is_file() and not path.is_symlink():
                    files.append(path)
            return files

    files = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_DIRS)
        for name in sorted(filenames):
            path = pathlib.Path(dirpath) / name
            if path.is_file() and not path.is_symlink():
                files.append(path)
    return files


def check_conflict_markers(root: pathlib.Path) -> tuple[int, list[str]]:
    """Varre arquivos de texto em busca de marcadores de conflito git não resolvidos."""
    files = iter_tracked_files(root)
    errors: list[str] = []
    scanned = 0

    for path in files:
        try:
            with path.open("rb") as fh:
                head = fh.read(8192)
                if b"\x00" in head:
                    continue
                rest = fh.read()
        except OSError:
            continue

        try:
            text = (head + rest).decode("utf-8")
        except UnicodeDecodeError:
            continue

        scanned += 1
        rel = path.relative_to(root).as_posix()
        in_conflict = False
        for lineno, line in enumerate(text.splitlines(), start=1):
            if _CONFLICT_START_RE.match(line):
                in_conflict = True
                errors.append(
                    f"{rel}:{lineno}: marcador de início de conflito git ({_LEFT_MARKER})"
                )
            elif in_conflict and _CONFLICT_BASE_RE.match(line):
                errors.append(f"{rel}:{lineno}: marcador de base de conflito git ({_BASE_MARKER})")
            elif in_conflict and _CONFLICT_MID_RE.match(line):
                errors.append(f"{rel}:{lineno}: separador de conflito git ({_MID_MARKER})")
            elif _CONFLICT_END_RE.match(line):
                in_conflict = False
                errors.append(f"{rel}:{lineno}: marcador de fim de conflito git ({_RIGHT_MARKER})")

    return scanned, errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Valida manifestos `Cargo.toml` ativos (sintaxe TOML, dependências `path` "
            "e unicidade de pacotes em workspaces) e marcadores de conflito git."
        )
    )
    parser.add_argument(
        "--root",
        "--repo-root",
        dest="root",
        type=pathlib.Path,
        default=ROOT,
        help="Diretório raiz do repositório a inspecionar (padrão: raiz do projeto).",
    )
    args = parser.parse_args(argv)

    root = args.root.resolve()
    manifest_count, manifest_errors = check_manifests(root)
    scanned_files, conflict_errors = check_conflict_markers(root)
    errors = manifest_errors + conflict_errors

    if errors:
        for err in errors:
            print(f"ERRO: {err}", file=sys.stderr)
        return 1

    print(
        f"OK: validados {manifest_count} manifestos Cargo.toml ativos e "
        f"{scanned_files} arquivos verificados sem dependências `path` quebradas "
        "ou marcadores de conflito."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
