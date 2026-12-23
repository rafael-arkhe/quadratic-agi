#!/usr/bin/env python3
"""Verificador de paridade bilíngue (pt-BR canônico <-> espelho docs/en/).

Valida o manifesto docs/i18n-manifest.json quanto a:
1. Existência dos arquivos canônicos (pt-BR) e espelhos (en).
2. Presença e integridade do cabeçalho padronizado de navegação bilíngue abaixo do H1.
3. Validade de links Markdown relativos dentro dos espelhos em docs/en/.
4. Preservação idêntica de domínios criptográficos (AKG:*) e perfis (AKG-MMR-v*) entre canônico e espelho.
5. Paridade em diffs de PR: alerta quando um arquivo canônico muda sem atualização do espelho correspondente.

Uso:
    python3 scripts/check_docs_i18n_parity.py [--mode warn|strict] [--base-ref origin/main]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import posixpath
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MANIFEST_REL = "docs/i18n-manifest.json"

SEALED_MANIFEST_RE = re.compile(r"^arkhe-t[0-9]+/T[0-9]+\.json$")
CROSS_REPO_RE = re.compile(r"^[A-Za-z0-9._-]+:")
COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40,64}$")

FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})")
MD_LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")
CANONICAL_HEADER_RE = re.compile(
    r"^Idioma:\s*Português \(canônico\)\s*\|\s*\[English\]\(([^)]+)\)\s*$"
)
MIRROR_HEADER_RE = re.compile(
    r"^Language:\s*\[Português \(canonical\)\]\(([^)]+)\)\s*\|\s*English \(reference mirror\)\s*$"
)
DOMAIN_TOKEN_RE = re.compile(r"\bAKG(?::[A-Z0-9_-]+)+|\bAKG-MMR-v\d+\b")

EXTERNAL_SCHEMES = (
    "http://",
    "https://",
    "mailto:",
    "tel:",
    "wss://",
    "ws://",
    "data:",
    "did:",
)


def iter_non_fenced_lines(text: str) -> list[tuple[int, str]]:
    result: list[tuple[int, str]] = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    for lineno, line in enumerate(text.splitlines(), start=1):
        match = FENCE_RE.match(line)
        if match:
            marker = match.group(1)
            if not in_fence:
                in_fence = True
                fence_char = marker[0]
                fence_len = len(marker)
            elif marker[0] == fence_char and len(marker) >= fence_len:
                in_fence = False
                fence_char = ""
                fence_len = 0
            continue
        if not in_fence:
            result.append((lineno, line))
    return result


def normalize_relative(base_dir: str, target: str) -> str | None:
    target = target.strip()
    if target.startswith("<") and ">" in target:
        target = target[1 : target.index(">")].strip()
    else:
        parts = target.split(maxsplit=1)
        target = parts[0] if parts else ""
    target = target.split("#", 1)[0].split("?", 1)[0].strip()
    if not target:
        return ""
    joined = posixpath.join(base_dir, target) if base_dir else target
    norm = posixpath.normpath(joined)
    if norm in ("", "."):
        return ""
    if norm == ".." or norm.startswith("../"):
        return None
    return norm.rstrip("/")


def find_header_after_h1(text: str) -> tuple[int | None, str | None]:
    lines = text.splitlines()
    h1_idx = None
    for idx, line in enumerate(lines):
        if line.startswith("# "):
            h1_idx = idx
            break
    if h1_idx is None:
        return None, None
    for idx in range(h1_idx + 1, min(len(lines), h1_idx + 4)):
        stripped = lines[idx].strip()
        if stripped:
            return idx + 1, stripped
    return None, None


def check_relative_links(doc_rel: str, root: Path) -> list[tuple[str, int, str]]:
    issues: list[tuple[str, int, str]] = []
    doc_path = root / doc_rel
    base_dir = "" if doc_path.parent == root else doc_path.parent.relative_to(root).as_posix()
    text = doc_path.read_text(encoding="utf-8")
    for lineno, line in iter_non_fenced_lines(text):
        for match in MD_LINK_RE.finditer(line):
            raw = match.group(1).strip()
            if not raw or raw.startswith("#") or raw.startswith(EXTERNAL_SCHEMES):
                continue
            if raw.startswith("/"):
                issues.append((doc_rel, lineno, f"absolute link '{raw}' is not allowed"))
                continue
            resolved = normalize_relative(base_dir, raw)
            if resolved is None:
                issues.append((doc_rel, lineno, f"link '{raw}' escapes repository root"))
            elif resolved and not (root / resolved).exists():
                issues.append((doc_rel, lineno, f"broken relative link '{raw}' -> '{resolved}'"))
    return issues


def get_changed_files(root: Path, base_ref: str) -> set[str] | None:
    for diff_range in (f"{base_ref}...HEAD", f"{base_ref}..HEAD"):
        proc = subprocess.run(
            ["git", "-C", str(root), "diff", "--name-only", diff_range],
            capture_output=True,
            text=True,
        )
        if proc.returncode == 0:
            return {line.strip() for line in proc.stdout.splitlines() if line.strip()}
    return None


def is_manifest_sealed(doc: dict) -> bool:
    if not isinstance(doc, dict):
        return False
    sigs = doc.get("signatures")
    if not isinstance(sigs, dict):
        return False
    git_commit = sigs.get("git_commit")
    sigstore_bundle = sigs.get("sigstore_bundle")
    if not isinstance(git_commit, str) or not COMMIT_SHA_RE.match(git_commit.strip()):
        return False
    if not isinstance(sigstore_bundle, str) or not sigstore_bundle.strip():
        return False
    return True


def collect_sealed_paths(
    root: Path,
) -> tuple[dict[str, list[str]], dict[str, list[tuple[str, str]]], dict[tuple[str, str], set[str]]]:
    """Collect immutable metadata paths, sealed artifact hashes, and formal supersessions from arkhe-t*/T*.json."""
    immutable_meta_paths: dict[str, list[str]] = {}
    sealed_artifacts: dict[str, list[tuple[str, str]]] = {}
    superseded_by_sha: dict[tuple[str, str], set[str]] = {}

    for manifest_file in sorted(root.glob("arkhe-t*/T*.json")):
        if not manifest_file.is_file():
            continue
        manifest_rel = manifest_file.relative_to(root).as_posix()
        if not SEALED_MANIFEST_RE.match(manifest_rel):
            continue
        try:
            data = json.loads(manifest_file.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not is_manifest_sealed(data):
            continue

        manifest_dir = posixpath.dirname(manifest_rel)
        immutable_meta_paths.setdefault(manifest_rel, []).append(manifest_rel)

        sigs = data.get("signatures", {})
        for key in ("sigstore_bundle", "cosign_public_key", "git_allowed_signers"):
            val = sigs.get(key)
            if isinstance(val, str) and val.strip():
                norm = normalize_relative(manifest_dir, val.strip())
                if norm:
                    immutable_meta_paths.setdefault(norm, []).append(manifest_rel)

        manifest_art_shas: dict[str, str] = {}
        for artifact in data.get("artifacts") or []:
            art_path = artifact.get("path")
            art_sha = artifact.get("sha256")
            if isinstance(art_path, str) and art_path.strip() and isinstance(art_sha, str):
                raw_path = art_path.strip()
                if CROSS_REPO_RE.match(raw_path):
                    continue
                norm = normalize_relative(manifest_dir, raw_path)
                if norm:
                    sealed_artifacts.setdefault(norm, []).append((manifest_rel, art_sha.lower()))
                    manifest_art_shas[norm] = art_sha.lower()

        for entry in data.get("supersedes_artifacts") or []:
            if not isinstance(entry, dict):
                continue
            sp = entry.get("path")
            pm = entry.get("predecessor_manifest")
            if (
                not isinstance(sp, str)
                or not sp.strip()
                or not isinstance(pm, str)
                or not pm.strip()
            ):
                continue
            if CROSS_REPO_RE.match(sp.strip()):
                continue
            norm_art = normalize_relative(manifest_dir, sp.strip())
            norm_pred = normalize_relative(manifest_dir, pm.strip())
            if not norm_art or not norm_pred or norm_art not in manifest_art_shas:
                continue
            sealed_new_sha = manifest_art_shas[norm_art]
            decl_new_sha = entry.get("new_sha256")
            if isinstance(decl_new_sha, str) and decl_new_sha.strip().lower() != sealed_new_sha:
                continue
            superseded_by_sha.setdefault((norm_art, norm_pred), set()).add(sealed_new_sha)

    return immutable_meta_paths, sealed_artifacts, superseded_by_sha


def check_sealed_compatibility(
    doc_rel: str,
    root: Path,
    manifest_rel: str,
    immutable_meta_paths: dict[str, list[str]],
    sealed_artifacts: dict[str, list[tuple[str, str]]],
    superseded_by_sha: dict[tuple[str, str], set[str]] | None = None,
) -> list[tuple[str, int, str]]:
    """Reject sealed paths in i18n-manifest.json whose SHA-256 diverges from active sealed manifests."""
    issues: list[tuple[str, int, str]] = []
    norm_doc = posixpath.normpath(doc_rel)
    sup_map = superseded_by_sha or {}

    if norm_doc in immutable_meta_paths:
        owners = ", ".join(sorted(set(immutable_meta_paths[norm_doc])))
        issues.append(
            (
                manifest_rel,
                1,
                f"immutable sealed manifest/signature path '{doc_rel}' (sealed by {owners}) "
                f"cannot be registered in '{manifest_rel}'",
            )
        )
        return issues

    if norm_doc not in sealed_artifacts:
        return issues

    doc_path = root / norm_doc
    actual_sha = hashlib.sha256(doc_path.read_bytes()).hexdigest()
    for owner_manifest, expected_sha in sealed_artifacts[norm_doc]:
        if actual_sha == expected_sha:
            continue
        if actual_sha in sup_map.get((norm_doc, owner_manifest), set()):
            continue
        issues.append(
            (
                manifest_rel,
                1,
                f"sealed path '{doc_rel}' does not match sealed SHA-256 in '{owner_manifest}' "
                f"(expected {expected_sha}, actual {actual_sha}); restore the sealed file "
                f"and remove it from '{manifest_rel}'",
            )
        )
    return issues


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify pt-BR canonical <-> docs/en/ mirror parity."
    )
    parser.add_argument(
        "--repo-root",
        default=None,
        help="Repository root directory (defaults to parent of scripts/).",
    )
    parser.add_argument(
        "--manifest",
        default=MANIFEST_REL,
        help="Path to i18n manifest relative to repository root.",
    )
    parser.add_argument(
        "--mode",
        choices=("warn", "strict"),
        default=None,
        help="Reporting mode: 'warn' (non-blocking) or 'strict' (fail on issues).",
    )
    parser.add_argument(
        "--base-ref",
        default=None,
        help="Git base ref for PR diff parity checks (defaults to GITHUB_BASE_REF if set).",
    )
    args = parser.parse_args()

    repo_root = Path(args.repo_root).resolve() if args.repo_root else ROOT
    manifest_path = repo_root / args.manifest
    if not manifest_path.is_file():
        print(f"::error file={args.manifest}::missing i18n manifest {args.manifest}")
        return 1

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    mode = args.mode or manifest.get("mode", "warn")
    pairs = manifest.get("pairs", [])
    issues: list[tuple[str, int, str]] = []
    immutable_meta_paths, sealed_artifacts, superseded_by_sha = collect_sealed_paths(repo_root)

    for pair in pairs:
        canonical = pair.get("canonical", "")
        mirror = pair.get("mirror", "")
        c_path = repo_root / canonical
        m_path = repo_root / mirror

        if not c_path.is_file():
            issues.append((args.manifest, 1, f"missing canonical file '{canonical}'"))
            continue
        if not m_path.is_file():
            issues.append((args.manifest, 1, f"missing mirror file '{mirror}'"))
            continue

        # 0. Sealed manifest hash compatibility (T0/T1/T2/T3)
        issues.extend(
            check_sealed_compatibility(
                canonical,
                repo_root,
                args.manifest,
                immutable_meta_paths,
                sealed_artifacts,
                superseded_by_sha,
            )
        )
        issues.extend(
            check_sealed_compatibility(
                mirror,
                repo_root,
                args.manifest,
                immutable_meta_paths,
                sealed_artifacts,
                superseded_by_sha,
            )
        )

        c_text = c_path.read_text(encoding="utf-8")
        m_text = m_path.read_text(encoding="utf-8")

        # 1. Bilingual navigation headers
        c_norm = posixpath.normpath(canonical)
        c_sealed_hint = ""
        if c_norm in sealed_artifacts:
            owners = ", ".join(sorted({owner for owner, _ in sealed_artifacts[c_norm]}))
            c_sealed_hint = (
                f" (sealed by {owners}; do not edit in place — remove from {args.manifest})"
            )

        c_lineno, c_header = find_header_after_h1(c_text)
        if not c_header:
            issues.append((canonical, 1, f"missing bilingual header below H1{c_sealed_hint}"))
        else:
            m = CANONICAL_HEADER_RE.match(c_header)
            if not m:
                issues.append(
                    (
                        canonical,
                        c_lineno or 1,
                        "header below H1 does not match 'Idioma: Português (canônico) | [English](...)'"
                        f"{c_sealed_hint}",
                    )
                )
            else:
                c_base = (
                    ""
                    if c_path.parent == repo_root
                    else c_path.parent.relative_to(repo_root).as_posix()
                )
                resolved = normalize_relative(c_base, m.group(1))
                if resolved != mirror:
                    issues.append(
                        (
                            canonical,
                            c_lineno or 1,
                            f"bilingual header link '{m.group(1)}' resolves to '{resolved}', expected '{mirror}'"
                            f"{c_sealed_hint}",
                        )
                    )

        m_norm = posixpath.normpath(mirror)
        m_sealed_hint = ""
        if m_norm in sealed_artifacts:
            owners = ", ".join(sorted({owner for owner, _ in sealed_artifacts[m_norm]}))
            m_sealed_hint = (
                f" (sealed by {owners}; do not edit in place — remove from {args.manifest})"
            )

        m_lineno, m_header = find_header_after_h1(m_text)
        if not m_header:
            issues.append((mirror, 1, f"missing bilingual header below H1{m_sealed_hint}"))
        else:
            m = MIRROR_HEADER_RE.match(m_header)
            if not m:
                issues.append(
                    (
                        mirror,
                        m_lineno or 1,
                        "header below H1 does not match 'Language: [Português (canonical)](...) | English (reference mirror)'"
                        f"{m_sealed_hint}",
                    )
                )
            else:
                m_base = (
                    ""
                    if m_path.parent == repo_root
                    else m_path.parent.relative_to(repo_root).as_posix()
                )
                resolved = normalize_relative(m_base, m.group(1))
                if resolved != canonical:
                    issues.append(
                        (
                            mirror,
                            m_lineno or 1,
                            f"bilingual header link '{m.group(1)}' resolves to '{resolved}', expected '{canonical}'"
                            f"{m_sealed_hint}",
                        )
                    )

        # 2. Relative links inside mirror
        issues.extend(check_relative_links(mirror, repo_root))

        # 3. Cryptographic domain token parity
        c_tokens = set(DOMAIN_TOKEN_RE.findall(c_text))
        m_tokens = set(DOMAIN_TOKEN_RE.findall(m_text))
        if c_tokens != m_tokens:
            missing_in_mirror = sorted(c_tokens - m_tokens)
            extra_in_mirror = sorted(m_tokens - c_tokens)
            issues.append(
                (
                    mirror,
                    1,
                    f"domain token mismatch vs canonical '{canonical}': "
                    f"missing={missing_in_mirror}, extra={extra_in_mirror}",
                )
            )

    # 4. PR diff parity check
    base_ref = args.base_ref or os.environ.get("GITHUB_BASE_REF")
    if base_ref:
        ref_candidates = (
            [base_ref]
            if ("/" in base_ref or base_ref.startswith("HEAD"))
            else [f"origin/{base_ref}", base_ref]
        )
        changed = None
        for candidate in ref_candidates:
            changed = get_changed_files(repo_root, candidate)
            if changed is not None:
                break
        if changed is not None:
            for pair in pairs:
                canonical = pair.get("canonical", "")
                mirror = pair.get("mirror", "")
                if canonical in changed and mirror not in changed:
                    issues.append(
                        (
                            canonical,
                            1,
                            f"canonical doc '{canonical}' changed without updating mirror '{mirror}'",
                        )
                    )

    level = "error" if mode == "strict" else "warning"
    for doc_rel, lineno, msg in issues:
        print(f"::{level} file={doc_rel},line={lineno}::{msg}")

    if issues:
        print(
            f"docs-i18n-parity ({mode}): {len(issues)} issue(s) found across {len(pairs)} pair(s)."
        )
        return 1 if mode == "strict" else 0

    print(f"ok: docs-i18n-parity passed ({len(pairs)} pair(s) checked, 0 issues, mode={mode}).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
