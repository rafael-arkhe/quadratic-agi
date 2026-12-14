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
import json
import os
import posixpath
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MANIFEST_REL = "docs/i18n-manifest.json"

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


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify pt-BR canonical <-> docs/en/ mirror parity."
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

    manifest_path = ROOT / args.manifest
    if not manifest_path.is_file():
        print(f"::error file={args.manifest}::missing i18n manifest {args.manifest}")
        return 1

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    mode = args.mode or manifest.get("mode", "warn")
    pairs = manifest.get("pairs", [])
    issues: list[tuple[str, int, str]] = []

    for pair in pairs:
        canonical = pair.get("canonical", "")
        mirror = pair.get("mirror", "")
        c_path = ROOT / canonical
        m_path = ROOT / mirror

        if not c_path.is_file():
            issues.append((args.manifest, 1, f"missing canonical file '{canonical}'"))
            continue
        if not m_path.is_file():
            issues.append((args.manifest, 1, f"missing mirror file '{mirror}'"))
            continue

        c_text = c_path.read_text(encoding="utf-8")
        m_text = m_path.read_text(encoding="utf-8")

        # 1. Bilingual navigation headers
        c_lineno, c_header = find_header_after_h1(c_text)
        if not c_header:
            issues.append((canonical, 1, "missing bilingual header below H1"))
        else:
            m = CANONICAL_HEADER_RE.match(c_header)
            if not m:
                issues.append(
                    (
                        canonical,
                        c_lineno or 1,
                        "header below H1 does not match 'Idioma: Português (canônico) | [English](...)'",
                    )
                )
            else:
                c_base = "" if c_path.parent == ROOT else c_path.parent.relative_to(ROOT).as_posix()
                resolved = normalize_relative(c_base, m.group(1))
                if resolved != mirror:
                    issues.append(
                        (
                            canonical,
                            c_lineno or 1,
                            f"bilingual header link '{m.group(1)}' resolves to '{resolved}', expected '{mirror}'",
                        )
                    )

        m_lineno, m_header = find_header_after_h1(m_text)
        if not m_header:
            issues.append((mirror, 1, "missing bilingual header below H1"))
        else:
            m = MIRROR_HEADER_RE.match(m_header)
            if not m:
                issues.append(
                    (
                        mirror,
                        m_lineno or 1,
                        "header below H1 does not match 'Language: [Português (canonical)](...) | English (reference mirror)'",
                    )
                )
            else:
                m_base = "" if m_path.parent == ROOT else m_path.parent.relative_to(ROOT).as_posix()
                resolved = normalize_relative(m_base, m.group(1))
                if resolved != canonical:
                    issues.append(
                        (
                            mirror,
                            m_lineno or 1,
                            f"bilingual header link '{m.group(1)}' resolves to '{resolved}', expected '{canonical}'",
                        )
                    )

        # 2. Relative links inside mirror
        issues.extend(check_relative_links(mirror, ROOT))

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
            changed = get_changed_files(ROOT, candidate)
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
