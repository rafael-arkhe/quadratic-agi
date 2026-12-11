#!/usr/bin/env python3
"""Verificação automatizada de regressão linguística pt-BR em CLI, TUI e MCP."""

from __future__ import annotations

import re
import sys
from pathlib import Path

FORBIDDEN_PT_PT: tuple[tuple[str, str], ...] = (
    (r"\bficheiro(s)?\b", "arquivo(s)"),
    (r"\bdescodificad[oa](s)?\b", "decodificado(a/s)"),
    (r"\bdescodificar\b", "decodificar"),
    (r"\bsecç(ão|ões)\b", "seção/seções"),
    (r"\bfacto(s)?\b", "fato(s)"),
    (r"\becrã(s)?\b", "tela(s)"),
    (r"\bartefacto(s)?\b", "artefato(s)"),
    (r"\bescreve o prompt\b", "digite o prompt"),
    (r"\butilizador(es)?\b", "usuário(s)"),
    (r"\bpor omissão\b", "por padrão"),
    (r"\bincorrect[oa](s)?\b", "incorreto(a/s)"),
)

COMPILED_RULES: tuple[tuple[re.Pattern[str], str], ...] = tuple(
    (re.compile(pattern, re.IGNORECASE), replacement)
    for pattern, replacement in FORBIDDEN_PT_PT
)

STRING_LITERAL_RE = re.compile(r'"([^"\\]*(?:\\.[^"\\]*)*)"')

DEFAULT_TARGETS: tuple[str, ...] = (
    "scripts/generate_vectors.py",
    "arkhe/crates/arkhe-core/src/registry/mod.rs",
    "arkhe-agi-p2p/crates",
)


def is_comment_line(line: str) -> bool:
    stripped = line.lstrip()
    return stripped.startswith(("//", "#", "/*", "*"))


def scan_file(path: Path) -> list[str]:
    violations: list[str] = []
    text = path.read_text(encoding="utf-8")
    for lineno, line in enumerate(text.splitlines(), start=1):
        if is_comment_line(line):
            continue
        for match in STRING_LITERAL_RE.finditer(line):
            literal = match.group(1)
            for pattern, suggestion in COMPILED_RULES:
                found = pattern.search(literal)
                if found:
                    violations.append(
                        f"{path}:{lineno}: termo pt-PT proibido "
                        f"'{found.group(0)}' (use '{suggestion}')"
                    )
    return violations


def collect_files(targets: list[Path]) -> list[Path]:
    files: list[Path] = []
    for target in targets:
        if target.is_file():
            files.append(target)
        elif target.is_dir():
            for ext in ("*.rs", "*.ts", "*.py"):
                files.extend(sorted(target.rglob(ext)))
    return files


def main(argv: list[str] | None = None) -> int:
    repo_root = Path(__file__).resolve().parents[1]
    raw_targets = argv if argv is not None else sys.argv[1:]
    targets = (
        [Path(arg) for arg in raw_targets]
        if raw_targets
        else [repo_root / rel for rel in DEFAULT_TARGETS]
    )

    violations: list[str] = []
    for file_path in collect_files(targets):
        violations.extend(scan_file(file_path))

    if violations:
        print("ERRO: termos pt-PT proibidos encontrados em strings de saída:", file=sys.stderr)
        for item in violations:
            print(f"  - {item}", file=sys.stderr)
        return 1

    print("OK: nenhum termo pt-PT proibido encontrado nas superfícies CLI/TUI/MCP.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
