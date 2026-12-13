#!/usr/bin/env python3
"""Verificador de higiene linguística em português do Brasil (pt-BR).

Valida automaticamente três classes de regra em arquivos rastreados pelo Git:
  1. html-lang   : exige atributo `lang="pt-BR"` em documentos `.html`/`.htm`.
  2. pt-pt-file  : bloqueia arquivos nomeados para variante europeia (`pt-PT`/`pt_PT`).
     pt-pt-term  : bloqueia vocabulário exclusivo de `pt-PT` fora de blocos de código.
  3. doc-lang    : verifica idioma padrão (`pt-BR`) em `README.md` e `docs/**/*.md`.

Mantém contrato explícito de dívida em `.github/ptbr-hygiene-expected.txt`:
  - Novas regressões fora do baseline falham com código 1 e anotações GitHub Actions.
  - Entradas obsoletas no baseline (já corrigidas) também falham instruindo remoção.

Usa apenas a biblioteca padrão do Python 3.10+ (offline, sem dependências externas).

Uso (na raiz do repositório):
    python3 tools/scripts/check_ptbr_hygiene.py [--expected ARQ] [--update-baseline]
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_EXPECTED = ".github/ptbr-hygiene-expected.txt"
MAX_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB

# Diretórios gerados ou de terceiros ignorados na varredura.
EXCLUDED_DIR_PARTS = {
    ".git",
    ".next",
    "node_modules",
    "target",
    "vendor",
    "dist",
    "dist-app",
    "pkg-web",
    "storybook-static",
    "__pycache__",
}

# Arquivos que definem ou documentam propositalmente listas de termos pt-PT.
SELF_EXEMPT_SUFFIXES = (
    "docs/GLOSSARIO-PT-BR.md",
    "docs/i18n/ptbr-glossary.json",
    "i18n/glossary/ptbr-glossary.json",
    "tools/scripts/check_ptbr_hygiene.py",
    "scripts/check_i18n_catalogs.mjs",
    "scripts/check_ptbr_localization.mjs",
    "scripts/ci/check_ptbr_localization.mjs",
)

SELF_EXEMPT_BASENAMES = {
    "THIRD_PARTY_LICENSES.html",
}

HTML_EXTENSIONS = {".html", ".htm"}
TEXT_TERM_EXTENSIONS = {
    ".md",
    ".html",
    ".htm",
    ".ts",
    ".tsx",
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".vue",
    ".svelte",
}

# Equivalências pt-PT -> pt-BR (conforme docs/GLOSSARIO-PT-BR.md).
PT_PT_TERMS: dict[str, str] = {
    "acção": "ação",
    "acções": "ações",
    "actualização": "atualização",
    "actualizações": "atualizações",
    "actualizar": "atualizar",
    "artefacto": "artefato",
    "artefactos": "artefatos",
    "canónico": "canônico",
    "canónica": "canônica",
    "consola": "console",
    "consolas": "consoles",
    "controlo": "controle",
    "controlos": "controles",
    "descarregar": "baixar",
    "directório": "diretório",
    "directórios": "diretórios",
    "ecrã": "tela",
    "ecrãs": "telas",
    "ficheiro": "arquivo",
    "ficheiros": "arquivos",
    "inspecção": "inspeção",
    "inspecções": "inspeções",
    "monotónico": "monotônico",
    "monotónica": "monotônica",
    "paragem": "parada",
    "paragens": "paradas",
    "protecção": "proteção",
    "protecções": "proteções",
    "registo": "registro",
    "registos": "registros",
    "registado": "registrado",
    "registada": "registrada",
    "registados": "registrados",
    "registadas": "registradas",
    "reproducibilidade": "reprodutibilidade",
    "secção": "seção",
    "secções": "seções",
    "utilizador": "usuário",
    "utilizadores": "usuários",
    "a aguardar": "aguardando",
    "a auditar": "auditando",
    "a consultar": "consultando",
    "a verificar": "verificando",
}

# Pré-filtro ultrarrápido em C (substring search) antes da regex linha a linha.
PT_PT_FAST_STEMS = (
    "acç",
    "actualiz",
    "artefact",
    "canónic",
    "consola",
    "controlo",
    "descarregar",
    "directório",
    "ecrã",
    "ficheiro",
    "inspecç",
    "monotónic",
    "paragem",
    "paragens",
    "protecç",
    "registo",
    "registad",
    "reproducibilidade",
    "secç",
    "utilizador",
    "a aguardar",
    "a auditar",
    "a consultar",
    "a verificar",
)

_SORTED_PT_PT = sorted(PT_PT_TERMS.keys(), key=len, reverse=True)
_PT_PT_PATTERN = "|".join(re.escape(term) for term in _SORTED_PT_PT)
PT_PT_TERM_RE = re.compile(
    rf"(?<![A-Za-zÀ-ÖØ-öø-ÿ0-9_/-])({_PT_PT_PATTERN})(?![A-Za-zÀ-ÖØ-öø-ÿ0-9_/-])",
    re.IGNORECASE,
)

PT_PT_FILENAME_RE = re.compile(r"(?:^|[/_.-])pt[-_]pt(?:[/_.-]|$)", re.IGNORECASE)

FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})")
INLINE_CODE_RE = re.compile(r"`[^`\n]+`")
URL_RE = re.compile(r"https?://\S+", re.IGNORECASE)
MD_LINK_TARGET_RE = re.compile(r"(!?\[[^\]]*\])\([^)]+\)")

HTML_OPEN_TAG_RE = re.compile(r"<html\b[^>]*>", re.IGNORECASE | re.DOTALL)
HTML_LANG_ATTR_RE = re.compile(r"""\blang\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", re.IGNORECASE)
HTML_DOC_SIGNAL_RE = re.compile(r"<!doctype\s+html|<html\b|<head\b|<body\b", re.IGNORECASE)
HTML_IGNORED_BLOCK_RE = re.compile(
    r"<!--[\s\S]*?-->"
    r"|<script\b[^>]*>[\s\S]*?</script>"
    r"|<style\b[^>]*>[\s\S]*?</style>"
    r"|<pre\b[^>]*>[\s\S]*?</pre>"
    r"|<code\b[^>]*>[\s\S]*?</code>"
    r"|<svg\b[^>]*>[\s\S]*?</svg>",
    re.IGNORECASE,
)
HTML_TAG_RE = re.compile(r"<[^>]+>")

WORD_RE = re.compile(r"[A-Za-zÀ-ÖØ-öø-ÿ]+")
PT_DIACRITIC_RE = re.compile(r"[áàâãéêíóôõúçÁÀÂÃÉÊÍÓÔÕÚÇ]")

# Palavras funcionais de alta frequência para detecção de idioma sem dependências externas.
PT_STOPWORDS = {
    "ao",
    "aos",
    "apenas",
    "arquivo",
    "arquivos",
    "as",
    "ate",
    "até",
    "com",
    "como",
    "da",
    "das",
    "de",
    "deve",
    "devem",
    "do",
    "dos",
    "em",
    "entre",
    "esta",
    "este",
    "estes",
    "estas",
    "execução",
    "foi",
    "mais",
    "mas",
    "na",
    "nao",
    "não",
    "nas",
    "no",
    "nos",
    "ou",
    "para",
    "pela",
    "pelo",
    "pelos",
    "pelas",
    "pode",
    "podem",
    "por",
    "quando",
    "que",
    "se",
    "sem",
    "ser",
    "sistema",
    "sobre",
    "são",
    "também",
    "todos",
    "todas",
    "um",
    "uma",
    "uso",
    "verificação",
    "é",
}

EN_STOPWORDS = {
    "about",
    "all",
    "also",
    "and",
    "are",
    "as",
    "be",
    "been",
    "between",
    "build",
    "by",
    "can",
    "check",
    "code",
    "each",
    "every",
    "file",
    "files",
    "for",
    "from",
    "has",
    "have",
    "how",
    "if",
    "in",
    "into",
    "is",
    "it",
    "its",
    "may",
    "more",
    "must",
    "not",
    "of",
    "on",
    "only",
    "or",
    "other",
    "our",
    "out",
    "run",
    "should",
    "that",
    "the",
    "their",
    "them",
    "there",
    "these",
    "this",
    "those",
    "through",
    "to",
    "under",
    "use",
    "used",
    "using",
    "when",
    "where",
    "which",
    "will",
    "with",
    "without",
    "your",
}

# Termos técnicos preservados em inglês que não devem contar como prosa inglesa.
PRESERVED_TECHNICAL_WORDS = {
    "abi",
    "arkhe",
    "biome",
    "blake",
    "blossom",
    "branch",
    "cargo",
    "cbor",
    "ci",
    "cli",
    "clippy",
    "commit",
    "container",
    "cosign",
    "crate",
    "crates",
    "crl",
    "did",
    "diffoscope",
    "docker",
    "ecdsa",
    "ed",
    "fail",
    "ffi",
    "fips",
    "fulcio",
    "gguf",
    "git",
    "github",
    "hashtree",
    "hsm",
    "html",
    "http",
    "https",
    "iso",
    "json",
    "jwt",
    "kms",
    "lean",
    "lint",
    "lockfile",
    "main",
    "markdown",
    "mcp",
    "merge",
    "mmr",
    "nist",
    "nix",
    "node",
    "nostr",
    "ocsp",
    "oidc",
    "pcr",
    "pix",
    "pkce",
    "pr",
    "pull",
    "push",
    "python",
    "radicle",
    "readme",
    "rekor",
    "request",
    "rfc",
    "root",
    "ruff",
    "runtime",
    "rust",
    "rustfmt",
    "sandbox",
    "schnorr",
    "secp",
    "sev",
    "sgx",
    "sha",
    "slsa",
    "snp",
    "spi",
    "stark",
    "tauri",
    "tdx",
    "tee",
    "tls",
    "tlsnotary",
    "tpm",
    "trust",
    "wasm",
    "webassembly",
    "workflow",
    "workflows",
    "workspace",
    "wormgraph",
    "yaml",
    "zk",
}


@dataclass(frozen=True)
class Violation:
    rule: str
    path: str
    line: int
    message: str

    @property
    def key(self) -> str:
        return f"{self.rule}:{self.path}"


def list_repo_files(root: Path) -> list[str]:
    """Return sorted repository-relative paths of tracked and non-ignored candidate files."""
    out = subprocess.run(
        ["git", "-C", str(root), "ls-files", "--cached", "--others", "--exclude-standard"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    files: list[str] = []
    for raw in out.splitlines():
        rel = raw.strip()
        if not rel:
            continue
        parts = rel.split("/")
        if any(part in EXCLUDED_DIR_PARTS for part in parts[:-1]):
            continue
        name = parts[-1]
        if name in SELF_EXEMPT_BASENAMES:
            continue
        lower_name = name.lower()
        if lower_name.endswith((".min.js", ".min.mjs", ".min.cjs")):
            continue
        suffix = Path(name).suffix.lower()
        if suffix not in TEXT_TERM_EXTENSIONS and not PT_PT_FILENAME_RE.search(rel):
            continue
        full = root / rel
        try:
            st = full.stat()
        except OSError:
            continue
        if not full.is_file() or st.st_size > MAX_FILE_BYTES:
            continue
        files.append(rel)
    return sorted(set(files))


def is_self_exempt(rel: str) -> bool:
    return any(rel == suffix or rel.endswith("/" + suffix) for suffix in SELF_EXEMPT_SUFFIXES)


def iter_non_fenced_lines(text: str) -> list[tuple[int, str]]:
    """Return (1-based line_number, line_text) pairs outside fenced code blocks."""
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


def strip_html_non_prose_preserving_lines(text: str) -> str:
    """Replace comments, scripts, styles, pre/code/svg blocks with spaces preserving newlines."""

    def _keep_newlines(match: re.Match[str]) -> str:
        return "\n" * match.group(0).count("\n")

    cleaned = HTML_IGNORED_BLOCK_RE.sub(_keep_newlines, text)
    return HTML_TAG_RE.sub(_keep_newlines, cleaned)


def strip_markdown_inline_code(line: str) -> str:
    line = INLINE_CODE_RE.sub(" ", line)
    line = URL_RE.sub(" ", line)
    line = MD_LINK_TARGET_RE.sub(r"\1", line)
    return line


def check_html_lang(rel: str, text: str) -> list[Violation]:
    """Validate <html lang='pt-BR'> in HTML documents."""
    tag_match = HTML_OPEN_TAG_RE.search(text)
    if not tag_match:
        # Ignora fragmentos HTML que não são documentos completos.
        if not HTML_DOC_SIGNAL_RE.search(text):
            return []
        return [
            Violation(
                rule="html-lang",
                path=rel,
                line=1,
                message='Documento HTML sem elemento <html lang="pt-BR">.',
            )
        ]

    lineno = text.count("\n", 0, tag_match.start()) + 1
    lang_match = HTML_LANG_ATTR_RE.search(tag_match.group(0))
    if not lang_match:
        return [
            Violation(
                rule="html-lang",
                path=rel,
                line=lineno,
                message='Elemento <html> sem atributo lang="pt-BR".',
            )
        ]

    lang_val = next((g for g in lang_match.groups() if g is not None), "")
    is_template_placeholder = lang_val.startswith("{{") and lang_val.endswith("}}")
    if lang_val != "pt-BR" and not is_template_placeholder:
        return [
            Violation(
                rule="html-lang",
                path=rel,
                line=lineno,
                message=f'Atributo lang="{lang_val}" inválido; utilize lang="pt-BR".',
            )
        ]
    return []


def check_pt_pt_terms(rel: str, suffix: str, text: str) -> list[Violation]:
    """Detect forbidden European Portuguese (pt-PT) terms outside code blocks."""
    lower_text = text.lower()
    if not any(stem in lower_text for stem in PT_PT_FAST_STEMS):
        return []
    violations: list[Violation] = []
    if suffix == ".md":
        lines = iter_non_fenced_lines(text)
        for lineno, line in lines:
            prose = strip_markdown_inline_code(line)
            for match in PT_PT_TERM_RE.finditer(prose):
                found = match.group(1)
                replacement = PT_PT_TERMS[found.lower()]
                violations.append(
                    Violation(
                        rule="pt-pt-term",
                        path=rel,
                        line=lineno,
                        message=(
                            f'Termo pt-PT "{found}" encontrado; '
                            f'utilize "{replacement}" em pt-BR (veja docs/GLOSSARIO-PT-BR.md).'
                        ),
                    )
                )
    elif suffix in HTML_EXTENSIONS:
        prose_text = strip_html_non_prose_preserving_lines(text)
        for lineno, line in enumerate(prose_text.splitlines(), start=1):
            for match in PT_PT_TERM_RE.finditer(line):
                found = match.group(1)
                replacement = PT_PT_TERMS[found.lower()]
                violations.append(
                    Violation(
                        rule="pt-pt-term",
                        path=rel,
                        line=lineno,
                        message=(
                            f'Termo pt-PT "{found}" encontrado; '
                            f'utilize "{replacement}" em pt-BR (veja docs/GLOSSARIO-PT-BR.md).'
                        ),
                    )
                )
    else:
        # Arquivos JS/TS/Vue/Svelte: verifica strings e comentários legíveis fora de URLs.
        for lineno, line in enumerate(text.splitlines(), start=1):
            cleaned = URL_RE.sub(" ", line)
            for match in PT_PT_TERM_RE.finditer(cleaned):
                found = match.group(1)
                replacement = PT_PT_TERMS[found.lower()]
                violations.append(
                    Violation(
                        rule="pt-pt-term",
                        path=rel,
                        line=lineno,
                        message=(
                            f'Termo pt-PT "{found}" encontrado; '
                            f'utilize "{replacement}" em pt-BR (veja docs/GLOSSARIO-PT-BR.md).'
                        ),
                    )
                )
    return violations


def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    cleaned = pattern.strip().replace("\\", "/").lstrip("./").rstrip("/")
    i = 0
    n = len(cleaned)
    out: list[str] = ["^"]
    while i < n:
        if cleaned[i : i + 4] == "/**/":
            out.append("(?:/|/.+/)")
            i += 4
        elif cleaned[i : i + 2] == "**":
            out.append(".*")
            i += 2
        elif cleaned[i] == "*":
            out.append("[^/]*")
            i += 1
        elif cleaned[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(cleaned[i]))
            i += 1
    out.append("$")
    return re.compile("".join(out))


def _load_docs_ignore_globs(root: Path) -> tuple[re.Pattern[str], ...]:
    cfg_path = root / ".github" / "ptbr-guard.json"
    if not cfg_path.is_file():
        return ()
    try:
        import json

        data = json.loads(cfg_path.read_text(encoding="utf-8"))
        globs = data.get("docsLanguageIgnoreGlobs") or []
        return tuple(_glob_to_regex(g) for g in globs if isinstance(g, str) and g.strip())
    except (OSError, ValueError):
        return ()


DEFAULT_EXCLUDED_DOC_NAMES = {
    "CHANGELOG.md",
    "CODE_OF_CONDUCT.md",
    "LICENSE.md",
    "SECURITY.md",
}


def check_doc_lang(rel: str, text: str) -> list[Violation]:
    """Detect root *.md, **/README.md, docs/**/*.md or spec/**/*.md written predominantly in English."""
    words: list[str] = []
    pt_hits = 0
    en_hits = 0
    diacritic_words = 0

    for _, line in iter_non_fenced_lines(text):
        prose = strip_markdown_inline_code(line)
        for raw_word in WORD_RE.findall(prose):
            lower = raw_word.lower()
            if len(lower) <= 1 or lower in PRESERVED_TECHNICAL_WORDS:
                continue
            words.append(lower)
            if PT_DIACRITIC_RE.search(raw_word):
                diacritic_words += 1
            if lower in PT_STOPWORDS:
                pt_hits += 1
            if lower in EN_STOPWORDS:
                en_hits += 1

    if len(words) < 20:
        return []

    pt_score = pt_hits + diacritic_words
    # Sinaliza apenas quando há clara predominância de inglês sobre português.
    if en_hits >= 8 and en_hits > pt_score * 2 and (en_hits / len(words)) >= 0.08:
        return [
            Violation(
                rule="doc-lang",
                path=rel,
                line=1,
                message=(
                    f"Documento aparenta estar em inglês em vez de pt-BR "
                    f"(sinais EN={en_hits}, PT={pt_score}, palavras={len(words)}; "
                    f"consulte docs/GLOSSARIO-PT-BR.md)."
                ),
            )
        ]
    return []


def collect_violations(root: Path, files: list[str]) -> list[Violation]:
    violations: list[Violation] = []
    docs_ignore_globs = _load_docs_ignore_globs(root)

    for rel in files:
        if is_self_exempt(rel):
            continue

        if PT_PT_FILENAME_RE.search(rel):
            violations.append(
                Violation(
                    rule="pt-pt-file",
                    path=rel,
                    line=1,
                    message=(
                        f'Arquivo de variante pt-PT "{rel}" detectado; '
                        "padronize o catálogo para pt-BR (veja docs/GLOSSARIO-PT-BR.md)."
                    ),
                )
            )

        suffix = Path(rel).suffix.lower()
        name = Path(rel).name
        is_html = suffix in HTML_EXTENSIONS
        is_term_target = suffix in TEXT_TERM_EXTENSIONS
        is_doc_target = (
            suffix == ".md"
            and name not in DEFAULT_EXCLUDED_DOC_NAMES
            and not rel.startswith("docs/en/")
            and not (rel.startswith("docs/ebook/") and rel.endswith(".en.md"))
            and not any(rx.match(rel) is not None for rx in docs_ignore_globs)
            and (
                rel.count("/") == 0
                or rel.startswith("docs/")
                or rel.startswith("spec/")
                or name == "README.md"
            )
        )

        if not (is_html or is_term_target or is_doc_target):
            continue

        try:
            text = (root / rel).read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        if is_html:
            violations.extend(check_html_lang(rel, text))

        if is_term_target:
            violations.extend(check_pt_pt_terms(rel, suffix, text))

        if is_doc_target:
            violations.extend(check_doc_lang(rel, text))

    return violations


def load_expected(path: Path) -> dict[str, int]:
    """Load baseline entries mapping '<rule>:<path>' -> 1-based line number."""
    if not path.is_file():
        return {}
    entries: dict[str, int] = {}
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        entries[line] = lineno
    return entries


def write_baseline(path: Path, keys: set[str]) -> None:
    header = [
        "# Baseline de dívida linguística pt-BR (contrato explícito).",
        "# Formato: <regra>:<caminho-relativo>",
        "# Regras: html-lang | pt-pt-file | pt-pt-term | doc-lang",
        "#",
        "# Não adicione novas entradas sem justificativa. Ao corrigir um arquivo listado,",
        "# remova a linha correspondente deste baseline para manter o CI verde.",
        "",
    ]
    body = sorted(keys)
    path.parent.mkdir(parents=True, exist_ok=True)
    content = "\n".join(header + body) + "\n"
    path.write_text(content, encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verifica conformidade linguística em pt-BR contra o baseline do repositório."
    )
    parser.add_argument(
        "--expected",
        default=DEFAULT_EXPECTED,
        help=f"Caminho relativo do arquivo de baseline (padrão: {DEFAULT_EXPECTED}).",
    )
    parser.add_argument(
        "--update-baseline",
        action="store_true",
        help="Atualiza o arquivo de baseline com as ocorrências atuais e retorna 0.",
    )
    parsed = parser.parse_args()

    files = list_repo_files(ROOT)
    violations = collect_violations(ROOT, files)
    current_keys = {v.key for v in violations}
    expected_path = ROOT / parsed.expected

    if parsed.update_baseline:
        write_baseline(expected_path, current_keys)
        print(
            f"ok: baseline atualizado em {parsed.expected} "
            f"({len(current_keys)} entrada(s), {len(files)} arquivo(s) inspecionados)."
        )
        return 0

    expected_map = load_expected(expected_path)
    expected_keys = set(expected_map.keys())

    unexpected_keys = current_keys - expected_keys
    obsolete_keys = expected_keys - current_keys

    if not unexpected_keys and not obsolete_keys:
        if current_keys:
            print(
                f"ok: ptbr-hygiene aprovado ({len(files)} arquivo(s) inspecionados; "
                f"dívida conhecida de {len(current_keys)} entrada(s) conforme {parsed.expected})."
            )
        else:
            print(
                f"ok: ptbr-hygiene aprovado ({len(files)} arquivo(s) inspecionados; "
                "0 violações e baseline zerado)."
            )
        return 0

    if unexpected_keys:
        print("ptbr-hygiene REGRESSÃO: novas violações pt-BR fora do baseline:")
        for v in violations:
            if v.key in unexpected_keys:
                print(f"::error file={v.path},line={v.line}::[{v.rule}] {v.message}")

    if obsolete_keys:
        print(
            "ptbr-hygiene BASELINE OBSOLETO: os arquivos abaixo já foram corrigidos "
            f"e devem ser removidos de {parsed.expected}:"
        )
        for key in sorted(obsolete_keys):
            lineno = expected_map[key]
            print(
                f"::error file={parsed.expected},line={lineno}::"
                f"Entrada obsoleta no baseline '{key}' — remova esta linha de {parsed.expected}."
            )

    print(
        f"ptbr-hygiene FALHOU: {len(unexpected_keys)} regressão(ões) nova(s), "
        f"{len(obsolete_keys)} entrada(s) obsoleta(s) no baseline."
    )
    return 1


if __name__ == "__main__":
    sys.exit(main())
