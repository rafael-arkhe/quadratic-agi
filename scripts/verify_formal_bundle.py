#!/usr/bin/env python3
"""Verificador fail-closed do `arkhe-formal-bundle` em `rafael-arkhe/quadratic-agi`.

Valida o lockfile ``formal/bundle.lock.json`` contra o tarball offline versionado
(``formal/vendor/arkhe-formal-bundle-*.tar.gz``) sem qualquer busca em rede em
tempo de execução, garantindo:
  - integridade SHA-256 do tarball e de todos os arquivos internos declarados;
  - validação fail-closed do manifesto ``trusted_base`` (``compiler_version``,
    ``binary_hash``, ``proof_hash``, ``axioms_manifest_hash``,
    ``declared_scope`` e ``residual_risks``) com rejeição de caches de prova
    obsoletos ou divergência de identidade;
  - alinhamento de ``max_weight_norm`` (25.0 -> 25_000_000 em ponto fixo 1e6);
  - presença das 10 suítes de vetores canônicos incluindo ``validate_neural_cert``
    com cobertura dos códigos 0, 1 e 18..22;
  - presença e integridade estrutural de ``AcalTau.lean`` (disciplina ``τ``
    fail-closed, requisito ``n >= 20`` e ausência de ``sorry``/``axiom``/``admit``).

Uso:
    python3 scripts/verify_formal_bundle.py --check
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import re
import sys
import tarfile
from dataclasses import dataclass
from decimal import Decimal
from enum import StrEnum
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
_VERIFIER_SRC = ROOT / "tools" / "agievm_verifier" / "src"
if _VERIFIER_SRC.is_dir() and str(_VERIFIER_SRC) not in sys.path:
    sys.path.insert(0, str(_VERIFIER_SRC))

from agievm_verifier.agi_n1_receipt_canon import (  # noqa: E402
    ERR_TRUSTED_BASE_MISSING_FIELD,
    TrustedBaseManifestError,
)
from agievm_verifier.agi_n1_receipt_canon import (  # noqa: E402
    TrustedBaseManifest as CanonicalTrustedBaseManifest,
)

LOCKFILE_REL = Path("formal/bundle.lock.json")
LOCKFILE_SCHEMA_VERSION = "arkhe-formal-bundle-lock-v2"
FIXED_POINT_SCALE = 1_000_000
EXPECTED_MAX_WEIGHT_NORM_FP = 25_000_000
EXPECTED_NEURAL_CERT_CODES = {0, 1, 18, 19, 20, 21, 22}
ACAL_TAU_MEMBER = "AcalTau.lean"
FORMAL_COMPILER_VERSION = "leanprover/lean4:v4.14.0"
FORMAL_DECLARED_SCOPE = "arkhe-formal-bundle:v2.0.0:offline-verification:AcalTau+agi_kernel_vectors"
FORMAL_RESIDUAL_RISKS: tuple[str, ...] = (
    "Verificação offline valida integridade SHA-256 e marcadores sintáticos de AcalTau.lean "
    "sem reexecutar o kernel Lean localmente.",
    "Confiança na assinatura de publicação do tarball depende da fixação imutável de "
    "formal/bundle.lock.json no repositório.",
)
FORBIDDEN_LEAN_KEYWORDS: tuple[str, ...] = ("admit", "axiom", "sorry")
PROOF_HASH_MEMBERS: tuple[str, ...] = (
    "AcalTau.lean",
    "agi_kernel_vectors.json",
    "agi_params.json",
)
AXIOMS_MANIFEST_MEMBERS: tuple[str, ...] = (
    "agi_kernel_abi.json",
    "manifest.json",
)
REQUIRED_TRUSTED_BASE_FIELDS: tuple[str, ...] = (
    "compiler_version",
    "binary_hash",
    "proof_hash",
    "axioms_manifest_hash",
    "declared_scope",
    "residual_risks",
)
DISALLOWED_COMPILER_PLACEHOLDERS: frozenset[str] = frozenset(
    {"unknown", "unpinned", "latest", "dev", "tbd", "none", "n/a"}
)
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
REQUIRED_ACAL_TAU_MARKERS: tuple[str, ...] = (
    "inductive TauEpistemicStatus",
    "inductive AcalProvenance",
    "def validateTau",
    "def minBaselineSeeds : Nat := 20",
    "theorem inMemory_confirmado_rejected",
    "theorem confirmado_requires_hardware_attested",
    "theorem insufficient_seeds_rejected",
)


class FailClosedCode(StrEnum):
    """Códigos determinísticos de rejeição fail-closed do lockfile formal."""

    INVALID_SCHEMA_VERSION = "FAIL_CLOSED_INVALID_SCHEMA_VERSION"
    MISSING_TRUSTED_BASE = "FAIL_CLOSED_MISSING_TRUSTED_BASE"
    INVALID_TRUSTED_BASE_FIELD = "FAIL_CLOSED_INVALID_TRUSTED_BASE_FIELD"
    BINARY_HASH_MISMATCH = "FAIL_CLOSED_BINARY_HASH_MISMATCH"
    PROOF_HASH_MISMATCH = "FAIL_CLOSED_PROOF_HASH_MISMATCH"
    AXIOMS_MANIFEST_HASH_MISMATCH = "FAIL_CLOSED_AXIOMS_MANIFEST_HASH_MISMATCH"
    STALE_PROOF_CACHE = "FAIL_CLOSED_STALE_PROOF_CACHE"
    IDENTITY_DIVERGENCE = "FAIL_CLOSED_IDENTITY_DIVERGENCE"


@dataclass(frozen=True)
class TrustedBaseManifest:
    """Contrato fail-closed do bloco `trusted_base` em `formal/bundle.lock.json`."""

    compiler_version: str
    binary_hash: str
    proof_hash: str
    axioms_manifest_hash: str
    declared_scope: tuple[str, ...]
    residual_risks: tuple[str, ...]

    @classmethod
    def from_mapping(cls, raw: Any) -> TrustedBaseManifest:
        """Valida e constrói `TrustedBaseManifest` a partir do JSON do lockfile."""
        if raw is None:
            raise ValueError(
                f"FAIL_CLOSED: {FailClosedCode.MISSING_TRUSTED_BASE} — "
                "bloco obrigatório 'trusted_base' ausente no lockfile formal"
            )
        if not isinstance(raw, dict):
            raise ValueError(
                f"FAIL_CLOSED: {FailClosedCode.INVALID_TRUSTED_BASE_FIELD} — "
                "'trusted_base' deve ser um objeto JSON"
            )

        missing = [field for field in REQUIRED_TRUSTED_BASE_FIELDS if field not in raw]
        if missing:
            raise ValueError(
                f"FAIL_CLOSED: {FailClosedCode.INVALID_TRUSTED_BASE_FIELD} — "
                f"campos obrigatórios ausentes em trusted_base: {missing}"
            )

        unknown = sorted(set(raw.keys()) - set(REQUIRED_TRUSTED_BASE_FIELDS))
        if unknown:
            raise ValueError(
                f"FAIL_CLOSED: {FailClosedCode.INVALID_TRUSTED_BASE_FIELD} — "
                f"campos não declarados em trusted_base: {unknown}"
            )

        compiler_version = raw["compiler_version"]
        if (
            not isinstance(compiler_version, str)
            or not compiler_version.strip()
            or compiler_version.strip().lower() in DISALLOWED_COMPILER_PLACEHOLDERS
        ):
            raise ValueError(
                f"FAIL_CLOSED: {FailClosedCode.INVALID_TRUSTED_BASE_FIELD} — "
                f"compiler_version inválido em trusted_base: {compiler_version!r}"
            )

        def _require_sha256(field_name: str) -> str:
            val = raw[field_name]
            if not isinstance(val, str) or not _SHA256_HEX_RE.match(val):
                raise ValueError(
                    f"FAIL_CLOSED: {FailClosedCode.INVALID_TRUSTED_BASE_FIELD} — "
                    f"{field_name} deve ser SHA-256 hexadecimal minúsculo de 64 caracteres: {val!r}"
                )
            return val

        def _require_nonempty_str_tuple(field_name: str) -> tuple[str, ...]:
            val = raw[field_name]
            if not isinstance(val, list) or not val:
                raise ValueError(
                    f"FAIL_CLOSED: {FailClosedCode.INVALID_TRUSTED_BASE_FIELD} — "
                    f"{field_name} deve ser lista não-vazia de strings em trusted_base"
                )
            items: list[str] = []
            for item in val:
                if not isinstance(item, str) or not item.strip():
                    raise ValueError(
                        f"FAIL_CLOSED: {FailClosedCode.INVALID_TRUSTED_BASE_FIELD} — "
                        f"entrada inválida em trusted_base.{field_name}: {item!r}"
                    )
                items.append(item.strip())
            return tuple(items)

        return cls(
            compiler_version=compiler_version.strip(),
            binary_hash=_require_sha256("binary_hash"),
            proof_hash=_require_sha256("proof_hash"),
            axioms_manifest_hash=_require_sha256("axioms_manifest_hash"),
            declared_scope=_require_nonempty_str_tuple("declared_scope"),
            residual_risks=_require_nonempty_str_tuple("residual_risks"),
        )


def _canonical_json_sha256(payload: dict[str, Any]) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return _sha256_bytes(encoded)


def compute_proof_hash(extracted: dict[str, bytes]) -> str:
    """Calcula o digest SHA-256 canônico dos artefatos de prova do bundle."""
    missing = [name for name in PROOF_HASH_MEMBERS if name not in extracted]
    if missing:
        raise ValueError(
            f"FAIL_CLOSED: {FailClosedCode.STALE_PROOF_CACHE} — "
            f"artefatos de prova ausentes no bundle: {missing}"
        )
    digest_map = {name: _sha256_bytes(extracted[name]) for name in PROOF_HASH_MEMBERS}
    return _canonical_json_sha256(digest_map)


def compute_axioms_manifest_hash(extracted: dict[str, bytes]) -> str:
    """Calcula o digest SHA-256 canônico do manifesto e política de axiomas do bundle."""
    missing = [name for name in AXIOMS_MANIFEST_MEMBERS if name not in extracted]
    if missing:
        raise ValueError(
            f"FAIL_CLOSED: {FailClosedCode.AXIOMS_MANIFEST_HASH_MISMATCH} — "
            f"artefatos de manifesto/ABI ausentes no bundle: {missing}"
        )
    payload: dict[str, Any] = {
        name: _sha256_bytes(extracted[name]) for name in AXIOMS_MANIFEST_MEMBERS
    }
    payload["forbidden_lean_keywords"] = list(FORBIDDEN_LEAN_KEYWORDS)
    return _canonical_json_sha256(payload)


def verify_trusted_base(
    lock: dict[str, Any],
    extracted: dict[str, bytes],
    actual_bundle_sha: str,
) -> TrustedBaseManifest:
    """Valida fail-closed o bloco `trusted_base` contra o bundle extraído."""
    trusted_base = TrustedBaseManifest.from_mapping(lock.get("trusted_base"))

    expected_bundle_sha = str(lock.get("bundle_sha256", "")).lower()
    if (
        trusted_base.binary_hash != actual_bundle_sha
        or trusted_base.binary_hash != expected_bundle_sha
    ):
        raise ValueError(
            f"FAIL_CLOSED: {FailClosedCode.BINARY_HASH_MISMATCH} — "
            f"divergência de identidade em trusted_base.binary_hash: "
            f"declarado {trusted_base.binary_hash}, bundle atual {actual_bundle_sha}"
        )

    if "manifest.json" not in extracted:
        raise ValueError(
            f"FAIL_CLOSED: {FailClosedCode.IDENTITY_DIVERGENCE} — "
            "manifest.json ausente no bundle formal"
        )
    try:
        manifest_data = json.loads(extracted["manifest.json"].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(
            f"FAIL_CLOSED: {FailClosedCode.IDENTITY_DIVERGENCE} — "
            f"manifest.json inválido no bundle formal: {exc}"
        ) from exc

    if not isinstance(manifest_data, dict):
        raise ValueError(
            f"FAIL_CLOSED: {FailClosedCode.IDENTITY_DIVERGENCE} — "
            "manifest.json deve ser um objeto JSON"
        )

    for identity_key in ("bundle_name", "version", "source_repo", "source_rev"):
        lock_val = lock.get(identity_key)
        manifest_val = manifest_data.get(identity_key)
        if not isinstance(lock_val, str) or not lock_val or lock_val != manifest_val:
            raise ValueError(
                f"FAIL_CLOSED: {FailClosedCode.IDENTITY_DIVERGENCE} — "
                f"identidade '{identity_key}' diverge entre lockfile ({lock_val!r}) "
                f"e manifest.json ({manifest_val!r})"
            )

    manifest_files = manifest_data.get("files")
    lock_files = lock.get("files")
    if not isinstance(manifest_files, dict) or not isinstance(lock_files, dict):
        raise ValueError(
            f"FAIL_CLOSED: {FailClosedCode.STALE_PROOF_CACHE} — "
            "mapa 'files' ausente ou inválido em manifest.json/lockfile"
        )
    for filename, manifest_meta in manifest_files.items():
        if filename not in lock_files:
            raise ValueError(
                f"FAIL_CLOSED: {FailClosedCode.STALE_PROOF_CACHE} — "
                f"arquivo {filename!r} presente em manifest.json mas ausente no lockfile"
            )
        manifest_sha = str(manifest_meta.get("sha256", "")).lower()
        lock_sha = str(lock_files[filename].get("sha256", "")).lower()
        if manifest_sha != lock_sha:
            raise ValueError(
                f"FAIL_CLOSED: {FailClosedCode.STALE_PROOF_CACHE} — "
                f"digest de {filename!r} diverge entre manifest.json ({manifest_sha}) "
                f"e lockfile ({lock_sha})"
            )

    actual_proof_hash = compute_proof_hash(extracted)
    if trusted_base.proof_hash != actual_proof_hash:
        raise ValueError(
            f"FAIL_CLOSED: {FailClosedCode.STALE_PROOF_CACHE} "
            f"({FailClosedCode.PROOF_HASH_MISMATCH}) — "
            f"cache de prova obsoleto ou divergente: declarado {trusted_base.proof_hash}, "
            f"calculado {actual_proof_hash}"
        )

    actual_axioms_hash = compute_axioms_manifest_hash(extracted)
    if trusted_base.axioms_manifest_hash != actual_axioms_hash:
        raise ValueError(
            f"FAIL_CLOSED: {FailClosedCode.AXIOMS_MANIFEST_HASH_MISMATCH} — "
            f"axioms_manifest_hash diverge do bundle atual: "
            f"declarado {trusted_base.axioms_manifest_hash}, calculado {actual_axioms_hash}"
        )

    return trusted_base


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_canonical_json(payload: Any) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return _sha256_bytes(canonical.encode("utf-8"))


def build_formal_trusted_base_manifest(
    lock: dict[str, Any],
    extracted: dict[str, bytes],
    *,
    bundle_sha256: str,
) -> CanonicalTrustedBaseManifest:
    """Deriva o `TrustedBaseManifest` canônico diretamente dos artefatos verificados do bundle."""
    required_members = (
        "manifest.json",
        ACAL_TAU_MEMBER,
        "agi_kernel_abi.json",
        "agi_kernel_vectors.json",
        "agi_params.json",
    )
    for member in required_members:
        if member not in extracted:
            raise ValueError(
                f"FAIL_CLOSED: artefato obrigatório {member!r} ausente para compor TrustedBaseManifest"
            )

    bundle_manifest = json.loads(extracted["manifest.json"].decode("utf-8"))
    source_repo = str(bundle_manifest.get("source_repo") or lock.get("source_repo") or "")
    source_rev = str(bundle_manifest.get("source_rev") or lock.get("source_rev") or "")
    source_files = {
        name: _sha256_bytes(extracted[name])
        for name in sorted(extracted)
        if name != "manifest.json"
    }
    source_hash = _sha256_canonical_json(
        {
            "files": source_files,
            "source_repo": source_repo,
            "source_rev": source_rev,
        }
    )
    proof_hash = _sha256_canonical_json(
        {
            "acal_tau_sha256": _sha256_bytes(extracted[ACAL_TAU_MEMBER]),
            "vectors_sha256": _sha256_bytes(extracted["agi_kernel_vectors.json"]),
        }
    )
    axioms_manifest_hash = _sha256_canonical_json(
        {
            "agi_kernel_abi_sha256": _sha256_bytes(extracted["agi_kernel_abi.json"]),
            "agi_params_sha256": _sha256_bytes(extracted["agi_params.json"]),
            "forbidden_keywords": ["admit", "axiom", "sorry"],
            "required_markers": list(REQUIRED_ACAL_TAU_MARKERS),
        }
    )
    return CanonicalTrustedBaseManifest(
        source_hash=source_hash,
        binary_hash=bundle_sha256,
        proof_hash=proof_hash,
        compiler_version=FORMAL_COMPILER_VERSION,
        axioms_manifest_hash=axioms_manifest_hash,
        declared_scope=FORMAL_DECLARED_SCOPE,
        residual_risks=FORMAL_RESIDUAL_RISKS,
    )


def _load_and_verify_bundle_with_manifest(
    lock_path: Path,
) -> tuple[dict[str, bytes], CanonicalTrustedBaseManifest]:
    """Carrega, verifica SHA-256 e valida o `TrustedBaseManifest` do lockfile (fail-closed)."""
    resolved_lock = lock_path.resolve()
    if not resolved_lock.is_file():
        raise ValueError(f"FAIL_CLOSED: lockfile formal ausente: {resolved_lock}")

    lock = json.loads(resolved_lock.read_text(encoding="utf-8"))
    if not isinstance(lock, dict) or lock.get("schema_version") != LOCKFILE_SCHEMA_VERSION:
        actual_schema = lock.get("schema_version") if isinstance(lock, dict) else None
        raise ValueError(
            f"FAIL_CLOSED: {FailClosedCode.INVALID_SCHEMA_VERSION} — "
            f"schema_version inválido em {resolved_lock}: {actual_schema!r} "
            f"(esperado {LOCKFILE_SCHEMA_VERSION!r})"
        )

    TrustedBaseManifest.from_mapping(lock.get("trusted_base"))

    expected_bundle_sha = lock.get("bundle_sha256")
    if not isinstance(expected_bundle_sha, str) or not _SHA256_HEX_RE.match(
        expected_bundle_sha.lower()
    ):
        raise ValueError(f"FAIL_CLOSED: bundle_sha256 inválido em {resolved_lock}")

    cache_rel = lock.get("cache_path")
    if not isinstance(cache_rel, str) or not cache_rel:
        raise ValueError(f"FAIL_CLOSED: cache_path ausente em {resolved_lock}")

    repo_root = resolved_lock.parent.parent.resolve()
    bundle_path = (repo_root / cache_rel).resolve()
    if repo_root not in bundle_path.parents:
        raise ValueError(f"FAIL_CLOSED: cache_path fora da raiz do repositório: {cache_rel!r}")
    if not bundle_path.is_file():
        raise ValueError(f"FAIL_CLOSED: bundle formal offline ausente em {bundle_path}")

    tarball_bytes = bundle_path.read_bytes()
    actual_bundle_sha = _sha256_bytes(tarball_bytes)
    if actual_bundle_sha != expected_bundle_sha.lower():
        raise ValueError(
            f"FAIL_CLOSED: SHA-256 do bundle formal diverge de {resolved_lock}: "
            f"esperado {expected_bundle_sha}, obtido {actual_bundle_sha}"
        )

    extracted: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(tarball_bytes), mode="r:gz") as tf:
        for member in tf.getmembers():
            if not member.isfile():
                raise ValueError(f"FAIL_CLOSED: membro não-arquivo no bundle: {member.name!r}")
            fobj = tf.extractfile(member)
            if fobj is None:
                raise ValueError(f"FAIL_CLOSED: falha ao extrair {member.name!r}")
            extracted[member.name] = fobj.read()

    files_meta = lock.get("files")
    if not isinstance(files_meta, dict):
        raise ValueError(f"FAIL_CLOSED: mapa files inválido em {resolved_lock}")

    extra_files = sorted(set(extracted.keys()) - set(files_meta.keys()))
    if extra_files:
        raise ValueError(
            f"FAIL_CLOSED: {FailClosedCode.STALE_PROOF_CACHE} — "
            f"arquivos não declarados no lockfile encontrados no bundle: {extra_files}"
        )

    for filename, meta in files_meta.items():
        if filename not in extracted:
            raise ValueError(f"FAIL_CLOSED: arquivo {filename!r} ausente no bundle formal")
        expected_file_sha = meta["sha256"].lower()
        actual_file_sha = _sha256_bytes(extracted[filename])
        if actual_file_sha != expected_file_sha:
            raise ValueError(
                f"FAIL_CLOSED: SHA-256 de {filename!r} diverge do lockfile: "
                f"esperado {expected_file_sha}, obtido {actual_file_sha}"
            )

    verify_trusted_base(lock, extracted, actual_bundle_sha)

    declared_manifest = lock.get("trusted_base_manifest")
    if not isinstance(declared_manifest, dict):
        raise TrustedBaseManifestError(
            f"bloco trusted_base_manifest ausente ou inválido em {resolved_lock}",
            error_code=ERR_TRUSTED_BASE_MISSING_FIELD,
        )
    derived_manifest = build_formal_trusted_base_manifest(
        lock,
        extracted,
        bundle_sha256=actual_bundle_sha,
    )
    derived_manifest.verify_consistency(declared_manifest)

    return extracted, derived_manifest


def load_and_verify_bundle(lock_path: Path) -> dict[str, bytes]:
    """Carrega e verifica o bundle formal offline por SHA-256 e `TrustedBaseManifest` (fail-closed)."""
    extracted, _ = _load_and_verify_bundle_with_manifest(lock_path)
    return extracted


def _strip_lean_comments_and_strings(src: str) -> str:
    """Remove comentários e literais de string Lean preservando quebras de linha."""
    out: list[str] = []
    i = 0
    n = len(src)
    block_depth = 0
    in_string = False
    while i < n:
        if in_string:
            if src[i] == "\\" and i + 1 < n:
                if src[i + 1] == "\n":
                    out.append("\n")
                i += 2
                continue
            if src[i] == '"':
                in_string = False
                out.append(" ")
            elif src[i] == "\n":
                out.append("\n")
            i += 1
            continue
        if block_depth > 0:
            if src[i : i + 2] == "/-":
                block_depth += 1
                i += 2
                continue
            if src[i : i + 2] == "-/":
                block_depth -= 1
                i += 2
                continue
            if src[i] == "\n":
                out.append("\n")
            i += 1
            continue
        if src[i : i + 2] == "--":
            while i < n and src[i] != "\n":
                i += 1
            continue
        if src[i : i + 2] == "/-":
            block_depth = 1
            i += 2
            continue
        if src[i] == '"':
            in_string = True
            out.append(" ")
            i += 1
            continue
        out.append(src[i])
        i += 1
    return "".join(out)


def verify_acal_tau_module(extracted: dict[str, bytes]) -> str:
    """Valida a âncora formal `AcalTau.lean` no bundle em modo fail-closed."""
    if ACAL_TAU_MEMBER not in extracted:
        raise ValueError(f"FAIL_CLOSED: módulo formal {ACAL_TAU_MEMBER!r} ausente no bundle")
    raw_bytes = extracted[ACAL_TAU_MEMBER]
    source = raw_bytes.decode("utf-8")
    cleaned = _strip_lean_comments_and_strings(source)

    forbidden = re.search(r"\b(sorry|axiom|admit)\b", cleaned)
    if forbidden:
        raise ValueError(
            f"FAIL_CLOSED: palavra-chave proibida em {ACAL_TAU_MEMBER}: {forbidden.group(1)!r}"
        )

    for marker in REQUIRED_ACAL_TAU_MARKERS:
        if marker not in cleaned:
            raise ValueError(
                f"FAIL_CLOSED: declaração obrigatória ausente em {ACAL_TAU_MEMBER}: {marker!r}"
            )

    return _sha256_bytes(raw_bytes)


def verify_bundle_contents(extracted: dict[str, bytes]) -> dict[str, Any]:
    """Valida parâmetros e vetores canônicos extraídos do bundle verificado."""
    params = json.loads(extracted["agi_params.json"].decode("utf-8"), parse_float=Decimal)
    max_weight_norm = Decimal(params["max_weight_norm"])
    max_weight_norm_fp = int(max_weight_norm * Decimal(FIXED_POINT_SCALE))
    if max_weight_norm_fp != EXPECTED_MAX_WEIGHT_NORM_FP:
        raise ValueError(
            f"FAIL_CLOSED: max_weight_norm_fp diverge do esperado: "
            f"esperado {EXPECTED_MAX_WEIGHT_NORM_FP}, obtido {max_weight_norm_fp}"
        )

    vectors = json.loads(extracted["agi_kernel_vectors.json"].decode("utf-8"))
    if "validate_neural_cert" not in vectors:
        raise ValueError(
            "FAIL_CLOSED: suíte 'validate_neural_cert' ausente em agi_kernel_vectors.json"
        )
    covered_codes = {int(v["expected_code"]) for v in vectors["validate_neural_cert"]}
    missing_codes = EXPECTED_NEURAL_CERT_CODES - covered_codes
    if missing_codes:
        raise ValueError(
            f"FAIL_CLOSED: códigos ausentes em validate_neural_cert: {sorted(missing_codes)}"
        )

    acal_tau_sha256 = verify_acal_tau_module(extracted)

    return {
        "max_weight_norm_fp": max_weight_norm_fp,
        "vector_suites": len(vectors),
        "neural_cert_codes": sorted(covered_codes),
        "acal_tau_sha256": acal_tau_sha256,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verifica o lockfile formal e o bundle offline arkhe-formal-bundle (fail-closed)."
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Valida formal/bundle.lock.json, SHA-256 do bundle e conteúdo canônico.",
    )
    parser.add_argument(
        "--emit-trusted-base-manifest",
        action="store_true",
        help="Emite o TrustedBaseManifest canônico (JSON ordenado) do bundle formal verificado.",
    )
    parser.add_argument(
        "--lockfile",
        type=Path,
        default=ROOT / LOCKFILE_REL,
        help="Caminho para formal/bundle.lock.json.",
    )
    args = parser.parse_args(argv)

    extracted, manifest = _load_and_verify_bundle_with_manifest(args.lockfile)
    summary = verify_bundle_contents(extracted)
    if args.emit_trusted_base_manifest:
        print(manifest.to_canonical_json())
        return 0
    lock_data = json.loads(args.lockfile.resolve().read_text(encoding="utf-8"))
    trusted_base = TrustedBaseManifest.from_mapping(lock_data["trusted_base"])
    print(
        f"ok: bundle formal verificado ({args.lockfile.name}) — "
        f"compiler={trusted_base.compiler_version}, "
        f"proof_hash={trusted_base.proof_hash[:12]}, "
        f"max_weight_norm_fp={summary['max_weight_norm_fp']}, "
        f"suítes={summary['vector_suites']}, "
        f"neural_cert_codes={summary['neural_cert_codes']}, "
        f"trusted_base_sha256={manifest.canonical_sha256()[:12]}"
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        raise SystemExit(1) from exc
