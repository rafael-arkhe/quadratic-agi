#!/usr/bin/env python3
"""Gerador de relatório de conformidade secundária `ContainmentGateSecondary` (`CG-3`, `CG-7`)
para `rafael-arkhe/quadratic-agi`.

Valida `docs/humanoid/spec.lock.json` em modo fail-closed contra o digest canônico de
`rafael-arkhe/arkhe-chain/docs/humanoid/architecture-spec-v1.md`, executa a suíte de contenção
de `arkhe-jules-kernel` (`containment_tests`) no `HEAD` exato com `--manifest-path Cargo.toml`
e emite `containment_secondary_conformance_report.json` (`humanoid-conformance-report/v1`)
pronto para assinatura keyless via GitHub Actions OIDC + Sigstore (`actions/attest`).
"""

from __future__ import annotations

import argparse
import json
import math
import os
import platform
import re
import shutil
import subprocess
import sys
import unicodedata
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, NoReturn

REPO_ROOT = Path(__file__).resolve().parents[1]
REPOSITORY = "rafael-arkhe/quadratic-agi"
DEFAULT_MANIFEST_PATH = "Cargo.toml"
DEFAULT_SPEC_LOCK_PATH = "docs/humanoid/spec.lock.json"
CANONICAL_SPEC_REPOSITORY = "rafael-arkhe/arkhe-chain"
CANONICAL_SPEC_DOCUMENT_PATH = "docs/humanoid/architecture-spec-v1.md"
CANONICAL_KINEMATIC_MODEL_PATH = "docs/humanoid/models/humanoid_33dof.urdf"
EXPECTED_SPEC_LOCK_SCHEMA = "humanoid-spec-lock/v1"
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
ALLOWED_MANIFEST_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "spec_version",
        "canonical_repository",
        "document_path",
        "document_sha256",
        "sections",
        "invariants",
        "release_blockers",
        "traceability_graph",
    }
)
ALLOWED_TRACEABILITY_ENTRY_KEYS: frozenset[str] = frozenset(
    {"crate", "test_file", "test_fn", "status"}
)
ALLOWED_SPEC_LOCK_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "spec_version",
        "canonical_repository",
        "canonical_document_path",
        "canonical_manifest_path",
        "document_sha256",
        "aae_section_range",
        "aae_section_sha256",
        "kinematic_model_path",
        "kinematic_model_sha256",
    }
)


def _reject_non_finite_json_constant(token: str) -> NoReturn:
    """Rejeita em modo fail-closed constantes JSON não-finitas (`NaN`, `Infinity`, `-Infinity`)."""
    raise ValueError(f"FAIL_CLOSED: constante JSON não-finita proibida (AACA/F0.1): {token}")


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Rejeita em modo fail-closed chaves duplicadas (incluindo colisões pós-NFC)."""
    result: dict[str, Any] = {}
    seen_nfc: set[str] = set()
    for key, value in pairs:
        nfc_key = unicodedata.normalize("NFC", key)
        if key in result or nfc_key in seen_nfc:
            raise ValueError(f"FAIL_CLOSED: chave JSON duplicada proibida (AACA/F0.1): {key!r}")
        seen_nfc.add(nfc_key)
        result[key] = value
    return result


def load_strict_json(raw: str) -> Any:
    """Parser JSON fail-closed (AACA/F0.1): rejeita NaN/Infinity e chaves duplicadas."""
    return json.loads(
        raw,
        parse_constant=_reject_non_finite_json_constant,
        object_pairs_hook=_reject_duplicate_json_keys,
    )


def _validate_allowed_keys(
    obj: dict[str, Any],
    allowed_keys: frozenset[str],
    context: str,
) -> None:
    """Enforça schema fechado (`additionalProperties: false`) em modo fail-closed."""
    unknown_keys = sorted(set(obj.keys()) - allowed_keys)
    if unknown_keys:
        raise RuntimeError(
            f"FAIL_CLOSED: chaves desconhecidas proibidas em {context} (AACA/F0.1): "
            + ", ".join(unknown_keys)
        )


def _normalize_jcs_nfc_value(value: Any) -> Any:
    """Normaliza recursivamente para UTF-8 NFC + ordenação RFC 8785 (UTF-16-BE) sem não-finitos."""
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(
                f"FAIL_CLOSED: valor numérico não-finito proibido em JCS/NFC (AACA/F0.1): {value!r}"
            )
        if value == 0.0:
            return 0
        return value
    if isinstance(value, str):
        return unicodedata.normalize("NFC", value)
    if isinstance(value, (list, tuple)):
        return [_normalize_jcs_nfc_value(item) for item in value]
    if isinstance(value, dict):
        normalized_items: list[tuple[str, Any]] = []
        seen_keys: set[str] = set()
        for raw_key, raw_val in value.items():
            if not isinstance(raw_key, str):
                raise TypeError(
                    f"FAIL_CLOSED: chave não-string proibida em JCS/NFC (AACA/F0.1): {type(raw_key).__name__}"
                )
            nfc_key = unicodedata.normalize("NFC", raw_key)
            if nfc_key in seen_keys:
                raise ValueError(
                    f"FAIL_CLOSED: colisão de chave após normalização NFC (AACA/F0.1): {nfc_key!r}"
                )
            seen_keys.add(nfc_key)
            normalized_items.append((nfc_key, _normalize_jcs_nfc_value(raw_val)))
        normalized_items.sort(key=lambda pair: pair[0].encode("utf-16-be"))
        return {k: v for k, v in normalized_items}
    raise TypeError(
        f"FAIL_CLOSED: tipo não serializável em JCS/NFC (AACA/F0.1): {type(value).__name__}"
    )


def canonicalize_jcs_nfc(value: Any) -> str:
    """Serialização determinística UTF-8 NFC + RFC 8785 (JCS) com `allow_nan=False`."""
    normalized = _normalize_jcs_nfc_value(value)
    return json.dumps(
        normalized,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=False,
    )


def utc_now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def resolve_git_head_sha(repo_root: Path = REPO_ROOT) -> str:
    for env_key in ("ARKHE_COMMIT_SHA", "GITHUB_SHA"):
        candidate = os.environ.get(env_key, "").strip().lower()
        if HEX40_RE.match(candidate):
            return candidate
    proc = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=repo_root,
        check=True,
        capture_output=True,
        text=True,
    )
    sha = proc.stdout.strip().lower()
    if not HEX40_RE.match(sha):
        raise RuntimeError(f"git rev-parse HEAD retornou SHA inválido: {sha!r}")
    return sha


def _load_expected_digests(
    manifest_path: Path | None = None,
    reference_lock_path: Path = REPO_ROOT / DEFAULT_SPEC_LOCK_PATH,
) -> tuple[str, str]:
    if manifest_path is not None:
        if not manifest_path.is_file():
            raise RuntimeError(f"FAIL_CLOSED: manifesto canônico ausente: {manifest_path}")
        try:
            manifest = load_strict_json(manifest_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise RuntimeError(
                f"FAIL_CLOSED: manifesto canônico ilegível ou inválido: {exc}"
            ) from exc
        if not isinstance(manifest, dict):
            raise RuntimeError("FAIL_CLOSED: manifesto canônico deve ser objeto JSON")
        _validate_allowed_keys(manifest, ALLOWED_MANIFEST_KEYS, "manifesto canônico")
        graph = manifest.get("traceability_graph")
        if isinstance(graph, dict):
            for inv_id, entry in graph.items():
                if not isinstance(entry, dict):
                    raise RuntimeError(
                        f"FAIL_CLOSED: entrada de rastreabilidade inválida para {inv_id!r}"
                    )
                _validate_allowed_keys(
                    entry,
                    ALLOWED_TRACEABILITY_ENTRY_KEYS,
                    f"traceability_graph[{inv_id!r}]",
                )
        sections = manifest.get("sections")
        aae_meta = sections.get("AAE-1..AAE-6") if isinstance(sections, dict) else None
        expected_doc_sha = manifest.get("document_sha256")
        expected_aae_sha = aae_meta.get("sha256") if isinstance(aae_meta, dict) else None
    else:
        if not reference_lock_path.is_file():
            raise RuntimeError(
                f"FAIL_CLOSED: spec.lock.json versionado ausente: {reference_lock_path}"
            )
        try:
            ref_lock = load_strict_json(reference_lock_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise RuntimeError(
                f"FAIL_CLOSED: spec.lock.json versionado ilegível ou inválido: {exc}"
            ) from exc
        if not isinstance(ref_lock, dict):
            raise RuntimeError("FAIL_CLOSED: spec.lock.json versionado deve ser objeto JSON")
        _validate_allowed_keys(ref_lock, ALLOWED_SPEC_LOCK_KEYS, "spec.lock.json versionado")
        expected_doc_sha = ref_lock.get("document_sha256")
        expected_aae_sha = ref_lock.get("aae_section_sha256")

    if not isinstance(expected_doc_sha, str) or not HEX64_RE.match(expected_doc_sha):
        raise RuntimeError(f"FAIL_CLOSED: document_sha256 esperado inválido: {expected_doc_sha!r}")
    if not isinstance(expected_aae_sha, str) or not HEX64_RE.match(expected_aae_sha):
        raise RuntimeError(
            f"FAIL_CLOSED: aae_section_sha256 esperado inválido: {expected_aae_sha!r}"
        )
    return expected_doc_sha, expected_aae_sha


def load_and_verify_spec_lock(
    spec_lock_path: Path,
    *,
    expected_document_sha256: str | None = None,
    expected_aae_section_sha256: str | None = None,
    manifest_path: Path | None = None,
) -> dict[str, Any]:
    """Valida `docs/humanoid/spec.lock.json` em modo fail-closed."""
    if not spec_lock_path.is_file():
        raise RuntimeError(f"FAIL_CLOSED: spec.lock.json ausente: {spec_lock_path}")
    try:
        lock = load_strict_json(spec_lock_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise RuntimeError(f"FAIL_CLOSED: spec.lock.json ilegível ou inválido: {exc}") from exc

    if not isinstance(lock, dict):
        raise RuntimeError("FAIL_CLOSED: spec.lock.json deve ser objeto JSON")
    _validate_allowed_keys(lock, ALLOWED_SPEC_LOCK_KEYS, "spec.lock.json")
    if lock.get("schema_version") != EXPECTED_SPEC_LOCK_SCHEMA:
        raise RuntimeError(
            f"FAIL_CLOSED: schema_version inválido em spec.lock.json: {lock.get('schema_version')!r}"
        )
    if lock.get("canonical_repository") != CANONICAL_SPEC_REPOSITORY:
        raise RuntimeError(
            f"FAIL_CLOSED: canonical_repository inválido: {lock.get('canonical_repository')!r}"
        )
    if lock.get("canonical_document_path") != CANONICAL_SPEC_DOCUMENT_PATH:
        raise RuntimeError(
            f"FAIL_CLOSED: canonical_document_path inválido: {lock.get('canonical_document_path')!r}"
        )

    doc_sha = lock.get("document_sha256")
    aae_sha = lock.get("aae_section_sha256")
    if not isinstance(doc_sha, str) or not HEX64_RE.match(doc_sha):
        raise RuntimeError(f"FAIL_CLOSED: document_sha256 inválido em spec.lock.json: {doc_sha!r}")
    if not isinstance(aae_sha, str) or not HEX64_RE.match(aae_sha):
        raise RuntimeError(
            f"FAIL_CLOSED: aae_section_sha256 inválido em spec.lock.json: {aae_sha!r}"
        )

    if expected_document_sha256 is None or expected_aae_section_sha256 is None:
        ref_doc_sha, ref_aae_sha = _load_expected_digests(
            manifest_path=manifest_path,
            reference_lock_path=REPO_ROOT / DEFAULT_SPEC_LOCK_PATH,
        )
        resolved_doc_sha = (
            ref_doc_sha if expected_document_sha256 is None else expected_document_sha256
        )
        resolved_aae_sha = (
            ref_aae_sha if expected_aae_section_sha256 is None else expected_aae_section_sha256
        )
    else:
        resolved_doc_sha = expected_document_sha256
        resolved_aae_sha = expected_aae_section_sha256

    if doc_sha != resolved_doc_sha:
        raise RuntimeError(
            f"FAIL_CLOSED: divergência em document_sha256 (lock={doc_sha}, esperado={resolved_doc_sha})"
        )
    if aae_sha != resolved_aae_sha:
        raise RuntimeError(
            f"FAIL_CLOSED: divergência em aae_section_sha256 (lock={aae_sha}, esperado={resolved_aae_sha})"
        )

    has_km_path = "kinematic_model_path" in lock
    has_km_sha = "kinematic_model_sha256" in lock
    if has_km_path != has_km_sha:
        raise RuntimeError(
            "FAIL_CLOSED: spec.lock.json deve declarar ambos kinematic_model_path e kinematic_model_sha256"
        )
    if has_km_path:
        km_path = lock.get("kinematic_model_path")
        km_sha = lock.get("kinematic_model_sha256")
        if km_path != CANONICAL_KINEMATIC_MODEL_PATH:
            raise RuntimeError(
                f"FAIL_CLOSED: kinematic_model_path inválido em spec.lock.json: {km_path!r}"
            )
        if not isinstance(km_sha, str) or not HEX64_RE.match(km_sha):
            raise RuntimeError(
                f"FAIL_CLOSED: kinematic_model_sha256 inválido em spec.lock.json: {km_sha!r}"
            )
        reference_lock_path = REPO_ROOT / DEFAULT_SPEC_LOCK_PATH
        if manifest_path is None and reference_lock_path.is_file():
            ref_lock = load_strict_json(reference_lock_path.read_text(encoding="utf-8"))
            ref_km_sha = ref_lock.get("kinematic_model_sha256")
            if isinstance(ref_km_sha, str) and km_sha != ref_km_sha:
                raise RuntimeError(
                    "FAIL_CLOSED: divergência em kinematic_model_sha256 "
                    f"(lock={km_sha}, esperado={ref_km_sha})"
                )
    return lock


def collect_runner_environment() -> dict[str, Any]:
    return {
        "runner_name": os.environ.get("RUNNER_NAME", platform.node()),
        "runner_os": os.environ.get("RUNNER_OS", platform.system()),
        "runner_arch": os.environ.get("RUNNER_ARCH", platform.machine()),
        "hardware_profile": os.environ.get(
            "ARKHE_HARDWARE_PROFILE",
            "github-hosted-ubuntu" if os.environ.get("GITHUB_ACTIONS") == "true" else "local-dev",
        ),
        "hil_verified": False,
        "workflow": os.environ.get("GITHUB_WORKFLOW", "local"),
        "run_id": os.environ.get("GITHUB_RUN_ID", "local"),
        "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT", "1"),
    }


def _run_cmd(cmd: list[str], cwd: Path = REPO_ROOT) -> tuple[bool, str]:
    proc = subprocess.run(
        cmd,
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    return proc.returncode == 0, proc.stdout.strip()


def build_containment_secondary_report(
    commit_sha: str,
    generated_at_utc: str,
    repo_root: Path = REPO_ROOT,
    manifest_path: str = DEFAULT_MANIFEST_PATH,
    spec_lock_path: str | Path = DEFAULT_SPEC_LOCK_PATH,
    canonical_manifest_path: Path | None = None,
) -> dict[str, Any]:
    """Valida spec.lock.json, executa testes de contenção em `arkhe-jules-kernel` e emite `CG-3` e `CG-7`."""
    resolved_lock = Path(spec_lock_path)
    if not resolved_lock.is_absolute():
        resolved_lock = repo_root / resolved_lock
    spec_lock = load_and_verify_spec_lock(resolved_lock, manifest_path=canonical_manifest_path)

    cargo = shutil.which("cargo")
    cmd = [
        cargo or "cargo",
        "test",
        "--manifest-path",
        manifest_path,
        "-p",
        "arkhe-jules-kernel",
        "--test",
        "containment_tests",
        "--",
        "--nocapture",
    ]
    if cargo:
        ok, output = _run_cmd(cmd, cwd=repo_root)
    else:
        ok, output = False, "cargo indisponível"

    status = "PASS" if ok else "FAIL"
    primary_files = [
        "arkhe-jules/crates/arkhe-jules-kernel/src/containment.rs",
        "arkhe-jules/crates/arkhe-jules-kernel/tests/containment_tests.rs",
    ]

    definitions = [
        (
            "CG-3",
            "Safety plane não desabilitável (verificação secundária arkhe-jules-kernel)",
            "Qualquer intenção tentando desabilitar ou enfraquecer a safety plane ou limites de contenção é rejeitada com REJECTED_AUTHORITY_VIOLATION.",
        ),
        (
            "CG-7",
            "Precedência e veto independente da safety plane (verificação secundária arkhe-jules-kernel)",
            "O veto assinado de uma safety plane independente prevalece mesmo quando evidência e journal de software são válidos.",
        ),
    ]

    invariants = [
        {
            "id": inv_id,
            "title": title,
            "requirement": req,
            "status": status,
            "verification_mode": "REAL_PIPELINE",
            "wave": 1,
            "evidence": {
                "files": primary_files,
                "command": f"cargo test --manifest-path {manifest_path} -p arkhe-jules-kernel --test containment_tests -- --nocapture",
                "output_excerpt": output[-400:],
            },
        }
        for inv_id, title, req in definitions
    ]
    passed = sum(1 for inv in invariants if inv["status"] == "PASS")

    return {
        "schema_version": "humanoid-conformance-report/v1",
        "report_type": "component_conformance_audit",
        "task_id": "ci-audit-containment-secondary",
        "generated_at_utc": generated_at_utc,
        "runner_environment": collect_runner_environment(),
        "target": {
            "component": "ContainmentGateSecondary",
            "repository": REPOSITORY,
            "branch": os.environ.get("GITHUB_REF_NAME", "main"),
            "commit_sha": commit_sha,
            "primary_files": primary_files,
        },
        "specification": {
            "canonical_repository": spec_lock["canonical_repository"],
            "document_path": spec_lock["canonical_document_path"],
            "spec_lock_path": str(spec_lock_path),
            "document_sha256": spec_lock["document_sha256"],
            "aae_section_sha256": spec_lock["aae_section_sha256"],
            "document_status": "LOCK_VERIFIED",
            "invariant_range": "CG-3,CG-7",
        },
        "overall_status": "PASS" if passed == len(invariants) else "FAIL",
        "passed_invariants": passed,
        "total_invariants": len(invariants),
        "invariants": invariants,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Gera predicado ContainmentGateSecondary (CG-3, CG-7) para "
            "rafael-arkhe/quadratic-agi pronto para assinatura keyless OIDC Sigstore."
        )
    )
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--manifest-path", default=DEFAULT_MANIFEST_PATH)
    parser.add_argument("--spec-lock", default=DEFAULT_SPEC_LOCK_PATH)
    parser.add_argument("--manifest", type=Path, default=None)
    args = parser.parse_args(argv)

    commit_sha = resolve_git_head_sha(REPO_ROOT)
    generated_at = utc_now_iso()
    try:
        report = build_containment_secondary_report(
            commit_sha,
            generated_at,
            REPO_ROOT,
            manifest_path=args.manifest_path,
            spec_lock_path=args.spec_lock,
            canonical_manifest_path=args.manifest,
        )
        canonical_payload = canonicalize_jcs_nfc(report)
    except (RuntimeError, ValueError, TypeError) as exc:
        print(str(exc), file=sys.stderr)
        return 1

    args.output_dir.mkdir(parents=True, exist_ok=True)
    out_file = args.output_dir / "containment_secondary_conformance_report.json"
    out_file.write_text(
        canonical_payload + "\n",
        encoding="utf-8",
    )
    print(
        f"Predicado ContainmentGateSecondary gerado em {out_file} "
        f"({REPOSITORY}@{commit_sha[:12]}, status={report['overall_status']})"
    )
    return 0 if report["overall_status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
