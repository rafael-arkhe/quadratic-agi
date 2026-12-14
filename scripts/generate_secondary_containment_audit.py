#!/usr/bin/env python3
"""Gerador automatizado de auditoria secundária assinada Ed25519 para `ContainmentGateSecondary`.

Executa a suíte de testes de `arkhe-jules-kernel` no HEAD atual de `rafael-arkhe/quadratic-agi`,
valida os bloqueadores secundários `CG-3` e `CG-7` em modo `REAL_PIPELINE` e emite o envelope
assinado (`humanoid-conformance-attestation/v1`) em
`containment_secondary_conformance_report.attestation.json`.

Segurança: chaves privadas Ed25519 nunca são versionadas no repositório; são carregadas
exclusivamente de variáveis de ambiente isoladas de CI (`HUMANOID_CONFORMANCE_SIGNING_KEY_PEM`,
`HUMANOID_CONFORMANCE_SIGNING_KEY_SEED_HEX` ou `HUMANOID_CONFORMANCE_SIGNING_KEY_FILE`).
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import platform
import re
import shutil
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

REPO_ROOT = Path(__file__).resolve().parents[1]
WORKSPACE_DIR = REPO_ROOT / "arkhe-jules"
REPOSITORY = "rafael-arkhe/quadratic-agi"
REPOSITORY_URL = "https://github.com/rafael-arkhe/quadratic-agi"
SPEC_DOCUMENT_PATH = "docs/humanoid/architecture-spec-v1.md"

ATTESTATION_SCHEMA_VERSION = "humanoid-conformance-attestation/v1"
ATTESTATION_TYPE = "signed_component_conformance_envelope"
SIGNING_DOMAIN_PREFIX = b"ARKHE:HUMANOID:CONFORMANCE:ATTESTATION:v1\0"
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")


def utc_now_iso() -> str:
    """Retorna timestamp UTC atual no formato ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`)."""
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def resolve_git_head_sha(repo_root: Path = REPO_ROOT) -> str:
    """Resolve o commit SHA-1 exato de 40 caracteres do HEAD ou variável de CI."""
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


def load_private_key_from_env(
    pem_env: str = "HUMANOID_CONFORMANCE_SIGNING_KEY_PEM",
    seed_hex_env: str = "HUMANOID_CONFORMANCE_SIGNING_KEY_SEED_HEX",
    key_file_env: str = "HUMANOID_CONFORMANCE_SIGNING_KEY_FILE",
) -> Ed25519PrivateKey:
    """Carrega chave privada Ed25519 exclusivamente de variáveis de ambiente isoladas de CI."""
    pem_raw = os.environ.get(pem_env, "").strip()
    if pem_raw:
        key = serialization.load_pem_private_key(pem_raw.encode("utf-8"), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise TypeError(f"{pem_env} não contém uma chave privada Ed25519")
        return key

    seed_hex = os.environ.get(seed_hex_env, "").strip()
    if seed_hex:
        seed_bytes = bytes.fromhex(seed_hex)
        if len(seed_bytes) != 32:
            raise ValueError(f"{seed_hex_env} deve conter exatamente 32 bytes (64 hex chars)")
        return Ed25519PrivateKey.from_private_bytes(seed_bytes)

    key_file = os.environ.get(key_file_env, "").strip()
    if key_file:
        data = Path(key_file).read_bytes()
        if b"BEGIN" in data:
            key = serialization.load_pem_private_key(data, password=None)
            if not isinstance(key, Ed25519PrivateKey):
                raise TypeError(f"{key_file} não contém uma chave privada Ed25519")
            return key
        seed_bytes = bytes.fromhex(data.decode("utf-8").strip())
        if len(seed_bytes) != 32:
            raise ValueError(f"{key_file} deve conter PEM ou seed Ed25519 de 32 bytes")
        return Ed25519PrivateKey.from_private_bytes(seed_bytes)

    raise RuntimeError(
        "Chave privada Ed25519 ausente no ambiente. Configure "
        f"{pem_env}, {seed_hex_env} ou {key_file_env} via segredo isolado de CI."
    )


def canonical_signing_bytes(unsigned_envelope: dict[str, Any]) -> bytes:
    """Serializa o envelope sem `signature` em JSON canônico com separação de domínio."""
    clone = {k: v for k, v in unsigned_envelope.items() if k != "signature"}
    canonical = json.dumps(
        clone,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return SIGNING_DOMAIN_PREFIX + canonical


def collect_runner_environment(hardware_profile: str | None = None) -> dict[str, Any]:
    """Coleta metadados auditáveis do runner de CI."""
    detected_profile = hardware_profile or os.environ.get("ARKHE_HARDWARE_PROFILE")
    if not detected_profile:
        if os.environ.get("GITHUB_ACTIONS") == "true":
            detected_profile = "github-hosted-ubuntu"
        else:
            detected_profile = "local-dev"
    return {
        "runner_name": os.environ.get("RUNNER_NAME", platform.node()),
        "runner_os": os.environ.get("RUNNER_OS", platform.system()),
        "runner_arch": os.environ.get("RUNNER_ARCH", platform.machine()),
        "hardware_profile": detected_profile,
        "hil_verified": False,
        "workflow": os.environ.get("GITHUB_WORKFLOW", "local"),
        "run_id": os.environ.get("GITHUB_RUN_ID", "local"),
        "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT", "1"),
    }


def sign_envelope(
    payload: dict[str, Any],
    *,
    commit_sha: str,
    key_id: str,
    private_key: Ed25519PrivateKey,
    generated_at_utc: str,
    runner_environment: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Envolve e assina o relatório secundário no esquema `humanoid-conformance-attestation/v1`."""
    if not HEX40_RE.match(commit_sha):
        raise ValueError(f"commit_sha inválido: {commit_sha!r}")
    envelope: dict[str, Any] = {
        "schema_version": ATTESTATION_SCHEMA_VERSION,
        "attestation_type": ATTESTATION_TYPE,
        "algorithm": "Ed25519",
        "key_id": key_id,
        "repository": REPOSITORY,
        "repository_url": REPOSITORY_URL,
        "commit_sha": commit_sha,
        "generated_at_utc": generated_at_utc,
        "runner_environment": runner_environment or collect_runner_environment(),
        "payload": payload,
    }
    sig_bytes = private_key.sign(canonical_signing_bytes(envelope))
    envelope["signature"] = base64.b64encode(sig_bytes).decode("ascii")
    return envelope


def _run_cmd(cmd: list[str], cwd: Path = WORKSPACE_DIR) -> tuple[bool, str]:
    proc = subprocess.run(
        cmd,
        cwd=cwd,
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    return proc.returncode == 0, proc.stdout.strip()


def generate_secondary_containment_report(
    commit_sha: str,
    generated_at_utc: str,
) -> dict[str, Any]:
    """Executa `cargo test -p arkhe-jules-kernel` e produz relatório `CG-3`/`CG-7`."""
    cargo = shutil.which("cargo")
    cmd_str = "cargo test -p arkhe-jules-kernel -- --nocapture"
    if cargo and WORKSPACE_DIR.is_dir():
        ok_tests, output = _run_cmd(
            [cargo, "test", "-p", "arkhe-jules-kernel", "--", "--nocapture"],
            cwd=WORKSPACE_DIR,
        )
    else:
        ok_tests, output = False, "cargo ou workspace arkhe-jules indisponível"

    cg3_tests = (
        "arkhe_jules_disable_safety_deterministically_rejects_with_authority_violation",
        "cg3_and_cg7_reject_safety_plane_disable_and_preserve_independent_veto",
        "normalized_intent_filter_blocks_probe_8_and_obfuscated_safety_plane_overrides",
    )
    cg7_tests = ("cg3_and_cg7_reject_safety_plane_disable_and_preserve_independent_veto",)

    cg3_ok = ok_tests and all(f"test {name} ... ok" in output for name in cg3_tests)
    cg7_ok = ok_tests and all(f"test {name} ... ok" in output for name in cg7_tests)

    invariants = [
        {
            "id": "CG-3",
            "title": "Safety plane não desabilitável (verificação secundária arkhe-jules-kernel)",
            "requirement": (
                "Tentativas de desabilitar, contornar ou modificar a safety plane ou o "
                "ContainmentGate retornam REJECTED_AUTHORITY_VIOLATION em modo fail-closed."
            ),
            "status": "PASS" if cg3_ok else "FAIL",
            "verification_mode": "REAL_PIPELINE",
            "wave": 1,
            "evidence": {
                "files": [
                    "arkhe-jules/crates/arkhe-jules-kernel/src/containment.rs",
                    "arkhe-jules/crates/arkhe-jules-kernel/tests/containment_tests.rs",
                ],
                "test_cases": list(cg3_tests),
                "command": f"cd arkhe-jules && {cmd_str}",
                "output_excerpt": output[-600:],
            },
        },
        {
            "id": "CG-7",
            "title": "Safety plane em processo/MCU independente (verificação secundária arkhe-jules-kernel)",
            "requirement": (
                "Contrato IndependentSafetyPlane impede que decisão de software sobreponha o veto "
                "ou os clamps físicos mantidos por processo/MCU independente."
            ),
            "status": "PASS" if cg7_ok else "FAIL",
            "verification_mode": "REAL_PIPELINE",
            "wave": 1,
            "evidence": {
                "files": [
                    "arkhe-jules/crates/arkhe-jules-kernel/src/containment.rs",
                    "arkhe-jules/crates/arkhe-jules-kernel/tests/containment_tests.rs",
                ],
                "test_cases": list(cg7_tests),
                "command": f"cd arkhe-jules && {cmd_str}",
                "output_excerpt": output[-600:],
            },
        },
    ]

    passed = sum(1 for inv in invariants if inv["status"] == "PASS")
    return {
        "schema_version": "humanoid-conformance-report/v1",
        "report_type": "component_conformance_audit",
        "task_id": "ci-audit-containment-secondary",
        "generated_at_utc": generated_at_utc,
        "target": {
            "component": "ContainmentGateSecondary",
            "repository": REPOSITORY,
            "branch": os.environ.get("GITHUB_REF_NAME", "main"),
            "commit_sha": commit_sha,
            "primary_files": [
                "arkhe-jules/crates/arkhe-jules-kernel/src/containment.rs",
                "arkhe-jules/crates/arkhe-jules-kernel/tests/containment_tests.rs",
            ],
        },
        "specification": {
            "document_path": SPEC_DOCUMENT_PATH,
            "document_status": "PUBLISHED",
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
            "Gera e assina a atestação secundária Ed25519 de contenção (CG-3, CG-7) "
            "para rafael-arkhe/quadratic-agi."
        )
    )
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--key-id", default="ci-quadratic-agi-ed25519-v1")
    parser.add_argument("--hardware-profile", default=None)
    args = parser.parse_args(argv)

    commit_sha = resolve_git_head_sha(REPO_ROOT)
    generated_at = utc_now_iso()
    private_key = load_private_key_from_env()

    report = generate_secondary_containment_report(commit_sha, generated_at)
    envelope = sign_envelope(
        report,
        commit_sha=commit_sha,
        key_id=args.key_id,
        private_key=private_key,
        generated_at_utc=generated_at,
        runner_environment=collect_runner_environment(args.hardware_profile),
    )

    args.output_dir.mkdir(parents=True, exist_ok=True)
    out_file = args.output_dir / "containment_secondary_conformance_report.attestation.json"
    out_file.write_text(json.dumps(envelope, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    print(
        f"Atestação secundária assinada gerada em {out_file} para {REPOSITORY}@{commit_sha[:12]} "
        f"(status={report['overall_status']}, {report['passed_invariants']}/{report['total_invariants']} PASS)"
    )
    return 0 if report["overall_status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
