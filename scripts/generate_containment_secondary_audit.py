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
import os
import platform
import re
import shutil
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
REPOSITORY = "rafael-arkhe/quadratic-agi"
DEFAULT_MANIFEST_PATH = "Cargo.toml"
DEFAULT_SPEC_LOCK_PATH = "docs/humanoid/spec.lock.json"
CANONICAL_SPEC_REPOSITORY = "rafael-arkhe/arkhe-chain"
CANONICAL_SPEC_DOCUMENT_PATH = "docs/humanoid/architecture-spec-v1.md"
EXPECTED_SPEC_LOCK_SCHEMA = "humanoid-spec-lock/v1"
EXPECTED_DOCUMENT_SHA256 = "0c2f72ba8ab0a2bb4f6411d735a837280119d3f0c56f0cc54bbebd6bf39cc06d"
EXPECTED_AAE_SECTION_SHA256 = "a17bf900dbc3fa55be150254188b6d78f33a3043658f47ffb3bd9a04d81c7cc0"
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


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


def load_and_verify_spec_lock(
    spec_lock_path: Path,
    *,
    expected_document_sha256: str | None = None,
    expected_aae_section_sha256: str | None = None,
    manifest_path: Path | None = None,
) -> dict[str, Any]:
    """Valida `docs/humanoid/spec.lock.json` em modo fail-closed."""
    _ = manifest_path
    resolved_doc_sha = (
        EXPECTED_DOCUMENT_SHA256 if expected_document_sha256 is None else expected_document_sha256
    )
    resolved_aae_sha = (
        EXPECTED_AAE_SECTION_SHA256
        if expected_aae_section_sha256 is None
        else expected_aae_section_sha256
    )
    if not spec_lock_path.is_file():
        raise RuntimeError(f"FAIL_CLOSED: spec.lock.json ausente: {spec_lock_path}")
    try:
        lock = json.loads(spec_lock_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"FAIL_CLOSED: spec.lock.json ilegível ou inválido: {exc}") from exc

    if not isinstance(lock, dict):
        raise RuntimeError("FAIL_CLOSED: spec.lock.json deve ser objeto JSON")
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
        raise RuntimeError(f"FAIL_CLOSED: aae_section_sha256 inválido em spec.lock.json: {aae_sha!r}")
    if doc_sha != resolved_doc_sha:
        raise RuntimeError(
            f"FAIL_CLOSED: divergência em document_sha256 (lock={doc_sha}, esperado={resolved_doc_sha})"
        )
    if aae_sha != resolved_aae_sha:
        raise RuntimeError(
            f"FAIL_CLOSED: divergência em aae_section_sha256 (lock={aae_sha}, esperado={resolved_aae_sha})"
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
) -> dict[str, Any]:
    """Valida spec.lock.json, executa testes de contenção em `arkhe-jules-kernel` e emite `CG-3` e `CG-7`."""
    resolved_lock = Path(spec_lock_path)
    if not resolved_lock.is_absolute():
        resolved_lock = repo_root / resolved_lock
    spec_lock = load_and_verify_spec_lock(resolved_lock)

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
        )
    except RuntimeError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    args.output_dir.mkdir(parents=True, exist_ok=True)
    out_file = args.output_dir / "containment_secondary_conformance_report.json"
    out_file.write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    print(
        f"Predicado ContainmentGateSecondary gerado em {out_file} "
        f"({REPOSITORY}@{commit_sha[:12]}, status={report['overall_status']})"
    )
    return 0 if report["overall_status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
