#!/usr/bin/env python3
"""Gerador de relatório de conformidade secundária `ContainmentGateSecondary` (`CG-3`, `CG-7`)
para `rafael-arkhe/quadratic-agi`.

Executa a suíte de contenção de `arkhe-jules-kernel` (`containment_tests`) no `HEAD` exato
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
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
REPOSITORY = "rafael-arkhe/quadratic-agi"
SPEC_DOCUMENT_PATH = "docs/humanoid/architecture-spec-v1.md"
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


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


def collect_runner_environment() -> dict[str, Any]:
    return {
        "runner_name": os.environ.get("RUNNER_NAME", platform.node()),
        "runner_os": os.environ.get("RUNNER_OS", platform.system()),
        "runner_arch": os.environ.get("RUNNER_ARCH", platform.machine()),
        "hardware_profile": os.environ.get(
            "ARKHE_HARDWARE_PROFILE",
            "github-hosted-ubuntu"
            if os.environ.get("GITHUB_ACTIONS") == "true"
            else "local-dev",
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
) -> dict[str, Any]:
    """Executa testes de contenção em `arkhe-jules-kernel` e emite `CG-3` e `CG-7`."""
    cargo = shutil.which("cargo")
    cmd = [
        cargo or "cargo",
        "test",
        "--manifest-path",
        "arkhe-jules/Cargo.toml",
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
                "command": "cargo test --manifest-path arkhe-jules/Cargo.toml -p arkhe-jules-kernel --test containment_tests -- --nocapture",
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
            "Gera predicado ContainmentGateSecondary (CG-3, CG-7) para "
            "rafael-arkhe/quadratic-agi pronto para assinatura keyless OIDC Sigstore."
        )
    )
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args(argv)

    commit_sha = resolve_git_head_sha(REPO_ROOT)
    generated_at = utc_now_iso()
    report = build_containment_secondary_report(commit_sha, generated_at, REPO_ROOT)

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
