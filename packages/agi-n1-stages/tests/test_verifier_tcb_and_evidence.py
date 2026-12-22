"""Testes de isolamento de TCB e barreira evidencial Telemetria vs Prova em `agi_n1_stages.verifier`."""

from __future__ import annotations

import ast
import os
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
for _src in (
    REPO_ROOT / "packages" / "agi-n1-stages" / "src",
    REPO_ROOT / "packages" / "agi-core" / "src",
    REPO_ROOT / "tools" / "agievm_verifier" / "src",
):
    if _src.is_dir() and str(_src) not in sys.path:
        sys.path.insert(0, str(_src))

from agi_core.receipt_kernel import (  # noqa: E402
    APPROVED_CODE,
    SCHEME_ECDSA_SECP256K1,
    ZERO_BYTES32,
    keccak256_hex,
    private_key_to_address,
    rederive_receipt_hash,
    sign_digest_secp256k1,
)
from agi_n1_stages import verifier as n1_verifier  # noqa: E402
from agievm_verifier.agi_n1_receipt_canon import (  # noqa: E402
    ALLOWED_AGI_CORE_MODULES,
    ERR_TCB_ISOLATION_VIOLATION,
    ERR_TELEMETRY_AS_PROOF_REJECTED,
    ERR_UNATTESTED_CONFIRMADO_REJECTED,
    FORBIDDEN_PRODUCER_MODULE_PREFIXES,
    assert_tcb_isolated,
)

_VERIFIER_TCB_FILES: tuple[Path, ...] = (
    REPO_ROOT / "packages" / "agi-n1-stages" / "src" / "agi_n1_stages" / "verifier.py",
    REPO_ROOT / "packages" / "agi-n1-stages" / "src" / "agi_n1_stages" / "abi_client.py",
    REPO_ROOT / "packages" / "agi-n1-stages" / "src" / "agi_n1_stages" / "compliance.py",
    REPO_ROOT / "packages" / "agi-n1-stages" / "src" / "agi_n1_stages" / "safety.py",
    REPO_ROOT / "packages" / "agi-n1-stages" / "src" / "agi_n1_stages" / "telemetry.py",
    REPO_ROOT / "tools" / "agievm_verifier" / "src" / "agievm_verifier" / "agi_n1_receipt_canon.py",
    REPO_ROOT / "packages" / "agi-core" / "src" / "agi_core" / "receipt_kernel.py",
)

_TEST_OPERATOR_PK = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"


def _collect_ast_imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    imports: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.add(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.add(node.module)
    return imports


def _is_forbidden_import(mod: str) -> bool:
    if any(
        mod == prefix or mod.startswith(f"{prefix}.")
        for prefix in FORBIDDEN_PRODUCER_MODULE_PREFIXES
    ):
        return True
    if mod == "agi_core" or mod.startswith("agi_core."):
        return mod not in ALLOWED_AGI_CORE_MODULES
    return False


def test_ast_tcb_import_graph_forbids_producer_runtime_in_verifier_and_deps() -> None:
    """Garante por AST que `verifier.py` e seu grafo transitivo nunca importam o runtime produtor."""
    for file_path in _VERIFIER_TCB_FILES:
        assert file_path.is_file(), f"Arquivo do TCB ausente: {file_path}"
        imported = _collect_ast_imports(file_path)
        violations = sorted(mod for mod in imported if _is_forbidden_import(mod))
        assert violations == [], (
            f"Violação de isolamento TCB em {file_path.relative_to(REPO_ROOT)}: {violations}"
        )


@pytest.mark.parametrize(
    "forbidden_module",
    [
        "arkhe_runtime",
        "arkhe_runtime.api",
        "arkhe",
        "arkhe.kernel",
        "agi_n1_copilot",
        "agi_core.copilot",
        "agi_core.orchestrator",
    ],
)
def test_verifier_sys_modules_guard_rejects_producer_runtime(
    monkeypatch: pytest.MonkeyPatch,
    forbidden_module: str,
) -> None:
    """Garante falha fechada se qualquer módulo do runtime produtor estiver em `sys.modules`."""
    monkeypatch.setitem(sys.modules, forbidden_module, ModuleType(forbidden_module))
    with pytest.raises(AssertionError, match=ERR_TCB_ISOLATION_VIOLATION):
        n1_verifier.assert_copilot_not_loaded()
    with pytest.raises(AssertionError, match=ERR_TCB_ISOLATION_VIOLATION):
        n1_verifier.verify_stage2_bundle({"records": []})


def _make_signed_stage0_receipt() -> dict[str, Any]:
    signer_addr = private_key_to_address(_TEST_OPERATOR_PK)
    signing_digest = keccak256_hex(b"tcb-test-signing-digest")
    model_id = keccak256_hex(b"model:arkhe-agi-n1:1.0.0")
    receipt: dict[str, Any] = {
        "chain_id": 31337,
        "gate_address": "0x5fbdb2315678afecb367f032d93f642f64180aa3",
        "proposal_hash": keccak256_hex(b"proposal:tcb-test"),
        "model_id": model_id,
        "model_name": "arkhe-agi-n1",
        "model_version": "1.0.0",
        "policy_id": keccak256_hex(b"agi-n1-stage0-policy-v1"),
        "policy_version": "2026.01-stage0",
        "context_hash": keccak256_hex(b"context:tcb-test"),
        "evidence_coverage": 9000,
        "evidence_refs_count": 1,
        "risk_score": 2500,
        "signature_valid": True,
        "signing_digest": signing_digest,
        "signer": signer_addr,
        "signature_scheme": SCHEME_ECDSA_SECP256K1,
        "signature": sign_digest_secp256k1(_TEST_OPERATOR_PK, signing_digest),
        "safety_plane_decision": {
            "approved": True,
            "reason_code": APPROVED_CODE,
            "veto_hash": ZERO_BYTES32,
        },
        "decision_code": "APPROVED",
        "consent_scope": keccak256_hex(b"consent-n1-atendimento-v1"),
        "pii_commitment": keccak256_hex(b"pii-sanitized:tcb-test"),
        "regulatory_trail_hash": keccak256_hex(b"trail:tcb-test"),
        "pinned_model_id": model_id,
    }
    receipt["receipt_hash"] = rederive_receipt_hash(receipt)
    return receipt


def test_verifier_rejects_observational_telemetry_as_stage0_receipt_and_confirmado() -> None:
    """Rejeita telemetria observacional e `CONFIRMADO` sem assinatura criptográfica no Estágio 0."""
    valid_receipt = _make_signed_stage0_receipt()
    assert n1_verifier._derive_stage0_decision(valid_receipt) == "APPROVED"

    # 1. Payload marcado como telemetria observacional é rejeitado mesmo com assinatura sintática.
    telemetry_receipt = dict(valid_receipt)
    telemetry_receipt["evidence_kind"] = "observational_telemetry"
    assert n1_verifier._derive_stage0_decision(telemetry_receipt) == "REJECTED_INVALID_SIGNATURE"

    telemetry_only_receipt = dict(valid_receipt)
    telemetry_only_receipt["telemetry_only"] = True
    assert (
        n1_verifier._derive_stage0_decision(telemetry_only_receipt) == "REJECTED_INVALID_SIGNATURE"
    )

    # 2. Payload de telemetria sem assinatura tentando se passar por CONFIRMADO falha fechado.
    unsigned_confirmado: dict[str, Any] = {
        "epistemic_label": "CONFIRMADO",
        "signature_valid": True,
        "model_version": "1.0.0",
        "safety_plane_decision": {"approved": True},
        "risk_score": 1000,
        "evidence_coverage": 9500,
        "decision_code": "APPROVED",
    }
    assert n1_verifier._derive_stage0_decision(unsigned_confirmado) == "REJECTED_INVALID_SIGNATURE"

    report = n1_verifier.verify_all_stages({"stage0_receipts": [unsigned_confirmado]})
    assert report.passed is False
    assert report.stage0_ok is False
    assert any(ERR_UNATTESTED_CONFIRMADO_REJECTED in err for err in report.errors)


def test_verifier_rejects_unattested_confirmado_in_stage2_telemetry_bundle() -> None:
    """Rejeita bundle de telemetria Estágio 2 reivindicando `CONFIRMADO` sem prova atestada."""
    unattested_stage2_bundle = {
        "epistemic_label": "CONFIRMADO",
        "records": [
            {
                "mode": "ASSISTED_FAST_TRACK",
                "escalated": False,
                "can_execute_final_action": False,
                "baseline_aht_seconds": 300.0,
                "assisted_aht_seconds": 150.0,
            }
        ],
        "calibration_episodes": [],
        "baseline_episodes": [],
    }
    errors = n1_verifier.verify_stage2_bundle(unattested_stage2_bundle)
    assert any(ERR_UNATTESTED_CONFIRMADO_REJECTED in err for err in errors)

    telemetry_only_episode = {
        "seed": 1,
        "predicted_confidence": 0.9,
        "observed_correct": True,
        "receipt_hash": "a" * 64,
        "evidence_kind": "telemetry",
    }
    verdict = n1_verifier.verify_stage2_calibration_report(
        [telemetry_only_episode],
        [
            {
                "seed": 1,
                "predicted_confidence": 0.8,
                "observed_correct": False,
                "receipt_hash": "b" * 64,
            }
        ],
    )
    assert verdict.passed is False
    assert any(ERR_TELEMETRY_AS_PROOF_REJECTED in err for err in verdict.errors)


def test_joint_package_test_collection_does_not_leak_runtime_client_to_verifier() -> None:
    """Garante que a coleta conjunta de `packages/agi-n1-stages/tests` não vaze `agi_core.runtime_client`."""
    assert_tcb_isolated(allow_receipt_kernel=True)

    tests_dir = REPO_ROOT / "packages" / "agi-n1-stages" / "tests"
    src_paths = [
        str(REPO_ROOT / "packages" / "agi-n1-stages" / "src"),
        str(REPO_ROOT / "packages" / "agi-core" / "src"),
        str(REPO_ROOT / "tools" / "agievm_verifier" / "src"),
    ]
    probe_script = f"""
import sys
import pytest

for path in {src_paths!r}:
    if path not in sys.path:
        sys.path.insert(0, path)

from agievm_verifier.agi_n1_receipt_canon import find_forbidden_producer_modules

exit_code = pytest.main(["--collect-only", "-q", "-p", "no:cacheprovider", {str(tests_dir)!r}])
leaked = list(find_forbidden_producer_modules(sys.modules, allow_receipt_kernel=True))
assert exit_code == 0, (
    f"Coleta conjunta de packages/agi-n1-stages/tests falhou com código {{exit_code}}; "
    f"módulos vazados={{leaked}}"
)
assert leaked == [], (
    f"Coleta conjunta vazou módulos proibidos do runtime produtor em sys.modules: {{leaked}}"
)
"""
    env = dict(os.environ)
    existing_pythonpath = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = os.pathsep.join(
        [*src_paths, *([existing_pythonpath] if existing_pythonpath else [])]
    )
    completed = subprocess.run(
        [sys.executable, "-c", probe_script],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )
    assert completed.returncode == 0, (
        "Contrato de isolamento na coleta conjunta de packages/agi-n1-stages/tests falhou:\n"
        f"STDOUT:\n{completed.stdout}\nSTDERR:\n{completed.stderr}"
    )
