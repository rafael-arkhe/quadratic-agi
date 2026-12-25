"""Testes consumidores de replicação independente por terceiros em `agi_n1_stages.verifier`."""

from __future__ import annotations

import dataclasses
import json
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

from agi_n1_stages import verifier as n1_verifier  # noqa: E402
from agievm_verifier.agi_n1_receipt_canon import (  # noqa: E402
    ERR_TCB_ISOLATION_VIOLATION,
    ERR_TELEMETRY_AS_PROOF_REJECTED,
    ERR_UNATTESTED_CONFIRMADO_REJECTED,
)

_MODEL_HASHES: dict[str, str] = {
    "weights_sha256": "0x" + "11" * 32,
    "tokenizer_sha256": "0x" + "22" * 32,
}
_HARNESS_ID: str = "agi-n1-single-eval-harness-v1"
_HARNESS_HASH: str = "0x" + "33" * 32
_SEEDS: tuple[int, ...] = (101, 202, 303)
_COMPUTE_COST: dict[str, float | int] = {
    "compute_cost_usd": 42.75,
    "wall_clock_seconds": 1840.5,
    "gpu_hours": 1.25,
    "total_tokens": 125_000,
}
_ANTICONTAMINATION_PROOF: dict[str, Any] = {
    "dataset_cutoff_utc": "2026-01-15T00:00:00Z",
    "ticket_split_digest": "0x" + "44" * 32,
    "proof_digest": "0x" + "55" * 32,
    "overlap_count": 0,
    "contamination_rate": 0.0,
    "contaminated": False,
}
_RECEIPT_HASHES: tuple[str, ...] = (
    "0x" + "a1" * 32,
    "0x" + "b2" * 32,
    "0x" + "c3" * 32,
)


def _make_valid_replication_bundle(**overrides: Any) -> n1_verifier.AgiN1ReplicationBundle:
    kwargs: dict[str, Any] = {
        "model_hashes": dict(_MODEL_HASHES),
        "harness_id": _HARNESS_ID,
        "harness_hash": _HARNESS_HASH,
        "seeds": _SEEDS,
        "compute_cost": dict(_COMPUTE_COST),
        "ticket_anticontamination_proof": dict(_ANTICONTAMINATION_PROOF),
        "receipt_hashes": _RECEIPT_HASHES,
        "independent_party_id": "auditoria-terceira-independente-br-01",
        "conflict_of_interest_declared": False,
    }
    kwargs.update(overrides)
    return n1_verifier.AgiN1ReplicationBundle.create(**kwargs)


def test_validates_isolated_third_party_replication_bundle() -> None:
    """Garante validação fail-closed de `AgiN1ReplicationBundle` completo sem importar o copiloto.

    Se o contrato `AgiN1ReplicationBundle` ou `verify_replication_bundle` for removido ou
    enfraquecido, este teste consumidor falha imediatamente.
    """
    assert "agi_core.copilot" not in sys.modules

    bundle = _make_valid_replication_bundle()

    # 1. Contrato imutável: mutação direta em memória deve levantar FrozenInstanceError.
    with pytest.raises(dataclasses.FrozenInstanceError):
        bundle.harness_hash = "0x" + "99" * 32  # type: ignore[misc]

    # 2. Bundle íntegro (instância e JSON desserializado) é aprovado com isolamento estrito.
    verdict = n1_verifier.verify_replication_bundle(
        bundle,
        expected_model_hashes=_MODEL_HASHES,
        expected_harness_hash=_HARNESS_HASH,
    )
    assert verdict.passed is True
    assert verdict.decision_code == n1_verifier.REPL_STATUS_APPROVED
    assert verdict.bundle_digest == bundle.bundle_digest
    assert verdict.harness_hash == _HARNESS_HASH
    assert verdict.model_hashes == _MODEL_HASHES
    assert verdict.seed_count == len(_SEEDS)
    assert verdict.copilot_isolated is True
    assert verdict.errors == ()

    wire_payload = json.loads(json.dumps(bundle.to_dict()))
    dict_verdict = n1_verifier.verify_replication_bundle(
        wire_payload,
        expected_model_hashes=_MODEL_HASHES,
        expected_harness_hash=_HARNESS_HASH,
    )
    assert dict_verdict == verdict

    # 3. Hash de modelo ausente, inválido ou divergente -> rejeitado fail-closed.
    bundle_missing_model_hash = _make_valid_replication_bundle(model_hashes={})
    v_missing_model = n1_verifier.verify_replication_bundle(bundle_missing_model_hash)
    assert v_missing_model.passed is False
    assert v_missing_model.decision_code == n1_verifier.REPL_STATUS_REJECTED
    assert any(n1_verifier.REPL_ERR_INVALID_MODEL_HASH in e for e in v_missing_model.errors)

    bundle_zero_model_hash = _make_valid_replication_bundle(
        model_hashes={"weights_sha256": "0x" + "00" * 32}
    )
    v_zero_model = n1_verifier.verify_replication_bundle(bundle_zero_model_hash)
    assert v_zero_model.passed is False
    assert any(n1_verifier.REPL_ERR_INVALID_MODEL_HASH in e for e in v_zero_model.errors)

    bundle_wrong_model_hash = _make_valid_replication_bundle(
        model_hashes={**_MODEL_HASHES, "weights_sha256": "0x" + "ff" * 32}
    )
    v_wrong_model = n1_verifier.verify_replication_bundle(
        bundle_wrong_model_hash,
        expected_model_hashes=_MODEL_HASHES,
    )
    assert v_wrong_model.passed is False
    assert any(n1_verifier.REPL_ERR_MODEL_HASH_MISMATCH in e for e in v_wrong_model.errors)

    # 4. Harness divergente (mesmo com bundle_digest recalculado) -> rejeitado fail-closed.
    bundle_divergent_harness = _make_valid_replication_bundle(harness_hash="0x" + "ee" * 32)
    v_bad_harness = n1_verifier.verify_replication_bundle(
        bundle_divergent_harness,
        expected_harness_hash=_HARNESS_HASH,
    )
    assert v_bad_harness.passed is False
    assert any(n1_verifier.REPL_ERR_HARNESS_MISMATCH in e for e in v_bad_harness.errors)

    # 5. Seeds ausentes, insuficientes ou duplicadas -> rejeitado fail-closed.
    for bad_seeds in ((), (101, 202), (101, 101, 202), (True, 202, 303)):
        v_bad_seeds = n1_verifier.verify_replication_bundle(
            _make_valid_replication_bundle(seeds=bad_seeds)
        )
        assert v_bad_seeds.passed is False
        assert any(n1_verifier.REPL_ERR_INVALID_SEEDS in e for e in v_bad_seeds.errors)

    # 6. Custo computacional ausente, zero, negativo, NaN ou bool -> rejeitado fail-closed.
    for bad_cost in (
        {},
        {"compute_cost_usd": 0.0, "wall_clock_seconds": 100.0},
        {"compute_cost_usd": 10.0, "wall_clock_seconds": -5.0},
        {"compute_cost_usd": True, "wall_clock_seconds": 100.0},
    ):
        v_bad_cost = n1_verifier.verify_replication_bundle(
            _make_valid_replication_bundle(compute_cost=bad_cost)
        )
        assert v_bad_cost.passed is False
        assert any(n1_verifier.REPL_ERR_INVALID_COMPUTE_COST in e for e in v_bad_cost.errors)

    nan_cost = {"compute_cost_usd": float("nan"), "wall_clock_seconds": 100.0}
    with pytest.raises(ValueError):
        _make_valid_replication_bundle(compute_cost=nan_cost)
    v_nan_cost = n1_verifier.verify_replication_bundle(
        {**bundle.to_dict(), "compute_cost": nan_cost}
    )
    assert v_nan_cost.passed is False
    assert any(n1_verifier.REPL_ERR_INVALID_COMPUTE_COST in e for e in v_nan_cost.errors)

    # 7. Contaminação de tickets reais -> rejeitado fail-closed.
    for contaminated_proof in (
        {**_ANTICONTAMINATION_PROOF, "overlap_count": 2},
        {**_ANTICONTAMINATION_PROOF, "contamination_rate": 0.01},
        {**_ANTICONTAMINATION_PROOF, "contaminated": True},
    ):
        v_contam = n1_verifier.verify_replication_bundle(
            _make_valid_replication_bundle(ticket_anticontamination_proof=contaminated_proof)
        )
        assert v_contam.passed is False
        assert any(n1_verifier.REPL_ERR_TICKET_CONTAMINATION in e for e in v_contam.errors)

    # 8. Prova anti-contaminação ausente, com digest zerado ou PII em texto claro -> rejeitada.
    for bad_proof in (
        {},
        {**_ANTICONTAMINATION_PROOF, "proof_digest": "0x" + "00" * 32},
        {**_ANTICONTAMINATION_PROOF, "notes": "CPF 123.456.789-01 vazado"},
    ):
        v_bad_proof = n1_verifier.verify_replication_bundle(
            _make_valid_replication_bundle(ticket_anticontamination_proof=bad_proof)
        )
        assert v_bad_proof.passed is False
        assert any(
            n1_verifier.REPL_ERR_INVALID_ANTICONTAMINATION_PROOF in e for e in v_bad_proof.errors
        )

    # 9. Conflito de interesse declarado ou bundle_digest adulterado -> rejeitado fail-closed.
    v_coi = n1_verifier.verify_replication_bundle(
        _make_valid_replication_bundle(conflict_of_interest_declared=True)
    )
    assert v_coi.passed is False
    assert any(n1_verifier.REPL_ERR_CONFLICT_OF_INTEREST in e for e in v_coi.errors)

    tampered_digest_bundle = dataclasses.replace(bundle, bundle_digest="0x" + "ab" * 32)
    v_tampered = n1_verifier.verify_replication_bundle(tampered_digest_bundle)
    assert v_tampered.passed is False
    assert any(n1_verifier.REPL_ERR_DIGEST_MISMATCH in e for e in v_tampered.errors)

    # 10. Integração em `verify_all_stages`: bundle de replicação contaminado reprova o relatório.
    report = n1_verifier.verify_all_stages(
        {
            "stage0_receipts": [],
            "replication_bundle": _make_valid_replication_bundle(
                ticket_anticontamination_proof={**_ANTICONTAMINATION_PROOF, "overlap_count": 1}
            ),
        }
    )
    assert report.passed is False
    assert any(n1_verifier.REPL_ERR_TICKET_CONTAMINATION in e for e in report.errors)
    assert "agi_core.copilot" not in sys.modules


@pytest.mark.parametrize(
    "forbidden_module",
    [
        "agi_core.copilot",
        "agi_n1_copilot",
        "arkhe_runtime",
        "arkhe",
    ],
)
def test_replication_bundle_verifier_enforces_tcb_isolation(
    monkeypatch: pytest.MonkeyPatch,
    forbidden_module: str,
) -> None:
    """Falha fechado com violação de TCB se qualquer módulo produtor estiver em `sys.modules`."""
    bundle = _make_valid_replication_bundle()
    monkeypatch.setitem(sys.modules, forbidden_module, ModuleType(forbidden_module))
    with pytest.raises(AssertionError, match=ERR_TCB_ISOLATION_VIOLATION):
        n1_verifier.verify_replication_bundle(bundle)


def test_replication_bundle_verifier_rejects_observational_telemetry_and_unattested_confirmado() -> (
    None
):
    """Rejeita telemetria observacional e `CONFIRMADO` não atestado no payload JSON do bundle."""
    base_dict = _make_valid_replication_bundle().to_dict()

    telemetry_dict = {**base_dict, "evidence_kind": "observational_telemetry"}
    v_tel = n1_verifier.verify_replication_bundle(telemetry_dict)
    assert v_tel.passed is False
    assert any(ERR_TELEMETRY_AS_PROOF_REJECTED in e for e in v_tel.errors)

    confirmado_dict = {**base_dict, "epistemic_label": "CONFIRMADO"}
    v_conf = n1_verifier.verify_replication_bundle(confirmado_dict)
    assert v_conf.passed is False
    assert any(ERR_UNATTESTED_CONFIRMADO_REJECTED in e for e in v_conf.errors)
    assert "agi_core.copilot" not in sys.modules
