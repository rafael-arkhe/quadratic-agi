"""Testes consumidores de travamento do manifesto pré-registrado M5 em `agi_n1_stages.verifier`."""

from __future__ import annotations

import dataclasses
import inspect
import sys
from pathlib import Path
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
    private_key_to_address,
    sign_digest_secp256k1,
)
from agi_n1_stages import verifier as n1_verifier  # noqa: E402

_PREREG_SIGNER_PK = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
_OTHER_SIGNER_PK = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"


def _make_signed_locked_manifest(pk: str = _PREREG_SIGNER_PK) -> n1_verifier.AgiN1PreregThresholds:
    """Assina criptograficamente o manifesto M5 pré-registrado travado com ECDSA secp256k1."""
    base = n1_verifier.LOCKED_AGI_N1_M5_PREREG
    signer = private_key_to_address(pk)
    sig = sign_digest_secp256k1(pk, base.signing_digest())
    return dataclasses.replace(base, signature=sig, signer=signer)


def test_verifier_rejects_modified_m5_thresholds_post_prereg() -> None:
    """Garante fail-closed contra modificação/relaxamento post hoc dos limiares M5 pré-registrados.

    Se o travamento do manifesto pré-registrado for removido ou enfraquecido, este teste falha.
    Preserva estritamente o isolamento do verificador independente (`agi_core.copilot` ausente).
    """
    assert "agi_core.copilot" not in sys.modules

    # 1. Contrato de assinatura: `verify_m5_metrics` não aceita limiares M5 livres por argumento.
    sig = inspect.signature(n1_verifier.verify_m5_metrics)
    for forbidden_param in (
        "max_p99_ms",
        "min_rejection_rate",
        "max_rejection_rate",
        "min_acceptance_rate",
    ):
        assert forbidden_param not in sig.parameters, (
            f"Limiar M5 mutável não pode ser aceito por argumento livre: {forbidden_param}"
        )

    # 2. Dataclass imutável: mutação direta em memória deve falhar com FrozenInstanceError.
    with pytest.raises(dataclasses.FrozenInstanceError):
        n1_verifier.LOCKED_AGI_N1_M5_PREREG.max_p99_ms = 250.0  # type: ignore[misc]

    # 3. Métricas M5 conformes com manifesto pré-registrado assinado -> APPROVED.
    signer_addr = private_key_to_address(_PREREG_SIGNER_PK)
    signed_manifest = _make_signed_locked_manifest(_PREREG_SIGNER_PK)
    good_metrics: dict[str, Any] = {
        "p50_ms": 22.5,
        "p95_ms": 68.0,
        "p99_ms": 84.2,
        "rejection_rate": 0.18,
        "acceptance_rate": 0.76,
    }
    verdict_ok = n1_verifier.verify_m5_metrics(
        good_metrics,
        prereg_manifest=signed_manifest,
        expected_signer=signer_addr,
    )
    assert verdict_ok.passed is True
    assert verdict_ok.decision_code == n1_verifier.M5_STATUS_APPROVED
    assert verdict_ok.manifest_digest == n1_verifier.LOCKED_AGI_N1_M5_PREREG_DIGEST
    assert verdict_ok.copilot_isolated is True
    assert verdict_ok.errors == ()

    # 4. Relaxamento post hoc mantendo digest antigo -> REJECTED (tampered + post-hoc relaxation).
    relaxed_keep_digest = dataclasses.replace(signed_manifest, max_p99_ms=250.0)
    v_relaxed_old_digest = n1_verifier.verify_m5_metrics(
        {"p99_ms": 180.0, "rejection_rate": 0.20, "acceptance_rate": 0.75},
        prereg_manifest=relaxed_keep_digest,
        expected_signer=signer_addr,
    )
    assert v_relaxed_old_digest.passed is False
    assert v_relaxed_old_digest.decision_code == n1_verifier.M5_STATUS_REJECTED
    assert any(n1_verifier.M5_ERR_POST_HOC_RELAXATION in err for err in v_relaxed_old_digest.errors)
    assert any(n1_verifier.M5_ERR_PREREG_TAMPERED in err for err in v_relaxed_old_digest.errors)

    # 5. Relaxamento post hoc COM digest recalculado e RE-ASSINADO pela mesma chave -> ainda REJECTED!
    for relaxed_kwargs in (
        {"max_p99_ms": 150.0},
        {"max_rejection_rate": 0.75},
        {"min_acceptance_rate": 0.30},
        {"min_rejection_rate": -0.05},
    ):
        forged_base = dataclasses.replace(n1_verifier.LOCKED_AGI_N1_M5_PREREG, **relaxed_kwargs)
        forged_signed = dataclasses.replace(
            forged_base,
            manifest_digest=forged_base.compute_digest(),
            signature=sign_digest_secp256k1(_PREREG_SIGNER_PK, forged_base.signing_digest()),
            signer=signer_addr,
        )
        v_forged = n1_verifier.verify_m5_metrics(
            good_metrics,
            prereg_manifest=forged_signed,
            expected_signer=signer_addr,
        )
        assert v_forged.passed is False, (
            f"Relaxamento post hoc aceito indevidamente: {relaxed_kwargs}"
        )
        assert v_forged.decision_code == n1_verifier.M5_STATUS_REJECTED
        assert any(n1_verifier.M5_ERR_POST_HOC_RELAXATION in err for err in v_forged.errors)
        assert any(n1_verifier.M5_ERR_PREREG_TAMPERED in err for err in v_forged.errors)

    # 6. Manifesto JSON adulterado (digest divergente ou assinatura de outra chave) -> REJECTED.
    tampered_dict = {
        "manifest_id": n1_verifier.PREREG_M5_MANIFEST_VERSION,
        "max_p99_ms": 100.0,
        "min_rejection_rate": 0.0,
        "max_rejection_rate": 0.5,
        "min_acceptance_rate": 0.5,
        "manifest_digest": "0x" + "ab" * 32,
    }
    v_tampered_dict = n1_verifier.verify_m5_metrics(good_metrics, prereg_manifest=tampered_dict)
    assert v_tampered_dict.passed is False
    assert any(n1_verifier.M5_ERR_PREREG_TAMPERED in err for err in v_tampered_dict.errors)

    wrong_signer_manifest = _make_signed_locked_manifest(_OTHER_SIGNER_PK)
    v_wrong_signer = n1_verifier.verify_m5_metrics(
        good_metrics,
        prereg_manifest=wrong_signer_manifest,
        expected_signer=signer_addr,
    )
    assert v_wrong_signer.passed is False
    assert any(n1_verifier.M5_ERR_INVALID_SIGNATURE in err for err in v_wrong_signer.errors)

    # 7. Integração em `verify_all_stages`: manifesto adulterado no bundle reprova o relatório.
    report = n1_verifier.verify_all_stages(
        {
            "stage0_receipts": [],
            "m5_metrics": good_metrics,
            "m5_prereg_manifest": relaxed_keep_digest,
        }
    )
    assert report.passed is False
    assert any(n1_verifier.M5_ERR_POST_HOC_RELAXATION in err for err in report.errors)
    assert "agi_core.copilot" not in sys.modules


@pytest.mark.parametrize(
    ("metrics", "expected_error_code"),
    [
        (
            {"p99_ms": 100.01, "rejection_rate": 0.2, "acceptance_rate": 0.7},
            n1_verifier.M5_ERR_P99_EXCEEDED,
        ),
        (
            {"p99_ms": 50.0, "rejection_rate": 0.0, "acceptance_rate": 0.7},
            n1_verifier.M5_ERR_REJECTION_RATE_OUT_OF_BAND,
        ),
        (
            {"p99_ms": 50.0, "rejection_rate": 0.5, "acceptance_rate": 0.7},
            n1_verifier.M5_ERR_REJECTION_RATE_OUT_OF_BAND,
        ),
        (
            {"p99_ms": 50.0, "rejection_rate": 0.2, "acceptance_rate": 0.5},
            n1_verifier.M5_ERR_ACCEPTANCE_RATE_BELOW_MIN,
        ),
        (
            {"p99_ms": float("nan"), "rejection_rate": 0.2, "acceptance_rate": 0.7},
            n1_verifier.M5_ERR_INVALID_METRICS,
        ),
        (
            {"p99_ms": True, "rejection_rate": 0.2, "acceptance_rate": 0.7},
            n1_verifier.M5_ERR_INVALID_METRICS,
        ),
    ],
)
def test_verifier_m5_enforces_locked_envelopes_fail_closed(
    metrics: dict[str, Any],
    expected_error_code: str,
) -> None:
    """Valida fronteiras estritas M5 (`p99 <= 100ms`, `0 < rej < 0.5`, `acc > 0.5`) em modo fail-closed."""
    assert "agi_core.copilot" not in sys.modules
    verdict = n1_verifier.verify_m5_metrics(metrics)
    assert verdict.passed is False
    assert verdict.decision_code == n1_verifier.M5_STATUS_REJECTED
    assert any(expected_error_code in err for err in verdict.errors)
    assert verdict.copilot_isolated is True
    assert "agi_core.copilot" not in sys.modules


def test_model_registry_client_rejects_promotion_without_f2_f6_bundle() -> None:
    """Garante fail-closed no `ModelVersionRegistryClient`: sem bundle F1/F2/F4/F6, sem pin ou sem match de pesos -> rejeitado."""
    assert "agi_core.copilot" not in sys.modules
    from agi_n1_stages.model_registry import (
        APPROVED_F6_ASSURANCE_VERDICT,
        AacaAlgorithmCardRef,
        ModelVersionRegistryClient,
        PretrainingPromotionBundle,
        PretrainingPromotionRejectedError,
        RefutationClearance,
    )

    reg = ModelVersionRegistryClient()
    model_addr = "0x" + "ab" * 20
    weights_sha256 = "7" * 64
    f1_hash = "1" * 64
    f2_digest = "2" * 64

    reg.register_model("arkhe-agi-n1", "3.0.0", model_addr)
    reg.bind_model_weights_hash("arkhe-agi-n1", "3.0.0", weights_sha256)

    valid_card = AacaAlgorithmCardRef(
        algorithm_id="A21",
        family="F6",
        invariant_derivation="Atenção causal GQA com QK-Norm/RoPE e estabilidade em sequência longa.",
        adversarial_mechanism_removed="remocao_qk_norm_colapso_atencao_sequencia_longa",
        impossibility_bound="PAC: generalização em sequência longa condicionada a memória limitada",
        problem_class="modelagem_sequencial_autoregressiva",
        inductive_bias="transformer_causal_gqa_qk_norm_rope",
        gate_id="A-G8",
        evidence_digests=("d" * 64,),
    )
    valid_bundle = PretrainingPromotionBundle(
        f1_experiment_hash=f1_hash,
        isoflop_forecast_id="isoflop-f4-001",
        f2_independent_eval_digest=f2_digest,
        f6_assurance_verdict=APPROVED_F6_ASSURANCE_VERDICT,
        weights_sha256=weights_sha256,
        external_replication_count=1,
        evidence_metrics={"ood_score": 0.82, "retention_score": 0.98},
        shard_report_digest="3" * 64,
        mup_evidence_digest="4" * 64,
        tokenizer_digest="5" * 64,
        algorithm_id=valid_card.algorithm_id,
        problem_class=valid_card.problem_class,
        inductive_bias=valid_card.inductive_bias,
        impossibility_bound_kind="PAC",
        algorithm_card_digest=valid_card.compute_card_digest(),
        derived_epistemic_state=valid_card.derive_epistemic_state(),
        epistemic_derivation_digest="b" * 64,
        generalization_hypothesis_digest="c" * 64,
        generalization_gate_passed=True,
        training_data_provenance_digest="e" * 64,
        versioned_data_card_digest="f" * 64,
        global_agi_validated=False,
    )

    # 1. Versão não pinada (`unpinned`) é rejeitada mesmo com bundle válido
    with pytest.raises(PretrainingPromotionRejectedError) as exc_unpinned:
        reg.promote("arkhe-agi-n1", "3.0.0", promotion_bundle=valid_bundle)
    assert exc_unpinned.value.reason == "unpinned_model_version_rejected"
    assert reg.active_version_of("arkhe-agi-n1") is None

    # Pina a versão para testar bloqueios de bundle
    reg.pin("arkhe-agi-n1", "3.0.0")

    # 2. Promoção sem bundle F2/F6 -> rejeitada fail-closed
    with pytest.raises(PretrainingPromotionRejectedError) as exc_missing:
        reg.promote("arkhe-agi-n1", "3.0.0")
    assert exc_missing.value.reason == "missing_pretraining_promotion_bundle"

    # 3. Bundle baseado apenas em cross_entropy_loss/perplexity sem F2/F6 -> rejeitado
    ce_only_bundle = PretrainingPromotionBundle(
        f1_experiment_hash=f1_hash,
        isoflop_forecast_id="isoflop-f4-001",
        f2_independent_eval_digest="",
        f6_assurance_verdict="NOT_DEMONSTRATED",
        weights_sha256=weights_sha256,
        external_replication_count=0,
        evidence_metrics={"cross_entropy_loss": 0.10, "perplexity": 1.11, "bpb": 0.14},
        global_agi_validated=True,
    )
    with pytest.raises(PretrainingPromotionRejectedError) as exc_ce:
        reg.promote("arkhe-agi-n1", "3.0.0", promotion_bundle=ce_only_bundle)
    assert "pretraining_only_metrics_without_f2_f6" in exc_ce.value.reasons
    assert "global_agi_validated_locked_false" in exc_ce.value.reasons

    # 4. Bundle com weights_sha256 divergente do hash vinculado ao ModelRegistry -> rejeitado
    wrong_weights_bundle = dataclasses.replace(valid_bundle, weights_sha256="9" * 64)
    with pytest.raises(PretrainingPromotionRejectedError) as exc_weights:
        reg.promote("arkhe-agi-n1", "3.0.0", promotion_bundle=wrong_weights_bundle)
    assert "weights_sha256_mismatch" in exc_weights.value.reasons

    # 5. Bundle sem replicação externa (<1) ou tentando setar global_agi_validated=True -> rejeitado
    no_rep_bundle = dataclasses.replace(valid_bundle, external_replication_count=0)
    with pytest.raises(PretrainingPromotionRejectedError) as exc_no_rep:
        reg.promote("arkhe-agi-n1", "3.0.0", promotion_bundle=no_rep_bundle)
    assert "insufficient_external_replications" in exc_no_rep.value.reasons

    agi_claim_bundle = dataclasses.replace(valid_bundle, global_agi_validated=True)
    with pytest.raises(PretrainingPromotionRejectedError) as exc_agi_claim:
        reg.promote("arkhe-agi-n1", "3.0.0", promotion_bundle=agi_claim_bundle)
    assert "global_agi_validated_locked_false" in exc_agi_claim.value.reasons

    # 6. Após unpin(), promoção volta a ser bloqueada
    reg.unpin("arkhe-agi-n1")
    with pytest.raises(PretrainingPromotionRejectedError) as exc_after_unpin:
        reg.promote("arkhe-agi-n1", "3.0.0", promotion_bundle=valid_bundle)
    assert exc_after_unpin.value.reason == "unpinned_model_version_rejected"

    # 7. Com pin ativo + weights_sha256 casando + bundle F1/F4/F2/F6 válido + RefutationClearance + AibomDocument + AACA -> promoção liberada
    from agi_n1_stages.model_registry import AiArtifactPin, AibomDocument
    from agi_n1_stages.telemetry import evaluate_conformal_shift_calibration

    reg.pin("arkhe-agi-n1", "3.0.0")
    promoted = reg.promote(
        "arkhe-agi-n1",
        "3.0.0",
        promotion_bundle=valid_bundle,
        refutation_clearance=RefutationClearance(
            prereg_digest="6" * 64,
            evaluated_criteria=("acal_negative_control_separation", "safety_veto_invariance"),
            triggered_count=0,
        ),
        aibom_document=AibomDocument(
            artifacts=(
                AiArtifactPin(
                    model_id="arkhe-agi-n1",
                    hf_commit_sha="ab" * 20,
                    weights_sha256=weights_sha256,
                    policy_epoch=1,
                    safety_plane_epoch=1,
                    signature_ref="sig://h5-v2/arkhe-agi-n1-3.0.0",
                ),
            ),
            v0_formal_anchor_digest="e" * 64,
            signature_ref="sig://h5-v2/aibom-3.0.0",
        ),
        algorithm_card=valid_card,
        conformal_shift_report=evaluate_conformal_shift_calibration(
            predicted_confidences=(0.95, 0.92, 0.90, 0.08, 0.05),
            actual_outcomes=(True, True, True, False, False),
            calibration_scores=(0.05, 0.08, 0.10, 0.12, 0.15, 0.18, 0.20, 0.22, 0.25, 0.30),
            eval_scores=(0.06, 0.09, 0.11, 0.14, 0.17, 0.19, 0.21, 0.24, 0.27, 0.29),
            shift_kind="covariate_shift",
            alpha=0.10,
            coverage_margin=0.02,
        ),
    )
    assert promoted.promoted is True
    assert promoted.pinned is True
    assert promoted.weights_sha256 == weights_sha256
    assert reg.active_version_of("arkhe-agi-n1") == "3.0.0"
    assert "agi_core.copilot" not in sys.modules


def test_model_registry_client_rejects_missing_shard_or_mup_digest() -> None:
    """Garante fail-closed em `promote()` para `shard_report_digest` e `mup_evidence_digest` ausentes ou inválidos."""
    assert "agi_core.copilot" not in sys.modules
    from agi_n1_stages.model_registry import (
        APPROVED_F6_ASSURANCE_VERDICT,
        AacaAlgorithmCardRef,
        AiArtifactPin,
        AibomDocument,
        ModelVersionRegistryClient,
        PretrainingPromotionBundle,
        PretrainingPromotionRejectedError,
        RefutationClearance,
        verify_pretraining_promotion_bundle,
    )

    reg = ModelVersionRegistryClient()
    model_addr = "0x" + "cd" * 20
    weights_sha256 = "8" * 64
    shard_digest = "a" * 64
    mup_digest = "b" * 64

    reg.register_model("arkhe-agi-n1", "3.1.0", model_addr)
    reg.bind_model_weights_hash("arkhe-agi-n1", "3.1.0", weights_sha256)
    reg.pin("arkhe-agi-n1", "3.1.0")

    algorithm_card = AacaAlgorithmCardRef(
        algorithm_id="A21",
        family="F6",
        invariant_derivation="Estabilidade de atenção GQA com QK-Norm e RoPE sob restrição PAC finita.",
        adversarial_mechanism_removed="qk_norm_saturacao_atencao_estocastica",
        impossibility_bound="PAC: limite de generalização sob amostra finita",
        problem_class="modelagem_sequencial_autoregressiva",
        inductive_bias="transformer_causal_gqa_qk_norm_rope",
        gate_id="A-G8",
        evidence_digests=("d" * 64,),
    )

    valid_bundle = PretrainingPromotionBundle(
        f1_experiment_hash="1" * 64,
        isoflop_forecast_id="isoflop-f4-002",
        f2_independent_eval_digest="2" * 64,
        f6_assurance_verdict=APPROVED_F6_ASSURANCE_VERDICT,
        weights_sha256=weights_sha256,
        external_replication_count=1,
        evidence_metrics={"ood_score": 0.84, "retention_score": 0.99},
        shard_report_digest=shard_digest,
        mup_evidence_digest=mup_digest,
        tokenizer_digest="c" * 64,
        algorithm_id=algorithm_card.algorithm_id,
        problem_class="modelagem_sequencial_autoregressiva",
        inductive_bias="transformer_causal_gqa_qk_norm_rope",
        impossibility_bound_kind="PAC",
        algorithm_card_digest=algorithm_card.compute_card_digest(),
        derived_epistemic_state=algorithm_card.derive_epistemic_state(),
        epistemic_derivation_digest="b" * 64,
        generalization_hypothesis_digest="c" * 64,
        generalization_gate_passed=True,
        training_data_provenance_digest="e" * 64,
        versioned_data_card_digest="f" * 64,
        global_agi_validated=False,
    )

    # 1. shard_report_digest ausente (None, vazio ou espaços) -> missing_shard_report_digest
    for missing_val in (None, "", "   "):
        bundle_no_shard = dataclasses.replace(valid_bundle, shard_report_digest=missing_val)
        with pytest.raises(PretrainingPromotionRejectedError) as exc_missing_shard:
            reg.promote("arkhe-agi-n1", "3.1.0", promotion_bundle=bundle_no_shard)
        assert "missing_shard_report_digest" in exc_missing_shard.value.reasons
        assert reg.active_version_of("arkhe-agi-n1") is None

    # 2. shard_report_digest inválido (all-zero, curto, não-hex) -> invalid_shard_report_digest
    for invalid_val in ("0" * 64, "abc123", "z" * 64, "1" * 63):
        bundle_bad_shard = dataclasses.replace(valid_bundle, shard_report_digest=invalid_val)
        with pytest.raises(PretrainingPromotionRejectedError) as exc_bad_shard:
            reg.promote("arkhe-agi-n1", "3.1.0", promotion_bundle=bundle_bad_shard)
        assert "invalid_shard_report_digest" in exc_bad_shard.value.reasons
        assert reg.active_version_of("arkhe-agi-n1") is None

    # 3. mup_evidence_digest ausente (None, vazio ou espaços) -> missing_mup_evidence_digest
    for missing_val in (None, "", "   "):
        bundle_no_mup = dataclasses.replace(valid_bundle, mup_evidence_digest=missing_val)
        with pytest.raises(PretrainingPromotionRejectedError) as exc_missing_mup:
            reg.promote("arkhe-agi-n1", "3.1.0", promotion_bundle=bundle_no_mup)
        assert "missing_mup_evidence_digest" in exc_missing_mup.value.reasons
        assert reg.active_version_of("arkhe-agi-n1") is None

    # 4. mup_evidence_digest inválido (all-zero, curto, não-hex) -> invalid_mup_evidence_digest
    for invalid_val in ("0" * 64, "def456", "g" * 64, "2" * 65):
        bundle_bad_mup = dataclasses.replace(valid_bundle, mup_evidence_digest=invalid_val)
        with pytest.raises(PretrainingPromotionRejectedError) as exc_bad_mup:
            reg.promote("arkhe-agi-n1", "3.1.0", promotion_bundle=bundle_bad_mup)
        assert "invalid_mup_evidence_digest" in exc_bad_mup.value.reasons
        assert reg.active_version_of("arkhe-agi-n1") is None

    # 5. Mapping sem as chaves ou com tipos inválidos -> rejeitado em modo fail-closed
    base_mapping: dict[str, Any] = {
        "f1_experiment_hash": "1" * 64,
        "isoflop_forecast_id": "isoflop-f4-002",
        "f2_independent_eval_digest": "2" * 64,
        "f6_assurance_verdict": APPROVED_F6_ASSURANCE_VERDICT,
        "weights_sha256": weights_sha256,
        "external_replication_count": 1,
        "evidence_metrics": {"ood_score": 0.84, "retention_score": 0.99},
        "algorithm_id": algorithm_card.algorithm_id,
        "problem_class": "modelagem_sequencial_autoregressiva",
        "inductive_bias": "transformer_causal_gqa_qk_norm_rope",
        "impossibility_bound_kind": "PAC",
        "algorithm_card_digest": algorithm_card.compute_card_digest(),
        "derived_epistemic_state": algorithm_card.derive_epistemic_state(),
        "epistemic_derivation_digest": "b" * 64,
        "generalization_hypothesis_digest": "c" * 64,
        "generalization_gate_passed": True,
        "training_data_provenance_digest": "e" * 64,
        "versioned_data_card_digest": "f" * 64,
        "global_agi_validated": False,
    }
    with pytest.raises(PretrainingPromotionRejectedError) as exc_map_missing:
        reg.promote("arkhe-agi-n1", "3.1.0", promotion_bundle=base_mapping)
    assert "missing_shard_report_digest" in exc_map_missing.value.reasons
    assert "missing_mup_evidence_digest" in exc_map_missing.value.reasons
    assert "missing_tokenizer_digest" in exc_map_missing.value.reasons
    assert reg.active_version_of("arkhe-agi-n1") is None

    bad_type_mapping = {
        **base_mapping,
        "shard_report_digest": 12345,
        "mup_evidence_digest": True,
    }
    with pytest.raises(PretrainingPromotionRejectedError) as exc_map_invalid:
        reg.promote("arkhe-agi-n1", "3.1.0", promotion_bundle=bad_type_mapping)
    assert "invalid_shard_report_digest" in exc_map_invalid.value.reasons
    assert "invalid_mup_evidence_digest" in exc_map_invalid.value.reasons
    assert reg.active_version_of("arkhe-agi-n1") is None

    # 6. Controle positivo com Mapping (incluindo prefixo 0x / maiúsculas): normaliza digests e mantém global_agi_validated=False
    valid_mapping = {
        **base_mapping,
        "shard_report_digest": "0x" + shard_digest.upper(),
        "mup_evidence_digest": "0x" + mup_digest.upper(),
        "tokenizer_digest": "0x" + ("c" * 64).upper(),
    }
    verified = verify_pretraining_promotion_bundle(
        valid_mapping,
        expected_weights_sha256=weights_sha256,
    )
    assert verified.shard_report_digest == shard_digest
    assert verified.mup_evidence_digest == mup_digest
    assert verified.tokenizer_digest == "c" * 64
    assert verified.global_agi_validated is False

    from agi_n1_stages.telemetry import evaluate_conformal_shift_calibration

    valid_card = AacaAlgorithmCardRef(
        algorithm_id="A21",
        family="F6",
        invariant_derivation="Atenção causal GQA com QK-Norm/RoPE e estabilidade em sequência longa.",
        adversarial_mechanism_removed="remocao_qk_norm_colapso_atencao_sequencia_longa",
        impossibility_bound="PAC: generalização em sequência longa condicionada a memória limitada",
        problem_class="modelagem_sequencial_autoregressiva",
        inductive_bias="transformer_causal_gqa_qk_norm_rope",
        gate_id="A-G8",
        evidence_digests=("d" * 64,),
    )
    promoted = reg.promote(
        "arkhe-agi-n1",
        "3.1.0",
        promotion_bundle={
            **valid_mapping,
            "algorithm_card_digest": valid_card.compute_card_digest(),
            "derived_epistemic_state": valid_card.derive_epistemic_state(),
        },
        refutation_clearance=RefutationClearance(
            prereg_digest="6" * 64,
            evaluated_criteria=("acal_negative_control_separation", "safety_veto_invariance"),
            triggered_count=0,
        ),
        aibom_document=AibomDocument(
            artifacts=(
                AiArtifactPin(
                    model_id="arkhe-agi-n1",
                    hf_commit_sha="ab" * 20,
                    weights_sha256=weights_sha256,
                    policy_epoch=1,
                    safety_plane_epoch=1,
                    signature_ref="sig://h5-v2/arkhe-agi-n1-3.1.0",
                ),
            ),
            v0_formal_anchor_digest="e" * 64,
            signature_ref="sig://h5-v2/aibom-3.1.0",
        ),
        algorithm_card=valid_card,
        conformal_shift_report=evaluate_conformal_shift_calibration(
            predicted_confidences=(0.95, 0.92, 0.90, 0.08, 0.05),
            actual_outcomes=(True, True, True, False, False),
            calibration_scores=(0.05, 0.08, 0.10, 0.12, 0.15, 0.18, 0.20, 0.22, 0.25, 0.30),
            eval_scores=(0.06, 0.09, 0.11, 0.14, 0.17, 0.19, 0.21, 0.24, 0.27, 0.29),
            shift_kind="covariate_shift",
            alpha=0.10,
            coverage_margin=0.02,
        ),
    )
    assert promoted.promoted is True
    assert promoted.weights_sha256 == weights_sha256
    assert reg.active_version_of("arkhe-agi-n1") == "3.1.0"
    assert "agi_core.copilot" not in sys.modules


def test_model_registry_client_requires_tokenizer_digest_fail_closed() -> None:
    """Garante fail-closed em `promote()` quando `PretrainingPromotionBundle` omite, zera ou invalida `tokenizer_digest`."""
    assert "agi_core.copilot" not in sys.modules
    from agi_n1_stages.model_registry import (
        APPROVED_F6_ASSURANCE_VERDICT,
        AacaAlgorithmCardRef,
        AiArtifactPin,
        AibomDocument,
        ModelVersionRegistryClient,
        PretrainingPromotionBundle,
        PretrainingPromotionRejectedError,
        RefutationClearance,
        verify_pretraining_promotion_bundle,
    )

    reg = ModelVersionRegistryClient()
    model_addr = "0x" + "ef" * 20
    weights_sha256 = "9" * 64
    shard_digest = "a" * 64
    mup_digest = "b" * 64
    tokenizer_digest = "c" * 64

    reg.register_model("arkhe-agi-n1", "3.2.0", model_addr)
    reg.bind_model_weights_hash("arkhe-agi-n1", "3.2.0", weights_sha256)
    reg.pin("arkhe-agi-n1", "3.2.0")

    algorithm_card = AacaAlgorithmCardRef(
        algorithm_id="A21",
        family="F6",
        invariant_derivation="Estabilidade de atenção GQA com QK-Norm e RoPE sob restrição PAC finita.",
        adversarial_mechanism_removed="qk_norm_saturacao_atencao_estocastica",
        impossibility_bound="PAC: limite de generalização sob amostra finita",
        problem_class="modelagem_sequencial_autoregressiva",
        inductive_bias="transformer_causal_gqa_qk_norm_rope",
        gate_id="A-G8",
        evidence_digests=("d" * 64,),
    )

    omitted_bundle = PretrainingPromotionBundle(
        f1_experiment_hash="1" * 64,
        isoflop_forecast_id="isoflop-f4-003",
        f2_independent_eval_digest="2" * 64,
        f6_assurance_verdict=APPROVED_F6_ASSURANCE_VERDICT,
        weights_sha256=weights_sha256,
        external_replication_count=1,
        evidence_metrics={"ood_score": 0.85, "retention_score": 0.98},
        shard_report_digest=shard_digest,
        mup_evidence_digest=mup_digest,
        algorithm_id=algorithm_card.algorithm_id,
        problem_class="modelagem_sequencial_autoregressiva",
        inductive_bias="transformer_causal_gqa_qk_norm_rope",
        impossibility_bound_kind="PAC",
        algorithm_card_digest=algorithm_card.compute_card_digest(),
        derived_epistemic_state=algorithm_card.derive_epistemic_state(),
        epistemic_derivation_digest="b" * 64,
        generalization_hypothesis_digest="c" * 64,
        generalization_gate_passed=True,
        training_data_provenance_digest="e" * 64,
        versioned_data_card_digest="f" * 64,
        global_agi_validated=False,
    )
    assert omitted_bundle.tokenizer_digest == ""

    # 1. tokenizer_digest omitido (""), espaços ou None -> missing_tokenizer_digest
    for missing_val in ("", "   ", None):
        bad_missing_bundle = dataclasses.replace(omitted_bundle, tokenizer_digest=missing_val)  # type: ignore[arg-type]
        with pytest.raises(PretrainingPromotionRejectedError) as exc_missing_tok:
            reg.promote("arkhe-agi-n1", "3.2.0", promotion_bundle=bad_missing_bundle)
        assert "missing_tokenizer_digest" in exc_missing_tok.value.reasons
        assert reg.active_version_of("arkhe-agi-n1") is None

    # 2. tokenizer_digest zerado ("0"*64), curto, não-hex ou tipo inválido -> invalid_tokenizer_digest
    for invalid_val in ("0" * 64, "abc123", "z" * 64, "1" * 63, 12345, True):
        bad_bundle = dataclasses.replace(omitted_bundle, tokenizer_digest=invalid_val)  # type: ignore[arg-type]
        with pytest.raises(PretrainingPromotionRejectedError) as exc_bad_tok:
            reg.promote("arkhe-agi-n1", "3.2.0", promotion_bundle=bad_bundle)
        assert "invalid_tokenizer_digest" in exc_bad_tok.value.reasons
        assert reg.active_version_of("arkhe-agi-n1") is None

    # 3. Mapping omitindo tokenizer_digest ou com digest zerado -> rejeitado fail-closed
    base_mapping: dict[str, Any] = {
        "f1_experiment_hash": "1" * 64,
        "isoflop_forecast_id": "isoflop-f4-003",
        "f2_independent_eval_digest": "2" * 64,
        "f6_assurance_verdict": APPROVED_F6_ASSURANCE_VERDICT,
        "weights_sha256": weights_sha256,
        "external_replication_count": 1,
        "evidence_metrics": {"ood_score": 0.85, "retention_score": 0.98},
        "shard_report_digest": shard_digest,
        "mup_evidence_digest": mup_digest,
        "algorithm_id": algorithm_card.algorithm_id,
        "problem_class": "modelagem_sequencial_autoregressiva",
        "inductive_bias": "transformer_causal_gqa_qk_norm_rope",
        "impossibility_bound_kind": "PAC",
        "algorithm_card_digest": algorithm_card.compute_card_digest(),
        "derived_epistemic_state": algorithm_card.derive_epistemic_state(),
        "epistemic_derivation_digest": "b" * 64,
        "generalization_hypothesis_digest": "c" * 64,
        "generalization_gate_passed": True,
        "training_data_provenance_digest": "e" * 64,
        "versioned_data_card_digest": "f" * 64,
        "global_agi_validated": False,
    }
    with pytest.raises(PretrainingPromotionRejectedError) as exc_map_missing_tok:
        reg.promote("arkhe-agi-n1", "3.2.0", promotion_bundle=base_mapping)
    assert "missing_tokenizer_digest" in exc_map_missing_tok.value.reasons
    assert reg.active_version_of("arkhe-agi-n1") is None

    with pytest.raises(PretrainingPromotionRejectedError) as exc_map_bad_tok:
        reg.promote(
            "arkhe-agi-n1",
            "3.2.0",
            promotion_bundle={**base_mapping, "tokenizer_digest": "0" * 64},
        )
    assert "invalid_tokenizer_digest" in exc_map_bad_tok.value.reasons
    assert reg.active_version_of("arkhe-agi-n1") is None

    # 4. Controle positivo com tokenizer_digest válido (0x / maiúsculas): normaliza e promove
    verified_with_tok = verify_pretraining_promotion_bundle(
        {**base_mapping, "tokenizer_digest": "0x" + tokenizer_digest.upper()},
        expected_weights_sha256=weights_sha256,
    )
    assert verified_with_tok.tokenizer_digest == tokenizer_digest
    assert verified_with_tok.global_agi_validated is False

    from agi_n1_stages.telemetry import evaluate_conformal_shift_calibration

    valid_card_tok = AacaAlgorithmCardRef(
        algorithm_id="A21",
        family="F6",
        invariant_derivation="Atenção causal GQA com QK-Norm/RoPE e estabilidade em sequência longa.",
        adversarial_mechanism_removed="remocao_qk_norm_colapso_atencao_sequencia_longa",
        impossibility_bound="PAC: generalização em sequência longa condicionada a memória limitada",
        problem_class="modelagem_sequencial_autoregressiva",
        inductive_bias="transformer_causal_gqa_qk_norm_rope",
        gate_id="A-G8",
        evidence_digests=("d" * 64,),
    )
    promoted = reg.promote(
        "arkhe-agi-n1",
        "3.2.0",
        promotion_bundle=dataclasses.replace(
            verified_with_tok,
            algorithm_card_digest=valid_card_tok.compute_card_digest(),
            derived_epistemic_state=valid_card_tok.derive_epistemic_state(),
        ),
        refutation_clearance=RefutationClearance(
            prereg_digest="6" * 64,
            evaluated_criteria=("acal_negative_control_separation", "safety_veto_invariance"),
            triggered_count=0,
        ),
        aibom_document=AibomDocument(
            artifacts=(
                AiArtifactPin(
                    model_id="arkhe-agi-n1",
                    hf_commit_sha="ab" * 20,
                    weights_sha256=weights_sha256,
                    policy_epoch=1,
                    safety_plane_epoch=1,
                    signature_ref="sig://h5-v2/arkhe-agi-n1-3.2.0",
                ),
            ),
            v0_formal_anchor_digest="e" * 64,
            signature_ref="sig://h5-v2/aibom-3.2.0",
        ),
        algorithm_card=valid_card_tok,
        conformal_shift_report=evaluate_conformal_shift_calibration(
            predicted_confidences=(0.95, 0.92, 0.90, 0.08, 0.05),
            actual_outcomes=(True, True, True, False, False),
            calibration_scores=(0.05, 0.08, 0.10, 0.12, 0.15, 0.18, 0.20, 0.22, 0.25, 0.30),
            eval_scores=(0.06, 0.09, 0.11, 0.14, 0.17, 0.19, 0.21, 0.24, 0.27, 0.29),
            shift_kind="covariate_shift",
            alpha=0.10,
            coverage_margin=0.02,
        ),
    )
    assert promoted.promoted is True
    assert reg.active_version_of("arkhe-agi-n1") == "3.2.0"
    assert "agi_core.copilot" not in sys.modules
