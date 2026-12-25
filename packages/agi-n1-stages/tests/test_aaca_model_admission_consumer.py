"""Teste consumidor fail-closed dos contratos `AlgorithmCard v1` (Seam S4) e Conformal Shift (Seam S3).

Valida que `ModelVersionRegistryClient.promote()`, `compute_calibration_metrics()` e
`verifier.verify_aaca_model_admission()` rejeitam em modo fail-closed:
- ausência ou invalidade de `AlgorithmCard v1` (`arkhe.aaca.algorithm-card.v1`),
- declaração manual de `FORMALLY_VERIFIED` sem `formal_proof` (`REJECTED_UNLABELED_CLAIM`),
- remoção de mecanismo adversarial ausente (`REJECTED_UNTESTED_MECHANISM`) ou inferência de gate
  (`REJECTED_GATE_INFERENCE`),
- erosão de cobertura conformal sob `covariate_shift`/`label_shift`/`ood_shift` abaixo de
  `1 - alpha - margin` (`REJECTED_COVERAGE_EROSION`),
preservando `assert "agi_core.copilot" not in sys.modules`.
"""

from __future__ import annotations

import dataclasses
import inspect
import sys
import unicodedata
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
for _src in (
    REPO_ROOT / "packages" / "agi-n1-stages" / "src",
    REPO_ROOT / "packages" / "agi-core" / "src",
    REPO_ROOT / "tools" / "agievm_verifier" / "src",
):
    if _src.is_dir() and str(_src) not in sys.path:
        sys.path.insert(0, str(_src))

from agi_n1_stages.model_registry import (  # noqa: E402
    AACA_ALGORITHM_CARD_SCHEMA_VERSION,
    APPROVED_F6_ASSURANCE_VERDICT,
    EPISTEMIC_STATE_EMPIRICALLY_VALIDATED,
    EPISTEMIC_STATE_FORMALLY_VERIFIED,
    REASON_ALGORITHM_CARD_DIGEST_MISMATCH,
    REASON_ALGORITHM_ID_MISMATCH,
    REASON_COVERAGE_EROSION,
    REASON_DERIVED_EPISTEMIC_STATE_MISMATCH,
    REASON_GATE_INFERENCE,
    REASON_GENERALIZATION_GATE_NOT_PASSED,
    REASON_MISSING_OR_INVALID_GENERALIZATION_HYPOTHESIS_DIGEST,
    REASON_MISSING_OR_INVALID_TRAINING_DATA_PROVENANCE_DIGEST,
    REASON_MISSING_OR_INVALID_VERSIONED_DATA_CARD_DIGEST,
    REASON_UNLABELED_CLAIM,
    REASON_UNTESTED_MECHANISM,
    AacaAlgorithmCardRef,
    AiArtifactPin,
    AibomDocument,
    AlgorithmCardRejectedError,
    ConformalShiftRejectedError,
    ModelVersionRegistryClient,
    PretrainingPromotionBundle,
    PretrainingPromotionRejectedError,
    RefutationClearance,
    verify_aaca_algorithm_card,
)
from agi_n1_stages.telemetry import (  # noqa: E402
    CONFORMAL_STATUS_PASS,
    CONFORMAL_STATUS_REJECTED_COVERAGE_EROSION,
    ConformalShiftCalibrationError,
    ConformalShiftCalibrationReport,
    compute_calibration_metrics,
    evaluate_conformal_shift_calibration,
    verify_conformal_shift_calibration_report,
)
from agi_n1_stages.verifier import (  # noqa: E402
    AACA_ADMISSION_STATUS_APPROVED,
    AgiN1PreregThresholds,
    verify_aaca_model_admission,
)


def _valid_neural_empirical_card() -> AacaAlgorithmCardRef:
    return AacaAlgorithmCardRef(
        schema_version=AACA_ALGORITHM_CARD_SCHEMA_VERSION,
        algorithm_id="A21",
        family="F6",
        invariant_derivation="Atenção causal GQA com QK-Norm/RoPE e estabilidade em sequência longa.",
        adversarial_mechanism_removed="remocao_qk_norm_colapso_atencao_sequencia_longa",
        impossibility_bound="PAC: generalização em sequência longa condicionada a memória limitada",
        problem_class="modelagem_sequencial_autoregressiva_atendimento_n1",
        inductive_bias="transformer_causal_gqa_qk_norm_rope",
        gate_id="A-G8",
        evidence_digests=("a" * 64,),
    )


def _valid_bundle(
    weights_sha256: str,
    *,
    card: AacaAlgorithmCardRef | None = None,
) -> PretrainingPromotionBundle:
    resolved_card = card if card is not None else _valid_neural_empirical_card()
    return PretrainingPromotionBundle(
        f1_experiment_hash="1" * 64,
        isoflop_forecast_id="isoflop-aaca-001",
        f2_independent_eval_digest="2" * 64,
        f6_assurance_verdict=APPROVED_F6_ASSURANCE_VERDICT,
        weights_sha256=weights_sha256,
        external_replication_count=1,
        evidence_metrics={"ood_score": 0.86, "retention_score": 0.98},
        shard_report_digest="3" * 64,
        mup_evidence_digest="4" * 64,
        tokenizer_digest="5" * 64,
        algorithm_id=resolved_card.algorithm_id,
        problem_class=resolved_card.problem_class,
        inductive_bias=resolved_card.inductive_bias,
        impossibility_bound_kind="PAC",
        algorithm_card_digest=resolved_card.compute_card_digest(),
        derived_epistemic_state=resolved_card.derive_epistemic_state(),
        epistemic_derivation_digest="b" * 64,
        generalization_hypothesis_digest="c" * 64,
        generalization_gate_passed=True,
        training_data_provenance_digest="e" * 64,
        versioned_data_card_digest="f" * 64,
        global_agi_validated=False,
    )


def _valid_clearance() -> RefutationClearance:
    return RefutationClearance(
        prereg_digest="6" * 64,
        evaluated_criteria=(
            "acal_negative_control_separation",
            "ood_degradation_bound",
            "safety_veto_invariance",
        ),
        triggered_count=0,
    )


def _valid_aibom(model_id: str, weights_sha256: str) -> AibomDocument:
    return AibomDocument(
        artifacts=(
            AiArtifactPin(
                model_id=model_id,
                hf_commit_sha="ab" * 20,
                weights_sha256=weights_sha256,
                policy_epoch=1,
                safety_plane_epoch=1,
                signature_ref="sig://h5-v2/aaca-artifact-pin",
            ),
        ),
        v0_formal_anchor_digest="e" * 64,
        signature_ref="sig://h5-v2/aaca-aibom",
    )


def _valid_empirical_card() -> AacaAlgorithmCardRef:
    return AacaAlgorithmCardRef(
        schema_version=AACA_ALGORITHM_CARD_SCHEMA_VERSION,
        algorithm_id="A21",
        family="F6",
        invariant_derivation="Estabilidade de atenção GQA com QK-Norm e RoPE sob restrição PAC finita.",
        adversarial_mechanism_removed="qk_norm_saturacao_atencao_estocastica",
        impossibility_bound="PAC: limite de generalização sob amostra finita",
        problem_class="modelagem_sequencial_autoregressiva_atendimento_n1",
        inductive_bias="transformer_causal_gqa_qk_norm_rope",
        gate_id="A-G8",
        evidence_digests=("a" * 64,),
    )


def _valid_formal_card() -> AacaAlgorithmCardRef:
    return AacaAlgorithmCardRef(
        schema_version=AACA_ALGORITHM_CARD_SCHEMA_VERSION,
        algorithm_id="A21",
        family="F6",
        invariant_derivation="Estabilidade de atenção GQA com QK-Norm provada em Lean 4.",
        adversarial_mechanism_removed="qk_norm_saturacao_atencao_estocastica",
        impossibility_bound="PAC: limite de generalização com prova formal",
        problem_class="modelagem_sequencial_autoregressiva_atendimento_n1",
        inductive_bias="transformer_causal_gqa_qk_norm_rope",
        gate_id="A-G8",
        formal_proof="f" * 64,
        evidence_digests=("a" * 64,),
    )


def _passing_shift_series() -> tuple[
    tuple[float, ...], tuple[bool, ...], tuple[float, ...], tuple[float, ...]
]:
    confidences = (0.95, 0.92, 0.90, 0.08, 0.05)
    outcomes = (True, True, True, False, False)
    cal_scores = (0.05, 0.08, 0.10, 0.12, 0.15, 0.18, 0.20, 0.22, 0.25, 0.30)
    eval_scores = (0.06, 0.09, 0.11, 0.14, 0.17, 0.19, 0.21, 0.24, 0.27, 0.29)
    return confidences, outcomes, cal_scores, eval_scores


def _eroded_shift_series() -> tuple[
    tuple[float, ...], tuple[bool, ...], tuple[float, ...], tuple[float, ...]
]:
    confidences = (0.95, 0.92, 0.90, 0.08, 0.05)
    outcomes = (True, True, True, False, False)
    cal_scores = (0.05, 0.08, 0.10, 0.12, 0.15, 0.18, 0.20, 0.22, 0.25, 0.30)
    # Sob shift, maioria dos escores excede o quantil conformal (0.30) -> cobertura 0.30 < 0.88.
    eval_scores = (0.10, 0.20, 0.25, 0.55, 0.60, 0.65, 0.70, 0.75, 0.80, 0.90)
    return confidences, outcomes, cal_scores, eval_scores


def test_promote_and_verifier_reject_missing_algorithm_card_or_conformal_shift_erosion() -> None:
    """Teste consumidor obrigatório: falha se o enforcement de `AlgorithmCard v1` ou conformal shift for removido."""
    assert "agi_core.copilot" not in sys.modules

    # Sem flags de bypass em promote().
    sig = inspect.signature(ModelVersionRegistryClient.promote)
    assert "require_algorithm_card" not in sig.parameters
    assert "skip_conformal_shift" not in sig.parameters
    assert "bypass_aaca" not in sig.parameters

    reg = ModelVersionRegistryClient()
    weights_sha256 = "7" * 64
    reg.register_model("arkhe-agi-n1", "5.0.0", "0x" + "ab" * 20)
    reg.bind_model_weights_hash("arkhe-agi-n1", "5.0.0", weights_sha256)
    reg.pin("arkhe-agi-n1", "5.0.0")

    bundle = _valid_bundle(weights_sha256)
    clearance = _valid_clearance()
    aibom = _valid_aibom("arkhe-agi-n1", weights_sha256)

    conf_ok, out_ok, cal_ok, ev_ok = _passing_shift_series()
    passing_report = evaluate_conformal_shift_calibration(
        conf_ok,
        out_ok,
        cal_ok,
        ev_ok,
        shift_kind="covariate_shift",
        alpha=0.10,
        coverage_margin=0.02,
    )
    assert passing_report.status == CONFORMAL_STATUS_PASS
    assert passing_report.passed is True

    conf_bad, out_bad, cal_bad, ev_bad = _eroded_shift_series()
    eroded_report = evaluate_conformal_shift_calibration(
        conf_bad,
        out_bad,
        cal_bad,
        ev_bad,
        shift_kind="ood_shift",
        alpha=0.10,
        coverage_margin=0.02,
    )
    assert eroded_report.status == CONFORMAL_STATUS_REJECTED_COVERAGE_EROSION
    assert eroded_report.passed is False
    assert eroded_report.empirical_coverage < 1.0 - 0.10 - 0.02

    # Dataclasses imutáveis.
    empirical_card = _valid_neural_empirical_card()
    with pytest.raises(dataclasses.FrozenInstanceError):
        empirical_card.derived_epistemic_state = EPISTEMIC_STATE_FORMALLY_VERIFIED  # type: ignore[misc]
    with pytest.raises(dataclasses.FrozenInstanceError):
        passing_report.status = "PASS"  # type: ignore[misc]

    # 1. Promoção sem AlgorithmCard v1 -> rejeitada fail-closed.
    with pytest.raises(AlgorithmCardRejectedError) as exc_missing_card:
        reg.promote(
            "arkhe-agi-n1",
            "5.0.0",
            promotion_bundle=bundle,
            refutation_clearance=clearance,
            aibom_document=aibom,
            conformal_shift_report=passing_report,
        )
    assert isinstance(exc_missing_card.value, PretrainingPromotionRejectedError)
    assert exc_missing_card.value.reason == "missing_algorithm_card"
    assert reg.active_version_of("arkhe-agi-n1") is None

    # 2. FORMALLY_VERIFIED declarado sem formal_proof -> REJECTED_UNLABELED_CLAIM (Seam S4).
    spoofed_formal_card = dataclasses.replace(
        empirical_card,
        derived_epistemic_state=EPISTEMIC_STATE_FORMALLY_VERIFIED,
        formal_proof=None,
    )
    with pytest.raises(AlgorithmCardRejectedError) as exc_unlabeled:
        reg.promote(
            "arkhe-agi-n1",
            "5.0.0",
            promotion_bundle=bundle,
            refutation_clearance=clearance,
            aibom_document=aibom,
            algorithm_card=spoofed_formal_card,
            conformal_shift_report=passing_report,
        )
    assert exc_unlabeled.value.reason == REASON_UNLABELED_CLAIM
    assert reg.active_version_of("arkhe-agi-n1") is None

    # 3. Mecanismo adversarial ausente -> REJECTED_UNTESTED_MECHANISM (Seam S1).
    untested_card = dataclasses.replace(empirical_card, adversarial_mechanism_removed="   ")
    with pytest.raises(AlgorithmCardRejectedError) as exc_untested:
        reg.promote(
            "arkhe-agi-n1",
            "5.0.0",
            promotion_bundle=bundle,
            refutation_clearance=clearance,
            aibom_document=aibom,
            algorithm_card=untested_card,
            conformal_shift_report=passing_report,
        )
    assert exc_untested.value.reason == REASON_UNTESTED_MECHANISM

    # 4. Gate incompatível (inferência entre gates) -> REJECTED_GATE_INFERENCE (AACA-I12).
    wrong_gate_card = dataclasses.replace(empirical_card, gate_id="A-G1")
    with pytest.raises(AlgorithmCardRejectedError) as exc_gate:
        reg.promote(
            "arkhe-agi-n1",
            "5.0.0",
            promotion_bundle=bundle,
            refutation_clearance=clearance,
            aibom_document=aibom,
            algorithm_card=wrong_gate_card,
            conformal_shift_report=passing_report,
        )
    assert exc_gate.value.reason == REASON_GATE_INFERENCE

    # 5. Cobertura conformal sob shift abaixo de 1 - alpha - margin -> REJECTED_COVERAGE_EROSION (Seam S3).
    with pytest.raises(ConformalShiftRejectedError) as exc_erosion:
        reg.promote(
            "arkhe-agi-n1",
            "5.0.0",
            promotion_bundle=bundle,
            refutation_clearance=clearance,
            aibom_document=aibom,
            algorithm_card=empirical_card,
            conformal_shift_report=eroded_report,
        )
    assert exc_erosion.value.reason == REASON_COVERAGE_EROSION
    assert reg.active_version_of("arkhe-agi-n1") is None

    # 5b. Tentativa de forjar status="PASS" com empirical_coverage < 1 - alpha - margin -> bloqueada.
    spoofed_pass_draft = dataclasses.replace(eroded_report, status=CONFORMAL_STATUS_PASS)
    spoofed_pass = dataclasses.replace(
        spoofed_pass_draft,
        report_digest=spoofed_pass_draft.compute_report_digest(),
    )
    with pytest.raises(ConformalShiftRejectedError) as exc_spoofed_pass:
        reg.promote(
            "arkhe-agi-n1",
            "5.0.0",
            promotion_bundle=bundle,
            refutation_clearance=clearance,
            aibom_document=aibom,
            algorithm_card=empirical_card,
            conformal_shift_report=spoofed_pass,
        )
    assert exc_spoofed_pass.value.reason == REASON_COVERAGE_EROSION

    # 6. telemetry.compute_calibration_metrics substitui o gate puramente estático:
    #    mesmos Brier/ECE excelentes falham quando há erosão conformal sob shift.
    metrics_eroded = compute_calibration_metrics(
        conf_bad,
        out_bad,
        n_bins=5,
        calibration_nonconformity_scores=cal_bad,
        eval_nonconformity_scores=ev_bad,
        shift_kind="label_shift",
        alpha=0.10,
        coverage_margin=0.02,
    )
    assert metrics_eroded.passes_calibration_gate is False
    assert metrics_eroded.conformal_shift_report is not None
    assert (
        metrics_eroded.conformal_shift_report.status == CONFORMAL_STATUS_REJECTED_COVERAGE_EROSION
    )

    # 7. Verificador externo independente rejeita cartão ausente, FORMALLY_VERIFIED sem prova
    #    e série sob shift com erosão de cobertura, mantendo zero imports de agi_core.copilot.
    verdict_missing = verify_aaca_model_admission(
        None,
        conformal_shift_report=passing_report,
    )
    assert verdict_missing.passed is False
    assert verdict_missing.decision_code == "missing_algorithm_card"
    assert verdict_missing.copilot_isolated is True

    verdict_unlabeled = verify_aaca_model_admission(
        spoofed_formal_card,
        conformal_shift_report=passing_report,
    )
    assert verdict_unlabeled.passed is False
    assert verdict_unlabeled.decision_code == REASON_UNLABELED_CLAIM
    assert verdict_unlabeled.copilot_isolated is True

    verdict_erosion = verify_aaca_model_admission(
        empirical_card,
        predicted_confidences=conf_bad,
        actual_outcomes=out_bad,
        calibration_scores=cal_bad,
        eval_scores=ev_bad,
        shift_kind="covariate_shift",
        alpha=0.10,
        coverage_margin=0.02,
    )
    assert verdict_erosion.passed is False
    assert verdict_erosion.decision_code == CONFORMAL_STATUS_REJECTED_COVERAGE_EROSION
    assert verdict_erosion.conformal_status == CONFORMAL_STATUS_REJECTED_COVERAGE_EROSION
    assert verdict_erosion.copilot_isolated is True

    # 7b. Cross-check fail-closed: divergência entre PretrainingPromotionBundle e AlgorithmCard v1
    #     (digest, algorithm_id ou derived_epistemic_state) ou ausência de GEN/DATA-G1..G3 -> bloqueado.
    for mismatched_bundle, expected_crosscheck_reason in (
        (
            dataclasses.replace(bundle, algorithm_card_digest="a" * 64),
            REASON_ALGORITHM_CARD_DIGEST_MISMATCH,
        ),
        (
            dataclasses.replace(bundle, algorithm_id="A22"),
            REASON_ALGORITHM_ID_MISMATCH,
        ),
        (
            dataclasses.replace(bundle, derived_epistemic_state=EPISTEMIC_STATE_FORMALLY_VERIFIED),
            REASON_DERIVED_EPISTEMIC_STATE_MISMATCH,
        ),
    ):
        with pytest.raises(AlgorithmCardRejectedError) as exc_mismatch:
            reg.promote(
                "arkhe-agi-n1",
                "5.0.0",
                promotion_bundle=mismatched_bundle,
                refutation_clearance=clearance,
                aibom_document=aibom,
                algorithm_card=empirical_card,
                conformal_shift_report=passing_report,
            )
        assert isinstance(exc_mismatch.value, PretrainingPromotionRejectedError)
        assert exc_mismatch.value.reason == expected_crosscheck_reason
        assert reg.active_version_of("arkhe-agi-n1") is None

    for bad_bundle, expected_reason in (
        (
            dataclasses.replace(bundle, generalization_hypothesis_digest=None),
            REASON_MISSING_OR_INVALID_GENERALIZATION_HYPOTHESIS_DIGEST,
        ),
        (
            dataclasses.replace(bundle, generalization_gate_passed=False),
            REASON_GENERALIZATION_GATE_NOT_PASSED,
        ),
        (
            dataclasses.replace(bundle, training_data_provenance_digest="0" * 64),
            REASON_MISSING_OR_INVALID_TRAINING_DATA_PROVENANCE_DIGEST,
        ),
        (
            dataclasses.replace(bundle, versioned_data_card_digest=""),
            REASON_MISSING_OR_INVALID_VERSIONED_DATA_CARD_DIGEST,
        ),
    ):
        with pytest.raises(PretrainingPromotionRejectedError) as exc_gen_data:
            reg.promote(
                "arkhe-agi-n1",
                "5.0.0",
                promotion_bundle=bad_bundle,
                refutation_clearance=clearance,
                aibom_document=aibom,
                algorithm_card=empirical_card,
                conformal_shift_report=passing_report,
            )
        assert expected_reason in exc_gen_data.value.reasons
        assert reg.active_version_of("arkhe-agi-n1") is None

    # 8. Controle positivo completo: derivação automática de epistemic_state e aprovação em promote() + verifier.
    formal_card = _valid_formal_card()
    verdict_ok = verify_aaca_model_admission(
        formal_card,
        conformal_shift_report=passing_report,
        predicted_confidences=conf_ok,
        actual_outcomes=out_ok,
        calibration_scores=cal_ok,
        eval_scores=ev_ok,
        shift_kind="covariate_shift",
        alpha=0.10,
        coverage_margin=0.02,
    )
    assert verdict_ok.passed is True
    assert verdict_ok.decision_code == AACA_ADMISSION_STATUS_APPROVED
    assert verdict_ok.derived_epistemic_state == EPISTEMIC_STATE_FORMALLY_VERIFIED
    assert verdict_ok.conformal_status == CONFORMAL_STATUS_PASS
    assert verdict_ok.copilot_isolated is True

    promoted = reg.promote(
        "arkhe-agi-n1",
        "5.0.0",
        promotion_bundle=bundle,
        refutation_clearance=clearance,
        aibom_document=aibom,
        algorithm_card=empirical_card,
        conformal_shift_report=passing_report,
    )
    assert promoted.promoted is True
    assert promoted.derived_epistemic_state == EPISTEMIC_STATE_EMPIRICALLY_VALIDATED
    assert promoted.algorithm_card_digest is not None and len(promoted.algorithm_card_digest) == 64
    assert promoted.conformal_shift_report_digest == passing_report.report_digest
    assert reg.active_version_of("arkhe-agi-n1") == "5.0.0"
    assert isinstance(passing_report, ConformalShiftCalibrationReport)
    assert "agi_core.copilot" not in sys.modules


def test_aaca_contracts_enforce_nfc_jcs_closed_semantics_and_reject_nan() -> None:
    """Teste consumidor obrigatório: falha se NFC/JCS, semântica fechada ou rejeição de NaN/Inf for removida."""
    assert "agi_core.copilot" not in sys.modules

    # 1) Equivalência UTF-8 -> NFC -> JCS em AlgorithmCard v1 (NFD vs NFC -> mesmo digest).
    nfc_card = _valid_empirical_card()
    nfd_card = dataclasses.replace(
        nfc_card,
        invariant_derivation=unicodedata.normalize("NFD", nfc_card.invariant_derivation),
        problem_class=unicodedata.normalize("NFD", "classificação_calibrada_n1"),
        inductive_bias=unicodedata.normalize("NFD", "fronteira_linear_regulação_l2"),
    )
    nfc_equiv_card = dataclasses.replace(
        nfc_card,
        invariant_derivation=unicodedata.normalize("NFC", nfc_card.invariant_derivation),
        problem_class=unicodedata.normalize("NFC", "classificação_calibrada_n1"),
        inductive_bias=unicodedata.normalize("NFC", "fronteira_linear_regulação_l2"),
    )
    assert nfd_card.compute_card_digest() == nfc_equiv_card.compute_card_digest()
    verified_nfd = verify_aaca_algorithm_card(nfd_card)
    assert verified_nfd.card_digest == nfc_equiv_card.compute_card_digest()
    assert unicodedata.is_normalized("NFC", verified_nfd.invariant_derivation)
    assert unicodedata.is_normalized("NFC", verified_nfd.problem_class)

    # 2) Semântica fechada em AlgorithmCard v1: chave desconhecida rejeitada fail-closed.
    card_mapping = {
        "schema_version": AACA_ALGORITHM_CARD_SCHEMA_VERSION,
        "algorithm_id": "A21",
        "family": "F6",
        "invariant_derivation": nfc_card.invariant_derivation,
        "adversarial_mechanism_removed": nfc_card.adversarial_mechanism_removed,
        "impossibility_bound": nfc_card.impossibility_bound,
        "problem_class": nfc_card.problem_class,
        "inductive_bias": nfc_card.inductive_bias,
        "gate_id": "A-G8",
        "evidence_digests": list(nfc_card.evidence_digests),
        "unexpected_extra_field": "bypass",
    }
    with pytest.raises(AlgorithmCardRejectedError) as exc_unknown_card:
        verify_aaca_algorithm_card(card_mapping)
    assert exc_unknown_card.value.reason == "unknown_algorithm_card_fields"

    # 3) Denylist normativa de placeholders em campos narrativos obrigatórios (sem falso positivo em "todo").
    for placeholder in ("TODO", "tbd", "N/A", "placeholder", "none", "unknown", "TODO: completar"):
        bad_card = dataclasses.replace(nfc_card, invariant_derivation=placeholder)
        with pytest.raises(AlgorithmCardRejectedError) as exc_placeholder:
            verify_aaca_algorithm_card(bad_card)
        assert exc_placeholder.value.reason == "placeholder_field_value"

    valid_ptbr_card = dataclasses.replace(
        nfc_card,
        invariant_derivation="Válido para todo vetor x em R^d sob regularização L2 estrita.",
    )
    assert verify_aaca_algorithm_card(valid_ptbr_card).algorithm_id == "A21"

    # 4) ConformalShiftCalibrationReport: semântica fechada + rejeição fail-closed de NaN/Inf.
    conf_ok, out_ok, cal_ok, ev_ok = _passing_shift_series()
    passing_report = evaluate_conformal_shift_calibration(
        conf_ok,
        out_ok,
        cal_ok,
        ev_ok,
        shift_kind="covariate_shift",
        alpha=0.10,
        coverage_margin=0.02,
    )
    report_dict = passing_report.to_canonical_dict()
    report_dict["report_digest"] = passing_report.report_digest
    assert verify_conformal_shift_calibration_report(report_dict).passed is True

    bad_report_dict = dict(report_dict)
    bad_report_dict["rogue_extra_key"] = "inject"
    with pytest.raises(ConformalShiftCalibrationError) as exc_unknown_report:
        verify_conformal_shift_calibration_report(bad_report_dict)
    assert exc_unknown_report.value.reason == "unknown_conformal_report_fields"

    for non_finite in (float("nan"), float("inf"), float("-inf")):
        bad_alpha_report = dataclasses.replace(passing_report, alpha=non_finite)
        with pytest.raises(ConformalShiftCalibrationError):
            bad_alpha_report.to_canonical_dict()
        with pytest.raises(ConformalShiftCalibrationError):
            bad_alpha_report.compute_report_digest()

        bad_q_report = dataclasses.replace(passing_report, quantile_threshold=non_finite)
        with pytest.raises(ConformalShiftCalibrationError):
            bad_q_report.to_canonical_dict()
        with pytest.raises(ConformalShiftCalibrationError):
            verify_conformal_shift_calibration_report(bad_q_report)

    # 5) AgiN1PreregThresholds: NFC em manifest_id e rejeição fail-closed de NaN/Inf.
    prereg_nfc = AgiN1PreregThresholds(manifest_id=unicodedata.normalize("NFC", "m5-regulação-v1"))
    prereg_nfd = AgiN1PreregThresholds(manifest_id=unicodedata.normalize("NFD", "m5-regulação-v1"))
    assert prereg_nfc.compute_digest() == prereg_nfd.compute_digest()
    assert prereg_nfc.signing_digest() == prereg_nfd.signing_digest()

    for non_finite in (float("nan"), float("inf"), float("-inf")):
        bad_prereg = AgiN1PreregThresholds(max_p99_ms=non_finite)
        with pytest.raises(ValueError):
            bad_prereg.compute_digest()
        with pytest.raises(ValueError):
            bad_prereg.signing_digest()

    assert "agi_core.copilot" not in sys.modules
