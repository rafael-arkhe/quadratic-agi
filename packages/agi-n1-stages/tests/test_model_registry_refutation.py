"""Testes consumidores de exigência fail-closed de `RefutationClearance` em `ModelVersionRegistryClient.promote()`."""

from __future__ import annotations

import dataclasses
import sys
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
for _src in (
    REPO_ROOT / "packages" / "agi-n1-stages" / "src",
    REPO_ROOT / "packages" / "agi-core" / "src",
):
    if _src.is_dir() and str(_src) not in sys.path:
        sys.path.insert(0, str(_src))

from agi_n1_stages.model_registry import (  # noqa: E402
    APPROVED_F6_ASSURANCE_VERDICT,
    EPISTEMIC_STATE_EMPIRICALLY_VALIDATED,
    EPISTEMIC_STATE_FORMALLY_VERIFIED,
    REASON_ALGORITHM_CARD_DIGEST_MISMATCH,
    REASON_ALGORITHM_ID_MISMATCH,
    REASON_DERIVED_EPISTEMIC_STATE_MISMATCH,
    REASON_GENERALIZATION_GATE_NOT_PASSED,
    REASON_INVALID_ALGORITHM_CARD_FIELDS,
    REASON_INVALID_NEURAL_ALGORITHM_ID,
    REASON_MISSING_ALGORITHM_CARD_V1,
    REASON_MISSING_OR_INVALID_GENERALIZATION_HYPOTHESIS_DIGEST,
    REASON_MISSING_OR_INVALID_TRAINING_DATA_PROVENANCE_DIGEST,
    REASON_MISSING_OR_INVALID_VERSIONED_DATA_CARD_DIGEST,
    REASON_UNVERIFIED_OR_SELF_DECLARED_EPISTEMIC_STATE,
    AacaAlgorithmCardRef,
    AiArtifactPin,
    AibomDocument,
    AibomVerificationError,
    AlgorithmCardRejectedError,
    ModelVersionRegistryClient,
    PretrainingPromotionBundle,
    PretrainingPromotionRejectedError,
    RefutationClearance,
    RefutationClearanceRejectedError,
    verify_aibom_document,
    verify_refutation_clearance,
)
from agi_n1_stages.telemetry import (  # noqa: E402
    ConformalShiftCalibrationReport,
    evaluate_conformal_shift_calibration,
)


def _valid_algorithm_card() -> AacaAlgorithmCardRef:
    return AacaAlgorithmCardRef(
        algorithm_id="A21",
        family="F6",
        invariant_derivation="Atenção causal GQA com QK-Norm/RoPE e estabilidade em sequência longa.",
        adversarial_mechanism_removed="remocao_qk_norm_colapso_atencao_sequencia_longa",
        impossibility_bound="PAC: generalização em sequência longa condicionada a memória limitada",
        problem_class="modelagem_sequencial_autoregressiva_atendimento_n1",
        inductive_bias="transformer_causal_gqa_qk_norm_rope",
        gate_id="A-G8",
        evidence_digests=("d" * 64,),
    )


def _valid_bundle(
    weights_sha256: str,
    *,
    card: AacaAlgorithmCardRef | None = None,
) -> PretrainingPromotionBundle:
    resolved_card = card if card is not None else _valid_algorithm_card()
    return PretrainingPromotionBundle(
        f1_experiment_hash="1" * 64,
        isoflop_forecast_id="isoflop-refutation-001",
        f2_independent_eval_digest="2" * 64,
        f6_assurance_verdict=APPROVED_F6_ASSURANCE_VERDICT,
        weights_sha256=weights_sha256,
        external_replication_count=1,
        evidence_metrics={"ood_score": 0.85, "retention_score": 0.98},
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


def _valid_clearance(prereg_digest: str = "6" * 64) -> RefutationClearance:
    return RefutationClearance(
        prereg_digest=prereg_digest,
        evaluated_criteria=(
            "acal_negative_control_separation",
            "ood_degradation_bound",
            "safety_veto_invariance",
        ),
        triggered_count=0,
    )


def _valid_aibom(
    model_id: str,
    weights_sha256: str,
    *,
    hf_commit_sha: str = "fc0ef23de33480a2b0a4e9606562f4ddb438aaf4",
) -> AibomDocument:
    return AibomDocument(
        artifacts=(
            AiArtifactPin(
                model_id=model_id,
                hf_commit_sha=hf_commit_sha,
                weights_sha256=weights_sha256,
                policy_epoch=1,
                safety_plane_epoch=1,
                signature_ref="sig://h5-v2/artifact-pin",
                artifact_uri=f"https://huggingface.co/arkhe-os/{model_id}/resolve/{hf_commit_sha}/model.safetensors",
            ),
        ),
        v0_formal_anchor_digest="e" * 64,
        signature_ref="sig://h5-v2/aibom-doc",
    )


def _valid_conformal_report() -> ConformalShiftCalibrationReport:
    return evaluate_conformal_shift_calibration(
        predicted_confidences=(0.95, 0.92, 0.90, 0.08, 0.05),
        actual_outcomes=(True, True, True, False, False),
        calibration_scores=(0.05, 0.08, 0.10, 0.12, 0.15, 0.18, 0.20, 0.22, 0.25, 0.30),
        eval_scores=(0.06, 0.09, 0.11, 0.14, 0.17, 0.19, 0.21, 0.24, 0.27, 0.29),
        shift_kind="covariate_shift",
        alpha=0.10,
        coverage_margin=0.02,
    )


def test_blocks_promote_without_cleared_refutation_criteria() -> None:
    """Garante fail-closed em `promote()` exigindo `RefutationClearance` válido e sem critérios acionados.

    Se o enforcement de `RefutationClearance` for removido ou enfraquecido, este teste falha imediatamente.
    """
    assert "agi_core.copilot" not in sys.modules

    reg = ModelVersionRegistryClient()
    model_addr = "0x" + "de" * 20
    weights_sha256 = "7" * 64
    prereg_digest = "a" * 64

    reg.register_model("arkhe-agi-n1", "4.0.0", model_addr)
    reg.bind_model_weights_hash("arkhe-agi-n1", "4.0.0", weights_sha256)
    reg.pin("arkhe-agi-n1", "4.0.0")

    bundle = _valid_bundle(weights_sha256)
    valid_clearance = _valid_clearance(prereg_digest)

    # 0. Dataclass imutável: mutação direta em memória deve falhar.
    with pytest.raises(dataclasses.FrozenInstanceError):
        valid_clearance.triggered_count = 1  # type: ignore[misc]

    # 1. Promoção omitindo `refutation_clearance` ou passando `None` -> bloqueada fail-closed.
    with pytest.raises(RefutationClearanceRejectedError) as exc_missing:
        reg.promote("arkhe-agi-n1", "4.0.0", promotion_bundle=bundle)
    assert isinstance(exc_missing.value, PretrainingPromotionRejectedError)
    assert exc_missing.value.reason == "missing_refutation_clearance"
    assert reg.active_version_of("arkhe-agi-n1") is None

    with pytest.raises(RefutationClearanceRejectedError) as exc_none:
        reg.promote(
            "arkhe-agi-n1",
            "4.0.0",
            promotion_bundle=bundle,
            refutation_clearance=None,
        )
    assert exc_none.value.reason == "missing_refutation_clearance"
    assert reg.active_version_of("arkhe-agi-n1") is None

    # 2. `prereg_digest` ausente ou inválido (all-zero, curto, não-hex) -> bloqueado.
    for missing_digest in ("", "   "):
        bad = dataclasses.replace(valid_clearance, prereg_digest=missing_digest)
        with pytest.raises(RefutationClearanceRejectedError) as exc_digest:
            reg.promote(
                "arkhe-agi-n1",
                "4.0.0",
                promotion_bundle=bundle,
                refutation_clearance=bad,
            )
        assert "missing_prereg_digest" in exc_digest.value.reasons
        assert reg.active_version_of("arkhe-agi-n1") is None

    for invalid_digest in ("0" * 64, "abc123", "z" * 64, "1" * 63):
        bad = dataclasses.replace(valid_clearance, prereg_digest=invalid_digest)
        with pytest.raises(RefutationClearanceRejectedError) as exc_digest:
            reg.promote(
                "arkhe-agi-n1",
                "4.0.0",
                promotion_bundle=bundle,
                refutation_clearance=bad,
            )
        assert "invalid_prereg_digest" in exc_digest.value.reasons
        assert reg.active_version_of("arkhe-agi-n1") is None

    # 3. `evaluated_criteria` vazio, string simples ou com critério vazio -> bloqueado.
    empty_criteria = dataclasses.replace(valid_clearance, evaluated_criteria=())
    with pytest.raises(RefutationClearanceRejectedError) as exc_empty_criteria:
        reg.promote(
            "arkhe-agi-n1",
            "4.0.0",
            promotion_bundle=bundle,
            refutation_clearance=empty_criteria,
        )
    assert "missing_evaluated_criteria" in exc_empty_criteria.value.reasons
    assert reg.active_version_of("arkhe-agi-n1") is None

    for bad_criteria in ("acal_negative_control_separation", ("",), ("valid_criterion", "   ")):
        bad = dataclasses.replace(valid_clearance, evaluated_criteria=bad_criteria)  # type: ignore[arg-type]
        with pytest.raises(RefutationClearanceRejectedError) as exc_bad_criteria:
            reg.promote(
                "arkhe-agi-n1",
                "4.0.0",
                promotion_bundle=bundle,
                refutation_clearance=bad,
            )
        assert "invalid_evaluated_criteria" in exc_bad_criteria.value.reasons
        assert reg.active_version_of("arkhe-agi-n1") is None

    # 4. `triggered_count > 0`, negativo ou booleano (`False`/`True`) -> bloqueado.
    triggered = dataclasses.replace(valid_clearance, triggered_count=1)
    with pytest.raises(RefutationClearanceRejectedError) as exc_triggered:
        reg.promote(
            "arkhe-agi-n1",
            "4.0.0",
            promotion_bundle=bundle,
            refutation_clearance=triggered,
        )
    assert "refutation_criteria_triggered" in exc_triggered.value.reasons
    assert reg.active_version_of("arkhe-agi-n1") is None

    for invalid_count in (-1, False, True, "0"):
        bad = dataclasses.replace(valid_clearance, triggered_count=invalid_count)  # type: ignore[arg-type]
        with pytest.raises(RefutationClearanceRejectedError) as exc_count:
            reg.promote(
                "arkhe-agi-n1",
                "4.0.0",
                promotion_bundle=bundle,
                refutation_clearance=bad,
            )
        assert "invalid_triggered_count" in exc_count.value.reasons
        assert reg.active_version_of("arkhe-agi-n1") is None

    # 5. Mapping com critério acionado ou campos ausentes -> bloqueado.
    bad_mapping: dict[str, Any] = {
        "prereg_digest": prereg_digest,
        "evaluated_criteria": ["acal_negative_control_separation"],
        "triggered_count": 2,
    }
    with pytest.raises(RefutationClearanceRejectedError) as exc_map_triggered:
        reg.promote(
            "arkhe-agi-n1",
            "4.0.0",
            promotion_bundle=bundle,
            refutation_clearance=bad_mapping,
        )
    assert "refutation_criteria_triggered" in exc_map_triggered.value.reasons
    assert reg.active_version_of("arkhe-agi-n1") is None

    # 6. Controle positivo com Mapping (normalizando prefixo `0x` e maiúsculas).
    valid_mapping: dict[str, Any] = {
        "prereg_digest": "0x" + prereg_digest.upper(),
        "evaluated_criteria": [
            " acal_negative_control_separation ",
            "ood_degradation_bound",
            "acal_negative_control_separation",
        ],
        "triggered_count": 0,
    }
    verified = verify_refutation_clearance(valid_mapping)
    assert verified.prereg_digest == prereg_digest
    assert verified.evaluated_criteria == (
        "acal_negative_control_separation",
        "ood_degradation_bound",
    )
    assert verified.triggered_count == 0

    promoted = reg.promote(
        "arkhe-agi-n1",
        "4.0.0",
        promotion_bundle=bundle,
        refutation_clearance=valid_mapping,
        aibom_document=_valid_aibom("arkhe-agi-n1", weights_sha256),
        algorithm_card=_valid_algorithm_card(),
        conformal_shift_report=_valid_conformal_report(),
    )
    assert promoted.promoted is True
    assert promoted.pinned is True
    assert promoted.weights_sha256 == weights_sha256
    assert promoted.refutation_prereg_digest == prereg_digest
    assert promoted.aibom_digest is not None and len(promoted.aibom_digest) == 64
    assert reg.active_version_of("arkhe-agi-n1") == "4.0.0"
    assert "agi_core.copilot" not in sys.modules


def test_promote_blocks_missing_or_invalid_aibom_document() -> None:
    """Teste consumidor fail-closed: falha se o portão `AibomDocument` (`A1/GOV3/GOV4`, `H5 -> V2`) for removido de `promote()`."""
    assert "agi_core.copilot" not in sys.modules

    reg = ModelVersionRegistryClient()
    model_addr = "0x" + "ab" * 20
    weights_sha256 = "8" * 64
    hf_sha = "fc0ef23de33480a2b0a4e9606562f4ddb438aaf4"

    reg.register_model("arkhe-agi-n1", "4.1.0", model_addr)
    reg.bind_model_weights_hash("arkhe-agi-n1", "4.1.0", weights_sha256)
    reg.pin("arkhe-agi-n1", "4.1.0")

    bundle = _valid_bundle(weights_sha256)
    clearance = _valid_clearance()
    valid_doc = _valid_aibom("arkhe-agi-n1", weights_sha256, hf_commit_sha=hf_sha)

    # 1. Ausência de aibom_document (obrigatório sem flag de bypass) -> bloqueado fail-closed
    with pytest.raises(AibomVerificationError) as exc_missing:
        reg.promote(
            "arkhe-agi-n1",
            "4.1.0",
            promotion_bundle=bundle,
            refutation_clearance=clearance,
        )
    assert isinstance(exc_missing.value, PretrainingPromotionRejectedError)
    assert exc_missing.value.reason == "missing_aibom_document"
    assert reg.active_version_of("arkhe-agi-n1") is None

    # 1b. Tentativa de bypass com require_aibom=False -> rejeitada com TypeError (flag removida)
    for candidate_doc in (None, valid_doc):
        with pytest.raises(TypeError):
            reg.promote(  # type: ignore[call-arg]
                "arkhe-agi-n1",
                "4.1.0",
                promotion_bundle=bundle,
                refutation_clearance=clearance,
                aibom_document=candidate_doc,
                require_aibom=False,
            )
        assert reg.active_version_of("arkhe-agi-n1") is None

    # 2. Tipo inválido -> bloqueado
    with pytest.raises(AibomVerificationError) as exc_type:
        reg.promote(
            "arkhe-agi-n1",
            "4.1.0",
            promotion_bundle=bundle,
            refutation_clearance=clearance,
            aibom_document="not-an-aibom",  # type: ignore[arg-type]
        )
    assert exc_type.value.reason == "invalid_aibom_document"
    assert reg.active_version_of("arkhe-agi-n1") is None

    # 3. hf_commit_sha mutável ("main"), zerado ou curto -> bloqueado
    for bad_sha in ("main", "0" * 40, "abc123"):
        bad_hf_pin = dataclasses.replace(valid_doc.artifacts[0], hf_commit_sha=bad_sha)
        with pytest.raises(AibomVerificationError) as exc_hf:
            reg.promote(
                "arkhe-agi-n1",
                "4.1.0",
                promotion_bundle=bundle,
                refutation_clearance=clearance,
                aibom_document=dataclasses.replace(valid_doc, artifacts=(bad_hf_pin,)),
            )
        assert exc_hf.value.reason == "invalid_hf_commit_sha"
        assert reg.active_version_of("arkhe-agi-n1") is None

    # 4. artifact_uri com /resolve/main/ -> bloqueado
    bad_uri_pin = dataclasses.replace(
        valid_doc.artifacts[0],
        artifact_uri="https://huggingface.co/arkhe-os/arkhe-agi-n1/resolve/main/model.safetensors",
    )
    with pytest.raises(AibomVerificationError) as exc_uri:
        reg.promote(
            "arkhe-agi-n1",
            "4.1.0",
            promotion_bundle=bundle,
            refutation_clearance=clearance,
            aibom_document=dataclasses.replace(valid_doc, artifacts=(bad_uri_pin,)),
        )
    assert exc_uri.value.reason == "mutable_artifact_uri_forbidden"

    # 5. dual-epoch inválido (policy_epoch=0 ou safety_plane_epoch=0) -> bloqueado
    bad_epoch_pin = dataclasses.replace(valid_doc.artifacts[0], policy_epoch=0)
    with pytest.raises(AibomVerificationError) as exc_epoch:
        reg.promote(
            "arkhe-agi-n1",
            "4.1.0",
            promotion_bundle=bundle,
            refutation_clearance=clearance,
            aibom_document=dataclasses.replace(valid_doc, artifacts=(bad_epoch_pin,)),
        )
    assert exc_epoch.value.reason == "invalid_policy_epoch"

    bad_safety_epoch_pin = dataclasses.replace(valid_doc.artifacts[0], safety_plane_epoch=0)
    with pytest.raises(AibomVerificationError) as exc_safety_epoch:
        reg.promote(
            "arkhe-agi-n1",
            "4.1.0",
            promotion_bundle=bundle,
            refutation_clearance=clearance,
            aibom_document=dataclasses.replace(valid_doc, artifacts=(bad_safety_epoch_pin,)),
        )
    assert exc_safety_epoch.value.reason == "invalid_safety_plane_epoch"
    assert reg.active_version_of("arkhe-agi-n1") is None

    # 6. Estado FS 'in-flight' (GOV4 exige 'consumed') -> bloqueado
    with pytest.raises(AibomVerificationError) as exc_fs:
        reg.promote(
            "arkhe-agi-n1",
            "4.1.0",
            promotion_bundle=bundle,
            refutation_clearance=clearance,
            aibom_document=dataclasses.replace(valid_doc, ring0_fs_state="in-flight"),
        )
    assert exc_fs.value.reason == "ring0_fs_not_consumed"

    # 7. offline_verifier_path divergente de 'H5 -> V2' -> bloqueado
    with pytest.raises(AibomVerificationError) as exc_verifier:
        reg.promote(
            "arkhe-agi-n1",
            "4.1.0",
            promotion_bundle=bundle,
            refutation_clearance=clearance,
            aibom_document=dataclasses.replace(valid_doc, offline_verifier_path="ONLINE"),
        )
    assert exc_verifier.value.reason == "invalid_offline_verifier_path"

    # 8. weights_sha256 ou model_id divergente no pin -> bloqueado
    wrong_weights_pin = dataclasses.replace(valid_doc.artifacts[0], weights_sha256="9" * 64)
    with pytest.raises(AibomVerificationError) as exc_mismatch:
        reg.promote(
            "arkhe-agi-n1",
            "4.1.0",
            promotion_bundle=bundle,
            refutation_clearance=clearance,
            aibom_document=dataclasses.replace(valid_doc, artifacts=(wrong_weights_pin,)),
        )
    assert exc_mismatch.value.reason == "aibom_artifact_pin_mismatch"

    # 9. aibom_digest declarado divergente -> bloqueado
    with pytest.raises(AibomVerificationError) as exc_digest:
        reg.promote(
            "arkhe-agi-n1",
            "4.1.0",
            promotion_bundle=bundle,
            refutation_clearance=clearance,
            aibom_document=dataclasses.replace(valid_doc, aibom_digest="f" * 64),
        )
    assert exc_digest.value.reason == "aibom_digest_mismatch"
    assert reg.active_version_of("arkhe-agi-n1") is None

    # 10. Controle positivo com Mapping serializado (incluindo aibom_digest canônico) -> promove
    expected_digest = valid_doc.compute_aibom_digest()
    aibom_mapping = {**valid_doc.to_canonical_dict(), "aibom_digest": expected_digest}
    verified_doc, computed_digest = verify_aibom_document(
        aibom_mapping,
        expected_model_id="arkhe-agi-n1",
        expected_weights_sha256=weights_sha256,
    )
    assert computed_digest == expected_digest
    assert verified_doc.offline_verifier_path == "H5 -> V2"

    promoted = reg.promote(
        "arkhe-agi-n1",
        "4.1.0",
        promotion_bundle=bundle,
        refutation_clearance=clearance,
        aibom_document=aibom_mapping,
        algorithm_card=_valid_algorithm_card(),
        conformal_shift_report=_valid_conformal_report(),
    )
    assert promoted.promoted is True
    assert promoted.aibom_digest == expected_digest
    assert reg.active_version_of("arkhe-agi-n1") == "4.1.0"
    assert "agi_core.copilot" not in sys.modules


def test_model_registry_promote_requires_aibom_without_bypass() -> None:
    """Teste consumidor obrigatório: falha se `promote()` aceitar `require_aibom=False` ou `aibom_document=None`."""
    import inspect

    assert "agi_core.copilot" not in sys.modules

    sig = inspect.signature(ModelVersionRegistryClient.promote)
    assert "require_aibom" not in sig.parameters

    reg = ModelVersionRegistryClient()
    model_addr = "0x" + "cd" * 20
    weights_sha256 = "7" * 64

    reg.register_model("arkhe-agi-n1", "4.2.0", model_addr)
    reg.bind_model_weights_hash("arkhe-agi-n1", "4.2.0", weights_sha256)
    reg.pin("arkhe-agi-n1", "4.2.0")

    bundle = _valid_bundle(weights_sha256)
    clearance = _valid_clearance()

    # 1. Tentativa de bypass via require_aibom=False -> rejeitada com TypeError
    with pytest.raises(TypeError):
        reg.promote(  # type: ignore[call-arg]
            "arkhe-agi-n1",
            "4.2.0",
            promotion_bundle=bundle,
            refutation_clearance=clearance,
            aibom_document=None,
            require_aibom=False,
        )
    assert reg.active_version_of("arkhe-agi-n1") is None

    # 2. Ausência de aibom_document -> bloqueada fail-closed com AibomVerificationError
    with pytest.raises(AibomVerificationError) as exc_missing:
        reg.promote(
            "arkhe-agi-n1",
            "4.2.0",
            promotion_bundle=bundle,
            refutation_clearance=clearance,
            aibom_document=None,
        )
    assert exc_missing.value.reason == "missing_aibom_document"
    assert reg.active_version_of("arkhe-agi-n1") is None
    assert "agi_core.copilot" not in sys.modules


def test_promote_rejects_missing_aaca_algorithm_card_or_hypothesis_state() -> None:
    """Teste consumidor obrigatório: promote() rejeita fail-closed AlgorithmCard v1 ausente/inválido, não-neural ou epistemic_state HYPOTHESIS/UNVERIFIED/auto-declarado."""
    import inspect

    assert "agi_core.copilot" not in sys.modules

    sig = inspect.signature(ModelVersionRegistryClient.promote)
    assert "require_algorithm_card" not in sig.parameters
    assert "skip_algorithm_card" not in sig.parameters
    assert "allow_self_declared_epistemic_state" not in sig.parameters

    reg = ModelVersionRegistryClient()
    model_addr = "0x" + "ef" * 20
    weights_sha256 = "7" * 64

    reg.register_model("arkhe-agi-n1", "4.3.0", model_addr)
    reg.bind_model_weights_hash("arkhe-agi-n1", "4.3.0", weights_sha256)
    reg.pin("arkhe-agi-n1", "4.3.0")

    valid_bundle = _valid_bundle(weights_sha256)
    clearance = _valid_clearance()
    aibom = _valid_aibom("arkhe-agi-n1", weights_sha256)

    # 1. Ausência de algorithm_card_digest ou algorithm_id -> bloqueado fail-closed
    for missing_bundle in (
        dataclasses.replace(valid_bundle, algorithm_card_digest=None),
        dataclasses.replace(valid_bundle, algorithm_card_digest="0" * 64),
        dataclasses.replace(valid_bundle, algorithm_id=None),
        dataclasses.replace(valid_bundle, algorithm_id="  "),
    ):
        with pytest.raises(PretrainingPromotionRejectedError) as exc_missing:
            reg.promote(
                "arkhe-agi-n1",
                "4.3.0",
                promotion_bundle=missing_bundle,
                refutation_clearance=clearance,
                aibom_document=aibom,
            )
        assert REASON_MISSING_ALGORITHM_CARD_V1 in exc_missing.value.reasons
        assert reg.active_version_of("arkhe-agi-n1") is None

    # 2. algorithm_id fora da família neural F6 (A19-A22) -> bloqueado fail-closed
    for non_neural_id in ("A3", "A18", "A23"):
        bad_algo_bundle = dataclasses.replace(valid_bundle, algorithm_id=non_neural_id)
        with pytest.raises(PretrainingPromotionRejectedError) as exc_algo:
            reg.promote(
                "arkhe-agi-n1",
                "4.3.0",
                promotion_bundle=bad_algo_bundle,
                refutation_clearance=clearance,
                aibom_document=aibom,
            )
        assert REASON_INVALID_NEURAL_ALGORITHM_ID in exc_algo.value.reasons
        assert reg.active_version_of("arkhe-agi-n1") is None

    # 3. problem_class, inductive_bias vazios ou impossibility_bound_kind inválido -> bloqueado fail-closed
    for bad_fields_bundle in (
        dataclasses.replace(valid_bundle, problem_class="  "),
        dataclasses.replace(valid_bundle, inductive_bias=""),
        dataclasses.replace(valid_bundle, impossibility_bound_kind="INVALID"),
        dataclasses.replace(valid_bundle, impossibility_bound_kind=None),
    ):
        with pytest.raises(PretrainingPromotionRejectedError) as exc_fields:
            reg.promote(
                "arkhe-agi-n1",
                "4.3.0",
                promotion_bundle=bad_fields_bundle,
                refutation_clearance=clearance,
                aibom_document=aibom,
            )
        assert REASON_INVALID_ALGORITHM_CARD_FIELDS in exc_fields.value.reasons
        assert reg.active_version_of("arkhe-agi-n1") is None

    # 4. derived_epistemic_state HYPOTHESIS, UNVERIFIED, auto-declarado ou sem derivation_digest -> bloqueado
    for bad_state in ("HYPOTHESIS", "UNVERIFIED", "SELF_DECLARED", "", None):
        bad_state_bundle = dataclasses.replace(valid_bundle, derived_epistemic_state=bad_state)
        with pytest.raises(PretrainingPromotionRejectedError) as exc_state:
            reg.promote(
                "arkhe-agi-n1",
                "4.3.0",
                promotion_bundle=bad_state_bundle,
                refutation_clearance=clearance,
                aibom_document=aibom,
            )
        assert REASON_UNVERIFIED_OR_SELF_DECLARED_EPISTEMIC_STATE in exc_state.value.reasons
        assert reg.active_version_of("arkhe-agi-n1") is None

    for bad_deriv in (None, "", "0" * 64, "not-a-digest"):
        bad_deriv_bundle = dataclasses.replace(valid_bundle, epistemic_derivation_digest=bad_deriv)
        with pytest.raises(PretrainingPromotionRejectedError) as exc_deriv:
            reg.promote(
                "arkhe-agi-n1",
                "4.3.0",
                promotion_bundle=bad_deriv_bundle,
                refutation_clearance=clearance,
                aibom_document=aibom,
            )
        assert REASON_UNVERIFIED_OR_SELF_DECLARED_EPISTEMIC_STATE in exc_deriv.value.reasons
        assert reg.active_version_of("arkhe-agi-n1") is None

    # 5. Mapping com epistemic_state auto-declarado -> bloqueado fail-closed imediatamente
    card = _valid_algorithm_card()
    base_mapping: dict[str, Any] = {
        "f1_experiment_hash": "1" * 64,
        "isoflop_forecast_id": "isoflop-refutation-001",
        "f2_independent_eval_digest": "2" * 64,
        "f6_assurance_verdict": APPROVED_F6_ASSURANCE_VERDICT,
        "weights_sha256": weights_sha256,
        "external_replication_count": 1,
        "evidence_metrics": {"ood_score": 0.85, "retention_score": 0.98},
        "shard_report_digest": "3" * 64,
        "mup_evidence_digest": "4" * 64,
        "tokenizer_digest": "5" * 64,
        "algorithm_id": card.algorithm_id,
        "problem_class": "modelagem_sequencial_autoregressiva",
        "inductive_bias": "transformer_causal_gqa_qk_norm_rope",
        "impossibility_bound_kind": "PAC",
        "algorithm_card_digest": card.compute_card_digest(),
        "derived_epistemic_state": card.derive_epistemic_state(),
        "epistemic_derivation_digest": "b" * 64,
        "generalization_hypothesis_digest": "c" * 64,
        "generalization_gate_passed": True,
        "training_data_provenance_digest": "e" * 64,
        "versioned_data_card_digest": "f" * 64,
        "global_agi_validated": False,
    }
    for self_declared_key in ("epistemic_state", "self_declared_epistemic_state"):
        with pytest.raises(PretrainingPromotionRejectedError) as exc_self:
            reg.promote(
                "arkhe-agi-n1",
                "4.3.0",
                promotion_bundle={**base_mapping, self_declared_key: "FORMALLY_VERIFIED"},
                refutation_clearance=clearance,
                aibom_document=aibom,
            )
        assert exc_self.value.reason == REASON_UNVERIFIED_OR_SELF_DECLARED_EPISTEMIC_STATE
        assert reg.active_version_of("arkhe-agi-n1") is None

    # 6. Controle positivo: AlgorithmCard v1 neural (A21) + epistemic_state derivado -> promove e registra auditoria
    conformal_report = _valid_conformal_report()
    promoted = reg.promote(
        "arkhe-agi-n1",
        "4.3.0",
        promotion_bundle=valid_bundle,
        refutation_clearance=clearance,
        aibom_document=aibom,
        algorithm_card=card,
        conformal_shift_report=conformal_report,
    )
    assert promoted.promoted is True
    assert promoted.algorithm_id == "A21"
    assert promoted.algorithm_card_digest == card.compute_card_digest()
    assert promoted.derived_epistemic_state == card.derive_epistemic_state()
    assert promoted.epistemic_derivation_digest == "b" * 64
    assert promoted.conformal_shift_report_digest == conformal_report.report_digest
    assert promoted.generalization_hypothesis_digest == "c" * 64
    assert promoted.generalization_gate_passed is True
    assert promoted.training_data_provenance_digest == "e" * 64
    assert promoted.versioned_data_card_digest == "f" * 64
    assert reg.active_version_of("arkhe-agi-n1") == "4.3.0"
    assert "agi_core.copilot" not in sys.modules


def test_promote_enforces_gen_data_gates_and_algorithm_card_crosscheck_fail_closed() -> None:
    """Teste consumidor obrigatório: falha se GEN-G1..G3, DATA-G1..G3 ou cross-check AlgorithmCard for removido."""
    assert "agi_core.copilot" not in sys.modules

    reg = ModelVersionRegistryClient()
    weights_sha256 = "7" * 64
    reg.register_model("arkhe-agi-n1", "4.4.0", "0x" + "1a" * 20)
    reg.bind_model_weights_hash("arkhe-agi-n1", "4.4.0", weights_sha256)
    reg.pin("arkhe-agi-n1", "4.4.0")

    card = _valid_algorithm_card()
    valid_bundle = _valid_bundle(weights_sha256, card=card)
    clearance = _valid_clearance()
    aibom = _valid_aibom("arkhe-agi-n1", weights_sha256)
    conformal_report = _valid_conformal_report()

    # 1. GEN-G1..G3: generalization_hypothesis_digest ausente/inválido -> rejeitado fail-closed
    for bad_gen_digest in (None, "", "   ", "0" * 64, "not-hex", "c" * 63):
        bad_bundle = dataclasses.replace(
            valid_bundle, generalization_hypothesis_digest=bad_gen_digest
        )
        with pytest.raises(PretrainingPromotionRejectedError) as exc_gen:
            reg.promote(
                "arkhe-agi-n1",
                "4.4.0",
                promotion_bundle=bad_bundle,
                refutation_clearance=clearance,
                aibom_document=aibom,
                algorithm_card=card,
                conformal_shift_report=conformal_report,
            )
        assert REASON_MISSING_OR_INVALID_GENERALIZATION_HYPOTHESIS_DIGEST in exc_gen.value.reasons
        assert reg.active_version_of("arkhe-agi-n1") is None

    # 2. GEN-G1..G3: generalization_gate_passed != True (False, None, "true", 1) -> rejeitado fail-closed
    for bad_gate in (False, None, "true", 1):
        bad_bundle = dataclasses.replace(valid_bundle, generalization_gate_passed=bad_gate)  # type: ignore[arg-type]
        with pytest.raises(PretrainingPromotionRejectedError) as exc_gate:
            reg.promote(
                "arkhe-agi-n1",
                "4.4.0",
                promotion_bundle=bad_bundle,
                refutation_clearance=clearance,
                aibom_document=aibom,
                algorithm_card=card,
                conformal_shift_report=conformal_report,
            )
        assert REASON_GENERALIZATION_GATE_NOT_PASSED in exc_gate.value.reasons
        assert reg.active_version_of("arkhe-agi-n1") is None

    # 2b. Mapping com generalization_gate_passed truthy não-booleano ("true", 1) -> rejeitado fail-closed
    base_mapping: dict[str, Any] = {
        "f1_experiment_hash": "1" * 64,
        "isoflop_forecast_id": "isoflop-gen-data-001",
        "f2_independent_eval_digest": "2" * 64,
        "f6_assurance_verdict": APPROVED_F6_ASSURANCE_VERDICT,
        "weights_sha256": weights_sha256,
        "external_replication_count": 1,
        "evidence_metrics": {"ood_score": 0.85, "retention_score": 0.98},
        "shard_report_digest": "3" * 64,
        "mup_evidence_digest": "4" * 64,
        "tokenizer_digest": "5" * 64,
        "algorithm_id": card.algorithm_id,
        "problem_class": card.problem_class,
        "inductive_bias": card.inductive_bias,
        "impossibility_bound_kind": "PAC",
        "algorithm_card_digest": card.compute_card_digest(),
        "derived_epistemic_state": card.derive_epistemic_state(),
        "epistemic_derivation_digest": "b" * 64,
        "generalization_hypothesis_digest": "0x" + ("c" * 64).upper(),
        "generalization_gate_passed": True,
        "training_data_provenance_digest": "0x" + ("e" * 64).upper(),
        "versioned_data_card_digest": "0x" + ("f" * 64).upper(),
        "global_agi_validated": False,
    }
    for non_bool_gate in ("true", 1, False, None):
        with pytest.raises(PretrainingPromotionRejectedError) as exc_map_gate:
            reg.promote(
                "arkhe-agi-n1",
                "4.4.0",
                promotion_bundle={**base_mapping, "generalization_gate_passed": non_bool_gate},
                refutation_clearance=clearance,
                aibom_document=aibom,
                algorithm_card=card,
                conformal_shift_report=conformal_report,
            )
        assert REASON_GENERALIZATION_GATE_NOT_PASSED in exc_map_gate.value.reasons

    # 3. DATA-G1..G3: training_data_provenance_digest ausente/inválido -> rejeitado fail-closed
    for bad_prov in (None, "", "0" * 64, "xyz"):
        bad_bundle = dataclasses.replace(valid_bundle, training_data_provenance_digest=bad_prov)
        with pytest.raises(PretrainingPromotionRejectedError) as exc_prov:
            reg.promote(
                "arkhe-agi-n1",
                "4.4.0",
                promotion_bundle=bad_bundle,
                refutation_clearance=clearance,
                aibom_document=aibom,
                algorithm_card=card,
                conformal_shift_report=conformal_report,
            )
        assert REASON_MISSING_OR_INVALID_TRAINING_DATA_PROVENANCE_DIGEST in exc_prov.value.reasons
        assert reg.active_version_of("arkhe-agi-n1") is None

    # 4. DATA-G1..G3: versioned_data_card_digest ausente/inválido -> rejeitado fail-closed
    for bad_data_card in (None, "", "0" * 64, "1" * 65):
        bad_bundle = dataclasses.replace(valid_bundle, versioned_data_card_digest=bad_data_card)
        with pytest.raises(PretrainingPromotionRejectedError) as exc_dcard:
            reg.promote(
                "arkhe-agi-n1",
                "4.4.0",
                promotion_bundle=bad_bundle,
                refutation_clearance=clearance,
                aibom_document=aibom,
                algorithm_card=card,
                conformal_shift_report=conformal_report,
            )
        assert REASON_MISSING_OR_INVALID_VERSIONED_DATA_CARD_DIGEST in exc_dcard.value.reasons
        assert reg.active_version_of("arkhe-agi-n1") is None

    # 5. Cross-check fail-closed: algorithm_card_digest sintético divergente ("a"*64) -> rejeitado
    mismatched_digest_bundle = dataclasses.replace(valid_bundle, algorithm_card_digest="a" * 64)
    with pytest.raises(AlgorithmCardRejectedError) as exc_digest_mismatch:
        reg.promote(
            "arkhe-agi-n1",
            "4.4.0",
            promotion_bundle=mismatched_digest_bundle,
            refutation_clearance=clearance,
            aibom_document=aibom,
            algorithm_card=card,
            conformal_shift_report=conformal_report,
        )
    assert exc_digest_mismatch.value.reason == REASON_ALGORITHM_CARD_DIGEST_MISMATCH
    assert reg.active_version_of("arkhe-agi-n1") is None

    # 6. Cross-check fail-closed: algorithm_id divergente entre bundle (A22) e card (A21) -> rejeitado
    mismatched_algo_bundle = dataclasses.replace(valid_bundle, algorithm_id="A22")
    with pytest.raises(AlgorithmCardRejectedError) as exc_algo_mismatch:
        reg.promote(
            "arkhe-agi-n1",
            "4.4.0",
            promotion_bundle=mismatched_algo_bundle,
            refutation_clearance=clearance,
            aibom_document=aibom,
            algorithm_card=card,
            conformal_shift_report=conformal_report,
        )
    assert exc_algo_mismatch.value.reason == REASON_ALGORITHM_ID_MISMATCH
    assert reg.active_version_of("arkhe-agi-n1") is None

    # 7. Cross-check fail-closed: derived_epistemic_state divergente (FORMALLY_VERIFIED vs EMPIRICALLY_VALIDATED) -> rejeitado
    mismatched_state_bundle = dataclasses.replace(
        valid_bundle, derived_epistemic_state="FORMALLY_VERIFIED"
    )
    with pytest.raises(AlgorithmCardRejectedError) as exc_state_mismatch:
        reg.promote(
            "arkhe-agi-n1",
            "4.4.0",
            promotion_bundle=mismatched_state_bundle,
            refutation_clearance=clearance,
            aibom_document=aibom,
            algorithm_card=card,
            conformal_shift_report=conformal_report,
        )
    assert exc_state_mismatch.value.reason == REASON_DERIVED_EPISTEMIC_STATE_MISMATCH
    assert reg.active_version_of("arkhe-agi-n1") is None

    # 8. Controle positivo via Mapping (normalizando 0x/maiúsculas) + preservação em pin()/unpin()
    promoted = reg.promote(
        "arkhe-agi-n1",
        "4.4.0",
        promotion_bundle=base_mapping,
        refutation_clearance=clearance,
        aibom_document=aibom,
        algorithm_card=card,
        conformal_shift_report=conformal_report,
    )
    assert promoted.generalization_hypothesis_digest == "c" * 64
    assert promoted.generalization_gate_passed is True
    assert promoted.training_data_provenance_digest == "e" * 64
    assert promoted.versioned_data_card_digest == "f" * 64

    reg.unpin("arkhe-agi-n1")
    after_unpin = reg.resolve("arkhe-agi-n1", "4.4.0")
    assert after_unpin is not None
    assert after_unpin.generalization_hypothesis_digest == "c" * 64
    assert after_unpin.generalization_gate_passed is True
    assert after_unpin.training_data_provenance_digest == "e" * 64
    assert after_unpin.versioned_data_card_digest == "f" * 64

    repinned = reg.pin("arkhe-agi-n1", "4.4.0")
    assert repinned.generalization_hypothesis_digest == "c" * 64
    assert repinned.generalization_gate_passed is True
    assert repinned.training_data_provenance_digest == "e" * 64
    assert repinned.versioned_data_card_digest == "f" * 64
    assert "agi_core.copilot" not in sys.modules


def test_promote_rejects_bundle_algorithm_card_crosscheck_mismatch() -> None:
    """Teste consumidor obrigatório: falha se o cross-check `verified_bundle <-> verified_card` for removido de `promote()`."""
    assert "agi_core.copilot" not in sys.modules

    reg = ModelVersionRegistryClient()
    weights_sha256 = "7" * 64
    reg.register_model("arkhe-agi-n1", "4.4.0", "0x" + "1a" * 20)
    reg.pin("arkhe-agi-n1", "4.4.0")

    empirical_card = _valid_algorithm_card()
    bundle = _valid_bundle(weights_sha256, card=empirical_card)
    clearance = _valid_clearance()
    aibom = _valid_aibom("arkhe-agi-n1", weights_sha256)
    conformal_report = _valid_conformal_report()

    # 1. Divergência isolada em `algorithm_card_digest` -> rejeitada fail-closed.
    wrong_digest_bundle = dataclasses.replace(bundle, algorithm_card_digest="f" * 64)
    with pytest.raises(AlgorithmCardRejectedError) as exc_digest:
        reg.promote(
            "arkhe-agi-n1",
            "4.4.0",
            promotion_bundle=wrong_digest_bundle,
            refutation_clearance=clearance,
            weights_sha256=weights_sha256,
            aibom_document=aibom,
            algorithm_card=empirical_card,
            conformal_shift_report=conformal_report,
        )
    assert isinstance(exc_digest.value, PretrainingPromotionRejectedError)
    assert exc_digest.value.reason == REASON_ALGORITHM_CARD_DIGEST_MISMATCH
    assert exc_digest.value.reasons == (REASON_ALGORITHM_CARD_DIGEST_MISMATCH,)
    assert reg.active_version_of("arkhe-agi-n1") is None
    assert reg.model_weights_hash("arkhe-agi-n1", "4.4.0") is None

    # 2. Divergência em `algorithm_id` (ex.: bundle A21 vs card A20 ou A3) -> rejeitada fail-closed.
    other_neural_card = dataclasses.replace(empirical_card, algorithm_id="A20")
    bundle_matching_digest_wrong_id = dataclasses.replace(
        bundle,
        algorithm_card_digest=other_neural_card.compute_card_digest(),
    )
    with pytest.raises(AlgorithmCardRejectedError) as exc_algo_id:
        reg.promote(
            "arkhe-agi-n1",
            "4.4.0",
            promotion_bundle=bundle_matching_digest_wrong_id,
            refutation_clearance=clearance,
            weights_sha256=weights_sha256,
            aibom_document=aibom,
            algorithm_card=other_neural_card,
            conformal_shift_report=conformal_report,
        )
    assert exc_algo_id.value.reason == REASON_ALGORITHM_ID_MISMATCH
    assert exc_algo_id.value.reasons == (REASON_ALGORITHM_ID_MISMATCH,)
    assert reg.active_version_of("arkhe-agi-n1") is None

    # 3. Divergência isolada em `derived_epistemic_state` -> rejeitada fail-closed.
    for mismatched_state in ("EMPIRICALLY_TESTED", EPISTEMIC_STATE_FORMALLY_VERIFIED):
        wrong_state_bundle = dataclasses.replace(bundle, derived_epistemic_state=mismatched_state)
        with pytest.raises(AlgorithmCardRejectedError) as exc_state:
            reg.promote(
                "arkhe-agi-n1",
                "4.4.0",
                promotion_bundle=wrong_state_bundle,
                refutation_clearance=clearance,
                weights_sha256=weights_sha256,
                aibom_document=aibom,
                algorithm_card=empirical_card,
                conformal_shift_report=conformal_report,
            )
        assert exc_state.value.reason == REASON_DERIVED_EPISTEMIC_STATE_MISMATCH
        assert exc_state.value.reasons == (REASON_DERIVED_EPISTEMIC_STATE_MISMATCH,)
        assert reg.active_version_of("arkhe-agi-n1") is None

    # 4. Divergência simultânea nos 3 campos (bundle A21/digest fake/EMPIRICALLY_TESTED vs card A3) -> acumula todos os 3 motivos sem mutar estado.
    non_neural_card = AacaAlgorithmCardRef(
        algorithm_id="A3",
        family="F1",
        invariant_derivation="Equações de escore X^T(y-p)=0 com regularização L2.",
        adversarial_mechanism_removed="regularizacao_l2_separacao_perfeita",
        impossibility_bound="VC: d+1 sob amostra finita",
        problem_class="classificacao_calibrada_n1",
        inductive_bias="fronteira_linear_calibrada",
        gate_id="A-G2",
        evidence_digests=("d" * 64,),
    )
    triple_mismatch_bundle = dataclasses.replace(
        bundle,
        algorithm_card_digest="f" * 64,
        derived_epistemic_state="EMPIRICALLY_TESTED",
    )
    with pytest.raises(AlgorithmCardRejectedError) as exc_all:
        reg.promote(
            "arkhe-agi-n1",
            "4.4.0",
            promotion_bundle=triple_mismatch_bundle,
            refutation_clearance=clearance,
            weights_sha256=weights_sha256,
            aibom_document=aibom,
            algorithm_card=non_neural_card,
            conformal_shift_report=conformal_report,
        )
    assert exc_all.value.reasons == (
        REASON_ALGORITHM_CARD_DIGEST_MISMATCH,
        REASON_ALGORITHM_ID_MISMATCH,
        REASON_DERIVED_EPISTEMIC_STATE_MISMATCH,
    )
    assert reg.active_version_of("arkhe-agi-n1") is None
    assert reg.model_weights_hash("arkhe-agi-n1", "4.4.0") is None

    # 5. Controle positivo (EMPIRICALLY_VALIDATED) -> promove com vínculo exato.
    promoted_emp = reg.promote(
        "arkhe-agi-n1",
        "4.4.0",
        promotion_bundle=bundle,
        refutation_clearance=clearance,
        weights_sha256=weights_sha256,
        aibom_document=aibom,
        algorithm_card=empirical_card,
        conformal_shift_report=conformal_report,
    )
    assert promoted_emp.promoted is True
    assert promoted_emp.algorithm_id == "A21"
    assert promoted_emp.algorithm_card_digest == empirical_card.compute_card_digest()
    assert promoted_emp.derived_epistemic_state == EPISTEMIC_STATE_EMPIRICALLY_VALIDATED

    # 6. Controle positivo (FORMALLY_VERIFIED com formal_proof válido) -> promove com vínculo exato.
    reg.register_model("arkhe-agi-n1", "4.4.1", "0x" + "1b" * 20)
    reg.bind_model_weights_hash("arkhe-agi-n1", "4.4.1", weights_sha256)
    reg.pin("arkhe-agi-n1", "4.4.1")
    formal_card = dataclasses.replace(empirical_card, formal_proof="c" * 64)
    formal_bundle = _valid_bundle(weights_sha256, card=formal_card)
    promoted_formal = reg.promote(
        "arkhe-agi-n1",
        "4.4.1",
        promotion_bundle=formal_bundle,
        refutation_clearance=clearance,
        aibom_document=aibom,
        algorithm_card=formal_card,
        conformal_shift_report=conformal_report,
    )
    assert promoted_formal.promoted is True
    assert promoted_formal.algorithm_id == "A21"
    assert promoted_formal.algorithm_card_digest == formal_card.compute_card_digest()
    assert promoted_formal.derived_epistemic_state == EPISTEMIC_STATE_FORMALLY_VERIFIED
    assert "agi_core.copilot" not in sys.modules


@pytest.mark.parametrize(
    ("bad_hex_64", "bad_hex_40"),
    [
        ("aa" + (" " * 60) + "bb", "aa" + (" " * 36) + "bb"),
        ("aa" + ("\t" * 60) + "bb", "aa" + ("\t" * 36) + "bb"),
        ("aa" + ("\n" * 60) + "bb", "aa" + ("\n" * 36) + "bb"),
        ("aa" + ("\r\n" * 30) + "bb", "aa" + ("\r\n" * 18) + "bb"),
        ("0x" + "aa" + (" " * 60) + "bb", "0x" + "aa" + (" " * 36) + "bb"),
    ],
)
def test_strict_ascii_hex_rejects_whitespace_padded_digests_in_registry_and_telemetry(
    bad_hex_64: str,
    bad_hex_40: str,
) -> None:
    """Falha fechada: `model_registry` e `telemetry` devem rejeitar digests hex com whitespace ASCII."""
    from agi_n1_stages.model_registry import _normalize_sha256_hex, _require_non_zero_hex
    from agi_n1_stages.telemetry import _normalize_sha256_digest

    with pytest.raises(AibomVerificationError) as exc_64:
        _require_non_zero_hex(bad_hex_64, "sha256", length=64)
    assert exc_64.value.reason == "invalid_sha256"

    with pytest.raises(AibomVerificationError) as exc_40:
        _require_non_zero_hex(bad_hex_40, "hf_commit_sha", length=40)
    assert exc_40.value.reason == "invalid_hf_commit_sha"

    # Consumidor real: AIBOM com commit SHA de 40 chars ou sha256 de 64 chars preenchidos com whitespace.
    bad_aibom_commit = _valid_aibom("arkhe-agi-n1@4.5.0", "a" * 64, hf_commit_sha=bad_hex_40)
    with pytest.raises(AibomVerificationError):
        verify_aibom_document(bad_aibom_commit, expected_weights_sha256="a" * 64)

    bad_aibom_weights = _valid_aibom("arkhe-agi-n1@4.5.0", bad_hex_64)
    with pytest.raises(AibomVerificationError):
        verify_aibom_document(bad_aibom_weights, expected_weights_sha256=bad_hex_64)

    assert _normalize_sha256_hex(bad_hex_64) is None
    assert _normalize_sha256_digest(bad_hex_64) is None
