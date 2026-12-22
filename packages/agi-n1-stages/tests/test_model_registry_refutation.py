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
    AiArtifactPin,
    AibomDocument,
    AibomVerificationError,
    ModelVersionRegistryClient,
    PretrainingPromotionBundle,
    PretrainingPromotionRejectedError,
    RefutationClearance,
    RefutationClearanceRejectedError,
    verify_aibom_document,
    verify_refutation_clearance,
)


def _valid_bundle(weights_sha256: str) -> PretrainingPromotionBundle:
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
    pin = AiArtifactPin(
        model_id=model_id,
        hf_commit_sha=hf_commit_sha,
        weights_sha256=weights_sha256,
        policy_epoch=1,
        safety_plane_epoch=1,
        signature_ref="sig://h5-v2/arkhe-agi-n1.sig",
        artifact_kind="model",
        artifact_uri=f"https://huggingface.co/arkhe-os/arkhe-agi-n1/resolve/{hf_commit_sha}/weights.safetensors",
    )
    doc = AibomDocument(
        artifacts=(pin,),
        v0_formal_anchor_digest="e" * 64,
        signature_ref="sig://h5-v2/arkhe-agi-n1.aibom.sig",
        ring0_fs_state="consumed",
    )
    return dataclasses.replace(doc, aibom_digest=doc.compute_aibom_digest())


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

    valid_aibom = _valid_aibom("arkhe-agi-n1@4.0.0", weights_sha256)
    promoted = reg.promote(
        "arkhe-agi-n1",
        "4.0.0",
        promotion_bundle=bundle,
        refutation_clearance=valid_mapping,
        aibom_document=valid_aibom,
    )
    assert promoted.promoted is True
    assert promoted.pinned is True
    assert promoted.weights_sha256 == weights_sha256
    assert promoted.refutation_prereg_digest == prereg_digest
    assert promoted.aibom_digest == valid_aibom.aibom_digest
    assert reg.active_version_of("arkhe-agi-n1") == "4.0.0"
    assert "agi_core.copilot" not in sys.modules


def test_promote_blocks_missing_or_invalid_aibom_document() -> None:
    """Teste consumidor fail-closed: falha se o portão `AibomDocument` (`A1/GOV3/GOV4`, `H5 -> V2`) for removido de `promote()`."""
    assert "agi_core.copilot" not in sys.modules

    reg = ModelVersionRegistryClient()
    model_addr = "0x" + "cd" * 20
    weights_sha256 = "8" * 64
    prereg_digest = "b" * 64
    hf_sha = "fc0ef23de33480a2b0a4e9606562f4ddb438aaf4"

    reg.register_model("arkhe-agi-n1", "4.1.0", model_addr)
    reg.bind_model_weights_hash("arkhe-agi-n1", "4.1.0", weights_sha256)
    reg.pin("arkhe-agi-n1", "4.1.0")

    bundle = _valid_bundle(weights_sha256)
    clearance = _valid_clearance(prereg_digest)
    valid_aibom = _valid_aibom("arkhe-agi-n1@4.1.0", weights_sha256, hf_commit_sha=hf_sha)

    # 1. Omissão de aibom_document ou None com require_aibom=True (padrão) -> bloqueado fail-closed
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

    # 2. hf_commit_sha mutável / curto / zerado -> bloqueado
    for bad_sha in ("main", "0" * 40, "abc123"):
        bad_pin = dataclasses.replace(
            valid_aibom.artifacts[0], hf_commit_sha=bad_sha, artifact_uri=None
        )
        bad_doc = dataclasses.replace(valid_aibom, artifacts=(bad_pin,), aibom_digest=None)
        with pytest.raises(AibomVerificationError) as exc_sha:
            reg.promote(
                "arkhe-agi-n1",
                "4.1.0",
                promotion_bundle=bundle,
                refutation_clearance=clearance,
                aibom_document=bad_doc,
            )
        assert exc_sha.value.reason in {"invalid_hf_commit_sha", "zero_hf_commit_sha"}
        assert reg.active_version_of("arkhe-agi-n1") is None

    # 3. Dual-epoch inválido (policy_epoch <= 0 ou safety_plane_epoch <= 0) -> bloqueado
    bad_epoch_pin = dataclasses.replace(valid_aibom.artifacts[0], safety_plane_epoch=0)
    bad_epoch_doc = dataclasses.replace(valid_aibom, artifacts=(bad_epoch_pin,), aibom_digest=None)
    with pytest.raises(AibomVerificationError) as exc_epoch:
        reg.promote(
            "arkhe-agi-n1",
            "4.1.0",
            promotion_bundle=bundle,
            refutation_clearance=clearance,
            aibom_document=bad_epoch_doc,
        )
    assert exc_epoch.value.reason == "invalid_safety_plane_epoch"
    assert reg.active_version_of("arkhe-agi-n1") is None

    # 4. artifact_uri mutável (/resolve/main/) -> bloqueado
    mutable_uri_pin = dataclasses.replace(
        valid_aibom.artifacts[0],
        artifact_uri="https://huggingface.co/arkhe-os/arkhe-agi-n1/resolve/main/weights.safetensors",
    )
    mutable_uri_doc = dataclasses.replace(
        valid_aibom, artifacts=(mutable_uri_pin,), aibom_digest=None
    )
    with pytest.raises(AibomVerificationError) as exc_uri:
        reg.promote(
            "arkhe-agi-n1",
            "4.1.0",
            promotion_bundle=bundle,
            refutation_clearance=clearance,
            aibom_document=mutable_uri_doc,
        )
    assert exc_uri.value.reason == "mutable_artifact_uri_forbidden"
    assert reg.active_version_of("arkhe-agi-n1") is None

    # 5. Estado FS 'in-flight' (não 'consumed') no handoff H5 <-> FS -> bloqueado para GOV4
    inflight_doc = dataclasses.replace(valid_aibom, ring0_fs_state="in-flight", aibom_digest=None)
    with pytest.raises(AibomVerificationError) as exc_fs:
        reg.promote(
            "arkhe-agi-n1",
            "4.1.0",
            promotion_bundle=bundle,
            refutation_clearance=clearance,
            aibom_document=inflight_doc,
        )
    assert exc_fs.value.reason == "ring0_fs_not_consumed"
    assert reg.active_version_of("arkhe-agi-n1") is None

    # 6. Cadeia offline_verifier_path divergente de H5 -> V2 -> bloqueado
    bad_chain_doc = dataclasses.replace(
        valid_aibom, offline_verifier_path="H5 -> ONLINE", aibom_digest=None
    )
    with pytest.raises(AibomVerificationError) as exc_chain:
        reg.promote(
            "arkhe-agi-n1",
            "4.1.0",
            promotion_bundle=bundle,
            refutation_clearance=clearance,
            aibom_document=bad_chain_doc,
        )
    assert exc_chain.value.reason == "invalid_offline_verifier_path"
    assert reg.active_version_of("arkhe-agi-n1") is None

    # 7. weights_sha256 no AIBOM divergente do modelo pinado -> bloqueado
    wrong_weights_pin = dataclasses.replace(valid_aibom.artifacts[0], weights_sha256="9" * 64)
    wrong_weights_doc = dataclasses.replace(
        valid_aibom, artifacts=(wrong_weights_pin,), aibom_digest=None
    )
    with pytest.raises(AibomVerificationError) as exc_pin_mismatch:
        reg.promote(
            "arkhe-agi-n1",
            "4.1.0",
            promotion_bundle=bundle,
            refutation_clearance=clearance,
            aibom_document=wrong_weights_doc,
        )
    assert exc_pin_mismatch.value.reason == "aibom_artifact_pin_mismatch"
    assert reg.active_version_of("arkhe-agi-n1") is None

    # 8. aibom_digest adulterado -> bloqueado
    tampered_digest_doc = dataclasses.replace(valid_aibom, aibom_digest="f" * 64)
    with pytest.raises(AibomVerificationError) as exc_digest:
        reg.promote(
            "arkhe-agi-n1",
            "4.1.0",
            promotion_bundle=bundle,
            refutation_clearance=clearance,
            aibom_document=tampered_digest_doc,
        )
    assert exc_digest.value.reason == "aibom_digest_mismatch"
    assert reg.active_version_of("arkhe-agi-n1") is None

    # 9. Controle positivo com Mapping JSON (verificação offline H5 -> V2 sem rede)
    aibom_mapping = {
        **valid_aibom.to_canonical_dict(),
        "aibom_digest": valid_aibom.aibom_digest,
    }
    parsed_doc, verified_digest = verify_aibom_document(
        aibom_mapping,
        expected_model_id="arkhe-agi-n1@4.1.0",
        expected_weights_sha256=weights_sha256,
    )
    assert isinstance(parsed_doc, AibomDocument)
    assert verified_digest == valid_aibom.aibom_digest

    promoted = reg.promote(
        "arkhe-agi-n1",
        "4.1.0",
        promotion_bundle=bundle,
        refutation_clearance=clearance,
        aibom_document=aibom_mapping,
    )
    assert promoted.promoted is True
    assert promoted.aibom_digest == verified_digest
    assert reg.active_version_of("arkhe-agi-n1") == "4.1.0"
    assert "agi_core.copilot" not in sys.modules
