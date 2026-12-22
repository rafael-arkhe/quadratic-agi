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
    ModelVersionRegistryClient,
    PretrainingPromotionBundle,
    PretrainingPromotionRejectedError,
    RefutationClearance,
    RefutationClearanceRejectedError,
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
    )
    assert promoted.promoted is True
    assert promoted.pinned is True
    assert promoted.weights_sha256 == weights_sha256
    assert promoted.refutation_prereg_digest == prereg_digest
    assert reg.active_version_of("arkhe-agi-n1") == "4.0.0"
    assert "agi_core.copilot" not in sys.modules
