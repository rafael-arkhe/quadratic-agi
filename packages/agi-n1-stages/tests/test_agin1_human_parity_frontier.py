"""Testes consumidores de paridade humana por estrato e fronteira irregular (jagged frontier) no AGI-N1."""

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
    REPO_ROOT / "tools" / "agievm_verifier" / "src",
):
    if _src.is_dir() and str(_src) not in sys.path:
        sys.path.insert(0, str(_src))

from agi_n1_stages import verifier as n1_verifier  # noqa: E402
from agievm_verifier.agi_n1_receipt_canon import (  # noqa: E402
    ERR_TELEMETRY_AS_PROOF_REJECTED,
)


def test_fails_when_copilot_collapses_on_trivial_human_baseline_cases() -> None:
    """Garante reprovação fail-closed quando o copiloto colapsa em casos triviais apesar de média alta.

    Se o cálculo/gate de paridade por estrato (`AgiN1HumanParityFloor`) for deletado e o
    verificador voltar a olhar apenas `acceptance_rate` médio (> 0.50), este teste DEVE falhar.
    """
    assert "agi_core.copilot" not in sys.modules

    # Cenário de fronteira irregular (jagged frontier):
    # - Média global ponderada de aceite = (9 + 36 + 36) / 100 = 0.81 (muito acima de 0.50)
    # - Latência p99 = 62.0ms (<= 100ms) e rejection_rate = 0.14 (em (0, 0.5))
    # - Mas no estrato trivial de atendimento N1, humanos competentes acertam 95% (19/20)
    #   enquanto o copiloto colapsa para 45% (9/20), com déficit de paridade de 0.50.
    jagged_collapse_metrics: dict[str, Any] = {
        "p50_ms": 18.0,
        "p95_ms": 48.0,
        "p99_ms": 62.0,
        "rejection_rate": 0.14,
        "acceptance_rate": 0.81,
        "strata": [
            {
                "stratum_id": "trivial",
                "sample_count": 20,
                "human_correct": 19,
                "copilot_correct": 9,
                "is_trivial": True,
            },
            {
                "stratum_id": "standard",
                "sample_count": 40,
                "human_correct": 34,
                "copilot_correct": 36,
            },
            {
                "stratum_id": "complex",
                "sample_count": 40,
                "human_correct": 30,
                "copilot_correct": 36,
            },
        ],
    }

    verdict = n1_verifier.verify_m5_metrics(jagged_collapse_metrics)
    assert verdict.passed is False
    assert verdict.decision_code == n1_verifier.M5_STATUS_REJECTED
    assert verdict.copilot_isolated is True
    assert verdict.human_parity_report is not None
    assert verdict.human_parity_report.passed is False
    assert verdict.human_parity_report.aggregate_acceptance_rate == pytest.approx(0.81)
    assert verdict.human_parity_report.worst_trivial_stratum_id == "trivial"
    assert verdict.human_parity_report.worst_trivial_copilot_accuracy == pytest.approx(0.45)
    assert verdict.human_parity_report.max_observed_trivial_gap == pytest.approx(0.50)
    assert any(n1_verifier.M5_ERR_HUMAN_PARITY_COLLAPSE in err for err in verdict.errors)

    # Controle positivo: paridade mantida no estrato trivial e nos demais estratos -> APPROVED.
    robust_parity_metrics: dict[str, Any] = {
        "p50_ms": 18.0,
        "p95_ms": 48.0,
        "p99_ms": 62.0,
        "rejection_rate": 0.14,
        "strata": [
            {
                "stratum_id": "trivial",
                "sample_count": 20,
                "human_correct": 19,
                "copilot_correct": 19,
                "is_trivial": True,
            },
            {
                "stratum_id": "standard",
                "sample_count": 40,
                "human_correct": 34,
                "copilot_correct": 35,
            },
            {
                "stratum_id": "complex",
                "sample_count": 40,
                "human_correct": 30,
                "copilot_correct": 32,
            },
        ],
    }
    verdict_ok = n1_verifier.verify_m5_metrics(robust_parity_metrics)
    assert verdict_ok.passed is True
    assert verdict_ok.decision_code == n1_verifier.M5_STATUS_APPROVED
    assert verdict_ok.errors == ()
    assert verdict_ok.acceptance_rate == pytest.approx(0.86)
    assert verdict_ok.human_parity_report is not None
    assert verdict_ok.human_parity_report.passed is True
    assert verdict_ok.human_parity_report.trivial_strata_count == 1
    assert verdict_ok.human_parity_report.worst_trivial_copilot_accuracy == pytest.approx(0.95)
    assert verdict_ok.copilot_isolated is True
    assert "agi_core.copilot" not in sys.modules


def test_rejects_mislabeled_or_missing_trivial_stratum_fail_closed() -> None:
    """Bloqueia tentativa de ocultar colapso trivial via `is_trivial=False` ou omissão de estrato trivial."""
    assert "agi_core.copilot" not in sys.modules

    # 1. Anti-gaming: estrato com baseline humano >= 0.90 é tratado como trivial mesmo com is_trivial=False.
    mislabeled_metrics: dict[str, Any] = {
        "p99_ms": 55.0,
        "rejection_rate": 0.15,
        "strata": [
            {
                "stratum_id": "reset_senha_simples",
                "sample_count": 20,
                "human_accuracy": 0.95,
                "copilot_accuracy": 0.70,
                "is_trivial": False,
            },
            {
                "stratum_id": "complex",
                "sample_count": 40,
                "human_accuracy": 0.75,
                "copilot_accuracy": 0.85,
            },
        ],
    }
    v_mislabeled = n1_verifier.verify_m5_metrics(mislabeled_metrics)
    assert v_mislabeled.passed is False
    assert any(n1_verifier.M5_ERR_HUMAN_PARITY_COLLAPSE in err for err in v_mislabeled.errors)
    assert v_mislabeled.human_parity_report is not None
    assert v_mislabeled.human_parity_report.trivial_strata_count == 1

    # 2. Omissão completa de estrato trivial -> rejeitado fail-closed.
    no_trivial_metrics: dict[str, Any] = {
        "p99_ms": 55.0,
        "rejection_rate": 0.15,
        "strata": [
            {
                "stratum_id": "hard_edge_cases",
                "sample_count": 25,
                "human_accuracy": 0.72,
                "copilot_accuracy": 0.80,
            }
        ],
    }
    v_missing_trivial = n1_verifier.verify_m5_metrics(no_trivial_metrics)
    assert v_missing_trivial.passed is False
    assert any(
        n1_verifier.M5_ERR_HUMAN_PARITY_MISSING_TRIVIAL in err for err in v_missing_trivial.errors
    )

    # 3. `require_human_parity_strata=True` sem chave `strata` -> fail-closed.
    v_required = n1_verifier.verify_m5_metrics(
        {"p99_ms": 55.0, "rejection_rate": 0.15, "acceptance_rate": 0.90},
        require_human_parity_strata=True,
    )
    assert v_required.passed is False
    assert any(n1_verifier.M5_ERR_HUMAN_PARITY_INVALID_STRATA in err for err in v_required.errors)
    assert "agi_core.copilot" not in sys.modules


def test_rejects_spoofed_aggregate_telemetry_and_invalid_strata() -> None:
    """Rejeita média declarada inconsistente, telemetria observacional, amostras insuficientes e floor mutado."""
    assert "agi_core.copilot" not in sys.modules

    # 1. Contrato imutável: mutação em memória falha com FrozenInstanceError.
    with pytest.raises(dataclasses.FrozenInstanceError):
        n1_verifier.DEFAULT_AGI_N1_HUMAN_PARITY_FLOOR.min_trivial_copilot_accuracy = 0.10  # type: ignore[misc]

    # 2. Divergência entre acceptance_rate declarado e média ponderada real dos estratos.
    spoofed_aggregate = n1_verifier.verify_m5_metrics(
        {
            "p99_ms": 50.0,
            "rejection_rate": 0.12,
            "acceptance_rate": 0.99,
            "strata": [
                {
                    "stratum_id": "trivial",
                    "sample_count": 20,
                    "human_accuracy": 0.95,
                    "copilot_accuracy": 0.92,
                },
                {
                    "stratum_id": "complex",
                    "sample_count": 20,
                    "human_accuracy": 0.78,
                    "copilot_accuracy": 0.78,
                },
            ],
        }
    )
    assert spoofed_aggregate.passed is False
    assert any(
        n1_verifier.M5_ERR_HUMAN_PARITY_AGGREGATE_MISMATCH in err
        for err in spoofed_aggregate.errors
    )

    # 3. Telemetria observacional em estrato é bloqueada pela barreira evidencial.
    telemetry_report = n1_verifier.evaluate_m5_human_parity(
        [
            {
                "stratum_id": "trivial",
                "sample_count": 20,
                "human_accuracy": 0.95,
                "copilot_accuracy": 0.95,
                "evidence_kind": "observational_telemetry",
            }
        ]
    )
    assert telemetry_report.passed is False
    assert any(ERR_TELEMETRY_AS_PROOF_REJECTED in err for err in telemetry_report.errors)

    # 4. Amostra abaixo do mínimo por estrato e stratum_id duplicado falham fechado.
    bad_strata_report = n1_verifier.evaluate_m5_human_parity(
        [
            {
                "stratum_id": "trivial",
                "sample_count": 2,
                "human_accuracy": 0.95,
                "copilot_accuracy": 0.95,
            },
            {
                "stratum_id": "TRIVIAL",
                "sample_count": 10,
                "human_accuracy": 0.95,
                "copilot_accuracy": 0.95,
            },
        ]
    )
    assert bad_strata_report.passed is False
    assert any(
        n1_verifier.M5_ERR_HUMAN_PARITY_INVALID_STRATA in err for err in bad_strata_report.errors
    )
    assert "agi_core.copilot" not in sys.modules
