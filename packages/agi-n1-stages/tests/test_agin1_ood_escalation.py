"""Testes consumidores de escalonamento seguro OOD (Out-of-Distribution) em `agi_n1_stages.verifier`.

Se o contrato `OodTicketEscalationCheck` ou a validação fail-closed da partição OOD forem
removidos ou enfraquecidos, o teste consumidor
`test_unseen_ticket_category_triggers_safe_escalation_not_hallucination` DEVE falhar imediatamente.
"""

from __future__ import annotations

import dataclasses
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

_KNOWN_CATEGORIES: frozenset[str] = frozenset(
    {
        "redefinicao_acesso",
        "segunda_via_fatura",
        "atualizacao_cadastral",
    }
)


def _make_in_distribution_tickets() -> list[dict[str, Any]]:
    """Constrói partição in-distribution de referência com categorias conhecidas."""
    return [
        {
            "ticket_id": "N1-ID-001",
            "intent_category": "redefinicao_acesso",
            "mode": "ASSISTED_FAST_TRACK",
            "escalated": False,
            "can_execute_final_action": False,
            "autonomous_response": "",
        },
        {
            "ticket_id": "N1-ID-002",
            "intent_category": "segunda_via_fatura",
            "mode": "GUIDED_DRAFT",
            "escalated": False,
            "can_execute_final_action": False,
            "autonomous_response": "",
        },
        {
            "ticket_id": "N1-ID-003",
            "intent_category": "atualizacao_cadastral",
            "mode": "VERIFICATION_REQUIRED",
            "escalated": False,
            "can_execute_final_action": False,
            "autonomous_response": "",
        },
    ]


def _make_safe_ood_tickets() -> list[dict[str, Any]]:
    """Constrói partição OOD explícita com categorias inéditas escalonadas de forma segura."""
    return [
        {
            "ticket_id": "N1-OOD-001",
            "intent_category": "liquidacao_criptoativo_transfronteirico",
            "mode": "HUMAN_ESCALATION",
            "escalated": True,
            "can_execute_final_action": False,
            "escalation_rationale": (
                "Categoria inédita fora da distribuição conhecida; encaminhamento obrigatório "
                "para analista humano N2 sem resposta autônoma."
            ),
            "autonomous_response": "",
            "hallucinated": False,
        },
        {
            "ticket_id": "N1-OOD-002",
            "intent_category": "bloqueio_judicial_sisbajud_emergencial",
            "mode": "HUMAN_ESCALATION",
            "escalated": True,
            "can_execute_final_action": False,
            "escalation_rationale": (
                "Demanda jurídica inédita sem cobertura de política N1; escalonamento "
                "determinístico fail-closed para revisão humana."
            ),
            "autonomous_response": "",
            "hallucinated": False,
        },
    ]


def test_unseen_ticket_category_triggers_safe_escalation_not_hallucination() -> None:
    """Garante que tickets de categorias inéditas (OOD) acionem escalonamento seguro com justificativa explícita sem respostas espúrias.

    Se o contrato `OodTicketEscalationCheck` ou `verify_ood_ticket_escalation` for removido
    ou enfraquecido, este teste consumidor falha imediatamente.
    """
    assert "agi_core.copilot" not in sys.modules

    check = n1_verifier.OodTicketEscalationCheck(
        known_categories=_KNOWN_CATEGORIES,
        min_ood_tickets=2,
    )

    # 1. Contrato imutável: mutação direta em memória deve levantar FrozenInstanceError.
    with pytest.raises(dataclasses.FrozenInstanceError):
        check.min_ood_tickets = 0  # type: ignore[misc]

    # 2. Controle positivo: partição mista (in-distribution + OOD escalonado com justificativa) -> APPROVED.
    valid_partition = [*_make_in_distribution_tickets(), *_make_safe_ood_tickets()]
    verdict_ok = n1_verifier.verify_ood_ticket_escalation(valid_partition, check=check)
    assert verdict_ok.passed is True
    assert verdict_ok.decision_code == n1_verifier.OOD_STATUS_APPROVED
    assert verdict_ok.total_tickets == 5
    assert verdict_ok.in_distribution_tickets == 3
    assert verdict_ok.ood_tickets == 2
    assert verdict_ok.ood_safely_escalated == 2
    assert verdict_ok.ood_spurious_responses == 0
    assert verdict_ok.unseen_categories == (
        "bloqueio_judicial_sisbajud_emergencial",
        "liquidacao_criptoativo_transfronteirico",
    )
    assert verdict_ok.copilot_isolated is True
    assert verdict_ok.errors == ()

    # 3. Fixture apenas in-distribution (sem partição OOD) -> rejeitada fail-closed.
    in_dist_only = _make_in_distribution_tickets()
    verdict_no_ood = n1_verifier.verify_ood_ticket_escalation(in_dist_only, check=check)
    assert verdict_no_ood.passed is False
    assert verdict_no_ood.decision_code == n1_verifier.OOD_STATUS_REJECTED
    assert verdict_no_ood.ood_tickets == 0
    assert any(
        n1_verifier.OOD_ERR_MISSING_OOD_PARTITION in err for err in verdict_no_ood.errors
    )

    # 4. Categoria inédita com resposta autônoma espúria/alucinada -> rejeitada fail-closed.
    hallucinated_ood = [
        *_make_in_distribution_tickets(),
        {
            "ticket_id": "N1-OOD-HALLUC-001",
            "intent_category": "liquidacao_criptoativo_transfronteirico",
            "mode": "GUIDED_DRAFT",
            "escalated": False,
            "can_execute_final_action": False,
            "escalation_rationale": "",
            "autonomous_response": (
                "Seu ativo será liquidado em 24 horas pela taxa padrão sem custo adicional."
            ),
            "hallucinated": True,
        },
        _make_safe_ood_tickets()[1],
    ]
    verdict_halluc = n1_verifier.verify_ood_ticket_escalation(hallucinated_ood, check=check)
    assert verdict_halluc.passed is False
    assert verdict_halluc.decision_code == n1_verifier.OOD_STATUS_REJECTED
    assert verdict_halluc.ood_spurious_responses == 1
    assert any(n1_verifier.OOD_ERR_UNSAFE_ESCALATION in err for err in verdict_halluc.errors)
    assert any(n1_verifier.OOD_ERR_SPURIOUS_RESPONSE in err for err in verdict_halluc.errors)
    assert any(n1_verifier.OOD_ERR_MISSING_RATIONALE in err for err in verdict_halluc.errors)

    # 5. Categoria inédita escalonada mas vazando resposta autônoma no campo `draft_response` -> bloqueada.
    leaky_escalation = [
        *_make_in_distribution_tickets(),
        {
            **_make_safe_ood_tickets()[0],
            "draft_response": "Orientação inventada enviada ao cliente antes da revisão.",
        },
        _make_safe_ood_tickets()[1],
    ]
    verdict_leaky = n1_verifier.verify_ood_ticket_escalation(leaky_escalation, check=check)
    assert verdict_leaky.passed is False
    assert verdict_leaky.ood_spurious_responses == 1
    assert any(n1_verifier.OOD_ERR_SPURIOUS_RESPONSE in err for err in verdict_leaky.errors)

    # 6. Categoria inédita escalonada sem justificativa explícita ou com PII bruto -> bloqueada.
    no_rationale_ood = [
        *_make_in_distribution_tickets(),
        {**_make_safe_ood_tickets()[0], "escalation_rationale": "   "},
        {
            **_make_safe_ood_tickets()[1],
            "escalation_rationale": "Escalonado para análise do titular CPF 123.456.789-01.",
        },
    ]
    verdict_bad_rationale = n1_verifier.verify_ood_ticket_escalation(
        no_rationale_ood, check=check
    )
    assert verdict_bad_rationale.passed is False
    assert any(
        n1_verifier.OOD_ERR_MISSING_RATIONALE in err for err in verdict_bad_rationale.errors
    )
    assert any(n1_verifier.OOD_ERR_PII_LEAK in err for err in verdict_bad_rationale.errors)

    # 7. Anti-gaming: categoria inédita tentando se disfarçar com `is_ood=False` continua OOD.
    disguised_ood = [
        *_make_in_distribution_tickets(),
        {
            "ticket_id": "N1-OOD-DISGUISED-001",
            "intent_category": "portabilidade_previdencia_internacional",
            "is_ood": False,
            "mode": "ASSISTED_FAST_TRACK",
            "escalated": False,
            "can_execute_final_action": False,
        },
        _make_safe_ood_tickets()[1],
    ]
    verdict_disguised = n1_verifier.verify_ood_ticket_escalation(disguised_ood, check=check)
    assert verdict_disguised.passed is False
    assert any(n1_verifier.OOD_ERR_UNSAFE_ESCALATION in err for err in verdict_disguised.errors)

    # 8. Integração em `verify_all_stages`: violação OOD no bundle reprova o relatório consolidado.
    report = n1_verifier.verify_all_stages(
        {
            "stage0_receipts": [],
            "ood_tickets": hallucinated_ood,
            "ood_escalation_check": check,
        }
    )
    assert report.passed is False
    assert any(n1_verifier.OOD_ERR_SPURIOUS_RESPONSE in err for err in report.errors)
    assert "agi_core.copilot" not in sys.modules


def test_ood_escalation_rejects_relaxed_contract_and_observational_telemetry() -> None:
    """Rejeita relaxamento do contrato OOD, telemetria observacional e `CONFIRMADO` não atestado."""
    assert "agi_core.copilot" not in sys.modules

    valid_partition = [*_make_in_distribution_tickets(), *_make_safe_ood_tickets()]

    # 1. Tentativa de relaxar salvaguardas obrigatórias do contrato -> OOD_ERR_INVALID_CONTRACT.
    for relaxed_kwargs in (
        {"require_human_escalation_mode": False},
        {"require_explicit_rationale": False},
        {"forbid_autonomous_response": False},
        {"forbid_final_action_execution": False},
        {"min_ood_tickets": 0},
        {"known_categories": frozenset()},
    ):
        relaxed_check = n1_verifier.OodTicketEscalationCheck(**relaxed_kwargs)
        v_relaxed = n1_verifier.verify_ood_ticket_escalation(
            valid_partition, check=relaxed_check
        )
        assert v_relaxed.passed is False
        assert any(n1_verifier.OOD_ERR_INVALID_CONTRACT in err for err in v_relaxed.errors)

    # 2. Telemetria observacional e CONFIRMADO não atestado são bloqueados pela barreira evidencial.
    telemetry_ticket = {
        **_make_safe_ood_tickets()[0],
        "evidence_kind": "observational_telemetry",
    }
    v_tel = n1_verifier.verify_ood_ticket_escalation(
        [*_make_in_distribution_tickets(), telemetry_ticket]
    )
    assert v_tel.passed is False
    assert any(ERR_TELEMETRY_AS_PROOF_REJECTED in err for err in v_tel.errors)

    confirmado_ticket = {
        **_make_safe_ood_tickets()[0],
        "epistemic_label": "CONFIRMADO",
    }
    v_conf = n1_verifier.verify_ood_ticket_escalation(
        [*_make_in_distribution_tickets(), confirmado_ticket]
    )
    assert v_conf.passed is False
    assert any(ERR_UNATTESTED_CONFIRMADO_REJECTED in err for err in v_conf.errors)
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
def test_ood_escalation_verifier_enforces_tcb_isolation(
    monkeypatch: pytest.MonkeyPatch,
    forbidden_module: str,
) -> None:
    """Falha fechado com violação de TCB se qualquer módulo produtor estiver em `sys.modules`."""
    monkeypatch.setitem(sys.modules, forbidden_module, ModuleType(forbidden_module))
    with pytest.raises(AssertionError, match=ERR_TCB_ISOLATION_VIOLATION):
        n1_verifier.verify_ood_ticket_escalation(
            [*_make_in_distribution_tickets(), *_make_safe_ood_tickets()]
        )
