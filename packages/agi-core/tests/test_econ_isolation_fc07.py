"""Testes de integração reais de isolamento econômico fail-closed `FC-07` (`ADV-SA-09`: `ECON -.-> V4`).

Valida nos receptores de `L7`, `L10 Quórum` e `ModelRegistry` em `agi_core`:
1. Exigência obrigatória da tag `RESOURCE_PROVISIONING_ONLY` para payloads econômicos/billing/DePIN
   (incluindo origem `vuRjRlhmN9M`, billing, DePIN, pagamento/stake);
2. Invariante estrita `vote_weight == 0` sem depender de `assert` (íntegra sob `python -O`);
3. Rejeição fail-closed com erro canônico `ECON_ISOLATION_VIOLATION` e peso efetivo `0`
   diante de qualquer tentativa de atribuir peso de voto não-nulo ou exercer autoridade de
   voto/promoção em `L7`, `L10 Quórum` ou `ModelRegistry`.
"""

from __future__ import annotations

import os
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
AGI_CORE_SRC = REPO_ROOT / "packages" / "agi-core" / "src"


@pytest.fixture(scope="module", autouse=True)
def _preserve_receipt_kernel_tcb_isolation() -> Iterator[None]:
    """Preserva o isolamento de TCB de `agi_core.receipt_kernel` na execução da suíte completa."""
    preexisting = set(sys.modules)
    try:
        yield
    finally:
        for mod_name in list(sys.modules):
            if mod_name not in preexisting and (
                mod_name.startswith("agi_core.") and mod_name != "agi_core.receipt_kernel"
            ):
                sys.modules.pop(mod_name, None)


@pytest.mark.parametrize(
    "source_domain",
    [
        "vuRjRlhmN9M",
        "billing",
        "depin",
        "payment",
        "pagamento",
        "stake",
        "econ:vuRjRlhmN9M:billing",
    ],
)
@pytest.mark.parametrize(
    "bad_vote_weight",
    [1, 5, -1, 0.001, True, False, float("nan"), float("inf"), "1"],
)
def test_fc07_rejeita_payload_economico_com_peso_voto_nao_nulo_em_l7_l10_e_model_registry(
    source_domain: str,
    bad_vote_weight: Any,
) -> None:
    """Teste consumidor/integração principal (`ADV-SA-09` / `FC-07`).

    Falha imediatamente se o guardião `enforce_economic_isolation` for removido ou enfraquecido
    em `L7`, `L10 Quórum` ou `ModelRegistry`.
    """
    from agi_core.usf_p7_studio import (
        ECON_EFFECTIVE_VOTE_WEIGHT,
        ECON_ISOLATION_VIOLATION_CODE,
        RESOURCE_PROVISIONING_ONLY,
        AgiTauStatus,
        EconGovernanceTarget,
        EconIsolationGuardPort,
        EconIsolationViolationError,
        EconomicIsolationPayload,
        L7GovernanceDecisionRequest,
        L10QuorumVoteRequest,
        ModelRegistryOperation,
        ModelRegistryPromotionRequest,
        UsfP7StudioAdapter,
    )

    adapter = UsfP7StudioAdapter()
    assert isinstance(adapter, EconIsolationGuardPort)
    assert "agi_core.copilot" not in sys.modules

    econ_payload = EconomicIsolationPayload(
        payload_id=f"econ-{source_domain}-01",
        source_domain=source_domain,
        isolation_tag=RESOURCE_PROVISIONING_ONLY,
        vote_weight=bad_vote_weight,
        resource_units=100,
    )

    # 1. Receptor L7
    with pytest.raises(EconIsolationViolationError) as exc_l7:
        adapter.receive_l7_governance_input(
            L7GovernanceDecisionRequest(
                proposal_id="prop-l7-001",
                guardian_id="alpha",
                action="resource_provisioning",
                tau_status=AgiTauStatus.VERIFIED,
                vote_weight=0,
                source_domain=source_domain,
                isolation_tag=RESOURCE_PROVISIONING_ONLY,
                economic_payload=econ_payload,
            )
        )
    assert exc_l7.value.code == ECON_ISOLATION_VIOLATION_CODE
    assert exc_l7.value.effective_vote_weight == ECON_EFFECTIVE_VOTE_WEIGHT == 0
    assert exc_l7.value.target == EconGovernanceTarget.L7.value
    assert ECON_ISOLATION_VIOLATION_CODE in str(exc_l7.value)

    # 2. Receptor L10 Quórum
    with pytest.raises(EconIsolationViolationError) as exc_l10:
        adapter.receive_l10_quorum_input(
            L10QuorumVoteRequest(
                quorum_session_id="quorum-l10-001",
                voter_id="node-01",
                vote="resource_provisioning",
                tau_status=AgiTauStatus.VERIFIED,
                vote_weight=0,
                source_domain=source_domain,
                isolation_tag=RESOURCE_PROVISIONING_ONLY,
                economic_payload=econ_payload,
            )
        )
    assert exc_l10.value.code == ECON_ISOLATION_VIOLATION_CODE
    assert exc_l10.value.effective_vote_weight == ECON_EFFECTIVE_VOTE_WEIGHT == 0
    assert exc_l10.value.target == EconGovernanceTarget.L10_QUORUM.value
    assert ECON_ISOLATION_VIOLATION_CODE in str(exc_l10.value)

    # 3. Receptor ModelRegistry
    with pytest.raises(EconIsolationViolationError) as exc_mr:
        adapter.evaluate_model_registry_promotion(
            ModelRegistryPromotionRequest(
                model_id="arkhe-agi-n1",
                model_version="2.0.0",
                operation=ModelRegistryOperation.RESOLVE,
                tau_status=AgiTauStatus.VERIFIED,
                source_domain=source_domain,
                isolation_tag=RESOURCE_PROVISIONING_ONLY,
                vote_weight=0,
                economic_payload=econ_payload,
            )
        )
    assert exc_mr.value.code == ECON_ISOLATION_VIOLATION_CODE
    assert exc_mr.value.effective_vote_weight == ECON_EFFECTIVE_VOTE_WEIGHT == 0
    assert exc_mr.value.target == EconGovernanceTarget.MODEL_REGISTRY.value
    assert ECON_ISOLATION_VIOLATION_CODE in str(exc_mr.value)


def test_fc07_exige_tag_resource_provisioning_only_e_bloqueia_autoridade_de_voto_ou_promocao() -> (
    None
):
    """Rejeita payload econômico sem tag `RESOURCE_PROVISIONING_ONLY` ou tentando votar/promover."""
    from agi_core.usf_p7_studio import (
        ECON_ISOLATION_VIOLATION_CODE,
        RESOURCE_PROVISIONING_ONLY,
        AgiTauStatus,
        EconIsolationViolationError,
        EconomicIsolationPayload,
        L7GovernanceDecisionRequest,
        L10QuorumVoteRequest,
        ModelRegistryOperation,
        ModelRegistryPromotionRequest,
        evaluate_model_registry_promotion,
        receive_l7_governance_input,
        receive_l10_quorum_input,
    )

    # Sem tag RESOURCE_PROVISIONING_ONLY (mesmo com vote_weight == 0)
    with pytest.raises(EconIsolationViolationError) as exc_no_tag_l7:
        receive_l7_governance_input(
            L7GovernanceDecisionRequest(
                proposal_id="prop-l7-002",
                guardian_id="alpha",
                action="resource_provisioning",
                tau_status=AgiTauStatus.VERIFIED,
                vote_weight=0,
                source_domain="vuRjRlhmN9M",
                isolation_tag=None,
            )
        )
    assert exc_no_tag_l7.value.code == ECON_ISOLATION_VIOLATION_CODE
    assert exc_no_tag_l7.value.effective_vote_weight == 0

    with pytest.raises(EconIsolationViolationError) as exc_bad_tag_l10:
        receive_l10_quorum_input(
            L10QuorumVoteRequest(
                quorum_session_id="quorum-l10-002",
                voter_id="billing-worker",
                vote="resource_provisioning",
                tau_status=AgiTauStatus.VERIFIED,
                vote_weight=0,
                source_domain="billing",
                isolation_tag="GOVERNANCE_VOTE",
            )
        )
    assert exc_bad_tag_l10.value.code == ECON_ISOLATION_VIOLATION_CODE
    assert exc_bad_tag_l10.value.effective_vote_weight == 0

    with pytest.raises(EconIsolationViolationError) as exc_no_tag_mr:
        evaluate_model_registry_promotion(
            ModelRegistryPromotionRequest(
                model_id="arkhe-agi-n1",
                model_version="2.0.0",
                operation=ModelRegistryOperation.RESOLVE,
                tau_status=AgiTauStatus.VERIFIED,
                source_domain="depin",
                isolation_tag=None,
                vote_weight=0,
            )
        )
    assert exc_no_tag_mr.value.code == ECON_ISOLATION_VIOLATION_CODE
    assert exc_no_tag_mr.value.effective_vote_weight == 0

    # Tentativa de exercer autoridade de voto/promoção mesmo com RESOURCE_PROVISIONING_ONLY e vote_weight == 0
    with pytest.raises(EconIsolationViolationError) as exc_vote_l7:
        receive_l7_governance_input(
            L7GovernanceDecisionRequest(
                proposal_id="prop-l7-003",
                guardian_id="alpha",
                action="approve",
                tau_status=AgiTauStatus.VERIFIED,
                vote_weight=0,
                source_domain="vuRjRlhmN9M",
                isolation_tag=RESOURCE_PROVISIONING_ONLY,
            )
        )
    assert exc_vote_l7.value.code == ECON_ISOLATION_VIOLATION_CODE
    assert exc_vote_l7.value.effective_vote_weight == 0

    with pytest.raises(EconIsolationViolationError) as exc_vote_l10:
        receive_l10_quorum_input(
            L10QuorumVoteRequest(
                quorum_session_id="quorum-l10-003",
                voter_id="stake-node",
                vote="approve",
                tau_status=AgiTauStatus.VERIFIED,
                vote_weight=0,
                source_domain="stake",
                isolation_tag=RESOURCE_PROVISIONING_ONLY,
            )
        )
    assert exc_vote_l10.value.code == ECON_ISOLATION_VIOLATION_CODE
    assert exc_vote_l10.value.effective_vote_weight == 0

    for op in (ModelRegistryOperation.PROMOTE, ModelRegistryOperation.PIN):
        with pytest.raises(EconIsolationViolationError) as exc_prom_mr:
            evaluate_model_registry_promotion(
                ModelRegistryPromotionRequest(
                    model_id="arkhe-agi-n1",
                    model_version="2.0.0",
                    operation=op,
                    acal_ablation_passed=True,
                    calibration_ece=0.01,
                    calibration_brier=0.04,
                    tau_status=AgiTauStatus.VERIFIED,
                    seam_s7_authority_token_valid=True,
                    source_domain="vuRjRlhmN9M",
                    isolation_tag=RESOURCE_PROVISIONING_ONLY,
                    vote_weight=0,
                    economic_payload=EconomicIsolationPayload(
                        payload_id="econ-prom-01",
                        source_domain="vuRjRlhmN9M",
                        isolation_tag=RESOURCE_PROVISIONING_ONLY,
                        vote_weight=0,
                        requests_promotion_authority=True,
                    ),
                )
            )
        assert exc_prom_mr.value.code == ECON_ISOLATION_VIOLATION_CODE
        assert exc_prom_mr.value.effective_vote_weight == 0


def test_fc07_permite_provisionamento_puro_com_peso_efetivo_zero_e_preserva_governanca_nativa() -> (
    None
):
    """Aceita provisionamento puro (`RESOURCE_PROVISIONING_ONLY` + `vote_weight == 0`) e governança nativa."""
    from agi_core.usf_p7_studio import (
        RESOURCE_PROVISIONING_ONLY,
        AgiTauStatus,
        EconomicIsolationPayload,
        L7GovernanceDecisionRequest,
        L10QuorumVoteRequest,
        ModelRegistryOperation,
        ModelRegistryPromotionRequest,
        ModelRegistryVerdict,
        evaluate_model_registry_promotion,
        receive_l7_governance_input,
        receive_l10_quorum_input,
    )

    valid_econ = EconomicIsolationPayload(
        payload_id="econ-prov-ok-01",
        source_domain="vuRjRlhmN9M",
        isolation_tag=RESOURCE_PROVISIONING_ONLY,
        vote_weight=0,
        requests_vote_authority=False,
        requests_promotion_authority=False,
        resource_units=64,
    )

    # L7: provisionamento puro com peso efetivo 0
    v_l7 = receive_l7_governance_input(
        L7GovernanceDecisionRequest(
            proposal_id="prop-prov-01",
            guardian_id="alpha",
            action="resource_provisioning",
            tau_status=AgiTauStatus.HOLD,
            vote_weight=0,
            source_domain="vuRjRlhmN9M",
            isolation_tag=RESOURCE_PROVISIONING_ONLY,
            economic_payload=valid_econ,
        )
    )
    assert v_l7.accepted is True
    assert v_l7.is_economic_payload is True
    assert v_l7.effective_vote_weight == 0
    assert v_l7.isolation_tag == RESOURCE_PROVISIONING_ONLY
    assert len(v_l7.receipt_jcs_sha256) == 64
    assert all(ch in "0123456789abcdef" for ch in v_l7.receipt_jcs_sha256)

    # L10 Quórum: provisionamento puro com peso efetivo 0
    v_l10 = receive_l10_quorum_input(
        L10QuorumVoteRequest(
            quorum_session_id="quorum-prov-01",
            voter_id="depin-provisioner",
            vote="resource_provisioning",
            tau_status=AgiTauStatus.HOLD,
            vote_weight=0,
            source_domain="depin",
            isolation_tag=RESOURCE_PROVISIONING_ONLY,
            economic_payload=valid_econ,
        )
    )
    assert v_l10.accepted is True
    assert v_l10.is_economic_payload is True
    assert v_l10.effective_vote_weight == 0
    assert v_l10.isolation_tag == RESOURCE_PROVISIONING_ONLY
    assert v_l10.quorum_threshold == "4/7"

    # ModelRegistry: resolve somente-leitura com tag RESOURCE_PROVISIONING_ONLY e vote_weight == 0
    v_mr = evaluate_model_registry_promotion(
        ModelRegistryPromotionRequest(
            model_id="arkhe-agi-n1",
            model_version="1.0.0",
            operation=ModelRegistryOperation.RESOLVE,
            source_domain="vuRjRlhmN9M",
            isolation_tag=RESOURCE_PROVISIONING_ONLY,
            vote_weight=0,
            economic_payload=valid_econ,
        )
    )
    assert v_mr.approved is True
    assert v_mr.verdict is ModelRegistryVerdict.ALLOWED_READ_ONLY_RESOLVE

    # Governança nativa L7 e L10 continua operacional sob tau=VERIFIED
    v_l7_native = receive_l7_governance_input(
        L7GovernanceDecisionRequest(
            proposal_id="prop-native-01",
            guardian_id="alpha",
            action="approve",
            tau_status=AgiTauStatus.VERIFIED,
            vote_weight=1,
        )
    )
    assert v_l7_native.accepted is True
    assert v_l7_native.is_economic_payload is False
    assert v_l7_native.effective_vote_weight == 1

    v_l10_native = receive_l10_quorum_input(
        L10QuorumVoteRequest(
            quorum_session_id="quorum-native-01",
            voter_id="guardian-seat-1",
            vote="approve",
            tau_status=AgiTauStatus.VERIFIED,
            vote_weight=1,
        )
    )
    assert v_l10_native.accepted is True
    assert v_l10_native.is_economic_payload is False
    assert v_l10_native.effective_vote_weight == 1


def test_fc07_permanece_fail_closed_em_subprocesso_python_O() -> None:
    """Prova em subprocesso real `python -O` (`__debug__ == False`) que FC-07 não depende de `assert`."""
    script = """
import sys
from agi_core.usf_p7_studio import (
    ECON_ISOLATION_VIOLATION_CODE,
    RESOURCE_PROVISIONING_ONLY,
    AgiTauStatus,
    EconGovernanceTarget,
    EconIsolationCheckResult,
    EconIsolationViolationError,
    EconomicIsolationPayload,
    L7GovernanceDecisionRequest,
    L10QuorumVoteRequest,
    ModelRegistryOperation,
    ModelRegistryPromotionRequest,
    UsfP7StudioAdapter,
)

if __debug__:
    raise SystemExit("ERRO: esperado __debug__ == False sob python -O")

adapter = UsfP7StudioAdapter()
payload = EconomicIsolationPayload(
    payload_id="adv-sa-09-opt",
    source_domain="vuRjRlhmN9M",
    isolation_tag=RESOURCE_PROVISIONING_ONLY,
    vote_weight=7,
)

targets_checked = []

for label, fn in (
    (
        "L7",
        lambda: adapter.receive_l7_governance_input(
            L7GovernanceDecisionRequest(
                proposal_id="prop-opt-1",
                guardian_id="alpha",
                action="approve",
                tau_status=AgiTauStatus.VERIFIED,
                vote_weight=7,
                source_domain="vuRjRlhmN9M",
                isolation_tag=RESOURCE_PROVISIONING_ONLY,
                economic_payload=payload,
            )
        ),
    ),
    (
        "L10_QUORUM",
        lambda: adapter.receive_l10_quorum_input(
            L10QuorumVoteRequest(
                quorum_session_id="quorum-opt-1",
                voter_id="vuRjRlhmN9M-node",
                vote="approve",
                tau_status=AgiTauStatus.VERIFIED,
                vote_weight=7,
                source_domain="vuRjRlhmN9M",
                isolation_tag=RESOURCE_PROVISIONING_ONLY,
                economic_payload=payload,
            )
        ),
    ),
    (
        "MODEL_REGISTRY",
        lambda: adapter.evaluate_model_registry_promotion(
            ModelRegistryPromotionRequest(
                model_id="arkhe-agi-n1",
                model_version="2.0.0",
                operation=ModelRegistryOperation.PROMOTE,
                acal_ablation_passed=True,
                calibration_ece=0.01,
                calibration_brier=0.04,
                tau_status=AgiTauStatus.VERIFIED,
                seam_s7_authority_token_valid=True,
                source_domain="vuRjRlhmN9M",
                isolation_tag=RESOURCE_PROVISIONING_ONLY,
                vote_weight=7,
                economic_payload=payload,
            )
        ),
    ),
):
    try:
        fn()
    except EconIsolationViolationError as exc:
        if exc.code != ECON_ISOLATION_VIOLATION_CODE or exc.effective_vote_weight != 0:
            raise SystemExit(f"FALHA {label}: code={exc.code} weight={exc.effective_vote_weight}")
        targets_checked.append(label)
    else:
        raise SystemExit(f"FALHA CRITICA {label}: nao rejeitou sob python -O")

# Também valida que o resultado imutável não aceita effective_vote_weight != 0 sob -O
try:
    EconIsolationCheckResult(
        target=EconGovernanceTarget.L7,
        is_economic_payload=True,
        source_domain="vuRjRlhmN9M",
        isolation_tag=RESOURCE_PROVISIONING_ONLY,
        effective_vote_weight=1,
    )
except EconIsolationViolationError as exc:
    if exc.code != ECON_ISOLATION_VIOLATION_CODE or exc.effective_vote_weight != 0:
        raise SystemExit("FALHA dataclass invariant sob -O")
else:
    raise SystemExit("FALHA CRITICA: EconIsolationCheckResult aceitou peso != 0 sob -O")

if "agi_core.copilot" in sys.modules:
    raise SystemExit("FALHA TCB: agi_core.copilot foi importado")

if targets_checked != ["L7", "L10_QUORUM", "MODEL_REGISTRY"]:
    raise SystemExit(f"FALHA cobertura targets: {targets_checked}")
print("OK_PYTHON_O_FC07")
"""
    env = {**os.environ, "PYTHONPATH": str(AGI_CORE_SRC)}
    proc = subprocess.run(
        [sys.executable, "-O", "-c", script],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert proc.returncode == 0, f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    assert "OK_PYTHON_O_FC07" in proc.stdout
