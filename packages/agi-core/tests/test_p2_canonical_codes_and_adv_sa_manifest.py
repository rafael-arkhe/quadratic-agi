"""Testes de consumidor e integração real para P4-R5: códigos canônicos P2 e manifesto `ADV-SA-01..ADV-SA-14`.

Valida em `packages/agi-core` (inclusive sob `python -O`, sem depender de `assert`):
1. Unificação literal dos 5 códigos P2 (`BYPASS_ATTEMPT_DENIED`, `TARGET_AUTH_REJECTED`,
   `REVOKED_AT_USE`, `ECON_ISOLATION_VIOLATION`, `LEDGER_PERSISTENCE_FAILURE`) em
   `P2CanonicalErrorCode` e `UsfP7RejectionCode`;
2. Mapeamento determinístico fail-closed dos erros reais de runtime (dispatch, ledger/WORM,
   isolamento econômico `FC-07`, revogação no uso e promoção fail-closed `FC-10`);
3. Execução do manifesto/agregador `ADV-SA-01..ADV-SA-14` via adaptador e CLI `adv-sa-manifest`
   selado por RFC 8785 JCS SHA-256, preservando disciplina `tau` e isolamento de TCB.
"""

from __future__ import annotations

import json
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


def test_p2_canonical_enum_e_mapeamento_runtime_dispatch_ledger_econ_e_promocao(
    tmp_path: Path,
) -> None:
    """Teste consumidor/integração principal (`P4-R5`).

    Falha imediatamente se `P2CanonicalErrorCode`, `map_runtime_error_to_p2`, a guarda de
    persistência de ledger WORM ou a unificação dos 5 códigos literais P2 em `agi_core`
    forem removidos ou enfraquecidos.
    """
    from agi_core.receipt_kernel import EffectLedgerError, parse_effect_state
    from agi_core.usf_p7_studio import (
        P2_CANONICAL_ERROR_CODES,
        RESOURCE_PROVISIONING_ONLY,
        AgiActionDispatchRequest,
        AgiTauStatus,
        BitstringStatusState,
        DpgS1PromotionRequest,
        EconIsolationViolationError,
        EvidenceProvenanceOrigin,
        Fc10FreezeGateError,
        L7GovernanceDecisionRequest,
        ModelRegistryOperation,
        ModelRegistryPromotionRequest,
        P2CanonicalErrorCode,
        P2pBoundaryValidationRequest,
        P2pMandateAdmissionRequest,
        P2pNodeProfile,
        P2pTransportKind,
        P2RuntimeAndAdvSaManifestPort,
        UsfHybridSignatureBundle,
        UsfP7ContractError,
        UsfP7RejectionCode,
        UsfP7StudioAdapter,
        UsfPrincipalType,
        UsfRpcEnvelope,
        UsfRpcMessageType,
        UsfTrustDelegationGrant,
        UsfTrustDomain,
        evaluate_agi_action_dispatch,
        evaluate_dpg_s1_promotion,
        evaluate_model_registry_promotion,
        evaluate_p2p_boundary_contract,
        receive_l7_governance_input,
        record_usf_worm_block_event,
        validate_rpc_envelope,
        validate_trust_and_delegation,
    )

    adapter = UsfP7StudioAdapter()
    assert isinstance(adapter, P2RuntimeAndAdvSaManifestPort)
    assert "agi_core.copilot" not in sys.modules

    expected_literals = (
        "BYPASS_ATTEMPT_DENIED",
        "TARGET_AUTH_REJECTED",
        "REVOKED_AT_USE",
        "ECON_ISOLATION_VIOLATION",
        "LEDGER_PERSISTENCE_FAILURE",
    )
    assert P2_CANONICAL_ERROR_CODES == expected_literals
    for literal in expected_literals:
        assert P2CanonicalErrorCode(literal).value == literal
        assert UsfP7RejectionCode(literal).value == literal

    # 1. Dispatch fail-closed: bypass de ActionGate / Freeze Gate -> BYPASS_ATTEMPT_DENIED
    bypass_verdict = evaluate_agi_action_dispatch(
        AgiActionDispatchRequest(
            action_id="act-bypass-01",
            execution_id="exec-p4-r5-01",
            action_scope="fs:write",
            safety_budget_cost=5,
            safety_budget_remaining=50,
            lgpd_consent_scope="consent:ok",
            required_consent_scope="consent:ok",
            gate_g1_passed=False,
            gate_g2_passed=True,
            gate_g3_passed=True,
            gate_g4_passed=True,
            tau_status=AgiTauStatus.HOLD,
        )
    )
    assert bypass_verdict.allowed is False
    bypass_map = adapter.map_runtime_error_to_p2(bypass_verdict, domain="dispatch")
    assert bypass_map.p2_code is P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED
    assert bypass_map.fail_closed is True

    # 2. Dispatch / autorização no alvo -> TARGET_AUTH_REJECTED
    target_verdict = evaluate_agi_action_dispatch(
        AgiActionDispatchRequest(
            action_id="act-target-01",
            execution_id="exec-p4-r5-02",
            action_scope="fs:write",
            safety_budget_cost=5,
            safety_budget_remaining=50,
            lgpd_consent_scope="consent:divergente",
            required_consent_scope="consent:esperado",
            gate_g1_passed=True,
            gate_g2_passed=True,
            gate_g3_passed=True,
            gate_g4_passed=True,
            tau_status=AgiTauStatus.VERIFIED,
        )
    )
    assert target_verdict.allowed is False
    assert (
        adapter.map_runtime_error_to_p2(target_verdict, domain="dispatch").p2_code
        is P2CanonicalErrorCode.TARGET_AUTH_REJECTED
    )

    # 3. Revogação no uso (Trust + RPC + P2P P0 Bitstring) -> REVOKED_AT_USE
    with pytest.raises(UsfP7ContractError) as exc_trust_rev:
        validate_trust_and_delegation(
            UsfTrustDelegationGrant(
                principal_id="usf://control/p4-r5-revoked",
                principal_type=UsfPrincipalType.POLICY_AUTHORITY,
                trust_domain=UsfTrustDomain.CONTROL,
                component_id="agievm-gate",
                delegation_depth=0,
                credential_expired=False,
                credential_revoked=True,
                root_trusted=True,
                revocation_service_available=True,
                requested_action="evaluate_policy",
                hybrid_signature=UsfHybridSignatureBundle(
                    ed25519_valid=True,
                    ml_dsa_65_valid=True,
                ),
            )
        )
    assert exc_trust_rev.value.p2_code is P2CanonicalErrorCode.REVOKED_AT_USE
    assert (
        adapter.map_runtime_error_to_p2(exc_trust_rev.value).p2_code
        is P2CanonicalErrorCode.REVOKED_AT_USE
    )

    with pytest.raises(UsfP7ContractError) as exc_rpc_rev:
        validate_rpc_envelope(
            UsfRpcEnvelope(
                protocol_version=1,
                message_type=UsfRpcMessageType.REQUEST,
                message_id="msg-p4-r5-rev",
                correlation_id="corr-p4-r5",
                idempotency_key="idem-p4-r5",
                sender_principal="principal-a",
                recipient_service="agievm-gate",
                operation_id="rpc.policy.evaluate",
                component_id="agievm-gate",
                execution_id="exec-p4-r5",
                policy_id="pol-p4-r5",
                issued_at_epoch_s=1_700_000_000,
                expires_at_epoch_s=1_700_000_060,
                nonce="nonce-p4-r5-rev",
                payload_digest="sha256:" + ("a1b2c3d4" * 8),
                payload={"action": "evaluate"},
                authentication_context={"signature_profile": "USF-HYBRID-SIG-01"},
            ),
            now_epoch_s=1_700_000_001,
            policy_revoked=True,
        )
    assert exc_rpc_rev.value.p2_code is P2CanonicalErrorCode.REVOKED_AT_USE

    p0_rev_verdict = evaluate_p2p_boundary_contract(
        P2pBoundaryValidationRequest(
            node_profile=P2pNodeProfile.NATIVE_FULL_NODE_DAEMON,
            tau_status=AgiTauStatus.VERIFIED,
            requested_transports=(P2pTransportKind.LIBP2P_CIRCUIT_RELAY_V2,),
            admission=P2pMandateAdmissionRequest(
                peer_did="did:arkhe:p4-r5-revoked-node",
                ed25519_signature_hex="ab" * 64,
                ed25519_signature_verified=True,
                mandate_id="mandate-p4-r5",
                mandate_issued_at_ns=1_000_000_000,
                mandate_expires_at_ns=2_000_000_000,
                now_ns=1_500_000_000,
                monotonic_seq=2,
                last_seen_seq=1,
                bitstring_status=BitstringStatusState.REVOKED,
            ),
        )
    )
    assert (
        adapter.map_runtime_error_to_p2(p0_rev_verdict).p2_code
        is P2CanonicalErrorCode.REVOKED_AT_USE
    )

    # 4. Isolamento econômico FC-07 -> ECON_ISOLATION_VIOLATION
    with pytest.raises(EconIsolationViolationError) as exc_econ:
        receive_l7_governance_input(
            L7GovernanceDecisionRequest(
                proposal_id="prop-p4-r5",
                guardian_id="alpha",
                action="resource_provisioning",
                tau_status=AgiTauStatus.VERIFIED,
                vote_weight=2,
                source_domain="vuRjRlhmN9M",
                isolation_tag=RESOURCE_PROVISIONING_ONLY,
            )
        )
    assert exc_econ.value.p2_code is P2CanonicalErrorCode.ECON_ISOLATION_VIOLATION
    assert (
        adapter.map_runtime_error_to_p2(exc_econ.value).p2_code
        is P2CanonicalErrorCode.ECON_ISOLATION_VIOLATION
    )

    # 5. Ledger persistence failure (EffectLedgerError + falha de persistência WORM em disco/sink)
    with pytest.raises(EffectLedgerError) as exc_ledger:
        parse_effect_state("ESTADO_CORROMPIDO")
    assert exc_ledger.value.p2_code == P2CanonicalErrorCode.LEDGER_PERSISTENCE_FAILURE.value
    assert (
        adapter.map_runtime_error_to_p2(exc_ledger.value).p2_code
        is P2CanonicalErrorCode.LEDGER_PERSISTENCE_FAILURE
    )

    def _failing_sink(_receipt: Any) -> None:
        raise OSError("disco WORM somente leitura simulado")

    with pytest.raises(UsfP7ContractError) as exc_worm_io:
        record_usf_worm_block_event(
            source_component="test_p4_r5",
            execution_id="exec-worm-io",
            violation_code="TEST_WORM_IO",
            rule_id="P2-LEDGER-PERSISTENCE",
            reason="Falha de persistência simulada no sink WORM",
            worm_sink=_failing_sink,
        )
    assert exc_worm_io.value.code is UsfP7RejectionCode.LEDGER_PERSISTENCE_FAILURE
    assert exc_worm_io.value.p2_code is P2CanonicalErrorCode.LEDGER_PERSISTENCE_FAILURE
    assert (
        adapter.map_runtime_error_to_p2(exc_worm_io.value).p2_code
        is P2CanonicalErrorCode.LEDGER_PERSISTENCE_FAILURE
    )

    # Caminho de diretório existente passado como arquivo falha fechado com LEDGER_PERSISTENCE_FAILURE
    with pytest.raises(UsfP7ContractError) as exc_worm_dir:
        record_usf_worm_block_event(
            source_component="test_p4_r5",
            execution_id="exec-worm-dir",
            violation_code="TEST_WORM_DIR",
            rule_id="P2-LEDGER-PERSISTENCE",
            reason="Tentativa de escrita em diretório como arquivo",
            worm_trail_path=tmp_path,
        )
    assert exc_worm_dir.value.code is UsfP7RejectionCode.LEDGER_PERSISTENCE_FAILURE

    # 6. Promoção fail-closed (ModelRegistry + DPG S1 + Fc10FreezeGateError) -> BYPASS_ATTEMPT_DENIED
    mr_verdict = evaluate_model_registry_promotion(
        ModelRegistryPromotionRequest(
            model_id="arkhe-agi-n1",
            model_version="5.0.0",
            operation=ModelRegistryOperation.PROMOTE,
            acal_ablation_passed=True,
            calibration_ece=0.01,
            calibration_brier=0.01,
            tau_status=AgiTauStatus.INCONCLUSIVE,
            evidence_origin=EvidenceProvenanceOrigin.LOCAL_AER_IDEAL,
        )
    )
    assert mr_verdict.approved is False
    assert (
        adapter.map_runtime_error_to_p2(mr_verdict, domain="promotion").p2_code
        is P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED
    )

    dpg_verdict = evaluate_dpg_s1_promotion(
        DpgS1PromotionRequest(
            artifact_id="art-p4-r5",
            evidence_digest_sha256="b1c2d3e4" * 8,
            evidence_origin=EvidenceProvenanceOrigin.LOCAL_AER_IDEAL,
            tau_status=AgiTauStatus.INCONCLUSIVE,
            grounded_citations_count=2,
        )
    )
    assert dpg_verdict.approved is False
    assert (
        adapter.map_runtime_error_to_p2(dpg_verdict, domain="promotion").p2_code
        is P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED
    )

    fc10_err = Fc10FreezeGateError("Tentativa de bypass FC-10")
    assert fc10_err.p2_code is P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED
    assert (
        adapter.map_runtime_error_to_p2(fc10_err).p2_code
        is P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED
    )

    # 7. Negativo fail-closed: código desconhecido ou veredito autorizado nunca são mascarados
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        adapter.map_runtime_error_to_p2("CODIGO_INEXISTENTE_XYZ")

    allowed_dispatch = evaluate_agi_action_dispatch(
        AgiActionDispatchRequest(
            action_id="act-ok-01",
            execution_id="exec-ok-01",
            action_scope="read:only",
            safety_budget_cost=1,
            safety_budget_remaining=10,
            lgpd_consent_scope="consent:ok",
            required_consent_scope="consent:ok",
            gate_g1_passed=True,
            gate_g2_passed=True,
            gate_g3_passed=True,
            gate_g4_passed=True,
            tau_status=AgiTauStatus.VERIFIED,
        )
    )
    assert allowed_dispatch.allowed is True
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        adapter.map_runtime_error_to_p2(allowed_dispatch)


def test_adv_sa_manifest_aggregator_executa_adv_sa_01_a_14_e_cli_selado_jcs(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Executa o agregador `ADV-SA-01..ADV-SA-14` via adaptador e CLI, verificando JCS e disciplina `tau`."""
    from agi_core.usf_p7_studio import (
        ADV_SA_SCENARIO_IDS,
        P2_CANONICAL_ERROR_CODES,
        USF_P7_ADV_SA_MANIFEST_SCHEMA_VERSION,
        AdvSaExecutionScope,
        AdvSaScenarioResult,
        AdvSaScenarioStatus,
        P2CanonicalErrorCode,
        UsfP7StudioAdapter,
        main,
    )

    adapter = UsfP7StudioAdapter()
    specs = adapter.list_adv_sa_scenarios()
    assert tuple(spec.scenario_id for spec in specs) == ADV_SA_SCENARIO_IDS
    assert len(specs) == 14

    report = adapter.execute_adv_sa_manifest()
    report_repeat = adapter.execute_adv_sa_manifest()

    assert report.schema_version == USF_P7_ADV_SA_MANIFEST_SCHEMA_VERSION
    assert report.p2_canonical_codes == P2_CANONICAL_ERROR_CODES
    assert report.scenario_ids == ADV_SA_SCENARIO_IDS
    assert report.executed_local_count == 11
    assert report.passed_local_count == 11
    assert report.failed_local_count == 0
    assert report.external_scope_count == 3
    assert report.all_local_passed is True
    assert len(report.jcs_sha256) == 64
    assert report.jcs_sha256 == report_repeat.jcs_sha256

    # Todos os 5 códigos P2 canônicos devem ser efetivamente observados na execução local
    all_observed = {
        code
        for result in report.results
        if result.execution_scope is AdvSaExecutionScope.QUADRATIC_AGI_RUNTIME
        for code in result.observed_p2_codes
    }
    assert all_observed == set(P2CanonicalErrorCode)

    # Cenários externos (ADV-SA-11..13) nunca fabricam PASS
    external_results = {
        res.scenario_id: res
        for res in report.results
        if res.execution_scope is AdvSaExecutionScope.CROSS_REPO_EXTERNAL
    }
    assert set(external_results) == {"ADV-SA-11", "ADV-SA-12", "ADV-SA-13"}
    for res in external_results.values():
        assert res.status is AdvSaScenarioStatus.EXTERNAL_REPO_SCOPE
        assert res.observed_p2_codes == ()

    # Contrato fail-closed rejeita fabricação de PASS para cenário externo
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        AdvSaScenarioResult(
            scenario_id="ADV-SA-11",
            invariant_id="SA-I11",
            rule_id="UI-WCAG-AA",
            execution_scope=AdvSaExecutionScope.CROSS_REPO_EXTERNAL,
            status=AdvSaScenarioStatus.PASS,
            expected_p2_codes=(P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED,),
            observed_p2_codes=(P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED,),
            evidence_pt_br="Tentativa inválida de fabricar PASS externo",
            test_ref="external",
        )

    # CLI executável `adv-sa-manifest`
    out_file = tmp_path / "adv_sa_manifest.json"
    exit_code = main(["adv-sa-manifest", "--output", str(out_file)])
    assert exit_code == 0
    captured = capsys.readouterr()
    cli_payload = json.loads(captured.out)
    file_payload = json.loads(out_file.read_text(encoding="utf-8"))
    assert cli_payload == file_payload
    assert cli_payload["jcs_sha256"] == report.jcs_sha256
    assert cli_payload["scenario_ids"] == list(ADV_SA_SCENARIO_IDS)
    assert cli_payload["p2_canonical_codes"] == list(P2_CANONICAL_ERROR_CODES)
    assert cli_payload["all_local_passed"] is True


def test_p2_e_adv_sa_permanecem_fail_closed_em_subprocesso_python_O() -> None:
    """Confirma integridade 100% fail-closed sob `python -O` (`__debug__ is False`)."""
    probe = r"""
import sys
from agi_core.usf_p7_studio import (
    ADV_SA_SCENARIO_IDS,
    P2_CANONICAL_ERROR_CODES,
    AdvSaExecutionScope,
    AdvSaScenarioResult,
    AdvSaScenarioStatus,
    P2CanonicalErrorCode,
    UsfP7ContractError,
    UsfP7RejectionCode,
    UsfP7StudioAdapter,
    record_usf_worm_block_event,
)

if __debug__:
    raise SystemExit("esperado __debug__ == False sob python -O")
if "agi_core.copilot" in sys.modules:
    raise SystemExit("violacao TCB: agi_core.copilot carregado")

adapter = UsfP7StudioAdapter()
report = adapter.execute_adv_sa_manifest()
if not report.all_local_passed or report.scenario_ids != ADV_SA_SCENARIO_IDS:
    raise SystemExit("manifesto ADV-SA falhou sob python -O")
if report.p2_canonical_codes != P2_CANONICAL_ERROR_CODES:
    raise SystemExit("codigos P2 divergentes sob python -O")

try:
    AdvSaScenarioResult(
        scenario_id="ADV-SA-12",
        invariant_id="SA-I12",
        rule_id="UI-DESIGN-TOKENS",
        execution_scope=AdvSaExecutionScope.CROSS_REPO_EXTERNAL,
        status=AdvSaScenarioStatus.PASS,
        expected_p2_codes=(P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED,),
        observed_p2_codes=(P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED,),
        evidence_pt_br="fabricacao invalida",
        test_ref="external",
    )
    raise SystemExit("FAIL_OPEN: aceitou PASS para cenario externo sob -O")
except ValueError:
    pass

def _broken_sink(_receipt):
    raise OSError("io fail")

try:
    record_usf_worm_block_event(
        source_component="probe_o",
        execution_id="exec_o",
        violation_code="IO_FAIL",
        rule_id="P2-LEDGER-PERSISTENCE",
        reason="falha io",
        worm_sink=_broken_sink,
    )
    raise SystemExit("FAIL_OPEN: nao disparou LEDGER_PERSISTENCE_FAILURE sob -O")
except UsfP7ContractError as exc:
    if exc.code is not UsfP7RejectionCode.LEDGER_PERSISTENCE_FAILURE:
        raise SystemExit(f"codigo incorreto sob -O: {exc.code!r}")

print("OK_PYTHON_O_P4_R5")
"""
    env = dict(os.environ)
    env["PYTHONPATH"] = str(AGI_CORE_SRC)
    completed = subprocess.run(
        [sys.executable, "-O", "-c", probe],
        check=False,
        capture_output=True,
        text=True,
        env=env,
    )
    assert completed.returncode == 0, completed.stderr or completed.stdout
    assert "OK_PYTHON_O_P4_R5" in completed.stdout


def test_effect_ledger_rfc8785_jcs_e_rejeicao_newline_final_aaca_ids(tmp_path: Path) -> None:
    """Falha fechado se `EffectLedger` não usar JCS RFC 8785 ou aceitar `\\n` final em IDs AACA."""
    import sqlite3

    preexisting_modules = set(sys.modules)
    try:
        from agi_core.copilot import effect_ledger
        from agi_core.copilot.effect_ledger import (
            _AACA_ALGORITHM_ID_RE,
            _AACA_GATE_ID_RE,
            REASON_REJECTED_UNRECONCILED_FAILURE,
            AacaOperationalSeamError,
            AacaReconciliationRecord,
            AacaReconciliationStatus,
            EffectLedgerState,
            SqliteProposalEffectLedger,
            _jcs_canonical_bytes,
            derive_operation_id,
            validate_aaca_algorithm_id,
            validate_aaca_gate_id,
        )

        # 1. Delete-first: helpers duplicados não-RFC-8785 não devem existir
        assert not hasattr(effect_ledger, "_canonical_nfc_jcs_bytes")
        assert not hasattr(effect_ledger, "_normalize_nfc_value")

        # 2. RFC 8785: ordenação UTF-16-BE (U+1F600 antes de U+E000), floats ECMAScript e NFC
        jcs_bytes = _jcs_canonical_bytes({"\ue000": 1.0, "\U0001f600": -0.0})
        assert jcs_bytes == '{"\U0001f600":0,"\ue000":1}'.encode()

        numeric_payload = {
            "neg_zero": -0.0,
            "whole_float": 1.0,
            "large_float": 1e20,
            "cafe\u0301": "e\u0301",
        }
        expected_numeric = _jcs_canonical_bytes(numeric_payload)
        assert b'"neg_zero":0' in expected_numeric
        assert b'"whole_float":1' in expected_numeric
        assert b'"large_float":100000000000000000000' in expected_numeric

        # 2b. Negativos fail-closed: NaN/Inf, inteiro fora da faixa segura IEEE-754, colisão NFC e surrogate
        for invalid_payload in (
            {"v": float("nan")},
            {"v": float("inf")},
            {"v": float("-inf")},
            {"v": 1 << 53},
            {"e\u0301": 1, "\u00e9": 2},
            {"k": "\ud800"},
        ):
            with pytest.raises(AacaOperationalSeamError):
                _jcs_canonical_bytes(invalid_payload)

        # 3. Persistência real no SqliteProposalEffectLedger serializa floats 1.0/-0.0 via RFC 8785
        db_path = tmp_path / "effect_ledger_jcs.sqlite3"
        ledger = SqliteProposalEffectLedger(db_path)

        for suffix, epoch_val, expected_token in (
            ("pos-one", 1.0, '"recorded_at_epoch":1'),
            ("neg-zero", -0.0, '"recorded_at_epoch":0'),
        ):
            idem_key = f"idem-jcs-{suffix}"
            ledger.reserve(
                idempotency_key=idem_key,
                proposal_id=f"prop-{suffix}",
                proposal_hash="0x" + ("12" * 32),
                gate_address="0x" + ("34" * 20),
            )
            rec = AacaReconciliationRecord(
                operation_id=derive_operation_id(idem_key),
                idempotency_key=idem_key,
                status=AacaReconciliationStatus.DIGEST_DIVERGENCE,
                reconciled=False,
                requires_hold=True,
                requires_reaudit=True,
                recommended_ledger_state="RECONCILIATION_REQUIRED",
                reason_code=REASON_REJECTED_UNRECONCILED_FAILURE,
                reason="divergence_jcs_check",
                recorded_at_epoch=epoch_val,
            )
            ledger.transition(
                idempotency_key=idem_key,
                to_state=EffectLedgerState.RECONCILIATION_REQUIRED,
                reason="divergence_jcs_check",
                aaca_reconciliation=rec,
            )
            with sqlite3.connect(db_path) as conn:
                pe_json = conn.execute(
                    "SELECT aaca_reconciliation_json FROM proposal_effects WHERE idempotency_key = ?",
                    (idem_key,),
                ).fetchone()[0]
                ar_json = conn.execute(
                    "SELECT reconciliation_json FROM aaca_reconciliations WHERE idempotency_key = ?",
                    (idem_key,),
                ).fetchone()[0]
            assert expected_token in pe_json
            assert expected_token in ar_json
            assert '"recorded_at_epoch":1.0' not in pe_json
            assert '"recorded_at_epoch":-0.0' not in pe_json

        # 4. Regex \A...\Z + fullmatch() rejeita \n final em algorithm_id e gate_id
        assert validate_aaca_algorithm_id("A1") == "A1"
        assert validate_aaca_algorithm_id("A23") == "A23"
        assert validate_aaca_gate_id("A-G0") == "A-G0"
        assert validate_aaca_gate_id("A-G8") == "A-G8"

        assert _AACA_ALGORITHM_ID_RE.match("A1\n") is None
        assert _AACA_ALGORITHM_ID_RE.fullmatch("A1\n") is None
        assert _AACA_GATE_ID_RE.match("A-G0\n") is None
        assert _AACA_GATE_ID_RE.fullmatch("A-G0\n") is None
        with pytest.raises(AacaOperationalSeamError, match="FAIL_CLOSED"):
            validate_aaca_algorithm_id("A1\n")
        with pytest.raises(AacaOperationalSeamError, match="FAIL_CLOSED"):
            validate_aaca_gate_id("A-G0\n")
    finally:
        for mod_name in list(sys.modules):
            if mod_name not in preexisting_modules and (
                mod_name.startswith("agi_core.copilot") or mod_name.startswith("agievm_verifier")
            ):
                sys.modules.pop(mod_name, None)
