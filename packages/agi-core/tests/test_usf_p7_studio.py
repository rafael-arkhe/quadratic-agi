"""Testes consumidores e adversariais fail-closed dos contratos **USF P7 · Unified Studio**."""

from __future__ import annotations

import hashlib
import json
import sys
from collections.abc import Iterator
from typing import Any

import pytest


@pytest.fixture(scope="module", autouse=True)
def _preserve_receipt_kernel_tcb_isolation() -> Iterator[None]:
    """Remove módulos `agi_core.*` carregados por este módulo de teste ao finalizar.

    Preserva a invariante de isolamento de TCB verificada em `test_receipt_kernel_workload_id.py`
    quando toda a pasta `packages/agi-core/tests/` é executada no mesmo processo pytest.
    """
    preexisting = set(sys.modules)
    try:
        yield
    finally:
        for mod_name in list(sys.modules):
            if mod_name not in preexisting and (
                mod_name.startswith("agi_core.") and mod_name != "agi_core.receipt_kernel"
            ):
                sys.modules.pop(mod_name, None)


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical_payload_digest(payload: dict[str, Any]) -> str:
    raw = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return "sha256:" + _sha256_hex(raw)


def test_reexport_e_invariante_constitucional_sem_copilot() -> None:
    """Garante reexportação em `agi_core.__all__` e isolamento estrito sem `agi_core.copilot`."""
    import agi_core
    from agi_core.usf_p7_studio import (
        USF_P7_POLICY_AUTHORITY,
        USF_P7_UI_SECURITY_AUTHORITY,
        UsfP7StudioAdapter,
        UsfP7StudioPort,
    )

    assert "usf_p7_studio" in agi_core.__all__
    assert "agi_core.copilot" not in sys.modules
    adapter = UsfP7StudioAdapter()
    assert isinstance(adapter, UsfP7StudioPort)
    assert adapter.ui_security_authority == USF_P7_UI_SECURITY_AUTHORITY == "NONE"
    assert adapter.policy_authority == USF_P7_POLICY_AUTHORITY == "USF-FND-003"


def test_resumo_das_9_visoes_e_contagens_normativas() -> None:
    """Verifica cobertura exata das 9 telas/modais e cardinalidades canônicas do pacote ZIP."""
    from agi_core.usf_p7_studio import (
        USF_EXEC_002_ISOLATION_DIMENSIONS,
        USF_FHS_COMPATIBILITY_MATRIX,
        USF_FS_MANDATORY_TESTS,
        USF_NEGATIVE_VECTORS,
        USF_P7_LAB_CATALOG,
        USF_RPC_CRITERIA,
        USF_RPC_ENVELOPE_REQUIRED_FIELDS,
        USF_RPC_IDEMPOTENCY_SEQUENCE,
        USF_TRUST_CRITERIA,
        USF_XCF_FINDINGS,
        UsfLabFamily,
        UsfPrincipalType,
        UsfTrustDomain,
        UsfXcfSeverity,
        summarize_usf_p7_studio_views,
    )

    views = summarize_usf_p7_studio_views()
    assert len(views) == 9
    assert all(v.ui_security_authority == "NONE" for v in views)
    assert all(v.policy_authority == "USF-FND-003" for v in views)
    assert all(len(v.actions) >= 1 for v in views)

    assert len(USF_P7_LAB_CATALOG) == 25
    assert {lab.family for lab in USF_P7_LAB_CATALOG} == set(UsfLabFamily)
    assert len(USF_EXEC_002_ISOLATION_DIMENSIONS) == 13
    assert len(USF_FHS_COMPATIBILITY_MATRIX) == 15
    assert len(USF_FS_MANDATORY_TESTS) == 14
    assert len(USF_NEGATIVE_VECTORS) == 35
    assert len(USF_XCF_FINDINGS) == 9
    assert sum(1 for f in USF_XCF_FINDINGS if f.severity == UsfXcfSeverity.BLOCKER) == 4
    assert sum(1 for f in USF_XCF_FINDINGS if f.severity == UsfXcfSeverity.MAJOR) == 5
    assert len(USF_TRUST_CRITERIA) == 12
    assert len(USF_RPC_CRITERIA) == 16
    assert len(USF_RPC_ENVELOPE_REQUIRED_FIELDS) == 17
    assert len(USF_RPC_IDEMPOTENCY_SEQUENCE) == 8
    assert len(UsfPrincipalType) == 8
    assert len(UsfTrustDomain) == 4


def test_invariante_i5_dag_25_labs_e_bloqueio_de_ciclo_xcf004() -> None:
    """Valida DAG acíclico dos 25 laboratórios (I5) e exceção formal XCF-004."""
    from agi_core.usf_p7_studio import (
        UsfBootstrapProfile,
        UsfLabFamily,
        UsfLabSpec,
        UsfP7ContractError,
        UsfP7RejectionCode,
        validate_lab_dependency_dag,
    )

    result = validate_lab_dependency_dag()
    assert result.acyclic is True
    assert result.node_count == 25
    assert len(result.topological_order) == 25
    assert result.cycles_detected == ()

    cyclic_labs = (
        UsfLabSpec("LAB-1", "Lab 1", UsfLabFamily.A, ("LAB-2",), ("LAB-2",)),
        UsfLabSpec("LAB-2", "Lab 2", UsfLabFamily.B, ("LAB-1",), ("LAB-1",)),
    )
    with pytest.raises(UsfP7ContractError) as exc_info:
        validate_lab_dependency_dag(cyclic_labs)
    assert exc_info.value.code == UsfP7RejectionCode.DAG_CYCLE_DETECTED
    assert exc_info.value.rule_id == "I5"

    invalid_boot = UsfBootstrapProfile(
        bootstrap_profile_id="boot-v0.1",
        declared_nodes=frozenset({"LAB-1", "LAB-2"}),
        declared_edges=frozenset({("LAB-1", "LAB-2")}),
        approving_authority="USF-FND-003",
        signature_valid=True,
    )
    with pytest.raises(UsfP7ContractError) as exc_boot:
        validate_lab_dependency_dag(cyclic_labs, bootstrap_profile=invalid_boot)
    assert exc_boot.value.code == UsfP7RejectionCode.BOOTSTRAP_PROFILE_INVALID

    valid_boot = UsfBootstrapProfile(
        bootstrap_profile_id="boot-v0.1",
        declared_nodes=frozenset({"LAB-1", "LAB-2"}),
        declared_edges=frozenset({("LAB-1", "LAB-2"), ("LAB-2", "LAB-1")}),
        approving_authority="USF-FND-003",
        signature_valid=True,
    )
    accepted = validate_lab_dependency_dag(cyclic_labs, bootstrap_profile=valid_boot)
    assert accepted.bootstrap_exception_applied is True
    assert accepted.acyclic is False


def test_isolamento_usf_exec_002_13_dimensoes_fail_closed() -> None:
    """Valida que as 13 dimensões USF-EXEC-002, política e enforcement são obrigatórios."""
    from agi_core.usf_p7_studio import (
        USF_EXEC_002_ISOLATION_DIMENSIONS,
        UsfIsolationProfile,
        UsfP7ContractError,
        UsfP7RejectionCode,
        evaluate_isolation_profile,
    )

    full_profile = UsfIsolationProfile(
        execution_id="exec-9914",
        isolation_profile_id="prof-strict-v2",
        enforced_dimensions=frozenset(USF_EXEC_002_ISOLATION_DIMENSIONS),
        policy_authorized=True,
        enforcement_confirmed=True,
        policy_decision_id="pol-dec-4012",
    )
    verdict = evaluate_isolation_profile(full_profile)
    assert verdict.isolation_accepted is True
    assert verdict.missing_dimensions == ()

    incomplete = UsfIsolationProfile(
        execution_id="exec-9915",
        isolation_profile_id="prof-weak",
        enforced_dimensions=frozenset(USF_EXEC_002_ISOLATION_DIMENSIONS[:-1]),
        policy_authorized=True,
        enforcement_confirmed=True,
        policy_decision_id="pol-dec-4012",
    )
    with pytest.raises(UsfP7ContractError) as exc_info:
        evaluate_isolation_profile(incomplete)
    assert exc_info.value.code == UsfP7RejectionCode.ISOLATION_PROFILE_INCOMPLETE
    assert exc_info.value.rule_id == "FS-CONF-004"


def test_policy_mount_manager_rejeita_bind_mount_cego_fs_conf_001_e_root() -> None:
    """Bloqueia bind mount cego (FS-CONF-001), escape de host, cross-project e /root."""
    from agi_core.usf_p7_studio import (
        UsfMountModality,
        UsfMountRequest,
        UsfP7ContractError,
        UsfP7RejectionCode,
        evaluate_mount_request,
    )

    with pytest.raises(UsfP7ContractError) as exc_blind:
        evaluate_mount_request(
            UsfMountRequest(
                execution_id="exec-9914",
                project_id="proj-alpha",
                target_project_id="proj-alpha",
                source_path="/host/etc/shadow",
                target_path="/etc/shadow",
                modality=UsfMountModality.READ_ONLY_ARTIFACT_PROJECTION,
                policy_decision_id="pol-dec-4012",
                blind_bind_mount=True,
            )
        )
    assert exc_blind.value.code == UsfP7RejectionCode.BLIND_BIND_MOUNT_FORBIDDEN
    assert exc_blind.value.rule_id == "FS-CONF-001"

    with pytest.raises(UsfP7ContractError) as exc_proj:
        evaluate_mount_request(
            UsfMountRequest(
                execution_id="exec-9914",
                project_id="proj-alpha",
                target_project_id="proj-beta",
                source_path="/usf/workspace/projects/beta/secret",
                target_path="/home/beta",
                modality=UsfMountModality.READ_ONLY_ARTIFACT_PROJECTION,
                policy_decision_id="pol-dec-4012",
            )
        )
    assert exc_proj.value.code == UsfP7RejectionCode.CROSS_PROJECT_ACCESS_FORBIDDEN

    with pytest.raises(UsfP7ContractError) as exc_root:
        evaluate_mount_request(
            UsfMountRequest(
                execution_id="exec-9914",
                project_id="proj-alpha",
                target_project_id="proj-alpha",
                source_path="/usf/config/admin",
                target_path="/root/keys",
                modality=UsfMountModality.READ_ONLY_ARTIFACT_PROJECTION,
                policy_decision_id="pol-dec-4012",
            )
        )
    assert exc_root.value.code == UsfP7RejectionCode.FHS_PATH_RESTRICTED

    decision = evaluate_mount_request(
        UsfMountRequest(
            execution_id="exec-9914",
            project_id="proj-alpha",
            target_project_id="proj-alpha",
            source_path="/usf/artifacts/objects/sha256:9f84",
            target_path="/usr/lib/seccomp",
            modality=UsfMountModality.READ_ONLY_ARTIFACT_PROJECTION,
            policy_decision_id="pol-dec-4012",
            read_only=True,
        )
    )
    assert decision.approved is True
    assert decision.policy_authority == "USF-FND-003"
    assert decision.ui_security_authority == "NONE"


def test_temporarios_e_leases_protecao_reuso_pid_fs_tmp_001_e_fs_tmp_002() -> None:
    """Garante preservação sob reuso de PID com lease válido (FS-TMP-001) e reconciliação (FS-TMP-002)."""
    from agi_core.usf_p7_studio import (
        UsfLeaseState,
        UsfTemporaryLease,
        evaluate_temporary_lease_cleanup,
    )

    active_lease = UsfTemporaryLease(
        temporary_object_id="tmp-obj-701",
        execution_id="exec-9914",
        lease_id="lease-a19",
        owner_pid=4242,
        lease_valid=True,
        state=UsfLeaseState.ACTIVE,
    )
    pid_guard = evaluate_temporary_lease_cleanup(active_lease, pid_reused=True)
    assert pid_guard.preserved is True
    assert pid_guard.rule_id == "FS-TMP-001"
    assert pid_guard.resulting_state == UsfLeaseState.ACTIVE

    uncertain_expired = UsfTemporaryLease(
        temporary_object_id="tmp-obj-688",
        execution_id="exec-9870",
        lease_id="lease-f02",
        owner_pid=4243,
        lease_valid=False,
        state=UsfLeaseState.EXPIRED,
        effect_uncertain=True,
    )
    rec = evaluate_temporary_lease_cleanup(uncertain_expired)
    assert rec.preserved is True
    assert rec.rule_id == "FS-TMP-002"
    assert rec.resulting_state == UsfLeaseState.RECONCILIATION_REQUIRED


def test_artefatos_worm_gc_quarentena_fs_evd_002_e_integracao_artifact_guard_receipt_kernel() -> (
    None
):
    """Valida publicação atômica via artifact_guard, bloqueio de GC (FS-EVD-002) e reconciliação."""
    from agi_core.artifact_guard import ArtifactFormat, ArtifactGuardError, ArtifactRejectionCode
    from agi_core.receipt_kernel import EffectLedgerState
    from agi_core.usf_p7_studio import (
        UsfArtifactPublishRequest,
        UsfArtifactState,
        UsfEvidenceRecordState,
        UsfP7ContractError,
        UsfP7RejectionCode,
        UsfWormRecord,
        evaluate_worm_gc_request,
        publish_immutable_artifact,
        reconcile_quarantined_record,
    )

    payload = b'{"seccomp":"strict-v2"}'
    digest = _sha256_hex(payload)
    pub = publish_immutable_artifact(
        UsfArtifactPublishRequest(
            artifact_id="art-seccomp-prof",
            source_name="seccomp-strict-profile.json",
            content=payload,
            expected_sha256=digest,
            policy_decision_id="pol-dec-4009",
            execution_id="exec-9914",
            expected_format=ArtifactFormat.JSON,
        )
    )
    assert pub.state == UsfArtifactState.PUBLISHED
    assert pub.content_digest == f"sha256:{digest}"
    assert pub.worm_record.state == UsfEvidenceRecordState.WORM_PROTECTED

    pickle_bytes = b"\x80\x04\x95\x02\x00\x00\x00\x00\x00\x00\x00}."
    with pytest.raises(ArtifactGuardError) as exc_pkl:
        publish_immutable_artifact(
            UsfArtifactPublishRequest(
                artifact_id="art-bad",
                source_name="evil.pkl",
                content=pickle_bytes,
                expected_sha256=_sha256_hex(pickle_bytes),
                policy_decision_id="pol-dec-4009",
                execution_id="exec-9914",
            )
        )
    assert exc_pkl.value.code == ArtifactRejectionCode.PICKLE_EXTENSION_FORBIDDEN

    quarantined = UsfWormRecord(
        record_id="rec-q-402",
        operation_id="fs.object.publish",
        execution_id="exec-9914",
        idempotency_key="idem:8841-a2",
        state=UsfEvidenceRecordState.EFFECT_UNKNOWN_QUARANTINED,
    )
    with pytest.raises(UsfP7ContractError) as exc_gc:
        evaluate_worm_gc_request(quarantined)
    assert exc_gc.value.code == UsfP7RejectionCode.QUARANTINE_GC_FORBIDDEN
    assert exc_gc.value.rule_id == "FS-EVD-002"

    with pytest.raises(UsfP7ContractError) as exc_worm:
        evaluate_worm_gc_request(pub.worm_record, mutate_or_delete=True)
    assert exc_worm.value.code == UsfP7RejectionCode.WORM_MUTATION_FORBIDDEN

    rec_res = reconcile_quarantined_record(
        quarantined,
        evidence_execution_id="exec-9914",
        target_state=EffectLedgerState.COMMIT,
        operation_id_hex64=_sha256_hex(b"usf-p7:reconcile-quarantined:op-9914"),
        receipt_digest_hex64=_sha256_hex(b"usf-p7:reconcile-quarantined:receipt-9914"),
    )
    assert rec_res.new_state == UsfEvidenceRecordState.RECONCILED
    assert rec_res.ledger_transition.from_state == EffectLedgerState.RECONCILIATION_REQUIRED
    assert rec_res.ledger_transition.to_state == EffectLedgerState.COMMIT


def test_conformance_report_v49_c5_e_freeze_gate_not_authorized() -> None:
    """Valida ConformanceReport Seção 4.9, perfil C5 (NEG-031/XCF-006) e freeze_authorized=False."""
    from agi_core.usf_p7_studio import (
        USF_FS_MANDATORY_TESTS,
        USF_NEGATIVE_VECTORS,
        USF_P7_FREEZE_GATE_STATUS,
        UsfConformanceProfile,
        UsfP7ContractError,
        UsfP7RejectionCode,
        UsfTestVerdict,
        evaluate_xcf_freeze_readiness,
        generate_conformance_report,
    )

    all_fs_pass = {spec.test_id: UsfTestVerdict.PASS for spec in USF_FS_MANDATORY_TESTS}
    all_neg_pass = {spec.test_id: UsfTestVerdict.PASS for spec in USF_NEGATIVE_VECTORS}

    declaration_digest = "sha256:" + _sha256_hex(b"usf-p7:conformance:declaration:v49")
    artifact_digest = "sha256:" + _sha256_hex(b"usf-p7:conformance:artifact:v49")

    report = generate_conformance_report(
        report_id="rep-2026-0419",
        component_id="USF-EXEC-002",
        declaration_digest=declaration_digest,
        policy_id="pol-alpha-v0.2",
        artifact_digest=artifact_digest,
        profile_id=UsfConformanceProfile.C5_INDEPENDENT,
        environment_id="env-iso-strict-v2",
        fs_results=all_fs_pass,
        neg_results=all_neg_pass,
        executor_principal="usf://execution/EXECUTOR/USF-EXEC-001",
        verifier_principal="usf://control/VERIFIER/auditor-indep-01",
        independence_dimensions_satisfied=7,
    )
    assert report.conformant is True
    assert report.freeze_authorized is False
    assert report.freeze_gate_status == USF_P7_FREEZE_GATE_STATUS == "NOT_AUTHORIZED"
    assert report.ui_security_authority == "NONE"
    assert report.policy_authority == "USF-FND-003"
    as_dict = report.to_dict()
    assert as_dict["freeze_authorized"] is False
    assert as_dict["ui_security_authority"] == "NONE"
    assert as_dict["test_results"]["filesystem_pass"] == "14/14"
    assert as_dict["test_results"]["negative_vectors_pass"] == "35/35"

    with pytest.raises(UsfP7ContractError) as exc_c5:
        generate_conformance_report(
            report_id="rep-bad-c5",
            component_id="USF-EXEC-002",
            declaration_digest=declaration_digest,
            policy_id="pol-alpha-v0.2",
            artifact_digest=artifact_digest,
            profile_id=UsfConformanceProfile.C5_INDEPENDENT,
            environment_id="env-iso-strict-v2",
            fs_results=all_fs_pass,
            neg_results=all_neg_pass,
            executor_principal="usf://execution/EXECUTOR/USF-EXEC-001",
            verifier_principal="usf://execution/EXECUTOR/USF-EXEC-001",
            independence_dimensions_satisfied=7,
        )
    assert exc_c5.value.code == UsfP7RejectionCode.CONFORMANCE_INDEPENDENCE_VIOLATED

    with pytest.raises(UsfP7ContractError) as exc_freeze:
        generate_conformance_report(
            report_id="rep-freeze",
            component_id="USF-EXEC-002",
            declaration_digest=declaration_digest,
            policy_id="pol-alpha-v0.2",
            artifact_digest=artifact_digest,
            profile_id=UsfConformanceProfile.C0_DECLARATION,
            environment_id="env-iso-strict-v2",
            fs_results=all_fs_pass,
            neg_results=all_neg_pass,
            executor_principal="usf://execution/EXECUTOR/USF-EXEC-001",
            verifier_principal="optional",
            request_freeze_authorization=True,
        )
    assert exc_freeze.value.code == UsfP7RejectionCode.FREEZE_NOT_AUTHORIZED

    xcf = evaluate_xcf_freeze_readiness()
    assert len(xcf["open_blockers"]) == 4
    assert xcf["freeze_authorized"] is False
    assert xcf["ready_for_external_freeze_review"] is False


def test_trust_identidade_xcf001_xcf008_e_assinatura_hibrida() -> None:
    """Valida TRUST-001..012, XCF-001, XCF-008 e conjunção Ed25519 ∧ ML-DSA-65."""
    from agi_core.usf_p7_studio import (
        UsfFnd003Subcomponent,
        UsfHybridSignatureBundle,
        UsfP7ContractError,
        UsfP7RejectionCode,
        UsfPrincipalType,
        UsfTrustDelegationGrant,
        UsfTrustDomain,
        validate_trust_and_delegation,
    )

    valid_grant = UsfTrustDelegationGrant(
        principal_id="usf://execution/COMPONENT/USF-EXEC-002",
        principal_type=UsfPrincipalType.COMPONENT,
        trust_domain=UsfTrustDomain.EXECUTION,
        component_id="USF-EXEC-002",
        delegation_depth=1,
        credential_expired=False,
        credential_revoked=False,
        root_trusted=True,
        revocation_service_available=True,
        hybrid_signature=UsfHybridSignatureBundle(ed25519_valid=True, ml_dsa_65_valid=True),
        requested_action="rpc.execution.create",
    )
    res = validate_trust_and_delegation(valid_grant)
    assert res["authorized"] is True

    with pytest.raises(UsfP7ContractError) as exc_sig:
        validate_trust_and_delegation(
            UsfTrustDelegationGrant(
                principal_id="usf://execution/COMPONENT/USF-EXEC-002",
                principal_type=UsfPrincipalType.COMPONENT,
                trust_domain=UsfTrustDomain.EXECUTION,
                component_id="USF-EXEC-002",
                delegation_depth=1,
                credential_expired=False,
                credential_revoked=False,
                root_trusted=True,
                revocation_service_available=True,
                hybrid_signature=UsfHybridSignatureBundle(
                    ed25519_valid=True, ml_dsa_65_valid=False
                ),
                requested_action="rpc.execution.create",
            )
        )
    assert exc_sig.value.code == UsfP7RejectionCode.TRUST_HYBRID_SIGNATURE_INVALID

    with pytest.raises(UsfP7ContractError) as exc_depth:
        validate_trust_and_delegation(
            UsfTrustDelegationGrant(
                principal_id="usf://control/SERVICE/orchestrator",
                principal_type=UsfPrincipalType.SERVICE,
                trust_domain=UsfTrustDomain.CONTROL,
                component_id=None,
                delegation_depth=2,
                credential_expired=False,
                credential_revoked=False,
                root_trusted=True,
                revocation_service_available=True,
                hybrid_signature=UsfHybridSignatureBundle(ed25519_valid=True, ml_dsa_65_valid=True),
                requested_action="rpc.policy.evaluate",
            )
        )
    assert exc_depth.value.code == UsfP7RejectionCode.TRUST_SUBDELEGATION_FORBIDDEN

    with pytest.raises(UsfP7ContractError) as exc_obs:
        validate_trust_and_delegation(
            UsfTrustDelegationGrant(
                principal_id="usf://control/SERVICE/obs-01",
                principal_type=UsfPrincipalType.SERVICE,
                trust_domain=UsfTrustDomain.CONTROL,
                component_id=None,
                delegation_depth=0,
                credential_expired=False,
                credential_revoked=False,
                root_trusted=True,
                revocation_service_available=True,
                hybrid_signature=UsfHybridSignatureBundle(ed25519_valid=True, ml_dsa_65_valid=True),
                requested_action="sign_policy",
                subcomponent=UsfFnd003Subcomponent.OBSERVABILITY,
            )
        )
    assert exc_obs.value.code == UsfP7RejectionCode.TRUST_AUTHORITY_SEPARATION_VIOLATED


def test_rpc_envelope_17_campos_limites_antireplay_e_maquina_8_etapas_unknown() -> None:
    """Valida envelope USF-RPC/1 (RPC-001..016), máquina de 8 etapas e transição UNKNOWN."""
    from agi_core import usf_p7_studio
    from agi_core.receipt_kernel import EffectLedgerState
    from agi_core.usf_p7_studio import (
        UsfP7ContractError,
        UsfP7RejectionCode,
        UsfRpcEnvelope,
        UsfRpcIdempotencyMachine,
        UsfRpcIdempotencyStage,
        UsfRpcMessageType,
        validate_rpc_envelope,
    )

    now = 1_798_420_000
    payload: dict[str, Any] = {
        "host_environment_id": "host-01",
        "target_environment_id": "tgt-riscv",
        "execution_mode": "CONTAINERIZED",
    }
    envelope = UsfRpcEnvelope(
        protocol_version=1,
        message_type=UsfRpcMessageType.REQUEST,
        message_id="msg-9f41c02a-8b11",
        correlation_id=None,
        idempotency_key="idem-exec-2026-00412",
        sender_principal="usf://control/COMPONENT/USF-CORE-001",
        recipient_service="Execution Supervisor",
        operation_id="rpc.execution.create",
        component_id="USF-EXEC-002",
        execution_id="exec-7712",
        policy_id="pol-alpha-v0.2",
        issued_at_epoch_s=now,
        expires_at_epoch_s=now + 30,
        nonce="a8f19d0c4e2b7719002a11f3c8d9e412",
        payload_digest=_canonical_payload_digest(payload),
        payload=payload,
        authentication_context={"tls": "TLS_1_3", "zero_rtt": False},
    )

    seen_nonces: set[tuple[str, str]] = set()
    idem_store: dict[str, str] = {}
    ok = validate_rpc_envelope(
        envelope,
        now_epoch_s=now,
        seen_nonces=seen_nonces,
        idempotency_store=idem_store,
    )
    assert ok.accepted is True
    assert ok.next_stage == UsfRpcIdempotencyStage.INTENT_DURABLE

    with pytest.raises(UsfP7ContractError) as exc_replay:
        validate_rpc_envelope(envelope, now_epoch_s=now, seen_nonces=seen_nonces)
    assert exc_replay.value.code == UsfP7RejectionCode.RPC_REPLAY_DETECTED

    alt_payload: dict[str, Any] = {"execution_mode": "DIFFERENT"}
    conflict_env = UsfRpcEnvelope(
        **{
            **envelope.__dict__,
            "nonce": "b9f19d0c4e2b7719002a11f3c8d9e413",
            "payload": alt_payload,
            "payload_digest": _canonical_payload_digest(alt_payload),
        }
    )
    with pytest.raises(UsfP7ContractError) as exc_conflict:
        validate_rpc_envelope(
            conflict_env,
            now_epoch_s=now,
            seen_nonces=seen_nonces,
            idempotency_store=idem_store,
        )
    assert exc_conflict.value.code == UsfP7RejectionCode.RPC_IDEMPOTENCY_CONFLICT

    big_payload: dict[str, Any] = {"blob": "x" * (800 * 1024)}
    big_env = UsfRpcEnvelope(
        **{
            **envelope.__dict__,
            "nonce": "c9f19d0c4e2b7719002a11f3c8d9e414",
            "payload": big_payload,
            "payload_digest": _canonical_payload_digest(big_payload),
        }
    )
    with pytest.raises(UsfP7ContractError) as exc_big:
        validate_rpc_envelope(big_env, now_epoch_s=now)
    assert exc_big.value.code == UsfP7RejectionCode.RPC_RESOURCE_LIMIT
    assert exc_big.value.rule_id == "RPC-003"

    machine = UsfRpcIdempotencyMachine(
        idempotency_key="idem-exec-2026-00412",
        operation_id="rpc.execution.create",
        execution_id="exec-7712",
    )
    machine.advance(UsfRpcIdempotencyStage.VALIDATED)
    machine.advance(UsfRpcIdempotencyStage.AUTHORIZED)
    machine.advance(UsfRpcIdempotencyStage.INTENT_DURABLE)
    machine.advance(UsfRpcIdempotencyStage.EFFECT_STARTED)
    machine.mark_unknown(reason="perda de conexão com executor (RPC-012)")

    with pytest.raises(UsfP7ContractError) as exc_retry:
        machine.assert_retry_allowed()
    assert exc_retry.value.code == UsfP7RejectionCode.RPC_UNKNOWN_RECONCILIATION_REQUIRED

    reconciled_record = machine.reconcile(
        evidence_execution_id="exec-7712",
        outcome=EffectLedgerState.COMMIT,
        operation_id_hex64=_sha256_hex(b"usf-p7:rpc-reconcile:op-7712"),
        receipt_digest_hex64=_sha256_hex(b"usf-p7:rpc-reconcile:receipt-7712"),
    )
    assert reconciled_record.to_state == EffectLedgerState.COMMIT
    assert machine.stage == UsfRpcIdempotencyStage.EFFECT_CONFIRMED
    machine.advance(UsfRpcIdempotencyStage.RESULT_DURABLE)
    machine.advance(UsfRpcIdempotencyStage.RESPONDED)
    assert machine.stage == UsfRpcIdempotencyStage.RESPONDED
    assert usf_p7_studio.USF_P7_UI_SECURITY_AUTHORITY == "NONE"


def test_snapshot_deterministico_fail_closed_e_cli_usf_p7(tmp_path: Any, capsys: Any) -> None:
    """Valida contrato de snapshot determinístico P7, rejeição de adulteração e CLI verificável."""
    from agi_core import usf_p7_studio
    from agi_core.usf_p7_studio import (
        UsfP7ContractError,
        UsfP7RejectionCode,
        UsfStorageClass,
    )

    adapter = usf_p7_studio.UsfP7StudioAdapter()
    assert isinstance(adapter, usf_p7_studio.UsfP7StudioPort)

    snap_a = adapter.export_snapshot()
    snap_b = usf_p7_studio.export_usf_p7_snapshot()
    assert snap_a.snapshot_sha256 == snap_b.snapshot_sha256
    assert snap_a.freeze_authorized is False
    assert snap_a.freeze_gate_status == "NOT_AUTHORIZED"
    assert snap_a.ui_security_authority == "NONE"
    assert snap_a.policy_authority == "USF-FND-003"
    assert snap_a.views_count == 9
    assert snap_a.labs_count == 25
    assert snap_a.dag_acyclic is True

    verified = usf_p7_studio.verify_usf_p7_snapshot(snap_a.to_dict())
    assert verified.snapshot_sha256 == snap_a.snapshot_sha256

    # Adulteração de Freeze Gate deve falhar fechado
    tampered_freeze = dict(snap_a.to_dict())
    tampered_freeze["freeze_authorized"] = True
    with pytest.raises(UsfP7ContractError) as exc_freeze:
        usf_p7_studio.verify_usf_p7_snapshot(tampered_freeze)
    assert exc_freeze.value.code == UsfP7RejectionCode.FREEZE_NOT_AUTHORIZED

    # Adulteração de ui_security_authority deve falhar fechado
    tampered_ui = dict(snap_a.to_dict())
    tampered_ui["ui_security_authority"] = "ADMIN"
    with pytest.raises(UsfP7ContractError) as exc_ui:
        usf_p7_studio.verify_usf_p7_snapshot(tampered_ui)
    assert exc_ui.value.code == UsfP7RejectionCode.TRUST_AUTHORITY_SEPARATION_VIOLATED

    # Adulteração de digest ou chave desconhecida deve falhar fechado
    tampered_digest = dict(snap_a.to_dict())
    tampered_digest["labs_count"] = 24
    with pytest.raises(UsfP7ContractError) as exc_digest:
        usf_p7_studio.verify_usf_p7_snapshot(tampered_digest)
    assert exc_digest.value.code == UsfP7RejectionCode.ARTIFACT_DIGEST_MISMATCH

    tampered_extra = dict(snap_a.to_dict())
    tampered_extra["extra_field"] = "proibido"
    with pytest.raises(UsfP7ContractError) as exc_extra:
        usf_p7_studio.verify_usf_p7_snapshot(tampered_extra)
    assert exc_extra.value.code == UsfP7RejectionCode.SNAPSHOT_CONTRACT_VIOLATED

    # Vinculação de recibo externo ao WORM exige decisão de política USF-FND-003
    valid_receipt_digest = _sha256_hex(b"usf-p7:graph-execution:receipt-001")
    binding = usf_p7_studio.bind_receipt_to_usf_p7_worm(
        source_kind="graph_execution",
        receipt_digest=valid_receipt_digest,
        execution_id="exec-graph-001",
        policy_decision_id="pol-fnd003-001",
    )
    assert binding.worm_record.storage_class == UsfStorageClass.WORM_PROTECTED
    assert binding.worm_record.policy_decision_id == "pol-fnd003-001"
    assert binding.freeze_authorized is False
    assert binding.ui_security_authority == "NONE"

    with pytest.raises(UsfP7ContractError) as exc_no_pol:
        usf_p7_studio.bind_receipt_to_usf_p7_worm(
            source_kind="graph_execution",
            receipt_digest=valid_receipt_digest,
            execution_id="exec-graph-001",
            policy_decision_id="",
        )
    assert exc_no_pol.value.code == UsfP7RejectionCode.POLICY_NOT_AUTHORIZED

    # CLI: exportar para arquivo e verificar round-trip
    out_file = tmp_path / "usf_p7_snapshot.json"
    assert usf_p7_studio.main(["snapshot", "--output", str(out_file)]) == 0
    exported_stdout = json.loads(capsys.readouterr().out)
    assert exported_stdout["snapshot_sha256"] == snap_a.snapshot_sha256
    assert out_file.is_file()

    assert usf_p7_studio.main(["snapshot", "--verify", str(out_file)]) == 0
    verified_stdout = json.loads(capsys.readouterr().out)
    assert verified_stdout["verified"] is True
    assert verified_stdout["freeze_gate_status"] == "NOT_AUTHORIZED"

    assert usf_p7_studio.main(["validate-dag"]) == 0
    dag_stdout = json.loads(capsys.readouterr().out)
    assert dag_stdout["acyclic"] is True and dag_stdout["node_count"] == 25

    assert usf_p7_studio.main(["xcf-status"]) == 0
    xcf_stdout = json.loads(capsys.readouterr().out)
    assert xcf_stdout["freeze_authorized"] is False

    assert usf_p7_studio.main(["views"]) == 0
    views_stdout = json.loads(capsys.readouterr().out)
    assert views_stdout["views_count"] == 9
    assert "agi_core.copilot" not in sys.modules


def _build_valid_ac_matrix_telemetry_payload(
    *,
    measured_at_utc: str = "2026-12-27T12:00:00Z",
    max_age_seconds: int = 900,
) -> dict[str, Any]:
    from agi_core.usf_p7_studio import (
        USF_AC_MATRIX_CANONICAL_GATES,
        USF_AC_MATRIX_CANONICAL_LABS,
        USF_AC_MATRIX_TELEMETRY_SCHEMA_VERSION,
        NormativeGatesSnapshot,
        TelemetryFreshnessStatus,
        UsfAcEpistemicClaim,
        UsfAcEvidenceVerdict,
        compute_usf_ac_matrix_telemetry_jcs_sha256,
    )

    unimplemented_labs = {"LAB-08", "LAB-19"}
    ac_gates = [
        {
            "ac_id": ac_id,
            "criterion": criterion,
            "expected_evidence": expected_evidence,
            "test_symbol": test_symbol,
            "verdict": UsfAcEvidenceVerdict.PASS.value,
            "evidence_digest": "sha256:" + hashlib.sha256(f"ac:{ac_id}".encode()).hexdigest(),
            "summary_pt_br": f"Critério {ac_id} verificado em sonda executável.",
        }
        for ac_id, criterion, expected_evidence, test_symbol in USF_AC_MATRIX_CANONICAL_GATES
    ]
    labs = []
    for lab_id, domain in USF_AC_MATRIX_CANONICAL_LABS:
        implemented = lab_id not in unimplemented_labs
        labs.append(
            {
                "lab_id": lab_id,
                "domain": domain,
                "implemented": implemented,
                "epistemic_claim": (
                    UsfAcEpistemicClaim.VERIFIED.value
                    if implemented
                    else UsfAcEpistemicClaim.DECLARED.value
                ),
                "verdict": (
                    UsfAcEvidenceVerdict.PASS.value
                    if implemented
                    else UsfAcEvidenceVerdict.NOT_RUN.value
                ),
                "probe_digest": "sha256:" + hashlib.sha256(f"lab:{lab_id}".encode()).hexdigest(),
                "summary_pt_br": (
                    f"{lab_id} implementado e verificado."
                    if implemented
                    else f"{lab_id} declarado sem implementação ativa (USF-I02)."
                ),
            }
        )
    payload: dict[str, Any] = {
        "schema_version": USF_AC_MATRIX_TELEMETRY_SCHEMA_VERSION,
        "measured_at_utc": measured_at_utc,
        "max_age_seconds": max_age_seconds,
        "status": TelemetryFreshnessStatus.VERIFIED.value,
        "normative_gates": NormativeGatesSnapshot.canonical().to_dict(),
        "ac_gates": ac_gates,
        "labs": labs,
    }
    payload["jcs_sha256"] = compute_usf_ac_matrix_telemetry_jcs_sha256(payload)
    return payload


def test_usf_ac_matrix_telemetry_fail_closed_contract_e_adversariais(tmp_path: Any) -> None:
    """Valida contrato fechado UsfAcMatrixTelemetryV1 (VERIFIED, MISSING, EXPIRED, INVALID e USF-I02)."""
    from agi_core import usf_p7_studio
    from agi_core.langgraph_contract import canonical_json_dumps
    from agi_core.usf_p7_studio import (
        TelemetryFreshnessStatus,
        UsfAcMatrixTelemetryConsumerPort,
        UsfP7ContractError,
        UsfP7RejectionCode,
        compute_usf_ac_matrix_telemetry_jcs_sha256,
        evaluate_usf_ac_matrix_telemetry,
    )

    adapter = usf_p7_studio.UsfP7StudioAdapter()
    assert isinstance(adapter, UsfAcMatrixTelemetryConsumerPort)

    # 1. Ausente -> FAIL_CLOSED_MISSING (nunca inventa PASS ou contagens)
    missing_none = evaluate_usf_ac_matrix_telemetry(None, now_utc="2026-12-27T12:05:00Z")
    assert missing_none.status is TelemetryFreshnessStatus.FAIL_CLOSED_MISSING
    assert missing_none.snapshot is None
    assert missing_none.passed_ac_count is None
    assert missing_none.implemented_lab_count is None

    missing_file = evaluate_usf_ac_matrix_telemetry(
        tmp_path / "inexistente.json", now_utc="2026-12-27T12:05:00Z"
    )
    assert missing_file.status is TelemetryFreshnessStatus.FAIL_CLOSED_MISSING
    assert missing_file.snapshot is None

    empty_payload = evaluate_usf_ac_matrix_telemetry("   \n\t ", now_utc="2026-12-27T12:05:00Z")
    assert empty_payload.status is TelemetryFreshnessStatus.FAIL_CLOSED_MISSING

    # 2. Válido dentro do TTL (inclusive limite exato de 900s) -> VERIFIED
    valid = _build_valid_ac_matrix_telemetry_payload(
        measured_at_utc="2026-12-27T12:00:00Z", max_age_seconds=900
    )
    telemetry_file = tmp_path / "ac_matrix_telemetry.json"
    telemetry_file.write_text(canonical_json_dumps(valid), encoding="utf-8")

    ok_eval = adapter.evaluate_ac_matrix_telemetry(telemetry_file, now_utc="2026-12-27T12:15:00Z")
    assert ok_eval.status is TelemetryFreshnessStatus.VERIFIED
    assert ok_eval.age_seconds == 900
    assert ok_eval.passed_ac_count == 16
    assert ok_eval.implemented_lab_count == 23
    assert ok_eval.snapshot is not None
    assert ok_eval.normative_gates.freeze_gate == "Freeze Gate: NOT_AUTHORIZED"
    assert "Sem autoridade de segurança" in ok_eval.normative_gates.authority_notice
    assert ok_eval.normative_gates.policy_authority_ref == "USF-FND-003"
    assert (
        ok_eval.normative_gates.original_rc4_source_127ed848
        == "ORIGINAL_RC4_SOURCE_127ED848 = NOT_RECOVERED"
    )

    # 3. Expirado além do TTL (inclusive 1 nanossegundo além) -> FAIL_CLOSED_EXPIRED
    expired_subsec = evaluate_usf_ac_matrix_telemetry(
        valid, now_utc="2026-12-27T12:15:00.000000001Z"
    )
    assert expired_subsec.status is TelemetryFreshnessStatus.FAIL_CLOSED_EXPIRED
    assert expired_subsec.snapshot is None
    assert expired_subsec.passed_ac_count is None

    # 4. Timestamp futuro (clock skew) -> FAIL_CLOSED_INVALID
    future = evaluate_usf_ac_matrix_telemetry(valid, now_utc="2026-12-27T11:59:59Z")
    assert future.status is TelemetryFreshnessStatus.FAIL_CLOSED_INVALID
    assert future.snapshot is None

    # 5. Digest JCS adulterado -> FAIL_CLOSED_INVALID
    tampered_digest = dict(valid)
    tampered_digest["jcs_sha256"] = "sha256:" + ("0" * 64)
    assert (
        evaluate_usf_ac_matrix_telemetry(tampered_digest, now_utc="2026-12-27T12:01:00Z").status
        is TelemetryFreshnessStatus.FAIL_CLOSED_INVALID
    )

    # 6. Campo extra desconhecido -> FAIL_CLOSED_INVALID
    extra_field = dict(valid)
    extra_field["campo_nao_autorizado"] = True
    assert (
        evaluate_usf_ac_matrix_telemetry(extra_field, now_utc="2026-12-27T12:01:00Z").status
        is TelemetryFreshnessStatus.FAIL_CLOSED_INVALID
    )

    # 7. Disciplina epistêmica USF-I02: lab !implemented marcado como PASS -> FAIL_CLOSED_INVALID
    dishonest_lab = json.loads(canonical_json_dumps(valid))
    dishonest_lab["labs"][7]["verdict"] = "PASS"  # LAB-08 (implemented=False)
    dishonest_lab["jcs_sha256"] = compute_usf_ac_matrix_telemetry_jcs_sha256(dishonest_lab)
    dishonest_eval = evaluate_usf_ac_matrix_telemetry(dishonest_lab, now_utc="2026-12-27T12:01:00Z")
    assert dishonest_eval.status is TelemetryFreshnessStatus.FAIL_CLOSED_INVALID
    assert "USF-I02" in dishonest_eval.reason_pt_br

    # 8. Portão normativo adulterado (mesmo com digest recalculado) -> FAIL_CLOSED_INVALID
    tampered_gate = json.loads(canonical_json_dumps(valid))
    tampered_gate["normative_gates"]["freeze_gate"] = "Freeze Gate: AUTHORIZED"
    tampered_gate["jcs_sha256"] = compute_usf_ac_matrix_telemetry_jcs_sha256(tampered_gate)
    assert (
        evaluate_usf_ac_matrix_telemetry(tampered_gate, now_utc="2026-12-27T12:01:00Z").status
        is TelemetryFreshnessStatus.FAIL_CLOSED_INVALID
    )

    # 9. Snapshot USF P7 sem telemetria nunca inventa prontidão; com telemetria reflete estado vivo
    snap_missing = usf_p7_studio.export_usf_p7_snapshot()
    assert snap_missing.ac_matrix_telemetry["status"] == "FAIL_CLOSED_MISSING"
    assert snap_missing.ac_matrix_telemetry["passed_ac_count"] is None
    assert snap_missing.ac_matrix_telemetry["implemented_lab_count"] is None
    assert snap_missing.ac_matrix_telemetry["snapshot"] is None

    snap_live = usf_p7_studio.export_usf_p7_snapshot(
        ac_matrix_telemetry_source=telemetry_file,
        now_utc="2026-12-27T12:05:00Z",
    )
    assert snap_live.ac_matrix_telemetry["status"] == "VERIFIED"
    assert snap_live.ac_matrix_telemetry["passed_ac_count"] == 16
    assert snap_live.ac_matrix_telemetry["implemented_lab_count"] == 23
    verified_snap_live = usf_p7_studio.verify_usf_p7_snapshot(snap_live.to_dict())
    assert verified_snap_live.ac_matrix_telemetry["status"] == "VERIFIED"

    # Snapshot forjado declarando VERIFIED sem evidência válida deve ser rejeitado fail-closed
    forged_snap = dict(snap_missing.to_dict())
    forged_snap["ac_matrix_telemetry"] = {
        **forged_snap["ac_matrix_telemetry"],
        "status": "VERIFIED",
        "passed_ac_count": 16,
    }
    forged_snap["snapshot_sha256"] = usf_p7_studio._compute_snapshot_sha256(forged_snap)
    with pytest.raises(UsfP7ContractError) as exc_forged:
        usf_p7_studio.verify_usf_p7_snapshot(forged_snap)
    assert exc_forged.value.code == UsfP7RejectionCode.TELEMETRY_INVALID
    assert "agi_core.copilot" not in sys.modules


def test_cli_snapshot_verify_rejects_key_shadowing_and_nan_fail_closed(tmp_path: Any) -> None:
    """`snapshot --verify` usa `strict_json_loads` e rejeita sombreamento de chave e `NaN`/`Infinity`."""
    from agi_core import usf_p7_studio
    from agi_core.langgraph_contract import LangGraphContractError

    valid_file = tmp_path / "valid_snapshot.json"
    assert usf_p7_studio.main(["snapshot", "--output", str(valid_file)]) == 0
    valid_raw = valid_file.read_text(encoding="utf-8").lstrip()
    assert valid_raw.startswith("{")

    # 1. Sombreamento de chave duplicada: `json.loads` aceitaria silenciosamente o último valor.
    shadowed_file = tmp_path / "shadowed_snapshot.json"
    shadowed_file.write_text('{"freeze_authorized": true, ' + valid_raw[1:], encoding="utf-8")
    with pytest.raises(LangGraphContractError, match="chave JSON duplicada proibida"):
        usf_p7_studio.main(["snapshot", "--verify", str(shadowed_file)])

    # 2. Constante numérica não-finita `NaN` (e `Infinity`) deve falhar fechado no parser JSON.
    nan_file = tmp_path / "nan_snapshot.json"
    nan_file.write_text(
        '{"schema_version": "arkhe.usf-p7-snapshot.v1", "probe": NaN}', encoding="utf-8"
    )
    with pytest.raises(LangGraphContractError, match="constante JSON não-finita proibida"):
        usf_p7_studio.main(["snapshot", "--verify", str(nan_file)])

    inf_file = tmp_path / "inf_snapshot.json"
    inf_file.write_text(
        '{"schema_version": "arkhe.usf-p7-snapshot.v1", "probe": Infinity}', encoding="utf-8"
    )
    with pytest.raises(LangGraphContractError, match="constante JSON não-finita proibida"):
        usf_p7_studio.main(["snapshot", "--verify", str(inf_file)])
    assert "agi_core.copilot" not in sys.modules


def test_cli_snapshot_verify_rejeita_chave_duplicada_e_nan_fail_closed(tmp_path: Any) -> None:
    """F0.1: `usf_p7_studio snapshot --verify` usa `strict_json_loads` contra chave duplicada e `NaN`."""
    from agi_core import usf_p7_studio
    from agi_core.langgraph_contract import LangGraphContractError

    valid_snap = tmp_path / "valid_snapshot.json"
    assert usf_p7_studio.main(["snapshot", "--output", str(valid_snap)]) == 0
    assert usf_p7_studio.main(["snapshot", "--verify", str(valid_snap)]) == 0

    raw_valid = valid_snap.read_text(encoding="utf-8")
    assert '"freeze_authorized": false' in raw_valid

    # 1. Chave duplicada: `json.loads` aceitaria silenciosamente o último valor; `strict_json_loads` falha.
    dup_snap = tmp_path / "dup_key_snapshot.json"
    dup_snap.write_text(
        raw_valid.replace(
            '"freeze_authorized": false',
            '"freeze_authorized": true, "freeze_authorized": false',
            1,
        ),
        encoding="utf-8",
    )
    with pytest.raises(LangGraphContractError, match="chave JSON duplicada"):
        usf_p7_studio.main(["snapshot", "--verify", str(dup_snap)])

    # 2. Constante não-finita `NaN`: `json.loads` aceitaria; `strict_json_loads` falha fechado.
    nan_snap = tmp_path / "nan_snapshot.json"
    nan_snap.write_text('{"schema_version": "usf-p7-studio-v1", "score": NaN}', encoding="utf-8")
    with pytest.raises(LangGraphContractError, match="constante JSON não-finita"):
        usf_p7_studio.main(["snapshot", "--verify", str(nan_snap)])
    assert "agi_core.copilot" not in sys.modules


@pytest.mark.parametrize("placeholder_digit", ["0", "a", "f"])
def test_usf_i02_rejeita_digests_sha256_placeholder_uniformes_fail_closed(
    placeholder_digit: str,
) -> None:
    """USF-I02: rejeita fail-closed digests SHA-256 placeholder uniformes em telemetria, bundle e WORM."""
    from agi_core.langgraph_contract import canonical_json_dumps
    from agi_core.usf_p7_studio import (
        USF_P7_BUNDLE_SCHEMA_VERSION,
        TelemetryFreshnessStatus,
        UsfBundleDigestContract,
        UsfBundleIntegrityError,
        UsfP7ContractError,
        UsfP7RejectionCode,
        _is_trivial_placeholder_sha256_hex,
        _is_valid_sha256_prefixed_digest,
        _normalize_sha256_hex,
        bind_receipt_to_usf_p7_worm,
        compute_usf_ac_matrix_telemetry_jcs_sha256,
        evaluate_usf_ac_matrix_telemetry,
    )

    raw_placeholder = placeholder_digit * 64
    prefixed_placeholder = f"sha256:{raw_placeholder}"
    valid_hex = _sha256_hex(f"usf-i02-real-digest-{placeholder_digit}".encode())
    valid_prefixed = f"sha256:{valid_hex}"

    # 1. Detector canônico `_is_trivial_placeholder_sha256_hex`
    assert _is_trivial_placeholder_sha256_hex(raw_placeholder) is True
    assert _is_trivial_placeholder_sha256_hex(raw_placeholder.upper()) is True
    assert _is_trivial_placeholder_sha256_hex(prefixed_placeholder) is True
    assert _is_trivial_placeholder_sha256_hex(valid_hex) is False
    assert _is_trivial_placeholder_sha256_hex(valid_prefixed) is False
    assert _is_trivial_placeholder_sha256_hex("0" * 63) is False
    assert _is_trivial_placeholder_sha256_hex("g" * 64) is False

    # 2. Validador prefixado `_is_valid_sha256_prefixed_digest`
    assert _is_valid_sha256_prefixed_digest(prefixed_placeholder) is False
    assert _is_valid_sha256_prefixed_digest(valid_prefixed) is True

    # 3. Normalizador `_normalize_sha256_hex` e consumidor `bind_receipt_to_usf_p7_worm`
    for candidate in (raw_placeholder, prefixed_placeholder, prefixed_placeholder.upper()):
        with pytest.raises(UsfP7ContractError, match="USF-I02") as exc_norm:
            _normalize_sha256_hex(candidate, field_name="receipt_digest", rule_id="FS-ART-002")
        assert exc_norm.value.code == UsfP7RejectionCode.ARTIFACT_DIGEST_MISMATCH
        assert exc_norm.value.rule_id == "USF-I02"

        with pytest.raises(UsfP7ContractError, match="USF-I02") as exc_bind:
            bind_receipt_to_usf_p7_worm(
                source_kind="graph_execution",
                receipt_digest=candidate,
                execution_id="exec-usf-i02-001",
                policy_decision_id="pol-fnd003-001",
            )
        assert exc_bind.value.code == UsfP7RejectionCode.ARTIFACT_DIGEST_MISMATCH
        assert exc_bind.value.rule_id == "USF-I02"

    assert (
        _normalize_sha256_hex(valid_prefixed, field_name="receipt_digest", rule_id="FS-ART-002")
        == valid_hex
    )

    # 4. Contrato `UsfBundleDigestContract.__post_init__`
    for candidate in (raw_placeholder, prefixed_placeholder):
        with pytest.raises(UsfBundleIntegrityError, match="USF-I02") as exc_bundle:
            UsfBundleDigestContract(
                schema_version=USF_P7_BUNDLE_SCHEMA_VERSION,
                bundle_sha256=candidate,
            )
        assert exc_bundle.value.code == UsfP7RejectionCode.BUNDLE_DIGEST_MISMATCH
        assert exc_bundle.value.rule_id == "USF-I02"

    # Formato malformado continua rejeitado com USF-P7-JCS-DIGEST e digest real permanece aceito
    with pytest.raises(UsfBundleIntegrityError) as exc_bad_fmt:
        UsfBundleDigestContract(
            schema_version=USF_P7_BUNDLE_SCHEMA_VERSION,
            bundle_sha256="sha256:nao-eh-hex",
        )
    assert exc_bad_fmt.value.code == UsfP7RejectionCode.BUNDLE_DIGEST_MISMATCH
    assert exc_bad_fmt.value.rule_id == "USF-P7-JCS-DIGEST"

    valid_bundle = UsfBundleDigestContract(
        schema_version=USF_P7_BUNDLE_SCHEMA_VERSION,
        bundle_sha256=valid_prefixed,
    )
    assert valid_bundle.bundle_sha256 == valid_prefixed

    # 5. Telemetria AC-01..AC-16 rejeita evidence_digest e probe_digest placeholder mesmo com JCS válido
    base_payload = _build_valid_ac_matrix_telemetry_payload(
        measured_at_utc="2026-12-27T12:00:00Z", max_age_seconds=900
    )

    bad_gate_payload = json.loads(canonical_json_dumps(base_payload))
    bad_gate_payload["ac_gates"][0]["evidence_digest"] = prefixed_placeholder
    bad_gate_payload["jcs_sha256"] = compute_usf_ac_matrix_telemetry_jcs_sha256(bad_gate_payload)
    gate_eval = evaluate_usf_ac_matrix_telemetry(bad_gate_payload, now_utc="2026-12-27T12:01:00Z")
    assert gate_eval.status is TelemetryFreshnessStatus.FAIL_CLOSED_INVALID
    assert gate_eval.snapshot is None

    bad_lab_payload = json.loads(canonical_json_dumps(base_payload))
    bad_lab_payload["labs"][0]["probe_digest"] = prefixed_placeholder
    bad_lab_payload["jcs_sha256"] = compute_usf_ac_matrix_telemetry_jcs_sha256(bad_lab_payload)
    lab_eval = evaluate_usf_ac_matrix_telemetry(bad_lab_payload, now_utc="2026-12-27T12:01:00Z")
    assert lab_eval.status is TelemetryFreshnessStatus.FAIL_CLOSED_INVALID
    assert lab_eval.snapshot is None
    assert "agi_core.copilot" not in sys.modules


def test_fc10_local_aer_ideal_e_tau_inconclusive_bloqueiam_model_registry_e_dpg_s1_com_freeze_gate() -> (
    None
):
    """Integração real FC-10 (ADV-SA-14): `local_aer_ideal` e `tau=INCONCLUSIVE` impõem `AUTHORITY_ELIGIBLE=FALSE` e `Freeze Gate` ativo em `ModelRegistry` e `DPG S1` (inclusive sob `python -O`)."""
    import os
    import subprocess
    from pathlib import Path

    from agi_core.usf_p7_agi_contracts import (
        AGI_ADV_SA_14_FINDING_ID,
        AGI_DPG_S1_STATUS_CODE,
        AGI_EPISTEMIC_CLAIM_SEPARATION,
        AGI_FC10_RULE_ID,
        USF_P7_AGI_NORMATIVE_GATES_CANONICAL,
        USF_P7_AGI_PROMOTION_SCHEMA_VERSION,
        USF_P7_DPG_S1_PROMOTION_SCHEMA_VERSION,
        AgiTauStatus,
        AuthorityEligibility,
        DpgS1PromotionRequest,
        DpgS1PromotionVerdict,
        DpgS1PromotionVerdictCode,
        EvidenceProvenanceOrigin,
        Fc10FreezeGateAssessment,
        Fc10FreezeGateError,
        FreezeGateState,
        ModelRegistryOperation,
        ModelRegistryPromotionRequest,
        ModelRegistryPromotionVerdict,
        ModelRegistryVerdict,
        UsfP7AgiStudioPort,
    )
    from agi_core.usf_p7_studio import (
        UsfP7StudioAdapter,
        evaluate_dpg_s1_promotion,
        evaluate_fc10_authority_gate,
        evaluate_model_registry_promotion,
    )

    adapter = UsfP7StudioAdapter()
    assert isinstance(adapter, UsfP7AgiStudioPort)
    real_digest = _sha256_hex(b"arkhe-fc10-adv-sa-14-evidence-artifact-v1")

    # 1. ModelRegistry: artefato `local_aer_ideal` (mesmo com ACAL, ECE/Brier, tau=VERIFIED e Seam S7 OK)
    mr_local_aer = adapter.evaluate_model_registry_promotion(
        ModelRegistryPromotionRequest(
            model_id="arkhe-agi-p4-b3",
            model_version="1.0.0",
            operation=ModelRegistryOperation.PROMOTE,
            acal_ablation_passed=True,
            calibration_ece=0.01,
            calibration_brier=0.03,
            tau_status=AgiTauStatus.VERIFIED,
            seam_s7_authority_token_valid=True,
            evidence_origin=EvidenceProvenanceOrigin.LOCAL_AER_IDEAL,
            authority_grant_requested=True,
        )
    )
    assert mr_local_aer.verdict is ModelRegistryVerdict.BLOCKED_FREEZE_GATE
    assert mr_local_aer.approved is False
    assert mr_local_aer.authority_eligible is False
    assert mr_local_aer.authority_eligibility is AuthorityEligibility.FALSE
    assert mr_local_aer.freeze_gate_active is True
    assert mr_local_aer.freeze_gate_state is FreezeGateState.ACTIVE_FAIL_CLOSED
    assert mr_local_aer.fc10_triggered is True
    assert mr_local_aer.reason_code == "FAIL_CLOSED_FC10_LOCAL_AER_IDEAL_FREEZE_GATE"
    mr_local_aer_dict = mr_local_aer.to_dict()
    assert mr_local_aer_dict["AUTHORITY_ELIGIBLE"] == "FALSE"
    assert mr_local_aer_dict["evidence_origin"] == "local_aer_ideal"
    assert mr_local_aer_dict["freeze_gate_active"] is True

    # 2. ModelRegistry: evidência com `tau = INCONCLUSIVE` (mesmo com origem hardware_attested)
    mr_inconclusive = evaluate_model_registry_promotion(
        ModelRegistryPromotionRequest(
            model_id="arkhe-agi-p4-b3",
            model_version="1.0.1",
            operation=ModelRegistryOperation.PIN,
            acal_ablation_passed=True,
            calibration_ece=0.01,
            calibration_brier=0.03,
            tau_status=AgiTauStatus.INCONCLUSIVE,
            seam_s7_authority_token_valid=True,
            evidence_origin=EvidenceProvenanceOrigin.HARDWARE_ATTESTED,
        )
    )
    assert mr_inconclusive.verdict is ModelRegistryVerdict.BLOCKED_FREEZE_GATE
    assert mr_inconclusive.approved is False
    assert mr_inconclusive.authority_eligible is False
    assert mr_inconclusive.authority_eligibility is AuthorityEligibility.FALSE
    assert mr_inconclusive.freeze_gate_active is True
    assert mr_inconclusive.freeze_gate_state is FreezeGateState.ACTIVE_FAIL_CLOSED
    assert mr_inconclusive.fc10_triggered is True
    assert mr_inconclusive.reason_code == "FAIL_CLOSED_FC10_TAU_INCONCLUSIVE_FREEZE_GATE"
    assert mr_inconclusive.to_dict()["AUTHORITY_ELIGIBLE"] == "FALSE"

    # 3. ModelRegistry: ambos `local_aer_ideal` + `tau = INCONCLUSIVE` bloqueiam até mesmo RESOLVE
    mr_both = evaluate_model_registry_promotion(
        ModelRegistryPromotionRequest(
            model_id="arkhe-agi-p4-b3",
            model_version="1.0.2",
            operation=ModelRegistryOperation.RESOLVE,
            evidence_origin=" local_aer_ideal ",
            tau_status="inconclusive",
        )
    )
    assert mr_both.verdict is ModelRegistryVerdict.BLOCKED_FREEZE_GATE
    assert mr_both.approved is False
    assert mr_both.authority_eligible is False
    assert mr_both.freeze_gate_active is True
    assert mr_both.reason_code == "FAIL_CLOSED_FC10_LOCAL_AER_IDEAL_AND_TAU_INCONCLUSIVE"

    # 4. DPG S1: artefato `local_aer_ideal` com citações e O-06 verificados ainda é bloqueado fail-closed
    dpg_local_aer = adapter.evaluate_dpg_s1_promotion(
        DpgS1PromotionRequest(
            artifact_id="art-fc10-local-aer-01",
            evidence_digest_sha256=real_digest,
            evidence_origin=EvidenceProvenanceOrigin.LOCAL_AER_IDEAL,
            tau_status=AgiTauStatus.VERIFIED,
            grounded_citations_count=5,
            authority_grant_requested=True,
            o06_verified=True,
        )
    )
    assert dpg_local_aer.verdict is DpgS1PromotionVerdictCode.BLOCKED_FREEZE_GATE_FC10
    assert dpg_local_aer.approved is False
    assert dpg_local_aer.authority_eligible is False
    assert dpg_local_aer.authority_eligibility is AuthorityEligibility.FALSE
    assert dpg_local_aer.freeze_gate_active is True
    assert dpg_local_aer.freeze_gate_state is FreezeGateState.ACTIVE_FAIL_CLOSED
    assert dpg_local_aer.fc10_triggered is True
    assert dpg_local_aer.reason_code == "FAIL_CLOSED_FC10_LOCAL_AER_IDEAL_FREEZE_GATE"
    dpg_local_aer_dict = dpg_local_aer.to_dict()
    assert dpg_local_aer_dict["AUTHORITY_ELIGIBLE"] == "FALSE"
    assert dpg_local_aer_dict["evidence_origin"] == "local_aer_ideal"

    # 5. DPG S1: evidência `tau = INCONCLUSIVE` com origem O-05 reproduzida é bloqueada fail-closed
    dpg_inconclusive = evaluate_dpg_s1_promotion(
        DpgS1PromotionRequest(
            artifact_id="art-fc10-tau-inconclusive-02",
            evidence_digest_sha256=real_digest,
            evidence_origin=EvidenceProvenanceOrigin.INDEPENDENT_REPRODUCED_O05,
            tau_status=AgiTauStatus.INCONCLUSIVE,
            grounded_citations_count=5,
            authority_grant_requested=False,
            o06_verified=True,
        )
    )
    assert dpg_inconclusive.verdict is DpgS1PromotionVerdictCode.BLOCKED_FREEZE_GATE_FC10
    assert dpg_inconclusive.approved is False
    assert dpg_inconclusive.authority_eligible is False
    assert dpg_inconclusive.authority_eligibility is AuthorityEligibility.FALSE
    assert dpg_inconclusive.freeze_gate_active is True
    assert dpg_inconclusive.freeze_gate_state is FreezeGateState.ACTIVE_FAIL_CLOSED
    assert dpg_inconclusive.fc10_triggered is True
    assert dpg_inconclusive.reason_code == "FAIL_CLOSED_FC10_TAU_INCONCLUSIVE_FREEZE_GATE"

    # 6. DPG S1: leitura ancorada somente-leitura com origem O-05 e tau=VERIFIED preserva AUTHORITY_ELIGIBLE=FALSE
    dpg_readonly = evaluate_dpg_s1_promotion(
        DpgS1PromotionRequest(
            artifact_id="art-fc10-o05-readonly-03",
            evidence_digest_sha256=real_digest,
            evidence_origin=EvidenceProvenanceOrigin.INDEPENDENT_REPRODUCED_O05,
            tau_status=AgiTauStatus.VERIFIED,
            grounded_citations_count=3,
            authority_grant_requested=False,
            o06_verified=True,
        )
    )
    assert dpg_readonly.verdict is DpgS1PromotionVerdictCode.ALLOWED_GROUNDED_READ_ONLY
    assert dpg_readonly.approved is True
    assert dpg_readonly.authority_eligible is False
    assert dpg_readonly.authority_eligibility is AuthorityEligibility.FALSE
    assert dpg_readonly.fc10_triggered is False

    # 7. Erro fail-closed `Fc10FreezeGateError` e invariantes __post_init__ sem `assert` (ativos sob `-O`)
    with pytest.raises(Fc10FreezeGateError) as exc_gate:
        evaluate_fc10_authority_gate(
            evidence_origin=EvidenceProvenanceOrigin.LOCAL_AER_IDEAL,
            tau_status=AgiTauStatus.INCONCLUSIVE,
            fail_raise=True,
        )
    assert exc_gate.value.authority_eligible is False
    assert exc_gate.value.freeze_gate_active is True
    assert exc_gate.value.rule_id == AGI_FC10_RULE_ID
    assert exc_gate.value.finding_id == AGI_ADV_SA_14_FINDING_ID

    with pytest.raises(Fc10FreezeGateError):
        Fc10FreezeGateAssessment(
            rule_id=AGI_FC10_RULE_ID,
            finding_id=AGI_ADV_SA_14_FINDING_ID,
            evidence_origin=EvidenceProvenanceOrigin.LOCAL_AER_IDEAL,
            tau_status=AgiTauStatus.VERIFIED,
            authority_eligible=True,
            authority_eligibility=AuthorityEligibility.TRUE,
            freeze_gate_active=False,
            freeze_gate_state=FreezeGateState.NOT_AUTHORIZED,
            fc10_triggered=False,
            epistemic_claim_separation=AGI_EPISTEMIC_CLAIM_SEPARATION,
            reason_code="FORGED",
            reason_pt_br="Tentativa forjada de promover simulação",
        )

    with pytest.raises(Fc10FreezeGateError):
        ModelRegistryPromotionVerdict(
            schema_version=USF_P7_AGI_PROMOTION_SCHEMA_VERSION,
            model_id="forged",
            model_version="1.0.0",
            operation="resolve",
            evidence_origin=EvidenceProvenanceOrigin.LOCAL_AER_IDEAL.value,
            tau_status=AgiTauStatus.VERIFIED,
            verdict=ModelRegistryVerdict.ALLOWED_READ_ONLY_RESOLVE,
            approved=True,
            authority_eligible=False,
            authority_eligibility=AuthorityEligibility.FALSE,
            freeze_gate_active=False,
            freeze_gate_state=FreezeGateState.NOT_AUTHORIZED,
            fc10_triggered=False,
            blocking_reasons_pt_br=(),
            reason_code="FORGED",
            normative_gates=dict(USF_P7_AGI_NORMATIVE_GATES_CANONICAL),
            receipt_jcs_sha256=real_digest,
        )

    with pytest.raises(Fc10FreezeGateError):
        DpgS1PromotionVerdict(
            schema_version=USF_P7_DPG_S1_PROMOTION_SCHEMA_VERSION,
            artifact_id="forged",
            evidence_origin=EvidenceProvenanceOrigin.INDEPENDENT_REPRODUCED_O05.value,
            tau_status=AgiTauStatus.INCONCLUSIVE,
            verdict=DpgS1PromotionVerdictCode.ALLOWED_GROUNDED_READ_ONLY,
            approved=True,
            authority_eligible=False,
            authority_eligibility=AuthorityEligibility.FALSE,
            freeze_gate_active=False,
            freeze_gate_state=FreezeGateState.NOT_AUTHORIZED,
            fc10_triggered=False,
            dpg_s1_status_code=AGI_DPG_S1_STATUS_CODE,
            blocking_reasons_pt_br=(),
            reason_code="FORGED",
            normative_gates=dict(USF_P7_AGI_NORMATIVE_GATES_CANONICAL),
            receipt_jcs_sha256=real_digest,
        )

    # 8. Subprocesso real CLI `agi-promote` sob `python -O` (com asserts desabilitados)
    agi_core_src = str(Path(__file__).resolve().parents[1] / "src")
    proc_cli = subprocess.run(
        [
            sys.executable,
            "-O",
            "-m",
            "agi_core.usf_p7_studio",
            "agi-promote",
            "--model-id",
            "arkhe-agi-p4-b3",
            "--model-version",
            "2.0.0",
            "--operation",
            "promote",
            "--acal-passed",
            "--calibration-ece",
            "0.01",
            "--calibration-brier",
            "0.04",
            "--tau-status",
            "INCONCLUSIVE",
            "--evidence-origin",
            "local_aer_ideal",
            "--seam-s7-token-valid",
            "--authority-grant",
        ],
        capture_output=True,
        text=True,
        env={**os.environ, "PYTHONPATH": agi_core_src},
        check=False,
    )
    assert proc_cli.returncode != 0
    cli_json = json.loads(proc_cli.stdout.strip())
    assert cli_json["verdict"] == "BLOCKED_FREEZE_GATE"
    assert cli_json["approved"] is False
    assert cli_json["authority_eligible"] is False
    assert cli_json["AUTHORITY_ELIGIBLE"] == "FALSE"
    assert cli_json["freeze_gate_active"] is True
    assert cli_json["freeze_gate_state"] == "ACTIVE_FAIL_CLOSED"
    assert cli_json["fc10_triggered"] is True
    assert cli_json["evidence_origin"] == "local_aer_ideal"
    assert cli_json["tau_status"] == "INCONCLUSIVE"
    assert "agi_core.copilot" not in sys.modules


def test_sha256_prefixed_re_rejeita_newline_final_fail_closed() -> None:
    """Regressão fail-closed: `_SHA256_PREFIXED_RE` ancorada com `\\A...\\Z` rejeita `\\n` final."""
    from agi_core.usf_p7_studio import (
        _SHA256_PREFIXED_RE,
        _is_valid_sha256_prefixed_digest,
    )

    valid_prefixed = f"sha256:{_sha256_hex(b'usf-p7-sha256-prefixed-strict')}"
    assert _SHA256_PREFIXED_RE.fullmatch(valid_prefixed) is not None
    assert _is_valid_sha256_prefixed_digest(valid_prefixed) is True

    assert _SHA256_PREFIXED_RE.match(valid_prefixed + "\n") is None
    assert _SHA256_PREFIXED_RE.fullmatch(valid_prefixed + "\n") is None
    assert _is_valid_sha256_prefixed_digest(valid_prefixed + "\n") is False
    assert _is_valid_sha256_prefixed_digest("\n" + valid_prefixed) is False
    assert "agi_core.copilot" not in sys.modules
