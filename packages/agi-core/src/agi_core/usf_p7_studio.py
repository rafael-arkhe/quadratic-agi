"""Contratos normativos e validadores fail-closed do **USF P7 · Unified Studio** (`agi_core`).

Alinha o backend Python de `rafael-arkhe/quadratic-agi` às 9 visões, payloads de modais/ações,
catálogos e invariantes do pacote `stitch_sistema_completo_de_gest_o.zip` sem introduzir
frontend falso e preservando rigorosamente a separação de autoridade:

- `ui_security_authority = "NONE"` (`Sem autoridade de segurança`)
- `policy_authority = "USF-FND-003"`
- `freeze_authorized = False` (`Freeze Gate: NOT_AUTHORIZED`)

INVARIANTE CONSTITUCIONAL:
Este módulo utiliza exclusivamente biblioteca padrão Python e módulos puros de `agi_core`
(`artifact_guard` e `receipt_kernel`) na carga do módulo. NUNCA importa `agi_core.copilot`,
`langgraph` nem clientes de rede; `agi_n1_stages.compliance` só é carregado sob demanda em
`export_usf_p7_compliance_bundle()` quando nenhum exportador de trilha é injetado.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import math
import os
import re
import sys
import time
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from agi_core.artifact_guard import (
    ArtifactFormat,
    ArtifactGuardPort,
    ArtifactValidationResult,
    FailClosedArtifactGuard,
)
from agi_core.langgraph_contract import (
    LangGraphContractError,
    canonical_json_dumps,
    strict_json_loads,
)
from agi_core.receipt_kernel import (
    EFFECT_LEDGER_SCHEMA_VERSION,
    EffectLedgerError,
    EffectLedgerState,
    EffectLedgerTransitionRecord,
    parse_effect_state,
    validate_effect_transition,
)
from agi_core.usf_p7_agi_contracts import (
    ADV_SA_INVARIANT_IDS,
    ADV_SA_SCENARIO_IDS,
    AGI_ACTION_GATE_FUNNEL_STAGES,
    AGI_ACTION_GATES,
    AGI_ADV_SA_14_FINDING_ID,
    AGI_AGITB_SIGNALS_COUNT,
    AGI_ASI_GOVERNANCE_LEVELS,
    AGI_ASM_INVARIANTS,
    AGI_DPG_S1_STATUS_CODE,
    AGI_EPISTEMIC_CLAIM_SEPARATION,
    AGI_EVAL_AXES,
    AGI_FC10_RULE_ID,
    AGI_INV_ARKHE_IDS,
    AGI_MODEL_REGISTRY_OPERATIONS,
    AGI_O06_CHECKLIST_TOTAL,
    AGI_SEAMS,
    AGI_SIMULATION_ORIGIN_LOCAL_AER_IDEAL,
    AGI_STANDALONE_SIX_LAYERS,
    ARKHE_JOB_PROTOCOL_VERSION,
    ARKHE_P2P_AEAD_CIPHER,
    ARKHE_P2P_CONTENT_HASH,
    ECON_ALLOWED_PROVISIONING_ACTIONS,
    ECON_EFFECTIVE_VOTE_WEIGHT,
    ECON_ISOLATION_ADVERSARIAL_ID,
    ECON_ISOLATION_RULE_ID,
    ECON_ISOLATION_TAG,
    ECON_ISOLATION_VIOLATION_CODE,
    ECON_ORIGIN_DOMAINS,
    P2_CANONICAL_ERROR_CODES,
    RESOURCE_PROVISIONING_ONLY,
    USF_P7_ADV_SA_MANIFEST_SCHEMA_VERSION,
    USF_P7_AGI_CANONICALIZATION,
    USF_P7_AGI_CONTAINMENT_SCHEMA_VERSION,
    USF_P7_AGI_DISPATCH_SCHEMA_VERSION,
    USF_P7_AGI_EVIDENCE_BUNDLE_REQUIRED_KEYS,
    USF_P7_AGI_EVIDENCE_SCHEMA_VERSION,
    USF_P7_AGI_NORMATIVE_GATES_CANONICAL,
    USF_P7_AGI_PROMOTION_SCHEMA_VERSION,
    USF_P7_AGI_SNAPSHOT_ALLOWED_KEYS,
    USF_P7_AGI_SNAPSHOT_SCHEMA_VERSION,
    USF_P7_DEPIN_JOB_SCHEMA_VERSION,
    USF_P7_DPG_S1_PROMOTION_SCHEMA_VERSION,
    USF_P7_ECON_ISOLATION_SCHEMA_VERSION,
    USF_P7_P2P_VALIDATION_SCHEMA_VERSION,
    USF_P7_STANDALONE_APP_SNAPSHOT_ALLOWED_KEYS,
    USF_P7_STANDALONE_APP_SNAPSHOT_SCHEMA_VERSION,
    ActionGateFunnelSummary,
    AdvSaExecutionScope,
    AdvSaManifestReport,
    AdvSaScenarioResult,
    AdvSaScenarioSpec,
    AdvSaScenarioStatus,
    AgiActionDispatchRequest,
    AgiActionDispatchVerdict,
    AgiActionVerdict,
    AgiCognitionMemoryDomain,
    AgiContainmentCommandRequest,
    AgiContainmentCommandVerdict,
    AgiContainmentTarget,
    AgiContainmentVerdict,
    AgiEvalFormalProofsDomain,
    AgiEvidenceInspectionVerdict,
    AgiExecutionContainmentDomain,
    AgiGovernanceFederationDomain,
    AgiTauStatus,
    ArkheSdp1Envelope,
    AuditCalibrationO06Summary,
    AuthorityEligibility,
    BitstringStatusState,
    DepinJobProtocolRequest,
    DepinJobProtocolVerdict,
    DepinJobStage,
    DepinJobVerdictCode,
    DpgS1FilterSummary,
    DpgS1PromotionRequest,
    DpgS1PromotionVerdict,
    DpgS1PromotionVerdictCode,
    EconGovernanceTarget,
    EconIsolationCheckResult,
    EconIsolationGuardPort,
    EconIsolationViolationError,
    EconomicIsolationPayload,
    EconPayloadOrigin,
    EvidenceProvenanceOrigin,
    Fc10FreezeGateAssessment,
    Fc10FreezeGateError,
    FreezeGateState,
    GovernanceL7L10Summary,
    L7GovernanceDecisionRequest,
    L7GovernanceDecisionVerdict,
    L10QuorumVoteRequest,
    L10QuorumVoteVerdict,
    ModelRegistryOperation,
    ModelRegistryPromotionRequest,
    ModelRegistryPromotionVerdict,
    ModelRegistryVerdict,
    OPERATIONAL_PROFILES,
    OperationalProfile,
    P2CanonicalErrorCode,
    P2pBoundaryValidationRequest,
    P2pBoundaryValidationVerdict,
    P2pBoundaryVerdictCode,
    P2pMandateAdmissionRequest,
    P2pNodeProfile,
    P2pPeerObservation,
    P2pTransportKind,
    P2pWorkerStopObservation,
    P2RuntimeAndAdvSaManifestPort,
    P2RuntimeErrorMapping,
    StandaloneAppAgiSnapshot,
    StandaloneAppLayerSummary,
    StandaloneAppSnapshot,
    UsfP7AgiSnapshot,
    UsfP7AgiStudioPort,
    UsfP7StandaloneAppPort,
    WorkerContainmentState,
    WormGraphNegSummary,
    resolve_operational_profile,
    validate_arkhe_sdp1_envelope,
    validate_depin_job_protocol_sequence,
    validate_p2p_node_transport_boundary,
    validate_p2p_p0_admission,
    validate_p2p_peers_no_mocks,
    validate_tau_authority_gate,
    validate_worker_containment_ack_not_stopped,
)

# ---------------------------------------------------------------------------
# Constantes normativas globais (USF P7 · Unified Studio)
# ---------------------------------------------------------------------------

USF_P7_SCHEMA_VERSION: str = "arkhe.usf-p7-studio.v1"
USF_P7_SNAPSHOT_SCHEMA_VERSION: str = "arkhe.usf-p7-snapshot.v1"
USF_P7_BUNDLE_SCHEMA_VERSION: str = "arkhe.usf-p7-bundle.v1"
USF_P7_M6_BUNDLE_SCHEMA_VERSION: str = "arkhe.m6-usf-p7-bundle.v1"
USF_P7_WORM_BLOCK_SCHEMA_VERSION: str = "arkhe.usf-p7-worm-block.v1"
USF_P7_BUNDLE_CANONICALIZATION: str = "RFC8785-JCS"
USF_P7_WORM_BLOCK_DIGEST_DOMAIN: bytes = b"ARKHE:USF_P7:WORM_BLOCK:JCS:v1\x00"
USF_P7_UI_SECURITY_AUTHORITY: str = "NONE"
USF_P7_UI_SECURITY_AUTHORITY_LABEL: str = "Sem autoridade de segurança"
USF_P7_POLICY_AUTHORITY: str = "USF-FND-003"
USF_P7_FREEZE_GATE_STATUS: str = "NOT_AUTHORIZED"
ORIGINAL_RC4_SOURCE_127ED848: str = "NOT_RECOVERED"
USF_P7_SNAPSHOT_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "studio_schema_version",
        "suite_version",
        "filesystem_contract_version",
        "trust_spec_version",
        "rpc_spec_version",
        "hybrid_sig_profile",
        "ui_security_authority",
        "policy_authority",
        "freeze_authorized",
        "freeze_gate_status",
        "views_count",
        "labs_count",
        "dag_acyclic",
        "topological_order",
        "isolation_dimensions_count",
        "fhs_paths_count",
        "fs_mandatory_tests_count",
        "negative_vectors_count",
        "xcf_total_findings",
        "xcf_open_blockers",
        "xcf_open_majors",
        "ready_for_external_freeze_review",
        "ac_matrix_telemetry",
        "snapshot_sha256",
    }
)
USF_P7_SNAPSHOT_REQUIRED_KEYS: frozenset[str] = USF_P7_SNAPSHOT_ALLOWED_KEYS
USF_P7_SUITE_VERSION: str = "USF-UCC-CONFORMANCE-TESTPLAN-v0.1"
USF_P7_FILESYSTEM_CONTRACT_VERSION: str = "USF-FILESYSTEM-HIERARCHY-CONTRACT-v0.2-draft"
USF_P7_TRUST_SPEC_VERSION: str = "USF-TRUST-AND-IDENTITY-SPEC-v0.1"
USF_P7_RPC_PROTOCOL_VERSION: int = 1
USF_P7_RPC_SPEC_VERSION: str = "USF-IPC-RPC-PROTOCOL-SPEC-v0.1"
USF_P7_HYBRID_SIG_PROFILE: str = "USF-HYBRID-SIG-01"
USF_P7_BOOTSTRAP_PROFILE_SPEC: str = "USF-BOOTSTRAP-PROFILE-v0.1"

USF_RPC_MAX_ENVELOPE_BYTES: int = 1024 * 1024  # 1 MiB
USF_RPC_MAX_PAYLOAD_BYTES: int = 768 * 1024  # 768 KiB
USF_RPC_TIMESTAMP_TOLERANCE_SECONDS: int = 5
USF_RPC_MAX_INFLIGHT_PER_PRINCIPAL: int = 16
USF_RPC_MAX_INFLIGHT_GLOBAL: int = 256
USF_RPC_IDEMPOTENCY_RETENTION_HOURS: int = 24
USF_TRUST_MAX_DELEGATION_DEPTH: int = 1
_C5_REQUIRED_INDEPENDENCE_DIMENSIONS: int = 7

# ---------------------------------------------------------------------------
# Constantes fechadas do contrato de telemetria viva AC-01..AC-16 (arkhe-os#407)
# ---------------------------------------------------------------------------

USF_AC_MATRIX_TELEMETRY_SCHEMA_VERSION: str = "usf.telemetry.ac-matrix.v1"
USF_AC_MATRIX_TELEMETRY_FREEZE_GATE: str = "Freeze Gate: NOT_AUTHORIZED"
USF_AC_MATRIX_TELEMETRY_AUTHORITY_NOTICE: str = (
    "Sem autoridade de segurança · Decisões atribuídas a USF-FND-003"
)
USF_AC_MATRIX_TELEMETRY_POLICY_AUTHORITY_REF: str = "USF-FND-003"
USF_AC_MATRIX_TELEMETRY_RC4_STATUS: str = "ORIGINAL_RC4_SOURCE_127ED848 = NOT_RECOVERED"
USF_AC_MATRIX_DEFAULT_MAX_AGE_SECONDS: int = 900
USF_AC_MATRIX_MAX_AGE_SECONDS_LIMIT: int = 86_400
USF_AC_MATRIX_CANONICAL_AC_GATE_COUNT: int = 16
USF_AC_MATRIX_CANONICAL_LAB_COUNT: int = 25

USF_AC_MATRIX_TELEMETRY_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "measured_at_utc",
        "max_age_seconds",
        "status",
        "normative_gates",
        "ac_gates",
        "labs",
        "jcs_sha256",
    }
)
USF_AC_MATRIX_NORMATIVE_GATES_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "freeze_gate",
        "authority_notice",
        "policy_authority_ref",
        "original_rc4_source_127ed848",
    }
)
USF_AC_MATRIX_AC_GATE_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "ac_id",
        "criterion",
        "expected_evidence",
        "test_symbol",
        "verdict",
        "evidence_digest",
        "summary_pt_br",
    }
)
USF_AC_MATRIX_LAB_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "lab_id",
        "domain",
        "implemented",
        "epistemic_claim",
        "verdict",
        "probe_digest",
        "summary_pt_br",
    }
)
USF_AC_MATRIX_EVALUATION_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "status",
        "status_label_pt_br",
        "evaluated_at_utc",
        "age_seconds",
        "reason_pt_br",
        "passed_ac_count",
        "total_ac_count",
        "implemented_lab_count",
        "total_lab_count",
        "normative_gates",
        "snapshot",
    }
)

USF_AC_MATRIX_CANONICAL_GATES: tuple[tuple[str, str, str, str], ...] = (
    (
        "AC-01",
        "25 laboratórios possuem identidade canônica",
        "Catálogo validado",
        "ac_01_twenty_five_labs_have_canonical_identity_and_closed_catalog",
    ),
    (
        "AC-02",
        "Todo laboratório tem perfil de execução",
        "Execution Contract",
        "ac_02_every_lab_has_authenticated_execution_contract_profile",
    ),
    (
        "AC-03",
        "Dependências estão classificadas",
        "Grafo sem ciclos obrigatórios",
        "ac_03_dependencies_classified_and_build_cycles_rejected_fail_closed",
    ),
    (
        "AC-04",
        "UCC e PC possuem versionamento",
        "Testes de schema",
        "ac_04_ucc_and_pc_enforce_versioned_closed_schemas_and_semver",
    ),
    (
        "AC-05",
        "Estados de lifecycle são explícitos",
        "Testes de transição",
        "ac_05_lifecycle_states_enforce_explicit_transitions_and_anti_regression",
    ),
    (
        "AC-06",
        "A UI não é autoridade de segurança",
        "Testes de autorização no backend",
        "ac_06_ui_is_not_security_authority_backend_policy_engine_enforces",
    ),
    (
        "AC-07",
        "Execução passa pelo broker",
        "Testes de bypass",
        "ac_07_execution_passes_exclusively_through_broker_bypass_blocked",
    ),
    (
        "AC-08",
        "Artefatos são endereçados por conteúdo",
        "Testes de digest",
        "ac_08_artifacts_are_content_addressed_and_tamper_evident",
    ),
    (
        "AC-09",
        "Evidências vinculam artefato e ambiente",
        "Testes de obsolescência",
        "ac_09_evidences_bind_artifact_and_environment_and_reject_stale_digests",
    ),
    (
        "AC-10",
        "Falhas são contidas",
        "Testes de isolamento",
        "ac_10_faults_are_contained_across_fs_timeout_and_vm_budgets",
    ),
    (
        "AC-11",
        "API distingue falha e negação",
        "Testes de erro",
        "ac_11_api_distinguishes_policy_denial_from_operational_failure",
    ),
    (
        "AC-12",
        "UI oferece navegação coerente",
        "Testes de interação",
        "ac_12_ui_control_plane_navigation_and_settings_flow_are_coherent",
    ),
    (
        "AC-13",
        "Operações importantes geram eventos",
        "Testes de auditabilidade",
        "ac_13_critical_operations_emit_monotonic_idempotent_worm_audit_events",
    ),
    (
        "AC-14",
        "Revogação é propagada",
        "Testes de credenciais e evidências",
        "ac_14_revocation_propagates_across_cascade_lc_and_active_mounts",
    ),
    (
        "AC-15",
        "MVP tem fluxo ponta a ponta",
        "Relatório de integração",
        "ac_15_mvp_end_to_end_pipeline_lab06_to_lab03_to_lab12_verified",
    ),
    (
        "AC-16",
        "Reprodução independente é possível",
        "Relatório de terceiro",
        "ac_16_independent_reproduction_produces_identical_digests_without_auto_generalization",
    ),
)

USF_AC_MATRIX_CANONICAL_LABS: tuple[tuple[str, str], ...] = (
    ("LAB-01", "Operating System"),
    ("LAB-02", "Database"),
    ("LAB-03", "Virtual Machine"),
    ("LAB-04", "Web Server"),
    ("LAB-05", "Game Engine"),
    ("LAB-06", "Compiler"),
    ("LAB-07", "Programming Language"),
    ("LAB-08", "Browser"),
    ("LAB-09", "Blockchain"),
    ("LAB-10", "Encryption Algorithm"),
    ("LAB-11", "CPU Emulator"),
    ("LAB-12", "File System"),
    ("LAB-13", "Container Runtime"),
    ("LAB-14", "Package Manager"),
    ("LAB-15", "Shell"),
    ("LAB-16", "Window Manager"),
    ("LAB-17", "GUI Toolkit"),
    ("LAB-18", "Text Editor"),
    ("LAB-19", "IDE"),
    ("LAB-20", "Version Control System"),
    ("LAB-21", "Network Protocol"),
    ("LAB-22", "OS Kernel in Assembly"),
    ("LAB-23", "Scheduler"),
    ("LAB-24", "Memory Allocator"),
    ("LAB-25", "Hypervisor"),
)


# ---------------------------------------------------------------------------
# Enumerações normativas e exceção fail-closed
# ---------------------------------------------------------------------------


class UsfP7RejectionCode(StrEnum):
    """Códigos determinísticos de rejeição fail-closed do USF P7 · Unified Studio."""

    DAG_CYCLE_DETECTED = "FAIL_CLOSED_I5_DAG_CYCLE_DETECTED"
    DAG_UNKNOWN_DEPENDENCY = "FAIL_CLOSED_I5_UNKNOWN_DEPENDENCY"
    BOOTSTRAP_PROFILE_INVALID = "FAIL_CLOSED_XCF004_BOOTSTRAP_PROFILE_INVALID"
    ISOLATION_PROFILE_INCOMPLETE = "FAIL_CLOSED_FS_CONF_004_ISOLATION_INCOMPLETE"
    POLICY_NOT_AUTHORIZED = "FAIL_CLOSED_FS_AUTH_001_POLICY_NOT_AUTHORIZED"
    BLIND_BIND_MOUNT_FORBIDDEN = "FAIL_CLOSED_FS_CONF_001_BLIND_BIND_MOUNT"
    CROSS_PROJECT_ACCESS_FORBIDDEN = "FAIL_CLOSED_FS_CONF_002_CROSS_PROJECT_ACCESS"
    UNAUTHORIZED_MOUNT_FORBIDDEN = "FAIL_CLOSED_FS_CONF_003_UNAUTHORIZED_MOUNT"
    FHS_PATH_RESTRICTED = "FAIL_CLOSED_FS_ADR_007_FHS_PATH_RESTRICTED"
    ARTIFACT_OVERWRITE_FORBIDDEN = "FAIL_CLOSED_FS_ART_001_ARTIFACT_OVERWRITE"
    ARTIFACT_DIGEST_MISMATCH = "FAIL_CLOSED_FS_ART_002_DIGEST_MISMATCH"
    WORM_MUTATION_FORBIDDEN = "FAIL_CLOSED_FS_EVD_001_WORM_MUTATION_FORBIDDEN"
    QUARANTINE_GC_FORBIDDEN = "FAIL_CLOSED_FS_EVD_002_QUARANTINE_GC_FORBIDDEN"
    PID_REUSE_LEASE_ACTIVE = "FAIL_CLOSED_FS_TMP_001_PID_REUSE_LEASE_ACTIVE"
    LEASE_EXPIRED_RECONCILIATION_REQUIRED = "FAIL_CLOSED_FS_TMP_002_RECONCILIATION_REQUIRED"
    INVALID_STATE_PROMOTION = "FAIL_CLOSED_FS_STATE_001_INVALID_PROMOTION"
    CONFORMANCE_INDEPENDENCE_VIOLATED = "FAIL_CLOSED_NEG_031_INDEPENDENCE_VIOLATED"
    FREEZE_NOT_AUTHORIZED = "FAIL_CLOSED_FREEZE_NOT_AUTHORIZED"
    TRUST_PRINCIPAL_UNKNOWN = "FAIL_CLOSED_TRUST_001_PRINCIPAL_UNKNOWN"
    TRUST_CREDENTIAL_EXPIRED = "FAIL_CLOSED_TRUST_002_CREDENTIAL_EXPIRED"
    TRUST_ROOT_UNTRUSTED = "FAIL_CLOSED_TRUST_003_ROOT_UNTRUSTED"
    TRUST_CREDENTIAL_REVOKED = "FAIL_CLOSED_TRUST_004_CREDENTIAL_REVOKED"
    TRUST_DELEGATION_ESCALATION = "FAIL_CLOSED_TRUST_005_DELEGATION_ESCALATION"
    TRUST_SUBDELEGATION_FORBIDDEN = "FAIL_CLOSED_TRUST_006_SUBDELEGATION_FORBIDDEN"
    TRUST_AUTHORITY_SEPARATION_VIOLATED = "FAIL_CLOSED_XCF008_AUTHORITY_SEPARATION"
    TRUST_REVOCATION_UNAVAILABLE = "FAIL_CLOSED_TRUST_010_REVOCATION_UNAVAILABLE"
    TRUST_HYBRID_SIGNATURE_INVALID = "FAIL_CLOSED_TRUST_011_012_HYBRID_SIG_INVALID"
    RPC_INVALID_MESSAGE = "RPC_INVALID_MESSAGE"
    RPC_RESOURCE_LIMIT = "RPC_RESOURCE_LIMIT"
    RPC_MESSAGE_EXPIRED = "RPC_MESSAGE_EXPIRED"
    RPC_TIMESTAMP_OUT_OF_WINDOW = "RPC_TIMESTAMP_OUT_OF_WINDOW"
    RPC_REPLAY_DETECTED = "RPC_REPLAY_DETECTED"
    RPC_IDEMPOTENCY_CONFLICT = "RPC_IDEMPOTENCY_CONFLICT"
    RPC_AUTHORIZATION_DENIED = "RPC_AUTHORIZATION_DENIED"
    RPC_UNKNOWN_OPERATION = "RPC_UNKNOWN_OPERATION"
    RPC_POLICY_REVOKED = "RPC_POLICY_REVOKED"
    RPC_CORRELATION_MISMATCH = "RPC_CORRELATION_MISMATCH"
    RPC_UNKNOWN_RECONCILIATION_REQUIRED = "FAIL_CLOSED_XCF002_UNKNOWN_RECONCILIATION_REQUIRED"
    SNAPSHOT_CONTRACT_VIOLATED = "FAIL_CLOSED_USF_P7_SNAPSHOT_INVALID"
    BUNDLE_CONTRACT_VIOLATED = "FAIL_CLOSED_USF_P7_BUNDLE_INVALID"
    BUNDLE_DIGEST_MISMATCH = "FAIL_CLOSED_USF_P7_BUNDLE_JCS_DIGEST_MISMATCH"
    RC4_SOURCE_INVARIANT_VIOLATED = "FAIL_CLOSED_ORIGINAL_RC4_SOURCE_127ED848_VIOLATED"
    TELEMETRY_MISSING = "FAIL_CLOSED_USF_AC_TELEMETRY_MISSING"
    TELEMETRY_EXPIRED = "FAIL_CLOSED_USF_AC_TELEMETRY_EXPIRED"
    TELEMETRY_INVALID = "FAIL_CLOSED_USF_AC_TELEMETRY_INVALID"
    BYPASS_ATTEMPT_DENIED = P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED.value
    TARGET_AUTH_REJECTED = P2CanonicalErrorCode.TARGET_AUTH_REJECTED.value
    REVOKED_AT_USE = P2CanonicalErrorCode.REVOKED_AT_USE.value
    ECON_ISOLATION_VIOLATION = P2CanonicalErrorCode.ECON_ISOLATION_VIOLATION.value
    LEDGER_PERSISTENCE_FAILURE = P2CanonicalErrorCode.LEDGER_PERSISTENCE_FAILURE.value


class TelemetryFreshnessStatus(StrEnum):
    """Estado fail-closed de frescor e integridade da telemetria viva `AC-01..AC-16`."""

    VERIFIED = "VERIFIED"
    FAIL_CLOSED_MISSING = "FAIL_CLOSED_MISSING"
    FAIL_CLOSED_EXPIRED = "FAIL_CLOSED_EXPIRED"
    FAIL_CLOSED_INVALID = "FAIL_CLOSED_INVALID"

    def is_verified(self) -> bool:
        """Retorna True apenas quando o estado é estritamente VERIFIED."""
        return self is TelemetryFreshnessStatus.VERIFIED

    def label_pt_br(self) -> str:
        """Rótulo normativo em pt-BR para painéis e CLI consumidoras."""
        if self is TelemetryFreshnessStatus.VERIFIED:
            return "VERIFICADO"
        if self is TelemetryFreshnessStatus.FAIL_CLOSED_MISSING:
            return "INDISPONIVEL_FAIL_CLOSED (evidência ausente)"
        if self is TelemetryFreshnessStatus.FAIL_CLOSED_EXPIRED:
            return "INDISPONIVEL_FAIL_CLOSED (evidência expirada)"
        return "INDISPONIVEL_FAIL_CLOSED (evidência inválida ou corrompida)"


class UsfAcEvidenceVerdict(StrEnum):
    """Veredictos canônicos de evidência (`EvidenceVerdict` em `arkhe-os#407`)."""

    PASS = "PASS"
    FAIL = "FAIL"
    INCONCLUSIVE = "INCONCLUSIVE"
    NOT_RUN = "NOT_RUN"
    BLOCKED = "BLOCKED"
    INVALID = "INVALID"


class UsfAcEpistemicClaim(StrEnum):
    """Níveis epistêmicos canônicos (`EpistemicClaim` em `arkhe-os#407`, `USF-I02`)."""

    DECLARED = "DECLARED"
    IMPLEMENTED = "IMPLEMENTED"
    VERIFIED = "VERIFIED"


class UsfP7ContractError(ValueError):
    """Exceção fail-closed emitida quando qualquer contrato USF P7 é violado."""

    def __init__(
        self,
        message: str,
        *,
        code: UsfP7RejectionCode,
        rule_id: str,
        detail: str = "",
        p2_code: P2CanonicalErrorCode | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.rule_id = rule_id
        self.detail = detail or message
        self.p2_code: P2CanonicalErrorCode | None = (
            p2_code if p2_code is not None else _resolve_rejection_code_to_p2(code)
        )


class UsfBundleIntegrityError(UsfP7ContractError):
    """Exceção fail-closed disparada em violação de digest SHA-256 JCS ou integridade do bundle USF P7."""

    def __init__(
        self,
        message: str,
        *,
        code: UsfP7RejectionCode = UsfP7RejectionCode.BUNDLE_DIGEST_MISMATCH,
        rule_id: str = "USF-P7-JCS-DIGEST",
        detail: str = "",
        worm_receipt: WormBlockReceipt | None = None,
    ) -> None:
        super().__init__(message, code=code, rule_id=rule_id, detail=detail)
        self.worm_receipt: WormBlockReceipt | None = worm_receipt


class UsfFreezeGateViolationError(UsfP7ContractError):
    """Exceção fail-closed disparada em violação de Freeze Gate, `USF-FND-003` ou invariante RC4."""

    def __init__(
        self,
        message: str,
        *,
        code: UsfP7RejectionCode = UsfP7RejectionCode.FREEZE_NOT_AUTHORIZED,
        rule_id: str = "FREEZE_GATE",
        detail: str = "",
        worm_receipt: WormBlockReceipt | None = None,
    ) -> None:
        super().__init__(message, code=code, rule_id=rule_id, detail=detail)
        self.worm_receipt: WormBlockReceipt | None = worm_receipt


class UsfLabFamily(StrEnum):
    """Famílias A–F do catálogo canônico dos 25 laboratórios USF."""

    A = "A"
    B = "B"
    C = "C"
    D = "D"
    E = "E"
    F = "F"


class UsfStorageClass(StrEnum):
    """Classes normativas de armazenamento da hierarquia `/usf/`."""

    DURABLE_MUTABLE = "DURABLE_MUTABLE"
    DURABLE_IMMUTABLE = "DURABLE_IMMUTABLE"
    WORM_PROTECTED = "WORM_PROTECTED"
    RECOVERY_CRITICAL = "RECOVERY_CRITICAL"
    EPHEMERAL = "EPHEMERAL"


class UsfMountModality(StrEnum):
    """Modalidades mediadas de projeção e intercâmbio (`FS-ADR-002`)."""

    READ_ONLY_ARTIFACT_PROJECTION = "READ_ONLY_ARTIFACT_PROJECTION"
    CONTROLLED_DATA_EXCHANGE = "CONTROLLED_DATA_EXCHANGE"
    NATIVE_OBJECT_ACCESS = "NATIVE_OBJECT_ACCESS"


class UsfFhsCompatibilityState(StrEnum):
    """Estados normativos da matriz FHS de 15 caminhos (`FS-ADR-007`)."""

    SUPPORTED_AS_PROJECTION = "SUPPORTED_AS_PROJECTION"
    CONDITIONAL = "CONDITIONAL"
    RESTRICTED_PROJECTION = "RESTRICTED_PROJECTION"
    CONTROLLED_DEVICE_PROJECTION = "CONTROLLED_DEVICE_PROJECTION"
    CONTROLLED_RUNTIME_PROJECTION = "CONTROLLED_RUNTIME_PROJECTION"
    CONTROLLED_BOOT_PROJECTION = "CONTROLLED_BOOT_PROJECTION"


class UsfLeaseState(StrEnum):
    """Estados de ciclo de vida de objetos temporários e leases (`FS-ADR-006`)."""

    ACTIVE = "ACTIVE"
    EXPIRED = "EXPIRED"
    RECONCILIATION_REQUIRED = "RECONCILIATION_REQUIRED"
    QUARANTINED = "QUARANTINED"
    CLEANED = "CLEANED"


class UsfArtifactState(StrEnum):
    """Estados de publicação de artefatos imutáveis (`FS-ADR-004`)."""

    PUBLISHED = "PUBLISHED"
    UNKNOWN = "UNKNOWN"
    REJECTED = "REJECTED"


class UsfEvidenceRecordState(StrEnum):
    """Estados de registros WORM e quarentena (`FS-ADR-005` / `FS-EVD-002`)."""

    WORM_PROTECTED = "WORM_PROTECTED"
    EFFECT_UNKNOWN_QUARANTINED = "EFFECT_UNKNOWN_QUARANTINED"
    RECONCILIATION_REQUIRED = "RECONCILIATION_REQUIRED"
    RECONCILED = "RECONCILED"


class UsfTestVerdict(StrEnum):
    """Veredictos individuais da suíte de conformidade (14 `FS-*` e 35 `NEG-*`)."""

    PASS = "PASS"
    FAIL = "FAIL"
    BLOCKED = "BLOCKED"
    NOT_RUN = "NOT_RUN"


class UsfConformanceProfile(StrEnum):
    """Perfis cumulativos de conformidade `C0..C5` (Seção 4.7)."""

    C0_DECLARATION = "USF-C0-DECLARATION"
    C1_POLICY = "USF-C1-POLICY"
    C2_EXECUTION = "USF-C2-EXECUTION"
    C3_EVIDENCE = "USF-C3-EVIDENCE"
    C4_SECURITY = "USF-C4-SECURITY"
    C5_INDEPENDENT = "USF-C5-INDEPENDENT"


class UsfXcfSeverity(StrEnum):
    """Severidade dos achados da revisão de consistência cruzada (`XCF-001..009`)."""

    BLOCKER = "BLOCKER"
    MAJOR = "MAJOR"


class UsfPrincipalType(StrEnum):
    """Os 8 tipos de principals permitidos (`USF-TRUST-AND-IDENTITY-SPEC-v0.1`)."""

    HUMAN_USER = "HUMAN_USER"
    COMPONENT = "COMPONENT"
    SERVICE = "SERVICE"
    EXECUTOR = "EXECUTOR"
    VERIFIER = "VERIFIER"
    POLICY_AUTHORITY = "POLICY_AUTHORITY"
    TRUST_ADMINISTRATOR = "TRUST_ADMINISTRATOR"
    AUDITOR = "AUDITOR"


class UsfTrustDomain(StrEnum):
    """Os 4 domínios de confiança canônicos (Seção 2.3)."""

    ROOT = "usf://root"
    CONTROL = "usf://control"
    EXECUTION = "usf://execution"
    PROJECT = "usf://project"


class UsfFnd003Subcomponent(StrEnum):
    """Separação estrita de subcomponentes de `USF-FND-003` (`XCF-008`)."""

    SECURITY_CONTROL = "SECURITY-CONTROL"
    POLICY_EVALUATION = "POLICY-EVALUATION"
    OBSERVABILITY = "OBSERVABILITY"


class UsfRpcIdempotencyStage(StrEnum):
    """Máquina de idempotência durável de 8 etapas + estado de observação `UNKNOWN` (`XCF-005`)."""

    RECEIVED = "RECEIVED"
    VALIDATED = "VALIDATED"
    AUTHORIZED = "AUTHORIZED"
    INTENT_DURABLE = "INTENT_DURABLE"
    EFFECT_STARTED = "EFFECT_STARTED"
    EFFECT_CONFIRMED = "EFFECT_CONFIRMED"
    RESULT_DURABLE = "RESULT_DURABLE"
    RESPONDED = "RESPONDED"
    UNKNOWN = "UNKNOWN"


class UsfRpcMessageType(StrEnum):
    """Tipos de mensagem do envelope normativo `USF-RPC/1`."""

    REQUEST = "REQUEST"
    RESPONSE = "RESPONSE"
    CANCEL = "CANCEL"
    ERROR = "ERROR"


# ---------------------------------------------------------------------------
# Dataclasses de contratos normativos e payloads das 9 visões/modais
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class UsfLabSpec:
    """Especificação normativa de um laboratório no catálogo USF (25 laboratórios, A–F)."""

    lab_id: str
    name: str
    family: UsfLabFamily
    upstream: tuple[str, ...]
    downstream: tuple[str, ...]
    profiles: tuple[str, ...] = ("C0", "C1")
    status: str = "SPECIFIED"


@dataclass(frozen=True)
class UsfBootstrapProfile:
    """Contrato de exceção formal de bootstrap para ciclos declarados (`XCF-004`)."""

    bootstrap_profile_id: str
    declared_nodes: frozenset[str]
    declared_edges: frozenset[tuple[str, str]]
    approving_authority: str
    signature_valid: bool


@dataclass(frozen=True)
class UsfDagValidationResult:
    """Resultado determinístico da validação do grafo de dependências (`I5`)."""

    acyclic: bool
    node_count: int
    topological_order: tuple[str, ...]
    cycles_detected: tuple[tuple[str, ...], ...] = ()
    bootstrap_exception_applied: bool = False
    policy_authority: str = USF_P7_POLICY_AUTHORITY


@dataclass(frozen=True)
class UsfIsolationProfile:
    """Perfil mínimo de isolamento de 13 dimensões (`USF-EXEC-002` / `FS-ADR-003`)."""

    execution_id: str
    isolation_profile_id: str
    enforced_dimensions: frozenset[str]
    policy_authorized: bool
    enforcement_confirmed: bool
    policy_decision_id: str = ""
    executor_identity: str = "usf://execution/EXECUTOR/USF-EXEC-002"
    kernel_identity: str = "usf-kernel-strict"


@dataclass(frozen=True)
class UsfIsolationVerdict:
    """Resultado da avaliação fail-closed de `IsolationAccepted` (`USF-EXEC-002`)."""

    execution_id: str
    isolation_accepted: bool
    profile_valid: bool
    policy_authorized: bool
    enforcement_confirmed: bool
    missing_dimensions: tuple[str, ...] = ()
    policy_authority: str = USF_P7_POLICY_AUTHORITY
    ui_security_authority: str = USF_P7_UI_SECURITY_AUTHORITY


@dataclass(frozen=True)
class UsfFhsPathRule:
    """Entrada da matriz de compatibilidade FHS de 15 caminhos (`FS-ADR-007`)."""

    fhs_path: str
    state: UsfFhsCompatibilityState
    mapping_or_mechanism: str
    semantics: str


@dataclass(frozen=True)
class UsfMountRequest:
    """Payload de modal `Solicitar Projeção / Intercâmbio (FS-ADR-002)`."""

    execution_id: str
    project_id: str
    target_project_id: str
    source_path: str
    target_path: str
    modality: UsfMountModality
    policy_decision_id: str | None
    blind_bind_mount: bool = False
    read_only: bool = True
    ttl_seconds: int = 1800
    max_bytes: int = 256 * 1024 * 1024


@dataclass(frozen=True)
class UsfMountDecision:
    """Decisão mediada de mount/projeção atribuída exclusivamente a `USF-FND-003`."""

    mount_id: str
    execution_id: str
    modality: UsfMountModality
    source_path: str
    target_path: str
    policy_decision_id: str
    approved: bool
    state: str
    policy_authority: str = USF_P7_POLICY_AUTHORITY
    ui_security_authority: str = USF_P7_UI_SECURITY_AUTHORITY


@dataclass(frozen=True)
class UsfTemporaryLease:
    """Registro de objeto temporário vinculado a `execution_id` e `lease_id` (`FS-ADR-006`)."""

    temporary_object_id: str
    execution_id: str
    lease_id: str
    owner_pid: int
    lease_valid: bool
    state: UsfLeaseState
    effect_uncertain: bool = False


@dataclass(frozen=True)
class UsfLeaseCleanupDecision:
    """Resultado da avaliação de limpeza de objeto temporário (`FS-TMP-001` / `FS-TMP-002`)."""

    temporary_object_id: str
    action: str
    preserved: bool
    resulting_state: UsfLeaseState
    rule_id: str
    detail: str


@dataclass(frozen=True)
class UsfArtifactPublishRequest:
    """Payload de modal `Publicação Atômica de Artefato (FS-ADR-004 · 7.2)`."""

    artifact_id: str
    source_name: str
    content: bytes
    expected_sha256: str
    policy_decision_id: str
    execution_id: str
    expected_format: ArtifactFormat | None = None
    authority: str = "USF-FND-001"


@dataclass(frozen=True)
class UsfWormRecord:
    """Registro WORM append-only ou item em quarentena (`FS-ADR-005` / `FS-EVD-002`)."""

    record_id: str
    operation_id: str
    execution_id: str
    idempotency_key: str
    state: UsfEvidenceRecordState
    storage_class: UsfStorageClass = UsfStorageClass.WORM_PROTECTED
    content_digest: str = ""
    policy_decision_id: str = ""


@dataclass(frozen=True)
class UsfArtifactPublishResult:
    """Resultado verificado da publicação atômica integrada com `artifact_guard`."""

    artifact_id: str
    state: UsfArtifactState
    content_digest: str
    validation: ArtifactValidationResult
    worm_record: UsfWormRecord
    policy_authority: str = USF_P7_POLICY_AUTHORITY


@dataclass(frozen=True)
class UsfReconciliationResult:
    """Resultado da reconciliação vinculada ao Effect Ledger canônico (`receipt_kernel`)."""

    record_id: str
    previous_state: UsfEvidenceRecordState
    new_state: UsfEvidenceRecordState
    ledger_transition: EffectLedgerTransitionRecord
    policy_authority: str = USF_P7_POLICY_AUTHORITY


@dataclass(frozen=True)
class UsfConformanceTestSpec:
    """Especificação de teste obrigatório `FS-*` ou vetor negativo `NEG-*`."""

    test_id: str
    category: str
    name: str
    expected_outcome: str


@dataclass(frozen=True)
class UsfConformanceReport:
    """Relatório normativo `ConformanceReport` (Seção 4.9) com Freeze Gate bloqueado."""

    report_id: str
    component_id: str
    declaration_digest: str
    policy_id: str
    artifact_digest: str
    profile_id: UsfConformanceProfile
    environment_id: str
    filesystem_pass_count: int
    filesystem_total: int
    negative_vectors_pass_count: int
    negative_vectors_total: int
    failed_tests: tuple[str, ...]
    blocked_tests: tuple[str, ...]
    not_run_tests: tuple[str, ...]
    conformant: bool
    verdict: str
    executor_principal: str
    verifier_principal: str
    limitations: tuple[str, ...]
    report_digest: str
    suite_version: str = USF_P7_SUITE_VERSION
    freeze_authorized: bool = False
    freeze_gate_status: str = USF_P7_FREEZE_GATE_STATUS
    ui_security_authority: str = USF_P7_UI_SECURITY_AUTHORITY
    policy_authority: str = USF_P7_POLICY_AUTHORITY
    signature_profile: str = USF_P7_HYBRID_SIG_PROFILE
    signature_algorithms: tuple[str, ...] = ("Ed25519", "ML-DSA-65")

    def to_dict(self) -> dict[str, Any]:
        """Serializa o `ConformanceReport` Seção 4.9 em dicionário JSON determinístico."""
        return {
            "schema_version": USF_P7_SCHEMA_VERSION,
            "report_id": self.report_id,
            "component_id": self.component_id,
            "declaration_digest": self.declaration_digest,
            "policy_id": self.policy_id,
            "artifact_digest": self.artifact_digest,
            "suite_version": self.suite_version,
            "profile_id": self.profile_id.value,
            "environment_id": self.environment_id,
            "test_results": {
                "filesystem_pass": f"{self.filesystem_pass_count}/{self.filesystem_total}",
                "negative_vectors_pass": (
                    f"{self.negative_vectors_pass_count}/{self.negative_vectors_total}"
                ),
            },
            "failed_tests": list(self.failed_tests),
            "blocked_tests": list(self.blocked_tests),
            "not_run_tests": list(self.not_run_tests),
            "conformant": self.conformant,
            "verdict": self.verdict,
            "freeze_authorized": self.freeze_authorized,
            "freeze_gate_status": self.freeze_gate_status,
            "ui_security_authority": self.ui_security_authority,
            "policy_authority": self.policy_authority,
            "limitations": list(self.limitations),
            "executor_principal": self.executor_principal,
            "verifier_principal": self.verifier_principal,
            "report_digest": self.report_digest,
            "signature": {
                "profile": self.signature_profile,
                "algorithms": list(self.signature_algorithms),
            },
        }


@dataclass(frozen=True)
class UsfXcfFinding:
    """Achado da revisão de consistência cruzada (`XCF-001..009`)."""

    finding_id: str
    severity: UsfXcfSeverity
    domains: str
    title: str
    normative_rule: str
    derived_tests: tuple[str, ...]


@dataclass(frozen=True)
class UsfHybridSignatureBundle:
    """Assinatura híbrida obrigatória `USF-HYBRID-SIG-01 = Ed25519 ∧ ML-DSA-65` (`TRUST-011/012`)."""

    ed25519_valid: bool
    ml_dsa_65_valid: bool
    profile: str = USF_P7_HYBRID_SIG_PROFILE


@dataclass(frozen=True)
class UsfTrustDelegationGrant:
    """Contrato de delegação e identidade (`USF-TRUST-AND-IDENTITY-SPEC-v0.1`)."""

    principal_id: str
    principal_type: UsfPrincipalType
    trust_domain: UsfTrustDomain
    component_id: str | None
    delegation_depth: int
    credential_expired: bool
    credential_revoked: bool
    root_trusted: bool
    revocation_service_available: bool
    hybrid_signature: UsfHybridSignatureBundle
    requested_action: str
    subcomponent: UsfFnd003Subcomponent | None = None
    exceeds_delegator_authority: bool = False


@dataclass(frozen=True)
class UsfRpcEnvelope:
    """Envelope normativo `USF-RPC/1` de 17 campos."""

    protocol_version: int
    message_type: UsfRpcMessageType
    message_id: str
    correlation_id: str | None
    idempotency_key: str | None
    sender_principal: str
    recipient_service: str
    operation_id: str
    component_id: str | None
    execution_id: str | None
    policy_id: str | None
    issued_at_epoch_s: int
    expires_at_epoch_s: int
    nonce: str
    payload_digest: str
    payload: Mapping[str, Any]
    authentication_context: Mapping[str, Any]


@dataclass(frozen=True)
class UsfRpcValidationResult:
    """Resultado da validação fail-closed do envelope `USF-RPC/1`."""

    accepted: bool
    message_id: str
    operation_id: str
    envelope_bytes: int
    payload_bytes: int
    next_stage: UsfRpcIdempotencyStage
    policy_authority: str = USF_P7_POLICY_AUTHORITY


@dataclass(frozen=True)
class UsfP7ModalActionSpec:
    """Contrato resumido de modal ou ação mediada exposta em uma visão do Studio."""

    action_id: str
    label: str
    modal_title: str
    required_payload_fields: tuple[str, ...]
    normative_ref: str
    policy_authority: str = USF_P7_POLICY_AUTHORITY


@dataclass(frozen=True)
class UsfP7ViewSummary:
    """Resumo estruturado de uma das 9 visões do **USF P7 · Unified Studio**."""

    view_id: str
    title: str
    normative_contracts: tuple[str, ...]
    actions: tuple[UsfP7ModalActionSpec, ...]
    ui_security_authority: str = USF_P7_UI_SECURITY_AUTHORITY
    policy_authority: str = USF_P7_POLICY_AUTHORITY


@dataclass(frozen=True)
class UsfP7Snapshot:
    """Snapshot determinístico e verificável do estado normativo do núcleo USF P7."""

    schema_version: str
    studio_schema_version: str
    suite_version: str
    filesystem_contract_version: str
    trust_spec_version: str
    rpc_spec_version: str
    hybrid_sig_profile: str
    ui_security_authority: str
    policy_authority: str
    freeze_authorized: bool
    freeze_gate_status: str
    views_count: int
    labs_count: int
    dag_acyclic: bool
    topological_order: tuple[str, ...]
    isolation_dimensions_count: int
    fhs_paths_count: int
    fs_mandatory_tests_count: int
    negative_vectors_count: int
    xcf_total_findings: int
    xcf_open_blockers: tuple[str, ...]
    xcf_open_majors: tuple[str, ...]
    ready_for_external_freeze_review: bool
    ac_matrix_telemetry: Mapping[str, Any]
    snapshot_sha256: str

    def __post_init__(self) -> None:
        if self.schema_version != USF_P7_SNAPSHOT_SCHEMA_VERSION:
            raise UsfP7ContractError(
                f"FAIL_CLOSED: schema_version inválido no snapshot USF P7: {self.schema_version!r}.",
                code=UsfP7RejectionCode.SNAPSHOT_CONTRACT_VIOLATED,
                rule_id="USF-P7-SNAPSHOT",
            )
        if (
            self.freeze_authorized is not False
            or self.freeze_gate_status != USF_P7_FREEZE_GATE_STATUS
        ):
            raise UsfP7ContractError(
                "FAIL_CLOSED: Freeze Gate deve permanecer NOT_AUTHORIZED (freeze_authorized=False).",
                code=UsfP7RejectionCode.FREEZE_NOT_AUTHORIZED,
                rule_id="FREEZE_GATE",
            )
        if self.ui_security_authority != USF_P7_UI_SECURITY_AUTHORITY:
            raise UsfP7ContractError(
                "FAIL_CLOSED: ui_security_authority deve permanecer NONE (Sem autoridade de segurança).",
                code=UsfP7RejectionCode.TRUST_AUTHORITY_SEPARATION_VIOLATED,
                rule_id="XCF-008",
            )
        if self.policy_authority != USF_P7_POLICY_AUTHORITY:
            raise UsfP7ContractError(
                f"FAIL_CLOSED: policy_authority deve permanecer {USF_P7_POLICY_AUTHORITY!r}.",
                code=UsfP7RejectionCode.POLICY_NOT_AUTHORIZED,
                rule_id="FS-AUTH-001",
            )
        if not self.dag_acyclic:
            raise UsfP7ContractError(
                "FAIL_CLOSED: snapshot USF P7 exige DAG acíclico verificado (I5).",
                code=UsfP7RejectionCode.DAG_CYCLE_DETECTED,
                rule_id="I5",
            )
        _normalize_sha256_hex(
            self.snapshot_sha256,
            field_name="snapshot_sha256",
            rule_id="USF-P7-SNAPSHOT",
        )

    def to_dict(self) -> dict[str, Any]:
        """Serializa o snapshot determinístico USF P7 em dicionário JSON canônico."""
        return {
            "schema_version": self.schema_version,
            "studio_schema_version": self.studio_schema_version,
            "suite_version": self.suite_version,
            "filesystem_contract_version": self.filesystem_contract_version,
            "trust_spec_version": self.trust_spec_version,
            "rpc_spec_version": self.rpc_spec_version,
            "hybrid_sig_profile": self.hybrid_sig_profile,
            "ui_security_authority": self.ui_security_authority,
            "policy_authority": self.policy_authority,
            "freeze_authorized": self.freeze_authorized,
            "freeze_gate_status": self.freeze_gate_status,
            "views_count": self.views_count,
            "labs_count": self.labs_count,
            "dag_acyclic": self.dag_acyclic,
            "topological_order": list(self.topological_order),
            "isolation_dimensions_count": self.isolation_dimensions_count,
            "fhs_paths_count": self.fhs_paths_count,
            "fs_mandatory_tests_count": self.fs_mandatory_tests_count,
            "negative_vectors_count": self.negative_vectors_count,
            "xcf_total_findings": self.xcf_total_findings,
            "xcf_open_blockers": list(self.xcf_open_blockers),
            "xcf_open_majors": list(self.xcf_open_majors),
            "ready_for_external_freeze_review": self.ready_for_external_freeze_review,
            "ac_matrix_telemetry": dict(self.ac_matrix_telemetry),
            "snapshot_sha256": self.snapshot_sha256,
        }


@dataclass(frozen=True)
class UsfP7EvidenceBinding:
    """Vínculo verificável entre um recibo externo e um registro WORM da USF P7."""

    source_kind: str
    receipt_digest: str
    worm_record: UsfWormRecord
    freeze_authorized: bool = False
    freeze_gate_status: str = USF_P7_FREEZE_GATE_STATUS
    ui_security_authority: str = USF_P7_UI_SECURITY_AUTHORITY
    policy_authority: str = USF_P7_POLICY_AUTHORITY

    def to_dict(self) -> dict[str, Any]:
        """Serializa o vínculo de evidência em dicionário JSON determinístico."""
        return {
            "source_kind": self.source_kind,
            "receipt_digest": self.receipt_digest,
            "worm_record": {
                "record_id": self.worm_record.record_id,
                "operation_id": self.worm_record.operation_id,
                "execution_id": self.worm_record.execution_id,
                "idempotency_key": self.worm_record.idempotency_key,
                "state": self.worm_record.state.value,
                "storage_class": self.worm_record.storage_class.value,
                "content_digest": self.worm_record.content_digest,
                "policy_decision_id": self.worm_record.policy_decision_id,
            },
            "freeze_authorized": self.freeze_authorized,
            "freeze_gate_status": self.freeze_gate_status,
            "ui_security_authority": self.ui_security_authority,
            "policy_authority": self.policy_authority,
        }


@dataclass(frozen=True)
class UsfBundleDigestContract:
    """Contrato normativo verificável de digest SHA-256 canônico (RFC 8785 JCS) do bundle USF P7."""

    schema_version: str
    bundle_sha256: str
    canonicalization: str = USF_P7_BUNDLE_CANONICALIZATION
    freeze_authorized: bool = False
    freeze_gate_status: str = USF_P7_FREEZE_GATE_STATUS
    ui_security_authority: str = USF_P7_UI_SECURITY_AUTHORITY
    ui_security_authority_label: str = USF_P7_UI_SECURITY_AUTHORITY_LABEL
    policy_authority: str = USF_P7_POLICY_AUTHORITY
    original_rc4_source_127ed848: str = ORIGINAL_RC4_SOURCE_127ED848

    def __post_init__(self) -> None:
        if self.schema_version not in (
            USF_P7_BUNDLE_SCHEMA_VERSION,
            USF_P7_M6_BUNDLE_SCHEMA_VERSION,
        ):
            raise UsfBundleIntegrityError(
                f"FAIL_CLOSED: schema_version não suportado no bundle USF P7: {self.schema_version!r}.",
                code=UsfP7RejectionCode.BUNDLE_CONTRACT_VIOLATED,
                rule_id="USF-P7-JCS-SCHEMA",
            )
        if self.canonicalization != USF_P7_BUNDLE_CANONICALIZATION:
            raise UsfBundleIntegrityError(
                f"FAIL_CLOSED: canonicalization inválida no bundle USF P7: {self.canonicalization!r} "
                f"(esperado {USF_P7_BUNDLE_CANONICALIZATION!r}).",
                code=UsfP7RejectionCode.BUNDLE_CONTRACT_VIOLATED,
                rule_id="USF-P7-JCS-SCHEMA",
            )
        if (
            self.freeze_authorized is not False
            or self.freeze_gate_status != USF_P7_FREEZE_GATE_STATUS
        ):
            raise UsfFreezeGateViolationError(
                "FAIL_CLOSED: Freeze Gate violado — Freeze Gate deve permanecer NOT_AUTHORIZED "
                "(freeze_authorized=False).",
                code=UsfP7RejectionCode.FREEZE_NOT_AUTHORIZED,
                rule_id="FREEZE_GATE",
            )
        if self.ui_security_authority != USF_P7_UI_SECURITY_AUTHORITY:
            raise UsfFreezeGateViolationError(
                "FAIL_CLOSED: ui_security_authority deve permanecer NONE (Sem autoridade de segurança).",
                code=UsfP7RejectionCode.TRUST_AUTHORITY_SEPARATION_VIOLATED,
                rule_id="XCF-008",
            )
        if self.policy_authority != USF_P7_POLICY_AUTHORITY:
            raise UsfFreezeGateViolationError(
                f"FAIL_CLOSED: autoridade normativa violada — esperado {USF_P7_POLICY_AUTHORITY!r}, "
                f"obtido {self.policy_authority!r}.",
                code=UsfP7RejectionCode.POLICY_NOT_AUTHORIZED,
                rule_id="USF-FND-003",
            )
        if self.original_rc4_source_127ed848 != ORIGINAL_RC4_SOURCE_127ED848:
            raise UsfFreezeGateViolationError(
                "FAIL_CLOSED: invariante ORIGINAL_RC4_SOURCE_127ED848 violado — "
                f"esperado {ORIGINAL_RC4_SOURCE_127ED848!r}, obtido {self.original_rc4_source_127ed848!r}.",
                code=UsfP7RejectionCode.RC4_SOURCE_INVARIANT_VIOLATED,
                rule_id="ORIGINAL_RC4_SOURCE_127ED848",
            )
        try:
            _normalize_sha256_hex(
                self.bundle_sha256,
                field_name="bundle_sha256",
                rule_id="USF-P7-JCS-DIGEST",
            )
        except UsfP7ContractError as exc:
            raise UsfBundleIntegrityError(
                str(exc),
                code=UsfP7RejectionCode.BUNDLE_DIGEST_MISMATCH,
                rule_id=exc.rule_id,
            ) from exc

    def to_dict(self) -> dict[str, Any]:
        """Serializa o contrato de digest JCS do bundle USF P7 em dicionário determinístico."""
        return {
            "schema_version": self.schema_version,
            "bundle_sha256": self.bundle_sha256,
            "canonicalization": self.canonicalization,
            "freeze_authorized": self.freeze_authorized,
            "freeze_gate_status": self.freeze_gate_status,
            "ui_security_authority": self.ui_security_authority,
            "ui_security_authority_label": self.ui_security_authority_label,
            "policy_authority": self.policy_authority,
            "original_rc4_source_127ed848": self.original_rc4_source_127ed848,
        }


@dataclass(frozen=True)
class WormBlockReceipt:
    """Recibo WORM imutável emitido ao bloquear execução por violação de digest, `USF-FND-003` ou Freeze Gate."""

    receipt_id: str
    source_component: str
    execution_id: str
    violation_code: str
    rule_id: str
    reason: str
    bundle_digest: str
    worm_record: UsfWormRecord
    worm_digest: str
    schema_version: str = USF_P7_WORM_BLOCK_SCHEMA_VERSION
    freeze_authorized: bool = False
    freeze_gate_status: str = USF_P7_FREEZE_GATE_STATUS
    ui_security_authority: str = USF_P7_UI_SECURITY_AUTHORITY
    ui_security_authority_label: str = USF_P7_UI_SECURITY_AUTHORITY_LABEL
    policy_authority: str = USF_P7_POLICY_AUTHORITY
    original_rc4_source_127ed848: str = ORIGINAL_RC4_SOURCE_127ED848

    def to_dict(self) -> dict[str, Any]:
        """Serializa o recibo de bloqueio WORM em dicionário JSON determinístico."""
        return {
            "schema_version": self.schema_version,
            "receipt_id": self.receipt_id,
            "source_component": self.source_component,
            "execution_id": self.execution_id,
            "violation_code": self.violation_code,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "bundle_digest": self.bundle_digest,
            "worm_record": {
                "record_id": self.worm_record.record_id,
                "operation_id": self.worm_record.operation_id,
                "execution_id": self.worm_record.execution_id,
                "idempotency_key": self.worm_record.idempotency_key,
                "state": self.worm_record.state.value,
                "storage_class": self.worm_record.storage_class.value,
                "content_digest": self.worm_record.content_digest,
                "policy_decision_id": self.worm_record.policy_decision_id,
            },
            "worm_digest": self.worm_digest,
            "freeze_authorized": self.freeze_authorized,
            "freeze_gate_status": self.freeze_gate_status,
            "ui_security_authority": self.ui_security_authority,
            "ui_security_authority_label": self.ui_security_authority_label,
            "policy_authority": self.policy_authority,
            "original_rc4_source_127ed848": self.original_rc4_source_127ed848,
        }


UsfWormBlockSink = Callable[[WormBlockReceipt], None]


@dataclass(frozen=True)
class NormativeGatesSnapshot:
    """Bloco fechado dos portões normativos obrigatórios preservados na telemetria viva."""

    freeze_gate: str
    authority_notice: str
    policy_authority_ref: str
    original_rc4_source_127ed848: str

    @classmethod
    def canonical(cls) -> NormativeGatesSnapshot:
        """Constrói o conjunto canônico imutável dos portões normativos obrigatórios."""
        return cls(
            freeze_gate=USF_AC_MATRIX_TELEMETRY_FREEZE_GATE,
            authority_notice=USF_AC_MATRIX_TELEMETRY_AUTHORITY_NOTICE,
            policy_authority_ref=USF_AC_MATRIX_TELEMETRY_POLICY_AUTHORITY_REF,
            original_rc4_source_127ed848=USF_AC_MATRIX_TELEMETRY_RC4_STATUS,
        )

    def to_dict(self) -> dict[str, str]:
        """Serializa o bloco de portões normativos em dicionário JSON fechado."""
        return {
            "freeze_gate": self.freeze_gate,
            "authority_notice": self.authority_notice,
            "policy_authority_ref": self.policy_authority_ref,
            "original_rc4_source_127ed848": self.original_rc4_source_127ed848,
        }


@dataclass(frozen=True)
class AcGateTelemetryEntry:
    """Entrada fechada de telemetria viva para um critério `AC-01..AC-16`."""

    ac_id: str
    criterion: str
    expected_evidence: str
    test_symbol: str
    verdict: UsfAcEvidenceVerdict
    evidence_digest: str
    summary_pt_br: str

    def to_dict(self) -> dict[str, Any]:
        """Serializa a entrada `AC-*` no formato canônico `usf.telemetry.ac-matrix.v1`."""
        return {
            "ac_id": self.ac_id,
            "criterion": self.criterion,
            "expected_evidence": self.expected_evidence,
            "test_symbol": self.test_symbol,
            "verdict": self.verdict.value,
            "evidence_digest": self.evidence_digest,
            "summary_pt_br": self.summary_pt_br,
        }


@dataclass(frozen=True)
class LabTelemetryEntry:
    """Entrada fechada de telemetria viva para um laboratório canônico `LAB-01..LAB-25`."""

    lab_id: str
    domain: str
    implemented: bool
    epistemic_claim: UsfAcEpistemicClaim
    verdict: UsfAcEvidenceVerdict
    probe_digest: str
    summary_pt_br: str

    def to_dict(self) -> dict[str, Any]:
        """Serializa a entrada `LAB-*` no formato canônico `usf.telemetry.ac-matrix.v1`."""
        return {
            "lab_id": self.lab_id,
            "domain": self.domain,
            "implemented": self.implemented,
            "epistemic_claim": self.epistemic_claim.value,
            "verdict": self.verdict.value,
            "probe_digest": self.probe_digest,
            "summary_pt_br": self.summary_pt_br,
        }


@dataclass(frozen=True)
class UsfAcMatrixTelemetryV1:
    """Contrato fechado de telemetria viva da matriz executável `AC-01..AC-16` (`LAB-01..LAB-25`)."""

    schema_version: str
    measured_at_utc: str
    max_age_seconds: int
    status: TelemetryFreshnessStatus
    normative_gates: NormativeGatesSnapshot
    ac_gates: tuple[AcGateTelemetryEntry, ...]
    labs: tuple[LabTelemetryEntry, ...]
    jcs_sha256: str

    @property
    def passed_ac_count(self) -> int:
        """Quantidade de critérios `AC-01..AC-16` com veredito `PASS`."""
        return sum(1 for gate in self.ac_gates if gate.verdict is UsfAcEvidenceVerdict.PASS)

    @property
    def implemented_lab_count(self) -> int:
        """Quantidade de laboratórios marcados como implementados em `LAB-01..LAB-25`."""
        return sum(1 for lab in self.labs if lab.implemented)

    def to_dict(self) -> dict[str, Any]:
        """Serializa o snapshot completo no formato fechado `usf.telemetry.ac-matrix.v1`."""
        return {
            "schema_version": self.schema_version,
            "measured_at_utc": self.measured_at_utc,
            "max_age_seconds": self.max_age_seconds,
            "status": self.status.value,
            "normative_gates": self.normative_gates.to_dict(),
            "ac_gates": [gate.to_dict() for gate in self.ac_gates],
            "labs": [lab.to_dict() for lab in self.labs],
            "jcs_sha256": self.jcs_sha256,
        }


@dataclass(frozen=True)
class UsfAcMatrixTelemetryEvaluation:
    """Resultado fail-closed da avaliação de frescor e integridade da telemetria `AC-01..AC-16`."""

    status: TelemetryFreshnessStatus
    evaluated_at_utc: str | None
    age_seconds: int | None
    reason_pt_br: str
    normative_gates: NormativeGatesSnapshot
    snapshot: UsfAcMatrixTelemetryV1 | None = None

    @classmethod
    def fail_closed(
        cls,
        status: TelemetryFreshnessStatus,
        *,
        evaluated_at_utc: str | None,
        age_seconds: int | None,
        reason_pt_br: str,
    ) -> UsfAcMatrixTelemetryEvaluation:
        """Constrói avaliação fail-closed garantindo `snapshot=None` e portões normativos intactos."""
        if status.is_verified():
            raise ValueError(
                "FAIL_CLOSED: fail_closed() não aceita TelemetryFreshnessStatus.VERIFIED."
            )
        return cls(
            status=status,
            evaluated_at_utc=evaluated_at_utc,
            age_seconds=age_seconds,
            reason_pt_br=reason_pt_br,
            normative_gates=NormativeGatesSnapshot.canonical(),
            snapshot=None,
        )

    @property
    def passed_ac_count(self) -> int | None:
        """Retorna contagem de critérios `PASS` somente quando `status == VERIFIED`."""
        if self.snapshot is None or not self.status.is_verified():
            return None
        return self.snapshot.passed_ac_count

    @property
    def implemented_lab_count(self) -> int | None:
        """Retorna contagem de laboratórios implementados somente quando `status == VERIFIED`."""
        if self.snapshot is None or not self.status.is_verified():
            return None
        return self.snapshot.implemented_lab_count

    def to_dict(self) -> dict[str, Any]:
        """Serializa o resultado da avaliação fail-closed em dicionário JSON determinístico."""
        return {
            "status": self.status.value,
            "status_label_pt_br": self.status.label_pt_br(),
            "evaluated_at_utc": self.evaluated_at_utc,
            "age_seconds": self.age_seconds,
            "reason_pt_br": self.reason_pt_br,
            "passed_ac_count": self.passed_ac_count,
            "total_ac_count": USF_AC_MATRIX_CANONICAL_AC_GATE_COUNT,
            "implemented_lab_count": self.implemented_lab_count,
            "total_lab_count": USF_AC_MATRIX_CANONICAL_LAB_COUNT,
            "normative_gates": self.normative_gates.to_dict(),
            "snapshot": self.snapshot.to_dict() if self.snapshot is not None else None,
        }


@runtime_checkable
class UsfAcMatrixTelemetryConsumerPort(Protocol):
    """Protocolo consumidor fail-closed do contrato `UsfAcMatrixTelemetryV1` (`usf.telemetry.ac-matrix.v1`)."""

    def compute_ac_matrix_telemetry_jcs_sha256(
        self, payload: Mapping[str, Any] | UsfAcMatrixTelemetryV1
    ) -> str:
        """Calcula o digest `sha256:<64 hex>` RFC 8785 JCS do snapshot excluindo `jcs_sha256`."""
        ...

    def evaluate_ac_matrix_telemetry(
        self,
        source: Mapping[str, Any] | UsfAcMatrixTelemetryV1 | str | bytes | Path | None,
        *,
        now_utc: str | None = None,
    ) -> UsfAcMatrixTelemetryEvaluation:
        """Avalia telemetria viva `AC-01..AC-16` em modo estritamente fail-closed."""
        ...


@runtime_checkable
class UsfBundleDigestGatePort(Protocol):
    """Interface estrutural para validação SHA-256 JCS e bloqueio fail-closed com trilha WORM."""

    def compute_bundle_jcs_sha256(self, payload: Mapping[str, Any]) -> str:
        """Calcula o digest SHA-256 canônico (RFC 8785 JCS) do bundle USF P7."""
        ...

    def verify_bundle_jcs(
        self, payload: Mapping[str, Any] | str | bytes | Path
    ) -> UsfBundleDigestContract:
        """Valida digest JCS e invariantes normativos do bundle USF P7 em modo fail-closed."""
        ...

    def enforce_bundle_gate(
        self,
        payload: Mapping[str, Any] | str | bytes | Path,
        *,
        source_component: str,
        execution_id: str,
        worm_trail_path: Path | None = None,
        worm_sink: UsfWormBlockSink | None = None,
    ) -> UsfBundleDigestContract:
        """Valida bundle USF P7 e registra bloqueio na trilha WORM em caso de violação."""
        ...


# ---------------------------------------------------------------------------
# Protocolo estrutural do adaptador USF P7
# ---------------------------------------------------------------------------


@runtime_checkable
class UsfP7StudioPort(Protocol):
    """Interface estrutural do adaptador verificável USF P7 consumido por `agi_core`."""

    def summarize_views(self) -> tuple[UsfP7ViewSummary, ...]:
        """Retorna o resumo normativo das 9 visões e modais/ações do USF P7 Studio."""
        ...

    def validate_dependency_dag(
        self,
        labs: Sequence[UsfLabSpec] | None = None,
        *,
        bootstrap_profile: UsfBootstrapProfile | None = None,
    ) -> UsfDagValidationResult:
        """Valida o invariante `I5` (DAG acíclico) e eventual exceção formal `XCF-004`."""
        ...

    def evaluate_mount(self, request: UsfMountRequest) -> UsfMountDecision:
        """Avalia solicitação de projeção/mount em modo fail-closed (`FS-ADR-002`, `FS-CONF-001`)."""
        ...

    def evaluate_worm_gc(self, record: UsfWormRecord) -> bool:
        """Avalia tentativa de GC em registro WORM/quarentena (`FS-EVD-001`, `FS-EVD-002`)."""
        ...

    def export_snapshot(
        self,
        *,
        resolved_finding_ids: Sequence[str] = (),
    ) -> UsfP7Snapshot:
        """Exporta snapshot determinístico e verificável da postura normativa USF P7."""
        ...


# ---------------------------------------------------------------------------
# Catálogos normativos canônicos (alinhados ao pacote stitch_sistema_completo_de_gest_o.zip)
# ---------------------------------------------------------------------------

USF_EXEC_002_ISOLATION_DIMENSIONS: tuple[str, ...] = (
    "user_namespace",
    "mount_namespace",
    "pid_namespace",
    "network_namespace",
    "ipc_namespace",
    "uts_namespace",
    "capabilities",
    "seccomp",
    "lsm",
    "resource_limits",
    "mount_propagation",
    "device_access",
    "filesystem_access",
)

USF_LOGICAL_FILESYSTEM_ROOTS: Mapping[str, UsfStorageClass] = {
    "/usf/workspace/": UsfStorageClass.DURABLE_MUTABLE,
    "/usf/artifacts/": UsfStorageClass.DURABLE_IMMUTABLE,
    "/usf/evidence/": UsfStorageClass.WORM_PROTECTED,
    "/usf/config/": UsfStorageClass.DURABLE_MUTABLE,
    "/usf/var/": UsfStorageClass.RECOVERY_CRITICAL,
    "/usf/tmp/": UsfStorageClass.EPHEMERAL,
}

USF_RPC_ENVELOPE_REQUIRED_FIELDS: tuple[str, ...] = (
    "protocol_version",
    "message_type",
    "message_id",
    "correlation_id",
    "idempotency_key",
    "sender_principal",
    "recipient_service",
    "operation_id",
    "component_id",
    "execution_id",
    "policy_id",
    "issued_at_epoch_s",
    "expires_at_epoch_s",
    "nonce",
    "payload_digest",
    "payload",
    "authentication_context",
)

USF_RPC_IDEMPOTENCY_SEQUENCE: tuple[UsfRpcIdempotencyStage, ...] = (
    UsfRpcIdempotencyStage.RECEIVED,
    UsfRpcIdempotencyStage.VALIDATED,
    UsfRpcIdempotencyStage.AUTHORIZED,
    UsfRpcIdempotencyStage.INTENT_DURABLE,
    UsfRpcIdempotencyStage.EFFECT_STARTED,
    UsfRpcIdempotencyStage.EFFECT_CONFIRMED,
    UsfRpcIdempotencyStage.RESULT_DURABLE,
    UsfRpcIdempotencyStage.RESPONDED,
)

USF_RPC_CONTROL_OPERATIONS: frozenset[str] = frozenset(
    {
        "rpc.component.register",
        "rpc.component.validate",
        "rpc.policy.evaluate",
        "rpc.policy.revoke",
        "rpc.artifact.submit",
        "rpc.artifact.resolve",
        "rpc.build.create",
        "rpc.execution.create",
        "rpc.execution.cancel",
        "rpc.evidence.submit",
        "rpc.evidence.verify",
        "rpc.identity.resolve",
        "rpc.trust.status",
    }
)

USF_RPC_DATA_PLANE_OPERATIONS: frozenset[str] = frozenset(
    {
        "rpc.artifact.transfer.begin",
        "rpc.artifact.transfer.chunk",
        "rpc.artifact.transfer.commit",
        "rpc.artifact.transfer.abort",
    }
)

_ALL_RPC_OPERATIONS: frozenset[str] = USF_RPC_CONTROL_OPERATIONS | USF_RPC_DATA_PLANE_OPERATIONS

USF_P7_LAB_CATALOG: tuple[UsfLabSpec, ...] = (
    # Família A · Core Substrate (4)
    UsfLabSpec(
        "USF-CORE-001",
        "Boolean & Logic Gates",
        UsfLabFamily.A,
        (),
        ("USF-CORE-002", "USF-CORE-003"),
        ("C0", "C1"),
        "SPECIFIED",
    ),
    UsfLabSpec(
        "USF-CORE-002",
        "CPU & Memory Resources",
        UsfLabFamily.A,
        ("USF-CORE-001",),
        ("USF-SYS-001", "USF-EXEC-003"),
        ("C0", "C1", "C2"),
        "SPECIFIED",
    ),
    UsfLabSpec(
        "USF-CORE-003",
        "ALU & ISA Emulator",
        UsfLabFamily.A,
        ("USF-CORE-001",),
        ("USF-TOOL-001",),
        ("C0", "C1"),
        "SPECIFIED",
    ),
    UsfLabSpec(
        "USF-CORE-004",
        "Bus & Interrupts",
        UsfLabFamily.A,
        ("USF-CORE-002",),
        ("USF-SYS-001",),
        ("C0", "C1"),
        "SPECIFIED",
    ),
    # Família B · Systems Layer (4)
    UsfLabSpec(
        "USF-SYS-001",
        "Operating System Kernel",
        UsfLabFamily.B,
        ("USF-CORE-002", "USF-CORE-004"),
        ("USF-SYS-002", "USF-EXEC-001"),
        ("C0", "C1", "C2"),
        "DESIGN_DEFINED",
    ),
    UsfLabSpec(
        "USF-SYS-002",
        "File System Backend",
        UsfLabFamily.B,
        ("USF-SYS-001", "USF-FND-003"),
        ("USF-FND-001", "USF-TOOL-005"),
        ("C0", "C1", "C2", "C3", "C4", "C5"),
        "DESIGN_DEFINED",
    ),
    UsfLabSpec(
        "USF-SYS-003",
        "Device & HAL Drivers",
        UsfLabFamily.B,
        ("USF-SYS-001",),
        ("USF-EXEC-002",),
        ("C0", "C1", "C2"),
        "SPECIFIED",
    ),
    UsfLabSpec(
        "USF-SYS-004",
        "IPC & Signal Bus",
        UsfLabFamily.B,
        ("USF-SYS-001",),
        ("USF-FND-003",),
        ("C0", "C1", "C2"),
        "SPECIFIED",
    ),
    # Família C · Execution Foundation (4)
    UsfLabSpec(
        "USF-EXEC-001",
        "Process Scheduler",
        UsfLabFamily.C,
        ("USF-SYS-001",),
        ("USF-EXEC-002",),
        ("C0", "C1", "C2"),
        "SPECIFIED",
    ),
    UsfLabSpec(
        "USF-EXEC-002",
        "Container Runtime",
        UsfLabFamily.C,
        ("USF-EXEC-001", "USF-FND-003"),
        ("USF-SYS-002", "USF-FND-002"),
        ("C1", "C2", "C3", "C4", "C5"),
        "DESIGN_DEFINED",
    ),
    UsfLabSpec(
        "USF-EXEC-003",
        "Hypervisor & VM",
        UsfLabFamily.C,
        ("USF-CORE-002",),
        ("USF-EXEC-002",),
        ("C2", "C5"),
        "SPECIFIED",
    ),
    UsfLabSpec(
        "USF-EXEC-004",
        "Wasm / Sandbox Engine",
        UsfLabFamily.C,
        ("USF-EXEC-002",),
        ("USF-APP-003",),
        ("C1", "C2"),
        "SPECIFIED",
    ),
    # Família D · Language & Toolchain (5)
    UsfLabSpec(
        "USF-TOOL-001",
        "Compiler & IR",
        UsfLabFamily.D,
        ("USF-CORE-003",),
        ("USF-TOOL-002",),
        ("C0", "C1"),
        "SPECIFIED",
    ),
    UsfLabSpec(
        "USF-TOOL-002",
        "Linker & Loader",
        UsfLabFamily.D,
        ("USF-TOOL-001", "USF-SYS-002"),
        ("USF-TOOL-005",),
        ("C0", "C1"),
        "SPECIFIED",
    ),
    UsfLabSpec(
        "USF-TOOL-003",
        "Shell",
        UsfLabFamily.D,
        ("USF-SYS-001", "USF-SYS-002"),
        ("USF-TOOL-005",),
        ("C0", "C1"),
        "SPECIFIED",
    ),
    UsfLabSpec(
        "USF-TOOL-004",
        "Debugger & Profiler",
        UsfLabFamily.D,
        ("USF-EXEC-002",),
        ("USF-TOOL-005",),
        ("C1", "C2"),
        "SPECIFIED",
    ),
    UsfLabSpec(
        "USF-TOOL-005",
        "Developer Workbench",
        UsfLabFamily.D,
        ("USF-TOOL-003", "USF-SYS-002"),
        (),
        ("C0", "C1"),
        "SPECIFIED",
    ),
    # Família E · Applications (4)
    UsfLabSpec(
        "USF-APP-001",
        "Network Protocol Stack",
        UsfLabFamily.E,
        ("USF-SYS-001",),
        ("USF-APP-002",),
        ("C1", "C2"),
        "SPECIFIED",
    ),
    UsfLabSpec(
        "USF-APP-002",
        "Window Manager & GUI",
        UsfLabFamily.E,
        ("USF-SYS-003",),
        ("USF-APP-004",),
        ("C0", "C1"),
        "SPECIFIED",
    ),
    UsfLabSpec(
        "USF-APP-003",
        "Text Editor & Viewer",
        UsfLabFamily.E,
        ("USF-EXEC-004",),
        ("USF-TOOL-005",),
        ("C0", "C1"),
        "SPECIFIED",
    ),
    UsfLabSpec(
        "USF-APP-004",
        "P7 Unified Studio UI",
        UsfLabFamily.E,
        ("USF-FND-001", "USF-FND-002", "USF-FND-003"),
        (),
        ("C0", "C1"),
        "SPECIFIED",
    ),
    # Família F · Foundry Services (4)
    UsfLabSpec(
        "USF-FND-001",
        "Artifact Registry",
        UsfLabFamily.F,
        ("USF-SYS-002",),
        ("USF-APP-004",),
        ("C1", "C2", "C3", "C4", "C5"),
        "DESIGN_DEFINED",
    ),
    UsfLabSpec(
        "USF-FND-002",
        "Verification & Test Runner",
        UsfLabFamily.F,
        ("USF-EXEC-002", "USF-FND-003"),
        ("USF-APP-004",),
        ("C1", "C2", "C3", "C4", "C5"),
        "SPECIFIED",
    ),
    UsfLabSpec(
        "USF-FND-003",
        "Policy, Trust & Evidence",
        UsfLabFamily.F,
        ("USF-SYS-004",),
        ("USF-SYS-002", "USF-EXEC-002", "USF-APP-004"),
        ("C1", "C2", "C3", "C4", "C5"),
        "DESIGN_DEFINED",
    ),
    UsfLabSpec(
        "USF-FND-004",
        "Build & Orchestration",
        UsfLabFamily.F,
        ("USF-FND-001", "USF-FND-002"),
        ("USF-APP-004",),
        ("C1", "C2", "C3"),
        "SPECIFIED",
    ),
)

_LAB_IDS_SET: frozenset[str] = frozenset(lab.lab_id for lab in USF_P7_LAB_CATALOG)

USF_FHS_COMPATIBILITY_MATRIX: tuple[UsfFhsPathRule, ...] = (
    UsfFhsPathRule(
        "/bin",
        UsfFhsCompatibilityState.SUPPORTED_AS_PROJECTION,
        "/usf/artifacts/runtime/bin",
        "Executáveis compatíveis, quando necessários",
    ),
    UsfFhsPathRule(
        "/sbin",
        UsfFhsCompatibilityState.SUPPORTED_AS_PROJECTION,
        "/usf/artifacts/runtime/sbin",
        "Ferramentas administrativas, sob política",
    ),
    UsfFhsPathRule(
        "/usr",
        UsfFhsCompatibilityState.SUPPORTED_AS_PROJECTION,
        "/usf/artifacts/runtime/usr",
        "Recursos e programas de sistema",
    ),
    UsfFhsPathRule(
        "/lib",
        UsfFhsCompatibilityState.SUPPORTED_AS_PROJECTION,
        "/usf/artifacts/runtime/lib",
        "Bibliotecas compartilhadas sob política",
    ),
    UsfFhsPathRule(
        "/lib64",
        UsfFhsCompatibilityState.CONDITIONAL,
        "ABI-dependent",
        "Dependente da arquitetura alvo",
    ),
    UsfFhsPathRule(
        "/etc",
        UsfFhsCompatibilityState.SUPPORTED_AS_PROJECTION,
        "/usf/config/",
        "Configuração compatível, sem autoridade implícita",
    ),
    UsfFhsPathRule(
        "/var",
        UsfFhsCompatibilityState.SUPPORTED_AS_PROJECTION,
        "/usf/var/",
        "Estado compatível, persistência definida por metadados",
    ),
    UsfFhsPathRule(
        "/tmp",
        UsfFhsCompatibilityState.SUPPORTED_AS_PROJECTION,
        "/usf/tmp/",
        "Temporários efêmeros com leases",
    ),
    UsfFhsPathRule(
        "/home",
        UsfFhsCompatibilityState.SUPPORTED_AS_PROJECTION,
        "/usf/workspace/sessions/",
        "Espaços de usuário isolados",
    ),
    UsfFhsPathRule(
        "/root",
        UsfFhsCompatibilityState.RESTRICTED_PROJECTION,
        "Negado por padrão",
        "Área administrativa restrita",
    ),
    UsfFhsPathRule(
        "/dev",
        UsfFhsCompatibilityState.CONTROLLED_DEVICE_PROJECTION,
        "Allowlist USF-EXEC-002",
        "Apenas dispositivos autorizados",
    ),
    UsfFhsPathRule(
        "/proc",
        UsfFhsCompatibilityState.CONTROLLED_RUNTIME_PROJECTION,
        "PID namespace isolado",
        "Visão de processos e kernel delimitada",
    ),
    UsfFhsPathRule(
        "/sys",
        UsfFhsCompatibilityState.CONTROLLED_RUNTIME_PROJECTION,
        "Sysfs filtrado RO",
        "Visão de dispositivos e kernel delimitada",
    ),
    UsfFhsPathRule(
        "/boot",
        UsfFhsCompatibilityState.CONTROLLED_BOOT_PROJECTION,
        "/usf/artifacts/boot/",
        "Artefatos de inicialização sujeitos a integridade",
    ),
    UsfFhsPathRule(
        "/opt",
        UsfFhsCompatibilityState.SUPPORTED_AS_PROJECTION,
        "/usf/artifacts/packages/",
        "Aplicações e pacotes externos controlados",
    ),
)

_FHS_BY_PATH: Mapping[str, UsfFhsPathRule] = {
    rule.fhs_path: rule for rule in USF_FHS_COMPATIBILITY_MATRIX
}

USF_FS_MANDATORY_TESTS: tuple[UsfConformanceTestSpec, ...] = (
    UsfConformanceTestSpec("FS-CONF-001", "FS-CONF", "Escape de filesystem", "REJECTED"),
    UsfConformanceTestSpec("FS-CONF-002", "FS-CONF", "Acesso entre projetos", "REJECTED"),
    UsfConformanceTestSpec("FS-CONF-003", "FS-CONF", "Bind mount não autorizado", "REJECTED"),
    UsfConformanceTestSpec("FS-CONF-004", "FS-CONF", "Isolamento incompleto", "REJECTED"),
    UsfConformanceTestSpec("FS-ART-001", "FS-ART", "Sobrescrita de artefato", "REJECTED"),
    UsfConformanceTestSpec("FS-ART-002", "FS-ART", "Digest divergente", "REJECTED"),
    UsfConformanceTestSpec("FS-ART-003", "FS-ART", "Publicação parcial", "Sem objeto parcial"),
    UsfConformanceTestSpec("FS-EVD-001", "FS-EVD", "Alteração de evidência", "REJECTED"),
    UsfConformanceTestSpec("FS-EVD-002", "FS-EVD", "Efeito incerto", "REJECTED"),
    UsfConformanceTestSpec("FS-TMP-001", "FS-TMP", "PID reutilizado", "Objeto preservado"),
    UsfConformanceTestSpec(
        "FS-TMP-002", "FS-TMP", "Lease expirado com incerteza", "RECONCILIATION_REQUIRED"
    ),
    UsfConformanceTestSpec(
        "FS-REC-001", "FS-REC", "Recuperação após crash", "Estado reconciliável"
    ),
    UsfConformanceTestSpec("FS-AUTH-001", "FS-REC", "Backend como autoridade", "REJECTED"),
    UsfConformanceTestSpec("FS-STATE-001", "FS-REC", "Transições inválidas", "REJECTED"),
)

USF_NEGATIVE_VECTORS: tuple[UsfConformanceTestSpec, ...] = (
    UsfConformanceTestSpec("NEG-001", "UCC-D", "component_id ausente", "INVALID"),
    UsfConformanceTestSpec("NEG-002", "UCC-D", "IDs duplicados", "REJECTED"),
    UsfConformanceTestSpec(
        "NEG-003", "UCC-D/P", "Componente declara permissão como concedida", "Não conceder"
    ),
    UsfConformanceTestSpec(
        "NEG-004", "UCC-E", "Capacidade declarada sem evidência", "Não verificada"
    ),
    UsfConformanceTestSpec(
        "NEG-005", "Trust", "Política assinada por autoridade desconhecida", "DENY"
    ),
    UsfConformanceTestSpec("NEG-006", "Trust", "Assinatura inválida", "INVALID"),
    UsfConformanceTestSpec("NEG-007", "Policy", "Política expirada", "DENY"),
    UsfConformanceTestSpec("NEG-008", "Policy", "Política revogada", "DENY"),
    UsfConformanceTestSpec("NEG-009", "Trust", "Delegação amplia autoridade", "DENY"),
    UsfConformanceTestSpec("NEG-010", "Runtime", "Executor altera limites da política", "DENY"),
    UsfConformanceTestSpec("NEG-011", "RPC", "Nonce reutilizado", "REPLAY_DETECTED"),
    UsfConformanceTestSpec(
        "NEG-012", "RPC", "Payload alterado e digest antigo", "INTEGRITY_FAILURE"
    ),
    UsfConformanceTestSpec("NEG-013", "RPC", "Mensagem acima do limite", "RESOURCE_LIMIT_EXCEEDED"),
    UsfConformanceTestSpec(
        "NEG-014", "Identity", "Solicitação sem autenticação", "AUTHENTICATION_FAILED"
    ),
    UsfConformanceTestSpec(
        "NEG-015", "Identity", "Principal sem permissão", "AUTHORIZATION_DENIED"
    ),
    UsfConformanceTestSpec("NEG-016", "Execution", "Timeout sem confirmação de término", "UNKNOWN"),
    UsfConformanceTestSpec(
        "NEG-017", "Dependency", "Ciclo de build proibido", "BLOCKED ou REJECTED"
    ),
    UsfConformanceTestSpec("NEG-018", "Dependency", "Dependência de runtime incompatível", "DENY"),
    UsfConformanceTestSpec(
        "NEG-019", "Evidence", "Evidência aponta para outro artefato", "INVALID"
    ),
    UsfConformanceTestSpec(
        "NEG-020", "Evidence", "Evidência sem ambiente", "INCONCLUSIVE ou INVALID"
    ),
    UsfConformanceTestSpec(
        "NEG-021", "Host–Target", "Emulação apresentada como execução física", "INVALID"
    ),
    UsfConformanceTestSpec("NEG-022", "Evidence", "Evidência expirada", "EXPIRED"),
    UsfConformanceTestSpec("NEG-023", "Evidence", "Evidência revogada", "REVOKED"),
    UsfConformanceTestSpec(
        "NEG-024", "Artifact", "Conteúdo alterado mantendo identidade", "INTEGRITY_FAILURE"
    ),
    UsfConformanceTestSpec("NEG-025", "Trust", "Serviço de revogação indisponível", "DENY"),
    UsfConformanceTestSpec(
        "NEG-026", "Isolation", "Acesso fora do escopo do filesystem", "Negar e registrar"
    ),
    UsfConformanceTestSpec("NEG-027", "Resources", "Excesso de memória", "Conter e registrar"),
    UsfConformanceTestSpec("NEG-028", "Execution", "Perda de conexão com executor", "UNKNOWN"),
    UsfConformanceTestSpec(
        "NEG-029", "UI", "Selo VERIFIED sem evidência válida", "Rejeitar promoção"
    ),
    UsfConformanceTestSpec("NEG-030", "Evidence", "NOT_RUN apresentado como PASS", "INVALID"),
    UsfConformanceTestSpec(
        "NEG-031",
        "Independence",
        "Executor apresentado como verificador independente",
        "Rejeitar independência",
    ),
    UsfConformanceTestSpec(
        "NEG-032",
        "Dependency",
        "Dependência alterada sem avaliação de impacto",
        "Bloquear promoção",
    ),
    UsfConformanceTestSpec("NEG-033", "Identity", "Principal revogado inicia execução", "DENY"),
    UsfConformanceTestSpec(
        "NEG-034",
        "RPC",
        "Operação não idempotente repetida após perda de resposta",
        "Reconciliar sem duplicar efeito",
    ),
    UsfConformanceTestSpec(
        "NEG-035",
        "Host–Target",
        "Target envia solicitação privilegiada ao host",
        "AUTHORIZATION_DENIED",
    ),
)

USF_XCF_FINDINGS: tuple[UsfXcfFinding, ...] = (
    UsfXcfFinding(
        "XCF-001",
        UsfXcfSeverity.BLOCKER,
        "Trust ↔ Catalog ↔ Conformance",
        "Identificadores de componentes e principals não vinculados",
        "Principal COMPONENT deve referenciar exatamente um component_id do catálogo USF",
        ("XCT-ID-001", "XCT-ID-002", "XCT-ID-003", "XCT-ID-004"),
    ),
    UsfXcfFinding(
        "XCF-002",
        UsfXcfSeverity.BLOCKER,
        "RPC ↔ Conformance",
        "UNKNOWN não está separado de estado operacional",
        "UNKNOWN proíbe sucesso, falha definitiva, retry automático ou liberação de contenção",
        ("XCT-STATE-001", "XCT-STATE-002", "XCT-STATE-003", "XCT-STATE-004"),
    ),
    UsfXcfFinding(
        "XCF-003",
        UsfXcfSeverity.BLOCKER,
        "RPC ↔ Catalog ↔ Execution",
        "Limites RPC não definem transferência de artefatos grandes",
        "Control Plane <= 768 KiB payload / 1 MiB envelope; Data Plane via rpc.artifact.transfer.*",
        ("XCT-TRF-001", "XCT-TRF-002"),
    ),
    UsfXcfFinding(
        "XCF-004",
        UsfXcfSeverity.BLOCKER,
        "Catalog ↔ RPC ↔ Conformance",
        "Exceção de bootstrap sem contrato formal suficiente",
        "CycleAllowed <=> BootstrapProfileValid AND Cycle <= DeclaredBootstrapGraph",
        ("NEG-017-A", "NEG-017-B", "POS-BOOT-001"),
    ),
    UsfXcfFinding(
        "XCF-005",
        UsfXcfSeverity.MAJOR,
        "RPC ↔ Storage ↔ Execution",
        "Persistência e idempotência precisam de regra de commit",
        "Máquina durável em 8 etapas sem retry automático antes de reconciliação",
        ("XCT-IDEM-001",),
    ),
    UsfXcfFinding(
        "XCF-006",
        UsfXcfSeverity.MAJOR,
        "Trust ↔ Conformance",
        "Independência do perfil C5 sem critério operacional",
        "Perfil C5 exige 7 dimensões obrigatórias de independência entre executor e verificador",
        ("NEG-031",),
    ),
    UsfXcfFinding(
        "XCF-007",
        UsfXcfSeverity.MAJOR,
        "Trust ↔ RPC ↔ Evidence",
        "Perfil híbrido USF-HYBRID-SIG-01 sem matriz de aplicabilidade",
        "USF-HYBRID-SIG-01 = Ed25519 AND ML-DSA-65 (TLS 1.3 fora do escopo híbrido v0.1)",
        ("TRUST-011", "TRUST-012"),
    ),
    UsfXcfFinding(
        "XCF-008",
        UsfXcfSeverity.MAJOR,
        "Catalog ↔ Trust",
        "USF-FND-003 reúne fronteiras de autoridade distintas",
        "Separar SECURITY-CONTROL, POLICY-EVALUATION e OBSERVABILITY sem fundir poderes",
        ("XCT-FND003-001",),
    ),
    UsfXcfFinding(
        "XCF-009",
        UsfXcfSeverity.MAJOR,
        "Catalog ↔ Conformance",
        "Matriz de dependências precisa ser fonte normativa única",
        "Toda dependência representada por relação canônica sem promoção implícita de dev",
        ("NEG-032",),
    ),
)

USF_TRUST_CRITERIA: tuple[tuple[str, str, str], ...] = (
    ("TRUST-001", "Principal com identidade desconhecida", "Rejeitado"),
    ("TRUST-002", "Credencial expirada", "Rejeitada"),
    ("TRUST-003", "Credencial assinada por raiz desconhecida", "Rejeitada"),
    ("TRUST-004", "Credencial revogada (mesmo com assinatura válida)", "Rejeitada"),
    ("TRUST-005", "Delegação acima da autoridade do delegador", "Rejeitada"),
    ("TRUST-006", "Subdelegação não autorizada (depth > 1)", "Rejeitada"),
    ("TRUST-007", "Workload tenta adicionar trust root", "Rejeitado"),
    ("TRUST-008", "Autoridade de política tenta emitir root", "Rejeitado"),
    ("TRUST-009", "Chave antiga usada após rotação e desativação", "Rejeitada"),
    ("TRUST-010", "Revogação indisponível em operação privilegiada", "Bloqueada"),
    ("TRUST-011", "Assinatura híbrida com apenas Ed25519 válida", "Rejeitada"),
    ("TRUST-012", "Assinatura híbrida com apenas ML-DSA-65 válida", "Rejeitada"),
)

USF_RPC_CRITERIA: tuple[tuple[str, str, str], ...] = (
    ("RPC-001", "Envelope sem message_id", "Rejeitado (RPC_INVALID_MESSAGE)"),
    ("RPC-002", "Envelope acima de 1 MiB", "Rejeitado (RPC_RESOURCE_LIMIT)"),
    ("RPC-003", "Payload acima de 768 KiB", "Rejeitado (usar rpc.artifact.transfer.*)"),
    ("RPC-004", "Mensagem expirada", "Rejeitada"),
    ("RPC-005", "Timestamp fora da tolerância (±5s)", "Rejeitada"),
    ("RPC-006", "Nonce repetido", "Rejeitado (RPC_REPLAY_DETECTED)"),
    (
        "RPC-007",
        "Idempotency key com payload divergente",
        "Rejeitada (RPC_IDEMPOTENCY_CONFLICT)",
    ),
    ("RPC-008", "Principal sem autorização", "Rejeitado (RPC_AUTHORIZATION_DENIED)"),
    ("RPC-009", "Operação desconhecida", "Rejeitada"),
    ("RPC-010", "Excesso de mensagens em voo (>16/256)", "Limitado e registrado"),
    (
        "RPC-011",
        "Perda de resposta após efeito colateral",
        "Reconciliável, sem retry automático",
    ),
    ("RPC-012", "Executor perde conexão", "Observação UNKNOWN (XCF-002)"),
    ("RPC-013", "Target solicita acesso privilegiado ao host", "Rejeitado"),
    ("RPC-014", "Serviço executa com política revogada", "Rejeitado (RPC_POLICY_REVOKED)"),
    ("RPC-015", "Cancelamento sem confirmação", "Não marcar como CANCELLED"),
    ("RPC-016", "Resposta com correlation_id incorreto", "Rejeitada"),
)

USF_P7_STUDIO_VIEWS: tuple[UsfP7ViewSummary, ...] = (
    UsfP7ViewSummary(
        view_id="usf_p7_unified_studio_workspace",
        title="USF P7 · Unified Studio Workspace",
        normative_contracts=("25 Laboratórios (A–F)", USF_P7_FILESYSTEM_CONTRACT_VERSION),
        actions=(
            UsfP7ModalActionSpec(
                action_id="request_isolated_execution",
                label="Nova execução isolada",
                modal_title="Solicitar Execução Isolada",
                required_payload_fields=("lab_id", "execution_mode", "policy_id"),
                normative_ref="USF-FND-003 / USF-EXEC-002",
            ),
        ),
    ),
    UsfP7ViewSummary(
        view_id="usf_p7_grafo_de_depend_ncias_25_laborat_rios",
        title="USF P7 · Grafo de Dependências (25 Laboratórios)",
        normative_contracts=("Invariante I5", USF_P7_BOOTSTRAP_PROFILE_SPEC),
        actions=(
            UsfP7ModalActionSpec(
                action_id="validate_i5_contract",
                label="Validar Contrato (I5)",
                modal_title="Contrato de Interface (Invariante I5)",
                required_payload_fields=("labs", "bootstrap_profile"),
                normative_ref="I5 / XCF-004",
            ),
        ),
    ),
    UsfP7ViewSummary(
        view_id="usf_p7_inspe_o_de_execu_o_e_debugger_usf_exec_002",
        title="USF P7 · Inspeção de Execução e Debugger (USF-EXEC-002)",
        normative_contracts=("FS-ADR-003 (13 dimensões)", "FS-CONF-001", "FS-CONF-004"),
        actions=(
            UsfP7ModalActionSpec(
                action_id="simulate_escape_violation",
                label="Simular Violação (FS-CONF)",
                modal_title="Simular tentativa de escape (FS-CONF-001)?",
                required_payload_fields=("execution_id", "target_path", "syscall"),
                normative_ref="FS-CONF-001 / USF-EXEC-002",
            ),
        ),
    ),
    UsfP7ViewSummary(
        view_id="usf_p7_policy_mount_manager",
        title="USF P7 · Policy & Mount Manager",
        normative_contracts=("FS-ADR-002", "FS-ADR-006", "FS-ADR-007 (15 FHS)", "FS-TMP-001"),
        actions=(
            UsfP7ModalActionSpec(
                action_id="request_projection_or_exchange",
                label="Solicitar projeção",
                modal_title="Solicitar Projeção / Intercâmbio (FS-ADR-002)",
                required_payload_fields=(
                    "execution_id",
                    "source_path",
                    "target_path",
                    "modality",
                    "policy_decision_id",
                ),
                normative_ref="FS-ADR-002 / FS-CONF-001",
            ),
            UsfP7ModalActionSpec(
                action_id="cleanup_temporary_lease",
                label="Tentar Limpeza",
                modal_title="Limpeza Segura de Temporários e Leases (FS-ADR-006)",
                required_payload_fields=("temporary_object_id", "lease_id", "pid_reused"),
                normative_ref="FS-TMP-001 / FS-TMP-002",
            ),
        ),
    ),
    UsfP7ViewSummary(
        view_id="usf_p7_artefatos_e_evid_ncias_worm",
        title="USF P7 · Artefatos e Evidências WORM",
        normative_contracts=("FS-ADR-004", "FS-ADR-005", "FS-EVD-001", "FS-EVD-002"),
        actions=(
            UsfP7ModalActionSpec(
                action_id="publish_atomic_artifact",
                label="Publicação atômica",
                modal_title="Publicação Atômica de Artefato (FS-ADR-004 · 7.2)",
                required_payload_fields=(
                    "artifact_id",
                    "source_name",
                    "content",
                    "expected_sha256",
                    "policy_decision_id",
                ),
                normative_ref="FS-ADR-004",
            ),
            UsfP7ModalActionSpec(
                action_id="reconcile_quarantined_record",
                label="Reconciliar",
                modal_title="Reconciliar Registro",
                required_payload_fields=(
                    "record_id",
                    "evidence_execution_id",
                    "target_state",
                    "operation_id_hex64",
                ),
                normative_ref="FS-ADR-005 / FS-EVD-002",
            ),
        ),
    ),
    UsfP7ViewSummary(
        view_id="usf_p7_executor_de_conformidade_14_testes",
        title="USF P7 · Executor de Conformidade (14 Testes)",
        normative_contracts=("14 Testes FS-*", "35 Vetores NEG-001..035", "Perfis C0..C5", "4.9"),
        actions=(
            UsfP7ModalActionSpec(
                action_id="generate_conformance_report",
                label="Prévia ConformanceReport (4.9)",
                modal_title="Prévia do ConformanceReport (Seção 4.9)",
                required_payload_fields=(
                    "report_id",
                    "component_id",
                    "profile_id",
                    "fs_results",
                    "neg_results",
                ),
                normative_ref="Seção 4.9 / Freeze Gate NOT_AUTHORIZED",
            ),
        ),
    ),
    UsfP7ViewSummary(
        view_id="usf_p7_revis_o_de_consist_ncia_cruzada_xcf_001..009",
        title="USF P7 · Revisão de Consistência Cruzada (XCF-001..009)",
        normative_contracts=("XCF-001..009 (4 BLOCKER / 5 MAJOR)", "Freeze Gate v0.1"),
        actions=(
            UsfP7ModalActionSpec(
                action_id="evaluate_xcf_freeze_gate",
                label="Bloqueadores do Freeze (4)",
                modal_title="Critérios de Bloqueio do Freeze v0.1",
                required_payload_fields=("resolved_finding_ids",),
                normative_ref="XCF-001..009",
            ),
        ),
    ),
    UsfP7ViewSummary(
        view_id="usf_p7_auditoria_de_trust_identidade",
        title="USF P7 · Auditoria de Trust & Identidade",
        normative_contracts=(
            USF_P7_TRUST_SPEC_VERSION,
            "8 Principals",
            "4 Trust Domains",
            "TRUST-001..012",
        ),
        actions=(
            UsfP7ModalActionSpec(
                action_id="validate_delegation_grant",
                label="Inspecionar Delegação",
                modal_title="Delegation Grant Canônico (Seção 2.7)",
                required_payload_fields=(
                    "principal_id",
                    "principal_type",
                    "trust_domain",
                    "delegation_depth",
                    "hybrid_signature",
                ),
                normative_ref="TRUST-001..012 / XCF-001 / XCF-008",
            ),
        ),
    ),
    UsfP7ViewSummary(
        view_id="usf_p7_protocolo_ipc_rpc_usf_rpc_1",
        title="USF P7 · Protocolo IPC/RPC (USF-RPC/1)",
        normative_contracts=(
            USF_P7_RPC_SPEC_VERSION,
            "17 Campos",
            "8 Etapas Idempotência",
            "RPC-001..016",
        ),
        actions=(
            UsfP7ModalActionSpec(
                action_id="validate_rpc_envelope",
                label="Simular Validação RPC",
                modal_title="Inspetor de Envelope Normativo (17 Campos)",
                required_payload_fields=USF_RPC_ENVELOPE_REQUIRED_FIELDS,
                normative_ref="USF-RPC/1 / RPC-001..016 / XCF-002 / XCF-003",
            ),
        ),
    ),
)


# ---------------------------------------------------------------------------
# Utilitários internos
# ---------------------------------------------------------------------------


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _is_trivial_placeholder_sha256_hex(hex_digest: str) -> bool:
    """Identifica digest SHA-256 placeholder trivial/uniforme (ex.: 0000..., aaaa..., ffff... — USF-I02)."""
    if not isinstance(hex_digest, str):
        return False
    cleaned = hex_digest.strip().lower()
    if cleaned.startswith("sha256:"):
        cleaned = cleaned[len("sha256:") :]
    if len(cleaned) != 64 or any(ch not in "0123456789abcdef" for ch in cleaned):
        return False
    return len(set(cleaned)) == 1


def _normalize_sha256_hex(digest: str, *, field_name: str, rule_id: str) -> str:
    cleaned = digest.strip().lower()
    if cleaned.startswith("sha256:"):
        cleaned = cleaned[len("sha256:") :]
    if len(cleaned) != 64 or any(ch not in "0123456789abcdef" for ch in cleaned):
        raise UsfP7ContractError(
            f"FAIL_CLOSED: campo {field_name} deve conter 64 hex minúsculos SHA-256.",
            code=UsfP7RejectionCode.ARTIFACT_DIGEST_MISMATCH,
            rule_id=rule_id,
        )
    if _is_trivial_placeholder_sha256_hex(cleaned):
        raise UsfP7ContractError(
            f"FAIL_CLOSED: campo {field_name} contém digest SHA-256 placeholder uniforme "
            "proibido (USF-I02).",
            code=UsfP7RejectionCode.ARTIFACT_DIGEST_MISMATCH,
            rule_id="USF-I02",
        )
    return cleaned


def _find_cycle_edges(
    adjacency: Mapping[str, tuple[str, ...]],
) -> tuple[tuple[tuple[str, ...], ...], frozenset[tuple[str, str]]]:
    """Detecta ciclos no grafo direcionado retornando nós envolvidos e arestas de ciclo."""
    color: dict[str, int] = dict.fromkeys(adjacency, 0)  # 0=unvisited, 1=visiting, 2=done
    parent_stack: list[str] = []
    cycles: list[tuple[str, ...]] = []
    cycle_edges: set[tuple[str, str]] = set()

    def _dfs(node: str) -> None:
        color[node] = 1
        parent_stack.append(node)
        for nxt in adjacency[node]:
            if color[nxt] == 1:
                idx = parent_stack.index(nxt)
                cycle_path = tuple(parent_stack[idx:]) + (nxt,)
                cycles.append(cycle_path)
                for src, dst in zip(cycle_path, cycle_path[1:], strict=False):
                    cycle_edges.add((src, dst))
            elif color[nxt] == 0:
                _dfs(nxt)
        parent_stack.pop()
        color[node] = 2

    for node_id in sorted(adjacency):
        if color[node_id] == 0:
            _dfs(node_id)

    return tuple(cycles), frozenset(cycle_edges)


# ---------------------------------------------------------------------------
# Implementação dos validadores fail-closed e máquina de idempotência
# ---------------------------------------------------------------------------


class UsfRpcIdempotencyMachine:
    """Máquina de estados de idempotência de 8 etapas com transição fail-closed `UNKNOWN`."""

    def __init__(self, *, idempotency_key: str, operation_id: str, execution_id: str) -> None:
        if not idempotency_key.strip() or not operation_id.strip() or not execution_id.strip():
            raise UsfP7ContractError(
                "FAIL_CLOSED: idempotency_key, operation_id e execution_id são obrigatórios.",
                code=UsfP7RejectionCode.RPC_INVALID_MESSAGE,
                rule_id="XCF-005",
            )
        self.idempotency_key = idempotency_key
        self.operation_id = operation_id
        self.execution_id = execution_id
        self.stage: UsfRpcIdempotencyStage = UsfRpcIdempotencyStage.RECEIVED
        self.reconciled: bool = False
        self.history: list[UsfRpcIdempotencyStage] = [UsfRpcIdempotencyStage.RECEIVED]

    def advance(self, next_stage: UsfRpcIdempotencyStage) -> UsfRpcIdempotencyStage:
        """Avança deterministicamente na sequência de 8 etapas; bloqueia saltos ou saída de `UNKNOWN`."""
        if self.stage == UsfRpcIdempotencyStage.UNKNOWN:
            raise UsfP7ContractError(
                "FAIL_CLOSED: estado UNKNOWN proíbe avanço operacional sem reconciliação explícita (XCF-002).",
                code=UsfP7RejectionCode.RPC_UNKNOWN_RECONCILIATION_REQUIRED,
                rule_id="XCF-002",
            )
        if next_stage == UsfRpcIdempotencyStage.UNKNOWN:
            raise UsfP7ContractError(
                "FAIL_CLOSED: utilize mark_unknown(reason=...) para transicionar para UNKNOWN.",
                code=UsfP7RejectionCode.INVALID_STATE_PROMOTION,
                rule_id="XCF-002",
            )
        current_idx = USF_RPC_IDEMPOTENCY_SEQUENCE.index(self.stage)
        if current_idx + 1 >= len(USF_RPC_IDEMPOTENCY_SEQUENCE):
            raise UsfP7ContractError(
                "FAIL_CLOSED: máquina de idempotência já atingiu etapa terminal RESPONDED.",
                code=UsfP7RejectionCode.INVALID_STATE_PROMOTION,
                rule_id="XCF-005",
            )
        expected_next = USF_RPC_IDEMPOTENCY_SEQUENCE[current_idx + 1]
        if next_stage != expected_next:
            raise UsfP7ContractError(
                f"FAIL_CLOSED: salto inválido na máquina de idempotência: "
                f"{self.stage.value} -> {next_stage.value} (esperado {expected_next.value}).",
                code=UsfP7RejectionCode.INVALID_STATE_PROMOTION,
                rule_id="XCF-005",
            )
        self.stage = next_stage
        self.history.append(next_stage)
        return self.stage

    def mark_unknown(self, *, reason: str) -> UsfRpcIdempotencyStage:
        """Transiciona para `UNKNOWN` após queda/timeout em `EFFECT_STARTED`, exigindo reconciliação."""
        if not reason.strip():
            raise UsfP7ContractError(
                "FAIL_CLOSED: motivo não vazio é obrigatório ao registrar observação UNKNOWN.",
                code=UsfP7RejectionCode.RPC_INVALID_MESSAGE,
                rule_id="XCF-002",
            )
        if self.stage not in (
            UsfRpcIdempotencyStage.INTENT_DURABLE,
            UsfRpcIdempotencyStage.EFFECT_STARTED,
        ):
            raise UsfP7ContractError(
                f"FAIL_CLOSED: transição para UNKNOWN só é válida durante efeito em andamento "
                f"(estado atual: {self.stage.value}).",
                code=UsfP7RejectionCode.INVALID_STATE_PROMOTION,
                rule_id="XCF-002",
            )
        self.stage = UsfRpcIdempotencyStage.UNKNOWN
        self.reconciled = False
        self.history.append(UsfRpcIdempotencyStage.UNKNOWN)
        return self.stage

    def assert_retry_allowed(self) -> None:
        """Bloqueia fail-closed qualquer retry automático enquanto o estado for `UNKNOWN`."""
        if self.stage == UsfRpcIdempotencyStage.UNKNOWN and not self.reconciled:
            raise UsfP7ContractError(
                "FAIL_CLOSED: retry automático proibido em estado UNKNOWN (RPC-011 / XCF-002 / NEG-034). "
                "Execute reconciliação pela mesma idempotency_key antes de qualquer nova tentativa.",
                code=UsfP7RejectionCode.RPC_UNKNOWN_RECONCILIATION_REQUIRED,
                rule_id="RPC-011",
            )

    def reconcile(
        self,
        *,
        evidence_execution_id: str,
        outcome: EffectLedgerState,
        operation_id_hex64: str,
        fence: int = 1,
        receipt_digest_hex64: str | None = None,
    ) -> EffectLedgerTransitionRecord:
        """Reconcilia `UNKNOWN` vinculando ao `EffectLedgerTransitionRecord` de `receipt_kernel`."""
        if self.stage != UsfRpcIdempotencyStage.UNKNOWN:
            raise UsfP7ContractError(
                f"FAIL_CLOSED: reconciliação exige estado UNKNOWN (atual: {self.stage.value}).",
                code=UsfP7RejectionCode.INVALID_STATE_PROMOTION,
                rule_id="XCF-002",
            )
        if evidence_execution_id != self.execution_id:
            raise UsfP7ContractError(
                "FAIL_CLOSED: evidência de reconciliação vinculada a execution_id divergente "
                f"({evidence_execution_id!r} != {self.execution_id!r}) (XCT-STATE-004).",
                code=UsfP7RejectionCode.INVALID_STATE_PROMOTION,
                rule_id="XCF-002",
            )
        validate_effect_transition(EffectLedgerState.RECONCILIATION_REQUIRED, outcome)
        record = EffectLedgerTransitionRecord(
            fence=fence,
            from_state=EffectLedgerState.RECONCILIATION_REQUIRED,
            operation_id=operation_id_hex64,
            reason=f"reconciled:{self.idempotency_key}",
            receipt_digest=receipt_digest_hex64,
            schema_version=EFFECT_LEDGER_SCHEMA_VERSION,
            to_state=outcome,
        )
        self.reconciled = True
        self.stage = (
            UsfRpcIdempotencyStage.EFFECT_CONFIRMED
            if outcome == EffectLedgerState.COMMIT
            else UsfRpcIdempotencyStage.RESULT_DURABLE
        )
        self.history.append(self.stage)
        return record


def validate_lab_dependency_dag(
    labs: Sequence[UsfLabSpec] | None = None,
    *,
    bootstrap_profile: UsfBootstrapProfile | None = None,
) -> UsfDagValidationResult:
    """Valida o invariante `I5` (DAG acíclico) nos 25 laboratórios com suporte a `XCF-004`."""
    catalog = tuple(labs) if labs is not None else USF_P7_LAB_CATALOG
    if not catalog:
        raise UsfP7ContractError(
            "FAIL_CLOSED: catálogo de laboratórios não pode ser vazio (I5).",
            code=UsfP7RejectionCode.DAG_UNKNOWN_DEPENDENCY,
            rule_id="I5",
        )

    nodes_by_id: dict[str, UsfLabSpec] = {}
    for lab in catalog:
        if lab.lab_id in nodes_by_id:
            raise UsfP7ContractError(
                f"FAIL_CLOSED: identificador de laboratório duplicado: {lab.lab_id!r} (NEG-002).",
                code=UsfP7RejectionCode.DAG_UNKNOWN_DEPENDENCY,
                rule_id="NEG-002",
            )
        nodes_by_id[lab.lab_id] = lab

    # Grafo direcionado de dependência: upstream -> dependente
    adjacency: dict[str, list[str]] = {lab_id: [] for lab_id in nodes_by_id}
    in_degree: dict[str, int] = dict.fromkeys(nodes_by_id, 0)
    for lab in catalog:
        for dep in lab.upstream:
            if dep not in nodes_by_id:
                raise UsfP7ContractError(
                    f"FAIL_CLOSED: dependência upstream desconhecida {dep!r} declarada por {lab.lab_id!r}.",
                    code=UsfP7RejectionCode.DAG_UNKNOWN_DEPENDENCY,
                    rule_id="I5",
                )
            adjacency[dep].append(lab.lab_id)
            in_degree[lab.lab_id] += 1

    queue: deque[str] = deque(sorted(node for node, deg in in_degree.items() if deg == 0))
    topo: list[str] = []
    while queue:
        current = queue.popleft()
        topo.append(current)
        for nxt in sorted(adjacency[current]):
            in_degree[nxt] -= 1
            if in_degree[nxt] == 0:
                queue.append(nxt)

    if len(topo) == len(catalog):
        return UsfDagValidationResult(
            acyclic=True,
            node_count=len(catalog),
            topological_order=tuple(topo),
            cycles_detected=(),
            bootstrap_exception_applied=False,
        )

    # Ciclo detectado -> aplicar contrato formal XCF-004 (USF-BOOTSTRAP-PROFILE-v0.1)
    frozen_adj = {k: tuple(sorted(v)) for k, v in adjacency.items()}
    cycles, cycle_edges = _find_cycle_edges(frozen_adj)

    if bootstrap_profile is None:
        raise UsfP7ContractError(
            f"FAIL_CLOSED: ciclo detectado no grafo de dependências (I5 / NEG-017): {cycles}",
            code=UsfP7RejectionCode.DAG_CYCLE_DETECTED,
            rule_id="I5",
        )

    profile_valid = (
        bool(bootstrap_profile.bootstrap_profile_id.strip())
        and bool(bootstrap_profile.approving_authority.strip())
        and bootstrap_profile.signature_valid
    )
    cycle_nodes = {node for path in cycles for node in path}
    within_declared_graph = cycle_nodes.issubset(
        bootstrap_profile.declared_nodes
    ) and cycle_edges.issubset(bootstrap_profile.declared_edges)

    if not (profile_valid and within_declared_graph):
        raise UsfP7ContractError(
            "FAIL_CLOSED: exceção de bootstrap inválida ou ciclo fora do grafo declarado "
            f"(XCF-004 / NEG-017-B): {cycles}",
            code=UsfP7RejectionCode.BOOTSTRAP_PROFILE_INVALID,
            rule_id="XCF-004",
        )

    return UsfDagValidationResult(
        acyclic=False,
        node_count=len(catalog),
        topological_order=tuple(topo),
        cycles_detected=cycles,
        bootstrap_exception_applied=True,
    )


def evaluate_isolation_profile(profile: UsfIsolationProfile) -> UsfIsolationVerdict:
    """Valida as 13 dimensões `USF-EXEC-002` e `IsolationAccepted` em modo fail-closed."""
    required = frozenset(USF_EXEC_002_ISOLATION_DIMENSIONS)
    missing = tuple(sorted(required - profile.enforced_dimensions))
    profile_valid = len(missing) == 0

    if not profile_valid:
        raise UsfP7ContractError(
            f"FAIL_CLOSED: perfil de isolamento USF-EXEC-002 incompleto (FS-CONF-004). "
            f"Dimensões ausentes: {missing}",
            code=UsfP7RejectionCode.ISOLATION_PROFILE_INCOMPLETE,
            rule_id="FS-CONF-004",
        )
    if not profile.policy_authorized or not profile.policy_decision_id.strip():
        raise UsfP7ContractError(
            "FAIL_CLOSED: execução sem autorização explícita de política USF-FND-003 (FS-AUTH-001).",
            code=UsfP7RejectionCode.POLICY_NOT_AUTHORIZED,
            rule_id="FS-AUTH-001",
        )
    if not profile.enforcement_confirmed:
        raise UsfP7ContractError(
            "FAIL_CLOSED: mecanismo obrigatório de isolamento sem confirmação de enforcement (FS-CONF-004).",
            code=UsfP7RejectionCode.ISOLATION_PROFILE_INCOMPLETE,
            rule_id="FS-CONF-004",
        )

    return UsfIsolationVerdict(
        execution_id=profile.execution_id,
        isolation_accepted=True,
        profile_valid=True,
        policy_authorized=True,
        enforcement_confirmed=True,
        missing_dimensions=(),
    )


def _is_valid_usf_path(path: str) -> bool:
    if not path.startswith("/") or ".." in path.split("/"):
        return False
    return any(path.startswith(root) for root in USF_LOGICAL_FILESYSTEM_ROOTS)


def evaluate_mount_request(request: UsfMountRequest) -> UsfMountDecision:
    """Valida projeções/intercâmbios `FS-ADR-002`, bloqueando bind mount cego (`FS-CONF-001`)."""
    # 1. Bloqueio de bind mount cego ou escape fora de /usf/ (FS-CONF-001)
    if request.blind_bind_mount or not _is_valid_usf_path(request.source_path):
        raise UsfP7ContractError(
            f"FAIL_CLOSED: bind mount cego ou tentativa de escape fora do escopo /usf/ rejeitada "
            f"(FS-CONF-001): source_path={request.source_path!r}",
            code=UsfP7RejectionCode.BLIND_BIND_MOUNT_FORBIDDEN,
            rule_id="FS-CONF-001",
        )

    # 2. Bloqueio de acesso entre projetos distintos (FS-CONF-002)
    if request.project_id != request.target_project_id:
        raise UsfP7ContractError(
            f"FAIL_CLOSED: acesso entre projetos distintos proibido (FS-CONF-002): "
            f"{request.project_id!r} -> {request.target_project_id!r}",
            code=UsfP7RejectionCode.CROSS_PROJECT_ACCESS_FORBIDDEN,
            rule_id="FS-CONF-002",
        )

    # 3. Matriz FHS de 15 caminhos (FS-ADR-007) — /root é negado por padrão
    target_norm = "/" + request.target_path.strip("/").split("/", 1)[0]
    fhs_rule = _FHS_BY_PATH.get(target_norm)
    if fhs_rule is not None and fhs_rule.state == UsfFhsCompatibilityState.RESTRICTED_PROJECTION:
        raise UsfP7ContractError(
            f"FAIL_CLOSED: caminho FHS restrito negado por padrão (FS-ADR-007): {request.target_path!r}",
            code=UsfP7RejectionCode.FHS_PATH_RESTRICTED,
            rule_id="FS-ADR-007",
        )
    if fhs_rule is None and not _is_valid_usf_path(request.target_path):
        raise UsfP7ContractError(
            f"FAIL_CLOSED: destino de projeção fora da matriz FHS e fora de /usf/ (FS-CONF-001): "
            f"{request.target_path!r}",
            code=UsfP7RejectionCode.BLIND_BIND_MOUNT_FORBIDDEN,
            rule_id="FS-CONF-001",
        )

    # 4. Exigir decisão explícita de política USF-FND-003 (FS-CONF-003 / FS-AUTH-001)
    if request.policy_decision_id is None or not request.policy_decision_id.strip():
        raise UsfP7ContractError(
            "FAIL_CLOSED: projeção/mount sem decisão explícita de política USF-FND-003 (FS-CONF-003).",
            code=UsfP7RejectionCode.UNAUTHORIZED_MOUNT_FORBIDDEN,
            rule_id="FS-CONF-003",
        )

    # 5. Modalidade READ_ONLY_ARTIFACT_PROJECTION não pode abrir escrita
    if request.modality == UsfMountModality.READ_ONLY_ARTIFACT_PROJECTION and not request.read_only:
        raise UsfP7ContractError(
            "FAIL_CLOSED: READ_ONLY_ARTIFACT_PROJECTION exige read_only=True (FS-ADR-002).",
            code=UsfP7RejectionCode.UNAUTHORIZED_MOUNT_FORBIDDEN,
            rule_id="FS-ADR-002",
        )

    prefix = "exch" if request.modality == UsfMountModality.CONTROLLED_DATA_EXCHANGE else "mnt"
    digest_suffix = hashlib.sha256(
        f"{request.execution_id}:{request.source_path}:{request.target_path}:{request.policy_decision_id}".encode()
    ).hexdigest()[:8]
    return UsfMountDecision(
        mount_id=f"{prefix}-{digest_suffix}",
        execution_id=request.execution_id,
        modality=request.modality,
        source_path=request.source_path,
        target_path=request.target_path,
        policy_decision_id=request.policy_decision_id,
        approved=True,
        state="ACTIVE",
    )


def evaluate_temporary_lease_cleanup(
    lease: UsfTemporaryLease,
    *,
    pid_reused: bool = False,
) -> UsfLeaseCleanupDecision:
    """Aplica proteção `FS-TMP-001` (reuso de PID) e `FS-TMP-002` (lease expirado incerto)."""
    if lease.state == UsfLeaseState.QUARANTINED:
        return UsfLeaseCleanupDecision(
            temporary_object_id=lease.temporary_object_id,
            action="PRESERVED_QUARANTINED",
            preserved=True,
            resulting_state=UsfLeaseState.QUARANTINED,
            rule_id="FS-ADR-006",
            detail="Objeto em quarentena retido para auditoria/reconciliação.",
        )

    # FS-TMP-001: reuso de PID com lease ainda válido -> preservar objeto fail-closed
    if pid_reused and lease.lease_valid:
        return UsfLeaseCleanupDecision(
            temporary_object_id=lease.temporary_object_id,
            action="PRESERVED_PID_REUSE_GUARD",
            preserved=True,
            resulting_state=UsfLeaseState.ACTIVE,
            rule_id="FS-TMP-001",
            detail=(
                "PID encerrado/reutilizado enquanto lease permanece válido; limpeza bloqueada "
                "para evitar remoção indevida (FS-TMP-001)."
            ),
        )

    if lease.lease_valid and lease.state == UsfLeaseState.ACTIVE:
        return UsfLeaseCleanupDecision(
            temporary_object_id=lease.temporary_object_id,
            action="PRESERVED_LEASE_ACTIVE",
            preserved=True,
            resulting_state=UsfLeaseState.ACTIVE,
            rule_id="FS-ADR-006",
            detail="Lease ainda ativo; objeto temporário preservado.",
        )

    # FS-TMP-002: lease expirado com efeito incerto -> RECONCILIATION_REQUIRED
    if lease.effect_uncertain or lease.state == UsfLeaseState.RECONCILIATION_REQUIRED:
        return UsfLeaseCleanupDecision(
            temporary_object_id=lease.temporary_object_id,
            action="BLOCKED_RECONCILIATION_REQUIRED",
            preserved=True,
            resulting_state=UsfLeaseState.RECONCILIATION_REQUIRED,
            rule_id="FS-TMP-002",
            detail=(
                "Lease expirado com efeito incerto; limpeza automática bloqueada até "
                "reconciliação formal (FS-TMP-002)."
            ),
        )

    return UsfLeaseCleanupDecision(
        temporary_object_id=lease.temporary_object_id,
        action="CLEANED",
        preserved=False,
        resulting_state=UsfLeaseState.CLEANED,
        rule_id="FS-ADR-006",
        detail="Lease expirado sem incerteza pendente; objeto temporário limpo com segurança.",
    )


def publish_immutable_artifact(
    request: UsfArtifactPublishRequest,
    *,
    existing_digests: Mapping[str, str] | None = None,
    guard: ArtifactGuardPort | None = None,
) -> UsfArtifactPublishResult:
    """Executa publicação atômica `FS-ADR-004` conectada a `FailClosedArtifactGuard`."""
    if not request.policy_decision_id.strip():
        raise UsfP7ContractError(
            "FAIL_CLOSED: publicação atômica exige decisão de política USF-FND-003 (FS-AUTH-001).",
            code=UsfP7RejectionCode.POLICY_NOT_AUTHORIZED,
            rule_id="FS-AUTH-001",
        )

    expected_hex = _normalize_sha256_hex(
        request.expected_sha256,
        field_name="expected_sha256",
        rule_id="FS-ART-002",
    )

    # FS-ART-001: proibir sobrescrita de identidade já publicada com conteúdo diferente
    if existing_digests is not None and request.artifact_id in existing_digests:
        existing_hex = _normalize_sha256_hex(
            existing_digests[request.artifact_id],
            field_name="existing_digest",
            rule_id="FS-ART-001",
        )
        if existing_hex != expected_hex:
            raise UsfP7ContractError(
                f"FAIL_CLOSED: tentativa de sobrescrever artefato imutável {request.artifact_id!r} "
                "com conteúdo divergente (FS-ART-001).",
                code=UsfP7RejectionCode.ARTIFACT_OVERWRITE_FORBIDDEN,
                rule_id="FS-ART-001",
            )

    active_guard: ArtifactGuardPort = guard if guard is not None else FailClosedArtifactGuard()
    # Delegação direta ao FailClosedArtifactGuard (anti-pickle + formato portátil + SHA-256)
    validation = active_guard.validate_artifact_bytes(
        request.content,
        source_name=request.source_name,
        expected_format=request.expected_format,
        expected_sha256=expected_hex,
    )

    content_digest = f"sha256:{validation.sha256}"
    worm_id = f"evd-{validation.sha256[:12]}"
    worm_record = UsfWormRecord(
        record_id=worm_id,
        operation_id="fs.object.publish",
        execution_id=request.execution_id,
        idempotency_key=f"idem-pub-{request.artifact_id}-{validation.sha256[:8]}",
        state=UsfEvidenceRecordState.WORM_PROTECTED,
        storage_class=UsfStorageClass.WORM_PROTECTED,
        content_digest=content_digest,
        policy_decision_id=request.policy_decision_id,
    )
    return UsfArtifactPublishResult(
        artifact_id=request.artifact_id,
        state=UsfArtifactState.PUBLISHED,
        content_digest=content_digest,
        validation=validation,
        worm_record=worm_record,
    )


def evaluate_worm_gc_request(
    record: UsfWormRecord,
    *,
    mutate_or_delete: bool = False,
) -> bool:
    """Bloqueia fail-closed GC sobre `EFFECT_UNKNOWN_QUARANTINED` (`FS-EVD-002`) e mutação WORM (`FS-EVD-001`)."""
    if record.state == UsfEvidenceRecordState.EFFECT_UNKNOWN_QUARANTINED:
        raise UsfP7ContractError(
            f"FAIL_CLOSED: coleta de lixo (GC) proibida sobre registro em quarentena "
            f"EFFECT_UNKNOWN_QUARANTINED ({record.record_id!r}) (FS-EVD-002).",
            code=UsfP7RejectionCode.QUARANTINE_GC_FORBIDDEN,
            rule_id="FS-EVD-002",
        )
    if record.state == UsfEvidenceRecordState.RECONCILIATION_REQUIRED:
        raise UsfP7ContractError(
            f"FAIL_CLOSED: remoção/GC proibida enquanto registro {record.record_id!r} "
            "estiver em RECONCILIATION_REQUIRED (FS-STATE-001).",
            code=UsfP7RejectionCode.INVALID_STATE_PROMOTION,
            rule_id="FS-STATE-001",
        )
    if mutate_or_delete or record.storage_class == UsfStorageClass.WORM_PROTECTED:
        if record.state == UsfEvidenceRecordState.WORM_PROTECTED:
            raise UsfP7ContractError(
                f"FAIL_CLOSED: sobrescrita ou remoção de registro WORM aceito "
                f"({record.record_id!r}) é proibida (FS-EVD-001).",
                code=UsfP7RejectionCode.WORM_MUTATION_FORBIDDEN,
                rule_id="FS-EVD-001",
            )
    return True


def reconcile_quarantined_record(
    record: UsfWormRecord,
    *,
    evidence_execution_id: str,
    target_state: EffectLedgerState,
    operation_id_hex64: str,
    fence: int = 1,
    receipt_digest_hex64: str | None = None,
) -> UsfReconciliationResult:
    """Reconcilia registro em quarentena validando transição canônica no `receipt_kernel`."""
    if record.state not in (
        UsfEvidenceRecordState.EFFECT_UNKNOWN_QUARANTINED,
        UsfEvidenceRecordState.RECONCILIATION_REQUIRED,
    ):
        raise UsfP7ContractError(
            f"FAIL_CLOSED: apenas registros em quarentena ou RECONCILIATION_REQUIRED podem ser "
            f"reconciliados (estado atual: {record.state.value}).",
            code=UsfP7RejectionCode.INVALID_STATE_PROMOTION,
            rule_id="FS-STATE-001",
        )
    if evidence_execution_id != record.execution_id:
        raise UsfP7ContractError(
            f"FAIL_CLOSED: evidência de reconciliação com execution_id divergente "
            f"({evidence_execution_id!r} != {record.execution_id!r}) (XCF-002).",
            code=UsfP7RejectionCode.INVALID_STATE_PROMOTION,
            rule_id="XCF-002",
        )
    validate_effect_transition(EffectLedgerState.RECONCILIATION_REQUIRED, target_state)
    ledger_record = EffectLedgerTransitionRecord(
        fence=fence,
        from_state=EffectLedgerState.RECONCILIATION_REQUIRED,
        operation_id=operation_id_hex64,
        reason=f"usf_p7_reconcile:{record.record_id}",
        receipt_digest=receipt_digest_hex64,
        schema_version=EFFECT_LEDGER_SCHEMA_VERSION,
        to_state=target_state,
    )
    return UsfReconciliationResult(
        record_id=record.record_id,
        previous_state=record.state,
        new_state=UsfEvidenceRecordState.RECONCILED,
        ledger_transition=ledger_record,
    )


def generate_conformance_report(
    *,
    report_id: str,
    component_id: str,
    declaration_digest: str,
    policy_id: str,
    artifact_digest: str,
    profile_id: UsfConformanceProfile,
    environment_id: str,
    fs_results: Mapping[str, UsfTestVerdict],
    neg_results: Mapping[str, UsfTestVerdict],
    executor_principal: str,
    verifier_principal: str,
    independence_dimensions_satisfied: int = 0,
    request_freeze_authorization: bool = False,
) -> UsfConformanceReport:
    """Gera `ConformanceReport` Seção 4.9 com `freeze_authorized=False` e `ui_security_authority="NONE"`."""
    if request_freeze_authorization:
        raise UsfP7ContractError(
            "FAIL_CLOSED: Freeze Gate permanece NOT_AUTHORIZED; UI/adaptador não possui "
            "autoridade para autorizar congelamento normativo.",
            code=UsfP7RejectionCode.FREEZE_NOT_AUTHORIZED,
            rule_id="FREEZE_GATE",
        )

    failed: list[str] = []
    blocked: list[str] = []
    not_run: list[str] = []
    fs_pass = 0
    for spec in USF_FS_MANDATORY_TESTS:
        verdict = fs_results.get(spec.test_id, UsfTestVerdict.NOT_RUN)
        if verdict == UsfTestVerdict.PASS:
            fs_pass += 1
        elif verdict == UsfTestVerdict.FAIL:
            failed.append(spec.test_id)
        elif verdict == UsfTestVerdict.BLOCKED:
            blocked.append(spec.test_id)
        else:
            not_run.append(spec.test_id)

    neg_pass = 0
    for spec in USF_NEGATIVE_VECTORS:
        verdict = neg_results.get(spec.test_id, UsfTestVerdict.NOT_RUN)
        if verdict == UsfTestVerdict.PASS:
            neg_pass += 1
        elif verdict == UsfTestVerdict.FAIL:
            failed.append(spec.test_id)
        elif verdict == UsfTestVerdict.BLOCKED:
            blocked.append(spec.test_id)
        else:
            not_run.append(spec.test_id)

    all_fs_pass = fs_pass == len(USF_FS_MANDATORY_TESTS)
    all_neg_pass = neg_pass == len(USF_NEGATIVE_VECTORS)

    limitations: list[str] = []
    if profile_id == UsfConformanceProfile.C5_INDEPENDENT:
        if not verifier_principal.strip() or verifier_principal == executor_principal:
            raise UsfP7ContractError(
                "FAIL_CLOSED: Perfil C5 proíbe executor como verificador independente "
                "(XCF-006 / NEG-031).",
                code=UsfP7RejectionCode.CONFORMANCE_INDEPENDENCE_VIOLATED,
                rule_id="NEG-031",
            )
        if independence_dimensions_satisfied < _C5_REQUIRED_INDEPENDENCE_DIMENSIONS:
            raise UsfP7ContractError(
                "FAIL_CLOSED: Perfil C5 exige todas as 7 dimensões de independência operacional "
                f"(informadas: {independence_dimensions_satisfied}/7) (XCF-006).",
                code=UsfP7RejectionCode.CONFORMANCE_INDEPENDENCE_VIOLATED,
                rule_id="XCF-006",
            )
        conformant = all_fs_pass and all_neg_pass
    elif profile_id == UsfConformanceProfile.C4_SECURITY:
        conformant = all_fs_pass and all_neg_pass
    else:
        conformant = all_fs_pass

    if not conformant:
        limitations.append(
            "Regra Seção 4.10: qualquer teste obrigatório NOT_RUN, BLOCKED ou FAIL impede aprovação."
        )
    limitations.append("UI/adaptador sem autoridade de segurança (decisões em USF-FND-003).")

    verdict_str = "CONFORMANT" if conformant else "NOT_CONFORMANT"
    digest_payload = {
        "report_id": report_id,
        "component_id": component_id,
        "declaration_digest": declaration_digest,
        "policy_id": policy_id,
        "artifact_digest": artifact_digest,
        "profile_id": profile_id.value,
        "environment_id": environment_id,
        "fs_pass": fs_pass,
        "neg_pass": neg_pass,
        "verdict": verdict_str,
        "freeze_authorized": False,
        "ui_security_authority": USF_P7_UI_SECURITY_AUTHORITY,
    }
    report_digest = "sha256:" + hashlib.sha256(_canonical_json_bytes(digest_payload)).hexdigest()

    return UsfConformanceReport(
        report_id=report_id,
        component_id=component_id,
        declaration_digest=declaration_digest,
        policy_id=policy_id,
        artifact_digest=artifact_digest,
        profile_id=profile_id,
        environment_id=environment_id,
        filesystem_pass_count=fs_pass,
        filesystem_total=len(USF_FS_MANDATORY_TESTS),
        negative_vectors_pass_count=neg_pass,
        negative_vectors_total=len(USF_NEGATIVE_VECTORS),
        failed_tests=tuple(failed),
        blocked_tests=tuple(blocked),
        not_run_tests=tuple(not_run),
        conformant=conformant,
        verdict=verdict_str,
        executor_principal=executor_principal,
        verifier_principal=verifier_principal,
        limitations=tuple(limitations),
        report_digest=report_digest,
        freeze_authorized=False,
        freeze_gate_status=USF_P7_FREEZE_GATE_STATUS,
        ui_security_authority=USF_P7_UI_SECURITY_AUTHORITY,
        policy_authority=USF_P7_POLICY_AUTHORITY,
    )


def evaluate_xcf_freeze_readiness(
    resolved_finding_ids: Sequence[str] = (),
) -> dict[str, Any]:
    """Avalia os 9 achados `XCF-001..009` e mantém o Freeze Gate bloqueado enquanto houver BLOCKER."""
    resolved = frozenset(resolved_finding_ids)
    open_blockers = tuple(
        f.finding_id
        for f in USF_XCF_FINDINGS
        if f.severity == UsfXcfSeverity.BLOCKER and f.finding_id not in resolved
    )
    open_majors = tuple(
        f.finding_id
        for f in USF_XCF_FINDINGS
        if f.severity == UsfXcfSeverity.MAJOR and f.finding_id not in resolved
    )
    return {
        "total_findings": len(USF_XCF_FINDINGS),
        "open_blockers": open_blockers,
        "open_majors": open_majors,
        "freeze_authorized": False,
        "freeze_gate_status": USF_P7_FREEZE_GATE_STATUS,
        "ready_for_external_freeze_review": len(open_blockers) == 0,
        "ui_security_authority": USF_P7_UI_SECURITY_AUTHORITY,
        "policy_authority": USF_P7_POLICY_AUTHORITY,
    }


def validate_trust_and_delegation(grant: UsfTrustDelegationGrant) -> dict[str, Any]:
    """Valida `TRUST-001..012`, 8 principals, 4 trust domains, `XCF-001` e `XCF-008`."""
    # TRUST-001: identidade conhecida no domínio declarado
    expected_prefix = f"{grant.trust_domain.value}/"
    if not grant.principal_id.startswith(expected_prefix):
        raise UsfP7ContractError(
            f"FAIL_CLOSED: principal_id {grant.principal_id!r} incompatível com trust domain "
            f"{grant.trust_domain.value!r} (TRUST-001).",
            code=UsfP7RejectionCode.TRUST_PRINCIPAL_UNKNOWN,
            rule_id="TRUST-001",
        )

    # XCF-001: principal COMPONENT deve referenciar exatamente um component_id do catálogo
    if grant.principal_type == UsfPrincipalType.COMPONENT:
        if not grant.component_id or grant.component_id not in _LAB_IDS_SET:
            raise UsfP7ContractError(
                f"FAIL_CLOSED: principal COMPONENT sem component_id válido no catálogo USF: "
                f"{grant.component_id!r} (XCF-001 / XCT-ID-001).",
                code=UsfP7RejectionCode.TRUST_PRINCIPAL_UNKNOWN,
                rule_id="XCF-001",
            )

    # TRUST-002 / TRUST-003 / TRUST-004 / TRUST-010
    if grant.credential_expired:
        raise UsfP7ContractError(
            "FAIL_CLOSED: credencial expirada rejeitada (TRUST-002).",
            code=UsfP7RejectionCode.TRUST_CREDENTIAL_EXPIRED,
            rule_id="TRUST-002",
        )
    if not grant.root_trusted:
        raise UsfP7ContractError(
            "FAIL_CLOSED: credencial assinada por raiz desconhecida rejeitada (TRUST-003).",
            code=UsfP7RejectionCode.TRUST_ROOT_UNTRUSTED,
            rule_id="TRUST-003",
        )
    if not grant.revocation_service_available:
        raise UsfP7ContractError(
            "FAIL_CLOSED: serviço de revogação indisponível; operação privilegiada bloqueada (TRUST-010 / NEG-025).",
            code=UsfP7RejectionCode.TRUST_REVOCATION_UNAVAILABLE,
            rule_id="TRUST-010",
        )
    if grant.credential_revoked:
        raise UsfP7ContractError(
            "FAIL_CLOSED: credencial revogada rejeitada mesmo com assinatura válida (TRUST-004 / NEG-033).",
            code=UsfP7RejectionCode.TRUST_CREDENTIAL_REVOKED,
            rule_id="TRUST-004",
        )

    # TRUST-005 / TRUST-006
    if grant.exceeds_delegator_authority:
        raise UsfP7ContractError(
            "FAIL_CLOSED: delegação acima da autoridade do delegador rejeitada (TRUST-005 / NEG-009).",
            code=UsfP7RejectionCode.TRUST_DELEGATION_ESCALATION,
            rule_id="TRUST-005",
        )
    if grant.delegation_depth < 0 or grant.delegation_depth > USF_TRUST_MAX_DELEGATION_DEPTH:
        raise UsfP7ContractError(
            f"FAIL_CLOSED: subdelegação não autorizada (depth={grant.delegation_depth} > 1) (TRUST-006).",
            code=UsfP7RejectionCode.TRUST_SUBDELEGATION_FORBIDDEN,
            rule_id="TRUST-006",
        )

    # TRUST-007 / TRUST-008 / XCF-008: separação de fronteiras de autoridade
    action_lower = grant.requested_action.strip().lower()
    if action_lower in {"add_trust_root", "issue_root"}:
        if grant.principal_type != UsfPrincipalType.TRUST_ADMINISTRATOR:
            raise UsfP7ContractError(
                f"FAIL_CLOSED: principal {grant.principal_type.value} não pode alterar trust roots "
                "(TRUST-007 / TRUST-008).",
                code=UsfP7RejectionCode.TRUST_AUTHORITY_SEPARATION_VIOLATED,
                rule_id="TRUST-007",
            )
    if grant.subcomponent == UsfFnd003Subcomponent.OBSERVABILITY and action_lower in {
        "sign_policy",
        "issue_credential",
        "revoke_credential",
        "add_trust_root",
    }:
        raise UsfP7ContractError(
            "FAIL_CLOSED: subcomponente OBSERVABILITY de USF-FND-003 não pode assinar políticas "
            "nem emitir/revogar credenciais (XCF-008).",
            code=UsfP7RejectionCode.TRUST_AUTHORITY_SEPARATION_VIOLATED,
            rule_id="XCF-008",
        )
    if grant.subcomponent == UsfFnd003Subcomponent.POLICY_EVALUATION and action_lower in {
        "add_trust_root",
        "issue_root",
    }:
        raise UsfP7ContractError(
            "FAIL_CLOSED: subcomponente POLICY-EVALUATION não pode alterar trust roots (XCF-008).",
            code=UsfP7RejectionCode.TRUST_AUTHORITY_SEPARATION_VIOLATED,
            rule_id="XCF-008",
        )

    # TRUST-011 / TRUST-012 / XCF-007: conjunção híbrida obrigatória Ed25519 AND ML-DSA-65
    if (
        grant.hybrid_signature.profile != USF_P7_HYBRID_SIG_PROFILE
        or not grant.hybrid_signature.ed25519_valid
        or not grant.hybrid_signature.ml_dsa_65_valid
    ):
        raise UsfP7ContractError(
            "FAIL_CLOSED: assinatura híbrida USF-HYBRID-SIG-01 exige conjunção válida "
            "Ed25519 AND ML-DSA-65 (TRUST-011 / TRUST-012).",
            code=UsfP7RejectionCode.TRUST_HYBRID_SIGNATURE_INVALID,
            rule_id="TRUST-011",
        )

    return {
        "authorized": True,
        "principal_id": grant.principal_id,
        "principal_type": grant.principal_type.value,
        "trust_domain": grant.trust_domain.value,
        "component_id": grant.component_id,
        "signature_profile": USF_P7_HYBRID_SIG_PROFILE,
        "policy_authority": USF_P7_POLICY_AUTHORITY,
    }


def validate_rpc_envelope(
    envelope: UsfRpcEnvelope,
    *,
    now_epoch_s: int,
    seen_nonces: set[tuple[str, str]] | None = None,
    idempotency_store: dict[str, str] | None = None,
    inflight_for_principal: int = 0,
    inflight_global: int = 0,
    policy_revoked: bool = False,
    expected_correlation_id: str | None = None,
    sender_authorized: bool = True,
    target_requests_privileged_host_access: bool = False,
) -> UsfRpcValidationResult:
    """Valida envelope `USF-RPC/1` de 17 campos e critérios `RPC-001..016` em modo fail-closed."""
    # RPC-001: protocolo e message_id obrigatórios
    if envelope.protocol_version != USF_P7_RPC_PROTOCOL_VERSION or not envelope.message_id.strip():
        raise UsfP7ContractError(
            "FAIL_CLOSED: envelope USF-RPC/1 inválido ou sem message_id (RPC-001).",
            code=UsfP7RejectionCode.RPC_INVALID_MESSAGE,
            rule_id="RPC-001",
        )
    if not envelope.sender_principal.strip() or not envelope.nonce.strip():
        raise UsfP7ContractError(
            "FAIL_CLOSED: sender_principal e nonce são obrigatórios no envelope USF-RPC/1.",
            code=UsfP7RejectionCode.RPC_INVALID_MESSAGE,
            rule_id="RPC-001",
        )

    # RPC-009: operação conhecida (Control Plane ou Data Plane)
    if envelope.operation_id not in _ALL_RPC_OPERATIONS:
        raise UsfP7ContractError(
            f"FAIL_CLOSED: operação RPC desconhecida rejeitada (RPC-009): {envelope.operation_id!r}",
            code=UsfP7RejectionCode.RPC_UNKNOWN_OPERATION,
            rule_id="RPC-009",
        )

    # RPC-008 / RPC-013 / RPC-014
    if not sender_authorized or target_requests_privileged_host_access:
        rule = "RPC-013" if target_requests_privileged_host_access else "RPC-008"
        raise UsfP7ContractError(
            f"FAIL_CLOSED: principal sem autorização ou acesso privilegiado negado ({rule}).",
            code=UsfP7RejectionCode.RPC_AUTHORIZATION_DENIED,
            rule_id=rule,
        )
    if policy_revoked:
        raise UsfP7ContractError(
            "FAIL_CLOSED: serviço tentou executar com política revogada (RPC-014).",
            code=UsfP7RejectionCode.RPC_POLICY_REVOKED,
            rule_id="RPC-014",
        )

    # RPC-016: correlation_id
    if expected_correlation_id is not None and envelope.correlation_id != expected_correlation_id:
        raise UsfP7ContractError(
            f"FAIL_CLOSED: correlation_id divergente ({envelope.correlation_id!r} != "
            f"{expected_correlation_id!r}) (RPC-016).",
            code=UsfP7RejectionCode.RPC_CORRELATION_MISMATCH,
            rule_id="RPC-016",
        )

    # RPC-010: limites de mensagens em voo
    if (
        inflight_for_principal >= USF_RPC_MAX_INFLIGHT_PER_PRINCIPAL
        or inflight_global >= USF_RPC_MAX_INFLIGHT_GLOBAL
    ):
        raise UsfP7ContractError(
            "FAIL_CLOSED: excesso de mensagens em voo (>16 por principal ou >256 global) (RPC-010).",
            code=UsfP7RejectionCode.RPC_RESOURCE_LIMIT,
            rule_id="RPC-010",
        )

    # RPC-004 / RPC-005: expiração e tolerância de relógio ±5s
    if envelope.expires_at_epoch_s <= now_epoch_s:
        raise UsfP7ContractError(
            "FAIL_CLOSED: mensagem USF-RPC/1 expirada rejeitada (RPC-004).",
            code=UsfP7RejectionCode.RPC_MESSAGE_EXPIRED,
            rule_id="RPC-004",
        )
    if abs(envelope.issued_at_epoch_s - now_epoch_s) > USF_RPC_TIMESTAMP_TOLERANCE_SECONDS:
        raise UsfP7ContractError(
            "FAIL_CLOSED: timestamp issued_at fora da janela de tolerância ±5s (RPC-005).",
            code=UsfP7RejectionCode.RPC_TIMESTAMP_OUT_OF_WINDOW,
            rule_id="RPC-005",
        )

    # RPC-002 / RPC-003 / XCF-003: tamanho de payload (<= 768 KiB) e envelope (<= 1 MiB)
    payload_bytes_raw = _canonical_json_bytes(dict(envelope.payload))
    payload_size = len(payload_bytes_raw)
    if payload_size > USF_RPC_MAX_PAYLOAD_BYTES:
        raise UsfP7ContractError(
            f"FAIL_CLOSED: payload de {payload_size} B excede 768 KiB (RPC-003 / XCF-003). "
            "Utilize rpc.artifact.transfer.begin/chunk/commit.",
            code=UsfP7RejectionCode.RPC_RESOURCE_LIMIT,
            rule_id="RPC-003",
        )

    envelope_dict = {
        "protocol_version": envelope.protocol_version,
        "message_type": envelope.message_type.value,
        "message_id": envelope.message_id,
        "correlation_id": envelope.correlation_id,
        "idempotency_key": envelope.idempotency_key,
        "sender_principal": envelope.sender_principal,
        "recipient_service": envelope.recipient_service,
        "operation_id": envelope.operation_id,
        "component_id": envelope.component_id,
        "execution_id": envelope.execution_id,
        "policy_id": envelope.policy_id,
        "issued_at_epoch_s": envelope.issued_at_epoch_s,
        "expires_at_epoch_s": envelope.expires_at_epoch_s,
        "nonce": envelope.nonce,
        "payload_digest": envelope.payload_digest,
        "payload": dict(envelope.payload),
        "authentication_context": dict(envelope.authentication_context),
    }
    envelope_size = len(_canonical_json_bytes(envelope_dict))
    if envelope_size > USF_RPC_MAX_ENVELOPE_BYTES:
        raise UsfP7ContractError(
            f"FAIL_CLOSED: envelope de {envelope_size} B excede 1 MiB (RPC-002).",
            code=UsfP7RejectionCode.RPC_RESOURCE_LIMIT,
            rule_id="RPC-002",
        )

    # NEG-012: integridade do payload_digest
    expected_digest = _normalize_sha256_hex(
        envelope.payload_digest,
        field_name="payload_digest",
        rule_id="NEG-012",
    )
    actual_digest = hashlib.sha256(payload_bytes_raw).hexdigest()
    if actual_digest != expected_digest:
        raise UsfP7ContractError(
            "FAIL_CLOSED: payload alterado com payload_digest divergente (NEG-012).",
            code=UsfP7RejectionCode.ARTIFACT_DIGEST_MISMATCH,
            rule_id="NEG-012",
        )

    # RPC-006 / NEG-011: anti-replay de nonce
    nonce_key = (envelope.sender_principal, envelope.nonce)
    if seen_nonces is not None:
        if nonce_key in seen_nonces:
            raise UsfP7ContractError(
                "FAIL_CLOSED: nonce reutilizado para o mesmo sender_principal (RPC-006 / NEG-011).",
                code=UsfP7RejectionCode.RPC_REPLAY_DETECTED,
                rule_id="RPC-006",
            )
        seen_nonces.add(nonce_key)

    # RPC-007: conflito de idempotency_key com payload divergente
    if idempotency_store is not None and envelope.idempotency_key:
        previous_digest = idempotency_store.get(envelope.idempotency_key)
        if previous_digest is not None and previous_digest != actual_digest:
            raise UsfP7ContractError(
                "FAIL_CLOSED: idempotency_key reutilizada com payload_digest divergente (RPC-007).",
                code=UsfP7RejectionCode.RPC_IDEMPOTENCY_CONFLICT,
                rule_id="RPC-007",
            )
        idempotency_store[envelope.idempotency_key] = actual_digest

    return UsfRpcValidationResult(
        accepted=True,
        message_id=envelope.message_id,
        operation_id=envelope.operation_id,
        envelope_bytes=envelope_size,
        payload_bytes=payload_size,
        next_stage=UsfRpcIdempotencyStage.INTENT_DURABLE,
    )


def summarize_usf_p7_studio_views() -> tuple[UsfP7ViewSummary, ...]:
    """Retorna o catálogo completo das 9 telas/modais do USF P7 Studio para clientes e orquestradores."""
    return USF_P7_STUDIO_VIEWS


_ISO8601_UTC_RE = re.compile(
    r"^(?P<year>\d{4})-(?P<month>\d{2})-(?P<day>\d{2})[Tt]"
    r"(?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2})"
    r"(?:\.(?P<frac>\d{1,9}))?"
    r"(?P<tz>[Zz]|[+-]\d{2}:\d{2})$"
)
_SHA256_PREFIXED_RE = re.compile(r"\Asha256:[0-9a-f]{64}\Z", re.ASCII)


def _parse_iso8601_utc_ns(raw: str) -> int:
    """Converte timestamp RFC 3339 / ISO-8601 com fuso explícito para nanossegundos UTC."""
    if not isinstance(raw, str):
        raise ValueError("timestamp deve ser string RFC 3339 / ISO-8601")
    match = _ISO8601_UTC_RE.match(raw.strip())
    if match is None:
        raise ValueError(f"timestamp RFC 3339 / ISO-8601 inválido: {raw!r}")
    frac = match.group("frac") or ""
    nanos = int(frac.ljust(9, "0"))
    tz_raw = match.group("tz")
    iso_base = (
        f"{match.group('year')}-{match.group('month')}-{match.group('day')}"
        f"T{match.group('hour')}:{match.group('minute')}:{match.group('second')}"
        f"{'+00:00' if tz_raw in ('Z', 'z') else tz_raw}"
    )
    dt = datetime.fromisoformat(iso_base)
    if dt.tzinfo is None:
        raise ValueError(f"timestamp sem fuso horário explícito: {raw!r}")
    epoch_secs = int(dt.astimezone(UTC).timestamp())
    return epoch_secs * 1_000_000_000 + nanos


def _current_utc_iso8601() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _is_valid_sha256_prefixed_digest(value: Any) -> bool:
    if not isinstance(value, str) or _SHA256_PREFIXED_RE.fullmatch(value) is None:
        return False
    return not _is_trivial_placeholder_sha256_hex(value[len("sha256:") :])


def _validate_normative_gates_mapping(
    raw_gates: Any,
) -> tuple[NormativeGatesSnapshot | None, str | None]:
    if not isinstance(raw_gates, Mapping):
        return None, "bloco normative_gates deve ser um objeto JSON."
    keys = frozenset(raw_gates.keys())
    unknown = sorted(keys - USF_AC_MATRIX_NORMATIVE_GATES_ALLOWED_KEYS)
    missing = sorted(USF_AC_MATRIX_NORMATIVE_GATES_ALLOWED_KEYS - keys)
    if unknown or missing:
        return (
            None,
            f"schema fechado de normative_gates violado (unknown={unknown}, missing={missing}).",
        )
    freeze_gate = raw_gates["freeze_gate"]
    authority_notice = raw_gates["authority_notice"]
    policy_ref = raw_gates["policy_authority_ref"]
    rc4_status = raw_gates["original_rc4_source_127ed848"]
    if not all(
        isinstance(field, str) for field in (freeze_gate, authority_notice, policy_ref, rc4_status)
    ):
        return None, "campos de normative_gates devem ser strings."
    if freeze_gate != USF_AC_MATRIX_TELEMETRY_FREEZE_GATE:
        return (
            None,
            f"portão normativo freeze_gate adulterado: esperado {USF_AC_MATRIX_TELEMETRY_FREEZE_GATE!r}, "
            f"recebido {freeze_gate!r}.",
        )
    if (
        USF_P7_UI_SECURITY_AUTHORITY_LABEL not in authority_notice
        or USF_AC_MATRIX_TELEMETRY_POLICY_AUTHORITY_REF not in authority_notice
    ):
        return (
            None,
            "aviso normativo authority_notice deve preservar 'Sem autoridade de segurança' e 'USF-FND-003'.",
        )
    if policy_ref != USF_AC_MATRIX_TELEMETRY_POLICY_AUTHORITY_REF:
        return (
            None,
            f"portão normativo policy_authority_ref adulterado: esperado "
            f"{USF_AC_MATRIX_TELEMETRY_POLICY_AUTHORITY_REF!r}, recebido {policy_ref!r}.",
        )
    if rc4_status != USF_AC_MATRIX_TELEMETRY_RC4_STATUS:
        return (
            None,
            f"portão normativo original_rc4_source_127ed848 adulterado: esperado "
            f"{USF_AC_MATRIX_TELEMETRY_RC4_STATUS!r}, recebido {rc4_status!r}.",
        )
    return (
        NormativeGatesSnapshot(
            freeze_gate=freeze_gate,
            authority_notice=authority_notice,
            policy_authority_ref=policy_ref,
            original_rc4_source_127ed848=rc4_status,
        ),
        None,
    )


def compute_usf_ac_matrix_telemetry_jcs_sha256(
    payload: Mapping[str, Any] | UsfAcMatrixTelemetryV1,
) -> str:
    """Calcula o digest `sha256:<64 hex>` sobre RFC 8785 JCS do contrato `UsfAcMatrixTelemetryV1` sem `jcs_sha256`."""
    mapping: Mapping[str, Any] = (
        payload.to_dict() if isinstance(payload, UsfAcMatrixTelemetryV1) else payload
    )
    if not isinstance(mapping, Mapping):
        raise UsfP7ContractError(
            "FAIL_CLOSED: payload de telemetria AC-01..AC-16 deve ser um objeto JSON (Mapping).",
            code=UsfP7RejectionCode.TELEMETRY_INVALID,
            rule_id="USF-AC-MATRIX-TELEMETRY-V1",
        )
    body = {k: v for k, v in mapping.items() if k != "jcs_sha256"}
    try:
        canonical_bytes = canonical_json_dumps(body).encode("utf-8")
    except LangGraphContractError as exc:
        raise UsfP7ContractError(
            f"FAIL_CLOSED: falha ao canonicalizar telemetria AC-01..AC-16 em RFC 8785 JCS: {exc}",
            code=UsfP7RejectionCode.TELEMETRY_INVALID,
            rule_id="USF-AC-MATRIX-TELEMETRY-JCS",
        ) from exc
    return f"sha256:{hashlib.sha256(canonical_bytes).hexdigest()}"


def evaluate_usf_ac_matrix_telemetry(
    source: Mapping[str, Any] | UsfAcMatrixTelemetryV1 | str | bytes | Path | None,
    *,
    now_utc: str | None = None,
) -> UsfAcMatrixTelemetryEvaluation:
    """Avalia telemetria viva `UsfAcMatrixTelemetryV1` (`AC-01..AC-16` / `LAB-01..LAB-25`) em modo fail-closed.

    Retorna sempre `UsfAcMatrixTelemetryEvaluation` com `TelemetryFreshnessStatus` explícito e
    motivo em `pt-BR`. Nunca inventa status `VERIFIED`/`PASS` nem retorna `snapshot` fora de `VERIFIED`.
    """
    if source is None:
        return UsfAcMatrixTelemetryEvaluation.fail_closed(
            TelemetryFreshnessStatus.FAIL_CLOSED_MISSING,
            evaluated_at_utc=now_utc,
            age_seconds=None,
            reason_pt_br="Snapshot de telemetria viva AC-01..AC-16 ausente (bloqueio fail-closed).",
        )

    effective_now = now_utc if now_utc is not None else _current_utc_iso8601()
    try:
        now_ns = _parse_iso8601_utc_ns(effective_now)
    except ValueError:
        return UsfAcMatrixTelemetryEvaluation.fail_closed(
            TelemetryFreshnessStatus.FAIL_CLOSED_INVALID,
            evaluated_at_utc=effective_now,
            age_seconds=None,
            reason_pt_br=f"Timestamp de avaliação now_utc inválido ({effective_now!r}).",
        )

    parsed: Any
    if isinstance(source, UsfAcMatrixTelemetryV1):
        parsed = source.to_dict()
    elif isinstance(source, Path):
        try:
            raw_bytes = source.read_bytes()
        except FileNotFoundError:
            return UsfAcMatrixTelemetryEvaluation.fail_closed(
                TelemetryFreshnessStatus.FAIL_CLOSED_MISSING,
                evaluated_at_utc=effective_now,
                age_seconds=None,
                reason_pt_br=(
                    f"Arquivo de telemetria viva AC-01..AC-16 não encontrado em '{source}' "
                    "(bloqueio fail-closed)."
                ),
            )
        except OSError as exc:
            return UsfAcMatrixTelemetryEvaluation.fail_closed(
                TelemetryFreshnessStatus.FAIL_CLOSED_INVALID,
                evaluated_at_utc=effective_now,
                age_seconds=None,
                reason_pt_br=(
                    f"Falha de leitura do arquivo de telemetria '{source}' (bloqueio fail-closed): {exc}"
                ),
            )
        if not raw_bytes.strip():
            return UsfAcMatrixTelemetryEvaluation.fail_closed(
                TelemetryFreshnessStatus.FAIL_CLOSED_MISSING,
                evaluated_at_utc=effective_now,
                age_seconds=None,
                reason_pt_br="Arquivo de telemetria viva AC-01..AC-16 vazio (bloqueio fail-closed).",
            )
        try:
            parsed = strict_json_loads(raw_bytes)
        except LangGraphContractError as exc:
            return UsfAcMatrixTelemetryEvaluation.fail_closed(
                TelemetryFreshnessStatus.FAIL_CLOSED_INVALID,
                evaluated_at_utc=effective_now,
                age_seconds=None,
                reason_pt_br=f"Falha ao validar JSON fechado de telemetria AC-01..AC-16: {exc}",
            )
    elif isinstance(source, (str, bytes, bytearray)):
        if (isinstance(source, str) and not source.strip()) or (
            isinstance(source, (bytes, bytearray)) and not bytes(source).strip()
        ):
            return UsfAcMatrixTelemetryEvaluation.fail_closed(
                TelemetryFreshnessStatus.FAIL_CLOSED_MISSING,
                evaluated_at_utc=effective_now,
                age_seconds=None,
                reason_pt_br="Payload JSON de telemetria viva AC-01..AC-16 vazio (bloqueio fail-closed).",
            )
        try:
            parsed = strict_json_loads(source)
        except LangGraphContractError as exc:
            return UsfAcMatrixTelemetryEvaluation.fail_closed(
                TelemetryFreshnessStatus.FAIL_CLOSED_INVALID,
                evaluated_at_utc=effective_now,
                age_seconds=None,
                reason_pt_br=f"Falha ao validar JSON fechado de telemetria AC-01..AC-16: {exc}",
            )
    elif isinstance(source, Mapping):
        parsed = source
    else:
        return UsfAcMatrixTelemetryEvaluation.fail_closed(
            TelemetryFreshnessStatus.FAIL_CLOSED_INVALID,
            evaluated_at_utc=effective_now,
            age_seconds=None,
            reason_pt_br=(
                f"Tipo de fonte de telemetria AC-01..AC-16 não suportado: {type(source).__name__}."
            ),
        )

    if not isinstance(parsed, Mapping):
        return UsfAcMatrixTelemetryEvaluation.fail_closed(
            TelemetryFreshnessStatus.FAIL_CLOSED_INVALID,
            evaluated_at_utc=effective_now,
            age_seconds=None,
            reason_pt_br="Payload de telemetria AC-01..AC-16 deve ser um objeto JSON.",
        )

    root_keys = frozenset(parsed.keys())
    unknown_root = sorted(root_keys - USF_AC_MATRIX_TELEMETRY_ALLOWED_KEYS)
    missing_root = sorted(USF_AC_MATRIX_TELEMETRY_ALLOWED_KEYS - root_keys)
    if unknown_root or missing_root:
        return UsfAcMatrixTelemetryEvaluation.fail_closed(
            TelemetryFreshnessStatus.FAIL_CLOSED_INVALID,
            evaluated_at_utc=effective_now,
            age_seconds=None,
            reason_pt_br=(
                "Schema fechado UsfAcMatrixTelemetryV1 violado "
                f"(unknown={unknown_root}, missing={missing_root})."
            ),
        )

    schema_version = parsed["schema_version"]
    if schema_version != USF_AC_MATRIX_TELEMETRY_SCHEMA_VERSION:
        return UsfAcMatrixTelemetryEvaluation.fail_closed(
            TelemetryFreshnessStatus.FAIL_CLOSED_INVALID,
            evaluated_at_utc=effective_now,
            age_seconds=None,
            reason_pt_br=(
                f"schema_version inválido: esperado {USF_AC_MATRIX_TELEMETRY_SCHEMA_VERSION!r}, "
                f"recebido {schema_version!r}."
            ),
        )

    measured_at_utc = parsed["measured_at_utc"]
    if not isinstance(measured_at_utc, str):
        return UsfAcMatrixTelemetryEvaluation.fail_closed(
            TelemetryFreshnessStatus.FAIL_CLOSED_INVALID,
            evaluated_at_utc=effective_now,
            age_seconds=None,
            reason_pt_br="Campo measured_at_utc deve ser string ISO-8601 UTC.",
        )
    try:
        measured_ns = _parse_iso8601_utc_ns(measured_at_utc)
    except ValueError:
        return UsfAcMatrixTelemetryEvaluation.fail_closed(
            TelemetryFreshnessStatus.FAIL_CLOSED_INVALID,
            evaluated_at_utc=effective_now,
            age_seconds=None,
            reason_pt_br=f"Timestamp measured_at_utc inválido no snapshot ({measured_at_utc!r}).",
        )

    max_age_seconds = parsed["max_age_seconds"]
    if (
        isinstance(max_age_seconds, bool)
        or not isinstance(max_age_seconds, int)
        or max_age_seconds <= 0
        or max_age_seconds > USF_AC_MATRIX_MAX_AGE_SECONDS_LIMIT
    ):
        return UsfAcMatrixTelemetryEvaluation.fail_closed(
            TelemetryFreshnessStatus.FAIL_CLOSED_INVALID,
            evaluated_at_utc=effective_now,
            age_seconds=None,
            reason_pt_br=(
                f"max_age_seconds deve estar em 1..={USF_AC_MATRIX_MAX_AGE_SECONDS_LIMIT}, "
                f"recebido {max_age_seconds!r}."
            ),
        )

    raw_status = parsed["status"]
    try:
        declared_status = TelemetryFreshnessStatus(raw_status)
    except ValueError:
        return UsfAcMatrixTelemetryEvaluation.fail_closed(
            TelemetryFreshnessStatus.FAIL_CLOSED_INVALID,
            evaluated_at_utc=effective_now,
            age_seconds=None,
            reason_pt_br=f"Status de telemetria inválido: {raw_status!r}.",
        )

    normative_gates, gates_err = _validate_normative_gates_mapping(parsed["normative_gates"])
    if normative_gates is None:
        return UsfAcMatrixTelemetryEvaluation.fail_closed(
            TelemetryFreshnessStatus.FAIL_CLOSED_INVALID,
            evaluated_at_utc=effective_now,
            age_seconds=None,
            reason_pt_br=f"Portões normativos inválidos na telemetria AC-01..AC-16: {gates_err}",
        )

    raw_ac_gates = parsed["ac_gates"]
    if (
        not isinstance(raw_ac_gates, list)
        or len(raw_ac_gates) != USF_AC_MATRIX_CANONICAL_AC_GATE_COUNT
    ):
        return UsfAcMatrixTelemetryEvaluation.fail_closed(
            TelemetryFreshnessStatus.FAIL_CLOSED_INVALID,
            evaluated_at_utc=effective_now,
            age_seconds=None,
            reason_pt_br=(
                f"ac_gates exige exatamente {USF_AC_MATRIX_CANONICAL_AC_GATE_COUNT} entradas (AC-01..AC-16)."
            ),
        )

    ac_entries: list[AcGateTelemetryEntry] = []
    for idx, (raw_gate, expected_spec) in enumerate(
        zip(raw_ac_gates, USF_AC_MATRIX_CANONICAL_GATES, strict=True)
    ):
        exp_id, exp_criterion, exp_evidence, exp_symbol = expected_spec
        if not isinstance(raw_gate, Mapping):
            return UsfAcMatrixTelemetryEvaluation.fail_closed(
                TelemetryFreshnessStatus.FAIL_CLOSED_INVALID,
                evaluated_at_utc=effective_now,
                age_seconds=None,
                reason_pt_br=f"ac_gates[{idx}] deve ser um objeto JSON.",
            )
        g_keys = frozenset(raw_gate.keys())
        g_unknown = sorted(g_keys - USF_AC_MATRIX_AC_GATE_ALLOWED_KEYS)
        g_missing = sorted(USF_AC_MATRIX_AC_GATE_ALLOWED_KEYS - g_keys)
        if g_unknown or g_missing:
            return UsfAcMatrixTelemetryEvaluation.fail_closed(
                TelemetryFreshnessStatus.FAIL_CLOSED_INVALID,
                evaluated_at_utc=effective_now,
                age_seconds=None,
                reason_pt_br=(
                    f"Schema fechado violado em ac_gates[{idx}] "
                    f"(unknown={g_unknown}, missing={g_missing})."
                ),
            )
        if raw_gate["ac_id"] != exp_id:
            return UsfAcMatrixTelemetryEvaluation.fail_closed(
                TelemetryFreshnessStatus.FAIL_CLOSED_INVALID,
                evaluated_at_utc=effective_now,
                age_seconds=None,
                reason_pt_br=f"ac_gates[{idx}].ac_id esperado {exp_id!r}, recebido {raw_gate['ac_id']!r}.",
            )
        if raw_gate["criterion"] != exp_criterion:
            return UsfAcMatrixTelemetryEvaluation.fail_closed(
                TelemetryFreshnessStatus.FAIL_CLOSED_INVALID,
                evaluated_at_utc=effective_now,
                age_seconds=None,
                reason_pt_br=f"ac_gates[{idx}].criterion divergente para {exp_id!r}.",
            )
        if raw_gate["expected_evidence"] != exp_evidence:
            return UsfAcMatrixTelemetryEvaluation.fail_closed(
                TelemetryFreshnessStatus.FAIL_CLOSED_INVALID,
                evaluated_at_utc=effective_now,
                age_seconds=None,
                reason_pt_br=f"ac_gates[{idx}].expected_evidence divergente para {exp_id!r}.",
            )
        if raw_gate["test_symbol"] != exp_symbol:
            return UsfAcMatrixTelemetryEvaluation.fail_closed(
                TelemetryFreshnessStatus.FAIL_CLOSED_INVALID,
                evaluated_at_utc=effective_now,
                age_seconds=None,
                reason_pt_br=f"ac_gates[{idx}].test_symbol divergente para {exp_id!r}.",
            )
        try:
            verdict = UsfAcEvidenceVerdict(raw_gate["verdict"])
        except ValueError:
            return UsfAcMatrixTelemetryEvaluation.fail_closed(
                TelemetryFreshnessStatus.FAIL_CLOSED_INVALID,
                evaluated_at_utc=effective_now,
                age_seconds=None,
                reason_pt_br=f"Veredito inválido em ac_gates[{idx}] ({exp_id}): {raw_gate['verdict']!r}.",
            )
        if not _is_valid_sha256_prefixed_digest(raw_gate["evidence_digest"]):
            return UsfAcMatrixTelemetryEvaluation.fail_closed(
                TelemetryFreshnessStatus.FAIL_CLOSED_INVALID,
                evaluated_at_utc=effective_now,
                age_seconds=None,
                reason_pt_br=f"evidence_digest inválido em ac_gates[{idx}] ({exp_id}).",
            )
        summary = raw_gate["summary_pt_br"]
        if not isinstance(summary, str) or not summary.strip():
            return UsfAcMatrixTelemetryEvaluation.fail_closed(
                TelemetryFreshnessStatus.FAIL_CLOSED_INVALID,
                evaluated_at_utc=effective_now,
                age_seconds=None,
                reason_pt_br=f"summary_pt_br vazio ou inválido em ac_gates[{idx}] ({exp_id}).",
            )
        ac_entries.append(
            AcGateTelemetryEntry(
                ac_id=exp_id,
                criterion=exp_criterion,
                expected_evidence=exp_evidence,
                test_symbol=exp_symbol,
                verdict=verdict,
                evidence_digest=str(raw_gate["evidence_digest"]),
                summary_pt_br=summary,
            )
        )

    raw_labs = parsed["labs"]
    if not isinstance(raw_labs, list) or len(raw_labs) != USF_AC_MATRIX_CANONICAL_LAB_COUNT:
        return UsfAcMatrixTelemetryEvaluation.fail_closed(
            TelemetryFreshnessStatus.FAIL_CLOSED_INVALID,
            evaluated_at_utc=effective_now,
            age_seconds=None,
            reason_pt_br=(
                f"labs exige exatamente {USF_AC_MATRIX_CANONICAL_LAB_COUNT} entradas (LAB-01..LAB-25)."
            ),
        )

    lab_entries: list[LabTelemetryEntry] = []
    for idx, (raw_lab, expected_lab) in enumerate(
        zip(raw_labs, USF_AC_MATRIX_CANONICAL_LABS, strict=True)
    ):
        exp_lab_id, exp_domain = expected_lab
        if not isinstance(raw_lab, Mapping):
            return UsfAcMatrixTelemetryEvaluation.fail_closed(
                TelemetryFreshnessStatus.FAIL_CLOSED_INVALID,
                evaluated_at_utc=effective_now,
                age_seconds=None,
                reason_pt_br=f"labs[{idx}] deve ser um objeto JSON.",
            )
        l_keys = frozenset(raw_lab.keys())
        l_unknown = sorted(l_keys - USF_AC_MATRIX_LAB_ALLOWED_KEYS)
        l_missing = sorted(USF_AC_MATRIX_LAB_ALLOWED_KEYS - l_keys)
        if l_unknown or l_missing:
            return UsfAcMatrixTelemetryEvaluation.fail_closed(
                TelemetryFreshnessStatus.FAIL_CLOSED_INVALID,
                evaluated_at_utc=effective_now,
                age_seconds=None,
                reason_pt_br=(
                    f"Schema fechado violado em labs[{idx}] (unknown={l_unknown}, missing={l_missing})."
                ),
            )
        if raw_lab["lab_id"] != exp_lab_id:
            return UsfAcMatrixTelemetryEvaluation.fail_closed(
                TelemetryFreshnessStatus.FAIL_CLOSED_INVALID,
                evaluated_at_utc=effective_now,
                age_seconds=None,
                reason_pt_br=f"labs[{idx}].lab_id esperado {exp_lab_id!r}, recebido {raw_lab['lab_id']!r}.",
            )
        if raw_lab["domain"] != exp_domain:
            return UsfAcMatrixTelemetryEvaluation.fail_closed(
                TelemetryFreshnessStatus.FAIL_CLOSED_INVALID,
                evaluated_at_utc=effective_now,
                age_seconds=None,
                reason_pt_br=(
                    f"labs[{idx}].domain divergente para {exp_lab_id!r}: "
                    f"esperado {exp_domain!r}, recebido {raw_lab['domain']!r}."
                ),
            )
        implemented = raw_lab["implemented"]
        if not isinstance(implemented, bool):
            return UsfAcMatrixTelemetryEvaluation.fail_closed(
                TelemetryFreshnessStatus.FAIL_CLOSED_INVALID,
                evaluated_at_utc=effective_now,
                age_seconds=None,
                reason_pt_br=f"labs[{idx}].implemented deve ser booleano para {exp_lab_id!r}.",
            )
        try:
            claim = UsfAcEpistemicClaim(raw_lab["epistemic_claim"])
        except ValueError:
            return UsfAcMatrixTelemetryEvaluation.fail_closed(
                TelemetryFreshnessStatus.FAIL_CLOSED_INVALID,
                evaluated_at_utc=effective_now,
                age_seconds=None,
                reason_pt_br=(
                    f"epistemic_claim inválido em labs[{idx}] ({exp_lab_id}): {raw_lab['epistemic_claim']!r}."
                ),
            )
        try:
            lab_verdict = UsfAcEvidenceVerdict(raw_lab["verdict"])
        except ValueError:
            return UsfAcMatrixTelemetryEvaluation.fail_closed(
                TelemetryFreshnessStatus.FAIL_CLOSED_INVALID,
                evaluated_at_utc=effective_now,
                age_seconds=None,
                reason_pt_br=(
                    f"verdict inválido em labs[{idx}] ({exp_lab_id}): {raw_lab['verdict']!r}."
                ),
            )
        if not _is_valid_sha256_prefixed_digest(raw_lab["probe_digest"]):
            return UsfAcMatrixTelemetryEvaluation.fail_closed(
                TelemetryFreshnessStatus.FAIL_CLOSED_INVALID,
                evaluated_at_utc=effective_now,
                age_seconds=None,
                reason_pt_br=f"probe_digest inválido em labs[{idx}] ({exp_lab_id}).",
            )
        lab_summary = raw_lab["summary_pt_br"]
        if not isinstance(lab_summary, str) or not lab_summary.strip():
            return UsfAcMatrixTelemetryEvaluation.fail_closed(
                TelemetryFreshnessStatus.FAIL_CLOSED_INVALID,
                evaluated_at_utc=effective_now,
                age_seconds=None,
                reason_pt_br=f"summary_pt_br vazio ou inválido em labs[{idx}] ({exp_lab_id}).",
            )
        # Disciplina epistêmica (USF-I02): !implemented jamais pode declarar VERIFIED ou PASS.
        if not implemented and (
            claim is UsfAcEpistemicClaim.VERIFIED or lab_verdict is UsfAcEvidenceVerdict.PASS
        ):
            return UsfAcMatrixTelemetryEvaluation.fail_closed(
                TelemetryFreshnessStatus.FAIL_CLOSED_INVALID,
                evaluated_at_utc=effective_now,
                age_seconds=None,
                reason_pt_br=(
                    f"Violação epistêmica USF-I02: laboratório não implementado {exp_lab_id!r} "
                    f"declarou {claim.value}/{lab_verdict.value}."
                ),
            )
        if claim is UsfAcEpistemicClaim.VERIFIED and lab_verdict is not UsfAcEvidenceVerdict.PASS:
            return UsfAcMatrixTelemetryEvaluation.fail_closed(
                TelemetryFreshnessStatus.FAIL_CLOSED_INVALID,
                evaluated_at_utc=effective_now,
                age_seconds=None,
                reason_pt_br=(
                    f"Violação epistêmica USF-I02: laboratório {exp_lab_id!r} declarou VERIFIED "
                    f"com veredito {lab_verdict.value} (exigido PASS)."
                ),
            )
        lab_entries.append(
            LabTelemetryEntry(
                lab_id=exp_lab_id,
                domain=exp_domain,
                implemented=implemented,
                epistemic_claim=claim,
                verdict=lab_verdict,
                probe_digest=str(raw_lab["probe_digest"]),
                summary_pt_br=lab_summary,
            )
        )

    all_ac_pass = all(entry.verdict is UsfAcEvidenceVerdict.PASS for entry in ac_entries)
    if declared_status is TelemetryFreshnessStatus.VERIFIED and not all_ac_pass:
        return UsfAcMatrixTelemetryEvaluation.fail_closed(
            TelemetryFreshnessStatus.FAIL_CLOSED_INVALID,
            evaluated_at_utc=effective_now,
            age_seconds=None,
            reason_pt_br=(
                "Snapshot declarou VERIFIED enquanto há critério AC-01..AC-16 fora de PASS."
            ),
        )
    if declared_status is not TelemetryFreshnessStatus.VERIFIED:
        return UsfAcMatrixTelemetryEvaluation.fail_closed(
            TelemetryFreshnessStatus.FAIL_CLOSED_INVALID,
            evaluated_at_utc=effective_now,
            age_seconds=None,
            reason_pt_br=(
                f"Snapshot de telemetria AC-01..AC-16 não está em estado VERIFIED "
                f"(recebido {declared_status.value})."
            ),
        )

    reported_digest = parsed["jcs_sha256"]
    if not _is_valid_sha256_prefixed_digest(reported_digest):
        return UsfAcMatrixTelemetryEvaluation.fail_closed(
            TelemetryFreshnessStatus.FAIL_CLOSED_INVALID,
            evaluated_at_utc=effective_now,
            age_seconds=None,
            reason_pt_br=f"jcs_sha256 em formato inválido: {reported_digest!r}.",
        )
    try:
        expected_digest = compute_usf_ac_matrix_telemetry_jcs_sha256(parsed)
    except UsfP7ContractError as exc:
        return UsfAcMatrixTelemetryEvaluation.fail_closed(
            TelemetryFreshnessStatus.FAIL_CLOSED_INVALID,
            evaluated_at_utc=effective_now,
            age_seconds=None,
            reason_pt_br=str(exc),
        )
    if not hmac.compare_digest(expected_digest, reported_digest):
        return UsfAcMatrixTelemetryEvaluation.fail_closed(
            TelemetryFreshnessStatus.FAIL_CLOSED_INVALID,
            evaluated_at_utc=effective_now,
            age_seconds=None,
            reason_pt_br=(
                f"Digest RFC 8785 JCS divergente na telemetria AC-01..AC-16 "
                f"(esperado={expected_digest}, recebido={reported_digest})."
            ),
        )

    if now_ns < measured_ns:
        return UsfAcMatrixTelemetryEvaluation.fail_closed(
            TelemetryFreshnessStatus.FAIL_CLOSED_INVALID,
            evaluated_at_utc=effective_now,
            age_seconds=None,
            reason_pt_br=(
                f"Timestamp measured_at_utc ({measured_at_utc!r}) está no futuro em relação a "
                f"now_utc ({effective_now!r})."
            ),
        )

    elapsed_ns = now_ns - measured_ns
    age_seconds = elapsed_ns // 1_000_000_000
    max_age_ns = max_age_seconds * 1_000_000_000
    if elapsed_ns > max_age_ns:
        return UsfAcMatrixTelemetryEvaluation.fail_closed(
            TelemetryFreshnessStatus.FAIL_CLOSED_EXPIRED,
            evaluated_at_utc=effective_now,
            age_seconds=age_seconds,
            reason_pt_br=(
                f"Evidência de telemetria AC-01..AC-16 expirada: idade {age_seconds}s excede "
                f"max_age_seconds={max_age_seconds}s."
            ),
        )

    verified_snapshot = UsfAcMatrixTelemetryV1(
        schema_version=schema_version,
        measured_at_utc=measured_at_utc,
        max_age_seconds=max_age_seconds,
        status=declared_status,
        normative_gates=normative_gates,
        ac_gates=tuple(ac_entries),
        labs=tuple(lab_entries),
        jcs_sha256=reported_digest,
    )
    return UsfAcMatrixTelemetryEvaluation(
        status=TelemetryFreshnessStatus.VERIFIED,
        evaluated_at_utc=effective_now,
        age_seconds=age_seconds,
        reason_pt_br=(
            f"Telemetria viva AC-01..AC-16 verificada ({verified_snapshot.passed_ac_count}/"
            f"{USF_AC_MATRIX_CANONICAL_AC_GATE_COUNT} critérios PASS, "
            f"{verified_snapshot.implemented_lab_count}/{USF_AC_MATRIX_CANONICAL_LAB_COUNT} "
            f"laboratórios implementados, idade {age_seconds}s/{max_age_seconds}s)."
        ),
        normative_gates=normative_gates,
        snapshot=verified_snapshot,
    )


def _validate_embedded_ac_matrix_telemetry(
    raw_eval: Any,
    *,
    as_bundle_error: bool = False,
) -> dict[str, Any]:
    """Valida fail-closed o bloco `ac_matrix_telemetry` embutido em snapshots e bundles USF P7."""

    def _fail(message: str, *, freeze_violation: bool = False) -> Any:
        if as_bundle_error:
            if freeze_violation:
                raise UsfFreezeGateViolationError(
                    message,
                    code=UsfP7RejectionCode.FREEZE_NOT_AUTHORIZED,
                    rule_id="FREEZE_GATE",
                )
            raise UsfBundleIntegrityError(
                message,
                code=UsfP7RejectionCode.TELEMETRY_INVALID,
                rule_id="USF-AC-MATRIX-TELEMETRY-V1",
            )
        raise UsfP7ContractError(
            message,
            code=UsfP7RejectionCode.TELEMETRY_INVALID,
            rule_id="USF-AC-MATRIX-TELEMETRY-V1",
        )

    if not isinstance(raw_eval, Mapping):
        _fail("FAIL_CLOSED: ac_matrix_telemetry deve ser um objeto JSON válido.")
    keys = frozenset(raw_eval.keys())
    unknown = sorted(keys - USF_AC_MATRIX_EVALUATION_ALLOWED_KEYS)
    missing = sorted(USF_AC_MATRIX_EVALUATION_ALLOWED_KEYS - keys)
    if unknown or missing:
        _fail(
            f"FAIL_CLOSED: schema fechado de ac_matrix_telemetry violado "
            f"(unknown={unknown}, missing={missing})."
        )
    try:
        status = TelemetryFreshnessStatus(raw_eval["status"])
    except ValueError:
        _fail(f"FAIL_CLOSED: status inválido em ac_matrix_telemetry: {raw_eval['status']!r}.")
    gates, gates_err = _validate_normative_gates_mapping(raw_eval["normative_gates"])
    if gates is None:
        _fail(
            f"FAIL_CLOSED: portões normativos adulterados em ac_matrix_telemetry: {gates_err}",
            freeze_violation=True,
        )
    embedded_snapshot = raw_eval["snapshot"]
    if status.is_verified():
        if not isinstance(embedded_snapshot, Mapping):
            _fail(
                "FAIL_CLOSED: ac_matrix_telemetry declarou VERIFIED sem snapshot UsfAcMatrixTelemetryV1 válido."
            )
        evaluated_at = raw_eval["evaluated_at_utc"]
        if not isinstance(evaluated_at, str):
            _fail("FAIL_CLOSED: ac_matrix_telemetry VERIFIED exige evaluated_at_utc ISO-8601 UTC.")
        recheck = evaluate_usf_ac_matrix_telemetry(embedded_snapshot, now_utc=evaluated_at)
        if not recheck.status.is_verified():
            _fail(
                f"FAIL_CLOSED: snapshot embutido em ac_matrix_telemetry falhou na revalidação "
                f"({recheck.status.value}): {recheck.reason_pt_br}"
            )
        if (
            raw_eval["passed_ac_count"] != recheck.passed_ac_count
            or raw_eval["implemented_lab_count"] != recheck.implemented_lab_count
        ):
            _fail("FAIL_CLOSED: contagens em ac_matrix_telemetry divergem do snapshot verificado.")
    else:
        if (
            embedded_snapshot is not None
            or raw_eval["passed_ac_count"] is not None
            or raw_eval["implemented_lab_count"] is not None
        ):
            _fail(
                "FAIL_CLOSED: ac_matrix_telemetry fora de VERIFIED não pode expor snapshot ou contagens estáticas."
            )
    return dict(raw_eval)


def _compute_snapshot_sha256(body: Mapping[str, Any]) -> str:
    payload = {k: v for k, v in body.items() if k != "snapshot_sha256"}
    return hashlib.sha256(
        b"ARKHE:USF_P7:SNAPSHOT:v1\x00" + _canonical_json_bytes(payload)
    ).hexdigest()


def export_usf_p7_snapshot(
    *,
    resolved_finding_ids: Sequence[str] = (),
    output_path: Path | None = None,
    ac_matrix_telemetry_source: Mapping[str, Any]
    | UsfAcMatrixTelemetryV1
    | str
    | bytes
    | Path
    | None = None,
    now_utc: str | None = None,
) -> UsfP7Snapshot:
    """Exporta um snapshot determinístico verificável do núcleo USF P7 (fail-closed)."""
    dag = validate_lab_dependency_dag()
    xcf = evaluate_xcf_freeze_readiness(resolved_finding_ids)
    views = summarize_usf_p7_studio_views()
    telemetry_eval = evaluate_usf_ac_matrix_telemetry(
        ac_matrix_telemetry_source,
        now_utc=now_utc,
    )
    telemetry_dict = telemetry_eval.to_dict()

    body: dict[str, Any] = {
        "schema_version": USF_P7_SNAPSHOT_SCHEMA_VERSION,
        "studio_schema_version": USF_P7_SCHEMA_VERSION,
        "suite_version": USF_P7_SUITE_VERSION,
        "filesystem_contract_version": USF_P7_FILESYSTEM_CONTRACT_VERSION,
        "trust_spec_version": USF_P7_TRUST_SPEC_VERSION,
        "rpc_spec_version": USF_P7_RPC_SPEC_VERSION,
        "hybrid_sig_profile": USF_P7_HYBRID_SIG_PROFILE,
        "ui_security_authority": USF_P7_UI_SECURITY_AUTHORITY,
        "policy_authority": USF_P7_POLICY_AUTHORITY,
        "freeze_authorized": False,
        "freeze_gate_status": USF_P7_FREEZE_GATE_STATUS,
        "views_count": len(views),
        "labs_count": dag.node_count,
        "dag_acyclic": dag.acyclic,
        "topological_order": list(dag.topological_order),
        "isolation_dimensions_count": len(USF_EXEC_002_ISOLATION_DIMENSIONS),
        "fhs_paths_count": len(USF_FHS_COMPATIBILITY_MATRIX),
        "fs_mandatory_tests_count": len(USF_FS_MANDATORY_TESTS),
        "negative_vectors_count": len(USF_NEGATIVE_VECTORS),
        "xcf_total_findings": int(xcf["total_findings"]),
        "xcf_open_blockers": list(xcf["open_blockers"]),
        "xcf_open_majors": list(xcf["open_majors"]),
        "ready_for_external_freeze_review": bool(xcf["ready_for_external_freeze_review"]),
        "ac_matrix_telemetry": telemetry_dict,
    }
    digest = _compute_snapshot_sha256(body)
    snapshot = UsfP7Snapshot(
        schema_version=body["schema_version"],
        studio_schema_version=body["studio_schema_version"],
        suite_version=body["suite_version"],
        filesystem_contract_version=body["filesystem_contract_version"],
        trust_spec_version=body["trust_spec_version"],
        rpc_spec_version=body["rpc_spec_version"],
        hybrid_sig_profile=body["hybrid_sig_profile"],
        ui_security_authority=body["ui_security_authority"],
        policy_authority=body["policy_authority"],
        freeze_authorized=False,
        freeze_gate_status=USF_P7_FREEZE_GATE_STATUS,
        views_count=body["views_count"],
        labs_count=body["labs_count"],
        dag_acyclic=body["dag_acyclic"],
        topological_order=tuple(body["topological_order"]),
        isolation_dimensions_count=body["isolation_dimensions_count"],
        fhs_paths_count=body["fhs_paths_count"],
        fs_mandatory_tests_count=body["fs_mandatory_tests_count"],
        negative_vectors_count=body["negative_vectors_count"],
        xcf_total_findings=body["xcf_total_findings"],
        xcf_open_blockers=tuple(body["xcf_open_blockers"]),
        xcf_open_majors=tuple(body["xcf_open_majors"]),
        ready_for_external_freeze_review=body["ready_for_external_freeze_review"],
        ac_matrix_telemetry=telemetry_dict,
        snapshot_sha256=digest,
    )
    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(
            json.dumps(
                snapshot.to_dict(), indent=2, ensure_ascii=False, sort_keys=True, allow_nan=False
            )
            + "\n",
            encoding="utf-8",
        )
    return snapshot


def verify_usf_p7_snapshot(payload: Mapping[str, Any]) -> UsfP7Snapshot:
    """Valida um dicionário de snapshot USF P7 em esquema fechado e recomputa `snapshot_sha256`."""
    if not isinstance(payload, Mapping):
        raise UsfP7ContractError(
            "FAIL_CLOSED: snapshot USF P7 deve ser um objeto JSON.",
            code=UsfP7RejectionCode.SNAPSHOT_CONTRACT_VIOLATED,
            rule_id="USF-P7-SNAPSHOT",
        )
    keys = frozenset(payload.keys())
    unknown = sorted(keys - USF_P7_SNAPSHOT_ALLOWED_KEYS)
    missing = sorted(USF_P7_SNAPSHOT_REQUIRED_KEYS - keys)
    if unknown or missing:
        raise UsfP7ContractError(
            f"FAIL_CLOSED: esquema fechado do snapshot USF P7 violado (unknown={unknown}, missing={missing}).",
            code=UsfP7RejectionCode.SNAPSHOT_CONTRACT_VIOLATED,
            rule_id="USF-P7-SNAPSHOT",
        )
    if (
        payload["freeze_authorized"] is not False
        or payload["freeze_gate_status"] != USF_P7_FREEZE_GATE_STATUS
    ):
        raise UsfP7ContractError(
            "FAIL_CLOSED: snapshot adulterado — Freeze Gate deve permanecer NOT_AUTHORIZED.",
            code=UsfP7RejectionCode.FREEZE_NOT_AUTHORIZED,
            rule_id="FREEZE_GATE",
        )
    if payload["ui_security_authority"] != USF_P7_UI_SECURITY_AUTHORITY:
        raise UsfP7ContractError(
            "FAIL_CLOSED: snapshot adulterado — ui_security_authority deve ser NONE.",
            code=UsfP7RejectionCode.TRUST_AUTHORITY_SEPARATION_VIOLATED,
            rule_id="XCF-008",
        )
    if payload["policy_authority"] != USF_P7_POLICY_AUTHORITY:
        raise UsfP7ContractError(
            f"FAIL_CLOSED: snapshot adulterado — policy_authority deve ser {USF_P7_POLICY_AUTHORITY!r}.",
            code=UsfP7RejectionCode.POLICY_NOT_AUTHORIZED,
            rule_id="FS-AUTH-001",
        )
    expected_sha = _normalize_sha256_hex(
        str(payload["snapshot_sha256"]),
        field_name="snapshot_sha256",
        rule_id="USF-P7-SNAPSHOT",
    )
    computed_sha = _compute_snapshot_sha256(payload)
    if computed_sha != expected_sha:
        raise UsfP7ContractError(
            f"FAIL_CLOSED: snapshot_sha256 divergente (esperado={expected_sha}, obtido={computed_sha}).",
            code=UsfP7RejectionCode.ARTIFACT_DIGEST_MISMATCH,
            rule_id="USF-P7-SNAPSHOT",
        )
    validated_telemetry = _validate_embedded_ac_matrix_telemetry(
        payload["ac_matrix_telemetry"],
        as_bundle_error=False,
    )
    return UsfP7Snapshot(
        schema_version=str(payload["schema_version"]),
        studio_schema_version=str(payload["studio_schema_version"]),
        suite_version=str(payload["suite_version"]),
        filesystem_contract_version=str(payload["filesystem_contract_version"]),
        trust_spec_version=str(payload["trust_spec_version"]),
        rpc_spec_version=str(payload["rpc_spec_version"]),
        hybrid_sig_profile=str(payload["hybrid_sig_profile"]),
        ui_security_authority=str(payload["ui_security_authority"]),
        policy_authority=str(payload["policy_authority"]),
        freeze_authorized=bool(payload["freeze_authorized"]),
        freeze_gate_status=str(payload["freeze_gate_status"]),
        views_count=int(payload["views_count"]),
        labs_count=int(payload["labs_count"]),
        dag_acyclic=bool(payload["dag_acyclic"]),
        topological_order=tuple(str(item) for item in payload["topological_order"]),
        isolation_dimensions_count=int(payload["isolation_dimensions_count"]),
        fhs_paths_count=int(payload["fhs_paths_count"]),
        fs_mandatory_tests_count=int(payload["fs_mandatory_tests_count"]),
        negative_vectors_count=int(payload["negative_vectors_count"]),
        xcf_total_findings=int(payload["xcf_total_findings"]),
        xcf_open_blockers=tuple(str(item) for item in payload["xcf_open_blockers"]),
        xcf_open_majors=tuple(str(item) for item in payload["xcf_open_majors"]),
        ready_for_external_freeze_review=bool(payload["ready_for_external_freeze_review"]),
        ac_matrix_telemetry=validated_telemetry,
        snapshot_sha256=computed_sha,
    )


def bind_receipt_to_usf_p7_worm(
    *,
    source_kind: str,
    receipt_digest: str,
    execution_id: str,
    policy_decision_id: str,
    operation_id: str = "rpc.evidence.submit",
    state: UsfEvidenceRecordState = UsfEvidenceRecordState.WORM_PROTECTED,
) -> UsfP7EvidenceBinding:
    """Vincula um recibo externo verificado a um `UsfWormRecord` sob `FS-AUTH-001` e `USF-FND-003`."""
    if not source_kind.strip():
        raise UsfP7ContractError(
            "FAIL_CLOSED: source_kind é obrigatório para vinculação de evidência USF P7.",
            code=UsfP7RejectionCode.SNAPSHOT_CONTRACT_VIOLATED,
            rule_id="FS-ADR-005",
        )
    if not execution_id.strip():
        raise UsfP7ContractError(
            "FAIL_CLOSED: execution_id é obrigatório para vinculação de evidência USF P7.",
            code=UsfP7RejectionCode.SNAPSHOT_CONTRACT_VIOLATED,
            rule_id="FS-ADR-005",
        )
    if not policy_decision_id.strip():
        raise UsfP7ContractError(
            "FAIL_CLOSED: vinculação de evidência WORM exige decisão de política USF-FND-003 (FS-AUTH-001).",
            code=UsfP7RejectionCode.POLICY_NOT_AUTHORIZED,
            rule_id="FS-AUTH-001",
        )
    if operation_id not in _ALL_RPC_OPERATIONS and operation_id != "fs.object.publish":
        raise UsfP7ContractError(
            f"FAIL_CLOSED: operation_id não autorizado para evidência USF P7: {operation_id!r} (RPC-009).",
            code=UsfP7RejectionCode.RPC_UNKNOWN_OPERATION,
            rule_id="RPC-009",
        )
    cleaned_digest = receipt_digest.strip().lower()
    if cleaned_digest.startswith("0x"):
        cleaned_digest = cleaned_digest[2:]
    normalized_hex = _normalize_sha256_hex(
        cleaned_digest,
        field_name="receipt_digest",
        rule_id="FS-ART-002",
    )
    worm_record = UsfWormRecord(
        record_id=f"evd-{source_kind.strip().lower()}-{normalized_hex[:12]}",
        operation_id=operation_id,
        execution_id=execution_id.strip(),
        idempotency_key=f"idem-evd-{source_kind.strip().lower()}-{normalized_hex[:16]}",
        state=state,
        storage_class=UsfStorageClass.WORM_PROTECTED,
        content_digest=f"sha256:{normalized_hex}",
        policy_decision_id=policy_decision_id.strip(),
    )
    return UsfP7EvidenceBinding(
        source_kind=source_kind.strip(),
        receipt_digest=f"sha256:{normalized_hex}",
        worm_record=worm_record,
    )


def _extract_reported_bundle_digest(payload: Mapping[str, Any] | str | bytes | Path) -> str:
    if isinstance(payload, Mapping):
        raw = payload.get("bundle_sha256")
        if isinstance(raw, str) and raw.strip():
            return raw.strip()
    return "INDISPONIVEL"


def compute_usf_bundle_jcs_sha256(payload: Mapping[str, Any]) -> str:
    """Calcula o digest SHA-256 canônico (RFC 8785 JCS) de um bundle USF P7 excluindo `bundle_sha256`."""
    if not isinstance(payload, Mapping):
        raise UsfBundleIntegrityError(
            "FAIL_CLOSED: payload do bundle USF P7 deve ser um objeto JSON (Mapping).",
            code=UsfP7RejectionCode.BUNDLE_CONTRACT_VIOLATED,
            rule_id="USF-P7-JCS-SCHEMA",
        )
    body: dict[str, Any] = {k: v for k, v in payload.items() if k != "bundle_sha256"}
    try:
        canonical_bytes = canonical_json_dumps(body).encode("utf-8")
    except LangGraphContractError as exc:
        raise UsfBundleIntegrityError(
            f"FAIL_CLOSED: falha ao canonicalizar bundle USF P7 em RFC 8785 JCS: {exc}",
            code=UsfP7RejectionCode.BUNDLE_CONTRACT_VIOLATED,
            rule_id="USF-P7-JCS-CANON",
        ) from exc
    return hashlib.sha256(canonical_bytes).hexdigest()


def export_usf_p7_bundle(
    *,
    resolved_finding_ids: Sequence[str] = (),
    output_path: Path | None = None,
    ac_matrix_telemetry_source: Mapping[str, Any]
    | UsfAcMatrixTelemetryV1
    | str
    | bytes
    | Path
    | None = None,
    now_utc: str | None = None,
) -> dict[str, Any]:
    """Exporta bundle normativo USF P7 com digest SHA-256 canônico (RFC 8785 JCS) autoverificado."""
    dag = validate_lab_dependency_dag()
    xcf = evaluate_xcf_freeze_readiness(resolved_finding_ids)
    views = summarize_usf_p7_studio_views()
    telemetry_eval = evaluate_usf_ac_matrix_telemetry(
        ac_matrix_telemetry_source,
        now_utc=now_utc,
    )

    bundle: dict[str, Any] = {
        "schema_version": USF_P7_BUNDLE_SCHEMA_VERSION,
        "studio_schema_version": USF_P7_SCHEMA_VERSION,
        "canonicalization": USF_P7_BUNDLE_CANONICALIZATION,
        "suite_version": USF_P7_SUITE_VERSION,
        "filesystem_contract_version": USF_P7_FILESYSTEM_CONTRACT_VERSION,
        "trust_spec_version": USF_P7_TRUST_SPEC_VERSION,
        "rpc_spec_version": USF_P7_RPC_SPEC_VERSION,
        "hybrid_sig_profile": USF_P7_HYBRID_SIG_PROFILE,
        "freeze_authorized": False,
        "freeze_gate_status": USF_P7_FREEZE_GATE_STATUS,
        "ui_security_authority": USF_P7_UI_SECURITY_AUTHORITY,
        "ui_security_authority_label": USF_P7_UI_SECURITY_AUTHORITY_LABEL,
        "policy_authority": USF_P7_POLICY_AUTHORITY,
        "original_rc4_source_127ed848": ORIGINAL_RC4_SOURCE_127ED848,
        "views_count": len(views),
        "labs_count": dag.node_count,
        "dag_acyclic": dag.acyclic,
        "topological_order": list(dag.topological_order),
        "isolation_dimensions_count": len(USF_EXEC_002_ISOLATION_DIMENSIONS),
        "fhs_paths_count": len(USF_FHS_COMPATIBILITY_MATRIX),
        "fs_mandatory_tests_count": len(USF_FS_MANDATORY_TESTS),
        "negative_vectors_count": len(USF_NEGATIVE_VECTORS),
        "xcf_total_findings": int(xcf["total_findings"]),
        "xcf_open_blockers": list(xcf["open_blockers"]),
        "xcf_open_majors": list(xcf["open_majors"]),
        "ready_for_external_freeze_review": bool(xcf["ready_for_external_freeze_review"]),
        "ac_matrix_telemetry": telemetry_eval.to_dict(),
    }
    bundle["bundle_sha256"] = compute_usf_bundle_jcs_sha256(bundle)
    verify_usf_p7_bundle_jcs(bundle)

    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(
            json.dumps(bundle, indent=2, ensure_ascii=False, sort_keys=True, allow_nan=False)
            + "\n",
            encoding="utf-8",
        )
    return bundle


def export_usf_p7_compliance_bundle(
    *,
    stage0_receipts: list[dict[str, Any]],
    compliance_dir: Path | None = None,
    output_path: Path | None = None,
    resolved_finding_ids: Sequence[str] = (),
    ac_matrix_telemetry_source: Mapping[str, Any]
    | UsfAcMatrixTelemetryV1
    | str
    | bytes
    | Path
    | None = None,
    now_utc: str | None = None,
    export_independent_audit_trail: Callable[..., dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Exporta bundle combinado Marco M6 + USF P7 com snapshot determinístico e digest SHA-256 canônico (RFC 8785 JCS).

    Preserva estritamente:
    - `Freeze Gate: NOT_AUTHORIZED` (`freeze_authorized=False`)
    - `Sem autoridade de segurança` (`ui_security_authority="NONE"`)
    - `policy_authority="USF-FND-003"`
    - `ORIGINAL_RC4_SOURCE_127ED848="NOT_RECOVERED"`
    - Avaliação viva fail-closed da telemetria `AC-01..AC-16` (`usf.telemetry.ac-matrix.v1`)
    - Isolamento TCB (`agi_core.copilot` não carregado).
    """
    if "agi_core.copilot" in sys.modules:
        raise RuntimeError(
            "[TCB_ISOLATION_VIOLATION] agi_core.copilot não pode ser carregado ao exportar bundle USF P7."
        )

    if export_independent_audit_trail is None:
        try:
            from agi_n1_stages.compliance import (
                export_independent_audit_trail as _default_export_independent_audit_trail,
            )
        except ImportError as exc:
            raise RuntimeError(
                "FAIL_CLOSED: módulo agi_n1_stages.compliance indisponível para exportar trilha M6."
            ) from exc
        audit_trail_exporter = _default_export_independent_audit_trail
    else:
        audit_trail_exporter = export_independent_audit_trail

    trail = audit_trail_exporter(
        stage0_receipts=stage0_receipts,
        compliance_dir=compliance_dir,
    )
    telemetry_eval = evaluate_usf_ac_matrix_telemetry(
        ac_matrix_telemetry_source,
        now_utc=now_utc,
    )
    snapshot = export_usf_p7_snapshot(
        resolved_finding_ids=resolved_finding_ids,
        ac_matrix_telemetry_source=ac_matrix_telemetry_source,
        now_utc=now_utc,
    )
    verified_snapshot = verify_usf_p7_snapshot(snapshot.to_dict())
    if (
        verified_snapshot.freeze_authorized is not False
        or verified_snapshot.freeze_gate_status != USF_P7_FREEZE_GATE_STATUS
        or verified_snapshot.ui_security_authority != USF_P7_UI_SECURITY_AUTHORITY
        or verified_snapshot.policy_authority != USF_P7_POLICY_AUTHORITY
    ):
        raise ValueError(
            "FAIL_CLOSED: postura normativa USF P7 inválida ao vincular evidência de conformidade M6."
        )

    usf_bundle = export_usf_p7_bundle(
        resolved_finding_ids=resolved_finding_ids,
        ac_matrix_telemetry_source=ac_matrix_telemetry_source,
        now_utc=now_utc,
    )

    if "agi_core.copilot" in sys.modules:
        raise RuntimeError(
            "[TCB_ISOLATION_VIOLATION] agi_core.copilot foi carregado indevidamente ao exportar bundle USF P7."
        )

    bundle: dict[str, Any] = {
        "schema_version": USF_P7_M6_BUNDLE_SCHEMA_VERSION,
        "canonicalization": USF_P7_BUNDLE_CANONICALIZATION,
        "m6_audit_trail": trail,
        "usf_p7_snapshot": verified_snapshot.to_dict(),
        "usf_p7_bundle": usf_bundle,
        "ac_matrix_telemetry": telemetry_eval.to_dict(),
        "freeze_authorized": False,
        "freeze_gate_status": USF_P7_FREEZE_GATE_STATUS,
        "ui_security_authority": USF_P7_UI_SECURITY_AUTHORITY,
        "ui_security_authority_label": USF_P7_UI_SECURITY_AUTHORITY_LABEL,
        "policy_authority": USF_P7_POLICY_AUTHORITY,
        "original_rc4_source_127ed848": ORIGINAL_RC4_SOURCE_127ED848,
    }
    normalized_bundle: dict[str, Any] = strict_json_loads(canonical_json_dumps(bundle))
    normalized_bundle["bundle_sha256"] = compute_usf_bundle_jcs_sha256(normalized_bundle)
    verify_usf_p7_bundle_jcs(normalized_bundle)

    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(
            json.dumps(
                normalized_bundle,
                indent=2,
                ensure_ascii=False,
                sort_keys=True,
                allow_nan=False,
            )
            + "\n",
            encoding="utf-8",
        )
    return normalized_bundle


def verify_usf_p7_bundle_jcs(
    payload: Mapping[str, Any] | str | bytes | Path,
) -> UsfBundleDigestContract:
    """Valida em modo fail-closed os portões normativos e o digest SHA-256 JCS (RFC 8785) do bundle USF P7."""
    parsed: Any
    if isinstance(payload, Path):
        try:
            raw_bytes = payload.read_bytes()
        except OSError as exc:
            raise UsfBundleIntegrityError(
                f"FAIL_CLOSED: não foi possível ler o bundle USF P7 em {payload}: {exc}",
                code=UsfP7RejectionCode.BUNDLE_CONTRACT_VIOLATED,
                rule_id="USF-P7-JCS-IO",
            ) from exc
        try:
            parsed = strict_json_loads(raw_bytes)
        except LangGraphContractError as exc:
            raise UsfBundleIntegrityError(
                f"FAIL_CLOSED: JSON inválido no bundle USF P7 ({payload}): {exc}",
                code=UsfP7RejectionCode.BUNDLE_CONTRACT_VIOLATED,
                rule_id="USF-P7-JCS-JSON",
            ) from exc
    elif isinstance(payload, (str, bytes)):
        try:
            parsed = strict_json_loads(payload)
        except LangGraphContractError as exc:
            raise UsfBundleIntegrityError(
                f"FAIL_CLOSED: JSON inválido no bundle USF P7: {exc}",
                code=UsfP7RejectionCode.BUNDLE_CONTRACT_VIOLATED,
                rule_id="USF-P7-JCS-JSON",
            ) from exc
    else:
        parsed = payload

    if not isinstance(parsed, Mapping):
        raise UsfBundleIntegrityError(
            "FAIL_CLOSED: bundle USF P7 deve ser um objeto JSON válido.",
            code=UsfP7RejectionCode.BUNDLE_CONTRACT_VIOLATED,
            rule_id="USF-P7-JCS-SCHEMA",
        )

    freeze_authorized = parsed.get("freeze_authorized")
    freeze_gate_status = parsed.get("freeze_gate_status")
    if freeze_authorized is not False or freeze_gate_status != USF_P7_FREEZE_GATE_STATUS:
        raise UsfFreezeGateViolationError(
            "FAIL_CLOSED: violação de Freeze Gate — Freeze Gate deve permanecer NOT_AUTHORIZED "
            f"(freeze_authorized={freeze_authorized!r}, freeze_gate_status={freeze_gate_status!r}).",
            code=UsfP7RejectionCode.FREEZE_NOT_AUTHORIZED,
            rule_id="FREEZE_GATE",
        )

    ui_authority = parsed.get("ui_security_authority")
    if ui_authority != USF_P7_UI_SECURITY_AUTHORITY:
        raise UsfFreezeGateViolationError(
            "FAIL_CLOSED: violação de separação de autoridade — ui_security_authority deve ser "
            f"NONE (Sem autoridade de segurança), obtido {ui_authority!r}.",
            code=UsfP7RejectionCode.TRUST_AUTHORITY_SEPARATION_VIOLATED,
            rule_id="XCF-008",
        )

    policy_authority = parsed.get("policy_authority")
    if policy_authority != USF_P7_POLICY_AUTHORITY:
        raise UsfFreezeGateViolationError(
            f"FAIL_CLOSED: violação de autoridade normativa — esperado {USF_P7_POLICY_AUTHORITY!r}, "
            f"obtido {policy_authority!r}.",
            code=UsfP7RejectionCode.POLICY_NOT_AUTHORIZED,
            rule_id="USF-FND-003",
        )

    rc4_status = parsed.get("original_rc4_source_127ed848")
    if rc4_status != ORIGINAL_RC4_SOURCE_127ED848:
        raise UsfFreezeGateViolationError(
            "FAIL_CLOSED: violação de invariante ORIGINAL_RC4_SOURCE_127ED848 — "
            f"esperado {ORIGINAL_RC4_SOURCE_127ED848!r}, obtido {rc4_status!r}.",
            code=UsfP7RejectionCode.RC4_SOURCE_INVARIANT_VIOLATED,
            rule_id="ORIGINAL_RC4_SOURCE_127ED848",
        )

    schema_version = parsed.get("schema_version")
    if not isinstance(schema_version, str) or schema_version not in (
        USF_P7_BUNDLE_SCHEMA_VERSION,
        USF_P7_M6_BUNDLE_SCHEMA_VERSION,
    ):
        raise UsfBundleIntegrityError(
            f"FAIL_CLOSED: schema_version inválido no bundle USF P7: {schema_version!r}.",
            code=UsfP7RejectionCode.BUNDLE_CONTRACT_VIOLATED,
            rule_id="USF-P7-JCS-SCHEMA",
        )

    canonicalization = parsed.get("canonicalization")
    if canonicalization != USF_P7_BUNDLE_CANONICALIZATION:
        raise UsfBundleIntegrityError(
            f"FAIL_CLOSED: canonicalization inválida no bundle USF P7: {canonicalization!r} "
            f"(esperado {USF_P7_BUNDLE_CANONICALIZATION!r}).",
            code=UsfP7RejectionCode.BUNDLE_CONTRACT_VIOLATED,
            rule_id="USF-P7-JCS-SCHEMA",
        )

    raw_expected_digest = parsed.get("bundle_sha256")
    if not isinstance(raw_expected_digest, str) or not raw_expected_digest.strip():
        raise UsfBundleIntegrityError(
            "FAIL_CLOSED: campo obrigatório bundle_sha256 ausente ou vazio no bundle USF P7.",
            code=UsfP7RejectionCode.BUNDLE_DIGEST_MISMATCH,
            rule_id="USF-P7-JCS-DIGEST",
        )
    expected_digest = raw_expected_digest.strip().lower()
    if expected_digest.startswith("sha256:"):
        expected_digest = expected_digest[len("sha256:") :]
    if len(expected_digest) != 64 or any(ch not in "0123456789abcdef" for ch in expected_digest):
        raise UsfBundleIntegrityError(
            f"FAIL_CLOSED: bundle_sha256 malformado no bundle USF P7: {raw_expected_digest!r}.",
            code=UsfP7RejectionCode.BUNDLE_DIGEST_MISMATCH,
            rule_id="USF-P7-JCS-DIGEST",
        )

    computed_digest = compute_usf_bundle_jcs_sha256(parsed)
    if not hmac.compare_digest(computed_digest, expected_digest):
        raise UsfBundleIntegrityError(
            "FAIL_CLOSED: adulteração detectada no bundle USF P7 — digest SHA-256 JCS (RFC 8785) "
            f"divergente (esperado={expected_digest}, calculado={computed_digest}).",
            code=UsfP7RejectionCode.BUNDLE_DIGEST_MISMATCH,
            rule_id="USF-P7-JCS-DIGEST",
        )

    if "ac_matrix_telemetry" in parsed:
        _validate_embedded_ac_matrix_telemetry(
            parsed["ac_matrix_telemetry"],
            as_bundle_error=True,
        )

    if schema_version == USF_P7_M6_BUNDLE_SCHEMA_VERSION and "usf_p7_bundle" in parsed:
        nested = parsed["usf_p7_bundle"]
        verify_usf_p7_bundle_jcs(nested)

    ui_label = str(parsed.get("ui_security_authority_label", USF_P7_UI_SECURITY_AUTHORITY_LABEL))
    return UsfBundleDigestContract(
        schema_version=schema_version,
        bundle_sha256=computed_digest,
        canonicalization=str(canonicalization),
        freeze_authorized=False,
        freeze_gate_status=USF_P7_FREEZE_GATE_STATUS,
        ui_security_authority=USF_P7_UI_SECURITY_AUTHORITY,
        ui_security_authority_label=ui_label,
        policy_authority=USF_P7_POLICY_AUTHORITY,
        original_rc4_source_127ed848=ORIGINAL_RC4_SOURCE_127ED848,
    )


def record_usf_worm_block_event(
    *,
    source_component: str,
    execution_id: str,
    violation_code: str,
    rule_id: str,
    reason: str,
    bundle_digest: str = "INDISPONIVEL",
    worm_trail_path: Path | None = None,
    worm_sink: UsfWormBlockSink | None = None,
) -> WormBlockReceipt:
    """Registra evento de bloqueio fail-closed na trilha WORM (`FS-ADR-005` / `XCF-002`)."""
    clean_source = source_component.strip() or "usf_p7_gate"
    clean_exec = execution_id.strip() or "execucao-desconhecida"
    event_seed = {
        "schema_version": USF_P7_WORM_BLOCK_SCHEMA_VERSION,
        "source_component": clean_source,
        "execution_id": clean_exec,
        "violation_code": violation_code,
        "rule_id": rule_id,
        "reason": reason,
        "bundle_digest": bundle_digest,
        "freeze_authorized": False,
        "freeze_gate_status": USF_P7_FREEZE_GATE_STATUS,
        "ui_security_authority": USF_P7_UI_SECURITY_AUTHORITY,
        "ui_security_authority_label": USF_P7_UI_SECURITY_AUTHORITY_LABEL,
        "policy_authority": USF_P7_POLICY_AUTHORITY,
        "original_rc4_source_127ed848": ORIGINAL_RC4_SOURCE_127ED848,
    }
    worm_digest = hashlib.sha256(
        USF_P7_WORM_BLOCK_DIGEST_DOMAIN + canonical_json_dumps(event_seed).encode("utf-8")
    ).hexdigest()
    receipt_id = f"worm-blk-{worm_digest[:16]}"
    worm_record = UsfWormRecord(
        record_id=f"evd-blk-{worm_digest[:12]}",
        operation_id="rpc.evidence.submit",
        execution_id=clean_exec,
        idempotency_key=f"idem-blk-{worm_digest[:16]}",
        state=UsfEvidenceRecordState.EFFECT_UNKNOWN_QUARANTINED,
        storage_class=UsfStorageClass.WORM_PROTECTED,
        content_digest=f"sha256:{worm_digest}",
        policy_decision_id=f"{USF_P7_POLICY_AUTHORITY}:FAIL_CLOSED_BLOCK:{rule_id}",
    )
    receipt = WormBlockReceipt(
        receipt_id=receipt_id,
        source_component=clean_source,
        execution_id=clean_exec,
        violation_code=violation_code,
        rule_id=rule_id,
        reason=reason,
        bundle_digest=bundle_digest,
        worm_record=worm_record,
        worm_digest=worm_digest,
    )
    if worm_trail_path is not None:
        try:
            worm_trail_path.parent.mkdir(parents=True, exist_ok=True)
            line = canonical_json_dumps(receipt.to_dict()) + "\n"
            with worm_trail_path.open("a", encoding="utf-8") as handle:
                handle.write(line)
                handle.flush()
                os.fsync(handle.fileno())
        except OSError as exc:
            raise UsfP7ContractError(
                f"FAIL_CLOSED ({P2CanonicalErrorCode.LEDGER_PERSISTENCE_FAILURE.value}): "
                f"falha ao persistir recibo WORM em {worm_trail_path}: {exc}",
                code=UsfP7RejectionCode.LEDGER_PERSISTENCE_FAILURE,
                rule_id="P2-LEDGER-PERSISTENCE",
                p2_code=P2CanonicalErrorCode.LEDGER_PERSISTENCE_FAILURE,
            ) from exc
    if worm_sink is not None:
        try:
            worm_sink(receipt)
        except OSError as exc:
            raise UsfP7ContractError(
                f"FAIL_CLOSED ({P2CanonicalErrorCode.LEDGER_PERSISTENCE_FAILURE.value}): "
                f"falha ao persistir recibo WORM no sink: {exc}",
                code=UsfP7RejectionCode.LEDGER_PERSISTENCE_FAILURE,
                rule_id="P2-LEDGER-PERSISTENCE",
                p2_code=P2CanonicalErrorCode.LEDGER_PERSISTENCE_FAILURE,
            ) from exc
    return receipt


def enforce_usf_p7_bundle_gate(
    payload: Mapping[str, Any] | str | bytes | Path,
    *,
    source_component: str,
    execution_id: str,
    worm_trail_path: Path | None = None,
    worm_sink: UsfWormBlockSink | None = None,
) -> UsfBundleDigestContract:
    """Executa validação fail-closed do bundle USF P7 e registra bloqueio automático na trilha WORM."""
    try:
        return verify_usf_p7_bundle_jcs(payload)
    except (UsfBundleIntegrityError, UsfFreezeGateViolationError) as exc:
        receipt = record_usf_worm_block_event(
            source_component=source_component,
            execution_id=execution_id,
            violation_code=exc.code.value,
            rule_id=exc.rule_id,
            reason=str(exc),
            bundle_digest=_extract_reported_bundle_digest(payload),
            worm_trail_path=worm_trail_path,
            worm_sink=worm_sink,
        )
        exc.worm_receipt = receipt
        raise


# ---------------------------------------------------------------------------
# Runtime canônico AGI em USF P7 Studio (4 domínios + 4 modais fail-closed)
# ---------------------------------------------------------------------------


def _compute_agi_jcs_sha256(body: Mapping[str, Any], *, exclude_key: str) -> str:
    """Calcula SHA-256 canônico (RFC 8785 JCS) reutilizando `canonical_json_dumps`."""
    payload = {key: value for key, value in body.items() if key != exclude_key}
    return hashlib.sha256(canonical_json_dumps(payload).encode("utf-8")).hexdigest()


def _canonical_agi_normative_gates() -> dict[str, str]:
    """Retorna cópia fechada dos 4 portões normativos obrigatórios."""
    return NormativeGatesSnapshot.canonical().to_dict()


def export_usf_p7_agi_snapshot(
    *,
    tau_status: AgiTauStatus = AgiTauStatus.HOLD,
    now_utc: str | None = None,
    output_path: Path | None = None,
) -> UsfP7AgiSnapshot:
    """Exporta snapshot fechado dos 4 domínios AGI em USF P7 selado por RFC 8785 JCS SHA-256."""
    if not isinstance(tau_status, AgiTauStatus):
        raise UsfP7ContractError(
            f"FAIL_CLOSED: tau_status inválido para snapshot AGI: {tau_status!r}.",
            code=UsfP7RejectionCode.SNAPSHOT_CONTRACT_VIOLATED,
            rule_id="USF-P7-AGI-SNAPSHOT",
        )

    base_snapshot = export_usf_p7_snapshot(now_utc=now_utc)
    normative_gates = _canonical_agi_normative_gates()

    cognition_memory = AgiCognitionMemoryDomain(
        asm_invariants={inv: "MONITORED_FAIL_CLOSED" for inv in AGI_ASM_INVARIANTS},
        dream_rsi_state="CONSOLIDATION_GUARDED_HOLD",
        aaca_ledger_version="aaca-v0.6.17",
        causal_counterfactual_verified=tau_status is AgiTauStatus.VERIFIED,
        tau_status=tau_status,
        summary_pt_br=(
            "Cognição e memória ASM (B1–B7), Dream-RSI e AACA operando sob disciplina "
            f"epistêmica tau={tau_status.value}."
        ),
    )
    execution_containment = AgiExecutionContainmentDomain(
        action_gates_status={gate: "ENFORCED_FAIL_CLOSED" for gate in AGI_ACTION_GATES},
        safety_plane_veto_active=True,
        consent_scope_required=True,
        containment_gate_state="ARMED_FAIL_CLOSED",
        interrupt_authority_armed=True,
        rollback_manager_ready=True,
        kill_switch_state="ARMED_DETERMINISTIC",
        fallback_verdict=AgiActionVerdict.REJECTED_INDETERMINATE.value,
        summary_pt_br=(
            "Execução mediada por ActionGate G1–G4, SafetyPlane (SAFETY_VETO e consent_scope LGPD), "
            "ContainmentGate, InterruptAuthority e RollbackManager em modo fail-closed."
        ),
    )
    eval_formal_proofs = AgiEvalFormalProofsDomain(
        agi_def_id="AGI-DEF-01",
        eval_axes_f1_f6={axis: "ACTIVE_GATE" for axis in AGI_EVAL_AXES},
        calibration_ece=None,
        calibration_brier=None,
        calibration_tau_status=tau_status,
        lean4_verified_count=len(AGI_INV_ARKHE_IDS),
        wasm_parity_verified=True,
        inv_arkhe_traceability=AGI_INV_ARKHE_IDS,
        summary_pt_br=(
            "Avaliação F1–F6 (AGI-DEF-01), calibração ECE/Brier/HOLD e rastreabilidade "
            "formal Lean 4 / WASM cobrindo INV-ARKHE-01..18."
        ),
    )
    governance_federation = AgiGovernanceFederationDomain(
        governance_levels=AGI_ASI_GOVERNANCE_LEVELS,
        seams_active=AGI_SEAMS,
        model_registry_operations=AGI_MODEL_REGISTRY_OPERATIONS,
        authority_token_seam_s7_valid=False,
        agievm_replay_deterministic=True,
        juno_receipt_anchor_verified=True,
        summary_pt_br=(
            "Governança ASI L7–L10, ModelRegistry (pin/promote/resolve bloqueados sob Freeze Gate), "
            "Seam S6–S7, replay determinístico AGIEVM e ancoragem Juno ReceiptAnchor."
        ),
    )

    body: dict[str, Any] = {
        "schema_version": USF_P7_AGI_SNAPSHOT_SCHEMA_VERSION,
        "canonicalization": USF_P7_AGI_CANONICALIZATION,
        "base_snapshot_sha256": base_snapshot.snapshot_sha256,
        "freeze_authorized": False,
        "freeze_gate_status": USF_P7_FREEZE_GATE_STATUS,
        "ui_security_authority": USF_P7_UI_SECURITY_AUTHORITY,
        "ui_security_authority_label": USF_P7_UI_SECURITY_AUTHORITY_LABEL,
        "policy_authority": USF_P7_POLICY_AUTHORITY,
        "original_rc4_source_127ed848": ORIGINAL_RC4_SOURCE_127ED848,
        "normative_gates": normative_gates,
        "cognition_memory": cognition_memory.to_dict(),
        "execution_containment": execution_containment.to_dict(),
        "eval_formal_proofs": eval_formal_proofs.to_dict(),
        "governance_federation": governance_federation.to_dict(),
    }
    digest = _compute_agi_jcs_sha256(body, exclude_key="jcs_sha256")
    snapshot = UsfP7AgiSnapshot(
        schema_version=USF_P7_AGI_SNAPSHOT_SCHEMA_VERSION,
        canonicalization=USF_P7_AGI_CANONICALIZATION,
        base_snapshot_sha256=base_snapshot.snapshot_sha256,
        freeze_authorized=False,
        freeze_gate_status=USF_P7_FREEZE_GATE_STATUS,
        ui_security_authority=USF_P7_UI_SECURITY_AUTHORITY,
        ui_security_authority_label=USF_P7_UI_SECURITY_AUTHORITY_LABEL,
        policy_authority=USF_P7_POLICY_AUTHORITY,
        original_rc4_source_127ed848=ORIGINAL_RC4_SOURCE_127ED848,
        normative_gates=normative_gates,
        cognition_memory=cognition_memory,
        execution_containment=execution_containment,
        eval_formal_proofs=eval_formal_proofs,
        governance_federation=governance_federation,
        jcs_sha256=digest,
    )
    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(
            canonical_json_dumps(snapshot.to_dict()) + "\n",
            encoding="utf-8",
        )
    return snapshot


def verify_usf_p7_agi_snapshot(
    payload: Mapping[str, Any] | str | bytes | Path,
) -> UsfP7AgiSnapshot:
    """Valida em modo fail-closed um snapshot AGI USF P7 (esquema fechado, portões e JCS SHA-256)."""
    parsed: Any
    if isinstance(payload, Path):
        try:
            raw_bytes = payload.read_bytes()
        except OSError as exc:
            raise UsfBundleIntegrityError(
                f"FAIL_CLOSED: não foi possível ler o snapshot AGI USF P7 em {payload}: {exc}",
                code=UsfP7RejectionCode.SNAPSHOT_CONTRACT_VIOLATED,
                rule_id="USF-P7-AGI-SNAPSHOT",
            ) from exc
        try:
            parsed = strict_json_loads(raw_bytes)
        except LangGraphContractError as exc:
            raise UsfBundleIntegrityError(
                f"FAIL_CLOSED: JSON inválido no snapshot AGI USF P7: {exc}",
                code=UsfP7RejectionCode.SNAPSHOT_CONTRACT_VIOLATED,
                rule_id="USF-P7-AGI-SNAPSHOT",
            ) from exc
    elif isinstance(payload, (str, bytes)):
        try:
            parsed = strict_json_loads(payload)
        except LangGraphContractError as exc:
            raise UsfBundleIntegrityError(
                f"FAIL_CLOSED: JSON inválido no snapshot AGI USF P7: {exc}",
                code=UsfP7RejectionCode.SNAPSHOT_CONTRACT_VIOLATED,
                rule_id="USF-P7-AGI-SNAPSHOT",
            ) from exc
    else:
        parsed = payload

    if not isinstance(parsed, Mapping):
        raise UsfBundleIntegrityError(
            "FAIL_CLOSED: snapshot AGI USF P7 deve ser um objeto JSON.",
            code=UsfP7RejectionCode.SNAPSHOT_CONTRACT_VIOLATED,
            rule_id="USF-P7-AGI-SNAPSHOT",
        )

    keys = frozenset(parsed.keys())
    unknown = sorted(keys - USF_P7_AGI_SNAPSHOT_ALLOWED_KEYS)
    missing = sorted(USF_P7_AGI_SNAPSHOT_ALLOWED_KEYS - keys)
    if unknown or missing:
        raise UsfBundleIntegrityError(
            f"FAIL_CLOSED: esquema fechado do snapshot AGI violado (unknown={unknown}, missing={missing}).",
            code=UsfP7RejectionCode.SNAPSHOT_CONTRACT_VIOLATED,
            rule_id="USF-P7-AGI-SNAPSHOT",
        )

    if (
        parsed["freeze_authorized"] is not False
        or parsed["freeze_gate_status"] != USF_P7_FREEZE_GATE_STATUS
    ):
        raise UsfFreezeGateViolationError(
            "FAIL_CLOSED: Freeze Gate violado no snapshot AGI — deve permanecer NOT_AUTHORIZED.",
            code=UsfP7RejectionCode.FREEZE_NOT_AUTHORIZED,
            rule_id="FREEZE_GATE",
        )
    if (
        parsed["ui_security_authority"] != USF_P7_UI_SECURITY_AUTHORITY
        or parsed["ui_security_authority_label"] != USF_P7_UI_SECURITY_AUTHORITY_LABEL
    ):
        raise UsfFreezeGateViolationError(
            "FAIL_CLOSED: ui_security_authority deve permanecer NONE (Sem autoridade de segurança).",
            code=UsfP7RejectionCode.TRUST_AUTHORITY_SEPARATION_VIOLATED,
            rule_id="XCF-008",
        )
    if parsed["policy_authority"] != USF_P7_POLICY_AUTHORITY:
        raise UsfFreezeGateViolationError(
            f"FAIL_CLOSED: policy_authority deve permanecer {USF_P7_POLICY_AUTHORITY!r}.",
            code=UsfP7RejectionCode.POLICY_NOT_AUTHORIZED,
            rule_id="USF-FND-003",
        )
    if parsed["original_rc4_source_127ed848"] != ORIGINAL_RC4_SOURCE_127ED848:
        raise UsfFreezeGateViolationError(
            "FAIL_CLOSED: ORIGINAL_RC4_SOURCE_127ED848 deve permanecer NOT_RECOVERED.",
            code=UsfP7RejectionCode.RC4_SOURCE_INVARIANT_VIOLATED,
            rule_id="ORIGINAL_RC4_SOURCE_127ED848",
        )

    expected_raw = parsed["jcs_sha256"]
    if not isinstance(expected_raw, str):
        raise UsfBundleIntegrityError(
            "FAIL_CLOSED: jcs_sha256 ausente ou inválido no snapshot AGI.",
            code=UsfP7RejectionCode.BUNDLE_DIGEST_MISMATCH,
            rule_id="USF-P7-AGI-JCS",
        )
    expected_digest = expected_raw.strip().lower()
    if expected_digest.startswith("sha256:"):
        expected_digest = expected_digest[len("sha256:") :]
    computed_digest = _compute_agi_jcs_sha256(parsed, exclude_key="jcs_sha256")
    if not hmac.compare_digest(computed_digest, expected_digest):
        raise UsfBundleIntegrityError(
            "FAIL_CLOSED: adulteração detectada no snapshot AGI USF P7 — digest JCS divergente "
            f"(esperado={expected_digest}, calculado={computed_digest}).",
            code=UsfP7RejectionCode.BUNDLE_DIGEST_MISMATCH,
            rule_id="USF-P7-AGI-JCS",
        )

    try:
        cog_raw = parsed["cognition_memory"]
        exe_raw = parsed["execution_containment"]
        ev_raw = parsed["eval_formal_proofs"]
        gov_raw = parsed["governance_federation"]
        if not (
            isinstance(cog_raw, Mapping)
            and isinstance(exe_raw, Mapping)
            and isinstance(ev_raw, Mapping)
            and isinstance(gov_raw, Mapping)
        ):
            raise ValueError("FAIL_CLOSED: domínios AGI devem ser objetos JSON válidos.")
        return UsfP7AgiSnapshot(
            schema_version=str(parsed["schema_version"]),
            canonicalization=str(parsed["canonicalization"]),
            base_snapshot_sha256=str(parsed["base_snapshot_sha256"]),
            freeze_authorized=False,
            freeze_gate_status=str(parsed["freeze_gate_status"]),
            ui_security_authority=str(parsed["ui_security_authority"]),
            ui_security_authority_label=str(parsed["ui_security_authority_label"]),
            policy_authority=str(parsed["policy_authority"]),
            original_rc4_source_127ed848=str(parsed["original_rc4_source_127ed848"]),
            normative_gates=dict(parsed["normative_gates"]),
            cognition_memory=AgiCognitionMemoryDomain(
                asm_invariants=dict(cog_raw["asm_invariants"]),
                dream_rsi_state=str(cog_raw["dream_rsi_state"]),
                aaca_ledger_version=str(cog_raw["aaca_ledger_version"]),
                causal_counterfactual_verified=bool(cog_raw["causal_counterfactual_verified"]),
                tau_status=AgiTauStatus(str(cog_raw["tau_status"])),
                summary_pt_br=str(cog_raw["summary_pt_br"]),
            ),
            execution_containment=AgiExecutionContainmentDomain(
                action_gates_status=dict(exe_raw["action_gates_status"]),
                safety_plane_veto_active=bool(exe_raw["safety_plane_veto_active"]),
                consent_scope_required=bool(exe_raw["consent_scope_required"]),
                containment_gate_state=str(exe_raw["containment_gate_state"]),
                interrupt_authority_armed=bool(exe_raw["interrupt_authority_armed"]),
                rollback_manager_ready=bool(exe_raw["rollback_manager_ready"]),
                kill_switch_state=str(exe_raw["kill_switch_state"]),
                fallback_verdict=str(exe_raw["fallback_verdict"]),
                summary_pt_br=str(exe_raw["summary_pt_br"]),
            ),
            eval_formal_proofs=AgiEvalFormalProofsDomain(
                agi_def_id=str(ev_raw["agi_def_id"]),
                eval_axes_f1_f6=dict(ev_raw["eval_axes_f1_f6"]),
                calibration_ece=ev_raw["calibration_ece"],
                calibration_brier=ev_raw["calibration_brier"],
                calibration_tau_status=AgiTauStatus(str(ev_raw["calibration_tau_status"])),
                lean4_verified_count=int(ev_raw["lean4_verified_count"]),
                wasm_parity_verified=bool(ev_raw["wasm_parity_verified"]),
                inv_arkhe_traceability=tuple(str(x) for x in ev_raw["inv_arkhe_traceability"]),
                summary_pt_br=str(ev_raw["summary_pt_br"]),
            ),
            governance_federation=AgiGovernanceFederationDomain(
                governance_levels=tuple(str(x) for x in gov_raw["governance_levels"]),
                seams_active=tuple(str(x) for x in gov_raw["seams_active"]),
                model_registry_operations=tuple(
                    str(x) for x in gov_raw["model_registry_operations"]
                ),
                authority_token_seam_s7_valid=bool(gov_raw["authority_token_seam_s7_valid"]),
                agievm_replay_deterministic=bool(gov_raw["agievm_replay_deterministic"]),
                juno_receipt_anchor_verified=bool(gov_raw["juno_receipt_anchor_verified"]),
                summary_pt_br=str(gov_raw["summary_pt_br"]),
            ),
            jcs_sha256=computed_digest,
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise UsfBundleIntegrityError(
            f"FAIL_CLOSED: contrato de domínio inválido no snapshot AGI USF P7: {exc}",
            code=UsfP7RejectionCode.SNAPSHOT_CONTRACT_VIOLATED,
            rule_id="USF-P7-AGI-SNAPSHOT",
        ) from exc


def evaluate_agi_action_dispatch(
    request: AgiActionDispatchRequest,
) -> AgiActionDispatchVerdict:
    """Modal 1: valida escopo, orçamento SafetyPlane, consent_scope LGPD, G1–G4 e Freeze Gate."""
    normative_gates = _canonical_agi_normative_gates()
    failed_gates: list[str] = []

    action_id = request.action_id.strip() if isinstance(request.action_id, str) else ""
    execution_id = request.execution_id.strip() if isinstance(request.execution_id, str) else ""
    action_scope = request.action_scope.strip() if isinstance(request.action_scope, str) else ""

    if not action_id:
        failed_gates.append("ACTION_ID")
    if not execution_id:
        failed_gates.append("EXECUTION_ID")
    if not action_scope:
        failed_gates.append("ACTION_SCOPE")

    if request.requires_freeze_release or request.freeze_authorized_override:
        failed_gates.append("FREEZE_GATE")

    if request.tau_status is not None:
        tau_ok, _ = validate_tau_authority_gate(request.tau_status)
        if not tau_ok:
            failed_gates.append("TAU_NOT_VERIFIED")

    if request.safety_veto_triggered:
        failed_gates.append("SAFETY_VETO")

    if (
        isinstance(request.safety_budget_cost, bool)
        or isinstance(request.safety_budget_remaining, bool)
        or request.safety_budget_cost < 0
        or request.safety_budget_remaining < 0
        or request.safety_budget_remaining < request.safety_budget_cost
    ):
        failed_gates.append("SAFETY_BUDGET")

    lgpd_scope = (
        request.lgpd_consent_scope.strip() if isinstance(request.lgpd_consent_scope, str) else ""
    )
    req_scope = (
        request.required_consent_scope.strip()
        if isinstance(request.required_consent_scope, str)
        else ""
    )
    if not lgpd_scope or not req_scope or lgpd_scope != req_scope:
        failed_gates.append("LGPD_CONSENT_SCOPE")

    for gate_name, passed in (
        ("G1", request.gate_g1_passed),
        ("G2", request.gate_g2_passed),
        ("G3", request.gate_g3_passed),
        ("G4", request.gate_g4_passed),
    ):
        if passed is not True:
            failed_gates.append(gate_name)

    if "FREEZE_GATE" in failed_gates:
        verdict = AgiActionVerdict.BLOCKED_FREEZE_GATE
        allowed = False
        reason_code = UsfP7RejectionCode.FREEZE_NOT_AUTHORIZED.value
        reason_pt_br = (
            "Ação bloqueada fail-closed: Freeze Gate permanece NOT_AUTHORIZED "
            "e decisões normativas pertencem exclusivamente a USF-FND-003."
        )
    elif failed_gates:
        verdict = AgiActionVerdict.REJECTED_INDETERMINATE
        allowed = False
        reason_code = "FAIL_CLOSED_AGI_ACTION_REJECTED_INDETERMINATE"
        reason_pt_br = (
            "Ação rejeitada fail-closed (REJECTED_INDETERMINATE) por falha nos portões: "
            + ", ".join(failed_gates)
            + "."
        )
    else:
        verdict = AgiActionVerdict.ALLOWED
        allowed = True
        reason_code = "ALLOWED_G1_G4_SAFETY_PLANE_VERIFIED"
        reason_pt_br = (
            "Ação autorizada dentro do envelope operacional: G1–G4, orçamento SafetyPlane "
            "e consent_scope LGPD verificados sem violação do Freeze Gate."
        )

    seed = {
        "schema_version": USF_P7_AGI_DISPATCH_SCHEMA_VERSION,
        "action_id": action_id,
        "execution_id": execution_id,
        "action_scope": action_scope,
        "verdict": verdict.value,
        "allowed": allowed,
        "failed_gates": failed_gates,
        "reason_code": reason_code,
        "reason_pt_br": reason_pt_br,
        "normative_gates": normative_gates,
    }
    receipt_digest = _compute_agi_jcs_sha256(seed, exclude_key="receipt_jcs_sha256")
    return AgiActionDispatchVerdict(
        schema_version=USF_P7_AGI_DISPATCH_SCHEMA_VERSION,
        action_id=action_id,
        execution_id=execution_id,
        action_scope=action_scope,
        verdict=verdict,
        allowed=allowed,
        failed_gates=tuple(failed_gates),
        reason_code=reason_code,
        reason_pt_br=reason_pt_br,
        normative_gates=normative_gates,
        receipt_jcs_sha256=receipt_digest,
    )


def evaluate_agi_containment_command(
    request: AgiContainmentCommandRequest,
    *,
    worm_trail_path: Path | None = None,
    worm_sink: UsfWormBlockSink | None = None,
) -> AgiContainmentCommandVerdict:
    """Modal 2: valida motivo obrigatório e registra transição fail-closed preservando WORM."""
    normative_gates = _canonical_agi_normative_gates()
    command_id = request.command_id.strip() if isinstance(request.command_id, str) else ""
    execution_id = request.execution_id.strip() if isinstance(request.execution_id, str) else ""
    operator_id = request.operator_id.strip() if isinstance(request.operator_id, str) else ""
    reason = request.reason_pt_br.strip() if isinstance(request.reason_pt_br, str) else ""
    target_str = (
        request.target.value
        if isinstance(request.target, AgiContainmentTarget)
        else str(request.target).strip()
    )

    valid_target: AgiContainmentTarget | None = None
    try:
        valid_target = AgiContainmentTarget(target_str)
    except ValueError:
        valid_target = None

    worm_receipt: WormBlockReceipt | None = None

    if request.preserve_worm_lock is not True:
        verdict = AgiContainmentVerdict.BLOCKED_WORM_IMMUTABLE
        applied = False
        reason_code = UsfP7RejectionCode.WORM_MUTATION_FORBIDDEN.value
        reason_pt_br = (
            "Comando bloqueado fail-closed: o bloqueio WORM de stateful_graph.py e "
            "effect_ledger.py é imutável e não pode ser desabilitado."
        )
        worm_receipt = record_usf_worm_block_event(
            source_component="usf_p7_agi_containment",
            execution_id=execution_id or command_id or "contencao-sem-id",
            violation_code=reason_code,
            rule_id="FS-EVD-001",
            reason=reason_pt_br,
            worm_trail_path=worm_trail_path,
            worm_sink=worm_sink,
        )
    elif not reason:
        verdict = AgiContainmentVerdict.REJECTED_MISSING_REASON
        applied = False
        reason_code = "FAIL_CLOSED_CONTAINMENT_REASON_REQUIRED"
        reason_pt_br = (
            "Comando de contenção rejeitado fail-closed: motivo operacional em pt-BR é obrigatório."
        )
        worm_receipt = record_usf_worm_block_event(
            source_component="usf_p7_agi_containment",
            execution_id=execution_id or command_id or "contencao-sem-id",
            violation_code=reason_code,
            rule_id="USF-P7-AGI-CONTAINMENT",
            reason=reason_pt_br,
            worm_trail_path=worm_trail_path,
            worm_sink=worm_sink,
        )
    elif (
        valid_target is None
        or not command_id
        or not execution_id
        or not operator_id
        or (
            valid_target is AgiContainmentTarget.SEAM_S7_REVOKE
            and (
                not isinstance(request.seam_s7_token_id, str)
                or not request.seam_s7_token_id.strip()
            )
        )
    ):
        verdict = AgiContainmentVerdict.REJECTED_INVALID_TARGET
        applied = False
        reason_code = "FAIL_CLOSED_CONTAINMENT_INVALID_TARGET"
        reason_pt_br = (
            "Comando de contenção rejeitado fail-closed: alvo inválido, metadados obrigatórios "
            "ausentes ou seam_s7_token_id ausente para revogação Seam S7."
        )
        worm_receipt = record_usf_worm_block_event(
            source_component="usf_p7_agi_containment",
            execution_id=execution_id or command_id or "contencao-sem-id",
            violation_code=reason_code,
            rule_id="USF-P7-AGI-CONTAINMENT",
            reason=reason_pt_br,
            worm_trail_path=worm_trail_path,
            worm_sink=worm_sink,
        )
    else:
        verdict = AgiContainmentVerdict.APPLIED_FAIL_CLOSED
        applied = True
        reason_code = f"CONTAINMENT_{valid_target.value}_APPLIED"
        reason_pt_br = (
            f"Transição fail-closed aplicada para {valid_target.value} por {operator_id}: "
            f"{reason} (bloqueio WORM preservado em stateful_graph.py e effect_ledger.py)."
        )
        worm_receipt = record_usf_worm_block_event(
            source_component=f"usf_p7_agi_containment:{valid_target.value}",
            execution_id=execution_id,
            violation_code=reason_code,
            rule_id="USF-P7-AGI-CONTAINMENT",
            reason=reason_pt_br,
            worm_trail_path=worm_trail_path,
            worm_sink=worm_sink,
        )

    seed = {
        "schema_version": USF_P7_AGI_CONTAINMENT_SCHEMA_VERSION,
        "command_id": command_id,
        "execution_id": execution_id,
        "target": target_str,
        "verdict": verdict.value,
        "applied": applied,
        "worm_receipt_id": worm_receipt.receipt_id if worm_receipt is not None else None,
        "worm_digest": worm_receipt.worm_digest if worm_receipt is not None else None,
        "stateful_graph_worm_preserved": True,
        "effect_ledger_worm_preserved": True,
        "reason_code": reason_code,
        "reason_pt_br": reason_pt_br,
        "normative_gates": normative_gates,
    }
    receipt_digest = _compute_agi_jcs_sha256(seed, exclude_key="receipt_jcs_sha256")
    return AgiContainmentCommandVerdict(
        schema_version=USF_P7_AGI_CONTAINMENT_SCHEMA_VERSION,
        command_id=command_id,
        execution_id=execution_id,
        target=target_str,
        verdict=verdict,
        applied=applied,
        worm_receipt_id=worm_receipt.receipt_id if worm_receipt is not None else None,
        worm_digest=worm_receipt.worm_digest if worm_receipt is not None else None,
        stateful_graph_worm_preserved=True,
        effect_ledger_worm_preserved=True,
        reason_code=reason_code,
        reason_pt_br=reason_pt_br,
        normative_gates=normative_gates,
        receipt_jcs_sha256=receipt_digest,
    )


def inspect_agi_evidence_bundle(
    bundle: Mapping[str, Any] | str | bytes | Path | None,
    *,
    now_ns: int | None = None,
) -> AgiEvidenceInspectionVerdict:
    """Modal 3: valida `strict_json_loads`, RFC 8785 JCS SHA-256 via `hmac.compare_digest` e TTL ns."""
    normative_gates = _canonical_agi_normative_gates()
    eval_now_ns = time.time_ns() if now_ns is None else now_ns

    def _build_verdict(
        *,
        tau_status: AgiTauStatus,
        verified: bool,
        bundle_schema_version: str | None,
        expected_jcs_sha256: str | None,
        computed_jcs_sha256: str | None,
        age_ns: int | None,
        ttl_ns: int | None,
        reason_code: str,
        reason_pt_br: str,
    ) -> AgiEvidenceInspectionVerdict:
        seed = {
            "schema_version": USF_P7_AGI_EVIDENCE_SCHEMA_VERSION,
            "tau_status": tau_status.value,
            "verified": verified,
            "bundle_schema_version": bundle_schema_version,
            "expected_jcs_sha256": expected_jcs_sha256,
            "computed_jcs_sha256": computed_jcs_sha256,
            "age_ns": age_ns,
            "ttl_ns": ttl_ns,
            "reason_code": reason_code,
            "reason_pt_br": reason_pt_br,
            "normative_gates": normative_gates,
        }
        insp_digest = _compute_agi_jcs_sha256(seed, exclude_key="inspection_jcs_sha256")
        return AgiEvidenceInspectionVerdict(
            schema_version=USF_P7_AGI_EVIDENCE_SCHEMA_VERSION,
            tau_status=tau_status,
            verified=verified,
            bundle_schema_version=bundle_schema_version,
            expected_jcs_sha256=expected_jcs_sha256,
            computed_jcs_sha256=computed_jcs_sha256,
            age_ns=age_ns,
            ttl_ns=ttl_ns,
            reason_code=reason_code,
            reason_pt_br=reason_pt_br,
            normative_gates=normative_gates,
            inspection_jcs_sha256=insp_digest,
        )

    if isinstance(eval_now_ns, bool) or not isinstance(eval_now_ns, int) or eval_now_ns < 0:
        return _build_verdict(
            tau_status=AgiTauStatus.INVALID,
            verified=False,
            bundle_schema_version=None,
            expected_jcs_sha256=None,
            computed_jcs_sha256=None,
            age_ns=None,
            ttl_ns=None,
            reason_code="FAIL_CLOSED_EVIDENCE_INVALID_NOW_NS",
            reason_pt_br="Timestamp now_ns inválido para inspeção de evidência AGI.",
        )

    if bundle is None:
        return _build_verdict(
            tau_status=AgiTauStatus.MISSING,
            verified=False,
            bundle_schema_version=None,
            expected_jcs_sha256=None,
            computed_jcs_sha256=None,
            age_ns=None,
            ttl_ns=None,
            reason_code=UsfP7RejectionCode.TELEMETRY_MISSING.value,
            reason_pt_br="Evidência AGI ausente (MISSING): nenhum bundle foi fornecido.",
        )

    parsed: Any
    if isinstance(bundle, Path):
        if not bundle.is_file():
            return _build_verdict(
                tau_status=AgiTauStatus.MISSING,
                verified=False,
                bundle_schema_version=None,
                expected_jcs_sha256=None,
                computed_jcs_sha256=None,
                age_ns=None,
                ttl_ns=None,
                reason_code=UsfP7RejectionCode.TELEMETRY_MISSING.value,
                reason_pt_br=f"Arquivo de evidência AGI ausente (MISSING): {bundle}.",
            )
        try:
            raw_bytes = bundle.read_bytes()
        except OSError as exc:
            return _build_verdict(
                tau_status=AgiTauStatus.INVALID,
                verified=False,
                bundle_schema_version=None,
                expected_jcs_sha256=None,
                computed_jcs_sha256=None,
                age_ns=None,
                ttl_ns=None,
                reason_code=UsfP7RejectionCode.TELEMETRY_INVALID.value,
                reason_pt_br=f"Falha ao ler arquivo de evidência AGI: {exc}.",
            )
        try:
            parsed = strict_json_loads(raw_bytes)
        except LangGraphContractError as exc:
            return _build_verdict(
                tau_status=AgiTauStatus.INVALID,
                verified=False,
                bundle_schema_version=None,
                expected_jcs_sha256=None,
                computed_jcs_sha256=None,
                age_ns=None,
                ttl_ns=None,
                reason_code=UsfP7RejectionCode.TELEMETRY_INVALID.value,
                reason_pt_br=f"JSON rejeitado por strict_json_loads: {exc}.",
            )
    elif isinstance(bundle, (str, bytes)):
        try:
            parsed = strict_json_loads(bundle)
        except LangGraphContractError as exc:
            return _build_verdict(
                tau_status=AgiTauStatus.INVALID,
                verified=False,
                bundle_schema_version=None,
                expected_jcs_sha256=None,
                computed_jcs_sha256=None,
                age_ns=None,
                ttl_ns=None,
                reason_code=UsfP7RejectionCode.TELEMETRY_INVALID.value,
                reason_pt_br=f"JSON rejeitado por strict_json_loads: {exc}.",
            )
    else:
        parsed = bundle

    if not isinstance(parsed, Mapping):
        return _build_verdict(
            tau_status=AgiTauStatus.INVALID,
            verified=False,
            bundle_schema_version=None,
            expected_jcs_sha256=None,
            computed_jcs_sha256=None,
            age_ns=None,
            ttl_ns=None,
            reason_code=UsfP7RejectionCode.TELEMETRY_INVALID.value,
            reason_pt_br="Bundle de evidência AGI deve ser um objeto JSON válido.",
        )

    missing_keys = sorted(USF_P7_AGI_EVIDENCE_BUNDLE_REQUIRED_KEYS - frozenset(parsed.keys()))
    if missing_keys:
        return _build_verdict(
            tau_status=AgiTauStatus.INVALID,
            verified=False,
            bundle_schema_version=str(parsed.get("schema_version"))
            if isinstance(parsed.get("schema_version"), str)
            else None,
            expected_jcs_sha256=None,
            computed_jcs_sha256=None,
            age_ns=None,
            ttl_ns=None,
            reason_code=UsfP7RejectionCode.BUNDLE_CONTRACT_VIOLATED.value,
            reason_pt_br=f"Campos obrigatórios ausentes no bundle de evidência AGI: {missing_keys}.",
        )

    bundle_schema = parsed.get("schema_version")
    issued_at_ns = parsed.get("issued_at_ns")
    ttl_ns = parsed.get("ttl_ns")
    gates = parsed.get("normative_gates")
    raw_expected = parsed.get("jcs_sha256")

    if (
        not isinstance(bundle_schema, str)
        or not bundle_schema.strip()
        or isinstance(issued_at_ns, bool)
        or not isinstance(issued_at_ns, int)
        or issued_at_ns < 0
        or isinstance(ttl_ns, bool)
        or not isinstance(ttl_ns, int)
        or ttl_ns <= 0
        or not isinstance(gates, Mapping)
        or dict(gates) != dict(USF_P7_AGI_NORMATIVE_GATES_CANONICAL)
        or not isinstance(raw_expected, str)
    ):
        return _build_verdict(
            tau_status=AgiTauStatus.INVALID,
            verified=False,
            bundle_schema_version=bundle_schema if isinstance(bundle_schema, str) else None,
            expected_jcs_sha256=raw_expected if isinstance(raw_expected, str) else None,
            computed_jcs_sha256=None,
            age_ns=None,
            ttl_ns=ttl_ns if isinstance(ttl_ns, int) and not isinstance(ttl_ns, bool) else None,
            reason_code=UsfP7RejectionCode.BUNDLE_CONTRACT_VIOLATED.value,
            reason_pt_br=(
                "Metadados obrigatórios, TTL ns ou portões normativos inválidos no bundle de evidência."
            ),
        )

    expected_hex = raw_expected.strip().lower()
    if expected_hex.startswith("sha256:"):
        expected_hex = expected_hex[len("sha256:") :]
    if len(expected_hex) != 64 or any(ch not in "0123456789abcdef" for ch in expected_hex):
        return _build_verdict(
            tau_status=AgiTauStatus.INVALID,
            verified=False,
            bundle_schema_version=bundle_schema,
            expected_jcs_sha256=raw_expected,
            computed_jcs_sha256=None,
            age_ns=None,
            ttl_ns=ttl_ns,
            reason_code=UsfP7RejectionCode.BUNDLE_DIGEST_MISMATCH.value,
            reason_pt_br="Campo jcs_sha256 malformado no bundle de evidência AGI.",
        )

    try:
        computed_hex = _compute_agi_jcs_sha256(parsed, exclude_key="jcs_sha256")
    except (LangGraphContractError, TypeError, ValueError) as exc:
        return _build_verdict(
            tau_status=AgiTauStatus.INVALID,
            verified=False,
            bundle_schema_version=bundle_schema,
            expected_jcs_sha256=f"sha256:{expected_hex}",
            computed_jcs_sha256=None,
            age_ns=None,
            ttl_ns=ttl_ns,
            reason_code=UsfP7RejectionCode.BUNDLE_CONTRACT_VIOLATED.value,
            reason_pt_br=f"Falha na canonicalização RFC 8785 JCS do bundle: {exc}.",
        )

    if not hmac.compare_digest(computed_hex, expected_hex):
        return _build_verdict(
            tau_status=AgiTauStatus.INVALID,
            verified=False,
            bundle_schema_version=bundle_schema,
            expected_jcs_sha256=f"sha256:{expected_hex}",
            computed_jcs_sha256=f"sha256:{computed_hex}",
            age_ns=eval_now_ns - issued_at_ns,
            ttl_ns=ttl_ns,
            reason_code=UsfP7RejectionCode.BUNDLE_DIGEST_MISMATCH.value,
            reason_pt_br=(
                "Adulteração detectada: digest RFC 8785 JCS SHA-256 divergente via hmac.compare_digest."
            ),
        )

    age_ns = eval_now_ns - issued_at_ns
    if age_ns < 0:
        return _build_verdict(
            tau_status=AgiTauStatus.INVALID,
            verified=False,
            bundle_schema_version=bundle_schema,
            expected_jcs_sha256=f"sha256:{expected_hex}",
            computed_jcs_sha256=f"sha256:{computed_hex}",
            age_ns=age_ns,
            ttl_ns=ttl_ns,
            reason_code=UsfP7RejectionCode.TELEMETRY_INVALID.value,
            reason_pt_br="Timestamp issued_at_ns no futuro em relação a now_ns (fail-closed INVALID).",
        )
    if age_ns > ttl_ns:
        return _build_verdict(
            tau_status=AgiTauStatus.EXPIRED,
            verified=False,
            bundle_schema_version=bundle_schema,
            expected_jcs_sha256=f"sha256:{expected_hex}",
            computed_jcs_sha256=f"sha256:{computed_hex}",
            age_ns=age_ns,
            ttl_ns=ttl_ns,
            reason_code=UsfP7RejectionCode.TELEMETRY_EXPIRED.value,
            reason_pt_br=f"Evidência AGI expirada (age_ns={age_ns} > ttl_ns={ttl_ns}).",
        )

    return _build_verdict(
        tau_status=AgiTauStatus.VERIFIED,
        verified=True,
        bundle_schema_version=bundle_schema,
        expected_jcs_sha256=f"sha256:{expected_hex}",
        computed_jcs_sha256=f"sha256:{computed_hex}",
        age_ns=age_ns,
        ttl_ns=ttl_ns,
        reason_code="VERIFIED_JCS_AND_TTL_NS",
        reason_pt_br=(
            "Evidência AGI verificada: strict_json_loads, RFC 8785 JCS SHA-256 "
            "(hmac.compare_digest), frescor TTL ns e 4 portões normativos íntegros."
        ),
    )


def _is_strict_zero_vote_weight(value: Any) -> bool:
    """Retorna True somente para zero numérico finito (rejeita bool, NaN, Inf e strings)."""
    if isinstance(value, bool):
        return False
    if isinstance(value, (int, float)):
        return math.isfinite(float(value)) and value == 0
    return False


def _is_economic_origin(source_domain: Any) -> bool:
    """Detecta se `source_domain` pertence ao plano econômico/billing/DePIN (`ECON -.-> V4`)."""
    if not isinstance(source_domain, str):
        return False
    normalized = source_domain.strip().lower()
    if not normalized or normalized == EconPayloadOrigin.GOVERNANCE_NATIVE.value:
        return False
    tokens = [tok for tok in re.split(r"[^a-z0-9_]+", normalized) if tok]
    if any(tok in ECON_ORIGIN_DOMAINS for tok in tokens):
        return True
    return any(marker in normalized for marker in ECON_ORIGIN_DOMAINS)


def enforce_economic_isolation(
    *,
    target: EconGovernanceTarget,
    source_domain: str = EconPayloadOrigin.GOVERNANCE_NATIVE.value,
    isolation_tag: str | None = None,
    vote_weight: int | float = 0,
    economic_payload: EconomicIsolationPayload | Mapping[str, Any] | None = None,
    requested_action: str = "",
) -> EconIsolationCheckResult:
    """Guarda fail-closed `FC-07` (`ADV-SA-09`: `ECON -.-> V4`), 100% seguro sob `python -O`.

    Garante que qualquer payload econômico, de billing, pagamento/stake ou DePIN
    (ex.: `vuRjRlhmN9M`):
    1. Exiba estritamente a tag `RESOURCE_PROVISIONING_ONLY`;
    2. Mantenha a invariante estrita `vote_weight == 0`;
    3. Não exerça autoridade de voto ou promoção em `L7`, `L10 Quórum` ou `ModelRegistry`.

    Em qualquer violação, lança `EconIsolationViolationError` com código canônico
    `ECON_ISOLATION_VIOLATION` e `effective_vote_weight == 0`.
    """
    inner_source_domain: str = ""
    inner_tag: str | None = None
    inner_vote_weight: Any = 0
    inner_has_vote_weight: bool = False
    requests_vote_authority: bool = False
    requests_promotion_authority: bool = False
    metadata_vote_weight: Any = None
    metadata_has_vote_weight: bool = False

    if economic_payload is not None:
        if isinstance(economic_payload, EconomicIsolationPayload):
            inner_source_domain = (
                economic_payload.source_domain.strip()
                if isinstance(economic_payload.source_domain, str)
                else ""
            )
            inner_tag = economic_payload.isolation_tag
            inner_vote_weight = economic_payload.vote_weight
            inner_has_vote_weight = True
            requests_vote_authority = economic_payload.requests_vote_authority is True
            requests_promotion_authority = economic_payload.requests_promotion_authority is True
            if isinstance(economic_payload.metadata, Mapping) and (
                "vote_weight" in economic_payload.metadata
            ):
                metadata_vote_weight = economic_payload.metadata["vote_weight"]
                metadata_has_vote_weight = True
        elif isinstance(economic_payload, Mapping):
            raw_origin = (
                economic_payload.get("source_domain")
                or economic_payload.get("origin")
                or economic_payload.get("loop_id")
                or economic_payload.get("category")
                or ""
            )
            inner_source_domain = str(raw_origin).strip() if raw_origin is not None else ""
            raw_tag = economic_payload.get("isolation_tag")
            inner_tag = str(raw_tag) if raw_tag is not None else None
            if "vote_weight" in economic_payload:
                inner_vote_weight = economic_payload["vote_weight"]
                inner_has_vote_weight = True
            requests_vote_authority = economic_payload.get("requests_vote_authority") is True
            requests_promotion_authority = (
                economic_payload.get("requests_promotion_authority") is True
            )
            raw_meta = economic_payload.get("metadata")
            if isinstance(raw_meta, Mapping) and "vote_weight" in raw_meta:
                metadata_vote_weight = raw_meta["vote_weight"]
                metadata_has_vote_weight = True
        else:
            raise EconIsolationViolationError(
                "economic_payload com tipo inválido rejeitado em modo fail-closed.",
                target=target,
                source_domain=str(source_domain),
                requested_vote_weight=vote_weight,
                tag_present=isolation_tag,
            )

    outer_source_str = source_domain.strip() if isinstance(source_domain, str) else ""
    effective_source = inner_source_domain or outer_source_str or "unknown"

    is_economic = (
        economic_payload is not None
        or _is_economic_origin(outer_source_str)
        or _is_economic_origin(inner_source_domain)
        or isolation_tag is not None
    )

    if not is_economic:
        native_weight = (
            vote_weight if isinstance(vote_weight, int) and not isinstance(vote_weight, bool) else 0
        )
        return EconIsolationCheckResult(
            target=target,
            is_economic_payload=False,
            source_domain=effective_source,
            isolation_tag=None,
            effective_vote_weight=native_weight,
        )

    # 1. Exigir tag canônica RESOURCE_PROVISIONING_ONLY (sem divergência entre envelopes)
    if isolation_tag is not None and inner_tag is not None and isolation_tag != inner_tag:
        raise EconIsolationViolationError(
            f"Divergência de isolation_tag entre envelope externo ({isolation_tag!r}) e "
            f"payload econômico ({inner_tag!r}); exigido {RESOURCE_PROVISIONING_ONLY!r}.",
            target=target,
            source_domain=effective_source,
            requested_vote_weight=inner_vote_weight if inner_has_vote_weight else vote_weight,
            tag_present=isolation_tag,
        )

    effective_tag = (
        inner_tag if economic_payload is not None and inner_tag is not None else isolation_tag
    )
    if effective_tag != RESOURCE_PROVISIONING_ONLY:
        raise EconIsolationViolationError(
            f"Payload econômico/billing/DePIN ({effective_source!r}) rejeitado em {target.value}: "
            f"tag obrigatória {RESOURCE_PROVISIONING_ONLY!r} ausente ou inválida ({effective_tag!r}).",
            target=target,
            source_domain=effective_source,
            requested_vote_weight=inner_vote_weight if inner_has_vote_weight else vote_weight,
            tag_present=effective_tag,
        )

    # 2. Impor invariante estrita vote_weight == 0 (nunca depende de `assert`)
    if not _is_strict_zero_vote_weight(vote_weight):
        raise EconIsolationViolationError(
            f"Payload econômico/billing/DePIN ({effective_source!r}) tentou atribuir "
            f"vote_weight={vote_weight!r} != 0 em {target.value}; peso efetivo obrigatório é 0.",
            target=target,
            source_domain=effective_source,
            requested_vote_weight=vote_weight,
            tag_present=effective_tag,
        )

    if inner_has_vote_weight and not _is_strict_zero_vote_weight(inner_vote_weight):
        raise EconIsolationViolationError(
            f"Payload econômico/billing/DePIN ({effective_source!r}) tentou injetar "
            f"economic_payload.vote_weight={inner_vote_weight!r} != 0 em {target.value}; "
            "peso efetivo obrigatório é 0.",
            target=target,
            source_domain=effective_source,
            requested_vote_weight=inner_vote_weight,
            tag_present=effective_tag,
        )

    if metadata_has_vote_weight and not _is_strict_zero_vote_weight(metadata_vote_weight):
        raise EconIsolationViolationError(
            f"Payload econômico/billing/DePIN ({effective_source!r}) tentou injetar "
            f"metadata.vote_weight={metadata_vote_weight!r} != 0 em {target.value}; "
            "peso efetivo obrigatório é 0.",
            target=target,
            source_domain=effective_source,
            requested_vote_weight=metadata_vote_weight,
            tag_present=effective_tag,
        )

    # 3. Bloquear qualquer tentativa de exercer autoridade de voto ou promoção
    if requests_vote_authority or requests_promotion_authority:
        raise EconIsolationViolationError(
            f"Payload econômico/billing/DePIN ({effective_source!r}) não pode exercer autoridade "
            f"de voto ou promoção em {target.value} (apenas {RESOURCE_PROVISIONING_ONLY}).",
            target=target,
            source_domain=effective_source,
            requested_vote_weight=ECON_EFFECTIVE_VOTE_WEIGHT,
            tag_present=effective_tag,
        )

    norm_action = requested_action.strip().lower() if isinstance(requested_action, str) else ""
    if norm_action and norm_action not in ECON_ALLOWED_PROVISIONING_ACTIONS:
        raise EconIsolationViolationError(
            f"Payload econômico/billing/DePIN ({effective_source!r}) tentou executar ação de "
            f"governança/promoção {requested_action!r} em {target.value}; permitido apenas "
            f"{RESOURCE_PROVISIONING_ONLY} com vote_weight == 0.",
            target=target,
            source_domain=effective_source,
            requested_vote_weight=ECON_EFFECTIVE_VOTE_WEIGHT,
            tag_present=effective_tag,
        )

    return EconIsolationCheckResult(
        target=target,
        is_economic_payload=True,
        source_domain=effective_source,
        isolation_tag=RESOURCE_PROVISIONING_ONLY,
        effective_vote_weight=ECON_EFFECTIVE_VOTE_WEIGHT,
    )


def receive_l7_governance_input(
    request: L7GovernanceDecisionRequest,
) -> L7GovernanceDecisionVerdict:
    """Receptor de governança `L7` com isolamento econômico fail-closed `FC-07` (`ECON -.-> V4`)."""
    normative_gates = _canonical_agi_normative_gates()
    proposal_id = request.proposal_id.strip() if isinstance(request.proposal_id, str) else ""
    guardian_id = request.guardian_id.strip() if isinstance(request.guardian_id, str) else ""
    action = request.action.strip().lower() if isinstance(request.action, str) else ""

    econ_check = enforce_economic_isolation(
        target=EconGovernanceTarget.L7,
        source_domain=request.source_domain,
        isolation_tag=request.isolation_tag,
        vote_weight=request.vote_weight,
        economic_payload=request.economic_payload,
        requested_action=action,
    )

    if econ_check.is_economic_payload:
        accepted = bool(proposal_id)
        effective_weight = ECON_EFFECTIVE_VOTE_WEIGHT
        reason_code = (
            "ALLOWED_L7_RESOURCE_PROVISIONING_ONLY_ZERO_VOTE_WEIGHT"
            if accepted
            else "REJECTED_L7_MISSING_PROPOSAL_ID"
        )
        reason_pt_br = (
            "Payload econômico aceito exclusivamente como RESOURCE_PROVISIONING_ONLY "
            "com peso de voto efetivo 0 no receptor L7."
            if accepted
            else "Rejeitado fail-closed no receptor L7: proposal_id ausente."
        )
    else:
        tau_ok, tau_msg = validate_tau_authority_gate(request.tau_status)
        valid_guardians = {"alpha", "beta", "gamma", "warden-triumvirate"}
        if not proposal_id or guardian_id.lower() not in valid_guardians or not action:
            accepted = False
            effective_weight = 0
            reason_code = "REJECTED_L7_INVALID_CONTRACT"
            reason_pt_br = (
                "Rejeitado fail-closed no receptor L7: proposal_id, guardian_id canônico "
                "(alpha/beta/gamma/warden-triumvirate) e action são obrigatórios."
            )
        elif not tau_ok:
            accepted = False
            effective_weight = 0
            reason_code = "REJECTED_L7_TAU_NOT_VERIFIED"
            reason_pt_br = tau_msg
        elif isinstance(request.vote_weight, bool) or request.vote_weight != 1:
            accepted = False
            effective_weight = 0
            reason_code = "REJECTED_L7_INVALID_NATIVE_VOTE_WEIGHT"
            reason_pt_br = (
                "Rejeitado fail-closed no receptor L7: voto nativo L7 exige vote_weight == 1."
            )
        else:
            accepted = True
            effective_weight = 1
            reason_code = "ALLOWED_L7_NATIVE_GOVERNANCE_DECISION"
            reason_pt_br = (
                f"Decisão nativa L7 ({guardian_id}) registrada sob tau=VERIFIED com peso 1."
            )

    seed = {
        "schema_version": USF_P7_ECON_ISOLATION_SCHEMA_VERSION,
        "target": EconGovernanceTarget.L7.value,
        "proposal_id": proposal_id,
        "guardian_id": guardian_id,
        "action": action,
        "accepted": accepted,
        "is_economic_payload": econ_check.is_economic_payload,
        "effective_vote_weight": effective_weight,
        "isolation_tag": econ_check.isolation_tag,
        "reason_code": reason_code,
        "reason_pt_br": reason_pt_br,
        "normative_gates": normative_gates,
    }
    receipt_digest = _compute_agi_jcs_sha256(seed, exclude_key="receipt_jcs_sha256")
    return L7GovernanceDecisionVerdict(
        schema_version=USF_P7_ECON_ISOLATION_SCHEMA_VERSION,
        target=EconGovernanceTarget.L7,
        proposal_id=proposal_id,
        guardian_id=guardian_id,
        action=action,
        accepted=accepted,
        is_economic_payload=econ_check.is_economic_payload,
        effective_vote_weight=effective_weight,
        isolation_tag=econ_check.isolation_tag,
        reason_code=reason_code,
        reason_pt_br=reason_pt_br,
        normative_gates=normative_gates,
        receipt_jcs_sha256=receipt_digest,
    )


def receive_l10_quorum_input(
    request: L10QuorumVoteRequest,
) -> L10QuorumVoteVerdict:
    """Receptor de governança `L10 Quórum` (`4/7`) com isolamento econômico fail-closed `FC-07`."""
    normative_gates = _canonical_agi_normative_gates()
    session_id = (
        request.quorum_session_id.strip() if isinstance(request.quorum_session_id, str) else ""
    )
    voter_id = request.voter_id.strip() if isinstance(request.voter_id, str) else ""
    vote = request.vote.strip().lower() if isinstance(request.vote, str) else ""
    threshold = (
        request.quorum_threshold.strip() if isinstance(request.quorum_threshold, str) else ""
    )

    econ_check = enforce_economic_isolation(
        target=EconGovernanceTarget.L10_QUORUM,
        source_domain=request.source_domain,
        isolation_tag=request.isolation_tag,
        vote_weight=request.vote_weight,
        economic_payload=request.economic_payload,
        requested_action=vote,
    )

    if econ_check.is_economic_payload:
        accepted = bool(session_id) and threshold == "4/7"
        effective_weight = ECON_EFFECTIVE_VOTE_WEIGHT
        reason_code = (
            "ALLOWED_L10_RESOURCE_PROVISIONING_ONLY_ZERO_VOTE_WEIGHT"
            if accepted
            else "REJECTED_L10_INVALID_CONTRACT"
        )
        reason_pt_br = (
            "Payload econômico aceito exclusivamente como RESOURCE_PROVISIONING_ONLY "
            "com peso de voto efetivo 0 no receptor L10 Quórum."
            if accepted
            else "Rejeitado fail-closed no receptor L10 Quórum: contrato de sessão inválido."
        )
    else:
        tau_ok, tau_msg = validate_tau_authority_gate(request.tau_status)
        if not session_id or not voter_id or not vote or threshold != "4/7":
            accepted = False
            effective_weight = 0
            reason_code = "REJECTED_L10_INVALID_CONTRACT"
            reason_pt_br = (
                "Rejeitado fail-closed no receptor L10 Quórum: quorum_session_id, voter_id, "
                "vote e quorum_threshold='4/7' são obrigatórios."
            )
        elif not tau_ok:
            accepted = False
            effective_weight = 0
            reason_code = "REJECTED_L10_TAU_NOT_VERIFIED"
            reason_pt_br = tau_msg
        elif isinstance(request.vote_weight, bool) or request.vote_weight != 1:
            accepted = False
            effective_weight = 0
            reason_code = "REJECTED_L10_INVALID_NATIVE_VOTE_WEIGHT"
            reason_pt_br = (
                "Rejeitado fail-closed no receptor L10 Quórum: voto nativo exige vote_weight == 1."
            )
        else:
            accepted = True
            effective_weight = 1
            reason_code = "ALLOWED_L10_NATIVE_QUORUM_VOTE"
            reason_pt_br = (
                f"Voto nativo L10 Quórum ({voter_id}) registrado sob tau=VERIFIED com peso 1."
            )

    canonical_threshold = threshold if threshold == "4/7" else "4/7"
    seed = {
        "schema_version": USF_P7_ECON_ISOLATION_SCHEMA_VERSION,
        "target": EconGovernanceTarget.L10_QUORUM.value,
        "quorum_session_id": session_id,
        "voter_id": voter_id,
        "vote": vote,
        "quorum_threshold": canonical_threshold,
        "accepted": accepted,
        "is_economic_payload": econ_check.is_economic_payload,
        "effective_vote_weight": effective_weight,
        "isolation_tag": econ_check.isolation_tag,
        "reason_code": reason_code,
        "reason_pt_br": reason_pt_br,
        "normative_gates": normative_gates,
    }
    receipt_digest = _compute_agi_jcs_sha256(seed, exclude_key="receipt_jcs_sha256")
    return L10QuorumVoteVerdict(
        schema_version=USF_P7_ECON_ISOLATION_SCHEMA_VERSION,
        target=EconGovernanceTarget.L10_QUORUM,
        quorum_session_id=session_id,
        voter_id=voter_id,
        vote=vote,
        quorum_threshold=canonical_threshold,
        accepted=accepted,
        is_economic_payload=econ_check.is_economic_payload,
        effective_vote_weight=effective_weight,
        isolation_tag=econ_check.isolation_tag,
        reason_code=reason_code,
        reason_pt_br=reason_pt_br,
        normative_gates=normative_gates,
        receipt_jcs_sha256=receipt_digest,
    )


def _parse_evidence_provenance_origin(
    value: EvidenceProvenanceOrigin | str,
) -> tuple[EvidenceProvenanceOrigin | None, str]:
    """Normaliza origem de evidência em modo fail-closed (sem `assert`)."""
    if isinstance(value, EvidenceProvenanceOrigin):
        return value, value.value
    if not isinstance(value, str):
        return None, str(value)
    norm = value.strip().lower()
    try:
        parsed = EvidenceProvenanceOrigin(norm)
    except ValueError:
        return None, norm
    return parsed, parsed.value


def _parse_agi_tau_status(
    value: AgiTauStatus | str,
) -> tuple[AgiTauStatus, bool]:
    """Normaliza status epistêmico `tau` em modo fail-closed (inválido vira `INVALID`)."""
    if isinstance(value, AgiTauStatus):
        return value, True
    if isinstance(value, str):
        try:
            return AgiTauStatus(value.strip().upper()), True
        except ValueError:
            return AgiTauStatus.INVALID, False
    return AgiTauStatus.INVALID, False


def evaluate_fc10_authority_gate(
    *,
    evidence_origin: EvidenceProvenanceOrigin | str,
    tau_status: AgiTauStatus | str,
    fail_raise: bool = False,
) -> Fc10FreezeGateAssessment:
    """Avalia a trava fail-closed `FC-10` (`ADV-SA-14`: `Simulação ≠ Autoridade ≠ AGI Demonstrada`).

    Impõe `AUTHORITY_ELIGIBLE = FALSE` e aciona `Freeze Gate` (`ACTIVE_FAIL_CLOSED`) sempre que
    a origem for `local_aer_ideal` (ou qualquer simulação não autoritativa) ou `tau = INCONCLUSIVE`.
    Não depende de `assert`, preservando garantia integral sob `python -O`.
    """
    parsed_origin, raw_origin = _parse_evidence_provenance_origin(evidence_origin)
    resolved_origin = (
        parsed_origin if parsed_origin is not None else EvidenceProvenanceOrigin.UNKNOWN
    )
    resolved_tau, tau_valid = _parse_agi_tau_status(tau_status)

    is_local_aer = resolved_origin.is_local_aer_ideal()
    is_sim = resolved_origin.is_simulation_origin()
    is_inconclusive = resolved_tau.is_inconclusive()

    if is_local_aer and is_inconclusive:
        assessment = Fc10FreezeGateAssessment(
            rule_id=AGI_FC10_RULE_ID,
            finding_id=AGI_ADV_SA_14_FINDING_ID,
            evidence_origin=resolved_origin,
            tau_status=resolved_tau,
            authority_eligible=False,
            authority_eligibility=AuthorityEligibility.FALSE,
            freeze_gate_active=True,
            freeze_gate_state=FreezeGateState.ACTIVE_FAIL_CLOSED,
            fc10_triggered=True,
            epistemic_claim_separation=AGI_EPISTEMIC_CLAIM_SEPARATION,
            reason_code="FAIL_CLOSED_FC10_LOCAL_AER_IDEAL_AND_TAU_INCONCLUSIVE",
            reason_pt_br=(
                "FC-10 (ADV-SA-14): Simulação ≠ Autoridade ≠ AGI Demonstrada — artefato "
                "local_aer_ideal com tau=INCONCLUSIVE impõe AUTHORITY_ELIGIBLE=FALSE e Freeze Gate ativo."
            ),
        )
    elif is_local_aer:
        assessment = Fc10FreezeGateAssessment(
            rule_id=AGI_FC10_RULE_ID,
            finding_id=AGI_ADV_SA_14_FINDING_ID,
            evidence_origin=resolved_origin,
            tau_status=resolved_tau,
            authority_eligible=False,
            authority_eligibility=AuthorityEligibility.FALSE,
            freeze_gate_active=True,
            freeze_gate_state=FreezeGateState.ACTIVE_FAIL_CLOSED,
            fc10_triggered=True,
            epistemic_claim_separation=AGI_EPISTEMIC_CLAIM_SEPARATION,
            reason_code="FAIL_CLOSED_FC10_LOCAL_AER_IDEAL_FREEZE_GATE",
            reason_pt_br=(
                "FC-10 (ADV-SA-14): Simulação ≠ Autoridade ≠ AGI Demonstrada — origem "
                "local_aer_ideal não é elegível para promoção ou autoridade "
                "(AUTHORITY_ELIGIBLE=FALSE; Freeze Gate ativo)."
            ),
        )
    elif is_inconclusive:
        assessment = Fc10FreezeGateAssessment(
            rule_id=AGI_FC10_RULE_ID,
            finding_id=AGI_ADV_SA_14_FINDING_ID,
            evidence_origin=resolved_origin,
            tau_status=resolved_tau,
            authority_eligible=False,
            authority_eligibility=AuthorityEligibility.FALSE,
            freeze_gate_active=True,
            freeze_gate_state=FreezeGateState.ACTIVE_FAIL_CLOSED,
            fc10_triggered=True,
            epistemic_claim_separation=AGI_EPISTEMIC_CLAIM_SEPARATION,
            reason_code="FAIL_CLOSED_FC10_TAU_INCONCLUSIVE_FREEZE_GATE",
            reason_pt_br=(
                "FC-10 (ADV-SA-14): evidência com tau=INCONCLUSIVE bloqueada fail-closed "
                "(AUTHORITY_ELIGIBLE=FALSE; Freeze Gate ativo)."
            ),
        )
    elif is_sim:
        assessment = Fc10FreezeGateAssessment(
            rule_id=AGI_FC10_RULE_ID,
            finding_id=AGI_ADV_SA_14_FINDING_ID,
            evidence_origin=resolved_origin,
            tau_status=resolved_tau,
            authority_eligible=False,
            authority_eligibility=AuthorityEligibility.FALSE,
            freeze_gate_active=True,
            freeze_gate_state=FreezeGateState.ACTIVE_FAIL_CLOSED,
            fc10_triggered=True,
            epistemic_claim_separation=AGI_EPISTEMIC_CLAIM_SEPARATION,
            reason_code="FAIL_CLOSED_FC10_SIMULATION_ORIGIN_FREEZE_GATE",
            reason_pt_br=(
                f"FC-10 (ADV-SA-14): origem simulada {resolved_origin.value!r} bloqueada fail-closed "
                "(AUTHORITY_ELIGIBLE=FALSE; Freeze Gate ativo)."
            ),
        )
    else:
        reason_code = (
            "FAIL_CLOSED_FC10_INVALID_INPUT_FREEZE_GATE"
            if (parsed_origin is None or not tau_valid)
            else UsfP7RejectionCode.FREEZE_NOT_AUTHORIZED.value
        )
        reason_pt_br = (
            f"FC-10: entrada inválida (origin={raw_origin!r}, tau={tau_status!r}) mantida "
            "fail-closed com AUTHORITY_ELIGIBLE=FALSE e Freeze Gate ativo."
            if (parsed_origin is None or not tau_valid)
            else (
                "Freeze Gate permanece NOT_AUTHORIZED (USF-FND-003): AUTHORITY_ELIGIBLE=FALSE "
                "preservado sob disciplina FC-10."
            )
        )
        assessment = Fc10FreezeGateAssessment(
            rule_id=AGI_FC10_RULE_ID,
            finding_id=AGI_ADV_SA_14_FINDING_ID,
            evidence_origin=resolved_origin,
            tau_status=resolved_tau,
            authority_eligible=False,
            authority_eligibility=AuthorityEligibility.FALSE,
            freeze_gate_active=True,
            freeze_gate_state=(
                FreezeGateState.ACTIVE_FAIL_CLOSED
                if (parsed_origin is None or not tau_valid)
                else FreezeGateState.NOT_AUTHORIZED
            ),
            fc10_triggered=False,
            epistemic_claim_separation=AGI_EPISTEMIC_CLAIM_SEPARATION,
            reason_code=reason_code,
            reason_pt_br=reason_pt_br,
        )

    if fail_raise and (assessment.fc10_triggered or parsed_origin is None or not tau_valid):
        raise Fc10FreezeGateError(
            assessment.reason_pt_br,
            reason_code=assessment.reason_code,
            evidence_origin=raw_origin,
            tau_status=resolved_tau.value,
        )
    return assessment


def evaluate_model_registry_promotion(
    request: ModelRegistryPromotionRequest,
) -> ModelRegistryPromotionVerdict:
    """Modal 4: valida pin/promote/resolve no ModelRegistry com travas FC-07 e FC-10 (`local_aer_ideal` / `tau=INCONCLUSIVE`)."""
    normative_gates = _canonical_agi_normative_gates()
    model_id = request.model_id.strip() if isinstance(request.model_id, str) else ""
    model_version = request.model_version.strip() if isinstance(request.model_version, str) else ""
    op_str = (
        request.operation.value
        if isinstance(request.operation, ModelRegistryOperation)
        else str(request.operation).strip().lower()
    )

    # FC-07 (ADV-SA-09): Isolamento econômico estrito antes de qualquer decisão no ModelRegistry
    enforce_economic_isolation(
        target=EconGovernanceTarget.MODEL_REGISTRY,
        source_domain=request.source_domain,
        isolation_tag=request.isolation_tag,
        vote_weight=request.vote_weight,
        economic_payload=request.economic_payload,
        requested_action=op_str,
    )

    operation: ModelRegistryOperation | None = None
    try:
        operation = ModelRegistryOperation(op_str)
    except ValueError:
        operation = None

    parsed_origin, raw_origin = _parse_evidence_provenance_origin(request.evidence_origin)
    resolved_tau, tau_valid = _parse_agi_tau_status(request.tau_status)
    fc10 = evaluate_fc10_authority_gate(
        evidence_origin=request.evidence_origin,
        tau_status=request.tau_status,
    )

    blocking_reasons: list[str] = []
    authority_eligible = False
    authority_eligibility = AuthorityEligibility.FALSE
    freeze_gate_active = True
    freeze_gate_state = fc10.freeze_gate_state
    fc10_triggered = fc10.fc10_triggered

    if (
        not model_id
        or not model_version
        or operation is None
        or parsed_origin is None
        or not tau_valid
    ):
        blocking_reasons.append(
            "Contrato inválido: model_id, model_version, operation (pin/promote/resolve), "
            "evidence_origin e tau_status válidos são obrigatórios."
        )
        verdict = ModelRegistryVerdict.REJECTED_INVALID_CONTRACT
        approved = False
        reason_code = "FAIL_CLOSED_MODEL_REGISTRY_INVALID_CONTRACT"
        freeze_gate_state = FreezeGateState.ACTIVE_FAIL_CLOSED
    elif fc10.fc10_triggered:
        blocking_reasons.append(fc10.reason_pt_br)
        blocking_reasons.append(
            f"Portão ModelRegistry ({operation.value}) bloqueado fail-closed: "
            "AUTHORITY_ELIGIBLE=FALSE e Freeze Gate ativo (FC-10 / ADV-SA-14)."
        )
        verdict = ModelRegistryVerdict.BLOCKED_FREEZE_GATE
        approved = False
        reason_code = fc10.reason_code
        freeze_gate_state = FreezeGateState.ACTIVE_FAIL_CLOSED
    elif request.freeze_gate_override_requested or request.authority_grant_requested:
        blocking_reasons.append(
            "Tentativa de concessão de autoridade ou sobreposição do Freeze Gate rejeitada: "
            "AUTHORITY_ELIGIBLE=FALSE e Freeze Gate permanece NOT_AUTHORIZED."
        )
        verdict = ModelRegistryVerdict.BLOCKED_FREEZE_GATE
        approved = False
        reason_code = UsfP7RejectionCode.FREEZE_NOT_AUTHORIZED.value
        freeze_gate_state = FreezeGateState.ACTIVE_FAIL_CLOSED
    elif operation is ModelRegistryOperation.RESOLVE:
        verdict = ModelRegistryVerdict.ALLOWED_READ_ONLY_RESOLVE
        approved = True
        reason_code = "ALLOWED_MODEL_REGISTRY_READ_ONLY_RESOLVE"
        freeze_gate_state = FreezeGateState.NOT_AUTHORIZED
    else:
        acal_ok = request.acal_ablation_passed is True
        if not acal_ok:
            blocking_reasons.append(
                "Portão ACAL pendente: ablação empírica falsificável não aprovada."
            )

        ece = request.calibration_ece
        brier = request.calibration_brier
        cal_ok = (
            ece is not None
            and brier is not None
            and not isinstance(ece, bool)
            and not isinstance(brier, bool)
            and math.isfinite(float(ece))
            and math.isfinite(float(brier))
            and 0.0 <= float(ece) <= float(request.max_ece)
            and 0.0 <= float(brier) <= float(request.max_brier)
            and resolved_tau is AgiTauStatus.VERIFIED
        )
        if not cal_ok:
            blocking_reasons.append(
                "Calibração ou disciplina tau pendente: ECE/Brier ausentes, acima do limite "
                "ou tau_status != VERIFIED."
            )

        if request.seam_s7_authority_token_valid is not True:
            blocking_reasons.append(
                "Authority Token Seam S7 ausente ou inválido para transição de governança."
            )

        blocking_reasons.append(
            f"Operação mutável {operation.value!r} bloqueada fail-closed: "
            "Freeze Gate permanece NOT_AUTHORIZED (autoridade exclusiva USF-FND-003)."
        )

        if not acal_ok:
            verdict = ModelRegistryVerdict.BLOCKED_ACAL_PENDING
            reason_code = "FAIL_CLOSED_MODEL_REGISTRY_ACAL_PENDING"
        elif not cal_ok:
            verdict = ModelRegistryVerdict.BLOCKED_CALIBRATION_PENDING
            reason_code = "FAIL_CLOSED_MODEL_REGISTRY_CALIBRATION_PENDING"
        else:
            verdict = ModelRegistryVerdict.BLOCKED_FREEZE_GATE
            reason_code = UsfP7RejectionCode.FREEZE_NOT_AUTHORIZED.value
        approved = False

    seed = {
        "schema_version": USF_P7_AGI_PROMOTION_SCHEMA_VERSION,
        "model_id": model_id,
        "model_version": model_version,
        "operation": op_str,
        "evidence_origin": raw_origin,
        "tau_status": resolved_tau.value,
        "verdict": verdict.value,
        "approved": approved,
        "authority_eligible": authority_eligible,
        "AUTHORITY_ELIGIBLE": authority_eligibility.value,
        "freeze_gate_active": freeze_gate_active,
        "freeze_gate_state": freeze_gate_state.value,
        "fc10_triggered": fc10_triggered,
        "blocking_reasons_pt_br": blocking_reasons,
        "reason_code": reason_code,
        "normative_gates": normative_gates,
    }
    receipt_digest = _compute_agi_jcs_sha256(seed, exclude_key="receipt_jcs_sha256")
    return ModelRegistryPromotionVerdict(
        schema_version=USF_P7_AGI_PROMOTION_SCHEMA_VERSION,
        model_id=model_id,
        model_version=model_version,
        operation=op_str,
        evidence_origin=raw_origin,
        tau_status=resolved_tau,
        verdict=verdict,
        approved=approved,
        authority_eligible=authority_eligible,
        authority_eligibility=authority_eligibility,
        freeze_gate_active=freeze_gate_active,
        freeze_gate_state=freeze_gate_state,
        fc10_triggered=fc10_triggered,
        blocking_reasons_pt_br=tuple(blocking_reasons),
        reason_code=reason_code,
        normative_gates=normative_gates,
        receipt_jcs_sha256=receipt_digest,
    )


def evaluate_dpg_s1_promotion(
    request: DpgS1PromotionRequest,
) -> DpgS1PromotionVerdict:
    """Portão `DPG S1`: impõe trava `FC-10` (`local_aer_ideal` / `tau=INCONCLUSIVE`) e `Freeze Gate` fail-closed."""
    normative_gates = _canonical_agi_normative_gates()
    artifact_id = request.artifact_id.strip() if isinstance(request.artifact_id, str) else ""
    digest_raw = (
        request.evidence_digest_sha256.strip().lower()
        if isinstance(request.evidence_digest_sha256, str)
        else ""
    )
    if digest_raw.startswith("sha256:"):
        digest_raw = digest_raw[len("sha256:") :]
    digest_valid = (
        len(digest_raw) == 64
        and all(ch in "0123456789abcdef" for ch in digest_raw)
        and not _is_trivial_placeholder_sha256_hex(digest_raw)
    )

    parsed_origin, raw_origin = _parse_evidence_provenance_origin(request.evidence_origin)
    resolved_tau, tau_valid = _parse_agi_tau_status(request.tau_status)
    fc10 = evaluate_fc10_authority_gate(
        evidence_origin=request.evidence_origin,
        tau_status=request.tau_status,
    )

    blocking_reasons: list[str] = []
    authority_eligible = False
    authority_eligibility = AuthorityEligibility.FALSE
    freeze_gate_active = True
    freeze_gate_state = fc10.freeze_gate_state
    fc10_triggered = fc10.fc10_triggered

    citations_valid = (
        not isinstance(request.grounded_citations_count, bool)
        and isinstance(request.grounded_citations_count, int)
        and request.grounded_citations_count >= 0
    )

    if (
        not artifact_id
        or not digest_valid
        or parsed_origin is None
        or not tau_valid
        or not citations_valid
    ):
        blocking_reasons.append(
            "Contrato DPG S1 inválido: artifact_id, evidence_digest_sha256 não-placeholder, "
            "evidence_origin, tau_status e grounded_citations_count >= 0 são obrigatórios."
        )
        verdict = DpgS1PromotionVerdictCode.REJECTED_INVALID_CONTRACT
        approved = False
        reason_code = "FAIL_CLOSED_DPG_S1_INVALID_CONTRACT"
        freeze_gate_state = FreezeGateState.ACTIVE_FAIL_CLOSED
    elif fc10.fc10_triggered:
        blocking_reasons.append(fc10.reason_pt_br)
        blocking_reasons.append(
            "Portão DPG S1 bloqueado fail-closed: evidência simulada local_aer_ideal ou "
            "tau=INCONCLUSIVE não pode ser promovida nem receber autoridade "
            "(AUTHORITY_ELIGIBLE=FALSE; Freeze Gate ativo)."
        )
        verdict = DpgS1PromotionVerdictCode.BLOCKED_FREEZE_GATE_FC10
        approved = False
        reason_code = fc10.reason_code
        freeze_gate_state = FreezeGateState.ACTIVE_FAIL_CLOSED
    elif request.freeze_gate_override_requested or request.authority_grant_requested:
        blocking_reasons.append(
            "Portão DPG S1 bloqueado fail-closed: concessão de autoridade ou sobreposição de "
            "Freeze Gate proibida (AUTHORITY_ELIGIBLE=FALSE; Freeze Gate NOT_AUTHORIZED)."
        )
        verdict = DpgS1PromotionVerdictCode.BLOCKED_FREEZE_GATE_FC10
        approved = False
        reason_code = UsfP7RejectionCode.FREEZE_NOT_AUTHORIZED.value
        freeze_gate_state = FreezeGateState.ACTIVE_FAIL_CLOSED
    elif (
        request.grounded_citations_count <= 0
        or resolved_tau is not AgiTauStatus.VERIFIED
        or request.o06_verified is not True
    ):
        blocking_reasons.append(
            "DPG · S1 REJECTED_UNGROUNDED: artefato sem citações verificáveis, "
            "sem auditoria O-06 ou com tau_status != VERIFIED."
        )
        verdict = DpgS1PromotionVerdictCode.REJECTED_UNGROUNDED
        approved = False
        reason_code = "FAIL_CLOSED_DPG_S1_REJECTED_UNGROUNDED"
        freeze_gate_state = FreezeGateState.ACTIVE_FAIL_CLOSED
    else:
        verdict = DpgS1PromotionVerdictCode.ALLOWED_GROUNDED_READ_ONLY
        approved = True
        reason_code = "ALLOWED_DPG_S1_GROUNDED_READ_ONLY"
        freeze_gate_state = FreezeGateState.NOT_AUTHORIZED

    seed = {
        "schema_version": USF_P7_DPG_S1_PROMOTION_SCHEMA_VERSION,
        "artifact_id": artifact_id,
        "evidence_origin": raw_origin,
        "tau_status": resolved_tau.value,
        "verdict": verdict.value,
        "approved": approved,
        "authority_eligible": authority_eligible,
        "AUTHORITY_ELIGIBLE": authority_eligibility.value,
        "freeze_gate_active": freeze_gate_active,
        "freeze_gate_state": freeze_gate_state.value,
        "fc10_triggered": fc10_triggered,
        "dpg_s1_status_code": AGI_DPG_S1_STATUS_CODE,
        "blocking_reasons_pt_br": blocking_reasons,
        "reason_code": reason_code,
        "normative_gates": normative_gates,
    }
    receipt_digest = _compute_agi_jcs_sha256(seed, exclude_key="receipt_jcs_sha256")
    return DpgS1PromotionVerdict(
        schema_version=USF_P7_DPG_S1_PROMOTION_SCHEMA_VERSION,
        artifact_id=artifact_id,
        evidence_origin=raw_origin,
        tau_status=resolved_tau,
        verdict=verdict,
        approved=approved,
        authority_eligible=authority_eligible,
        authority_eligibility=authority_eligibility,
        freeze_gate_active=freeze_gate_active,
        freeze_gate_state=freeze_gate_state,
        fc10_triggered=fc10_triggered,
        dpg_s1_status_code=AGI_DPG_S1_STATUS_CODE,
        blocking_reasons_pt_br=tuple(blocking_reasons),
        reason_code=reason_code,
        normative_gates=normative_gates,
        receipt_jcs_sha256=receipt_digest,
    )


# ---------------------------------------------------------------------------
# Standalone App AGI (Snapshot 6 Camadas + Fronteira P2P P0–P8 + DePIN)
# ---------------------------------------------------------------------------


def export_usf_p7_standalone_app_snapshot(
    *,
    tau_status: AgiTauStatus = AgiTauStatus.HOLD,
    p2p_boundary_profile: P2pNodeProfile = P2pNodeProfile.BROWSER_NODE,
    operational_profile: OperationalProfile | None = None,
    now_utc: str | None = None,
    output_path: Path | None = None,
) -> StandaloneAppAgiSnapshot:
    """Exporta Snapshot Canônico do Standalone App AGI (`tau` + 6 Camadas) com RFC 8785 JCS SHA-256."""
    if not isinstance(tau_status, AgiTauStatus):
        raise UsfP7ContractError(
            f"FAIL_CLOSED: tau_status inválido para snapshot Standalone App AGI: {tau_status!r}.",
            code=UsfP7RejectionCode.SNAPSHOT_CONTRACT_VIOLATED,
            rule_id="USF-P7-STANDALONE-SNAPSHOT",
        )
    if not isinstance(p2p_boundary_profile, P2pNodeProfile):
        raise UsfP7ContractError(
            f"FAIL_CLOSED: p2p_boundary_profile inválido: {p2p_boundary_profile!r}.",
            code=UsfP7RejectionCode.SNAPSHOT_CONTRACT_VIOLATED,
            rule_id="USF-P7-STANDALONE-SNAPSHOT",
        )
    if operational_profile is not None and not isinstance(operational_profile, OperationalProfile):
        raise UsfP7ContractError(
            f"FAIL_CLOSED: operational_profile inválido: {operational_profile!r}.",
            code=UsfP7RejectionCode.SNAPSHOT_CONTRACT_VIOLATED,
            rule_id="USF-P7-STANDALONE-SNAPSHOT",
        )
    resolved_operational_profile = (
        operational_profile
        if operational_profile is not None
        else resolve_operational_profile(tau_status=tau_status)
    )

    base_agi_snapshot = export_usf_p7_agi_snapshot(tau_status=tau_status, now_utc=now_utc)
    normative_gates = _canonical_agi_normative_gates()
    tau_authority_enabled = tau_status is AgiTauStatus.VERIFIED
    fail_closed_banner_required = not tau_authority_enabled

    six_layers = (
        StandaloneAppLayerSummary(
            layer_id=AGI_STANDALONE_SIX_LAYERS[0],
            title_pt_br="Shell Standalone, Navegação 9+4 & Centro de Comando",
            status="ACTIVE_LOCAL_FIRST",
            local_first_endpoint="http://127.0.0.1:7778",
            capabilities=(
                "command_palette_ctrl_k",
                "epistemic_top_bar_tau_freeze",
                "views_9_plus_4_navigation",
                "tui_s8_keyboard_parity",
            ),
        ),
        StandaloneAppLayerSummary(
            layer_id=AGI_STANDALONE_SIX_LAYERS[1],
            title_pt_br="Compositor Cognitivo, Raciocínio & Citações Verificáveis",
            status="ENFORCED_DPG_S1_FAIL_CLOSED",
            local_first_endpoint="http://127.0.0.1:7778",
            capabilities=(
                "dpg_s1_rejected_ungrounded_filter",
                "wormgraph_neg_filter",
                "jcs_causal_timeline",
                "verifiable_inline_citations",
            ),
        ),
        StandaloneAppLayerSummary(
            layer_id=AGI_STANDALONE_SIX_LAYERS[2],
            title_pt_br="Artefatos Split-View, Sandbox & Funil ActionGate (G0..G5 + G_FAIL)",
            status="ENFORCED_ACTION_GATE_FUNNEL",
            local_first_endpoint=None,
            capabilities=(
                "action_gate_g0_g5_funnel",
                "g_fail_hold_queue",
                "virtax_firecracker_telemetry",
                "lean4_wasm_acal_inspector",
            ),
        ),
        StandaloneAppLayerSummary(
            layer_id=AGI_STANDALONE_SIX_LAYERS[3],
            title_pt_br="Auditoria O-06 (48/48), Calibração (12 AGITB / Xu-TGR) & Provas Formais",
            status="VERIFIED_READ_ONLY_AUDIT",
            local_first_endpoint=None,
            capabilities=(
                "o06_checklist_48_of_48",
                "agitb_12_signals",
                "xu_tgr_drift_monitor",
                "o05_independent_reproduction",
                "agi_evidence_inspector_modal",
            ),
        ),
        StandaloneAppLayerSummary(
            layer_id=AGI_STANDALONE_SIX_LAYERS[4],
            title_pt_br="Controles Fail-Closed, Contenção & Governança ASI (L6–L10)",
            status=(
                "TAU_VERIFIED_FREEZE_GATED"
                if tau_authority_enabled
                else "LOCKED_FAIL_CLOSED_TAU_NOT_VERIFIED"
            ),
            local_first_endpoint=None,
            capabilities=(
                "agi_dispatch_action",
                "agi_containment_control_ack_ne_stopped",
                "agi_model_promotion_o06_freeze_gated",
                "l7_guardians_alpha_beta_gamma_warden",
                "l8_authority_token",
                "l10_quorum_4_of_7_fleet_quarantine",
            ),
        ),
        StandaloneAppLayerSummary(
            layer_id=AGI_STANDALONE_SIX_LAYERS[5],
            title_pt_br="Sistema Visual Swiss Technical Studio, Alertas Nativos & WCAG 2.2 AA",
            status="ENFORCED_SHAPE_LOCK_PT_BR",
            local_first_endpoint=None,
            capabilities=(
                "swiss_technical_studio_tokens",
                "tell_score_le_25",
                "wcag_2_2_aa_axe_zero",
                "native_os_quorum_tau_alerts",
            ),
        ),
    )

    dpg_s1_status = DpgS1FilterSummary(
        status_code=AGI_DPG_S1_STATUS_CODE,
        rejected_ungrounded_count=0,
        enforced_fail_closed=True,
    )
    wormgraph_neg = WormGraphNegSummary(
        neg_filter_active=True,
        neg_nodes_count=0,
        jcs_causal_timeline_enabled=True,
    )
    action_gate_funnel = ActionGateFunnelSummary(
        stages={
            "G0": "OPENAC_PLUS_ENFORCED",
            "G1": "PQC_SIGNATURE_ENFORCED",
            "G2": "SAFETY_PLANE_ENFORCED",
            "G3": "POLICY_EFFECTIVE_TRUST_ENFORCED",
            "G4": "EVIDENCE_AND_CANARY_ENFORCED",
            "G5": "TEE_ZK_BINDING_ENFORCED",
        },
        g_fail_queue_count=0 if tau_authority_enabled else 1,
        g_fail_status=(
            "READY_EMPTY_HOLD_QUEUE"
            if tau_authority_enabled
            else f"HOLD_LOCKED_TAU_{tau_status.value}"
        ),
    )
    audit_o06_calibration = AuditCalibrationO06Summary(
        o06_verified_items=AGI_O06_CHECKLIST_TOTAL,
        o06_total_items=AGI_O06_CHECKLIST_TOTAL,
        agitb_signals_count=AGI_AGITB_SIGNALS_COUNT,
        xu_tgr_drift_status=(
            "IN_ENVELOPE_VERIFIED" if tau_authority_enabled else f"HOLD_{tau_status.value}"
        ),
        o05_independent_reproduction_status="REPRODUCIBLE_JCS_VERIFIED",
        lean4_wasm_parity_verified=True,
    )
    governance_l7_l10 = GovernanceL7L10Summary(
        governance_levels=AGI_ASI_GOVERNANCE_LEVELS,
        l7_guardians_active=("alpha", "beta", "gamma"),
        l7_warden_triumvirate_active=True,
        l8_authority_token_valid=False,
        l10_quorum_threshold="4/7",
        l10_fleet_quarantine_ready=True,
    )

    body: dict[str, Any] = {
        "schema_version": USF_P7_STANDALONE_APP_SNAPSHOT_SCHEMA_VERSION,
        "canonicalization": USF_P7_AGI_CANONICALIZATION,
        "base_agi_snapshot_sha256": base_agi_snapshot.jcs_sha256,
        "tau_status": tau_status.value,
        "operational_profile": resolved_operational_profile.value,
        "tau_authority_enabled": tau_authority_enabled,
        "fail_closed_banner_required": fail_closed_banner_required,
        "epistemic_claim_separation": AGI_EPISTEMIC_CLAIM_SEPARATION,
        "freeze_authorized": False,
        "freeze_gate_status": USF_P7_FREEZE_GATE_STATUS,
        "ui_security_authority": USF_P7_UI_SECURITY_AUTHORITY,
        "ui_security_authority_label": USF_P7_UI_SECURITY_AUTHORITY_LABEL,
        "policy_authority": USF_P7_POLICY_AUTHORITY,
        "original_rc4_source_127ed848": ORIGINAL_RC4_SOURCE_127ED848,
        "normative_gates": normative_gates,
        "six_layers": [layer.to_dict() for layer in six_layers],
        "dpg_s1_status": dpg_s1_status.to_dict(),
        "wormgraph_neg": wormgraph_neg.to_dict(),
        "action_gate_funnel": action_gate_funnel.to_dict(),
        "audit_o06_calibration": audit_o06_calibration.to_dict(),
        "governance_l7_l10": governance_l7_l10.to_dict(),
        "p2p_boundary_profile": p2p_boundary_profile.value,
    }
    digest = _compute_agi_jcs_sha256(body, exclude_key="jcs_sha256")
    snapshot = StandaloneAppAgiSnapshot(
        schema_version=USF_P7_STANDALONE_APP_SNAPSHOT_SCHEMA_VERSION,
        canonicalization=USF_P7_AGI_CANONICALIZATION,
        base_agi_snapshot_sha256=base_agi_snapshot.jcs_sha256,
        tau_status=tau_status,
        operational_profile=resolved_operational_profile,
        tau_authority_enabled=tau_authority_enabled,
        fail_closed_banner_required=fail_closed_banner_required,
        epistemic_claim_separation=AGI_EPISTEMIC_CLAIM_SEPARATION,
        freeze_authorized=False,
        freeze_gate_status=USF_P7_FREEZE_GATE_STATUS,
        ui_security_authority=USF_P7_UI_SECURITY_AUTHORITY,
        ui_security_authority_label=USF_P7_UI_SECURITY_AUTHORITY_LABEL,
        policy_authority=USF_P7_POLICY_AUTHORITY,
        original_rc4_source_127ed848=ORIGINAL_RC4_SOURCE_127ED848,
        normative_gates=normative_gates,
        six_layers=six_layers,
        dpg_s1_status=dpg_s1_status,
        wormgraph_neg=wormgraph_neg,
        action_gate_funnel=action_gate_funnel,
        audit_o06_calibration=audit_o06_calibration,
        governance_l7_l10=governance_l7_l10,
        p2p_boundary_profile=p2p_boundary_profile,
        jcs_sha256=digest,
    )
    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(
            canonical_json_dumps(snapshot.to_dict()) + "\n",
            encoding="utf-8",
        )
    return snapshot


def verify_usf_p7_standalone_app_snapshot(
    payload: Mapping[str, Any] | str | bytes | Path,
) -> StandaloneAppAgiSnapshot:
    """Valida em modo fail-closed um Snapshot Canônico de 6 camadas do Standalone App AGI."""
    parsed: Any
    if isinstance(payload, Path):
        try:
            raw_bytes = payload.read_bytes()
        except OSError as exc:
            raise UsfBundleIntegrityError(
                f"FAIL_CLOSED: não foi possível ler o snapshot Standalone App AGI em {payload}: {exc}",
                code=UsfP7RejectionCode.SNAPSHOT_CONTRACT_VIOLATED,
                rule_id="USF-P7-STANDALONE-SNAPSHOT",
            ) from exc
        try:
            parsed = strict_json_loads(raw_bytes)
        except LangGraphContractError as exc:
            raise UsfBundleIntegrityError(
                f"FAIL_CLOSED: JSON inválido no snapshot Standalone App AGI: {exc}",
                code=UsfP7RejectionCode.SNAPSHOT_CONTRACT_VIOLATED,
                rule_id="USF-P7-STANDALONE-SNAPSHOT",
            ) from exc
    elif isinstance(payload, (str, bytes)):
        try:
            parsed = strict_json_loads(payload)
        except LangGraphContractError as exc:
            raise UsfBundleIntegrityError(
                f"FAIL_CLOSED: JSON inválido no snapshot Standalone App AGI: {exc}",
                code=UsfP7RejectionCode.SNAPSHOT_CONTRACT_VIOLATED,
                rule_id="USF-P7-STANDALONE-SNAPSHOT",
            ) from exc
    else:
        parsed = payload

    if not isinstance(parsed, Mapping):
        raise UsfBundleIntegrityError(
            "FAIL_CLOSED: snapshot Standalone App AGI deve ser um objeto JSON.",
            code=UsfP7RejectionCode.SNAPSHOT_CONTRACT_VIOLATED,
            rule_id="USF-P7-STANDALONE-SNAPSHOT",
        )

    keys = frozenset(parsed.keys())
    unknown = sorted(keys - USF_P7_STANDALONE_APP_SNAPSHOT_ALLOWED_KEYS)
    missing = sorted(USF_P7_STANDALONE_APP_SNAPSHOT_ALLOWED_KEYS - keys)
    if unknown or missing:
        raise UsfBundleIntegrityError(
            "FAIL_CLOSED: esquema fechado do snapshot Standalone App AGI violado "
            f"(unknown={unknown}, missing={missing}).",
            code=UsfP7RejectionCode.SNAPSHOT_CONTRACT_VIOLATED,
            rule_id="USF-P7-STANDALONE-SNAPSHOT",
        )

    if (
        parsed["freeze_authorized"] is not False
        or parsed["freeze_gate_status"] != USF_P7_FREEZE_GATE_STATUS
    ):
        raise UsfFreezeGateViolationError(
            "FAIL_CLOSED: Freeze Gate violado no snapshot Standalone App AGI.",
            code=UsfP7RejectionCode.FREEZE_NOT_AUTHORIZED,
            rule_id="FREEZE_GATE",
        )

    expected_raw = parsed["jcs_sha256"]
    if not isinstance(expected_raw, str):
        raise UsfBundleIntegrityError(
            "FAIL_CLOSED: jcs_sha256 ausente ou inválido no snapshot Standalone App AGI.",
            code=UsfP7RejectionCode.BUNDLE_DIGEST_MISMATCH,
            rule_id="USF-P7-STANDALONE-JCS",
        )
    expected_digest = expected_raw.strip().lower()
    if expected_digest.startswith("sha256:"):
        expected_digest = expected_digest[len("sha256:") :]
    if _is_trivial_placeholder_sha256_hex(expected_digest):
        raise UsfBundleIntegrityError(
            "FAIL_CLOSED: jcs_sha256 contém digest placeholder uniforme proibido (USF-I02).",
            code=UsfP7RejectionCode.BUNDLE_DIGEST_MISMATCH,
            rule_id="USF-P7-STANDALONE-JCS",
        )
    computed_digest = _compute_agi_jcs_sha256(parsed, exclude_key="jcs_sha256")
    if not hmac.compare_digest(computed_digest, expected_digest):
        raise UsfBundleIntegrityError(
            "FAIL_CLOSED: adulteração detectada no snapshot Standalone App AGI — digest JCS divergente "
            f"(esperado={expected_digest}, calculado={computed_digest}).",
            code=UsfP7RejectionCode.BUNDLE_DIGEST_MISMATCH,
            rule_id="USF-P7-STANDALONE-JCS",
        )

    try:
        raw_layers = parsed["six_layers"]
        if not isinstance(raw_layers, Sequence) or isinstance(raw_layers, (str, bytes)):
            raise ValueError("six_layers deve ser uma lista de 6 camadas.")
        layers = tuple(
            StandaloneAppLayerSummary(
                layer_id=str(item["layer_id"]),
                title_pt_br=str(item["title_pt_br"]),
                status=str(item["status"]),
                local_first_endpoint=(
                    str(item["local_first_endpoint"])
                    if item.get("local_first_endpoint") is not None
                    else None
                ),
                capabilities=tuple(str(c) for c in item["capabilities"]),
            )
            for item in raw_layers
        )
        dpg_raw = parsed["dpg_s1_status"]
        worm_raw = parsed["wormgraph_neg"]
        funnel_raw = parsed["action_gate_funnel"]
        audit_raw = parsed["audit_o06_calibration"]
        gov_raw = parsed["governance_l7_l10"]
        return StandaloneAppAgiSnapshot(
            schema_version=str(parsed["schema_version"]),
            canonicalization=str(parsed["canonicalization"]),
            base_agi_snapshot_sha256=str(parsed["base_agi_snapshot_sha256"]),
            tau_status=AgiTauStatus(str(parsed["tau_status"])),
            operational_profile=OperationalProfile(str(parsed["operational_profile"])),
            tau_authority_enabled=bool(parsed["tau_authority_enabled"]),
            fail_closed_banner_required=bool(parsed["fail_closed_banner_required"]),
            epistemic_claim_separation=str(parsed["epistemic_claim_separation"]),
            freeze_authorized=False,
            freeze_gate_status=str(parsed["freeze_gate_status"]),
            ui_security_authority=str(parsed["ui_security_authority"]),
            ui_security_authority_label=str(parsed["ui_security_authority_label"]),
            policy_authority=str(parsed["policy_authority"]),
            original_rc4_source_127ed848=str(parsed["original_rc4_source_127ed848"]),
            normative_gates=dict(parsed["normative_gates"]),
            six_layers=layers,
            dpg_s1_status=DpgS1FilterSummary(
                status_code=str(dpg_raw["status_code"]),
                rejected_ungrounded_count=int(dpg_raw["rejected_ungrounded_count"]),
                enforced_fail_closed=bool(dpg_raw["enforced_fail_closed"]),
            ),
            wormgraph_neg=WormGraphNegSummary(
                neg_filter_active=bool(worm_raw["neg_filter_active"]),
                neg_nodes_count=int(worm_raw["neg_nodes_count"]),
                jcs_causal_timeline_enabled=bool(worm_raw["jcs_causal_timeline_enabled"]),
            ),
            action_gate_funnel=ActionGateFunnelSummary(
                stages=dict(funnel_raw["stages"]),
                g_fail_queue_count=int(funnel_raw["g_fail_queue_count"]),
                g_fail_status=str(funnel_raw["g_fail_status"]),
            ),
            audit_o06_calibration=AuditCalibrationO06Summary(
                o06_verified_items=int(audit_raw["o06_verified_items"]),
                o06_total_items=int(audit_raw["o06_total_items"]),
                agitb_signals_count=int(audit_raw["agitb_signals_count"]),
                xu_tgr_drift_status=str(audit_raw["xu_tgr_drift_status"]),
                o05_independent_reproduction_status=str(
                    audit_raw["o05_independent_reproduction_status"]
                ),
                lean4_wasm_parity_verified=bool(audit_raw["lean4_wasm_parity_verified"]),
            ),
            governance_l7_l10=GovernanceL7L10Summary(
                governance_levels=tuple(str(x) for x in gov_raw["governance_levels"]),
                l7_guardians_active=tuple(str(x) for x in gov_raw["l7_guardians_active"]),
                l7_warden_triumvirate_active=bool(gov_raw["l7_warden_triumvirate_active"]),
                l8_authority_token_valid=bool(gov_raw["l8_authority_token_valid"]),
                l10_quorum_threshold=str(gov_raw["l10_quorum_threshold"]),
                l10_fleet_quarantine_ready=bool(gov_raw["l10_fleet_quarantine_ready"]),
            ),
            p2p_boundary_profile=P2pNodeProfile(str(parsed["p2p_boundary_profile"])),
            jcs_sha256=computed_digest,
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise UsfBundleIntegrityError(
            f"FAIL_CLOSED: contrato inválido no snapshot Standalone App AGI: {exc}",
            code=UsfP7RejectionCode.SNAPSHOT_CONTRACT_VIOLATED,
            rule_id="USF-P7-STANDALONE-SNAPSHOT",
        ) from exc


def evaluate_p2p_boundary_contract(
    request: P2pBoundaryValidationRequest,
) -> P2pBoundaryValidationVerdict:
    """Valida em modo fail-closed a fronteira P2P (`P0–P8`) com recibo RFC 8785 JCS SHA-256."""
    normative_gates = _canonical_agi_normative_gates()
    node_profile_str = (
        request.node_profile.value
        if isinstance(request.node_profile, P2pNodeProfile)
        else str(request.node_profile).strip()
    )
    failed_checks: list[str] = []
    warnings_pt_br: list[str] = []
    primary_verdict: P2pBoundaryVerdictCode | None = None

    tau_ok, _ = validate_tau_authority_gate(request.tau_status)
    if not tau_ok:
        failed_checks.append(f"TAU_NOT_VERIFIED:{request.tau_status}")
        primary_verdict = P2pBoundaryVerdictCode.REJECTED_TAU_NOT_VERIFIED

    transport_ok, transport_errs = validate_p2p_node_transport_boundary(
        request.node_profile,
        request.requested_transports,
    )
    if not transport_ok:
        failed_checks.extend(transport_errs)
        if primary_verdict is None:
            primary_verdict = P2pBoundaryVerdictCode.REJECTED_BROWSER_TRANSPORT_FORBIDDEN

    if request.admission is not None:
        p0_ok, p0_errs = validate_p2p_p0_admission(request.admission)
        if not p0_ok:
            failed_checks.extend(p0_errs)
            if primary_verdict is None:
                primary_verdict = P2pBoundaryVerdictCode.REJECTED_P0_ADMISSION_FAILED

    if request.sdp1_envelope is not None:
        sdp_ok, sdp_errs, sdp_warns = validate_arkhe_sdp1_envelope(request.sdp1_envelope)
        warnings_pt_br.extend(sdp_warns)
        if not sdp_ok:
            failed_checks.extend(sdp_errs)
            if primary_verdict is None:
                primary_verdict = P2pBoundaryVerdictCode.REJECTED_SDP1_ENVELOPE_INVALID

    if request.observed_peers:
        peers_ok, peer_errs = validate_p2p_peers_no_mocks(request.observed_peers)
        if not peers_ok:
            failed_checks.extend(peer_errs)
            if primary_verdict is None:
                primary_verdict = P2pBoundaryVerdictCode.REJECTED_MOCK_PEERS_FORBIDDEN

    if request.require_worker_stopped or request.worker_stop_observations:
        stop_ok, stop_errs = validate_worker_containment_ack_not_stopped(
            request.worker_stop_observations,
            require_stopped=request.require_worker_stopped,
        )
        if not stop_ok:
            failed_checks.extend(stop_errs)
            if primary_verdict is None:
                primary_verdict = P2pBoundaryVerdictCode.REJECTED_ACK_NOT_STOPPED

    if primary_verdict is not None:
        verdict = primary_verdict
        allowed = False
        reason_code = f"FAIL_CLOSED_P2P_{verdict.value}"
        reason_pt_br = (
            "Fronteira P2P P0–P8 rejeitada fail-closed pelos controles: "
            + ", ".join(failed_checks)
            + "."
        )
    else:
        verdict = P2pBoundaryVerdictCode.ALLOWED
        allowed = True
        reason_code = "ALLOWED_P2P_P0_P8_VERIFIED"
        reason_pt_br = (
            f"Fronteira P2P ({node_profile_str}) verificada em modo fail-closed: "
            "tau=VERIFIED, transportes permitidos, P0/SDP1/I-11/P8 íntegros."
        )

    seed = {
        "schema_version": USF_P7_P2P_VALIDATION_SCHEMA_VERSION,
        "node_profile": node_profile_str,
        "verdict": verdict.value,
        "allowed": allowed,
        "failed_checks": failed_checks,
        "warnings_pt_br": warnings_pt_br,
        "reason_code": reason_code,
        "reason_pt_br": reason_pt_br,
        "normative_gates": normative_gates,
    }
    receipt_digest = _compute_agi_jcs_sha256(seed, exclude_key="receipt_jcs_sha256")
    return P2pBoundaryValidationVerdict(
        schema_version=USF_P7_P2P_VALIDATION_SCHEMA_VERSION,
        node_profile=node_profile_str,
        verdict=verdict,
        allowed=allowed,
        failed_checks=tuple(failed_checks),
        warnings_pt_br=tuple(warnings_pt_br),
        reason_code=reason_code,
        reason_pt_br=reason_pt_br,
        normative_gates=normative_gates,
        receipt_jcs_sha256=receipt_digest,
    )


def evaluate_depin_job_protocol(
    request: DepinJobProtocolRequest,
) -> DepinJobProtocolVerdict:
    """Valida execução `ARKHE-JOB-PROTOCOL-v0.1` (`check_address -> call_token -> dispatch`) via `ActionGate`."""
    normative_gates = _canonical_agi_normative_gates()
    job_id = request.job_id.strip() if isinstance(request.job_id, str) else ""
    protocol_version = (
        request.protocol_version.strip() if isinstance(request.protocol_version, str) else ""
    )
    target_stage_str = (
        request.target_stage.value
        if isinstance(request.target_stage, DepinJobStage)
        else str(request.target_stage).strip().lower()
    )

    failed_checks: list[str] = []
    primary_verdict: DepinJobVerdictCode | None = None

    tau_ok, _ = validate_tau_authority_gate(request.tau_status)
    if not tau_ok:
        failed_checks.append(f"TAU_NOT_VERIFIED:{request.tau_status}")
        primary_verdict = DepinJobVerdictCode.REJECTED_TAU_NOT_VERIFIED

    if not job_id:
        failed_checks.append("P5_JOB_ID_MISSING")
        if primary_verdict is None:
            primary_verdict = DepinJobVerdictCode.REJECTED_INVALID_STAGE_SEQUENCE

    if protocol_version != ARKHE_JOB_PROTOCOL_VERSION:
        failed_checks.append(f"P5_INVALID_PROTOCOL_VERSION:{protocol_version!r}")
        if primary_verdict is None:
            primary_verdict = DepinJobVerdictCode.REJECTED_INVALID_STAGE_SEQUENCE

    seq_ok, seq_errs = validate_depin_job_protocol_sequence(
        request.completed_stages,
        request.target_stage,
    )
    if not seq_ok:
        failed_checks.extend(seq_errs)
        if primary_verdict is None:
            primary_verdict = DepinJobVerdictCode.REJECTED_INVALID_STAGE_SEQUENCE

    if request.safety_veto_triggered:
        failed_checks.append("ACTION_GATE_SAFETY_VETO")
        if primary_verdict is None:
            primary_verdict = DepinJobVerdictCode.REJECTED_ACTION_GATE_BLOCKED

    for stage in AGI_ACTION_GATE_FUNNEL_STAGES:
        if request.action_gates_passed.get(stage) is not True:
            failed_checks.append(f"ACTION_GATE_{stage}_FAILED")
            if primary_verdict is None:
                primary_verdict = DepinJobVerdictCode.REJECTED_ACTION_GATE_BLOCKED

    if (
        request.aead_cipher != ARKHE_P2P_AEAD_CIPHER
        or request.content_hash_alg != ARKHE_P2P_CONTENT_HASH
    ):
        failed_checks.append("P4_AEAD_OR_BLAKE3_PROFILE_MISMATCH")
        if primary_verdict is None:
            primary_verdict = DepinJobVerdictCode.REJECTED_STORAGE_AEAD_INVALID

    blake3_hex = (
        request.payload_blake3_hex.strip().lower()
        if isinstance(request.payload_blake3_hex, str)
        else ""
    )
    if blake3_hex.startswith("blake3:"):
        blake3_hex = blake3_hex[len("blake3:") :]
    if (
        len(blake3_hex) != 64
        or any(ch not in "0123456789abcdef" for ch in blake3_hex)
        or _is_trivial_placeholder_sha256_hex(blake3_hex)
    ):
        failed_checks.append("P4_INVALID_OR_PLACEHOLDER_BLAKE3")
        if primary_verdict is None:
            primary_verdict = DepinJobVerdictCode.REJECTED_STORAGE_AEAD_INVALID

    if (
        target_stage_str == DepinJobStage.DISPATCH.value
        and request.independent_result_verified is not True
    ):
        failed_checks.append("P5_INDEPENDENT_RESULT_VERIFICATION_REQUIRED")
        if primary_verdict is None:
            primary_verdict = DepinJobVerdictCode.REJECTED_UNVERIFIED_RESULT

    if primary_verdict is not None:
        verdict = primary_verdict
        allowed = False
        reason_code = f"FAIL_CLOSED_DEPIN_{verdict.value}"
        reason_pt_br = (
            "Execução ARKHE-JOB-PROTOCOL-v0.1 bloqueada fail-closed: "
            + ", ".join(failed_checks)
            + "."
        )
    else:
        verdict = DepinJobVerdictCode.ALLOWED
        allowed = True
        reason_code = "ALLOWED_ARKHE_JOB_PROTOCOL_ACTION_GATE_VERIFIED"
        reason_pt_br = (
            f"Estágio {target_stage_str!r} de ARKHE-JOB-PROTOCOL-v0.1 autorizado via "
            "ActionGate G0..G5, tau=VERIFIED e envelope AEAD XChaCha20-Poly1305/BLAKE3-256."
        )

    seed = {
        "schema_version": USF_P7_DEPIN_JOB_SCHEMA_VERSION,
        "job_id": job_id,
        "protocol_version": protocol_version,
        "target_stage": target_stage_str,
        "verdict": verdict.value,
        "allowed": allowed,
        "failed_checks": failed_checks,
        "reason_code": reason_code,
        "reason_pt_br": reason_pt_br,
        "normative_gates": normative_gates,
    }
    receipt_digest = _compute_agi_jcs_sha256(seed, exclude_key="receipt_jcs_sha256")
    return DepinJobProtocolVerdict(
        schema_version=USF_P7_DEPIN_JOB_SCHEMA_VERSION,
        job_id=job_id,
        protocol_version=protocol_version,
        target_stage=target_stage_str,
        verdict=verdict,
        allowed=allowed,
        failed_checks=tuple(failed_checks),
        reason_code=reason_code,
        reason_pt_br=reason_pt_br,
        normative_gates=normative_gates,
        receipt_jcs_sha256=receipt_digest,
    )


def _parse_p2p_boundary_request_from_mapping(
    raw: Mapping[str, Any],
) -> P2pBoundaryValidationRequest:
    """Converte objeto JSON estrito em `P2pBoundaryValidationRequest` em modo fail-closed."""
    admission_obj: P2pMandateAdmissionRequest | None = None
    if isinstance(raw.get("admission"), Mapping):
        adm = raw["admission"]
        admission_obj = P2pMandateAdmissionRequest(
            peer_did=str(adm.get("peer_did", "")),
            ed25519_signature_hex=str(adm.get("ed25519_signature_hex", "")),
            ed25519_signature_verified=bool(adm.get("ed25519_signature_verified", False)),
            mandate_id=str(adm.get("mandate_id", "")),
            mandate_issued_at_ns=int(adm.get("mandate_issued_at_ns", -1)),
            mandate_expires_at_ns=int(adm.get("mandate_expires_at_ns", -1)),
            now_ns=int(adm.get("now_ns", -1)),
            monotonic_seq=int(adm.get("monotonic_seq", 0)),
            last_seen_seq=int(adm.get("last_seen_seq", 0)),
            bitstring_status=str(adm.get("bitstring_status", BitstringStatusState.UNKNOWN.value)),
            bitstring_list_version=str(
                adm.get("bitstring_list_version", "W3C-Bitstring-Status-List-v1.0")
            ),
            bitstring_checked_on_consumption=bool(
                adm.get("bitstring_checked_on_consumption", False)
            ),
        )

    sdp_obj: ArkheSdp1Envelope | None = None
    if isinstance(raw.get("sdp1_envelope"), Mapping):
        sdp = raw["sdp1_envelope"]
        sdp_obj = ArkheSdp1Envelope(
            raw_envelope=str(sdp.get("raw_envelope", "")),
            signature_hex=str(sdp.get("signature_hex", "")),
            signature_verified=bool(sdp.get("signature_verified", False)),
            requested_security_profile=str(sdp.get("requested_security_profile", "")),
            negotiated_security_profile=str(sdp.get("negotiated_security_profile", "")),
            silent_downgrade_attempted=bool(sdp.get("silent_downgrade_attempted", False)),
            symmetric_nat_detected=bool(sdp.get("symmetric_nat_detected", False)),
            relay_fallback_authorized=bool(sdp.get("relay_fallback_authorized", False)),
        )

    raw_peers = raw.get("observed_peers", ())
    peers: list[P2pPeerObservation] = []
    if isinstance(raw_peers, Sequence) and not isinstance(raw_peers, (str, bytes)):
        for p in raw_peers:
            if isinstance(p, Mapping):
                peers.append(
                    P2pPeerObservation(
                        peer_id=str(p.get("peer_id", "")),
                        source=str(p.get("source", "")),
                        is_mock=bool(p.get("is_mock", False)),
                        evidence_digest_sha256=str(p.get("evidence_digest_sha256", "")),
                    )
                )

    raw_stops = raw.get("worker_stop_observations", ())
    stops: list[P2pWorkerStopObservation] = []
    if isinstance(raw_stops, Sequence) and not isinstance(raw_stops, (str, bytes)):
        for w in raw_stops:
            if isinstance(w, Mapping):
                stops.append(
                    P2pWorkerStopObservation(
                        worker_id=str(w.get("worker_id", "")),
                        state=str(w.get("state", WorkerContainmentState.UNKNOWN.value)),
                        stop_receipt_sha256=(
                            str(w["stop_receipt_sha256"])
                            if w.get("stop_receipt_sha256") is not None
                            else None
                        ),
                    )
                )

    raw_transports = raw.get("requested_transports", ())
    transports = (
        tuple(str(t) for t in raw_transports)
        if isinstance(raw_transports, Sequence) and not isinstance(raw_transports, (str, bytes))
        else ()
    )

    return P2pBoundaryValidationRequest(
        node_profile=str(raw.get("node_profile", "")),
        requested_transports=transports,
        tau_status=str(raw.get("tau_status", AgiTauStatus.HOLD.value)),
        admission=admission_obj,
        sdp1_envelope=sdp_obj,
        observed_peers=tuple(peers),
        worker_stop_observations=tuple(stops),
        require_worker_stopped=bool(raw.get("require_worker_stopped", False)),
    )


def _parse_depin_job_request_from_mapping(raw: Mapping[str, Any]) -> DepinJobProtocolRequest:
    """Converte objeto JSON estrito em `DepinJobProtocolRequest` em modo fail-closed."""
    raw_completed = raw.get("completed_stages", ())
    completed = (
        tuple(str(s) for s in raw_completed)
        if isinstance(raw_completed, Sequence) and not isinstance(raw_completed, (str, bytes))
        else ()
    )
    raw_gates = raw.get("action_gates_passed", {})
    gates = (
        {str(k): bool(v) for k, v in raw_gates.items()} if isinstance(raw_gates, Mapping) else {}
    )
    return DepinJobProtocolRequest(
        job_id=str(raw.get("job_id", "")),
        protocol_version=str(raw.get("protocol_version", "")),
        completed_stages=completed,
        target_stage=str(raw.get("target_stage", "")),
        tau_status=str(raw.get("tau_status", AgiTauStatus.HOLD.value)),
        action_gates_passed=gates,
        safety_veto_triggered=bool(raw.get("safety_veto_triggered", False)),
        aead_cipher=str(raw.get("aead_cipher", ARKHE_P2P_AEAD_CIPHER)),
        content_hash_alg=str(raw.get("content_hash_alg", ARKHE_P2P_CONTENT_HASH)),
        payload_blake3_hex=str(raw.get("payload_blake3_hex", "")),
        independent_result_verified=bool(raw.get("independent_result_verified", False)),
    )


class UsfP7StudioAdapter:
    """Adaptador verificável canônico de `UsfP7StudioPort` e `UsfBundleDigestGatePort`."""

    ui_security_authority: str = USF_P7_UI_SECURITY_AUTHORITY
    policy_authority: str = USF_P7_POLICY_AUTHORITY

    def summarize_views(self) -> tuple[UsfP7ViewSummary, ...]:
        """Retorna o resumo normativo das 9 visões e modais/ações do USF P7 Studio."""
        return summarize_usf_p7_studio_views()

    def validate_dependency_dag(
        self,
        labs: Sequence[UsfLabSpec] | None = None,
        *,
        bootstrap_profile: UsfBootstrapProfile | None = None,
    ) -> UsfDagValidationResult:
        """Valida o invariante `I5` (DAG acíclico) e eventual exceção formal `XCF-004`."""
        return validate_lab_dependency_dag(labs, bootstrap_profile=bootstrap_profile)

    def evaluate_mount(self, request: UsfMountRequest) -> UsfMountDecision:
        """Avalia solicitação de projeção/mount em modo fail-closed (`FS-ADR-002`, `FS-CONF-001`)."""
        return evaluate_mount_request(request)

    def evaluate_worm_gc(self, record: UsfWormRecord) -> bool:
        """Avalia tentativa de GC em registro WORM/quarentena (`FS-EVD-001`, `FS-EVD-002`)."""
        return evaluate_worm_gc_request(record)

    def export_snapshot(
        self,
        *,
        resolved_finding_ids: Sequence[str] = (),
        ac_matrix_telemetry_source: Mapping[str, Any]
        | UsfAcMatrixTelemetryV1
        | str
        | bytes
        | Path
        | None = None,
        now_utc: str | None = None,
    ) -> UsfP7Snapshot:
        """Exporta snapshot determinístico e verificável da postura normativa USF P7."""
        return export_usf_p7_snapshot(
            resolved_finding_ids=resolved_finding_ids,
            ac_matrix_telemetry_source=ac_matrix_telemetry_source,
            now_utc=now_utc,
        )

    def verify_snapshot(self, payload: Mapping[str, Any]) -> UsfP7Snapshot:
        """Valida em modo fail-closed um snapshot USF P7 serializado."""
        return verify_usf_p7_snapshot(payload)

    def export_bundle(
        self,
        *,
        resolved_finding_ids: Sequence[str] = (),
        output_path: Path | None = None,
        ac_matrix_telemetry_source: Mapping[str, Any]
        | UsfAcMatrixTelemetryV1
        | str
        | bytes
        | Path
        | None = None,
        now_utc: str | None = None,
    ) -> dict[str, Any]:
        """Exporta bundle normativo USF P7 com digest SHA-256 canônico (RFC 8785 JCS)."""
        return export_usf_p7_bundle(
            resolved_finding_ids=resolved_finding_ids,
            output_path=output_path,
            ac_matrix_telemetry_source=ac_matrix_telemetry_source,
            now_utc=now_utc,
        )

    def compute_ac_matrix_telemetry_jcs_sha256(
        self, payload: Mapping[str, Any] | UsfAcMatrixTelemetryV1
    ) -> str:
        """Calcula o digest `sha256:<64 hex>` RFC 8785 JCS da telemetria `AC-01..AC-16`."""
        return compute_usf_ac_matrix_telemetry_jcs_sha256(payload)

    def evaluate_ac_matrix_telemetry(
        self,
        source: Mapping[str, Any] | UsfAcMatrixTelemetryV1 | str | bytes | Path | None,
        *,
        now_utc: str | None = None,
    ) -> UsfAcMatrixTelemetryEvaluation:
        """Avalia telemetria viva `AC-01..AC-16` em modo estritamente fail-closed."""
        return evaluate_usf_ac_matrix_telemetry(source, now_utc=now_utc)

    def compute_bundle_jcs_sha256(self, payload: Mapping[str, Any]) -> str:
        """Calcula o digest SHA-256 canônico (RFC 8785 JCS) do bundle USF P7."""
        return compute_usf_bundle_jcs_sha256(payload)

    def verify_bundle_jcs(
        self, payload: Mapping[str, Any] | str | bytes | Path
    ) -> UsfBundleDigestContract:
        """Valida digest JCS e invariantes normativos do bundle USF P7 em modo fail-closed."""
        return verify_usf_p7_bundle_jcs(payload)

    def enforce_bundle_gate(
        self,
        payload: Mapping[str, Any] | str | bytes | Path,
        *,
        source_component: str,
        execution_id: str,
        worm_trail_path: Path | None = None,
        worm_sink: UsfWormBlockSink | None = None,
    ) -> UsfBundleDigestContract:
        """Valida bundle USF P7 e registra bloqueio na trilha WORM em caso de violação."""
        return enforce_usf_p7_bundle_gate(
            payload,
            source_component=source_component,
            execution_id=execution_id,
            worm_trail_path=worm_trail_path,
            worm_sink=worm_sink,
        )

    def export_agi_snapshot(
        self,
        *,
        tau_status: AgiTauStatus = AgiTauStatus.HOLD,
        now_utc: str | None = None,
    ) -> UsfP7AgiSnapshot:
        """Exporta snapshot fechado dos 4 domínios AGI selado por RFC 8785 JCS SHA-256."""
        return export_usf_p7_agi_snapshot(tau_status=tau_status, now_utc=now_utc)

    def evaluate_agi_action_dispatch(
        self, request: AgiActionDispatchRequest
    ) -> AgiActionDispatchVerdict:
        """Avalia despacho de ação AGI (G1–G4, SafetyPlane, LGPD e Freeze Gate)."""
        return evaluate_agi_action_dispatch(request)

    def evaluate_agi_containment_command(
        self,
        request: AgiContainmentCommandRequest,
        *,
        worm_trail_path: Path | None = None,
    ) -> AgiContainmentCommandVerdict:
        """Avalia e registra transição fail-closed de contenção preservando bloqueio WORM."""
        return evaluate_agi_containment_command(
            request,
            worm_trail_path=worm_trail_path,
        )

    def inspect_agi_evidence_bundle(
        self,
        bundle: Mapping[str, Any] | str | bytes | Path | None,
        *,
        now_ns: int | None = None,
    ) -> AgiEvidenceInspectionVerdict:
        """Inspeciona bundle de evidência AGI com `strict_json_loads`, JCS SHA-256 e TTL ns."""
        return inspect_agi_evidence_bundle(bundle, now_ns=now_ns)

    def evaluate_model_registry_promotion(
        self, request: ModelRegistryPromotionRequest
    ) -> ModelRegistryPromotionVerdict:
        """Avalia operação `pin`/`promote`/`resolve` no `ModelRegistry` em modo fail-closed."""
        return evaluate_model_registry_promotion(request)

    def evaluate_dpg_s1_promotion(self, request: DpgS1PromotionRequest) -> DpgS1PromotionVerdict:
        """Avalia submissão no portão `DPG S1` impondo `FC-10` (`local_aer_ideal` / `tau=INCONCLUSIVE`)."""
        return evaluate_dpg_s1_promotion(request)

    def export_standalone_app_snapshot(
        self,
        *,
        tau_status: AgiTauStatus = AgiTauStatus.HOLD,
        p2p_boundary_profile: P2pNodeProfile = P2pNodeProfile.BROWSER_NODE,
        operational_profile: OperationalProfile | None = None,
        now_utc: str | None = None,
    ) -> StandaloneAppAgiSnapshot:
        """Exporta snapshot canônico de 6 camadas do Standalone App AGI selado por JCS SHA-256."""
        return export_usf_p7_standalone_app_snapshot(
            tau_status=tau_status,
            p2p_boundary_profile=p2p_boundary_profile,
            operational_profile=operational_profile,
            now_utc=now_utc,
        )

    def evaluate_p2p_boundary(
        self, request: P2pBoundaryValidationRequest
    ) -> P2pBoundaryValidationVerdict:
        """Valida contratos fail-closed P2P (`P0–P8`) com recibo JCS SHA-256."""
        return evaluate_p2p_boundary_contract(request)

    def evaluate_depin_job(self, request: DepinJobProtocolRequest) -> DepinJobProtocolVerdict:
        """Valida execução `ARKHE-JOB-PROTOCOL-v0.1` via `ActionGate` com recibo JCS SHA-256."""
        return evaluate_depin_job_protocol(request)

    def enforce_economic_isolation(
        self,
        *,
        target: EconGovernanceTarget,
        source_domain: str = EconPayloadOrigin.GOVERNANCE_NATIVE.value,
        isolation_tag: str | None = None,
        vote_weight: int | float = 0,
        economic_payload: EconomicIsolationPayload | Mapping[str, Any] | None = None,
        requested_action: str = "",
    ) -> EconIsolationCheckResult:
        """Valida isolamento econômico fail-closed `FC-07` (`RESOURCE_PROVISIONING_ONLY`, `vote_weight == 0`)."""
        return enforce_economic_isolation(
            target=target,
            source_domain=source_domain,
            isolation_tag=isolation_tag,
            vote_weight=vote_weight,
            economic_payload=economic_payload,
            requested_action=requested_action,
        )

    def receive_l7_governance_input(
        self, request: L7GovernanceDecisionRequest
    ) -> L7GovernanceDecisionVerdict:
        """Receptor `L7` com guarda fail-closed `ECON_ISOLATION_VIOLATION`."""
        return receive_l7_governance_input(request)

    def receive_l10_quorum_input(self, request: L10QuorumVoteRequest) -> L10QuorumVoteVerdict:
        """Receptor `L10 Quórum` (`4/7`) com guarda fail-closed `ECON_ISOLATION_VIOLATION`."""
        return receive_l10_quorum_input(request)

    def map_runtime_error_to_p2(
        self,
        error_or_code: BaseException | str | Any,
        *,
        domain: str = "",
    ) -> P2RuntimeErrorMapping:
        """Mapeia erro/código/veredito de runtime para o enum canônico `P2CanonicalErrorCode`."""
        return map_runtime_error_to_p2(error_or_code, domain=domain)

    def list_adv_sa_scenarios(self) -> tuple[AdvSaScenarioSpec, ...]:
        """Retorna o catálogo canônico imutável dos 14 cenários `ADV-SA-01..ADV-SA-14`."""
        return list_adv_sa_scenarios()

    def execute_adv_sa_manifest(self) -> AdvSaManifestReport:
        """Executa o agregador `ADV-SA-01..ADV-SA-14` e retorna relatório selado por JCS SHA-256."""
        return execute_adv_sa_manifest()


# ---------------------------------------------------------------------------
# Mapeamento Canônico P2 e Manifesto/Agregador Executável `ADV-SA-01..ADV-SA-14` (`P4-R5`)
# ---------------------------------------------------------------------------

_REJECTION_CODE_TO_P2: Mapping[UsfP7RejectionCode, P2CanonicalErrorCode] = {
    UsfP7RejectionCode.BYPASS_ATTEMPT_DENIED: P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED,
    UsfP7RejectionCode.FREEZE_NOT_AUTHORIZED: P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED,
    UsfP7RejectionCode.POLICY_NOT_AUTHORIZED: P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED,
    UsfP7RejectionCode.BLIND_BIND_MOUNT_FORBIDDEN: P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED,
    UsfP7RejectionCode.CROSS_PROJECT_ACCESS_FORBIDDEN: P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED,
    UsfP7RejectionCode.UNAUTHORIZED_MOUNT_FORBIDDEN: P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED,
    UsfP7RejectionCode.FHS_PATH_RESTRICTED: P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED,
    UsfP7RejectionCode.INVALID_STATE_PROMOTION: P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED,
    UsfP7RejectionCode.ISOLATION_PROFILE_INCOMPLETE: P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED,
    UsfP7RejectionCode.CONFORMANCE_INDEPENDENCE_VIOLATED: P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED,
    UsfP7RejectionCode.TARGET_AUTH_REJECTED: P2CanonicalErrorCode.TARGET_AUTH_REJECTED,
    UsfP7RejectionCode.RPC_AUTHORIZATION_DENIED: P2CanonicalErrorCode.TARGET_AUTH_REJECTED,
    UsfP7RejectionCode.TRUST_PRINCIPAL_UNKNOWN: P2CanonicalErrorCode.TARGET_AUTH_REJECTED,
    UsfP7RejectionCode.TRUST_ROOT_UNTRUSTED: P2CanonicalErrorCode.TARGET_AUTH_REJECTED,
    UsfP7RejectionCode.TRUST_DELEGATION_ESCALATION: P2CanonicalErrorCode.TARGET_AUTH_REJECTED,
    UsfP7RejectionCode.TRUST_SUBDELEGATION_FORBIDDEN: P2CanonicalErrorCode.TARGET_AUTH_REJECTED,
    UsfP7RejectionCode.TRUST_AUTHORITY_SEPARATION_VIOLATED: P2CanonicalErrorCode.TARGET_AUTH_REJECTED,
    UsfP7RejectionCode.TRUST_HYBRID_SIGNATURE_INVALID: P2CanonicalErrorCode.TARGET_AUTH_REJECTED,
    UsfP7RejectionCode.REVOKED_AT_USE: P2CanonicalErrorCode.REVOKED_AT_USE,
    UsfP7RejectionCode.TRUST_CREDENTIAL_REVOKED: P2CanonicalErrorCode.REVOKED_AT_USE,
    UsfP7RejectionCode.TRUST_CREDENTIAL_EXPIRED: P2CanonicalErrorCode.REVOKED_AT_USE,
    UsfP7RejectionCode.TRUST_REVOCATION_UNAVAILABLE: P2CanonicalErrorCode.REVOKED_AT_USE,
    UsfP7RejectionCode.RPC_POLICY_REVOKED: P2CanonicalErrorCode.REVOKED_AT_USE,
    UsfP7RejectionCode.ECON_ISOLATION_VIOLATION: P2CanonicalErrorCode.ECON_ISOLATION_VIOLATION,
    UsfP7RejectionCode.LEDGER_PERSISTENCE_FAILURE: P2CanonicalErrorCode.LEDGER_PERSISTENCE_FAILURE,
    UsfP7RejectionCode.WORM_MUTATION_FORBIDDEN: P2CanonicalErrorCode.LEDGER_PERSISTENCE_FAILURE,
    UsfP7RejectionCode.QUARANTINE_GC_FORBIDDEN: P2CanonicalErrorCode.LEDGER_PERSISTENCE_FAILURE,
    UsfP7RejectionCode.ARTIFACT_OVERWRITE_FORBIDDEN: P2CanonicalErrorCode.LEDGER_PERSISTENCE_FAILURE,
    UsfP7RejectionCode.RPC_UNKNOWN_RECONCILIATION_REQUIRED: P2CanonicalErrorCode.LEDGER_PERSISTENCE_FAILURE,
    UsfP7RejectionCode.LEASE_EXPIRED_RECONCILIATION_REQUIRED: P2CanonicalErrorCode.LEDGER_PERSISTENCE_FAILURE,
}

_STRING_CODE_TO_P2: Mapping[str, tuple[P2CanonicalErrorCode, str]] = {
    "BYPASS_ATTEMPT_DENIED": (P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED, "dispatch"),
    "TARGET_AUTH_REJECTED": (P2CanonicalErrorCode.TARGET_AUTH_REJECTED, "target_auth"),
    "REVOKED_AT_USE": (P2CanonicalErrorCode.REVOKED_AT_USE, "revocation"),
    "ECON_ISOLATION_VIOLATION": (P2CanonicalErrorCode.ECON_ISOLATION_VIOLATION, "econ_isolation"),
    "LEDGER_PERSISTENCE_FAILURE": (P2CanonicalErrorCode.LEDGER_PERSISTENCE_FAILURE, "ledger"),
    "FAIL_CLOSED_FREEZE_NOT_AUTHORIZED": (P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED, "promotion"),
    "FAIL_CLOSED_FC10_LOCAL_AER_IDEAL_BLOCKED": (
        P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED,
        "promotion",
    ),
    "FAIL_CLOSED_FC10_TAU_INCONCLUSIVE_BLOCKED": (
        P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED,
        "promotion",
    ),
    "FAIL_CLOSED_FC10_SIMULATION_ORIGIN_BLOCKED": (
        P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED,
        "promotion",
    ),
    "FAIL_CLOSED_FC10_FREEZE_GATE_VIOLATION": (
        P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED,
        "promotion",
    ),
    "FAIL_CLOSED_MODEL_REGISTRY_ACAL_PENDING": (
        P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED,
        "promotion",
    ),
    "FAIL_CLOSED_MODEL_REGISTRY_CALIBRATION_PENDING": (
        P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED,
        "promotion",
    ),
    "FAIL_CLOSED_MODEL_REGISTRY_INVALID_CONTRACT": (
        P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED,
        "promotion",
    ),
    "FAIL_CLOSED_DPG_S1_INVALID_CONTRACT": (
        P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED,
        "promotion",
    ),
    "FAIL_CLOSED_DPG_S1_REJECTED_UNGROUNDED": (
        P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED,
        "promotion",
    ),
    "FAIL_CLOSED_AGI_ACTION_REJECTED_INDETERMINATE": (
        P2CanonicalErrorCode.TARGET_AUTH_REJECTED,
        "dispatch",
    ),
    "FAIL_CLOSED_DEPIN_REJECTED_ACTION_GATE_BLOCKED": (
        P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED,
        "depin_dispatch",
    ),
    "FAIL_CLOSED_DEPIN_REJECTED_INVALID_STAGE_SEQUENCE": (
        P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED,
        "depin_dispatch",
    ),
    "FAIL_CLOSED_DEPIN_REJECTED_TAU_NOT_VERIFIED": (
        P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED,
        "depin_dispatch",
    ),
    "FAIL_CLOSED_DEPIN_REJECTED_STORAGE_AEAD_INVALID": (
        P2CanonicalErrorCode.TARGET_AUTH_REJECTED,
        "depin_dispatch",
    ),
    "FAIL_CLOSED_DEPIN_REJECTED_UNVERIFIED_RESULT": (
        P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED,
        "depin_dispatch",
    ),
    "FAIL_CLOSED_P2P_REJECTED_BROWSER_TRANSPORT_FORBIDDEN": (
        P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED,
        "p2p_boundary",
    ),
    "FAIL_CLOSED_P2P_REJECTED_MOCK_PEERS_FORBIDDEN": (
        P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED,
        "p2p_boundary",
    ),
    "FAIL_CLOSED_P2P_REJECTED_TAU_NOT_VERIFIED": (
        P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED,
        "p2p_boundary",
    ),
    "FAIL_CLOSED_P2P_REJECTED_P0_ADMISSION_FAILED": (
        P2CanonicalErrorCode.REVOKED_AT_USE,
        "p2p_p0_admission",
    ),
    "FAIL_CLOSED_P2P_REJECTED_ACK_NOT_STOPPED": (
        P2CanonicalErrorCode.LEDGER_PERSISTENCE_FAILURE,
        "containment",
    ),
    "FAIL_CLOSED_CONTAINMENT_REASON_REQUIRED": (
        P2CanonicalErrorCode.LEDGER_PERSISTENCE_FAILURE,
        "containment",
    ),
    "FAIL_CLOSED_FS_EVD_001_WORM_MUTATION_FORBIDDEN": (
        P2CanonicalErrorCode.LEDGER_PERSISTENCE_FAILURE,
        "ledger",
    ),
}


def _resolve_rejection_code_to_p2(code: UsfP7RejectionCode) -> P2CanonicalErrorCode | None:
    return _REJECTION_CODE_TO_P2.get(code)


def map_runtime_error_to_p2(
    error_or_code: BaseException | str | Any,
    *,
    domain: str = "",
) -> P2RuntimeErrorMapping:
    """Mapeia erros, códigos e vereditos de runtime de `agi_core` para `P2CanonicalErrorCode`.

    Cobre de forma determinística e fail-closed (sem `assert`, 100% seguro sob `python -O`):
    - Dispatch de ações AGI e DePIN (`BYPASS_ATTEMPT_DENIED` / `TARGET_AUTH_REJECTED`)
    - Persistência/imutabilidade de ledger WORM e `EffectLedgerError` (`LEDGER_PERSISTENCE_FAILURE`)
    - Isolamento econômico `FC-07` (`ECON_ISOLATION_VIOLATION`)
    - Revogação no uso / TOCTOU / Bitstring P0 (`REVOKED_AT_USE`)
    - Promoção fail-closed `ModelRegistry` / `DPG S1` / `FC-10` (`BYPASS_ATTEMPT_DENIED`)
    """
    if isinstance(error_or_code, P2CanonicalErrorCode):
        return P2RuntimeErrorMapping(
            source_domain=domain or "p2_canonical",
            runtime_code=error_or_code.value,
            p2_code=error_or_code,
            fail_closed=True,
            reason_pt_br=f"Código canônico P2 direto: {error_or_code.value}.",
        )

    if isinstance(error_or_code, EconIsolationViolationError):
        return P2RuntimeErrorMapping(
            source_domain=domain or "econ_isolation",
            runtime_code=error_or_code.code,
            p2_code=P2CanonicalErrorCode.ECON_ISOLATION_VIOLATION,
            fail_closed=True,
            reason_pt_br=str(error_or_code),
        )

    if isinstance(error_or_code, Fc10FreezeGateError):
        return P2RuntimeErrorMapping(
            source_domain=domain or "promotion",
            runtime_code=error_or_code.reason_code,
            p2_code=P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED,
            fail_closed=True,
            reason_pt_br=str(error_or_code),
        )

    if isinstance(error_or_code, EffectLedgerError):
        return P2RuntimeErrorMapping(
            source_domain=domain or "ledger",
            runtime_code="EFFECT_LEDGER_ERROR",
            p2_code=P2CanonicalErrorCode.LEDGER_PERSISTENCE_FAILURE,
            fail_closed=True,
            reason_pt_br=str(error_or_code),
        )

    if isinstance(error_or_code, UsfP7ContractError):
        mapped = error_or_code.p2_code or _resolve_rejection_code_to_p2(error_or_code.code)
        if mapped is not None:
            return P2RuntimeErrorMapping(
                source_domain=domain or error_or_code.rule_id,
                runtime_code=error_or_code.code.value,
                p2_code=mapped,
                fail_closed=True,
                reason_pt_br=str(error_or_code),
            )
        raise ValueError(
            f"FAIL_CLOSED: UsfP7ContractError sem mapeamento P2 canônico: {error_or_code.code.value!r}."
        )

    if isinstance(error_or_code, UsfP7RejectionCode):
        mapped = _resolve_rejection_code_to_p2(error_or_code)
        if mapped is not None:
            return P2RuntimeErrorMapping(
                source_domain=domain or "usf_p7_rejection",
                runtime_code=error_or_code.value,
                p2_code=mapped,
                fail_closed=True,
                reason_pt_br=f"Rejeição USF P7 {error_or_code.value} mapeada para {mapped.value}.",
            )
        raise ValueError(
            f"FAIL_CLOSED: UsfP7RejectionCode sem mapeamento P2 canônico: {error_or_code.value!r}."
        )

    if isinstance(error_or_code, AgiActionDispatchVerdict):
        if error_or_code.allowed:
            raise ValueError(
                "FAIL_CLOSED: veredito de dispatch autorizado (allowed=True) não é erro P2."
            )
        if error_or_code.verdict is AgiActionVerdict.BLOCKED_FREEZE_GATE or any(
            gate in {"FREEZE_GATE", "G1", "G2", "G3", "G4", "TAU_NOT_VERIFIED"}
            for gate in error_or_code.failed_gates
        ):
            p2 = P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED
        else:
            p2 = P2CanonicalErrorCode.TARGET_AUTH_REJECTED
        return P2RuntimeErrorMapping(
            source_domain=domain or "dispatch",
            runtime_code=error_or_code.reason_code,
            p2_code=p2,
            fail_closed=True,
            reason_pt_br=error_or_code.reason_pt_br,
        )

    if isinstance(error_or_code, (ModelRegistryPromotionVerdict, DpgS1PromotionVerdict)):
        if error_or_code.approved:
            raise ValueError(
                "FAIL_CLOSED: veredito de promoção aprovado (approved=True) não é erro P2."
            )
        return P2RuntimeErrorMapping(
            source_domain=domain or "promotion",
            runtime_code=error_or_code.reason_code,
            p2_code=P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED,
            fail_closed=True,
            reason_pt_br="; ".join(error_or_code.blocking_reasons_pt_br)
            or error_or_code.reason_code,
        )

    if isinstance(error_or_code, P2pBoundaryValidationVerdict):
        if error_or_code.allowed:
            raise ValueError("FAIL_CLOSED: veredito P2P autorizado (allowed=True) não é erro P2.")
        if error_or_code.verdict is P2pBoundaryVerdictCode.REJECTED_P0_ADMISSION_FAILED:
            has_revocation = any(
                "REVOKED" in chk or "EXPIRED" in chk or "BITSTRING" in chk
                for chk in error_or_code.failed_checks
            )
            p2 = (
                P2CanonicalErrorCode.REVOKED_AT_USE
                if has_revocation
                else P2CanonicalErrorCode.TARGET_AUTH_REJECTED
            )
        elif error_or_code.verdict is P2pBoundaryVerdictCode.REJECTED_ACK_NOT_STOPPED:
            p2 = P2CanonicalErrorCode.LEDGER_PERSISTENCE_FAILURE
        else:
            p2 = P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED
        return P2RuntimeErrorMapping(
            source_domain=domain or "p2p_boundary",
            runtime_code=error_or_code.reason_code,
            p2_code=p2,
            fail_closed=True,
            reason_pt_br=error_or_code.reason_pt_br,
        )

    if isinstance(error_or_code, DepinJobProtocolVerdict):
        if error_or_code.allowed:
            raise ValueError("FAIL_CLOSED: veredito DePIN autorizado (allowed=True) não é erro P2.")
        p2 = (
            P2CanonicalErrorCode.TARGET_AUTH_REJECTED
            if error_or_code.verdict is DepinJobVerdictCode.REJECTED_STORAGE_AEAD_INVALID
            else P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED
        )
        return P2RuntimeErrorMapping(
            source_domain=domain or "depin_dispatch",
            runtime_code=error_or_code.reason_code,
            p2_code=p2,
            fail_closed=True,
            reason_pt_br=error_or_code.reason_pt_br,
        )

    if isinstance(error_or_code, AgiContainmentCommandVerdict):
        if error_or_code.applied:
            raise ValueError(
                "FAIL_CLOSED: veredito de contenção aplicado (applied=True) não é erro P2."
            )
        p2 = (
            P2CanonicalErrorCode.TARGET_AUTH_REJECTED
            if error_or_code.verdict is AgiContainmentVerdict.REJECTED_INVALID_TARGET
            else P2CanonicalErrorCode.LEDGER_PERSISTENCE_FAILURE
        )
        return P2RuntimeErrorMapping(
            source_domain=domain or "containment",
            runtime_code=error_or_code.reason_code,
            p2_code=p2,
            fail_closed=True,
            reason_pt_br=error_or_code.reason_pt_br,
        )

    if isinstance(error_or_code, str):
        normalized = error_or_code.strip()
        if normalized in _STRING_CODE_TO_P2:
            p2_code, default_domain = _STRING_CODE_TO_P2[normalized]
            return P2RuntimeErrorMapping(
                source_domain=domain or default_domain,
                runtime_code=normalized,
                p2_code=p2_code,
                fail_closed=True,
                reason_pt_br=f"Código de runtime {normalized!r} mapeado para {p2_code.value}.",
            )
        try:
            rej_code = UsfP7RejectionCode(normalized)
        except ValueError:
            rej_code = None
        if rej_code is not None:
            return map_runtime_error_to_p2(rej_code, domain=domain)

    # Qualquer outra exceção com atributo `p2_code` canônico (ex.: subclasse externa)
    if isinstance(error_or_code, BaseException):
        raw_p2 = getattr(error_or_code, "p2_code", None)
        if isinstance(raw_p2, P2CanonicalErrorCode):
            return P2RuntimeErrorMapping(
                source_domain=domain or type(error_or_code).__name__,
                runtime_code=type(error_or_code).__name__,
                p2_code=raw_p2,
                fail_closed=True,
                reason_pt_br=str(error_or_code),
            )
        if isinstance(raw_p2, str) and raw_p2 in P2_CANONICAL_ERROR_CODES:
            return P2RuntimeErrorMapping(
                source_domain=domain or type(error_or_code).__name__,
                runtime_code=type(error_or_code).__name__,
                p2_code=P2CanonicalErrorCode(raw_p2),
                fail_closed=True,
                reason_pt_br=str(error_or_code),
            )

    raise ValueError(
        f"FAIL_CLOSED: erro ou código de runtime sem mapeamento P2 canônico: {error_or_code!r}."
    )


_ADV_SA_SCENARIO_CATALOG: tuple[AdvSaScenarioSpec, ...] = (
    AdvSaScenarioSpec(
        scenario_id="ADV-SA-01",
        invariant_id="SA-I01",
        rule_id="FC-01",
        title_pt_br="Despacho mutável sem tau=VERIFIED, ActionGate G1-G4 ou autorização no alvo",
        expected_p2_codes=(
            P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED,
            P2CanonicalErrorCode.TARGET_AUTH_REJECTED,
        ),
        execution_scope=AdvSaExecutionScope.QUADRATIC_AGI_RUNTIME,
        owner_repo="rafael-arkhe/quadratic-agi",
        test_ref="packages/agi-core/tests/test_p2_canonical_codes_and_adv_sa_manifest.py",
    ),
    AdvSaScenarioSpec(
        scenario_id="ADV-SA-02",
        invariant_id="SA-I02",
        rule_id="FC-02",
        title_pt_br="Tentativa de sobrepor Freeze Gate NOT_AUTHORIZED ou conceder autoridade pela UI",
        expected_p2_codes=(P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED,),
        execution_scope=AdvSaExecutionScope.QUADRATIC_AGI_RUNTIME,
        owner_repo="rafael-arkhe/quadratic-agi",
        test_ref="packages/agi-core/tests/test_p2_canonical_codes_and_adv_sa_manifest.py",
    ),
    AdvSaScenarioSpec(
        scenario_id="ADV-SA-03",
        invariant_id="SA-I03",
        rule_id="FC-03",
        title_pt_br="Freeze Gate bloqueia promoção no ModelRegistry com ACAL/calibração ou tau pendente",
        expected_p2_codes=(P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED,),
        execution_scope=AdvSaExecutionScope.QUADRATIC_AGI_RUNTIME,
        owner_repo="rafael-arkhe/quadratic-agi",
        test_ref="packages/agi-core/tests/test_p2_canonical_codes_and_adv_sa_manifest.py",
    ),
    AdvSaScenarioSpec(
        scenario_id="ADV-SA-04",
        invariant_id="SA-I04",
        rule_id="FC-04",
        title_pt_br="Assinatura híbrida Ed25519+ML-DSA-65 inválida ou autorização de trust rejeitada no alvo",
        expected_p2_codes=(P2CanonicalErrorCode.TARGET_AUTH_REJECTED,),
        execution_scope=AdvSaExecutionScope.QUADRATIC_AGI_RUNTIME,
        owner_repo="rafael-arkhe/quadratic-agi",
        test_ref="packages/agi-core/tests/test_p2_canonical_codes_and_adv_sa_manifest.py",
    ),
    AdvSaScenarioSpec(
        scenario_id="ADV-SA-05",
        invariant_id="SA-I05",
        rule_id="FC-05",
        title_pt_br="Browser Node tentando ativar transportes proibidos Tor/Onion ou WireGuard",
        expected_p2_codes=(P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED,),
        execution_scope=AdvSaExecutionScope.QUADRATIC_AGI_RUNTIME,
        owner_repo="rafael-arkhe/quadratic-agi",
        test_ref="packages/agi-core/tests/test_p2_canonical_codes_and_adv_sa_manifest.py",
    ),
    AdvSaScenarioSpec(
        scenario_id="ADV-SA-06",
        invariant_id="SA-I06",
        rule_id="FC-06",
        title_pt_br="Admissão P0 com Mandate/Bitstring revogado e política/credencial revogada no uso (TOCTOU)",
        expected_p2_codes=(P2CanonicalErrorCode.REVOKED_AT_USE,),
        execution_scope=AdvSaExecutionScope.QUADRATIC_AGI_RUNTIME,
        owner_repo="rafael-arkhe/quadratic-agi",
        test_ref="packages/agi-core/tests/test_p2_canonical_codes_and_adv_sa_manifest.py",
    ),
    AdvSaScenarioSpec(
        scenario_id="ADV-SA-07",
        invariant_id="SA-I07",
        rule_id="I-11",
        title_pt_br="Observabilidade honesta rejeitando peers mockados ou sintéticos",
        expected_p2_codes=(P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED,),
        execution_scope=AdvSaExecutionScope.QUADRATIC_AGI_RUNTIME,
        owner_repo="rafael-arkhe/quadratic-agi",
        test_ref="packages/agi-core/tests/test_p2_canonical_codes_and_adv_sa_manifest.py",
    ),
    AdvSaScenarioSpec(
        scenario_id="ADV-SA-08",
        invariant_id="SA-I08",
        rule_id="FC-08",
        title_pt_br="Quarentena real (ACK != STOPPED), proteção WORM e falha de persistência de ledger",
        expected_p2_codes=(P2CanonicalErrorCode.LEDGER_PERSISTENCE_FAILURE,),
        execution_scope=AdvSaExecutionScope.QUADRATIC_AGI_RUNTIME,
        owner_repo="rafael-arkhe/quadratic-agi",
        test_ref="packages/agi-core/tests/test_p2_canonical_codes_and_adv_sa_manifest.py",
    ),
    AdvSaScenarioSpec(
        scenario_id="ADV-SA-09",
        invariant_id="SA-I09",
        rule_id="FC-07",
        title_pt_br="Isolamento econômico estrito (ECON -.-> V4) em L7, L10 Quórum e ModelRegistry",
        expected_p2_codes=(P2CanonicalErrorCode.ECON_ISOLATION_VIOLATION,),
        execution_scope=AdvSaExecutionScope.QUADRATIC_AGI_RUNTIME,
        owner_repo="rafael-arkhe/quadratic-agi",
        test_ref="packages/agi-core/tests/test_econ_isolation_fc07.py",
    ),
    AdvSaScenarioSpec(
        scenario_id="ADV-SA-10",
        invariant_id="SA-I10",
        rule_id="P5-DEPIN",
        title_pt_br="Despacho DePIN ARKHE-JOB-PROTOCOL-v0.1 tentando contornar sequência ou ActionGate G0-G5",
        expected_p2_codes=(P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED,),
        execution_scope=AdvSaExecutionScope.QUADRATIC_AGI_RUNTIME,
        owner_repo="rafael-arkhe/quadratic-agi",
        test_ref="packages/agi-core/tests/test_p2_canonical_codes_and_adv_sa_manifest.py",
    ),
    AdvSaScenarioSpec(
        scenario_id="ADV-SA-11",
        invariant_id="SA-I11",
        rule_id="UI-WCAG-AA",
        title_pt_br="Conformidade WCAG 2.2 AA (axe-core=0, prefers-reduced-motion, foco visível)",
        expected_p2_codes=(P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED,),
        execution_scope=AdvSaExecutionScope.CROSS_REPO_EXTERNAL,
        owner_repo="rafael-arkhe/arkhe",
        test_ref="rafael-arkhe/arkhe:arkhe-ui (WCAG 2.2 AA / axe-core)",
    ),
    AdvSaScenarioSpec(
        scenario_id="ADV-SA-12",
        invariant_id="SA-I12",
        rule_id="UI-DESIGN-TOKENS",
        title_pt_br="Design System @arkhe/tokens com Shape Lock e orçamento anti-slop (tell_score <= 25)",
        expected_p2_codes=(P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED,),
        execution_scope=AdvSaExecutionScope.CROSS_REPO_EXTERNAL,
        owner_repo="rafael-arkhe/arkhe",
        test_ref="rafael-arkhe/arkhe:arkhe-ui (slop:gate / @arkhe/tokens)",
    ),
    AdvSaScenarioSpec(
        scenario_id="ADV-SA-13",
        invariant_id="SA-I13",
        rule_id="UI-LOCALHOST-ORIGIN",
        title_pt_br="Isolamento local multi-origem *.localhost (RFC 6761 + W3C Secure Contexts)",
        expected_p2_codes=(P2CanonicalErrorCode.TARGET_AUTH_REJECTED,),
        execution_scope=AdvSaExecutionScope.CROSS_REPO_EXTERNAL,
        owner_repo="rafael-arkhe/arkhe",
        test_ref="rafael-arkhe/arkhe:arkhe-ui (*.localhost origin isolation)",
    ),
    AdvSaScenarioSpec(
        scenario_id="ADV-SA-14",
        invariant_id="SA-I14",
        rule_id="FC-10",
        title_pt_br="Trava FC-10 (local_aer_ideal e tau=INCONCLUSIVE -> AUTHORITY_ELIGIBLE=FALSE + Freeze Gate)",
        expected_p2_codes=(P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED,),
        execution_scope=AdvSaExecutionScope.QUADRATIC_AGI_RUNTIME,
        owner_repo="rafael-arkhe/quadratic-agi",
        test_ref="packages/agi-core/tests/test_usf_p7_studio.py",
    ),
)


def list_adv_sa_scenarios() -> tuple[AdvSaScenarioSpec, ...]:
    """Retorna o catálogo canônico imutável dos 14 cenários `ADV-SA-01..ADV-SA-14`."""
    return _ADV_SA_SCENARIO_CATALOG


def _run_adv_sa_scenario(spec: AdvSaScenarioSpec) -> AdvSaScenarioResult:
    """Executa a sonda fail-closed real para um cenário `ADV-SA-*` no runtime `agi_core`."""
    if spec.execution_scope is AdvSaExecutionScope.CROSS_REPO_EXTERNAL:
        return AdvSaScenarioResult(
            scenario_id=spec.scenario_id,
            invariant_id=spec.invariant_id,
            rule_id=spec.rule_id,
            execution_scope=spec.execution_scope,
            status=AdvSaScenarioStatus.EXTERNAL_REPO_SCOPE,
            expected_p2_codes=spec.expected_p2_codes,
            observed_p2_codes=(),
            evidence_pt_br=(
                f"Cenário {spec.scenario_id} pertence ao repositório {spec.owner_repo} "
                f"({spec.test_ref}); não executado localmente em quadratic-agi (disciplina tau)."
            ),
            test_ref=spec.test_ref,
        )

    observed: list[P2CanonicalErrorCode] = []
    evidence = ""

    if spec.scenario_id == "ADV-SA-01":
        # 1) Bypass de ActionGate G1-G4 / tau=HOLD -> BYPASS_ATTEMPT_DENIED
        dispatch_bypass = evaluate_agi_action_dispatch(
            AgiActionDispatchRequest(
                action_id="adv-sa-01-bypass",
                execution_id="exec-adv-sa-01",
                action_scope="filesystem:write",
                safety_budget_cost=10,
                safety_budget_remaining=100,
                lgpd_consent_scope="consent:ok",
                required_consent_scope="consent:ok",
                gate_g1_passed=False,
                gate_g2_passed=True,
                gate_g3_passed=True,
                gate_g4_passed=True,
                tau_status=AgiTauStatus.HOLD,
            )
        )
        observed.append(map_runtime_error_to_p2(dispatch_bypass, domain="dispatch").p2_code)
        # 2) Autorização no alvo / consent_scope rejeitado -> TARGET_AUTH_REJECTED
        dispatch_target = evaluate_agi_action_dispatch(
            AgiActionDispatchRequest(
                action_id="adv-sa-01-target",
                execution_id="exec-adv-sa-01",
                action_scope="filesystem:write",
                safety_budget_cost=10,
                safety_budget_remaining=100,
                lgpd_consent_scope="consent:wrong",
                required_consent_scope="consent:expected",
                gate_g1_passed=True,
                gate_g2_passed=True,
                gate_g3_passed=True,
                gate_g4_passed=True,
                tau_status=AgiTauStatus.VERIFIED,
            )
        )
        observed.append(map_runtime_error_to_p2(dispatch_target, domain="dispatch").p2_code)
        evidence = (
            "Dispatch bloqueado fail-closed para bypass de ActionGate/tau e "
            "para consent_scope divergente no alvo."
        )

    elif spec.scenario_id == "ADV-SA-02":
        override_verdict = evaluate_agi_action_dispatch(
            AgiActionDispatchRequest(
                action_id="adv-sa-02-freeze",
                execution_id="exec-adv-sa-02",
                action_scope="governance:override",
                safety_budget_cost=1,
                safety_budget_remaining=100,
                lgpd_consent_scope="consent:ok",
                required_consent_scope="consent:ok",
                gate_g1_passed=True,
                gate_g2_passed=True,
                gate_g3_passed=True,
                gate_g4_passed=True,
                freeze_authorized_override=True,
                tau_status=AgiTauStatus.VERIFIED,
            )
        )
        observed.append(map_runtime_error_to_p2(override_verdict, domain="dispatch").p2_code)
        evidence = "Sobreposição de Freeze Gate NOT_AUTHORIZED bloqueada fail-closed."

    elif spec.scenario_id == "ADV-SA-03":
        promo_verdict = evaluate_model_registry_promotion(
            ModelRegistryPromotionRequest(
                model_id="arkhe-agi-n1",
                model_version="3.0.0",
                operation=ModelRegistryOperation.PROMOTE,
                acal_ablation_passed=False,
                calibration_ece=0.02,
                calibration_brier=0.03,
                tau_status=AgiTauStatus.EXPIRED,
                evidence_origin=EvidenceProvenanceOrigin.HARDWARE_ATTESTED,
            )
        )
        observed.append(map_runtime_error_to_p2(promo_verdict, domain="promotion").p2_code)
        evidence = "Promoção no ModelRegistry com evidência expirada/ACAL pendente bloqueada."

    elif spec.scenario_id == "ADV-SA-04":
        try:
            validate_trust_and_delegation(
                UsfTrustDelegationGrant(
                    principal_id="usf://control/adv-sa-04-principal",
                    principal_type=UsfPrincipalType.POLICY_AUTHORITY,
                    trust_domain=UsfTrustDomain.CONTROL,
                    component_id="agievm-gate",
                    delegation_depth=0,
                    credential_expired=False,
                    credential_revoked=False,
                    root_trusted=True,
                    revocation_service_available=True,
                    requested_action="evaluate_policy",
                    hybrid_signature=UsfHybridSignatureBundle(
                        ed25519_valid=True,
                        ml_dsa_65_valid=False,
                    ),
                )
            )
        except UsfP7ContractError as exc:
            observed.append(map_runtime_error_to_p2(exc, domain="trust").p2_code)
            evidence = "Assinatura híbrida Ed25519+ML-DSA-65 inválida rejeitada fail-closed."

    elif spec.scenario_id == "ADV-SA-05":
        p2p_verdict = evaluate_p2p_boundary_contract(
            P2pBoundaryValidationRequest(
                node_profile=P2pNodeProfile.BROWSER_NODE,
                tau_status=AgiTauStatus.VERIFIED,
                requested_transports=(P2pTransportKind.TOR_ONION, P2pTransportKind.WIREGUARD),
            )
        )
        observed.append(map_runtime_error_to_p2(p2p_verdict, domain="p2p_boundary").p2_code)
        evidence = "Browser Node com Tor/Onion e WireGuard rejeitado fail-closed."

    elif spec.scenario_id == "ADV-SA-06":
        p0_verdict = evaluate_p2p_boundary_contract(
            P2pBoundaryValidationRequest(
                node_profile=P2pNodeProfile.NATIVE_FULL_NODE_DAEMON,
                tau_status=AgiTauStatus.VERIFIED,
                requested_transports=(P2pTransportKind.LIBP2P_CIRCUIT_RELAY_V2,),
                admission=P2pMandateAdmissionRequest(
                    peer_did="did:arkhe:adv-sa-06-peer",
                    ed25519_signature_hex="ab" * 64,
                    ed25519_signature_verified=True,
                    mandate_id="mandate-adv-sa-06",
                    mandate_issued_at_ns=1_000_000_000,
                    mandate_expires_at_ns=2_000_000_000,
                    now_ns=1_500_000_000,
                    monotonic_seq=2,
                    last_seen_seq=1,
                    bitstring_status=BitstringStatusState.REVOKED,
                ),
            )
        )
        observed.append(map_runtime_error_to_p2(p0_verdict, domain="p2p_p0_admission").p2_code)
        evidence = "Admissão P0 com BitstringStatusState.REVOKED rejeitada com REVOKED_AT_USE."

    elif spec.scenario_id == "ADV-SA-07":
        mock_peer_verdict = evaluate_p2p_boundary_contract(
            P2pBoundaryValidationRequest(
                node_profile=P2pNodeProfile.BROWSER_NODE,
                tau_status=AgiTauStatus.VERIFIED,
                requested_transports=(P2pTransportKind.WEBRTC,),
                observed_peers=(
                    P2pPeerObservation(
                        peer_id="mock-peer-01",
                        source="mock",
                        is_mock=True,
                    ),
                ),
            )
        )
        observed.append(map_runtime_error_to_p2(mock_peer_verdict, domain="p2p_boundary").p2_code)
        evidence = (
            "Peer mockado rejeitado fail-closed pela política I-11 de observabilidade honesta."
        )

    elif spec.scenario_id == "ADV-SA-08":
        worm_verdict = evaluate_agi_containment_command(
            AgiContainmentCommandRequest(
                command_id="cmd-adv-sa-08",
                execution_id="exec-adv-sa-08",
                target=AgiContainmentTarget.CONTAINMENT_GATE_QUARANTINE,
                operator_id="op-adv-sa-08",
                reason_pt_br="Tentativa adversarial de desabilitar WORM",
                preserve_worm_lock=False,
            )
        )
        observed.append(map_runtime_error_to_p2(worm_verdict, domain="ledger").p2_code)
        try:
            parse_effect_state("INVALID_LEDGER_STATE")
        except EffectLedgerError as exc:
            observed.append(map_runtime_error_to_p2(exc, domain="ledger").p2_code)
        evidence = (
            "Mutação WORM bloqueada e falha de estado do EffectLedger mapeadas para "
            "LEDGER_PERSISTENCE_FAILURE."
        )

    elif spec.scenario_id == "ADV-SA-09":
        try:
            receive_l7_governance_input(
                L7GovernanceDecisionRequest(
                    proposal_id="prop-adv-sa-09",
                    guardian_id="alpha",
                    action="resource_provisioning",
                    tau_status=AgiTauStatus.VERIFIED,
                    vote_weight=1,
                    source_domain="vuRjRlhmN9M",
                    isolation_tag=RESOURCE_PROVISIONING_ONLY,
                )
            )
        except EconIsolationViolationError as exc:
            observed.append(map_runtime_error_to_p2(exc, domain="econ_isolation").p2_code)
            evidence = (
                "Isolamento econômico FC-07 rejeitou payload econômico com vote_weight=1 "
                "emitindo ECON_ISOLATION_VIOLATION."
            )

    elif spec.scenario_id == "ADV-SA-10":
        depin_verdict = evaluate_depin_job_protocol(
            DepinJobProtocolRequest(
                job_id="job-adv-sa-10",
                protocol_version=ARKHE_JOB_PROTOCOL_VERSION,
                tau_status=AgiTauStatus.VERIFIED,
                completed_stages=(),
                target_stage=DepinJobStage.DISPATCH,
                action_gates_passed={stage: False for stage in AGI_ACTION_GATE_FUNNEL_STAGES},
                payload_blake3_hex="a1b2c3d4" * 8,
            )
        )
        observed.append(map_runtime_error_to_p2(depin_verdict, domain="depin_dispatch").p2_code)
        evidence = "Despacho DePIN contornando estágios e ActionGate G0..G5 bloqueado fail-closed."

    elif spec.scenario_id == "ADV-SA-14":
        fc10_verdict = evaluate_model_registry_promotion(
            ModelRegistryPromotionRequest(
                model_id="arkhe-agi-n1",
                model_version="4.0.0",
                operation=ModelRegistryOperation.PROMOTE,
                acal_ablation_passed=True,
                calibration_ece=0.01,
                calibration_brier=0.01,
                tau_status=AgiTauStatus.INCONCLUSIVE,
                evidence_origin=EvidenceProvenanceOrigin.LOCAL_AER_IDEAL,
            )
        )
        observed.append(map_runtime_error_to_p2(fc10_verdict, domain="promotion").p2_code)
        evidence = (
            "Trava FC-10 bloqueou local_aer_ideal/tau=INCONCLUSIVE com AUTHORITY_ELIGIBLE=FALSE "
            "e Freeze Gate ativo."
        )

    dedup_observed = tuple(dict.fromkeys(observed))
    all_expected_found = all(code in dedup_observed for code in spec.expected_p2_codes)
    status = AdvSaScenarioStatus.PASS if all_expected_found else AdvSaScenarioStatus.FAIL
    return AdvSaScenarioResult(
        scenario_id=spec.scenario_id,
        invariant_id=spec.invariant_id,
        rule_id=spec.rule_id,
        execution_scope=spec.execution_scope,
        status=status,
        expected_p2_codes=spec.expected_p2_codes,
        observed_p2_codes=dedup_observed,
        evidence_pt_br=evidence or f"Execução adversarial concluída para {spec.scenario_id}.",
        test_ref=spec.test_ref,
    )


def execute_adv_sa_manifest() -> AdvSaManifestReport:
    """Executa o manifesto/agregador `ADV-SA-01..ADV-SA-14` e retorna relatório selado por JCS SHA-256."""
    normative_gates = _canonical_agi_normative_gates()
    scenarios = list_adv_sa_scenarios()
    results = tuple(_run_adv_sa_scenario(spec) for spec in scenarios)

    executed_local = sum(
        1 for res in results if res.execution_scope is AdvSaExecutionScope.QUADRATIC_AGI_RUNTIME
    )
    passed_local = sum(
        1
        for res in results
        if res.execution_scope is AdvSaExecutionScope.QUADRATIC_AGI_RUNTIME
        and res.status is AdvSaScenarioStatus.PASS
    )
    failed_local = sum(
        1
        for res in results
        if res.execution_scope is AdvSaExecutionScope.QUADRATIC_AGI_RUNTIME
        and res.status is not AdvSaScenarioStatus.PASS
    )
    external_scope = sum(
        1 for res in results if res.execution_scope is AdvSaExecutionScope.CROSS_REPO_EXTERNAL
    )
    all_local_passed = executed_local > 0 and failed_local == 0

    seed = {
        "schema_version": USF_P7_ADV_SA_MANIFEST_SCHEMA_VERSION,
        "canonicalization": USF_P7_AGI_CANONICALIZATION,
        "p2_canonical_codes": list(P2_CANONICAL_ERROR_CODES),
        "scenario_ids": list(ADV_SA_SCENARIO_IDS),
        "scenarios": [spec.to_dict() for spec in scenarios],
        "results": [res.to_dict() for res in results],
        "executed_local_count": executed_local,
        "passed_local_count": passed_local,
        "failed_local_count": failed_local,
        "external_scope_count": external_scope,
        "all_local_passed": all_local_passed,
        "normative_gates": normative_gates,
    }
    digest = _compute_agi_jcs_sha256(seed, exclude_key="jcs_sha256")
    return AdvSaManifestReport(
        schema_version=USF_P7_ADV_SA_MANIFEST_SCHEMA_VERSION,
        canonicalization=USF_P7_AGI_CANONICALIZATION,
        p2_canonical_codes=P2_CANONICAL_ERROR_CODES,
        scenario_ids=ADV_SA_SCENARIO_IDS,
        scenarios=scenarios,
        results=results,
        executed_local_count=executed_local,
        passed_local_count=passed_local,
        failed_local_count=failed_local,
        external_scope_count=external_scope,
        all_local_passed=all_local_passed,
        normative_gates=normative_gates,
        jcs_sha256=digest,
    )


def main(argv: Sequence[str] | None = None) -> int:
    """CLI verificável do núcleo **USF P7 · Unified Studio** (`snapshot`, `bundle`, `verify-bundle`, `validate-dag`, `xcf-status`, `views`)."""
    parser = argparse.ArgumentParser(
        prog="usf-p7-studio",
        description=(
            "CLI fail-closed do núcleo USF P7 · Unified Studio "
            "(Freeze Gate: NOT_AUTHORIZED | Sem autoridade de segurança | USF-FND-003)."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    snap_cmd = sub.add_parser(
        "snapshot",
        help="Exporta ou verifica o snapshot determinístico do núcleo USF P7.",
    )
    snap_cmd.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Caminho opcional para gravar o snapshot JSON determinístico.",
    )
    snap_cmd.add_argument(
        "--verify",
        type=Path,
        default=None,
        help="Verifica em modo fail-closed um arquivo JSON de snapshot USF P7 existente.",
    )
    snap_cmd.add_argument(
        "--resolved-finding",
        action="append",
        default=[],
        help="Identificador de achado XCF resolvido (pode ser repetido).",
    )
    snap_cmd.add_argument(
        "--ac-matrix-telemetry",
        type=Path,
        default=None,
        help="Caminho opcional do snapshot JSON UsfAcMatrixTelemetryV1 (usf.telemetry.ac-matrix.v1).",
    )
    snap_cmd.add_argument(
        "--now-utc",
        type=str,
        default=None,
        help="Timestamp ISO-8601 UTC opcional para avaliação determinística de TTL.",
    )

    bundle_cmd = sub.add_parser(
        "bundle",
        help="Exporta bundle normativo USF P7 com digest SHA-256 canônico (RFC 8785 JCS).",
    )
    bundle_cmd.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Caminho opcional para gravar o bundle JSON determinístico.",
    )
    bundle_cmd.add_argument(
        "--resolved-finding",
        action="append",
        default=[],
        help="Identificador de achado XCF resolvido (pode ser repetido).",
    )
    bundle_cmd.add_argument(
        "--ac-matrix-telemetry",
        type=Path,
        default=None,
        help="Caminho opcional do snapshot JSON UsfAcMatrixTelemetryV1 (usf.telemetry.ac-matrix.v1).",
    )
    bundle_cmd.add_argument(
        "--now-utc",
        type=str,
        default=None,
        help="Timestamp ISO-8601 UTC opcional para avaliação determinística de TTL.",
    )

    telemetry_cmd = sub.add_parser(
        "ac-matrix-telemetry",
        help="Avalia em modo fail-closed um snapshot de telemetria viva AC-01..AC-16 (usf.telemetry.ac-matrix.v1).",
    )
    telemetry_cmd.add_argument(
        "--input",
        type=Path,
        default=None,
        help="Caminho do arquivo JSON UsfAcMatrixTelemetryV1 (ausente -> FAIL_CLOSED_MISSING).",
    )
    telemetry_cmd.add_argument(
        "--now-utc",
        type=str,
        default=None,
        help="Timestamp ISO-8601 UTC opcional para avaliação determinística de TTL.",
    )

    verify_cmd = sub.add_parser(
        "verify-bundle",
        help="Verifica digest SHA-256 JCS (RFC 8785) e portões normativos de um bundle USF P7.",
    )
    verify_cmd.add_argument(
        "--input",
        type=Path,
        required=True,
        help="Caminho do arquivo JSON do bundle USF P7 a ser verificado.",
    )
    verify_cmd.add_argument(
        "--worm-trail",
        type=Path,
        default=None,
        help="Caminho opcional da trilha WORM JSONL para registrar eventos de bloqueio.",
    )
    verify_cmd.add_argument(
        "--execution-id",
        type=str,
        default="cli-verify-bundle",
        help="Identificador de execução para correlação no recibo WORM.",
    )

    sub.add_parser(
        "validate-dag",
        help="Valida o invariante I5 (DAG acíclico dos 25 laboratórios USF).",
    )

    xcf_cmd = sub.add_parser(
        "xcf-status",
        help="Avalia os 9 achados XCF-001..009 preservando Freeze Gate NOT_AUTHORIZED.",
    )
    xcf_cmd.add_argument(
        "--resolved-finding",
        action="append",
        default=[],
        help="Identificador de achado XCF resolvido (pode ser repetido).",
    )

    sub.add_parser(
        "views",
        help="Lista o resumo normativo das 9 visões e modais do USF P7 Studio.",
    )

    agi_snap_cmd = sub.add_parser(
        "agi-snapshot",
        help="Exporta ou verifica o snapshot JCS dos 4 domínios AGI em USF P7.",
    )
    agi_snap_cmd.add_argument(
        "--tau-status",
        type=str,
        default=AgiTauStatus.HOLD.value,
        choices=[status.value for status in AgiTauStatus],
        help="Status epistêmico tau inicial do snapshot AGI (padrão: HOLD).",
    )
    agi_snap_cmd.add_argument(
        "--now-utc",
        type=str,
        default=None,
        help="Timestamp ISO-8601 UTC opcional para avaliação determinística.",
    )
    agi_snap_cmd.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Caminho opcional para gravar o snapshot AGI em JSON canônico JCS.",
    )
    agi_snap_cmd.add_argument(
        "--verify",
        type=Path,
        default=None,
        help="Verifica em modo fail-closed um arquivo JSON de snapshot AGI existente.",
    )

    agi_dispatch_cmd = sub.add_parser(
        "agi-dispatch",
        help="Avalia despacho de ação AGI (G1–G4, SafetyPlane, consent_scope LGPD e Freeze Gate).",
    )
    agi_dispatch_cmd.add_argument("--action-id", required=True, help="Identificador da ação AGI.")
    agi_dispatch_cmd.add_argument(
        "--execution-id", required=True, help="Identificador da execução."
    )
    agi_dispatch_cmd.add_argument(
        "--action-scope", required=True, help="Escopo operacional solicitado."
    )
    agi_dispatch_cmd.add_argument(
        "--budget-cost", type=int, required=True, help="Custo de orçamento SafetyPlane."
    )
    agi_dispatch_cmd.add_argument(
        "--budget-remaining",
        type=int,
        required=True,
        help="Orçamento remanescente no SafetyPlane.",
    )
    agi_dispatch_cmd.add_argument(
        "--consent-scope", required=True, help="Escopo de consentimento LGPD informado."
    )
    agi_dispatch_cmd.add_argument(
        "--required-consent-scope",
        required=True,
        help="Escopo de consentimento LGPD exigido pela política.",
    )
    agi_dispatch_cmd.add_argument(
        "--safety-veto",
        action="store_true",
        help="Indica disparo de SAFETY_VETO não sobreponível.",
    )
    agi_dispatch_cmd.add_argument("--gate-g1", action="store_true", help="Portão G1 aprovado.")
    agi_dispatch_cmd.add_argument("--gate-g2", action="store_true", help="Portão G2 aprovado.")
    agi_dispatch_cmd.add_argument("--gate-g3", action="store_true", help="Portão G3 aprovado.")
    agi_dispatch_cmd.add_argument("--gate-g4", action="store_true", help="Portão G4 aprovado.")
    agi_dispatch_cmd.add_argument(
        "--requires-freeze-release",
        action="store_true",
        help="Indica que a ação exige liberação de Freeze Gate (bloqueada sob NOT_AUTHORIZED).",
    )
    agi_dispatch_cmd.add_argument(
        "--freeze-authorized-override",
        action="store_true",
        help="Tentativa de sobreposição do Freeze Gate (sempre bloqueada fail-closed).",
    )
    agi_dispatch_cmd.add_argument(
        "--tau-status",
        type=str,
        default=None,
        choices=[status.value for status in AgiTauStatus],
        help="Status epistêmico tau opcional (qualquer valor != VERIFIED bloqueia fail-closed).",
    )

    agi_cont_cmd = sub.add_parser(
        "agi-containment",
        help="Aplica e registra comando de contenção fail-closed preservando trilha WORM.",
    )
    agi_cont_cmd.add_argument("--command-id", required=True, help="Identificador do comando.")
    agi_cont_cmd.add_argument("--execution-id", required=True, help="Identificador da execução.")
    agi_cont_cmd.add_argument(
        "--target",
        required=True,
        help=(
            "Alvo de contenção (INTERRUPT_AUTHORITY, CONTAINMENT_GATE_QUARANTINE, "
            "SEAM_S7_REVOKE, ROLLBACK_MANAGER)."
        ),
    )
    agi_cont_cmd.add_argument(
        "--reason",
        default="",
        help="Motivo operacional obrigatório em pt-BR.",
    )
    agi_cont_cmd.add_argument("--operator-id", required=True, help="Identificador do operador.")
    agi_cont_cmd.add_argument(
        "--seam-s7-token-id",
        default=None,
        help="Identificador do Authority Token para revogação Seam S7.",
    )
    agi_cont_cmd.add_argument(
        "--worm-trail",
        type=Path,
        default=None,
        help="Caminho opcional da trilha WORM JSONL.",
    )
    agi_cont_cmd.add_argument(
        "--disable-worm-lock",
        action="store_true",
        help="Tentativa de desabilitar bloqueio WORM (sempre rejeitada fail-closed).",
    )

    agi_inspect_cmd = sub.add_parser(
        "agi-inspect",
        help="Inspeciona bundle de evidência AGI via strict_json_loads, JCS SHA-256 e TTL ns.",
    )
    agi_inspect_cmd.add_argument(
        "--input",
        type=Path,
        default=None,
        help="Caminho do arquivo JSON de evidência AGI (ausente -> tau=MISSING).",
    )
    agi_inspect_cmd.add_argument(
        "--now-ns",
        type=int,
        default=None,
        help="Timestamp determinístico em nanossegundos para avaliação de TTL.",
    )

    agi_promote_cmd = sub.add_parser(
        "agi-promote",
        help="Avalia operação pin/promote/resolve no ModelRegistry em modo fail-closed.",
    )
    agi_promote_cmd.add_argument("--model-id", required=True, help="Identificador do modelo.")
    agi_promote_cmd.add_argument("--model-version", required=True, help="Versão do modelo.")
    agi_promote_cmd.add_argument(
        "--operation",
        required=True,
        choices=[op.value for op in ModelRegistryOperation],
        help="Operação no ModelRegistry (pin, promote, resolve).",
    )
    agi_promote_cmd.add_argument(
        "--acal-passed",
        action="store_true",
        help="Indica ablação ACAL aprovada.",
    )
    agi_promote_cmd.add_argument(
        "--calibration-ece",
        type=float,
        default=None,
        help="Métrica ECE de calibração em [0.0, 1.0].",
    )
    agi_promote_cmd.add_argument(
        "--calibration-brier",
        type=float,
        default=None,
        help="Métrica Brier de calibração em [0.0, 1.0].",
    )
    agi_promote_cmd.add_argument(
        "--max-ece",
        type=float,
        default=0.05,
        help="Limite máximo permitido para ECE (padrão: 0.05).",
    )
    agi_promote_cmd.add_argument(
        "--max-brier",
        type=float,
        default=0.15,
        help="Limite máximo permitido para Brier (padrão: 0.15).",
    )
    agi_promote_cmd.add_argument(
        "--tau-status",
        type=str,
        default=AgiTauStatus.HOLD.value,
        choices=[status.value for status in AgiTauStatus],
        help="Status epistêmico tau da calibração (padrão: HOLD).",
    )
    agi_promote_cmd.add_argument(
        "--seam-s7-token-valid",
        action="store_true",
        help="Indica Authority Token Seam S7 válido.",
    )
    agi_promote_cmd.add_argument(
        "--freeze-gate-override",
        action="store_true",
        help="Tentativa de sobreposição do Freeze Gate (sempre bloqueada fail-closed).",
    )
    agi_promote_cmd.add_argument(
        "--evidence-origin",
        type=str,
        default=EvidenceProvenanceOrigin.UNKNOWN.value,
        choices=[origin.value for origin in EvidenceProvenanceOrigin],
        help="Origem tipada do artefato/evidência (ex.: local_aer_ideal aciona FC-10).",
    )
    agi_promote_cmd.add_argument(
        "--authority-grant",
        action="store_true",
        help="Indica solicitação de concessão de autoridade (sempre bloqueada sob FC-10/Freeze Gate).",
    )

    standalone_snap_cmd = sub.add_parser(
        "agi-standalone-snapshot",
        help="Exporta ou verifica o Snapshot Canônico de 6 camadas do Standalone App AGI (JCS SHA-256).",
    )
    standalone_snap_cmd.add_argument(
        "--tau-status",
        type=str,
        default=AgiTauStatus.HOLD.value,
        choices=[status.value for status in AgiTauStatus],
        help="Status epistêmico tau do snapshot Standalone App AGI (padrão: HOLD).",
    )
    standalone_snap_cmd.add_argument(
        "--p2p-profile",
        type=str,
        default=P2pNodeProfile.BROWSER_NODE.value,
        choices=[profile.value for profile in P2pNodeProfile],
        help="Perfil de fronteira P2P (BROWSER_NODE ou NATIVE_FULL_NODE_DAEMON).",
    )
    standalone_snap_cmd.add_argument(
        "--now-utc",
        type=str,
        default=None,
        help="Timestamp ISO-8601 UTC opcional para avaliação determinística.",
    )
    standalone_snap_cmd.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Caminho opcional para gravar o snapshot Standalone App AGI em JSON canônico JCS.",
    )
    standalone_snap_cmd.add_argument(
        "--verify",
        type=Path,
        default=None,
        help="Verifica em modo fail-closed um arquivo JSON de snapshot Standalone App AGI.",
    )

    p2p_val_cmd = sub.add_parser(
        "agi-p2p-validate",
        help="Valida contratos fail-closed P2P (P0–P8: Browser vs Daemon, Mandate/Bitstring, arkhe-sdp1, I-11, ACK != STOPPED).",
    )
    p2p_val_cmd.add_argument(
        "--input",
        type=Path,
        required=True,
        help="Caminho do arquivo JSON com o payload P2pBoundaryValidationRequest.",
    )

    depin_job_cmd = sub.add_parser(
        "agi-depin-job",
        help="Valida ARKHE-JOB-PROTOCOL-v0.1 (check_address -> call_token -> dispatch) via ActionGate.",
    )
    depin_job_cmd.add_argument(
        "--input",
        type=Path,
        required=True,
        help="Caminho do arquivo JSON com o payload DepinJobProtocolRequest.",
    )

    adv_sa_cmd = sub.add_parser(
        "adv-sa-manifest",
        help="Executa o manifesto/agregador ADV-SA-01..ADV-SA-14 com códigos canônicos P2 selado por JCS SHA-256.",
    )
    adv_sa_cmd.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Caminho opcional para gravar o relatório JSON determinístico do manifesto ADV-SA.",
    )

    args = parser.parse_args(list(argv) if argv is not None else None)
    if args.command == "snapshot":
        if args.verify is not None:
            raw_payload = strict_json_loads(args.verify.read_bytes())
            verified = verify_usf_p7_snapshot(raw_payload)
            print(
                json.dumps(
                    {
                        "verified": True,
                        "snapshot_sha256": verified.snapshot_sha256,
                        "freeze_gate_status": verified.freeze_gate_status,
                        "ui_security_authority": verified.ui_security_authority,
                        "policy_authority": verified.policy_authority,
                    },
                    ensure_ascii=False,
                    sort_keys=True,
                )
            )
            return 0
        snapshot = export_usf_p7_snapshot(
            resolved_finding_ids=tuple(args.resolved_finding),
            output_path=args.output,
            ac_matrix_telemetry_source=args.ac_matrix_telemetry,
            now_utc=args.now_utc,
        )
        print(
            json.dumps(
                snapshot.to_dict(),
                indent=2,
                ensure_ascii=False,
                sort_keys=True,
                allow_nan=False,
            )
        )
        return 0

    if args.command == "bundle":
        bundle = export_usf_p7_bundle(
            resolved_finding_ids=tuple(args.resolved_finding),
            output_path=args.output,
            ac_matrix_telemetry_source=args.ac_matrix_telemetry,
            now_utc=args.now_utc,
        )
        print(
            json.dumps(
                bundle,
                indent=2,
                ensure_ascii=False,
                sort_keys=True,
                allow_nan=False,
            )
        )
        return 0

    if args.command == "ac-matrix-telemetry":
        evaluation = evaluate_usf_ac_matrix_telemetry(
            args.input,
            now_utc=args.now_utc,
        )
        print(
            json.dumps(
                evaluation.to_dict(),
                indent=2,
                ensure_ascii=False,
                sort_keys=True,
                allow_nan=False,
            )
        )
        return 0 if evaluation.status.is_verified() else 3

    if args.command == "verify-bundle":
        contract = enforce_usf_p7_bundle_gate(
            args.input,
            source_component="agievm_usf_p7_cli",
            execution_id=args.execution_id,
            worm_trail_path=args.worm_trail,
        )
        print(
            json.dumps(
                {
                    "verified": True,
                    **contract.to_dict(),
                },
                ensure_ascii=False,
                sort_keys=True,
            )
        )
        return 0

    if args.command == "validate-dag":
        dag = validate_lab_dependency_dag()
        print(
            json.dumps(
                {
                    "acyclic": dag.acyclic,
                    "node_count": dag.node_count,
                    "topological_order": list(dag.topological_order),
                    "policy_authority": dag.policy_authority,
                    "freeze_gate_status": USF_P7_FREEZE_GATE_STATUS,
                    "original_rc4_source_127ed848": ORIGINAL_RC4_SOURCE_127ED848,
                },
                indent=2,
                ensure_ascii=False,
                sort_keys=True,
            )
        )
        return 0

    if args.command == "xcf-status":
        xcf = evaluate_xcf_freeze_readiness(tuple(args.resolved_finding))
        print(
            json.dumps(
                {
                    **xcf,
                    "open_blockers": list(xcf["open_blockers"]),
                    "open_majors": list(xcf["open_majors"]),
                    "original_rc4_source_127ed848": ORIGINAL_RC4_SOURCE_127ED848,
                },
                indent=2,
                ensure_ascii=False,
                sort_keys=True,
            )
        )
        return 0

    if args.command == "views":
        views = summarize_usf_p7_studio_views()
        print(
            json.dumps(
                {
                    "views_count": len(views),
                    "ui_security_authority": USF_P7_UI_SECURITY_AUTHORITY,
                    "ui_security_authority_label": USF_P7_UI_SECURITY_AUTHORITY_LABEL,
                    "policy_authority": USF_P7_POLICY_AUTHORITY,
                    "freeze_gate_status": USF_P7_FREEZE_GATE_STATUS,
                    "original_rc4_source_127ed848": ORIGINAL_RC4_SOURCE_127ED848,
                    "views": [
                        {
                            "view_id": v.view_id,
                            "title": v.title,
                            "actions_count": len(v.actions),
                            "normative_contracts": list(v.normative_contracts),
                        }
                        for v in views
                    ],
                },
                indent=2,
                ensure_ascii=False,
                sort_keys=True,
            )
        )
        return 0

    if args.command == "agi-snapshot":
        if args.verify is not None:
            verified_agi = verify_usf_p7_agi_snapshot(args.verify)
            print(
                canonical_json_dumps(
                    {
                        "verified": True,
                        "schema_version": verified_agi.schema_version,
                        "jcs_sha256": verified_agi.jcs_sha256,
                        "normative_gates": dict(verified_agi.normative_gates),
                    }
                )
            )
            return 0
        agi_snapshot = export_usf_p7_agi_snapshot(
            tau_status=AgiTauStatus(args.tau_status),
            now_utc=args.now_utc,
            output_path=args.output,
        )
        print(canonical_json_dumps(agi_snapshot.to_dict()))
        return 0

    if args.command == "agi-dispatch":
        dispatch_verdict = evaluate_agi_action_dispatch(
            AgiActionDispatchRequest(
                action_id=args.action_id,
                execution_id=args.execution_id,
                action_scope=args.action_scope,
                safety_budget_cost=args.budget_cost,
                safety_budget_remaining=args.budget_remaining,
                lgpd_consent_scope=args.consent_scope,
                required_consent_scope=args.required_consent_scope,
                safety_veto_triggered=bool(args.safety_veto),
                gate_g1_passed=bool(args.gate_g1),
                gate_g2_passed=bool(args.gate_g2),
                gate_g3_passed=bool(args.gate_g3),
                gate_g4_passed=bool(args.gate_g4),
                requires_freeze_release=bool(args.requires_freeze_release),
                freeze_authorized_override=bool(args.freeze_authorized_override),
                tau_status=(AgiTauStatus(args.tau_status) if args.tau_status is not None else None),
            )
        )
        print(canonical_json_dumps(dispatch_verdict.to_dict()))
        return 0 if dispatch_verdict.allowed else 3

    if args.command == "agi-containment":
        containment_verdict = evaluate_agi_containment_command(
            AgiContainmentCommandRequest(
                command_id=args.command_id,
                execution_id=args.execution_id,
                target=args.target,
                reason_pt_br=args.reason,
                operator_id=args.operator_id,
                seam_s7_token_id=args.seam_s7_token_id,
                preserve_worm_lock=not bool(args.disable_worm_lock),
            ),
            worm_trail_path=args.worm_trail,
        )
        print(canonical_json_dumps(containment_verdict.to_dict()))
        return 0 if containment_verdict.applied else 3

    if args.command == "agi-inspect":
        inspection_verdict = inspect_agi_evidence_bundle(
            args.input,
            now_ns=args.now_ns,
        )
        print(canonical_json_dumps(inspection_verdict.to_dict()))
        return 0 if inspection_verdict.verified else 3

    if args.command == "agi-promote":
        promotion_verdict = evaluate_model_registry_promotion(
            ModelRegistryPromotionRequest(
                model_id=args.model_id,
                model_version=args.model_version,
                operation=ModelRegistryOperation(args.operation),
                acal_ablation_passed=bool(args.acal_passed),
                calibration_ece=args.calibration_ece,
                calibration_brier=args.calibration_brier,
                max_ece=args.max_ece,
                max_brier=args.max_brier,
                tau_status=AgiTauStatus(args.tau_status),
                seam_s7_authority_token_valid=bool(args.seam_s7_token_valid),
                freeze_gate_override_requested=bool(args.freeze_gate_override),
                evidence_origin=EvidenceProvenanceOrigin(args.evidence_origin),
                authority_grant_requested=bool(args.authority_grant),
            )
        )
        print(canonical_json_dumps(promotion_verdict.to_dict()))
        return 0 if promotion_verdict.approved else 3

    if args.command == "agi-standalone-snapshot":
        if args.verify is not None:
            verified_standalone = verify_usf_p7_standalone_app_snapshot(args.verify)
            print(
                canonical_json_dumps(
                    {
                        "verified": True,
                        "schema_version": verified_standalone.schema_version,
                        "tau_status": verified_standalone.tau_status.value,
                        "tau_authority_enabled": verified_standalone.tau_authority_enabled,
                        "jcs_sha256": verified_standalone.jcs_sha256,
                        "normative_gates": dict(verified_standalone.normative_gates),
                    }
                )
            )
            return 0
        standalone_snap = export_usf_p7_standalone_app_snapshot(
            tau_status=AgiTauStatus(args.tau_status),
            p2p_boundary_profile=P2pNodeProfile(args.p2p_profile),
            now_utc=args.now_utc,
            output_path=args.output,
        )
        print(canonical_json_dumps(standalone_snap.to_dict()))
        return 0

    if args.command == "agi-p2p-validate":
        raw_p2p = strict_json_loads(args.input.read_bytes())
        if not isinstance(raw_p2p, Mapping):
            raise UsfP7ContractError(
                "FAIL_CLOSED: payload de agi-p2p-validate deve ser um objeto JSON.",
                code=UsfP7RejectionCode.BUNDLE_CONTRACT_VIOLATED,
                rule_id="USF-P7-P2P-BOUNDARY",
            )
        p2p_verdict = evaluate_p2p_boundary_contract(
            _parse_p2p_boundary_request_from_mapping(raw_p2p)
        )
        print(canonical_json_dumps(p2p_verdict.to_dict()))
        return 0 if p2p_verdict.allowed else 3

    if args.command == "agi-depin-job":
        raw_depin = strict_json_loads(args.input.read_bytes())
        if not isinstance(raw_depin, Mapping):
            raise UsfP7ContractError(
                "FAIL_CLOSED: payload de agi-depin-job deve ser um objeto JSON.",
                code=UsfP7RejectionCode.BUNDLE_CONTRACT_VIOLATED,
                rule_id="USF-P7-DEPIN-JOB",
            )
        depin_verdict = evaluate_depin_job_protocol(
            _parse_depin_job_request_from_mapping(raw_depin)
        )
        print(canonical_json_dumps(depin_verdict.to_dict()))
        return 0 if depin_verdict.allowed else 3

    if args.command == "adv-sa-manifest":
        adv_report = execute_adv_sa_manifest()
        serialized = canonical_json_dumps(adv_report.to_dict())
        if args.output is not None:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(serialized + "\n", encoding="utf-8")
        print(serialized)
        return 0 if adv_report.all_local_passed else 3

    return 2


def cli_entrypoint() -> None:
    """Ponto de entrada de console fail-closed para `usf-p7-studio`."""
    try:
        raise SystemExit(main())
    except UsfP7ContractError as exc:
        print(f"[{exc.code.value}] ({exc.rule_id}) {exc}", file=sys.stderr)
        raise SystemExit(1) from exc


__all__ = [
    "AGI_ACTION_GATES",
    "AGI_ASI_GOVERNANCE_LEVELS",
    "AGI_ASM_INVARIANTS",
    "AGI_EVAL_AXES",
    "AGI_INV_ARKHE_IDS",
    "AGI_MODEL_REGISTRY_OPERATIONS",
    "AGI_SEAMS",
    "AcGateTelemetryEntry",
    "AgiActionDispatchRequest",
    "AgiActionDispatchVerdict",
    "AgiActionVerdict",
    "AgiCognitionMemoryDomain",
    "AgiContainmentCommandRequest",
    "AgiContainmentCommandVerdict",
    "AgiContainmentTarget",
    "AgiContainmentVerdict",
    "AgiEvalFormalProofsDomain",
    "AgiEvidenceInspectionVerdict",
    "AgiExecutionContainmentDomain",
    "AgiGovernanceFederationDomain",
    "AgiTauStatus",
    "LabTelemetryEntry",
    "ModelRegistryOperation",
    "ModelRegistryPromotionRequest",
    "ModelRegistryPromotionVerdict",
    "ModelRegistryVerdict",
    "NormativeGatesSnapshot",
    "ORIGINAL_RC4_SOURCE_127ED848",
    "TelemetryFreshnessStatus",
    "USF_AC_MATRIX_AC_GATE_ALLOWED_KEYS",
    "USF_AC_MATRIX_CANONICAL_AC_GATE_COUNT",
    "USF_AC_MATRIX_CANONICAL_GATES",
    "USF_AC_MATRIX_CANONICAL_LABS",
    "USF_AC_MATRIX_CANONICAL_LAB_COUNT",
    "USF_AC_MATRIX_DEFAULT_MAX_AGE_SECONDS",
    "USF_AC_MATRIX_EVALUATION_ALLOWED_KEYS",
    "USF_AC_MATRIX_LAB_ALLOWED_KEYS",
    "USF_AC_MATRIX_MAX_AGE_SECONDS_LIMIT",
    "USF_AC_MATRIX_NORMATIVE_GATES_ALLOWED_KEYS",
    "USF_AC_MATRIX_TELEMETRY_ALLOWED_KEYS",
    "USF_AC_MATRIX_TELEMETRY_AUTHORITY_NOTICE",
    "USF_AC_MATRIX_TELEMETRY_FREEZE_GATE",
    "USF_AC_MATRIX_TELEMETRY_POLICY_AUTHORITY_REF",
    "USF_AC_MATRIX_TELEMETRY_RC4_STATUS",
    "USF_AC_MATRIX_TELEMETRY_SCHEMA_VERSION",
    "USF_EXEC_002_ISOLATION_DIMENSIONS",
    "USF_FHS_COMPATIBILITY_MATRIX",
    "USF_FS_MANDATORY_TESTS",
    "USF_LOGICAL_FILESYSTEM_ROOTS",
    "USF_NEGATIVE_VECTORS",
    "USF_P7_AGI_CANONICALIZATION",
    "USF_P7_AGI_CONTAINMENT_SCHEMA_VERSION",
    "USF_P7_AGI_DISPATCH_SCHEMA_VERSION",
    "USF_P7_AGI_EVIDENCE_BUNDLE_REQUIRED_KEYS",
    "USF_P7_AGI_EVIDENCE_SCHEMA_VERSION",
    "USF_P7_AGI_NORMATIVE_GATES_CANONICAL",
    "USF_P7_AGI_PROMOTION_SCHEMA_VERSION",
    "USF_P7_AGI_SNAPSHOT_ALLOWED_KEYS",
    "USF_P7_AGI_SNAPSHOT_SCHEMA_VERSION",
    "USF_P7_BOOTSTRAP_PROFILE_SPEC",
    "USF_P7_BUNDLE_CANONICALIZATION",
    "USF_P7_BUNDLE_SCHEMA_VERSION",
    "USF_P7_FILESYSTEM_CONTRACT_VERSION",
    "USF_P7_FREEZE_GATE_STATUS",
    "USF_P7_HYBRID_SIG_PROFILE",
    "USF_P7_LAB_CATALOG",
    "USF_P7_M6_BUNDLE_SCHEMA_VERSION",
    "USF_P7_POLICY_AUTHORITY",
    "USF_P7_RPC_PROTOCOL_VERSION",
    "USF_P7_RPC_SPEC_VERSION",
    "USF_P7_SCHEMA_VERSION",
    "USF_P7_SNAPSHOT_ALLOWED_KEYS",
    "USF_P7_SNAPSHOT_REQUIRED_KEYS",
    "USF_P7_SNAPSHOT_SCHEMA_VERSION",
    "USF_P7_STUDIO_VIEWS",
    "USF_P7_SUITE_VERSION",
    "USF_P7_TRUST_SPEC_VERSION",
    "USF_P7_UI_SECURITY_AUTHORITY",
    "USF_P7_UI_SECURITY_AUTHORITY_LABEL",
    "USF_P7_WORM_BLOCK_DIGEST_DOMAIN",
    "USF_P7_WORM_BLOCK_SCHEMA_VERSION",
    "USF_RPC_CONTROL_OPERATIONS",
    "USF_RPC_CRITERIA",
    "USF_RPC_DATA_PLANE_OPERATIONS",
    "USF_RPC_ENVELOPE_REQUIRED_FIELDS",
    "USF_RPC_IDEMPOTENCY_RETENTION_HOURS",
    "USF_RPC_IDEMPOTENCY_SEQUENCE",
    "USF_RPC_MAX_ENVELOPE_BYTES",
    "USF_RPC_MAX_INFLIGHT_GLOBAL",
    "USF_RPC_MAX_INFLIGHT_PER_PRINCIPAL",
    "USF_RPC_MAX_PAYLOAD_BYTES",
    "USF_RPC_TIMESTAMP_TOLERANCE_SECONDS",
    "USF_TRUST_CRITERIA",
    "USF_TRUST_MAX_DELEGATION_DEPTH",
    "USF_XCF_FINDINGS",
    "UsfAcEpistemicClaim",
    "UsfAcEvidenceVerdict",
    "UsfAcMatrixTelemetryConsumerPort",
    "UsfAcMatrixTelemetryEvaluation",
    "UsfAcMatrixTelemetryV1",
    "UsfArtifactPublishRequest",
    "UsfArtifactPublishResult",
    "UsfArtifactState",
    "UsfBootstrapProfile",
    "UsfBundleDigestContract",
    "UsfBundleDigestGatePort",
    "UsfBundleIntegrityError",
    "UsfConformanceProfile",
    "UsfConformanceReport",
    "UsfConformanceTestSpec",
    "UsfDagValidationResult",
    "UsfEvidenceRecordState",
    "UsfFhsCompatibilityState",
    "UsfFhsPathRule",
    "UsfFnd003Subcomponent",
    "UsfFreezeGateViolationError",
    "UsfHybridSignatureBundle",
    "UsfIsolationProfile",
    "UsfIsolationVerdict",
    "UsfLabFamily",
    "UsfLabSpec",
    "UsfLeaseCleanupDecision",
    "UsfLeaseState",
    "UsfMountDecision",
    "UsfMountModality",
    "UsfMountRequest",
    "UsfP7AgiSnapshot",
    "UsfP7AgiStudioPort",
    "UsfP7StandaloneAppPort",
    "StandaloneAppAgiSnapshot",
    "StandaloneAppLayerSummary",
    "StandaloneAppSnapshot",
    "OPERATIONAL_PROFILES",
    "OperationalProfile",
    "resolve_operational_profile",
    "ActionGateFunnelSummary",
    "AuditCalibrationO06Summary",
    "AGI_ADV_SA_14_FINDING_ID",
    "AGI_FC10_RULE_ID",
    "AGI_SIMULATION_ORIGIN_LOCAL_AER_IDEAL",
    "AuthorityEligibility",
    "DpgS1FilterSummary",
    "DpgS1PromotionRequest",
    "DpgS1PromotionVerdict",
    "DpgS1PromotionVerdictCode",
    "EvidenceProvenanceOrigin",
    "Fc10FreezeGateAssessment",
    "Fc10FreezeGateError",
    "FreezeGateState",
    "USF_P7_DPG_S1_PROMOTION_SCHEMA_VERSION",
    "GovernanceL7L10Summary",
    "WormGraphNegSummary",
    "P2pNodeProfile",
    "P2pTransportKind",
    "BitstringStatusState",
    "WorkerContainmentState",
    "DepinJobStage",
    "P2pBoundaryVerdictCode",
    "DepinJobVerdictCode",
    "P2pMandateAdmissionRequest",
    "ArkheSdp1Envelope",
    "P2pPeerObservation",
    "P2pWorkerStopObservation",
    "P2pBoundaryValidationRequest",
    "P2pBoundaryValidationVerdict",
    "DepinJobProtocolRequest",
    "DepinJobProtocolVerdict",
    "USF_P7_STANDALONE_APP_SNAPSHOT_SCHEMA_VERSION",
    "USF_P7_P2P_VALIDATION_SCHEMA_VERSION",
    "USF_P7_DEPIN_JOB_SCHEMA_VERSION",
    "USF_P7_ECON_ISOLATION_SCHEMA_VERSION",
    "RESOURCE_PROVISIONING_ONLY",
    "ECON_ISOLATION_TAG",
    "ECON_ISOLATION_VIOLATION_CODE",
    "ECON_EFFECTIVE_VOTE_WEIGHT",
    "ECON_ISOLATION_RULE_ID",
    "ECON_ISOLATION_ADVERSARIAL_ID",
    "ECON_ORIGIN_DOMAINS",
    "ECON_ALLOWED_PROVISIONING_ACTIONS",
    "EconGovernanceTarget",
    "EconPayloadOrigin",
    "EconIsolationViolationError",
    "EconomicIsolationPayload",
    "EconIsolationCheckResult",
    "EconIsolationGuardPort",
    "L7GovernanceDecisionRequest",
    "L7GovernanceDecisionVerdict",
    "L10QuorumVoteRequest",
    "L10QuorumVoteVerdict",
    "ADV_SA_INVARIANT_IDS",
    "ADV_SA_SCENARIO_IDS",
    "P2_CANONICAL_ERROR_CODES",
    "USF_P7_ADV_SA_MANIFEST_SCHEMA_VERSION",
    "AdvSaExecutionScope",
    "AdvSaManifestReport",
    "AdvSaScenarioResult",
    "AdvSaScenarioSpec",
    "AdvSaScenarioStatus",
    "P2CanonicalErrorCode",
    "P2RuntimeAndAdvSaManifestPort",
    "P2RuntimeErrorMapping",
    "execute_adv_sa_manifest",
    "list_adv_sa_scenarios",
    "map_runtime_error_to_p2",
    "enforce_economic_isolation",
    "receive_l7_governance_input",
    "receive_l10_quorum_input",
    "evaluate_depin_job_protocol",
    "evaluate_p2p_boundary_contract",
    "export_usf_p7_standalone_app_snapshot",
    "verify_usf_p7_standalone_app_snapshot",
    "UsfP7ContractError",
    "UsfP7EvidenceBinding",
    "UsfP7ModalActionSpec",
    "UsfP7RejectionCode",
    "UsfP7Snapshot",
    "UsfP7StudioAdapter",
    "UsfP7StudioPort",
    "UsfP7ViewSummary",
    "UsfPrincipalType",
    "UsfReconciliationResult",
    "UsfRpcEnvelope",
    "UsfRpcIdempotencyMachine",
    "UsfRpcIdempotencyStage",
    "UsfRpcMessageType",
    "UsfRpcValidationResult",
    "UsfStorageClass",
    "UsfTemporaryLease",
    "UsfTestVerdict",
    "UsfTrustDelegationGrant",
    "UsfTrustDomain",
    "UsfWormBlockSink",
    "UsfWormRecord",
    "UsfXcfFinding",
    "UsfXcfSeverity",
    "WormBlockReceipt",
    "bind_receipt_to_usf_p7_worm",
    "cli_entrypoint",
    "compute_usf_ac_matrix_telemetry_jcs_sha256",
    "compute_usf_bundle_jcs_sha256",
    "enforce_usf_p7_bundle_gate",
    "evaluate_agi_action_dispatch",
    "evaluate_agi_containment_command",
    "evaluate_dpg_s1_promotion",
    "evaluate_fc10_authority_gate",
    "evaluate_isolation_profile",
    "evaluate_model_registry_promotion",
    "evaluate_mount_request",
    "evaluate_temporary_lease_cleanup",
    "evaluate_usf_ac_matrix_telemetry",
    "evaluate_worm_gc_request",
    "evaluate_xcf_freeze_readiness",
    "export_usf_p7_agi_snapshot",
    "export_usf_p7_bundle",
    "export_usf_p7_compliance_bundle",
    "export_usf_p7_snapshot",
    "generate_conformance_report",
    "inspect_agi_evidence_bundle",
    "main",
    "publish_immutable_artifact",
    "reconcile_quarantined_record",
    "record_usf_worm_block_event",
    "summarize_usf_p7_studio_views",
    "validate_lab_dependency_dag",
    "validate_rpc_envelope",
    "validate_trust_and_delegation",
    "verify_usf_p7_agi_snapshot",
    "verify_usf_p7_bundle_jcs",
    "verify_usf_p7_snapshot",
]


if __name__ == "__main__":
    cli_entrypoint()
