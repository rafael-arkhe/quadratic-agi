"""Contratos normativos e validadores fail-closed do **USF P7 · Unified Studio** (`agi_core`).

Alinha o backend Python de `rafael-arkhe/quadratic-agi` às 9 visões, payloads de modais/ações,
catálogos e invariantes do pacote `stitch_sistema_completo_de_gest_o.zip` sem introduzir
frontend falso e preservando rigorosamente a separação de autoridade:

- `ui_security_authority = "NONE"` (`Sem autoridade de segurança`)
- `policy_authority = "USF-FND-003"`
- `freeze_authorized = False` (`Freeze Gate: NOT_AUTHORIZED`)

INVARIANTE CONSTITUCIONAL:
Este módulo utiliza exclusivamente biblioteca padrão Python e módulos puros de `agi_core`
(`artifact_guard` e `receipt_kernel`). NUNCA importa `agi_core.copilot`, `agi_n1_stages`,
`langgraph` nem clientes de rede.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Protocol, runtime_checkable

from agi_core.artifact_guard import (
    ArtifactFormat,
    ArtifactGuardPort,
    ArtifactValidationResult,
)
from agi_core.receipt_kernel import (
    EffectLedgerState,
    EffectLedgerTransitionRecord,
)

# ---------------------------------------------------------------------------
# Constantes normativas globais (USF P7 · Unified Studio)
# ---------------------------------------------------------------------------

USF_P7_SCHEMA_VERSION: str = "arkhe.usf-p7-studio.v1"
USF_P7_UI_SECURITY_AUTHORITY: str = "NONE"
USF_P7_POLICY_AUTHORITY: str = "USF-FND-003"
USF_P7_FREEZE_GATE_STATUS: str = "NOT_AUTHORIZED"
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


class UsfP7ContractError(ValueError):
    """Exceção fail-closed emitida quando qualquer contrato USF P7 é violado."""

    def __init__(
        self,
        message: str,
        *,
        code: UsfP7RejectionCode,
        rule_id: str,
        detail: str = "",
    ) -> None:
        super().__init__(message)
        self.code = code
        self.rule_id = rule_id
        self.detail = detail or message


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
        raise NotImplementedError("Implementado no Commit 2")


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


# ---------------------------------------------------------------------------
# Catálogos normativos canônicos (declaração de interface — Commit 1)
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

USF_P7_LAB_CATALOG: tuple[UsfLabSpec, ...] = ()
USF_FHS_COMPATIBILITY_MATRIX: tuple[UsfFhsPathRule, ...] = ()
USF_FS_MANDATORY_TESTS: tuple[UsfConformanceTestSpec, ...] = ()
USF_NEGATIVE_VECTORS: tuple[UsfConformanceTestSpec, ...] = ()
USF_XCF_FINDINGS: tuple[UsfXcfFinding, ...] = ()
USF_TRUST_CRITERIA: tuple[tuple[str, str, str], ...] = ()
USF_RPC_CRITERIA: tuple[tuple[str, str, str], ...] = ()
USF_P7_STUDIO_VIEWS: tuple[UsfP7ViewSummary, ...] = ()


# ---------------------------------------------------------------------------
# Assinaturas dos validadores fail-closed e máquina de idempotência
# ---------------------------------------------------------------------------


class UsfRpcIdempotencyMachine:
    """Máquina de estados de idempotência de 8 etapas com transição fail-closed `UNKNOWN`."""

    def __init__(self, *, idempotency_key: str, operation_id: str, execution_id: str) -> None:
        self.idempotency_key = idempotency_key
        self.operation_id = operation_id
        self.execution_id = execution_id
        self.stage: UsfRpcIdempotencyStage = UsfRpcIdempotencyStage.RECEIVED
        self.reconciled: bool = False
        self.history: list[UsfRpcIdempotencyStage] = [UsfRpcIdempotencyStage.RECEIVED]

    def advance(self, next_stage: UsfRpcIdempotencyStage) -> UsfRpcIdempotencyStage:
        """Avança deterministicamente na sequência de 8 etapas; bloqueia saltos ou saída de `UNKNOWN`."""
        raise NotImplementedError("Implementado no Commit 2")

    def mark_unknown(self, *, reason: str) -> UsfRpcIdempotencyStage:
        """Transiciona para `UNKNOWN` após queda/timeout em `EFFECT_STARTED`, exigindo reconciliação."""
        raise NotImplementedError("Implementado no Commit 2")

    def assert_retry_allowed(self) -> None:
        """Bloqueia fail-closed qualquer retry automático enquanto o estado for `UNKNOWN`."""
        raise NotImplementedError("Implementado no Commit 2")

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
        raise NotImplementedError("Implementado no Commit 2")


def validate_lab_dependency_dag(
    labs: Sequence[UsfLabSpec] | None = None,
    *,
    bootstrap_profile: UsfBootstrapProfile | None = None,
) -> UsfDagValidationResult:
    """Valida o invariante `I5` (DAG acíclico) nos 25 laboratórios com suporte a `XCF-004`."""
    raise NotImplementedError("Implementado no Commit 2")


def evaluate_isolation_profile(profile: UsfIsolationProfile) -> UsfIsolationVerdict:
    """Valida as 13 dimensões `USF-EXEC-002` e `IsolationAccepted` em modo fail-closed."""
    raise NotImplementedError("Implementado no Commit 2")


def evaluate_mount_request(request: UsfMountRequest) -> UsfMountDecision:
    """Valida projeções/intercâmbios `FS-ADR-002`, bloqueando bind mount cego (`FS-CONF-001`)."""
    raise NotImplementedError("Implementado no Commit 2")


def evaluate_temporary_lease_cleanup(
    lease: UsfTemporaryLease,
    *,
    pid_reused: bool = False,
) -> UsfLeaseCleanupDecision:
    """Aplica proteção `FS-TMP-001` (reuso de PID) e `FS-TMP-002` (lease expirado incerto)."""
    raise NotImplementedError("Implementado no Commit 2")


def publish_immutable_artifact(
    request: UsfArtifactPublishRequest,
    *,
    existing_digests: Mapping[str, str] | None = None,
    guard: ArtifactGuardPort | None = None,
) -> UsfArtifactPublishResult:
    """Executa publicação atômica `FS-ADR-004` conectada a `FailClosedArtifactGuard`."""
    raise NotImplementedError("Implementado no Commit 2")


def evaluate_worm_gc_request(
    record: UsfWormRecord,
    *,
    mutate_or_delete: bool = False,
) -> bool:
    """Bloqueia fail-closed GC sobre `EFFECT_UNKNOWN_QUARANTINED` (`FS-EVD-002`) e mutação WORM (`FS-EVD-001`)."""
    raise NotImplementedError("Implementado no Commit 2")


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
    raise NotImplementedError("Implementado no Commit 2")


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
    raise NotImplementedError("Implementado no Commit 2")


def evaluate_xcf_freeze_readiness(
    resolved_finding_ids: Sequence[str] = (),
) -> dict[str, Any]:
    """Avalia os 9 achados `XCF-001..009` e mantém o Freeze Gate bloqueado enquanto houver BLOCKER."""
    raise NotImplementedError("Implementado no Commit 2")


def validate_trust_and_delegation(grant: UsfTrustDelegationGrant) -> dict[str, Any]:
    """Valida `TRUST-001..012`, 8 principals, 4 trust domains, `XCF-001` e `XCF-008`."""
    raise NotImplementedError("Implementado no Commit 2")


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
    raise NotImplementedError("Implementado no Commit 2")


def summarize_usf_p7_studio_views() -> tuple[UsfP7ViewSummary, ...]:
    """Retorna o catálogo completo das 9 telas/modais do USF P7 Studio para clientes e orquestradores."""
    raise NotImplementedError("Implementado no Commit 2")


class UsfP7StudioAdapter:
    """Adaptador verificável canônico de `UsfP7StudioPort` consumido por `agi_core`."""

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


__all__ = [
    "USF_EXEC_002_ISOLATION_DIMENSIONS",
    "USF_FHS_COMPATIBILITY_MATRIX",
    "USF_FS_MANDATORY_TESTS",
    "USF_LOGICAL_FILESYSTEM_ROOTS",
    "USF_NEGATIVE_VECTORS",
    "USF_P7_BOOTSTRAP_PROFILE_SPEC",
    "USF_P7_FILESYSTEM_CONTRACT_VERSION",
    "USF_P7_FREEZE_GATE_STATUS",
    "USF_P7_HYBRID_SIG_PROFILE",
    "USF_P7_LAB_CATALOG",
    "USF_P7_POLICY_AUTHORITY",
    "USF_P7_RPC_PROTOCOL_VERSION",
    "USF_P7_RPC_SPEC_VERSION",
    "USF_P7_SCHEMA_VERSION",
    "USF_P7_STUDIO_VIEWS",
    "USF_P7_SUITE_VERSION",
    "USF_P7_TRUST_SPEC_VERSION",
    "USF_P7_UI_SECURITY_AUTHORITY",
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
    "UsfArtifactPublishRequest",
    "UsfArtifactPublishResult",
    "UsfArtifactState",
    "UsfBootstrapProfile",
    "UsfConformanceProfile",
    "UsfConformanceReport",
    "UsfConformanceTestSpec",
    "UsfDagValidationResult",
    "UsfEvidenceRecordState",
    "UsfFhsCompatibilityState",
    "UsfFhsPathRule",
    "UsfFnd003Subcomponent",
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
    "UsfP7ContractError",
    "UsfP7ModalActionSpec",
    "UsfP7RejectionCode",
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
    "UsfWormRecord",
    "UsfXcfFinding",
    "UsfXcfSeverity",
    "evaluate_isolation_profile",
    "evaluate_mount_request",
    "evaluate_temporary_lease_cleanup",
    "evaluate_worm_gc_request",
    "evaluate_xcf_freeze_readiness",
    "generate_conformance_report",
    "publish_immutable_artifact",
    "reconcile_quarantined_record",
    "summarize_usf_p7_studio_views",
    "validate_lab_dependency_dag",
    "validate_rpc_envelope",
    "validate_trust_and_delegation",
]
