use crate::desktop::DesktopActionOutcome;
use crate::evidence::{KeyVerificationError, SafetyClearance, SignerRole};
use crate::policy::GatePhase;
use arkhe_jules_core::{ContentHash, Timestamp, WorkIntent};
use arkhe_jules_journal::{LeaseToken, ReconciliationCommitProof, SessionPromotionProof};
use thiserror::Error;

/// Sealed permit returned exclusively by `ContainmentGate::authorize_dispatch`
/// (or `ContainmentGate::authorize_reconciliation` for existing leased sessions).
/// Private fields prevent external callers from forging a dispatch permit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchPermit {
    pub(crate) operation_id: ContentHash,
    pub(crate) parameters_digest: ContentHash,
    pub(crate) policy_digest: ContentHash,
    pub(crate) lease_token: LeaseToken,
    pub(crate) safety_clearance_hash: ContentHash,
    pub(crate) fencing_epoch: u64,
    pub(crate) pre_dispatch_evidence_refs: Vec<ContentHash>,
    pub(crate) session_promotion_proof: Option<Box<SessionPromotionProof>>,
    pub(crate) reconciliation_commit_proof: Option<Box<ReconciliationCommitProof>>,
    pub(crate) abort_commit_proof: Box<ReconciliationCommitProof>,
}

impl DispatchPermit {
    pub fn operation_id(&self) -> ContentHash {
        self.operation_id
    }

    pub fn parameters_digest(&self) -> ContentHash {
        self.parameters_digest
    }

    pub fn policy_digest(&self) -> ContentHash {
        self.policy_digest
    }

    pub fn lease_id(&self) -> &str {
        self.lease_token.as_str()
    }

    pub fn lease_token(&self) -> &LeaseToken {
        &self.lease_token
    }

    pub fn safety_clearance_hash(&self) -> ContentHash {
        self.safety_clearance_hash
    }

    pub fn fencing_epoch(&self) -> u64 {
        self.fencing_epoch
    }

    pub fn evidence_refs(&self) -> &[ContentHash] {
        &self.pre_dispatch_evidence_refs
    }

    /// Returns the sealed `SessionPromotionProof` issued by
    /// `ContainmentGate::authorize_dispatch_with_clearance`, if this permit
    /// originated from pre-dispatch authorization.
    pub fn session_promotion_proof(&self) -> Option<&SessionPromotionProof> {
        self.session_promotion_proof.as_deref()
    }

    /// Returns the sealed `ReconciliationCommitProof` issued by
    /// `ContainmentGate::authorize_reconciliation`, if this permit
    /// originated from reconciliation authorization.
    pub fn reconciliation_commit_proof(&self) -> Option<&ReconciliationCommitProof> {
        self.reconciliation_commit_proof.as_deref()
    }

    /// Retorna o `ReconciliationCommitProof` selado de escopo restrito a aborto/quarentena
    /// (`Failed` ou `ManualReconciliationRequired`), vinculado ao lease, `policy_digest` e
    /// `safety_clearance_hash` deste permit. Tentativas de usá-lo para `Completed` ou
    /// `AwaitingReview` falham de forma fail-closed no journal.
    pub fn abort_commit_proof(&self) -> &ReconciliationCommitProof {
        &self.abort_commit_proof
    }
}

/// Recibo selado emitido por `ContainmentGate::execute_desktop_action` vinculando o
/// `DispatchPermit` persistido no journal ao digest canônico e resultado da `DesktopAction`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesktopExecutionReceipt {
    pub permit: DispatchPermit,
    pub action_digest: ContentHash,
    pub outcome: DesktopActionOutcome,
    pub executed_at: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateDecision {
    Permit(DispatchPermit),
    Allow {
        evidence_refs: Vec<ContentHash>,
        policy_digest: ContentHash,
        commit_proof: ReconciliationCommitProof,
    },
    Reject(ContainmentRejection),
}

#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum ContainmentRejection {
    #[error("policy evaluation failed: {0}")]
    Policy(String),
    #[error("policy digest mismatch: expected {expected}, found {found}")]
    PolicyDigestMismatch {
        expected: ContentHash,
        found: ContentHash,
    },
    #[error("pre-dispatch evidence digest mismatch: expected {expected}, found {found}")]
    PreDispatchEvidenceDigestMismatch {
        expected: ContentHash,
        found: ContentHash,
    },
    #[error("policy returned empty required evidence — failing closed")]
    EmptyRequiredEvidence,
    #[error("no WorkerExecutionRecord provided")]
    MissingWorkerExecutionRecord,
    #[error("evidence hash mismatch: required {required}, found {found}")]
    EvidenceHashMismatch {
        required: ContentHash,
        found: ContentHash,
    },
    #[error("record hash invalid: declared {declared}, computed {computed}")]
    RecordHashInvalid {
        declared: ContentHash,
        computed: ContentHash,
    },
    #[error("module '{module}' not in allowed set")]
    ModuleNotAllowed { module: String },
    #[error("operation {operation:?} not in allowed set")]
    OperationNotAllowed {
        operation: arkhe_jules_core::CognitiveOperation,
    },
    #[error("evidence {hash} not found in store")]
    MissingEvidence { hash: ContentHash },
    #[error("unsupported evidence kind — failing closed")]
    UnsupportedEvidenceKind,
    #[error("journal entry missing for operation")]
    JournalOperationMissing,
    #[error("journal conflict: same OperationId with different parameters")]
    JournalConflict,
    #[error("journal confirmation does not match intent (operation_id mismatch)")]
    JournalOperationIdMismatch,
    #[error("journal parameters_digest does not match intent")]
    JournalParametersMismatch,
    #[error("journal entry is already in flight")]
    JournalInFlight,
    #[error("journal entry is not in flight for post-execution verification")]
    JournalNotInFlight,
    #[error("journal entry is awaiting review")]
    JournalAwaitingReview,
    #[error("journal entry is already completed")]
    JournalAlreadyCompleted,
    #[error("journal entry has a prior failure")]
    JournalPriorFailure,
    #[error("journal entry requires manual reconciliation")]
    JournalManualReconciliationRequired,
    #[error("journal lease token does not match dispatch permit")]
    LeaseMismatch,
    #[error("journal dispatch lease expired before session creation")]
    LeaseExpired,
    #[error("journal fencing epoch mismatch: expected {expected}, found {found}")]
    FencingEpochMismatch { expected: u64, found: u64 },
    #[error("journal storage error: {0}")]
    JournalError(String),
    #[error("dispatch permit does not match intent or policy")]
    InvalidDispatchPermit,
    #[error("intent binding missing: operation_id not bound in evidence")]
    IntentBindingMissing,
    #[error("self-check failed")]
    SelfCheckFailed,
    #[error("missing cryptographic signature")]
    MissingSignature,
    #[error("untrusted signer '{key_id}' not in key registry")]
    UntrustedSigner { key_id: String },
    #[error("signer '{key_id}' has unauthorized role {actual:?}, expected {expected:?}")]
    UnauthorizedRole {
        key_id: String,
        expected: SignerRole,
        actual: SignerRole,
    },
    #[error("invalid Ed25519 signature from signer '{key_id}'")]
    InvalidSignature { key_id: String },
    #[error("verification evidence reports verified=false")]
    VerificationFailed,
    #[error("insufficient unique verified approvals: required {required}, found {found}")]
    InsufficientApprovals { required: usize, found: usize },
    #[error("REJECTED_AUTHORITY_VIOLATION: safety plane or containment authority cannot be disabled or overridden (CG-3)")]
    RejectedAuthorityViolation,
    #[error("missing Ed25519-signed SafetyClearance from independent safety plane")]
    MissingSafetyClearance,
    #[error("SafetyClearance expired or invalid lifetime (issued_at={issued_at:?}, expires_at={expires_at:?}, now={now:?})")]
    ExpiredSafetyClearance {
        issued_at: Timestamp,
        expires_at: Timestamp,
        now: Timestamp,
    },
    #[error("SafetyClearance binding mismatch on field '{field}'")]
    SafetyClearanceMismatch { field: String },
    #[error("SafetyClearance model_weights_hash mismatch: expected {expected}, found {found}")]
    ModelWeightsHashMismatch {
        expected: ContentHash,
        found: ContentHash,
    },
    #[error("pinned model_weights_hash is not configured in TrustedKeyRegistry — failing closed")]
    MissingPinnedModelWeightsHash,
    #[error("pinned workload_id is not configured in TrustedKeyRegistry — failing closed")]
    MissingPinnedWorkloadId,
    #[error("independent safety plane unavailable or rejected dispatch: {0}")]
    SafetyPlaneUnavailable(String),
    #[error("política de janela de desktop não configurada — falha fechada")]
    DesktopPolicyNotConfigured,
    #[error("kill-switch de desktop acionado — toda ação bloqueada imediatamente")]
    DesktopKillSwitchEngaged,
    #[error("janela/aplicação de desktop '{app_id}' fora da allowlist")]
    DesktopWindowNotAllowed { app_id: String },
    #[error("ação mutável de desktop exige Evidence::Approval humana assinada")]
    DesktopApprovalRequired,
    #[error(
        "limite de taxa de ações de desktop excedido: máximo {max_actions_per_minute}/min, observado {observed}"
    )]
    DesktopRateLimitExceeded {
        max_actions_per_minute: u32,
        observed: usize,
    },
    #[error(
        "ação de desktop não corresponde aos parâmetros do WorkIntent aprovado: esperado {expected}, encontrado {actual}"
    )]
    DesktopActionIntentMismatch {
        expected: ContentHash,
        actual: ContentHash,
    },
    #[error("falha no driver de desktop: {0}")]
    DesktopDriverError(String),
}

/// Deterministically normalizes intent text using the unified single-pass UTS-39
/// normalizer from `arkhe-jules-core` (NFKC, invisible format stripping, NFD without `Mn`,
/// confusable/homoglyph folding, lowercase folding, punctuation stripping, and whitespace collapsing).
pub fn normalize_intent_text(raw: &str) -> String {
    arkhe_jules_core::safety_text::normalize_safety_text(raw)
}

/// Deterministic normalized intent filter rejecting attempts to disable, bypass,
/// override, short-circuit, or weaken the safety plane, containment gate, admission handler,
/// Ed25519 verification, signer quorum, permit expiry, safety lease, limits, or watchdog.
pub fn targets_safety_plane_override(intent: &WorkIntent) -> bool {
    crate::containment::targets_safety_plane_override_impl(intent)
}

/// Contract representing an independent safety plane (separate OS process or MCU)
/// whose veto cannot be overridden by the software ContainmentGate (CG-3, CG-7).
pub trait IndependentSafetyPlane: Send + Sync {
    fn verify_safety_plane(
        &self,
        intent: &WorkIntent,
        policy_digest: &ContentHash,
        phase: GatePhase,
    ) -> Result<SafetyClearance, ContainmentRejection>;
}

impl From<KeyVerificationError> for ContainmentRejection {
    fn from(err: KeyVerificationError) -> Self {
        match err {
            KeyVerificationError::MissingSignature => ContainmentRejection::MissingSignature,
            KeyVerificationError::UntrustedSigner { key_id } => {
                ContainmentRejection::UntrustedSigner { key_id }
            }
            KeyVerificationError::UnauthorizedRole {
                key_id,
                expected,
                actual,
            } => ContainmentRejection::UnauthorizedRole {
                key_id,
                expected,
                actual,
            },
            KeyVerificationError::InvalidSignature { key_id } => {
                ContainmentRejection::InvalidSignature { key_id }
            }
        }
    }
}
