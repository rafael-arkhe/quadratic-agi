pub mod evidence_store;
pub mod sqlite;
pub mod sqlite_export;
pub mod sqlite_legacy;
pub mod state_machine;

pub use evidence_store::{
    compute_evidence_chain_hash, compute_evidence_content_hash, ContentAddressedEvidenceStore,
    EvidenceChainHead, EvidenceReceipt, EvidenceStoreError, EvidenceVerificationMode,
    EvidenceVerificationPolicy, EVIDENCE_CHAIN_DOMAIN, EVIDENCE_CONTENT_DOMAIN,
};
pub use sqlite::{SqliteJournal, SqliteJournalReader};
pub use sqlite_export::{
    compute_chained_event_hash, compute_journal_schema_digest, ChainedJournalEvent,
    ChainedJournalExportBundle, ContainmentOutcome, DeterministicJournalExport, JournalEvent,
    OperationPayloadRetention, JOURNAL_EXPORT_BUNDLE_DOMAIN, JOURNAL_EXPORT_EVENT_DOMAIN,
    JOURNAL_EXPORT_FORMAT_VERSION, JOURNAL_EXPORT_SCHEMA_DOMAIN, REDACTED_TTL_EXPIRED_MARKER,
};
pub use sqlite_legacy::{LegacyImportReport, SqliteEvidenceStore};

use arkhe_jules_core::ContentHash;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use thiserror::Error;

static TMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

pub const DEFAULT_LOCK_TIMEOUT: Duration = Duration::from_secs(5);
pub const DEFAULT_LEASE_TTL_SECS: i64 = 300;
pub const DEFAULT_ADMITTED_TTL_SECS: i64 = 300;
pub const DEFAULT_RECONCILE_LEASE_TTL_SECS: i64 = 120;
pub const DEFAULT_RECONCILE_BATCH_SIZE: usize = 100;
const LOCK_RETRY_INTERVAL: Duration = Duration::from_millis(5);

/// Typed capability token proving exclusive ownership of an active journal dispatch lease.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct LeaseToken(String);

impl LeaseToken {
    pub fn generate() -> Self {
        Self(uuid::Uuid::new_v4().to_string())
    }

    pub fn from_persisted(raw: impl Into<String>) -> Result<Self, JournalError> {
        let value = raw.into();
        if value.trim().is_empty() {
            return Err(JournalError::Serialization(
                "lease token must be non-empty".into(),
            ));
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for LeaseToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for LeaseToken {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// Sealed capability proof issued exclusively by `ContainmentGate::authorize_dispatch_with_clearance`
/// authorizing a `Leased -> InFlight` session promotion in the journal.
///
/// Private fields prevent external callers from forging a proof without passing through
/// `ContainmentGate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionPromotionProof {
    operation_id: ContentHash,
    lease_token: LeaseToken,
    policy_digest: ContentHash,
    safety_clearance_hash: ContentHash,
}

impl SessionPromotionProof {
    pub fn operation_id(&self) -> ContentHash {
        self.operation_id
    }

    pub fn lease_token(&self) -> &LeaseToken {
        &self.lease_token
    }

    pub fn policy_digest(&self) -> ContentHash {
        self.policy_digest
    }

    pub fn safety_clearance_hash(&self) -> ContentHash {
        self.safety_clearance_hash
    }

    #[cfg(any(test, feature = "test-utils"))]
    pub fn for_test(
        operation_id: ContentHash,
        lease_token: LeaseToken,
        policy_digest: ContentHash,
        safety_clearance_hash: ContentHash,
    ) -> Self {
        Self {
            operation_id,
            lease_token,
            policy_digest,
            safety_clearance_hash,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CommitProofScope {
    /// Emitida após validação pós-execução (`verify_execution`) ou reconciliação (`authorize_reconciliation`).
    /// Autoriza transições positivas (`Completed`, `AwaitingReview`) e de falha/quarentena.
    PostExecutionOrReconciliation,
    /// Emitida no pré-despacho (`authorize_dispatch_with_clearance`), restrita a `Failed` e `ManualReconciliationRequired`.
    AbortOrQuarantineOnly,
}

/// Prova selada de capacidade emitida exclusivamente por `ContainmentGate` autorizando
/// transições terminais e de reconciliação no journal (`mark_*` e `reconcile_to_*`).
///
/// Campos privados impedem chamadores externos de forjar uma prova sem passar por
/// `ContainmentGate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconciliationCommitProof {
    operation_id: ContentHash,
    lease_token: LeaseToken,
    policy_digest: ContentHash,
    safety_clearance_hash: ContentHash,
    scope: CommitProofScope,
}

impl ReconciliationCommitProof {
    pub fn operation_id(&self) -> ContentHash {
        self.operation_id
    }

    pub fn lease_token(&self) -> &LeaseToken {
        &self.lease_token
    }

    pub fn policy_digest(&self) -> ContentHash {
        self.policy_digest
    }

    pub fn safety_clearance_hash(&self) -> ContentHash {
        self.safety_clearance_hash
    }

    pub(crate) fn allows_positive_commit(&self) -> bool {
        self.scope == CommitProofScope::PostExecutionOrReconciliation
    }

    #[cfg(any(test, feature = "test-utils"))]
    pub fn for_test(
        operation_id: ContentHash,
        lease_token: LeaseToken,
        policy_digest: ContentHash,
        safety_clearance_hash: ContentHash,
    ) -> Self {
        Self {
            operation_id,
            lease_token,
            policy_digest,
            safety_clearance_hash,
            scope: CommitProofScope::PostExecutionOrReconciliation,
        }
    }
}

/// Prova selada de capacidade emitida exclusivamente por `ContainmentGate::authorize_promotion`
/// autorizando uma promoção pós-revisão `AwaitingReview -> Completed` no journal.
///
/// Campos privados impedem chamadores externos de forjar uma prova ou adulterar o payload
/// serializado de `Evidence::SafetyClearance` sem passar por `ContainmentGate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewPromotionProof {
    operation_id: ContentHash,
    lease_token: LeaseToken,
    policy_digest: ContentHash,
    promotion_clearance_hash: ContentHash,
    promotion_clearance_payload: Vec<u8>,
    promotion_approval_hash: ContentHash,
}

impl ReviewPromotionProof {
    pub fn operation_id(&self) -> ContentHash {
        self.operation_id
    }

    pub fn lease_token(&self) -> &LeaseToken {
        &self.lease_token
    }

    pub fn policy_digest(&self) -> ContentHash {
        self.policy_digest
    }

    pub fn promotion_clearance_hash(&self) -> ContentHash {
        self.promotion_clearance_hash
    }

    pub fn promotion_clearance_payload(&self) -> &[u8] {
        &self.promotion_clearance_payload
    }

    pub fn promotion_approval_hash(&self) -> ContentHash {
        self.promotion_approval_hash
    }

    #[cfg(any(test, feature = "test-utils"))]
    pub fn for_test(
        operation_id: ContentHash,
        lease_token: LeaseToken,
        policy_digest: ContentHash,
        promotion_clearance_hash: ContentHash,
        promotion_clearance_payload: Vec<u8>,
        promotion_approval_hash: ContentHash,
    ) -> Self {
        Self {
            operation_id,
            lease_token,
            policy_digest,
            promotion_clearance_hash,
            promotion_clearance_payload,
            promotion_approval_hash,
        }
    }
}

/// Internal minting hook reserved exclusively for `arkhe-jules-kernel::containment::ContainmentGate`.
/// Do not call directly from outside `ContainmentGate`.
#[doc(hidden)]
pub mod __containment_internal {
    use super::{
        CommitProofScope, ContentHash, LeaseToken, ReconciliationCommitProof, ReviewPromotionProof,
        SessionPromotionProof,
    };

    pub fn mint_session_promotion_proof(
        operation_id: ContentHash,
        lease_token: LeaseToken,
        policy_digest: ContentHash,
        safety_clearance_hash: ContentHash,
    ) -> SessionPromotionProof {
        SessionPromotionProof {
            operation_id,
            lease_token,
            policy_digest,
            safety_clearance_hash,
        }
    }

    pub fn mint_reconciliation_commit_proof(
        operation_id: ContentHash,
        lease_token: LeaseToken,
        policy_digest: ContentHash,
        safety_clearance_hash: ContentHash,
    ) -> ReconciliationCommitProof {
        ReconciliationCommitProof {
            operation_id,
            lease_token,
            policy_digest,
            safety_clearance_hash,
            scope: CommitProofScope::PostExecutionOrReconciliation,
        }
    }

    pub fn mint_abort_commit_proof(
        operation_id: ContentHash,
        lease_token: LeaseToken,
        policy_digest: ContentHash,
        safety_clearance_hash: ContentHash,
    ) -> ReconciliationCommitProof {
        ReconciliationCommitProof {
            operation_id,
            lease_token,
            policy_digest,
            safety_clearance_hash,
            scope: CommitProofScope::AbortOrQuarantineOnly,
        }
    }

    pub fn mint_review_promotion_proof(
        operation_id: ContentHash,
        lease_token: LeaseToken,
        policy_digest: ContentHash,
        promotion_clearance_hash: ContentHash,
        promotion_clearance_payload: Vec<u8>,
        promotion_approval_hash: ContentHash,
    ) -> ReviewPromotionProof {
        ReviewPromotionProof {
            operation_id,
            lease_token,
            policy_digest,
            promotion_clearance_hash,
            promotion_clearance_payload,
            promotion_approval_hash,
        }
    }
}

#[derive(Debug, Error)]
pub enum JournalError {
    #[error("journal lock poisoned")]
    LockPoisoned,
    #[error("timed out acquiring journal lock at {} after {timeout_ms}ms", path.display())]
    LockTimeout { path: PathBuf, timeout_ms: u64 },
    #[error("journal I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("journal serialization error: {0}")]
    Serialization(String),
    #[error("journal sqlite error: {0}")]
    Sqlite(String),
    #[error("operation {operation_id} not found in journal")]
    OperationNotFound { operation_id: ContentHash },
    #[error("operation {operation_id} has a conflicting journal entry")]
    Conflict { operation_id: ContentHash },
    #[error("lease token mismatch for operation {operation_id}")]
    LeaseMismatch { operation_id: ContentHash },
    #[error("lease expired for operation {operation_id}")]
    LeaseExpired { operation_id: ContentHash },
    #[error(
        "fencing epoch mismatch for operation {operation_id}: expected {expected}, found {found}"
    )]
    FencingEpochMismatch {
        operation_id: ContentHash,
        expected: u64,
        found: u64,
    },
    #[error("request_payload is immutable after admission for operation {operation_id}")]
    RequestPayloadImmutable { operation_id: ContentHash },
    #[error(
        "policy digest mismatch for operation {operation_id}: expected {expected}, found {found}"
    )]
    PolicyDigestMismatch {
        operation_id: ContentHash,
        expected: ContentHash,
        found: ContentHash,
    },
    #[error(
        "safety clearance hash mismatch for operation {operation_id}: expected {expected}, found {found}"
    )]
    SafetyClearanceMismatch {
        operation_id: ContentHash,
        expected: ContentHash,
        found: ContentHash,
    },
    #[error(
        "pre-dispatch evidence digest mismatch for operation {operation_id}: expected {expected}, found {found}"
    )]
    PreDispatchEvidenceDigestMismatch {
        operation_id: ContentHash,
        expected: ContentHash,
        found: ContentHash,
    },
    #[error("operation {operation_id} has no recorded session_name for reconciliation")]
    MissingSessionName { operation_id: ContentHash },
    #[error(
        "invalid journal state transition for {operation_id}: cannot transition from {from:?} to {to:?}"
    )]
    InvalidTransition {
        operation_id: ContentHash,
        from: Status,
        to: Status,
    },
    #[error(
        "rollback em memória rejeitado para operação {operation_id} com reversibilidade {reversibility}: estado {required_status:?} obrigatório"
    )]
    IrreversibleRollbackForbidden {
        operation_id: ContentHash,
        reversibility: EffectReversibility,
        required_status: Status,
    },
    #[error("violação de integridade na exportação determinística do journal: {reason}")]
    ExportIntegrityViolation { reason: String },
}

impl From<serde_json::Error> for JournalError {
    fn from(err: serde_json::Error) -> Self {
        Self::Serialization(err.to_string())
    }
}

impl From<rusqlite::Error> for JournalError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Sqlite(err.to_string())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Status {
    #[serde(alias = "Pending")]
    Admitted,
    Leased,
    InFlight,
    AwaitingReview,
    Completed,
    Failed,
    ManualReconciliationRequired,
}

/// Contrato explícito de reversibilidade de efeitos colaterais de uma operação no journal.
///
/// Por padrão conservador (fail-closed), operações sem classificação explícita (incluindo
/// linhas legadas migradas de schemas anteriores) são classificadas como [`Self::Irreversible`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EffectReversibility {
    /// Efeito estritamente local/reversível em memória antes de side-effect externo;
    /// permite rollback para `Status::Admitted` ou encerramento limpo em `Status::Failed`.
    ReversibleLocal,
    /// Efeito compensável por ação de compensação explícita; bloqueia rollback silencioso
    /// em memória para `Status::Admitted` e exige reconciliação/compensação controlada.
    Compensatable,
    /// Efeito irreversível (padrão conservador fail-closed): bloqueia qualquer tentativa de
    /// rollback em memória e exige `Status::ManualReconciliationRequired`.
    #[default]
    Irreversible,
}

impl EffectReversibility {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReversibleLocal => "ReversibleLocal",
            Self::Compensatable => "Compensatable",
            Self::Irreversible => "Irreversible",
        }
    }

    pub fn from_persisted(raw: &str) -> Result<Self, JournalError> {
        match raw {
            "ReversibleLocal" => Ok(Self::ReversibleLocal),
            "Compensatable" => Ok(Self::Compensatable),
            "Irreversible" => Ok(Self::Irreversible),
            other => Err(JournalError::Serialization(format!(
                "unknown effect reversibility '{other}'"
            ))),
        }
    }

    /// Indica se o efeito admite rollback em memória de volta para `Status::Admitted`.
    pub const fn allows_in_memory_rollback(self) -> bool {
        matches!(self, Self::ReversibleLocal)
    }

    /// Indica se falhas/tentativas de rollback exigem `Status::ManualReconciliationRequired`.
    pub const fn requires_manual_reconciliation_on_rollback(self) -> bool {
        !self.allows_in_memory_rollback()
    }
}

impl fmt::Display for EffectReversibility {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Modo explícito de recuperação de um lease pré-sessão expirado, substituindo
/// sinalizações booleanas implícitas de rollback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PreSessionReclaimMode {
    /// Tenta reverter o estado de volta para `Status::Admitted` (permitido apenas para
    /// [`EffectReversibility::ReversibleLocal`]; bloqueado fail-closed para os demais).
    RollbackToAdmitted,
    /// Encerra a operação expirada em `Status::Failed`.
    MarkFailed,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconciliationMetadata {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<String>,
}

impl ReconciliationMetadata {
    pub fn is_empty(&self) -> bool {
        self.session_name.is_none() && self.session_url.is_none() && self.failure_reason.is_none()
    }

    pub fn merge(&mut self, incoming: ReconciliationMetadata) {
        if incoming.session_name.is_some() {
            self.session_name = incoming.session_name;
        }
        if incoming.session_url.is_some() {
            self.session_url = incoming.session_url;
        }
        if incoming.failure_reason.is_some() {
            self.failure_reason = incoming.failure_reason;
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdmissionResult {
    New,
    AlreadyCompleted {
        operation_id: ContentHash,
        parameters_digest: ContentHash,
        response: Vec<u8>,
    },
    AwaitingReview {
        operation_id: ContentHash,
        parameters_digest: ContentHash,
        response: Vec<u8>,
    },
    InFlight {
        operation_id: ContentHash,
        parameters_digest: ContentHash,
    },
    PriorFailure {
        operation_id: ContentHash,
        parameters_digest: ContentHash,
    },
    ManualReconciliationRequired {
        operation_id: ContentHash,
        parameters_digest: ContentHash,
    },
    Conflict {
        operation_id: ContentHash,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalEntry {
    pub operation_id: ContentHash,
    pub parameters_digest: ContentHash,
    pub status: Status,
    pub conflicted: bool,
    #[serde(default)]
    pub lease_id: Option<String>,
    #[serde(default)]
    pub lease_expires_at: Option<i64>,
    #[serde(default)]
    pub policy_digest: Option<ContentHash>,
    #[serde(default)]
    pub safety_clearance_hash: Option<ContentHash>,
    #[serde(default)]
    pub pre_dispatch_evidence_digest: Option<ContentHash>,
    #[serde(default)]
    pub session_name: Option<String>,
    #[serde(default)]
    pub session_url: Option<String>,
    #[serde(default)]
    pub failure_reason: Option<String>,
    #[serde(default)]
    pub request_payload: Option<Vec<u8>>,
    #[serde(default)]
    pub admitted_expires_at: Option<i64>,
    #[serde(default)]
    pub reconcile_owner_id: Option<String>,
    #[serde(default)]
    pub reconcile_lease_expires_at: Option<i64>,
    #[serde(default)]
    pub fencing_epoch: u64,
    #[serde(default)]
    pub effect_reversibility: EffectReversibility,
}

/// Projeção leve de uma linha reconciliável do journal (sem `request_payload`).
///
/// Utilizada em listagens paginadas por cursor `(updated_at, operation_id)` para evitar
/// leitura de blobs `request_payload` durante varreduras de reconciliação.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcileCandidate {
    pub operation_id: ContentHash,
    pub parameters_digest: ContentHash,
    pub status: Status,
    pub conflicted: bool,
    #[serde(default)]
    pub lease_id: Option<String>,
    #[serde(default)]
    pub lease_expires_at: Option<i64>,
    #[serde(default)]
    pub policy_digest: Option<ContentHash>,
    #[serde(default)]
    pub safety_clearance_hash: Option<ContentHash>,
    #[serde(default)]
    pub pre_dispatch_evidence_digest: Option<ContentHash>,
    #[serde(default)]
    pub session_name: Option<String>,
    #[serde(default)]
    pub session_url: Option<String>,
    #[serde(default)]
    pub failure_reason: Option<String>,
    #[serde(default)]
    pub admitted_expires_at: Option<i64>,
    #[serde(default)]
    pub reconcile_owner_id: Option<String>,
    #[serde(default)]
    pub reconcile_lease_expires_at: Option<i64>,
    #[serde(default)]
    pub fencing_epoch: u64,
    #[serde(default)]
    pub effect_reversibility: EffectReversibility,
    pub updated_at: i64,
}

impl ReconcileCandidate {
    /// Retorna o cursor determinístico de paginação keyset `(updated_at, operation_id_hex)`.
    pub fn cursor(&self) -> (i64, String) {
        (self.updated_at, self.operation_id.to_hex())
    }
}

impl JournalEntry {
    pub fn lease_token(&self) -> Option<LeaseToken> {
        self.lease_id
            .as_deref()
            .and_then(|raw| LeaseToken::from_persisted(raw).ok())
    }

    pub fn reconciliation(&self) -> Option<ReconciliationMetadata> {
        let meta = ReconciliationMetadata {
            session_name: self.session_name.clone(),
            session_url: self.session_url.clone(),
            failure_reason: self.failure_reason.clone(),
        };
        if meta.is_empty() {
            None
        } else {
            Some(meta)
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Entry {
    parameters_digest: ContentHash,
    status: Status,
    #[serde(default)]
    conflicted: bool,
    #[serde(default)]
    response: Option<Vec<u8>>,
    #[serde(default)]
    lease_id: Option<String>,
    #[serde(default)]
    lease_expires_at: Option<i64>,
    #[serde(default)]
    policy_digest: Option<ContentHash>,
    #[serde(default)]
    safety_clearance_hash: Option<ContentHash>,
    #[serde(default)]
    pre_dispatch_evidence_digest: Option<ContentHash>,
    #[serde(default)]
    session_name: Option<String>,
    #[serde(default)]
    session_url: Option<String>,
    #[serde(default)]
    failure_reason: Option<String>,
    #[serde(default)]
    request_payload: Option<Vec<u8>>,
    #[serde(default)]
    admitted_expires_at: Option<i64>,
    #[serde(default)]
    reconcile_owner_id: Option<String>,
    #[serde(default)]
    reconcile_lease_expires_at: Option<i64>,
    #[serde(default)]
    fencing_epoch: u64,
    #[serde(default)]
    effect_reversibility: EffectReversibility,
}

impl Entry {
    fn as_snapshot(&self, operation_id: ContentHash) -> state_machine::EntrySnapshot<'_> {
        state_machine::EntrySnapshot {
            operation_id,
            parameters_digest: self.parameters_digest,
            status: self.status,
            conflicted: self.conflicted,
            lease_id: self.lease_id.as_deref(),
            lease_expires_at: self.lease_expires_at,
            policy_digest: self.policy_digest,
            safety_clearance_hash: self.safety_clearance_hash,
            pre_dispatch_evidence_digest: self.pre_dispatch_evidence_digest,
            session_name: self.session_name.as_deref(),
            effect_reversibility: self.effect_reversibility,
        }
    }
}

fn admit_in_map(
    map: &mut HashMap<ContentHash, Entry>,
    operation_id: ContentHash,
    parameters_digest: ContentHash,
    effect_reversibility: EffectReversibility,
) -> (AdmissionResult, bool) {
    match map.get_mut(&operation_id) {
        None => {
            let now = Utc::now().timestamp();
            map.insert(
                operation_id,
                Entry {
                    parameters_digest,
                    status: Status::Admitted,
                    conflicted: false,
                    response: None,
                    lease_id: None,
                    lease_expires_at: None,
                    policy_digest: None,
                    safety_clearance_hash: None,
                    pre_dispatch_evidence_digest: None,
                    session_name: None,
                    session_url: None,
                    failure_reason: None,
                    request_payload: None,
                    admitted_expires_at: Some(now.saturating_add(DEFAULT_ADMITTED_TTL_SECS)),
                    reconcile_owner_id: None,
                    reconcile_lease_expires_at: None,
                    fencing_epoch: 0,
                    effect_reversibility,
                },
            );
            (AdmissionResult::New, true)
        }
        Some(e) if e.conflicted => (AdmissionResult::Conflict { operation_id }, false),
        Some(e) if e.parameters_digest != parameters_digest => {
            e.conflicted = true;
            (AdmissionResult::Conflict { operation_id }, true)
        }
        Some(e) => {
            let result = match e.status {
                Status::Admitted | Status::Leased | Status::InFlight => AdmissionResult::InFlight {
                    operation_id,
                    parameters_digest,
                },
                Status::AwaitingReview => AdmissionResult::AwaitingReview {
                    operation_id,
                    parameters_digest,
                    response: e.response.clone().unwrap_or_default(),
                },
                Status::Completed => AdmissionResult::AlreadyCompleted {
                    operation_id,
                    parameters_digest,
                    response: e.response.clone().unwrap_or_default(),
                },
                Status::Failed => AdmissionResult::PriorFailure {
                    operation_id,
                    parameters_digest,
                },
                Status::ManualReconciliationRequired => {
                    AdmissionResult::ManualReconciliationRequired {
                        operation_id,
                        parameters_digest,
                    }
                }
            };
            (result, false)
        }
    }
}

fn fail_admitted_in_map(
    map: &mut HashMap<ContentHash, Entry>,
    operation_id: ContentHash,
    reason: Option<String>,
) -> Result<(), JournalError> {
    let entry = map
        .get_mut(&operation_id)
        .ok_or(JournalError::OperationNotFound { operation_id })?;
    if entry.conflicted || entry.status != Status::Admitted {
        return Err(JournalError::InvalidTransition {
            operation_id,
            from: entry.status,
            to: Status::Failed,
        });
    }
    entry.status = Status::Failed;
    if let Some(reason) = reason {
        entry.failure_reason = Some(reason);
    }
    Ok(())
}

fn set_request_payload_in_map(
    map: &mut HashMap<ContentHash, Entry>,
    operation_id: ContentHash,
    payload: Vec<u8>,
) -> Result<(), JournalError> {
    let entry = map
        .get_mut(&operation_id)
        .ok_or(JournalError::OperationNotFound { operation_id })?;
    if entry.conflicted || entry.status != Status::Admitted || entry.request_payload.is_some() {
        return Err(JournalError::RequestPayloadImmutable { operation_id });
    }
    entry.request_payload = Some(payload);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn acquire_lease_in_map(
    map: &mut HashMap<ContentHash, Entry>,
    operation_id: ContentHash,
    parameters_digest: ContentHash,
    lease: &LeaseToken,
    policy_digest: ContentHash,
    safety_clearance_hash: ContentHash,
    pre_dispatch_evidence_digest: ContentHash,
    lease_expires_at: i64,
) -> Result<(), JournalError> {
    let entry = map
        .get_mut(&operation_id)
        .ok_or(JournalError::OperationNotFound { operation_id })?;
    if entry.conflicted || entry.parameters_digest != parameters_digest {
        return Err(JournalError::Conflict { operation_id });
    }
    if entry.status != Status::Admitted {
        return Err(JournalError::InvalidTransition {
            operation_id,
            from: entry.status,
            to: Status::Leased,
        });
    }
    entry.status = Status::Leased;
    entry.lease_id = Some(lease.as_str().to_owned());
    entry.lease_expires_at = Some(lease_expires_at);
    entry.admitted_expires_at = None;
    entry.policy_digest = Some(policy_digest);
    entry.safety_clearance_hash = Some(safety_clearance_hash);
    entry.pre_dispatch_evidence_digest = Some(pre_dispatch_evidence_digest);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn resume_for_reconciliation_in_map(
    map: &mut HashMap<ContentHash, Entry>,
    operation_id: ContentHash,
    parameters_digest: ContentHash,
    lease: &LeaseToken,
    policy_digest: ContentHash,
    safety_clearance_hash: ContentHash,
    pre_dispatch_evidence_digest: ContentHash,
    expected_fencing_epoch: u64,
) -> Result<u64, JournalError> {
    let entry = map
        .get_mut(&operation_id)
        .ok_or(JournalError::OperationNotFound { operation_id })?;
    let mutation = state_machine::validate_resume_for_reconciliation(
        entry.as_snapshot(operation_id),
        parameters_digest,
        lease,
        policy_digest,
        safety_clearance_hash,
        pre_dispatch_evidence_digest,
    )?;
    if entry.fencing_epoch != expected_fencing_epoch {
        return Err(JournalError::FencingEpochMismatch {
            operation_id,
            expected: entry.fencing_epoch,
            found: expected_fencing_epoch,
        });
    }
    let next_epoch = entry.fencing_epoch.saturating_add(1);
    entry.status = mutation.to_status;
    entry.lease_expires_at = mutation.lease_expires_at;
    entry.policy_digest = Some(mutation.policy_digest);
    entry.safety_clearance_hash = Some(mutation.safety_clearance_hash);
    entry.fencing_epoch = next_epoch;
    Ok(next_epoch)
}

#[allow(clippy::too_many_arguments)]
fn transition_in_map(
    map: &mut HashMap<ContentHash, Entry>,
    operation_id: ContentHash,
    proof: &ReconciliationCommitProof,
    expected_fencing_epoch: u64,
    target: Status,
    response: Option<Vec<u8>>,
    metadata: Option<ReconciliationMetadata>,
) -> Result<(), JournalError> {
    let entry = map
        .get_mut(&operation_id)
        .ok_or(JournalError::OperationNotFound { operation_id })?;
    let mutation =
        state_machine::validate_transition(entry.as_snapshot(operation_id), proof, target)?;
    if entry.fencing_epoch != expected_fencing_epoch {
        return Err(JournalError::FencingEpochMismatch {
            operation_id,
            expected: entry.fencing_epoch,
            found: expected_fencing_epoch,
        });
    }
    entry.status = mutation.to_status;
    entry.lease_expires_at = mutation.lease_expires_at;
    if mutation.to_status != Status::InFlight {
        entry.reconcile_owner_id = None;
        entry.reconcile_lease_expires_at = None;
    }
    if let Some(resp) = response {
        entry.response = Some(resp);
    }
    if let Some(meta) = metadata {
        if let Some(name) = meta.session_name {
            entry.session_name = Some(name);
        }
        if let Some(url) = meta.session_url {
            entry.session_url = Some(url);
        }
        if let Some(reason) = meta.failure_reason {
            entry.failure_reason = Some(reason);
        }
    }
    Ok(())
}

fn record_session_in_map(
    map: &mut HashMap<ContentHash, Entry>,
    operation_id: ContentHash,
    proof: &SessionPromotionProof,
    session_name: String,
    session_url: Option<String>,
    now_unix_secs: i64,
) -> Result<(), JournalError> {
    if proof.operation_id() != operation_id {
        return Err(JournalError::LeaseMismatch { operation_id });
    }
    let entry = map
        .get_mut(&operation_id)
        .ok_or(JournalError::OperationNotFound { operation_id })?;
    let mutation = state_machine::validate_record_session(
        entry.as_snapshot(operation_id),
        proof.lease_token(),
        session_name,
        session_url,
        now_unix_secs,
    )?;
    entry.status = mutation.to_status;
    entry.lease_expires_at = mutation.lease_expires_at;
    entry.session_name = Some(mutation.session_name);
    if let Some(url) = mutation.session_url {
        entry.session_url = Some(url);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn reconcile_transition_in_map(
    map: &mut HashMap<ContentHash, Entry>,
    operation_id: ContentHash,
    proof: &ReconciliationCommitProof,
    expected_fencing_epoch: u64,
    target: Status,
    response: Option<Vec<u8>>,
    failure_reason: Option<&str>,
) -> Result<(), JournalError> {
    if proof.operation_id() != operation_id {
        return Err(JournalError::LeaseMismatch { operation_id });
    }
    let entry = map
        .get_mut(&operation_id)
        .ok_or(JournalError::OperationNotFound { operation_id })?;
    let mutation = state_machine::validate_reconcile_transition(
        entry.as_snapshot(operation_id),
        proof,
        target,
    )?;
    if entry.fencing_epoch != expected_fencing_epoch {
        return Err(JournalError::FencingEpochMismatch {
            operation_id,
            expected: entry.fencing_epoch,
            found: expected_fencing_epoch,
        });
    }
    entry.status = mutation.to_status;
    entry.lease_expires_at = mutation.lease_expires_at;
    entry.reconcile_owner_id = None;
    entry.reconcile_lease_expires_at = None;
    if let Some(resp) = response {
        entry.response = Some(resp);
    }
    if let Some(reason) = failure_reason {
        entry.failure_reason = Some(reason.to_owned());
    }
    Ok(())
}

fn promote_to_completed_in_map(
    map: &mut HashMap<ContentHash, Entry>,
    operation_id: ContentHash,
    proof: &ReviewPromotionProof,
    response: Vec<u8>,
) -> Result<(), JournalError> {
    if proof.operation_id() != operation_id {
        return Err(JournalError::LeaseMismatch { operation_id });
    }
    if proof.promotion_clearance_payload().is_empty() {
        return Err(JournalError::Serialization(
            "promotion clearance payload must be non-empty".into(),
        ));
    }
    let promotion_clearance_hash = proof.promotion_clearance_hash();
    if promotion_clearance_hash == ContentHash::ZERO {
        return Err(JournalError::SafetyClearanceMismatch {
            operation_id,
            expected: ContentHash::ZERO,
            found: ContentHash::ZERO,
        });
    }
    if proof.promotion_approval_hash() == ContentHash::ZERO {
        return Err(JournalError::Serialization(
            "promotion approval hash must be non-zero".into(),
        ));
    }
    let entry = map
        .get_mut(&operation_id)
        .ok_or(JournalError::OperationNotFound { operation_id })?;
    if entry.conflicted || entry.status != Status::AwaitingReview {
        return Err(JournalError::InvalidTransition {
            operation_id,
            from: entry.status,
            to: Status::Completed,
        });
    }
    let lease_id = proof.lease_token().as_str();
    if entry.lease_id.as_deref() != Some(lease_id) {
        return Err(JournalError::LeaseMismatch { operation_id });
    }
    let expected_policy_digest = proof.policy_digest();
    if entry.policy_digest != Some(expected_policy_digest) {
        return Err(JournalError::PolicyDigestMismatch {
            operation_id,
            expected: expected_policy_digest,
            found: entry.policy_digest.unwrap_or(ContentHash::ZERO),
        });
    }
    if entry.safety_clearance_hash == Some(promotion_clearance_hash) {
        return Err(JournalError::SafetyClearanceMismatch {
            operation_id,
            expected: promotion_clearance_hash,
            found: promotion_clearance_hash,
        });
    }
    entry.status = Status::Completed;
    entry.response = Some(response);
    Ok(())
}

fn expire_stale_leases_in_map(
    map: &mut HashMap<ContentHash, Entry>,
    now_unix_secs: i64,
    exclude: &HashSet<ContentHash>,
) -> Vec<ContentHash> {
    let mut expired = Vec::new();
    for (&op_id, entry) in map.iter_mut() {
        if entry.conflicted || exclude.contains(&op_id) {
            continue;
        }
        if entry.status == Status::Leased
            && entry
                .lease_expires_at
                .is_some_and(|exp| exp <= now_unix_secs)
        {
            entry.status = Status::Failed;
            entry.lease_expires_at = None;
            entry.reconcile_owner_id = None;
            entry.reconcile_lease_expires_at = None;
            entry.failure_reason = Some("pre-session lease expired before session creation".into());
            expired.push(op_id);
        } else if entry.status == Status::Admitted
            && entry
                .admitted_expires_at
                .is_some_and(|exp| exp <= now_unix_secs)
        {
            entry.status = Status::Failed;
            entry.admitted_expires_at = None;
            entry.reconcile_owner_id = None;
            entry.reconcile_lease_expires_at = None;
            entry.failure_reason =
                Some("admitted operation expired before lease acquisition".into());
            expired.push(op_id);
        } else if entry.reconcile_owner_id.is_some()
            && entry
                .reconcile_lease_expires_at
                .is_some_and(|exp| exp <= now_unix_secs)
        {
            entry.reconcile_owner_id = None;
            entry.reconcile_lease_expires_at = None;
            entry.fencing_epoch = entry.fencing_epoch.saturating_add(1);
        }
    }
    expired.sort_by_key(|id| id.to_hex());
    expired
}

fn get_entry_in_map(
    map: &HashMap<ContentHash, Entry>,
    operation_id: &ContentHash,
) -> Option<JournalEntry> {
    map.get(operation_id).map(|e| JournalEntry {
        operation_id: *operation_id,
        parameters_digest: e.parameters_digest,
        status: e.status,
        conflicted: e.conflicted,
        lease_id: e.lease_id.clone(),
        lease_expires_at: e.lease_expires_at,
        policy_digest: e.policy_digest,
        safety_clearance_hash: e.safety_clearance_hash,
        pre_dispatch_evidence_digest: e.pre_dispatch_evidence_digest,
        session_name: e.session_name.clone(),
        session_url: e.session_url.clone(),
        failure_reason: e.failure_reason.clone(),
        request_payload: e.request_payload.clone(),
        admitted_expires_at: e.admitted_expires_at,
        reconcile_owner_id: e.reconcile_owner_id.clone(),
        reconcile_lease_expires_at: e.reconcile_lease_expires_at,
        fencing_epoch: e.fencing_epoch,
        effect_reversibility: e.effect_reversibility,
    })
}

fn rollback_in_memory_in_map(
    map: &mut HashMap<ContentHash, Entry>,
    operation_id: ContentHash,
    reason: String,
) -> Result<(), JournalError> {
    let entry = map
        .get_mut(&operation_id)
        .ok_or(JournalError::OperationNotFound { operation_id })?;
    let mutation = state_machine::validate_in_memory_rollback(entry.as_snapshot(operation_id))?;
    let now = Utc::now().timestamp();
    entry.status = mutation.to_status;
    entry.lease_id = None;
    entry.lease_expires_at = None;
    entry.admitted_expires_at = Some(now.saturating_add(DEFAULT_ADMITTED_TTL_SECS));
    entry.reconcile_owner_id = None;
    entry.reconcile_lease_expires_at = None;
    entry.failure_reason = Some(reason);
    Ok(())
}

#[cfg(any(test, feature = "test-utils"))]
pub struct InMemoryJournal {
    inner: Mutex<HashMap<ContentHash, Entry>>,
}

#[cfg(any(test, feature = "test-utils"))]
impl InMemoryJournal {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
        }
    }

    pub fn admit_operation(
        &self,
        operation_id: ContentHash,
        parameters_digest: ContentHash,
    ) -> Result<AdmissionResult, JournalError> {
        self.admit_operation_with_reversibility(
            operation_id,
            parameters_digest,
            EffectReversibility::Irreversible,
        )
    }

    pub fn admit_operation_with_reversibility(
        &self,
        operation_id: ContentHash,
        parameters_digest: ContentHash,
        effect_reversibility: EffectReversibility,
    ) -> Result<AdmissionResult, JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        let (result, _) = admit_in_map(
            &mut g,
            operation_id,
            parameters_digest,
            effect_reversibility,
        );
        Ok(result)
    }

    pub fn validate_in_memory_rollback(
        &self,
        operation_id: &ContentHash,
    ) -> Result<EffectReversibility, JournalError> {
        let g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        let entry = g.get(operation_id).ok_or(JournalError::OperationNotFound {
            operation_id: *operation_id,
        })?;
        state_machine::validate_in_memory_rollback(entry.as_snapshot(*operation_id))?;
        Ok(entry.effect_reversibility)
    }

    pub fn rollback_in_memory(
        &self,
        operation_id: ContentHash,
        reason: impl Into<String>,
    ) -> Result<(), JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        rollback_in_memory_in_map(&mut g, operation_id, reason.into())
    }

    pub fn get_entry(
        &self,
        operation_id: &ContentHash,
    ) -> Result<Option<JournalEntry>, JournalError> {
        let g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        Ok(get_entry_in_map(&g, operation_id))
    }

    pub fn get_status(&self, operation_id: &ContentHash) -> Result<Option<Status>, JournalError> {
        let g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        Ok(g.get(operation_id).map(|e| e.status))
    }

    pub fn get_response(
        &self,
        operation_id: &ContentHash,
    ) -> Result<Option<Vec<u8>>, JournalError> {
        let g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        Ok(g.get(operation_id).and_then(|e| e.response.clone()))
    }

    pub fn set_request_payload(
        &self,
        operation_id: ContentHash,
        payload: Vec<u8>,
    ) -> Result<(), JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        set_request_payload_in_map(&mut g, operation_id, payload)
    }

    pub fn fail_admitted(
        &self,
        operation_id: ContentHash,
        reason: impl Into<String>,
    ) -> Result<(), JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        fail_admitted_in_map(&mut g, operation_id, Some(reason.into()))
    }

    pub fn record_session(
        &self,
        operation_id: ContentHash,
        proof: &SessionPromotionProof,
        session_name: &str,
        session_url: Option<&str>,
    ) -> Result<(), JournalError> {
        self.record_session_at(
            operation_id,
            proof,
            session_name,
            session_url,
            Utc::now().timestamp(),
        )
    }

    pub fn record_session_at(
        &self,
        operation_id: ContentHash,
        proof: &SessionPromotionProof,
        session_name: &str,
        session_url: Option<&str>,
        now_unix_secs: i64,
    ) -> Result<(), JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        record_session_in_map(
            &mut g,
            operation_id,
            proof,
            session_name.to_owned(),
            session_url.map(ToOwned::to_owned),
            now_unix_secs,
        )
    }

    pub fn mark_awaiting_review(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        transition_in_map(
            &mut g,
            operation_id,
            proof,
            expected_fencing_epoch,
            Status::AwaitingReview,
            Some(response),
            None,
        )
    }

    pub fn mark_completed(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        transition_in_map(
            &mut g,
            operation_id,
            proof,
            expected_fencing_epoch,
            Status::Completed,
            Some(response),
            None,
        )
    }

    pub fn mark_failed(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
    ) -> Result<(), JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        transition_in_map(
            &mut g,
            operation_id,
            proof,
            expected_fencing_epoch,
            Status::Failed,
            None,
            None,
        )
    }

    pub fn mark_failed_with_reason(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        reason: impl Into<String>,
    ) -> Result<(), JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        transition_in_map(
            &mut g,
            operation_id,
            proof,
            expected_fencing_epoch,
            Status::Failed,
            None,
            Some(ReconciliationMetadata {
                session_name: None,
                session_url: None,
                failure_reason: Some(reason.into()),
            }),
        )
    }

    pub fn mark_manual_reconciliation(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
    ) -> Result<(), JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        transition_in_map(
            &mut g,
            operation_id,
            proof,
            expected_fencing_epoch,
            Status::ManualReconciliationRequired,
            None,
            None,
        )
    }

    pub fn mark_manual_reconciliation_with_metadata(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        metadata: ReconciliationMetadata,
    ) -> Result<(), JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        transition_in_map(
            &mut g,
            operation_id,
            proof,
            expected_fencing_epoch,
            Status::ManualReconciliationRequired,
            None,
            Some(metadata),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn acquire_lease(
        &self,
        operation_id: ContentHash,
        parameters_digest: ContentHash,
        lease: &LeaseToken,
        policy_digest: ContentHash,
        safety_clearance_hash: ContentHash,
        pre_dispatch_evidence_digest: ContentHash,
        lease_expires_at: i64,
    ) -> Result<(), JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        acquire_lease_in_map(
            &mut g,
            operation_id,
            parameters_digest,
            lease,
            policy_digest,
            safety_clearance_hash,
            pre_dispatch_evidence_digest,
            lease_expires_at,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn resume_for_reconciliation(
        &self,
        operation_id: ContentHash,
        parameters_digest: ContentHash,
        lease: &LeaseToken,
        policy_digest: ContentHash,
        safety_clearance_hash: ContentHash,
        pre_dispatch_evidence_digest: ContentHash,
        expected_fencing_epoch: u64,
    ) -> Result<u64, JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        resume_for_reconciliation_in_map(
            &mut g,
            operation_id,
            parameters_digest,
            lease,
            policy_digest,
            safety_clearance_hash,
            pre_dispatch_evidence_digest,
            expected_fencing_epoch,
        )
    }

    pub fn expire_stale_leases(
        &self,
        now_unix_secs: i64,
    ) -> Result<Vec<ContentHash>, JournalError> {
        self.expire_stale_leases_excluding(now_unix_secs, &HashSet::new())
    }

    pub fn expire_stale_leases_excluding(
        &self,
        now_unix_secs: i64,
        exclude: &HashSet<ContentHash>,
    ) -> Result<Vec<ContentHash>, JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        Ok(expire_stale_leases_in_map(&mut g, now_unix_secs, exclude))
    }

    pub fn expire_stale_leases_now(&self) -> Result<Vec<ContentHash>, JournalError> {
        self.expire_stale_leases(Utc::now().timestamp())
    }

    pub fn reconcile_to_awaiting_review(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        reconcile_transition_in_map(
            &mut g,
            operation_id,
            proof,
            expected_fencing_epoch,
            Status::AwaitingReview,
            Some(response),
            None,
        )
    }

    /// Transiciona uma operação `InFlight` para `Completed` usando uma
    /// `ReconciliationCommitProof` selada emitida por `ContainmentGate`.
    ///
    /// Chamar este método sem prova selada (ou com `LeaseToken` cru) não compila:
    /// ```compile_fail
    /// use arkhe_jules_core::ContentHash;
    /// use arkhe_jules_journal::{InMemoryJournal, LeaseToken};
    /// fn bypass(journal: &InMemoryJournal, op: ContentHash, lease: &LeaseToken) {
    ///     let _ = journal.reconcile_to_completed(op, lease, 0, Vec::new());
    /// }
    /// ```
    pub fn reconcile_to_completed(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        reconcile_transition_in_map(
            &mut g,
            operation_id,
            proof,
            expected_fencing_epoch,
            Status::Completed,
            Some(response),
            None,
        )
    }

    pub fn reconcile_to_failed(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        reason: &str,
    ) -> Result<(), JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        reconcile_transition_in_map(
            &mut g,
            operation_id,
            proof,
            expected_fencing_epoch,
            Status::Failed,
            None,
            Some(reason),
        )
    }

    pub fn promote_to_completed(
        &self,
        operation_id: ContentHash,
        proof: &ReviewPromotionProof,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        promote_to_completed_in_map(&mut g, operation_id, proof, response)
    }
}

#[cfg(any(test, feature = "test-utils"))]
impl Default for InMemoryJournal {
    fn default() -> Self {
        Self::new()
    }
}

fn lock_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

struct FileLockGuard {
    file: File,
}

impl Drop for FileLockGuard {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

fn load_entries_from_disk(path: &Path) -> Result<HashMap<ContentHash, Entry>, JournalError> {
    match fs::read(path) {
        Ok(bytes) => {
            let raw: BTreeMap<String, Entry> = serde_json::from_slice(&bytes)?;
            let mut map = HashMap::with_capacity(raw.len());
            for (hex_key, entry) in raw {
                let decoded = hex::decode(&hex_key).map_err(|e| {
                    JournalError::Serialization(format!(
                        "invalid hex operation_id '{hex_key}': {e}"
                    ))
                })?;
                let hash_bytes: [u8; 32] = decoded.try_into().map_err(|v: Vec<u8>| {
                    JournalError::Serialization(format!(
                        "operation_id '{hex_key}' must be 32 bytes, got {}",
                        v.len()
                    ))
                })?;
                map.insert(ContentHash(hash_bytes), entry);
            }
            Ok(map)
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(HashMap::new()),
        Err(err) => Err(JournalError::Io(err)),
    }
}

pub struct FileJournal {
    path: PathBuf,
    lock_path: PathBuf,
    lock_timeout: Duration,
    inner: Mutex<HashMap<ContentHash, Entry>>,
}

impl FileJournal {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, JournalError> {
        Self::open_with_lock_timeout(path, DEFAULT_LOCK_TIMEOUT)
    }

    pub fn open_with_lock_timeout(
        path: impl Into<PathBuf>,
        lock_timeout: Duration,
    ) -> Result<Self, JournalError> {
        let path = path.into();
        let lock_path = lock_path_for(&path);
        let journal = Self {
            path,
            lock_path,
            lock_timeout,
            inner: Mutex::new(HashMap::new()),
        };
        let _flock = journal.acquire_file_lock()?;
        let entries = load_entries_from_disk(&journal.path)?;
        *journal
            .inner
            .lock()
            .map_err(|_| JournalError::LockPoisoned)? = entries;
        Ok(journal)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn lock_path(&self) -> &Path {
        &self.lock_path
    }

    fn acquire_file_lock(&self) -> Result<FileLockGuard, JournalError> {
        if let Some(parent) = self.lock_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&self.lock_path)?;

        let deadline = Instant::now() + self.lock_timeout;
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(FileLockGuard { file }),
                Err(TryLockError::WouldBlock) => {
                    if Instant::now() >= deadline {
                        return Err(JournalError::LockTimeout {
                            path: self.lock_path.clone(),
                            timeout_ms: self.lock_timeout.as_millis() as u64,
                        });
                    }
                    std::thread::sleep(LOCK_RETRY_INTERVAL);
                }
                Err(TryLockError::Error(err)) => return Err(JournalError::Io(err)),
            }
        }
    }

    fn persist(&self, map: &HashMap<ContentHash, Entry>) -> Result<(), JournalError> {
        let serialized: BTreeMap<String, &Entry> =
            map.iter().map(|(k, v)| (k.to_hex(), v)).collect();
        let bytes = serde_json::to_vec_pretty(&serialized)?;

        let dir = match self.path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => {
                fs::create_dir_all(parent)?;
                parent
            }
            _ => Path::new("."),
        };

        let file_name = self
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("journal");
        let seq = TMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_path = dir.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

        let write_result = (|| -> Result<(), JournalError> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&tmp_path, &self.path)?;
            if let Ok(dir_handle) = fs::File::open(dir) {
                let _ = dir_handle.sync_all();
            }
            Ok(())
        })();

        if write_result.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }

        write_result
    }

    fn with_locked_read<T>(
        &self,
        f: impl FnOnce(&HashMap<ContentHash, Entry>) -> T,
    ) -> Result<T, JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        let _flock = self.acquire_file_lock()?;
        *g = load_entries_from_disk(&self.path)?;
        Ok(f(&g))
    }

    fn with_locked_write<T>(
        &self,
        f: impl FnOnce(&mut HashMap<ContentHash, Entry>) -> Result<(T, bool), JournalError>,
    ) -> Result<T, JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        let _flock = self.acquire_file_lock()?;
        let loaded = load_entries_from_disk(&self.path)?;
        *g = loaded;
        let snapshot = g.clone();
        let (result, mutated) = f(&mut g)?;
        if mutated {
            if let Err(err) = self.persist(&g) {
                *g = snapshot;
                return Err(err);
            }
        }
        Ok(result)
    }

    pub fn admit_operation(
        &self,
        operation_id: ContentHash,
        parameters_digest: ContentHash,
    ) -> Result<AdmissionResult, JournalError> {
        self.admit_operation_with_reversibility(
            operation_id,
            parameters_digest,
            EffectReversibility::Irreversible,
        )
    }

    pub fn admit_operation_with_reversibility(
        &self,
        operation_id: ContentHash,
        parameters_digest: ContentHash,
        effect_reversibility: EffectReversibility,
    ) -> Result<AdmissionResult, JournalError> {
        self.with_locked_write(|map| {
            Ok(admit_in_map(
                map,
                operation_id,
                parameters_digest,
                effect_reversibility,
            ))
        })
    }

    pub fn validate_in_memory_rollback(
        &self,
        operation_id: &ContentHash,
    ) -> Result<EffectReversibility, JournalError> {
        self.with_locked_read(|map| {
            let entry = map
                .get(operation_id)
                .ok_or(JournalError::OperationNotFound {
                    operation_id: *operation_id,
                })?;
            state_machine::validate_in_memory_rollback(entry.as_snapshot(*operation_id))?;
            Ok(entry.effect_reversibility)
        })?
    }

    pub fn rollback_in_memory(
        &self,
        operation_id: ContentHash,
        reason: impl Into<String>,
    ) -> Result<(), JournalError> {
        let reason = reason.into();
        self.with_locked_write(|map| {
            rollback_in_memory_in_map(map, operation_id, reason)?;
            Ok(((), true))
        })
    }

    pub fn get_entry(
        &self,
        operation_id: &ContentHash,
    ) -> Result<Option<JournalEntry>, JournalError> {
        self.with_locked_read(|map| get_entry_in_map(map, operation_id))
    }

    pub fn get_status(&self, operation_id: &ContentHash) -> Result<Option<Status>, JournalError> {
        self.with_locked_read(|map| map.get(operation_id).map(|e| e.status))
    }

    pub fn get_response(
        &self,
        operation_id: &ContentHash,
    ) -> Result<Option<Vec<u8>>, JournalError> {
        self.with_locked_read(|map| map.get(operation_id).and_then(|e| e.response.clone()))
    }

    #[allow(clippy::too_many_arguments)]
    fn transition_and_persist(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        target: Status,
        response: Option<Vec<u8>>,
        metadata: Option<ReconciliationMetadata>,
    ) -> Result<(), JournalError> {
        self.with_locked_write(|map| {
            transition_in_map(
                map,
                operation_id,
                proof,
                expected_fencing_epoch,
                target,
                response,
                metadata,
            )?;
            Ok(((), true))
        })
    }

    pub fn set_request_payload(
        &self,
        operation_id: ContentHash,
        payload: Vec<u8>,
    ) -> Result<(), JournalError> {
        self.with_locked_write(|map| {
            set_request_payload_in_map(map, operation_id, payload)?;
            Ok(((), true))
        })
    }

    pub fn fail_admitted(
        &self,
        operation_id: ContentHash,
        reason: impl Into<String>,
    ) -> Result<(), JournalError> {
        let reason = reason.into();
        self.with_locked_write(|map| {
            fail_admitted_in_map(map, operation_id, Some(reason))?;
            Ok(((), true))
        })
    }

    pub fn record_session(
        &self,
        operation_id: ContentHash,
        proof: &SessionPromotionProof,
        session_name: &str,
        session_url: Option<&str>,
    ) -> Result<(), JournalError> {
        self.record_session_at(
            operation_id,
            proof,
            session_name,
            session_url,
            Utc::now().timestamp(),
        )
    }

    pub fn record_session_at(
        &self,
        operation_id: ContentHash,
        proof: &SessionPromotionProof,
        session_name: &str,
        session_url: Option<&str>,
        now_unix_secs: i64,
    ) -> Result<(), JournalError> {
        self.with_locked_write(|map| {
            record_session_in_map(
                map,
                operation_id,
                proof,
                session_name.to_owned(),
                session_url.map(ToOwned::to_owned),
                now_unix_secs,
            )?;
            Ok(((), true))
        })
    }

    pub fn mark_awaiting_review(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        self.transition_and_persist(
            operation_id,
            proof,
            expected_fencing_epoch,
            Status::AwaitingReview,
            Some(response),
            None,
        )
    }

    pub fn mark_completed(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        self.transition_and_persist(
            operation_id,
            proof,
            expected_fencing_epoch,
            Status::Completed,
            Some(response),
            None,
        )
    }

    pub fn mark_failed(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
    ) -> Result<(), JournalError> {
        self.transition_and_persist(
            operation_id,
            proof,
            expected_fencing_epoch,
            Status::Failed,
            None,
            None,
        )
    }

    pub fn mark_failed_with_reason(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        reason: impl Into<String>,
    ) -> Result<(), JournalError> {
        self.transition_and_persist(
            operation_id,
            proof,
            expected_fencing_epoch,
            Status::Failed,
            None,
            Some(ReconciliationMetadata {
                session_name: None,
                session_url: None,
                failure_reason: Some(reason.into()),
            }),
        )
    }

    pub fn mark_manual_reconciliation(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
    ) -> Result<(), JournalError> {
        self.transition_and_persist(
            operation_id,
            proof,
            expected_fencing_epoch,
            Status::ManualReconciliationRequired,
            None,
            None,
        )
    }

    pub fn mark_manual_reconciliation_with_metadata(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        metadata: ReconciliationMetadata,
    ) -> Result<(), JournalError> {
        self.transition_and_persist(
            operation_id,
            proof,
            expected_fencing_epoch,
            Status::ManualReconciliationRequired,
            None,
            Some(metadata),
        )
    }

    pub fn mark_manual_reconciliation_with_reason(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        reason: impl Into<String>,
    ) -> Result<(), JournalError> {
        self.mark_manual_reconciliation_with_metadata(
            operation_id,
            proof,
            expected_fencing_epoch,
            ReconciliationMetadata {
                session_name: None,
                session_url: None,
                failure_reason: Some(reason.into()),
            },
        )
    }

    pub fn list_reconcilable(&self, limit: usize) -> Result<Vec<JournalEntry>, JournalError> {
        self.with_locked_read(|map| {
            let mut entries: Vec<JournalEntry> = map
                .iter()
                .filter(|(_, e)| {
                    !e.conflicted
                        && matches!(
                            e.status,
                            Status::InFlight | Status::ManualReconciliationRequired
                        )
                })
                .map(|(op_id, e)| JournalEntry {
                    operation_id: *op_id,
                    parameters_digest: e.parameters_digest,
                    status: e.status,
                    conflicted: e.conflicted,
                    lease_id: e.lease_id.clone(),
                    lease_expires_at: e.lease_expires_at,
                    policy_digest: e.policy_digest,
                    safety_clearance_hash: e.safety_clearance_hash,
                    pre_dispatch_evidence_digest: e.pre_dispatch_evidence_digest,
                    session_name: e.session_name.clone(),
                    session_url: e.session_url.clone(),
                    failure_reason: e.failure_reason.clone(),
                    request_payload: e.request_payload.clone(),
                    admitted_expires_at: e.admitted_expires_at,
                    reconcile_owner_id: e.reconcile_owner_id.clone(),
                    reconcile_lease_expires_at: e.reconcile_lease_expires_at,
                    fencing_epoch: e.fencing_epoch,
                    effect_reversibility: e.effect_reversibility,
                })
                .collect();
            entries.sort_by_key(|e| e.operation_id.to_hex());
            entries.truncate(limit);
            entries
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn acquire_lease(
        &self,
        operation_id: ContentHash,
        parameters_digest: ContentHash,
        lease: &LeaseToken,
        policy_digest: ContentHash,
        safety_clearance_hash: ContentHash,
        pre_dispatch_evidence_digest: ContentHash,
        lease_expires_at: i64,
    ) -> Result<(), JournalError> {
        self.with_locked_write(|map| {
            acquire_lease_in_map(
                map,
                operation_id,
                parameters_digest,
                lease,
                policy_digest,
                safety_clearance_hash,
                pre_dispatch_evidence_digest,
                lease_expires_at,
            )?;
            Ok(((), true))
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn resume_for_reconciliation(
        &self,
        operation_id: ContentHash,
        parameters_digest: ContentHash,
        lease: &LeaseToken,
        policy_digest: ContentHash,
        safety_clearance_hash: ContentHash,
        pre_dispatch_evidence_digest: ContentHash,
        expected_fencing_epoch: u64,
    ) -> Result<u64, JournalError> {
        self.with_locked_write(|map| {
            let next_epoch = resume_for_reconciliation_in_map(
                map,
                operation_id,
                parameters_digest,
                lease,
                policy_digest,
                safety_clearance_hash,
                pre_dispatch_evidence_digest,
                expected_fencing_epoch,
            )?;
            Ok((next_epoch, true))
        })
    }

    pub fn reconcile_to_awaiting_review(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        self.with_locked_write(|map| {
            reconcile_transition_in_map(
                map,
                operation_id,
                proof,
                expected_fencing_epoch,
                Status::AwaitingReview,
                Some(response),
                None,
            )?;
            Ok(((), true))
        })
    }

    /// Transiciona uma operação `InFlight` para `Completed` usando uma
    /// `ReconciliationCommitProof` selada emitida por `ContainmentGate`.
    ///
    /// Chamar este método sem prova selada (ou com `LeaseToken` cru) não compila:
    /// ```compile_fail
    /// use arkhe_jules_core::ContentHash;
    /// use arkhe_jules_journal::{FileJournal, LeaseToken};
    /// fn bypass(journal: &FileJournal, op: ContentHash, lease: &LeaseToken) {
    ///     let _ = journal.reconcile_to_completed(op, lease, 0, Vec::new());
    /// }
    /// ```
    pub fn reconcile_to_completed(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        self.with_locked_write(|map| {
            reconcile_transition_in_map(
                map,
                operation_id,
                proof,
                expected_fencing_epoch,
                Status::Completed,
                Some(response),
                None,
            )?;
            Ok(((), true))
        })
    }

    pub fn reconcile_to_failed(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        reason: &str,
    ) -> Result<(), JournalError> {
        self.with_locked_write(|map| {
            reconcile_transition_in_map(
                map,
                operation_id,
                proof,
                expected_fencing_epoch,
                Status::Failed,
                None,
                Some(reason),
            )?;
            Ok(((), true))
        })
    }

    pub fn promote_to_completed(
        &self,
        operation_id: ContentHash,
        proof: &ReviewPromotionProof,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        self.with_locked_write(|map| {
            promote_to_completed_in_map(map, operation_id, proof, response)?;
            Ok(((), true))
        })
    }

    pub fn expire_stale_leases(
        &self,
        now_unix_secs: i64,
    ) -> Result<Vec<ContentHash>, JournalError> {
        self.expire_stale_leases_excluding(now_unix_secs, &HashSet::new())
    }

    pub fn expire_stale_leases_excluding(
        &self,
        now_unix_secs: i64,
        exclude: &HashSet<ContentHash>,
    ) -> Result<Vec<ContentHash>, JournalError> {
        self.with_locked_write(|map| {
            let expired = expire_stale_leases_in_map(map, now_unix_secs, exclude);
            let mutated = !expired.is_empty();
            Ok((expired, mutated))
        })
    }

    pub fn expire_stale_leases_now(&self) -> Result<Vec<ContentHash>, JournalError> {
        self.expire_stale_leases(Utc::now().timestamp())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn unique_temp_path(label: &str) -> PathBuf {
        let seq = TMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "arkhe-jules-journal-test-{label}-{}-{seq}.json",
            std::process::id()
        ))
    }

    fn test_lease(name: &str) -> LeaseToken {
        LeaseToken::from_persisted(name).unwrap()
    }

    fn test_policy() -> ContentHash {
        ContentHash::hash(b"policy-v1")
    }

    fn test_clearance() -> ContentHash {
        ContentHash::hash(b"clearance-v1")
    }

    fn test_promo_proof(op: ContentHash, lease: &LeaseToken) -> SessionPromotionProof {
        SessionPromotionProof::for_test(op, lease.clone(), test_policy(), test_clearance())
    }

    fn test_commit_proof(op: ContentHash, lease: &LeaseToken) -> ReconciliationCommitProof {
        ReconciliationCommitProof::for_test(op, lease.clone(), test_policy(), test_clearance())
    }

    fn test_evidence_digest() -> ContentHash {
        ContentHash::hash(b"pre-dispatch-evidence-v1")
    }

    fn future_expiry() -> i64 {
        Utc::now().timestamp() + 300
    }

    #[test]
    fn in_memory_admission_distinguishes_all_states() {
        let journal = InMemoryJournal::new();
        let params = ContentHash::hash(b"params-1");
        let other_params = ContentHash::hash(b"params-2");

        // New -> InFlight (while Admitted or Leased)
        let op_inflight = ContentHash::hash(b"op-inflight");
        assert_eq!(
            journal.admit_operation(op_inflight, params).unwrap(),
            AdmissionResult::New
        );
        assert_eq!(
            journal.admit_operation(op_inflight, params).unwrap(),
            AdmissionResult::InFlight {
                operation_id: op_inflight,
                parameters_digest: params
            }
        );

        // Completed -> AlreadyCompleted with cached response
        let op_done = ContentHash::hash(b"op-done");
        let lease_done = test_lease("lease-done");
        assert_eq!(
            journal.admit_operation(op_done, params).unwrap(),
            AdmissionResult::New
        );
        journal
            .acquire_lease(
                op_done,
                params,
                &lease_done,
                test_policy(),
                test_clearance(),
                test_evidence_digest(),
                future_expiry(),
            )
            .unwrap();
        let proof_done = test_promo_proof(op_done, &lease_done);
        journal
            .record_session(op_done, &proof_done, "sessions/done", None)
            .unwrap();
        let commit_done = test_commit_proof(op_done, &lease_done);
        journal
            .mark_completed(op_done, &commit_done, 0, b"{\"ok\":true}".to_vec())
            .unwrap();
        assert_eq!(
            journal.admit_operation(op_done, params).unwrap(),
            AdmissionResult::AlreadyCompleted {
                operation_id: op_done,
                parameters_digest: params,
                response: b"{\"ok\":true}".to_vec(),
            }
        );

        // Failed -> PriorFailure
        let op_failed = ContentHash::hash(b"op-failed");
        let lease_failed = test_lease("lease-failed");
        assert_eq!(
            journal.admit_operation(op_failed, params).unwrap(),
            AdmissionResult::New
        );
        journal
            .acquire_lease(
                op_failed,
                params,
                &lease_failed,
                test_policy(),
                test_clearance(),
                test_evidence_digest(),
                future_expiry(),
            )
            .unwrap();
        let commit_failed = test_commit_proof(op_failed, &lease_failed);
        journal.mark_failed(op_failed, &commit_failed, 0).unwrap();
        assert_eq!(
            journal.admit_operation(op_failed, params).unwrap(),
            AdmissionResult::PriorFailure {
                operation_id: op_failed,
                parameters_digest: params
            }
        );

        // ManualReconciliationRequired -> ManualReconciliationRequired
        let op_manual = ContentHash::hash(b"op-manual");
        let lease_manual = test_lease("lease-manual");
        assert_eq!(
            journal.admit_operation(op_manual, params).unwrap(),
            AdmissionResult::New
        );
        journal
            .acquire_lease(
                op_manual,
                params,
                &lease_manual,
                test_policy(),
                test_clearance(),
                test_evidence_digest(),
                future_expiry(),
            )
            .unwrap();
        let commit_manual = test_commit_proof(op_manual, &lease_manual);
        journal
            .mark_manual_reconciliation(op_manual, &commit_manual, 0)
            .unwrap();
        assert_eq!(
            journal.admit_operation(op_manual, params).unwrap(),
            AdmissionResult::ManualReconciliationRequired {
                operation_id: op_manual,
                parameters_digest: params,
            }
        );

        // Different parameters -> Conflict (and sticky on subsequent calls even with original params)
        let op_conflict = ContentHash::hash(b"op-conflict");
        assert_eq!(
            journal.admit_operation(op_conflict, params).unwrap(),
            AdmissionResult::New
        );
        assert_eq!(
            journal.admit_operation(op_conflict, other_params).unwrap(),
            AdmissionResult::Conflict {
                operation_id: op_conflict
            }
        );
        assert_eq!(
            journal.admit_operation(op_conflict, params).unwrap(),
            AdmissionResult::Conflict {
                operation_id: op_conflict
            }
        );
    }

    #[test]
    fn rejects_missing_unleased_and_invalid_state_transitions() {
        let journal = InMemoryJournal::new();
        let params = ContentHash::hash(b"p");
        let missing = ContentHash::hash(b"missing");
        let any_lease = test_lease("lease-any");

        let any_commit_missing = test_commit_proof(missing, &any_lease);
        assert!(matches!(
            journal.mark_completed(missing, &any_commit_missing, 0, b"resp".to_vec()),
            Err(JournalError::OperationNotFound { operation_id }) if operation_id == missing
        ));
        assert!(matches!(
            journal.mark_failed(missing, &any_commit_missing, 0),
            Err(JournalError::OperationNotFound { operation_id }) if operation_id == missing
        ));
        assert!(matches!(
            journal.mark_manual_reconciliation(missing, &any_commit_missing, 0),
            Err(JournalError::OperationNotFound { operation_id }) if operation_id == missing
        ));

        // Unleased Admitted entry rejects terminal transitions with LeaseMismatch
        let op_unleased = ContentHash::hash(b"unleased");
        let any_commit_unleased = test_commit_proof(op_unleased, &any_lease);
        journal.admit_operation(op_unleased, params).unwrap();
        assert!(matches!(
            journal.mark_completed(op_unleased, &any_commit_unleased, 0, b"ok".to_vec()),
            Err(JournalError::LeaseMismatch { operation_id }) if operation_id == op_unleased
        ));
        assert!(matches!(
            journal.mark_failed(op_unleased, &any_commit_unleased, 0),
            Err(JournalError::LeaseMismatch { operation_id }) if operation_id == op_unleased
        ));
        let any_proof = test_promo_proof(op_unleased, &any_lease);
        assert!(matches!(
            journal.record_session(op_unleased, &any_proof, "sessions/1", None),
            Err(JournalError::LeaseMismatch { operation_id }) if operation_id == op_unleased
        ));

        // Completed cannot transition again
        let op_done = ContentHash::hash(b"done");
        let lease_done = test_lease("lease-done");
        journal.admit_operation(op_done, params).unwrap();
        journal
            .acquire_lease(
                op_done,
                params,
                &lease_done,
                test_policy(),
                test_clearance(),
                test_evidence_digest(),
                future_expiry(),
            )
            .unwrap();
        let proof_done = test_promo_proof(op_done, &lease_done);
        journal
            .record_session(op_done, &proof_done, "sessions/done", None)
            .unwrap();
        let commit_done = test_commit_proof(op_done, &lease_done);
        journal
            .mark_completed(op_done, &commit_done, 0, b"ok".to_vec())
            .unwrap();
        assert!(matches!(
            journal.mark_failed(op_done, &commit_done, 0),
            Err(JournalError::InvalidTransition {
                from: Status::Completed,
                to: Status::Failed,
                ..
            })
        ));
        assert!(matches!(
            journal.mark_manual_reconciliation(op_done, &commit_done, 0),
            Err(JournalError::InvalidTransition {
                from: Status::Completed,
                to: Status::ManualReconciliationRequired,
                ..
            })
        ));
        assert!(matches!(
            journal.mark_completed(op_done, &commit_done, 0, b"again".to_vec()),
            Err(JournalError::InvalidTransition {
                from: Status::Completed,
                to: Status::Completed,
                ..
            })
        ));

        // Failed cannot transition again
        let op_fail = ContentHash::hash(b"fail");
        let lease_fail = test_lease("lease-fail");
        let commit_fail = test_commit_proof(op_fail, &lease_fail);
        journal.admit_operation(op_fail, params).unwrap();
        journal
            .acquire_lease(
                op_fail,
                params,
                &lease_fail,
                test_policy(),
                test_clearance(),
                test_evidence_digest(),
                future_expiry(),
            )
            .unwrap();
        journal.mark_failed(op_fail, &commit_fail, 0).unwrap();
        assert!(matches!(
            journal.mark_completed(op_fail, &commit_fail, 0, b"ok".to_vec()),
            Err(JournalError::InvalidTransition {
                from: Status::Failed,
                to: Status::Completed,
                ..
            })
        ));

        // ManualReconciliationRequired cannot transition via mark_completed
        let op_manual = ContentHash::hash(b"manual");
        let lease_manual = test_lease("lease-manual");
        let commit_manual = test_commit_proof(op_manual, &lease_manual);
        journal.admit_operation(op_manual, params).unwrap();
        journal
            .acquire_lease(
                op_manual,
                params,
                &lease_manual,
                test_policy(),
                test_clearance(),
                test_evidence_digest(),
                future_expiry(),
            )
            .unwrap();
        journal
            .mark_manual_reconciliation(op_manual, &commit_manual, 0)
            .unwrap();
        assert!(matches!(
            journal.mark_completed(op_manual, &commit_manual, 0, b"ok".to_vec()),
            Err(JournalError::InvalidTransition {
                from: Status::ManualReconciliationRequired,
                to: Status::Completed,
                ..
            })
        ));

        // Conflicted entry cannot transition
        let op_conf = ContentHash::hash(b"conf");
        let any_commit_conf = test_commit_proof(op_conf, &any_lease);
        journal.admit_operation(op_conf, params).unwrap();
        journal
            .admit_operation(op_conf, ContentHash::hash(b"other"))
            .unwrap();
        assert!(matches!(
            journal.mark_completed(op_conf, &any_commit_conf, 0, b"ok".to_vec()),
            Err(JournalError::InvalidTransition { .. })
        ));
    }

    #[test]
    fn poisoned_lock_returns_error_instead_of_panicking() {
        let journal = Arc::new(InMemoryJournal::new());
        let j_clone = journal.clone();
        let _ = std::thread::spawn(move || {
            let _guard = j_clone.inner.lock().unwrap();
            panic!("poison mutex intentionally");
        })
        .join();

        let op = ContentHash::hash(b"op");
        let params = ContentHash::hash(b"params");
        let lease = test_lease("lease-poison");
        assert!(matches!(
            journal.admit_operation(op, params),
            Err(JournalError::LockPoisoned)
        ));
        assert!(matches!(
            journal.get_entry(&op),
            Err(JournalError::LockPoisoned)
        ));
        assert!(matches!(
            journal.get_status(&op),
            Err(JournalError::LockPoisoned)
        ));
        assert!(matches!(
            journal.get_response(&op),
            Err(JournalError::LockPoisoned)
        ));
        let commit = test_commit_proof(op, &lease);
        assert!(matches!(
            journal.mark_completed(op, &commit, 0, b"resp".to_vec()),
            Err(JournalError::LockPoisoned)
        ));
        assert!(matches!(
            journal.mark_failed(op, &commit, 0),
            Err(JournalError::LockPoisoned)
        ));
        assert!(matches!(
            journal.mark_manual_reconciliation(op, &commit, 0),
            Err(JournalError::LockPoisoned)
        ));
    }

    #[test]
    fn file_journal_persists_entries_across_restarts() {
        let path = unique_temp_path("persist");
        let _ = fs::remove_file(&path);

        let params = ContentHash::hash(b"params");
        let op_completed = ContentHash::hash(b"op-completed");
        let op_failed = ContentHash::hash(b"op-failed");
        let op_manual = ContentHash::hash(b"op-manual");
        let op_pending = ContentHash::hash(b"op-pending");
        let op_conflict = ContentHash::hash(b"op-conflict");

        {
            let journal = FileJournal::open(&path).unwrap();
            let l1 = test_lease("l1");
            assert_eq!(
                journal.admit_operation(op_completed, params).unwrap(),
                AdmissionResult::New
            );
            journal
                .acquire_lease(
                    op_completed,
                    params,
                    &l1,
                    test_policy(),
                    test_clearance(),
                    test_evidence_digest(),
                    future_expiry(),
                )
                .unwrap();
            let p1 = test_promo_proof(op_completed, &l1);
            journal
                .record_session(op_completed, &p1, "sessions/c1", None)
                .unwrap();
            let c1 = test_commit_proof(op_completed, &l1);
            journal
                .mark_completed(op_completed, &c1, 0, b"cached-payload".to_vec())
                .unwrap();

            let l2 = test_lease("l2");
            assert_eq!(
                journal.admit_operation(op_failed, params).unwrap(),
                AdmissionResult::New
            );
            journal
                .acquire_lease(
                    op_failed,
                    params,
                    &l2,
                    test_policy(),
                    test_clearance(),
                    test_evidence_digest(),
                    future_expiry(),
                )
                .unwrap();
            let c2 = test_commit_proof(op_failed, &l2);
            journal.mark_failed(op_failed, &c2, 0).unwrap();

            let l3 = test_lease("l3");
            assert_eq!(
                journal.admit_operation(op_manual, params).unwrap(),
                AdmissionResult::New
            );
            journal
                .acquire_lease(
                    op_manual,
                    params,
                    &l3,
                    test_policy(),
                    test_clearance(),
                    test_evidence_digest(),
                    future_expiry(),
                )
                .unwrap();
            let c3 = test_commit_proof(op_manual, &l3);
            journal
                .mark_manual_reconciliation(op_manual, &c3, 0)
                .unwrap();

            assert_eq!(
                journal.admit_operation(op_pending, params).unwrap(),
                AdmissionResult::New
            );

            assert_eq!(
                journal.admit_operation(op_conflict, params).unwrap(),
                AdmissionResult::New
            );
            assert_eq!(
                journal
                    .admit_operation(op_conflict, ContentHash::hash(b"different"))
                    .unwrap(),
                AdmissionResult::Conflict {
                    operation_id: op_conflict
                }
            );
        }

        // Re-open from disk and verify every status and cached response survived
        let reopened = FileJournal::open(&path).unwrap();
        assert_eq!(
            reopened.admit_operation(op_completed, params).unwrap(),
            AdmissionResult::AlreadyCompleted {
                operation_id: op_completed,
                parameters_digest: params,
                response: b"cached-payload".to_vec(),
            }
        );
        assert_eq!(
            reopened.admit_operation(op_failed, params).unwrap(),
            AdmissionResult::PriorFailure {
                operation_id: op_failed,
                parameters_digest: params
            }
        );
        assert_eq!(
            reopened.admit_operation(op_manual, params).unwrap(),
            AdmissionResult::ManualReconciliationRequired {
                operation_id: op_manual,
                parameters_digest: params,
            }
        );
        assert_eq!(
            reopened.admit_operation(op_pending, params).unwrap(),
            AdmissionResult::InFlight {
                operation_id: op_pending,
                parameters_digest: params
            }
        );
        assert_eq!(
            reopened.admit_operation(op_conflict, params).unwrap(),
            AdmissionResult::Conflict {
                operation_id: op_conflict
            }
        );
        assert_eq!(
            reopened.get_response(&op_completed).unwrap(),
            Some(b"cached-payload".to_vec())
        );

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn file_journal_fails_closed_on_corrupt_or_truncated_file() {
        let path = unique_temp_path("corrupt");
        fs::write(&path, b"{not valid json").unwrap();

        assert!(matches!(
            FileJournal::open(&path),
            Err(JournalError::Serialization(_))
        ));
        // Ensure corrupt file was not overwritten
        assert_eq!(fs::read(&path).unwrap(), b"{not valid json");

        // Truncated (empty) file must also fail closed
        fs::write(&path, b"").unwrap();
        assert!(matches!(
            FileJournal::open(&path),
            Err(JournalError::Serialization(_))
        ));

        // Invalid hex key must also fail closed
        fs::write(
            &path,
            br#"{"not-hex":{"parameters_digest":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"status":"Admitted","conflicted":false,"response":null}}"#,
        )
        .unwrap();
        assert!(matches!(
            FileJournal::open(&path),
            Err(JournalError::Serialization(_))
        ));

        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(lock_path_for(&path));
    }

    #[test]
    fn file_journal_poisoned_lock_returns_error() {
        let path = unique_temp_path("poison");
        let _ = fs::remove_file(&path);
        let journal = Arc::new(FileJournal::open(&path).unwrap());
        let j_clone = journal.clone();
        let _ = std::thread::spawn(move || {
            let _guard = j_clone.inner.lock().unwrap();
            panic!("poison file journal mutex");
        })
        .join();

        let op = ContentHash::hash(b"op");
        assert!(matches!(
            journal.admit_operation(op, ContentHash::hash(b"p")),
            Err(JournalError::LockPoisoned)
        ));
        assert!(matches!(
            journal.get_entry(&op),
            Err(JournalError::LockPoisoned)
        ));
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(lock_path_for(&path));
    }

    #[test]
    fn distinct_states_and_reconciliation_metadata_persist_and_merge() {
        let path = unique_temp_path("lifecycle-meta");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(lock_path_for(&path));

        let params = ContentHash::hash(b"params");
        let op_review = ContentHash::hash(b"op-review");
        let op_reconcile = ContentHash::hash(b"op-reconcile");
        let lease_review = test_lease("lease-review");
        let lease_reconcile = test_lease("lease-reconcile");

        let j1 = FileJournal::open(&path).unwrap();
        let j2 = FileJournal::open(&path).unwrap();

        // Admitted -> Leased -> InFlight -> AwaitingReview
        assert_eq!(
            j1.admit_operation(op_review, params).unwrap(),
            AdmissionResult::New
        );
        assert_eq!(j2.get_status(&op_review).unwrap(), Some(Status::Admitted));
        j1.acquire_lease(
            op_review,
            params,
            &lease_review,
            test_policy(),
            test_clearance(),
            test_evidence_digest(),
            future_expiry(),
        )
        .unwrap();
        assert_eq!(j2.get_status(&op_review).unwrap(), Some(Status::Leased));
        let proof_review = test_promo_proof(op_review, &lease_review);
        j1.record_session(
            op_review,
            &proof_review,
            "sessions/review-1",
            Some("https://jules.example/sessions/review-1"),
        )
        .unwrap();
        assert_eq!(j2.get_status(&op_review).unwrap(), Some(Status::InFlight));
        let commit_review = test_commit_proof(op_review, &lease_review);
        j1.mark_awaiting_review(op_review, &commit_review, 0, b"{\"diff\":\"...\"}".to_vec())
            .unwrap();
        assert_eq!(
            j2.admit_operation(op_review, params).unwrap(),
            AdmissionResult::AwaitingReview {
                operation_id: op_review,
                parameters_digest: params,
                response: b"{\"diff\":\"...\"}".to_vec(),
            }
        );
        // AwaitingReview is terminal for automated transitions
        assert!(matches!(
            j1.mark_completed(op_review, &commit_review, 0, b"done".to_vec()),
            Err(JournalError::InvalidTransition {
                from: Status::AwaitingReview,
                to: Status::Completed,
                ..
            })
        ));

        // Admitted -> Leased -> InFlight -> ManualReconciliationRequired preserves session_name/url
        assert_eq!(
            j1.admit_operation(op_reconcile, params).unwrap(),
            AdmissionResult::New
        );
        j1.acquire_lease(
            op_reconcile,
            params,
            &lease_reconcile,
            test_policy(),
            test_clearance(),
            test_evidence_digest(),
            future_expiry(),
        )
        .unwrap();
        let proof_reconcile = test_promo_proof(op_reconcile, &lease_reconcile);
        j1.record_session(
            op_reconcile,
            &proof_reconcile,
            "sessions/rec-1",
            Some("https://jules.example/sessions/rec-1"),
        )
        .unwrap();
        let commit_reconcile = test_commit_proof(op_reconcile, &lease_reconcile);
        j1.mark_manual_reconciliation_with_metadata(
            op_reconcile,
            &commit_reconcile,
            0,
            ReconciliationMetadata {
                session_name: None,
                session_url: None,
                failure_reason: Some("poll timeout".into()),
            },
        )
        .unwrap();

        let entry = j2.get_entry(&op_reconcile).unwrap().unwrap();
        assert_eq!(entry.status, Status::ManualReconciliationRequired);
        assert_eq!(entry.session_name.as_deref(), Some("sessions/rec-1"));
        assert_eq!(
            entry.session_url.as_deref(),
            Some("https://jules.example/sessions/rec-1")
        );
        assert_eq!(entry.failure_reason.as_deref(), Some("poll timeout"));
        assert_eq!(
            entry.reconciliation(),
            Some(ReconciliationMetadata {
                session_name: Some("sessions/rec-1".into()),
                session_url: Some("https://jules.example/sessions/rec-1".into()),
                failure_reason: Some("poll timeout".into()),
            })
        );

        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(lock_path_for(&path));
    }

    #[test]
    fn file_journal_lock_timeout_fails_closed() {
        let path = unique_temp_path("lock-timeout");
        let lock_path = lock_path_for(&path);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(&lock_path);

        let holder = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .unwrap();
        holder.try_lock().unwrap();

        let err = FileJournal::open_with_lock_timeout(&path, Duration::from_millis(30));
        assert!(matches!(err, Err(JournalError::LockTimeout { .. })));

        holder.unlock().unwrap();
        drop(holder);

        let journal =
            FileJournal::open_with_lock_timeout(&path, Duration::from_millis(200)).unwrap();
        let op = ContentHash::hash(b"after-unlock");
        assert_eq!(
            journal
                .admit_operation(op, ContentHash::hash(b"p"))
                .unwrap(),
            AdmissionResult::New
        );

        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(&lock_path);
    }

    #[test]
    fn file_journal_promote_to_completed_enforces_awaiting_review() {
        let path = unique_temp_path("promote");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(lock_path_for(&path));

        let journal = FileJournal::open(&path).unwrap();
        let op = ContentHash::hash(b"op-promote");
        let params = ContentHash::hash(b"params-promote");
        let lease = test_lease("lease-1");
        journal.admit_operation(op, params).unwrap();
        journal
            .acquire_lease(
                op,
                params,
                &lease,
                test_policy(),
                test_clearance(),
                test_evidence_digest(),
                future_expiry(),
            )
            .unwrap();
        let proof =
            SessionPromotionProof::for_test(op, lease.clone(), test_policy(), test_clearance());
        journal
            .record_session(op, &proof, "sessions/promote-1", None)
            .unwrap();

        let promo_clearance = ContentHash::hash(b"promo-clearance-file-1");
        let promo_payload = br#"{"SafetyClearance":{"phase":"promotion"}}"#.to_vec();
        let promo_approval = ContentHash::hash(b"promo-approval-file-1");
        let valid_promo_proof = ReviewPromotionProof::for_test(
            op,
            lease.clone(),
            test_policy(),
            promo_clearance,
            promo_payload.clone(),
            promo_approval,
        );

        // Cannot promote while InFlight.
        let err = journal
            .promote_to_completed(op, &valid_promo_proof, b"bad".to_vec())
            .unwrap_err();
        assert!(matches!(err, JournalError::InvalidTransition { .. }));

        // Move to AwaitingReview with response payload.
        let payload = br#"{"status":"awaiting"}"#.to_vec();
        let commit_proof = test_commit_proof(op, &lease);
        journal
            .mark_awaiting_review(op, &commit_proof, 0, payload.clone())
            .unwrap();
        assert_eq!(
            journal.get_status(&op).unwrap(),
            Some(Status::AwaitingReview)
        );

        // Rejects wrong operation_id (LeaseMismatch).
        let wrong_op_proof = ReviewPromotionProof::for_test(
            ContentHash::hash(b"other-op"),
            lease.clone(),
            test_policy(),
            promo_clearance,
            promo_payload.clone(),
            promo_approval,
        );
        assert!(matches!(
            journal.promote_to_completed(op, &wrong_op_proof, b"bad-op".to_vec()),
            Err(JournalError::LeaseMismatch { .. })
        ));

        // Rejects wrong lease token (LeaseMismatch).
        let wrong_lease_proof = ReviewPromotionProof::for_test(
            op,
            test_lease("lease-other"),
            test_policy(),
            promo_clearance,
            promo_payload.clone(),
            promo_approval,
        );
        assert!(matches!(
            journal.promote_to_completed(op, &wrong_lease_proof, b"bad-lease".to_vec()),
            Err(JournalError::LeaseMismatch { .. })
        ));

        // Rejects wrong policy digest (PolicyDigestMismatch).
        let wrong_policy_proof = ReviewPromotionProof::for_test(
            op,
            lease.clone(),
            ContentHash::hash(b"policy-v2"),
            promo_clearance,
            promo_payload.clone(),
            promo_approval,
        );
        assert!(matches!(
            journal.promote_to_completed(op, &wrong_policy_proof, b"bad-policy".to_vec()),
            Err(JournalError::PolicyDigestMismatch { .. })
        ));

        // Rejects zero clearance hash (SafetyClearanceMismatch).
        let zero_clearance_proof = ReviewPromotionProof::for_test(
            op,
            lease.clone(),
            test_policy(),
            ContentHash::ZERO,
            promo_payload.clone(),
            promo_approval,
        );
        assert!(matches!(
            journal.promote_to_completed(op, &zero_clearance_proof, b"bad-zero".to_vec()),
            Err(JournalError::SafetyClearanceMismatch { .. })
        ));

        // Rejects pre-dispatch clearance replay (SafetyClearanceMismatch).
        let replay_proof = ReviewPromotionProof::for_test(
            op,
            lease.clone(),
            test_policy(),
            test_clearance(),
            promo_payload,
            promo_approval,
        );
        assert!(matches!(
            journal.promote_to_completed(op, &replay_proof, b"replay".to_vec()),
            Err(JournalError::SafetyClearanceMismatch { .. })
        ));
        assert_eq!(
            journal.get_status(&op).unwrap(),
            Some(Status::AwaitingReview)
        );

        // Promote to Completed with updated response payload.
        let promoted_payload = br#"{"status":"completed"}"#.to_vec();
        journal
            .promote_to_completed(op, &valid_promo_proof, promoted_payload.clone())
            .unwrap();
        assert_eq!(journal.get_status(&op).unwrap(), Some(Status::Completed));
        assert_eq!(journal.get_response(&op).unwrap(), Some(promoted_payload));

        // Cannot promote a second time from Completed.
        let err2 = journal
            .promote_to_completed(op, &valid_promo_proof, b"again".to_vec())
            .unwrap_err();
        assert!(matches!(err2, JournalError::InvalidTransition { .. }));

        // Paridade em InMemoryJournal: exige ReviewPromotionProof e valida lease, policy e anti-replay.
        let mem = InMemoryJournal::new();
        mem.admit_operation(op, params).unwrap();
        mem.acquire_lease(
            op,
            params,
            &lease,
            test_policy(),
            test_clearance(),
            test_evidence_digest(),
            future_expiry(),
        )
        .unwrap();
        mem.record_session(op, &proof, "sessions/promote-mem-1", None)
            .unwrap();
        mem.mark_awaiting_review(op, &commit_proof, 0, payload)
            .unwrap();
        assert!(matches!(
            mem.promote_to_completed(op, &wrong_lease_proof, b"bad-lease".to_vec()),
            Err(JournalError::LeaseMismatch { .. })
        ));
        assert!(matches!(
            mem.promote_to_completed(op, &wrong_policy_proof, b"bad-policy".to_vec()),
            Err(JournalError::PolicyDigestMismatch { .. })
        ));
        assert!(matches!(
            mem.promote_to_completed(op, &replay_proof, b"replay".to_vec()),
            Err(JournalError::SafetyClearanceMismatch { .. })
        ));
        mem.promote_to_completed(op, &valid_promo_proof, b"ok".to_vec())
            .unwrap();
        assert_eq!(mem.get_status(&op).unwrap(), Some(Status::Completed));

        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(lock_path_for(&path));
    }

    #[test]
    fn file_journal_reconcile_transitions_and_request_payload_persistence() {
        let path = unique_temp_path("reconcile-transitions");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(lock_path_for(&path));

        let journal = FileJournal::open(&path).unwrap();
        let op_no_session = ContentHash::hash(b"op-no-session");
        let op_review = ContentHash::hash(b"op-review");
        let op_complete = ContentHash::hash(b"op-complete");
        let op_fail = ContentHash::hash(b"op-fail");
        let params = ContentHash::hash(b"params-rec");

        for (op, maybe_session) in [
            (op_no_session, None),
            (op_review, Some("sessions/rev-1")),
            (op_complete, Some("sessions/comp-1")),
            (op_fail, Some("sessions/fail-1")),
        ] {
            let lease = test_lease("lease-rec");
            journal.admit_operation(op, params).unwrap();
            journal
                .set_request_payload(op, br#"{"repo":"o/r"}"#.to_vec())
                .unwrap();
            journal
                .acquire_lease(
                    op,
                    params,
                    &lease,
                    test_policy(),
                    test_clearance(),
                    test_evidence_digest(),
                    future_expiry(),
                )
                .unwrap();
            if let Some(sname) = maybe_session {
                let url = format!("https://jules/{sname}");
                let proof = SessionPromotionProof::for_test(
                    op,
                    lease.clone(),
                    test_policy(),
                    test_clearance(),
                );
                journal
                    .record_session(op, &proof, sname, Some(&url))
                    .unwrap();
            }
            let commit_proof = test_commit_proof(op, &lease);
            journal
                .mark_manual_reconciliation(op, &commit_proof, 0)
                .unwrap();
        }

        let lease_rec = test_lease("lease-rec");
        let proof_no_session = test_commit_proof(op_no_session, &lease_rec);
        let proof_review = test_commit_proof(op_review, &lease_rec);
        let proof_complete = test_commit_proof(op_complete, &lease_rec);
        let proof_fail = test_commit_proof(op_fail, &lease_rec);

        // Reconcile without resuming from ManualReconciliationRequired must fail closed with InvalidTransition.
        assert!(matches!(
            journal.reconcile_to_completed(op_no_session, &proof_no_session, 0, b"ok".to_vec()),
            Err(JournalError::InvalidTransition {
                from: Status::ManualReconciliationRequired,
                to: Status::Completed,
                ..
            })
        ));
        assert!(matches!(
            journal.reconcile_to_awaiting_review(
                op_no_session,
                &proof_no_session,
                0,
                b"ok".to_vec()
            ),
            Err(JournalError::InvalidTransition {
                from: Status::ManualReconciliationRequired,
                to: Status::AwaitingReview,
                ..
            })
        ));
        assert!(matches!(
            journal.reconcile_to_failed(op_no_session, &proof_no_session, 0, "remote failed"),
            Err(JournalError::InvalidTransition {
                from: Status::ManualReconciliationRequired,
                to: Status::Failed,
                ..
            })
        ));
        // Resuming an entry without session_name must fail closed with MissingSessionName.
        assert!(matches!(
            journal.resume_for_reconciliation(
                op_no_session,
                params,
                &lease_rec,
                test_policy(),
                test_clearance(),
                test_evidence_digest(),
                0,
            ),
            Err(JournalError::MissingSessionName { .. })
        ));

        // Reopen journal from disk to confirm request_payload and session_name persisted.
        drop(journal);
        let journal = FileJournal::open(&path).unwrap();
        let reconcilable = journal.list_reconcilable(usize::MAX).unwrap();
        assert_eq!(reconcilable.len(), 4);
        assert!(reconcilable
            .iter()
            .all(|e| e.request_payload.as_deref() == Some(br#"{"repo":"o/r"}"#.as_slice())));

        let epoch_review = journal
            .resume_for_reconciliation(
                op_review,
                params,
                &lease_rec,
                test_policy(),
                test_clearance(),
                test_evidence_digest(),
                0,
            )
            .unwrap();
        assert!(matches!(
            journal.reconcile_to_awaiting_review(op_review, &proof_review, 0, b"stale".to_vec()),
            Err(JournalError::FencingEpochMismatch {
                expected: 1,
                found: 0,
                ..
            })
        ));
        journal
            .reconcile_to_awaiting_review(
                op_review,
                &proof_review,
                epoch_review,
                b"review-resp".to_vec(),
            )
            .unwrap();
        assert_eq!(
            journal.get_status(&op_review).unwrap(),
            Some(Status::AwaitingReview)
        );

        let epoch_complete = journal
            .resume_for_reconciliation(
                op_complete,
                params,
                &lease_rec,
                test_policy(),
                test_clearance(),
                test_evidence_digest(),
                0,
            )
            .unwrap();
        journal
            .reconcile_to_completed(
                op_complete,
                &proof_complete,
                epoch_complete,
                b"complete-resp".to_vec(),
            )
            .unwrap();
        assert_eq!(
            journal.get_status(&op_complete).unwrap(),
            Some(Status::Completed)
        );

        let epoch_fail = journal
            .resume_for_reconciliation(
                op_fail,
                params,
                &lease_rec,
                test_policy(),
                test_clearance(),
                test_evidence_digest(),
                0,
            )
            .unwrap();
        journal
            .reconcile_to_failed(op_fail, &proof_fail, epoch_fail, "remote session failed")
            .unwrap();
        assert_eq!(journal.get_status(&op_fail).unwrap(), Some(Status::Failed));
        assert_eq!(
            journal
                .get_entry(&op_fail)
                .unwrap()
                .unwrap()
                .failure_reason
                .as_deref(),
            Some("remote session failed")
        );

        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(lock_path_for(&path));
    }

    #[test]
    fn file_journal_deserializes_legacy_json_without_optional_fields() {
        let path = unique_temp_path("legacy-json-compat");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(lock_path_for(&path));

        let op = ContentHash::hash(b"legacy-op-compat");
        let params = ContentHash::hash(b"legacy-params-compat");
        let legacy_json = serde_json::json!({
            op.to_hex(): {
                "parameters_digest": params,
                "status": "Completed",
                "response": [123, 125]
            }
        });
        fs::write(&path, serde_json::to_vec_pretty(&legacy_json).unwrap()).unwrap();

        let journal = FileJournal::open(&path).unwrap();
        let entry = journal.get_entry(&op).unwrap().unwrap();
        assert_eq!(entry.status, Status::Completed);
        assert!(!entry.conflicted);
        assert!(entry.lease_id.is_none());
        assert!(entry.session_name.is_none());
        assert!(entry.session_url.is_none());
        assert!(entry.failure_reason.is_none());
        assert!(entry.request_payload.is_none());
        assert_eq!(journal.get_response(&op).unwrap(), Some(b"{}".to_vec()));

        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(lock_path_for(&path));
    }

    #[test]
    fn map_backends_reject_expired_or_missing_lease_expiry_and_clear_expiry_on_exit() {
        let params = ContentHash::hash(b"params-expiry");
        let policy = test_policy();
        let clearance = test_clearance();
        let evidence = ContentHash::hash(b"evidence-expiry");

        // 1. InMemoryJournal: expired (== now and < now) and missing lease_expires_at reject with LeaseExpired.
        let mem = InMemoryJournal::new();
        let op_exp = ContentHash::hash(b"mem-op-exp");
        let lease_exp = test_lease("mem-lease-exp");
        let proof_exp = test_promo_proof(op_exp, &lease_exp);
        mem.admit_operation(op_exp, params).unwrap();
        mem.acquire_lease(
            op_exp, params, &lease_exp, policy, clearance, evidence, 1_000,
        )
        .unwrap();
        assert!(matches!(
            mem.record_session_at(op_exp, &proof_exp, "sessions/exp", None, 1_000),
            Err(JournalError::LeaseExpired { operation_id }) if operation_id == op_exp
        ));
        assert!(matches!(
            mem.record_session_at(op_exp, &proof_exp, "sessions/exp", None, 1_500),
            Err(JournalError::LeaseExpired { operation_id }) if operation_id == op_exp
        ));
        // Still Leased and expiry intact after rejected attempts.
        assert_eq!(mem.get_status(&op_exp).unwrap(), Some(Status::Leased));

        // Active lease succeeds and clears lease_expires_at to None.
        mem.record_session_at(op_exp, &proof_exp, "sessions/ok", None, 999)
            .unwrap();
        let in_flight = mem.get_entry(&op_exp).unwrap().unwrap();
        assert_eq!(in_flight.status, Status::InFlight);
        assert_eq!(in_flight.lease_expires_at, None);

        // Missing lease_expires_at fails closed with LeaseExpired.
        let op_none = ContentHash::hash(b"mem-op-none-exp");
        let lease_none = test_lease("mem-lease-none-exp");
        let proof_none = test_promo_proof(op_none, &lease_none);
        mem.admit_operation(op_none, params).unwrap();
        mem.acquire_lease(
            op_none,
            params,
            &lease_none,
            policy,
            clearance,
            evidence,
            1_000,
        )
        .unwrap();
        {
            let mut g = mem.inner.lock().unwrap();
            g.get_mut(&op_none).unwrap().lease_expires_at = None;
        }
        assert!(matches!(
            mem.record_session_at(op_none, &proof_none, "sessions/none", None, 500),
            Err(JournalError::LeaseExpired { operation_id }) if operation_id == op_none
        ));

        // Transitioning out of Leased via mark_failed clears lease_expires_at.
        let op_fail = ContentHash::hash(b"mem-op-fail-leased");
        let lease_fail = test_lease("mem-lease-fail");
        mem.admit_operation(op_fail, params).unwrap();
        mem.acquire_lease(
            op_fail,
            params,
            &lease_fail,
            policy,
            clearance,
            evidence,
            5_000,
        )
        .unwrap();
        let commit_fail = test_commit_proof(op_fail, &lease_fail);
        mem.mark_failed(op_fail, &commit_fail, 0).unwrap();
        assert_eq!(
            mem.get_entry(&op_fail).unwrap().unwrap().lease_expires_at,
            None
        );

        // InMemoryJournal: resume_for_reconciliation rejects policy_digest: None fail-closed.
        let op_mem_legacy = ContentHash::hash(b"mem-op-legacy-no-policy");
        let lease_mem_legacy = test_lease("mem-lease-legacy");
        {
            let mut g = mem.inner.lock().unwrap();
            g.insert(
                op_mem_legacy,
                Entry {
                    parameters_digest: params,
                    status: Status::ManualReconciliationRequired,
                    conflicted: false,
                    response: None,
                    lease_id: Some(lease_mem_legacy.as_str().to_owned()),
                    lease_expires_at: None,
                    policy_digest: None,
                    safety_clearance_hash: None,
                    pre_dispatch_evidence_digest: Some(evidence),
                    session_name: Some("sessions/mem-legacy".into()),
                    session_url: None,
                    failure_reason: None,
                    request_payload: None,
                    fencing_epoch: 0,
                    reconcile_owner_id: None,
                    reconcile_lease_expires_at: None,
                    admitted_expires_at: None,
                    effect_reversibility: EffectReversibility::Irreversible,
                },
            );
        }
        assert!(matches!(
            mem.resume_for_reconciliation(
                op_mem_legacy,
                params,
                &lease_mem_legacy,
                policy,
                clearance,
                evidence,
                0,
            ),
            Err(JournalError::PolicyDigestMismatch {
                operation_id,
                expected,
                found,
            }) if operation_id == op_mem_legacy && expected == policy && found == ContentHash::ZERO
        ));
        assert_eq!(
            mem.get_entry(&op_mem_legacy)
                .unwrap()
                .unwrap()
                .policy_digest,
            None
        );

        // 2. FileJournal: same invariants + legacy policy_digest: None rejected fail-closed.
        let path = unique_temp_path("expiry-and-legacy-policy");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(lock_path_for(&path));
        let fj = FileJournal::open(&path).unwrap();
        let op_fj = ContentHash::hash(b"fj-op-exp");
        let lease_fj = test_lease("fj-lease-exp");
        let proof_fj = test_promo_proof(op_fj, &lease_fj);
        fj.admit_operation(op_fj, params).unwrap();
        fj.acquire_lease(op_fj, params, &lease_fj, policy, clearance, evidence, 2_000)
            .unwrap();
        assert!(matches!(
            fj.record_session_at(op_fj, &proof_fj, "sessions/fj-exp", None, 2_000),
            Err(JournalError::LeaseExpired { operation_id }) if operation_id == op_fj
        ));
        fj.record_session_at(op_fj, &proof_fj, "sessions/fj-ok", None, 1_999)
            .unwrap();
        assert_eq!(
            fj.get_entry(&op_fj).unwrap().unwrap().lease_expires_at,
            None
        );

        // Write a legacy JSON row with policy_digest: None and verify resume_for_reconciliation fails closed.
        let op_legacy = ContentHash::hash(b"fj-op-legacy-no-policy");
        let lease_legacy = test_lease("fj-lease-legacy");
        let mut raw_map: BTreeMap<String, Entry> = BTreeMap::new();
        raw_map.insert(
            op_legacy.to_hex(),
            Entry {
                parameters_digest: params,
                status: Status::ManualReconciliationRequired,
                conflicted: false,
                response: None,
                lease_id: Some(lease_legacy.as_str().to_owned()),
                lease_expires_at: None,
                policy_digest: None,
                safety_clearance_hash: None,
                pre_dispatch_evidence_digest: Some(evidence),
                session_name: Some("sessions/legacy-no-policy".into()),
                session_url: None,
                failure_reason: Some("legacy crash".into()),
                request_payload: None,
                admitted_expires_at: None,
                reconcile_owner_id: None,
                reconcile_lease_expires_at: None,
                fencing_epoch: 0,
                effect_reversibility: EffectReversibility::Irreversible,
            },
        );
        fs::write(&path, serde_json::to_vec_pretty(&raw_map).unwrap()).unwrap();

        assert!(matches!(
            fj.resume_for_reconciliation(
                op_legacy,
                params,
                &lease_legacy,
                policy,
                clearance,
                evidence,
                0,
            ),
            Err(JournalError::PolicyDigestMismatch {
                operation_id,
                expected,
                found,
            }) if operation_id == op_legacy && expected == policy && found == ContentHash::ZERO
        ));
        assert_eq!(
            fj.get_entry(&op_legacy).unwrap().unwrap().policy_digest,
            None
        );

        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(lock_path_for(&path));
    }
}
