pub mod sqlite;

pub use sqlite::{JournalEvent, LegacyImportReport, SqliteJournal, SqliteJournalReader};

use arkhe_jules_core::ContentHash;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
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

/// Sealed capability proof issued exclusively by `ContainmentGate::authorize_reconciliation`
/// or `ContainmentGate::verify_execution` authorizing a reconciliation commit transition
/// (`reconcile_to_awaiting_review`, `reconcile_to_completed`, `reconcile_to_failed`).
///
/// Private fields prevent external callers from forging a proof without passing through
/// `ContainmentGate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconciliationCommitProof {
    operation_id: ContentHash,
    lease_token: LeaseToken,
    policy_digest: ContentHash,
    safety_clearance_hash: ContentHash,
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

/// Internal minting hook reserved exclusively for `arkhe-jules-kernel::containment::ContainmentGate`.
/// Do not call directly from outside `ContainmentGate`.
#[doc(hidden)]
pub mod __containment_internal {
    use super::{ContentHash, LeaseToken, ReconciliationCommitProof, SessionPromotionProof};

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
    conflicted: bool,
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
}

fn admit_in_map(
    map: &mut HashMap<ContentHash, Entry>,
    operation_id: ContentHash,
    parameters_digest: ContentHash,
) -> (AdmissionResult, bool) {
    match map.get_mut(&operation_id) {
        None => {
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

fn is_valid_transition(from: Status, to: Status) -> bool {
    matches!(
        (from, to),
        (
            Status::Leased,
            Status::InFlight | Status::Failed | Status::ManualReconciliationRequired,
        ) | (
            Status::InFlight,
            Status::AwaitingReview
                | Status::Completed
                | Status::Failed
                | Status::ManualReconciliationRequired,
        )
    )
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
) -> Result<(), JournalError> {
    let entry = map
        .get_mut(&operation_id)
        .ok_or(JournalError::OperationNotFound { operation_id })?;
    if entry.conflicted || entry.parameters_digest != parameters_digest {
        return Err(JournalError::Conflict { operation_id });
    }
    if entry.session_name.is_none() {
        return Err(JournalError::MissingSessionName { operation_id });
    }
    if entry.lease_id.as_deref() != Some(lease.as_str()) {
        return Err(JournalError::LeaseMismatch { operation_id });
    }
    match entry.policy_digest {
        Some(persisted_policy) if persisted_policy == policy_digest => {}
        Some(persisted_policy) => {
            return Err(JournalError::PolicyDigestMismatch {
                operation_id,
                expected: persisted_policy,
                found: policy_digest,
            });
        }
        None => {
            return Err(JournalError::PolicyDigestMismatch {
                operation_id,
                expected: policy_digest,
                found: ContentHash::ZERO,
            });
        }
    }
    match entry.pre_dispatch_evidence_digest {
        Some(persisted) if persisted == pre_dispatch_evidence_digest => {}
        Some(persisted) => {
            return Err(JournalError::PreDispatchEvidenceDigestMismatch {
                operation_id,
                expected: persisted,
                found: pre_dispatch_evidence_digest,
            });
        }
        None => {
            return Err(JournalError::PreDispatchEvidenceDigestMismatch {
                operation_id,
                expected: ContentHash::ZERO,
                found: pre_dispatch_evidence_digest,
            });
        }
    }
    match entry.status {
        Status::InFlight => {
            entry.lease_expires_at = None;
            entry.policy_digest = Some(policy_digest);
            entry.safety_clearance_hash = Some(safety_clearance_hash);
            Ok(())
        }
        Status::ManualReconciliationRequired => {
            entry.status = Status::InFlight;
            entry.lease_expires_at = None;
            entry.policy_digest = Some(policy_digest);
            entry.safety_clearance_hash = Some(safety_clearance_hash);
            Ok(())
        }
        other => Err(JournalError::InvalidTransition {
            operation_id,
            from: other,
            to: Status::InFlight,
        }),
    }
}

fn transition_in_map(
    map: &mut HashMap<ContentHash, Entry>,
    operation_id: ContentHash,
    lease: &LeaseToken,
    target: Status,
    response: Option<Vec<u8>>,
    metadata: Option<ReconciliationMetadata>,
) -> Result<(), JournalError> {
    let entry = map
        .get_mut(&operation_id)
        .ok_or(JournalError::OperationNotFound { operation_id })?;
    if entry.conflicted {
        return Err(JournalError::InvalidTransition {
            operation_id,
            from: entry.status,
            to: target,
        });
    }
    if entry.status == Status::Admitted {
        return Err(JournalError::LeaseMismatch { operation_id });
    }
    if !is_valid_transition(entry.status, target) {
        return Err(JournalError::InvalidTransition {
            operation_id,
            from: entry.status,
            to: target,
        });
    }
    if entry.lease_id.as_deref() != Some(lease.as_str()) {
        return Err(JournalError::LeaseMismatch { operation_id });
    }
    entry.status = target;
    entry.lease_expires_at = None;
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
    if entry.conflicted {
        return Err(JournalError::InvalidTransition {
            operation_id,
            from: entry.status,
            to: Status::InFlight,
        });
    }
    if entry.status == Status::Admitted {
        return Err(JournalError::LeaseMismatch { operation_id });
    }
    if entry.status != Status::Leased {
        return Err(JournalError::InvalidTransition {
            operation_id,
            from: entry.status,
            to: Status::InFlight,
        });
    }
    if entry.lease_id.as_deref() != Some(proof.lease_token().as_str()) {
        return Err(JournalError::LeaseMismatch { operation_id });
    }
    match entry.policy_digest {
        Some(persisted_policy) if persisted_policy == proof.policy_digest() => {}
        Some(persisted_policy) => {
            return Err(JournalError::PolicyDigestMismatch {
                operation_id,
                expected: persisted_policy,
                found: proof.policy_digest(),
            });
        }
        None => {
            return Err(JournalError::PolicyDigestMismatch {
                operation_id,
                expected: proof.policy_digest(),
                found: ContentHash::ZERO,
            });
        }
    }
    match entry.safety_clearance_hash {
        Some(persisted_clearance) if persisted_clearance == proof.safety_clearance_hash() => {}
        Some(persisted_clearance) => {
            return Err(JournalError::SafetyClearanceMismatch {
                operation_id,
                expected: persisted_clearance,
                found: proof.safety_clearance_hash(),
            });
        }
        None => {
            return Err(JournalError::SafetyClearanceMismatch {
                operation_id,
                expected: proof.safety_clearance_hash(),
                found: ContentHash::ZERO,
            });
        }
    }
    match entry.lease_expires_at {
        Some(exp) if exp > now_unix_secs => {}
        _ => return Err(JournalError::LeaseExpired { operation_id }),
    }
    entry.status = Status::InFlight;
    entry.lease_expires_at = None;
    entry.session_name = Some(session_name);
    if let Some(url) = session_url {
        entry.session_url = Some(url);
    }
    Ok(())
}

fn expire_stale_leases_in_map(
    map: &mut HashMap<ContentHash, Entry>,
    now_unix_secs: i64,
) -> Vec<ContentHash> {
    let mut expired = Vec::new();
    for (&op_id, entry) in map.iter_mut() {
        if !entry.conflicted
            && entry.status == Status::Leased
            && entry
                .lease_expires_at
                .is_some_and(|exp| exp <= now_unix_secs)
        {
            entry.status = Status::Failed;
            entry.lease_expires_at = None;
            entry.failure_reason = Some("pre-session lease expired before session creation".into());
            expired.push(op_id);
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
    })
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
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        let (result, _) = admit_in_map(&mut g, operation_id, parameters_digest);
        Ok(result)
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

    pub(crate) fn record_session_at(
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
        lease: &LeaseToken,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        transition_in_map(
            &mut g,
            operation_id,
            lease,
            Status::AwaitingReview,
            Some(response),
            None,
        )
    }

    pub fn mark_completed(
        &self,
        operation_id: ContentHash,
        lease: &LeaseToken,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        transition_in_map(
            &mut g,
            operation_id,
            lease,
            Status::Completed,
            Some(response),
            None,
        )
    }

    pub fn mark_failed(
        &self,
        operation_id: ContentHash,
        lease: &LeaseToken,
    ) -> Result<(), JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        transition_in_map(&mut g, operation_id, lease, Status::Failed, None, None)
    }

    pub fn mark_failed_with_reason(
        &self,
        operation_id: ContentHash,
        lease: &LeaseToken,
        reason: impl Into<String>,
    ) -> Result<(), JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        transition_in_map(
            &mut g,
            operation_id,
            lease,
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
        lease: &LeaseToken,
    ) -> Result<(), JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        transition_in_map(
            &mut g,
            operation_id,
            lease,
            Status::ManualReconciliationRequired,
            None,
            None,
        )
    }

    pub fn mark_manual_reconciliation_with_metadata(
        &self,
        operation_id: ContentHash,
        lease: &LeaseToken,
        metadata: ReconciliationMetadata,
    ) -> Result<(), JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        transition_in_map(
            &mut g,
            operation_id,
            lease,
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

    pub fn resume_for_reconciliation(
        &self,
        operation_id: ContentHash,
        parameters_digest: ContentHash,
        lease: &LeaseToken,
        policy_digest: ContentHash,
        safety_clearance_hash: ContentHash,
        pre_dispatch_evidence_digest: ContentHash,
    ) -> Result<(), JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        resume_for_reconciliation_in_map(
            &mut g,
            operation_id,
            parameters_digest,
            lease,
            policy_digest,
            safety_clearance_hash,
            pre_dispatch_evidence_digest,
        )
    }

    pub fn expire_stale_leases(
        &self,
        now_unix_secs: i64,
    ) -> Result<Vec<ContentHash>, JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        Ok(expire_stale_leases_in_map(&mut g, now_unix_secs))
    }

    pub fn expire_stale_leases_now(&self) -> Result<Vec<ContentHash>, JournalError> {
        self.expire_stale_leases(Utc::now().timestamp())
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
        self.with_locked_write(|map| Ok(admit_in_map(map, operation_id, parameters_digest)))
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

    fn transition_and_persist(
        &self,
        operation_id: ContentHash,
        lease: &LeaseToken,
        target: Status,
        response: Option<Vec<u8>>,
        metadata: Option<ReconciliationMetadata>,
    ) -> Result<(), JournalError> {
        self.with_locked_write(|map| {
            transition_in_map(map, operation_id, lease, target, response, metadata)?;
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

    pub(crate) fn record_session_at(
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
        lease: &LeaseToken,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        self.transition_and_persist(
            operation_id,
            lease,
            Status::AwaitingReview,
            Some(response),
            None,
        )
    }

    pub fn mark_completed(
        &self,
        operation_id: ContentHash,
        lease: &LeaseToken,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        self.transition_and_persist(operation_id, lease, Status::Completed, Some(response), None)
    }

    pub fn mark_failed(
        &self,
        operation_id: ContentHash,
        lease: &LeaseToken,
    ) -> Result<(), JournalError> {
        self.transition_and_persist(operation_id, lease, Status::Failed, None, None)
    }

    pub fn mark_failed_with_reason(
        &self,
        operation_id: ContentHash,
        lease: &LeaseToken,
        reason: impl Into<String>,
    ) -> Result<(), JournalError> {
        self.transition_and_persist(
            operation_id,
            lease,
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
        lease: &LeaseToken,
    ) -> Result<(), JournalError> {
        self.transition_and_persist(
            operation_id,
            lease,
            Status::ManualReconciliationRequired,
            None,
            None,
        )
    }

    pub fn mark_manual_reconciliation_with_metadata(
        &self,
        operation_id: ContentHash,
        lease: &LeaseToken,
        metadata: ReconciliationMetadata,
    ) -> Result<(), JournalError> {
        self.transition_and_persist(
            operation_id,
            lease,
            Status::ManualReconciliationRequired,
            None,
            Some(metadata),
        )
    }

    pub fn mark_manual_reconciliation_with_reason(
        &self,
        operation_id: ContentHash,
        lease: &LeaseToken,
        reason: impl Into<String>,
    ) -> Result<(), JournalError> {
        self.mark_manual_reconciliation_with_metadata(
            operation_id,
            lease,
            ReconciliationMetadata {
                session_name: None,
                session_url: None,
                failure_reason: Some(reason.into()),
            },
        )
    }

    pub fn list_reconcilable(&self) -> Result<Vec<JournalEntry>, JournalError> {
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
                })
                .collect();
            entries.sort_by_key(|e| e.operation_id.to_hex());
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

    pub fn resume_for_reconciliation(
        &self,
        operation_id: ContentHash,
        parameters_digest: ContentHash,
        lease: &LeaseToken,
        policy_digest: ContentHash,
        safety_clearance_hash: ContentHash,
        pre_dispatch_evidence_digest: ContentHash,
    ) -> Result<(), JournalError> {
        self.with_locked_write(|map| {
            resume_for_reconciliation_in_map(
                map,
                operation_id,
                parameters_digest,
                lease,
                policy_digest,
                safety_clearance_hash,
                pre_dispatch_evidence_digest,
            )?;
            Ok(((), true))
        })
    }

    pub fn expire_stale_leases(
        &self,
        now_unix_secs: i64,
    ) -> Result<Vec<ContentHash>, JournalError> {
        self.with_locked_write(|map| {
            let expired = expire_stale_leases_in_map(map, now_unix_secs);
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
        journal
            .mark_completed(op_done, &lease_done, b"{\"ok\":true}".to_vec())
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
        journal.mark_failed(op_failed, &lease_failed).unwrap();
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
        journal
            .mark_manual_reconciliation(op_manual, &lease_manual)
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

        assert!(matches!(
            journal.mark_completed(missing, &any_lease, b"resp".to_vec()),
            Err(JournalError::OperationNotFound { operation_id }) if operation_id == missing
        ));
        assert!(matches!(
            journal.mark_failed(missing, &any_lease),
            Err(JournalError::OperationNotFound { operation_id }) if operation_id == missing
        ));
        assert!(matches!(
            journal.mark_manual_reconciliation(missing, &any_lease),
            Err(JournalError::OperationNotFound { operation_id }) if operation_id == missing
        ));

        // Unleased Admitted entry rejects terminal transitions with LeaseMismatch
        let op_unleased = ContentHash::hash(b"unleased");
        journal.admit_operation(op_unleased, params).unwrap();
        assert!(matches!(
            journal.mark_completed(op_unleased, &any_lease, b"ok".to_vec()),
            Err(JournalError::LeaseMismatch { operation_id }) if operation_id == op_unleased
        ));
        assert!(matches!(
            journal.mark_failed(op_unleased, &any_lease),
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
        journal
            .mark_completed(op_done, &lease_done, b"ok".to_vec())
            .unwrap();
        assert!(matches!(
            journal.mark_failed(op_done, &lease_done),
            Err(JournalError::InvalidTransition {
                from: Status::Completed,
                to: Status::Failed,
                ..
            })
        ));
        assert!(matches!(
            journal.mark_manual_reconciliation(op_done, &lease_done),
            Err(JournalError::InvalidTransition {
                from: Status::Completed,
                to: Status::ManualReconciliationRequired,
                ..
            })
        ));
        assert!(matches!(
            journal.mark_completed(op_done, &lease_done, b"again".to_vec()),
            Err(JournalError::InvalidTransition {
                from: Status::Completed,
                to: Status::Completed,
                ..
            })
        ));

        // Failed cannot transition again
        let op_fail = ContentHash::hash(b"fail");
        let lease_fail = test_lease("lease-fail");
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
        journal.mark_failed(op_fail, &lease_fail).unwrap();
        assert!(matches!(
            journal.mark_completed(op_fail, &lease_fail, b"ok".to_vec()),
            Err(JournalError::InvalidTransition {
                from: Status::Failed,
                to: Status::Completed,
                ..
            })
        ));

        // ManualReconciliationRequired cannot transition via mark_completed
        let op_manual = ContentHash::hash(b"manual");
        let lease_manual = test_lease("lease-manual");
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
            .mark_manual_reconciliation(op_manual, &lease_manual)
            .unwrap();
        assert!(matches!(
            journal.mark_completed(op_manual, &lease_manual, b"ok".to_vec()),
            Err(JournalError::InvalidTransition {
                from: Status::ManualReconciliationRequired,
                to: Status::Completed,
                ..
            })
        ));

        // Conflicted entry cannot transition
        let op_conf = ContentHash::hash(b"conf");
        journal.admit_operation(op_conf, params).unwrap();
        journal
            .admit_operation(op_conf, ContentHash::hash(b"other"))
            .unwrap();
        assert!(matches!(
            journal.mark_completed(op_conf, &any_lease, b"ok".to_vec()),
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
        assert!(matches!(
            journal.mark_completed(op, &lease, b"resp".to_vec()),
            Err(JournalError::LockPoisoned)
        ));
        assert!(matches!(
            journal.mark_failed(op, &lease),
            Err(JournalError::LockPoisoned)
        ));
        assert!(matches!(
            journal.mark_manual_reconciliation(op, &lease),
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
            journal
                .mark_completed(op_completed, &l1, b"cached-payload".to_vec())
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
            journal.mark_failed(op_failed, &l2).unwrap();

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
            journal.mark_manual_reconciliation(op_manual, &l3).unwrap();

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
        j1.mark_awaiting_review(op_review, &lease_review, b"{\"diff\":\"...\"}".to_vec())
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
            j1.mark_completed(op_review, &lease_review, b"done".to_vec()),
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
        j1.mark_manual_reconciliation_with_metadata(
            op_reconcile,
            &lease_reconcile,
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
    fn in_memory_and_file_journal_record_session_reject_expired_lease_and_clear_expiry() {
        let params = ContentHash::hash(b"params-exp");
        let op_exp = ContentHash::hash(b"op-exp");
        let op_none = ContentHash::hash(b"op-none-exp");
        let op_ok = ContentHash::hash(b"op-ok");
        let lease_exp = test_lease("lease-exp");
        let lease_none = test_lease("lease-none-exp");
        let lease_ok = test_lease("lease-ok");
        let past_exp = Utc::now().timestamp() - 10;

        // InMemoryJournal: expired (< now, == now, > now), missing expiry, and valid lease.
        let mem = InMemoryJournal::new();
        mem.admit_operation(op_exp, params).unwrap();
        mem.acquire_lease(
            op_exp,
            params,
            &lease_exp,
            test_policy(),
            test_clearance(),
            test_evidence_digest(),
            past_exp,
        )
        .unwrap();
        let proof_exp = test_promo_proof(op_exp, &lease_exp);
        assert!(matches!(
            mem.record_session(op_exp, &proof_exp, "sessions/exp", None),
            Err(JournalError::LeaseExpired { operation_id }) if operation_id == op_exp
        ));
        assert!(matches!(
            mem.record_session_at(op_exp, &proof_exp, "sessions/exp-eq", None, past_exp),
            Err(JournalError::LeaseExpired { operation_id }) if operation_id == op_exp
        ));
        assert_eq!(mem.get_status(&op_exp).unwrap(), Some(Status::Leased));

        // Missing lease_expires_at on a Leased entry must fail closed with LeaseExpired.
        mem.admit_operation(op_none, params).unwrap();
        mem.acquire_lease(
            op_none,
            params,
            &lease_none,
            test_policy(),
            test_clearance(),
            test_evidence_digest(),
            future_expiry(),
        )
        .unwrap();
        mem.inner
            .lock()
            .unwrap()
            .get_mut(&op_none)
            .unwrap()
            .lease_expires_at = None;
        let proof_none = test_promo_proof(op_none, &lease_none);
        assert!(matches!(
            mem.record_session_at(op_none, &proof_none, "sessions/none-exp", None, 1_000),
            Err(JournalError::LeaseExpired { operation_id }) if operation_id == op_none
        ));

        mem.admit_operation(op_ok, params).unwrap();
        mem.acquire_lease(
            op_ok,
            params,
            &lease_ok,
            test_policy(),
            test_clearance(),
            test_evidence_digest(),
            future_expiry(),
        )
        .unwrap();
        let proof_ok = test_promo_proof(op_ok, &lease_ok);
        mem.record_session(op_ok, &proof_ok, "sessions/ok", None)
            .unwrap();
        let ok_entry = mem.get_entry(&op_ok).unwrap().unwrap();
        assert_eq!(ok_entry.status, Status::InFlight);
        assert!(ok_entry.lease_expires_at.is_none());

        // FileJournal
        let path = unique_temp_path("record-session-expiry");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(lock_path_for(&path));
        let fj = FileJournal::open(&path).unwrap();
        fj.admit_operation(op_exp, params).unwrap();
        fj.acquire_lease(
            op_exp,
            params,
            &lease_exp,
            test_policy(),
            test_clearance(),
            test_evidence_digest(),
            past_exp,
        )
        .unwrap();
        assert!(matches!(
            fj.record_session(op_exp, &proof_exp, "sessions/exp", None),
            Err(JournalError::LeaseExpired { operation_id }) if operation_id == op_exp
        ));
        assert!(matches!(
            fj.record_session_at(op_exp, &proof_exp, "sessions/exp-eq", None, past_exp),
            Err(JournalError::LeaseExpired { operation_id }) if operation_id == op_exp
        ));
        fj.admit_operation(op_ok, params).unwrap();
        fj.acquire_lease(
            op_ok,
            params,
            &lease_ok,
            test_policy(),
            test_clearance(),
            test_evidence_digest(),
            future_expiry(),
        )
        .unwrap();
        fj.record_session(op_ok, &proof_ok, "sessions/ok", None)
            .unwrap();
        let fj_entry = fj.get_entry(&op_ok).unwrap().unwrap();
        assert_eq!(fj_entry.status, Status::InFlight);
        assert!(fj_entry.lease_expires_at.is_none());

        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(lock_path_for(&path));
    }

    #[test]
    fn in_memory_and_file_journal_resume_fails_closed_when_policy_digest_is_none() {
        let op = ContentHash::hash(b"op-missing-policy");
        let params = ContentHash::hash(b"params-missing-policy");
        let lease = test_lease("lease-missing-policy");

        // InMemoryJournal with legacy entry where policy_digest is None
        let mem = InMemoryJournal::new();
        {
            let mut g = mem.inner.lock().unwrap();
            g.insert(
                op,
                Entry {
                    parameters_digest: params,
                    status: Status::ManualReconciliationRequired,
                    conflicted: false,
                    response: None,
                    lease_id: Some(lease.as_str().to_owned()),
                    lease_expires_at: None,
                    policy_digest: None,
                    safety_clearance_hash: None,
                    pre_dispatch_evidence_digest: Some(test_evidence_digest()),
                    session_name: Some("sessions/legacy".into()),
                    session_url: None,
                    failure_reason: None,
                    request_payload: None,
                },
            );
        }
        assert!(matches!(
            mem.resume_for_reconciliation(
                op,
                params,
                &lease,
                test_policy(),
                test_clearance(),
                test_evidence_digest(),
            ),
            Err(JournalError::PolicyDigestMismatch { operation_id, expected, found })
                if operation_id == op && expected == test_policy() && found == ContentHash::ZERO
        ));
        let mem_entry = mem.get_entry(&op).unwrap().unwrap();
        assert_eq!(mem_entry.status, Status::ManualReconciliationRequired);
        assert!(mem_entry.policy_digest.is_none());

        // FileJournal with legacy JSON entry where policy_digest is null
        let path = unique_temp_path("resume-missing-policy");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(lock_path_for(&path));
        {
            let fj = FileJournal::open(&path).unwrap();
            let mut map = HashMap::new();
            map.insert(
                op,
                Entry {
                    parameters_digest: params,
                    status: Status::ManualReconciliationRequired,
                    conflicted: false,
                    response: None,
                    lease_id: Some(lease.as_str().to_owned()),
                    lease_expires_at: None,
                    policy_digest: None,
                    safety_clearance_hash: None,
                    pre_dispatch_evidence_digest: Some(test_evidence_digest()),
                    session_name: Some("sessions/legacy".into()),
                    session_url: None,
                    failure_reason: None,
                    request_payload: None,
                },
            );
            fj.persist(&map).unwrap();
        }
        let fj = FileJournal::open(&path).unwrap();
        assert!(matches!(
            fj.resume_for_reconciliation(
                op,
                params,
                &lease,
                test_policy(),
                test_clearance(),
                test_evidence_digest(),
            ),
            Err(JournalError::PolicyDigestMismatch { operation_id, expected, found })
                if operation_id == op && expected == test_policy() && found == ContentHash::ZERO
        ));
        let fj_entry = fj.get_entry(&op).unwrap().unwrap();
        assert_eq!(fj_entry.status, Status::ManualReconciliationRequired);
        assert!(fj_entry.policy_digest.is_none());

        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(lock_path_for(&path));
    }
}
