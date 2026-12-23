//! Protocolo de comandos e máquina de estados de falhas/HOLD do ator de journal SQLite.
//!
//! Este módulo concentra os tipos de configuração, estado de recuperação (`JournalRecoveryState`),
//! classificação determinística de falhas (`classify_fault`, `enter_hold`, `observe_fault_result`)
//! e envelopes de comando (`WriteCommand`, `ReadCommand`) consumidos por `journal_actor` e
//! `journal_actor_workers`.

use crate::journal_actor::{
    DEFAULT_BUSY_TIMEOUT_MS, DEFAULT_READER_THREADS, DEFAULT_READ_QUEUE_CAPACITY,
    DEFAULT_WRITE_QUEUE_CAPACITY,
};
use arkhe_jules_core::ContentHash;
use arkhe_jules_journal::{
    AdmissionResult, JournalEntry, JournalError, LeaseToken, LegacyImportReport,
    PreSessionReclaimMode, ReconcileCandidate, ReconciliationCommitProof, ReviewPromotionProof,
    SessionPromotionProof, SqliteJournal, SqliteJournalReader, Status,
};
use std::any::Any;
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::sync::oneshot;

/// Configuration for `AsyncSqliteJournal` bounded queues and OS thread topology.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JournalActorConfig {
    pub write_queue_capacity: usize,
    pub read_queue_capacity: usize,
    pub reader_threads: usize,
    pub busy_timeout_ms: u64,
}

impl Default for JournalActorConfig {
    fn default() -> Self {
        Self {
            write_queue_capacity: DEFAULT_WRITE_QUEUE_CAPACITY,
            read_queue_capacity: DEFAULT_READ_QUEUE_CAPACITY,
            reader_threads: DEFAULT_READER_THREADS,
            busy_timeout_ms: DEFAULT_BUSY_TIMEOUT_MS,
        }
    }
}

/// Estado operacional explícito da máquina de recuperação do ator de journal SQLite.
///
/// Qualquer erro inédito de I/O, lock corrompido ou falha parcial do writer conduz
/// o ator a `HoldOnFault` em modo fail-closed (bloqueando novas escritas) até que
/// `reconcile_from_hold()` conclua reabertura e verificação do journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JournalRecoveryState {
    /// Ator operando normalmente dentro do envelope esperado.
    Healthy,
    /// Ator em `HOLD` fail-closed após falha inédita de I/O, lock corrompido ou falha parcial do writer.
    HoldOnFault {
        fault_digest: ContentHash,
        reason: String,
    },
    /// Ator executando rotina explícita de reconciliação e reabertura verificada.
    Reconciling,
}

pub(crate) fn compute_fault_digest(kind: &str, reason: &str) -> ContentHash {
    let mut payload = Vec::with_capacity(40 + kind.len() + reason.len());
    payload.extend_from_slice(b"arkhe-jules:journal-actor-fault:v1:");
    payload.extend_from_slice(kind.as_bytes());
    payload.push(b':');
    payload.extend_from_slice(reason.as_bytes());
    ContentHash::hash(&payload)
}

fn classify_fault(err: &JournalError) -> Option<(&'static str, String)> {
    match err {
        JournalError::Io(io_err) => Some(("io", io_err.to_string())),
        JournalError::LockPoisoned => Some(("lock_poisoned", err.to_string())),
        JournalError::LockTimeout { .. } => Some(("lock_timeout", err.to_string())),
        JournalError::Sqlite(msg) => Some(("sqlite", msg.clone())),
        JournalError::Serialization(msg) => Some(("serialization", msg.clone())),
        JournalError::ExportIntegrityViolation { reason } => {
            Some(("export_integrity_violation", reason.clone()))
        }
        JournalError::OperationNotFound { .. }
        | JournalError::Conflict { .. }
        | JournalError::LeaseMismatch { .. }
        | JournalError::LeaseExpired { .. }
        | JournalError::FencingEpochMismatch { .. }
        | JournalError::RequestPayloadImmutable { .. }
        | JournalError::PolicyDigestMismatch { .. }
        | JournalError::SafetyClearanceMismatch { .. }
        | JournalError::PreDispatchEvidenceDigestMismatch { .. }
        | JournalError::MissingSessionName { .. }
        | JournalError::InvalidTransition { .. }
        | JournalError::IrreversibleRollbackForbidden { .. } => None,
    }
}

pub(crate) fn hold_block_error(state: &JournalRecoveryState) -> JournalError {
    match state {
        JournalRecoveryState::HoldOnFault {
            fault_digest,
            reason,
        } => JournalError::Sqlite(format!(
            "FAIL_CLOSED: journal actor in HOLD (fault_digest={fault_digest}): {reason}"
        )),
        JournalRecoveryState::Reconciling => {
            JournalError::Sqlite("FAIL_CLOSED: journal actor is reconciling from HOLD".into())
        }
        JournalRecoveryState::Healthy => {
            JournalError::Sqlite("FAIL_CLOSED: unexpected journal actor state".into())
        }
    }
}

pub(crate) fn check_healthy(state_lock: &Mutex<JournalRecoveryState>) -> Result<(), JournalError> {
    let guard = state_lock.lock().map_err(|_| JournalError::LockPoisoned)?;
    if *guard == JournalRecoveryState::Healthy {
        Ok(())
    } else {
        Err(hold_block_error(&guard))
    }
}

pub(crate) fn enter_hold(
    state_lock: &Mutex<JournalRecoveryState>,
    kind: &str,
    reason: String,
) -> JournalRecoveryState {
    let fault_digest = compute_fault_digest(kind, &reason);
    let hold = JournalRecoveryState::HoldOnFault {
        fault_digest,
        reason,
    };
    if let Ok(mut guard) = state_lock.lock() {
        *guard = hold.clone();
    }
    tracing::error!(
        fault_kind = kind,
        %fault_digest,
        "FAIL_CLOSED: ator de journal entrou em HoldOnFault"
    );
    hold
}

pub(crate) fn observe_fault_result<T>(
    state_lock: &Mutex<JournalRecoveryState>,
    res: Result<T, JournalError>,
) -> Result<T, JournalError> {
    if let Err(ref err) = res {
        if let Some((kind, reason)) = classify_fault(err) {
            enter_hold(state_lock, kind, reason);
        }
    }
    res
}

pub(crate) fn panic_payload_message(payload: Box<dyn Any + Send>) -> String {
    if let Some(msg) = payload.downcast_ref::<&str>() {
        (*msg).to_string()
    } else if let Some(msg) = payload.downcast_ref::<String>() {
        msg.clone()
    } else {
        "non-string panic payload".to_string()
    }
}

pub(crate) type WriterClosure = Box<dyn FnOnce(&Arc<SqliteJournal>) + Send + 'static>;

pub(crate) enum WriteCommand {
    AdmitOperation {
        operation_id: ContentHash,
        parameters_digest: ContentHash,
        reply: oneshot::Sender<Result<AdmissionResult, JournalError>>,
    },
    AdmitOperationWithPayload {
        operation_id: ContentHash,
        parameters_digest: ContentHash,
        request_payload: Vec<u8>,
        admitted_expires_at: i64,
        owner_id: Option<String>,
        owner_lease_expires_at: Option<i64>,
        reply: oneshot::Sender<Result<AdmissionResult, JournalError>>,
    },
    SetRequestPayload {
        operation_id: ContentHash,
        payload: Vec<u8>,
        reply: oneshot::Sender<Result<(), JournalError>>,
    },
    FailAdmitted {
        operation_id: ContentHash,
        reason: String,
        reply: oneshot::Sender<Result<(), JournalError>>,
    },
    AcquireLease {
        operation_id: ContentHash,
        parameters_digest: ContentHash,
        lease: LeaseToken,
        policy_digest: ContentHash,
        safety_clearance_hash: ContentHash,
        pre_dispatch_evidence_digest: ContentHash,
        lease_expires_at: i64,
        reply: oneshot::Sender<Result<(), JournalError>>,
    },
    RecordSession {
        operation_id: ContentHash,
        proof: SessionPromotionProof,
        session_name: String,
        session_url: Option<String>,
        reply: oneshot::Sender<Result<(), JournalError>>,
    },
    MarkAwaitingReview {
        operation_id: ContentHash,
        proof: ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        response: Vec<u8>,
        reply: oneshot::Sender<Result<(), JournalError>>,
    },
    MarkCompleted {
        operation_id: ContentHash,
        proof: ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        response: Vec<u8>,
        reply: oneshot::Sender<Result<(), JournalError>>,
    },
    MarkFailed {
        operation_id: ContentHash,
        proof: ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        reply: oneshot::Sender<Result<(), JournalError>>,
    },
    MarkFailedWithReason {
        operation_id: ContentHash,
        proof: ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        reason: String,
        reply: oneshot::Sender<Result<(), JournalError>>,
    },
    MarkManualReconciliation {
        operation_id: ContentHash,
        proof: ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        reply: oneshot::Sender<Result<(), JournalError>>,
    },
    MarkManualReconciliationWithReason {
        operation_id: ContentHash,
        proof: ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        reason: String,
        reply: oneshot::Sender<Result<(), JournalError>>,
    },
    ClaimReconciliationOwner {
        operation_id: ContentHash,
        owner_id: String,
        now_unix_secs: i64,
        lease_expires_at: i64,
        reply: oneshot::Sender<Result<Option<u64>, JournalError>>,
    },
    RenewOperationLeases {
        operation_id: ContentHash,
        owner_id: String,
        expected_fencing_epoch: u64,
        now_unix_secs: i64,
        new_owner_lease_expires_at: i64,
        new_dispatch_lease_expires_at: i64,
        reply: oneshot::Sender<Result<bool, JournalError>>,
    },
    ReleaseOperationOwner {
        operation_id: ContentHash,
        owner_id: String,
        expected_fencing_epoch: u64,
        reply: oneshot::Sender<Result<bool, JournalError>>,
    },
    QuarantineInflightOnStartup {
        operation_id: ContentHash,
        reason: String,
        reply: oneshot::Sender<Result<bool, JournalError>>,
    },
    ExpireStaleLeasesExcluding {
        now_unix_secs: i64,
        exclude: HashSet<ContentHash>,
        reply: oneshot::Sender<Result<Vec<ContentHash>, JournalError>>,
    },
    ExpireStaleLeasesNow {
        reply: oneshot::Sender<Result<Vec<ContentHash>, JournalError>>,
    },
    ExpireStaleAdmittedExcluding {
        now_unix_secs: i64,
        max_age_secs: i64,
        exclude: HashSet<ContentHash>,
        reply: oneshot::Sender<Result<Vec<ContentHash>, JournalError>>,
    },
    ExpireStaleAdmittedNow {
        max_age_secs: i64,
        reply: oneshot::Sender<Result<Vec<ContentHash>, JournalError>>,
    },
    QuarantineInFlightForStartup {
        operation_id: ContentHash,
        reason: String,
        reply: oneshot::Sender<Result<bool, JournalError>>,
    },
    ReclaimExpiredPreSessionLease {
        operation_id: ContentHash,
        now_unix: i64,
        reclaim_mode: PreSessionReclaimMode,
        reason: String,
        reply: oneshot::Sender<Result<bool, JournalError>>,
    },
    ReconcileToAwaitingReview {
        operation_id: ContentHash,
        proof: ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        response: Vec<u8>,
        reply: oneshot::Sender<Result<(), JournalError>>,
    },
    ReconcileToCompleted {
        operation_id: ContentHash,
        proof: ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        response: Vec<u8>,
        reply: oneshot::Sender<Result<(), JournalError>>,
    },
    ReconcileToFailed {
        operation_id: ContentHash,
        proof: ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        reason: String,
        reply: oneshot::Sender<Result<(), JournalError>>,
    },
    PromoteToCompleted {
        operation_id: ContentHash,
        proof: ReviewPromotionProof,
        response: Vec<u8>,
        reply: oneshot::Sender<Result<(), JournalError>>,
    },
    ImportLegacyJsonFile {
        legacy_path: PathBuf,
        reply: oneshot::Sender<Result<LegacyImportReport, JournalError>>,
    },
    RunWithWriter {
        task: WriterClosure,
        status: oneshot::Sender<Result<(), JournalError>>,
    },
    ReconcileWriter {
        new_journal: Arc<SqliteJournal>,
        reply: oneshot::Sender<Result<(), JournalError>>,
    },
}

pub(crate) enum ReadCommand {
    JournalMode {
        reply: oneshot::Sender<Result<String, JournalError>>,
    },
    GetEntry {
        operation_id: ContentHash,
        reply: oneshot::Sender<Result<Option<JournalEntry>, JournalError>>,
    },
    GetStatus {
        operation_id: ContentHash,
        reply: oneshot::Sender<Result<Option<Status>, JournalError>>,
    },
    GetResponse {
        operation_id: ContentHash,
        reply: oneshot::Sender<Result<Option<Vec<u8>>, JournalError>>,
    },
    GetRequestPayload {
        operation_id: ContentHash,
        reply: oneshot::Sender<Result<Option<Vec<u8>>, JournalError>>,
    },
    ListReconcilable {
        limit: usize,
        after_cursor: Option<(i64, String)>,
        reply: oneshot::Sender<Result<Vec<ReconcileCandidate>, JournalError>>,
    },
    PendingReconciliationCount {
        reply: oneshot::Sender<Result<usize, JournalError>>,
    },
    ReplaceReader {
        new_reader: SqliteJournalReader,
        reply: oneshot::Sender<Result<(), JournalError>>,
    },
}

pub(crate) fn channel_closed_err() -> JournalError {
    JournalError::Sqlite("journal actor channel closed".into())
}
