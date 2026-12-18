use arkhe_jules_core::ContentHash;
use arkhe_jules_journal::{
    AdmissionResult, JournalEntry, JournalError, LeaseToken, LegacyImportReport,
    ReconcileCandidate, ReconciliationCommitProof, ReviewPromotionProof, SessionPromotionProof,
    SqliteJournal, SqliteJournalReader, Status,
};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use tokio::sync::{mpsc, oneshot};

pub const DEFAULT_WRITE_QUEUE_CAPACITY: usize = 256;
pub const DEFAULT_READ_QUEUE_CAPACITY: usize = 256;
pub const DEFAULT_READER_THREADS: usize = 2;
pub const DEFAULT_BUSY_TIMEOUT_MS: u64 = 5_000;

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

type WriterClosure = Box<dyn FnOnce(&Arc<SqliteJournal>) + Send + 'static>;

enum WriteCommand {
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
        lease: LeaseToken,
        response: Vec<u8>,
        reply: oneshot::Sender<Result<(), JournalError>>,
    },
    MarkAwaitingReviewFenced {
        operation_id: ContentHash,
        lease: LeaseToken,
        expected_fencing_epoch: u64,
        expected_policy_digest: ContentHash,
        response: Vec<u8>,
        reply: oneshot::Sender<Result<(), JournalError>>,
    },
    MarkCompleted {
        operation_id: ContentHash,
        lease: LeaseToken,
        response: Vec<u8>,
        reply: oneshot::Sender<Result<(), JournalError>>,
    },
    MarkCompletedFenced {
        operation_id: ContentHash,
        lease: LeaseToken,
        expected_fencing_epoch: u64,
        expected_policy_digest: ContentHash,
        response: Vec<u8>,
        reply: oneshot::Sender<Result<(), JournalError>>,
    },
    MarkFailed {
        operation_id: ContentHash,
        lease: LeaseToken,
        reply: oneshot::Sender<Result<(), JournalError>>,
    },
    MarkFailedWithReason {
        operation_id: ContentHash,
        lease: LeaseToken,
        reason: String,
        reply: oneshot::Sender<Result<(), JournalError>>,
    },
    MarkFailedWithReasonFenced {
        operation_id: ContentHash,
        lease: LeaseToken,
        expected_fencing_epoch: u64,
        expected_policy_digest: ContentHash,
        reason: String,
        reply: oneshot::Sender<Result<(), JournalError>>,
    },
    MarkManualReconciliation {
        operation_id: ContentHash,
        lease: LeaseToken,
        reply: oneshot::Sender<Result<(), JournalError>>,
    },
    MarkManualReconciliationWithReason {
        operation_id: ContentHash,
        lease: LeaseToken,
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
        rollback_to_admitted: bool,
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
    },
}

enum ReadCommand {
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
}

fn channel_closed_err() -> JournalError {
    JournalError::Sqlite("journal actor channel closed".into())
}

/// Asynchronous SQLite journal facade backed by:
/// - One dedicated OS writer thread owning the write `SqliteJournal` connection
///   (WAL mode, `synchronous = FULL`, `busy_timeout = 5_000`, `BEGIN IMMEDIATE`).
/// - A bounded pool of dedicated read-only WAL OS reader threads owning
///   `SqliteJournalReader` connections (`SQLITE_OPEN_READ_ONLY`, `query_only = ON`).
///
/// All commands flow over bounded `tokio::sync::mpsc` channels with `oneshot` replies,
/// applying explicit async backpressure without consuming Tokio worker or blocking-pool threads.
pub struct AsyncSqliteJournal {
    path: PathBuf,
    write_tx: Mutex<Option<mpsc::Sender<WriteCommand>>>,
    read_txs: Mutex<Option<Vec<mpsc::Sender<ReadCommand>>>>,
    read_rr: AtomicUsize,
    writer_handle: Mutex<Option<JoinHandle<()>>>,
    reader_handles: Mutex<Vec<JoinHandle<()>>>,
}

impl AsyncSqliteJournal {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, JournalError> {
        Self::open_with_config(path, JournalActorConfig::default())
    }

    pub fn open_with_config(
        path: impl Into<PathBuf>,
        config: JournalActorConfig,
    ) -> Result<Self, JournalError> {
        let path = path.into();
        let writer_journal = Arc::new(SqliteJournal::open_with_busy_timeout(
            &path,
            config.busy_timeout_ms,
        )?);
        Self::from_sqlite_journal_with_config(writer_journal, config)
    }

    pub fn from_sqlite_journal_with_config(
        writer_journal: Arc<SqliteJournal>,
        config: JournalActorConfig,
    ) -> Result<Self, JournalError> {
        let path = writer_journal.path().to_path_buf();
        let write_capacity = config.write_queue_capacity.max(1);
        let read_capacity = config.read_queue_capacity.max(1);
        let reader_count = config.reader_threads.max(1);

        // Open all read-only WAL connections before spawning any threads so errors fail fast
        // without leaking threads.
        let mut readers = Vec::with_capacity(reader_count);
        for _ in 0..reader_count {
            readers.push(writer_journal.open_read_only_with_busy_timeout(config.busy_timeout_ms)?);
        }

        let (write_tx, mut write_rx) = mpsc::channel::<WriteCommand>(write_capacity);
        let writer_handle = std::thread::Builder::new()
            .name("arkhe-jules-sqlite-writer".into())
            .spawn(move || {
                while let Some(cmd) = write_rx.blocking_recv() {
                    match cmd {
                        WriteCommand::AdmitOperation {
                            operation_id,
                            parameters_digest,
                            reply,
                        } => {
                            let _ = reply.send(
                                writer_journal.admit_operation(operation_id, parameters_digest),
                            );
                        }
                        WriteCommand::AdmitOperationWithPayload {
                            operation_id,
                            parameters_digest,
                            request_payload,
                            admitted_expires_at,
                            owner_id,
                            owner_lease_expires_at,
                            reply,
                        } => {
                            let _ = reply.send(writer_journal.admit_operation_with_payload(
                                operation_id,
                                parameters_digest,
                                request_payload,
                                admitted_expires_at,
                                owner_id.as_deref(),
                                owner_lease_expires_at,
                            ));
                        }
                        WriteCommand::SetRequestPayload {
                            operation_id,
                            payload,
                            reply,
                        } => {
                            let _ = reply
                                .send(writer_journal.set_request_payload(operation_id, payload));
                        }
                        WriteCommand::FailAdmitted {
                            operation_id,
                            reason,
                            reply,
                        } => {
                            let _ = reply.send(writer_journal.fail_admitted(operation_id, &reason));
                        }
                        WriteCommand::AcquireLease {
                            operation_id,
                            parameters_digest,
                            lease,
                            policy_digest,
                            safety_clearance_hash,
                            pre_dispatch_evidence_digest,
                            lease_expires_at,
                            reply,
                        } => {
                            let _ = reply.send(writer_journal.acquire_lease(
                                operation_id,
                                parameters_digest,
                                &lease,
                                policy_digest,
                                safety_clearance_hash,
                                pre_dispatch_evidence_digest,
                                lease_expires_at,
                            ));
                        }
                        WriteCommand::RecordSession {
                            operation_id,
                            proof,
                            session_name,
                            session_url,
                            reply,
                        } => {
                            let _ = reply.send(writer_journal.record_session(
                                operation_id,
                                &proof,
                                &session_name,
                                session_url.as_deref(),
                            ));
                        }
                        WriteCommand::MarkAwaitingReview {
                            operation_id,
                            lease,
                            response,
                            reply,
                        } => {
                            let _ = reply.send(writer_journal.mark_awaiting_review(
                                operation_id,
                                &lease,
                                response,
                            ));
                        }
                        WriteCommand::MarkAwaitingReviewFenced {
                            operation_id,
                            lease,
                            expected_fencing_epoch,
                            expected_policy_digest,
                            response,
                            reply,
                        } => {
                            let _ = reply.send(writer_journal.mark_awaiting_review_fenced(
                                operation_id,
                                &lease,
                                expected_fencing_epoch,
                                expected_policy_digest,
                                response,
                            ));
                        }
                        WriteCommand::MarkCompleted {
                            operation_id,
                            lease,
                            response,
                            reply,
                        } => {
                            let _ = reply.send(writer_journal.mark_completed(
                                operation_id,
                                &lease,
                                response,
                            ));
                        }
                        WriteCommand::MarkCompletedFenced {
                            operation_id,
                            lease,
                            expected_fencing_epoch,
                            expected_policy_digest,
                            response,
                            reply,
                        } => {
                            let _ = reply.send(writer_journal.mark_completed_fenced(
                                operation_id,
                                &lease,
                                expected_fencing_epoch,
                                expected_policy_digest,
                                response,
                            ));
                        }
                        WriteCommand::MarkFailed {
                            operation_id,
                            lease,
                            reply,
                        } => {
                            let _ = reply.send(writer_journal.mark_failed(operation_id, &lease));
                        }
                        WriteCommand::MarkFailedWithReason {
                            operation_id,
                            lease,
                            reason,
                            reply,
                        } => {
                            let _ = reply.send(writer_journal.mark_failed_with_reason(
                                operation_id,
                                &lease,
                                &reason,
                            ));
                        }
                        WriteCommand::MarkFailedWithReasonFenced {
                            operation_id,
                            lease,
                            expected_fencing_epoch,
                            expected_policy_digest,
                            reason,
                            reply,
                        } => {
                            let _ = reply.send(writer_journal.mark_failed_with_reason_fenced(
                                operation_id,
                                &lease,
                                expected_fencing_epoch,
                                expected_policy_digest,
                                &reason,
                            ));
                        }
                        WriteCommand::MarkManualReconciliation {
                            operation_id,
                            lease,
                            reply,
                        } => {
                            let _ = reply.send(
                                writer_journal.mark_manual_reconciliation(operation_id, &lease),
                            );
                        }
                        WriteCommand::MarkManualReconciliationWithReason {
                            operation_id,
                            lease,
                            reason,
                            reply,
                        } => {
                            let _ =
                                reply.send(writer_journal.mark_manual_reconciliation_with_reason(
                                    operation_id,
                                    &lease,
                                    &reason,
                                ));
                        }
                        WriteCommand::ClaimReconciliationOwner {
                            operation_id,
                            owner_id,
                            now_unix_secs,
                            lease_expires_at,
                            reply,
                        } => {
                            let _ = reply.send(writer_journal.claim_reconciliation_owner(
                                operation_id,
                                &owner_id,
                                now_unix_secs,
                                lease_expires_at,
                            ));
                        }
                        WriteCommand::RenewOperationLeases {
                            operation_id,
                            owner_id,
                            expected_fencing_epoch,
                            now_unix_secs,
                            new_owner_lease_expires_at,
                            new_dispatch_lease_expires_at,
                            reply,
                        } => {
                            let _ = reply.send(writer_journal.renew_operation_leases(
                                operation_id,
                                &owner_id,
                                expected_fencing_epoch,
                                now_unix_secs,
                                new_owner_lease_expires_at,
                                new_dispatch_lease_expires_at,
                            ));
                        }
                        WriteCommand::ReleaseOperationOwner {
                            operation_id,
                            owner_id,
                            expected_fencing_epoch,
                            reply,
                        } => {
                            let _ = reply.send(writer_journal.release_operation_owner(
                                operation_id,
                                &owner_id,
                                expected_fencing_epoch,
                            ));
                        }
                        WriteCommand::QuarantineInflightOnStartup {
                            operation_id,
                            reason,
                            reply,
                        } => {
                            let _ = reply.send(
                                writer_journal
                                    .quarantine_inflight_on_startup(operation_id, &reason),
                            );
                        }
                        WriteCommand::ExpireStaleLeasesExcluding {
                            now_unix_secs,
                            exclude,
                            reply,
                        } => {
                            let _ = reply.send(
                                writer_journal
                                    .expire_stale_leases_excluding(now_unix_secs, &exclude),
                            );
                        }
                        WriteCommand::ExpireStaleLeasesNow { reply } => {
                            let _ = reply.send(writer_journal.expire_stale_leases_now());
                        }
                        WriteCommand::ExpireStaleAdmittedExcluding {
                            now_unix_secs,
                            max_age_secs,
                            exclude,
                            reply,
                        } => {
                            let _ = reply.send(writer_journal.expire_stale_admitted_excluding(
                                now_unix_secs,
                                max_age_secs,
                                &exclude,
                            ));
                        }
                        WriteCommand::ExpireStaleAdmittedNow {
                            max_age_secs,
                            reply,
                        } => {
                            let _ =
                                reply.send(writer_journal.expire_stale_admitted_now(max_age_secs));
                        }
                        WriteCommand::QuarantineInFlightForStartup {
                            operation_id,
                            reason,
                            reply,
                        } => {
                            let _ = reply.send(
                                writer_journal
                                    .quarantine_in_flight_for_startup(operation_id, &reason),
                            );
                        }
                        WriteCommand::ReclaimExpiredPreSessionLease {
                            operation_id,
                            now_unix,
                            rollback_to_admitted,
                            reason,
                            reply,
                        } => {
                            let _ = reply.send(writer_journal.reclaim_expired_pre_session_lease(
                                operation_id,
                                now_unix,
                                rollback_to_admitted,
                                &reason,
                            ));
                        }
                        WriteCommand::ReconcileToAwaitingReview {
                            operation_id,
                            proof,
                            expected_fencing_epoch,
                            response,
                            reply,
                        } => {
                            let _ = reply.send(writer_journal.reconcile_to_awaiting_review(
                                operation_id,
                                &proof,
                                expected_fencing_epoch,
                                response,
                            ));
                        }
                        WriteCommand::ReconcileToCompleted {
                            operation_id,
                            proof,
                            expected_fencing_epoch,
                            response,
                            reply,
                        } => {
                            let _ = reply.send(writer_journal.reconcile_to_completed(
                                operation_id,
                                &proof,
                                expected_fencing_epoch,
                                response,
                            ));
                        }
                        WriteCommand::ReconcileToFailed {
                            operation_id,
                            proof,
                            expected_fencing_epoch,
                            reason,
                            reply,
                        } => {
                            let _ = reply.send(writer_journal.reconcile_to_failed(
                                operation_id,
                                &proof,
                                expected_fencing_epoch,
                                &reason,
                            ));
                        }
                        WriteCommand::PromoteToCompleted {
                            operation_id,
                            proof,
                            response,
                            reply,
                        } => {
                            let _ = reply.send(writer_journal.promote_to_completed(
                                operation_id,
                                &proof,
                                response,
                            ));
                        }
                        WriteCommand::ImportLegacyJsonFile { legacy_path, reply } => {
                            let _ =
                                reply.send(writer_journal.import_legacy_json_file(&legacy_path));
                        }
                        WriteCommand::RunWithWriter { task } => {
                            task(&writer_journal);
                        }
                    }
                }
            })?;

        let mut read_txs = Vec::with_capacity(reader_count);
        let mut reader_handles = Vec::with_capacity(reader_count);
        for (idx, reader) in readers.into_iter().enumerate() {
            let (read_tx, mut read_rx) = mpsc::channel::<ReadCommand>(read_capacity);
            let handle = std::thread::Builder::new()
                .name(format!("arkhe-jules-sqlite-reader-{idx}"))
                .spawn(move || {
                    run_reader_loop(reader, &mut read_rx);
                })?;
            read_txs.push(read_tx);
            reader_handles.push(handle);
        }

        Ok(Self {
            path,
            write_tx: Mutex::new(Some(write_tx)),
            read_txs: Mutex::new(Some(read_txs)),
            read_rr: AtomicUsize::new(0),
            writer_handle: Mutex::new(Some(writer_handle)),
            reader_handles: Mutex::new(reader_handles),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Closes the actor command channels so queued commands drain and subsequent requests
    /// fail closed with `JournalError::Sqlite("journal actor channel closed")`.
    pub fn close(&self) {
        if let Ok(mut guard) = self.write_tx.lock() {
            guard.take();
        }
        if let Ok(mut guard) = self.read_txs.lock() {
            guard.take();
        }
    }

    fn writer_sender(&self) -> Result<mpsc::Sender<WriteCommand>, JournalError> {
        let guard = self
            .write_tx
            .lock()
            .map_err(|_| JournalError::LockPoisoned)?;
        guard.as_ref().cloned().ok_or_else(channel_closed_err)
    }

    fn reader_sender(&self) -> Result<mpsc::Sender<ReadCommand>, JournalError> {
        let guard = self
            .read_txs
            .lock()
            .map_err(|_| JournalError::LockPoisoned)?;
        let senders = guard.as_ref().ok_or_else(channel_closed_err)?;
        if senders.is_empty() {
            return Err(channel_closed_err());
        }
        let idx = self.read_rr.fetch_add(1, Ordering::Relaxed) % senders.len();
        Ok(senders[idx].clone())
    }

    async fn send_write<T>(
        &self,
        make_cmd: impl FnOnce(oneshot::Sender<Result<T, JournalError>>) -> WriteCommand,
    ) -> Result<T, JournalError> {
        let tx = self.writer_sender()?;
        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send(make_cmd(reply_tx))
            .await
            .map_err(|_| channel_closed_err())?;
        reply_rx.await.map_err(|_| channel_closed_err())?
    }

    async fn send_read<T>(
        &self,
        make_cmd: impl FnOnce(oneshot::Sender<Result<T, JournalError>>) -> ReadCommand,
    ) -> Result<T, JournalError> {
        let tx = self.reader_sender()?;
        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send(make_cmd(reply_tx))
            .await
            .map_err(|_| channel_closed_err())?;
        reply_rx.await.map_err(|_| channel_closed_err())?
    }

    /// Executes a synchronous closure with direct access to the writer actor's `Arc<SqliteJournal>`
    /// (for example, journal-backed `ContainmentGate` lease transitions) on the dedicated OS writer
    /// thread while the caller parks asynchronously.
    pub async fn run_with_writer<F, R>(&self, f: F) -> Result<R, JournalError>
    where
        F: FnOnce(&Arc<SqliteJournal>) -> R + Send + 'static,
        R: Send + 'static,
    {
        let tx = self.writer_sender()?;
        let (reply_tx, reply_rx) = oneshot::channel();
        let task: WriterClosure = Box::new(move |journal| {
            let result = f(journal);
            let _ = reply_tx.send(result);
        });
        tx.send(WriteCommand::RunWithWriter { task })
            .await
            .map_err(|_| channel_closed_err())?;
        reply_rx.await.map_err(|_| channel_closed_err())
    }

    // --- Read-only WAL queries (routed to bounded read-only reader threads) ---

    pub async fn journal_mode(&self) -> Result<String, JournalError> {
        self.send_read(|reply| ReadCommand::JournalMode { reply })
            .await
    }

    pub async fn get_entry(
        &self,
        operation_id: &ContentHash,
    ) -> Result<Option<JournalEntry>, JournalError> {
        let operation_id = *operation_id;
        self.send_read(|reply| ReadCommand::GetEntry {
            operation_id,
            reply,
        })
        .await
    }

    pub async fn get_status(
        &self,
        operation_id: &ContentHash,
    ) -> Result<Option<Status>, JournalError> {
        let operation_id = *operation_id;
        self.send_read(|reply| ReadCommand::GetStatus {
            operation_id,
            reply,
        })
        .await
    }

    pub async fn get_response(
        &self,
        operation_id: &ContentHash,
    ) -> Result<Option<Vec<u8>>, JournalError> {
        let operation_id = *operation_id;
        self.send_read(|reply| ReadCommand::GetResponse {
            operation_id,
            reply,
        })
        .await
    }

    pub async fn get_request_payload(
        &self,
        operation_id: &ContentHash,
    ) -> Result<Option<Vec<u8>>, JournalError> {
        let operation_id = *operation_id;
        self.send_read(|reply| ReadCommand::GetRequestPayload {
            operation_id,
            reply,
        })
        .await
    }

    pub async fn list_reconcilable(
        &self,
        limit: usize,
        after_cursor: Option<(i64, String)>,
    ) -> Result<Vec<ReconcileCandidate>, JournalError> {
        self.send_read(|reply| ReadCommand::ListReconcilable {
            limit,
            after_cursor,
            reply,
        })
        .await
    }

    pub async fn pending_reconciliation_count(&self) -> Result<usize, JournalError> {
        self.send_read(|reply| ReadCommand::PendingReconciliationCount { reply })
            .await
    }

    // --- Write transactions (routed to dedicated single-writer OS thread) ---

    pub async fn admit_operation(
        &self,
        operation_id: ContentHash,
        parameters_digest: ContentHash,
    ) -> Result<AdmissionResult, JournalError> {
        self.send_write(|reply| WriteCommand::AdmitOperation {
            operation_id,
            parameters_digest,
            reply,
        })
        .await
    }

    pub async fn admit_operation_with_payload(
        &self,
        operation_id: ContentHash,
        parameters_digest: ContentHash,
        request_payload: Vec<u8>,
        admitted_expires_at: i64,
        owner_id: Option<&str>,
        owner_lease_expires_at: Option<i64>,
    ) -> Result<AdmissionResult, JournalError> {
        let owner_id = owner_id.map(ToOwned::to_owned);
        self.send_write(|reply| WriteCommand::AdmitOperationWithPayload {
            operation_id,
            parameters_digest,
            request_payload,
            admitted_expires_at,
            owner_id,
            owner_lease_expires_at,
            reply,
        })
        .await
    }

    pub async fn set_request_payload(
        &self,
        operation_id: ContentHash,
        payload: Vec<u8>,
    ) -> Result<(), JournalError> {
        self.send_write(|reply| WriteCommand::SetRequestPayload {
            operation_id,
            payload,
            reply,
        })
        .await
    }

    pub async fn fail_admitted(
        &self,
        operation_id: ContentHash,
        reason: &str,
    ) -> Result<(), JournalError> {
        let reason = reason.to_owned();
        self.send_write(|reply| WriteCommand::FailAdmitted {
            operation_id,
            reason,
            reply,
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn acquire_lease(
        &self,
        operation_id: ContentHash,
        parameters_digest: ContentHash,
        lease: &LeaseToken,
        policy_digest: ContentHash,
        safety_clearance_hash: ContentHash,
        pre_dispatch_evidence_digest: ContentHash,
        lease_expires_at: i64,
    ) -> Result<(), JournalError> {
        let lease = lease.clone();
        self.send_write(|reply| WriteCommand::AcquireLease {
            operation_id,
            parameters_digest,
            lease,
            policy_digest,
            safety_clearance_hash,
            pre_dispatch_evidence_digest,
            lease_expires_at,
            reply,
        })
        .await
    }

    pub async fn record_session(
        &self,
        operation_id: ContentHash,
        proof: &SessionPromotionProof,
        session_name: &str,
        session_url: Option<&str>,
    ) -> Result<(), JournalError> {
        let proof = proof.clone();
        let session_name = session_name.to_owned();
        let session_url = session_url.map(ToOwned::to_owned);
        self.send_write(|reply| WriteCommand::RecordSession {
            operation_id,
            proof,
            session_name,
            session_url,
            reply,
        })
        .await
    }

    pub async fn mark_awaiting_review(
        &self,
        operation_id: ContentHash,
        lease: &LeaseToken,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        let lease = lease.clone();
        self.send_write(|reply| WriteCommand::MarkAwaitingReview {
            operation_id,
            lease,
            response,
            reply,
        })
        .await
    }

    pub async fn mark_awaiting_review_fenced(
        &self,
        operation_id: ContentHash,
        lease: &LeaseToken,
        expected_fencing_epoch: u64,
        expected_policy_digest: ContentHash,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        let lease = lease.clone();
        self.send_write(|reply| WriteCommand::MarkAwaitingReviewFenced {
            operation_id,
            lease,
            expected_fencing_epoch,
            expected_policy_digest,
            response,
            reply,
        })
        .await
    }

    pub async fn mark_completed(
        &self,
        operation_id: ContentHash,
        lease: &LeaseToken,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        let lease = lease.clone();
        self.send_write(|reply| WriteCommand::MarkCompleted {
            operation_id,
            lease,
            response,
            reply,
        })
        .await
    }

    pub async fn mark_completed_fenced(
        &self,
        operation_id: ContentHash,
        lease: &LeaseToken,
        expected_fencing_epoch: u64,
        expected_policy_digest: ContentHash,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        let lease = lease.clone();
        self.send_write(|reply| WriteCommand::MarkCompletedFenced {
            operation_id,
            lease,
            expected_fencing_epoch,
            expected_policy_digest,
            response,
            reply,
        })
        .await
    }

    pub async fn mark_failed(
        &self,
        operation_id: ContentHash,
        lease: &LeaseToken,
    ) -> Result<(), JournalError> {
        let lease = lease.clone();
        self.send_write(|reply| WriteCommand::MarkFailed {
            operation_id,
            lease,
            reply,
        })
        .await
    }

    pub async fn mark_failed_with_reason(
        &self,
        operation_id: ContentHash,
        lease: &LeaseToken,
        reason: &str,
    ) -> Result<(), JournalError> {
        let lease = lease.clone();
        let reason = reason.to_owned();
        self.send_write(|reply| WriteCommand::MarkFailedWithReason {
            operation_id,
            lease,
            reason,
            reply,
        })
        .await
    }

    pub async fn mark_failed_with_reason_fenced(
        &self,
        operation_id: ContentHash,
        lease: &LeaseToken,
        expected_fencing_epoch: u64,
        expected_policy_digest: ContentHash,
        reason: &str,
    ) -> Result<(), JournalError> {
        let lease = lease.clone();
        let reason = reason.to_owned();
        self.send_write(|reply| WriteCommand::MarkFailedWithReasonFenced {
            operation_id,
            lease,
            expected_fencing_epoch,
            expected_policy_digest,
            reason,
            reply,
        })
        .await
    }

    pub async fn mark_manual_reconciliation(
        &self,
        operation_id: ContentHash,
        lease: &LeaseToken,
    ) -> Result<(), JournalError> {
        let lease = lease.clone();
        self.send_write(|reply| WriteCommand::MarkManualReconciliation {
            operation_id,
            lease,
            reply,
        })
        .await
    }

    pub async fn mark_manual_reconciliation_with_reason(
        &self,
        operation_id: ContentHash,
        lease: &LeaseToken,
        reason: &str,
    ) -> Result<(), JournalError> {
        let lease = lease.clone();
        let reason = reason.to_owned();
        self.send_write(|reply| WriteCommand::MarkManualReconciliationWithReason {
            operation_id,
            lease,
            reason,
            reply,
        })
        .await
    }

    pub async fn claim_reconciliation_owner(
        &self,
        operation_id: ContentHash,
        owner_id: &str,
        now_unix_secs: i64,
        lease_expires_at: i64,
    ) -> Result<Option<u64>, JournalError> {
        let owner_id = owner_id.to_owned();
        self.send_write(|reply| WriteCommand::ClaimReconciliationOwner {
            operation_id,
            owner_id,
            now_unix_secs,
            lease_expires_at,
            reply,
        })
        .await
    }

    pub async fn renew_operation_leases(
        &self,
        operation_id: ContentHash,
        owner_id: &str,
        expected_fencing_epoch: u64,
        now_unix_secs: i64,
        new_owner_lease_expires_at: i64,
        new_dispatch_lease_expires_at: i64,
    ) -> Result<bool, JournalError> {
        let owner_id = owner_id.to_owned();
        self.send_write(|reply| WriteCommand::RenewOperationLeases {
            operation_id,
            owner_id,
            expected_fencing_epoch,
            now_unix_secs,
            new_owner_lease_expires_at,
            new_dispatch_lease_expires_at,
            reply,
        })
        .await
    }

    pub async fn release_operation_owner(
        &self,
        operation_id: ContentHash,
        owner_id: &str,
        expected_fencing_epoch: u64,
    ) -> Result<bool, JournalError> {
        let owner_id = owner_id.to_owned();
        self.send_write(|reply| WriteCommand::ReleaseOperationOwner {
            operation_id,
            owner_id,
            expected_fencing_epoch,
            reply,
        })
        .await
    }

    pub fn release_operation_owner_fire_and_forget(
        &self,
        operation_id: ContentHash,
        owner_id: String,
        expected_fencing_epoch: u64,
    ) {
        let Ok(tx) = self.writer_sender() else {
            return;
        };
        let (reply, _rx) = oneshot::channel();
        let cmd = WriteCommand::ReleaseOperationOwner {
            operation_id,
            owner_id,
            expected_fencing_epoch,
            reply,
        };
        if let Err(mpsc::error::TrySendError::Full(cmd)) = tx.try_send(cmd) {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let _ = tx.send(cmd).await;
                });
            }
        }
    }

    pub async fn quarantine_inflight_on_startup(
        &self,
        operation_id: ContentHash,
        reason: &str,
    ) -> Result<bool, JournalError> {
        let reason = reason.to_owned();
        self.send_write(|reply| WriteCommand::QuarantineInflightOnStartup {
            operation_id,
            reason,
            reply,
        })
        .await
    }

    pub async fn expire_stale_leases_excluding(
        &self,
        now_unix_secs: i64,
        exclude: HashSet<ContentHash>,
    ) -> Result<Vec<ContentHash>, JournalError> {
        self.send_write(|reply| WriteCommand::ExpireStaleLeasesExcluding {
            now_unix_secs,
            exclude,
            reply,
        })
        .await
    }

    pub async fn expire_stale_leases_now(&self) -> Result<Vec<ContentHash>, JournalError> {
        self.send_write(|reply| WriteCommand::ExpireStaleLeasesNow { reply })
            .await
    }

    pub async fn expire_stale_admitted_excluding(
        &self,
        now_unix_secs: i64,
        max_age_secs: i64,
        exclude: HashSet<ContentHash>,
    ) -> Result<Vec<ContentHash>, JournalError> {
        self.send_write(|reply| WriteCommand::ExpireStaleAdmittedExcluding {
            now_unix_secs,
            max_age_secs,
            exclude,
            reply,
        })
        .await
    }

    pub async fn expire_stale_admitted_now(
        &self,
        max_age_secs: i64,
    ) -> Result<Vec<ContentHash>, JournalError> {
        self.send_write(|reply| WriteCommand::ExpireStaleAdmittedNow {
            max_age_secs,
            reply,
        })
        .await
    }

    pub async fn quarantine_in_flight_for_startup(
        &self,
        operation_id: ContentHash,
        reason: &str,
    ) -> Result<bool, JournalError> {
        let reason = reason.to_owned();
        self.send_write(|reply| WriteCommand::QuarantineInFlightForStartup {
            operation_id,
            reason,
            reply,
        })
        .await
    }

    pub async fn reclaim_expired_pre_session_lease(
        &self,
        operation_id: ContentHash,
        now_unix: i64,
        rollback_to_admitted: bool,
        reason: &str,
    ) -> Result<bool, JournalError> {
        let reason = reason.to_owned();
        self.send_write(|reply| WriteCommand::ReclaimExpiredPreSessionLease {
            operation_id,
            now_unix,
            rollback_to_admitted,
            reason,
            reply,
        })
        .await
    }

    pub async fn reconcile_to_awaiting_review(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        let proof = proof.clone();
        self.send_write(|reply| WriteCommand::ReconcileToAwaitingReview {
            operation_id,
            proof,
            expected_fencing_epoch,
            response,
            reply,
        })
        .await
    }

    pub async fn reconcile_to_completed(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        let proof = proof.clone();
        self.send_write(|reply| WriteCommand::ReconcileToCompleted {
            operation_id,
            proof,
            expected_fencing_epoch,
            response,
            reply,
        })
        .await
    }

    pub async fn reconcile_to_failed(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        reason: &str,
    ) -> Result<(), JournalError> {
        let proof = proof.clone();
        let reason = reason.to_owned();
        self.send_write(|reply| WriteCommand::ReconcileToFailed {
            operation_id,
            proof,
            expected_fencing_epoch,
            reason,
            reply,
        })
        .await
    }

    pub async fn promote_to_completed(
        &self,
        operation_id: ContentHash,
        proof: &ReviewPromotionProof,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        let proof = proof.clone();
        self.send_write(|reply| WriteCommand::PromoteToCompleted {
            operation_id,
            proof,
            response,
            reply,
        })
        .await
    }

    pub async fn import_legacy_json_file(
        &self,
        legacy_json_path: &Path,
    ) -> Result<LegacyImportReport, JournalError> {
        let legacy_path = legacy_json_path.to_path_buf();
        self.send_write(|reply| WriteCommand::ImportLegacyJsonFile { legacy_path, reply })
            .await
    }
}

fn run_reader_loop(reader: SqliteJournalReader, read_rx: &mut mpsc::Receiver<ReadCommand>) {
    while let Some(cmd) = read_rx.blocking_recv() {
        match cmd {
            ReadCommand::JournalMode { reply } => {
                let _ = reply.send(reader.journal_mode());
            }
            ReadCommand::GetEntry {
                operation_id,
                reply,
            } => {
                let _ = reply.send(reader.get_entry(&operation_id));
            }
            ReadCommand::GetStatus {
                operation_id,
                reply,
            } => {
                let _ = reply.send(reader.get_status(&operation_id));
            }
            ReadCommand::GetResponse {
                operation_id,
                reply,
            } => {
                let _ = reply.send(reader.get_response(&operation_id));
            }
            ReadCommand::GetRequestPayload {
                operation_id,
                reply,
            } => {
                let _ = reply.send(reader.get_request_payload(&operation_id));
            }
            ReadCommand::ListReconcilable {
                limit,
                after_cursor,
                reply,
            } => {
                let _ = reply.send(reader.list_reconcilable(limit, after_cursor));
            }
            ReadCommand::PendingReconciliationCount { reply } => {
                let _ = reply.send(reader.pending_reconciliation_count());
            }
        }
    }
}

impl Drop for AsyncSqliteJournal {
    fn drop(&mut self) {
        self.close();
        if let Ok(mut guard) = self.writer_handle.lock() {
            if let Some(handle) = guard.take() {
                let _ = handle.join();
            }
        }
        if let Ok(mut guard) = self.reader_handles.lock() {
            for handle in guard.drain(..) {
                let _ = handle.join();
            }
        }
    }
}
