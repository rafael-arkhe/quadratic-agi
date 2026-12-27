use crate::journal_actor_commands::{
    channel_closed_err, check_healthy, compute_fault_digest, enter_hold, hold_block_error,
    ReadCommand, WriteCommand, WriterClosure,
};
use crate::journal_actor_workers::{
    quarantine_stranded_in_flight_rows, reopen_and_verify_journal, run_reader_loop,
    spawn_writer_thread,
};
use arkhe_jules_core::ContentHash;
use arkhe_jules_journal::{
    AdmissionResult, JournalEntry, JournalError, LeaseToken, LegacyImportReport,
    PreSessionReclaimMode, ReconcileCandidate, ReconciliationCommitProof, ReviewPromotionProof,
    SessionPromotionProof, SqliteJournal, SqliteJournalReader, Status,
};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use tokio::sync::{mpsc, oneshot};

pub use crate::journal_actor_commands::{JournalActorConfig, JournalRecoveryState};

pub const DEFAULT_WRITE_QUEUE_CAPACITY: usize = 256;
pub const DEFAULT_READ_QUEUE_CAPACITY: usize = 256;
pub const DEFAULT_READER_THREADS: usize = 2;
pub const DEFAULT_BUSY_TIMEOUT_MS: u64 = 5_000;

/// Asynchronous SQLite journal facade backed by:
/// - One dedicated OS writer thread owning the write `SqliteJournal` connection
///   (WAL mode, `synchronous = FULL`, `busy_timeout = 5_000`, `BEGIN IMMEDIATE`).
/// - A bounded pool of dedicated read-only WAL OS reader threads owning
///   `SqliteJournalReader` connections (`SQLITE_OPEN_READ_ONLY`, `query_only = ON`).
///
/// All commands flow over bounded `tokio::sync::mpsc` channels with `oneshot` replies,
/// applying explicit async backpressure without consuming Tokio worker or blocking-pool threads.
pub struct AsyncSqliteJournal {
    pub(crate) path: PathBuf,
    pub(crate) config: JournalActorConfig,
    pub(crate) recovery_state: Arc<Mutex<JournalRecoveryState>>,
    pub(crate) closed: Arc<AtomicBool>,
    pub(crate) write_tx: Mutex<Option<mpsc::Sender<WriteCommand>>>,
    pub(crate) read_txs: Mutex<Option<Vec<mpsc::Sender<ReadCommand>>>>,
    read_rr: AtomicUsize,
    pub(crate) writer_handle: Mutex<Option<JoinHandle<()>>>,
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

        let recovery_state = Arc::new(Mutex::new(JournalRecoveryState::Healthy));
        let (write_tx, write_rx) = mpsc::channel::<WriteCommand>(write_capacity);
        let writer_handle =
            spawn_writer_thread(writer_journal, write_rx, Arc::clone(&recovery_state))?;

        let mut read_txs = Vec::with_capacity(reader_count);
        let mut reader_handles = Vec::with_capacity(reader_count);
        for (idx, reader) in readers.into_iter().enumerate() {
            let (read_tx, mut read_rx) = mpsc::channel::<ReadCommand>(read_capacity);
            let reader_recovery = Arc::clone(&recovery_state);
            let handle = std::thread::Builder::new()
                .name(format!("arkhe-jules-sqlite-reader-{idx}"))
                .spawn(move || {
                    run_reader_loop(reader, &mut read_rx, &reader_recovery);
                })?;
            read_txs.push(read_tx);
            reader_handles.push(handle);
        }

        Ok(Self {
            path,
            config,
            recovery_state,
            closed: Arc::new(AtomicBool::new(false)),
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

    /// Retorna o estado atual da máquina de recuperação do ator de journal.
    ///
    /// Se o mutex de estado estiver envenenado, retorna `HoldOnFault` fail-closed.
    pub fn recovery_state(&self) -> JournalRecoveryState {
        match self.recovery_state.lock() {
            Ok(guard) => guard.clone(),
            Err(_) => {
                let reason = "recovery_state mutex poisoned".to_string();
                JournalRecoveryState::HoldOnFault {
                    fault_digest: compute_fault_digest("lock_poisoned", &reason),
                    reason,
                }
            }
        }
    }

    /// Executa reconciliação explícita e reabertura verificada do journal a partir de `HoldOnFault`,
    /// quarentenando atomicamente quaisquer linhas `Status::InFlight` órfãs antes de reinstalar handles
    /// e retornar ao estado `Healthy`.
    ///
    /// Enquanto a reconciliação estiver em andamento (`Reconciling`), novas escritas
    /// permanecem bloqueadas fail-closed. Se qualquer etapa de reabertura, validação ou quarentena
    /// falhar, o ator retorna a `HoldOnFault` com novo `fault_digest`.
    pub async fn reconcile_from_hold(
        &self,
        quarantine_reason: &str,
    ) -> Result<Vec<ContentHash>, JournalError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(channel_closed_err());
        }

        {
            let mut guard = self
                .recovery_state
                .lock()
                .map_err(|_| JournalError::LockPoisoned)?;
            match *guard {
                JournalRecoveryState::Healthy => return Ok(Vec::new()),
                JournalRecoveryState::Reconciling => {
                    return Err(JournalError::Sqlite(
                        "FAIL_CLOSED: journal actor is already reconciling".into(),
                    ));
                }
                JournalRecoveryState::HoldOnFault { .. } => {
                    *guard = JournalRecoveryState::Reconciling;
                }
            }
        }

        let path = self.path.clone();
        let busy_timeout_ms = self.config.busy_timeout_ms;
        let quarantine_reason = quarantine_reason.to_string();
        let reader_count = self
            .read_txs
            .lock()
            .map_err(|_| JournalError::LockPoisoned)?
            .as_ref()
            .map(|txs| txs.len())
            .unwrap_or_else(|| self.config.reader_threads.max(1));

        let reopen_result = tokio::task::spawn_blocking(move || {
            let (reopened_writer, reopened_readers) =
                reopen_and_verify_journal(&path, busy_timeout_ms, reader_count)
                    .map_err(|err| ("reconcile_failed", err))?;
            let quarantined_ids =
                quarantine_stranded_in_flight_rows(&reopened_writer, &quarantine_reason)
                    .map_err(|err| ("reconcile_quarantine_failed", err))?;
            Ok::<_, (&'static str, JournalError)>((
                reopened_writer,
                reopened_readers,
                quarantined_ids,
            ))
        })
        .await;

        let (reopened_writer, reopened_readers, quarantined_ids) = match reopen_result {
            Ok(Ok(triple)) => triple,
            Ok(Err((fault_kind, err))) => {
                let detail = if fault_kind == "reconcile_quarantine_failed" {
                    format!("reconciliation InFlight quarantine failed: {err}")
                } else {
                    format!("reconciliation verification failed: {err}")
                };
                enter_hold(&self.recovery_state, fault_kind, detail);
                return Err(err);
            }
            Err(join_err) => {
                let err = JournalError::Sqlite(format!(
                    "reconciliation blocking task failed: {join_err}"
                ));
                enter_hold(&self.recovery_state, "reconcile_failed", err.to_string());
                return Err(err);
            }
        };

        if self.closed.load(Ordering::Acquire) {
            enter_hold(
                &self.recovery_state,
                "reconcile_closed",
                "journal actor closed during reconciliation".into(),
            );
            return Err(channel_closed_err());
        }

        if let Err(err) = self.install_reconciled_writer(reopened_writer).await {
            enter_hold(
                &self.recovery_state,
                "reconcile_writer_swap_failed",
                format!("failed to install reconciled writer: {err}"),
            );
            return Err(err);
        }

        if let Err(err) = self.install_reconciled_readers(reopened_readers).await {
            enter_hold(
                &self.recovery_state,
                "reconcile_reader_swap_failed",
                format!("failed to install reconciled readers: {err}"),
            );
            return Err(err);
        }

        let mut guard = self
            .recovery_state
            .lock()
            .map_err(|_| JournalError::LockPoisoned)?;
        *guard = JournalRecoveryState::Healthy;
        tracing::info!(
            quarantined_count = quarantined_ids.len(),
            "ator de journal reconciliado e retornado ao estado Healthy"
        );
        Ok(quarantined_ids)
    }

    async fn install_reconciled_writer(
        &self,
        new_journal: Arc<SqliteJournal>,
    ) -> Result<(), JournalError> {
        let tx_opt = self
            .write_tx
            .lock()
            .map_err(|_| JournalError::LockPoisoned)?
            .clone();

        if let Some(tx) = tx_opt {
            let (reply_tx, reply_rx) = oneshot::channel();
            if tx
                .send(WriteCommand::ReconcileWriter {
                    new_journal: Arc::clone(&new_journal),
                    reply: reply_tx,
                })
                .await
                .is_ok()
            {
                if let Ok(result) = reply_rx.await {
                    return result;
                }
            }
        }

        // Fallback: o thread writer encerrou inesperadamente (sem close());
        // faz join do handle antigo e recria o thread writer sem vazar threads OS.
        if self.closed.load(Ordering::Acquire) {
            return Err(channel_closed_err());
        }
        {
            let mut tx_guard = self
                .write_tx
                .lock()
                .map_err(|_| JournalError::LockPoisoned)?;
            tx_guard.take();
        }
        if let Ok(mut handle_guard) = self.writer_handle.lock() {
            if let Some(old_handle) = handle_guard.take() {
                let _ = old_handle.join();
            }
        }

        let write_capacity = self.config.write_queue_capacity.max(1);
        let (new_tx, new_rx) = mpsc::channel::<WriteCommand>(write_capacity);
        let new_handle =
            spawn_writer_thread(new_journal, new_rx, Arc::clone(&self.recovery_state))?;

        {
            let mut tx_guard = self
                .write_tx
                .lock()
                .map_err(|_| JournalError::LockPoisoned)?;
            *tx_guard = Some(new_tx);
        }
        {
            let mut handle_guard = self
                .writer_handle
                .lock()
                .map_err(|_| JournalError::LockPoisoned)?;
            *handle_guard = Some(new_handle);
        }
        Ok(())
    }

    async fn install_reconciled_readers(
        &self,
        new_readers: Vec<SqliteJournalReader>,
    ) -> Result<(), JournalError> {
        let senders = self
            .read_txs
            .lock()
            .map_err(|_| JournalError::LockPoisoned)?
            .clone()
            .ok_or_else(channel_closed_err)?;

        for (tx, new_reader) in senders.into_iter().zip(new_readers) {
            let (reply_tx, reply_rx) = oneshot::channel();
            tx.send(ReadCommand::ReplaceReader {
                new_reader,
                reply: reply_tx,
            })
            .await
            .map_err(|_| channel_closed_err())?;
            reply_rx.await.map_err(|_| channel_closed_err())??;
        }
        Ok(())
    }

    /// Closes the actor command channels so queued commands drain and subsequent requests
    /// fail closed with `JournalError::Sqlite("journal actor channel closed")`.
    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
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
        check_healthy(&self.recovery_state)?;
        let tx = self.writer_sender()?;
        let (reply_tx, reply_rx) = oneshot::channel();
        if tx.send(make_cmd(reply_tx)).await.is_err() {
            return Err(self.handle_unexpected_writer_disconnect());
        }
        match reply_rx.await {
            Ok(result) => result,
            Err(_) => Err(self.handle_unexpected_writer_disconnect()),
        }
    }

    fn handle_unexpected_writer_disconnect(&self) -> JournalError {
        if self.closed.load(Ordering::Acquire) {
            return channel_closed_err();
        }
        let current = self.recovery_state();
        if current != JournalRecoveryState::Healthy {
            return hold_block_error(&current);
        }
        let hold = enter_hold(
            &self.recovery_state,
            "writer_channel_fault",
            "writer actor channel terminated unexpectedly".into(),
        );
        hold_block_error(&hold)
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
        check_healthy(&self.recovery_state)?;
        let tx = self.writer_sender()?;
        let (reply_tx, reply_rx) = oneshot::channel();
        let (status_tx, status_rx) = oneshot::channel();
        let task: WriterClosure = Box::new(move |journal| {
            let result = f(journal);
            let _ = reply_tx.send(result);
        });
        if tx
            .send(WriteCommand::RunWithWriter {
                task,
                status: status_tx,
            })
            .await
            .is_err()
        {
            return Err(self.handle_unexpected_writer_disconnect());
        }
        match status_rx.await {
            Ok(Ok(())) => reply_rx
                .await
                .map_err(|_| self.handle_unexpected_writer_disconnect()),
            Ok(Err(err)) => Err(err),
            Err(_) => Err(self.handle_unexpected_writer_disconnect()),
        }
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
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        let proof = proof.clone();
        self.send_write(|reply| WriteCommand::MarkAwaitingReview {
            operation_id,
            proof,
            expected_fencing_epoch,
            response,
            reply,
        })
        .await
    }

    pub async fn mark_completed(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        let proof = proof.clone();
        self.send_write(|reply| WriteCommand::MarkCompleted {
            operation_id,
            proof,
            expected_fencing_epoch,
            response,
            reply,
        })
        .await
    }

    pub async fn mark_failed(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
    ) -> Result<(), JournalError> {
        let proof = proof.clone();
        self.send_write(|reply| WriteCommand::MarkFailed {
            operation_id,
            proof,
            expected_fencing_epoch,
            reply,
        })
        .await
    }

    pub async fn mark_failed_with_reason(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        reason: &str,
    ) -> Result<(), JournalError> {
        let proof = proof.clone();
        let reason = reason.to_owned();
        self.send_write(|reply| WriteCommand::MarkFailedWithReason {
            operation_id,
            proof,
            expected_fencing_epoch,
            reason,
            reply,
        })
        .await
    }

    pub async fn mark_manual_reconciliation(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
    ) -> Result<(), JournalError> {
        let proof = proof.clone();
        self.send_write(|reply| WriteCommand::MarkManualReconciliation {
            operation_id,
            proof,
            expected_fencing_epoch,
            reply,
        })
        .await
    }

    pub async fn mark_manual_reconciliation_with_reason(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        reason: &str,
    ) -> Result<(), JournalError> {
        let proof = proof.clone();
        let reason = reason.to_owned();
        self.send_write(|reply| WriteCommand::MarkManualReconciliationWithReason {
            operation_id,
            proof,
            expected_fencing_epoch,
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
        if check_healthy(&self.recovery_state).is_err() {
            return;
        }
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
        let _ = tx.try_send(cmd);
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
        reclaim_mode: PreSessionReclaimMode,
        reason: &str,
    ) -> Result<bool, JournalError> {
        let reason = reason.to_owned();
        self.send_write(|reply| WriteCommand::ReclaimExpiredPreSessionLease {
            operation_id,
            now_unix,
            reclaim_mode,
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
