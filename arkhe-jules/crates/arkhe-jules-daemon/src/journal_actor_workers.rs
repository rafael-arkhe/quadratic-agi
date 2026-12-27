//! Loops bloqueantes das threads dedicadas de escrita e leitura do ator de journal SQLite.
//!
//! Este módulo isola a execução síncrona sobre `SqliteJournal` e `SqliteJournalReader` em threads
//! OS dedicadas, preservando isolamento de `HOLD` fail-closed, captura de panics e reconciliação
//! verificada sem bloquear o runtime Tokio.

use crate::journal_actor_commands::{
    check_healthy, enter_hold, hold_block_error, observe_fault_result, panic_payload_message,
    JournalRecoveryState, ReadCommand, WriteCommand,
};
use arkhe_jules_core::ContentHash;
use arkhe_jules_journal::{
    JournalError, ReconcileCandidate, SqliteJournal, SqliteJournalReader, Status,
    DEFAULT_RECONCILE_BATCH_SIZE,
};
use std::collections::HashSet;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use tokio::sync::mpsc;

/// Reabre e valida integridade de permissões, modo WAL, `synchronous >= FULL`, migrações
/// e leitores somente-leitura antes de reinstalar handles durante `reconcile_from_hold()`.
pub(crate) fn reopen_and_verify_journal(
    path: &Path,
    busy_timeout_ms: u64,
    reader_count: usize,
) -> Result<(Arc<SqliteJournal>, Vec<SqliteJournalReader>), JournalError> {
    // Verifica explicitamente permissão de leitura/escrita no arquivo do banco
    // (e no WAL, se existir), impedindo reconciliação bem-sucedida sobre arquivo somente-leitura.
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)?;
    let wal_path = PathBuf::from(format!("{}-wal", path.display()));
    if wal_path.exists() {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&wal_path)?;
    }

    let reopened = Arc::new(SqliteJournal::open_with_busy_timeout(
        path,
        busy_timeout_ms,
    )?);
    let mode = reopened.journal_mode()?;
    if !mode.eq_ignore_ascii_case("wal") {
        return Err(JournalError::Sqlite(format!(
            "reconciliation check failed: expected WAL journal_mode, got '{mode}'"
        )));
    }
    let sync_mode = reopened.synchronous_mode()?;
    if sync_mode < 2 {
        return Err(JournalError::Sqlite(format!(
            "reconciliation check failed: expected synchronous >= FULL (2), got {sync_mode}"
        )));
    }
    let schema_ver = reopened.schema_version()?;
    if schema_ver == 0 {
        return Err(JournalError::Sqlite(
            "reconciliation check failed: schema_migrations version is 0".into(),
        ));
    }
    let mut readers = Vec::with_capacity(reader_count);
    for _ in 0..reader_count {
        let reader = reopened.open_read_only_with_busy_timeout(busy_timeout_ms)?;
        let reader_mode = reader.journal_mode()?;
        if !reader_mode.eq_ignore_ascii_case("wal") {
            return Err(JournalError::Sqlite(format!(
                "reconciliation check failed: reader journal_mode is '{reader_mode}'"
            )));
        }
        let _ = reader.pending_reconciliation_count()?;
        readers.push(reader);
    }
    Ok((reopened, readers))
}

/// Varre paginadamente o journal recém-reaberto (ainda isolado em `Reconciling`, antes de
/// reinstalar handles ou expor `Healthy`) e coloca em quarentena (`ManualReconciliationRequired`)
/// todas as operações `Status::InFlight` órfãs em tempo O(N) e espaço O(B) por página.
pub(crate) fn quarantine_stranded_in_flight_rows(
    reopened: &SqliteJournal,
    quarantine_reason: &str,
) -> Result<Vec<ContentHash>, JournalError> {
    let mut quarantined = Vec::new();
    let mut seen = HashSet::new();
    let mut cursor: Option<(i64, String)> = None;

    loop {
        let page = reopened.list_reconcilable(DEFAULT_RECONCILE_BATCH_SIZE, cursor.clone())?;
        if page.is_empty() {
            break;
        }
        let page_len = page.len();
        cursor = page.last().map(ReconcileCandidate::cursor);

        for entry in page {
            if !seen.insert(entry.operation_id) {
                continue;
            }
            if entry.status == Status::InFlight
                && reopened
                    .quarantine_in_flight_for_startup(entry.operation_id, quarantine_reason)?
            {
                quarantined.push(entry.operation_id);
            }
        }

        if page_len < DEFAULT_RECONCILE_BATCH_SIZE {
            break;
        }
    }

    Ok(quarantined)
}

pub(crate) fn spawn_writer_thread(
    mut writer_journal: Arc<SqliteJournal>,
    mut write_rx: mpsc::Receiver<WriteCommand>,
    recovery_state: Arc<Mutex<JournalRecoveryState>>,
) -> Result<JoinHandle<()>, JournalError> {
    std::thread::Builder::new()
        .name("arkhe-jules-sqlite-writer".into())
        .spawn(move || {
            while let Some(cmd) = write_rx.blocking_recv() {
                if let WriteCommand::ReconcileWriter { new_journal, reply } = cmd {
                    let is_reconciling = recovery_state
                        .lock()
                        .map(|g| *g == JournalRecoveryState::Reconciling)
                        .unwrap_or(false);
                    if is_reconciling {
                        writer_journal = new_journal;
                        let _ = reply.send(Ok(()));
                    } else {
                        let _ = reply.send(Err(JournalError::Sqlite(
                            "FAIL_CLOSED: ReconcileWriter rejected outside Reconciling state"
                                .into(),
                        )));
                    }
                    continue;
                }

                if let Err(block_err) = check_healthy(&recovery_state) {
                    reject_write_command(cmd, block_err);
                    continue;
                }

                execute_write_command(&writer_journal, &recovery_state, cmd);
            }
        })
        .map_err(JournalError::Io)
}

fn reject_write_command(cmd: WriteCommand, err: JournalError) {
    match cmd {
        WriteCommand::AdmitOperation { reply, .. }
        | WriteCommand::AdmitOperationWithPayload { reply, .. } => {
            let _ = reply.send(Err(err));
        }
        WriteCommand::SetRequestPayload { reply, .. }
        | WriteCommand::FailAdmitted { reply, .. }
        | WriteCommand::AcquireLease { reply, .. }
        | WriteCommand::RecordSession { reply, .. }
        | WriteCommand::MarkAwaitingReview { reply, .. }
        | WriteCommand::MarkCompleted { reply, .. }
        | WriteCommand::MarkFailed { reply, .. }
        | WriteCommand::MarkFailedWithReason { reply, .. }
        | WriteCommand::MarkManualReconciliation { reply, .. }
        | WriteCommand::MarkManualReconciliationWithReason { reply, .. }
        | WriteCommand::ReconcileToAwaitingReview { reply, .. }
        | WriteCommand::ReconcileToCompleted { reply, .. }
        | WriteCommand::ReconcileToFailed { reply, .. }
        | WriteCommand::PromoteToCompleted { reply, .. }
        | WriteCommand::ReconcileWriter { reply, .. } => {
            let _ = reply.send(Err(err));
        }
        WriteCommand::ClaimReconciliationOwner { reply, .. } => {
            let _ = reply.send(Err(err));
        }
        WriteCommand::RenewOperationLeases { reply, .. }
        | WriteCommand::ReleaseOperationOwner { reply, .. }
        | WriteCommand::QuarantineInflightOnStartup { reply, .. }
        | WriteCommand::QuarantineInFlightForStartup { reply, .. }
        | WriteCommand::ReclaimExpiredPreSessionLease { reply, .. } => {
            let _ = reply.send(Err(err));
        }
        WriteCommand::ExpireStaleLeasesExcluding { reply, .. }
        | WriteCommand::ExpireStaleLeasesNow { reply }
        | WriteCommand::ExpireStaleAdmittedExcluding { reply, .. }
        | WriteCommand::ExpireStaleAdmittedNow { reply, .. } => {
            let _ = reply.send(Err(err));
        }
        WriteCommand::ImportLegacyJsonFile { reply, .. } => {
            let _ = reply.send(Err(err));
        }
        WriteCommand::RunWithWriter { task, status } => {
            drop(task);
            let _ = status.send(Err(err));
        }
    }
}

fn execute_write_command(
    writer_journal: &Arc<SqliteJournal>,
    recovery_state: &Mutex<JournalRecoveryState>,
    cmd: WriteCommand,
) {
    match cmd {
        WriteCommand::AdmitOperation {
            operation_id,
            parameters_digest,
            reply,
        } => {
            let res = observe_fault_result(
                recovery_state,
                writer_journal.admit_operation(operation_id, parameters_digest),
            );
            let _ = reply.send(res);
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
            let res = observe_fault_result(
                recovery_state,
                writer_journal.admit_operation_with_payload(
                    operation_id,
                    parameters_digest,
                    request_payload,
                    admitted_expires_at,
                    owner_id.as_deref(),
                    owner_lease_expires_at,
                ),
            );
            let _ = reply.send(res);
        }
        WriteCommand::SetRequestPayload {
            operation_id,
            payload,
            reply,
        } => {
            let res = observe_fault_result(
                recovery_state,
                writer_journal.set_request_payload(operation_id, payload),
            );
            let _ = reply.send(res);
        }
        WriteCommand::FailAdmitted {
            operation_id,
            reason,
            reply,
        } => {
            let res = observe_fault_result(
                recovery_state,
                writer_journal.fail_admitted(operation_id, &reason),
            );
            let _ = reply.send(res);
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
            let res = observe_fault_result(
                recovery_state,
                writer_journal.acquire_lease(
                    operation_id,
                    parameters_digest,
                    &lease,
                    policy_digest,
                    safety_clearance_hash,
                    pre_dispatch_evidence_digest,
                    lease_expires_at,
                ),
            );
            let _ = reply.send(res);
        }
        WriteCommand::RecordSession {
            operation_id,
            proof,
            session_name,
            session_url,
            reply,
        } => {
            let res = observe_fault_result(
                recovery_state,
                writer_journal.record_session(
                    operation_id,
                    &proof,
                    &session_name,
                    session_url.as_deref(),
                ),
            );
            let _ = reply.send(res);
        }
        WriteCommand::MarkAwaitingReview {
            operation_id,
            proof,
            expected_fencing_epoch,
            response,
            reply,
        } => {
            let res = observe_fault_result(
                recovery_state,
                writer_journal.mark_awaiting_review(
                    operation_id,
                    &proof,
                    expected_fencing_epoch,
                    response,
                ),
            );
            let _ = reply.send(res);
        }
        WriteCommand::MarkCompleted {
            operation_id,
            proof,
            expected_fencing_epoch,
            response,
            reply,
        } => {
            let res = observe_fault_result(
                recovery_state,
                writer_journal.mark_completed(
                    operation_id,
                    &proof,
                    expected_fencing_epoch,
                    response,
                ),
            );
            let _ = reply.send(res);
        }
        WriteCommand::MarkFailed {
            operation_id,
            proof,
            expected_fencing_epoch,
            reply,
        } => {
            let res = observe_fault_result(
                recovery_state,
                writer_journal.mark_failed(operation_id, &proof, expected_fencing_epoch),
            );
            let _ = reply.send(res);
        }
        WriteCommand::MarkFailedWithReason {
            operation_id,
            proof,
            expected_fencing_epoch,
            reason,
            reply,
        } => {
            let res = observe_fault_result(
                recovery_state,
                writer_journal.mark_failed_with_reason(
                    operation_id,
                    &proof,
                    expected_fencing_epoch,
                    &reason,
                ),
            );
            let _ = reply.send(res);
        }
        WriteCommand::MarkManualReconciliation {
            operation_id,
            proof,
            expected_fencing_epoch,
            reply,
        } => {
            let res = observe_fault_result(
                recovery_state,
                writer_journal.mark_manual_reconciliation(
                    operation_id,
                    &proof,
                    expected_fencing_epoch,
                ),
            );
            let _ = reply.send(res);
        }
        WriteCommand::MarkManualReconciliationWithReason {
            operation_id,
            proof,
            expected_fencing_epoch,
            reason,
            reply,
        } => {
            let res = observe_fault_result(
                recovery_state,
                writer_journal.mark_manual_reconciliation_with_reason(
                    operation_id,
                    &proof,
                    expected_fencing_epoch,
                    &reason,
                ),
            );
            let _ = reply.send(res);
        }
        WriteCommand::ClaimReconciliationOwner {
            operation_id,
            owner_id,
            now_unix_secs,
            lease_expires_at,
            reply,
        } => {
            let res = observe_fault_result(
                recovery_state,
                writer_journal.claim_reconciliation_owner(
                    operation_id,
                    &owner_id,
                    now_unix_secs,
                    lease_expires_at,
                ),
            );
            let _ = reply.send(res);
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
            let res = observe_fault_result(
                recovery_state,
                writer_journal.renew_operation_leases(
                    operation_id,
                    &owner_id,
                    expected_fencing_epoch,
                    now_unix_secs,
                    new_owner_lease_expires_at,
                    new_dispatch_lease_expires_at,
                ),
            );
            let _ = reply.send(res);
        }
        WriteCommand::ReleaseOperationOwner {
            operation_id,
            owner_id,
            expected_fencing_epoch,
            reply,
        } => {
            let res = observe_fault_result(
                recovery_state,
                writer_journal.release_operation_owner(
                    operation_id,
                    &owner_id,
                    expected_fencing_epoch,
                ),
            );
            let _ = reply.send(res);
        }
        WriteCommand::QuarantineInflightOnStartup {
            operation_id,
            reason,
            reply,
        } => {
            let res = observe_fault_result(
                recovery_state,
                writer_journal.quarantine_inflight_on_startup(operation_id, &reason),
            );
            let _ = reply.send(res);
        }
        WriteCommand::ExpireStaleLeasesExcluding {
            now_unix_secs,
            exclude,
            reply,
        } => {
            let res = observe_fault_result(
                recovery_state,
                writer_journal.expire_stale_leases_excluding(now_unix_secs, &exclude),
            );
            let _ = reply.send(res);
        }
        WriteCommand::ExpireStaleLeasesNow { reply } => {
            let res =
                observe_fault_result(recovery_state, writer_journal.expire_stale_leases_now());
            let _ = reply.send(res);
        }
        WriteCommand::ExpireStaleAdmittedExcluding {
            now_unix_secs,
            max_age_secs,
            exclude,
            reply,
        } => {
            let res = observe_fault_result(
                recovery_state,
                writer_journal.expire_stale_admitted_excluding(
                    now_unix_secs,
                    max_age_secs,
                    &exclude,
                ),
            );
            let _ = reply.send(res);
        }
        WriteCommand::ExpireStaleAdmittedNow {
            max_age_secs,
            reply,
        } => {
            let res = observe_fault_result(
                recovery_state,
                writer_journal.expire_stale_admitted_now(max_age_secs),
            );
            let _ = reply.send(res);
        }
        WriteCommand::QuarantineInFlightForStartup {
            operation_id,
            reason,
            reply,
        } => {
            let res = observe_fault_result(
                recovery_state,
                writer_journal.quarantine_in_flight_for_startup(operation_id, &reason),
            );
            let _ = reply.send(res);
        }
        WriteCommand::ReclaimExpiredPreSessionLease {
            operation_id,
            now_unix,
            reclaim_mode,
            reason,
            reply,
        } => {
            let res = observe_fault_result(
                recovery_state,
                writer_journal.reclaim_expired_pre_session_lease(
                    operation_id,
                    now_unix,
                    reclaim_mode,
                    &reason,
                ),
            );
            let _ = reply.send(res);
        }
        WriteCommand::ReconcileToAwaitingReview {
            operation_id,
            proof,
            expected_fencing_epoch,
            response,
            reply,
        } => {
            let res = observe_fault_result(
                recovery_state,
                writer_journal.reconcile_to_awaiting_review(
                    operation_id,
                    &proof,
                    expected_fencing_epoch,
                    response,
                ),
            );
            let _ = reply.send(res);
        }
        WriteCommand::ReconcileToCompleted {
            operation_id,
            proof,
            expected_fencing_epoch,
            response,
            reply,
        } => {
            let res = observe_fault_result(
                recovery_state,
                writer_journal.reconcile_to_completed(
                    operation_id,
                    &proof,
                    expected_fencing_epoch,
                    response,
                ),
            );
            let _ = reply.send(res);
        }
        WriteCommand::ReconcileToFailed {
            operation_id,
            proof,
            expected_fencing_epoch,
            reason,
            reply,
        } => {
            let res = observe_fault_result(
                recovery_state,
                writer_journal.reconcile_to_failed(
                    operation_id,
                    &proof,
                    expected_fencing_epoch,
                    &reason,
                ),
            );
            let _ = reply.send(res);
        }
        WriteCommand::PromoteToCompleted {
            operation_id,
            proof,
            response,
            reply,
        } => {
            let res = observe_fault_result(
                recovery_state,
                writer_journal.promote_to_completed(operation_id, &proof, response),
            );
            let _ = reply.send(res);
        }
        WriteCommand::ImportLegacyJsonFile { legacy_path, reply } => {
            let res = observe_fault_result(
                recovery_state,
                writer_journal.import_legacy_json_file(&legacy_path),
            );
            let _ = reply.send(res);
        }
        WriteCommand::RunWithWriter { task, status } => {
            if let Err(panic_payload) = catch_unwind(AssertUnwindSafe(|| task(writer_journal))) {
                let msg = panic_payload_message(panic_payload);
                let hold = enter_hold(
                    recovery_state,
                    "writer_panic",
                    format!("partial writer failure (panic): {msg}"),
                );
                let _ = status.send(Err(hold_block_error(&hold)));
            } else {
                let _ = status.send(Ok(()));
            }
        }
        WriteCommand::ReconcileWriter { .. } => {}
    }
}

pub(crate) fn run_reader_loop(
    mut reader: SqliteJournalReader,
    read_rx: &mut mpsc::Receiver<ReadCommand>,
    recovery_state: &Mutex<JournalRecoveryState>,
) {
    while let Some(cmd) = read_rx.blocking_recv() {
        match cmd {
            ReadCommand::JournalMode { reply } => {
                let _ = reply.send(observe_fault_result(recovery_state, reader.journal_mode()));
            }
            ReadCommand::GetEntry {
                operation_id,
                reply,
            } => {
                let _ = reply.send(observe_fault_result(
                    recovery_state,
                    reader.get_entry(&operation_id),
                ));
            }
            ReadCommand::GetStatus {
                operation_id,
                reply,
            } => {
                let _ = reply.send(observe_fault_result(
                    recovery_state,
                    reader.get_status(&operation_id),
                ));
            }
            ReadCommand::GetResponse {
                operation_id,
                reply,
            } => {
                let _ = reply.send(observe_fault_result(
                    recovery_state,
                    reader.get_response(&operation_id),
                ));
            }
            ReadCommand::GetRequestPayload {
                operation_id,
                reply,
            } => {
                let _ = reply.send(observe_fault_result(
                    recovery_state,
                    reader.get_request_payload(&operation_id),
                ));
            }
            ReadCommand::ListReconcilable {
                limit,
                after_cursor,
                reply,
            } => {
                let _ = reply.send(observe_fault_result(
                    recovery_state,
                    reader.list_reconcilable(limit, after_cursor),
                ));
            }
            ReadCommand::PendingReconciliationCount { reply } => {
                let _ = reply.send(observe_fault_result(
                    recovery_state,
                    reader.pending_reconciliation_count(),
                ));
            }
            ReadCommand::ReplaceReader { new_reader, reply } => {
                reader = new_reader;
                let _ = reply.send(Ok(()));
            }
        }
    }
}
