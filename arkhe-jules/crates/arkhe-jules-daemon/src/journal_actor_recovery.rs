//! Protocolo de reconciliação de `HOLD` e quarentena OOD do ator de journal SQLite.
//!
//! Este módulo isola `AsyncSqliteJournal::reconcile_from_hold` e os auxiliares de
//! reinstalação verificada do writer e dos leitores WAL, preservando a atomicidade
//! da quarentena L10 de linhas `Status::InFlight` e a disciplina fail-closed.

use crate::journal_actor::AsyncSqliteJournal;
use crate::journal_actor_commands::{
    channel_closed_err, enter_hold, JournalRecoveryState, ReadCommand, WriteCommand,
};
use crate::journal_actor_workers::{
    quarantine_stranded_in_flight_rows, reopen_and_verify_journal, spawn_writer_thread,
};
use arkhe_jules_core::ContentHash;
use arkhe_jules_journal::{JournalError, SqliteJournal, SqliteJournalReader};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tokio::sync::{mpsc, oneshot};

impl AsyncSqliteJournal {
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
}
