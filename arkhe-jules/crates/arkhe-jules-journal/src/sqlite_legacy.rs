//! Ponte de importação legada de `FileJournal` JSON, retenção de payloads e armazenamento
//! durável `SqliteEvidenceStore`.

use crate::sqlite::{now_unix_secs, record_event, status_to_str, SqliteJournal};
use crate::sqlite_export::{
    export_chained_journal_from_conn, ChainedJournalExportBundle, DeterministicJournalExport,
    OperationPayloadRetention, REDACTED_TTL_EXPIRED_MARKER,
};
use crate::{JournalError, Status};
use arkhe_jules_core::ContentHash;
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

impl SqliteJournal {
    /// Atomically imports entries from a legacy `FileJournal` JSON file into this `SqliteJournal`
    /// inside a single `BEGIN IMMEDIATE` transaction, then renames the legacy JSON file as a backup.
    ///
    /// Existing rows in SQLite are preserved (`INSERT OR IGNORE`) so repeated or partial upgrades
    /// remain idempotent. If `legacy_json_path` does not exist, returns an empty report.
    pub fn import_legacy_json_file(
        &self,
        legacy_json_path: &Path,
    ) -> Result<LegacyImportReport, JournalError> {
        if !legacy_json_path.exists() {
            return Ok(LegacyImportReport {
                imported: 0,
                skipped: 0,
                backup_path: None,
            });
        }

        let entries = crate::load_entries_from_disk(legacy_json_path)?;
        let now = now_unix_secs();

        let (imported, skipped) = {
            let mut conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let mut imported = 0usize;
            let mut skipped = 0usize;

            for (operation_id, entry) in entries {
                let op_hex = operation_id.to_hex();
                let params_hex = entry.parameters_digest.to_hex();
                let normalized_status =
                    if entry.status == Status::InFlight && entry.session_name.is_none() {
                        Status::Leased
                    } else {
                        entry.status
                    };
                let lease_expires_at = if normalized_status == Status::Leased {
                    entry.lease_expires_at.or(Some(now))
                } else {
                    entry.lease_expires_at
                };
                let admitted_expires_at = if normalized_status == Status::Admitted {
                    entry.admitted_expires_at.or(Some(now))
                } else {
                    entry.admitted_expires_at
                };
                let fencing_epoch_i64 = i64::try_from(entry.fencing_epoch).unwrap_or(0);
                let status_str = status_to_str(normalized_status);
                let conflicted_int = i64::from(entry.conflicted);
                let policy_hex = entry.policy_digest.as_ref().map(ContentHash::to_hex);
                let clearance_hex = entry
                    .safety_clearance_hash
                    .as_ref()
                    .map(ContentHash::to_hex);
                let evidence_hex = entry
                    .pre_dispatch_evidence_digest
                    .as_ref()
                    .map(ContentHash::to_hex);
                let changed = tx.execute(
                    "INSERT OR IGNORE INTO operations \
                     (operation_id, parameters_digest, status, conflicted, lease_id, \
                      lease_expires_at, policy_digest, safety_clearance_hash, \
                      pre_dispatch_evidence_digest, \
                      session_name, session_url, failure_reason, request_payload, \
                      response_payload, admitted_expires_at, reconcile_owner_id, \
                      reconcile_lease_expires_at, fencing_epoch, effect_reversibility, created_at, updated_at) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?20)",
                    params![
                        op_hex,
                        params_hex,
                        status_str,
                        conflicted_int,
                        entry.lease_id,
                        lease_expires_at,
                        policy_hex,
                        clearance_hex,
                        evidence_hex,
                        entry.session_name,
                        entry.session_url,
                        entry.failure_reason,
                        entry.request_payload,
                        entry.response,
                        admitted_expires_at,
                        entry.reconcile_owner_id,
                        entry.reconcile_lease_expires_at,
                        fencing_epoch_i64,
                        entry.effect_reversibility.as_str(),
                        now,
                    ],
                )?;
                if changed > 0 {
                    record_event(
                        &tx,
                        &op_hex,
                        None,
                        normalized_status,
                        entry.lease_id.as_deref(),
                        entry.policy_digest.as_ref(),
                        entry.safety_clearance_hash.as_ref(),
                        entry.pre_dispatch_evidence_digest.as_ref(),
                        Some("imported_legacy_json"),
                        entry.effect_reversibility,
                        None,
                        now,
                    )?;
                    imported += 1;
                } else {
                    skipped += 1;
                }
            }

            tx.commit()?;
            (imported, skipped)
        };

        let backup_path = next_backup_path(legacy_json_path);
        fs::rename(legacy_json_path, &backup_path)?;

        Ok(LegacyImportReport {
            imported,
            skipped,
            backup_path: Some(backup_path),
        })
    }

    /// Appends an immutable evidence record into `evidence_records` using
    /// `TransactionBehavior::Immediate`. Existing records are preserved verbatim
    /// (`INSERT OR IGNORE`) and return `Ok(false)`.
    pub fn insert_evidence_record(
        &self,
        evidence_hash: &ContentHash,
        payload: &[u8],
    ) -> Result<bool, JournalError> {
        let mut conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let hash_hex = evidence_hash.to_hex();
        let now = now_unix_secs();
        let changed = tx.execute(
            "INSERT OR IGNORE INTO evidence_records (evidence_hash, payload, created_at) \
             VALUES (?1, ?2, ?3)",
            params![hash_hex, payload, now],
        )?;
        tx.commit()?;
        Ok(changed > 0)
    }

    /// Reads an immutable evidence payload from `evidence_records`.
    pub fn get_evidence_record(
        &self,
        evidence_hash: &ContentHash,
    ) -> Result<Option<Vec<u8>>, JournalError> {
        let conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let hash_hex = evidence_hash.to_hex();
        let mut stmt =
            conn.prepare("SELECT payload FROM evidence_records WHERE evidence_hash = ?1")?;
        let payload = stmt
            .query_row(params![hash_hex], |row| row.get::<_, Vec<u8>>(0))
            .optional()?;
        Ok(payload)
    }

    /// Substitui `request_payload` e `response_payload` expirados na tabela `operations`
    /// pelo marcador determinístico [`REDACTED_TTL_EXPIRED_MARKER`], preservando metadados,
    /// hashes de auditoria e a trilha append-only (`journal_events` e `evidence_records`).
    ///
    /// # Invariante Fail-Closed
    /// Apenas operações em estados terminais (`Status::Completed | Status::Failed`) são elegíveis
    /// à redação por TTL; operações em estados não terminais (`Status::Admitted`, `Status::Leased`,
    /// `Status::InFlight`, `Status::AwaitingReview` e `Status::ManualReconciliationRequired`)
    /// permanecem intactas.
    pub fn purge_expired_operation_payloads(
        &self,
        retention_secs: i64,
        now_unix: i64,
    ) -> Result<usize, JournalError> {
        if retention_secs < 0 {
            return Err(JournalError::Serialization(format!(
                "retention_secs não pode ser negativo: {retention_secs}"
            )));
        }

        let cutoff = now_unix.saturating_sub(retention_secs);
        let mut conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let changed = tx.execute(
            "UPDATE operations \
                SET request_payload = CASE \
                        WHEN request_payload IS NOT NULL AND request_payload != ?1 THEN ?1 \
                        ELSE request_payload \
                    END, \
                    response_payload = CASE \
                        WHEN response_payload IS NOT NULL AND response_payload != ?1 THEN ?1 \
                        ELSE response_payload \
                    END \
              WHERE updated_at <= ?2 \
                AND status IN (?3, ?4) \
                AND ( \
                    (request_payload IS NOT NULL AND request_payload != ?1) \
                    OR (response_payload IS NOT NULL AND response_payload != ?1) \
                )",
            params![
                REDACTED_TTL_EXPIRED_MARKER,
                cutoff,
                status_to_str(Status::Completed),
                status_to_str(Status::Failed),
            ],
        )?;
        tx.commit()?;
        Ok(changed)
    }
}

/// Summary of a one-time legacy `FileJournal` JSON import into `SqliteJournal`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyImportReport {
    pub imported: usize,
    pub skipped: usize,
    pub backup_path: Option<PathBuf>,
}

fn next_backup_path(legacy_path: &Path) -> PathBuf {
    let mut base = legacy_path.as_os_str().to_os_string();
    base.push(".bak");
    let candidate = PathBuf::from(&base);
    if !candidate.exists() {
        return candidate;
    }
    let ts = now_unix_secs();
    for seq in 0u64.. {
        let mut alt = legacy_path.as_os_str().to_os_string();
        alt.push(format!(".bak.{ts}.{seq}"));
        let path = PathBuf::from(alt);
        if !path.exists() {
            return path;
        }
    }
    unreachable!("unbounded sequence always yields an unused backup path")
}

impl OperationPayloadRetention for SqliteJournal {
    fn purge_expired_operation_payloads(
        &self,
        retention_secs: i64,
        now_unix: i64,
    ) -> Result<usize, JournalError> {
        SqliteJournal::purge_expired_operation_payloads(self, retention_secs, now_unix)
    }
}

impl DeterministicJournalExport for SqliteJournal {
    fn export_chained_journal(&self) -> Result<ChainedJournalExportBundle, JournalError> {
        let conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        export_chained_journal_from_conn(&conn)
    }

    fn export_chained_journal_bytes(&self) -> Result<Vec<u8>, JournalError> {
        self.export_chained_journal()?.to_canonical_bytes()
    }
}

/// Durable, append-only SQLite-backed evidence store backed by the `evidence_records` table
/// created in migration `0005_durable_evidence_store`.
#[derive(Clone)]
pub struct SqliteEvidenceStore {
    journal: Arc<SqliteJournal>,
}

impl SqliteEvidenceStore {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, JournalError> {
        Ok(Self {
            journal: Arc::new(SqliteJournal::open(path)?),
        })
    }

    pub fn from_journal(journal: Arc<SqliteJournal>) -> Self {
        Self { journal }
    }

    pub fn path(&self) -> &Path {
        self.journal.path()
    }

    pub fn insert_raw(
        &self,
        evidence_hash: &ContentHash,
        payload: &[u8],
    ) -> Result<bool, JournalError> {
        self.journal.insert_evidence_record(evidence_hash, payload)
    }

    pub fn get_raw(&self, evidence_hash: &ContentHash) -> Result<Option<Vec<u8>>, JournalError> {
        self.journal.get_evidence_record(evidence_hash)
    }
}
