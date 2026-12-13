use crate::{AdmissionResult, JournalEntry, JournalError, Status};
use arkhe_jules_core::ContentHash;
use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const DEFAULT_BUSY_TIMEOUT_MS: u64 = 5_000;

/// Explicit forward-only SQLite schema migrations.
const MIGRATIONS: &[(u32, &str, &str)] = &[(
    1,
    "0001_initial_journal_schema",
    r#"
    CREATE TABLE IF NOT EXISTS operations (
        operation_id      TEXT PRIMARY KEY NOT NULL,
        parameters_digest TEXT NOT NULL,
        status            TEXT NOT NULL,
        conflicted        INTEGER NOT NULL DEFAULT 0,
        lease_id          TEXT,
        session_name      TEXT,
        session_url       TEXT,
        failure_reason    TEXT,
        request_payload   BLOB,
        response_payload  BLOB,
        created_at        INTEGER NOT NULL,
        updated_at        INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_operations_status
        ON operations(status)
        WHERE conflicted = 0;
    "#,
)];

fn now_unix_secs() -> i64 {
    Utc::now().timestamp()
}

fn status_to_str(status: Status) -> &'static str {
    match status {
        Status::Admitted => "Admitted",
        Status::InFlight => "InFlight",
        Status::AwaitingReview => "AwaitingReview",
        Status::Completed => "Completed",
        Status::Failed => "Failed",
        Status::ManualReconciliationRequired => "ManualReconciliationRequired",
    }
}

fn str_to_status(raw: &str) -> Result<Status, JournalError> {
    match raw {
        "Admitted" | "Pending" => Ok(Status::Admitted),
        "InFlight" => Ok(Status::InFlight),
        "AwaitingReview" => Ok(Status::AwaitingReview),
        "Completed" => Ok(Status::Completed),
        "Failed" => Ok(Status::Failed),
        "ManualReconciliationRequired" => Ok(Status::ManualReconciliationRequired),
        other => Err(JournalError::Serialization(format!(
            "unknown journal status '{other}'"
        ))),
    }
}

fn decode_hash(hex_str: &str, label: &str) -> Result<ContentHash, JournalError> {
    let bytes = hex::decode(hex_str).map_err(|e| {
        JournalError::Serialization(format!("invalid hex {label} '{hex_str}': {e}"))
    })?;
    let arr: [u8; 32] = bytes.try_into().map_err(|v: Vec<u8>| {
        JournalError::Serialization(format!(
            "{label} '{hex_str}' must be 32 bytes, got {}",
            v.len()
        ))
    })?;
    Ok(ContentHash(arr))
}

struct StoredRow {
    entry: JournalEntry,
    response_payload: Option<Vec<u8>>,
}

fn load_row(tx: &Transaction<'_>, op_hex: &str) -> Result<Option<StoredRow>, JournalError> {
    let mut stmt = tx.prepare(
        "SELECT operation_id, parameters_digest, status, conflicted, lease_id, \
                session_name, session_url, failure_reason, request_payload, response_payload \
         FROM operations WHERE operation_id = ?1",
    )?;
    let row_opt = stmt
        .query_row(params![op_hex], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, Option<String>>(4)?,
                row.get::<_, Option<String>>(5)?,
                row.get::<_, Option<String>>(6)?,
                row.get::<_, Option<String>>(7)?,
                row.get::<_, Option<Vec<u8>>>(8)?,
                row.get::<_, Option<Vec<u8>>>(9)?,
            ))
        })
        .optional()?;

    let Some((
        op_id_hex,
        params_hex,
        status_str,
        conflicted_int,
        lease_id,
        session_name,
        session_url,
        failure_reason,
        request_payload,
        response_payload,
    )) = row_opt
    else {
        return Ok(None);
    };

    Ok(Some(StoredRow {
        entry: JournalEntry {
            operation_id: decode_hash(&op_id_hex, "operation_id")?,
            parameters_digest: decode_hash(&params_hex, "parameters_digest")?,
            status: str_to_status(&status_str)?,
            conflicted: conflicted_int != 0,
            lease_id,
            session_name,
            session_url,
            failure_reason,
            request_payload,
        },
        response_payload,
    }))
}

/// Transactional SQLite journal running in WAL mode with `BEGIN IMMEDIATE` serialization
/// and forward-only schema migrations.
pub struct SqliteJournal {
    path: PathBuf,
    conn: Mutex<Connection>,
}

impl SqliteJournal {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, JournalError> {
        Self::open_with_busy_timeout(path, DEFAULT_BUSY_TIMEOUT_MS)
    }

    pub fn open_with_busy_timeout(
        path: impl Into<PathBuf>,
        busy_timeout_ms: u64,
    ) -> Result<Self, JournalError> {
        let path = path.into();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let mut conn = Connection::open(&path)?;
        conn.pragma_update(None, "busy_timeout", busy_timeout_ms)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;

        Self::run_migrations(&mut conn)?;

        Ok(Self {
            path,
            conn: Mutex::new(conn),
        })
    }

    fn run_migrations(conn: &mut Connection) -> Result<(), JournalError> {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_migrations (
                version    INTEGER PRIMARY KEY NOT NULL,
                name       TEXT NOT NULL,
                applied_at INTEGER NOT NULL
            );",
        )?;

        for &(version, name, sql) in MIGRATIONS {
            let applied: Option<i64> = tx
                .query_row(
                    "SELECT version FROM schema_migrations WHERE version = ?1",
                    params![version],
                    |row| row.get(0),
                )
                .optional()?;
            if applied.is_none() {
                tx.execute_batch(sql)?;
                tx.execute(
                    "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?1, ?2, ?3)",
                    params![version, name, now_unix_secs()],
                )?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn journal_mode(&self) -> Result<String, JournalError> {
        let conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let mode: String = conn.pragma_query_value(None, "journal_mode", |row| row.get(0))?;
        Ok(mode)
    }

    pub fn synchronous_mode(&self) -> Result<i64, JournalError> {
        let conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let mode: i64 = conn.pragma_query_value(None, "synchronous", |row| row.get(0))?;
        Ok(mode)
    }

    pub fn schema_version(&self) -> Result<u32, JournalError> {
        let conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let ver: Option<u32> = conn
            .query_row("SELECT MAX(version) FROM schema_migrations", [], |row| {
                row.get(0)
            })
            .optional()?
            .flatten();
        Ok(ver.unwrap_or(0))
    }

    pub fn admit_operation(
        &self,
        operation_id: ContentHash,
        parameters_digest: ContentHash,
    ) -> Result<AdmissionResult, JournalError> {
        let mut conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let op_hex = operation_id.to_hex();
        let params_hex = parameters_digest.to_hex();
        let now = now_unix_secs();

        let outcome = match load_row(&tx, &op_hex)? {
            None => {
                tx.execute(
                    "INSERT INTO operations \
                     (operation_id, parameters_digest, status, conflicted, created_at, updated_at) \
                     VALUES (?1, ?2, ?3, 0, ?4, ?4)",
                    params![op_hex, params_hex, status_to_str(Status::Admitted), now],
                )?;
                AdmissionResult::New
            }
            Some(row) if row.entry.conflicted => AdmissionResult::Conflict { operation_id },
            Some(row) if row.entry.parameters_digest != parameters_digest => {
                tx.execute(
                    "UPDATE operations SET conflicted = 1, updated_at = ?2 WHERE operation_id = ?1",
                    params![op_hex, now],
                )?;
                AdmissionResult::Conflict { operation_id }
            }
            Some(row) => match row.entry.status {
                Status::Admitted | Status::InFlight => AdmissionResult::InFlight {
                    operation_id,
                    parameters_digest,
                },
                Status::AwaitingReview => AdmissionResult::AwaitingReview {
                    operation_id,
                    parameters_digest,
                    response: row.response_payload.unwrap_or_default(),
                },
                Status::Completed => AdmissionResult::AlreadyCompleted {
                    operation_id,
                    parameters_digest,
                    response: row.response_payload.unwrap_or_default(),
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
            },
        };

        tx.commit()?;
        Ok(outcome)
    }

    pub fn set_request_payload(
        &self,
        operation_id: ContentHash,
        payload: Vec<u8>,
    ) -> Result<(), JournalError> {
        let mut conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let op_hex = operation_id.to_hex();
        let updated = tx.execute(
            "UPDATE operations SET request_payload = ?2, updated_at = ?3 WHERE operation_id = ?1",
            params![op_hex, payload, now_unix_secs()],
        )?;
        if updated == 0 {
            return Err(JournalError::OperationNotFound { operation_id });
        }
        tx.commit()?;
        Ok(())
    }

    /// Atomically transitions `Admitted -> InFlight` with a unique lease token inside `BEGIN IMMEDIATE`.
    pub fn acquire_lease(
        &self,
        operation_id: ContentHash,
        parameters_digest: ContentHash,
        lease_id: &str,
    ) -> Result<(), JournalError> {
        let mut conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let op_hex = operation_id.to_hex();

        let row =
            load_row(&tx, &op_hex)?.ok_or(JournalError::OperationNotFound { operation_id })?;
        if row.entry.conflicted || row.entry.parameters_digest != parameters_digest {
            return Err(JournalError::Conflict { operation_id });
        }
        if row.entry.status != Status::Admitted {
            return Err(JournalError::InvalidTransition {
                operation_id,
                from: row.entry.status,
                to: Status::InFlight,
            });
        }

        tx.execute(
            "UPDATE operations SET status = ?2, lease_id = ?3, updated_at = ?4 \
             WHERE operation_id = ?1 AND status = ?5 AND conflicted = 0",
            params![
                op_hex,
                status_to_str(Status::InFlight),
                lease_id,
                now_unix_secs(),
                status_to_str(Status::Admitted)
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Transactionally persists `session_name` and optional `session_url` for an `InFlight` operation
    /// whose lease token matches `lease_id`.
    pub fn record_session(
        &self,
        operation_id: ContentHash,
        lease_id: &str,
        session_name: &str,
        session_url: Option<&str>,
    ) -> Result<(), JournalError> {
        let mut conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let op_hex = operation_id.to_hex();

        let row =
            load_row(&tx, &op_hex)?.ok_or(JournalError::OperationNotFound { operation_id })?;
        if row.entry.conflicted || row.entry.status != Status::InFlight {
            return Err(JournalError::InvalidTransition {
                operation_id,
                from: row.entry.status,
                to: Status::InFlight,
            });
        }
        if row.entry.lease_id.as_deref() != Some(lease_id) {
            return Err(JournalError::LeaseMismatch { operation_id });
        }

        tx.execute(
            "UPDATE operations SET session_name = ?2, session_url = ?3, updated_at = ?4 \
             WHERE operation_id = ?1",
            params![op_hex, session_name, session_url, now_unix_secs()],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn get_entry(
        &self,
        operation_id: &ContentHash,
    ) -> Result<Option<JournalEntry>, JournalError> {
        let mut conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let tx = conn.transaction()?;
        let row = load_row(&tx, &operation_id.to_hex())?;
        Ok(row.map(|r| r.entry))
    }

    pub fn get_status(&self, operation_id: &ContentHash) -> Result<Option<Status>, JournalError> {
        Ok(self.get_entry(operation_id)?.map(|e| e.status))
    }

    pub fn get_response(
        &self,
        operation_id: &ContentHash,
    ) -> Result<Option<Vec<u8>>, JournalError> {
        let mut conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let tx = conn.transaction()?;
        let row = load_row(&tx, &operation_id.to_hex())?;
        Ok(row.and_then(|r| r.response_payload))
    }

    pub fn list_reconcilable(&self) -> Result<Vec<JournalEntry>, JournalError> {
        let conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let mut stmt = conn.prepare(
            "SELECT operation_id, parameters_digest, status, conflicted, lease_id, \
                    session_name, session_url, failure_reason, request_payload \
             FROM operations \
             WHERE conflicted = 0 AND status IN ('InFlight', 'ManualReconciliationRequired') \
             ORDER BY created_at ASC",
        )?;
        let mut rows = stmt.query([])?;
        let mut entries = Vec::new();
        while let Some(row) = rows.next()? {
            let op_hex: String = row.get(0)?;
            let params_hex: String = row.get(1)?;
            let status_str: String = row.get(2)?;
            let conflicted_int: i64 = row.get(3)?;
            entries.push(JournalEntry {
                operation_id: decode_hash(&op_hex, "operation_id")?,
                parameters_digest: decode_hash(&params_hex, "parameters_digest")?,
                status: str_to_status(&status_str)?,
                conflicted: conflicted_int != 0,
                lease_id: row.get(4)?,
                session_name: row.get(5)?,
                session_url: row.get(6)?,
                failure_reason: row.get(7)?,
                request_payload: row.get(8)?,
            });
        }
        Ok(entries)
    }

    fn transition(
        &self,
        operation_id: ContentHash,
        target: Status,
        response: Option<Vec<u8>>,
        failure_reason: Option<&str>,
    ) -> Result<(), JournalError> {
        let mut conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let op_hex = operation_id.to_hex();

        let row =
            load_row(&tx, &op_hex)?.ok_or(JournalError::OperationNotFound { operation_id })?;
        let allowed_source = matches!(row.entry.status, Status::Admitted | Status::InFlight);
        if row.entry.conflicted || !allowed_source {
            return Err(JournalError::InvalidTransition {
                operation_id,
                from: row.entry.status,
                to: target,
            });
        }

        let new_response = response.or(row.response_payload);
        let new_reason = failure_reason
            .map(ToOwned::to_owned)
            .or(row.entry.failure_reason);

        tx.execute(
            "UPDATE operations SET status = ?2, response_payload = ?3, failure_reason = ?4, updated_at = ?5 \
             WHERE operation_id = ?1",
            params![
                op_hex,
                status_to_str(target),
                new_response,
                new_reason,
                now_unix_secs()
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn mark_awaiting_review(
        &self,
        operation_id: ContentHash,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        self.transition(operation_id, Status::AwaitingReview, Some(response), None)
    }

    pub fn mark_completed(
        &self,
        operation_id: ContentHash,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        self.transition(operation_id, Status::Completed, Some(response), None)
    }

    pub fn mark_failed(&self, operation_id: ContentHash) -> Result<(), JournalError> {
        self.transition(operation_id, Status::Failed, None, None)
    }

    pub fn mark_failed_with_reason(
        &self,
        operation_id: ContentHash,
        reason: &str,
    ) -> Result<(), JournalError> {
        self.transition(operation_id, Status::Failed, None, Some(reason))
    }

    pub fn mark_manual_reconciliation(
        &self,
        operation_id: ContentHash,
    ) -> Result<(), JournalError> {
        self.transition(
            operation_id,
            Status::ManualReconciliationRequired,
            None,
            None,
        )
    }

    pub fn mark_manual_reconciliation_with_reason(
        &self,
        operation_id: ContentHash,
        reason: &str,
    ) -> Result<(), JournalError> {
        self.transition(
            operation_id,
            Status::ManualReconciliationRequired,
            None,
            Some(reason),
        )
    }

    /// Resumes an `InFlight` or `ManualReconciliationRequired` entry with a persisted `session_name`
    /// and matching `lease_id` into `InFlight` for reconciliation verification.
    /// Fails closed if `session_name` is missing.
    pub fn resume_for_reconciliation(
        &self,
        operation_id: ContentHash,
        parameters_digest: ContentHash,
        lease_id: &str,
    ) -> Result<(), JournalError> {
        let mut conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let op_hex = operation_id.to_hex();

        let row =
            load_row(&tx, &op_hex)?.ok_or(JournalError::OperationNotFound { operation_id })?;
        if row.entry.conflicted || row.entry.parameters_digest != parameters_digest {
            return Err(JournalError::Conflict { operation_id });
        }
        if row.entry.session_name.is_none() {
            return Err(JournalError::MissingSessionName { operation_id });
        }
        if row.entry.lease_id.as_deref() != Some(lease_id) {
            return Err(JournalError::LeaseMismatch { operation_id });
        }
        match row.entry.status {
            Status::InFlight => {}
            Status::ManualReconciliationRequired => {
                tx.execute(
                    "UPDATE operations SET status = ?2, updated_at = ?3 WHERE operation_id = ?1",
                    params![op_hex, status_to_str(Status::InFlight), now_unix_secs()],
                )?;
            }
            other => {
                return Err(JournalError::InvalidTransition {
                    operation_id,
                    from: other,
                    to: Status::InFlight,
                });
            }
        }
        tx.commit()?;
        Ok(())
    }

    fn reconcile_transition(
        &self,
        operation_id: ContentHash,
        target: Status,
        response: Option<Vec<u8>>,
        failure_reason: Option<&str>,
    ) -> Result<(), JournalError> {
        let mut conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let op_hex = operation_id.to_hex();

        let row =
            load_row(&tx, &op_hex)?.ok_or(JournalError::OperationNotFound { operation_id })?;
        if row.entry.conflicted
            || !matches!(
                row.entry.status,
                Status::InFlight | Status::ManualReconciliationRequired
            )
        {
            return Err(JournalError::InvalidTransition {
                operation_id,
                from: row.entry.status,
                to: target,
            });
        }
        if row.entry.session_name.is_none() {
            return Err(JournalError::MissingSessionName { operation_id });
        }

        let new_response = response.or(row.response_payload);
        let new_reason = failure_reason
            .map(ToOwned::to_owned)
            .or(row.entry.failure_reason);

        tx.execute(
            "UPDATE operations SET status = ?2, response_payload = ?3, failure_reason = ?4, updated_at = ?5 \
             WHERE operation_id = ?1",
            params![
                op_hex,
                status_to_str(target),
                new_response,
                new_reason,
                now_unix_secs()
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn reconcile_to_awaiting_review(
        &self,
        operation_id: ContentHash,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        self.reconcile_transition(operation_id, Status::AwaitingReview, Some(response), None)
    }

    pub fn reconcile_to_completed(
        &self,
        operation_id: ContentHash,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        self.reconcile_transition(operation_id, Status::Completed, Some(response), None)
    }

    pub fn reconcile_to_failed(
        &self,
        operation_id: ContentHash,
        reason: &str,
    ) -> Result<(), JournalError> {
        self.reconcile_transition(operation_id, Status::Failed, None, Some(reason))
    }

    /// Promotes an `AwaitingReview` operation to `Completed` after post-execution review approval.
    pub fn promote_to_completed(
        &self,
        operation_id: ContentHash,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        let mut conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let op_hex = operation_id.to_hex();

        let row =
            load_row(&tx, &op_hex)?.ok_or(JournalError::OperationNotFound { operation_id })?;
        if row.entry.conflicted || row.entry.status != Status::AwaitingReview {
            return Err(JournalError::InvalidTransition {
                operation_id,
                from: row.entry.status,
                to: Status::Completed,
            });
        }

        tx.execute(
            "UPDATE operations SET status = ?2, response_payload = ?3, updated_at = ?4 \
             WHERE operation_id = ?1",
            params![
                op_hex,
                status_to_str(Status::Completed),
                response,
                now_unix_secs()
            ],
        )?;
        tx.commit()?;
        Ok(())
    }
}
