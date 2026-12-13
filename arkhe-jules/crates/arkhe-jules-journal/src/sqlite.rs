use crate::{AdmissionResult, JournalEntry, JournalError, Status};
use arkhe_jules_core::ContentHash;
use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const DEFAULT_BUSY_TIMEOUT_MS: u64 = 5_000;
pub const DEFAULT_LEASE_TTL_SECS: i64 = 300;

/// Explicit forward-only SQLite schema migrations.
const MIGRATIONS: &[(u32, &str, &str)] = &[
    (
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
    ),
    (
        2,
        "0002_add_lease_expires_at",
        r#"
    ALTER TABLE operations ADD COLUMN lease_expires_at INTEGER;
    CREATE INDEX IF NOT EXISTS idx_operations_inflight_expiry
        ON operations(lease_expires_at)
        WHERE status = 'InFlight' AND session_name IS NULL AND conflicted = 0;
    "#,
    ),
];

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
    updated_at: i64,
}

fn load_row(tx: &Transaction<'_>, op_hex: &str) -> Result<Option<StoredRow>, JournalError> {
    let mut stmt = tx.prepare(
        "SELECT operation_id, parameters_digest, status, conflicted, lease_id, \
                lease_expires_at, session_name, session_url, failure_reason, request_payload, \
                response_payload, updated_at \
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
                row.get::<_, Option<i64>>(5)?,
                row.get::<_, Option<String>>(6)?,
                row.get::<_, Option<String>>(7)?,
                row.get::<_, Option<String>>(8)?,
                row.get::<_, Option<Vec<u8>>>(9)?,
                row.get::<_, Option<Vec<u8>>>(10)?,
                row.get::<_, i64>(11)?,
            ))
        })
        .optional()?;

    let Some((
        op_id_hex,
        params_hex,
        status_str,
        conflicted_int,
        lease_id,
        lease_expires_at,
        session_name,
        session_url,
        failure_reason,
        request_payload,
        response_payload,
        updated_at,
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
            lease_expires_at,
            session_name,
            session_url,
            failure_reason,
            request_payload,
        },
        response_payload,
        updated_at,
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

    /// Write-once persistence of the canonical `request_payload` while in `Admitted` state.
    pub fn set_request_payload(
        &self,
        operation_id: ContentHash,
        payload: Vec<u8>,
    ) -> Result<(), JournalError> {
        let mut conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let op_hex = operation_id.to_hex();
        let row =
            load_row(&tx, &op_hex)?.ok_or(JournalError::OperationNotFound { operation_id })?;
        if row.entry.conflicted || row.entry.request_payload.is_some() {
            return Err(JournalError::Conflict { operation_id });
        }
        if row.entry.status != Status::Admitted {
            return Err(JournalError::InvalidTransition {
                operation_id,
                from: row.entry.status,
                to: Status::Admitted,
            });
        }
        let updated = tx.execute(
            "UPDATE operations SET request_payload = ?2, updated_at = ?3 \
             WHERE operation_id = ?1 AND status = ?4 AND request_payload IS NULL AND conflicted = 0",
            params![
                op_hex,
                payload,
                now_unix_secs(),
                status_to_str(Status::Admitted)
            ],
        )?;
        if updated == 0 {
            return Err(JournalError::Conflict { operation_id });
        }
        tx.commit()?;
        Ok(())
    }

    /// Aborts an `Admitted` operation before lease acquisition (transitions `Admitted -> Failed`).
    pub fn abort_admitted(
        &self,
        operation_id: ContentHash,
        reason: Option<&str>,
    ) -> Result<(), JournalError> {
        let mut conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let op_hex = operation_id.to_hex();
        let row =
            load_row(&tx, &op_hex)?.ok_or(JournalError::OperationNotFound { operation_id })?;
        if row.entry.conflicted || row.entry.status != Status::Admitted {
            return Err(JournalError::InvalidTransition {
                operation_id,
                from: row.entry.status,
                to: Status::Failed,
            });
        }
        let new_reason = reason.map(ToOwned::to_owned).or(row.entry.failure_reason);
        tx.execute(
            "UPDATE operations SET status = ?2, failure_reason = ?3, updated_at = ?4 \
             WHERE operation_id = ?1 AND status = ?5 AND conflicted = 0",
            params![
                op_hex,
                status_to_str(Status::Failed),
                new_reason,
                now_unix_secs(),
                status_to_str(Status::Admitted)
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Atomically transitions `Admitted -> InFlight` with a unique lease token and default TTL
    /// inside `BEGIN IMMEDIATE`.
    pub fn acquire_lease(
        &self,
        operation_id: ContentHash,
        parameters_digest: ContentHash,
        lease_id: &str,
    ) -> Result<(), JournalError> {
        self.acquire_lease_with_ttl(
            operation_id,
            parameters_digest,
            lease_id,
            DEFAULT_LEASE_TTL_SECS,
        )
    }

    /// Atomically transitions `Admitted -> InFlight` with a unique lease token and explicit TTL
    /// inside `BEGIN IMMEDIATE`.
    pub fn acquire_lease_with_ttl(
        &self,
        operation_id: ContentHash,
        parameters_digest: ContentHash,
        lease_id: &str,
        ttl_secs: i64,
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

        let now = now_unix_secs();
        let expires_at = now.saturating_add(ttl_secs.max(0));

        tx.execute(
            "UPDATE operations SET status = ?2, lease_id = ?3, lease_expires_at = ?4, updated_at = ?5 \
             WHERE operation_id = ?1 AND status = ?6 AND conflicted = 0",
            params![
                op_hex,
                status_to_str(Status::InFlight),
                lease_id,
                expires_at,
                now,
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
                    lease_expires_at, session_name, session_url, failure_reason, request_payload \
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
                lease_expires_at: row.get(5)?,
                session_name: row.get(6)?,
                session_url: row.get(7)?,
                failure_reason: row.get(8)?,
                request_payload: row.get(9)?,
            });
        }
        Ok(entries)
    }

    fn transition(
        &self,
        operation_id: ContentHash,
        lease_id: &str,
        target: Status,
        response: Option<Vec<u8>>,
        failure_reason: Option<&str>,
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
                to: target,
            });
        }
        if row.entry.lease_id.as_deref() != Some(lease_id) {
            return Err(JournalError::LeaseMismatch { operation_id });
        }

        let new_response = response.or(row.response_payload);
        let new_reason = failure_reason
            .map(ToOwned::to_owned)
            .or(row.entry.failure_reason);

        tx.execute(
            "UPDATE operations SET status = ?2, response_payload = ?3, failure_reason = ?4, \
                    lease_expires_at = NULL, updated_at = ?5 \
             WHERE operation_id = ?1 AND status = ?6 AND lease_id = ?7 AND conflicted = 0",
            params![
                op_hex,
                status_to_str(target),
                new_response,
                new_reason,
                now_unix_secs(),
                status_to_str(Status::InFlight),
                lease_id
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn mark_awaiting_review(
        &self,
        operation_id: ContentHash,
        lease_id: &str,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        self.transition(
            operation_id,
            lease_id,
            Status::AwaitingReview,
            Some(response),
            None,
        )
    }

    pub fn mark_completed(
        &self,
        operation_id: ContentHash,
        lease_id: &str,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        self.transition(
            operation_id,
            lease_id,
            Status::Completed,
            Some(response),
            None,
        )
    }

    pub fn mark_failed(
        &self,
        operation_id: ContentHash,
        lease_id: &str,
    ) -> Result<(), JournalError> {
        self.transition(operation_id, lease_id, Status::Failed, None, None)
    }

    pub fn mark_failed_with_reason(
        &self,
        operation_id: ContentHash,
        lease_id: &str,
        reason: &str,
    ) -> Result<(), JournalError> {
        self.transition(operation_id, lease_id, Status::Failed, None, Some(reason))
    }

    pub fn mark_manual_reconciliation(
        &self,
        operation_id: ContentHash,
        lease_id: &str,
    ) -> Result<(), JournalError> {
        self.transition(
            operation_id,
            lease_id,
            Status::ManualReconciliationRequired,
            None,
            None,
        )
    }

    pub fn mark_manual_reconciliation_with_reason(
        &self,
        operation_id: ContentHash,
        lease_id: &str,
        reason: &str,
    ) -> Result<(), JournalError> {
        self.transition(
            operation_id,
            lease_id,
            Status::ManualReconciliationRequired,
            None,
            Some(reason),
        )
    }

    /// Transactionally reclaims an expired `InFlight` lease that crashed before `record_session`
    /// (`session_name IS NULL`), rolling it back to `Admitted` (if `rollback_to_admitted` is true)
    /// or `Failed` (otherwise) instead of deadlocking permanently with `MissingSessionName`.
    /// Returns `Ok(true)` if the row was reclaimed, or `Ok(false)` if not eligible / not yet expired.
    pub fn reclaim_expired_pre_session_lease(
        &self,
        operation_id: ContentHash,
        now_unix: i64,
        rollback_to_admitted: bool,
        reason: &str,
    ) -> Result<bool, JournalError> {
        let mut conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let op_hex = operation_id.to_hex();

        let row =
            load_row(&tx, &op_hex)?.ok_or(JournalError::OperationNotFound { operation_id })?;
        if row.entry.conflicted {
            return Err(JournalError::Conflict { operation_id });
        }
        if row.entry.status != Status::InFlight || row.entry.session_name.is_some() {
            return Ok(false);
        }

        let effective_expiry = row
            .entry
            .lease_expires_at
            .unwrap_or_else(|| row.updated_at.saturating_add(DEFAULT_LEASE_TTL_SECS));
        if now_unix < effective_expiry {
            return Ok(false);
        }

        if rollback_to_admitted {
            tx.execute(
                "UPDATE operations SET status = ?2, lease_id = NULL, lease_expires_at = NULL, \
                        failure_reason = ?3, updated_at = ?4 \
                 WHERE operation_id = ?1 AND status = ?5 AND session_name IS NULL AND conflicted = 0",
                params![
                    op_hex,
                    status_to_str(Status::Admitted),
                    reason,
                    now_unix,
                    status_to_str(Status::InFlight),
                ],
            )?;
        } else {
            tx.execute(
                "UPDATE operations SET status = ?2, lease_expires_at = NULL, \
                        failure_reason = ?3, updated_at = ?4 \
                 WHERE operation_id = ?1 AND status = ?5 AND session_name IS NULL AND conflicted = 0",
                params![
                    op_hex,
                    status_to_str(Status::Failed),
                    reason,
                    now_unix,
                    status_to_str(Status::InFlight),
                ],
            )?;
        }
        tx.commit()?;
        Ok(true)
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
        lease_id: &str,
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
        if row.entry.lease_id.as_deref() != Some(lease_id) {
            return Err(JournalError::LeaseMismatch { operation_id });
        }
        if row.entry.session_name.is_none() {
            return Err(JournalError::MissingSessionName { operation_id });
        }

        let new_response = response.or(row.response_payload);
        let new_reason = failure_reason
            .map(ToOwned::to_owned)
            .or(row.entry.failure_reason);

        tx.execute(
            "UPDATE operations SET status = ?2, response_payload = ?3, failure_reason = ?4, \
                    lease_expires_at = NULL, updated_at = ?5 \
             WHERE operation_id = ?1 AND lease_id = ?6 AND conflicted = 0",
            params![
                op_hex,
                status_to_str(target),
                new_response,
                new_reason,
                now_unix_secs(),
                lease_id
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn reconcile_to_awaiting_review(
        &self,
        operation_id: ContentHash,
        lease_id: &str,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        self.reconcile_transition(
            operation_id,
            lease_id,
            Status::AwaitingReview,
            Some(response),
            None,
        )
    }

    pub fn reconcile_to_completed(
        &self,
        operation_id: ContentHash,
        lease_id: &str,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        self.reconcile_transition(
            operation_id,
            lease_id,
            Status::Completed,
            Some(response),
            None,
        )
    }

    pub fn reconcile_to_failed(
        &self,
        operation_id: ContentHash,
        lease_id: &str,
        reason: &str,
    ) -> Result<(), JournalError> {
        self.reconcile_transition(operation_id, lease_id, Status::Failed, None, Some(reason))
    }

    /// Promotes an `AwaitingReview` operation to `Completed` after post-execution review approval,
    /// requiring a matching `lease_id`.
    pub fn promote_to_completed(
        &self,
        operation_id: ContentHash,
        lease_id: &str,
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
        if row.entry.lease_id.as_deref() != Some(lease_id) {
            return Err(JournalError::LeaseMismatch { operation_id });
        }

        tx.execute(
            "UPDATE operations SET status = ?2, response_payload = ?3, updated_at = ?4 \
             WHERE operation_id = ?1 AND status = ?5 AND lease_id = ?6 AND conflicted = 0",
            params![
                op_hex,
                status_to_str(Status::Completed),
                response,
                now_unix_secs(),
                status_to_str(Status::AwaitingReview),
                lease_id
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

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
                let status_str = status_to_str(entry.status);
                let conflicted_int = i64::from(entry.conflicted);
                let changed = tx.execute(
                    "INSERT OR IGNORE INTO operations \
                     (operation_id, parameters_digest, status, conflicted, lease_id, \
                      session_name, session_url, failure_reason, request_payload, \
                      response_payload, created_at, updated_at) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?11)",
                    params![
                        op_hex,
                        params_hex,
                        status_str,
                        conflicted_int,
                        entry.lease_id,
                        entry.session_name,
                        entry.session_url,
                        entry.failure_reason,
                        entry.request_payload,
                        entry.response,
                        now,
                    ],
                )?;
                if changed > 0 {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FileJournal;

    fn temp_path(label: &str) -> PathBuf {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "arkhe-jules-sqlite-unit-{label}-{}-{seq}",
            std::process::id()
        ))
    }

    #[test]
    fn import_legacy_json_file_is_atomic_preserves_entries_and_creates_backup() {
        let legacy_path = temp_path("legacy.json");
        let sqlite_path = temp_path("unified.db");

        let op_completed = ContentHash::hash(b"legacy-completed");
        let op_inflight = ContentHash::hash(b"legacy-inflight");
        let params = ContentHash::hash(b"legacy-params");

        {
            let legacy = FileJournal::open(&legacy_path).unwrap();
            legacy.admit_operation(op_completed, params).unwrap();
            legacy
                .acquire_lease(op_completed, params, "lease-legacy-completed")
                .unwrap();
            legacy
                .record_session_metadata(
                    op_completed,
                    "lease-legacy-completed",
                    "sessions/legacy-1".to_string(),
                    Some("https://jules/1".to_string()),
                )
                .unwrap();
            legacy
                .mark_completed(
                    op_completed,
                    "lease-legacy-completed",
                    b"{\"ok\":true}".to_vec(),
                )
                .unwrap();

            legacy.admit_operation(op_inflight, params).unwrap();
            legacy
                .acquire_lease(op_inflight, params, "lease-legacy")
                .unwrap();
            legacy
                .record_session_metadata(
                    op_inflight,
                    "lease-legacy",
                    "sessions/legacy-2".to_string(),
                    None,
                )
                .unwrap();
        }

        let sqlite = SqliteJournal::open(&sqlite_path).unwrap();
        assert_eq!(sqlite.journal_mode().unwrap(), "wal");
        assert_eq!(sqlite.synchronous_mode().unwrap(), 2);

        let report = sqlite.import_legacy_json_file(&legacy_path).unwrap();
        assert_eq!(report.imported, 2);
        assert_eq!(report.skipped, 0);
        let backup = report.backup_path.expect("backup path should be returned");
        assert!(backup.exists(), "backup file must exist");
        assert!(
            !legacy_path.exists(),
            "original legacy JSON must be renamed to backup"
        );

        let completed_entry = sqlite.get_entry(&op_completed).unwrap().unwrap();
        assert_eq!(completed_entry.status, Status::Completed);
        assert_eq!(
            completed_entry.session_name.as_deref(),
            Some("sessions/legacy-1")
        );
        assert!(matches!(
            sqlite.admit_operation(op_completed, params).unwrap(),
            AdmissionResult::AlreadyCompleted { response, .. } if response == b"{\"ok\":true}"
        ));

        let inflight_entry = sqlite.get_entry(&op_inflight).unwrap().unwrap();
        assert_eq!(inflight_entry.status, Status::InFlight);
        assert_eq!(
            inflight_entry.session_name.as_deref(),
            Some("sessions/legacy-2")
        );

        // Re-running when legacy file no longer exists is a safe no-op.
        let noop = sqlite.import_legacy_json_file(&legacy_path).unwrap();
        assert_eq!(noop.imported, 0);
        assert_eq!(noop.skipped, 0);
        assert!(noop.backup_path.is_none());

        let _ = fs::remove_file(&backup);
        let _ = fs::remove_file(format!("{}.lock", legacy_path.display()));
        let _ = fs::remove_file(&sqlite_path);
        let _ = fs::remove_file(format!("{}-wal", sqlite_path.display()));
        let _ = fs::remove_file(format!("{}-shm", sqlite_path.display()));
    }
}
