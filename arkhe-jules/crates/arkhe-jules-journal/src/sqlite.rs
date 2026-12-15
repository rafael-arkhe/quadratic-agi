use crate::{is_valid_transition, AdmissionResult, JournalEntry, JournalError, LeaseToken, Status};
use arkhe_jules_core::ContentHash;
use chrono::Utc;
use rusqlite::{
    params, Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const DEFAULT_BUSY_TIMEOUT_MS: u64 = 5_000;
pub const DEFAULT_LEASE_TTL_SECS: i64 = 300;
pub const DEFAULT_ADMITTED_TTL_SECS: i64 = 300;
pub const DEFAULT_ADMISSION_TTL_SECS: i64 = DEFAULT_ADMITTED_TTL_SECS;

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
        "0002_signed_leases_and_audit_events",
        r#"
    ALTER TABLE operations ADD COLUMN lease_expires_at INTEGER;
    ALTER TABLE operations ADD COLUMN policy_digest TEXT;
    ALTER TABLE operations ADD COLUMN safety_clearance_hash TEXT;

    UPDATE operations
       SET status = 'Leased',
           lease_expires_at = COALESCE(lease_expires_at, updated_at)
     WHERE status = 'InFlight' AND session_name IS NULL;

    CREATE INDEX IF NOT EXISTS idx_operations_leased_expiry
        ON operations(lease_expires_at)
        WHERE status = 'Leased' AND conflicted = 0;

    CREATE TABLE IF NOT EXISTS journal_events (
        id                    INTEGER PRIMARY KEY AUTOINCREMENT,
        operation_id          TEXT NOT NULL,
        from_status           TEXT,
        to_status             TEXT NOT NULL,
        lease_id              TEXT,
        policy_digest         TEXT,
        safety_clearance_hash TEXT,
        reason                TEXT,
        created_at            INTEGER NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_journal_events_operation_id
        ON journal_events(operation_id, id);

    CREATE TRIGGER IF NOT EXISTS trg_journal_events_no_update
    BEFORE UPDATE ON journal_events
    BEGIN
        SELECT RAISE(ABORT, 'journal_events is append-only');
    END;

    CREATE TRIGGER IF NOT EXISTS trg_journal_events_no_delete
    BEFORE DELETE ON journal_events
    BEGIN
        SELECT RAISE(ABORT, 'journal_events is append-only');
    END;
    "#,
    ),
    (
        3,
        "0003_pre_dispatch_evidence_digest",
        r#"
    ALTER TABLE operations ADD COLUMN pre_dispatch_evidence_digest TEXT;
    ALTER TABLE journal_events ADD COLUMN pre_dispatch_evidence_digest TEXT;
    "#,
    ),
];

/// Immutable append-only audit record stored in `journal_events` for every state transition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalEvent {
    pub id: i64,
    pub operation_id: ContentHash,
    pub from_status: Option<Status>,
    pub to_status: Status,
    pub lease_id: Option<String>,
    pub policy_digest: Option<ContentHash>,
    pub safety_clearance_hash: Option<ContentHash>,
    pub pre_dispatch_evidence_digest: Option<ContentHash>,
    pub reason: Option<String>,
    pub created_at: i64,
}

fn now_unix_secs() -> i64 {
    Utc::now().timestamp()
}

fn status_to_str(status: Status) -> &'static str {
    match status {
        Status::Admitted => "Admitted",
        Status::Leased => "Leased",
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
        "Leased" => Ok(Status::Leased),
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

fn decode_opt_hash(
    hex_opt: Option<String>,
    label: &str,
) -> Result<Option<ContentHash>, JournalError> {
    hex_opt.map(|h| decode_hash(&h, label)).transpose()
}

#[allow(clippy::too_many_arguments)]
fn record_event(
    tx: &Transaction<'_>,
    op_hex: &str,
    from_status: Option<Status>,
    to_status: Status,
    lease_id: Option<&str>,
    policy_digest: Option<&ContentHash>,
    safety_clearance_hash: Option<&ContentHash>,
    pre_dispatch_evidence_digest: Option<&ContentHash>,
    reason: Option<&str>,
    created_at: i64,
) -> Result<(), JournalError> {
    let policy_hex = policy_digest.map(ContentHash::to_hex);
    let clearance_hex = safety_clearance_hash.map(ContentHash::to_hex);
    let evidence_hex = pre_dispatch_evidence_digest.map(ContentHash::to_hex);
    tx.execute(
        "INSERT INTO journal_events \
         (operation_id, from_status, to_status, lease_id, policy_digest, safety_clearance_hash, pre_dispatch_evidence_digest, reason, created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            op_hex,
            from_status.map(status_to_str),
            status_to_str(to_status),
            lease_id,
            policy_hex,
            clearance_hex,
            evidence_hex,
            reason,
            created_at,
        ],
    )?;
    Ok(())
}

struct StoredRow {
    entry: JournalEntry,
    response_payload: Option<Vec<u8>>,
    updated_at: i64,
}

fn load_row(conn: &Connection, op_hex: &str) -> Result<Option<StoredRow>, JournalError> {
    let mut stmt = conn.prepare(
        "SELECT operation_id, parameters_digest, status, conflicted, lease_id, \
                lease_expires_at, policy_digest, safety_clearance_hash, \
                pre_dispatch_evidence_digest, \
                session_name, session_url, failure_reason, request_payload, response_payload, \
                updated_at \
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
                row.get::<_, Option<String>>(9)?,
                row.get::<_, Option<String>>(10)?,
                row.get::<_, Option<String>>(11)?,
                row.get::<_, Option<Vec<u8>>>(12)?,
                row.get::<_, Option<Vec<u8>>>(13)?,
                row.get::<_, i64>(14)?,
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
        policy_hex,
        clearance_hex,
        evidence_hex,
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
            policy_digest: decode_opt_hash(policy_hex, "policy_digest")?,
            safety_clearance_hash: decode_opt_hash(clearance_hex, "safety_clearance_hash")?,
            pre_dispatch_evidence_digest: decode_opt_hash(
                evidence_hex,
                "pre_dispatch_evidence_digest",
            )?,
            session_name,
            session_url,
            failure_reason,
            request_payload,
        },
        response_payload,
        updated_at,
    }))
}

fn list_reconcilable_from_conn(conn: &Connection) -> Result<Vec<JournalEntry>, JournalError> {
    let mut stmt = conn.prepare(
        "SELECT operation_id, parameters_digest, status, conflicted, lease_id, \
                lease_expires_at, policy_digest, safety_clearance_hash, \
                pre_dispatch_evidence_digest, \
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
        let policy_hex: Option<String> = row.get(6)?;
        let clearance_hex: Option<String> = row.get(7)?;
        let evidence_hex: Option<String> = row.get(8)?;
        entries.push(JournalEntry {
            operation_id: decode_hash(&op_hex, "operation_id")?,
            parameters_digest: decode_hash(&params_hex, "parameters_digest")?,
            status: str_to_status(&status_str)?,
            conflicted: conflicted_int != 0,
            lease_id: row.get(4)?,
            lease_expires_at: row.get(5)?,
            policy_digest: decode_opt_hash(policy_hex, "policy_digest")?,
            safety_clearance_hash: decode_opt_hash(clearance_hex, "safety_clearance_hash")?,
            pre_dispatch_evidence_digest: decode_opt_hash(
                evidence_hex,
                "pre_dispatch_evidence_digest",
            )?,
            session_name: row.get(9)?,
            session_url: row.get(10)?,
            failure_reason: row.get(11)?,
            request_payload: row.get(12)?,
        });
    }
    Ok(entries)
}

fn pending_reconciliation_count_from_conn(conn: &Connection) -> Result<usize, JournalError> {
    let count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM operations \
         WHERE conflicted = 0 AND status = 'ManualReconciliationRequired'",
        [],
        |row| row.get(0),
    )?;
    usize::try_from(count)
        .map_err(|e| JournalError::Serialization(format!("invalid reconciliation count: {e}")))
}

/// Read-only WAL-mode SQLite reader connection that observes committed snapshots
/// without contending with or interfering with writer transactions.
pub struct SqliteJournalReader {
    path: PathBuf,
    conn: Connection,
}

impl SqliteJournalReader {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, JournalError> {
        Self::open_with_busy_timeout(path, DEFAULT_BUSY_TIMEOUT_MS)
    }

    pub fn open_with_busy_timeout(
        path: impl Into<PathBuf>,
        busy_timeout_ms: u64,
    ) -> Result<Self, JournalError> {
        let path = path.into();
        let conn = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.pragma_update(None, "busy_timeout", busy_timeout_ms)?;
        conn.pragma_update(None, "query_only", "ON")?;
        Ok(Self { path, conn })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn journal_mode(&self) -> Result<String, JournalError> {
        let mode: String = self
            .conn
            .pragma_query_value(None, "journal_mode", |row| row.get(0))?;
        Ok(mode)
    }

    pub fn get_entry(
        &self,
        operation_id: &ContentHash,
    ) -> Result<Option<JournalEntry>, JournalError> {
        let row = load_row(&self.conn, &operation_id.to_hex())?;
        Ok(row.map(|r| r.entry))
    }

    pub fn get_status(&self, operation_id: &ContentHash) -> Result<Option<Status>, JournalError> {
        Ok(self.get_entry(operation_id)?.map(|e| e.status))
    }

    pub fn get_response(
        &self,
        operation_id: &ContentHash,
    ) -> Result<Option<Vec<u8>>, JournalError> {
        let row = load_row(&self.conn, &operation_id.to_hex())?;
        Ok(row.and_then(|r| r.response_payload))
    }

    pub fn list_reconcilable(&self) -> Result<Vec<JournalEntry>, JournalError> {
        list_reconcilable_from_conn(&self.conn)
    }

    pub fn pending_reconciliation_count(&self) -> Result<usize, JournalError> {
        pending_reconciliation_count_from_conn(&self.conn)
    }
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

    pub fn open_read_only(&self) -> Result<SqliteJournalReader, JournalError> {
        SqliteJournalReader::open(&self.path)
    }

    pub fn open_read_only_with_busy_timeout(
        &self,
        busy_timeout_ms: u64,
    ) -> Result<SqliteJournalReader, JournalError> {
        SqliteJournalReader::open_with_busy_timeout(&self.path, busy_timeout_ms)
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
                record_event(
                    &tx,
                    &op_hex,
                    None,
                    Status::Admitted,
                    None,
                    None,
                    None,
                    None,
                    Some("admitted"),
                    now,
                )?;
                AdmissionResult::New
            }
            Some(row) if row.entry.conflicted => AdmissionResult::Conflict { operation_id },
            Some(row) if row.entry.parameters_digest != parameters_digest => {
                tx.execute(
                    "UPDATE operations SET conflicted = 1, updated_at = ?2 WHERE operation_id = ?1",
                    params![op_hex, now],
                )?;
                record_event(
                    &tx,
                    &op_hex,
                    Some(row.entry.status),
                    row.entry.status,
                    row.entry.lease_id.as_deref(),
                    row.entry.policy_digest.as_ref(),
                    row.entry.safety_clearance_hash.as_ref(),
                    row.entry.pre_dispatch_evidence_digest.as_ref(),
                    Some("parameters_digest_conflict"),
                    now,
                )?;
                AdmissionResult::Conflict { operation_id }
            }
            Some(row) => match row.entry.status {
                Status::Admitted | Status::Leased | Status::InFlight => AdmissionResult::InFlight {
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

    /// Sets `request_payload` once during `Admitted` state; immutable thereafter.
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
        if row.entry.conflicted
            || row.entry.status != Status::Admitted
            || row.entry.request_payload.is_some()
        {
            return Err(JournalError::RequestPayloadImmutable { operation_id });
        }
        tx.execute(
            "UPDATE operations SET request_payload = ?2, updated_at = ?3 \
             WHERE operation_id = ?1 AND status = 'Admitted' AND request_payload IS NULL AND conflicted = 0",
            params![op_hex, payload, now_unix_secs()],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Fails an `Admitted` operation before any dispatch lease has been acquired.
    pub fn fail_admitted(
        &self,
        operation_id: ContentHash,
        reason: &str,
    ) -> Result<(), JournalError> {
        let mut conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let op_hex = operation_id.to_hex();
        let now = now_unix_secs();

        let row =
            load_row(&tx, &op_hex)?.ok_or(JournalError::OperationNotFound { operation_id })?;
        if row.entry.conflicted || row.entry.status != Status::Admitted {
            return Err(JournalError::InvalidTransition {
                operation_id,
                from: row.entry.status,
                to: Status::Failed,
            });
        }

        tx.execute(
            "UPDATE operations SET status = ?2, failure_reason = ?3, updated_at = ?4 \
             WHERE operation_id = ?1 AND status = 'Admitted' AND conflicted = 0",
            params![op_hex, status_to_str(Status::Failed), reason, now],
        )?;
        record_event(
            &tx,
            &op_hex,
            Some(Status::Admitted),
            Status::Failed,
            None,
            None,
            None,
            None,
            Some(reason),
            now,
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Atomically transitions `Admitted -> Leased` with a typed `LeaseToken`, `policy_digest`,
    /// `safety_clearance_hash`, `pre_dispatch_evidence_digest`, and `lease_expires_at` TTL
    /// inside `BEGIN IMMEDIATE`.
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
        let mut conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let op_hex = operation_id.to_hex();
        let now = now_unix_secs();

        let row =
            load_row(&tx, &op_hex)?.ok_or(JournalError::OperationNotFound { operation_id })?;
        if row.entry.conflicted || row.entry.parameters_digest != parameters_digest {
            return Err(JournalError::Conflict { operation_id });
        }
        if row.entry.status != Status::Admitted {
            return Err(JournalError::InvalidTransition {
                operation_id,
                from: row.entry.status,
                to: Status::Leased,
            });
        }

        let policy_hex = policy_digest.to_hex();
        let clearance_hex = safety_clearance_hash.to_hex();
        let evidence_hex = pre_dispatch_evidence_digest.to_hex();

        tx.execute(
            "UPDATE operations \
             SET status = ?2, lease_id = ?3, lease_expires_at = ?4, \
                 policy_digest = ?5, safety_clearance_hash = ?6, \
                 pre_dispatch_evidence_digest = ?7, updated_at = ?8 \
             WHERE operation_id = ?1 AND status = ?9 AND conflicted = 0",
            params![
                op_hex,
                status_to_str(Status::Leased),
                lease.as_str(),
                lease_expires_at,
                policy_hex,
                clearance_hex,
                evidence_hex,
                now,
                status_to_str(Status::Admitted)
            ],
        )?;
        record_event(
            &tx,
            &op_hex,
            Some(Status::Admitted),
            Status::Leased,
            Some(lease.as_str()),
            Some(&policy_digest),
            Some(&safety_clearance_hash),
            Some(&pre_dispatch_evidence_digest),
            Some("lease_acquired"),
            now,
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Atomically transitions `Admitted -> Leased` with a unique lease token and explicit TTL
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
        let now = now_unix_secs();
        let lease_expires_at = now.saturating_add(ttl_secs.max(1));

        let row =
            load_row(&tx, &op_hex)?.ok_or(JournalError::OperationNotFound { operation_id })?;
        if row.entry.conflicted || row.entry.parameters_digest != parameters_digest {
            return Err(JournalError::Conflict { operation_id });
        }
        if row.entry.status != Status::Admitted {
            return Err(JournalError::InvalidTransition {
                operation_id,
                from: row.entry.status,
                to: Status::Leased,
            });
        }

        tx.execute(
            "UPDATE operations \
             SET status = ?2, lease_id = ?3, lease_expires_at = ?4, updated_at = ?5 \
             WHERE operation_id = ?1 AND status = ?6 AND conflicted = 0",
            params![
                op_hex,
                status_to_str(Status::Leased),
                lease_id,
                lease_expires_at,
                now,
                status_to_str(Status::Admitted)
            ],
        )?;
        record_event(
            &tx,
            &op_hex,
            Some(Status::Admitted),
            Status::Leased,
            Some(lease_id),
            None,
            None,
            None,
            Some("lease_acquired"),
            now,
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Transactionally promotes `Leased -> InFlight` and persists `session_name` and optional
    /// `session_url` for an operation whose lease token matches `lease` and has not expired.
    pub fn record_session(
        &self,
        operation_id: ContentHash,
        lease: &LeaseToken,
        session_name: &str,
        session_url: Option<&str>,
    ) -> Result<(), JournalError> {
        self.record_session_at(
            operation_id,
            lease,
            session_name,
            session_url,
            now_unix_secs(),
        )
    }

    pub(crate) fn record_session_at(
        &self,
        operation_id: ContentHash,
        lease: &LeaseToken,
        session_name: &str,
        session_url: Option<&str>,
        now: i64,
    ) -> Result<(), JournalError> {
        let mut conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let op_hex = operation_id.to_hex();

        let row =
            load_row(&tx, &op_hex)?.ok_or(JournalError::OperationNotFound { operation_id })?;
        if row.entry.conflicted {
            return Err(JournalError::InvalidTransition {
                operation_id,
                from: row.entry.status,
                to: Status::InFlight,
            });
        }
        if row.entry.status == Status::Admitted {
            return Err(JournalError::LeaseMismatch { operation_id });
        }
        if row.entry.status != Status::Leased {
            return Err(JournalError::InvalidTransition {
                operation_id,
                from: row.entry.status,
                to: Status::InFlight,
            });
        }
        if row.entry.lease_id.as_deref() != Some(lease.as_str()) {
            return Err(JournalError::LeaseMismatch { operation_id });
        }
        match row.entry.lease_expires_at {
            Some(exp) if exp > now => {}
            _ => return Err(JournalError::LeaseExpired { operation_id }),
        }

        tx.execute(
            "UPDATE operations \
             SET status = ?2, lease_expires_at = NULL, session_name = ?3, session_url = ?4, updated_at = ?5 \
             WHERE operation_id = ?1 AND status = 'Leased' AND lease_id = ?6",
            params![
                op_hex,
                status_to_str(Status::InFlight),
                session_name,
                session_url,
                now,
                lease.as_str()
            ],
        )?;
        record_event(
            &tx,
            &op_hex,
            Some(Status::Leased),
            Status::InFlight,
            Some(lease.as_str()),
            row.entry.policy_digest.as_ref(),
            row.entry.safety_clearance_hash.as_ref(),
            row.entry.pre_dispatch_evidence_digest.as_ref(),
            Some("session_recorded"),
            now,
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
        list_reconcilable_from_conn(&conn)
    }

    pub fn pending_reconciliation_count(&self) -> Result<usize, JournalError> {
        let conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        pending_reconciliation_count_from_conn(&conn)
    }

    /// Expires stale `Leased` rows whose `lease_expires_at <= now_unix_secs` and stale
    /// `Admitted` rows older than `DEFAULT_ADMISSION_TTL_SECS` cleanly to `Failed`,
    /// writing an audit event for each transition without hitting `MissingSessionName`.
    pub fn expire_stale_leases(
        &self,
        now_unix_secs: i64,
    ) -> Result<Vec<ContentHash>, JournalError> {
        let mut conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let lease_reason = "pre-session lease expired before session creation";
        let admission_reason = "admission TTL expired before lease acquisition";
        let admission_cutoff = now_unix_secs.saturating_sub(DEFAULT_ADMISSION_TTL_SECS);

        struct StaleLeaseRow {
            op_hex: String,
            lease_id: Option<String>,
            policy_hex: Option<String>,
            clearance_hex: Option<String>,
            evidence_hex: Option<String>,
        }

        let stale_leased_rows: Vec<StaleLeaseRow> = {
            let mut stmt = tx.prepare(
                "SELECT operation_id, lease_id, policy_digest, safety_clearance_hash, pre_dispatch_evidence_digest \
                 FROM operations \
                 WHERE conflicted = 0 AND status = 'Leased' \
                   AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?1 \
                 ORDER BY created_at ASC",
            )?;
            let mapped = stmt.query_map(params![now_unix_secs], |row| {
                Ok(StaleLeaseRow {
                    op_hex: row.get::<_, String>(0)?,
                    lease_id: row.get::<_, Option<String>>(1)?,
                    policy_hex: row.get::<_, Option<String>>(2)?,
                    clearance_hex: row.get::<_, Option<String>>(3)?,
                    evidence_hex: row.get::<_, Option<String>>(4)?,
                })
            })?;
            mapped.collect::<Result<Vec<_>, _>>()?
        };

        let stale_admitted_rows: Vec<StaleLeaseRow> = {
            let mut stmt = tx.prepare(
                "SELECT operation_id, lease_id, policy_digest, safety_clearance_hash, pre_dispatch_evidence_digest \
                 FROM operations \
                 WHERE conflicted = 0 AND status = 'Admitted' \
                   AND updated_at <= ?1 \
                 ORDER BY created_at ASC",
            )?;
            let mapped = stmt.query_map(params![admission_cutoff], |row| {
                Ok(StaleLeaseRow {
                    op_hex: row.get::<_, String>(0)?,
                    lease_id: row.get::<_, Option<String>>(1)?,
                    policy_hex: row.get::<_, Option<String>>(2)?,
                    clearance_hex: row.get::<_, Option<String>>(3)?,
                    evidence_hex: row.get::<_, Option<String>>(4)?,
                })
            })?;
            mapped.collect::<Result<Vec<_>, _>>()?
        };

        let mut expired = Vec::with_capacity(stale_leased_rows.len() + stale_admitted_rows.len());
        for StaleLeaseRow {
            op_hex,
            lease_id,
            policy_hex,
            clearance_hex,
            evidence_hex,
        } in stale_leased_rows
        {
            let op_id = decode_hash(&op_hex, "operation_id")?;
            let policy_digest = decode_opt_hash(policy_hex, "policy_digest")?;
            let clearance_hash = decode_opt_hash(clearance_hex, "safety_clearance_hash")?;
            let evidence_digest = decode_opt_hash(evidence_hex, "pre_dispatch_evidence_digest")?;
            tx.execute(
                "UPDATE operations SET status = ?2, failure_reason = ?3, updated_at = ?4 \
                 WHERE operation_id = ?1 AND status = 'Leased' AND conflicted = 0",
                params![
                    op_hex,
                    status_to_str(Status::Failed),
                    lease_reason,
                    now_unix_secs
                ],
            )?;
            record_event(
                &tx,
                &op_hex,
                Some(Status::Leased),
                Status::Failed,
                lease_id.as_deref(),
                policy_digest.as_ref(),
                clearance_hash.as_ref(),
                evidence_digest.as_ref(),
                Some(lease_reason),
                now_unix_secs,
            )?;
            expired.push(op_id);
        }

        for StaleLeaseRow {
            op_hex,
            lease_id,
            policy_hex,
            clearance_hex,
            evidence_hex,
        } in stale_admitted_rows
        {
            let op_id = decode_hash(&op_hex, "operation_id")?;
            let policy_digest = decode_opt_hash(policy_hex, "policy_digest")?;
            let clearance_hash = decode_opt_hash(clearance_hex, "safety_clearance_hash")?;
            let evidence_digest = decode_opt_hash(evidence_hex, "pre_dispatch_evidence_digest")?;
            tx.execute(
                "UPDATE operations SET status = ?2, failure_reason = ?3, updated_at = ?4 \
                 WHERE operation_id = ?1 AND status = 'Admitted' AND conflicted = 0",
                params![
                    op_hex,
                    status_to_str(Status::Failed),
                    admission_reason,
                    now_unix_secs
                ],
            )?;
            record_event(
                &tx,
                &op_hex,
                Some(Status::Admitted),
                Status::Failed,
                lease_id.as_deref(),
                policy_digest.as_ref(),
                clearance_hash.as_ref(),
                evidence_digest.as_ref(),
                Some(admission_reason),
                now_unix_secs,
            )?;
            expired.push(op_id);
        }

        tx.commit()?;
        Ok(expired)
    }

    pub fn expire_stale_leases_now(&self) -> Result<Vec<ContentHash>, JournalError> {
        self.expire_stale_leases(now_unix_secs())
    }

    /// Expires stale `Admitted` rows whose `updated_at <= now_unix_secs - max_age_secs`
    /// cleanly to `Failed` (skipping any `operation_id` in `exclude`), recording an
    /// append-only audit event in `journal_events` for each expired row.
    pub fn expire_stale_admitted_excluding(
        &self,
        now_unix_secs: i64,
        max_age_secs: i64,
        exclude: &HashSet<ContentHash>,
    ) -> Result<Vec<ContentHash>, JournalError> {
        let mut conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let reason = "pre-lease Admitted operation expired before lease acquisition";
        let cutoff = now_unix_secs.saturating_sub(max_age_secs.max(0));

        struct StaleAdmittedRow {
            op_hex: String,
            policy_hex: Option<String>,
            clearance_hex: Option<String>,
        }

        let stale_rows: Vec<StaleAdmittedRow> = {
            let mut stmt = tx.prepare(
                "SELECT operation_id, policy_digest, safety_clearance_hash \
                 FROM operations \
                 WHERE conflicted = 0 AND status = 'Admitted' AND updated_at <= ?1 \
                 ORDER BY created_at ASC",
            )?;
            let mapped = stmt.query_map(params![cutoff], |row| {
                Ok(StaleAdmittedRow {
                    op_hex: row.get::<_, String>(0)?,
                    policy_hex: row.get::<_, Option<String>>(1)?,
                    clearance_hex: row.get::<_, Option<String>>(2)?,
                })
            })?;
            mapped.collect::<Result<Vec<_>, _>>()?
        };

        let mut expired = Vec::with_capacity(stale_rows.len());
        for StaleAdmittedRow {
            op_hex,
            policy_hex,
            clearance_hex,
        } in stale_rows
        {
            let op_id = decode_hash(&op_hex, "operation_id")?;
            if exclude.contains(&op_id) {
                continue;
            }
            let policy_digest = decode_opt_hash(policy_hex, "policy_digest")?;
            let clearance_hash = decode_opt_hash(clearance_hex, "safety_clearance_hash")?;
            let changed = tx.execute(
                "UPDATE operations SET status = ?2, failure_reason = ?3, updated_at = ?4 \
                 WHERE operation_id = ?1 AND status = 'Admitted' AND conflicted = 0",
                params![op_hex, status_to_str(Status::Failed), reason, now_unix_secs],
            )?;
            if changed > 0 {
                record_event(
                    &tx,
                    &op_hex,
                    Some(Status::Admitted),
                    Status::Failed,
                    None,
                    policy_digest.as_ref(),
                    clearance_hash.as_ref(),
                    None,
                    Some(reason),
                    now_unix_secs,
                )?;
                expired.push(op_id);
            }
        }

        tx.commit()?;
        Ok(expired)
    }

    /// Expires stale `Admitted` rows whose `updated_at <= now_unix_secs - max_age_secs`
    /// cleanly to `Failed`, recording an audit event in `journal_events` for each row.
    pub fn expire_stale_admitted(
        &self,
        now_unix_secs: i64,
        max_age_secs: i64,
    ) -> Result<Vec<ContentHash>, JournalError> {
        self.expire_stale_admitted_excluding(now_unix_secs, max_age_secs, &HashSet::new())
    }

    pub fn expire_stale_admitted_now(
        &self,
        max_age_secs: i64,
    ) -> Result<Vec<ContentHash>, JournalError> {
        self.expire_stale_admitted(now_unix_secs(), max_age_secs)
    }

    /// Quarantines a stranded `InFlight` row during daemon startup into
    /// `ManualReconciliationRequired`, even when `lease_id` is absent (`NULL`),
    /// recording an append-only audit event in `journal_events`.
    pub fn quarantine_in_flight_for_startup(
        &self,
        operation_id: ContentHash,
        reason: &str,
    ) -> Result<bool, JournalError> {
        let mut conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let op_hex = operation_id.to_hex();
        let now = now_unix_secs();

        let Some(row) = load_row(&tx, &op_hex)? else {
            return Ok(false);
        };
        if row.entry.conflicted || row.entry.status != Status::InFlight {
            return Ok(false);
        }

        let changed = tx.execute(
            "UPDATE operations SET status = ?2, failure_reason = ?3, updated_at = ?4 \
             WHERE operation_id = ?1 AND status = 'InFlight' AND conflicted = 0",
            params![
                op_hex,
                status_to_str(Status::ManualReconciliationRequired),
                reason,
                now
            ],
        )?;
        if changed > 0 {
            record_event(
                &tx,
                &op_hex,
                Some(Status::InFlight),
                Status::ManualReconciliationRequired,
                row.entry.lease_id.as_deref(),
                row.entry.policy_digest.as_ref(),
                row.entry.safety_clearance_hash.as_ref(),
                row.entry.pre_dispatch_evidence_digest.as_ref(),
                Some(reason),
                now,
            )?;
        }
        tx.commit()?;
        Ok(changed > 0)
    }

    /// Reclaims an expired pre-session lease (`Leased` or legacy `InFlight` with `session_name IS NULL`)
    /// by either rolling it back to `Admitted` (clearing `lease_id` and `lease_expires_at`) or
    /// transitioning it to `Failed`.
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
        if !matches!(row.entry.status, Status::Leased | Status::InFlight)
            || row.entry.session_name.is_some()
        {
            return Ok(false);
        }

        let effective_expiry = row
            .entry
            .lease_expires_at
            .unwrap_or_else(|| row.updated_at.saturating_add(DEFAULT_LEASE_TTL_SECS));
        if now_unix < effective_expiry {
            return Ok(false);
        }

        let prev_status = row.entry.status;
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
                    status_to_str(prev_status),
                ],
            )?;
            record_event(
                &tx,
                &op_hex,
                Some(prev_status),
                Status::Admitted,
                None,
                row.entry.policy_digest.as_ref(),
                row.entry.safety_clearance_hash.as_ref(),
                row.entry.pre_dispatch_evidence_digest.as_ref(),
                Some(reason),
                now_unix,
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
                    status_to_str(prev_status),
                ],
            )?;
            record_event(
                &tx,
                &op_hex,
                Some(prev_status),
                Status::Failed,
                row.entry.lease_id.as_deref(),
                row.entry.policy_digest.as_ref(),
                row.entry.safety_clearance_hash.as_ref(),
                row.entry.pre_dispatch_evidence_digest.as_ref(),
                Some(reason),
                now_unix,
            )?;
        }
        tx.commit()?;
        Ok(true)
    }

    /// Returns the append-only audit trail for `operation_id` ordered by insertion sequence.
    pub fn list_events(
        &self,
        operation_id: &ContentHash,
    ) -> Result<Vec<JournalEvent>, JournalError> {
        let conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let mut stmt = conn.prepare(
            "SELECT id, operation_id, from_status, to_status, lease_id, \
                    policy_digest, safety_clearance_hash, pre_dispatch_evidence_digest, \
                    reason, created_at \
             FROM journal_events \
             WHERE operation_id = ?1 \
             ORDER BY id ASC",
        )?;
        let mut rows = stmt.query(params![operation_id.to_hex()])?;
        let mut events = Vec::new();
        while let Some(row) = rows.next()? {
            let op_hex: String = row.get(1)?;
            let from_opt: Option<String> = row.get(2)?;
            let to_str: String = row.get(3)?;
            let policy_hex: Option<String> = row.get(5)?;
            let clearance_hex: Option<String> = row.get(6)?;
            let evidence_hex: Option<String> = row.get(7)?;
            events.push(JournalEvent {
                id: row.get(0)?,
                operation_id: decode_hash(&op_hex, "operation_id")?,
                from_status: from_opt.as_deref().map(str_to_status).transpose()?,
                to_status: str_to_status(&to_str)?,
                lease_id: row.get(4)?,
                policy_digest: decode_opt_hash(policy_hex, "policy_digest")?,
                safety_clearance_hash: decode_opt_hash(clearance_hex, "safety_clearance_hash")?,
                pre_dispatch_evidence_digest: decode_opt_hash(
                    evidence_hex,
                    "pre_dispatch_evidence_digest",
                )?,
                reason: row.get(8)?,
                created_at: row.get(9)?,
            });
        }
        Ok(events)
    }

    fn transition(
        &self,
        operation_id: ContentHash,
        lease: &LeaseToken,
        target: Status,
        response: Option<Vec<u8>>,
        failure_reason: Option<&str>,
    ) -> Result<(), JournalError> {
        let mut conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let op_hex = operation_id.to_hex();
        let now = now_unix_secs();

        let row =
            load_row(&tx, &op_hex)?.ok_or(JournalError::OperationNotFound { operation_id })?;
        if row.entry.conflicted {
            return Err(JournalError::InvalidTransition {
                operation_id,
                from: row.entry.status,
                to: target,
            });
        }
        if row.entry.status == Status::Admitted {
            return Err(JournalError::LeaseMismatch { operation_id });
        }
        if !is_valid_transition(row.entry.status, target) {
            return Err(JournalError::InvalidTransition {
                operation_id,
                from: row.entry.status,
                to: target,
            });
        }
        if row.entry.lease_id.as_deref() != Some(lease.as_str()) {
            return Err(JournalError::LeaseMismatch { operation_id });
        }

        let new_response = response.or(row.response_payload);
        let new_reason = failure_reason
            .map(ToOwned::to_owned)
            .or(row.entry.failure_reason);

        tx.execute(
            "UPDATE operations SET status = ?2, lease_expires_at = NULL, response_payload = ?3, failure_reason = ?4, updated_at = ?5 \
             WHERE operation_id = ?1 AND lease_id = ?6",
            params![
                op_hex,
                status_to_str(target),
                new_response,
                new_reason,
                now,
                lease.as_str()
            ],
        )?;
        record_event(
            &tx,
            &op_hex,
            Some(row.entry.status),
            target,
            Some(lease.as_str()),
            row.entry.policy_digest.as_ref(),
            row.entry.safety_clearance_hash.as_ref(),
            row.entry.pre_dispatch_evidence_digest.as_ref(),
            failure_reason,
            now,
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn mark_awaiting_review(
        &self,
        operation_id: ContentHash,
        lease: &LeaseToken,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        self.transition(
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
        self.transition(operation_id, lease, Status::Completed, Some(response), None)
    }

    pub fn mark_failed(
        &self,
        operation_id: ContentHash,
        lease: &LeaseToken,
    ) -> Result<(), JournalError> {
        self.transition(operation_id, lease, Status::Failed, None, None)
    }

    pub fn mark_failed_with_reason(
        &self,
        operation_id: ContentHash,
        lease: &LeaseToken,
        reason: &str,
    ) -> Result<(), JournalError> {
        self.transition(operation_id, lease, Status::Failed, None, Some(reason))
    }

    pub fn mark_manual_reconciliation(
        &self,
        operation_id: ContentHash,
        lease: &LeaseToken,
    ) -> Result<(), JournalError> {
        self.transition(
            operation_id,
            lease,
            Status::ManualReconciliationRequired,
            None,
            None,
        )
    }

    pub fn mark_manual_reconciliation_with_reason(
        &self,
        operation_id: ContentHash,
        lease: &LeaseToken,
        reason: &str,
    ) -> Result<(), JournalError> {
        self.transition(
            operation_id,
            lease,
            Status::ManualReconciliationRequired,
            None,
            Some(reason),
        )
    }

    /// Quarantines a stranded `InFlight` row whose `lease_id` is missing or empty during
    /// daemon startup crash recovery, recording an append-only audit event.
    pub fn quarantine_unleased_inflight(
        &self,
        operation_id: ContentHash,
        reason: &str,
    ) -> Result<(), JournalError> {
        let mut conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let op_hex = operation_id.to_hex();
        let now = now_unix_secs();

        let row =
            load_row(&tx, &op_hex)?.ok_or(JournalError::OperationNotFound { operation_id })?;
        if row.entry.conflicted || row.entry.status != Status::InFlight {
            return Err(JournalError::InvalidTransition {
                operation_id,
                from: row.entry.status,
                to: Status::ManualReconciliationRequired,
            });
        }
        if row.entry.lease_token().is_some() {
            return Err(JournalError::LeaseMismatch { operation_id });
        }

        tx.execute(
            "UPDATE operations SET status = ?2, failure_reason = ?3, updated_at = ?4 \
             WHERE operation_id = ?1 AND status = 'InFlight' AND conflicted = 0",
            params![
                op_hex,
                status_to_str(Status::ManualReconciliationRequired),
                reason,
                now
            ],
        )?;
        record_event(
            &tx,
            &op_hex,
            Some(Status::InFlight),
            Status::ManualReconciliationRequired,
            row.entry.lease_id.as_deref(),
            row.entry.policy_digest.as_ref(),
            row.entry.safety_clearance_hash.as_ref(),
            row.entry.pre_dispatch_evidence_digest.as_ref(),
            Some(reason),
            now,
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Atomically fences and resumes a `ManualReconciliationRequired` entry with a persisted
    /// `session_name`, matching `lease`, matching `policy_digest`, and matching
    /// `pre_dispatch_evidence_digest` into `InFlight` for reconciliation verification.
    /// Rejects already-`InFlight` rows so only one reconciler can claim a lease transition at a
    /// time. Fails closed if `session_name` is missing or if `pre_dispatch_evidence_digest` is
    /// `NULL` or differs from the persisted value.
    pub fn resume_for_reconciliation(
        &self,
        operation_id: ContentHash,
        parameters_digest: ContentHash,
        lease: &LeaseToken,
        policy_digest: ContentHash,
        safety_clearance_hash: ContentHash,
        pre_dispatch_evidence_digest: ContentHash,
    ) -> Result<(), JournalError> {
        let mut conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let op_hex = operation_id.to_hex();
        let now = now_unix_secs();

        let row =
            load_row(&tx, &op_hex)?.ok_or(JournalError::OperationNotFound { operation_id })?;
        if row.entry.conflicted || row.entry.parameters_digest != parameters_digest {
            return Err(JournalError::Conflict { operation_id });
        }
        if row.entry.session_name.is_none() {
            return Err(JournalError::MissingSessionName { operation_id });
        }
        if row.entry.lease_id.as_deref() != Some(lease.as_str()) {
            return Err(JournalError::LeaseMismatch { operation_id });
        }
        match row.entry.policy_digest {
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
        match row.entry.pre_dispatch_evidence_digest {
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
        let policy_hex = policy_digest.to_hex();
        let clearance_hex = safety_clearance_hash.to_hex();
        match row.entry.status {
            Status::ManualReconciliationRequired => {
                let updated = tx.execute(
                    "UPDATE operations \
                     SET status = ?2, lease_expires_at = NULL, policy_digest = ?3, safety_clearance_hash = ?4, updated_at = ?5 \
                     WHERE operation_id = ?1 AND status = 'ManualReconciliationRequired' \
                       AND lease_id = ?6 AND conflicted = 0",
                    params![
                        op_hex,
                        status_to_str(Status::InFlight),
                        policy_hex,
                        clearance_hex,
                        now,
                        lease.as_str()
                    ],
                )?;
                if updated != 1 {
                    return Err(JournalError::InvalidTransition {
                        operation_id,
                        from: row.entry.status,
                        to: Status::InFlight,
                    });
                }
                record_event(
                    &tx,
                    &op_hex,
                    Some(row.entry.status),
                    Status::InFlight,
                    Some(lease.as_str()),
                    Some(&policy_digest),
                    Some(&safety_clearance_hash),
                    Some(&pre_dispatch_evidence_digest),
                    Some("reconciliation_resumed"),
                    now,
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
        lease: &LeaseToken,
        target: Status,
        response: Option<Vec<u8>>,
        failure_reason: Option<&str>,
    ) -> Result<(), JournalError> {
        let mut conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let op_hex = operation_id.to_hex();
        let now = now_unix_secs();

        let row =
            load_row(&tx, &op_hex)?.ok_or(JournalError::OperationNotFound { operation_id })?;
        if row.entry.conflicted || row.entry.status != Status::InFlight {
            return Err(JournalError::InvalidTransition {
                operation_id,
                from: row.entry.status,
                to: target,
            });
        }
        if row.entry.session_name.is_none() {
            return Err(JournalError::MissingSessionName { operation_id });
        }
        if row.entry.lease_id.as_deref() != Some(lease.as_str()) {
            return Err(JournalError::LeaseMismatch { operation_id });
        }
        if row.entry.policy_digest.is_none() || row.entry.safety_clearance_hash.is_none() {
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
            "UPDATE operations SET status = ?2, lease_expires_at = NULL, response_payload = ?3, failure_reason = ?4, updated_at = ?5 \
             WHERE operation_id = ?1 AND status = 'InFlight' AND lease_id = ?6 \
               AND policy_digest IS NOT NULL AND safety_clearance_hash IS NOT NULL",
            params![
                op_hex,
                status_to_str(target),
                new_response,
                new_reason,
                now,
                lease.as_str()
            ],
        )?;
        record_event(
            &tx,
            &op_hex,
            Some(row.entry.status),
            target,
            Some(lease.as_str()),
            row.entry.policy_digest.as_ref(),
            row.entry.safety_clearance_hash.as_ref(),
            row.entry.pre_dispatch_evidence_digest.as_ref(),
            failure_reason.or(Some("reconciled")),
            now,
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn reconcile_to_awaiting_review(
        &self,
        operation_id: ContentHash,
        lease: &LeaseToken,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        self.reconcile_transition(
            operation_id,
            lease,
            Status::AwaitingReview,
            Some(response),
            None,
        )
    }

    pub fn reconcile_to_completed(
        &self,
        operation_id: ContentHash,
        lease: &LeaseToken,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        self.reconcile_transition(operation_id, lease, Status::Completed, Some(response), None)
    }

    pub fn reconcile_to_failed(
        &self,
        operation_id: ContentHash,
        lease: &LeaseToken,
        reason: &str,
    ) -> Result<(), JournalError> {
        self.reconcile_transition(operation_id, lease, Status::Failed, None, Some(reason))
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
        let now = now_unix_secs();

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
             WHERE operation_id = ?1",
            params![op_hex, status_to_str(Status::Completed), response, now],
        )?;
        record_event(
            &tx,
            &op_hex,
            Some(Status::AwaitingReview),
            Status::Completed,
            row.entry.lease_id.as_deref(),
            row.entry.policy_digest.as_ref(),
            row.entry.safety_clearance_hash.as_ref(),
            row.entry.pre_dispatch_evidence_digest.as_ref(),
            Some("promoted_after_review"),
            now,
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
                      response_payload, created_at, updated_at) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?15)",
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
            let policy = ContentHash::hash(b"legacy-policy");
            let clearance = ContentHash::hash(b"legacy-clearance");
            let evidence = ContentHash::hash(b"legacy-pre-dispatch-evidence");
            let expiry = now_unix_secs() + 300;

            let l1 = LeaseToken::from_persisted("lease-legacy-completed").unwrap();
            legacy.admit_operation(op_completed, params).unwrap();
            legacy
                .acquire_lease(
                    op_completed,
                    params,
                    &l1,
                    policy,
                    clearance,
                    evidence,
                    expiry,
                )
                .unwrap();
            legacy
                .record_session(
                    op_completed,
                    &l1,
                    "sessions/legacy-1",
                    Some("https://jules/1"),
                )
                .unwrap();
            legacy
                .mark_completed(op_completed, &l1, b"{\"ok\":true}".to_vec())
                .unwrap();

            let l2 = LeaseToken::from_persisted("lease-legacy").unwrap();
            legacy.admit_operation(op_inflight, params).unwrap();
            legacy
                .acquire_lease(
                    op_inflight,
                    params,
                    &l2,
                    policy,
                    clearance,
                    evidence,
                    expiry,
                )
                .unwrap();
            legacy
                .record_session(op_inflight, &l2, "sessions/legacy-2", None)
                .unwrap();
        }

        let sqlite = SqliteJournal::open(&sqlite_path).unwrap();
        assert_eq!(sqlite.journal_mode().unwrap(), "wal");
        assert_eq!(sqlite.synchronous_mode().unwrap(), 2);
        assert_eq!(sqlite.schema_version().unwrap(), 3);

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

    #[test]
    fn read_only_wal_reader_sees_committed_snapshots_and_rejects_writes() {
        let sqlite_path = temp_path("readonly-wal.db");
        let _ = fs::remove_file(&sqlite_path);
        let writer = SqliteJournal::open(&sqlite_path).unwrap();
        let reader = writer.open_read_only().unwrap();

        assert_eq!(reader.journal_mode().unwrap(), "wal");
        assert_eq!(reader.pending_reconciliation_count().unwrap(), 0);
        assert!(reader.list_reconcilable().unwrap().is_empty());

        let op_manual = ContentHash::hash(b"op-manual");
        let op_done = ContentHash::hash(b"op-done");
        let params = ContentHash::hash(b"params");
        let policy = ContentHash::hash(b"policy");
        let clearance = ContentHash::hash(b"clearance");
        let evidence = ContentHash::hash(b"evidence");
        let lease_manual = LeaseToken::generate();
        let lease_done = LeaseToken::generate();

        writer.admit_operation(op_manual, params).unwrap();
        writer
            .acquire_lease(
                op_manual,
                params,
                &lease_manual,
                policy,
                clearance,
                evidence,
                now_unix_secs() + 300,
            )
            .unwrap();
        writer
            .mark_manual_reconciliation_with_reason(op_manual, &lease_manual, "needs operator")
            .unwrap();
        writer.admit_operation(op_done, params).unwrap();
        writer
            .acquire_lease(
                op_done,
                params,
                &lease_done,
                policy,
                clearance,
                evidence,
                now_unix_secs() + 300,
            )
            .unwrap();
        writer
            .record_session(op_done, &lease_done, "sessions/done", None)
            .unwrap();
        writer
            .mark_completed(op_done, &lease_done, b"{\"status\":\"ok\"}".to_vec())
            .unwrap();

        assert_eq!(reader.pending_reconciliation_count().unwrap(), 1);
        let reconcilable = reader.list_reconcilable().unwrap();
        assert_eq!(reconcilable.len(), 1);
        assert_eq!(reconcilable[0].pre_dispatch_evidence_digest, Some(evidence));
        assert_eq!(
            reader.get_status(&op_manual).unwrap(),
            Some(Status::ManualReconciliationRequired)
        );
        assert_eq!(
            reader.get_response(&op_done).unwrap().as_deref(),
            Some(b"{\"status\":\"ok\"}".as_slice())
        );

        // Confirm reader connection rejects any write attempt (SQLITE_OPEN_READ_ONLY + query_only).
        assert!(reader.conn.execute("DELETE FROM operations", []).is_err());

        drop(reader);
        drop(writer);
        let _ = fs::remove_file(&sqlite_path);
        let _ = fs::remove_file(format!("{}-wal", sqlite_path.display()));
        let _ = fs::remove_file(format!("{}-shm", sqlite_path.display()));
    }

    #[test]
    fn migration_0002_migrates_presession_inflight_to_leased_and_expires_cleanly() {
        let sqlite_path = temp_path("migration-0002.db");
        let _ = fs::remove_file(&sqlite_path);

        let op_presession = ContentHash::hash(b"op-presession-crash");
        let op_with_session = ContentHash::hash(b"op-with-session");
        let params = ContentHash::hash(b"params");

        // Create a v1 schema database manually and insert both a pre-session InFlight row
        // (session_name IS NULL) and a real InFlight row (session_name IS NOT NULL).
        {
            let conn = Connection::open(&sqlite_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE schema_migrations (
                    version INTEGER PRIMARY KEY NOT NULL,
                    name TEXT NOT NULL,
                    applied_at INTEGER NOT NULL
                );",
            )
            .unwrap();
            conn.execute_batch(MIGRATIONS[0].2).unwrap();
            conn.execute(
                "INSERT INTO schema_migrations (version, name, applied_at) VALUES (1, '0001_initial_journal_schema', 1000)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO operations (operation_id, parameters_digest, status, conflicted, lease_id, session_name, created_at, updated_at) \
                 VALUES (?1, ?2, 'InFlight', 0, 'lease-pre', NULL, 1000, 1000)",
                params![op_presession.to_hex(), params.to_hex()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO operations (operation_id, parameters_digest, status, conflicted, lease_id, session_name, created_at, updated_at) \
                 VALUES (?1, ?2, 'InFlight', 0, 'lease-sess', 'sessions/42', 1000, 1000)",
                params![op_with_session.to_hex(), params.to_hex()],
            )
            .unwrap();
        }

        let journal = SqliteJournal::open(&sqlite_path).unwrap();
        assert_eq!(journal.schema_version().unwrap(), 3);

        // Pre-session InFlight row was migrated to Leased with lease_expires_at = 1000.
        let pre_entry = journal.get_entry(&op_presession).unwrap().unwrap();
        assert_eq!(pre_entry.status, Status::Leased);
        assert_eq!(pre_entry.lease_expires_at, Some(1000));

        // Real InFlight row with session_name remained InFlight.
        let sess_entry = journal.get_entry(&op_with_session).unwrap().unwrap();
        assert_eq!(sess_entry.status, Status::InFlight);
        assert_eq!(sess_entry.session_name.as_deref(), Some("sessions/42"));

        // list_reconcilable only includes InFlight/ManualReconciliationRequired, never Leased.
        let reconcilable = journal.list_reconcilable().unwrap();
        assert_eq!(reconcilable.len(), 1);
        assert_eq!(reconcilable[0].operation_id, op_with_session);

        // Expiring stale leases transitions Leased -> Failed cleanly without MissingSessionName.
        let expired = journal.expire_stale_leases(1500).unwrap();
        assert_eq!(expired, vec![op_presession]);
        let failed_entry = journal.get_entry(&op_presession).unwrap().unwrap();
        assert_eq!(failed_entry.status, Status::Failed);
        assert!(failed_entry
            .failure_reason
            .as_deref()
            .unwrap_or_default()
            .contains("expired"));

        let events = journal.list_events(&op_presession).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].from_status, Some(Status::Leased));
        assert_eq!(events[0].to_status, Status::Failed);

        let _ = fs::remove_file(&sqlite_path);
        let _ = fs::remove_file(format!("{}-wal", sqlite_path.display()));
        let _ = fs::remove_file(format!("{}-shm", sqlite_path.display()));
    }

    #[test]
    fn sqlite_enforces_lease_tokens_immutable_payload_and_append_only_events() {
        let sqlite_path = temp_path("lease-audit.db");
        let _ = fs::remove_file(&sqlite_path);

        let journal = SqliteJournal::open(&sqlite_path).unwrap();
        let op = ContentHash::hash(b"op-audit");
        let params = ContentHash::hash(b"params-audit");
        let policy = ContentHash::hash(b"policy-audit");
        let clearance = ContentHash::hash(b"clearance-audit");
        let evidence = ContentHash::hash(b"evidence-audit");
        let lease = LeaseToken::generate();
        let wrong_lease = LeaseToken::generate();

        assert_eq!(
            journal.admit_operation(op, params).unwrap(),
            AdmissionResult::New
        );

        // request_payload can be set once in Admitted, and is immutable afterwards.
        journal
            .set_request_payload(op, b"payload-v1".to_vec())
            .unwrap();
        assert!(matches!(
            journal.set_request_payload(op, b"payload-v2".to_vec()),
            Err(JournalError::RequestPayloadImmutable { operation_id }) if operation_id == op
        ));

        // Unleased transitions fail with LeaseMismatch.
        assert!(matches!(
            journal.mark_completed(op, &lease, b"resp".to_vec()),
            Err(JournalError::LeaseMismatch { operation_id }) if operation_id == op
        ));
        assert!(matches!(
            journal.mark_failed(op, &lease),
            Err(JournalError::LeaseMismatch { operation_id }) if operation_id == op
        ));

        // Acquire lease transitions Admitted -> Leased and persists policy_digest, clearance_hash, & pre_dispatch_evidence_digest.
        journal
            .acquire_lease(
                op,
                params,
                &lease,
                policy,
                clearance,
                evidence,
                now_unix_secs() + 300,
            )
            .unwrap();
        let leased = journal.get_entry(&op).unwrap().unwrap();
        assert_eq!(leased.status, Status::Leased);
        assert_eq!(leased.policy_digest, Some(policy));
        assert_eq!(leased.safety_clearance_hash, Some(clearance));
        assert_eq!(leased.pre_dispatch_evidence_digest, Some(evidence));

        // Wrong lease fails on record_session and mark_failed.
        assert!(matches!(
            journal.record_session(op, &wrong_lease, "sessions/1", None),
            Err(JournalError::LeaseMismatch { operation_id }) if operation_id == op
        ));
        assert!(matches!(
            journal.mark_failed(op, &wrong_lease),
            Err(JournalError::LeaseMismatch { operation_id }) if operation_id == op
        ));

        // Correct lease promotes Leased -> InFlight -> Completed.
        journal
            .record_session(op, &lease, "sessions/1", Some("https://jules/1"))
            .unwrap();
        assert_eq!(journal.get_status(&op).unwrap(), Some(Status::InFlight));

        assert!(matches!(
            journal.mark_completed(op, &wrong_lease, b"done".to_vec()),
            Err(JournalError::LeaseMismatch { operation_id }) if operation_id == op
        ));
        journal
            .mark_completed(op, &lease, b"done".to_vec())
            .unwrap();

        // Every state transition wrote an audit row in journal_events.
        let events = journal.list_events(&op).unwrap();
        let transitions: Vec<(Option<Status>, Status)> = events
            .iter()
            .map(|e| (e.from_status, e.to_status))
            .collect();
        assert_eq!(
            transitions,
            vec![
                (None, Status::Admitted),
                (Some(Status::Admitted), Status::Leased),
                (Some(Status::Leased), Status::InFlight),
                (Some(Status::InFlight), Status::Completed),
            ]
        );
        assert_eq!(events[1].policy_digest, Some(policy));
        assert_eq!(events[1].safety_clearance_hash, Some(clearance));
        assert_eq!(events[1].pre_dispatch_evidence_digest, Some(evidence));

        // Verify journal_events is append-only (UPDATE and DELETE abort).
        {
            let conn = journal.conn.lock().unwrap();
            assert!(conn
                .execute("UPDATE journal_events SET reason = 'tampered'", [])
                .is_err());
            assert!(conn.execute("DELETE FROM journal_events", []).is_err());
        }

        let _ = fs::remove_file(&sqlite_path);
        let _ = fs::remove_file(format!("{}-wal", sqlite_path.display()));
        let _ = fs::remove_file(format!("{}-shm", sqlite_path.display()));
    }

    #[test]
    fn expire_stale_leases_transitions_expired_admitted_rows_to_failed_with_audit_event() {
        let sqlite_path = temp_path("admitted-ttl-expiry.db");
        let _ = fs::remove_file(&sqlite_path);

        let journal = SqliteJournal::open(&sqlite_path).unwrap();
        let op_stale = ContentHash::hash(b"op-admitted-stale");
        let op_fresh = ContentHash::hash(b"op-admitted-fresh");
        let params = ContentHash::hash(b"params-admitted");

        journal.admit_operation(op_stale, params).unwrap();
        journal.admit_operation(op_fresh, params).unwrap();

        let now = now_unix_secs();
        let stale_ts = now - DEFAULT_ADMISSION_TTL_SECS - 15;
        {
            let conn = journal.conn.lock().unwrap();
            conn.execute(
                "UPDATE operations SET created_at = ?2, updated_at = ?2 WHERE operation_id = ?1",
                params![op_stale.to_hex(), stale_ts],
            )
            .unwrap();
        }

        let expired = journal.expire_stale_leases(now).unwrap();
        assert_eq!(expired, vec![op_stale]);

        let stale_entry = journal.get_entry(&op_stale).unwrap().unwrap();
        assert_eq!(stale_entry.status, Status::Failed);
        assert!(stale_entry
            .failure_reason
            .as_deref()
            .unwrap_or_default()
            .contains("admission TTL expired"));

        let events = journal.list_events(&op_stale).unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].from_status, None);
        assert_eq!(events[0].to_status, Status::Admitted);
        assert_eq!(events[1].from_status, Some(Status::Admitted));
        assert_eq!(events[1].to_status, Status::Failed);

        // Fresh admitted row stays Admitted.
        let fresh_entry = journal.get_entry(&op_fresh).unwrap().unwrap();
        assert_eq!(fresh_entry.status, Status::Admitted);

        let _ = fs::remove_file(&sqlite_path);
        let _ = fs::remove_file(format!("{}-wal", sqlite_path.display()));
        let _ = fs::remove_file(format!("{}-shm", sqlite_path.display()));
    }

    #[test]
    fn expire_stale_admitted_transitions_expired_rows_and_records_audit_events() {
        let sqlite_path = temp_path("admitted-expire.db");
        let _ = fs::remove_file(&sqlite_path);

        let journal = SqliteJournal::open(&sqlite_path).unwrap();
        let op_stale = ContentHash::hash(b"op-admitted-stale");
        let op_active = ContentHash::hash(b"op-admitted-active");
        let op_fresh = ContentHash::hash(b"op-admitted-fresh");
        let params = ContentHash::hash(b"params-admitted");

        journal.admit_operation(op_stale, params).unwrap();
        journal.admit_operation(op_active, params).unwrap();
        journal.admit_operation(op_fresh, params).unwrap();

        // Backdate op_stale and op_active to t=1000, keep op_fresh at t=2000.
        {
            let conn = journal.conn.lock().unwrap();
            conn.execute(
                "UPDATE operations SET created_at = 1000, updated_at = 1000 WHERE operation_id IN (?1, ?2)",
                params![op_stale.to_hex(), op_active.to_hex()],
            )
            .unwrap();
            conn.execute(
                "UPDATE operations SET created_at = 2000, updated_at = 2000 WHERE operation_id = ?1",
                params![op_fresh.to_hex()],
            )
            .unwrap();
        }

        let mut exclude = HashSet::new();
        exclude.insert(op_active);

        let expired = journal
            .expire_stale_admitted_excluding(1500, 300, &exclude)
            .unwrap();
        assert_eq!(expired, vec![op_stale]);

        let stale_entry = journal.get_entry(&op_stale).unwrap().unwrap();
        assert_eq!(stale_entry.status, Status::Failed);
        assert!(stale_entry
            .failure_reason
            .as_deref()
            .unwrap_or_default()
            .contains("Admitted"));
        assert_eq!(
            journal.get_status(&op_active).unwrap(),
            Some(Status::Admitted)
        );
        assert_eq!(
            journal.get_status(&op_fresh).unwrap(),
            Some(Status::Admitted)
        );

        let events = journal.list_events(&op_stale).unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[1].from_status, Some(Status::Admitted));
        assert_eq!(events[1].to_status, Status::Failed);

        let _ = fs::remove_file(&sqlite_path);
        let _ = fs::remove_file(format!("{}-wal", sqlite_path.display()));
        let _ = fs::remove_file(format!("{}-shm", sqlite_path.display()));
    }

    #[test]
    fn resume_for_reconciliation_fences_concurrent_duplicate_resumes() {
        let sqlite_path = temp_path("resume-fencing.db");
        let _ = fs::remove_file(&sqlite_path);

        let journal = std::sync::Arc::new(SqliteJournal::open(&sqlite_path).unwrap());
        let op = ContentHash::hash(b"op-resume-race");
        let params = ContentHash::hash(b"params-resume-race");
        let policy = ContentHash::hash(b"policy-resume-race");
        let clearance = ContentHash::hash(b"clearance-resume-race");
        let evidence = ContentHash::hash(b"evidence-resume-race");
        let lease = LeaseToken::generate();

        journal.admit_operation(op, params).unwrap();
        journal
            .acquire_lease(
                op,
                params,
                &lease,
                policy,
                clearance,
                evidence,
                now_unix_secs() + 300,
            )
            .unwrap();
        journal
            .record_session(op, &lease, "sessions/resume-race", None)
            .unwrap();
        journal.mark_manual_reconciliation(op, &lease).unwrap();

        let barrier = std::sync::Arc::new(std::sync::Barrier::new(4));
        let mut handles = Vec::new();
        for idx in 0..4u8 {
            let j = std::sync::Arc::clone(&journal);
            let b = std::sync::Arc::clone(&barrier);
            let l = lease.clone();
            handles.push(std::thread::spawn(move || {
                b.wait();
                j.resume_for_reconciliation(
                    op,
                    params,
                    &l,
                    policy,
                    ContentHash::hash(&[b'c', idx]),
                    evidence,
                )
            }));
        }

        let mut successes = 0usize;
        let mut rejected_inflight = 0usize;
        for h in handles {
            match h.join().unwrap() {
                Ok(()) => successes += 1,
                Err(JournalError::InvalidTransition {
                    from: Status::InFlight,
                    to: Status::InFlight,
                    ..
                }) => rejected_inflight += 1,
                other => panic!("unexpected resume_for_reconciliation result: {other:?}"),
            }
        }
        assert_eq!(
            successes, 1,
            "exactly one reconciler may resume into InFlight"
        );
        assert_eq!(rejected_inflight, 3);

        let _ = fs::remove_file(&sqlite_path);
        let _ = fs::remove_file(format!("{}-wal", sqlite_path.display()));
        let _ = fs::remove_file(format!("{}-shm", sqlite_path.display()));
    }

    #[test]
    fn quarantine_unleased_inflight_transitions_missing_and_empty_lease_rows_with_audit_event() {
        let sqlite_path = temp_path("quarantine-unleased.db");
        let _ = fs::remove_file(&sqlite_path);

        let journal = SqliteJournal::open(&sqlite_path).unwrap();
        let op_null = ContentHash::hash(b"op-inflight-null-lease");
        let op_empty = ContentHash::hash(b"op-inflight-empty-lease");
        let op_leased = ContentHash::hash(b"op-inflight-leased");
        let params = ContentHash::hash(b"params-quarantine");
        let now = now_unix_secs();

        {
            let conn = journal.conn.lock().unwrap();
            conn.execute(
                "INSERT INTO operations (operation_id, parameters_digest, status, conflicted, lease_id, session_name, created_at, updated_at) \
                 VALUES (?1, ?2, 'InFlight', 0, NULL, 'sessions/null', ?3, ?3)",
                params![op_null.to_hex(), params.to_hex(), now],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO operations (operation_id, parameters_digest, status, conflicted, lease_id, session_name, created_at, updated_at) \
                 VALUES (?1, ?2, 'InFlight', 0, '   ', 'sessions/empty', ?3, ?3)",
                params![op_empty.to_hex(), params.to_hex(), now],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO operations (operation_id, parameters_digest, status, conflicted, lease_id, session_name, created_at, updated_at) \
                 VALUES (?1, ?2, 'InFlight', 0, 'valid-lease', 'sessions/leased', ?3, ?3)",
                params![op_leased.to_hex(), params.to_hex(), now],
            )
            .unwrap();
        }

        journal
            .quarantine_unleased_inflight(op_null, "startup quarantine")
            .unwrap();
        journal
            .quarantine_unleased_inflight(op_empty, "startup quarantine")
            .unwrap();
        assert!(matches!(
            journal.quarantine_unleased_inflight(op_leased, "startup quarantine"),
            Err(JournalError::LeaseMismatch { operation_id }) if operation_id == op_leased
        ));

        for op in [op_null, op_empty] {
            let entry = journal.get_entry(&op).unwrap().unwrap();
            assert_eq!(entry.status, Status::ManualReconciliationRequired);
            assert_eq!(entry.failure_reason.as_deref(), Some("startup quarantine"));
            let events = journal.list_events(&op).unwrap();
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].from_status, Some(Status::InFlight));
            assert_eq!(events[0].to_status, Status::ManualReconciliationRequired);
        }

        let _ = fs::remove_file(&sqlite_path);
        let _ = fs::remove_file(format!("{}-wal", sqlite_path.display()));
        let _ = fs::remove_file(format!("{}-shm", sqlite_path.display()));
    }

    #[test]
    fn quarantine_in_flight_for_startup_handles_leaseless_rows_and_resume_rejects_inflight() {
        let sqlite_path = temp_path("quarantine-leaseless.db");
        let _ = fs::remove_file(&sqlite_path);

        let journal = SqliteJournal::open(&sqlite_path).unwrap();
        let op_leaseless = ContentHash::hash(b"op-inflight-no-lease");
        let op_leased = ContentHash::hash(b"op-inflight-leased");
        let params = ContentHash::hash(b"params-quarantine");
        let policy = ContentHash::hash(b"policy-quarantine");
        let clearance = ContentHash::hash(b"clearance-quarantine");
        let evidence = ContentHash::hash(b"evidence-quarantine");
        let lease = LeaseToken::generate();

        // Insert a lease-less InFlight row directly to simulate legacy/corrupt pre-crash state.
        {
            let conn = journal.conn.lock().unwrap();
            conn.execute(
                "INSERT INTO operations (operation_id, parameters_digest, status, conflicted, lease_id, session_name, created_at, updated_at) \
                 VALUES (?1, ?2, 'InFlight', 0, NULL, 'sessions/no-lease', 1000, 1000)",
                params![op_leaseless.to_hex(), params.to_hex()],
            )
            .unwrap();
        }

        journal.admit_operation(op_leased, params).unwrap();
        journal
            .acquire_lease(
                op_leased,
                params,
                &lease,
                policy,
                clearance,
                evidence,
                now_unix_secs() + 300,
            )
            .unwrap();
        journal
            .record_session(op_leased, &lease, "sessions/leased-1", None)
            .unwrap();

        // Duplicate resume on already InFlight row must fail closed.
        assert!(matches!(
            journal.resume_for_reconciliation(op_leased, params, &lease, policy, clearance, evidence),
            Err(JournalError::InvalidTransition {
                operation_id,
                from: Status::InFlight,
                to: Status::InFlight,
            }) if operation_id == op_leased
        ));

        // Startup quarantine transitions both leased and lease-less InFlight rows.
        assert!(journal
            .quarantine_in_flight_for_startup(op_leaseless, "startup quarantine")
            .unwrap());
        assert!(journal
            .quarantine_in_flight_for_startup(op_leased, "startup quarantine")
            .unwrap());

        assert_eq!(
            journal.get_status(&op_leaseless).unwrap(),
            Some(Status::ManualReconciliationRequired)
        );
        assert_eq!(
            journal.get_status(&op_leased).unwrap(),
            Some(Status::ManualReconciliationRequired)
        );

        let leaseless_events = journal.list_events(&op_leaseless).unwrap();
        assert_eq!(leaseless_events.len(), 1);
        assert_eq!(leaseless_events[0].from_status, Some(Status::InFlight));
        assert_eq!(
            leaseless_events[0].to_status,
            Status::ManualReconciliationRequired
        );

        // Once quarantined, first resume succeeds and second resume is rejected.
        journal
            .resume_for_reconciliation(op_leased, params, &lease, policy, clearance, evidence)
            .unwrap();
        assert!(matches!(
            journal.resume_for_reconciliation(op_leased, params, &lease, policy, clearance, evidence),
            Err(JournalError::InvalidTransition {
                operation_id,
                from: Status::InFlight,
                to: Status::InFlight,
            }) if operation_id == op_leased
        ));

        let _ = fs::remove_file(&sqlite_path);
        let _ = fs::remove_file(format!("{}-wal", sqlite_path.display()));
        let _ = fs::remove_file(format!("{}-shm", sqlite_path.display()));
    }

    #[test]
    fn migration_0003_preserves_inflight_rows_and_fails_closed_on_null_evidence_digest() {
        let sqlite_path = temp_path("migration-0003.db");
        let _ = fs::remove_file(&sqlite_path);

        let op = ContentHash::hash(b"op-v2-inflight");
        let params = ContentHash::hash(b"params-v2");
        let policy = ContentHash::hash(b"policy-v2");
        let clearance = ContentHash::hash(b"clearance-v2");
        let evidence = ContentHash::hash(b"evidence-v3");
        let lease = LeaseToken::from_persisted("lease-v2").unwrap();

        // Create a v2 schema database manually with an existing InFlight operation (no pre_dispatch_evidence_digest column).
        {
            let conn = Connection::open(&sqlite_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE schema_migrations (
                    version INTEGER PRIMARY KEY NOT NULL,
                    name TEXT NOT NULL,
                    applied_at INTEGER NOT NULL
                );",
            )
            .unwrap();
            conn.execute_batch(MIGRATIONS[0].2).unwrap();
            conn.execute(
                "INSERT INTO schema_migrations (version, name, applied_at) VALUES (1, '0001_initial_journal_schema', 1000)",
                [],
            )
            .unwrap();
            conn.execute_batch(MIGRATIONS[1].2).unwrap();
            conn.execute(
                "INSERT INTO schema_migrations (version, name, applied_at) VALUES (2, '0002_signed_leases_and_audit_events', 1000)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO operations (operation_id, parameters_digest, status, conflicted, lease_id, policy_digest, safety_clearance_hash, session_name, created_at, updated_at) \
                 VALUES (?1, ?2, 'InFlight', 0, ?3, ?4, ?5, 'sessions/v2-1', 1000, 1000)",
                params![
                    op.to_hex(),
                    params.to_hex(),
                    lease.as_str(),
                    policy.to_hex(),
                    clearance.to_hex(),
                ],
            )
            .unwrap();
        }

        let journal = SqliteJournal::open(&sqlite_path).unwrap();
        assert_eq!(journal.schema_version().unwrap(), 3);

        // Existing in-flight row survives migration with NULL pre_dispatch_evidence_digest.
        let entry = journal.get_entry(&op).unwrap().unwrap();
        assert_eq!(entry.status, Status::InFlight);
        assert_eq!(entry.session_name.as_deref(), Some("sessions/v2-1"));
        assert_eq!(entry.pre_dispatch_evidence_digest, None);

        // Pre-migration NULL row must fail closed during reconciliation.
        assert!(matches!(
            journal.resume_for_reconciliation(op, params, &lease, policy, clearance, evidence),
            Err(JournalError::PreDispatchEvidenceDigestMismatch {
                operation_id,
                expected,
                found,
            }) if operation_id == op && expected == ContentHash::ZERO && found == evidence
        ));

        let _ = fs::remove_file(&sqlite_path);
        let _ = fs::remove_file(format!("{}-wal", sqlite_path.display()));
        let _ = fs::remove_file(format!("{}-shm", sqlite_path.display()));
    }
}
