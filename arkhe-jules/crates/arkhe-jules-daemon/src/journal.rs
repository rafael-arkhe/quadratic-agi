use arkhe_jules_core::ContentHash;
use arkhe_jules_journal::{
    AdmissionResult, FileJournal, JournalEntry, JournalError, SqliteJournal, Status,
};
use arkhe_jules_kernel::{ContainmentRejection, JournalLookup, JournalStore};
use clap::ValueEnum;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

const SQLITE_HEADER_MAGIC: &[u8; 16] = b"SQLite format 3\0";

/// Backend de persistência do journal suportado pelo `arkhe-jules-daemon`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum JournalBackend {
    /// Banco SQLite em modo WAL com `synchronous = FULL` (padrão).
    Sqlite,
    /// Arquivo JSON legado (somente via seleção explícita `--journal-backend=file`).
    File,
}

impl JournalBackend {
    pub fn default_journal_path(self) -> PathBuf {
        match self {
            Self::Sqlite => PathBuf::from("/var/lib/arkhe-jules/journal.db"),
            Self::File => PathBuf::from("/var/lib/arkhe-jules/journal.json"),
        }
    }
}

/// Abstração de journal do daemon que delega para `SqliteJournal` ou `FileJournal`
/// e implementa `arkhe_jules_kernel::JournalStore`.
pub enum DaemonJournal {
    Sqlite(SqliteJournal),
    File(FileJournal),
}

impl From<SqliteJournal> for DaemonJournal {
    fn from(journal: SqliteJournal) -> Self {
        Self::Sqlite(journal)
    }
}

impl From<FileJournal> for DaemonJournal {
    fn from(journal: FileJournal) -> Self {
        Self::File(journal)
    }
}

fn reject_legacy_json_for_sqlite(path: &Path) -> Result<(), JournalError> {
    if !path.exists() {
        return Ok(());
    }
    let mut file = File::open(path)?;
    let mut header = [0u8; 64];
    let n = file.read(&mut header)?;
    if n == 0 {
        return Ok(());
    }
    let prefix = &header[..n];
    if prefix.starts_with(SQLITE_HEADER_MAGIC) {
        return Ok(());
    }
    let trimmed = prefix.iter().copied().find(|b| !b.is_ascii_whitespace());
    if trimmed == Some(b'{') {
        return Err(JournalError::Serialization(format!(
            "o arquivo '{}' parece ser um journal JSON legado; use --journal-backend=file explicitamente ou informe um caminho SQLite separado",
            path.display()
        )));
    }
    Ok(())
}

impl DaemonJournal {
    pub fn open_with_backend(
        path: impl Into<PathBuf>,
        backend: JournalBackend,
    ) -> Result<Self, JournalError> {
        let path = path.into();
        match backend {
            JournalBackend::Sqlite => {
                reject_legacy_json_for_sqlite(&path)?;
                Ok(Self::Sqlite(SqliteJournal::open(path)?))
            }
            JournalBackend::File => Ok(Self::File(FileJournal::open(path)?)),
        }
    }

    pub fn open_sqlite(path: impl Into<PathBuf>) -> Result<Self, JournalError> {
        Self::open_with_backend(path, JournalBackend::Sqlite)
    }

    pub fn open_file(path: impl Into<PathBuf>) -> Result<Self, JournalError> {
        Self::open_with_backend(path, JournalBackend::File)
    }

    pub fn journal_mode(&self) -> Result<String, JournalError> {
        match self {
            Self::Sqlite(j) => Ok(j.journal_mode()?.to_ascii_lowercase()),
            Self::File(_) => Ok("file".to_string()),
        }
    }

    pub fn synchronous_mode(&self) -> Result<Option<i64>, JournalError> {
        match self {
            Self::Sqlite(j) => Ok(Some(j.synchronous_mode()?)),
            Self::File(_) => Ok(None),
        }
    }

    pub fn admit_operation(
        &self,
        operation_id: ContentHash,
        parameters_digest: ContentHash,
    ) -> Result<AdmissionResult, JournalError> {
        match self {
            Self::Sqlite(j) => j.admit_operation(operation_id, parameters_digest),
            Self::File(j) => j.admit_operation(operation_id, parameters_digest),
        }
    }

    pub fn get_entry(
        &self,
        operation_id: &ContentHash,
    ) -> Result<Option<JournalEntry>, JournalError> {
        match self {
            Self::Sqlite(j) => j.get_entry(operation_id),
            Self::File(j) => j.get_entry(operation_id),
        }
    }

    pub fn get_status(&self, operation_id: &ContentHash) -> Result<Option<Status>, JournalError> {
        match self {
            Self::Sqlite(j) => j.get_status(operation_id),
            Self::File(j) => j.get_status(operation_id),
        }
    }

    pub fn get_response(
        &self,
        operation_id: &ContentHash,
    ) -> Result<Option<Vec<u8>>, JournalError> {
        match self {
            Self::Sqlite(j) => j.get_response(operation_id),
            Self::File(j) => j.get_response(operation_id),
        }
    }

    pub fn list_reconcilable(&self) -> Result<Vec<JournalEntry>, JournalError> {
        match self {
            Self::Sqlite(j) => j.list_reconcilable(),
            Self::File(j) => j.list_reconcilable(),
        }
    }

    pub fn mark_awaiting_review(
        &self,
        operation_id: ContentHash,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        match self {
            Self::Sqlite(j) => j.mark_awaiting_review(operation_id, response),
            Self::File(j) => j.mark_awaiting_review(operation_id, response),
        }
    }

    pub fn mark_completed(
        &self,
        operation_id: ContentHash,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        match self {
            Self::Sqlite(j) => j.mark_completed(operation_id, response),
            Self::File(j) => j.mark_completed(operation_id, response),
        }
    }

    pub fn promote_to_completed(
        &self,
        operation_id: ContentHash,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        match self {
            Self::Sqlite(j) => j.promote_to_completed(operation_id, response),
            Self::File(j) => j.promote_to_completed(operation_id, response),
        }
    }

    pub fn reconcile_to_awaiting_review(
        &self,
        operation_id: ContentHash,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        match self {
            Self::Sqlite(j) => j.reconcile_to_awaiting_review(operation_id, response),
            Self::File(j) => j.reconcile_to_awaiting_review(operation_id, response),
        }
    }

    pub fn reconcile_to_completed(
        &self,
        operation_id: ContentHash,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        match self {
            Self::Sqlite(j) => j.reconcile_to_completed(operation_id, response),
            Self::File(j) => j.reconcile_to_completed(operation_id, response),
        }
    }

    pub fn reconcile_to_failed(
        &self,
        operation_id: ContentHash,
        reason: &str,
    ) -> Result<(), JournalError> {
        match self {
            Self::Sqlite(j) => j.reconcile_to_failed(operation_id, reason),
            Self::File(j) => j.reconcile_to_failed(operation_id, reason),
        }
    }

    pub fn mark_failed(&self, operation_id: ContentHash) -> Result<(), JournalError> {
        match self {
            Self::Sqlite(j) => j.mark_failed(operation_id),
            Self::File(j) => j.mark_failed(operation_id),
        }
    }

    pub fn mark_failed_with_reason(
        &self,
        operation_id: ContentHash,
        reason: &str,
    ) -> Result<(), JournalError> {
        match self {
            Self::Sqlite(j) => j.mark_failed_with_reason(operation_id, reason),
            Self::File(j) => j.mark_failed_with_reason(operation_id, reason),
        }
    }

    pub fn set_request_payload(
        &self,
        operation_id: ContentHash,
        payload: Vec<u8>,
    ) -> Result<(), JournalError> {
        match self {
            Self::Sqlite(j) => j.set_request_payload(operation_id, payload),
            Self::File(j) => j.set_request_payload(operation_id, payload),
        }
    }

    pub fn record_session(
        &self,
        operation_id: ContentHash,
        lease_id: &str,
        session_name: &str,
        session_url: Option<&str>,
    ) -> Result<(), JournalError> {
        match self {
            Self::Sqlite(j) => j.record_session(operation_id, lease_id, session_name, session_url),
            Self::File(j) => j.record_session_metadata(
                operation_id,
                session_name.to_string(),
                session_url.map(str::to_string),
            ),
        }
    }

    pub fn mark_manual_reconciliation(
        &self,
        operation_id: ContentHash,
    ) -> Result<(), JournalError> {
        match self {
            Self::Sqlite(j) => j.mark_manual_reconciliation(operation_id),
            Self::File(j) => j.mark_manual_reconciliation(operation_id),
        }
    }

    pub fn mark_manual_reconciliation_with_reason(
        &self,
        operation_id: ContentHash,
        reason: &str,
    ) -> Result<(), JournalError> {
        match self {
            Self::Sqlite(j) => j.mark_manual_reconciliation_with_reason(operation_id, reason),
            Self::File(j) => j.mark_manual_reconciliation_with_reason(operation_id, reason),
        }
    }
}

impl JournalStore for DaemonJournal {
    fn lookup(&self, operation_id: &ContentHash) -> JournalLookup {
        match self {
            Self::Sqlite(j) => j.lookup(operation_id),
            Self::File(j) => j.lookup(operation_id),
        }
    }

    fn acquire_dispatch_lease(
        &self,
        operation_id: &ContentHash,
        parameters_digest: &ContentHash,
        lease_id: &str,
    ) -> Result<(), ContainmentRejection> {
        match self {
            Self::Sqlite(j) => j.acquire_dispatch_lease(operation_id, parameters_digest, lease_id),
            Self::File(j) => j.acquire_dispatch_lease(operation_id, parameters_digest, lease_id),
        }
    }

    fn verify_dispatch_lease(
        &self,
        operation_id: &ContentHash,
        parameters_digest: &ContentHash,
        lease_id: &str,
    ) -> Result<(), ContainmentRejection> {
        match self {
            Self::Sqlite(j) => j.verify_dispatch_lease(operation_id, parameters_digest, lease_id),
            Self::File(j) => j.verify_dispatch_lease(operation_id, parameters_digest, lease_id),
        }
    }

    fn resume_reconciliation_lease(
        &self,
        operation_id: &ContentHash,
        parameters_digest: &ContentHash,
        lease_id: &str,
    ) -> Result<(), ContainmentRejection> {
        match self {
            Self::Sqlite(j) => {
                j.resume_reconciliation_lease(operation_id, parameters_digest, lease_id)
            }
            Self::File(j) => {
                j.resume_reconciliation_lease(operation_id, parameters_digest, lease_id)
            }
        }
    }
}
