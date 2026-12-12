pub mod sqlite;

pub use sqlite::SqliteJournal;

use arkhe_jules_core::ContentHash;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use thiserror::Error;

static TMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Error)]
pub enum JournalError {
    #[error("journal lock poisoned")]
    LockPoisoned,
    #[error("journal I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("journal serialization error: {0}")]
    Serialization(String),
    #[error("journal sqlite error: {0}")]
    Sqlite(String),
    #[error("operation {operation_id} not found in journal")]
    OperationNotFound { operation_id: ContentHash },
    #[error("operation {operation_id} has a conflicting journal entry")]
    Conflict { operation_id: ContentHash },
    #[error("lease token mismatch for operation {operation_id}")]
    LeaseMismatch { operation_id: ContentHash },
    #[error("operation {operation_id} has no recorded session_name for reconciliation")]
    MissingSessionName { operation_id: ContentHash },
    #[error(
        "invalid journal state transition for {operation_id}: cannot transition from {from:?} to {to:?}"
    )]
    InvalidTransition {
        operation_id: ContentHash,
        from: Status,
        to: Status,
    },
}

impl From<serde_json::Error> for JournalError {
    fn from(err: serde_json::Error) -> Self {
        Self::Serialization(err.to_string())
    }
}

impl From<rusqlite::Error> for JournalError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Sqlite(err.to_string())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Status {
    #[serde(alias = "Pending")]
    Admitted,
    InFlight,
    AwaitingReview,
    Completed,
    Failed,
    ManualReconciliationRequired,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdmissionResult {
    New,
    AlreadyCompleted {
        operation_id: ContentHash,
        parameters_digest: ContentHash,
        response: Vec<u8>,
    },
    AwaitingReview {
        operation_id: ContentHash,
        parameters_digest: ContentHash,
        response: Vec<u8>,
    },
    InFlight {
        operation_id: ContentHash,
        parameters_digest: ContentHash,
    },
    PriorFailure {
        operation_id: ContentHash,
        parameters_digest: ContentHash,
    },
    ManualReconciliationRequired {
        operation_id: ContentHash,
        parameters_digest: ContentHash,
    },
    Conflict {
        operation_id: ContentHash,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalEntry {
    pub operation_id: ContentHash,
    pub parameters_digest: ContentHash,
    pub status: Status,
    pub conflicted: bool,
    #[serde(default)]
    pub lease_id: Option<String>,
    #[serde(default)]
    pub session_name: Option<String>,
    #[serde(default)]
    pub session_url: Option<String>,
    #[serde(default)]
    pub failure_reason: Option<String>,
    #[serde(default)]
    pub request_payload: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Entry {
    parameters_digest: ContentHash,
    status: Status,
    conflicted: bool,
    response: Option<Vec<u8>>,
    #[serde(default)]
    lease_id: Option<String>,
    #[serde(default)]
    session_name: Option<String>,
    #[serde(default)]
    session_url: Option<String>,
    #[serde(default)]
    failure_reason: Option<String>,
    #[serde(default)]
    request_payload: Option<Vec<u8>>,
}

fn admit_in_map(
    map: &mut HashMap<ContentHash, Entry>,
    operation_id: ContentHash,
    parameters_digest: ContentHash,
) -> (AdmissionResult, bool) {
    match map.get_mut(&operation_id) {
        None => {
            map.insert(
                operation_id,
                Entry {
                    parameters_digest,
                    status: Status::Admitted,
                    conflicted: false,
                    response: None,
                    lease_id: None,
                    session_name: None,
                    session_url: None,
                    failure_reason: None,
                    request_payload: None,
                },
            );
            (AdmissionResult::New, true)
        }
        Some(e) if e.conflicted => (AdmissionResult::Conflict { operation_id }, false),
        Some(e) if e.parameters_digest != parameters_digest => {
            e.conflicted = true;
            (AdmissionResult::Conflict { operation_id }, true)
        }
        Some(e) => {
            let result = match e.status {
                Status::Admitted | Status::InFlight => AdmissionResult::InFlight {
                    operation_id,
                    parameters_digest,
                },
                Status::AwaitingReview => AdmissionResult::AwaitingReview {
                    operation_id,
                    parameters_digest,
                    response: e.response.clone().unwrap_or_default(),
                },
                Status::Completed => AdmissionResult::AlreadyCompleted {
                    operation_id,
                    parameters_digest,
                    response: e.response.clone().unwrap_or_default(),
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
            };
            (result, false)
        }
    }
}

fn acquire_lease_in_map(
    map: &mut HashMap<ContentHash, Entry>,
    operation_id: ContentHash,
    parameters_digest: ContentHash,
    lease_id: &str,
) -> Result<(), JournalError> {
    let entry = map
        .get_mut(&operation_id)
        .ok_or(JournalError::OperationNotFound { operation_id })?;
    if entry.conflicted || entry.parameters_digest != parameters_digest {
        return Err(JournalError::Conflict { operation_id });
    }
    if entry.status != Status::Admitted {
        return Err(JournalError::InvalidTransition {
            operation_id,
            from: entry.status,
            to: Status::InFlight,
        });
    }
    entry.status = Status::InFlight;
    entry.lease_id = Some(lease_id.to_owned());
    Ok(())
}

fn resume_for_reconciliation_in_map(
    map: &mut HashMap<ContentHash, Entry>,
    operation_id: ContentHash,
    parameters_digest: ContentHash,
    lease_id: &str,
) -> Result<(), JournalError> {
    let entry = map
        .get_mut(&operation_id)
        .ok_or(JournalError::OperationNotFound { operation_id })?;
    if entry.conflicted || entry.parameters_digest != parameters_digest {
        return Err(JournalError::Conflict { operation_id });
    }
    if entry.session_name.is_none() {
        return Err(JournalError::MissingSessionName { operation_id });
    }
    if entry.lease_id.as_deref() != Some(lease_id) {
        return Err(JournalError::LeaseMismatch { operation_id });
    }
    match entry.status {
        Status::InFlight => Ok(()),
        Status::ManualReconciliationRequired => {
            entry.status = Status::InFlight;
            Ok(())
        }
        other => Err(JournalError::InvalidTransition {
            operation_id,
            from: other,
            to: Status::InFlight,
        }),
    }
}

fn transition_in_map(
    map: &mut HashMap<ContentHash, Entry>,
    operation_id: ContentHash,
    target: Status,
    response: Option<Vec<u8>>,
) -> Result<(), JournalError> {
    let entry = map
        .get_mut(&operation_id)
        .ok_or(JournalError::OperationNotFound { operation_id })?;
    let allowed_source = matches!(entry.status, Status::Admitted | Status::InFlight);
    if entry.conflicted || !allowed_source {
        return Err(JournalError::InvalidTransition {
            operation_id,
            from: entry.status,
            to: target,
        });
    }
    entry.status = target;
    if let Some(resp) = response {
        entry.response = Some(resp);
    }
    Ok(())
}

fn get_entry_in_map(
    map: &HashMap<ContentHash, Entry>,
    operation_id: &ContentHash,
) -> Option<JournalEntry> {
    map.get(operation_id).map(|e| JournalEntry {
        operation_id: *operation_id,
        parameters_digest: e.parameters_digest,
        status: e.status,
        conflicted: e.conflicted,
        lease_id: e.lease_id.clone(),
        session_name: e.session_name.clone(),
        session_url: e.session_url.clone(),
        failure_reason: e.failure_reason.clone(),
        request_payload: e.request_payload.clone(),
    })
}

pub struct InMemoryJournal {
    inner: Mutex<HashMap<ContentHash, Entry>>,
}

impl InMemoryJournal {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
        }
    }

    pub fn admit_operation(
        &self,
        operation_id: ContentHash,
        parameters_digest: ContentHash,
    ) -> Result<AdmissionResult, JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        let (result, _) = admit_in_map(&mut g, operation_id, parameters_digest);
        Ok(result)
    }

    pub fn get_entry(
        &self,
        operation_id: &ContentHash,
    ) -> Result<Option<JournalEntry>, JournalError> {
        let g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        Ok(get_entry_in_map(&g, operation_id))
    }

    pub fn get_status(&self, operation_id: &ContentHash) -> Result<Option<Status>, JournalError> {
        let g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        Ok(g.get(operation_id).map(|e| e.status))
    }

    pub fn get_response(
        &self,
        operation_id: &ContentHash,
    ) -> Result<Option<Vec<u8>>, JournalError> {
        let g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        Ok(g.get(operation_id).and_then(|e| e.response.clone()))
    }

    pub fn mark_completed(
        &self,
        operation_id: ContentHash,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        transition_in_map(&mut g, operation_id, Status::Completed, Some(response))
    }

    pub fn mark_failed(&self, operation_id: ContentHash) -> Result<(), JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        transition_in_map(&mut g, operation_id, Status::Failed, None)
    }

    pub fn mark_manual_reconciliation(
        &self,
        operation_id: ContentHash,
    ) -> Result<(), JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        transition_in_map(
            &mut g,
            operation_id,
            Status::ManualReconciliationRequired,
            None,
        )
    }

    pub fn acquire_lease(
        &self,
        operation_id: ContentHash,
        parameters_digest: ContentHash,
        lease_id: &str,
    ) -> Result<(), JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        acquire_lease_in_map(&mut g, operation_id, parameters_digest, lease_id)
    }

    pub fn resume_for_reconciliation(
        &self,
        operation_id: ContentHash,
        parameters_digest: ContentHash,
        lease_id: &str,
    ) -> Result<(), JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        resume_for_reconciliation_in_map(&mut g, operation_id, parameters_digest, lease_id)
    }

    pub fn mark_awaiting_review(
        &self,
        operation_id: ContentHash,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        transition_in_map(&mut g, operation_id, Status::AwaitingReview, Some(response))
    }
}

impl Default for InMemoryJournal {
    fn default() -> Self {
        Self::new()
    }
}

pub struct FileJournal {
    path: PathBuf,
    inner: Mutex<HashMap<ContentHash, Entry>>,
}

impl FileJournal {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, JournalError> {
        let path = path.into();
        let entries = match fs::read(&path) {
            Ok(bytes) => {
                let raw: BTreeMap<String, Entry> = serde_json::from_slice(&bytes)?;
                let mut map = HashMap::with_capacity(raw.len());
                for (hex_key, entry) in raw {
                    let decoded = hex::decode(&hex_key).map_err(|e| {
                        JournalError::Serialization(format!(
                            "invalid hex operation_id '{hex_key}': {e}"
                        ))
                    })?;
                    let hash_bytes: [u8; 32] = decoded.try_into().map_err(|v: Vec<u8>| {
                        JournalError::Serialization(format!(
                            "operation_id '{hex_key}' must be 32 bytes, got {}",
                            v.len()
                        ))
                    })?;
                    map.insert(ContentHash(hash_bytes), entry);
                }
                map
            }
            Err(err) if err.kind() == ErrorKind::NotFound => HashMap::new(),
            Err(err) => return Err(JournalError::Io(err)),
        };

        Ok(Self {
            path,
            inner: Mutex::new(entries),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn persist(&self, map: &HashMap<ContentHash, Entry>) -> Result<(), JournalError> {
        let serialized: BTreeMap<String, &Entry> =
            map.iter().map(|(k, v)| (k.to_hex(), v)).collect();
        let bytes = serde_json::to_vec_pretty(&serialized)?;

        let dir = match self.path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => {
                fs::create_dir_all(parent)?;
                parent
            }
            _ => Path::new("."),
        };

        let file_name = self
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("journal");
        let seq = TMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_path = dir.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

        let write_result = (|| -> Result<(), JournalError> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&tmp_path, &self.path)?;
            if let Ok(dir_handle) = fs::File::open(dir) {
                let _ = dir_handle.sync_all();
            }
            Ok(())
        })();

        if write_result.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }

        write_result
    }

    pub fn admit_operation(
        &self,
        operation_id: ContentHash,
        parameters_digest: ContentHash,
    ) -> Result<AdmissionResult, JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        let prev = g.get(&operation_id).cloned();
        let (result, mutated) = admit_in_map(&mut g, operation_id, parameters_digest);
        if mutated {
            if let Err(err) = self.persist(&g) {
                match prev {
                    Some(old) => {
                        g.insert(operation_id, old);
                    }
                    None => {
                        g.remove(&operation_id);
                    }
                }
                return Err(err);
            }
        }
        Ok(result)
    }

    pub fn get_entry(
        &self,
        operation_id: &ContentHash,
    ) -> Result<Option<JournalEntry>, JournalError> {
        let g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        Ok(get_entry_in_map(&g, operation_id))
    }

    pub fn get_status(&self, operation_id: &ContentHash) -> Result<Option<Status>, JournalError> {
        let g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        Ok(g.get(operation_id).map(|e| e.status))
    }

    pub fn get_response(
        &self,
        operation_id: &ContentHash,
    ) -> Result<Option<Vec<u8>>, JournalError> {
        let g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        Ok(g.get(operation_id).and_then(|e| e.response.clone()))
    }

    fn transition_and_persist(
        &self,
        operation_id: ContentHash,
        target: Status,
        response: Option<Vec<u8>>,
    ) -> Result<(), JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        let prev = g.get(&operation_id).cloned();
        transition_in_map(&mut g, operation_id, target, response)?;
        if let Err(err) = self.persist(&g) {
            if let Some(old) = prev {
                g.insert(operation_id, old);
            }
            return Err(err);
        }
        Ok(())
    }

    pub fn mark_completed(
        &self,
        operation_id: ContentHash,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        self.transition_and_persist(operation_id, Status::Completed, Some(response))
    }

    pub fn mark_failed(&self, operation_id: ContentHash) -> Result<(), JournalError> {
        self.transition_and_persist(operation_id, Status::Failed, None)
    }

    pub fn mark_manual_reconciliation(
        &self,
        operation_id: ContentHash,
    ) -> Result<(), JournalError> {
        self.transition_and_persist(operation_id, Status::ManualReconciliationRequired, None)
    }

    pub fn acquire_lease(
        &self,
        operation_id: ContentHash,
        parameters_digest: ContentHash,
        lease_id: &str,
    ) -> Result<(), JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        let prev = g.get(&operation_id).cloned();
        acquire_lease_in_map(&mut g, operation_id, parameters_digest, lease_id)?;
        if let Err(err) = self.persist(&g) {
            if let Some(old) = prev {
                g.insert(operation_id, old);
            }
            return Err(err);
        }
        Ok(())
    }

    pub fn resume_for_reconciliation(
        &self,
        operation_id: ContentHash,
        parameters_digest: ContentHash,
        lease_id: &str,
    ) -> Result<(), JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        let prev = g.get(&operation_id).cloned();
        resume_for_reconciliation_in_map(&mut g, operation_id, parameters_digest, lease_id)?;
        if let Err(err) = self.persist(&g) {
            if let Some(old) = prev {
                g.insert(operation_id, old);
            }
            return Err(err);
        }
        Ok(())
    }

    pub fn mark_awaiting_review(
        &self,
        operation_id: ContentHash,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        self.transition_and_persist(operation_id, Status::AwaitingReview, Some(response))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn unique_temp_path(label: &str) -> PathBuf {
        let seq = TMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "arkhe-jules-journal-test-{label}-{}-{seq}.json",
            std::process::id()
        ))
    }

    #[test]
    fn in_memory_admission_distinguishes_all_states() {
        let journal = InMemoryJournal::new();
        let params = ContentHash::hash(b"params-1");
        let other_params = ContentHash::hash(b"params-2");

        // New -> InFlight
        let op_inflight = ContentHash::hash(b"op-inflight");
        assert_eq!(
            journal.admit_operation(op_inflight, params).unwrap(),
            AdmissionResult::New
        );
        assert_eq!(
            journal.admit_operation(op_inflight, params).unwrap(),
            AdmissionResult::InFlight {
                operation_id: op_inflight,
                parameters_digest: params
            }
        );

        // Completed -> AlreadyCompleted with cached response
        let op_done = ContentHash::hash(b"op-done");
        assert_eq!(
            journal.admit_operation(op_done, params).unwrap(),
            AdmissionResult::New
        );
        journal
            .mark_completed(op_done, b"{\"ok\":true}".to_vec())
            .unwrap();
        assert_eq!(
            journal.admit_operation(op_done, params).unwrap(),
            AdmissionResult::AlreadyCompleted {
                operation_id: op_done,
                parameters_digest: params,
                response: b"{\"ok\":true}".to_vec(),
            }
        );

        // Failed -> PriorFailure
        let op_failed = ContentHash::hash(b"op-failed");
        assert_eq!(
            journal.admit_operation(op_failed, params).unwrap(),
            AdmissionResult::New
        );
        journal.mark_failed(op_failed).unwrap();
        assert_eq!(
            journal.admit_operation(op_failed, params).unwrap(),
            AdmissionResult::PriorFailure {
                operation_id: op_failed,
                parameters_digest: params
            }
        );

        // ManualReconciliationRequired -> ManualReconciliationRequired
        let op_manual = ContentHash::hash(b"op-manual");
        assert_eq!(
            journal.admit_operation(op_manual, params).unwrap(),
            AdmissionResult::New
        );
        journal.mark_manual_reconciliation(op_manual).unwrap();
        assert_eq!(
            journal.admit_operation(op_manual, params).unwrap(),
            AdmissionResult::ManualReconciliationRequired {
                operation_id: op_manual,
                parameters_digest: params,
            }
        );

        // Different parameters -> Conflict (and sticky on subsequent calls even with original params)
        let op_conflict = ContentHash::hash(b"op-conflict");
        assert_eq!(
            journal.admit_operation(op_conflict, params).unwrap(),
            AdmissionResult::New
        );
        assert_eq!(
            journal.admit_operation(op_conflict, other_params).unwrap(),
            AdmissionResult::Conflict {
                operation_id: op_conflict
            }
        );
        assert_eq!(
            journal.admit_operation(op_conflict, params).unwrap(),
            AdmissionResult::Conflict {
                operation_id: op_conflict
            }
        );
    }

    #[test]
    fn rejects_missing_and_invalid_state_transitions() {
        let journal = InMemoryJournal::new();
        let params = ContentHash::hash(b"p");
        let missing = ContentHash::hash(b"missing");

        assert!(matches!(
            journal.mark_completed(missing, b"resp".to_vec()),
            Err(JournalError::OperationNotFound { operation_id }) if operation_id == missing
        ));
        assert!(matches!(
            journal.mark_failed(missing),
            Err(JournalError::OperationNotFound { operation_id }) if operation_id == missing
        ));
        assert!(matches!(
            journal.mark_manual_reconciliation(missing),
            Err(JournalError::OperationNotFound { operation_id }) if operation_id == missing
        ));

        // Completed cannot transition again
        let op_done = ContentHash::hash(b"done");
        journal.admit_operation(op_done, params).unwrap();
        journal.mark_completed(op_done, b"ok".to_vec()).unwrap();
        assert!(matches!(
            journal.mark_failed(op_done),
            Err(JournalError::InvalidTransition {
                from: Status::Completed,
                to: Status::Failed,
                ..
            })
        ));
        assert!(matches!(
            journal.mark_manual_reconciliation(op_done),
            Err(JournalError::InvalidTransition {
                from: Status::Completed,
                to: Status::ManualReconciliationRequired,
                ..
            })
        ));
        assert!(matches!(
            journal.mark_completed(op_done, b"again".to_vec()),
            Err(JournalError::InvalidTransition {
                from: Status::Completed,
                to: Status::Completed,
                ..
            })
        ));

        // Failed cannot transition again
        let op_fail = ContentHash::hash(b"fail");
        journal.admit_operation(op_fail, params).unwrap();
        journal.mark_failed(op_fail).unwrap();
        assert!(matches!(
            journal.mark_completed(op_fail, b"ok".to_vec()),
            Err(JournalError::InvalidTransition {
                from: Status::Failed,
                to: Status::Completed,
                ..
            })
        ));

        // ManualReconciliationRequired cannot transition again
        let op_manual = ContentHash::hash(b"manual");
        journal.admit_operation(op_manual, params).unwrap();
        journal.mark_manual_reconciliation(op_manual).unwrap();
        assert!(matches!(
            journal.mark_completed(op_manual, b"ok".to_vec()),
            Err(JournalError::InvalidTransition {
                from: Status::ManualReconciliationRequired,
                to: Status::Completed,
                ..
            })
        ));

        // Conflicted entry cannot transition even if status is Pending
        let op_conf = ContentHash::hash(b"conf");
        journal.admit_operation(op_conf, params).unwrap();
        journal
            .admit_operation(op_conf, ContentHash::hash(b"other"))
            .unwrap();
        assert!(matches!(
            journal.mark_completed(op_conf, b"ok".to_vec()),
            Err(JournalError::InvalidTransition { .. })
        ));
    }

    #[test]
    fn poisoned_lock_returns_error_instead_of_panicking() {
        let journal = Arc::new(InMemoryJournal::new());
        let j_clone = journal.clone();
        let _ = std::thread::spawn(move || {
            let _guard = j_clone.inner.lock().unwrap();
            panic!("poison mutex intentionally");
        })
        .join();

        let op = ContentHash::hash(b"op");
        let params = ContentHash::hash(b"params");
        assert!(matches!(
            journal.admit_operation(op, params),
            Err(JournalError::LockPoisoned)
        ));
        assert!(matches!(
            journal.get_entry(&op),
            Err(JournalError::LockPoisoned)
        ));
        assert!(matches!(
            journal.get_status(&op),
            Err(JournalError::LockPoisoned)
        ));
        assert!(matches!(
            journal.get_response(&op),
            Err(JournalError::LockPoisoned)
        ));
        assert!(matches!(
            journal.mark_completed(op, b"resp".to_vec()),
            Err(JournalError::LockPoisoned)
        ));
        assert!(matches!(
            journal.mark_failed(op),
            Err(JournalError::LockPoisoned)
        ));
        assert!(matches!(
            journal.mark_manual_reconciliation(op),
            Err(JournalError::LockPoisoned)
        ));
    }

    #[test]
    fn file_journal_persists_entries_across_restarts() {
        let path = unique_temp_path("persist");
        let _ = fs::remove_file(&path);

        let params = ContentHash::hash(b"params");
        let op_completed = ContentHash::hash(b"op-completed");
        let op_failed = ContentHash::hash(b"op-failed");
        let op_manual = ContentHash::hash(b"op-manual");
        let op_pending = ContentHash::hash(b"op-pending");
        let op_conflict = ContentHash::hash(b"op-conflict");

        {
            let journal = FileJournal::open(&path).unwrap();
            assert_eq!(
                journal.admit_operation(op_completed, params).unwrap(),
                AdmissionResult::New
            );
            journal
                .mark_completed(op_completed, b"cached-payload".to_vec())
                .unwrap();

            assert_eq!(
                journal.admit_operation(op_failed, params).unwrap(),
                AdmissionResult::New
            );
            journal.mark_failed(op_failed).unwrap();

            assert_eq!(
                journal.admit_operation(op_manual, params).unwrap(),
                AdmissionResult::New
            );
            journal.mark_manual_reconciliation(op_manual).unwrap();

            assert_eq!(
                journal.admit_operation(op_pending, params).unwrap(),
                AdmissionResult::New
            );

            assert_eq!(
                journal.admit_operation(op_conflict, params).unwrap(),
                AdmissionResult::New
            );
            assert_eq!(
                journal
                    .admit_operation(op_conflict, ContentHash::hash(b"different"))
                    .unwrap(),
                AdmissionResult::Conflict {
                    operation_id: op_conflict
                }
            );
        }

        // Re-open from disk and verify every status and cached response survived
        let reopened = FileJournal::open(&path).unwrap();
        assert_eq!(
            reopened.admit_operation(op_completed, params).unwrap(),
            AdmissionResult::AlreadyCompleted {
                operation_id: op_completed,
                parameters_digest: params,
                response: b"cached-payload".to_vec(),
            }
        );
        assert_eq!(
            reopened.admit_operation(op_failed, params).unwrap(),
            AdmissionResult::PriorFailure {
                operation_id: op_failed,
                parameters_digest: params
            }
        );
        assert_eq!(
            reopened.admit_operation(op_manual, params).unwrap(),
            AdmissionResult::ManualReconciliationRequired {
                operation_id: op_manual,
                parameters_digest: params,
            }
        );
        assert_eq!(
            reopened.admit_operation(op_pending, params).unwrap(),
            AdmissionResult::InFlight {
                operation_id: op_pending,
                parameters_digest: params
            }
        );
        assert_eq!(
            reopened.admit_operation(op_conflict, params).unwrap(),
            AdmissionResult::Conflict {
                operation_id: op_conflict
            }
        );
        assert_eq!(
            reopened.get_response(&op_completed).unwrap(),
            Some(b"cached-payload".to_vec())
        );

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn file_journal_fails_closed_on_corrupt_or_truncated_file() {
        let path = unique_temp_path("corrupt");
        fs::write(&path, b"{not valid json").unwrap();

        assert!(matches!(
            FileJournal::open(&path),
            Err(JournalError::Serialization(_))
        ));
        // Ensure corrupt file was not overwritten
        assert_eq!(fs::read(&path).unwrap(), b"{not valid json");

        // Truncated (empty) file must also fail closed
        fs::write(&path, b"").unwrap();
        assert!(matches!(
            FileJournal::open(&path),
            Err(JournalError::Serialization(_))
        ));

        // Invalid hex key must also fail closed
        fs::write(
            &path,
            br#"{"not-hex":{"parameters_digest":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"status":"Pending","conflicted":false,"response":null}}"#,
        )
        .unwrap();
        assert!(matches!(
            FileJournal::open(&path),
            Err(JournalError::Serialization(_))
        ));

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn file_journal_poisoned_lock_returns_error() {
        let path = unique_temp_path("poison");
        let _ = fs::remove_file(&path);
        let journal = Arc::new(FileJournal::open(&path).unwrap());
        let j_clone = journal.clone();
        let _ = std::thread::spawn(move || {
            let _guard = j_clone.inner.lock().unwrap();
            panic!("poison file journal mutex");
        })
        .join();

        let op = ContentHash::hash(b"op");
        assert!(matches!(
            journal.admit_operation(op, ContentHash::hash(b"p")),
            Err(JournalError::LockPoisoned)
        ));
        assert!(matches!(
            journal.get_entry(&op),
            Err(JournalError::LockPoisoned)
        ));
        let _ = fs::remove_file(&path);
    }
}
