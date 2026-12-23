use crate::in_memory::{
    acquire_lease_in_map, admit_in_map, expire_stale_leases_in_map, fail_admitted_in_map,
    get_entry_in_map, promote_to_completed_in_map, reconcile_transition_in_map,
    record_session_in_map, resume_for_reconciliation_in_map, rollback_in_memory_in_map,
    set_request_payload_in_map, transition_in_map, Entry,
};
use crate::{
    state_machine, AdmissionResult, EffectReversibility, JournalEntry, JournalError, LeaseToken,
    ReconciliationCommitProof, ReconciliationMetadata, ReviewPromotionProof, SessionPromotionProof,
    Status, DEFAULT_LOCK_TIMEOUT,
};
use arkhe_jules_core::ContentHash;
use chrono::Utc;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub(crate) static TMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);
const LOCK_RETRY_INTERVAL: Duration = Duration::from_millis(5);

struct FileLockGuard {
    file: File,
}

impl Drop for FileLockGuard {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

pub struct FileJournal {
    path: PathBuf,
    lock_path: PathBuf,
    lock_timeout: Duration,
    pub(crate) inner: Mutex<HashMap<ContentHash, Entry>>,
}

pub(crate) fn lock_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

pub(crate) fn load_entries_from_disk(
    path: &Path,
) -> Result<HashMap<ContentHash, Entry>, JournalError> {
    match fs::read(path) {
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
            Ok(map)
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(HashMap::new()),
        Err(err) => Err(JournalError::Io(err)),
    }
}

impl FileJournal {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, JournalError> {
        Self::open_with_lock_timeout(path, DEFAULT_LOCK_TIMEOUT)
    }

    pub fn open_with_lock_timeout(
        path: impl Into<PathBuf>,
        lock_timeout: Duration,
    ) -> Result<Self, JournalError> {
        let path = path.into();
        let lock_path = lock_path_for(&path);
        let journal = Self {
            path,
            lock_path,
            lock_timeout,
            inner: Mutex::new(HashMap::new()),
        };
        let _flock = journal.acquire_file_lock()?;
        let entries = load_entries_from_disk(&journal.path)?;
        *journal
            .inner
            .lock()
            .map_err(|_| JournalError::LockPoisoned)? = entries;
        Ok(journal)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn lock_path(&self) -> &Path {
        &self.lock_path
    }

    fn acquire_file_lock(&self) -> Result<FileLockGuard, JournalError> {
        if let Some(parent) = self.lock_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&self.lock_path)?;

        let deadline = Instant::now() + self.lock_timeout;
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(FileLockGuard { file }),
                Err(TryLockError::WouldBlock) => {
                    if Instant::now() >= deadline {
                        return Err(JournalError::LockTimeout {
                            path: self.lock_path.clone(),
                            timeout_ms: self.lock_timeout.as_millis() as u64,
                        });
                    }
                    std::thread::sleep(LOCK_RETRY_INTERVAL);
                }
                Err(TryLockError::Error(err)) => return Err(JournalError::Io(err)),
            }
        }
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

    fn with_locked_read<T>(
        &self,
        f: impl FnOnce(&HashMap<ContentHash, Entry>) -> T,
    ) -> Result<T, JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        let _flock = self.acquire_file_lock()?;
        *g = load_entries_from_disk(&self.path)?;
        Ok(f(&g))
    }

    fn with_locked_write<T>(
        &self,
        f: impl FnOnce(&mut HashMap<ContentHash, Entry>) -> Result<(T, bool), JournalError>,
    ) -> Result<T, JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        let _flock = self.acquire_file_lock()?;
        let loaded = load_entries_from_disk(&self.path)?;
        *g = loaded;
        let snapshot = g.clone();
        let (result, mutated) = f(&mut g)?;
        if mutated {
            if let Err(err) = self.persist(&g) {
                *g = snapshot;
                return Err(err);
            }
        }
        Ok(result)
    }

    pub fn admit_operation(
        &self,
        operation_id: ContentHash,
        parameters_digest: ContentHash,
    ) -> Result<AdmissionResult, JournalError> {
        self.admit_operation_with_reversibility(
            operation_id,
            parameters_digest,
            EffectReversibility::Irreversible,
        )
    }

    pub fn admit_operation_with_reversibility(
        &self,
        operation_id: ContentHash,
        parameters_digest: ContentHash,
        effect_reversibility: EffectReversibility,
    ) -> Result<AdmissionResult, JournalError> {
        self.with_locked_write(|map| {
            Ok(admit_in_map(
                map,
                operation_id,
                parameters_digest,
                effect_reversibility,
            ))
        })
    }

    pub fn validate_in_memory_rollback(
        &self,
        operation_id: &ContentHash,
    ) -> Result<EffectReversibility, JournalError> {
        self.with_locked_read(|map| {
            let entry = map
                .get(operation_id)
                .ok_or(JournalError::OperationNotFound {
                    operation_id: *operation_id,
                })?;
            state_machine::validate_in_memory_rollback(entry.as_snapshot(*operation_id))?;
            Ok(entry.effect_reversibility)
        })?
    }

    pub fn rollback_in_memory(
        &self,
        operation_id: ContentHash,
        reason: impl Into<String>,
    ) -> Result<(), JournalError> {
        let reason = reason.into();
        self.with_locked_write(|map| {
            rollback_in_memory_in_map(map, operation_id, reason)?;
            Ok(((), true))
        })
    }

    pub fn get_entry(
        &self,
        operation_id: &ContentHash,
    ) -> Result<Option<JournalEntry>, JournalError> {
        self.with_locked_read(|map| get_entry_in_map(map, operation_id))
    }

    pub fn get_status(&self, operation_id: &ContentHash) -> Result<Option<Status>, JournalError> {
        self.with_locked_read(|map| map.get(operation_id).map(|e| e.status))
    }

    pub fn get_response(
        &self,
        operation_id: &ContentHash,
    ) -> Result<Option<Vec<u8>>, JournalError> {
        self.with_locked_read(|map| map.get(operation_id).and_then(|e| e.response.clone()))
    }

    #[allow(clippy::too_many_arguments)]
    fn transition_and_persist(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        target: Status,
        response: Option<Vec<u8>>,
        metadata: Option<ReconciliationMetadata>,
    ) -> Result<(), JournalError> {
        self.with_locked_write(|map| {
            transition_in_map(
                map,
                operation_id,
                proof,
                expected_fencing_epoch,
                target,
                response,
                metadata,
            )?;
            Ok(((), true))
        })
    }

    pub fn set_request_payload(
        &self,
        operation_id: ContentHash,
        payload: Vec<u8>,
    ) -> Result<(), JournalError> {
        self.with_locked_write(|map| {
            set_request_payload_in_map(map, operation_id, payload)?;
            Ok(((), true))
        })
    }

    pub fn fail_admitted(
        &self,
        operation_id: ContentHash,
        reason: impl Into<String>,
    ) -> Result<(), JournalError> {
        let reason = reason.into();
        self.with_locked_write(|map| {
            fail_admitted_in_map(map, operation_id, Some(reason))?;
            Ok(((), true))
        })
    }

    pub fn record_session(
        &self,
        operation_id: ContentHash,
        proof: &SessionPromotionProof,
        session_name: &str,
        session_url: Option<&str>,
    ) -> Result<(), JournalError> {
        self.record_session_at(
            operation_id,
            proof,
            session_name,
            session_url,
            Utc::now().timestamp(),
        )
    }

    pub fn record_session_at(
        &self,
        operation_id: ContentHash,
        proof: &SessionPromotionProof,
        session_name: &str,
        session_url: Option<&str>,
        now_unix_secs: i64,
    ) -> Result<(), JournalError> {
        self.with_locked_write(|map| {
            record_session_in_map(
                map,
                operation_id,
                proof,
                session_name.to_owned(),
                session_url.map(ToOwned::to_owned),
                now_unix_secs,
            )?;
            Ok(((), true))
        })
    }

    pub fn mark_awaiting_review(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        self.transition_and_persist(
            operation_id,
            proof,
            expected_fencing_epoch,
            Status::AwaitingReview,
            Some(response),
            None,
        )
    }

    pub fn mark_completed(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        self.transition_and_persist(
            operation_id,
            proof,
            expected_fencing_epoch,
            Status::Completed,
            Some(response),
            None,
        )
    }

    pub fn mark_failed(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
    ) -> Result<(), JournalError> {
        self.transition_and_persist(
            operation_id,
            proof,
            expected_fencing_epoch,
            Status::Failed,
            None,
            None,
        )
    }

    pub fn mark_failed_with_reason(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        reason: impl Into<String>,
    ) -> Result<(), JournalError> {
        self.transition_and_persist(
            operation_id,
            proof,
            expected_fencing_epoch,
            Status::Failed,
            None,
            Some(ReconciliationMetadata {
                session_name: None,
                session_url: None,
                failure_reason: Some(reason.into()),
            }),
        )
    }

    pub fn mark_manual_reconciliation(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
    ) -> Result<(), JournalError> {
        self.transition_and_persist(
            operation_id,
            proof,
            expected_fencing_epoch,
            Status::ManualReconciliationRequired,
            None,
            None,
        )
    }

    pub fn mark_manual_reconciliation_with_metadata(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        metadata: ReconciliationMetadata,
    ) -> Result<(), JournalError> {
        self.transition_and_persist(
            operation_id,
            proof,
            expected_fencing_epoch,
            Status::ManualReconciliationRequired,
            None,
            Some(metadata),
        )
    }

    pub fn mark_manual_reconciliation_with_reason(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        reason: impl Into<String>,
    ) -> Result<(), JournalError> {
        self.mark_manual_reconciliation_with_metadata(
            operation_id,
            proof,
            expected_fencing_epoch,
            ReconciliationMetadata {
                session_name: None,
                session_url: None,
                failure_reason: Some(reason.into()),
            },
        )
    }

    pub fn list_reconcilable(&self, limit: usize) -> Result<Vec<JournalEntry>, JournalError> {
        self.with_locked_read(|map| {
            let mut entries: Vec<JournalEntry> = map
                .iter()
                .filter(|(_, e)| {
                    !e.conflicted
                        && matches!(
                            e.status,
                            Status::InFlight | Status::ManualReconciliationRequired
                        )
                })
                .map(|(op_id, e)| JournalEntry {
                    operation_id: *op_id,
                    parameters_digest: e.parameters_digest,
                    status: e.status,
                    conflicted: e.conflicted,
                    lease_id: e.lease_id.clone(),
                    lease_expires_at: e.lease_expires_at,
                    policy_digest: e.policy_digest,
                    safety_clearance_hash: e.safety_clearance_hash,
                    pre_dispatch_evidence_digest: e.pre_dispatch_evidence_digest,
                    session_name: e.session_name.clone(),
                    session_url: e.session_url.clone(),
                    failure_reason: e.failure_reason.clone(),
                    request_payload: e.request_payload.clone(),
                    admitted_expires_at: e.admitted_expires_at,
                    reconcile_owner_id: e.reconcile_owner_id.clone(),
                    reconcile_lease_expires_at: e.reconcile_lease_expires_at,
                    fencing_epoch: e.fencing_epoch,
                    effect_reversibility: e.effect_reversibility,
                })
                .collect();
            entries.sort_by_key(|e| e.operation_id.to_hex());
            entries.truncate(limit);
            entries
        })
    }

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
        self.with_locked_write(|map| {
            acquire_lease_in_map(
                map,
                operation_id,
                parameters_digest,
                lease,
                policy_digest,
                safety_clearance_hash,
                pre_dispatch_evidence_digest,
                lease_expires_at,
            )?;
            Ok(((), true))
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn resume_for_reconciliation(
        &self,
        operation_id: ContentHash,
        parameters_digest: ContentHash,
        lease: &LeaseToken,
        policy_digest: ContentHash,
        safety_clearance_hash: ContentHash,
        pre_dispatch_evidence_digest: ContentHash,
        expected_fencing_epoch: u64,
    ) -> Result<u64, JournalError> {
        self.with_locked_write(|map| {
            let next_epoch = resume_for_reconciliation_in_map(
                map,
                operation_id,
                parameters_digest,
                lease,
                policy_digest,
                safety_clearance_hash,
                pre_dispatch_evidence_digest,
                expected_fencing_epoch,
            )?;
            Ok((next_epoch, true))
        })
    }

    pub fn reconcile_to_awaiting_review(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        self.with_locked_write(|map| {
            reconcile_transition_in_map(
                map,
                operation_id,
                proof,
                expected_fencing_epoch,
                Status::AwaitingReview,
                Some(response),
                None,
            )?;
            Ok(((), true))
        })
    }

    /// Transiciona uma operação `InFlight` para `Completed` usando uma
    /// `ReconciliationCommitProof` selada emitida por `ContainmentGate`.
    ///
    /// Chamar este método sem prova selada (ou com `LeaseToken` cru) não compila:
    /// ```compile_fail
    /// use arkhe_jules_core::ContentHash;
    /// use arkhe_jules_journal::{FileJournal, LeaseToken};
    /// fn bypass(journal: &FileJournal, op: ContentHash, lease: &LeaseToken) {
    ///     let _ = journal.reconcile_to_completed(op, lease, 0, Vec::new());
    /// }
    /// ```
    pub fn reconcile_to_completed(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        self.with_locked_write(|map| {
            reconcile_transition_in_map(
                map,
                operation_id,
                proof,
                expected_fencing_epoch,
                Status::Completed,
                Some(response),
                None,
            )?;
            Ok(((), true))
        })
    }

    pub fn reconcile_to_failed(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        reason: &str,
    ) -> Result<(), JournalError> {
        self.with_locked_write(|map| {
            reconcile_transition_in_map(
                map,
                operation_id,
                proof,
                expected_fencing_epoch,
                Status::Failed,
                None,
                Some(reason),
            )?;
            Ok(((), true))
        })
    }

    pub fn promote_to_completed(
        &self,
        operation_id: ContentHash,
        proof: &ReviewPromotionProof,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        self.with_locked_write(|map| {
            promote_to_completed_in_map(map, operation_id, proof, response)?;
            Ok(((), true))
        })
    }

    pub fn expire_stale_leases(
        &self,
        now_unix_secs: i64,
    ) -> Result<Vec<ContentHash>, JournalError> {
        self.expire_stale_leases_excluding(now_unix_secs, &HashSet::new())
    }

    pub fn expire_stale_leases_excluding(
        &self,
        now_unix_secs: i64,
        exclude: &HashSet<ContentHash>,
    ) -> Result<Vec<ContentHash>, JournalError> {
        self.with_locked_write(|map| {
            let expired = expire_stale_leases_in_map(map, now_unix_secs, exclude);
            let mutated = !expired.is_empty();
            Ok((expired, mutated))
        })
    }

    pub fn expire_stale_leases_now(&self) -> Result<Vec<ContentHash>, JournalError> {
        self.expire_stale_leases(Utc::now().timestamp())
    }
}
