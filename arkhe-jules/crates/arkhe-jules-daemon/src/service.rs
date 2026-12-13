use crate::journal::DaemonJournal;
use crate::policy::{approval_evidence_hash, JulesPolicy};
use arkhe_jules_client::{session::Session, JulesClient};
use arkhe_jules_core::{
    ContentHash, DaemonResponse, Did, HealthStatus, ReconcileOutcome, ReconcileResult,
    RequestIdentity, RunSessionRequest, RunSessionResult, Timestamp, WorkIntent, WorkIntentType,
};
use arkhe_jules_journal::{AdmissionResult, JournalError, Status as JournalStatus};
use arkhe_jules_kernel::{
    ContainmentGate, DispatchPermit, Evidence, GateDecision, InMemoryEvidenceStore,
    SignerAttestation, SignerRole, TrustRootError, TrustRootManifest, TrustedKeyRegistry,
};
use arkhe_jules_router::{ReviewDecision, ReviewPolicy, ReviewRouter};
use arkhe_jules_worker::{
    JulesTestResult, JulesWorkerRecord, WorkerSigner, WorkerSignerError, JULES_MODULE_ID,
};
use async_trait::async_trait;
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use thiserror::Error;
use tokio::sync::Mutex as AsyncMutex;

/// Default per-session timeout used when polling remote sessions during reconciliation.
pub const DEFAULT_RECONCILE_POLL_TIMEOUT: Duration = Duration::from_secs(15);

pub const CRASH_RECOVERY_QUARANTINE_REASON: &str =
    "daemon crash recovery: operation was InFlight on startup and quarantined for manual reconciliation";

#[derive(Debug, Error)]
pub enum SessionExecutionError {
    #[error("remote session dispatch failed: {0}")]
    DispatchFailed(String),
    #[error("ambiguous remote session dispatch failure: {0}")]
    AmbiguousDispatchFailed(String),
    #[error("post-dispatch remote session monitoring failed: {0}")]
    PostDispatchFailed(String),
}

/// Metadata returned immediately after `create_session` succeeds, before waiting for completion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreatedSession {
    pub session_name: String,
    pub session_url: Option<String>,
}

/// Completed remote session artifacts ready for signing and post-execution verification.
#[derive(Debug, Clone)]
pub struct ExecutedSession {
    pub session_name: String,
    pub plan: serde_json::Value,
    pub diff: String,
    pub diff_source: String,
    pub tests: Vec<JulesTestResult>,
    pub vm_attestation: String,
    pub completed_at: Timestamp,
}

/// Single-poll status of an existing remote session used during crash recovery reconciliation.
#[derive(Debug, Clone)]
pub enum RemoteSessionStatus {
    Completed(ExecutedSession),
    Failed { reason: String },
    Running { state: String },
}

/// Privileged remote session execution boundary requiring a sealed `DispatchPermit`.
/// Split into `create_session`, `wait_for_completion`, and `poll_session` so the daemon
/// can durably checkpoint `session_name` in SQLite before polling for completion.
#[async_trait]
pub trait SessionExecutor: Send + Sync {
    async fn create_session(
        &self,
        permit: &DispatchPermit,
        prompt: &str,
        repo: &str,
        branch: &str,
    ) -> Result<CreatedSession, SessionExecutionError>;

    async fn wait_for_completion(
        &self,
        session_name: &str,
    ) -> Result<ExecutedSession, SessionExecutionError>;

    async fn poll_session(
        &self,
        session_name: &str,
    ) -> Result<RemoteSessionStatus, SessionExecutionError>;
}

/// Production `SessionExecutor` backed by `JulesClient` and `JULES_API_KEY`.
pub struct JulesSessionExecutor {
    client: JulesClient,
}

impl JulesSessionExecutor {
    pub fn new(api_key: String) -> Self {
        Self {
            client: JulesClient::new(api_key),
        }
    }

    async fn fetch_completed_artifacts(
        &self,
        completed: Session,
        session_name: &str,
    ) -> Result<ExecutedSession, SessionExecutionError> {
        let (diff, diff_source) = self
            .client
            .extract_diff(&completed, session_name)
            .await
            .map_err(|e| SessionExecutionError::PostDispatchFailed(e.to_string()))?;
        let activities = self
            .client
            .get_activities(session_name)
            .await
            .map_err(|e| SessionExecutionError::PostDispatchFailed(e.to_string()))?;

        let tests: Vec<JulesTestResult> = JulesClient::extract_test_results(&activities)
            .into_iter()
            .map(Into::into)
            .collect();

        let completed_at = completed
            .update_time
            .as_deref()
            .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
            .map(|dt: chrono::DateTime<chrono::FixedOffset>| Timestamp::from_secs(dt.timestamp()))
            .unwrap_or_else(Timestamp::now);

        Ok(ExecutedSession {
            session_name: session_name.to_string(),
            plan: serde_json::json!({"plan": "from-activity"}),
            diff,
            diff_source: diff_source.to_string(),
            tests,
            vm_attestation: "google-cloud-soc2-iso27001".to_string(),
            completed_at,
        })
    }
}

#[async_trait]
impl SessionExecutor for JulesSessionExecutor {
    async fn create_session(
        &self,
        permit: &DispatchPermit,
        prompt: &str,
        repo: &str,
        branch: &str,
    ) -> Result<CreatedSession, SessionExecutionError> {
        tracing::info!(
            operation_id = %permit.operation_id(),
            policy_digest = %permit.policy_digest(),
            lease_id = %permit.lease_id(),
            "dispatching permitted Jules session"
        );
        let session = self
            .client
            .create_session(permit, prompt, repo, branch)
            .await
            .map_err(|e| {
                if e.is_ambiguous() {
                    SessionExecutionError::AmbiguousDispatchFailed(e.to_string())
                } else {
                    SessionExecutionError::DispatchFailed(e.to_string())
                }
            })?;

        tracing::info!(session = %session.name, url = ?session.url, "sessão criada");
        Ok(CreatedSession {
            session_name: session.name,
            session_url: session.url,
        })
    }

    async fn wait_for_completion(
        &self,
        session_name: &str,
    ) -> Result<ExecutedSession, SessionExecutionError> {
        let completed = self
            .client
            .wait_for_completion(session_name, 120)
            .await
            .map_err(|e| SessionExecutionError::PostDispatchFailed(e.to_string()))?;
        self.fetch_completed_artifacts(completed, session_name)
            .await
    }

    async fn poll_session(
        &self,
        session_name: &str,
    ) -> Result<RemoteSessionStatus, SessionExecutionError> {
        let session = self
            .client
            .get_session(session_name)
            .await
            .map_err(|e| SessionExecutionError::PostDispatchFailed(e.to_string()))?;

        match session.state.as_str() {
            "COMPLETED" => {
                let executed = self
                    .fetch_completed_artifacts(session, session_name)
                    .await?;
                Ok(RemoteSessionStatus::Completed(executed))
            }
            "FAILED" => Ok(RemoteSessionStatus::Failed {
                reason: "remote Jules session entered FAILED state".into(),
            }),
            other => Ok(RemoteSessionStatus::Running {
                state: other.to_string(),
            }),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredDaemonRequest {
    repo: String,
    branch: String,
    prompt: String,
    request_identity: ContentHash,
    policy_digest: ContentHash,
    created_at_secs: i64,
}

impl StoredDaemonRequest {
    fn to_intent(&self) -> Result<WorkIntent, serde_json::Error> {
        let parameters = serde_json::to_vec(&serde_json::json!({
            "repo": self.repo,
            "branch": self.branch,
            "prompt": self.prompt,
        }))?;
        Ok(WorkIntent {
            requested_by: Did("did:arkhe:user".into()),
            intent_type: WorkIntentType::RunJulesSession,
            target: ContentHash::hash(self.repo.as_bytes()),
            parameters,
            context: vec![],
            request_identity: RequestIdentity(self.request_identity),
            created_at: Timestamp::from_secs(self.created_at_secs),
        })
    }
}

struct ActiveOperationGuard {
    active: Arc<Mutex<HashSet<ContentHash>>>,
    op_id: ContentHash,
}

impl ActiveOperationGuard {
    fn new(active: Arc<Mutex<HashSet<ContentHash>>>, op_id: ContentHash) -> Self {
        if let Ok(mut guard) = active.lock() {
            guard.insert(op_id);
        }
        Self { active, op_id }
    }
}

impl Drop for ActiveOperationGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.active.lock() {
            guard.remove(&self.op_id);
        }
    }
}

#[derive(Debug, Error)]
pub enum DaemonInitError {
    #[error("trust root verification failed: {0}")]
    TrustRoot(#[from] TrustRootError),
    #[error("KMS backend verification failed: {0}")]
    Kms(#[from] WorkerSignerError),
    #[error("journal initialization or startup quarantine failed: {0}")]
    Journal(#[from] JournalError),
    #[error("trust root manifest does not register a Worker key for '{module_id}'")]
    MissingWorkerKey { module_id: String },
    #[error("KMS verifying key does not match the Worker key registered for '{module_id}'")]
    WorkerKeyMismatch { module_id: String },
    #[error("KMS key version mismatch for '{module_id}': manifest requires '{expected}', signer reports '{actual}'")]
    KmsKeyVersionMismatch {
        module_id: String,
        expected: String,
        actual: String,
    },
}

struct ActiveRequestGuard<'a> {
    counter: &'a AtomicUsize,
}

impl<'a> ActiveRequestGuard<'a> {
    fn enter(counter: &'a AtomicUsize) -> Self {
        counter.fetch_add(1, Ordering::SeqCst);
        Self { counter }
    }
}

impl Drop for ActiveRequestGuard<'_> {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Privileged containment daemon service owning the verified trust root,
/// `DaemonJournal` (`SqliteJournal` or legacy `FileJournal`), external KMS `WorkerSigner`,
/// and `SessionExecutor`.
pub struct DaemonService {
    policy_digest: ContentHash,
    journal: Arc<DaemonJournal>,
    journal_mode: String,
    startup_quarantined_count: usize,
    shutting_down: AtomicBool,
    active_requests: AtomicUsize,
    keys: TrustedKeyRegistry,
    trust_root_digest: ContentHash,
    worker_signer: Arc<dyn WorkerSigner>,
    executor: Arc<dyn SessionExecutor>,
    review_policy: ReviewPolicy,
    reconcile_poll_timeout: Duration,
    active_operations: Arc<Mutex<HashSet<ContentHash>>>,
    reconcile_lock: AsyncMutex<()>,
}

impl DaemonService {
    /// Initializes `DaemonService` with fail-closed trust-root, KMS key, and journal startup quarantine checks:
    /// 1. Verifies `manifest` against `pinned_root_key`.
    /// 2. Queries `worker_signer.verifying_key()`.
    /// 3. Confirms `JULES_MODULE_ID` is registered with `SignerRole::Worker` and matches
    ///    the KMS-published public key (and `kms_key_version`, if pinned in the manifest).
    /// 4. Queries journal mode and quarantines any stranded `InFlight` journal entries into
    ///    `ManualReconciliationRequired` with a crash-recovery reason (without contacting remote APIs).
    pub async fn try_new(
        manifest: &TrustRootManifest,
        pinned_root_key: &VerifyingKey,
        policy_digest: ContentHash,
        journal: Arc<DaemonJournal>,
        worker_signer: Arc<dyn WorkerSigner>,
        executor: Arc<dyn SessionExecutor>,
    ) -> Result<Self, DaemonInitError> {
        let (keys, trust_root_digest) = manifest.verify_and_build_registry(pinned_root_key)?;
        let kms_vk = worker_signer.verifying_key().await?;

        let worker_entry =
            keys.get(JULES_MODULE_ID)
                .ok_or_else(|| DaemonInitError::MissingWorkerKey {
                    module_id: JULES_MODULE_ID.to_string(),
                })?;
        if worker_entry.role != SignerRole::Worker {
            return Err(DaemonInitError::MissingWorkerKey {
                module_id: JULES_MODULE_ID.to_string(),
            });
        }
        if worker_entry.verifying_key != kms_vk {
            return Err(DaemonInitError::WorkerKeyMismatch {
                module_id: JULES_MODULE_ID.to_string(),
            });
        }

        if let Some(manifest_entry) = manifest.entry_for(JULES_MODULE_ID) {
            if let Some(expected_version) = manifest_entry.kms_key_version.as_deref() {
                let actual_version = worker_signer.key_version();
                if expected_version != actual_version {
                    return Err(DaemonInitError::KmsKeyVersionMismatch {
                        module_id: JULES_MODULE_ID.to_string(),
                        expected: expected_version.to_string(),
                        actual: actual_version.to_string(),
                    });
                }
            }
        }

        let journal_mode = journal.journal_mode()?;
        let reconcilable = journal.list_reconcilable()?;
        let mut startup_quarantined_count = 0usize;
        let mut pending_reconciliation_count = 0usize;

        for entry in reconcilable {
            match entry.status {
                JournalStatus::InFlight => {
                    journal.mark_manual_reconciliation_with_reason(
                        entry.operation_id,
                        CRASH_RECOVERY_QUARANTINE_REASON,
                    )?;
                    startup_quarantined_count += 1;
                    pending_reconciliation_count += 1;
                }
                JournalStatus::ManualReconciliationRequired => {
                    pending_reconciliation_count += 1;
                }
                _ => {}
            }
        }

        if startup_quarantined_count > 0 {
            tracing::warn!(
                journal_mode = %journal_mode,
                startup_quarantined_count,
                pending_reconciliation_count,
                "quarantined stranded InFlight journal entries during daemon startup"
            );
        } else {
            tracing::info!(
                journal_mode = %journal_mode,
                pending_reconciliation_count,
                "daemon startup journal reconciliation scan complete"
            );
        }

        Ok(Self {
            policy_digest,
            journal,
            journal_mode,
            startup_quarantined_count,
            shutting_down: AtomicBool::new(false),
            active_requests: AtomicUsize::new(0),
            keys,
            trust_root_digest,
            worker_signer,
            executor,
            review_policy: ReviewPolicy::default(),
            reconcile_poll_timeout: DEFAULT_RECONCILE_POLL_TIMEOUT,
            active_operations: Arc::new(Mutex::new(HashSet::new())),
            reconcile_lock: AsyncMutex::new(()),
        })
    }

    pub fn with_review_policy(mut self, review_policy: ReviewPolicy) -> Self {
        self.review_policy = review_policy;
        self
    }

    pub fn with_reconcile_poll_timeout(mut self, timeout: Duration) -> Self {
        self.reconcile_poll_timeout = timeout;
        self
    }

    pub fn journal(&self) -> &Arc<DaemonJournal> {
        &self.journal
    }

    pub fn trust_root_digest(&self) -> ContentHash {
        self.trust_root_digest
    }

    pub fn policy_digest(&self) -> ContentHash {
        self.policy_digest
    }

    pub fn journal_mode(&self) -> &str {
        &self.journal_mode
    }

    pub fn startup_quarantined_count(&self) -> usize {
        self.startup_quarantined_count
    }

    pub fn begin_shutdown(&self) {
        self.shutting_down.store(true, Ordering::SeqCst);
    }

    pub fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::SeqCst)
    }

    pub fn active_requests(&self) -> usize {
        self.active_requests.load(Ordering::SeqCst)
    }

    pub fn pending_reconciliation_count(&self) -> Result<usize, JournalError> {
        let reconcilable = self.journal.list_reconcilable()?;
        Ok(reconcilable
            .into_iter()
            .filter(|entry| entry.status == JournalStatus::ManualReconciliationRequired)
            .count())
    }

    /// Handles a `Health` IPC probe by reporting readiness, journal mode, trust root digest,
    /// active request count, and reconcilable operation counts.
    pub fn handle_health(&self) -> DaemonResponse {
        let journal_mode = match self.journal.journal_mode() {
            Ok(mode) => mode,
            Err(err) => {
                return DaemonResponse::Error {
                    code: "journal_error".into(),
                    message: format!("failed to query journal mode: {err}"),
                };
            }
        };

        let reconcilable = match self.journal.list_reconcilable() {
            Ok(rows) => rows,
            Err(err) => {
                return DaemonResponse::Error {
                    code: "journal_error".into(),
                    message: format!("failed to list reconcilable journal entries: {err}"),
                };
            }
        };

        let mut in_flight_count = 0usize;
        let mut manual_reconciliation_operations = Vec::new();
        for entry in reconcilable {
            match entry.status {
                JournalStatus::InFlight => in_flight_count += 1,
                JournalStatus::ManualReconciliationRequired => {
                    manual_reconciliation_operations.push(entry.operation_id.to_hex());
                }
                _ => {}
            }
        }

        let manual_reconciliation_required_count = manual_reconciliation_operations.len();
        let shutting_down = self.is_shutting_down();
        let state = if manual_reconciliation_required_count == 0 {
            "ok".to_string()
        } else {
            "degraded".to_string()
        };

        DaemonResponse::Health(HealthStatus {
            ready: !shutting_down,
            shutting_down,
            state,
            journal_mode,
            trust_root_digest: self.trust_root_digest,
            active_requests: self.active_requests(),
            in_flight_count,
            pending_reconciliation_count: manual_reconciliation_required_count,
            manual_reconciliation_required_count,
            manual_reconciliation_operations,
        })
    }

    /// Handles an on-demand `Reconcile` IPC request.
    pub async fn handle_reconcile(&self) -> DaemonResponse {
        match self.reconcile_all().await {
            Ok(result) => DaemonResponse::Reconcile(result),
            Err(err) => DaemonResponse::Error {
                code: "reconciliation_error".into(),
                message: err.to_string(),
            },
        }
    }

    /// Scans `DaemonJournal::list_reconcilable()` and reconciles interrupted sessions.
    ///
    /// Fails closed:
    /// - Entries missing `session_name`, `lease_id`, or matching `request_payload` are never
    ///   resumed; `InFlight` entries are transitioned to `ManualReconciliationRequired`.
    /// - Completed remote sessions are signed via external KMS `WorkerSigner`, resumed through
    ///   `ContainmentGate::authorize_reconciliation` (calling `SqliteJournal::resume_for_reconciliation`),
    ///   and verified via `ContainmentGate::verify_execution` before transitioning to `Completed`
    ///   or `AwaitingReview`.
    pub async fn reconcile_all(&self) -> Result<ReconcileResult, JournalError> {
        let _guard = self.reconcile_lock.lock().await;
        let rows = self.journal.list_reconcilable()?;
        let mut outcomes = Vec::with_capacity(rows.len());

        for row in rows {
            let op_id = row.operation_id;
            let op_hex = op_id.to_hex();

            let is_active = self
                .active_operations
                .lock()
                .map(|set| set.contains(&op_id))
                .unwrap_or(false);
            if is_active {
                outcomes.push(ReconcileOutcome::StillRunning {
                    operation_id: op_hex,
                    session_name: row.session_name.unwrap_or_default(),
                    state: "active_in_process".into(),
                });
                continue;
            }

            let Some(session_name) = row.session_name.clone() else {
                let reason = "no persisted session_name; operator resolution required".to_string();
                if row.status == JournalStatus::InFlight {
                    let _ = self
                        .journal
                        .mark_manual_reconciliation_with_reason(op_id, &reason);
                }
                outcomes.push(ReconcileOutcome::RequiresOperatorResolution {
                    operation_id: op_hex,
                    reason,
                });
                continue;
            };

            let Some(lease_id) = row.lease_id.clone() else {
                let reason = "no persisted lease_id; operator resolution required".to_string();
                if row.status == JournalStatus::InFlight {
                    let _ = self
                        .journal
                        .mark_manual_reconciliation_with_reason(op_id, &reason);
                }
                outcomes.push(ReconcileOutcome::RequiresOperatorResolution {
                    operation_id: op_hex,
                    reason,
                });
                continue;
            };

            let Some(req_bytes) = row.request_payload.as_deref() else {
                let reason =
                    "no persisted request payload; operator resolution required".to_string();
                if row.status == JournalStatus::InFlight {
                    let _ = self
                        .journal
                        .mark_manual_reconciliation_with_reason(op_id, &reason);
                }
                outcomes.push(ReconcileOutcome::RequiresOperatorResolution {
                    operation_id: op_hex,
                    reason,
                });
                continue;
            };

            let stored_req: StoredDaemonRequest = match serde_json::from_slice(req_bytes) {
                Ok(req) => req,
                Err(err) => {
                    let reason = format!("corrupt persisted request payload: {err}");
                    if row.status == JournalStatus::InFlight {
                        let _ = self
                            .journal
                            .mark_manual_reconciliation_with_reason(op_id, &reason);
                    }
                    outcomes.push(ReconcileOutcome::RequiresOperatorResolution {
                        operation_id: op_hex,
                        reason,
                    });
                    continue;
                }
            };

            let intent = match stored_req.to_intent() {
                Ok(intent) => intent,
                Err(err) => {
                    let reason = format!("failed to reconstruct WorkIntent: {err}");
                    if row.status == JournalStatus::InFlight {
                        let _ = self
                            .journal
                            .mark_manual_reconciliation_with_reason(op_id, &reason);
                    }
                    outcomes.push(ReconcileOutcome::RequiresOperatorResolution {
                        operation_id: op_hex,
                        reason,
                    });
                    continue;
                }
            };

            if intent.operation_id() != op_id || intent.parameters_digest() != row.parameters_digest
            {
                let reason = "persisted request payload digest mismatch".to_string();
                if row.status == JournalStatus::InFlight {
                    let _ = self
                        .journal
                        .mark_manual_reconciliation_with_reason(op_id, &reason);
                }
                outcomes.push(ReconcileOutcome::RequiresOperatorResolution {
                    operation_id: op_hex,
                    reason,
                });
                continue;
            }

            let poll_res = tokio::time::timeout(
                self.reconcile_poll_timeout,
                self.executor.poll_session(&session_name),
            )
            .await;

            let status = match poll_res {
                Ok(Ok(status)) => status,
                Ok(Err(err)) => {
                    tracing::warn!(
                        operation_id = %op_hex,
                        session_name = %session_name,
                        error = %err,
                        "reconciliation poll failed"
                    );
                    outcomes.push(ReconcileOutcome::StillRunning {
                        operation_id: op_hex,
                        session_name,
                        state: format!("poll_error: {err}"),
                    });
                    continue;
                }
                Err(_) => {
                    tracing::warn!(
                        operation_id = %op_hex,
                        session_name = %session_name,
                        timeout_secs = self.reconcile_poll_timeout.as_secs(),
                        "reconciliation poll timed out"
                    );
                    outcomes.push(ReconcileOutcome::StillRunning {
                        operation_id: op_hex,
                        session_name,
                        state: "poll_timeout".into(),
                    });
                    continue;
                }
            };

            match status {
                RemoteSessionStatus::Running { state } => {
                    outcomes.push(ReconcileOutcome::StillRunning {
                        operation_id: op_hex,
                        session_name,
                        state,
                    });
                }
                RemoteSessionStatus::Failed { reason } => {
                    self.journal.reconcile_to_failed(op_id, &reason)?;
                    outcomes.push(ReconcileOutcome::Failed {
                        operation_id: op_hex,
                        session_name,
                        reason,
                    });
                }
                RemoteSessionStatus::Completed(executed) => {
                    let outcome = self
                        .finalize_reconciled_session(
                            op_id,
                            &op_hex,
                            row.status,
                            &session_name,
                            &lease_id,
                            &stored_req,
                            &intent,
                            executed,
                        )
                        .await?;
                    outcomes.push(outcome);
                }
            }
        }

        Ok(ReconcileResult { outcomes })
    }

    #[allow(clippy::too_many_arguments)]
    async fn finalize_reconciled_session(
        &self,
        op_id: ContentHash,
        op_hex: &str,
        current_status: JournalStatus,
        session_name: &str,
        lease_id: &str,
        stored_req: &StoredDaemonRequest,
        intent: &WorkIntent,
        executed: ExecutedSession,
    ) -> Result<ReconcileOutcome, JournalError> {
        let record = match JulesWorkerRecord::from_session(
            executed.session_name,
            &executed.plan,
            &executed.diff,
            &executed.tests,
            &executed.vm_attestation,
            executed.completed_at,
            op_id,
        ) {
            Ok(r) => r,
            Err(err) => {
                let reason = format!("record build failed during reconciliation: {err}");
                self.journal.reconcile_to_failed(op_id, &reason)?;
                return Ok(ReconcileOutcome::Failed {
                    operation_id: op_hex.to_string(),
                    session_name: session_name.to_string(),
                    reason,
                });
            }
        };

        let signed_wer = match record
            .as_worker_execution_record(op_id, &executed.tests, self.worker_signer.as_ref())
            .await
        {
            Ok(signed) => signed,
            Err(err) => {
                let reason = format!("KMS signing failed during reconciliation: {err}");
                if current_status == JournalStatus::InFlight {
                    let _ = self
                        .journal
                        .mark_manual_reconciliation_with_reason(op_id, &reason);
                }
                return Ok(ReconcileOutcome::RequiresOperatorResolution {
                    operation_id: op_hex.to_string(),
                    reason,
                });
            }
        };

        let store = Arc::new(InMemoryEvidenceStore::new());
        store.insert(
            signed_wer.record.record_hash,
            Evidence::WorkerExecution(signed_wer.record.clone()),
        );

        let gate = ContainmentGate {
            policy_digest: stored_req.policy_digest,
            policy: Box::new(JulesPolicy::new(stored_req.policy_digest)),
            evidence: store,
            journal: self.journal.clone(),
            keys: self.keys.clone(),
        };

        let permit = match gate.authorize_reconciliation(intent, lease_id) {
            GateDecision::Permit(p) => p,
            GateDecision::Reject(r) => {
                let reason = format!("reconciliation lease authorization rejected: {r}");
                return Ok(ReconcileOutcome::RequiresOperatorResolution {
                    operation_id: op_hex.to_string(),
                    reason,
                });
            }
            GateDecision::Allow { .. } => {
                return Ok(ReconcileOutcome::RequiresOperatorResolution {
                    operation_id: op_hex.to_string(),
                    reason: "unexpected Allow during reconciliation lease recovery".into(),
                });
            }
        };

        match gate.verify_execution(intent, &permit, Some(&signed_wer.record)) {
            GateDecision::Allow { .. } => {}
            GateDecision::Reject(r) => {
                let reason = format!("post-execution gate rejected: {r}");
                self.journal.reconcile_to_failed(op_id, &reason)?;
                return Ok(ReconcileOutcome::Failed {
                    operation_id: op_hex.to_string(),
                    session_name: session_name.to_string(),
                    reason,
                });
            }
            GateDecision::Permit(_) => {
                let reason = "unexpected Permit during verify_execution".to_string();
                self.journal.reconcile_to_failed(op_id, &reason)?;
                return Ok(ReconcileOutcome::Failed {
                    operation_id: op_hex.to_string(),
                    session_name: session_name.to_string(),
                    reason,
                });
            }
        }

        let router = ReviewRouter::new(self.review_policy.clone());
        let review_decision = router.decide(&record, &executed.tests);
        if review_decision == ReviewDecision::AutoReject {
            let reason = "review router rejected reconciled execution result".to_string();
            self.journal.reconcile_to_failed(op_id, &reason)?;
            return Ok(ReconcileOutcome::Failed {
                operation_id: op_hex.to_string(),
                session_name: session_name.to_string(),
                reason,
            });
        }

        let mut mmr = arkhe_jules_wormgraph::Mmr::new();
        mmr.append(signed_wer.record.record_hash);

        let record_value = match serde_json::to_value(&record) {
            Ok(v) => v,
            Err(err) => {
                let reason = format!("serialization error during reconciliation: {err}");
                self.journal.reconcile_to_failed(op_id, &reason)?;
                return Ok(ReconcileOutcome::Failed {
                    operation_id: op_hex.to_string(),
                    session_name: session_name.to_string(),
                    reason,
                });
            }
        };

        let result = RunSessionResult {
            review_decision: format!("{review_decision:?}"),
            record: record_value,
            wer: signed_wer.record,
            mmr_root: mmr.root(),
            kms_key_version: signed_wer.kms_key_version,
            trust_root_digest: self.trust_root_digest,
        };

        let serialized = match serde_json::to_vec(&result) {
            Ok(bytes) => bytes,
            Err(err) => {
                let reason = format!("serialization error during reconciliation: {err}");
                self.journal.reconcile_to_failed(op_id, &reason)?;
                return Ok(ReconcileOutcome::Failed {
                    operation_id: op_hex.to_string(),
                    session_name: session_name.to_string(),
                    reason,
                });
            }
        };

        match review_decision {
            ReviewDecision::ReviewRequired => {
                self.journal
                    .reconcile_to_awaiting_review(op_id, serialized)?;
                Ok(ReconcileOutcome::AwaitingReview {
                    operation_id: op_hex.to_string(),
                    session_name: session_name.to_string(),
                })
            }
            ReviewDecision::AutoAccept => {
                self.journal.reconcile_to_completed(op_id, serialized)?;
                Ok(ReconcileOutcome::Completed {
                    operation_id: op_hex.to_string(),
                    session_name: session_name.to_string(),
                })
            }
            ReviewDecision::AutoReject => unreachable!("handled above"),
        }
    }

    /// Processes a session execution request from the thin CLI.
    /// Caller-supplied public keys are never accepted; only `key_id` + signature pairs
    /// verified against the daemon's signed trust root and `SignerRole::Approver` are honored.
    pub async fn handle_run_session(&self, req: RunSessionRequest) -> DaemonResponse {
        if self.is_shutting_down() {
            return DaemonResponse::Error {
                code: "shutting_down".into(),
                message: "arkhe-jules-daemon is shutting down and not accepting new sessions"
                    .into(),
            };
        }
        let _active_guard = ActiveRequestGuard::enter(&self.active_requests);
        if self.is_shutting_down() {
            return DaemonResponse::Error {
                code: "shutting_down".into(),
                message: "arkhe-jules-daemon is shutting down and not accepting new sessions"
                    .into(),
            };
        }

        if req.repo.trim().is_empty()
            || req.branch.trim().is_empty()
            || req.prompt.trim().is_empty()
        {
            return DaemonResponse::Error {
                code: "invalid_request".into(),
                message: "repo, branch, and prompt must be non-empty".into(),
            };
        }

        let parameters_bytes = match serde_json::to_vec(&serde_json::json!({
            "repo": req.repo,
            "branch": req.branch,
            "prompt": req.prompt,
        })) {
            Ok(bytes) => bytes,
            Err(e) => {
                return DaemonResponse::Error {
                    code: "serialization_error".into(),
                    message: e.to_string(),
                };
            }
        };

        let created_at = Timestamp::now();
        let request_identity = ContentHash::hash(format!("{}:{}", req.repo, req.branch).as_bytes());
        let intent = WorkIntent {
            requested_by: Did("did:arkhe:user".into()),
            intent_type: WorkIntentType::RunJulesSession,
            target: ContentHash::hash(req.repo.as_bytes()),
            parameters: parameters_bytes,
            context: vec![],
            request_identity: RequestIdentity(request_identity),
            created_at,
        };

        let op_id = intent.operation_id();
        let params_digest = intent.parameters_digest();

        match self.journal.admit_operation(op_id, params_digest) {
            Ok(AdmissionResult::New) => {}
            Ok(AdmissionResult::AlreadyCompleted { response, .. }) => {
                return match serde_json::from_slice::<RunSessionResult>(&response) {
                    Ok(cached) => DaemonResponse::Ok(Box::new(cached)),
                    Err(e) => DaemonResponse::Error {
                        code: "journal_corrupt".into(),
                        message: format!("failed to decode cached journal response: {e}"),
                    },
                };
            }
            Ok(AdmissionResult::AwaitingReview { .. }) => {
                return DaemonResponse::Error {
                    code: "journal_awaiting_review".into(),
                    message: format!("operation {op_id} is awaiting review"),
                };
            }
            Ok(AdmissionResult::InFlight { .. }) => {
                return DaemonResponse::Error {
                    code: "journal_in_flight".into(),
                    message: format!("operation {op_id} is already in flight"),
                };
            }
            Ok(AdmissionResult::PriorFailure { .. }) => {
                return DaemonResponse::Error {
                    code: "journal_prior_failure".into(),
                    message: format!("operation {op_id} previously failed"),
                };
            }
            Ok(AdmissionResult::ManualReconciliationRequired { .. }) => {
                return DaemonResponse::Error {
                    code: "journal_manual_reconciliation".into(),
                    message: format!("operation {op_id} requires manual reconciliation"),
                };
            }
            Ok(AdmissionResult::Conflict { .. }) => {
                return DaemonResponse::Error {
                    code: "journal_conflict".into(),
                    message: format!("operation journal conflict for {op_id}"),
                };
            }
            Err(err) => {
                return DaemonResponse::Error {
                    code: "journal_error".into(),
                    message: err.to_string(),
                };
            }
        }

        let _active_guard = ActiveOperationGuard::new(self.active_operations.clone(), op_id);

        let stored_req = StoredDaemonRequest {
            repo: req.repo.clone(),
            branch: req.branch.clone(),
            prompt: req.prompt.clone(),
            request_identity,
            policy_digest: self.policy_digest,
            created_at_secs: created_at.0,
        };
        let stored_req_bytes = match serde_json::to_vec(&stored_req) {
            Ok(bytes) => bytes,
            Err(err) => {
                let _ = self.journal.mark_failed(op_id);
                return DaemonResponse::Error {
                    code: "serialization_error".into(),
                    message: err.to_string(),
                };
            }
        };
        if let Err(err) = self.journal.set_request_payload(op_id, stored_req_bytes) {
            let _ = self.journal.mark_failed(op_id);
            return DaemonResponse::Error {
                code: "journal_error".into(),
                message: err.to_string(),
            };
        }

        let store = Arc::new(InMemoryEvidenceStore::new());
        if !req.approvals.is_empty() {
            let mut attestations = Vec::with_capacity(req.approvals.len());
            for submission in &req.approvals {
                let sig_bytes = match hex::decode(&submission.signature_hex) {
                    Ok(bytes) if bytes.len() == 64 => bytes,
                    Ok(bytes) => {
                        let _ = self.journal.mark_failed(op_id);
                        return DaemonResponse::Error {
                            code: "invalid_approval_signature".into(),
                            message: format!(
                                "approval signature for '{}' must be 64 bytes (got {})",
                                submission.key_id,
                                bytes.len()
                            ),
                        };
                    }
                    Err(err) => {
                        let _ = self.journal.mark_failed(op_id);
                        return DaemonResponse::Error {
                            code: "invalid_approval_signature".into(),
                            message: format!(
                                "invalid hex approval signature for '{}': {err}",
                                submission.key_id
                            ),
                        };
                    }
                };
                attestations.push(SignerAttestation {
                    key_id: submission.key_id.clone(),
                    signature: sig_bytes,
                });
            }

            let approval_hash = approval_evidence_hash(&op_id, &params_digest, &self.policy_digest);
            store.insert(
                approval_hash,
                Evidence::Approval {
                    record_hash: approval_hash,
                    operation_id: op_id,
                    approvals: attestations,
                },
            );
        }

        let gate = ContainmentGate {
            policy_digest: self.policy_digest,
            policy: Box::new(JulesPolicy::new(self.policy_digest)),
            evidence: store.clone(),
            journal: self.journal.clone(),
            keys: self.keys.clone(),
        };

        // Phase 1: Pre-dispatch authorization MUST succeed before any remote API call.
        let permit = match gate.authorize_dispatch(&intent) {
            GateDecision::Permit(permit) => permit,
            GateDecision::Reject(rejection) => {
                let _ = self.journal.mark_failed(op_id);
                return DaemonResponse::Error {
                    code: "pre_dispatch_rejected".into(),
                    message: format!("pre-dispatch gate rejected: {rejection}"),
                };
            }
            GateDecision::Allow { .. } => {
                let _ = self.journal.mark_failed(op_id);
                return DaemonResponse::Error {
                    code: "pre_dispatch_rejected".into(),
                    message: "unexpected Allow decision during pre-dispatch phase".into(),
                };
            }
        };

        // Dispatch permitted session and immediately checkpoint session_name before waiting.
        let created = match self
            .executor
            .create_session(&permit, &req.prompt, &req.repo, &req.branch)
            .await
        {
            Ok(created) => created,
            Err(SessionExecutionError::DispatchFailed(msg)) => {
                let _ = self.journal.mark_failed_with_reason(op_id, &msg);
                return DaemonResponse::Error {
                    code: "dispatch_failed".into(),
                    message: msg,
                };
            }
            Err(SessionExecutionError::AmbiguousDispatchFailed(msg)) => {
                let _ = self
                    .journal
                    .mark_manual_reconciliation_with_reason(op_id, &msg);
                return DaemonResponse::Error {
                    code: "dispatch_ambiguous".into(),
                    message: msg,
                };
            }
            Err(SessionExecutionError::PostDispatchFailed(msg)) => {
                let _ = self
                    .journal
                    .mark_manual_reconciliation_with_reason(op_id, &msg);
                return DaemonResponse::Error {
                    code: "post_dispatch_failed".into(),
                    message: msg,
                };
            }
        };

        if let Err(err) = self.journal.record_session(
            op_id,
            permit.lease_id(),
            &created.session_name,
            created.session_url.as_deref(),
        ) {
            let reason = format!("failed to persist session_name in journal: {err}");
            let _ = self
                .journal
                .mark_manual_reconciliation_with_reason(op_id, &reason);
            return DaemonResponse::Error {
                code: "journal_error".into(),
                message: reason,
            };
        }

        let executed = match self
            .executor
            .wait_for_completion(&created.session_name)
            .await
        {
            Ok(executed) => executed,
            Err(SessionExecutionError::DispatchFailed(msg)) => {
                let _ = self.journal.mark_failed_with_reason(op_id, &msg);
                return DaemonResponse::Error {
                    code: "dispatch_failed".into(),
                    message: msg,
                };
            }
            Err(
                SessionExecutionError::PostDispatchFailed(msg)
                | SessionExecutionError::AmbiguousDispatchFailed(msg),
            ) => {
                let _ = self
                    .journal
                    .mark_manual_reconciliation_with_reason(op_id, &msg);
                return DaemonResponse::Error {
                    code: "post_dispatch_failed".into(),
                    message: msg,
                };
            }
        };

        tracing::info!(diff_source = %executed.diff_source, "diff extracted");

        let record = match JulesWorkerRecord::from_session(
            executed.session_name,
            &executed.plan,
            &executed.diff,
            &executed.tests,
            &executed.vm_attestation,
            executed.completed_at,
            op_id,
        ) {
            Ok(r) => r,
            Err(err) => {
                let _ = self.journal.mark_failed(op_id);
                return DaemonResponse::Error {
                    code: "record_build_failed".into(),
                    message: err.to_string(),
                };
            }
        };

        // Sign WorkerExecutionRecord exclusively through the external KMS WorkerSigner.
        let signed_wer = match record
            .as_worker_execution_record(op_id, &executed.tests, self.worker_signer.as_ref())
            .await
        {
            Ok(signed) => signed,
            Err(err) => {
                let _ = self
                    .journal
                    .mark_manual_reconciliation_with_reason(op_id, &err.to_string());
                return DaemonResponse::Error {
                    code: "kms_signing_failed".into(),
                    message: err.to_string(),
                };
            }
        };

        store.insert(
            signed_wer.record.record_hash,
            Evidence::WorkerExecution(signed_wer.record.clone()),
        );

        // Phase 2: Post-execution verification against the sealed DispatchPermit.
        match gate.verify_execution(&intent, &permit, Some(&signed_wer.record)) {
            GateDecision::Allow { .. } => {}
            GateDecision::Reject(rejection) => {
                let _ = self.journal.mark_failed(op_id);
                return DaemonResponse::Error {
                    code: "post_execution_rejected".into(),
                    message: format!("post-execution gate rejected: {rejection}"),
                };
            }
            GateDecision::Permit(_) => {
                let _ = self.journal.mark_failed(op_id);
                return DaemonResponse::Error {
                    code: "post_execution_rejected".into(),
                    message: "unexpected Permit decision during post-execution phase".into(),
                };
            }
        }

        let router = ReviewRouter::new(self.review_policy.clone());
        let review_decision = router.decide(&record, &executed.tests);
        tracing::info!(?review_decision, "review decision");

        if review_decision == ReviewDecision::AutoReject {
            let _ = self.journal.mark_failed(op_id);
            return DaemonResponse::Error {
                code: "review_rejected".into(),
                message: "review router rejected execution result".into(),
            };
        }

        let mut mmr = arkhe_jules_wormgraph::Mmr::new();
        mmr.append(signed_wer.record.record_hash);

        let record_value = match serde_json::to_value(&record) {
            Ok(v) => v,
            Err(err) => {
                let _ = self.journal.mark_failed(op_id);
                return DaemonResponse::Error {
                    code: "serialization_error".into(),
                    message: err.to_string(),
                };
            }
        };

        let result = RunSessionResult {
            review_decision: format!("{review_decision:?}"),
            record: record_value,
            wer: signed_wer.record,
            mmr_root: mmr.root(),
            kms_key_version: signed_wer.kms_key_version,
            trust_root_digest: self.trust_root_digest,
        };

        let serialized = match serde_json::to_vec(&result) {
            Ok(bytes) => bytes,
            Err(err) => {
                let _ = self.journal.mark_failed(op_id);
                return DaemonResponse::Error {
                    code: "serialization_error".into(),
                    message: err.to_string(),
                };
            }
        };

        if let Err(err) = self.mark_completed(op_id, serialized) {
            return DaemonResponse::Error {
                code: "journal_error".into(),
                message: err.to_string(),
            };
        }

        DaemonResponse::Ok(Box::new(result))
    }

    fn mark_completed(&self, op_id: ContentHash, response: Vec<u8>) -> Result<(), JournalError> {
        self.journal.mark_completed(op_id, response)
    }
}
