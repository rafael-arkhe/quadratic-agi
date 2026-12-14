use crate::policy::{approval_evidence_hash, promotion_approval_hash, JulesPolicy};
use arkhe_jules_client::{session::Session, JulesClient};
use arkhe_jules_core::{
    canonical_framed_session_parameters, wrap_untrusted_prompt, ContentHash, DaemonResponse, Did,
    HealthStatus, PromoteRequest, ReconcileOutcome, RequestIdentity, RunSessionRequest,
    RunSessionResult, Timestamp, WorkIntent, WorkIntentType,
};
use arkhe_jules_journal::{
    AdmissionResult, JournalEntry, JournalError, LeaseToken, SqliteJournal, Status,
};
use arkhe_jules_kernel::{
    approval_signing_payload, safety_clearance_evidence_hash, ContainmentGate,
    ContainmentRejection, DispatchPermit, Evidence, GateDecision, InMemoryEvidenceStore,
    IndependentSafetyPlane, SignerAttestation, SignerRole, TrustRootError, TrustRootManifest,
    TrustedKeyRegistry,
};
use arkhe_jules_router::{ReviewDecision, ReviewPolicy, ReviewRouter};
use arkhe_jules_verifier::{DiffVerifier, VerificationRequest};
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
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

/// Default per-session timeout used when polling remote sessions during reconciliation.
pub const DEFAULT_RECONCILE_POLL_TIMEOUT: Duration = Duration::from_secs(15);

/// Default maximum number of journal rows reconciled concurrently during crash recovery.
pub const DEFAULT_RECONCILE_CONCURRENCY: usize = 8;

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
    pub vm_attestation: Option<String>,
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
        Self::with_client(JulesClient::new(api_key))
    }

    /// Cria um executor respaldado por um `JulesClient` já configurado (útil para testes ou URL base customizada).
    pub fn with_client(client: JulesClient) -> Self {
        Self { client }
    }

    pub fn with_base_url(api_key: String, base_url: impl Into<String>) -> Self {
        Self {
            client: JulesClient::with_base_url(api_key, base_url),
        }
    }

    async fn fetch_completed_artifacts(
        &self,
        completed: Session,
        session_name: &str,
    ) -> Result<ExecutedSession, SessionExecutionError> {
        let activities = self
            .client
            .get_activities(session_name)
            .await
            .map_err(|e| SessionExecutionError::PostDispatchFailed(e.to_string()))?;
        let (diff, diff_source) =
            JulesClient::extract_diff_from_session_and_activities(&completed, &activities)
                .map_err(|e| SessionExecutionError::PostDispatchFailed(e.to_string()))?;

        let plan = JulesClient::extract_plan(&activities).unwrap_or_else(|| {
            serde_json::json!({
                "status": "unavailable",
                "source": "activities",
            })
        });
        let vm_attestation = JulesClient::extract_vm_attestation(&completed);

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
            plan,
            diff,
            diff_source: diff_source.to_string(),
            tests,
            vm_attestation,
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
                if e.is_ambiguous_dispatch_failure() {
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
struct StoredApprovalAttestation {
    key_id: String,
    signature: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredDaemonRequest {
    repo: String,
    branch: String,
    prompt: String,
    parameters_bytes: Vec<u8>,
    request_identity: ContentHash,
    policy_digest: ContentHash,
    created_at_secs: i64,
    #[serde(default)]
    approvals: Vec<StoredApprovalAttestation>,
}

impl StoredDaemonRequest {
    fn to_intent(&self) -> WorkIntent {
        WorkIntent {
            requested_by: Did("did:arkhe:user".into()),
            intent_type: WorkIntentType::RunJulesSession,
            target: ContentHash::hash(self.repo.as_bytes()),
            parameters: self.parameters_bytes.clone(),
            context: vec![],
            request_identity: RequestIdentity(self.request_identity),
            created_at: Timestamp::from_secs(self.created_at_secs),
        }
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
    #[error("independent safety plane is required for fail-closed daemon startup")]
    MissingSafetyPlane,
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

fn is_authority_or_safety_plane_rejection(rejection: &ContainmentRejection) -> bool {
    matches!(
        rejection,
        ContainmentRejection::RejectedAuthorityViolation
            | ContainmentRejection::SafetyPlaneUnavailable(_)
            | ContainmentRejection::MissingSafetyClearance
            | ContainmentRejection::ExpiredSafetyClearance { .. }
            | ContainmentRejection::SafetyClearanceMismatch { .. }
            | ContainmentRejection::ModelWeightsHashMismatch { .. }
    )
}

/// Derives `RequestIdentity` from an optional explicit `idempotency_key` or from the
/// canonical framed `(repo, branch, prompt)` digest so distinct prompts on the same
/// `(repo, branch)` succeed independently.
pub fn derive_request_identity(
    idempotency_key: Option<&str>,
    parameters_bytes: &[u8],
) -> ContentHash {
    match idempotency_key {
        Some(key) => ContentHash::domain("ARKHE/JULES/IDEMPOTENCY/v1", &[key.as_bytes()]),
        None => ContentHash::hash(parameters_bytes),
    }
}

/// Privileged containment daemon service owning the verified trust root,
/// transactional WAL-mode `SqliteJournal`, external KMS `WorkerSigner`,
/// out-of-process `IndependentSafetyPlane`, optional `DiffVerifier`, and `SessionExecutor`.
pub struct DaemonService {
    policy_digest: ContentHash,
    journal: Arc<SqliteJournal>,
    journal_mode: String,
    startup_quarantined_count: usize,
    shutting_down: AtomicBool,
    active_requests: AtomicUsize,
    keys: TrustedKeyRegistry,
    trust_root_digest: ContentHash,
    worker_signer: Arc<dyn WorkerSigner>,
    diff_verifier: Option<Arc<dyn DiffVerifier>>,
    executor: Arc<dyn SessionExecutor>,
    safety_plane: Arc<dyn IndependentSafetyPlane>,
    review_policy: ReviewPolicy,
    reconcile_poll_timeout: Duration,
    reconcile_concurrency: usize,
    active_operations: Arc<Mutex<HashSet<ContentHash>>>,
    heartbeat: Arc<arkhe_health::heartbeat::HeartbeatLease>,
}

impl DaemonService {
    /// Initializes `DaemonService` with fail-closed safety-plane, trust-root, KMS key, and journal startup quarantine checks:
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
        journal: Arc<SqliteJournal>,
        worker_signer: Arc<dyn WorkerSigner>,
        executor: Arc<dyn SessionExecutor>,
        safety_plane: Option<Arc<dyn IndependentSafetyPlane>>,
    ) -> Result<Self, DaemonInitError> {
        let safety_plane = safety_plane.ok_or(DaemonInitError::MissingSafetyPlane)?;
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

        let journal_for_init = Arc::clone(&journal);
        let (
            journal_mode,
            expired_lease_count,
            startup_quarantined_count,
            pending_reconciliation_count,
        ) = tokio::task::spawn_blocking(
            move || -> Result<(String, usize, usize, usize), JournalError> {
                let journal_mode = journal_for_init.journal_mode()?.to_ascii_lowercase();
                let expired_leases = journal_for_init.expire_stale_leases_now()?;
                let expired_lease_count = expired_leases.len();
                let reconcilable = journal_for_init.list_reconcilable()?;
                let mut startup_quarantined_count = 0usize;
                let mut pending_reconciliation_count = 0usize;

                for entry in reconcilable {
                    match entry.status {
                        Status::InFlight => {
                            if let Some(lease) = entry.lease_token() {
                                journal_for_init.mark_manual_reconciliation_with_reason(
                                    entry.operation_id,
                                    &lease,
                                    CRASH_RECOVERY_QUARANTINE_REASON,
                                )?;
                                startup_quarantined_count += 1;
                            }
                            pending_reconciliation_count += 1;
                        }
                        Status::ManualReconciliationRequired => {
                            pending_reconciliation_count += 1;
                        }
                        _ => {}
                    }
                }

                Ok((
                    journal_mode,
                    expired_lease_count,
                    startup_quarantined_count,
                    pending_reconciliation_count,
                ))
            },
        )
        .await
        .map_err(|err| {
            DaemonInitError::Journal(JournalError::Io(std::io::Error::other(format!(
                "blocking journal initialization task failed: {err}"
            ))))
        })??;

        if expired_lease_count > 0 {
            tracing::warn!(
                journal_mode = %journal_mode,
                expired_lease_count,
                "expired stale pre-session Leased journal entries during daemon startup"
            );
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

        let heartbeat = arkhe_health::heartbeat::HeartbeatLease::new(Duration::from_secs(30));
        heartbeat.beat();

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
            diff_verifier: None,
            executor,
            safety_plane,
            review_policy: ReviewPolicy::default(),
            reconcile_poll_timeout: DEFAULT_RECONCILE_POLL_TIMEOUT,
            reconcile_concurrency: DEFAULT_RECONCILE_CONCURRENCY,
            active_operations: Arc::new(Mutex::new(HashSet::new())),
            heartbeat,
        })
    }

    pub fn with_diff_verifier(mut self, diff_verifier: Arc<dyn DiffVerifier>) -> Self {
        self.diff_verifier = Some(diff_verifier);
        self
    }

    pub fn with_review_policy(mut self, review_policy: ReviewPolicy) -> Self {
        self.review_policy = review_policy;
        self
    }

    pub fn with_reconcile_poll_timeout(mut self, timeout: Duration) -> Self {
        self.reconcile_poll_timeout = timeout;
        self
    }

    pub fn with_reconcile_concurrency(mut self, concurrency: usize) -> Self {
        self.reconcile_concurrency = concurrency.max(1);
        self
    }

    pub fn journal(&self) -> &Arc<SqliteJournal> {
        &self.journal
    }

    pub fn trust_root_digest(&self) -> ContentHash {
        self.trust_root_digest
    }

    /// Retorna o lease de heartbeat do laço principal do daemon.
    pub fn heartbeat_lease(&self) -> Arc<arkhe_health::heartbeat::HeartbeatLease> {
        Arc::clone(&self.heartbeat)
    }

    /// Substitui o lease de heartbeat (útil em testes ou configuração de limite customizado).
    pub fn with_heartbeat_lease(
        mut self,
        heartbeat: Arc<arkhe_health::heartbeat::HeartbeatLease>,
    ) -> Self {
        self.heartbeat = heartbeat;
        self
    }

    /// Avalia a prontidão das dependências críticas do daemon (`trust_root`, `kms_signer`, `daemon_loop`).
    pub async fn health_response(&self) -> arkhe_health::ipc::HealthIpcResponse {
        struct KmsHealthCheck(Arc<dyn WorkerSigner>);

        #[async_trait]
        impl arkhe_health::HealthCheck for KmsHealthCheck {
            fn name(&self) -> &str {
                "kms_signer"
            }

            async fn check(&self) -> arkhe_health::ComponentStatus {
                arkhe_health::ComponentStatus::from_ready(self.0.verifying_key().await.is_ok())
            }
        }

        let trust_root_ok = self.keys.get(JULES_MODULE_ID).is_some();
        let registry = arkhe_health::HealthRegistry::new("arkhe-jules-daemon")
            .with_check(arkhe_health::SyncHealthCheck::new(
                "trust_root",
                move || trust_root_ok,
            ))
            .with_check(KmsHealthCheck(Arc::clone(&self.worker_signer)))
            .with_check(arkhe_health::heartbeat::HeartbeatCheck::new(
                "daemon_loop",
                Arc::clone(&self.heartbeat),
            ));
        arkhe_health::ipc::HealthIpcResponse::from_report(registry.readiness().await)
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
            .filter(|entry| entry.status == Status::ManualReconciliationRequired)
            .count())
    }

    async fn run_journal_blocking<T, F>(
        &self,
        op: F,
    ) -> Result<Result<T, JournalError>, Box<DaemonResponse>>
    where
        T: Send + 'static,
        F: FnOnce(&SqliteJournal) -> Result<T, JournalError> + Send + 'static,
    {
        let journal = Arc::clone(&self.journal);
        tokio::task::spawn_blocking(move || op(&journal))
            .await
            .map_err(|err| {
                Box::new(DaemonResponse::Error {
                    code: "journal_error".into(),
                    message: format!("blocking journal task failed: {err}"),
                })
            })
    }

    async fn fail_admitted_blocking(&self, op_id: ContentHash, reason: String) {
        let journal = Arc::clone(&self.journal);
        let _ = tokio::task::spawn_blocking(move || journal.fail_admitted(op_id, &reason)).await;
    }

    async fn mark_failed_with_reason_blocking(
        &self,
        op_id: ContentHash,
        lease: LeaseToken,
        reason: String,
    ) {
        let journal = Arc::clone(&self.journal);
        let _ = tokio::task::spawn_blocking(move || {
            journal.mark_failed_with_reason(op_id, &lease, &reason)
        })
        .await;
    }

    async fn mark_manual_reconciliation_with_reason_blocking(
        &self,
        op_id: ContentHash,
        lease: LeaseToken,
        reason: String,
    ) {
        let journal = Arc::clone(&self.journal);
        let _ = tokio::task::spawn_blocking(move || {
            journal.mark_manual_reconciliation_with_reason(op_id, &lease, &reason)
        })
        .await;
    }

    /// Returns daemon readiness, journal mode, verified trust root digest, active request count,
    /// pending manual reconciliation count, and the canonical `arkhe-health` IPC probe report.
    pub async fn handle_health(&self) -> DaemonResponse {
        let pending_reconciliation_count = match self
            .run_journal_blocking(|journal| {
                let reconcilable = journal.list_reconcilable()?;
                Ok(reconcilable
                    .into_iter()
                    .filter(|entry| entry.status == Status::ManualReconciliationRequired)
                    .count())
            })
            .await
        {
            Ok(Ok(count)) => count,
            Ok(Err(err)) => {
                return DaemonResponse::Error {
                    code: "journal_error".into(),
                    message: err.to_string(),
                };
            }
            Err(resp) => return *resp,
        };

        let shutting_down = self.is_shutting_down();
        let health = self.health_response().await;
        DaemonResponse::Health(HealthStatus {
            ready: !shutting_down && health.ready,
            shutting_down,
            journal_mode: self.journal_mode.clone(),
            trust_root_digest: self.trust_root_digest,
            active_requests: self.active_requests(),
            pending_reconciliation_count,
            health,
        })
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

        if let Some(ref key) = req.idempotency_key {
            if key.trim().is_empty() {
                return DaemonResponse::Error {
                    code: "invalid_request".into(),
                    message: "idempotency_key must be non-empty when provided".into(),
                };
            }
        }

        // Validate approval signature syntax BEFORE admitting the operation to SQLite so
        // malformed submissions never poison the journal with a Failed row.
        let mut attestations = Vec::with_capacity(req.approvals.len());
        for submission in &req.approvals {
            if submission.key_id.trim().is_empty() {
                return DaemonResponse::Error {
                    code: "invalid_approval_signature".into(),
                    message: "approval key_id must be non-empty".into(),
                };
            }
            let sig_bytes = match hex::decode(submission.signature_hex.trim()) {
                Ok(bytes) if bytes.len() == 64 => bytes,
                Ok(bytes) => {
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

        let envelope = wrap_untrusted_prompt(&req.prompt);
        let parameters_bytes = canonical_framed_session_parameters(
            &req.repo,
            &req.branch,
            &envelope.framed_prompt,
            &envelope.envelope_hash,
        );

        let created_at = Timestamp::now();
        let request_identity =
            derive_request_identity(req.idempotency_key.as_deref(), &parameters_bytes);
        let intent = WorkIntent {
            requested_by: Did("did:arkhe:user".into()),
            intent_type: WorkIntentType::RunJulesSession,
            target: ContentHash::hash(req.repo.as_bytes()),
            parameters: parameters_bytes.clone(),
            context: vec![],
            request_identity: RequestIdentity(request_identity),
            created_at,
        };

        let op_id = intent.operation_id();
        let params_digest = intent.parameters_digest();

        let admission = match self
            .run_journal_blocking(move |journal| journal.admit_operation(op_id, params_digest))
            .await
        {
            Ok(res) => res,
            Err(resp) => return *resp,
        };

        match admission {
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

        let _active_op_guard = ActiveOperationGuard::new(self.active_operations.clone(), op_id);

        let stored_req = StoredDaemonRequest {
            repo: req.repo.clone(),
            branch: req.branch.clone(),
            prompt: req.prompt.clone(),
            parameters_bytes,
            request_identity,
            policy_digest: self.policy_digest,
            created_at_secs: created_at.0,
            approvals: attestations
                .iter()
                .map(|a| StoredApprovalAttestation {
                    key_id: a.key_id.clone(),
                    signature: a.signature.clone(),
                })
                .collect(),
        };
        let stored_req_bytes = match serde_json::to_vec(&stored_req) {
            Ok(bytes) => bytes,
            Err(err) => {
                self.fail_admitted_blocking(op_id, err.to_string()).await;
                return DaemonResponse::Error {
                    code: "serialization_error".into(),
                    message: err.to_string(),
                };
            }
        };
        match self
            .run_journal_blocking(move |journal| {
                journal.set_request_payload(op_id, stored_req_bytes)
            })
            .await
        {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                self.fail_admitted_blocking(op_id, err.to_string()).await;
                return DaemonResponse::Error {
                    code: "journal_error".into(),
                    message: err.to_string(),
                };
            }
            Err(resp) => {
                self.fail_admitted_blocking(
                    op_id,
                    "blocking journal task failed while persisting request payload".into(),
                )
                .await;
                return *resp;
            }
        }

        let store = Arc::new(InMemoryEvidenceStore::new());
        if !attestations.is_empty() {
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

        // Phase 1: Pre-dispatch authorization MUST pass both the out-of-process
        // IndependentSafetyPlane and ContainmentGate before any remote API call.
        let safety_plane = Arc::clone(&self.safety_plane);
        let intent_for_gate = intent.clone();
        let (gate, pre_dispatch_decision) = match tokio::task::spawn_blocking(move || {
            let decision =
                gate.authorize_dispatch_with_safety_plane(&intent_for_gate, safety_plane.as_ref());
            (gate, decision)
        })
        .await
        {
            Ok(res) => res,
            Err(err) => {
                let msg = format!("pre-dispatch gate task failed: {err}");
                self.fail_admitted_blocking(op_id, msg.clone()).await;
                return DaemonResponse::Error {
                    code: "pre_dispatch_rejected".into(),
                    message: msg,
                };
            }
        };

        let permit = match pre_dispatch_decision {
            GateDecision::Permit(permit) => permit,
            GateDecision::Reject(rejection) => {
                let msg = format!("pre-dispatch gate rejected: {rejection}");
                self.fail_admitted_blocking(op_id, msg.clone()).await;
                let code = if is_authority_or_safety_plane_rejection(&rejection) {
                    ContainmentGate::REJECTED_AUTHORITY_VIOLATION.into()
                } else {
                    "pre_dispatch_rejected".into()
                };
                return DaemonResponse::Error { code, message: msg };
            }
            GateDecision::Allow { .. } => {
                let msg = "unexpected Allow decision during pre-dispatch phase".to_string();
                self.fail_admitted_blocking(op_id, msg.clone()).await;
                return DaemonResponse::Error {
                    code: "pre_dispatch_rejected".into(),
                    message: msg,
                };
            }
        };

        // Dispatch permitted session and immediately checkpoint session_name before waiting.
        let created = match self
            .executor
            .create_session(&permit, &envelope.framed_prompt, &req.repo, &req.branch)
            .await
        {
            Ok(created) => created,
            Err(SessionExecutionError::DispatchFailed(msg)) => {
                self.mark_failed_with_reason_blocking(
                    op_id,
                    permit.lease_token().clone(),
                    msg.clone(),
                )
                .await;
                return DaemonResponse::Error {
                    code: "dispatch_failed".into(),
                    message: msg,
                };
            }
            Err(SessionExecutionError::AmbiguousDispatchFailed(msg)) => {
                self.mark_manual_reconciliation_with_reason_blocking(
                    op_id,
                    permit.lease_token().clone(),
                    msg.clone(),
                )
                .await;
                return DaemonResponse::Error {
                    code: "dispatch_ambiguous".into(),
                    message: msg,
                };
            }
            Err(SessionExecutionError::PostDispatchFailed(msg)) => {
                self.mark_manual_reconciliation_with_reason_blocking(
                    op_id,
                    permit.lease_token().clone(),
                    msg.clone(),
                )
                .await;
                return DaemonResponse::Error {
                    code: "post_dispatch_failed".into(),
                    message: msg,
                };
            }
        };

        let lease_token = permit.lease_token().clone();
        let session_name = created.session_name.clone();
        let session_url = created.session_url.clone();
        match self
            .run_journal_blocking(move |journal| {
                journal.record_session(op_id, &lease_token, &session_name, session_url.as_deref())
            })
            .await
        {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                let reason = format!("failed to persist session_name in journal: {err}");
                self.mark_manual_reconciliation_with_reason_blocking(
                    op_id,
                    permit.lease_token().clone(),
                    reason.clone(),
                )
                .await;
                return DaemonResponse::Error {
                    code: "journal_error".into(),
                    message: reason,
                };
            }
            Err(resp) => {
                self.mark_manual_reconciliation_with_reason_blocking(
                    op_id,
                    permit.lease_token().clone(),
                    "blocking journal task failed while persisting session_name".into(),
                )
                .await;
                return *resp;
            }
        }

        let executed = match self
            .executor
            .wait_for_completion(&created.session_name)
            .await
        {
            Ok(executed) => executed,
            Err(SessionExecutionError::DispatchFailed(msg)) => {
                self.mark_failed_with_reason_blocking(
                    op_id,
                    permit.lease_token().clone(),
                    msg.clone(),
                )
                .await;
                return DaemonResponse::Error {
                    code: "dispatch_failed".into(),
                    message: msg,
                };
            }
            Err(
                SessionExecutionError::PostDispatchFailed(msg)
                | SessionExecutionError::AmbiguousDispatchFailed(msg),
            ) => {
                self.mark_manual_reconciliation_with_reason_blocking(
                    op_id,
                    permit.lease_token().clone(),
                    msg.clone(),
                )
                .await;
                return DaemonResponse::Error {
                    code: "post_dispatch_failed".into(),
                    message: msg,
                };
            }
        };

        self.finalize_executed_session(
            op_id,
            self.policy_digest,
            &req.repo,
            &req.branch,
            intent,
            permit,
            gate,
            &store,
            executed,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn finalize_executed_session(
        &self,
        op_id: ContentHash,
        policy_digest: ContentHash,
        repo: &str,
        branch: &str,
        intent: WorkIntent,
        permit: DispatchPermit,
        gate: ContainmentGate,
        store: &Arc<InMemoryEvidenceStore>,
        executed: ExecutedSession,
    ) -> DaemonResponse {
        let lease_token = permit.lease_token().clone();
        tracing::info!(diff_source = %executed.diff_source, "diff extracted");

        let verified_attestation = executed
            .vm_attestation
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let recorded_attestation = verified_attestation.unwrap_or("attestation_absent");

        let record = match JulesWorkerRecord::from_session(
            executed.session_name.clone(),
            &executed.plan,
            &executed.diff,
            &executed.tests,
            recorded_attestation,
            executed.completed_at,
            op_id,
        ) {
            Ok(r) => r,
            Err(err) => {
                self.mark_failed_with_reason_blocking(op_id, lease_token, err.to_string())
                    .await;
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
                self.mark_manual_reconciliation_with_reason_blocking(
                    op_id,
                    lease_token,
                    err.to_string(),
                )
                .await;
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

        // Phase 2a: Post-execution verification against the sealed DispatchPermit.
        let wer_for_gate = signed_wer.record.clone();
        let verify_decision = match tokio::task::spawn_blocking(move || {
            gate.verify_execution(&intent, &permit, Some(&wer_for_gate))
        })
        .await
        {
            Ok(decision) => decision,
            Err(err) => {
                let msg = format!("post-execution gate verification task failed: {err}");
                self.mark_failed_with_reason_blocking(op_id, lease_token, msg.clone())
                    .await;
                return DaemonResponse::Error {
                    code: "journal_error".into(),
                    message: msg,
                };
            }
        };

        match verify_decision {
            GateDecision::Allow { .. } => {}
            GateDecision::Reject(rejection) => {
                let msg = format!("post-execution gate rejected: {rejection}");
                self.mark_failed_with_reason_blocking(op_id, lease_token, msg.clone())
                    .await;
                return DaemonResponse::Error {
                    code: "post_execution_rejected".into(),
                    message: msg,
                };
            }
            GateDecision::Permit(_) => {
                let msg = "unexpected Permit decision during post-execution phase".to_string();
                self.mark_failed_with_reason_blocking(op_id, lease_token, msg.clone())
                    .await;
                return DaemonResponse::Error {
                    code: "post_execution_rejected".into(),
                    message: msg,
                };
            }
        }

        // Phase 2c: Independently re-execute allowlisted tests in an isolated sandbox and obtain
        // a signed VerificationBundle (fail closed if verifier is unavailable or times out).
        let verification_bundle = if let Some(ref verifier) = self.diff_verifier {
            match verifier
                .verify_diff(&VerificationRequest {
                    operation_id: op_id,
                    session_id: executed.session_name.clone(),
                    repo: repo.to_string(),
                    branch: branch.to_string(),
                    diff: executed.diff.clone(),
                })
                .await
            {
                Ok(bundle) => Some(bundle),
                Err(err) => {
                    let msg = format!("independent sandbox verifier failed: {err}");
                    self.mark_failed_with_reason_blocking(op_id, lease_token, msg.clone())
                        .await;
                    return DaemonResponse::Error {
                        code: "verification_failed".into(),
                        message: msg,
                    };
                }
            }
        } else {
            None
        };

        let router = ReviewRouter::new(self.review_policy.clone());
        let mut review_decision = router.decide(
            &record,
            verification_bundle.as_ref(),
            &self.keys,
            &executed.diff,
        );
        if verified_attestation.is_none() && review_decision == ReviewDecision::AutoAccept {
            tracing::warn!(
                operation_id = %op_id,
                "remote VM attestation absent; downgrading AutoAccept to ReviewRequired"
            );
            review_decision = ReviewDecision::ReviewRequired;
        }
        tracing::info!(?review_decision, "review decision");

        if review_decision == ReviewDecision::AutoReject {
            self.mark_failed_with_reason_blocking(
                op_id,
                lease_token,
                "review router rejected execution result".into(),
            )
            .await;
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
                self.mark_failed_with_reason_blocking(op_id, lease_token, err.to_string())
                    .await;
                return DaemonResponse::Error {
                    code: "serialization_error".into(),
                    message: err.to_string(),
                };
            }
        };

        let is_auto_accept = review_decision == ReviewDecision::AutoAccept;
        let result = RunSessionResult {
            operation_id: Some(op_id),
            policy_digest: Some(policy_digest),
            lifecycle_status: Some(if is_auto_accept {
                "completed".into()
            } else {
                "awaiting_review".into()
            }),
            review_decision: format!("{review_decision:?}"),
            record: record_value,
            wer: signed_wer.record,
            mmr_root: mmr.root(),
            kms_key_version: signed_wer.kms_key_version,
            trust_root_digest: self.trust_root_digest,
            promoted: is_auto_accept,
            approved_by: None,
            promotion_approval_hash: None,
        };

        let serialized = match serde_json::to_vec(&result) {
            Ok(bytes) => bytes,
            Err(err) => {
                self.mark_failed_with_reason_blocking(op_id, lease_token, err.to_string())
                    .await;
                return DaemonResponse::Error {
                    code: "serialization_error".into(),
                    message: err.to_string(),
                };
            }
        };

        match self
            .run_journal_blocking(move |journal| match review_decision {
                ReviewDecision::ReviewRequired => {
                    journal.mark_awaiting_review(op_id, &lease_token, serialized)
                }
                ReviewDecision::AutoAccept => {
                    journal.mark_completed(op_id, &lease_token, serialized)
                }
                ReviewDecision::AutoReject => unreachable!("handled above"),
            })
            .await
        {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                return DaemonResponse::Error {
                    code: "journal_error".into(),
                    message: err.to_string(),
                };
            }
            Err(resp) => return *resp,
        }

        DaemonResponse::Ok(Box::new(result))
    }

    fn reconcile_row_context(&self) -> ReconcileRowContext {
        ReconcileRowContext {
            journal: Arc::clone(&self.journal),
            keys: self.keys.clone(),
            trust_root_digest: self.trust_root_digest,
            worker_signer: Arc::clone(&self.worker_signer),
            diff_verifier: self.diff_verifier.clone(),
            executor: Arc::clone(&self.executor),
            safety_plane: Arc::clone(&self.safety_plane),
            review_policy: self.review_policy.clone(),
            reconcile_poll_timeout: self.reconcile_poll_timeout,
            active_operations: Arc::clone(&self.active_operations),
        }
    }

    /// Reconciles `InFlight` and `ManualReconciliationRequired` entries in `SqliteJournal`.
    /// Fails closed when `session_name`, `lease_id`, or `request_payload` is missing, authorizes
    /// lease recovery via `ContainmentGate::authorize_reconciliation`, re-verifies execution,
    /// and updates journal state transactionally.
    pub async fn handle_reconcile(&self) -> DaemonResponse {
        if self.is_shutting_down() {
            return DaemonResponse::Error {
                code: "shutting_down".into(),
                message: "arkhe-jules-daemon is shutting down".into(),
            };
        }
        let _active_guard = ActiveRequestGuard::enter(&self.active_requests);

        let rows = match self
            .run_journal_blocking(|journal| {
                let _ = journal.expire_stale_leases_now();
                journal.list_reconcilable()
            })
            .await
        {
            Ok(Ok(rows)) => rows,
            Ok(Err(err)) => {
                return DaemonResponse::Error {
                    code: "journal_error".into(),
                    message: err.to_string(),
                };
            }
            Err(resp) => return *resp,
        };

        if rows.is_empty() {
            return DaemonResponse::Reconciled { outcomes: vec![] };
        }

        let row_count = rows.len();
        let concurrency = self.reconcile_concurrency.max(1);
        let semaphore = Arc::new(Semaphore::new(concurrency));
        let base_ctx = self.reconcile_row_context();
        let mut join_set = JoinSet::new();

        for (idx, row) in rows.into_iter().enumerate() {
            let op_hex = row.operation_id.to_hex();
            let permit = match Arc::clone(&semaphore).acquire_owned().await {
                Ok(permit) => permit,
                Err(_) => {
                    join_set.spawn(async move {
                        (
                            idx,
                            ReconcileOutcome::RequiresOperatorResolution {
                                operation_id: op_hex,
                                reason: "reconciliation concurrency semaphore closed".into(),
                            },
                        )
                    });
                    continue;
                }
            };
            let ctx = base_ctx.clone();
            join_set.spawn(async move {
                let _permit = permit;
                let outcome = ctx.reconcile_row(row).await;
                (idx, outcome)
            });
        }

        let mut indexed_outcomes = Vec::with_capacity(row_count);
        while let Some(joined) = join_set.join_next().await {
            match joined {
                Ok(pair) => indexed_outcomes.push(pair),
                Err(err) => {
                    tracing::error!(
                        error = %err,
                        "reconciliation task failed to join"
                    );
                }
            }
        }

        indexed_outcomes.sort_by_key(|(idx, _)| *idx);
        let outcomes = indexed_outcomes
            .into_iter()
            .map(|(_, outcome)| outcome)
            .collect();

        DaemonResponse::Reconciled { outcomes }
    }

    /// Promotes an `AwaitingReview` operation to `Completed` after verifying a `SignerRole::Approver`
    /// Ed25519 signature against the daemon's verified `TrustRootManifest`.
    pub async fn handle_promote(&self, req: PromoteRequest) -> DaemonResponse {
        if self.is_shutting_down() {
            return DaemonResponse::Error {
                code: "shutting_down".into(),
                message: "arkhe-jules-daemon is shutting down".into(),
            };
        }
        let _active_guard = ActiveRequestGuard::enter(&self.active_requests);

        let op_bytes = match hex::decode(req.operation_id.trim()) {
            Ok(bytes) => match <[u8; 32]>::try_from(bytes) {
                Ok(arr) => arr,
                Err(v) => {
                    return DaemonResponse::Error {
                        code: "invalid_request".into(),
                        message: format!("operation_id must be 32 bytes (got {})", v.len()),
                    };
                }
            },
            Err(err) => {
                return DaemonResponse::Error {
                    code: "invalid_request".into(),
                    message: format!("invalid hex operation_id: {err}"),
                };
            }
        };
        let op_id = ContentHash(op_bytes);

        if req.approval.key_id.trim().is_empty() {
            return DaemonResponse::Error {
                code: "invalid_approval_signature".into(),
                message: "approval key_id must be non-empty".into(),
            };
        }

        let sig_bytes = match hex::decode(req.approval.signature_hex.trim()) {
            Ok(bytes) if bytes.len() == 64 => bytes,
            Ok(bytes) => {
                return DaemonResponse::Error {
                    code: "invalid_approval_signature".into(),
                    message: format!(
                        "approval signature for '{}' must be 64 bytes (got {})",
                        req.approval.key_id,
                        bytes.len()
                    ),
                };
            }
            Err(err) => {
                return DaemonResponse::Error {
                    code: "invalid_approval_signature".into(),
                    message: format!(
                        "invalid hex approval signature for '{}': {err}",
                        req.approval.key_id
                    ),
                };
            }
        };

        let entry = match self
            .run_journal_blocking(move |journal| journal.get_entry(&op_id))
            .await
        {
            Ok(Ok(Some(entry))) => entry,
            Ok(Ok(None)) => {
                return DaemonResponse::Error {
                    code: "operation_not_found".into(),
                    message: format!("operation {op_id} not found in journal"),
                };
            }
            Ok(Err(err)) => {
                return DaemonResponse::Error {
                    code: "journal_error".into(),
                    message: err.to_string(),
                };
            }
            Err(resp) => return *resp,
        };

        if entry.conflicted || entry.status != Status::AwaitingReview {
            return DaemonResponse::Error {
                code: "invalid_state".into(),
                message: format!(
                    "operation {op_id} cannot be promoted from status {:?}",
                    entry.status
                ),
            };
        }

        let stored_bytes = match self
            .run_journal_blocking(move |journal| journal.get_response(&op_id))
            .await
        {
            Ok(Ok(Some(bytes))) => bytes,
            Ok(Ok(None)) => {
                return DaemonResponse::Error {
                    code: "journal_corrupt".into(),
                    message: format!("operation {op_id} is missing stored response payload"),
                };
            }
            Ok(Err(err)) => {
                return DaemonResponse::Error {
                    code: "journal_error".into(),
                    message: err.to_string(),
                };
            }
            Err(resp) => return *resp,
        };

        let mut result: RunSessionResult = match serde_json::from_slice(&stored_bytes) {
            Ok(r) => r,
            Err(err) => {
                return DaemonResponse::Error {
                    code: "journal_corrupt".into(),
                    message: format!("failed to decode stored awaiting-review response: {err}"),
                };
            }
        };

        let policy_digest = result.policy_digest.unwrap_or(self.policy_digest);
        let promo_hash = promotion_approval_hash(&op_id, &result.wer.record_hash, &policy_digest);
        let signing_payload = approval_signing_payload(&promo_hash, &op_id);

        if let Err(err) = self.keys.verify_strict(
            &req.approval.key_id,
            SignerRole::Approver,
            signing_payload.as_bytes(),
            &sig_bytes,
        ) {
            return DaemonResponse::Error {
                code: "promotion_rejected".into(),
                message: format!("post-execution promotion approval verification failed: {err:?}"),
            };
        }

        result.operation_id = Some(op_id);
        result.policy_digest = Some(policy_digest);
        result.lifecycle_status = Some("completed".into());
        result.promoted = true;
        result.approved_by = Some(req.approval.key_id);
        result.promotion_approval_hash = Some(promo_hash);

        let promoted_bytes = match serde_json::to_vec(&result) {
            Ok(bytes) => bytes,
            Err(err) => {
                return DaemonResponse::Error {
                    code: "serialization_error".into(),
                    message: err.to_string(),
                };
            }
        };

        let Some(lease_id) = entry.lease_id.clone() else {
            return DaemonResponse::Error {
                code: "journal_corrupt".into(),
                message: format!("operation {op_id} is missing lease_id"),
            };
        };

        match self
            .run_journal_blocking(move |journal| {
                journal.promote_to_completed(op_id, &lease_id, promoted_bytes)
            })
            .await
        {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                return DaemonResponse::Error {
                    code: "journal_error".into(),
                    message: err.to_string(),
                };
            }
            Err(resp) => return *resp,
        }

        DaemonResponse::Ok(Box::new(result))
    }
}

#[derive(Clone)]
struct ReconcileRowContext {
    journal: Arc<SqliteJournal>,
    keys: TrustedKeyRegistry,
    trust_root_digest: ContentHash,
    worker_signer: Arc<dyn WorkerSigner>,
    diff_verifier: Option<Arc<dyn DiffVerifier>>,
    executor: Arc<dyn SessionExecutor>,
    safety_plane: Arc<dyn IndependentSafetyPlane>,
    review_policy: ReviewPolicy,
    reconcile_poll_timeout: Duration,
    active_operations: Arc<Mutex<HashSet<ContentHash>>>,
}

impl ReconcileRowContext {
    async fn run_journal_blocking<T, F>(&self, op: F) -> Result<T, String>
    where
        T: Send + 'static,
        F: FnOnce(&SqliteJournal) -> Result<T, JournalError> + Send + 'static,
    {
        let journal = Arc::clone(&self.journal);
        match tokio::task::spawn_blocking(move || op(&journal)).await {
            Ok(Ok(val)) => Ok(val),
            Ok(Err(err)) => Err(err.to_string()),
            Err(err) => Err(format!("blocking journal task failed: {err}")),
        }
    }

    async fn reconcile_to_failed_blocking(
        &self,
        op_id: ContentHash,
        lease: LeaseToken,
        reason: String,
    ) -> Result<(), String> {
        self.run_journal_blocking(move |journal| {
            journal.reconcile_to_failed(op_id, &lease, &reason)
        })
        .await
    }

    async fn reconcile_row(self, row: JournalEntry) -> ReconcileOutcome {
        let op_id = row.operation_id;
        let op_hex = op_id.to_hex();

        let is_active = self
            .active_operations
            .lock()
            .map(|g| g.contains(&op_id))
            .unwrap_or(false);
        if is_active {
            return ReconcileOutcome::StillRunning {
                operation_id: op_hex,
                session_name: row.session_name.unwrap_or_default(),
                state: "ACTIVE_IN_DAEMON".into(),
            };
        }

        let Some(session_name) = row.session_name.clone() else {
            let now_secs = Timestamp::now().0;
            if matches!(
                self.run_journal_blocking(move |journal| {
                    journal.reclaim_expired_pre_session_lease(
                        op_id,
                        now_secs,
                        false,
                        "expired pre-session lease reclaimed",
                    )
                })
                .await,
                Ok(true)
            ) {
                return ReconcileOutcome::Failed {
                    operation_id: op_hex,
                    session_name: String::new(),
                    reason: "expired pre-session lease reclaimed".into(),
                };
            }
            return ReconcileOutcome::RequiresOperatorResolution {
                operation_id: op_hex,
                reason: "no persisted session_name; operator resolution required".into(),
            };
        };

        let Some(lease) = row.lease_token() else {
            return ReconcileOutcome::RequiresOperatorResolution {
                operation_id: op_hex,
                reason: "no persisted lease_id; operator resolution required".into(),
            };
        };

        let Some(req_bytes) = row.request_payload.as_deref() else {
            return ReconcileOutcome::RequiresOperatorResolution {
                operation_id: op_hex,
                reason: "no persisted request_payload; operator resolution required".into(),
            };
        };

        let stored_req: StoredDaemonRequest = match serde_json::from_slice(req_bytes) {
            Ok(r) => r,
            Err(err) => {
                return ReconcileOutcome::RequiresOperatorResolution {
                    operation_id: op_hex,
                    reason: format!("corrupt persisted request_payload: {err}"),
                };
            }
        };

        let intent = stored_req.to_intent();
        if intent.operation_id() != op_id || intent.parameters_digest() != row.parameters_digest {
            return ReconcileOutcome::RequiresOperatorResolution {
                operation_id: op_hex,
                reason: "persisted request_payload digest mismatch".into(),
            };
        }

        let poll_res = match tokio::time::timeout(
            self.reconcile_poll_timeout,
            self.executor.poll_session(&session_name),
        )
        .await
        {
            Ok(Ok(status)) => status,
            Ok(Err(err)) => {
                return ReconcileOutcome::RequiresOperatorResolution {
                    operation_id: op_hex,
                    reason: format!("failed to poll remote session '{session_name}': {err}"),
                };
            }
            Err(_) => {
                return ReconcileOutcome::StillRunning {
                    operation_id: op_hex,
                    session_name,
                    state: "POLL_TIMEOUT".into(),
                };
            }
        };

        match poll_res {
            RemoteSessionStatus::Running { state } => ReconcileOutcome::StillRunning {
                operation_id: op_hex,
                session_name,
                state,
            },
            RemoteSessionStatus::Failed { reason } => {
                if let Err(err) = self
                    .reconcile_to_failed_blocking(op_id, lease.clone(), reason.clone())
                    .await
                {
                    ReconcileOutcome::RequiresOperatorResolution {
                        operation_id: op_hex,
                        reason: format!("journal reconcile_to_failed error: {err}"),
                    }
                } else {
                    ReconcileOutcome::Failed {
                        operation_id: op_hex,
                        session_name,
                        reason,
                    }
                }
            }
            RemoteSessionStatus::Completed(executed) => {
                let verified_attestation = executed
                    .vm_attestation
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let recorded_attestation = verified_attestation.unwrap_or("attestation_absent");

                let record = match JulesWorkerRecord::from_session(
                    executed.session_name.clone(),
                    &executed.plan,
                    &executed.diff,
                    &executed.tests,
                    recorded_attestation,
                    executed.completed_at,
                    op_id,
                ) {
                    Ok(r) => r,
                    Err(err) => {
                        return ReconcileOutcome::RequiresOperatorResolution {
                            operation_id: op_hex,
                            reason: format!("failed to build worker record: {err}"),
                        };
                    }
                };

                let signed_wer = match record
                    .as_worker_execution_record(op_id, &executed.tests, self.worker_signer.as_ref())
                    .await
                {
                    Ok(signed) => signed,
                    Err(err) => {
                        return ReconcileOutcome::RequiresOperatorResolution {
                            operation_id: op_hex,
                            reason: format!("KMS signing failed during reconcile: {err}"),
                        };
                    }
                };

                let store = Arc::new(InMemoryEvidenceStore::new());
                store.insert(
                    signed_wer.record.record_hash,
                    Evidence::WorkerExecution(signed_wer.record.clone()),
                );
                if !stored_req.approvals.is_empty() {
                    let approval_hash = approval_evidence_hash(
                        &op_id,
                        &row.parameters_digest,
                        &stored_req.policy_digest,
                    );
                    store.insert(
                        approval_hash,
                        Evidence::Approval {
                            record_hash: approval_hash,
                            operation_id: op_id,
                            approvals: stored_req
                                .approvals
                                .iter()
                                .map(|a| SignerAttestation {
                                    key_id: a.key_id.clone(),
                                    signature: a.signature.clone(),
                                })
                                .collect(),
                        },
                    );
                }
                let safety_plane = Arc::clone(&self.safety_plane);
                let intent_for_sp = intent.clone();
                let policy_digest_for_sp = stored_req.policy_digest;
                let clearance = match tokio::task::spawn_blocking(move || {
                    safety_plane.verify_safety_plane(&intent_for_sp, &policy_digest_for_sp)
                })
                .await
                {
                    Ok(Ok(clearance)) => clearance,
                    Ok(Err(r)) => {
                        return ReconcileOutcome::RequiresOperatorResolution {
                            operation_id: op_hex,
                            reason: format!("reconciliation safety plane rejected: {r}"),
                        };
                    }
                    Err(err) => {
                        return ReconcileOutcome::RequiresOperatorResolution {
                            operation_id: op_hex,
                            reason: format!("reconciliation safety plane task failed: {err}"),
                        };
                    }
                };
                store.insert(
                    safety_clearance_evidence_hash(
                        &op_id,
                        &row.parameters_digest,
                        &stored_req.policy_digest,
                    ),
                    Evidence::SafetyClearance(clearance.clone()),
                );

                let gate = ContainmentGate {
                    policy_digest: stored_req.policy_digest,
                    policy: Box::new(JulesPolicy::new(stored_req.policy_digest)),
                    evidence: store,
                    journal: self.journal.clone(),
                    keys: self.keys.clone(),
                };

                let intent_for_gate = intent.clone();
                let lease_for_gate = lease.clone();
                let (gate, auth_decision) = match tokio::task::spawn_blocking(move || {
                    let decision = gate.authorize_reconciliation(
                        &intent_for_gate,
                        &lease_for_gate,
                        Some(&clearance),
                    );
                    (gate, decision)
                })
                .await
                {
                    Ok(res) => res,
                    Err(err) => {
                        return ReconcileOutcome::RequiresOperatorResolution {
                            operation_id: op_hex,
                            reason: format!("reconciliation gate authorization task failed: {err}"),
                        };
                    }
                };

                let permit = match auth_decision {
                    GateDecision::Permit(p) => p,
                    GateDecision::Reject(r) => {
                        return ReconcileOutcome::RequiresOperatorResolution {
                            operation_id: op_hex,
                            reason: format!("reconciliation lease authorization rejected: {r}"),
                        };
                    }
                    GateDecision::Allow { .. } => {
                        return ReconcileOutcome::RequiresOperatorResolution {
                            operation_id: op_hex,
                            reason: "unexpected Allow during reconciliation lease recovery".into(),
                        };
                    }
                };

                let wer_for_gate = signed_wer.record.clone();
                let verify_decision = match tokio::task::spawn_blocking(move || {
                    gate.verify_execution(&intent, &permit, Some(&wer_for_gate))
                })
                .await
                {
                    Ok(decision) => decision,
                    Err(err) => {
                        return ReconcileOutcome::RequiresOperatorResolution {
                            operation_id: op_hex,
                            reason: format!(
                                "reconciliation post-execution verification task failed: {err}"
                            ),
                        };
                    }
                };

                match verify_decision {
                    GateDecision::Allow { .. } => {}
                    GateDecision::Reject(r) => {
                        let reason = format!("post-execution gate rejected: {r}");
                        let _ = self
                            .reconcile_to_failed_blocking(op_id, lease.clone(), reason.clone())
                            .await;
                        return ReconcileOutcome::Failed {
                            operation_id: op_hex,
                            session_name,
                            reason,
                        };
                    }
                    GateDecision::Permit(_) => {
                        let reason = "unexpected Permit during verify_execution".to_string();
                        let _ = self
                            .reconcile_to_failed_blocking(op_id, lease.clone(), reason.clone())
                            .await;
                        return ReconcileOutcome::Failed {
                            operation_id: op_hex,
                            session_name,
                            reason,
                        };
                    }
                }

                let verification_bundle = if let Some(ref verifier) = self.diff_verifier {
                    match verifier
                        .verify_diff(&VerificationRequest {
                            operation_id: op_id,
                            session_id: executed.session_name.clone(),
                            repo: stored_req.repo.clone(),
                            branch: stored_req.branch.clone(),
                            diff: executed.diff.clone(),
                        })
                        .await
                    {
                        Ok(bundle) => Some(bundle),
                        Err(err) => {
                            let reason = format!("independent sandbox verifier failed: {err}");
                            let _ = self
                                .reconcile_to_failed_blocking(op_id, lease.clone(), reason.clone())
                                .await;
                            return ReconcileOutcome::Failed {
                                operation_id: op_hex,
                                session_name,
                                reason,
                            };
                        }
                    }
                } else {
                    None
                };

                let router = ReviewRouter::new(self.review_policy.clone());
                let mut review_decision = router.decide(
                    &record,
                    verification_bundle.as_ref(),
                    &self.keys,
                    &executed.diff,
                );
                if verified_attestation.is_none() && review_decision == ReviewDecision::AutoAccept {
                    review_decision = ReviewDecision::ReviewRequired;
                }

                if review_decision == ReviewDecision::AutoReject {
                    let reason = "review router rejected reconciled execution result".to_string();
                    let _ = self
                        .reconcile_to_failed_blocking(op_id, lease.clone(), reason.clone())
                        .await;
                    return ReconcileOutcome::Failed {
                        operation_id: op_hex,
                        session_name,
                        reason,
                    };
                }

                let mut mmr = arkhe_jules_wormgraph::Mmr::new();
                mmr.append(signed_wer.record.record_hash);

                let record_value = match serde_json::to_value(&record) {
                    Ok(v) => v,
                    Err(err) => {
                        return ReconcileOutcome::RequiresOperatorResolution {
                            operation_id: op_hex,
                            reason: format!("serialization error: {err}"),
                        };
                    }
                };

                let is_auto_accept = review_decision == ReviewDecision::AutoAccept;
                let result = RunSessionResult {
                    operation_id: Some(op_id),
                    policy_digest: Some(stored_req.policy_digest),
                    lifecycle_status: Some(if is_auto_accept {
                        "completed".into()
                    } else {
                        "awaiting_review".into()
                    }),
                    review_decision: format!("{review_decision:?}"),
                    record: record_value,
                    wer: signed_wer.record,
                    mmr_root: mmr.root(),
                    kms_key_version: signed_wer.kms_key_version,
                    trust_root_digest: self.trust_root_digest,
                    promoted: is_auto_accept,
                    approved_by: None,
                    promotion_approval_hash: None,
                };

                let serialized = match serde_json::to_vec(&result) {
                    Ok(b) => b,
                    Err(err) => {
                        return ReconcileOutcome::RequiresOperatorResolution {
                            operation_id: op_hex,
                            reason: format!("serialization error: {err}"),
                        };
                    }
                };

                match review_decision {
                    ReviewDecision::ReviewRequired => {
                        if let Err(err) = self
                            .run_journal_blocking(move |journal| {
                                journal.reconcile_to_awaiting_review(op_id, &lease, serialized)
                            })
                            .await
                        {
                            ReconcileOutcome::RequiresOperatorResolution {
                                operation_id: op_hex,
                                reason: format!(
                                    "journal reconcile_to_awaiting_review error: {err}"
                                ),
                            }
                        } else {
                            ReconcileOutcome::AwaitingReview {
                                operation_id: op_hex,
                                session_name,
                            }
                        }
                    }
                    ReviewDecision::AutoAccept => {
                        if let Err(err) = self
                            .run_journal_blocking(move |journal| {
                                journal.reconcile_to_completed(op_id, &lease, serialized)
                            })
                            .await
                        {
                            ReconcileOutcome::RequiresOperatorResolution {
                                operation_id: op_hex,
                                reason: format!("journal reconcile_to_completed error: {err}"),
                            }
                        } else {
                            ReconcileOutcome::Completed {
                                operation_id: op_hex,
                                session_name,
                            }
                        }
                    }
                    ReviewDecision::AutoReject => unreachable!("handled above"),
                }
            }
        }
    }
}
