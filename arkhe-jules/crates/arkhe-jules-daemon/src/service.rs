use crate::journal::DaemonJournal;
use crate::policy::{approval_evidence_hash, JulesPolicy};
use arkhe_jules_client::{session::Session, JulesClient};
use arkhe_jules_core::{
    canonical_framed_session_parameters, wrap_untrusted_prompt, ContentHash, DaemonResponse, Did,
    HealthStatus, RequestIdentity, RunSessionRequest, RunSessionResult, Timestamp, WorkIntent,
    WorkIntentType,
};
use arkhe_jules_journal::{AdmissionResult, JournalError, Status};
use arkhe_jules_kernel::{
    ContainmentGate, DispatchPermit, Evidence, GateDecision, InMemoryEvidenceStore,
    IndependentSafetyPlane, SignerAttestation, SignerRole, TrustRootError, TrustRootManifest,
    TrustedKeyRegistry,
};
use arkhe_jules_router::{ReviewDecision, ReviewPolicy, ReviewRouter};
use arkhe_jules_safety_sidecar::AsyncSafetyPlane;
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

        let plan = JulesClient::extract_plan(&activities)
            .map_err(|e| SessionExecutionError::PostDispatchFailed(e.to_string()))?;
        let attestation = JulesClient::extract_session_attestation(&completed, &activities)
            .map_err(|e| SessionExecutionError::PostDispatchFailed(e.to_string()))?;
        let vm_attestation = attestation
            .canonical_json()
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

        let plan = JulesClient::extract_plan(&activities).unwrap_or_else(|| {
            serde_json::json!({
                "status": "unavailable",
                "source": "activities",
            })
        });
        let vm_attestation = JulesClient::extract_vm_attestation(&completed);

        Ok(ExecutedSession {
            session_name: session_name.to_string(),
            plan: serde_json::json!({"plan": "from-activity"}),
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
    #[error("independent safety plane is required for fail-closed daemon startup")]
    MissingSafetyPlane,
}

/// Verifies extracted plan artifacts and the cryptographic `SessionAttestationQuote`
/// during Phase 2 post-execution verification (rejecting hardcoded placeholder strings).
fn verify_plan_and_session_attestation(
    executed: &ExecutedSession,
    keys: &TrustedKeyRegistry,
) -> Result<(), String> {
    if executed.plan.is_null() {
        return Err("extracted plan artifact is null".into());
    }
    if let Some(obj) = executed.plan.as_object() {
        if obj.is_empty() {
            return Err("extracted plan artifact is empty".into());
        }
        if obj.get("plan").and_then(|v| v.as_str()) == Some("from-activity") {
            return Err("hardcoded placeholder plan artifact rejected".into());
        }
    }

    if executed.vm_attestation.trim().is_empty()
        || executed.vm_attestation == "google-cloud-soc2-iso27001"
    {
        return Err("hardcoded or empty vm_attestation rejected".into());
    }

    let quote: SessionAttestationQuote = serde_json::from_str(&executed.vm_attestation)
        .map_err(|e| format!("invalid SessionAttestationQuote JSON: {e}"))?;

    if quote.session_name != executed.session_name {
        return Err(format!(
            "attestation session_name '{}' does not match executed session '{}'",
            quote.session_name, executed.session_name
        ));
    }
    if quote.quote_digest == ContentHash::ZERO {
        return Err("attestation quote_digest must be non-zero".into());
    }
    let expected_diff_digest = ContentHash::hash(executed.diff.as_bytes());
    if quote.diff_digest != expected_diff_digest {
        return Err("attestation diff_digest does not match extracted diff".into());
    }

    let sig_bytes = hex::decode(&quote.signature_hex)
        .map_err(|e| format!("invalid attestation signature_hex: {e}"))?;
    let payload = quote
        .signing_payload()
        .map_err(|e| format!("failed to compute attestation signing payload: {e}"))?;

    keys.verify_strict(
        &quote.signer_key_id,
        SignerRole::Verifier,
        payload.as_bytes(),
        &sig_bytes,
    )
    .map_err(|e| format!("attestation signature verification failed: {e:?}"))?;

    Ok(())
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
/// out-of-process `IndependentSafetyPlane`, and `SessionExecutor`.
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
    safety_plane: Arc<dyn AsyncSafetyPlane>,
    diff_verifier: Arc<dyn DiffVerifier>,
    executor: Arc<dyn SessionExecutor>,
    safety_plane: Arc<dyn IndependentSafetyPlane>,
    review_policy: ReviewPolicy,
    reconcile_poll_timeout: Duration,
    active_operations: Arc<Mutex<HashSet<ContentHash>>>,
    reconcile_lock: AsyncMutex<()>,
}

impl DaemonService {
    /// Initializes `DaemonService` with fail-closed safety-plane, trust-root, KMS key, and journal startup quarantine checks:
    /// 1. Requires a configured `IndependentSafetyPlane` (failing closed if absent).
    /// 2. Verifies `manifest` against `pinned_root_key`.
    /// 3. Queries `worker_signer.verifying_key()`.
    /// 4. Confirms `JULES_MODULE_ID` is registered with `SignerRole::Worker` and matches
    ///    the KMS-published public key (and `kms_key_version`, if pinned in the manifest).
    /// 5. Queries journal mode and quarantines any stranded `InFlight` journal entries into
    ///    `ManualReconciliationRequired` with a crash-recovery reason (without contacting remote APIs).
    #[allow(clippy::too_many_arguments)]
    pub async fn try_new(
        manifest: &TrustRootManifest,
        pinned_root_key: &VerifyingKey,
        policy_digest: ContentHash,
        journal: Arc<DaemonJournal>,
        worker_signer: Arc<dyn WorkerSigner>,
        safety_plane: Arc<dyn AsyncSafetyPlane>,
        diff_verifier: Arc<dyn DiffVerifier>,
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

        let journal_mode = journal.journal_mode()?;
        let reconcilable = journal.list_reconcilable()?;
        let mut startup_quarantined_count = 0usize;
        let mut pending_reconciliation_count = 0usize;

        for entry in reconcilable {
            match entry.status {
                Status::InFlight => {
                    journal.mark_manual_reconciliation_with_reason(
                        entry.operation_id,
                        CRASH_RECOVERY_QUARANTINE_REASON,
                    )?;
                    startup_quarantined_count += 1;
                    pending_reconciliation_count += 1;
                }
                Status::ManualReconciliationRequired => {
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
            safety_plane,
            diff_verifier,
            executor,
            safety_plane,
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

    /// Returns daemon readiness, journal mode, verified trust root digest, active request count,
    /// pending manual reconciliation count, and the canonical `arkhe-health` IPC probe report.
    pub async fn handle_health(&self) -> DaemonResponse {
        match self.pending_reconciliation_count() {
            Ok(pending_reconciliation_count) => {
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
            Err(err) => DaemonResponse::Error {
                code: "journal_error".into(),
                message: err.to_string(),
            },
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

        let envelope = wrap_untrusted_prompt(&req.prompt);
        let parameters_bytes = canonical_framed_session_parameters(
            &req.repo,
            &req.branch,
            &envelope.framed_prompt,
            &envelope.envelope_hash,
        );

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

        // Phase 0: Query isolated out-of-process semantic safety-plane sidecar (fail closed).
        let clearance = match self
            .safety_plane
            .evaluate_intent(&intent, &self.policy_digest)
            .await
        {
            Ok(clearance) => clearance,
            Err(rejection) => {
                let _ = self.journal.mark_failed(op_id);
                return DaemonResponse::Error {
                    code: "pre_dispatch_rejected".into(),
                    message: format!("safety plane rejected intent: {rejection}"),
                };
            }
        };

        let gate = ContainmentGate {
            policy_digest: self.policy_digest,
            policy: Box::new(JulesPolicy::new(self.policy_digest)),
            evidence: store.clone(),
            journal: self.journal.clone(),
            keys: self.keys.clone(),
        };

        // Phase 1: Pre-dispatch authorization MUST pass both the out-of-process
        // IndependentSafetyPlane and ContainmentGate before any remote API call.
        let permit =
            match gate.authorize_dispatch_with_safety_plane(&intent, self.safety_plane.as_ref()) {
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

        // Phase 2b: Post-execution verification against the sealed DispatchPermit.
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

        // Phase 2c: Independently re-execute allowlisted tests in an isolated sandbox and obtain
        // a signed VerificationBundle (fail closed if verifier is unavailable or times out).
        let verification_bundle = match self
            .diff_verifier
            .verify_diff(&VerificationRequest {
                operation_id: op_id,
                session_id: executed.session_name.clone(),
                repo: req.repo.clone(),
                branch: req.branch.clone(),
                diff: executed.diff.clone(),
            })
            .await
        {
            Ok(bundle) => bundle,
            Err(err) => {
                let _ = self.journal.mark_failed(op_id);
                return DaemonResponse::Error {
                    code: "verification_failed".into(),
                    message: format!("independent sandbox verifier failed: {err}"),
                };
            }
        };

        let router = ReviewRouter::new(self.review_policy.clone());
        let mut review_decision = router.decide(&record, &executed.tests, &executed.diff);
        if verified_attestation.is_none() && review_decision == ReviewDecision::AutoAccept {
            tracing::warn!(
                operation_id = %op_id,
                "remote VM attestation absent; downgrading AutoAccept to ReviewRequired"
            );
            review_decision = ReviewDecision::ReviewRequired;
        }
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
