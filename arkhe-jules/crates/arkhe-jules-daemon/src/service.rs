use crate::journal::DaemonJournal;
use crate::policy::{approval_evidence_hash, JulesPolicy};
use arkhe_jules_client::JulesClient;
use arkhe_jules_core::{
    canonical_session_parameters, frame_user_prompt, ContentHash, DaemonResponse, Did,
    HealthStatus, RequestIdentity, RunSessionRequest, RunSessionResult, SessionAttestationQuote,
    Timestamp, WorkIntent, WorkIntentType,
};
use arkhe_jules_journal::{AdmissionResult, JournalError, Status};
use arkhe_jules_kernel::{
    ContainmentGate, DispatchPermit, Evidence, GateDecision, InMemoryEvidenceStore,
    SignerAttestation, SignerRole, TrustRootError, TrustRootManifest, TrustedKeyRegistry,
};
use arkhe_jules_router::{ReviewDecision, ReviewPolicy, ReviewRouter};
use arkhe_jules_safety_sidecar::AsyncSafetyPlane;
use arkhe_jules_verifier::{DiffVerifier, VerificationRequest};
use arkhe_jules_worker::{
    JulesTestResult, JulesWorkerRecord, WorkerSigner, WorkerSignerError, JULES_MODULE_ID,
};
use async_trait::async_trait;
use ed25519_dalek::VerifyingKey;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use thiserror::Error;

pub const CRASH_RECOVERY_QUARANTINE_REASON: &str =
    "daemon crash recovery: operation was InFlight on startup and quarantined for manual reconciliation";

#[derive(Debug, Error)]
pub enum SessionExecutionError {
    #[error("remote session dispatch failed: {0}")]
    DispatchFailed(String),
    #[error("post-dispatch remote session monitoring failed: {0}")]
    PostDispatchFailed(String),
}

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

/// Privileged remote session execution boundary requiring a sealed `DispatchPermit`.
#[async_trait]
pub trait SessionExecutor: Send + Sync {
    async fn execute_permitted_session(
        &self,
        permit: &DispatchPermit,
        prompt: &str,
        repo: &str,
        branch: &str,
    ) -> Result<ExecutedSession, SessionExecutionError>;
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
}

#[async_trait]
impl SessionExecutor for JulesSessionExecutor {
    async fn execute_permitted_session(
        &self,
        permit: &DispatchPermit,
        prompt: &str,
        repo: &str,
        branch: &str,
    ) -> Result<ExecutedSession, SessionExecutionError> {
        tracing::info!(
            operation_id = %permit.operation_id(),
            policy_digest = %permit.policy_digest(),
            "dispatching permitted Jules session"
        );
        let session = self
            .client
            .create_session(permit, prompt, repo, branch)
            .await
            .map_err(|e| SessionExecutionError::DispatchFailed(e.to_string()))?;

        tracing::info!(session = %session.name, "sessão criada");
        let completed = self
            .client
            .wait_for_completion(&session.name, 120)
            .await
            .map_err(|e| SessionExecutionError::PostDispatchFailed(e.to_string()))?;
        let (diff, diff_source) = self
            .client
            .extract_diff(&completed, &session.name)
            .await
            .map_err(|e| SessionExecutionError::PostDispatchFailed(e.to_string()))?;
        let activities = self
            .client
            .get_activities(&session.name)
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

        Ok(ExecutedSession {
            session_name: session.name,
            plan,
            diff,
            diff_source: diff_source.to_string(),
            tests,
            vm_attestation,
            completed_at,
        })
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
/// isolated `AsyncSafetyPlane`, independent `DiffVerifier`, and `SessionExecutor`.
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
    review_policy: ReviewPolicy,
}

impl DaemonService {
    /// Initializes `DaemonService` with fail-closed trust-root, KMS key, and journal startup quarantine checks:
    /// 1. Verifies `manifest` against `pinned_root_key`.
    /// 2. Queries `worker_signer.verifying_key()`.
    /// 3. Confirms `JULES_MODULE_ID` is registered with `SignerRole::Worker` and matches
    ///    the KMS-published public key (and `kms_key_version`, if pinned in the manifest).
    /// 4. Queries journal mode and quarantines any stranded `InFlight` journal entries into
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
            review_policy: ReviewPolicy::default(),
        })
    }

    pub fn with_review_policy(mut self, review_policy: ReviewPolicy) -> Self {
        self.review_policy = review_policy;
        self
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
            .filter(|entry| entry.status == Status::ManualReconciliationRequired)
            .count())
    }

    /// Returns daemon readiness, journal mode, verified trust root digest, active request count,
    /// and pending manual reconciliation count.
    pub fn handle_health(&self) -> DaemonResponse {
        match self.pending_reconciliation_count() {
            Ok(pending_reconciliation_count) => {
                let shutting_down = self.is_shutting_down();
                DaemonResponse::Health(HealthStatus {
                    ready: !shutting_down,
                    shutting_down,
                    journal_mode: self.journal_mode.clone(),
                    trust_root_digest: self.trust_root_digest,
                    active_requests: self.active_requests(),
                    pending_reconciliation_count,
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

        // Wrap untrusted user prompt in a structured envelope before hashing and dispatching.
        let framed_prompt = frame_user_prompt(&req.repo, &req.branch, &req.prompt);
        let parameters_bytes = canonical_session_parameters(&req.repo, &req.branch, &framed_prompt);

        let intent = WorkIntent {
            requested_by: Did("did:arkhe:user".into()),
            intent_type: WorkIntentType::RunJulesSession,
            target: ContentHash::hash(req.repo.as_bytes()),
            parameters: parameters_bytes,
            context: vec![],
            request_identity: RequestIdentity(ContentHash::hash(
                format!("{}:{}", req.repo, req.branch).as_bytes(),
            )),
            created_at: Timestamp::now(),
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

        // Phase 1: Pre-dispatch authorization MUST cryptographically verify SafetyClearance
        // and approvals before issuing a sealed DispatchPermit.
        let permit = match gate.authorize_dispatch_with_clearance(&intent, Some(&clearance)) {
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

        // Dispatch permitted session with the framed prompt envelope.
        let executed = match self
            .executor
            .execute_permitted_session(&permit, &framed_prompt, &req.repo, &req.branch)
            .await
        {
            Ok(executed) => executed,
            Err(SessionExecutionError::DispatchFailed(msg)) => {
                let _ = self.journal.mark_failed(op_id);
                return DaemonResponse::Error {
                    code: "dispatch_failed".into(),
                    message: msg,
                };
            }
            Err(SessionExecutionError::PostDispatchFailed(msg)) => {
                let _ = self.journal.mark_manual_reconciliation(op_id);
                return DaemonResponse::Error {
                    code: "post_dispatch_failed".into(),
                    message: msg,
                };
            }
        };

        tracing::info!(diff_source = %executed.diff_source, "diff extracted");

        // Phase 2a: Verify extracted plan artifact and cryptographic session attestation quote.
        if let Err(reason) = verify_plan_and_session_attestation(&executed, &self.keys) {
            let _ = self.journal.mark_failed(op_id);
            return DaemonResponse::Error {
                code: "post_execution_rejected".into(),
                message: format!("session plan/attestation verification failed: {reason}"),
            };
        }

        let record = match JulesWorkerRecord::from_session(
            executed.session_name.clone(),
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
                let _ = self.journal.mark_manual_reconciliation(op_id);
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
        let review_decision = router.decide(&record, Some(&verification_bundle), &self.keys);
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
