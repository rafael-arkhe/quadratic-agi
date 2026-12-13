use arkhe_jules_core::{
    canonical_framed_session_parameters, wrap_untrusted_prompt, ApprovalSubmission, ContentHash,
    DaemonRequest, DaemonResponse, Did, ExecutedTestSummary, PromoteRequest, ReconcileOutcome,
    RequestIdentity, RunSessionRequest, SessionAttestationQuote, Timestamp, VerificationBundle,
    WorkIntent, WorkIntentType, MAX_IPC_FRAME_BYTES,
};
use arkhe_jules_daemon::{
    approval_evidence_hash, bind_restricted_unix_listener, derive_request_identity,
    promotion_approval_hash, read_frame, run_unix_server, run_unix_server_with_shutdown,
    write_frame, CreatedSession, DaemonInitError, DaemonJournal, DaemonService, ExecutedSession,
    JournalBackend, PeerAuthPolicy, RemoteSessionStatus, SessionExecutionError, SessionExecutor,
    SocketCleanupGuard, CRASH_RECOVERY_QUARANTINE_REASON,
};
use arkhe_jules_journal::{FileJournal, SqliteJournal, Status};
use arkhe_jules_kernel::{
    approval_signing_payload, verify_worker_record_offline, DispatchPermit, SignerRole,
    TrustRootError, TrustRootKeyEntry, TrustRootManifest,
};
use arkhe_jules_router::ReviewPolicy;
use arkhe_jules_safety_sidecar::classifier::PinnedSemanticClassifier;
use arkhe_jules_safety_sidecar::{
    default_model_weights_hash, AsyncSafetyPlane, SafetyPlaneSidecar,
};
use arkhe_jules_verifier::{DiffVerifier, VerificationRequest, VerifierError};
use arkhe_jules_worker::{
    JulesTestResult, SignedDigest, WorkerSigner, WorkerSignerError, JULES_MODULE_ID,
};
use async_trait::async_trait;
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::UnixStream;
use tokio::sync::{oneshot, Notify};

const APPROVER_ID: &str = "approver-prod-1";
const VERIFIER_ID: &str = "verifier-prod-1";
const SAFETY_PLANE_ID: &str = "safety-plane-prod-1";
const KMS_KEY_VERSION: &str =
    "projects/arkhe/locations/global/keyRings/jules/cryptoKeys/worker/cryptoKeyVersions/1";

struct MockKmsSigner {
    key: SigningKey,
    version: String,
    unreachable: AtomicBool,
}

impl MockKmsSigner {
    fn new(seed: [u8; 32], version: &str) -> Self {
        Self {
            key: SigningKey::from_bytes(&seed),
            version: version.to_string(),
            unreachable: AtomicBool::new(false),
        }
    }

    fn set_unreachable(&self, value: bool) {
        self.unreachable.store(value, Ordering::SeqCst);
    }
}

#[async_trait]
impl WorkerSigner for MockKmsSigner {
    fn key_version(&self) -> &str {
        &self.version
    }

    async fn verifying_key(&self) -> Result<VerifyingKey, WorkerSignerError> {
        if self.unreachable.load(Ordering::SeqCst) {
            return Err(WorkerSignerError::BackendUnreachable(
                "mock KMS unreachable".into(),
            ));
        }
        Ok(self.key.verifying_key())
    }

    async fn sign_digest(&self, digest: &[u8]) -> Result<SignedDigest, WorkerSignerError> {
        if self.unreachable.load(Ordering::SeqCst) {
            return Err(WorkerSignerError::BackendUnreachable(
                "mock KMS unreachable".into(),
            ));
        }
        let sig = self.key.sign(digest);
        Ok(SignedDigest {
            signature: sig.to_bytes().to_vec(),
            key_version: self.version.clone(),
        })
    }
}

fn mock_executed_session(session_name: &str, verifier_key: &SigningKey) -> ExecutedSession {
    let diff = "diff --git a/src/lib.rs b/src/lib.rs\n+fn fixed() {}\n".to_string();
    let mut quote = SessionAttestationQuote {
        session_name: session_name.to_string(),
        provider: "tee-confidential-vm".into(),
        quote_digest: ContentHash::hash(b"tee-quote-mock"),
        diff_digest: ContentHash::hash(diff.as_bytes()),
        issued_at: Timestamp::from_secs(1_700_000_050),
        signer_key_id: VERIFIER_ID.into(),
        signature_hex: String::new(),
    };
    let payload = quote.signing_payload().unwrap();
    quote.signature_hex = hex::encode(verifier_key.sign(payload.as_bytes()).to_bytes());
    let vm_attestation = quote.canonical_json().unwrap();
    ExecutedSession {
        session_name: session_name.to_string(),
        plan: serde_json::json!({"plan": "apply fix"}),
        diff,
        diff_source: "mock".into(),
        tests: vec![JulesTestResult {
            command: "cargo test".into(),
            stdout: "test result: ok".into(),
            stderr: String::new(),
            exit_code: 0,
        }],
        vm_attestation: Some(vm_attestation),
        completed_at: Timestamp::from_secs(1_700_000_050),
    }
}

struct MockSessionExecutor {
    dispatch_count: AtomicUsize,
    poll_count: AtomicUsize,
    session_name: String,
    verifier_key: SigningKey,
    wait_started: Option<Arc<Notify>>,
    wait_release: Option<Arc<Notify>>,
    poll_delay: Mutex<Duration>,
    poll_statuses: Mutex<HashMap<String, RemoteSessionStatus>>,
    create_error: Mutex<Option<SessionExecutionError>>,
    wait_error: Mutex<Option<SessionExecutionError>>,
}

impl MockSessionExecutor {
    fn new(verifier_key: SigningKey) -> Self {
        Self {
            dispatch_count: AtomicUsize::new(0),
            poll_count: AtomicUsize::new(0),
            session_name: "sessions/mock-42".into(),
            verifier_key,
            wait_started: None,
            wait_release: None,
            poll_delay: Mutex::new(Duration::ZERO),
            poll_statuses: Mutex::new(HashMap::new()),
            create_error: Mutex::new(None),
            wait_error: Mutex::new(None),
        }
    }

    #[allow(dead_code)]
    fn with_wait_barrier(mut self, started: Arc<Notify>, release: Arc<Notify>) -> Self {
        self.wait_started = Some(started);
        self.wait_release = Some(release);
        self
    }

    fn set_create_error(&self, err: Option<SessionExecutionError>) {
        *self.create_error.lock().unwrap() = err;
    }

    fn set_wait_error(&self, err: Option<SessionExecutionError>) {
        *self.wait_error.lock().unwrap() = err;
    }

    #[allow(dead_code)]
    fn set_poll_status(&self, session_name: &str, status: RemoteSessionStatus) {
        self.poll_statuses
            .lock()
            .unwrap()
            .insert(session_name.to_string(), status);
    }

    #[allow(dead_code)]
    fn set_poll_delay(&self, delay: Duration) {
        *self.poll_delay.lock().unwrap() = delay;
    }

    fn dispatches(&self) -> usize {
        self.dispatch_count.load(Ordering::SeqCst)
    }

    #[allow(dead_code)]
    fn polls(&self) -> usize {
        self.poll_count.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl SessionExecutor for MockSessionExecutor {
    async fn create_session(
        &self,
        _permit: &DispatchPermit,
        _prompt: &str,
        _repo: &str,
        _branch: &str,
    ) -> Result<CreatedSession, SessionExecutionError> {
        let seq = self.dispatch_count.fetch_add(1, Ordering::SeqCst) + 1;
        if let Some(err) = self.create_error.lock().unwrap().take() {
            return Err(err);
        }
        let session_name = if seq == 1 {
            self.session_name.clone()
        } else {
            format!("{}-{seq}", self.session_name)
        };
        Ok(CreatedSession {
            session_url: Some(format!("https://jules.example/{session_name}")),
            session_name,
        })
    }

    async fn wait_for_completion(
        &self,
        session_name: &str,
    ) -> Result<ExecutedSession, SessionExecutionError> {
        if let Some(ref started) = self.wait_started {
            started.notify_waiters();
        }
        if let Some(ref release) = self.wait_release {
            release.notified().await;
        }
        if let Some(err) = self.wait_error.lock().unwrap().take() {
            return Err(err);
        }
        Ok(mock_executed_session(session_name, &self.verifier_key))
    }

    async fn poll_session(
        &self,
        session_name: &str,
    ) -> Result<RemoteSessionStatus, SessionExecutionError> {
        self.poll_count.fetch_add(1, Ordering::SeqCst);
        let delay = *self.poll_delay.lock().unwrap();
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        if let Some(status) = self
            .poll_statuses
            .lock()
            .unwrap()
            .get(session_name)
            .cloned()
        {
            return Ok(status);
        }
        Ok(RemoteSessionStatus::Completed(mock_executed_session(
            session_name,
            &self.verifier_key,
        )))
    }
}

struct MockDiffVerifier {
    verifier_key: SigningKey,
    should_pass: AtomicBool,
    tamper_diff_digest: AtomicBool,
}

impl MockDiffVerifier {
    fn new(verifier_key: SigningKey) -> Self {
        Self {
            verifier_key,
            should_pass: AtomicBool::new(true),
            tamper_diff_digest: AtomicBool::new(false),
        }
    }
}

#[async_trait]
impl DiffVerifier for MockDiffVerifier {
    async fn verify_diff(
        &self,
        req: &VerificationRequest,
    ) -> Result<VerificationBundle, VerifierError> {
        let passed = self.should_pass.load(Ordering::SeqCst);
        let diff_digest = if self.tamper_diff_digest.load(Ordering::SeqCst) {
            ContentHash::hash(b"forged-other-diff")
        } else {
            ContentHash::hash(req.diff.as_bytes())
        };
        let mut bundle = VerificationBundle {
            operation_id: req.operation_id,
            session_id: req.session_id.clone(),
            diff_digest,
            modified_paths: vec!["src/lib.rs".into()],
            disallowed_paths: vec![],
            executed_tests: vec![ExecutedTestSummary {
                command: "cargo test".into(),
                exit_code: if passed { 0 } else { 1 },
                stdout_digest: ContentHash::hash(b"stdout"),
                stderr_digest: ContentHash::hash(b"stderr"),
            }],
            passed,
            verified_at: Timestamp::now(),
            signer_key_id: VERIFIER_ID.into(),
            signature: vec![],
        };
        let payload = bundle.signing_payload().unwrap();
        bundle.signature = self
            .verifier_key
            .sign(payload.as_bytes())
            .to_bytes()
            .to_vec();
        Ok(bundle)
    }
}

struct TestEnv {
    root_signing_key: SigningKey,
    approver_key: SigningKey,
    verifier_key: SigningKey,
    #[allow(dead_code)]
    safety_plane_key: SigningKey,
    worker_kms: Arc<MockKmsSigner>,
    safety_plane: Arc<dyn AsyncSafetyPlane>,
    diff_verifier: Arc<MockDiffVerifier>,
    executor: Arc<MockSessionExecutor>,
    manifest: TrustRootManifest,
    policy_digest: ContentHash,
    journal_path: PathBuf,
    file_journal_path: PathBuf,
    socket_path: PathBuf,
}

impl TestEnv {
    fn new(name: &str) -> Self {
        let unique = format!(
            "arkhe-jules-daemon-test-{}-{}-{}",
            name,
            std::process::id(),
            Timestamp::now().0
        );
        let root_signing_key = SigningKey::from_bytes(&[10u8; 32]);
        let approver_key = SigningKey::from_bytes(&[20u8; 32]);
        let verifier_key = SigningKey::from_bytes(&[30u8; 32]);
        let safety_plane_key = SigningKey::from_bytes(&[50u8; 32]);
        let worker_kms = Arc::new(MockKmsSigner::new([40u8; 32], KMS_KEY_VERSION));
        let executor = Arc::new(MockSessionExecutor::new(verifier_key.clone()));
        let diff_verifier = Arc::new(MockDiffVerifier::new(verifier_key.clone()));

        let classifier = PinnedSemanticClassifier::load_default().unwrap();
        let safety_plane: Arc<dyn AsyncSafetyPlane> = Arc::new(SafetyPlaneSidecar::new(
            SAFETY_PLANE_ID,
            safety_plane_key.clone(),
            classifier,
            60,
        ));

        let manifest = TrustRootManifest::sign_with_model_weights_hash(
            1,
            Timestamp::from_secs(1_700_000_000),
            vec![
                TrustRootKeyEntry {
                    key_id: APPROVER_ID.into(),
                    role: SignerRole::Approver,
                    verifying_key_hex: hex::encode(approver_key.verifying_key().as_bytes()),
                    kms_key_version: None,
                },
                TrustRootKeyEntry {
                    key_id: VERIFIER_ID.into(),
                    role: SignerRole::Verifier,
                    verifying_key_hex: hex::encode(verifier_key.verifying_key().as_bytes()),
                    kms_key_version: None,
                },
                TrustRootKeyEntry {
                    key_id: SAFETY_PLANE_ID.into(),
                    role: SignerRole::SafetyPlane,
                    verifying_key_hex: hex::encode(safety_plane_key.verifying_key().as_bytes()),
                    kms_key_version: None,
                },
                TrustRootKeyEntry {
                    key_id: JULES_MODULE_ID.into(),
                    role: SignerRole::Worker,
                    verifying_key_hex: hex::encode(worker_kms.key.verifying_key().as_bytes()),
                    kms_key_version: Some(KMS_KEY_VERSION.into()),
                },
            ],
            Some(default_model_weights_hash()),
            &root_signing_key,
        )
        .unwrap();

        Self {
            root_signing_key,
            approver_key,
            verifier_key,
            safety_plane_key,
            worker_kms,
            safety_plane,
            diff_verifier,
            executor,
            manifest,
            policy_digest: ContentHash::hash(b"v1"),
            journal_path: std::env::temp_dir().join(format!("{unique}-journal.db")),
            file_journal_path: std::env::temp_dir().join(format!("{unique}-journal.json")),
            socket_path: std::env::temp_dir().join(format!("{unique}.sock")),
        }
    }

    fn sign_approval(
        &self,
        repo: &str,
        branch: &str,
        prompt: &str,
        signer_id: &str,
        signing_key: &SigningKey,
    ) -> ApprovalSubmission {
        self.sign_approval_with_idempotency(repo, branch, prompt, None, signer_id, signing_key)
    }

    fn sign_approval_with_idempotency(
        &self,
        repo: &str,
        branch: &str,
        prompt: &str,
        idempotency_key: Option<&str>,
        signer_id: &str,
        signing_key: &SigningKey,
    ) -> ApprovalSubmission {
        let intent = Self::build_intent_with_idempotency(repo, branch, prompt, idempotency_key);
        let op_id = intent.operation_id();
        let approval_hash =
            approval_evidence_hash(&op_id, &intent.parameters_digest(), &self.policy_digest);
        let payload = approval_signing_payload(&approval_hash, &op_id);
        let sig = signing_key.sign(payload.as_bytes());
        ApprovalSubmission {
            key_id: signer_id.to_string(),
            signature_hex: hex::encode(sig.to_bytes()),
        }
    }

    fn sign_promotion(
        &self,
        op_id: &ContentHash,
        parameters_digest: &ContentHash,
        signer_id: &str,
        signing_key: &SigningKey,
    ) -> ApprovalSubmission {
        let promo_hash = promotion_approval_hash(op_id, parameters_digest, &self.policy_digest);
        let payload = approval_signing_payload(&promo_hash, op_id);
        let sig = signing_key.sign(payload.as_bytes());
        ApprovalSubmission {
            key_id: signer_id.to_string(),
            signature_hex: hex::encode(sig.to_bytes()),
        }
    }

    fn build_intent_with_idempotency(
        repo: &str,
        branch: &str,
        prompt: &str,
        idempotency_key: Option<&str>,
    ) -> WorkIntent {
        let envelope = wrap_untrusted_prompt(prompt);
        let parameters = canonical_framed_session_parameters(
            repo,
            branch,
            &envelope.framed_prompt,
            &envelope.envelope_hash,
        );
        WorkIntent {
            requested_by: Did("did:arkhe:user".into()),
            intent_type: WorkIntentType::RunJulesSession,
            target: ContentHash::hash(repo.as_bytes()),
            parameters,
            context: vec![],
            request_identity: RequestIdentity(derive_request_identity(
                idempotency_key,
                repo,
                branch,
                prompt,
            )),
            created_at: Timestamp::from_secs(1_700_000_000),
        }
    }

    async fn build_service_with_policy_and_backend(
        &self,
        executor: Arc<dyn SessionExecutor>,
        review_policy: ReviewPolicy,
        backend: JournalBackend,
    ) -> Result<Arc<DaemonService>, DaemonInitError> {
        let journal = match backend {
            JournalBackend::Sqlite => {
                Arc::new(DaemonJournal::open_sqlite(&self.journal_path).unwrap())
            }
            JournalBackend::File => {
                Arc::new(DaemonJournal::open_file(&self.file_journal_path).unwrap())
            }
        };
        let service = DaemonService::try_new(
            &self.manifest,
            &self.root_signing_key.verifying_key(),
            self.policy_digest,
            journal,
            self.worker_kms.clone(),
            self.safety_plane.clone(),
            self.diff_verifier.clone(),
            executor,
        )
        .await?
        .with_review_policy(review_policy);
        Ok(Arc::new(service))
    }

    async fn build_service_with_executor(
        &self,
        executor: Arc<dyn SessionExecutor>,
    ) -> Result<Arc<DaemonService>, DaemonInitError> {
        self.build_service_with_policy_and_backend(
            executor,
            ReviewPolicy::default(),
            JournalBackend::Sqlite,
        )
        .await
    }

    async fn build_service(&self) -> Result<Arc<DaemonService>, DaemonInitError> {
        self.build_service_with_executor(self.executor.clone())
            .await
    }
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.journal_path);
        let _ = std::fs::remove_file(format!("{}-wal", self.journal_path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", self.journal_path.display()));
        let _ = std::fs::remove_file(&self.file_journal_path);
        let _ = std::fs::remove_file(format!("{}.lock", self.file_journal_path.display()));
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

async fn send_ipc(socket_path: &std::path::Path, req: &DaemonRequest) -> DaemonResponse {
    let mut stream = UnixStream::connect(socket_path).await.unwrap();
    let bytes = serde_json::to_vec(req).unwrap();
    write_frame(&mut stream, &bytes, MAX_IPC_FRAME_BYTES)
        .await
        .unwrap();
    let resp_bytes = read_frame(&mut stream, MAX_IPC_FRAME_BYTES).await.unwrap();
    serde_json::from_slice(&resp_bytes).unwrap()
}

#[tokio::test]
async fn end_to_end_daemon_ipc_kms_signing_and_offline_audit_verification() {
    let env = TestEnv::new("e2e-ok");
    let service = env.build_service().await.unwrap();
    let listener = bind_restricted_unix_listener(&env.socket_path).unwrap();
    let auth = Arc::new(PeerAuthPolicy::current_process_uid().unwrap());

    let server_handle = tokio::spawn(run_unix_server(listener, service.clone(), auth));

    let approval = env.sign_approval(
        "rafael-arkhe/quadratic-agi",
        "main",
        "harden daemon",
        APPROVER_ID,
        &env.approver_key,
    );
    let resp = send_ipc(
        &env.socket_path,
        &DaemonRequest::RunSession(RunSessionRequest {
            repo: "rafael-arkhe/quadratic-agi".into(),
            branch: "main".into(),
            prompt: "harden daemon".into(),
            idempotency_key: None,
            approvals: vec![approval],
        }),
    )
    .await;

    let result = match resp {
        DaemonResponse::Ok(r) => r,
        DaemonResponse::Health(h) => panic!("expected Ok, got Health({h:?})"),
        DaemonResponse::Reconciled { outcomes } => {
            panic!("expected Ok, got Reconciled({outcomes:?})")
        }
        DaemonResponse::Error { code, message } => panic!("expected Ok, got [{code}] {message}"),
    };

    assert_eq!(env.executor.dispatches(), 1);
    assert_eq!(result.kms_key_version, KMS_KEY_VERSION);
    assert_eq!(result.trust_root_digest, service.trust_root_digest());
    assert_eq!(result.wer.module_id, JULES_MODULE_ID);
    assert!(result.wer.signature.is_some());

    // Independent offline audit verification without contacting the daemon.
    verify_worker_record_offline(
        &result.wer,
        &env.manifest,
        &env.root_signing_key.verifying_key(),
        &result.trust_root_digest,
        Some(&result.kms_key_version),
    )
    .unwrap();

    server_handle.abort();
}

#[tokio::test]
async fn daemon_rejects_unapproved_and_wrong_role_requests_before_dispatch() {
    let env = TestEnv::new("reject-roles");
    let service = env.build_service().await.unwrap();

    // 1. Missing approval -> rejected before dispatch.
    let resp_missing = service
        .handle_run_session(RunSessionRequest {
            repo: "owner/repo-a".into(),
            branch: "main".into(),
            prompt: "no approval".into(),
            idempotency_key: None,
            approvals: vec![],
        })
        .await;
    assert!(matches!(
        resp_missing,
        DaemonResponse::Error { ref code, .. } if code == "pre_dispatch_rejected"
    ));
    assert_eq!(env.executor.dispatches(), 0);

    // 2. Approval signed by Verifier key (wrong role) -> rejected before dispatch.
    let wrong_role_verifier = env.sign_approval(
        "owner/repo-b",
        "main",
        "verifier forging approval",
        VERIFIER_ID,
        &env.verifier_key,
    );
    let resp_verifier = service
        .handle_run_session(RunSessionRequest {
            repo: "owner/repo-b".into(),
            branch: "main".into(),
            prompt: "verifier forging approval".into(),
            idempotency_key: None,
            approvals: vec![wrong_role_verifier],
        })
        .await;
    assert!(matches!(
        resp_verifier,
        DaemonResponse::Error { ref code, ref message }
            if code == "pre_dispatch_rejected" && message.contains("expected Approver")
    ));
    assert_eq!(env.executor.dispatches(), 0);

    // 3. Approval signed by Worker KMS key (wrong role) -> rejected before dispatch.
    let wrong_role_worker = env.sign_approval(
        "owner/repo-c",
        "main",
        "worker forging approval",
        JULES_MODULE_ID,
        &env.worker_kms.key,
    );
    let resp_worker = service
        .handle_run_session(RunSessionRequest {
            repo: "owner/repo-c".into(),
            branch: "main".into(),
            prompt: "worker forging approval".into(),
            idempotency_key: None,
            approvals: vec![wrong_role_worker],
        })
        .await;
    assert!(matches!(
        resp_worker,
        DaemonResponse::Error { ref code, ref message }
            if code == "pre_dispatch_rejected" && message.contains("expected Approver")
    ));
    assert_eq!(env.executor.dispatches(), 0);
}

#[tokio::test]
async fn daemon_fails_closed_on_invalid_trust_root_unreachable_kms_and_worker_key_mismatch() {
    // 1. Invalid trust root signature -> fail closed.
    let mut env_bad_root = TestEnv::new("bad-root");
    env_bad_root.manifest.version = 999; // invalidates signature
    let err = env_bad_root.build_service().await.err().unwrap();
    assert!(matches!(
        err,
        DaemonInitError::TrustRoot(TrustRootError::InvalidManifestSignature)
    ));

    // 2. KMS backend unreachable at startup -> fail closed.
    let env_offline = TestEnv::new("kms-offline");
    env_offline.worker_kms.set_unreachable(true);
    let err = env_offline.build_service().await.err().unwrap();
    assert!(matches!(
        err,
        DaemonInitError::Kms(WorkerSignerError::BackendUnreachable(_))
    ));

    // 3. KMS public key does not match registered Worker key -> fail closed.
    let mut env_mismatch = TestEnv::new("kms-mismatch");
    env_mismatch.worker_kms = Arc::new(MockKmsSigner::new([99u8; 32], KMS_KEY_VERSION));
    let err = env_mismatch.build_service().await.err().unwrap();
    assert!(matches!(err, DaemonInitError::WorkerKeyMismatch { .. }));

    // 4. KMS becomes unreachable during runtime signing -> fail closed.
    let env_runtime_offline = TestEnv::new("kms-runtime-offline");
    let service = env_runtime_offline.build_service().await.unwrap();
    env_runtime_offline.worker_kms.set_unreachable(true);
    let approval = env_runtime_offline.sign_approval(
        "owner/repo-d",
        "main",
        "runtime kms outage",
        APPROVER_ID,
        &env_runtime_offline.approver_key,
    );
    let resp = service
        .handle_run_session(RunSessionRequest {
            repo: "owner/repo-d".into(),
            branch: "main".into(),
            prompt: "runtime kms outage".into(),
            idempotency_key: None,
            approvals: vec![approval],
        })
        .await;
    assert!(matches!(
        resp,
        DaemonResponse::Error { ref code, .. } if code == "kms_signing_failed"
    ));
}

#[tokio::test]
async fn ipc_enforces_peer_uid_authentication_and_frame_size_limits() {
    // 1. Unauthorized peer UID is rejected for RunSession, Health, and Reconcile.
    let env_auth = TestEnv::new("peer-auth");
    let service = env_auth.build_service().await.unwrap();
    let listener = bind_restricted_unix_listener(&env_auth.socket_path).unwrap();
    let deny_all_auth = Arc::new(PeerAuthPolicy::from_uids([u32::MAX - 1]));
    let server_handle = tokio::spawn(run_unix_server(listener, service, deny_all_auth));

    for req in [
        DaemonRequest::RunSession(RunSessionRequest {
            repo: "owner/repo".into(),
            branch: "main".into(),
            prompt: "unauthorized uid".into(),
            idempotency_key: None,
            approvals: vec![],
        }),
        DaemonRequest::Health,
        DaemonRequest::Reconcile,
    ] {
        let resp = send_ipc(&env_auth.socket_path, &req).await;
        assert!(matches!(
            resp,
            DaemonResponse::Error { ref code, .. } if code == "unauthorized_peer"
        ));
    }
    server_handle.abort();

    // 2. Oversized IPC frame header is rejected before allocation.
    let env_size = TestEnv::new("frame-size");
    let service = env_size.build_service().await.unwrap();
    let listener = bind_restricted_unix_listener(&env_size.socket_path).unwrap();
    let allow_auth = Arc::new(PeerAuthPolicy::current_process_uid().unwrap());
    let server_handle = tokio::spawn(run_unix_server(listener, service, allow_auth));

    let mut stream = UnixStream::connect(&env_size.socket_path).await.unwrap();
    let oversized_len = (MAX_IPC_FRAME_BYTES as u32) + 1;
    tokio::io::AsyncWriteExt::write_all(&mut stream, &oversized_len.to_be_bytes())
        .await
        .unwrap();
    let resp_bytes = read_frame(&mut stream, MAX_IPC_FRAME_BYTES).await.unwrap();
    let resp: DaemonResponse = serde_json::from_slice(&resp_bytes).unwrap();
    assert!(matches!(
        resp,
        DaemonResponse::Error { ref code, .. } if code == "ipc_frame_rejected"
    ));
    server_handle.abort();
}

#[tokio::test]
async fn ipc_health_request_and_cli_check_health_probe() {
    let env = TestEnv::new("ipc-health");
    let service = env.build_service().await.unwrap();
    let listener = bind_restricted_unix_listener(&env.socket_path).unwrap();
    let auth = Arc::new(PeerAuthPolicy::current_process_uid().unwrap());
    let server_handle = tokio::spawn(run_unix_server(listener, service.clone(), auth));

    let resp = send_ipc(&env.socket_path, &DaemonRequest::Health).await;
    match resp {
        DaemonResponse::Health(health) => {
            assert!(health.ready);
            assert!(!health.shutting_down);
            assert_eq!(health.journal_mode, "wal");
            assert_eq!(health.trust_root_digest, service.trust_root_digest());
        }
        other => panic!("expected Health response, got {other:?}"),
    }

    let bin = env!("CARGO_BIN_EXE_arkhe-jules-daemon");
    let healthy_out = tokio::process::Command::new(bin)
        .arg("--check-health")
        .arg("--socket")
        .arg(&env.socket_path)
        .output()
        .await
        .unwrap();
    assert!(
        healthy_out.status.success(),
        "expected exit 0 for healthy daemon, stderr={}",
        String::from_utf8_lossy(&healthy_out.stderr)
    );
    let stdout_json: serde_json::Value = serde_json::from_slice(&healthy_out.stdout).unwrap();
    assert_eq!(stdout_json["ready"], true);
    assert_eq!(stdout_json["journal_mode"], "wal");

    server_handle.abort();

    let missing_socket = env.socket_path.with_file_name("missing-health.sock");
    let unhealthy_out = tokio::process::Command::new(bin)
        .arg("--check-health")
        .arg("--socket")
        .arg(&missing_socket)
        .output()
        .await
        .unwrap();
    assert!(
        !unhealthy_out.status.success(),
        "expected non-zero exit for unreachable daemon"
    );
}

struct BlockingSessionExecutor {
    entered: Arc<Notify>,
    release: Arc<Notify>,
    hang_forever: bool,
    verifier_key: SigningKey,
}

#[async_trait]
impl SessionExecutor for BlockingSessionExecutor {
    async fn create_session(
        &self,
        _permit: &DispatchPermit,
        _prompt: &str,
        _repo: &str,
        _branch: &str,
    ) -> Result<CreatedSession, SessionExecutionError> {
        Ok(CreatedSession {
            session_name: "sessions/mock-blocking-1".into(),
            session_url: Some("https://jules.example/sessions/mock-blocking-1".into()),
        })
    }

    async fn wait_for_completion(
        &self,
        session_name: &str,
    ) -> Result<ExecutedSession, SessionExecutionError> {
        self.entered.notify_waiters();
        if self.hang_forever {
            std::future::pending::<()>().await;
        } else {
            self.release.notified().await;
        }
        let diff = "diff --git a/src/lib.rs b/src/lib.rs\n+fn drained() {}\n".to_string();
        let mut quote = SessionAttestationQuote {
            session_name: session_name.into(),
            provider: "tee-confidential-vm".into(),
            quote_digest: ContentHash::hash(b"tee-quote-blocking"),
            diff_digest: ContentHash::hash(diff.as_bytes()),
            issued_at: Timestamp::from_secs(1_700_000_050),
            signer_key_id: VERIFIER_ID.into(),
            signature_hex: String::new(),
        };
        let payload = quote.signing_payload().unwrap();
        quote.signature_hex = hex::encode(self.verifier_key.sign(payload.as_bytes()).to_bytes());
        let vm_attestation = quote.canonical_json().unwrap();
        Ok(ExecutedSession {
            session_name: session_name.into(),
            plan: serde_json::json!({"plan": "apply fix"}),
            diff,
            diff_source: "mock".into(),
            tests: vec![JulesTestResult {
                command: "cargo test".into(),
                stdout: "test result: ok".into(),
                stderr: String::new(),
                exit_code: 0,
            }],
            vm_attestation: Some(vm_attestation),
            completed_at: Timestamp::from_secs(1_700_000_050),
        })
    }

    async fn poll_session(
        &self,
        session_name: &str,
    ) -> Result<RemoteSessionStatus, SessionExecutionError> {
        Ok(RemoteSessionStatus::Completed(
            self.wait_for_completion(session_name).await?,
        ))
    }
}

#[tokio::test]
async fn sqlite_journal_defaults_to_wal_full_sync_and_protects_legacy_json() {
    let env = TestEnv::new("sqlite-wal-and-legacy");
    let journal = DaemonJournal::open_sqlite(&env.journal_path).unwrap();
    assert_eq!(journal.journal_mode().unwrap(), "wal");
    // SQLite PRAGMA synchronous = FULL corresponds to numeric value 2.
    assert_eq!(journal.synchronous_mode().unwrap(), Some(2));

    // Legacy JSON file must not be overwritten when SQLite backend is selected.
    let legacy_path = std::env::temp_dir().join(format!(
        "arkhe-jules-legacy-json-{}-{}.json",
        std::process::id(),
        Timestamp::now().0
    ));
    {
        let legacy = FileJournal::open(&legacy_path).unwrap();
        let op = ContentHash::hash(b"legacy-op");
        let params = ContentHash::hash(b"legacy-params");
        legacy.admit_operation(op, params).unwrap();
    }
    let original_bytes = std::fs::read(&legacy_path).unwrap();

    let sqlite_err = DaemonJournal::open_with_backend(&legacy_path, JournalBackend::Sqlite);
    assert!(
        sqlite_err.is_err(),
        "opening a legacy JSON file with SQLite backend must fail closed"
    );
    assert_eq!(
        std::fs::read(&legacy_path).unwrap(),
        original_bytes,
        "legacy JSON file bytes must remain untouched"
    );

    let file_journal = DaemonJournal::open_with_backend(&legacy_path, JournalBackend::File)
        .expect("explicit --journal-backend=file must open legacy JSON");
    assert_eq!(file_journal.journal_mode().unwrap(), "file");

    let _ = std::fs::remove_file(&legacy_path);
    let _ = std::fs::remove_file(format!("{}.lock", legacy_path.display()));
}

#[tokio::test]
async fn startup_quarantine_moves_stranded_inflight_entries_to_manual_reconciliation() {
    let env = TestEnv::new("startup-quarantine");
    let op_inflight_1 = ContentHash::hash(b"op-inflight-1");
    let op_inflight_2 = ContentHash::hash(b"op-inflight-2");
    let op_existing_manual = ContentHash::hash(b"op-existing-manual");
    let op_completed = ContentHash::hash(b"op-completed");
    let params = ContentHash::hash(b"params");

    // Seed SQLite journal simulating a crash with 2 InFlight entries, 1 existing manual entry, and 1 Completed entry.
    {
        let sqlite = SqliteJournal::open(&env.journal_path).unwrap();
        sqlite.admit_operation(op_inflight_1, params).unwrap();
        sqlite
            .acquire_lease(op_inflight_1, params, "lease-crash-1")
            .unwrap();

        sqlite.admit_operation(op_inflight_2, params).unwrap();
        sqlite
            .acquire_lease(op_inflight_2, params, "lease-crash-2")
            .unwrap();

        sqlite.admit_operation(op_existing_manual, params).unwrap();
        sqlite
            .mark_manual_reconciliation_with_reason(op_existing_manual, "prior operator hold")
            .unwrap();

        sqlite.admit_operation(op_completed, params).unwrap();
        sqlite
            .mark_completed(op_completed, b"{\"ok\":true}".to_vec())
            .unwrap();
    }

    // Starting DaemonService must quarantine InFlight entries deterministically with zero remote dispatches.
    let service = env.build_service().await.unwrap();
    assert_eq!(env.executor.dispatches(), 0);
    assert_eq!(service.journal_mode(), "wal");
    assert_eq!(service.startup_quarantined_count(), 2);
    assert_eq!(service.pending_reconciliation_count().unwrap(), 3);

    // Inspect SQLite directly to verify states and crash-recovery reasons.
    let sqlite = SqliteJournal::open(&env.journal_path).unwrap();
    for op in [op_inflight_1, op_inflight_2] {
        let entry = sqlite.get_entry(&op).unwrap().unwrap();
        assert_eq!(entry.status, Status::ManualReconciliationRequired);
        assert_eq!(
            entry.failure_reason.as_deref(),
            Some(CRASH_RECOVERY_QUARANTINE_REASON)
        );
    }
    let existing = sqlite.get_entry(&op_existing_manual).unwrap().unwrap();
    assert_eq!(existing.status, Status::ManualReconciliationRequired);
    assert_eq!(
        existing.failure_reason.as_deref(),
        Some("prior operator hold")
    );
    assert_eq!(
        sqlite.get_status(&op_completed).unwrap(),
        Some(Status::Completed)
    );

    // Verify Health IPC reports wal mode, trust_root_digest, and pending_reconciliation_count == 3.
    let listener = bind_restricted_unix_listener(&env.socket_path).unwrap();
    let auth = Arc::new(PeerAuthPolicy::current_process_uid().unwrap());
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let server_handle = tokio::spawn(run_unix_server_with_shutdown(
        listener,
        service.clone(),
        auth,
        async move {
            let _ = shutdown_rx.await;
        },
        Duration::from_secs(5),
    ));

    let resp = send_ipc(&env.socket_path, &DaemonRequest::Health).await;
    match resp {
        DaemonResponse::Health(health) => {
            assert!(health.ready);
            assert!(!health.shutting_down);
            assert_eq!(health.journal_mode, "wal");
            assert_eq!(health.trust_root_digest, service.trust_root_digest());
            assert_eq!(health.active_requests, 0);
            assert_eq!(health.pending_reconciliation_count, 3);
        }
        other => panic!("expected Health response, got {other:?}"),
    }

    let _ = shutdown_tx.send(());
    server_handle.await.unwrap().unwrap();
    assert!(!env.socket_path.exists());
}

#[tokio::test]
async fn health_ipc_reports_active_requests_and_rejects_unauthorized_peer() {
    let env = TestEnv::new("health-active-and-auth");
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let executor = Arc::new(BlockingSessionExecutor {
        entered: entered.clone(),
        release: release.clone(),
        hang_forever: false,
        verifier_key: env.verifier_key.clone(),
    });
    let service = env.build_service_with_executor(executor).await.unwrap();
    let listener = bind_restricted_unix_listener(&env.socket_path).unwrap();
    let auth = Arc::new(PeerAuthPolicy::current_process_uid().unwrap());
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let server_handle = tokio::spawn(run_unix_server_with_shutdown(
        listener,
        service.clone(),
        auth,
        async move {
            let _ = shutdown_rx.await;
        },
        Duration::from_secs(5),
    ));

    let approval = env.sign_approval(
        "rafael-arkhe/quadratic-agi",
        "main",
        "check active health",
        APPROVER_ID,
        &env.approver_key,
    );
    let socket_path = env.socket_path.clone();
    let entered_wait = entered.notified();
    let session_task = tokio::spawn(async move {
        send_ipc(
            &socket_path,
            &DaemonRequest::RunSession(RunSessionRequest {
                repo: "rafael-arkhe/quadratic-agi".into(),
                branch: "main".into(),
                prompt: "check active health".into(),
                idempotency_key: None,
                approvals: vec![approval],
            }),
        )
        .await
    });

    tokio::time::timeout(Duration::from_secs(5), entered_wait)
        .await
        .expect("session should enter executor");

    // While session is in flight, Health must report active_requests == 1.
    let resp = send_ipc(&env.socket_path, &DaemonRequest::Health).await;
    match resp {
        DaemonResponse::Health(health) => {
            assert!(health.ready);
            assert_eq!(health.journal_mode, "wal");
            assert_eq!(health.trust_root_digest, service.trust_root_digest());
            assert_eq!(health.active_requests, 1);
            assert_eq!(health.pending_reconciliation_count, 0);
        }
        other => panic!("expected Health response, got {other:?}"),
    }

    release.notify_waiters();
    let session_resp = session_task.await.unwrap();
    assert!(matches!(session_resp, DaemonResponse::Ok(_)));

    // After completion, active_requests returns to 0.
    let resp_after = send_ipc(&env.socket_path, &DaemonRequest::Health).await;
    match resp_after {
        DaemonResponse::Health(health) => assert_eq!(health.active_requests, 0),
        other => panic!("expected Health response, got {other:?}"),
    }

    let _ = shutdown_tx.send(());
    server_handle.await.unwrap().unwrap();

    // Unauthorized UID sending Health must be rejected with unauthorized_peer.
    let env_unauth = TestEnv::new("health-unauth");
    let service_unauth = env_unauth.build_service().await.unwrap();
    let listener_unauth = bind_restricted_unix_listener(&env_unauth.socket_path).unwrap();
    let deny_all = Arc::new(PeerAuthPolicy::from_uids([u32::MAX - 1]));
    let (tx_u, rx_u) = oneshot::channel();
    let server_unauth = tokio::spawn(run_unix_server_with_shutdown(
        listener_unauth,
        service_unauth,
        deny_all,
        async move {
            let _ = rx_u.await;
        },
        Duration::from_secs(5),
    ));

    let resp_unauth = send_ipc(&env_unauth.socket_path, &DaemonRequest::Health).await;
    assert!(matches!(
        resp_unauth,
        DaemonResponse::Error { ref code, .. } if code == "unauthorized_peer"
    ));

    let _ = tx_u.send(());
    server_unauth.await.unwrap().unwrap();
}

#[tokio::test]
async fn graceful_shutdown_drains_active_session_rejects_new_requests_and_deletes_socket() {
    let env = TestEnv::new("graceful-drain");
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let executor = Arc::new(BlockingSessionExecutor {
        entered: entered.clone(),
        release: release.clone(),
        hang_forever: false,
        verifier_key: env.verifier_key.clone(),
    });
    let service = env.build_service_with_executor(executor).await.unwrap();
    let listener = bind_restricted_unix_listener(&env.socket_path).unwrap();
    let auth = Arc::new(PeerAuthPolicy::current_process_uid().unwrap());
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let server_handle = tokio::spawn(run_unix_server_with_shutdown(
        listener,
        service.clone(),
        auth,
        async move {
            let _ = shutdown_rx.await;
        },
        Duration::from_secs(5),
    ));

    let approval = env.sign_approval(
        "rafael-arkhe/quadratic-agi",
        "main",
        "drain active session",
        APPROVER_ID,
        &env.approver_key,
    );
    let socket_path = env.socket_path.clone();
    let entered_wait = entered.notified();
    let session_task = tokio::spawn(async move {
        send_ipc(
            &socket_path,
            &DaemonRequest::RunSession(RunSessionRequest {
                repo: "rafael-arkhe/quadratic-agi".into(),
                branch: "main".into(),
                prompt: "drain active session".into(),
                idempotency_key: None,
                approvals: vec![approval],
            }),
        )
        .await
    });

    tokio::time::timeout(Duration::from_secs(5), entered_wait)
        .await
        .expect("session should be in flight");

    // Trigger shutdown while session is active.
    let _ = shutdown_tx.send(());
    tokio::time::sleep(Duration::from_millis(50)).await;

    // New RunSession requests must be rejected with shutting_down.
    let rejected = service
        .handle_run_session(RunSessionRequest {
            repo: "rafael-arkhe/quadratic-agi".into(),
            branch: "main".into(),
            prompt: "after shutdown".into(),
            idempotency_key: None,
            approvals: vec![],
        })
        .await;
    assert!(matches!(
        rejected,
        DaemonResponse::Error { ref code, .. } if code == "shutting_down"
    ));

    // New Unix connections must no longer be accepted once shutdown stops the listener.
    assert!(
        UnixStream::connect(&env.socket_path).await.is_err(),
        "listener should stop accepting new connections during shutdown"
    );

    // Release active session so it drains cleanly within the timeout.
    release.notify_waiters();
    let session_resp = tokio::time::timeout(Duration::from_secs(5), session_task)
        .await
        .expect("active session should complete before drain timeout")
        .unwrap();
    assert!(matches!(session_resp, DaemonResponse::Ok(_)));

    // Server must exit cleanly and remove the Unix socket file.
    tokio::time::timeout(Duration::from_secs(5), server_handle)
        .await
        .expect("server should exit cleanly after drain")
        .unwrap()
        .unwrap();
    assert!(
        !env.socket_path.exists(),
        "Unix socket file must be removed on graceful shutdown"
    );
}

#[tokio::test]
async fn forced_shutdown_aborts_hanging_session_after_timeout_and_deletes_socket() {
    let env = TestEnv::new("forced-timeout");
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let executor = Arc::new(BlockingSessionExecutor {
        entered: entered.clone(),
        release,
        hang_forever: true,
        verifier_key: env.verifier_key.clone(),
    });
    let service = env.build_service_with_executor(executor).await.unwrap();
    let listener = bind_restricted_unix_listener(&env.socket_path).unwrap();
    let auth = Arc::new(PeerAuthPolicy::current_process_uid().unwrap());
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let server_handle = tokio::spawn(run_unix_server_with_shutdown(
        listener,
        service.clone(),
        auth,
        async move {
            let _ = shutdown_rx.await;
        },
        Duration::from_millis(150),
    ));

    let approval = env.sign_approval(
        "rafael-arkhe/quadratic-agi",
        "main",
        "hang past timeout",
        APPROVER_ID,
        &env.approver_key,
    );
    let socket_path = env.socket_path.clone();
    let entered_wait = entered.notified();
    let _hanging_client = tokio::spawn(async move {
        let mut stream = UnixStream::connect(&socket_path).await.unwrap();
        let bytes = serde_json::to_vec(&DaemonRequest::RunSession(RunSessionRequest {
            repo: "rafael-arkhe/quadratic-agi".into(),
            branch: "main".into(),
            prompt: "hang past timeout".into(),
            idempotency_key: None,
            approvals: vec![approval],
        }))
        .unwrap();
        let _ = write_frame(&mut stream, &bytes, MAX_IPC_FRAME_BYTES).await;
        let _ = read_frame(&mut stream, MAX_IPC_FRAME_BYTES).await;
    });

    tokio::time::timeout(Duration::from_secs(5), entered_wait)
        .await
        .expect("hanging session should enter executor");
    assert_eq!(service.active_requests(), 1);

    let _ = shutdown_tx.send(());

    // Server must abort the hanging task after 150ms and exit without hanging.
    tokio::time::timeout(Duration::from_secs(3), server_handle)
        .await
        .expect("server must not hang past shutdown timeout")
        .unwrap()
        .unwrap();

    assert_eq!(service.active_requests(), 0);
    assert!(
        !env.socket_path.exists(),
        "Unix socket file must be removed even after forced drain abort"
    );
}

#[test]
fn socket_cleanup_guard_does_not_delete_replaced_inode() {
    let base = format!(
        "arkhe-jules-guard-test-{}-{}",
        std::process::id(),
        Timestamp::now().0
    );
    let path = std::env::temp_dir().join(format!("{base}.sock"));
    let replacement = std::env::temp_dir().join(format!("{base}.replacement"));
    std::fs::write(&path, b"first").unwrap();
    let guard = SocketCleanupGuard::capture(path.clone());

    // Create the replacement file while `path` still exists so it gets a distinct inode,
    // then atomically rename it over `path`.
    std::fs::write(&replacement, b"second").unwrap();
    std::fs::rename(&replacement, &path).unwrap();

    drop(guard);
    assert!(
        path.exists(),
        "SocketCleanupGuard must not remove a path replaced by another inode"
    );
    assert_eq!(std::fs::read(&path).unwrap(), b"second");
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn review_required_routes_to_awaiting_review_and_signed_promote_completes() {
    let env = TestEnv::new("review-required-promote");
    let policy = ReviewPolicy {
        max_auto_accept_diff_lines: 0,
        ..ReviewPolicy::default()
    };
    let service = env
        .build_service_with_policy_and_backend(env.executor.clone(), policy, JournalBackend::File)
        .await
        .unwrap();
    let listener = bind_restricted_unix_listener(&env.socket_path).unwrap();
    let auth = Arc::new(PeerAuthPolicy::current_process_uid().unwrap());
    let server_handle = tokio::spawn(run_unix_server(listener, service.clone(), auth));

    let repo = "rafael-arkhe/quadratic-agi";
    let branch = "main";
    let prompt = "require human review before completion";
    let intent = TestEnv::build_intent_with_idempotency(repo, branch, prompt, None);
    let op_id = intent.operation_id();
    let approval = env.sign_approval(repo, branch, prompt, APPROVER_ID, &env.approver_key);

    // 1. RunSession with ReviewRequired policy persists Status::AwaitingReview (not Completed).
    let resp = send_ipc(
        &env.socket_path,
        &DaemonRequest::RunSession(RunSessionRequest {
            repo: repo.into(),
            branch: branch.into(),
            prompt: prompt.into(),
            idempotency_key: None,
            approvals: vec![approval.clone()],
        }),
    )
    .await;
    let result = match resp {
        DaemonResponse::Ok(r) => r,
        other => panic!("expected Ok, got {other:?}"),
    };

    let file_journal = FileJournal::open(&env.file_journal_path).unwrap();
    assert_eq!(
        file_journal.get_status(&op_id).unwrap(),
        Some(Status::AwaitingReview)
    );

    // 2. Re-submitting the same request returns journal_awaiting_review without re-dispatching.
    let dup_resp = send_ipc(
        &env.socket_path,
        &DaemonRequest::RunSession(RunSessionRequest {
            repo: repo.into(),
            branch: branch.into(),
            prompt: prompt.into(),
            idempotency_key: None,
            approvals: vec![approval],
        }),
    )
    .await;
    assert!(matches!(
        dup_resp,
        DaemonResponse::Error { ref code, .. } if code == "journal_awaiting_review"
    ));
    assert_eq!(env.executor.dispatches(), 1);

    // 3. Promote signed by wrong role (Verifier) is rejected and leaves AwaitingReview.
    let bad_promo = env.sign_promotion(
        &op_id,
        &result.wer.record_hash,
        VERIFIER_ID,
        &env.verifier_key,
    );
    let bad_resp = send_ipc(
        &env.socket_path,
        &DaemonRequest::Promote(PromoteRequest {
            operation_id: op_id,
            approval: bad_promo,
        }),
    )
    .await;
    assert!(matches!(
        bad_resp,
        DaemonResponse::Error { ref code, .. } if code == "approval_rejected"
    ));
    assert_eq!(
        file_journal.get_status(&op_id).unwrap(),
        Some(Status::AwaitingReview)
    );

    // 4. Promote signed by trusted Approver transitions AwaitingReview -> Completed.
    let good_promo = env.sign_promotion(
        &op_id,
        &result.wer.record_hash,
        APPROVER_ID,
        &env.approver_key,
    );
    let promo_resp = send_ipc(
        &env.socket_path,
        &DaemonRequest::Promote(PromoteRequest {
            operation_id: op_id,
            approval: good_promo,
        }),
    )
    .await;
    assert!(matches!(promo_resp, DaemonResponse::Ok(_)));
    assert_eq!(
        file_journal.get_status(&op_id).unwrap(),
        Some(Status::Completed)
    );

    server_handle.abort();
}

#[tokio::test]
async fn distinct_prompts_on_same_branch_succeed_and_explicit_idempotency_key_deduplicates() {
    let env = TestEnv::new("branch-idempotency");
    let auto_accept_policy = ReviewPolicy {
        max_diff_digest_allowed_to_autaccept: true,
        ..ReviewPolicy::default()
    };
    let service = env
        .build_service_with_policy_and_backend(
            env.executor.clone(),
            auto_accept_policy,
            JournalBackend::File,
        )
        .await
        .unwrap();

    let repo = "rafael-arkhe/quadratic-agi";
    let branch = "main";

    // Two distinct prompts on the same (repo, branch) without idempotency_key must NOT collide.
    let a1 = env.sign_approval(
        repo,
        branch,
        "first prompt on main",
        APPROVER_ID,
        &env.approver_key,
    );
    let r1 = service
        .handle_run_session(RunSessionRequest {
            repo: repo.into(),
            branch: branch.into(),
            prompt: "first prompt on main".into(),
            idempotency_key: None,
            approvals: vec![a1],
        })
        .await;
    assert!(matches!(r1, DaemonResponse::Ok(_)));

    let a2 = env.sign_approval(
        repo,
        branch,
        "second prompt on main",
        APPROVER_ID,
        &env.approver_key,
    );
    let r2 = service
        .handle_run_session(RunSessionRequest {
            repo: repo.into(),
            branch: branch.into(),
            prompt: "second prompt on main".into(),
            idempotency_key: None,
            approvals: vec![a2],
        })
        .await;
    assert!(matches!(r2, DaemonResponse::Ok(_)));
    assert_eq!(env.executor.dispatches(), 2);

    // Explicit idempotency_key deduplicates identical re-submission without re-dispatching.
    let a3 = env.sign_approval_with_idempotency(
        repo,
        branch,
        "idempotent prompt",
        Some("idem-key-42"),
        APPROVER_ID,
        &env.approver_key,
    );
    let r3 = service
        .handle_run_session(RunSessionRequest {
            repo: repo.into(),
            branch: branch.into(),
            prompt: "idempotent prompt".into(),
            idempotency_key: Some("idem-key-42".into()),
            approvals: vec![a3.clone()],
        })
        .await;
    assert!(matches!(r3, DaemonResponse::Ok(_)));
    assert_eq!(env.executor.dispatches(), 3);

    let r3_dup = service
        .handle_run_session(RunSessionRequest {
            repo: repo.into(),
            branch: branch.into(),
            prompt: "idempotent prompt".into(),
            idempotency_key: Some("idem-key-42".into()),
            approvals: vec![a3],
        })
        .await;
    assert!(matches!(r3_dup, DaemonResponse::Ok(_)));
    assert_eq!(env.executor.dispatches(), 3);
}

#[tokio::test]
async fn malformed_approval_signature_is_rejected_before_journal_admission() {
    let env = TestEnv::new("malformed-sig-pre-admit");
    let service = env
        .build_service_with_policy_and_backend(
            env.executor.clone(),
            ReviewPolicy::default(),
            JournalBackend::File,
        )
        .await
        .unwrap();

    let repo = "rafael-arkhe/quadratic-agi";
    let branch = "main";

    for (prompt, bad_sig) in [
        ("bad hex prompt", "not-valid-hex!!!"),
        ("wrong length prompt", "abcd1234"),
    ] {
        let intent = TestEnv::build_intent_with_idempotency(repo, branch, prompt, None);
        let resp = service
            .handle_run_session(RunSessionRequest {
                repo: repo.into(),
                branch: branch.into(),
                prompt: prompt.into(),
                idempotency_key: None,
                approvals: vec![ApprovalSubmission {
                    key_id: APPROVER_ID.into(),
                    signature_hex: bad_sig.into(),
                }],
            })
            .await;
        assert!(matches!(
            resp,
            DaemonResponse::Error { ref code, .. } if code == "invalid_approval_signature"
        ));

        let file_journal = FileJournal::open(&env.file_journal_path).unwrap();
        assert!(
            file_journal
                .get_entry(&intent.operation_id())
                .unwrap()
                .is_none(),
            "malformed signature must not create a journal entry"
        );
    }
    assert_eq!(env.executor.dispatches(), 0);
}

#[tokio::test]
async fn ambiguous_dispatch_failure_quarantines_while_definite_rejection_marks_failed() {
    let env = TestEnv::new("dispatch-classification");
    let service = env
        .build_service_with_policy_and_backend(
            env.executor.clone(),
            ReviewPolicy::default(),
            JournalBackend::File,
        )
        .await
        .unwrap();

    let repo = "rafael-arkhe/quadratic-agi";
    let branch = "main";

    // 1. Ambiguous create_session failure (e.g. HTTP 504 / transport timeout) -> ManualReconciliationRequired.
    let p_ambig = "ambiguous create_session timeout";
    let op_ambig =
        TestEnv::build_intent_with_idempotency(repo, branch, p_ambig, None).operation_id();
    let a_ambig = env.sign_approval(repo, branch, p_ambig, APPROVER_ID, &env.approver_key);
    env.executor
        .set_create_error(Some(SessionExecutionError::AmbiguousDispatchFailed(
            "HTTP 504 Gateway Timeout".into(),
        )));
    let resp_ambig = service
        .handle_run_session(RunSessionRequest {
            repo: repo.into(),
            branch: branch.into(),
            prompt: p_ambig.into(),
            idempotency_key: None,
            approvals: vec![a_ambig],
        })
        .await;
    assert!(matches!(
        resp_ambig,
        DaemonResponse::Error { ref code, .. } if code == "dispatch_ambiguous"
    ));
    let file_journal = FileJournal::open(&env.file_journal_path).unwrap();
    let entry_ambig = file_journal.get_entry(&op_ambig).unwrap().unwrap();
    assert_eq!(entry_ambig.status, Status::ManualReconciliationRequired);
    assert!(entry_ambig.session_name.is_none());

    // Reconcile must NOT re-dispatch an entry lacking session_name.
    let dispatches_before = env.executor.dispatches();
    let rec_resp = service.handle_reconcile().await;
    match rec_resp {
        DaemonResponse::Reconciled { outcomes } => {
            assert!(outcomes.iter().any(|o| matches!(
                o,
                ReconcileOutcome::RequiresOperatorResolution { operation_id, .. }
                    if operation_id == &op_ambig.to_hex()
            )));
        }
        other => panic!("expected Reconciled, got {other:?}"),
    }
    assert_eq!(env.executor.dispatches(), dispatches_before);

    // 2. Definite client rejection (e.g. HTTP 400) -> Status::Failed.
    let p_def = "definite client rejection";
    let op_def = TestEnv::build_intent_with_idempotency(repo, branch, p_def, None).operation_id();
    let a_def = env.sign_approval(repo, branch, p_def, APPROVER_ID, &env.approver_key);
    env.executor
        .set_create_error(Some(SessionExecutionError::DispatchFailed(
            "HTTP 400 Bad Request".into(),
        )));
    let resp_def = service
        .handle_run_session(RunSessionRequest {
            repo: repo.into(),
            branch: branch.into(),
            prompt: p_def.into(),
            idempotency_key: None,
            approvals: vec![a_def],
        })
        .await;
    assert!(matches!(
        resp_def,
        DaemonResponse::Error { ref code, .. } if code == "dispatch_failed"
    ));
    assert_eq!(
        file_journal.get_status(&op_def).unwrap(),
        Some(Status::Failed)
    );
}

#[tokio::test]
async fn post_create_failure_persists_session_name_and_reconcile_ipc_recovers_to_completed() {
    let env = TestEnv::new("reconcile-recovery");
    let auto_accept_policy = ReviewPolicy {
        max_diff_digest_allowed_to_autaccept: true,
        ..ReviewPolicy::default()
    };
    let service = env
        .build_service_with_policy_and_backend(
            env.executor.clone(),
            auto_accept_policy,
            JournalBackend::File,
        )
        .await
        .unwrap();
    let listener = bind_restricted_unix_listener(&env.socket_path).unwrap();
    let auth = Arc::new(PeerAuthPolicy::current_process_uid().unwrap());
    let server_handle = tokio::spawn(run_unix_server(listener, service.clone(), auth));

    let repo = "rafael-arkhe/quadratic-agi";
    let branch = "main";
    let prompt = "recover after wait_for_completion drop";
    let op_id = TestEnv::build_intent_with_idempotency(repo, branch, prompt, None).operation_id();
    let approval = env.sign_approval(repo, branch, prompt, APPROVER_ID, &env.approver_key);

    // Fail during wait_for_completion after create_session has succeeded.
    env.executor
        .set_wait_error(Some(SessionExecutionError::PostDispatchFailed(
            "poll timeout".into(),
        )));
    let resp = send_ipc(
        &env.socket_path,
        &DaemonRequest::RunSession(RunSessionRequest {
            repo: repo.into(),
            branch: branch.into(),
            prompt: prompt.into(),
            idempotency_key: None,
            approvals: vec![approval],
        }),
    )
    .await;
    assert!(matches!(
        resp,
        DaemonResponse::Error { ref code, .. } if code == "post_dispatch_failed"
    ));
    assert_eq!(env.executor.dispatches(), 1);

    // FileJournal must have persisted session_name and session_url under ManualReconciliationRequired.
    let file_journal = FileJournal::open(&env.file_journal_path).unwrap();
    let entry = file_journal.get_entry(&op_id).unwrap().unwrap();
    assert_eq!(entry.status, Status::ManualReconciliationRequired);
    assert_eq!(entry.session_name.as_deref(), Some("sessions/mock-42"));
    assert_eq!(
        entry.session_url.as_deref(),
        Some("https://jules.example/sessions/mock-42")
    );

    // Subsequent Reconcile IPC polls the existing session (no new create_session!) and completes it.
    let rec_resp = send_ipc(&env.socket_path, &DaemonRequest::Reconcile).await;
    match rec_resp {
        DaemonResponse::Reconciled { outcomes } => {
            assert!(outcomes.iter().any(|o| matches!(
                o,
                ReconcileOutcome::Completed { operation_id, session_name }
                    if operation_id == &op_id.to_hex() && session_name == "sessions/mock-42"
            )));
        }
        other => panic!("expected Reconciled, got {other:?}"),
    }
    assert_eq!(env.executor.dispatches(), 1);
    assert_eq!(env.executor.polls(), 1);
    assert_eq!(
        file_journal.get_status(&op_id).unwrap(),
        Some(Status::Completed)
    );

    server_handle.abort();
}
