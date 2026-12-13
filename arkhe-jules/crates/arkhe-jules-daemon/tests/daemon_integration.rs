use arkhe_jules_core::{
    ApprovalSubmission, ContentHash, DaemonRequest, DaemonResponse, Did, ReconcileOutcome,
    RequestIdentity, RunSessionRequest, RunSessionResult, Timestamp, WorkIntent, WorkIntentType,
    MAX_IPC_FRAME_BYTES,
};
use arkhe_jules_daemon::{
    approval_evidence_hash, bind_restricted_unix_listener, read_frame, run_unix_server,
    run_unix_server_with_shutdown, write_frame, CreatedSession, DaemonInitError, DaemonJournal,
    DaemonService, ExecutedSession, JournalBackend, PeerAuthPolicy, RemoteSessionStatus,
    ServerConfig, SessionExecutionError, SessionExecutor, SocketCleanupGuard,
    CRASH_RECOVERY_QUARANTINE_REASON,
};
use arkhe_jules_journal::{FileJournal, SqliteJournal, Status as JournalStatus};
use arkhe_jules_kernel::{
    approval_signing_payload, verify_worker_record_offline, DispatchPermit, SignerRole,
    TrustRootError, TrustRootKeyEntry, TrustRootManifest,
};
use arkhe_jules_router::ReviewPolicy;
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

fn mock_executed_session(session_name: &str) -> ExecutedSession {
    ExecutedSession {
        session_name: session_name.to_string(),
        plan: serde_json::json!({"plan": "apply fix"}),
        diff: "diff --git a/src/lib.rs b/src/lib.rs\n+fn fixed() {}\n".into(),
        diff_source: "mock".into(),
        tests: vec![JulesTestResult {
            command: "cargo test".into(),
            stdout: "test result: ok".into(),
            stderr: String::new(),
            exit_code: 0,
        }],
        vm_attestation: "mock-attestation".into(),
        completed_at: Timestamp::from_secs(1_700_000_050),
    }
}

struct MockSessionExecutor {
    dispatch_count: AtomicUsize,
    poll_count: AtomicUsize,
    session_name: String,
    wait_started: Option<Arc<Notify>>,
    wait_release: Option<Arc<Notify>>,
    poll_delay: Mutex<Duration>,
    poll_statuses: Mutex<HashMap<String, RemoteSessionStatus>>,
}

impl MockSessionExecutor {
    fn new() -> Self {
        Self {
            dispatch_count: AtomicUsize::new(0),
            poll_count: AtomicUsize::new(0),
            session_name: "sessions/mock-42".into(),
            wait_started: None,
            wait_release: None,
            poll_delay: Mutex::new(Duration::ZERO),
            poll_statuses: Mutex::new(HashMap::new()),
        }
    }

    fn with_wait_barrier(mut self, started: Arc<Notify>, release: Arc<Notify>) -> Self {
        self.wait_started = Some(started);
        self.wait_release = Some(release);
        self
    }

    fn set_poll_status(&self, session_name: &str, status: RemoteSessionStatus) {
        self.poll_statuses
            .lock()
            .unwrap()
            .insert(session_name.to_string(), status);
    }

    fn set_poll_delay(&self, delay: Duration) {
        *self.poll_delay.lock().unwrap() = delay;
    }

    fn dispatches(&self) -> usize {
        self.dispatch_count.load(Ordering::SeqCst)
    }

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
        self.dispatch_count.fetch_add(1, Ordering::SeqCst);
        Ok(CreatedSession {
            session_name: self.session_name.clone(),
            session_url: Some(format!("https://jules.example/{}", self.session_name)),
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
        Ok(mock_executed_session(session_name))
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
        )))
    }
}

struct TestEnv {
    root_signing_key: SigningKey,
    approver_key: SigningKey,
    verifier_key: SigningKey,
    worker_kms: Arc<MockKmsSigner>,
    executor: Arc<MockSessionExecutor>,
    manifest: TrustRootManifest,
    policy_digest: ContentHash,
    journal_path: PathBuf,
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
        let worker_kms = Arc::new(MockKmsSigner::new([40u8; 32], KMS_KEY_VERSION));
        let executor = Arc::new(MockSessionExecutor::new());

        let manifest = TrustRootManifest::sign(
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
                    key_id: JULES_MODULE_ID.into(),
                    role: SignerRole::Worker,
                    verifying_key_hex: hex::encode(worker_kms.key.verifying_key().as_bytes()),
                    kms_key_version: Some(KMS_KEY_VERSION.into()),
                },
            ],
            &root_signing_key,
        )
        .unwrap();

        Self {
            root_signing_key,
            approver_key,
            verifier_key,
            worker_kms,
            executor,
            manifest,
            policy_digest: ContentHash::hash(b"v1"),
            journal_path: std::env::temp_dir().join(format!("{unique}-journal.db")),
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
        let intent = Self::build_intent(repo, branch, prompt);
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

    fn build_intent(repo: &str, branch: &str, prompt: &str) -> WorkIntent {
        let parameters = serde_json::to_vec(&serde_json::json!({
            "repo": repo,
            "branch": branch,
            "prompt": prompt,
        }))
        .unwrap();
        WorkIntent {
            requested_by: Did("did:arkhe:user".into()),
            intent_type: WorkIntentType::RunJulesSession,
            target: ContentHash::hash(repo.as_bytes()),
            parameters,
            context: vec![],
            request_identity: RequestIdentity(ContentHash::hash(
                format!("{repo}:{branch}").as_bytes(),
            )),
            created_at: Timestamp::from_secs(1_700_000_000),
        }
    }

    async fn build_service(&self) -> Result<Arc<DaemonService>, DaemonInitError> {
        self.build_service_with(self.executor.clone(), ReviewPolicy::default())
            .await
    }

    async fn build_service_with_executor(
        &self,
        executor: Arc<dyn SessionExecutor>,
    ) -> Result<Arc<DaemonService>, DaemonInitError> {
        self.build_service_with(executor, ReviewPolicy::default())
            .await
    }

    async fn build_service_with(
        &self,
        executor: Arc<dyn SessionExecutor>,
        review_policy: ReviewPolicy,
    ) -> Result<Arc<DaemonService>, DaemonInitError> {
        let journal = Arc::new(DaemonJournal::open_sqlite(&self.journal_path).unwrap());
        let service = DaemonService::try_new(
            &self.manifest,
            &self.root_signing_key.verifying_key(),
            self.policy_digest,
            journal,
            self.worker_kms.clone(),
            executor,
        )
        .await?
        .with_review_policy(review_policy);
        Ok(Arc::new(service))
    }
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.journal_path);
        let _ = std::fs::remove_file(format!("{}-wal", self.journal_path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", self.journal_path.display()));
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
            approvals: vec![approval],
        }),
    )
    .await;

    let result = match resp {
        DaemonResponse::Ok(r) => r,
        other => panic!("expected Ok, got {other:?}"),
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
async fn handle_run_session_checkpoints_request_payload_and_session_name_before_wait_finishes() {
    let env = TestEnv::new("checkpoint-before-wait");
    let wait_started = Arc::new(Notify::new());
    let wait_release = Arc::new(Notify::new());
    let executor = Arc::new(
        MockSessionExecutor::new().with_wait_barrier(wait_started.clone(), wait_release.clone()),
    );
    let service = env
        .build_service_with(executor.clone(), ReviewPolicy::default())
        .await
        .unwrap();

    // Verify SQLite journal runs in WAL mode.
    assert_eq!(
        service
            .journal()
            .journal_mode()
            .unwrap()
            .to_ascii_lowercase(),
        "wal"
    );

    let repo = "rafael-arkhe/quadratic-agi";
    let branch = "main";
    let prompt = "checkpoint test";
    let intent = TestEnv::build_intent(repo, branch, prompt);
    let op_id = intent.operation_id();
    let approval = env.sign_approval(repo, branch, prompt, APPROVER_ID, &env.approver_key);

    let service_clone = service.clone();
    let run_task = tokio::spawn(async move {
        service_clone
            .handle_run_session(RunSessionRequest {
                repo: repo.into(),
                branch: branch.into(),
                prompt: prompt.into(),
                approvals: vec![approval],
            })
            .await
    });

    // Wait until create_session has returned and execution is blocked inside wait_for_completion.
    wait_started.notified().await;

    // Inspect SQLite directly while wait_for_completion is still running.
    let entry = service.journal().get_entry(&op_id).unwrap().unwrap();
    assert_eq!(entry.status, JournalStatus::InFlight);
    assert!(
        entry.request_payload.is_some(),
        "request_payload must be persisted before wait_for_completion finishes"
    );
    assert_eq!(
        entry.session_name.as_deref(),
        Some("sessions/mock-42"),
        "session_name must be recorded in SQLite before wait_for_completion finishes"
    );
    assert!(entry.lease_id.is_some());

    // Release wait_for_completion and confirm normal completion.
    wait_release.notify_one();
    let resp = run_task.await.unwrap();
    assert!(matches!(resp, DaemonResponse::Ok(_)));
    assert_eq!(
        service.journal().get_status(&op_id).unwrap(),
        Some(JournalStatus::Completed)
    );
}

#[tokio::test]
async fn crash_after_create_session_and_restart_reconciles_to_completed_without_duplicate_dispatch()
{
    let env = TestEnv::new("crash-recovery-completed");
    let wait_started = Arc::new(Notify::new());
    let wait_release = Arc::new(Notify::new());
    let first_executor = Arc::new(
        MockSessionExecutor::new().with_wait_barrier(wait_started.clone(), wait_release.clone()),
    );
    let first_service = env
        .build_service_with(first_executor.clone(), ReviewPolicy::default())
        .await
        .unwrap();

    let repo = "rafael-arkhe/quadratic-agi";
    let branch = "main";
    let prompt = "recover after crash";
    let intent = TestEnv::build_intent(repo, branch, prompt);
    let op_id = intent.operation_id();
    let approval = env.sign_approval(repo, branch, prompt, APPROVER_ID, &env.approver_key);

    let crashed_task = tokio::spawn({
        let svc = first_service.clone();
        async move {
            svc.handle_run_session(RunSessionRequest {
                repo: repo.into(),
                branch: branch.into(),
                prompt: prompt.into(),
                approvals: vec![approval],
            })
            .await
        }
    });

    // Wait until create_session returned and session_name is checkpointed in SQLite, then simulate crash.
    wait_started.notified().await;
    crashed_task.abort();
    let _ = crashed_task.await;
    drop(first_service);

    assert_eq!(first_executor.dispatches(), 1);

    // Restart a brand new DaemonService against the same SqliteJournal with auto-accept enabled.
    let second_executor = Arc::new(MockSessionExecutor::new());
    second_executor.set_poll_status(
        "sessions/mock-42",
        RemoteSessionStatus::Completed(mock_executed_session("sessions/mock-42")),
    );
    let auto_accept_policy = ReviewPolicy {
        max_diff_digest_allowed_to_autaccept: true,
        ..ReviewPolicy::default()
    };
    let restarted_service = env
        .build_service_with(second_executor.clone(), auto_accept_policy)
        .await
        .unwrap();

    // Run startup reconciliation via the server lifecycle.
    let listener = bind_restricted_unix_listener(&env.socket_path).unwrap();
    let auth = Arc::new(PeerAuthPolicy::current_process_uid().unwrap());
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server_handle = tokio::spawn(run_unix_server_with_shutdown(
        listener,
        restarted_service.clone(),
        auth,
        ServerConfig {
            socket_path: Some(env.socket_path.clone()),
            shutdown_timeout: Duration::from_secs(5),
            run_startup_reconciliation: true,
            ..ServerConfig::default()
        },
        async move {
            let _ = shutdown_rx.await;
        },
    ));

    // Poll until background startup reconciliation finishes.
    for _ in 0..50 {
        if restarted_service.journal().get_status(&op_id).unwrap() == Some(JournalStatus::Completed)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    assert_eq!(
        restarted_service.journal().get_status(&op_id).unwrap(),
        Some(JournalStatus::Completed),
        "interrupted session must reconcile to Completed on restart"
    );
    assert_eq!(
        second_executor.dispatches(),
        0,
        "reconciliation must never call create_session a second time"
    );
    assert_eq!(second_executor.polls(), 1);

    // Verify the persisted reconciled RunSessionResult was signed by KMS and passes offline audit.
    let raw_response = restarted_service
        .journal()
        .get_response(&op_id)
        .unwrap()
        .expect("reconciled response must be persisted");
    let result: RunSessionResult = serde_json::from_slice(&raw_response).unwrap();
    verify_worker_record_offline(
        &result.wer,
        &env.manifest,
        &env.root_signing_key.verifying_key(),
        &result.trust_root_digest,
        Some(&result.kms_key_version),
    )
    .unwrap();

    let _ = shutdown_tx.send(());
    server_handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn in_flight_entry_without_session_name_transitions_to_manual_reconciliation_and_reported_by_health_and_reconcile(
) {
    let env = TestEnv::new("missing-session-name");
    let service = env.build_service().await.unwrap();

    let intent = TestEnv::build_intent("owner/repo", "main", "interrupted before session_name");
    let op_id = intent.operation_id();
    let op_hex = op_id.to_hex();
    let params_digest = intent.parameters_digest();

    // Insert an InFlight operation with a lease but NO session_name.
    service
        .journal()
        .admit_operation(op_id, params_digest)
        .unwrap();
    service
        .journal()
        .acquire_lease(op_id, params_digest, "lease-no-session")
        .unwrap();

    let listener = bind_restricted_unix_listener(&env.socket_path).unwrap();
    let auth = Arc::new(PeerAuthPolicy::current_process_uid().unwrap());
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server_handle = tokio::spawn(run_unix_server_with_shutdown(
        listener,
        service.clone(),
        auth,
        ServerConfig {
            socket_path: Some(env.socket_path.clone()),
            run_startup_reconciliation: false,
            ..ServerConfig::default()
        },
        async move {
            let _ = shutdown_rx.await;
        },
    ));

    // Trigger on-demand Reconcile over IPC.
    let reconcile_resp = send_ipc(&env.socket_path, &DaemonRequest::Reconcile).await;
    let reconcile_result = match reconcile_resp {
        DaemonResponse::Reconcile(r) => r,
        other => panic!("expected Reconcile response, got {other:?}"),
    };
    assert_eq!(reconcile_result.outcomes.len(), 1);
    assert!(matches!(
        &reconcile_result.outcomes[0],
        ReconcileOutcome::RequiresOperatorResolution { operation_id, reason }
            if operation_id == &op_hex && reason.contains("session_name")
    ));

    // Entry must now be ManualReconciliationRequired and never polled or re-dispatched.
    assert_eq!(
        service.journal().get_status(&op_id).unwrap(),
        Some(JournalStatus::ManualReconciliationRequired)
    );
    assert_eq!(env.executor.dispatches(), 0);
    assert_eq!(env.executor.polls(), 0);

    // Health IPC must report the ManualReconciliationRequired entry.
    let health_resp = send_ipc(&env.socket_path, &DaemonRequest::Health).await;
    let health = match health_resp {
        DaemonResponse::Health(h) => h,
        other => panic!("expected Health response, got {other:?}"),
    };
    assert_eq!(health.state, "degraded");
    assert_eq!(health.journal_mode.to_ascii_lowercase(), "wal");
    assert_eq!(health.in_flight_count, 0);
    assert_eq!(health.manual_reconciliation_required_count, 1);
    assert_eq!(health.manual_reconciliation_operations, vec![op_hex]);

    let _ = shutdown_tx.send(());
    server_handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn slow_remote_api_during_startup_reconciliation_does_not_block_health_probes() {
    let env = TestEnv::new("non-blocking-health");
    let slow_executor = Arc::new(MockSessionExecutor::new());
    // Simulate a slow remote API taking 5s per poll.
    slow_executor.set_poll_delay(Duration::from_secs(5));

    let service = env
        .build_service_with(slow_executor, ReviewPolicy::default())
        .await
        .unwrap();

    // Seed an InFlight entry with session_name and valid request_payload so startup reconciliation polls it.
    let intent = TestEnv::build_intent("owner/slow-repo", "main", "slow poll");
    let op_id = intent.operation_id();
    let params_digest = intent.parameters_digest();
    service
        .journal()
        .admit_operation(op_id, params_digest)
        .unwrap();
    let stored = serde_json::json!({
        "repo": "owner/slow-repo",
        "branch": "main",
        "prompt": "slow poll",
        "request_identity": intent.request_identity.0,
        "policy_digest": env.policy_digest,
        "created_at_secs": intent.created_at.0,
    });
    service
        .journal()
        .set_request_payload(op_id, serde_json::to_vec(&stored).unwrap())
        .unwrap();
    service
        .journal()
        .acquire_lease(op_id, params_digest, "lease-slow")
        .unwrap();
    service
        .journal()
        .record_session(op_id, "lease-slow", "sessions/slow-1", None)
        .unwrap();

    let listener = bind_restricted_unix_listener(&env.socket_path).unwrap();
    let auth = Arc::new(PeerAuthPolicy::current_process_uid().unwrap());
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server_handle = tokio::spawn(run_unix_server_with_shutdown(
        listener,
        service.clone(),
        auth,
        ServerConfig {
            socket_path: Some(env.socket_path.clone()),
            shutdown_timeout: Duration::from_secs(1),
            run_startup_reconciliation: true,
            ..ServerConfig::default()
        },
        async move {
            let _ = shutdown_rx.await;
        },
    ));

    // Health probe must succeed quickly even while startup reconciliation is blocked polling the remote API.
    let health_resp = tokio::time::timeout(
        Duration::from_secs(1),
        send_ipc(&env.socket_path, &DaemonRequest::Health),
    )
    .await
    .expect("Health probe must not be blocked by slow startup reconciliation");
    assert!(matches!(health_resp, DaemonResponse::Health(_)));

    // Shutdown must cancel the slow startup reconciliation cleanly and unlink the socket.
    let _ = shutdown_tx.send(());
    tokio::time::timeout(Duration::from_secs(2), server_handle)
        .await
        .expect("server must shut down promptly when cancelling slow reconciliation")
        .unwrap()
        .unwrap();
    assert!(!env.socket_path.exists());
}

#[tokio::test]
async fn graceful_shutdown_stops_accepts_drains_active_tasks_and_unlinks_socket() {
    let env = TestEnv::new("graceful-shutdown");
    let wait_started = Arc::new(Notify::new());
    let wait_release = Arc::new(Notify::new());
    let executor = Arc::new(
        MockSessionExecutor::new().with_wait_barrier(wait_started.clone(), wait_release.clone()),
    );
    let service = env
        .build_service_with(executor, ReviewPolicy::default())
        .await
        .unwrap();

    let listener = bind_restricted_unix_listener(&env.socket_path).unwrap();
    let auth = Arc::new(PeerAuthPolicy::current_process_uid().unwrap());
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server_handle = tokio::spawn(run_unix_server_with_shutdown(
        listener,
        service.clone(),
        auth,
        ServerConfig {
            socket_path: Some(env.socket_path.clone()),
            shutdown_timeout: Duration::from_secs(5),
            run_startup_reconciliation: true,
            reconciliation_interval: Some(Duration::from_secs(60)),
            ..ServerConfig::default()
        },
        async move {
            let _ = shutdown_rx.await;
        },
    ));

    let approval = env.sign_approval(
        "owner/drain-repo",
        "main",
        "drain active task",
        APPROVER_ID,
        &env.approver_key,
    );
    let socket_path = env.socket_path.clone();
    let client_task = tokio::spawn(async move {
        send_ipc(
            &socket_path,
            &DaemonRequest::RunSession(RunSessionRequest {
                repo: "owner/drain-repo".into(),
                branch: "main".into(),
                prompt: "drain active task".into(),
                approvals: vec![approval],
            }),
        )
        .await
    });

    // Wait until the IPC task is actively executing inside wait_for_completion.
    wait_started.notified().await;

    // Trigger graceful shutdown while the IPC request is still in flight.
    let _ = shutdown_tx.send(());
    tokio::time::sleep(Duration::from_millis(50)).await;

    // New connections must be refused once shutdown begins.
    assert!(
        UnixStream::connect(&env.socket_path).await.is_err(),
        "listener must stop accepting new connections during shutdown drain"
    );

    // Release the in-flight task so it finishes cleanly within shutdown_timeout.
    wait_release.notify_one();
    let client_resp = client_task.await.unwrap();
    assert!(
        matches!(client_resp, DaemonResponse::Ok(_)),
        "active IPC task must drain and return Ok before server exits"
    );

    // Server must exit cleanly and unlink the Unix socket file.
    server_handle.await.unwrap().unwrap();
    assert!(
        !env.socket_path.exists(),
        "Unix socket file must be unlinked on graceful shutdown"
    );
}

#[tokio::test]
async fn reconciliation_fails_closed_on_tampered_request_payload_and_awaits_review_by_default() {
    // 1. Tampered request_payload (parameters_digest mismatch) fails closed.
    let env_tampered = TestEnv::new("tampered-payload");
    let service = env_tampered.build_service().await.unwrap();

    let intent = TestEnv::build_intent("owner/repo", "main", "original prompt");
    let op_id = intent.operation_id();
    let params_digest = intent.parameters_digest();
    service
        .journal()
        .admit_operation(op_id, params_digest)
        .unwrap();
    let tampered_stored = serde_json::json!({
        "repo": "owner/repo",
        "branch": "main",
        "prompt": "TAMPERED PROMPT",
        "request_identity": intent.request_identity.0,
        "policy_digest": env_tampered.policy_digest,
        "created_at_secs": intent.created_at.0,
    });
    service
        .journal()
        .set_request_payload(op_id, serde_json::to_vec(&tampered_stored).unwrap())
        .unwrap();
    service
        .journal()
        .acquire_lease(op_id, params_digest, "lease-tampered")
        .unwrap();
    service
        .journal()
        .record_session(op_id, "lease-tampered", "sessions/tampered-1", None)
        .unwrap();

    let report = service.reconcile_all().await.unwrap();
    assert_eq!(report.outcomes.len(), 1);
    assert!(matches!(
        &report.outcomes[0],
        ReconcileOutcome::RequiresOperatorResolution { reason, .. }
            if reason.contains("digest mismatch")
    ));
    assert_eq!(
        service.journal().get_status(&op_id).unwrap(),
        Some(JournalStatus::ManualReconciliationRequired)
    );
    assert_eq!(env_tampered.executor.polls(), 0);

    // 2. Valid interrupted session under default ReviewPolicy reconciles to AwaitingReview.
    let env_review = TestEnv::new("reconcile-awaiting-review");
    let service = env_review.build_service().await.unwrap();
    let intent = TestEnv::build_intent("owner/review-repo", "main", "needs review");
    let op_id = intent.operation_id();
    let params_digest = intent.parameters_digest();
    service
        .journal()
        .admit_operation(op_id, params_digest)
        .unwrap();
    let valid_stored = serde_json::json!({
        "repo": "owner/review-repo",
        "branch": "main",
        "prompt": "needs review",
        "request_identity": intent.request_identity.0,
        "policy_digest": env_review.policy_digest,
        "created_at_secs": intent.created_at.0,
    });
    service
        .journal()
        .set_request_payload(op_id, serde_json::to_vec(&valid_stored).unwrap())
        .unwrap();
    service
        .journal()
        .acquire_lease(op_id, params_digest, "lease-review")
        .unwrap();
    service
        .journal()
        .record_session(op_id, "lease-review", "sessions/review-1", None)
        .unwrap();

    let report = service.reconcile_all().await.unwrap();
    assert_eq!(report.outcomes.len(), 1);
    assert!(matches!(
        &report.outcomes[0],
        ReconcileOutcome::AwaitingReview { session_name, .. } if session_name == "sessions/review-1"
    ));
    assert_eq!(
        service.journal().get_status(&op_id).unwrap(),
        Some(JournalStatus::AwaitingReview)
    );
    assert_eq!(env_review.executor.dispatches(), 0);
    assert_eq!(env_review.executor.polls(), 1);
}

struct BlockingSessionExecutor {
    entered: Arc<Notify>,
    release: Arc<Notify>,
    hang_forever: bool,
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
        Ok(ExecutedSession {
            session_name: session_name.to_string(),
            plan: serde_json::json!({"plan": "apply fix"}),
            diff: "diff --git a/src/lib.rs b/src/lib.rs\n+fn drained() {}\n".into(),
            diff_source: "mock".into(),
            tests: vec![JulesTestResult {
                command: "cargo test".into(),
                stdout: "test result: ok".into(),
                stderr: String::new(),
                exit_code: 0,
            }],
            vm_attestation: "mock-attestation".into(),
            completed_at: Timestamp::from_secs(1_700_000_050),
        })
    }

    async fn poll_session(
        &self,
        session_name: &str,
    ) -> Result<RemoteSessionStatus, SessionExecutionError> {
        Ok(RemoteSessionStatus::Running {
            state: format!("polling:{session_name}"),
        })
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
        assert_eq!(entry.status, JournalStatus::ManualReconciliationRequired);
        assert_eq!(
            entry.failure_reason.as_deref(),
            Some(CRASH_RECOVERY_QUARANTINE_REASON)
        );
    }
    let existing = sqlite.get_entry(&op_existing_manual).unwrap().unwrap();
    assert_eq!(existing.status, JournalStatus::ManualReconciliationRequired);
    assert_eq!(
        existing.failure_reason.as_deref(),
        Some("prior operator hold")
    );
    assert_eq!(
        sqlite.get_status(&op_completed).unwrap(),
        Some(JournalStatus::Completed)
    );

    // Verify Health IPC reports wal mode, trust_root_digest, and pending_reconciliation_count == 3.
    let listener = bind_restricted_unix_listener(&env.socket_path).unwrap();
    let auth = Arc::new(PeerAuthPolicy::current_process_uid().unwrap());
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let server_handle = tokio::spawn(run_unix_server_with_shutdown(
        listener,
        service.clone(),
        auth,
        ServerConfig {
            socket_path: Some(env.socket_path.clone()),
            shutdown_timeout: Duration::from_secs(5),
            ..ServerConfig::default()
        },
        async move {
            let _ = shutdown_rx.await;
        },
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
    });
    let service = env.build_service_with_executor(executor).await.unwrap();
    let listener = bind_restricted_unix_listener(&env.socket_path).unwrap();
    let auth = Arc::new(PeerAuthPolicy::current_process_uid().unwrap());
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let server_handle = tokio::spawn(run_unix_server_with_shutdown(
        listener,
        service.clone(),
        auth,
        ServerConfig {
            socket_path: Some(env.socket_path.clone()),
            shutdown_timeout: Duration::from_secs(5),
            ..ServerConfig::default()
        },
        async move {
            let _ = shutdown_rx.await;
        },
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
        ServerConfig {
            socket_path: Some(env_unauth.socket_path.clone()),
            shutdown_timeout: Duration::from_secs(5),
            ..ServerConfig::default()
        },
        async move {
            let _ = rx_u.await;
        },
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
    });
    let service = env.build_service_with_executor(executor).await.unwrap();
    let listener = bind_restricted_unix_listener(&env.socket_path).unwrap();
    let auth = Arc::new(PeerAuthPolicy::current_process_uid().unwrap());
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let server_handle = tokio::spawn(run_unix_server_with_shutdown(
        listener,
        service.clone(),
        auth,
        ServerConfig {
            socket_path: Some(env.socket_path.clone()),
            shutdown_timeout: Duration::from_secs(5),
            ..ServerConfig::default()
        },
        async move {
            let _ = shutdown_rx.await;
        },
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
    });
    let service = env.build_service_with_executor(executor).await.unwrap();
    let listener = bind_restricted_unix_listener(&env.socket_path).unwrap();
    let auth = Arc::new(PeerAuthPolicy::current_process_uid().unwrap());
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let server_handle = tokio::spawn(run_unix_server_with_shutdown(
        listener,
        service.clone(),
        auth,
        ServerConfig {
            socket_path: Some(env.socket_path.clone()),
            shutdown_timeout: Duration::from_millis(150),
            ..ServerConfig::default()
        },
        async move {
            let _ = shutdown_rx.await;
        },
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
