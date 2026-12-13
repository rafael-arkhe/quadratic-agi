use arkhe_jules_core::{
    ApprovalSubmission, ContentHash, DaemonRequest, DaemonResponse, Did, RequestIdentity,
    RunSessionRequest, Timestamp, WorkIntent, WorkIntentType, MAX_IPC_FRAME_BYTES,
};
use arkhe_jules_daemon::{
    approval_evidence_hash, bind_restricted_unix_listener, read_frame, run_unix_server,
    write_frame, DaemonInitError, DaemonService, ExecutedSession, PeerAuthPolicy,
    SessionExecutionError, SessionExecutor,
};
use arkhe_jules_journal::FileJournal;
use arkhe_jules_kernel::{
    approval_signing_payload, verify_worker_record_offline, DispatchPermit, SignerRole,
    TrustRootError, TrustRootKeyEntry, TrustRootManifest,
};
use arkhe_jules_worker::{
    JulesTestResult, SignedDigest, WorkerSigner, WorkerSignerError, JULES_MODULE_ID,
};
use async_trait::async_trait;
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::net::UnixStream;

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

struct MockSessionExecutor {
    dispatch_count: AtomicUsize,
}

impl MockSessionExecutor {
    fn new() -> Self {
        Self {
            dispatch_count: AtomicUsize::new(0),
        }
    }

    fn dispatches(&self) -> usize {
        self.dispatch_count.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl SessionExecutor for MockSessionExecutor {
    async fn execute_permitted_session(
        &self,
        _permit: &DispatchPermit,
        _prompt: &str,
        _repo: &str,
        _branch: &str,
    ) -> Result<ExecutedSession, SessionExecutionError> {
        self.dispatch_count.fetch_add(1, Ordering::SeqCst);
        Ok(ExecutedSession {
            session_name: "sessions/mock-42".into(),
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
        })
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
            journal_path: std::env::temp_dir().join(format!("{unique}-journal.json")),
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
        let parameters = serde_json::to_vec(&serde_json::json!({
            "repo": repo,
            "branch": branch,
            "prompt": prompt,
        }))
        .unwrap();
        let intent = WorkIntent {
            requested_by: Did("did:arkhe:user".into()),
            intent_type: WorkIntentType::RunJulesSession,
            target: ContentHash::hash(repo.as_bytes()),
            parameters,
            context: vec![],
            request_identity: RequestIdentity(ContentHash::hash(
                format!("{repo}:{branch}").as_bytes(),
            )),
            created_at: Timestamp::from_secs(1_700_000_000),
        };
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

    async fn build_service(&self) -> Result<Arc<DaemonService>, DaemonInitError> {
        let journal = Arc::new(FileJournal::open(&self.journal_path).unwrap());
        let service = DaemonService::try_new(
            &self.manifest,
            &self.root_signing_key.verifying_key(),
            self.policy_digest,
            journal,
            self.worker_kms.clone(),
            self.executor.clone(),
        )
        .await?;
        Ok(Arc::new(service))
    }
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.journal_path);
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
        DaemonResponse::Health { .. } => panic!("expected Ok, got Health"),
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
    // 1. Unauthorized peer UID is rejected.
    let env_auth = TestEnv::new("peer-auth");
    let service = env_auth.build_service().await.unwrap();
    let listener = bind_restricted_unix_listener(&env_auth.socket_path).unwrap();
    // Allow only a non-matching UID.
    let deny_all_auth = Arc::new(PeerAuthPolicy::from_uids([u32::MAX - 1]));
    let server_handle = tokio::spawn(run_unix_server(listener, service, deny_all_auth));

    let resp = send_ipc(
        &env_auth.socket_path,
        &DaemonRequest::RunSession(RunSessionRequest {
            repo: "owner/repo".into(),
            branch: "main".into(),
            prompt: "unauthorized uid".into(),
            approvals: vec![],
        }),
    )
    .await;
    assert!(matches!(
        resp,
        DaemonResponse::Error { ref code, .. } if code == "unauthorized_peer"
    ));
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
async fn ipc_health_probe_reports_ready_and_degraded_on_kms_outage() {
    let env = TestEnv::new("health-probe");
    let service = env.build_service().await.unwrap();
    let listener = bind_restricted_unix_listener(&env.socket_path).unwrap();
    let allow_auth = Arc::new(PeerAuthPolicy::current_process_uid().unwrap());
    let server_handle = tokio::spawn(run_unix_server(listener, service, allow_auth));

    let healthy = send_ipc(&env.socket_path, &DaemonRequest::Health).await;
    match healthy {
        DaemonResponse::Health { health: report } => {
            assert!(report.alive);
            assert!(report.ready);
            assert_eq!(report.service, "arkhe-jules-daemon");
            assert_eq!(
                report.components.get("trust_root"),
                Some(&arkhe_health::ComponentStatus::Ready)
            );
            assert_eq!(
                report.components.get("kms_signer"),
                Some(&arkhe_health::ComponentStatus::Ready)
            );
            assert_eq!(
                report.components.get("daemon_loop"),
                Some(&arkhe_health::ComponentStatus::Ready)
            );
        }
        other => panic!("esperava DaemonResponse::Health, recebeu {other:?}"),
    }

    env.worker_kms.set_unreachable(true);
    let degraded = send_ipc(&env.socket_path, &DaemonRequest::Health).await;
    match degraded {
        DaemonResponse::Health { health: report } => {
            assert!(report.alive);
            assert!(!report.ready);
            assert_eq!(
                report.components.get("kms_signer"),
                Some(&arkhe_health::ComponentStatus::Unavailable)
            );
        }
        other => panic!("esperava DaemonResponse::Health degradado, recebeu {other:?}"),
    }

    server_handle.abort();
}
