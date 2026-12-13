use arkhe_jules_core::{
    canonical_framed_session_parameters, wrap_untrusted_prompt, ApprovalSubmission, ContentHash,
    DaemonRequest, DaemonResponse, Did, RequestIdentity, RunSessionRequest, Timestamp, WorkIntent,
    WorkIntentType, MAX_IPC_FRAME_BYTES,
};
use arkhe_jules_daemon::{
    approval_evidence_hash, bind_restricted_unix_listener, read_frame, run_unix_server,
    serve_safety_plane_connection, write_frame, DaemonJournal, DaemonService, ExecutedSession,
    PeerAuthPolicy, SafetyPlaneResponse, SessionExecutionError, SessionExecutor,
    UnixSocketSafetyPlane, DEFAULT_SAFETY_PLANE_TIMEOUT,
};
use arkhe_jules_kernel::{
    approval_signing_payload, DispatchPermit, IndependentSafetyPlane, SignerRole,
    TrustRootKeyEntry, TrustRootManifest,
};
use arkhe_jules_safety_sidecar::classifier::PinnedSemanticClassifier;
use arkhe_jules_safety_sidecar::{default_model_weights_hash, SafetyPlaneSidecar};
use arkhe_jules_verifier::{DiffVerifier, VerificationRequest, VerifierError};
use arkhe_jules_worker::{
    JulesTestResult, SignedDigest, WorkerSigner, WorkerSignerError, JULES_MODULE_ID,
};
use async_trait::async_trait;
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use std::os::unix::net::UnixListener as StdUnixListener;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UnixStream;
use tokio::sync::Notify;

const APPROVER_ID: &str = "approver-sigterm-1";
const VERIFIER_ID: &str = "verifier-sigterm-1";
const SAFETY_PLANE_ID: &str = "safety-plane-sigterm-1";
const KMS_KEY_VERSION: &str =
    "projects/arkhe/locations/global/keyRings/jules/cryptoKeys/worker/cryptoKeyVersions/1";

struct MockKmsSigner {
    key: SigningKey,
}

#[async_trait]
impl WorkerSigner for MockKmsSigner {
    fn key_version(&self) -> &str {
        KMS_KEY_VERSION
    }

    async fn verifying_key(&self) -> Result<VerifyingKey, WorkerSignerError> {
        Ok(self.key.verifying_key())
    }

    async fn sign_digest(&self, digest: &[u8]) -> Result<SignedDigest, WorkerSignerError> {
        let sig = self.key.sign(digest);
        Ok(SignedDigest {
            signature: sig.to_bytes().to_vec(),
            key_version: KMS_KEY_VERSION.to_string(),
        })
    }
}

struct MockDiffVerifier {
    verifier_key: SigningKey,
}

#[async_trait]
impl DiffVerifier for MockDiffVerifier {
    async fn verify_diff(
        &self,
        req: &VerificationRequest,
    ) -> Result<VerificationBundle, VerifierError> {
        let mut bundle = VerificationBundle {
            operation_id: req.operation_id,
            session_id: req.session_id.clone(),
            diff_digest: ContentHash::hash(req.diff.as_bytes()),
            modified_paths: vec!["a".into()],
            disallowed_paths: vec![],
            executed_tests: vec![ExecutedTestSummary {
                command: "cargo test".into(),
                exit_code: 0,
                stdout_digest: ContentHash::hash(b"ok"),
                stderr_digest: ContentHash::hash(b""),
            }],
            passed: true,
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

struct DelayedExecutor {
    entered: Arc<Notify>,
    release: Arc<Notify>,
    verifier_key: SigningKey,
}

#[async_trait]
impl SessionExecutor for DelayedExecutor {
    async fn execute_permitted_session(
        &self,
        _permit: &DispatchPermit,
        _prompt: &str,
        _repo: &str,
        _branch: &str,
    ) -> Result<ExecutedSession, SessionExecutionError> {
        self.entered.notify_waiters();
        self.release.notified().await;
        let diff = "diff --git a/a b/a\n+ok\n".to_string();
        let mut quote = SessionAttestationQuote {
            session_name: "sessions/sigterm-1".into(),
            provider: "tee-confidential-vm".into(),
            quote_digest: ContentHash::hash(b"tee-quote-sigterm"),
            diff_digest: ContentHash::hash(diff.as_bytes()),
            issued_at: Timestamp::from_secs(1_700_000_050),
            signer_key_id: VERIFIER_ID.into(),
            signature_hex: String::new(),
        };
        let payload = quote.signing_payload().unwrap();
        quote.signature_hex = hex::encode(self.verifier_key.sign(payload.as_bytes()).to_bytes());
        let vm_attestation = quote.canonical_json().unwrap();
        Ok(ExecutedSession {
            session_name: "sessions/sigterm-1".into(),
            plan: serde_json::json!({"plan": "ok"}),
            diff,
            diff_source: "mock".into(),
            tests: vec![JulesTestResult {
                command: "cargo test".into(),
                stdout: "ok".into(),
                stderr: String::new(),
                exit_code: 0,
            }],
            vm_attestation: Some("mock".into()),
            completed_at: Timestamp::from_secs(1_700_000_050),
        })
    }
}

#[tokio::test]
async fn sigterm_drains_active_session_and_removes_unix_socket() {
    let unique = format!(
        "arkhe-jules-sigterm-test-{}-{}",
        std::process::id(),
        Timestamp::now().0
    );
    let journal_path = std::env::temp_dir().join(format!("{unique}.db"));
    let socket_path = std::env::temp_dir().join(format!("{unique}.sock"));
    let safety_plane_socket_path = std::env::temp_dir().join(format!("{unique}-safety-plane.sock"));

    let _ = std::fs::remove_file(&safety_plane_socket_path);
    let sp_listener = StdUnixListener::bind(&safety_plane_socket_path).unwrap();
    std::thread::spawn(move || {
        for stream in sp_listener.incoming().flatten() {
            let _ = serve_safety_plane_connection(stream, |_req| SafetyPlaneResponse {
                allowed: true,
                rejection_code: None,
                reason: None,
            });
        }
    });
    let safety_plane: Arc<dyn IndependentSafetyPlane> = Arc::new(UnixSocketSafetyPlane::new(
        &safety_plane_socket_path,
        DEFAULT_SAFETY_PLANE_TIMEOUT,
    ));

    let root_key = SigningKey::from_bytes(&[11u8; 32]);
    let approver_key = SigningKey::from_bytes(&[22u8; 32]);
    let worker_key = SigningKey::from_bytes(&[33u8; 32]);
    let verifier_key = SigningKey::from_bytes(&[44u8; 32]);
    let safety_plane_key = SigningKey::from_bytes(&[55u8; 32]);
    let policy_digest = ContentHash::hash(b"v1");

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
                verifying_key_hex: hex::encode(worker_key.verifying_key().as_bytes()),
                kms_key_version: Some(KMS_KEY_VERSION.into()),
            },
        ],
        Some(default_model_weights_hash()),
        &root_key,
    )
    .unwrap();

    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let executor = Arc::new(DelayedExecutor {
        entered: entered.clone(),
        release: release.clone(),
        verifier_key: verifier_key.clone(),
    });
    let safety_plane = Arc::new(SafetyPlaneSidecar::new(
        SAFETY_PLANE_ID,
        safety_plane_key,
        PinnedSemanticClassifier::load_default().unwrap(),
        60,
    ));
    let diff_verifier = Arc::new(MockDiffVerifier { verifier_key });
    let journal = Arc::new(DaemonJournal::open_sqlite(&journal_path).unwrap());
    let service = Arc::new(
        DaemonService::try_new(
            &manifest,
            &root_key.verifying_key(),
            policy_digest,
            journal,
            Arc::new(MockKmsSigner { key: worker_key }),
            safety_plane,
            diff_verifier,
            executor,
            Some(safety_plane),
        )
        .await
        .unwrap(),
    );

    let listener = bind_restricted_unix_listener(&socket_path).unwrap();
    let auth = Arc::new(PeerAuthPolicy::current_process_uid().unwrap());
    let server_handle = tokio::spawn(run_unix_server(listener, service.clone(), auth));

    // Give run_unix_server a brief moment to install the SIGTERM handler.
    tokio::time::sleep(Duration::from_millis(50)).await;

    let repo = "rafael-arkhe/quadratic-agi";
    let branch = "main";
    let prompt = "sigterm drain test";
    let envelope = wrap_untrusted_prompt(prompt);
    let parameters = canonical_framed_session_parameters(
        repo,
        branch,
        &envelope.framed_prompt,
        &envelope.envelope_hash,
    );
    let intent = WorkIntent {
        requested_by: Did("did:arkhe:user".into()),
        intent_type: WorkIntentType::RunJulesSession,
        target: ContentHash::hash(repo.as_bytes()),
        parameters,
        context: vec![],
        request_identity: RequestIdentity(ContentHash::hash(format!("{repo}:{branch}").as_bytes())),
        created_at: Timestamp::from_secs(1_700_000_000),
    };
    let op_id = intent.operation_id();
    let approval_hash = approval_evidence_hash(&op_id, &intent.parameters_digest(), &policy_digest);
    let payload = approval_signing_payload(&approval_hash, &op_id);
    let sig = approver_key.sign(payload.as_bytes());
    let approval = ApprovalSubmission {
        key_id: APPROVER_ID.into(),
        signature_hex: hex::encode(sig.to_bytes()),
    };

    let sock_clone = socket_path.clone();
    let entered_wait = entered.notified();
    let client_task = tokio::spawn(async move {
        let mut stream = UnixStream::connect(&sock_clone).await.unwrap();
        let req = DaemonRequest::RunSession(RunSessionRequest {
            repo: repo.into(),
            branch: branch.into(),
            prompt: prompt.into(),
            approvals: vec![approval],
        });
        let bytes = serde_json::to_vec(&req).unwrap();
        write_frame(&mut stream, &bytes, MAX_IPC_FRAME_BYTES)
            .await
            .unwrap();
        let resp_bytes = read_frame(&mut stream, MAX_IPC_FRAME_BYTES).await.unwrap();
        serde_json::from_slice::<DaemonResponse>(&resp_bytes).unwrap()
    });

    tokio::time::timeout(Duration::from_secs(5), entered_wait)
        .await
        .expect("session should enter executor");

    // Send real OS SIGTERM to this isolated test process.
    let status = Command::new("kill")
        .args(["-TERM", &std::process::id().to_string()])
        .status()
        .expect("kill -TERM should execute");
    assert!(status.success());

    // Wait briefly for SIGTERM to be observed by run_unix_server.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(service.is_shutting_down());

    // Release active session so it completes cleanly before drain timeout.
    release.notify_waiters();
    let resp = tokio::time::timeout(Duration::from_secs(5), client_task)
        .await
        .expect("active session should finish")
        .unwrap();
    assert!(matches!(resp, DaemonResponse::Ok(_)));

    tokio::time::timeout(Duration::from_secs(5), server_handle)
        .await
        .expect("server should exit cleanly after SIGTERM drain")
        .unwrap()
        .unwrap();

    assert!(
        !socket_path.exists(),
        "Unix socket file must be deleted after SIGTERM"
    );

    let _ = std::fs::remove_file(&journal_path);
    let _ = std::fs::remove_file(format!("{}-wal", journal_path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", journal_path.display()));
    let _ = std::fs::remove_file(&safety_plane_socket_path);
}
