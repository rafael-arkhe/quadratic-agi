use arkhe_jules_core::{
    canonical_framed_session_parameters, wrap_untrusted_prompt, ApprovalSubmission, ContentHash,
    DaemonRequest, DaemonResponse, Did, ExecutedTestSummary, RequestIdentity, RunSessionRequest,
    SessionAttestationQuote, Timestamp, VerificationBundle, WorkIntent, WorkIntentType,
    MAX_IPC_FRAME_BYTES,
};
use arkhe_jules_daemon::{
    approval_evidence_hash, bind_restricted_unix_listener, derive_request_identity, read_frame,
    run_unix_server, write_frame, AsyncSafetyPlane, AsyncSqliteJournal, CreatedSession,
    DaemonService, ExecutedSession, PeerAuthPolicy, RemoteSessionStatus, SessionExecutionError,
    SessionExecutor, UnixSafetyPlaneClient, DEFAULT_SAFETY_PLANE_TIMEOUT,
};
use arkhe_jules_kernel::{
    approval_signing_payload, DispatchPermit, SignerRole, TrustRootKeyEntry, TrustRootManifest,
};
use arkhe_jules_safety_sidecar::classifier::PinnedSemanticClassifier;
use arkhe_jules_safety_sidecar::{
    bind_sidecar_unix_listener, default_model_weights_hash, run_sidecar_unix_server,
    PeerAuthPolicy as SidecarPeerAuthPolicy, SafetyEpochLease, SafetyEpochLeaseVerifier,
    SafetyPlaneSidecar, SharedMemoryLeaseBus, DEFAULT_MAX_CLOCK_SKEW_SECS,
    SAFETY_EPOCH_LEASE_VERSION,
};
use arkhe_jules_verifier::{DiffVerifier, VerificationRequest, VerifierError};
use arkhe_jules_worker::{
    JulesTestResult, SignedDigest, WorkerSigner, WorkerSignerError, JULES_MODULE_ID,
};
use async_trait::async_trait;
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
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
            workload_id: ContentHash::hash(b"shutdown-verifier-workload-v1"),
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

fn signed_attestation(session_name: &str, diff: &str, verifier_key: &SigningKey) -> String {
    let mut quote = SessionAttestationQuote {
        session_name: session_name.to_string(),
        provider: "jules-mock-tee".into(),
        workload_id: ContentHash::hash(b"shutdown-session-workload-v1"),
        quote_digest: ContentHash::hash(format!("quote:{session_name}").as_bytes()),
        diff_digest: ContentHash::hash(diff.as_bytes()),
        issued_at: Timestamp::now(),
        signer_key_id: VERIFIER_ID.into(),
        signature_hex: String::new(),
    };
    let payload = quote.signing_payload().unwrap();
    let sig = verifier_key.sign(payload.as_bytes());
    quote.signature_hex = hex::encode(sig.to_bytes());
    quote.canonical_json().unwrap()
}

fn write_nominal_lease(lease_path: &std::path::Path, key_id: &str, lease_key: &SigningKey) {
    let now = Timestamp::now().0 as u64;
    let mut lease = SafetyEpochLease {
        version: SAFETY_EPOCH_LEASE_VERSION,
        epoch_id: 1,
        juno_block_height: 1_000,
        juno_block_time_secs: now,
        juno_block_hash: "juno_hash_sigterm_test".into(),
        evm_proof_hash: hex::encode(arkhe_jules_safety_sidecar::derive_evm_proof_hash(
            1_000,
            now,
            "juno_hash_sigterm_test",
        )),
        global_estop: false,
        safety_veto_active: false,
        local_estop_revoked: false,
        revocation_reason: None,
        issued_at_unix_secs: now,
        ttl_secs: 120,
        max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
        threshold: 1,
        signatures: Vec::new(),
    };
    lease.sign_with(key_id, lease_key);
    SharedMemoryLeaseBus::new(lease_path)
        .write_lease(&lease)
        .expect("write signed safety epoch lease");
}

#[async_trait]
impl SessionExecutor for DelayedExecutor {
    async fn create_session(
        &self,
        _permit: &DispatchPermit,
        _prompt: &str,
        _repo: &str,
        _branch: &str,
    ) -> Result<CreatedSession, SessionExecutionError> {
        Ok(CreatedSession {
            session_name: "sessions/sigterm-1".into(),
            session_url: Some("https://jules.example/sessions/sigterm-1".into()),
        })
    }

    async fn wait_for_completion(
        &self,
        session_name: &str,
    ) -> Result<ExecutedSession, SessionExecutionError> {
        self.entered.notify_waiters();
        self.release.notified().await;
        let diff = "diff --git a/a b/a\n+ok\n".to_string();
        let attestation = signed_attestation(session_name, &diff, &self.verifier_key);
        Ok(ExecutedSession {
            session_name: session_name.to_string(),
            plan: serde_json::json!({"plan": "ok"}),
            diff,
            diff_source: "mock".into(),
            tests: vec![JulesTestResult {
                command: "cargo test".into(),
                stdout: "ok".into(),
                stderr: String::new(),
                exit_code: 0,
            }],
            vm_attestation: Some(attestation),
            completed_at: Timestamp::from_secs(1_700_000_050),
        })
    }

    async fn poll_session(
        &self,
        session_name: &str,
    ) -> Result<RemoteSessionStatus, SessionExecutionError> {
        let diff = "diff --git a/a b/a\n+ok\n".to_string();
        let attestation = signed_attestation(session_name, &diff, &self.verifier_key);
        Ok(RemoteSessionStatus::Completed(ExecutedSession {
            session_name: session_name.to_string(),
            plan: serde_json::json!({"plan": "ok"}),
            diff,
            diff_source: "mock".into(),
            tests: vec![],
            vm_attestation: Some(attestation),
            completed_at: Timestamp::from_secs(1_700_000_050),
        }))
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
    let sp_dir = std::env::temp_dir().join(format!("{unique}-sp"));
    std::fs::create_dir_all(&sp_dir).unwrap();
    let safety_plane_socket_path = sp_dir.join("safety-plane.sock");
    let lease_path = sp_dir.join("safety-epoch-lease.json");

    let root_key = SigningKey::from_bytes(&[11u8; 32]);
    let approver_key = SigningKey::from_bytes(&[22u8; 32]);
    let worker_key = SigningKey::from_bytes(&[33u8; 32]);
    let verifier_key = SigningKey::from_bytes(&[44u8; 32]);
    let safety_plane_key = SigningKey::from_bytes(&[55u8; 32]);
    let lease_key = SigningKey::from_bytes(&[66u8; 32]);
    let policy_digest = ContentHash::hash(b"v1");

    write_nominal_lease(&lease_path, "juno-validator-sigterm-1", &lease_key);
    let lease_verifier = Arc::new(
        SafetyEpochLeaseVerifier::with_single_key(
            "juno-validator-sigterm-1",
            lease_key.verifying_key(),
        )
        .with_bus(SharedMemoryLeaseBus::new(&lease_path)),
    );
    let sidecar = Arc::new(SafetyPlaneSidecar::new(
        SAFETY_PLANE_ID,
        safety_plane_key.clone(),
        PinnedSemanticClassifier::load_default().unwrap(),
        60,
        lease_verifier,
    ));

    let sp_listener = bind_sidecar_unix_listener(&safety_plane_socket_path).unwrap();
    let sp_auth = Arc::new(SidecarPeerAuthPolicy::current_process_uid().unwrap());
    let _sidecar_server = tokio::spawn(run_sidecar_unix_server(
        sp_listener,
        sidecar.clone(),
        sp_auth,
    ));
    let expected_workload_id = sidecar.workload_id();
    let safety_plane: Arc<dyn AsyncSafetyPlane> = Arc::new(
        UnixSafetyPlaneClient::new(&safety_plane_socket_path, DEFAULT_SAFETY_PLANE_TIMEOUT)
            .with_expected_workload_id(expected_workload_id)
            .unwrap(),
    );

    let manifest = TrustRootManifest::sign_with_workload_id(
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
        default_model_weights_hash(),
        expected_workload_id,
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
    let diff_verifier = Arc::new(MockDiffVerifier { verifier_key });
    let journal = Arc::new(AsyncSqliteJournal::open(&journal_path).unwrap());
    let service = Arc::new(
        DaemonService::try_new(
            &manifest,
            &root_key.verifying_key(),
            policy_digest,
            journal,
            Arc::new(MockKmsSigner { key: worker_key }),
            executor,
            Some(safety_plane),
        )
        .await
        .unwrap()
        .with_diff_verifier(diff_verifier),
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
    let request_identity = derive_request_identity(None, &parameters);
    let intent = WorkIntent {
        requested_by: Did("did:arkhe:user".into()),
        intent_type: WorkIntentType::RunJulesSession,
        target: ContentHash::hash(repo.as_bytes()),
        parameters,
        context: vec![],
        request_identity: RequestIdentity(request_identity),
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
            idempotency_key: None,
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
    assert!(matches!(resp, DaemonResponse::Ok(_)), "got {resp:?}");

    tokio::time::timeout(Duration::from_secs(5), server_handle)
        .await
        .expect("server should exit cleanly after SIGTERM drain")
        .unwrap()
        .unwrap();

    assert!(
        !socket_path.exists(),
        "Unix socket file must be deleted after SIGTERM"
    );

    let _ = std::fs::remove_file(&lease_path);
    let _ = std::fs::remove_file(&safety_plane_socket_path);
    let _ = std::fs::remove_file(&journal_path);
    let _ = std::fs::remove_file(format!("{}-wal", journal_path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", journal_path.display()));
}
