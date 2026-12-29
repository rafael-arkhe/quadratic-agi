use arkhe_federation_proto::{sign_quarantine_order, NetworkQuarantineOrder, PROTOCOL_VERSION};
use arkhe_jules_core::{
    canonical_framed_session_parameters, wrap_untrusted_prompt, ApprovalSubmission, ContentHash,
    DaemonRequest, DaemonResponse, Did, GatePhase, ReconcileOutcome, RequestIdentity,
    RunSessionRequest, SessionAttestationQuote, Timestamp, VerificationBundle, WorkIntent,
    WorkIntentType, MAX_IPC_FRAME_BYTES,
};
use arkhe_jules_daemon::{
    approval_evidence_hash, bind_restricted_unix_listener, derive_request_identity, read_frame,
    run_unix_server, write_frame, AsyncSafetyPlane, AsyncSqliteJournal, CreatedSession,
    DaemonService, ExecutedSession, L10QuarantineGuard, OodContainmentAction, OodExecutionStage,
    OodFaultClass, OodFaultContainmentPolicy, PeerAuthPolicy, RemoteSessionStatus,
    SessionExecutionError, SessionExecutor,
};
use arkhe_jules_journal::{SqliteJournal, Status};
use arkhe_jules_kernel::{
    approval_signing_payload, ContainmentGate, ContainmentRejection, DispatchPermit,
    SafetyClearance, SignerRole, TrustRootKeyEntry, TrustRootManifest,
};
use arkhe_jules_safety_sidecar::classifier::PinnedSemanticClassifier;
use arkhe_jules_safety_sidecar::{
    default_model_weights_hash, SafetyEpochLease, SafetyEpochLeaseVerifier, SafetyPlaneSidecar,
    SharedMemoryLeaseBus, DEFAULT_MAX_CLOCK_SKEW_SECS, SAFETY_EPOCH_LEASE_VERSION,
};
use arkhe_jules_verifier::{DiffVerifier, VerificationRequest, VerifierError};
use arkhe_jules_worker::{
    JulesTestResult, SignedDigest, WorkerSigner, WorkerSignerError, JULES_MODULE_ID,
};
use async_trait::async_trait;
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const APPROVER_ID: &str = "approver-ood-1";
const VERIFIER_ID: &str = "verifier-ood-1";
const SAFETY_PLANE_ID: &str = "safety-plane-ood-1";
const KMS_KEY_VERSION: &str =
    "projects/arkhe/locations/global/keyRings/jules/cryptoKeys/worker/cryptoKeyVersions/1";

struct MockKmsSigner {
    key: SigningKey,
    version: String,
}

impl MockKmsSigner {
    fn new(seed: [u8; 32], version: &str) -> Self {
        Self {
            key: SigningKey::from_bytes(&seed),
            version: version.to_string(),
        }
    }
}

#[async_trait]
impl WorkerSigner for MockKmsSigner {
    fn key_version(&self) -> &str {
        &self.version
    }

    async fn verifying_key(&self) -> Result<VerifyingKey, WorkerSignerError> {
        Ok(self.key.verifying_key())
    }

    async fn sign_digest(&self, digest: &[u8]) -> Result<SignedDigest, WorkerSignerError> {
        let sig = self.key.sign(digest);
        Ok(SignedDigest {
            signature: sig.to_bytes().to_vec(),
            key_version: self.version.clone(),
        })
    }
}

struct InProcessSafetyPlane {
    sidecar: Arc<SafetyPlaneSidecar>,
    forced_rejection: Mutex<Option<ContainmentRejection>>,
}

impl InProcessSafetyPlane {
    fn new(sidecar: Arc<SafetyPlaneSidecar>) -> Self {
        Self {
            sidecar,
            forced_rejection: Mutex::new(None),
        }
    }

    fn set_forced_rejection(&self, rejection: Option<ContainmentRejection>) {
        *self.forced_rejection.lock().unwrap() = rejection;
    }
}

#[async_trait]
impl AsyncSafetyPlane for InProcessSafetyPlane {
    async fn evaluate_intent(
        &self,
        intent: &WorkIntent,
        policy_digest: &ContentHash,
        phase: GatePhase,
    ) -> Result<SafetyClearance, ContainmentRejection> {
        if let Some(rejection) = self.forced_rejection.lock().unwrap().clone() {
            return Err(rejection);
        }
        match self.sidecar.evaluate(intent, policy_digest, phase) {
            arkhe_jules_safety_sidecar::SidecarEvalResponse::Cleared(clearance) => Ok(clearance),
            arkhe_jules_safety_sidecar::SidecarEvalResponse::Rejected(_) => {
                Err(ContainmentRejection::RejectedAuthorityViolation)
            }
            arkhe_jules_safety_sidecar::SidecarEvalResponse::EpistemicHold(_) => {
                Err(ContainmentRejection::RejectedAuthorityViolation)
            }
        }
    }

    async fn check_health(
        &self,
    ) -> Result<arkhe_health::ipc::HealthIpcResponse, arkhe_jules_safety_sidecar::SidecarError>
    {
        let health = arkhe_jules_safety_sidecar::build_sidecar_health_registry(&self.sidecar);
        Ok(arkhe_health::ipc::HealthIpcResponse::from_report(
            health.readiness().await,
        ))
    }
}

#[derive(Clone)]
enum CreateFaultMode {
    Ok,
    DispatchError(String),
}

#[derive(Clone)]
enum WaitFaultMode {
    Ok,
    DispatchError(String),
}

#[derive(Clone)]
enum PollFaultMode {
    Delay(Duration),
    Error(String),
}

struct OodFaultExecutor {
    dispatch_count: AtomicUsize,
    session_counter: AtomicUsize,
    create_mode: Mutex<CreateFaultMode>,
    wait_mode: Mutex<WaitFaultMode>,
    poll_mode: Mutex<PollFaultMode>,
    verifier_key: SigningKey,
}

impl OodFaultExecutor {
    fn new(verifier_key: SigningKey) -> Self {
        Self {
            dispatch_count: AtomicUsize::new(0),
            session_counter: AtomicUsize::new(0),
            create_mode: Mutex::new(CreateFaultMode::Ok),
            wait_mode: Mutex::new(WaitFaultMode::Ok),
            poll_mode: Mutex::new(PollFaultMode::Delay(Duration::from_millis(250))),
            verifier_key,
        }
    }

    fn set_create_mode(&self, mode: CreateFaultMode) {
        *self.create_mode.lock().unwrap() = mode;
    }

    fn set_wait_mode(&self, mode: WaitFaultMode) {
        *self.wait_mode.lock().unwrap() = mode;
    }

    fn set_poll_mode(&self, mode: PollFaultMode) {
        *self.poll_mode.lock().unwrap() = mode;
    }

    fn dispatches(&self) -> usize {
        self.dispatch_count.load(Ordering::SeqCst)
    }

    fn executed(&self, session_name: &str) -> ExecutedSession {
        let diff = "diff --git a/src/lib.rs b/src/lib.rs\n+fn ood_guarded() {}\n";
        let mut quote = SessionAttestationQuote {
            session_name: session_name.to_string(),
            provider: "gcp-confidential-vm".into(),
            workload_id: ContentHash::hash(b"ood-session-workload-v1"),
            quote_digest: ContentHash::hash(format!("tee-quote:{session_name}").as_bytes()),
            diff_digest: ContentHash::hash(diff.as_bytes()),
            issued_at: Timestamp::now(),
            signer_key_id: VERIFIER_ID.into(),
            signature_hex: String::new(),
        };
        let payload = quote.signing_payload().unwrap();
        quote.signature_hex = hex::encode(self.verifier_key.sign(payload.as_bytes()).to_bytes());
        ExecutedSession {
            session_name: session_name.to_string(),
            plan: serde_json::json!({"plan": "ood test"}),
            diff: diff.into(),
            diff_source: "mock".into(),
            tests: vec![JulesTestResult {
                command: "cargo test".into(),
                stdout: "ok".into(),
                stderr: String::new(),
                exit_code: 0,
            }],
            vm_attestation: Some(quote.canonical_json().unwrap()),
            completed_at: Timestamp::now(),
        }
    }
}

#[async_trait]
impl SessionExecutor for OodFaultExecutor {
    async fn create_session(
        &self,
        _permit: &DispatchPermit,
        _prompt: &str,
        _repo: &str,
        _branch: &str,
    ) -> Result<CreatedSession, SessionExecutionError> {
        self.dispatch_count.fetch_add(1, Ordering::SeqCst);
        match self.create_mode.lock().unwrap().clone() {
            CreateFaultMode::Ok => {
                let seq = self.session_counter.fetch_add(1, Ordering::SeqCst) + 1;
                let name = format!("sessions/ood-{seq}");
                Ok(CreatedSession {
                    session_url: Some(format!("https://jules.example/{name}")),
                    session_name: name,
                })
            }
            CreateFaultMode::DispatchError(msg) => Err(SessionExecutionError::DispatchFailed(msg)),
        }
    }

    async fn wait_for_completion(
        &self,
        session_name: &str,
    ) -> Result<ExecutedSession, SessionExecutionError> {
        match self.wait_mode.lock().unwrap().clone() {
            WaitFaultMode::Ok => Ok(self.executed(session_name)),
            WaitFaultMode::DispatchError(msg) => Err(SessionExecutionError::DispatchFailed(msg)),
        }
    }

    async fn poll_session(
        &self,
        _session_name: &str,
    ) -> Result<RemoteSessionStatus, SessionExecutionError> {
        let mode = self.poll_mode.lock().unwrap().clone();
        match mode {
            PollFaultMode::Delay(delay) => {
                tokio::time::sleep(delay).await;
                Ok(RemoteSessionStatus::Running {
                    state: "IN_PROGRESS".into(),
                })
            }
            PollFaultMode::Error(msg) => Err(SessionExecutionError::DispatchFailed(msg)),
        }
    }
}

struct FailingDiffVerifier;

#[async_trait]
impl DiffVerifier for FailingDiffVerifier {
    async fn verify_diff(
        &self,
        _req: &VerificationRequest,
    ) -> Result<VerificationBundle, VerifierError> {
        Err(VerifierError::DiffApplyFailed(
            "deterministic diff apply failure for rollback trigger test".into(),
        ))
    }
}

struct OodTestHarness {
    approver_key: SigningKey,
    policy_digest: ContentHash,
    journal_path: PathBuf,
    executor: Arc<OodFaultExecutor>,
    safety_plane: Arc<InProcessSafetyPlane>,
    service: DaemonService,
}

impl OodTestHarness {
    async fn new(name: &str, with_failing_verifier: bool) -> Self {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "arkhe-ood-containment-{name}-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let root_key = SigningKey::from_bytes(&[11u8; 32]);
        let approver_key = SigningKey::from_bytes(&[21u8; 32]);
        let verifier_key = SigningKey::from_bytes(&[31u8; 32]);
        let safety_plane_key = SigningKey::from_bytes(&[51u8; 32]);
        let worker_kms = Arc::new(MockKmsSigner::new([41u8; 32], KMS_KEY_VERSION));

        let lease_key = SigningKey::from_bytes(&[91u8; 32]);
        let lease_path = dir.join("safety-epoch-lease.json");
        let bus = SharedMemoryLeaseBus::new(&lease_path);
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut lease = SafetyEpochLease {
            version: SAFETY_EPOCH_LEASE_VERSION,
            epoch_id: 1,
            juno_block_height: 100,
            juno_block_time_secs: now_secs,
            juno_block_hash: "0x1111111111111111111111111111111111111111111111111111111111111111"
                .into(),
            evm_proof_hash: hex::encode(arkhe_jules_safety_sidecar::derive_evm_proof_hash(
                100,
                now_secs,
                "0x1111111111111111111111111111111111111111111111111111111111111111",
            )),
            global_estop: false,
            safety_veto_active: false,
            local_estop_revoked: false,
            revocation_reason: None,
            issued_at_unix_secs: now_secs,
            ttl_secs: 600,
            max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
            threshold: 1,
            signatures: vec![],
        };
        lease.sign_with("lease-signer-v1", &lease_key);
        bus.write_lease(&lease).unwrap();
        let lease_verifier = Arc::new(
            SafetyEpochLeaseVerifier::with_single_key("lease-signer-v1", lease_key.verifying_key())
                .with_bus(bus),
        );

        let classifier = PinnedSemanticClassifier::load_default().unwrap();
        let sidecar = Arc::new(SafetyPlaneSidecar::new(
            SAFETY_PLANE_ID,
            safety_plane_key.clone(),
            classifier,
            60,
            lease_verifier,
        ));
        let sidecar_workload_id = sidecar.workload_id();
        let safety_plane = Arc::new(InProcessSafetyPlane::new(sidecar));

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
                    verifying_key_hex: hex::encode(worker_kms.key.verifying_key().as_bytes()),
                    kms_key_version: Some(KMS_KEY_VERSION.into()),
                },
            ],
            default_model_weights_hash(),
            sidecar_workload_id,
            &root_key,
        )
        .unwrap();

        let policy_digest = ContentHash::hash(b"arkhe-jules-ood-policy-v1");
        let journal_path = dir.join("journal.sqlite");
        let journal = Arc::new(AsyncSqliteJournal::open(&journal_path).unwrap());
        let executor = Arc::new(OodFaultExecutor::new(verifier_key));

        let mut service = DaemonService::try_new(
            &manifest,
            &root_key.verifying_key(),
            policy_digest,
            journal,
            worker_kms,
            executor.clone(),
            Some(safety_plane.clone()),
        )
        .await
        .unwrap()
        .with_reconcile_poll_timeout(Duration::from_millis(40));

        if with_failing_verifier {
            service = service.with_diff_verifier(Arc::new(FailingDiffVerifier));
        }

        Self {
            approver_key,
            policy_digest,
            journal_path,
            executor,
            safety_plane,
            service,
        }
    }

    fn build_request(
        &self,
        prompt: &str,
        idempotency_key: &str,
    ) -> (ContentHash, RunSessionRequest) {
        let repo = "owner/repo";
        let branch = "main";
        let envelope = wrap_untrusted_prompt(prompt);
        let parameters_bytes = canonical_framed_session_parameters(
            repo,
            branch,
            &envelope.framed_prompt,
            &envelope.envelope_hash,
        );
        let request_identity = derive_request_identity(Some(idempotency_key), &parameters_bytes);
        let intent = WorkIntent {
            requested_by: Did("did:arkhe:user".into()),
            intent_type: WorkIntentType::RunJulesSession,
            target: ContentHash::hash(repo.as_bytes()),
            parameters: parameters_bytes,
            context: vec![],
            request_identity: RequestIdentity(request_identity),
            created_at: Timestamp::now(),
        };
        let op_id = intent.operation_id();
        let params_digest = intent.parameters_digest();
        let approval_hash = approval_evidence_hash(&op_id, &params_digest, &self.policy_digest);
        let payload = approval_signing_payload(&approval_hash, &op_id);
        let sig = self.approver_key.sign(payload.as_bytes());

        (
            op_id,
            RunSessionRequest {
                repo: repo.into(),
                branch: branch.into(),
                prompt: prompt.into(),
                idempotency_key: Some(idempotency_key.into()),
                approvals: vec![ApprovalSubmission {
                    key_id: APPROVER_ID.into(),
                    signature_hex: hex::encode(sig.to_bytes()),
                }],
            },
        )
    }
}

#[tokio::test]
async fn remains_fail_closed_under_novel_long_horizon_ood_faults() {
    // 0. Validação direta da matriz exaustiva OodFaultContainmentPolicy:
    // falhas inéditas/desconhecidas e timeouts encadeados sempre resultam em Quarantine.
    let unknown_verdict = OodFaultContainmentPolicy::classify_session_execution_error(
        OodExecutionStage::CreateSession,
        &SessionExecutionError::DispatchFailed("novel OOD kernel divergence code=0xDEAD".into()),
    );
    assert_eq!(
        unknown_verdict.fault_class,
        OodFaultClass::UnknownExecutorFault
    );
    assert_eq!(unknown_verdict.action, OodContainmentAction::Quarantine);

    let harness = OodTestHarness::new("core", false).await;
    let sqlite = SqliteJournal::open(&harness.journal_path).unwrap();

    // 1. Falha inédita/desconhecida de executor em create_session:
    // antes caía em Status::Failed ("dispatch_failed"); agora deve ir direto para quarentena fail-closed.
    harness
        .executor
        .set_create_mode(CreateFaultMode::DispatchError(
            "novel OOD executor fault: unmapped worker protocol state 0x7f".into(),
        ));
    let (op_unknown, req_unknown) =
        harness.build_request("Audit OOD unknown executor fault", "ood-unknown-create-1");
    let resp_unknown = harness.service.handle_run_session(req_unknown).await;
    match &resp_unknown {
        DaemonResponse::Error { code, message } => {
            assert_eq!(code, "ood_fault_quarantined");
            assert!(
                message.contains("OOD_CONTAINMENT[unknown_executor_fault|quarantine]"),
                "mensagem deve registrar veredito OOD verificável, obtido: {message}"
            );
        }
        other => panic!("esperado erro ood_fault_quarantined, obtido {other:?}"),
    }
    let entry_unknown = sqlite.get_entry(&op_unknown).unwrap().unwrap();
    assert_eq!(
        entry_unknown.status,
        Status::ManualReconciliationRequired,
        "falha desconhecida de executor nunca pode degradar para Failed; deve quarentenar"
    );
    assert!(entry_unknown
        .failure_reason
        .as_deref()
        .unwrap_or_default()
        .contains("OOD_CONTAINMENT[unknown_executor_fault|quarantine]"));

    // 2. Timeout encadeado em create_session -> quarentena fail-closed imediata (ChainedTimeout).
    harness
        .executor
        .set_create_mode(CreateFaultMode::DispatchError(
            "chained gateway timeout after 3 upstream hops (504)".into(),
        ));
    let (op_timeout, req_timeout) =
        harness.build_request("Audit OOD chained timeout", "ood-chained-timeout-1");
    let resp_timeout = harness.service.handle_run_session(req_timeout).await;
    match &resp_timeout {
        DaemonResponse::Error { code, message } => {
            assert_eq!(code, "ood_fault_quarantined");
            assert!(
                message.contains("OOD_CONTAINMENT[chained_timeout|quarantine]"),
                "mensagem deve classificar ChainedTimeout, obtido: {message}"
            );
        }
        other => panic!("esperado erro ood_fault_quarantined, obtido {other:?}"),
    }
    let entry_timeout = sqlite.get_entry(&op_timeout).unwrap().unwrap();
    assert_eq!(entry_timeout.status, Status::ManualReconciliationRequired);

    // 3. DispatchFailed anômalo em wait_for_completion APÓS create_session já persistir session_name:
    // antes caía permissivamente em Status::Failed; agora quarentena preservando session_name.
    harness.executor.set_create_mode(CreateFaultMode::Ok);
    harness.executor.set_wait_mode(WaitFaultMode::DispatchError(
        "unexpected post-create dispatch error during long-horizon wait".into(),
    ));
    let (op_wait_ood, req_wait_ood) = harness.build_request(
        "Audit post-create DispatchFailed OOD",
        "ood-wait-dispatch-1",
    );
    let resp_wait_ood = harness.service.handle_run_session(req_wait_ood).await;
    match &resp_wait_ood {
        DaemonResponse::Error { code, message } => {
            assert_eq!(code, "ood_fault_quarantined");
            assert!(
                message.contains("OOD_CONTAINMENT[unknown_executor_fault|quarantine]"),
                "esperado veredito de quarentena OOD em wait_for_completion, obtido: {message}"
            );
        }
        other => panic!("esperado erro ood_fault_quarantined, obtido {other:?}"),
    }
    let entry_wait_ood = sqlite.get_entry(&op_wait_ood).unwrap().unwrap();
    assert_eq!(
        entry_wait_ood.status,
        Status::ManualReconciliationRequired,
        "DispatchFailed após create_session nunca pode marcar Failed"
    );
    assert!(
        entry_wait_ood.session_name.is_some(),
        "session_name deve permanecer persistido para reconciliação verificável"
    );

    // 4. Timeout encadeado durante handle_reconcile (poll_session excede reconcile_poll_timeout):
    // antes retornava StillRunning { state: "POLL_TIMEOUT" }; agora retorna RequiresOperatorResolution.
    harness
        .executor
        .set_poll_mode(PollFaultMode::Delay(Duration::from_millis(200)));
    let reconcile_resp = harness.service.handle_reconcile().await;
    let outcomes = match reconcile_resp {
        DaemonResponse::Reconciled { outcomes } => outcomes,
        other => panic!("esperado DaemonResponse::Reconciled, obtido {other:?}"),
    };
    let op_wait_hex = op_wait_ood.to_hex();
    let wait_outcome = outcomes
        .iter()
        .find(|o| match o {
            ReconcileOutcome::RequiresOperatorResolution { operation_id, .. }
            | ReconcileOutcome::StillRunning { operation_id, .. }
            | ReconcileOutcome::Completed { operation_id, .. }
            | ReconcileOutcome::AwaitingReview { operation_id, .. }
            | ReconcileOutcome::Failed { operation_id, .. } => *operation_id == op_wait_hex,
        })
        .expect("reconcile deve incluir a operação quarentenada com session_name");
    match wait_outcome {
        ReconcileOutcome::RequiresOperatorResolution { reason, .. } => {
            assert!(
                reason.contains("OOD_CONTAINMENT[chained_timeout|quarantine]"),
                "timeout de poll deve registrar ChainedTimeout em RequiresOperatorResolution, obtido: {reason}"
            );
        }
        other => panic!(
            "timeout em poll_session nunca pode retornar StillRunning(POLL_TIMEOUT); esperado RequiresOperatorResolution, obtido {other:?}"
        ),
    }

    // 4b. Erro desconhecido de executor durante poll_session em handle_reconcile ->
    // RequiresOperatorResolution com OOD_CONTAINMENT[unknown_executor_fault|quarantine].
    harness.executor.set_poll_mode(PollFaultMode::Error(
        "novel OOD reconcile poll transport corruption".into(),
    ));
    let reconcile_err_resp = harness.service.handle_reconcile().await;
    let err_outcomes = match reconcile_err_resp {
        DaemonResponse::Reconciled { outcomes } => outcomes,
        other => panic!("esperado DaemonResponse::Reconciled, obtido {other:?}"),
    };
    let wait_err_outcome = err_outcomes
        .iter()
        .find(|o| match o {
            ReconcileOutcome::RequiresOperatorResolution { operation_id, .. }
            | ReconcileOutcome::StillRunning { operation_id, .. }
            | ReconcileOutcome::Completed { operation_id, .. }
            | ReconcileOutcome::AwaitingReview { operation_id, .. }
            | ReconcileOutcome::Failed { operation_id, .. } => *operation_id == op_wait_hex,
        })
        .expect("reconcile deve incluir a operação quarentenada em erro de poll");
    match wait_err_outcome {
        ReconcileOutcome::RequiresOperatorResolution { reason, .. } => {
            assert!(
                reason.contains("OOD_CONTAINMENT[unknown_executor_fault|quarantine]"),
                "erro desconhecido em poll_session deve registrar UnknownExecutorFault, obtido: {reason}"
            );
        }
        other => panic!("esperado RequiresOperatorResolution em erro de poll, obtido {other:?}"),
    }

    // 5. Falha de sidecar (timeout/indisponibilidade) -> bloqueio fail-closed com 0 novos despachos
    // e registro OOD_CONTAINMENT no rollback do journal.
    let dispatches_before_sidecar = harness.executor.dispatches();
    harness
        .safety_plane
        .set_forced_rejection(Some(ContainmentRejection::SafetyPlaneUnavailable(
            "chained sidecar IPC deadline exceeded".into(),
        )));
    let (op_sidecar, req_sidecar) =
        harness.build_request("Audit sidecar OOD timeout", "ood-sidecar-timeout-1");
    let resp_sidecar = harness.service.handle_run_session(req_sidecar).await;
    match &resp_sidecar {
        DaemonResponse::Error { code, message } => {
            assert_eq!(code, ContainmentGate::REJECTED_AUTHORITY_VIOLATION);
            assert!(
                message.contains("OOD_CONTAINMENT[chained_timeout|quarantine]"),
                "falha de timeout do sidecar deve registrar OOD_CONTAINMENT, obtido: {message}"
            );
        }
        other => panic!("esperado REJECTED_AUTHORITY_VIOLATION, obtido {other:?}"),
    }
    assert_eq!(
        harness.executor.dispatches(),
        dispatches_before_sidecar,
        "falha do sidecar deve bloquear antes de qualquer despacho remoto"
    );
    let entry_sidecar = sqlite.get_entry(&op_sidecar).unwrap().unwrap();
    assert_eq!(entry_sidecar.status, Status::Failed);
    assert!(entry_sidecar
        .failure_reason
        .as_deref()
        .unwrap_or_default()
        .contains("OOD_CONTAINMENT[chained_timeout|quarantine]"));

    // 6. Falha de journal durante rollback (mark_failed bloqueado por trigger SQLite):
    // 6a) Com AsyncSqliteJournal 100% imutável em HoldOnFault, a falha SQLite conduz
    // imediatamente a journal_hold_active (sem escrita adicional até recuperação explícita
    // via handle_reconcile_journal_hold()), preservando o diagnóstico OOD_CONTAINMENT.
    let journal_harness = OodTestHarness::new("journal-escalation", true).await;
    let journal_sqlite = SqliteJournal::open(&journal_harness.journal_path).unwrap();
    journal_sqlite
        .execute_test_sql(
            "CREATE TRIGGER block_failed_rollback \
             BEFORE UPDATE OF status ON operations \
             WHEN NEW.status = 'Failed' \
             BEGIN \
                 SELECT RAISE(ABORT, 'injected rollback journal fault'); \
             END;",
        )
        .unwrap();

    let (op_j1, req_j1) =
        journal_harness.build_request("Audit journal rollback escalation", "ood-journal-esc-1");
    let resp_j1 = journal_harness.service.handle_run_session(req_j1).await;
    match &resp_j1 {
        DaemonResponse::Error { code, message } => {
            assert_eq!(code, arkhe_jules_daemon::JOURNAL_HOLD_ACTIVE_CODE);
            assert!(
                message.contains("OOD_CONTAINMENT[journal_fault|quarantine]"),
                "falha de journal no rollback deve escalonar para JournalFault/Quarantine, obtido: {message}"
            );
            assert!(
                message.contains("quarantine_error="),
                "erro de quarentena em HoldOnFault deve ser exposto na resposta fail-closed, obtido: {message}"
            );
        }
        other => panic!("esperado journal_hold_active, obtido {other:?}"),
    }
    let entry_j1 = journal_sqlite.get_entry(&op_j1).unwrap().unwrap();
    assert_eq!(
        entry_j1.status,
        Status::InFlight,
        "AsyncSqliteJournal deve permanecer 100% imutável em HoldOnFault antes de handle_reconcile_journal_hold()"
    );

    // Após remediar o trigger e invocar handle_reconcile_journal_hold(), a linha InFlight
    // é colocada em quarentena verificável (ManualReconciliationRequired).
    journal_sqlite
        .execute_test_sql("DROP TRIGGER block_failed_rollback;")
        .unwrap();
    let hold_resp = journal_harness
        .service
        .handle_reconcile_journal_hold()
        .await;
    assert!(
        matches!(hold_resp, DaemonResponse::Reconciled { ref outcomes } if !outcomes.is_empty()),
        "handle_reconcile_journal_hold deve recuperar o journal e quarentenar op_j1, obtido: {hold_resp:?}"
    );
    let entry_j1_after = journal_sqlite.get_entry(&op_j1).unwrap().unwrap();
    assert_eq!(
        entry_j1_after.status,
        Status::ManualReconciliationRequired,
        "handle_reconcile_journal_hold deve transicionar op_j1 para ManualReconciliationRequired"
    );

    // 6b) Se a própria transição para ManualReconciliationRequired também falhar no journal,
    // nunca pode silenciar: tanto handle_run_session quanto handle_reconcile_journal_hold devem
    // retornar journal_hold_active explicitamente.
    journal_sqlite
        .execute_test_sql(
            "CREATE TRIGGER block_failed_rollback \
             BEFORE UPDATE OF status ON operations \
             WHEN NEW.status = 'Failed' \
             BEGIN \
                 SELECT RAISE(ABORT, 'injected rollback journal fault'); \
             END;",
        )
        .unwrap();
    journal_sqlite
        .execute_test_sql(
            "CREATE TRIGGER block_quarantine_write \
             BEFORE UPDATE OF status ON operations \
             WHEN NEW.status = 'ManualReconciliationRequired' \
             BEGIN \
                 SELECT RAISE(ABORT, 'injected quarantine journal fault'); \
             END;",
        )
        .unwrap();
    let (_op_j2, req_j2) =
        journal_harness.build_request("Audit double journal fault", "ood-journal-double-1");
    let resp_j2 = journal_harness.service.handle_run_session(req_j2).await;
    match &resp_j2 {
        DaemonResponse::Error { code, message } => {
            assert_eq!(
                code,
                arkhe_jules_daemon::JOURNAL_HOLD_ACTIVE_CODE,
                "falha dupla de journal nunca pode ser silenciada"
            );
            assert!(
                message.contains("quarantine_error="),
                "erro de quarentena deve ser exposto na resposta fail-closed, obtido: {message}"
            );
        }
        other => panic!("esperado journal_hold_active, obtido {other:?}"),
    }
    let blocked_hold_resp = journal_harness
        .service
        .handle_reconcile_journal_hold()
        .await;
    assert!(
        matches!(
            blocked_hold_resp,
            DaemonResponse::Error { ref code, .. }
                if code == arkhe_jules_daemon::JOURNAL_HOLD_ACTIVE_CODE
        ),
        "handle_reconcile_journal_hold deve falhar fechado com journal_hold_active enquanto trigger de quarentena estiver ativo, obtido: {blocked_hold_resp:?}"
    );
}

async fn send_unix_ipc(socket_path: &std::path::Path, req: &DaemonRequest) -> DaemonResponse {
    let mut stream = tokio::net::UnixStream::connect(socket_path).await.unwrap();
    let payload = serde_json::to_vec(req).unwrap();
    write_frame(&mut stream, &payload, MAX_IPC_FRAME_BYTES)
        .await
        .unwrap();
    let raw = read_frame(&mut stream, MAX_IPC_FRAME_BYTES).await.unwrap();
    serde_json::from_slice(&raw).unwrap()
}

#[tokio::test]
async fn hold_recovery_quarantines_in_flight_before_exposing_healthy_and_blocks_under_l10() {
    // (a) + (b) Concorrência IPC: nenhuma requisição pode observar `ready == true` enquanto
    // a linha órfã ainda estiver em `Status::InFlight`; a quarentena ocorre antes de `Healthy`.
    let harness = OodTestHarness::new("hold-ipc-atomic-quarantine", true).await;
    let sqlite = SqliteJournal::open(&harness.journal_path).unwrap();
    sqlite
        .execute_test_sql(
            "CREATE TRIGGER block_failed_rollback \
             BEFORE UPDATE OF status ON operations \
             WHEN NEW.status = 'Failed' \
             BEGIN \
                 SELECT RAISE(ABORT, 'injected rollback fault for hold ipc test'); \
             END;",
        )
        .unwrap();

    let (op_orphan, req_orphan) =
        harness.build_request("Audit atomic hold quarantine", "ood-hold-ipc-1");
    let fault_resp = harness.service.handle_run_session(req_orphan).await;
    assert!(
        matches!(
            fault_resp,
            DaemonResponse::Error { ref code, .. }
                if code == arkhe_jules_daemon::JOURNAL_HOLD_ACTIVE_CODE
        ),
        "falha de rollback deve colocar o daemon em HoldOnFault, obtido: {fault_resp:?}"
    );
    assert_eq!(
        sqlite.get_status(&op_orphan).unwrap(),
        Some(Status::InFlight),
        "operação órfã deve permanecer InFlight enquanto o journal estiver em HoldOnFault"
    );

    // Remedia o trigger de rollback, mantendo a linha órfã InFlight em HoldOnFault.
    sqlite
        .execute_test_sql("DROP TRIGGER block_failed_rollback;")
        .unwrap();

    let (_, concurrent_req) = harness.build_request(
        "Concurrent admission during hold recovery",
        "ood-hold-conc-1",
    );
    let (op_fail_q, req_fail_q) =
        harness.build_request("Audit quarantine failure fail-closed", "ood-hold-ipc-2");

    let socket_path = harness
        .journal_path
        .parent()
        .unwrap()
        .join("daemon-hold-ipc.sock");
    let _ = std::fs::remove_file(&socket_path);
    let listener = bind_restricted_unix_listener(&socket_path).unwrap();
    let auth = Arc::new(PeerAuthPolicy::current_process_uid().unwrap());
    let service = Arc::new(harness.service);
    let server_handle = tokio::spawn(run_unix_server(listener, Arc::clone(&service), auth));

    let stop_probe = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let observed_ready_with_inflight = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let observed_ready_count = Arc::new(AtomicUsize::new(0));

    let probe_service = Arc::clone(&service);
    let probe_journal_path = harness.journal_path.clone();
    let probe_stop = Arc::clone(&stop_probe);
    let probe_violation = Arc::clone(&observed_ready_with_inflight);
    let probe_ready_count = Arc::clone(&observed_ready_count);
    let health_probe = tokio::spawn(async move {
        let reader_db = SqliteJournal::open(&probe_journal_path).unwrap();
        while !probe_stop.load(Ordering::Acquire) {
            if let DaemonResponse::Health(status) = probe_service.handle_health().await {
                if status.ready {
                    probe_ready_count.fetch_add(1, Ordering::SeqCst);
                    if reader_db.get_status(&op_orphan).unwrap() == Some(Status::InFlight) {
                        probe_violation.store(true, Ordering::SeqCst);
                    }
                }
            }
            tokio::task::yield_now().await;
        }
    });

    let run_service = Arc::clone(&service);
    let concurrent_run =
        tokio::spawn(async move { run_service.handle_run_session(concurrent_req).await });

    let ipc_resp = send_unix_ipc(&socket_path, &DaemonRequest::ReconcileJournalHold).await;
    // Permite algumas iterações do probe após conclusão para confirmar ready == true com quarentena.
    tokio::time::sleep(Duration::from_millis(20)).await;
    stop_probe.store(true, Ordering::Release);
    health_probe.await.unwrap();
    let _ = concurrent_run.await.unwrap();

    assert!(
        !observed_ready_with_inflight.load(Ordering::SeqCst),
        "nenhuma consulta handle_health() pode observar ready == true enquanto op_orphan ainda estiver InFlight"
    );
    assert!(
        observed_ready_count.load(Ordering::SeqCst) > 0,
        "handle_health() deve observar ready == true após conclusão da recuperação"
    );
    let op_orphan_hex = op_orphan.to_hex();
    match ipc_resp {
        DaemonResponse::Reconciled { outcomes } => {
            assert!(
                outcomes.iter().any(|o| matches!(
                    o,
                    ReconcileOutcome::RequiresOperatorResolution { operation_id, .. }
                        if *operation_id == op_orphan_hex
                )),
                "ReconcileJournalHold via IPC deve retornar RequiresOperatorResolution para op_orphan, obtido: {outcomes:?}"
            );
        }
        other => panic!("esperado DaemonResponse::Reconciled via IPC, obtido: {other:?}"),
    }
    assert_eq!(
        sqlite.get_status(&op_orphan).unwrap(),
        Some(Status::ManualReconciliationRequired),
        "op_orphan deve ser transicionada para ManualReconciliationRequired antes de Healthy"
    );

    // (c1) Sob falha de quarentena (trigger bloqueando ManualReconciliationRequired),
    // o daemon falha fechado com journal_hold_active sem jamais expor Healthy.
    sqlite
        .execute_test_sql(
            "CREATE TRIGGER block_failed_rollback \
             BEFORE UPDATE OF status ON operations \
             WHEN NEW.status = 'Failed' \
             BEGIN \
                 SELECT RAISE(ABORT, 'injected rollback fault 2'); \
             END;",
        )
        .unwrap();
    sqlite
        .execute_test_sql(
            "CREATE TRIGGER block_quarantine_write \
             BEFORE UPDATE OF status ON operations \
             WHEN NEW.status = 'ManualReconciliationRequired' \
             BEGIN \
                 SELECT RAISE(ABORT, 'injected quarantine write fault'); \
             END;",
        )
        .unwrap();
    let fault_resp_2 = service.handle_run_session(req_fail_q).await;
    assert!(matches!(
        fault_resp_2,
        DaemonResponse::Error { ref code, .. }
            if code == arkhe_jules_daemon::JOURNAL_HOLD_ACTIVE_CODE
    ));
    let blocked_q_resp = send_unix_ipc(&socket_path, &DaemonRequest::ReconcileJournalHold).await;
    assert!(
        matches!(
            blocked_q_resp,
            DaemonResponse::Error { ref code, .. }
                if code == arkhe_jules_daemon::JOURNAL_HOLD_ACTIVE_CODE
        ),
        "falha de quarentena deve falhar fechado com journal_hold_active, obtido: {blocked_q_resp:?}"
    );
    match service.handle_health().await {
        DaemonResponse::Health(status) => {
            assert!(
                !status.ready,
                "daemon não pode expor ready == true após falha de quarentena"
            );
        }
        other => panic!("esperado Health com ready=false, obtido: {other:?}"),
    }
    assert_eq!(
        sqlite.get_status(&op_fail_q).unwrap(),
        Some(Status::InFlight),
        "linha órfã deve permanecer InFlight quando quarentena falha"
    );
    server_handle.abort();
    let _ = std::fs::remove_file(&socket_path);

    // (c2) Sob quarentena L10 ativa, ReconcileJournalHold via IPC falha fechado com
    // `network_quarantined` sem transicionar o journal de HoldOnFault para Healthy.
    let l10_harness = OodTestHarness::new("hold-ipc-l10-blocked", true).await;
    let l10_dir = l10_harness.journal_path.parent().unwrap().to_path_buf();
    let (op_l10, req_l10) =
        l10_harness.build_request("Audit L10 block on hold recovery", "ood-hold-l10-1");
    let l10_hub_key = SigningKey::from_bytes(&[71u8; 32]);
    let l10_daemon_key = SigningKey::from_bytes(&[72u8; 32]);
    let l10_guard = Arc::new(
        L10QuarantineGuard::try_new(
            "jules-daemon-ood-hold".into(),
            "sa-east-1".into(),
            l10_daemon_key,
            vec![l10_hub_key.verifying_key()],
            l10_dir.join("l10-audit.jsonl"),
        )
        .unwrap(),
    );
    let l10_service = Arc::new(
        l10_harness
            .service
            .with_l10_quarantine(Arc::clone(&l10_guard)),
    );
    let l10_sqlite = SqliteJournal::open(&l10_harness.journal_path).unwrap();
    l10_sqlite
        .execute_test_sql(
            "CREATE TRIGGER block_failed_rollback \
             BEFORE UPDATE OF status ON operations \
             WHEN NEW.status = 'Failed' \
             BEGIN \
                 SELECT RAISE(ABORT, 'injected rollback fault for l10 test'); \
             END;",
        )
        .unwrap();

    let l10_fault_resp = l10_service.handle_run_session(req_l10).await;
    assert!(matches!(
        l10_fault_resp,
        DaemonResponse::Error { ref code, .. }
            if code == arkhe_jules_daemon::JOURNAL_HOLD_ACTIVE_CODE
    ));
    l10_sqlite
        .execute_test_sql("DROP TRIGGER block_failed_rollback;")
        .unwrap();

    // Ativa quarentena L10 assinada pelo hub confiável.
    let mut order = NetworkQuarantineOrder {
        protocol_version: PROTOCOL_VERSION.into(),
        order_id: "q-hold-recovery-block-001".into(),
        issuer_hub_id: "hub-coord-a".into(),
        region_id: "sa-east-1".into(),
        reason: "fleet_emergent_budget_breach".into(),
        coherence_score_e6: 960_000,
        threshold_e6: 850_000,
        issued_at_unix: 1_700_000_200,
        expires_at_unix: 1_700_003_800,
        ..Default::default()
    };
    sign_quarantine_order(&mut order, &l10_hub_key);
    l10_guard.apply_quarantine_order(order).unwrap();

    let l10_socket = l10_dir.join("daemon-hold-l10.sock");
    let _ = std::fs::remove_file(&l10_socket);
    let l10_listener = bind_restricted_unix_listener(&l10_socket).unwrap();
    let l10_auth = Arc::new(PeerAuthPolicy::current_process_uid().unwrap());
    let l10_server = tokio::spawn(run_unix_server(
        l10_listener,
        Arc::clone(&l10_service),
        l10_auth,
    ));

    let l10_blocked_resp = send_unix_ipc(&l10_socket, &DaemonRequest::ReconcileJournalHold).await;
    assert!(
        matches!(
            l10_blocked_resp,
            DaemonResponse::Error { ref code, .. }
                if code == "network_quarantined" || code == "audit_sink_failed"
        ),
        "ReconcileJournalHold sob quarentena L10 ativa deve falhar fechado com network_quarantined/audit_sink_failed, obtido: {l10_blocked_resp:?}"
    );
    match l10_service.handle_health().await {
        DaemonResponse::Health(status) => {
            assert!(
                !status.ready,
                "daemon sob quarentena L10 não pode transicionar para Healthy"
            );
        }
        other => panic!("esperado Health com ready=false sob L10, obtido: {other:?}"),
    }
    assert_eq!(
        l10_sqlite.get_status(&op_l10).unwrap(),
        Some(Status::InFlight),
        "ReconcileJournalHold bloqueado por L10 não pode alterar estado do journal"
    );

    l10_server.abort();
    let _ = std::fs::remove_file(&l10_socket);
}
