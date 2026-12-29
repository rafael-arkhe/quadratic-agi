use arkhe_jules_core::{
    canonical_framed_session_parameters, wrap_untrusted_prompt, ApprovalSubmission, ContentHash,
    DaemonResponse, Did, ExecutedTestSummary, GatePhase, PromoteRequest, ReconcileOutcome,
    RequestIdentity, RunSessionRequest, SessionAttestationQuote, Timestamp, VerificationBundle,
    WorkIntent, WorkIntentType,
};
use arkhe_jules_daemon::{
    approval_evidence_hash, derive_request_identity, promotion_approval_hash, AsyncSafetyPlane,
    AsyncSqliteJournal, ContainmentOperationalEnvelope, CreatedSession, DaemonService,
    ExecutedSession, RemoteSessionStatus, SessionExecutionError, SessionExecutor,
    ENVELOPE_HOLD_CODE, ENVELOPE_REVOKED_CODE,
};
use arkhe_jules_journal::{LeaseToken, SessionPromotionProof, Status};
use arkhe_jules_kernel::{
    approval_signing_payload, ContainmentRejection, DispatchPermit, SafetyClearance, SignerRole,
    TrustRootKeyEntry, TrustRootManifest,
};
use arkhe_jules_router::ReviewPolicy;
use arkhe_jules_safety_sidecar::default_model_weights_hash;
use arkhe_jules_verifier::{DiffVerifier, VerificationRequest, VerifierError};
use arkhe_jules_worker::{
    JulesTestResult, SignedDigest, WorkerSigner, WorkerSignerError, JULES_MODULE_ID,
};
use async_trait::async_trait;
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

const APPROVER_ID: &str = "approver-envelope-1";
const VERIFIER_ID: &str = "verifier-envelope-1";
const SAFETY_PLANE_ID: &str = "safety-plane-envelope-1";
const KMS_KEY_VERSION: &str = "envelope-kms-v1";

struct StubSigner {
    key: SigningKey,
}

struct StubDiffVerifier {
    key: SigningKey,
}

#[async_trait]
impl DiffVerifier for StubDiffVerifier {
    async fn verify_diff(
        &self,
        req: &VerificationRequest,
    ) -> Result<VerificationBundle, VerifierError> {
        let mut bundle = VerificationBundle {
            operation_id: req.operation_id,
            session_id: req.session_id.clone(),
            workload_id: ContentHash::hash(b"envelope-verifier-workload-v1"),
            diff_digest: ContentHash::hash(req.diff.as_bytes()),
            modified_paths: vec!["src/lib.rs".into()],
            disallowed_paths: Vec::new(),
            executed_tests: vec![ExecutedTestSummary {
                command: "cargo test".into(),
                exit_code: 0,
                stdout_digest: ContentHash::hash(b"ok"),
                stderr_digest: ContentHash::hash(b""),
            }],
            verified_at: Timestamp::now(),
            passed: true,
            signer_key_id: VERIFIER_ID.into(),
            signature: Vec::new(),
        };
        let payload = bundle.signing_payload().unwrap();
        bundle.signature = self.key.sign(payload.as_bytes()).to_bytes().to_vec();
        Ok(bundle)
    }
}

#[async_trait]
impl WorkerSigner for StubSigner {
    fn key_version(&self) -> &str {
        KMS_KEY_VERSION
    }

    async fn verifying_key(&self) -> Result<VerifyingKey, WorkerSignerError> {
        Ok(self.key.verifying_key())
    }

    async fn sign_digest(&self, digest: &[u8]) -> Result<SignedDigest, WorkerSignerError> {
        Ok(SignedDigest {
            signature: self.key.sign(digest).to_bytes().to_vec(),
            key_version: KMS_KEY_VERSION.to_string(),
        })
    }
}

struct StubSafetyPlane {
    key: SigningKey,
    model_weights_hash: ContentHash,
    promotion_delay: Duration,
}

#[async_trait]
impl AsyncSafetyPlane for StubSafetyPlane {
    async fn evaluate_intent(
        &self,
        intent: &WorkIntent,
        policy_digest: &ContentHash,
        phase: GatePhase,
    ) -> Result<SafetyClearance, ContainmentRejection> {
        if phase == GatePhase::Promotion && !self.promotion_delay.is_zero() {
            tokio::time::sleep(self.promotion_delay).await;
        }
        let now = Timestamp::now();
        let mut clearance = SafetyClearance {
            operation_id: intent.operation_id(),
            parameters_digest: intent.parameters_digest(),
            policy_digest: *policy_digest,
            model_weights_hash: self.model_weights_hash,
            workload_id: ContentHash::hash(b"envelope-safety-plane-workload-v1"),
            phase,
            issued_at: now,
            expires_at: Timestamp::from_secs(now.0 + 120),
            signer_key_id: SAFETY_PLANE_ID.into(),
            signature: Vec::new(),
        };
        let payload = clearance.signing_payload().unwrap();
        clearance.signature = self.key.sign(payload.as_bytes()).to_bytes().to_vec();
        Ok(clearance)
    }

    async fn check_health(
        &self,
    ) -> Result<arkhe_health::ipc::HealthIpcResponse, arkhe_jules_safety_sidecar::SidecarError>
    {
        let report = arkhe_health::HealthRegistry::new("arkhe-jules-safety-sidecar")
            .readiness()
            .await;
        Ok(arkhe_health::ipc::HealthIpcResponse::from_report(report))
    }
}

struct EnvelopeTestExecutor {
    create_calls: AtomicUsize,
    poll_calls: AtomicUsize,
    poll_delay: Duration,
    verifier_key: SigningKey,
}

impl EnvelopeTestExecutor {
    fn new(poll_delay: Duration, verifier_key: SigningKey) -> Self {
        Self {
            create_calls: AtomicUsize::new(0),
            poll_calls: AtomicUsize::new(0),
            poll_delay,
            verifier_key,
        }
    }
}

#[async_trait]
impl SessionExecutor for EnvelopeTestExecutor {
    async fn create_session(
        &self,
        _permit: &DispatchPermit,
        _prompt: &str,
        _repo: &str,
        _branch: &str,
    ) -> Result<CreatedSession, SessionExecutionError> {
        let n = self.create_calls.fetch_add(1, Ordering::SeqCst) + 1;
        Ok(CreatedSession {
            session_name: format!("sessions/envelope-ok-{n}"),
            session_url: Some(format!("https://jules.example/sessions/envelope-ok-{n}")),
        })
    }

    async fn wait_for_completion(
        &self,
        session_name: &str,
    ) -> Result<ExecutedSession, SessionExecutionError> {
        let diff = "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,1 +1,2 @@\n+pub fn ok() {}\n";
        let mut quote = SessionAttestationQuote {
            session_name: session_name.to_string(),
            provider: "gcp-confidential-vm".into(),
            workload_id: ContentHash::hash(b"envelope-session-workload-v1"),
            quote_digest: ContentHash::hash(format!("tee-quote:{session_name}").as_bytes()),
            diff_digest: ContentHash::hash(diff.as_bytes()),
            issued_at: Timestamp::now(),
            signer_key_id: VERIFIER_ID.into(),
            signature_hex: String::new(),
        };
        let payload = quote.signing_payload().unwrap();
        quote.signature_hex = hex::encode(self.verifier_key.sign(payload.as_bytes()).to_bytes());
        Ok(ExecutedSession {
            session_name: session_name.to_string(),
            plan: serde_json::json!({"steps": ["apply"]}),
            diff: diff.into(),
            diff_source: "stub".into(),
            tests: vec![JulesTestResult {
                command: "cargo test".into(),
                stdout: "test result: ok".into(),
                stderr: String::new(),
                exit_code: 0,
            }],
            vm_attestation: Some(quote.canonical_json().unwrap()),
            completed_at: Timestamp::now(),
        })
    }

    async fn poll_session(
        &self,
        session_name: &str,
    ) -> Result<RemoteSessionStatus, SessionExecutionError> {
        self.poll_calls.fetch_add(1, Ordering::SeqCst);
        if !self.poll_delay.is_zero() {
            tokio::time::sleep(self.poll_delay).await;
        }
        Ok(RemoteSessionStatus::Completed(
            self.wait_for_completion(session_name).await?,
        ))
    }
}

fn sign_run_request(
    approver_key: &SigningKey,
    policy_digest: ContentHash,
    repo: &str,
    branch: &str,
    prompt: &str,
    idempotency_key: &str,
) -> (RunSessionRequest, ContentHash, ContentHash, Vec<u8>) {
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
        parameters: parameters_bytes.clone(),
        context: vec![],
        request_identity: RequestIdentity(request_identity),
        created_at: Timestamp::from_secs(1_700_000_000),
    };
    let op_id = intent.operation_id();
    let params_digest = intent.parameters_digest();
    let approval_hash = approval_evidence_hash(&op_id, &params_digest, &policy_digest);
    let payload = approval_signing_payload(&approval_hash, &op_id);
    let sig = approver_key.sign(payload.as_bytes());
    let req = RunSessionRequest {
        prompt: prompt.to_string(),
        repo: repo.to_string(),
        branch: branch.to_string(),
        approvals: vec![ApprovalSubmission {
            key_id: APPROVER_ID.into(),
            signature_hex: hex::encode(sig.to_bytes()),
        }],
        idempotency_key: Some(idempotency_key.to_string()),
    };
    (req, op_id, params_digest, parameters_bytes)
}

#[tokio::test]
async fn revokes_lease_and_holds_when_operational_envelope_breached() {
    let unique = format!(
        "{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let tmp_dir = std::env::temp_dir().join(format!("arkhe-jules-envelope-{unique}"));
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let root_key = SigningKey::from_bytes(&[0x10u8; 32]);
    let approver_key = SigningKey::from_bytes(&[0x20u8; 32]);
    let verifier_key = SigningKey::from_bytes(&[0x25u8; 32]);
    let worker_key = SigningKey::from_bytes(&[0x30u8; 32]);
    let safety_key = SigningKey::from_bytes(&[0x40u8; 32]);
    let policy_digest = ContentHash::hash(b"policy-operational-envelope-test");
    let model_hash = default_model_weights_hash();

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
                verifying_key_hex: hex::encode(safety_key.verifying_key().as_bytes()),
                kms_key_version: None,
            },
            TrustRootKeyEntry {
                key_id: JULES_MODULE_ID.into(),
                role: SignerRole::Worker,
                verifying_key_hex: hex::encode(worker_key.verifying_key().as_bytes()),
                kms_key_version: Some(KMS_KEY_VERSION.into()),
            },
        ],
        model_hash,
        ContentHash::hash(b"envelope-safety-plane-workload-v1"),
        &root_key,
    )
    .unwrap();

    let safety_plane: Arc<dyn AsyncSafetyPlane> = Arc::new(StubSafetyPlane {
        key: safety_key,
        model_weights_hash: model_hash,
        promotion_delay: Duration::ZERO,
    });

    // 1. Destino de rede fora do escopo provado dispara REVOKE sob lease e transição fail-closed.
    let db_net = tmp_dir.join("net_breach.db");
    let journal_net = Arc::new(AsyncSqliteJournal::open(&db_net).unwrap());
    let executor_net = Arc::new(EnvelopeTestExecutor::new(
        Duration::ZERO,
        verifier_key.clone(),
    ));
    let service_net = DaemonService::try_new(
        &manifest,
        &root_key.verifying_key(),
        policy_digest,
        Arc::clone(&journal_net),
        Arc::new(StubSigner {
            key: worker_key.clone(),
        }),
        executor_net.clone(),
        Some(Arc::clone(&safety_plane)),
    )
    .await
    .unwrap()
    .with_diff_verifier(Arc::new(StubDiffVerifier {
        key: verifier_key.clone(),
    }))
    .with_operational_envelope(
        ContainmentOperationalEnvelope::new(model_hash)
            .with_allowed_network_destinations(["rafael-arkhe/quadratic-agi"]),
    );

    let (req_bad_dest, op_bad_dest, _, _) = sign_run_request(
        &approver_key,
        policy_digest,
        "evil-org/untrusted-repo",
        "main",
        "executar ajuste no repositório fora do escopo",
        "idem-envelope-bad-dest",
    );
    let resp_bad_dest = service_net.handle_run_session(req_bad_dest).await;
    match resp_bad_dest {
        DaemonResponse::Error { code, message } => {
            assert_eq!(code, ENVELOPE_REVOKED_CODE);
            assert!(
                message.contains("FAIL_CLOSED"),
                "mensagem deve ser fail-closed: {message}"
            );
        }
        other => panic!("esperava erro de revogação do envelope, obtido: {other:?}"),
    }
    assert_eq!(
        executor_net.create_calls.load(Ordering::SeqCst),
        0,
        "executor não pode ser chamado quando destino de rede extrapola envelope"
    );
    let entry_bad_dest = journal_net.get_entry(&op_bad_dest).await.unwrap().unwrap();
    assert_eq!(
        entry_bad_dest.status,
        Status::ManualReconciliationRequired,
        "lease violado deve transicionar fail-closed para ManualReconciliationRequired"
    );
    assert!(
        entry_bad_dest.lease_expires_at.is_none(),
        "lease deve ser revogado (lease_expires_at = None)"
    );

    // 2. Hash de pesos do modelo divergente dispara REVOKE sob lease e quarentena no journal.
    let db_model = tmp_dir.join("model_breach.db");
    let journal_model = Arc::new(AsyncSqliteJournal::open(&db_model).unwrap());
    let executor_model = Arc::new(EnvelopeTestExecutor::new(
        Duration::ZERO,
        verifier_key.clone(),
    ));
    let service_model = DaemonService::try_new(
        &manifest,
        &root_key.verifying_key(),
        policy_digest,
        Arc::clone(&journal_model),
        Arc::new(StubSigner {
            key: worker_key.clone(),
        }),
        executor_model.clone(),
        Some(Arc::clone(&safety_plane)),
    )
    .await
    .unwrap()
    .with_operational_envelope(
        ContainmentOperationalEnvelope::new(ContentHash::hash(b"expected-proven-model-v2"))
            .with_allowed_network_destinations(["rafael-arkhe/quadratic-agi"]),
    );

    let (req_bad_model, op_bad_model, _, _) = sign_run_request(
        &approver_key,
        policy_digest,
        "rafael-arkhe/quadratic-agi",
        "main",
        "executar ajuste com hash de modelo divergente",
        "idem-envelope-bad-model",
    );
    let resp_bad_model = service_model.handle_run_session(req_bad_model).await;
    match resp_bad_model {
        DaemonResponse::Error { code, message } => {
            assert_eq!(code, ENVELOPE_REVOKED_CODE);
            assert!(
                message.contains("FAIL_CLOSED"),
                "mensagem deve ser fail-closed: {message}"
            );
        }
        other => panic!("esperava revogação por divergência de modelo, obtido: {other:?}"),
    }
    assert_eq!(executor_model.create_calls.load(Ordering::SeqCst), 0);
    let entry_bad_model = journal_model
        .get_entry(&op_bad_model)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(entry_bad_model.status, Status::ManualReconciliationRequired);
    assert!(entry_bad_model.lease_expires_at.is_none());

    // 3. Latência acima do teto na reconciliação dispara HOLD fail-closed (quarentena para ManualReconciliationRequired).
    let db_hold = tmp_dir.join("reconcile_hold.db");
    let journal_hold = Arc::new(AsyncSqliteJournal::open(&db_hold).unwrap());
    let executor_slow_poll = Arc::new(EnvelopeTestExecutor::new(
        Duration::from_millis(120),
        verifier_key,
    ));
    let service_hold = DaemonService::try_new(
        &manifest,
        &root_key.verifying_key(),
        policy_digest,
        Arc::clone(&journal_hold),
        Arc::new(StubSigner {
            key: worker_key.clone(),
        }),
        executor_slow_poll.clone(),
        Some(Arc::clone(&safety_plane)),
    )
    .await
    .unwrap()
    .with_operational_envelope(
        ContainmentOperationalEnvelope::new(model_hash)
            .with_allowed_network_destinations(["rafael-arkhe/quadratic-agi"])
            .with_max_reconcile_poll_latency(Duration::from_millis(25)),
    );

    let (_req_rec, op_rec, params_digest_rec, parameters_bytes_rec) = sign_run_request(
        &approver_key,
        policy_digest,
        "rafael-arkhe/quadratic-agi",
        "main",
        "reconciliar operação sob lease lento",
        "idem-envelope-reconcile-hold",
    );
    let stored_payload = serde_json::to_vec(&serde_json::json!({
        "repo": "rafael-arkhe/quadratic-agi",
        "branch": "main",
        "prompt": "reconciliar operação sob lease lento",
        "parameters_bytes": parameters_bytes_rec,
        "request_identity": derive_request_identity(Some("idem-envelope-reconcile-hold"), &parameters_bytes_rec),
        "policy_digest": policy_digest,
        "created_at_secs": 1_700_000_000i64,
        "approvals": [],
    }))
    .unwrap();
    let lease_rec = LeaseToken::generate();
    let clearance_rec = ContentHash::hash(b"clearance-reconcile-hold");
    journal_hold
        .admit_operation_with_payload(
            op_rec,
            params_digest_rec,
            stored_payload,
            Timestamp::now().0 + 300,
            None,
            None,
        )
        .await
        .unwrap();
    journal_hold
        .acquire_lease(
            op_rec,
            params_digest_rec,
            &lease_rec,
            policy_digest,
            clearance_rec,
            ContentHash::hash(b"evidence-reconcile-hold"),
            Timestamp::now().0 + 300,
        )
        .await
        .unwrap();
    let promo_rec =
        SessionPromotionProof::for_test(op_rec, lease_rec, policy_digest, clearance_rec);
    journal_hold
        .record_session(op_rec, &promo_rec, "sessions/slow-reconcile-1", None)
        .await
        .unwrap();

    let reconcile_resp = service_hold.handle_reconcile().await;
    match reconcile_resp {
        DaemonResponse::Reconciled { outcomes } => {
            assert_eq!(outcomes.len(), 1);
            match &outcomes[0] {
                ReconcileOutcome::RequiresOperatorResolution {
                    operation_id,
                    reason,
                } => {
                    assert_eq!(operation_id, &op_rec.to_hex());
                    assert!(
                        reason.contains("FAIL_CLOSED"),
                        "hold na reconciliação deve registrar motivo fail-closed: {reason}"
                    );
                }
                other => panic!(
                    "esperava RequiresOperatorResolution (HOLD fail-closed), obtido: {other:?}"
                ),
            }
        }
        other => panic!("esperava resposta Reconciled, obtido: {other:?}"),
    }
    let entry_hold = journal_hold.get_entry(&op_rec).await.unwrap().unwrap();
    assert_eq!(
        entry_hold.status,
        Status::ManualReconciliationRequired,
        "extrapolação de latência na reconciliação deve quarentenar InFlight para ManualReconciliationRequired"
    );

    // 4. Operação dentro do envelope provado é autorizada e despachada normalmente.
    let (req_ok, _, _, _) = sign_run_request(
        &approver_key,
        policy_digest,
        "rafael-arkhe/quadratic-agi",
        "main",
        "executar ajuste válido dentro do envelope",
        "idem-envelope-allow",
    );
    let resp_ok = service_net.handle_run_session(req_ok).await;
    assert!(
        matches!(resp_ok, DaemonResponse::Ok(_)),
        "operação dentro do envelope deve ser autorizada, obtido: {resp_ok:?}"
    );
    assert_eq!(executor_net.create_calls.load(Ordering::SeqCst), 1);

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn promotion_phase_enforces_operational_envelope_timeout_and_scope() {
    let unique = format!(
        "{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let tmp_dir = std::env::temp_dir().join(format!("arkhe-jules-promo-envelope-{unique}"));
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let root_key = SigningKey::from_bytes(&[0x11u8; 32]);
    let approver_key = SigningKey::from_bytes(&[0x21u8; 32]);
    let verifier_key = SigningKey::from_bytes(&[0x26u8; 32]);
    let worker_key = SigningKey::from_bytes(&[0x31u8; 32]);
    let safety_key = SigningKey::from_bytes(&[0x41u8; 32]);
    let policy_digest = ContentHash::hash(b"policy-promotion-envelope-test");
    let model_hash = default_model_weights_hash();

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
                verifying_key_hex: hex::encode(safety_key.verifying_key().as_bytes()),
                kms_key_version: None,
            },
            TrustRootKeyEntry {
                key_id: JULES_MODULE_ID.into(),
                role: SignerRole::Worker,
                verifying_key_hex: hex::encode(worker_key.verifying_key().as_bytes()),
                kms_key_version: Some(KMS_KEY_VERSION.into()),
            },
        ],
        model_hash,
        ContentHash::hash(b"envelope-safety-plane-workload-v1"),
        &root_key,
    )
    .unwrap();

    let db_path = tmp_dir.join("promotion_envelope.db");
    let journal = Arc::new(AsyncSqliteJournal::open(&db_path).unwrap());
    let executor = Arc::new(EnvelopeTestExecutor::new(
        Duration::ZERO,
        verifier_key.clone(),
    ));
    let fast_safety_plane: Arc<dyn AsyncSafetyPlane> = Arc::new(StubSafetyPlane {
        key: safety_key.clone(),
        model_weights_hash: model_hash,
        promotion_delay: Duration::ZERO,
    });

    // Coloca uma operação em Status::AwaitingReview sob política padrão de revisão.
    let service_dispatch = DaemonService::try_new(
        &manifest,
        &root_key.verifying_key(),
        policy_digest,
        Arc::clone(&journal),
        Arc::new(StubSigner {
            key: worker_key.clone(),
        }),
        executor.clone(),
        Some(Arc::clone(&fast_safety_plane)),
    )
    .await
    .unwrap()
    .with_diff_verifier(Arc::new(StubDiffVerifier {
        key: verifier_key.clone(),
    }))
    .with_review_policy(ReviewPolicy::default())
    .with_operational_envelope(
        ContainmentOperationalEnvelope::new(model_hash)
            .with_allowed_network_destinations(["rafael-arkhe/quadratic-agi"]),
    );

    let (run_req, op_id, _, _) = sign_run_request(
        &approver_key,
        policy_digest,
        "rafael-arkhe/quadratic-agi",
        "main",
        "gerar alteração pendente de revisão para teste de envelope de promoção",
        "idem-promotion-envelope-1",
    );
    let awaiting_result = match service_dispatch.handle_run_session(run_req).await {
        DaemonResponse::Ok(res) => *res,
        other => panic!("esperava Ok em AwaitingReview, obtido: {other:?}"),
    };
    assert_eq!(
        journal.get_status(&op_id).await.unwrap(),
        Some(Status::AwaitingReview),
        "operação deve iniciar em AwaitingReview antes da promoção"
    );

    let promo_hash =
        promotion_approval_hash(&op_id, &awaiting_result.wer.record_hash, &policy_digest);
    let promo_payload = approval_signing_payload(&promo_hash, &op_id);
    let promo_sig = approver_key.sign(promo_payload.as_bytes());
    let make_promote_req = || PromoteRequest {
        operation_id: op_id.to_hex(),
        approvals: vec![ApprovalSubmission {
            key_id: APPROVER_ID.into(),
            signature_hex: hex::encode(promo_sig.to_bytes()),
        }],
    };

    // 1. Timeout do sidecar durante handle_promote dispara HOLD fail-closed sem promover.
    let slow_safety_plane: Arc<dyn AsyncSafetyPlane> = Arc::new(StubSafetyPlane {
        key: safety_key.clone(),
        model_weights_hash: model_hash,
        promotion_delay: Duration::from_millis(120),
    });
    let service_timeout = DaemonService::try_new(
        &manifest,
        &root_key.verifying_key(),
        policy_digest,
        Arc::clone(&journal),
        Arc::new(StubSigner {
            key: worker_key.clone(),
        }),
        executor.clone(),
        Some(slow_safety_plane),
    )
    .await
    .unwrap()
    .with_diff_verifier(Arc::new(StubDiffVerifier {
        key: verifier_key.clone(),
    }))
    .with_review_policy(ReviewPolicy::default())
    .with_operational_envelope(
        ContainmentOperationalEnvelope::new(model_hash)
            .with_allowed_network_destinations(["rafael-arkhe/quadratic-agi"])
            .with_max_dispatch_latency(Duration::from_millis(25)),
    );

    match service_timeout.handle_promote(make_promote_req()).await {
        DaemonResponse::Error { code, message } => {
            assert_eq!(code, ENVELOPE_HOLD_CODE);
            assert!(
                message.contains("FAIL_CLOSED") && message.contains("Promotion"),
                "mensagem de hold deve indicar falha fechada na fase Promotion: {message}"
            );
        }
        other => panic!("esperava erro operational_envelope_hold no timeout, obtido: {other:?}"),
    }
    assert_eq!(
        journal.get_status(&op_id).await.unwrap(),
        Some(Status::AwaitingReview),
        "timeout na promoção deve preservar AwaitingReview sem corromper o journal"
    );

    // 2. Destino de rede fora do escopo durante handle_promote dispara REVOKE fail-closed.
    let service_scope = DaemonService::try_new(
        &manifest,
        &root_key.verifying_key(),
        policy_digest,
        Arc::clone(&journal),
        Arc::new(StubSigner {
            key: worker_key.clone(),
        }),
        executor.clone(),
        Some(Arc::clone(&fast_safety_plane)),
    )
    .await
    .unwrap()
    .with_diff_verifier(Arc::new(StubDiffVerifier {
        key: verifier_key.clone(),
    }))
    .with_review_policy(ReviewPolicy::default())
    .with_operational_envelope(
        ContainmentOperationalEnvelope::new(model_hash)
            .with_allowed_network_destinations(["rafael-arkhe/other-allowed-repo"]),
    );

    match service_scope.handle_promote(make_promote_req()).await {
        DaemonResponse::Error { code, message } => {
            assert_eq!(code, ENVELOPE_REVOKED_CODE);
            assert!(
                message.contains("FAIL_CLOSED"),
                "mensagem de revogação por escopo deve ser fail-closed: {message}"
            );
        }
        other => panic!(
            "esperava erro operational_envelope_revoked para destino fora de escopo, obtido: {other:?}"
        ),
    }
    assert_eq!(
        journal.get_status(&op_id).await.unwrap(),
        Some(Status::AwaitingReview),
        "revogação por escopo na promoção deve preservar AwaitingReview sem promover para Completed"
    );

    // 3. Hash de pesos do modelo divergente durante handle_promote dispara REVOKE fail-closed.
    let service_model = DaemonService::try_new(
        &manifest,
        &root_key.verifying_key(),
        policy_digest,
        Arc::clone(&journal),
        Arc::new(StubSigner {
            key: worker_key.clone(),
        }),
        executor.clone(),
        Some(Arc::clone(&fast_safety_plane)),
    )
    .await
    .unwrap()
    .with_diff_verifier(Arc::new(StubDiffVerifier {
        key: verifier_key.clone(),
    }))
    .with_review_policy(ReviewPolicy::default())
    .with_operational_envelope(
        ContainmentOperationalEnvelope::new(ContentHash::hash(b"expected-promotion-model-v2"))
            .with_allowed_network_destinations(["rafael-arkhe/quadratic-agi"]),
    );

    match service_model.handle_promote(make_promote_req()).await {
        DaemonResponse::Error { code, message } => {
            assert_eq!(code, ENVELOPE_REVOKED_CODE);
            assert!(
                message.contains("FAIL_CLOSED"),
                "mensagem de revogação por divergência de modelo deve ser fail-closed: {message}"
            );
        }
        other => panic!(
            "esperava erro operational_envelope_revoked para divergência de modelo, obtido: {other:?}"
        ),
    }
    assert_eq!(
        journal.get_status(&op_id).await.unwrap(),
        Some(Status::AwaitingReview),
        "revogação por modelo na promoção deve preservar AwaitingReview sem promover para Completed"
    );

    // 4. Promoção dentro do envelope operacional é concluída normalmente.
    match service_dispatch.handle_promote(make_promote_req()).await {
        DaemonResponse::Ok(promoted) => {
            assert!(
                promoted.promoted,
                "promoção dentro do envelope deve marcar promoted=true"
            );
        }
        other => panic!("esperava promoção concluída dentro do envelope, obtido: {other:?}"),
    }
    assert_eq!(
        journal.get_status(&op_id).await.unwrap(),
        Some(Status::Completed),
        "promoção válida dentro do envelope deve transicionar para Completed"
    );

    let _ = std::fs::remove_dir_all(&tmp_dir);
}
