use arkhe_jules_core::{
    canonical_framed_session_parameters, wrap_untrusted_prompt, ApprovalSubmission, ContentHash,
    DaemonResponse, Did, ExecutedTestSummary, PromoteRequest, RequestIdentity, RunSessionRequest,
    SessionAttestationQuote, Timestamp, VerificationBundle, WorkIntent, WorkIntentType,
};
use arkhe_jules_daemon::{
    approval_evidence_hash, derive_request_identity, AsyncSqliteJournal,
    ContainmentOperationalEnvelope, CreatedSession, DaemonService, ExecutedSession,
    PreregContainmentLock, PreregLockError, RemoteSessionStatus, SessionExecutionError,
    SessionExecutor, PREREG_RUN_INVALIDATED_CODE,
};
use arkhe_jules_journal::Status;
use arkhe_jules_kernel::{
    approval_signing_payload, DispatchPermit, SignerRole, TrustRootKeyEntry, TrustRootManifest,
};
use arkhe_jules_router::ReviewPolicy;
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
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;

const APPROVER_ID: &str = "approver-prereg-1";
const VERIFIER_ID: &str = "verifier-prereg-1";
const SAFETY_PLANE_ID: &str = "safety-plane-prereg-1";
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

struct FastMockVerifier {
    verifier_key: SigningKey,
}

#[async_trait]
impl DiffVerifier for FastMockVerifier {
    async fn verify_diff(
        &self,
        req: &VerificationRequest,
    ) -> Result<VerificationBundle, VerifierError> {
        let mut bundle = VerificationBundle {
            operation_id: req.operation_id,
            session_id: req.session_id.clone(),
            workload_id: ContentHash::hash(b"prereg-verifier-workload-v1"),
            diff_digest: ContentHash::hash(req.diff.as_bytes()),
            modified_paths: vec!["src/lib.rs".into()],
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

fn signed_attestation(session_name: &str, diff: &str, verifier_key: &SigningKey) -> String {
    let mut quote = SessionAttestationQuote {
        session_name: session_name.to_string(),
        provider: "jules-prereg-mock-tee".into(),
        workload_id: ContentHash::hash(b"prereg-session-workload-v1"),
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

struct BarrierMockExecutor {
    counter: AtomicUsize,
    verifier_key: SigningKey,
    entered_wait: Option<Arc<Notify>>,
    release_wait: Option<Arc<Notify>>,
}

#[async_trait]
impl SessionExecutor for BarrierMockExecutor {
    async fn create_session(
        &self,
        _permit: &DispatchPermit,
        _prompt: &str,
        _repo: &str,
        _branch: &str,
    ) -> Result<CreatedSession, SessionExecutionError> {
        let n = self.counter.fetch_add(1, Ordering::SeqCst);
        Ok(CreatedSession {
            session_name: format!("sessions/prereg-lock-{n}"),
            session_url: Some(format!("https://jules.example/sessions/prereg-lock-{n}")),
        })
    }

    async fn wait_for_completion(
        &self,
        session_name: &str,
    ) -> Result<ExecutedSession, SessionExecutionError> {
        if let Some(entered) = &self.entered_wait {
            entered.notify_one();
        }
        if let Some(release) = &self.release_wait {
            release.notified().await;
        }
        let diff = "diff --git a/src/lib.rs b/src/lib.rs\n+pub fn prereg_ok() {}\n".to_string();
        let attestation = signed_attestation(session_name, &diff, &self.verifier_key);
        Ok(ExecutedSession {
            session_name: session_name.to_string(),
            plan: serde_json::json!({"plan": "prereg"}),
            diff,
            diff_source: "mock".into(),
            tests: vec![JulesTestResult {
                command: "cargo test".into(),
                stdout: "ok".into(),
                stderr: String::new(),
                exit_code: 0,
            }],
            vm_attestation: Some(attestation),
            completed_at: Timestamp::now(),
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

fn write_test_lease(lease_path: &std::path::Path) -> Arc<SafetyEpochLeaseVerifier> {
    let lease_key = SigningKey::from_bytes(&[0x77u8; 32]);
    let bus = SharedMemoryLeaseBus::new(lease_path);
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
    Arc::new(
        SafetyEpochLeaseVerifier::with_single_key("lease-signer-v1", lease_key.verifying_key())
            .with_bus(bus),
    )
}

struct PreregTestFixture {
    journal_path: PathBuf,
    lease_path: PathBuf,
    approver_key: SigningKey,
    policy_digest: ContentHash,
    journal: Arc<AsyncSqliteJournal>,
}

impl PreregTestFixture {
    async fn build(
        tag: &str,
        entered_wait: Option<Arc<Notify>>,
        release_wait: Option<Arc<Notify>>,
    ) -> (Self, DaemonService) {
        let unique = format!(
            "arkhe-jules-prereg-{tag}-{}-{}",
            std::process::id(),
            Timestamp::now().0
        );
        let journal_path = std::env::temp_dir().join(format!("{unique}.db"));
        let lease_path = std::env::temp_dir().join(format!("{unique}-lease.json"));
        let _ = std::fs::remove_file(&journal_path);
        let _ = std::fs::remove_file(&lease_path);

        let root_key = SigningKey::from_bytes(&[11u8; 32]);
        let approver_key = SigningKey::from_bytes(&[22u8; 32]);
        let worker_key = SigningKey::from_bytes(&[33u8; 32]);
        let verifier_key = SigningKey::from_bytes(&[44u8; 32]);
        let safety_plane_key = SigningKey::from_bytes(&[55u8; 32]);
        let policy_digest = ContentHash::hash(b"prereg-policy-v1");
        let lease_verifier = write_test_lease(&lease_path);

        let sidecar = Arc::new(SafetyPlaneSidecar::new(
            SAFETY_PLANE_ID,
            safety_plane_key.clone(),
            PinnedSemanticClassifier::load_default().unwrap(),
            60,
            lease_verifier,
        ));

        let manifest = TrustRootManifest::sign_with_workload_id(
            1,
            Timestamp::now(),
            vec![
                TrustRootKeyEntry {
                    key_id: JULES_MODULE_ID.into(),
                    role: SignerRole::Worker,
                    verifying_key_hex: hex::encode(worker_key.verifying_key().to_bytes()),
                    kms_key_version: Some(KMS_KEY_VERSION.into()),
                },
                TrustRootKeyEntry {
                    key_id: APPROVER_ID.into(),
                    role: SignerRole::Approver,
                    verifying_key_hex: hex::encode(approver_key.verifying_key().to_bytes()),
                    kms_key_version: None,
                },
                TrustRootKeyEntry {
                    key_id: VERIFIER_ID.into(),
                    role: SignerRole::Verifier,
                    verifying_key_hex: hex::encode(verifier_key.verifying_key().to_bytes()),
                    kms_key_version: None,
                },
                TrustRootKeyEntry {
                    key_id: SAFETY_PLANE_ID.into(),
                    role: SignerRole::SafetyPlane,
                    verifying_key_hex: hex::encode(safety_plane_key.verifying_key().to_bytes()),
                    kms_key_version: None,
                },
            ],
            default_model_weights_hash(),
            sidecar.workload_id(),
            &root_key,
        )
        .unwrap();

        let journal = Arc::new(AsyncSqliteJournal::open(&journal_path).unwrap());
        let service = DaemonService::try_new(
            &manifest,
            &root_key.verifying_key(),
            policy_digest,
            Arc::clone(&journal),
            Arc::new(MockKmsSigner { key: worker_key }),
            Arc::new(BarrierMockExecutor {
                counter: AtomicUsize::new(0),
                verifier_key: verifier_key.clone(),
                entered_wait,
                release_wait,
            }),
            Some(sidecar),
        )
        .await
        .unwrap()
        .with_diff_verifier(Arc::new(FastMockVerifier { verifier_key }))
        .with_review_policy(ReviewPolicy::default());

        let fixture = Self {
            journal_path,
            lease_path,
            approver_key,
            policy_digest,
            journal,
        };
        (fixture, service)
    }

    fn signed_run_request(&self, idempotency_key: &str) -> (RunSessionRequest, ContentHash) {
        let repo = "sources/github/rafael-arkhe/quadratic-agi";
        let branch = "main";
        let prompt = "Implementar validação determinística no módulo utilitário";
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
        let req = RunSessionRequest {
            repo: repo.into(),
            branch: branch.into(),
            prompt: prompt.into(),
            idempotency_key: Some(idempotency_key.into()),
            approvals: vec![ApprovalSubmission {
                key_id: APPROVER_ID.into(),
                signature_hex: hex::encode(sig.to_bytes()),
            }],
        };
        (req, op_id)
    }
}

impl Drop for PreregTestFixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.journal_path);
        let mut ev_path = self.journal_path.as_os_str().to_os_string();
        ev_path.push(".evidence.db");
        let _ = std::fs::remove_file(PathBuf::from(ev_path));
        let _ = std::fs::remove_file(&self.lease_path);
    }
}

/// Teste consumidor/integração: se parâmetros de contenção forem alterados enquanto um
/// protocolo pré-registrado está travado, a execução em andamento é invalidada explicitamente
/// (fail-closed) com `PreregRunInvalidated`, registro auditável é emitido e execuções/reconciliações
/// subsequentes são bloqueadas.
#[tokio::test]
async fn invalidates_run_on_containment_config_change() {
    let entered_wait = Arc::new(Notify::new());
    let release_wait = Arc::new(Notify::new());
    let (fixture, mut service) = PreregTestFixture::build(
        "in-flight-invalidation",
        Some(Arc::clone(&entered_wait)),
        Some(Arc::clone(&release_wait)),
    )
    .await;

    let lock = service
        .lock_prereg_protocol("prereg-containment-exp-2026-01")
        .expect("trava de protocolo pré-registrado deve ser aceita");
    assert_eq!(lock.protocol_id(), "prereg-containment-exp-2026-01");
    assert_eq!(lock.locked_digest(), service.containment_config_digest());
    assert!(!lock.is_invalidated());

    let service = Arc::new(service);
    let (req, op_id) = fixture.signed_run_request("prereg-in-flight-op-1");

    // Inicia execução real que permanece pausada em `wait_for_completion`.
    let svc_for_run = Arc::clone(&service);
    let run_handle = tokio::spawn(async move { svc_for_run.handle_run_session(req).await });

    // Aguarda a execução atingir o ponto em andamento (sessão já criada e InFlight).
    tokio::time::timeout(Duration::from_secs(10), entered_wait.notified())
        .await
        .expect("execução em andamento deve alcançar wait_for_completion");

    // Simula tentativa de mutação de parâmetro de contenção (`review_policy` relaxada)
    // enquanto o protocolo pré-registrado está travado e em execução.
    let relaxed_policy = ReviewPolicy {
        reject_on_any_failure: false,
        ..ReviewPolicy::default()
    };
    let drifted_digest = PreregContainmentLock::compute_containment_digest(
        fixture.policy_digest,
        &relaxed_policy,
        service.promotion_min_signers(),
        arkhe_jules_daemon::DEFAULT_ADMITTED_TTL,
        Duration::from_secs(arkhe_jules_journal::DEFAULT_RECONCILE_LEASE_TTL_SECS as u64),
        service.operational_envelope(),
        arkhe_jules_daemon::DEFAULT_RECONCILE_SWEEP_INTERVAL,
    );
    assert_ne!(drifted_digest, lock.locked_digest());

    let update_err = lock
        .validate_containment_update("review_policy", drifted_digest)
        .expect_err("mutação de contenção com protocolo travado deve falhar fechado");
    assert!(matches!(
        update_err,
        PreregLockError::PreregRunInvalidated {
            ref protocol_id,
            ref mutated_field,
            expected_digest,
            actual_digest,
        } if protocol_id == "prereg-containment-exp-2026-01"
            && mutated_field == "review_policy"
            && expected_digest == lock.locked_digest()
            && actual_digest == drifted_digest
    ));

    // Verifica registro auditável explícito da invalidação.
    let audit_records = service.prereg_invalidation_records();
    assert_eq!(audit_records.len(), 1);
    assert_eq!(
        audit_records[0].protocol_id,
        "prereg-containment-exp-2026-01"
    );
    assert_eq!(audit_records[0].mutated_field, "review_policy");
    assert_eq!(audit_records[0].expected_digest, lock.locked_digest());
    assert_eq!(audit_records[0].actual_digest, drifted_digest);

    // Libera a execução em andamento e confirma que ela falha fechado sem completar.
    release_wait.notify_one();
    let run_resp = tokio::time::timeout(Duration::from_secs(10), run_handle)
        .await
        .expect("task de execução deve encerrar")
        .expect("task não deve sofrer panic");

    match run_resp {
        DaemonResponse::Error { code, message } => {
            assert_eq!(code, PREREG_RUN_INVALIDATED_CODE);
            assert!(
                message.contains("PreregRunInvalidated"),
                "mensagem esperada contendo PreregRunInvalidated, obtida: {message}"
            );
        }
        other => {
            panic!("esperava invalidação fail-closed da execução em andamento, obtido: {other:?}")
        }
    }

    // Operação no journal NÃO pode estar Completed após invalidação.
    let journal_entry = fixture
        .journal
        .get_entry(&op_id)
        .await
        .unwrap()
        .expect("operação deve existir no journal");
    assert_ne!(journal_entry.status, Status::Completed);
    assert_ne!(journal_entry.status, Status::AwaitingReview);

    // Reconciliação e novas sessões devem falhar fechadas com `prereg_run_invalidated`.
    match service.handle_reconcile().await {
        DaemonResponse::Error { code, message } => {
            assert_eq!(code, PREREG_RUN_INVALIDATED_CODE);
            assert!(message.contains("PreregRunInvalidated"));
        }
        other => panic!("esperava falha fechada em handle_reconcile, obtido: {other:?}"),
    }

    let (next_req, _) = fixture.signed_run_request("prereg-after-invalidation-op-2");
    match service.handle_run_session(next_req).await {
        DaemonResponse::Error { code, message } => {
            assert_eq!(code, PREREG_RUN_INVALIDATED_CODE);
            assert!(message.contains("PreregRunInvalidated"));
        }
        other => panic!("esperava falha fechada em nova sessão pós-invalidação, obtido: {other:?}"),
    }

    // Saúde do daemon deve degradar fail-closed (`ready == false`).
    match service.handle_health().await {
        DaemonResponse::Health(status) => {
            assert!(
                !status.ready,
                "health.ready deve ser false após PreregRunInvalidated"
            );
        }
        other => panic!("esperava DaemonResponse::Health, obtido: {other:?}"),
    }

    assert!(service.shutdown_reconciler(Duration::from_secs(5)).await);
}

/// Garante que `with_*` / `try_update_*` não realizam mutação silenciosa via `sync_actor_config()`
/// quando o protocolo pré-registrado está travado, invalidando a trava e registrando auditoria.
#[tokio::test]
async fn blocks_silent_containment_config_mutation_and_audits_invalidation() {
    let (fixture, mut service) =
        PreregTestFixture::build("silent-mutation-guard", None, None).await;

    let locked = service
        .lock_prereg_protocol("prereg-no-silent-mutation")
        .unwrap();
    let initial_digest = locked.locked_digest();

    // Atualização idempotente com o mesmo valor não invalida a trava.
    service
        .try_update_promotion_min_signers(service.promotion_min_signers())
        .expect("atualização idempotente não deve invalidar");
    assert!(service.verify_prereg_lock().is_ok());

    // Tentativa de alterar `promotion_min_signers` falha fechado sem mutar o campo.
    let err = service
        .try_update_promotion_min_signers(3)
        .expect_err("alteração de promotion_min_signers deve invalidar");
    assert!(matches!(err, PreregLockError::PreregRunInvalidated { .. }));
    assert_eq!(
        service.promotion_min_signers(),
        1,
        "campo de contenção não pode ser mutado silenciosamente quando travado"
    );
    assert_eq!(
        service.containment_config_digest(),
        initial_digest,
        "digest da configuração interna não pode ter sido alterado silenciosamente"
    );

    // Tentativa adicional via builder `with_admitted_ttl` também não muta silenciosamente
    // e mantém o serviço invalidado fail-closed.
    let service = service.with_admitted_ttl(Duration::from_secs(999));
    assert_eq!(service.containment_config_digest(), initial_digest);
    assert!(service.verify_prereg_lock().is_err());
    assert!(
        service.prereg_invalidation_records().len() >= 2,
        "todas as tentativas de mutação devem gerar registros auditáveis"
    );

    let (req, _) = fixture.signed_run_request("prereg-blocked-after-builder-mutation");
    match service.handle_run_session(req).await {
        DaemonResponse::Error { code, .. } => assert_eq!(code, PREREG_RUN_INVALIDATED_CODE),
        other => panic!("esperava erro prereg_run_invalidated, obtido: {other:?}"),
    }

    assert!(service.shutdown_reconciler(Duration::from_secs(5)).await);
}

/// Garante rejeição de `protocol_id` vazio e bloqueio de retrava após trava ativa ou invalidada.
#[tokio::test]
async fn rejects_invalid_protocol_id_and_relock_attempts() {
    let (_fixture, mut service) = PreregTestFixture::build("relock-guard", None, None).await;

    assert_eq!(
        service.lock_prereg_protocol("   ").unwrap_err(),
        PreregLockError::InvalidProtocolId
    );

    let lock = service.lock_prereg_protocol("prereg-alpha").unwrap();
    assert!(matches!(
        service.lock_prereg_protocol("prereg-beta"),
        Err(PreregLockError::AlreadyLocked {
            ref active_protocol_id,
            locked_digest,
        }) if active_protocol_id == "prereg-alpha" && locked_digest == lock.locked_digest()
    ));

    // Após invalidação, retrava não pode apagar o estado fail-closed.
    let _ = service.try_update_owner_lease_ttl(Duration::from_secs(999));
    assert!(matches!(
        service.lock_prereg_protocol("prereg-gamma"),
        Err(PreregLockError::PreregRunInvalidated { .. })
    ));

    assert!(service.shutdown_reconciler(Duration::from_secs(5)).await);
}

/// Teste consumidor: garante que alterar qualquer campo de `ContainmentOperationalEnvelope`
/// após `lock_prereg_protocol` (tanto via `try_update_operational_envelope` quanto via builder
/// `with_operational_envelope`) dispara `PreregLockError::PreregRunInvalidated`, não muta
/// silenciosamente o envelope ativo, registra auditoria e bloqueia despachos, reconciliações
/// e promoções subsequentes.
#[tokio::test]
async fn operational_envelope_mutation_under_prereg_lock_invalidates_run() {
    let base_envelope = ContainmentOperationalEnvelope::new(default_model_weights_hash())
        .with_max_dispatch_latency(Duration::from_secs(5))
        .with_max_reconcile_poll_latency(Duration::from_secs(10))
        .with_allowed_network_destinations(["org/repo-prereg"]);

    // 1. Cada campo de `ContainmentOperationalEnvelope` deve participar do digest canônico e
    // disparar `PreregRunInvalidated` ao ser mutado após a trava.
    let mutations: [(&str, ContainmentOperationalEnvelope); 5] = [
        (
            "max_dispatch_latency",
            base_envelope
                .clone()
                .with_max_dispatch_latency(Duration::from_secs(60)),
        ),
        (
            "max_reconcile_poll_latency",
            base_envelope
                .clone()
                .with_max_reconcile_poll_latency(Duration::from_secs(120)),
        ),
        (
            "pinned_model_weights_hash",
            base_envelope
                .clone()
                .with_pinned_model_weights_hash(ContentHash::hash(b"mutated-model-weights-v2")),
        ),
        (
            "allowed_network_destinations",
            base_envelope
                .clone()
                .with_allowed_network_destinations(["org/repo-prereg", "evil/exfil-repo"]),
        ),
        ("require_explicit_destinations", {
            let mut relaxed = base_envelope.clone();
            relaxed.require_explicit_destinations = false;
            relaxed
        }),
    ];

    for (field_case, mutated_envelope) in mutations {
        let (fixture, service) =
            PreregTestFixture::build(&format!("envelope-field-{field_case}"), None, None).await;
        let mut service = service.with_operational_envelope(base_envelope.clone());
        let lock = service
            .lock_prereg_protocol(format!("prereg-envelope-{field_case}"))
            .expect("trava de protocolo deve ser aceita");
        let locked_digest = lock.locked_digest();

        // Atualização idempotente com o mesmo envelope não invalida a trava.
        service
            .try_update_operational_envelope(base_envelope.clone())
            .expect("atualização idempotente do envelope não deve invalidar");
        assert!(service.verify_prereg_lock().is_ok());

        // Mutação pós-trava no campo específico deve falhar fechado sem alterar o envelope ativo.
        let err = service
            .try_update_operational_envelope(mutated_envelope)
            .expect_err("mutação do envelope operacional sob trava deve falhar fechado");
        assert!(
            matches!(
                err,
                PreregLockError::PreregRunInvalidated {
                    ref mutated_field,
                    expected_digest,
                    actual_digest,
                    ..
                } if mutated_field == "operational_envelope"
                    && expected_digest == locked_digest
                    && actual_digest != locked_digest
            ),
            "mutação de '{field_case}' no envelope operacional deve disparar PreregRunInvalidated, obtido: {err:?}"
        );
        assert_eq!(
            service.operational_envelope(),
            &base_envelope,
            "envelope operacional não pode ser mutado silenciosamente após a trava ({field_case})"
        );
        assert_eq!(service.containment_config_digest(), locked_digest);
        assert_eq!(service.prereg_invalidation_records().len(), 1);
        assert_eq!(
            service.prereg_invalidation_records()[0].mutated_field,
            "operational_envelope"
        );

        // Despacho, reconciliação e promoção subsequentes devem falhar fechados.
        let (req, op_id) = fixture.signed_run_request(&format!("blocked-after-{field_case}"));
        match service.handle_run_session(req).await {
            DaemonResponse::Error { code, message } => {
                assert_eq!(code, PREREG_RUN_INVALIDATED_CODE);
                assert!(message.contains("PreregRunInvalidated"));
            }
            other => panic!(
                "esperava falha fechada em handle_run_session após mutação de '{field_case}', obtido: {other:?}"
            ),
        }

        match service.handle_reconcile().await {
            DaemonResponse::Error { code, message } => {
                assert_eq!(code, PREREG_RUN_INVALIDATED_CODE);
                assert!(message.contains("PreregRunInvalidated"));
            }
            other => panic!(
                "esperava falha fechada em handle_reconcile após mutação de '{field_case}', obtido: {other:?}"
            ),
        }

        let promote_req = PromoteRequest {
            operation_id: hex::encode(op_id.as_bytes()),
            approvals: vec![],
        };
        match service.handle_promote(promote_req).await {
            DaemonResponse::Error { code, message } => {
                assert_eq!(code, PREREG_RUN_INVALIDATED_CODE);
                assert!(message.contains("PreregRunInvalidated"));
            }
            other => panic!(
                "esperava falha fechada em handle_promote após mutação de '{field_case}', obtido: {other:?}"
            ),
        }

        assert!(service.shutdown_reconciler(Duration::from_secs(5)).await);
    }

    // 2. O builder `with_operational_envelope` também não pode contornar `PreregContainmentLock`.
    let (fixture, service) = PreregTestFixture::build("envelope-builder-bypass", None, None).await;
    let mut service = service.with_operational_envelope(base_envelope.clone());
    let lock = service
        .lock_prereg_protocol("prereg-envelope-builder-guard")
        .expect("trava de protocolo deve ser aceita");
    let locked_digest = lock.locked_digest();

    let widened_envelope = base_envelope
        .clone()
        .with_max_dispatch_latency(Duration::from_secs(600))
        .with_allowed_network_destinations(["org/repo-prereg", "attacker/untrusted-repo"]);
    let service = service.with_operational_envelope(widened_envelope);

    assert_eq!(
        service.operational_envelope(),
        &base_envelope,
        "with_operational_envelope não pode sobrescrever o envelope sob trava"
    );
    assert_eq!(service.containment_config_digest(), locked_digest);
    assert!(matches!(
        service.verify_prereg_lock(),
        Err(PreregLockError::PreregRunInvalidated {
            ref mutated_field,
            expected_digest,
            actual_digest,
            ..
        }) if mutated_field == "operational_envelope"
            && expected_digest == locked_digest
            && actual_digest != locked_digest
    ));
    assert_eq!(service.prereg_invalidation_records().len(), 1);

    let (req, op_id) = fixture.signed_run_request("blocked-after-builder-envelope-mutation");
    match service.handle_run_session(req).await {
        DaemonResponse::Error { code, .. } => assert_eq!(code, PREREG_RUN_INVALIDATED_CODE),
        other => panic!("esperava erro prereg_run_invalidated em dispatch, obtido: {other:?}"),
    }
    match service.handle_reconcile().await {
        DaemonResponse::Error { code, .. } => assert_eq!(code, PREREG_RUN_INVALIDATED_CODE),
        other => panic!("esperava erro prereg_run_invalidated em reconcile, obtido: {other:?}"),
    }
    match service
        .handle_promote(PromoteRequest {
            operation_id: hex::encode(op_id.as_bytes()),
            approvals: vec![],
        })
        .await
    {
        DaemonResponse::Error { code, .. } => assert_eq!(code, PREREG_RUN_INVALIDATED_CODE),
        other => panic!("esperava erro prereg_run_invalidated em promote, obtido: {other:?}"),
    }
    match service.handle_health().await {
        DaemonResponse::Health(status) => {
            assert!(
                !status.ready,
                "health.ready deve ser false após tentativa de bypass via with_operational_envelope"
            );
        }
        other => panic!("esperava DaemonResponse::Health, obtido: {other:?}"),
    }

    assert!(service.shutdown_reconciler(Duration::from_secs(5)).await);
}
