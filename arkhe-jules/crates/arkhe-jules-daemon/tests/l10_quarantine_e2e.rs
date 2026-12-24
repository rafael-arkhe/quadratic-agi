use arkhe_federation_proto::{
    sign_quarantine_order, verify_correlated_audit_record, verify_quarantine_ack,
    NetworkQuarantineOrder, PROTOCOL_VERSION,
};
use arkhe_jules_core::{
    canonical_framed_session_parameters, wrap_untrusted_prompt, ApprovalSubmission, ContentHash,
    DaemonResponse, Did, ExecutedTestSummary, PromoteRequest, RequestIdentity, RunSessionRequest,
    SessionAttestationQuote, Timestamp, VerificationBundle, WorkIntent, WorkIntentType,
};
use arkhe_jules_daemon::{
    approval_evidence_hash, derive_request_identity, read_correlated_audit_log, AsyncSafetyPlane,
    AsyncSqliteJournal, CreatedSession, DaemonService, ExecutedSession, L10QuarantineGuard,
    RemoteSessionStatus, SessionExecutionError, SessionExecutor,
};
use arkhe_jules_journal::Status;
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

const KMS_KEY_VERSION: &str =
    "projects/arkhe/locations/global/keyRings/jules/cryptoKeys/worker/cryptoKeyVersions/1";

struct StubKmsSigner {
    key: SigningKey,
}

#[async_trait]
impl WorkerSigner for StubKmsSigner {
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

struct CountingExecutor {
    create_calls: AtomicUsize,
    poll_calls: AtomicUsize,
}

#[async_trait]
impl SessionExecutor for CountingExecutor {
    async fn create_session(
        &self,
        _permit: &DispatchPermit,
        _prompt: &str,
        _repo: &str,
        _branch: &str,
    ) -> Result<CreatedSession, SessionExecutionError> {
        self.create_calls.fetch_add(1, Ordering::SeqCst);
        Ok(CreatedSession {
            session_name: "sessions/l10-stub".into(),
            session_url: Some("https://jules.example/sessions/l10-stub".into()),
        })
    }

    async fn wait_for_completion(
        &self,
        session_name: &str,
    ) -> Result<ExecutedSession, SessionExecutionError> {
        Ok(ExecutedSession {
            session_name: session_name.to_string(),
            plan: serde_json::json!({"steps": ["noop"]}),
            diff: "diff --git a/a.rs b/a.rs\n+fn ok() {}\n".into(),
            diff_source: "stub".into(),
            tests: Vec::new(),
            vm_attestation: None,
            completed_at: Timestamp::now(),
        })
    }

    async fn poll_session(
        &self,
        session_name: &str,
    ) -> Result<RemoteSessionStatus, SessionExecutionError> {
        self.poll_calls.fetch_add(1, Ordering::SeqCst);
        Ok(RemoteSessionStatus::Completed(
            self.wait_for_completion(session_name).await?,
        ))
    }
}

struct StubSafetyPlane {
    key: SigningKey,
}

#[async_trait]
impl AsyncSafetyPlane for StubSafetyPlane {
    async fn evaluate_intent(
        &self,
        intent: &WorkIntent,
        policy_digest: &ContentHash,
        phase: arkhe_jules_core::GatePhase,
    ) -> Result<SafetyClearance, ContainmentRejection> {
        let now = Timestamp::now();
        let mut clearance = SafetyClearance {
            operation_id: intent.operation_id(),
            parameters_digest: intent.parameters_digest(),
            policy_digest: *policy_digest,
            model_weights_hash: default_model_weights_hash(),
            workload_id: ContentHash::hash(b"l10-e2e-workload-v1"),
            phase,
            issued_at: now,
            expires_at: Timestamp::from_secs(now.0 + 60),
            signer_key_id: "safety-plane-l10".into(),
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

#[tokio::test]
async fn daemon_blocks_dispatch_on_l10_quarantine_and_writes_audit() {
    let tmp_dir = std::env::temp_dir().join(format!("arkhe-jules-l10-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let journal_path = tmp_dir.join("journal.db");
    let audit_path = tmp_dir.join("daemon_correlated_audit.ndjson");

    let root_key = SigningKey::from_bytes(&[10u8; 32]);
    let approver_key = SigningKey::from_bytes(&[20u8; 32]);
    let verifier_key = SigningKey::from_bytes(&[30u8; 32]);
    let worker_key = SigningKey::from_bytes(&[40u8; 32]);
    let safety_key = SigningKey::from_bytes(&[50u8; 32]);
    let daemon_l10_key = SigningKey::from_bytes(&[60u8; 32]);
    let hub_key = SigningKey::from_bytes(&[61u8; 32]);
    let rogue_key = SigningKey::from_bytes(&[62u8; 32]);

    let manifest = TrustRootManifest::sign_with_workload_id(
        1,
        Timestamp::from_secs(1_700_000_000),
        vec![
            TrustRootKeyEntry {
                key_id: "approver-l10".into(),
                role: SignerRole::Approver,
                verifying_key_hex: hex::encode(approver_key.verifying_key().as_bytes()),
                kms_key_version: None,
            },
            TrustRootKeyEntry {
                key_id: "verifier-l10".into(),
                role: SignerRole::Verifier,
                verifying_key_hex: hex::encode(verifier_key.verifying_key().as_bytes()),
                kms_key_version: None,
            },
            TrustRootKeyEntry {
                key_id: "safety-plane-l10".into(),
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
        default_model_weights_hash(),
        ContentHash::hash(b"l10-e2e-workload-v1"),
        &root_key,
    )
    .unwrap();

    let journal = Arc::new(AsyncSqliteJournal::open(&journal_path).unwrap());
    let kms_signer = Arc::new(StubKmsSigner { key: worker_key });
    let executor = Arc::new(CountingExecutor {
        create_calls: AtomicUsize::new(0),
        poll_calls: AtomicUsize::new(0),
    });
    let safety_plane = Arc::new(StubSafetyPlane { key: safety_key });

    let l10_guard = Arc::new(
        L10QuarantineGuard::try_new(
            "jules-daemon-us-east-1".into(),
            "us-east-1".into(),
            daemon_l10_key.clone(),
            vec![hub_key.verifying_key()],
            audit_path.clone(),
        )
        .unwrap(),
    );

    let service = DaemonService::try_new(
        &manifest,
        &root_key.verifying_key(),
        ContentHash::hash(b"v1"),
        journal,
        kms_signer,
        Arc::clone(&executor) as Arc<dyn SessionExecutor>,
        Some(safety_plane),
    )
    .await
    .unwrap()
    .with_l10_quarantine(Arc::clone(&l10_guard));

    // 1. Pre-quarantine: handle_run_session is not blocked by L10 and emits run_session_admitted audit.
    let pre_resp = service
        .handle_run_session(RunSessionRequest {
            repo: "rafael-arkhe/quadratic-agi".into(),
            branch: "main".into(),
            prompt: "safe pre-quarantine check".into(),
            approvals: Vec::new(),
            idempotency_key: Some("corr-pre-l10".into()),
        })
        .await;
    if let DaemonResponse::Error { ref code, .. } = pre_resp {
        assert_ne!(
            code, "network_quarantined",
            "pre-quarantine request must not be blocked by L10"
        );
    }

    // 2. Rogue-signed NetworkQuarantineOrder is rejected fail-closed.
    let mut rogue_order = NetworkQuarantineOrder {
        protocol_version: PROTOCOL_VERSION.into(),
        order_id: "q-rogue-jules".into(),
        issuer_hub_id: "rogue-hub".into(),
        region_id: "us-east-1".into(),
        reason: "forged".into(),
        coherence_score_e6: 999_000,
        threshold_e6: 850_000,
        issued_at_unix: 1_700_000_000,
        expires_at_unix: 1_700_003_600,
        ..Default::default()
    };
    sign_quarantine_order(&mut rogue_order, &rogue_key);
    assert!(l10_guard.apply_quarantine_order(rogue_order).is_err());
    assert!(!l10_guard.is_quarantined());

    // 3. Trusted-hub-signed NetworkQuarantineOrder activates quarantine and returns signed QuarantineAck.
    let mut order = NetworkQuarantineOrder {
        protocol_version: PROTOCOL_VERSION.into(),
        order_id: "q-fleet-jules-001".into(),
        issuer_hub_id: "hub-coord-a".into(),
        region_id: "us-east-1".into(),
        reason: "fleet_emergent_budget_breach".into(),
        coherence_score_e6: 960_000,
        threshold_e6: 850_000,
        issued_at_unix: 1_700_000_200,
        expires_at_unix: 1_700_003_800,
        ..Default::default()
    };
    sign_quarantine_order(&mut order, &hub_key);
    let ack = l10_guard.apply_quarantine_order(order).unwrap();
    assert!(ack.quarantine_active);
    assert_eq!(ack.order_id, "q-fleet-jules-001");
    verify_quarantine_ack(&ack, &daemon_l10_key.verifying_key()).unwrap();
    assert!(l10_guard.is_quarantined());

    // 4. Under L10 quarantine, both handle_run_session and handle_promote fail closed without dispatching.
    let calls_before = executor.create_calls.load(Ordering::SeqCst);
    let blocked_run = service
        .handle_run_session(RunSessionRequest {
            repo: "rafael-arkhe/quadratic-agi".into(),
            branch: "main".into(),
            prompt: "must be blocked by L10 quarantine".into(),
            approvals: Vec::new(),
            idempotency_key: Some("corr-blocked-run".into()),
        })
        .await;
    match blocked_run {
        DaemonResponse::Error { code, message } => {
            assert_eq!(code, "network_quarantined");
            assert!(
                message.contains("FAIL_CLOSED: NETWORK_QUARANTINED"),
                "unexpected message: {message}"
            );
        }
        other => panic!("expected network_quarantined error, got {other:?}"),
    }
    assert_eq!(
        executor.create_calls.load(Ordering::SeqCst),
        calls_before,
        "quarantined daemon must never invoke SessionExecutor::create_session"
    );

    let blocked_promote = service
        .handle_promote(PromoteRequest {
            operation_id: hex::encode([0xab; 32]),
            approvals: Vec::new(),
        })
        .await;
    match blocked_promote {
        DaemonResponse::Error { code, message } => {
            assert_eq!(code, "network_quarantined");
            assert!(
                message.contains("FAIL_CLOSED: NETWORK_QUARANTINED"),
                "unexpected promote message: {message}"
            );
        }
        other => panic!("expected network_quarantined error on promote, got {other:?}"),
    }

    let poll_calls_before = executor.poll_calls.load(Ordering::SeqCst);
    let blocked_reconcile = service.handle_reconcile().await;
    match blocked_reconcile {
        DaemonResponse::Error { code, message } => {
            assert_eq!(code, "network_quarantined");
            assert!(
                message.contains("FAIL_CLOSED: NETWORK_QUARANTINED"),
                "unexpected reconcile message: {message}"
            );
        }
        other => panic!("expected network_quarantined error on reconcile, got {other:?}"),
    }
    assert_eq!(
        executor.poll_calls.load(Ordering::SeqCst),
        poll_calls_before,
        "quarantined daemon must never invoke SessionExecutor::poll_session"
    );

    // 5. Re-open L10QuarantineGuard on the same NDJSON file to prove restart prev_hash and quarantine continuity.
    drop(service);
    drop(l10_guard);
    let reopened = L10QuarantineGuard::try_new(
        "jules-daemon-us-east-1".into(),
        "us-east-1".into(),
        daemon_l10_key.clone(),
        vec![hub_key.verifying_key()],
        audit_path.clone(),
    )
    .unwrap();
    assert!(
        reopened.is_quarantined(),
        "reopened L10QuarantineGuard must remain quarantined after restart"
    );
    assert_eq!(
        reopened
            .active_order()
            .expect("restored active_order must be present")
            .order_id,
        "q-fleet-jules-001"
    );
    reopened
        .record_dispatch_audit(
            "post_restart_heartbeat",
            "corr-restart",
            &[0x55; 32],
            "",
            "restart_chain_ok",
        )
        .unwrap();

    // 6. Verify every CorrelatedAuditRecord in the durable NDJSON file (signatures + BLAKE3 chain).
    let records = read_correlated_audit_log(&audit_path).unwrap();
    assert_eq!(records.len(), 6, "expected 6 chained audit records");
    assert_eq!(records[0].stage, "run_session_admitted");
    assert_eq!(records[1].stage, "quarantine_applied");
    assert_eq!(records[2].stage, "run_session_rejected_quarantined");
    assert_eq!(records[3].stage, "promote_rejected_quarantined");
    assert_eq!(records[4].stage, "reconcile_rejected_quarantined");
    assert_eq!(records[5].stage, "post_restart_heartbeat");

    let mut expected_prev = vec![0u8; 32];
    let mut prev_clock = 0u64;
    for rec in &records {
        assert_eq!(rec.prev_hash, expected_prev);
        assert!(rec.logical_clock > prev_clock);
        let digest = verify_correlated_audit_record(rec, &daemon_l10_key.verifying_key()).unwrap();
        expected_prev = digest.to_vec();
        prev_clock = rec.logical_clock;
    }

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn l10_async_writer_actor_preserves_chain_and_avoids_worker_starvation_on_two_workers() {
    let tmp_dir = std::env::temp_dir().join(format!(
        "arkhe-jules-l10-e2e-2workers-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let journal_path = tmp_dir.join("journal.db");
    let audit_path = tmp_dir.join("daemon_correlated_audit.ndjson");

    let root_key = SigningKey::from_bytes(&[11u8; 32]);
    let approver_key = SigningKey::from_bytes(&[21u8; 32]);
    let verifier_key = SigningKey::from_bytes(&[31u8; 32]);
    let worker_key = SigningKey::from_bytes(&[41u8; 32]);
    let safety_key = SigningKey::from_bytes(&[51u8; 32]);
    let daemon_l10_key = SigningKey::from_bytes(&[63u8; 32]);
    let hub_key = SigningKey::from_bytes(&[64u8; 32]);

    let manifest = TrustRootManifest::sign_with_workload_id(
        1,
        Timestamp::from_secs(1_700_000_000),
        vec![
            TrustRootKeyEntry {
                key_id: "approver-l10".into(),
                role: SignerRole::Approver,
                verifying_key_hex: hex::encode(approver_key.verifying_key().as_bytes()),
                kms_key_version: None,
            },
            TrustRootKeyEntry {
                key_id: "verifier-l10".into(),
                role: SignerRole::Verifier,
                verifying_key_hex: hex::encode(verifier_key.verifying_key().as_bytes()),
                kms_key_version: None,
            },
            TrustRootKeyEntry {
                key_id: "safety-plane-l10".into(),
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
        default_model_weights_hash(),
        ContentHash::hash(b"l10-e2e-workload-v1"),
        &root_key,
    )
    .unwrap();

    let journal = Arc::new(AsyncSqliteJournal::open(&journal_path).unwrap());
    let kms_signer = Arc::new(StubKmsSigner { key: worker_key });
    let executor = Arc::new(CountingExecutor {
        create_calls: AtomicUsize::new(0),
        poll_calls: AtomicUsize::new(0),
    });
    let safety_plane = Arc::new(StubSafetyPlane { key: safety_key });

    let l10_guard = Arc::new(
        L10QuarantineGuard::try_new(
            "jules-daemon-2w".into(),
            "us-east-1".into(),
            daemon_l10_key.clone(),
            vec![hub_key.verifying_key()],
            audit_path.clone(),
        )
        .unwrap(),
    );

    let service = Arc::new(
        DaemonService::try_new(
            &manifest,
            &root_key.verifying_key(),
            ContentHash::hash(b"v1"),
            journal,
            kms_signer,
            Arc::clone(&executor) as Arc<dyn SessionExecutor>,
            Some(safety_plane),
        )
        .await
        .unwrap()
        .with_l10_quarantine(Arc::clone(&l10_guard)),
    );

    // Task leve concorrente que comprova ausência de starvation nas 2 worker threads do Tokio.
    let heartbeat_ticks = Arc::new(AtomicUsize::new(0));
    let heartbeat_stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let ticks_bg = Arc::clone(&heartbeat_ticks);
    let stop_bg = Arc::clone(&heartbeat_stop);
    let heartbeat_task = tokio::spawn(async move {
        while !stop_bg.load(Ordering::Relaxed) {
            ticks_bg.fetch_add(1, Ordering::Relaxed);
            tokio::task::yield_now().await;
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
    });

    // Fase 1: 16 requisições concorrentes pré-quarentena + aplicação assíncrona de quarentena.
    let mut pre_handles = Vec::new();
    for i in 0..16usize {
        let svc = Arc::clone(&service);
        pre_handles.push(tokio::spawn(async move {
            let resp = svc
                .handle_run_session(RunSessionRequest {
                    repo: "rafael-arkhe/quadratic-agi".into(),
                    branch: "main".into(),
                    prompt: format!("concurrent pre-quarantine {i}"),
                    approvals: Vec::new(),
                    idempotency_key: Some(format!("corr-2w-pre-{i}")),
                })
                .await;
            if let DaemonResponse::Error { ref code, .. } = resp {
                assert_ne!(code, "audit_sink_failed");
            }
        }));
    }

    let mut order = NetworkQuarantineOrder {
        protocol_version: PROTOCOL_VERSION.into(),
        order_id: "q-fleet-2w-001".into(),
        issuer_hub_id: "hub-coord-a".into(),
        region_id: "us-east-1".into(),
        reason: "concurrent_2worker_quarantine".into(),
        coherence_score_e6: 970_000,
        threshold_e6: 850_000,
        issued_at_unix: 1_700_000_200,
        expires_at_unix: 1_700_003_800,
        ..Default::default()
    };
    sign_quarantine_order(&mut order, &hub_key);
    let ack = l10_guard
        .apply_quarantine_order_async(order)
        .await
        .expect("apply_quarantine_order_async deve concluir sob carga concorrente");
    verify_quarantine_ack(&ack, &daemon_l10_key.verifying_key()).unwrap();

    for handle in pre_handles {
        handle.await.unwrap();
    }

    // Fase 2: 16 recusas concorrentes pós-quarentena (run_session + promote).
    let mut post_handles = Vec::new();
    for i in 0..8usize {
        let svc_run = Arc::clone(&service);
        post_handles.push(tokio::spawn(async move {
            let resp = svc_run
                .handle_run_session(RunSessionRequest {
                    repo: "rafael-arkhe/quadratic-agi".into(),
                    branch: "main".into(),
                    prompt: format!("concurrent blocked run {i}"),
                    approvals: Vec::new(),
                    idempotency_key: Some(format!("corr-2w-post-run-{i}")),
                })
                .await;
            assert!(
                matches!(resp, DaemonResponse::Error { ref code, .. } if code == "network_quarantined"),
                "esperado network_quarantined, obtido {resp:?}"
            );
        }));

        let svc_promote = Arc::clone(&service);
        post_handles.push(tokio::spawn(async move {
            let resp = svc_promote
                .handle_promote(PromoteRequest {
                    operation_id: hex::encode([i as u8; 32]),
                    approvals: Vec::new(),
                })
                .await;
            assert!(
                matches!(resp, DaemonResponse::Error { ref code, .. } if code == "network_quarantined"),
                "esperado network_quarantined em promote, obtido {resp:?}"
            );
        }));
    }

    for handle in post_handles {
        handle.await.unwrap();
    }

    heartbeat_stop.store(true, Ordering::Relaxed);
    heartbeat_task.await.unwrap();
    assert!(
        heartbeat_ticks.load(Ordering::Relaxed) >= 1,
        "task leve concorrente deve progredir sem starvation em runtime Tokio de 2 workers"
    );

    drop(service);
    drop(l10_guard);

    // Todos os 33 eventos (16 pré + 1 quarantine_applied + 16 pós) devem manter cadeia BLAKE3 e assinaturas íntegras.
    let records = read_correlated_audit_log(&audit_path).unwrap();
    assert_eq!(
        records.len(),
        33,
        "esperados 33 registros encadeados (16 pré + 1 quarentena + 16 pós)"
    );
    let mut expected_prev = vec![0u8; 32];
    let mut prev_clock = 0u64;
    for rec in &records {
        assert_eq!(rec.prev_hash, expected_prev);
        assert_eq!(rec.logical_clock, prev_clock + 1);
        let digest = verify_correlated_audit_record(rec, &daemon_l10_key.verifying_key()).unwrap();
        expected_prev = digest.to_vec();
        prev_clock = rec.logical_clock;
    }

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

struct StubAutoAcceptDiffVerifier {
    verifier_key: SigningKey,
}

#[async_trait]
impl DiffVerifier for StubAutoAcceptDiffVerifier {
    async fn verify_diff(
        &self,
        req: &VerificationRequest,
    ) -> Result<VerificationBundle, VerifierError> {
        let mut bundle = VerificationBundle {
            operation_id: req.operation_id,
            session_id: req.session_id.clone(),
            workload_id: ContentHash::hash(b"l10-e2e-verifier-workload-v1"),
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
            signer_key_id: "verifier-l10".into(),
            signature: Vec::new(),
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

struct MidFlightQuarantineExecutor {
    l10_guard: Arc<L10QuarantineGuard>,
    hub_key: SigningKey,
    verifier_key: SigningKey,
}

#[async_trait]
impl SessionExecutor for MidFlightQuarantineExecutor {
    async fn create_session(
        &self,
        _permit: &DispatchPermit,
        _prompt: &str,
        _repo: &str,
        _branch: &str,
    ) -> Result<CreatedSession, SessionExecutionError> {
        Ok(CreatedSession {
            session_name: "sessions/l10-inflight-autoaccept".into(),
            session_url: Some("https://jules.example/sessions/l10-inflight-autoaccept".into()),
        })
    }

    async fn wait_for_completion(
        &self,
        session_name: &str,
    ) -> Result<ExecutedSession, SessionExecutionError> {
        // Simula ativação de quarentena L10 enquanto a sessão já está em estado InFlight.
        let mut order = NetworkQuarantineOrder {
            protocol_version: PROTOCOL_VERSION.into(),
            order_id: "q-fleet-inflight-001".into(),
            issuer_hub_id: "hub-coord-a".into(),
            region_id: "us-east-1".into(),
            reason: "inflight_quarantine_activated".into(),
            coherence_score_e6: 980_000,
            threshold_e6: 850_000,
            issued_at_unix: 1_700_000_300,
            expires_at_unix: 1_700_003_900,
            ..Default::default()
        };
        sign_quarantine_order(&mut order, &self.hub_key);
        self.l10_guard
            .apply_quarantine_order_async(order)
            .await
            .expect("apply_quarantine_order_async durante sessão InFlight deve ter sucesso");

        let diff = "diff --git a/src/lib.rs b/src/lib.rs\n+fn safe_patch() {}\n";
        let issued_at = Timestamp::now();
        let mut quote = SessionAttestationQuote {
            session_name: session_name.to_string(),
            provider: "gcp-confidential-vm".into(),
            workload_id: ContentHash::hash(b"l10-e2e-session-workload-v1"),
            quote_digest: ContentHash::hash(format!("tee-quote:{session_name}").as_bytes()),
            diff_digest: ContentHash::hash(diff.as_bytes()),
            issued_at,
            signer_key_id: "verifier-l10".into(),
            signature_hex: String::new(),
        };
        let payload = quote.signing_payload().unwrap();
        quote.signature_hex = hex::encode(self.verifier_key.sign(payload.as_bytes()).to_bytes());

        Ok(ExecutedSession {
            session_name: session_name.to_string(),
            plan: serde_json::json!({"steps": ["patch"]}),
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
        Ok(RemoteSessionStatus::Running {
            state: format!("UNEXPECTED_POLL:{session_name}"),
        })
    }
}

#[tokio::test]
async fn l10_quarantine_blocks_inflight_auto_accept_finalization() {
    let tmp_dir = std::env::temp_dir().join(format!(
        "arkhe-jules-l10-e2e-inflight-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let journal_path = tmp_dir.join("journal.db");
    let audit_path = tmp_dir.join("daemon_correlated_audit.ndjson");

    let root_key = SigningKey::from_bytes(&[12u8; 32]);
    let approver_key = SigningKey::from_bytes(&[22u8; 32]);
    let verifier_key = SigningKey::from_bytes(&[32u8; 32]);
    let worker_key = SigningKey::from_bytes(&[42u8; 32]);
    let safety_key = SigningKey::from_bytes(&[52u8; 32]);
    let daemon_l10_key = SigningKey::from_bytes(&[65u8; 32]);
    let hub_key = SigningKey::from_bytes(&[66u8; 32]);
    let policy_digest = ContentHash::hash(b"v1-inflight-autoaccept");

    let manifest = TrustRootManifest::sign_with_workload_id(
        1,
        Timestamp::from_secs(1_700_000_000),
        vec![
            TrustRootKeyEntry {
                key_id: "approver-l10".into(),
                role: SignerRole::Approver,
                verifying_key_hex: hex::encode(approver_key.verifying_key().as_bytes()),
                kms_key_version: None,
            },
            TrustRootKeyEntry {
                key_id: "verifier-l10".into(),
                role: SignerRole::Verifier,
                verifying_key_hex: hex::encode(verifier_key.verifying_key().as_bytes()),
                kms_key_version: None,
            },
            TrustRootKeyEntry {
                key_id: "safety-plane-l10".into(),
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
        default_model_weights_hash(),
        ContentHash::hash(b"l10-e2e-workload-v1"),
        &root_key,
    )
    .unwrap();

    let journal = Arc::new(AsyncSqliteJournal::open(&journal_path).unwrap());
    let kms_signer = Arc::new(StubKmsSigner { key: worker_key });
    let safety_plane = Arc::new(StubSafetyPlane { key: safety_key });
    let diff_verifier = Arc::new(StubAutoAcceptDiffVerifier {
        verifier_key: verifier_key.clone(),
    });

    let l10_guard = Arc::new(
        L10QuarantineGuard::try_new(
            "jules-daemon-inflight".into(),
            "us-east-1".into(),
            daemon_l10_key.clone(),
            vec![hub_key.verifying_key()],
            audit_path.clone(),
        )
        .unwrap(),
    );

    let executor = Arc::new(MidFlightQuarantineExecutor {
        l10_guard: Arc::clone(&l10_guard),
        hub_key,
        verifier_key,
    });

    let service = DaemonService::try_new(
        &manifest,
        &root_key.verifying_key(),
        policy_digest,
        Arc::clone(&journal),
        kms_signer,
        executor,
        Some(safety_plane),
    )
    .await
    .unwrap()
    .with_diff_verifier(diff_verifier)
    .with_review_policy(ReviewPolicy {
        max_diff_digest_allowed_to_autaccept: true,
        ..Default::default()
    })
    .with_l10_quarantine(Arc::clone(&l10_guard));

    let repo = "rafael-arkhe/quadratic-agi";
    let branch = "main";
    let prompt = "patch seguro elegivel para auto-accept";
    let idempotency_key = "corr-inflight-autoaccept";

    let envelope = wrap_untrusted_prompt(prompt);
    let parameters = canonical_framed_session_parameters(
        repo,
        branch,
        &envelope.framed_prompt,
        &envelope.envelope_hash,
    );
    let request_identity = derive_request_identity(Some(idempotency_key), &parameters);
    let intent = WorkIntent {
        requested_by: Did("did:arkhe:user".into()),
        intent_type: WorkIntentType::RunJulesSession,
        target: ContentHash::hash(repo.as_bytes()),
        parameters,
        context: Vec::new(),
        request_identity: RequestIdentity(request_identity),
        created_at: Timestamp::from_secs(1_700_000_000),
    };
    let op_id = intent.operation_id();
    let approval_hash = approval_evidence_hash(&op_id, &intent.parameters_digest(), &policy_digest);
    let approval_payload = approval_signing_payload(&approval_hash, &op_id);
    let approval_sig = approver_key.sign(approval_payload.as_bytes());

    let resp = service
        .handle_run_session(RunSessionRequest {
            repo: repo.into(),
            branch: branch.into(),
            prompt: prompt.into(),
            approvals: vec![ApprovalSubmission {
                key_id: "approver-l10".into(),
                signature_hex: hex::encode(approval_sig.to_bytes()),
            }],
            idempotency_key: Some(idempotency_key.into()),
        })
        .await;

    match resp {
        DaemonResponse::Error { code, message } => {
            assert_eq!(
                code, "network_quarantined",
                "finalização pós-quarentena L10 deve falhar fechado com network_quarantined"
            );
            assert!(
                message.contains("FAIL_CLOSED: NETWORK_QUARANTINED"),
                "mensagem inesperada na finalização bloqueada: {message}"
            );
        }
        other => panic!(
            "esperado DaemonResponse::Error(network_quarantined) na finalização InFlight, obtido {other:?}"
        ),
    }

    let persisted_status = journal.get_status(&op_id).await.unwrap();
    assert_ne!(
        persisted_status,
        Some(Status::Completed),
        "operação InFlight não pode ser auto-promovida para Status::Completed sob quarentena L10"
    );
    assert_eq!(
        persisted_status,
        Some(Status::ManualReconciliationRequired),
        "operação InFlight bloqueada na finalização L10 deve ser quarentenada em ManualReconciliationRequired"
    );

    let metrics_snapshot = service.render_prometheus_metrics();
    assert!(
        metrics_snapshot.contains("arkhe_jules_daemon_l10_quarantine_blocks_total 1"),
        "métrica de bloqueio L10 deve contabilizar bloqueio na finalização: {metrics_snapshot}"
    );

    drop(service);
    drop(l10_guard);

    let records = read_correlated_audit_log(&audit_path).unwrap();
    assert_eq!(records.len(), 3, "esperados 3 registros encadeados");
    assert_eq!(records[0].stage, "run_session_admitted");
    assert_eq!(records[1].stage, "quarantine_applied");
    assert_eq!(records[2].stage, "finalize_rejected_quarantined");
    assert_eq!(records[2].correlation_id, op_id.to_hex());

    let mut expected_prev = vec![0u8; 32];
    let mut prev_clock = 0u64;
    for rec in &records {
        assert_eq!(rec.prev_hash, expected_prev);
        assert!(rec.logical_clock > prev_clock);
        let digest = verify_correlated_audit_record(rec, &daemon_l10_key.verifying_key()).unwrap();
        expected_prev = digest.to_vec();
        prev_clock = rec.logical_clock;
    }

    let _ = std::fs::remove_dir_all(&tmp_dir);
}
