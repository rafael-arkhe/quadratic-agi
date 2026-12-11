//! Testes de integração das propriedades de segurança.

use arkhe_core::autonomy::{Action, Operation};
use arkhe_core::capabilities::{Capability, CapabilityNamespace};
use arkhe_core::enforcement::{FailClosedGate, Verdict};
use arkhe_core::executor::{AuthorizedAction, Effect, Executor};
use arkhe_crypto::attestation::RemoteAttestation;
use arkhe_crypto::key_release::KeyReleaseGate;
use arkhe_crypto::nonce_store::InMemoryNonceStore;
use arkhe_governance::rsi::{RsiMitigations, Update, ValidationEvidence};
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;

#[test]
fn empty_gate_denies() {
    let gate = FailClosedGate::new();
    let action = Action::new(Operation::Test);
    assert!(matches!(gate.evaluate(&action), Verdict::Denied { .. }));
}

#[test]
fn executor_requires_authorized_action() {
    struct Noop;
    impl Effect for Noop {
        fn apply(&self, _: &Action) -> Result<(), String> {
            Ok(())
        }
    }
    let exec = Executor::new(Noop);
    let auth = AuthorizedAction {
        action: Action::new(Operation::WriteFile),
        capabilities: CapabilityNamespace::new(),
    };
    assert!(exec.run(auth, &Capability("write".into())).is_err());
}

#[test]
fn key_release_rejects_unissued_challenge() {
    let sk = SigningKey::generate(&mut OsRng);
    let trusted = vec![sk.verifying_key()];
    let mut gate = KeyReleaseGate::new(vec![1, 2, 3], [2u8; 32], InMemoryNonceStore::new());
    let att = RemoteAttestation {
        nonce: [7u8; 32],
        measurement: [2u8; 32],
        epoch: 10,
        vendor_signature: [0u8; 64],
        vendor_public_key: sk.verifying_key().to_bytes(),
    };
    assert!(gate
        .release(&att, &[7u8; 32], &[9u8; 32], 10, &trusted)
        .is_none());
}

#[test]
fn rsi_rejects_unapproved_evidence() {
    let sk = SigningKey::generate(&mut OsRng);
    let authorized = vec![sk.verifying_key()];
    let m = RsiMitigations { current_epoch: 10 };
    let update = Update {
        changes_weights: true,
        changes_constitution: false,
        description: "u".into(),
        package_hash: [7u8; 32],
    };
    let evidence = ValidationEvidence {
        update_hash: RsiMitigations::hash_update(&update),
        report_hash: [9u8; 32],
        verifier_signature: [0u8; 64],
        verifier_public_key: sk.verifying_key().to_bytes(),
        epoch: 10,
        approved: false,
    };
    assert!(!m.permits_update(&update, &[7u8; 32], Some(&evidence), &authorized));
}

#[test]
fn kernel_authorize_fails_closed_when_evidential_logging_fails() {
    use arkhe_core::autonomy::AutonomyLimits;
    use arkhe_core::enforcement::Verifier;
    use arkhe_core::ArkheKernel;
    use arkhe_wormgraph::FailClosedErrorClient;
    use std::sync::Arc;

    struct AllowAll;
    impl Verifier for AllowAll {
        fn name(&self) -> &str {
            "allow-all"
        }
        fn verify(&self, _action: &Action) -> Verdict {
            Verdict::Allowed
        }
    }

    let mut gate = FailClosedGate::new();
    gate.register(Box::new(AllowAll));
    let mut caps = CapabilityNamespace::new();
    caps.grant(Capability("read".into()));

    let kernel = ArkheKernel::with_evidential_client(
        gate,
        AutonomyLimits::default(),
        caps,
        Arc::new(FailClosedErrorClient::new("evidential daemon unreachable")),
    );

    let res = kernel.authorize(&Action::new(Operation::ReadFile));
    match res {
        Err(Verdict::Denied { reason }) => {
            assert!(
                reason.contains("evidential log failed closed"),
                "unexpected denial reason: {reason}"
            );
        }
        other => panic!("expected fail-closed denial, got {other:?}"),
    }
}

#[test]
fn executor_run_fails_closed_without_applying_effect_when_evidential_logging_fails() {
    use arkhe_wormgraph::FailClosedErrorClient;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    struct CountingEffect(Arc<AtomicUsize>);
    impl Effect for CountingEffect {
        fn apply(&self, _: &Action) -> Result<(), String> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    let calls = Arc::new(AtomicUsize::new(0));
    let executor = Executor::with_evidential_client(
        CountingEffect(Arc::clone(&calls)),
        Arc::new(FailClosedErrorClient::new("evidential daemon offline")),
    );

    let mut caps = CapabilityNamespace::new();
    caps.grant(Capability("write".into()));
    let auth = AuthorizedAction {
        action: Action::new(Operation::WriteFile),
        capabilities: caps,
    };

    let err = executor
        .run(auth, &Capability("write".into()))
        .expect_err("executor must fail closed when evidential logging fails");
    assert!(
        err.contains("evidential log failed closed"),
        "unexpected error: {err}"
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "effect must never be applied when evidential log fails"
    );
}

#[test]
fn orchestrator_run_logs_verdicts_and_fails_closed_on_evidential_error() {
    use arkhe_agents::agent::{
        AgentContext, AgentVerdict, Family, FalsifierPair, InvariantAgent, InvariantId, Poc,
        Severity, Tool,
    };
    use arkhe_agents::orchestrator::{AgentOrchestrator, Budget};
    use arkhe_wormgraph::{
        spawn_ephemeral_isolated_client, EvidentialError, FailClosedErrorClient,
    };
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::time::Duration;

    struct DummyAgent {
        pair: FalsifierPair,
    }
    impl DummyAgent {
        fn new() -> Self {
            let poc = Poc {
                input: vec![1, 2, 3],
                pre_state: "pre".into(),
                action: "act".into(),
                expected: "ok".into(),
                poc_hash: arkhe_core::ContentHash([0u8; 32]),
            };
            Self {
                pair: FalsifierPair {
                    valid_poc: poc.clone(),
                    invalid_poc: poc,
                },
            }
        }
    }
    impl InvariantAgent for DummyAgent {
        fn id(&self) -> InvariantId {
            InvariantId(1)
        }
        fn family(&self) -> Family {
            Family::AiAgentSecurity
        }
        fn severity(&self) -> Severity {
            Severity::High
        }
        fn primary_tool(&self) -> Tool {
            Tool::Foundry
        }
        fn falsifiers(&self) -> &FalsifierPair {
            &self.pair
        }
        fn decay_review(&self) -> u64 {
            10_000
        }
        fn evaluate(&self, _ctx: &AgentContext) -> AgentVerdict {
            AgentVerdict::Clean {
                invariant_id: InvariantId(1),
                evidence: vec![],
                tool_used: Tool::Foundry,
                evaluated_at: 100,
            }
        }
    }

    let ctx = AgentContext {
        chain_id: 1,
        block_number: 42,
        block_timestamp: 100,
        target_address: [0u8; 20],
        calldata: &[],
        storage_snapshot: &[],
    };

    let client = spawn_ephemeral_isolated_client().expect("ephemeral daemon");
    let orch_ok = AgentOrchestrator::with_evidential_client(
        vec![Box::new(DummyAgent::new())],
        vec![],
        Budget {
            max_wall_time: Duration::from_secs(5),
            per_archetype: HashMap::new(),
        },
        Arc::clone(&client),
    );
    let report = orch_ok.run(&ctx, 100).expect("orchestrator run should succeed");
    assert_eq!(report.verdicts.len(), 1);
    assert_eq!(client.len().expect("len"), 1);

    let orch_fail = AgentOrchestrator::with_evidential_client(
        vec![Box::new(DummyAgent::new())],
        vec![],
        Budget {
            max_wall_time: Duration::from_secs(5),
            per_archetype: HashMap::new(),
        },
        Arc::new(FailClosedErrorClient::new("daemon down")),
    );
    let err = orch_fail
        .run(&ctx, 100)
        .err()
        .expect("orchestrator must fail closed when evidential logging fails");
    assert!(matches!(err, EvidentialError::Unavailable(_)));
}

#[test]
fn isolated_daemon_detects_tampered_dropped_and_genesis_rewritten_records() {
    use arkhe_core::autonomy::AutonomyLimits;
    use arkhe_core::enforcement::Verifier;
    use arkhe_core::ArkheKernel;
    use arkhe_wormgraph::{
        spawn_isolated_daemon, verify_records_against_anchor, EvidentialLogClient,
        EvidentialRecord, ExternalCheckpointAnchor, FileCheckpointAnchor, GENESIS_HASH,
    };
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct AllowAll;
    impl Verifier for AllowAll {
        fn name(&self) -> &str {
            "allow-all"
        }
        fn verify(&self, _action: &Action) -> Verdict {
            Verdict::Allowed
        }
    }

    struct Noop;
    impl Effect for Noop {
        fn apply(&self, _: &Action) -> Result<(), String> {
            Ok(())
        }
    }

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("arkhe-qagi-sec-test-{nonce}"));
    std::fs::create_dir_all(&dir).unwrap();
    let wal_path = dir.join("evidential.wal.jsonl");
    let anchor_path = dir.join("external_anchor.jsonl");
    let socket_path = dir.join("evidential.sock");

    let anchor: Arc<dyn ExternalCheckpointAnchor> =
        Arc::new(FileCheckpointAnchor::new(&anchor_path));
    let handle = spawn_isolated_daemon(wal_path, socket_path, Arc::clone(&anchor), 1)
        .expect("spawn isolated daemon");
    let client: Arc<dyn EvidentialLogClient> = Arc::new(handle.client());

    let mut gate = FailClosedGate::new();
    gate.register(Box::new(AllowAll));
    let mut caps = CapabilityNamespace::new();
    caps.grant(Capability("write".into()));

    let kernel = ArkheKernel::with_evidential_client(
        gate,
        AutonomyLimits::default(),
        caps,
        Arc::clone(&client),
    );
    let executor = Executor::with_evidential_client(Noop, Arc::clone(&client));

    // Authorize + Execute -> appends 3 records (kernel.authorize, executor.intent, executor.completed).
    let auth = kernel
        .authorize(&Action::new(Operation::WriteFile))
        .expect("authorize");
    executor
        .run(auth, &Capability("write".into()))
        .expect("execute");

    let records = client.all_records().expect("all_records");
    assert_eq!(records.len(), 3);

    let anchored = anchor
        .latest_checkpoint()
        .expect("read anchor")
        .expect("anchored checkpoint must exist");
    assert_eq!(anchored.tree_size, 3);
    anchored
        .verify_signature()
        .expect("ML-DSA-65 checkpoint signature must verify");

    let proof = client
        .consistency_proof(anchored.tree_size, records.len() as u64)
        .expect("consistency proof");
    verify_records_against_anchor(&records, &anchored, Some(&proof))
        .expect("genuine records must verify against external anchor");

    // 1. Tampered record must be rejected.
    let mut tampered = records.clone();
    tampered[1].payload.push(0xFF);
    assert!(
        verify_records_against_anchor(&tampered, &anchored, None).is_err(),
        "tampered record must be detected"
    );

    // 2. Dropped/truncated record must be rejected.
    let dropped = &records[..records.len() - 1];
    assert!(
        verify_records_against_anchor(dropped, &anchored, None).is_err(),
        "dropped record must be detected against external anchor"
    );

    // 3. Full local rewrite from GENESIS_HASH must be rejected against external anchor.
    let mut forged = Vec::new();
    let mut prev = GENESIS_HASH;
    for i in 0..3u64 {
        let rec = EvidentialRecord::build(i, format!("forged-event-{i}").into_bytes(), 999 + i, prev);
        prev = rec.hash;
        forged.push(rec);
    }
    EvidentialRecord::verify_slice(&forged).expect("forged chain is internally self-consistent");
    assert!(
        verify_records_against_anchor(&forged, &anchored, None).is_err(),
        "rewritten chain from GENESIS_HASH must fail verification against external anchor"
    );

    drop(handle);
    let _ = std::fs::remove_dir_all(&dir);
}
