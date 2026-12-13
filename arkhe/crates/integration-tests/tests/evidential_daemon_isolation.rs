//! Integration tests for remote TEE `TeeEvidentialService` isolation, mTLS + SPIFFE
//! enforcement, pinned `ML-DSA-65` keys, witness-quorum-before-WAL rollback, and shared
//! operational chain across `ArkheKernel`, `Executor`, and `AgentOrchestrator`.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use arkhe_agents::agent::{
    AgentContext, AgentVerdict, FalsifierPair, Family, InvariantAgent, InvariantId, Poc, Severity,
    Tool,
};
use arkhe_agents::orchestrator::{AgentOrchestrator, Budget};
use arkhe_core::autonomy::{Action, AutonomyLimits, DefaultPolicy, Operation};
use arkhe_core::capabilities::{Capability, CapabilityNamespace};
use arkhe_core::enforcement::{FailClosedGate, Verifier};
use arkhe_core::executor::{Effect, Executor};
use arkhe_core::registry::{ArkheInvariant, VerificationOutcome};
use arkhe_core::ArkheKernel;
use arkhe_evidence_client::{
    verify_records_against_anchor, EvidentialError, EvidentialLogClient, MtlsClientConfig,
    MtlsEvidentialLogClient, PinnedEnclaveTrust, SpiffeIdentity, TeePlatform,
};
use arkhe_evidence_service::{
    spawn_mtls_service, EnclaveSigner, InMemoryWitness, MtlsServerConfig, RemoteWitness,
    SealedEnclaveSigner, TeeEvidentialService, WitnessQuorumAnchor,
};
use ed25519_dalek::SigningKey;
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, SanType};

struct AllowAllVerifier;
impl Verifier for AllowAllVerifier {
    fn name(&self) -> &str {
        "allow-all"
    }
    fn covered_invariants(&self) -> &[ArkheInvariant] {
        &ArkheInvariant::ALL
    }
    fn verify(&self, _: &Action) -> VerificationOutcome {
        VerificationOutcome::Pass
    }
}

struct NoopEffect;
impl Effect for NoopEffect {
    fn apply(&self, _: &Action) -> Result<(), String> {
        Ok(())
    }
}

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

struct TestPki {
    ca_pem: Vec<u8>,
    server_spiffe: SpiffeIdentity,
    server_cert_pem: Vec<u8>,
    server_key_pem: Vec<u8>,
    client_spiffe: SpiffeIdentity,
    client_cert_pem: Vec<u8>,
    client_key_pem: Vec<u8>,
    rogue_spiffe: SpiffeIdentity,
    rogue_cert_pem: Vec<u8>,
    rogue_key_pem: Vec<u8>,
}

fn generate_test_pki() -> TestPki {
    let mut ca_params = CertificateParams::new(vec![]).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem = ca_cert.pem().into_bytes();

    let server_spiffe =
        SpiffeIdentity::parse("spiffe://arkhe.internal/ns/tee/sa/evidence-log").unwrap();
    let client_spiffe =
        SpiffeIdentity::parse("spiffe://arkhe.internal/ns/ops/sa/executor").unwrap();
    let rogue_spiffe =
        SpiffeIdentity::parse("spiffe://arkhe.internal/ns/untrusted/sa/rogue").unwrap();

    let mut server_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    server_params
        .subject_alt_names
        .push(SanType::URI(server_spiffe.as_str().try_into().unwrap()));
    let server_key = KeyPair::generate().unwrap();
    let server_cert = server_params
        .signed_by(&server_key, &ca_cert, &ca_key)
        .unwrap();

    let mut client_params = CertificateParams::new(vec![]).unwrap();
    client_params
        .subject_alt_names
        .push(SanType::URI(client_spiffe.as_str().try_into().unwrap()));
    let client_key = KeyPair::generate().unwrap();
    let client_cert = client_params
        .signed_by(&client_key, &ca_cert, &ca_key)
        .unwrap();

    let mut rogue_params = CertificateParams::new(vec![]).unwrap();
    rogue_params
        .subject_alt_names
        .push(SanType::URI(rogue_spiffe.as_str().try_into().unwrap()));
    let rogue_key = KeyPair::generate().unwrap();
    let rogue_cert = rogue_params
        .signed_by(&rogue_key, &ca_cert, &ca_key)
        .unwrap();

    TestPki {
        ca_pem,
        server_spiffe,
        server_cert_pem: server_cert.pem().into_bytes(),
        server_key_pem: server_key.serialize_pem().into_bytes(),
        client_spiffe,
        client_cert_pem: client_cert.pem().into_bytes(),
        client_key_pem: client_key.serialize_pem().into_bytes(),
        rogue_spiffe,
        rogue_cert_pem: rogue_cert.pem().into_bytes(),
        rogue_key_pem: rogue_key.serialize_pem().into_bytes(),
    }
}

struct TestEnclave {
    signer: Arc<dyn EnclaveSigner>,
    w1: Arc<InMemoryWitness>,
    w2: Arc<InMemoryWitness>,
    w3: Arc<InMemoryWitness>,
    quorum: Arc<WitnessQuorumAnchor>,
    pinned_trust: PinnedEnclaveTrust,
}

fn provision_test_enclave(seed: u8) -> TestEnclave {
    let att_root_sk = SigningKey::from_bytes(&[seed; 32]);
    let measurement_hex = hex::encode([seed.wrapping_add(1); 48]);
    let signer: Arc<dyn EnclaveSigner> = Arc::new(
        SealedEnclaveSigner::provision(TeePlatform::IntelTdx, &measurement_hex, &att_root_sk)
            .expect("provision enclave signer"),
    );

    let w1 = Arc::new(InMemoryWitness::new("witness-eu-1", [0x11; 32]));
    let w2 = Arc::new(InMemoryWitness::new("witness-us-2", [0x22; 32]));
    let w3 = Arc::new(InMemoryWitness::new("witness-ap-3", [0x33; 32]));

    let pinned_trust = PinnedEnclaveTrust {
        expected_platform: TeePlatform::IntelTdx,
        expected_measurement_hex: measurement_hex,
        attestation_root_public_key_hex: hex::encode(att_root_sk.verifying_key().to_bytes()),
        pinned_public_key_hex: signer.public_key_hex(),
        trusted_witnesses: vec![
            w1.trusted_descriptor(),
            w2.trusted_descriptor(),
            w3.trusted_descriptor(),
        ],
        witness_quorum_threshold: 2,
    };

    let quorum = Arc::new(
        WitnessQuorumAnchor::new(
            vec![
                Arc::clone(&w1) as Arc<dyn RemoteWitness>,
                Arc::clone(&w2) as Arc<dyn RemoteWitness>,
                Arc::clone(&w3) as Arc<dyn RemoteWitness>,
            ],
            2,
            pinned_trust.clone(),
        )
        .expect("witness quorum"),
    );

    TestEnclave {
        signer,
        w1,
        w2,
        w3,
        quorum,
        pinned_trust,
    }
}

#[test]
fn tee_service_shares_continuous_chain_and_survives_restart() {
    let dir = tempfile::tempdir().unwrap();
    let wal_path = dir.path().join("evidential.wal.jsonl");
    let pki = generate_test_pki();
    let enclave = provision_test_enclave(0x55);
    let _keep_w3 = Arc::clone(&enclave.w3);

    let service = Arc::new(
        TeeEvidentialService::open(
            wal_path.clone(),
            Arc::clone(&enclave.signer),
            Arc::clone(&enclave.quorum),
        )
        .expect("open service"),
    );
    let handle = spawn_mtls_service(
        service,
        "127.0.0.1:0",
        MtlsServerConfig {
            server_cert_pem: pki.server_cert_pem.clone(),
            server_key_pem: pki.server_key_pem.clone(),
            client_ca_bundle_pem: pki.ca_pem.clone(),
            allowed_client_spiffe_ids: vec![pki.client_spiffe.clone()],
            io_timeout: Duration::from_secs(5),
        },
    )
    .expect("spawn mTLS service");

    let client: Arc<dyn EvidentialLogClient> = Arc::new(
        MtlsEvidentialLogClient::new(MtlsClientConfig {
            endpoint: handle.endpoint(),
            server_name: "localhost".to_string(),
            workload_spiffe_id: pki.client_spiffe.clone(),
            expected_server_spiffe_id: pki.server_spiffe.clone(),
            client_cert_pem: pki.client_cert_pem.clone(),
            client_key_pem: pki.client_key_pem.clone(),
            ca_bundle_pem: pki.ca_pem.clone(),
            pinned_trust: enclave.pinned_trust.clone(),
            connect_timeout: Duration::from_secs(5),
            rpc_timeout: Duration::from_secs(5),
        })
        .expect("create mTLS client"),
    );

    let pinned_pk = client.public_key_hex().expect("public_key_hex");

    let mut gate = FailClosedGate::new();
    gate.register(Box::new(AllowAllVerifier));
    let mut caps = CapabilityNamespace::new();
    caps.grant(Capability("read".into()));
    let limits = AutonomyLimits {
        policy: DefaultPolicy,
        allow_consequential: true,
    };

    let kernel = ArkheKernel::new(gate, limits, caps, Arc::clone(&client));
    let executor = Executor::new(NoopEffect, Arc::clone(&client));
    let orchestrator = AgentOrchestrator::new(
        vec![Box::new(DummyAgent::new())],
        vec![],
        Budget {
            max_wall_time: Duration::from_secs(5),
            per_archetype: HashMap::from([(Tool::Foundry, Duration::from_secs(5))]),
        },
        Arc::clone(&client),
    );

    // 1. Kernel authorize -> record 0
    let auth = kernel
        .authorize(&Action::new(Operation::ReadFile))
        .expect("authorize");
    // 2. Executor run -> records 1 (intent) and 2 (completed)
    executor
        .run(auth, &Capability("read".into()))
        .expect("execute");
    // 3. Executor capability denial -> record 3 (kernel.authorize) and 4 (capability_denied)
    let auth_no_admin = kernel
        .authorize(&Action::new(Operation::ReadFile))
        .expect("authorize second");
    assert!(executor
        .run(auth_no_admin, &Capability("admin".into()))
        .is_err());
    // 4. Orchestrator run -> record 5 (orchestrator.run)
    let ctx = AgentContext {
        chain_id: 1,
        block_number: 42,
        block_timestamp: 100,
        target_address: [0u8; 20],
        calldata: &[],
        storage_snapshot: &[],
    };
    let report = orchestrator.run(&ctx, 100).expect("orchestrator run");
    assert_eq!(report.verdicts.len(), 1);

    // Confirm all 3 operational components share a single continuous chain of 6 records.
    let records = client.all_records().expect("all_records");
    assert_eq!(records.len(), 6);
    let kinds: Vec<String> = records
        .iter()
        .map(|r| {
            let v: serde_json::Value = serde_json::from_slice(&r.payload).unwrap();
            v["kind"].as_str().unwrap().to_string()
        })
        .collect();
    assert_eq!(
        kinds,
        vec![
            "kernel.authorize",
            "executor.intent",
            "executor.completed",
            "kernel.authorize",
            "executor.capability_denied",
            "orchestrator.run",
        ]
    );

    // Restart service and confirm WAL + pinned cryptographic identity are preserved.
    handle.shutdown();
    let restarted = Arc::new(
        TeeEvidentialService::open(
            wal_path,
            Arc::clone(&enclave.signer),
            Arc::clone(&enclave.quorum),
        )
        .expect("reopen service"),
    );
    let handle2 = spawn_mtls_service(
        restarted,
        "127.0.0.1:0",
        MtlsServerConfig {
            server_cert_pem: pki.server_cert_pem,
            server_key_pem: pki.server_key_pem,
            client_ca_bundle_pem: pki.ca_pem.clone(),
            allowed_client_spiffe_ids: vec![pki.client_spiffe.clone()],
            io_timeout: Duration::from_secs(5),
        },
    )
    .expect("respawn mTLS service");

    let client2: Arc<dyn EvidentialLogClient> = Arc::new(
        MtlsEvidentialLogClient::new(MtlsClientConfig {
            endpoint: handle2.endpoint(),
            server_name: "localhost".to_string(),
            workload_spiffe_id: pki.client_spiffe,
            expected_server_spiffe_id: pki.server_spiffe,
            client_cert_pem: pki.client_cert_pem,
            client_key_pem: pki.client_key_pem,
            ca_bundle_pem: pki.ca_pem,
            pinned_trust: enclave.pinned_trust.clone(),
            connect_timeout: Duration::from_secs(5),
            rpc_timeout: Duration::from_secs(5),
        })
        .expect("recreate mTLS client"),
    );

    assert_eq!(
        client2.public_key_hex().expect("pk after restart"),
        pinned_pk,
        "pinned ML-DSA-65 public key must remain identical across restarts"
    );
    assert_eq!(client2.len().expect("len after restart"), 6);

    let cp = client2
        .latest_checkpoint()
        .expect("latest_checkpoint")
        .expect("checkpoint restored");
    let after_restart = client2.all_records().expect("records after restart");
    verify_records_against_anchor(&after_restart, &cp, &enclave.pinned_trust, None)
        .expect("restarted service chain verifies against pinned enclave trust");

    handle2.shutdown();
}

#[test]
fn tee_service_rejects_unauthorized_spiffe_client() {
    let dir = tempfile::tempdir().unwrap();
    let wal_path = dir.path().join("evidential.wal.jsonl");
    let pki = generate_test_pki();
    let enclave = provision_test_enclave(0x66);
    let _keep_w3 = Arc::clone(&enclave.w3);

    let service = Arc::new(
        TeeEvidentialService::open(wal_path, enclave.signer, enclave.quorum).expect("open service"),
    );
    let handle = spawn_mtls_service(
        service,
        "127.0.0.1:0",
        MtlsServerConfig {
            server_cert_pem: pki.server_cert_pem,
            server_key_pem: pki.server_key_pem,
            client_ca_bundle_pem: pki.ca_pem.clone(),
            allowed_client_spiffe_ids: vec![pki.client_spiffe],
            io_timeout: Duration::from_secs(5),
        },
    )
    .expect("spawn mTLS service");

    let rogue_client = MtlsEvidentialLogClient::new(MtlsClientConfig {
        endpoint: handle.endpoint(),
        server_name: "localhost".to_string(),
        workload_spiffe_id: pki.rogue_spiffe,
        expected_server_spiffe_id: pki.server_spiffe,
        client_cert_pem: pki.rogue_cert_pem,
        client_key_pem: pki.rogue_key_pem,
        ca_bundle_pem: pki.ca_pem,
        pinned_trust: enclave.pinned_trust,
        connect_timeout: Duration::from_secs(5),
        rpc_timeout: Duration::from_secs(5),
    })
    .expect("create rogue mTLS client");

    let res = rogue_client.append(b"unauthorized".to_vec());
    assert!(
        res.is_err(),
        "TEE service must reject connection from unauthorized SPIFFE identity, got {res:?}"
    );

    handle.shutdown();
}

#[test]
fn signed_checkpoint_rejects_valid_signature_from_unpinned_key() {
    let dir = tempfile::tempdir().unwrap();
    let wal_path = dir.path().join("wal.jsonl");
    let pki = generate_test_pki();
    let enclave_a = provision_test_enclave(0x77);
    let enclave_b = provision_test_enclave(0x88);
    assert_ne!(
        enclave_a.pinned_trust.pinned_public_key_hex,
        enclave_b.pinned_trust.pinned_public_key_hex
    );

    let service = Arc::new(
        TeeEvidentialService::open(wal_path, enclave_a.signer, enclave_a.quorum)
            .expect("open service"),
    );
    let handle = spawn_mtls_service(
        service,
        "127.0.0.1:0",
        MtlsServerConfig {
            server_cert_pem: pki.server_cert_pem,
            server_key_pem: pki.server_key_pem,
            client_ca_bundle_pem: pki.ca_pem.clone(),
            allowed_client_spiffe_ids: vec![pki.client_spiffe.clone()],
            io_timeout: Duration::from_secs(5),
        },
    )
    .expect("spawn mTLS service");

    let client = MtlsEvidentialLogClient::new(MtlsClientConfig {
        endpoint: handle.endpoint(),
        server_name: "localhost".to_string(),
        workload_spiffe_id: pki.client_spiffe,
        expected_server_spiffe_id: pki.server_spiffe,
        client_cert_pem: pki.client_cert_pem,
        client_key_pem: pki.client_key_pem,
        ca_bundle_pem: pki.ca_pem,
        pinned_trust: enclave_a.pinned_trust.clone(),
        connect_timeout: Duration::from_secs(5),
        rpc_timeout: Duration::from_secs(5),
    })
    .expect("create mTLS client");

    let receipt = client.append(b"event-0".to_vec()).expect("append");

    // Valid under pinned enclave A...
    receipt
        .checkpoint
        .verify_pinned(&enclave_a.pinned_trust)
        .expect("checkpoint must verify under pinned enclave A");

    // ...but rejected when verifier pins enclave B!
    let err = receipt
        .checkpoint
        .verify_pinned(&enclave_b.pinned_trust)
        .expect_err("checkpoint signed by enclave A must fail when verifier pins enclave B");
    assert!(matches!(
        err,
        EvidentialError::Crypto(_) | EvidentialError::AttestationFailed(_)
    ));

    let records = client.all_records().expect("all_records");
    assert!(verify_records_against_anchor(
        &records,
        &receipt.checkpoint,
        &enclave_b.pinned_trust,
        None
    )
    .is_err());

    handle.shutdown();
}

#[test]
fn witness_quorum_failure_leaves_no_orphan_wal_record_and_does_not_advance_mmr() {
    let dir = tempfile::tempdir().unwrap();
    let wal_path = dir.path().join("evidential.wal.jsonl");
    let pki = generate_test_pki();
    let enclave = provision_test_enclave(0x99);

    let service = Arc::new(
        TeeEvidentialService::open(wal_path.clone(), enclave.signer, enclave.quorum)
            .expect("open service"),
    );
    let handle = spawn_mtls_service(
        service,
        "127.0.0.1:0",
        MtlsServerConfig {
            server_cert_pem: pki.server_cert_pem,
            server_key_pem: pki.server_key_pem,
            client_ca_bundle_pem: pki.ca_pem.clone(),
            allowed_client_spiffe_ids: vec![pki.client_spiffe.clone()],
            io_timeout: Duration::from_secs(5),
        },
    )
    .expect("spawn mTLS service");

    let client = MtlsEvidentialLogClient::new(MtlsClientConfig {
        endpoint: handle.endpoint(),
        server_name: "localhost".to_string(),
        workload_spiffe_id: pki.client_spiffe,
        expected_server_spiffe_id: pki.server_spiffe,
        client_cert_pem: pki.client_cert_pem,
        client_key_pem: pki.client_key_pem,
        ca_bundle_pem: pki.ca_pem,
        pinned_trust: enclave.pinned_trust.clone(),
        connect_timeout: Duration::from_secs(5),
        rpc_timeout: Duration::from_secs(5),
    })
    .expect("create mTLS client");

    // First append succeeds (tree_size = 1).
    let r0 = client.append(b"ok-0".to_vec()).expect("append 0");
    assert_eq!(r0.tree_size, 1);

    // Inject witness quorum outage (2 of 3 offline -> below threshold 2):
    // second append MUST fail without touching WAL or advancing MMR.
    enclave.w1.set_online(false);
    enclave.w2.set_online(false);
    let err = client
        .append(b"should-rollback".to_vec())
        .expect_err("append must fail when witness quorum is lost");
    assert!(matches!(err, EvidentialError::Rejected(_)));

    // Confirm WAL still has only 1 line and in-memory len/MMR stayed at 1.
    let wal_lines = std::fs::read_to_string(&wal_path)
        .expect("read wal")
        .lines()
        .count();
    assert_eq!(wal_lines, 1, "WAL must not contain orphan record");
    assert_eq!(client.len().expect("len"), 1);

    // Recover witnesses: next append succeeds at index 1 / tree_size 2 and verifies cleanly!
    enclave.w1.set_online(true);
    enclave.w2.set_online(true);
    let r1 = client
        .append(b"ok-1-after-recovery".to_vec())
        .expect("append 1 after recovery");
    assert_eq!(r1.record.index, 1);
    assert_eq!(r1.tree_size, 2);

    let records = client.all_records().expect("all_records");
    assert_eq!(records.len(), 2);
    let proof = client.consistency_proof(1, 2).expect("consistency proof");
    verify_records_against_anchor(
        &records,
        &r0.checkpoint,
        &enclave.pinned_trust,
        Some(&proof),
    )
    .expect("recovered MMR must remain strictly consistent with prior checkpoint");

    handle.shutdown();
}
