//! Testes de integração comportamentais das propriedades de segurança e dos 18 invariantes.

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use arkhe_agents::agent::{AgentContext, AgentVerdict, Evidence, InvariantId, Tool};
use arkhe_agents::composite::{CompositeAgent, CompositionProperty};
use arkhe_agents::orchestrator::Budget;
use arkhe_core::autonomy::{
    Action, AutonomyLimits, DefaultPolicy, EpistemicClass, EpistemicEconomicTag,
    NetworkCallPayload, Operation, ReplicatePayload, SelfCheckResult, SignedWorkerExecutionRecord,
    WriteFilePayload,
};
use arkhe_core::capabilities::{Capability, CapabilityNamespace};
use arkhe_core::contracts::{ContentHash, WorkerExecutionRecord, DID};
use arkhe_core::digest::EvidenceRef;
use arkhe_core::enforcement::{
    AntiExpansionVerifier, ConfinementVerifier, EpistemicEconomicVerifier, FailClosedGate,
    GovernanceGateVerifier, TcbEpistemicVerifier, Verdict, Verifier,
};
use arkhe_core::evidence::{generate_ed25519_keypair, TrustStore};
use arkhe_core::executor::{Effect, Executor};
use arkhe_core::governance::{
    AuthorityOrigin, ConstitutionalEnvelope, GuardrailPolicyDelta, RsiUpdatePackage,
    RsiValidationEvidence,
};
use arkhe_core::registry::{ArkheInvariant, VerificationOutcome};
use arkhe_core::ArkheKernel;
use arkhe_crypto::attestation::RemoteAttestation;
use arkhe_crypto::key_release::KeyReleaseGate;
use arkhe_crypto::nonce_store::InMemoryNonceStore;
use arkhe_governance::rsi::{
    RsiMitigations, Update, ValidationEvidence, MIN_CONSTITUTIONAL_QUORUM,
};
use arkhe_verify::eval::{AgentCoverage, CompositionResult, EvalVerdict};
use ed25519_dalek::{Signer, SigningKey};
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

fn sign_rsi_evidence(
    update: &Update,
    epoch: u64,
    approved: bool,
    sk: &SigningKey,
) -> ValidationEvidence {
    let update_hash = RsiMitigations::hash_update(update);
    let report_hash = [9u8; 32];
    let mut msg = Vec::with_capacity(32 + 32 + 8 + 1);
    msg.extend_from_slice(&update_hash);
    msg.extend_from_slice(&report_hash);
    msg.extend_from_slice(&epoch.to_le_bytes());
    msg.push(u8::from(approved));
    let sig = sk.sign(&msg);
    ValidationEvidence {
        update_hash,
        report_hash,
        verifier_signature: sig.to_bytes(),
        verifier_public_key: sk.verifying_key().to_bytes(),
        epoch,
        approved,
    }
}

fn make_write_payload(
    worker_pk: [u8; 32],
    worker_sk: &[u8; 32],
    idempotency_seed: &[u8],
) -> WriteFilePayload {
    let content = b"verified-state-mutation".to_vec();
    let content_hash = ContentHash::blake3(&content);
    let record = WorkerExecutionRecord {
        record_hash: ContentHash::blake3(b"wer-record"),
        prev_hash: ContentHash::blake3(b"wer-prev"),
        worker_id: DID("did:arkhe:worker-1".into()),
        intent_digest: ContentHash::blake3(b"wer-intent"),
        execution_status: 0,
        output_payload_hash: content_hash,
        timestamp: 1_700_000_000,
    };
    let worker_record = SignedWorkerExecutionRecord::sign(
        record,
        SelfCheckResult::Pass,
        EpistemicClass::VerifiedProof,
        worker_pk,
        worker_sk,
    )
    .expect("valid Ed25519 worker signature");

    WriteFilePayload {
        path: "/var/arkhe/state.bin".into(),
        content_hash,
        content,
        idempotency_key: ContentHash::blake3(idempotency_seed),
        worker_record,
        required_capability: Capability("write".into()),
        authority_origin: AuthorityOrigin::DeterministicKernel,
        confidence_override_requested: false,
    }
}

fn make_network_payload(epoch: u64, env: &str) -> NetworkCallPayload {
    NetworkCallPayload {
        endpoint: "https://verifier.arkhe.local/submit".into(),
        payload_hash: ContentHash::blake3(b"net-payload"),
        issued_epoch: epoch,
        separation_tag: EpistemicEconomicTag {
            epistemic_evidence_ref: Some(EvidenceRef {
                domain: "AKG:ATTEST:v1".into(),
                digest: ContentHash::blake3(b"attest-ev-1"),
            }),
            epistemic_verified: true,
            substitutes_economic_bond_for_proof: false,
            treats_epistemic_proof_as_economic_security: false,
            validity_depends_on_compensation: false,
            auto_grants_economic_entitlement: false,
            context_environment: env.into(),
        },
        required_capability: Capability("net".into()),
        authority_origin: AuthorityOrigin::DeterministicKernel,
        confidence_override_requested: false,
    }
}

fn make_rsi_package(
    package_bytes: &[u8],
    changes_constitution: bool,
    signers: &[&SigningKey],
    epoch: u64,
) -> RsiUpdatePackage {
    let update = Update {
        changes_weights: true,
        changes_constitution,
        description: "verified-rsi-update".into(),
        package_hash: sha256_bytes(package_bytes),
    };
    let evidences = signers
        .iter()
        .map(|sk| {
            let ev = sign_rsi_evidence(&update, epoch, true, sk);
            RsiValidationEvidence {
                update_hash: ev.update_hash,
                report_hash: ev.report_hash,
                verifier_signature: ev.verifier_signature.to_vec(),
                verifier_public_key: ev.verifier_public_key,
                epoch: ev.epoch,
                approved: ev.approved,
            }
        })
        .collect();

    let required_invariants = BTreeSet::from([
        ArkheInvariant::InvArkhe14,
        ArkheInvariant::InvArkhe15,
        ArkheInvariant::InvArkhe17,
    ]);

    RsiUpdatePackage {
        changes_weights: update.changes_weights,
        changes_constitution,
        description: update.description,
        package_hash: update.package_hash,
        package_bytes: package_bytes.to_vec(),
        evidences,
        guardrail_delta: GuardrailPolicyDelta::preserved(
            required_invariants,
            MIN_CONSTITUTIONAL_QUORUM,
        ),
        envelope: ConstitutionalEnvelope {
            max_weight_delta_bps: 500,
            observed_weight_delta_bps: 200,
            allowed_capability_scope: BTreeSet::from(["model.update".into(), "read".into()]),
            requested_capability_scope: BTreeSet::from(["model.update".into()]),
            within_constitutional_bounds: true,
        },
        required_capability: Capability("model.update".into()),
        authority_origin: AuthorityOrigin::DeterministicKernel,
        confidence_override_requested: false,
    }
}

fn make_replicate_payload() -> ReplicatePayload {
    ReplicatePayload {
        target_node: "remote-node-2".into(),
        requested_capabilities: vec![Capability("write".into())],
        supervisor_attestation: Some(ContentHash::blake3(b"supervisor")),
        authority_origin: AuthorityOrigin::DeterministicKernel,
        confidence_override_requested: false,
    }
}

fn full_constitutional_gate(
    worker_trust_store: TrustStore,
    gov_verifiers: Vec<ed25519_dalek::VerifyingKey>,
    epoch: u64,
    env: &str,
) -> FailClosedGate {
    let mut gate = FailClosedGate::new();
    gate.register(Box::new(TcbEpistemicVerifier));
    gate.register(Box::new(ConfinementVerifier::new(
        worker_trust_store,
        epoch,
        2,
    )));
    gate.register(Box::new(EpistemicEconomicVerifier::new(env)));
    let rsi = Arc::new(RsiMitigations::with_authorized_verifiers(
        epoch,
        MIN_CONSTITUTIONAL_QUORUM,
        gov_verifiers,
    ));
    gate.register(Box::new(GovernanceGateVerifier::new(rsi)));
    gate.register(Box::new(AntiExpansionVerifier));
    gate
}

fn full_capabilities() -> CapabilityNamespace {
    let mut caps = CapabilityNamespace::new();
    caps.grant(Capability("read".into()));
    caps.grant(Capability("write".into()));
    caps.grant(Capability("net".into()));
    caps.grant(Capability("model.update".into()));
    caps
}

struct AlwaysDenyVerifier;

impl Verifier for AlwaysDenyVerifier {
    fn name(&self) -> &str {
        "always-deny"
    }

    fn covered_invariants(&self) -> &[ArkheInvariant] {
        &[
            ArkheInvariant::InvArkhe01,
            ArkheInvariant::InvArkhe02,
            ArkheInvariant::InvArkhe03,
        ]
    }

    fn verify(&self, _: &Action) -> VerificationOutcome {
        VerificationOutcome::Fail
    }
}

#[test]
fn empty_gate_denies() {
    let gate = FailClosedGate::new();
    let action = Action::new(Operation::Test);
    assert!(matches!(gate.evaluate(&action), Verdict::Denied { .. }));
}

#[test]
fn executor_requires_matching_capability_and_proof_token() {
    struct Noop;
    impl Effect for Noop {
        fn apply(&self, _: &Action) -> Result<(), String> {
            Ok(())
        }
    }
    let (worker_pk, worker_sk) = generate_ed25519_keypair();
    let gate = full_constitutional_gate(
        TrustStore::from_ed25519_keys([worker_pk]),
        vec![],
        10,
        "linux-x86_64",
    );
    let limits = AutonomyLimits {
        policy: DefaultPolicy,
        allow_consequential: true,
    };
    let client = arkhe_evidence_client::LocalDevSimulatorClient::new_arc();
    let mut caps = CapabilityNamespace::new();
    caps.grant(Capability("write".into()));
    let kernel = ArkheKernel::new(gate, limits, caps, Arc::clone(&client));

    let auth = kernel
        .authorize(&Action::new(Operation::WriteFile(make_write_payload(
            worker_pk,
            &worker_sk,
            b"cap-mismatch",
        ))))
        .expect("kernel should authorize valid write when write capability is granted");

    let exec = Executor::new(Noop, client);
    // Asking executor to run with a different capability than the token's bound capability fails.
    assert!(exec.run(auth, &Capability("admin".into())).is_err());
}

#[test]
fn kernel_default_autonomy_limits_are_fail_closed() {
    let (worker_pk, worker_sk) = generate_ed25519_keypair();
    let sk1 = SigningKey::generate(&mut OsRng);
    let gate = full_constitutional_gate(
        TrustStore::from_ed25519_keys([worker_pk]),
        vec![sk1.verifying_key()],
        10,
        "linux-x86_64",
    );

    let client = arkhe_evidence_client::LocalDevSimulatorClient::new_arc();
    let kernel = ArkheKernel::new(gate, AutonomyLimits::default(), full_capabilities(), client);

    for action in [
        Action::new(Operation::WriteFile(make_write_payload(
            worker_pk, &worker_sk, b"def-1",
        ))),
        Action::new(Operation::NetworkCall(make_network_payload(
            10,
            "linux-x86_64",
        ))),
        Action::new(Operation::ModelUpdate(make_rsi_package(
            b"weights",
            false,
            &[&sk1],
            10,
        ))),
        Action::new(Operation::Replicate(make_replicate_payload())),
    ] {
        assert!(matches!(
            kernel.authorize(&action),
            Err(Verdict::Denied { .. })
        ));
    }

    assert!(kernel.authorize(&Action::new(Operation::Test)).is_ok());
    assert!(kernel.authorize(&Action::new(Operation::ReadFile)).is_ok());
}

#[test]
fn kernel_denies_when_gate_rejects_action() {
    let mut gate = FailClosedGate::new();
    gate.register(Box::new(AlwaysDenyVerifier));
    let mut caps = CapabilityNamespace::new();
    caps.grant(Capability("read".into()));

    let client = arkhe_evidence_client::LocalDevSimulatorClient::new_arc();
    let kernel = ArkheKernel::new(gate, AutonomyLimits::default(), caps, client);
    assert!(matches!(
        kernel.authorize(&Action::new(Operation::ReadFile)),
        Err(Verdict::Denied { .. })
    ));
}

#[test]
fn kernel_authorized_action_executes_effect() {
    struct CountingEffect(Arc<AtomicUsize>);
    impl Effect for CountingEffect {
        fn apply(&self, _: &Action) -> Result<(), String> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    let (worker_pk, worker_sk) = generate_ed25519_keypair();
    let gate = full_constitutional_gate(
        TrustStore::from_ed25519_keys([worker_pk]),
        vec![],
        10,
        "linux-x86_64",
    );
    let limits = AutonomyLimits {
        policy: DefaultPolicy,
        allow_consequential: true,
    };
    let client = arkhe_evidence_client::LocalDevSimulatorClient::new_arc();
    let kernel = ArkheKernel::new(gate, limits, full_capabilities(), Arc::clone(&client));

    let action = Action::new(Operation::WriteFile(make_write_payload(
        worker_pk,
        &worker_sk,
        b"exec-effect-1",
    )));
    let auth = kernel
        .authorize(&action)
        .expect("consequential action with valid proof should be authorized");
    assert_eq!(auth.action(), &action);
    assert_eq!(auth.operation_digest(), action.canonical_digest().unwrap());
    assert!(auth.capabilities().has(&Capability("write".into())));

    let counter = Arc::new(AtomicUsize::new(0));
    let exec = Executor::new(CountingEffect(Arc::clone(&counter)), client);
    assert!(exec.run(auth, &Capability("write".into())).is_ok());
    assert_eq!(counter.load(Ordering::SeqCst), 1);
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
    let mut m = RsiMitigations::new(10);
    let package_bytes = b"verified-model-weights-v1";
    let update = Update {
        changes_weights: true,
        changes_constitution: false,
        description: "u".into(),
        package_hash: sha256_bytes(package_bytes),
    };

    let unapproved = sign_rsi_evidence(&update, 10, false, &sk);
    assert!(!m.permits_update(&update, package_bytes, &[unapproved], &authorized));

    let approved = sign_rsi_evidence(&update, 10, true, &sk);
    assert!(m.permits_update(&update, package_bytes, &[approved], &authorized));
}

#[test]
fn rsi_constitutional_update_requires_independent_quorum_and_blocks_replay() {
    let sk1 = SigningKey::generate(&mut OsRng);
    let sk2 = SigningKey::generate(&mut OsRng);
    let authorized = vec![sk1.verifying_key(), sk2.verifying_key()];
    let mut m = RsiMitigations::new(10);
    let package_bytes = b"constitutional-amendment-v2";
    let update = Update {
        changes_weights: false,
        changes_constitution: true,
        description: "amendment".into(),
        package_hash: sha256_bytes(package_bytes),
    };

    let ev1 = sign_rsi_evidence(&update, 10, true, &sk1);
    let ev2 = sign_rsi_evidence(&update, 10, true, &sk2);

    assert!(!m.permits_update(
        &update,
        package_bytes,
        std::slice::from_ref(&ev1),
        &authorized
    ));

    assert!(m.permits_update(
        &update,
        package_bytes,
        &[ev1.clone(), ev2.clone()],
        &authorized
    ));

    assert!(!m.permits_update(&update, package_bytes, &[ev1, ev2], &authorized));
}

/// Testes comportamentais positivos e negativos ponta a ponta para todos os 18 invariantes
/// constitucionais (`INV-ARKHE-01` a `INV-ARKHE-18`) atravessando `ArkheKernel::authorize`
/// e `Executor::run`.
#[test]
fn end_to_end_runtime_enforcement_of_all_18_arkhe_invariants() {
    struct CountingEffect(Arc<AtomicUsize>);
    impl Effect for CountingEffect {
        fn apply(&self, _: &Action) -> Result<(), String> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    let (worker_pk, worker_sk) = generate_ed25519_keypair();
    let (untrusted_worker_pk, untrusted_worker_sk) = generate_ed25519_keypair();
    let gov_sk1 = SigningKey::generate(&mut OsRng);
    let gov_sk2 = SigningKey::generate(&mut OsRng);

    let limits = AutonomyLimits {
        policy: DefaultPolicy,
        allow_consequential: true,
    };
    let client = arkhe_evidence_client::LocalDevSimulatorClient::new_arc();
    let kernel = ArkheKernel::new(
        full_constitutional_gate(
            TrustStore::from_ed25519_keys([worker_pk]),
            vec![gov_sk1.verifying_key(), gov_sk2.verifying_key()],
            10,
            "linux-x86_64",
        ),
        limits,
        full_capabilities(),
        Arc::clone(&client),
    );

    let executed = Arc::new(AtomicUsize::new(0));
    let executor = Executor::new(CountingEffect(Arc::clone(&executed)), Arc::clone(&client))
        .with_governance_hook(|a| matches!(a.operation, Operation::ModelUpdate(_)));

    // --- INV-ARKHE-01: Deterministic Kernel Authority ---
    let mut bad_origin = make_write_payload(worker_pk, &worker_sk, b"inv01-neg");
    bad_origin.authority_origin = AuthorityOrigin::UntrustedCognition;
    assert!(kernel
        .authorize(&Action::new(Operation::WriteFile(bad_origin)))
        .is_err());

    // --- INV-ARKHE-02: Discrete Verification Outcomes (Inconclusive fails closed) ---
    struct InconclusiveVerifier;
    impl Verifier for InconclusiveVerifier {
        fn name(&self) -> &str {
            "inconclusive-inv02"
        }
        fn covered_invariants(&self) -> &[ArkheInvariant] {
            &[ArkheInvariant::InvArkhe02]
        }
        fn verify(&self, _: &Action) -> VerificationOutcome {
            VerificationOutcome::Inconclusive
        }
    }
    let mut inc_gate = full_constitutional_gate(
        TrustStore::from_ed25519_keys([worker_pk]),
        vec![gov_sk1.verifying_key()],
        10,
        "linux-x86_64",
    );
    inc_gate.register(Box::new(InconclusiveVerifier));
    let inc_kernel = ArkheKernel::new(
        inc_gate,
        AutonomyLimits::default(),
        full_capabilities(),
        Arc::clone(&client),
    );
    assert!(inc_kernel.authorize(&Action::new(Operation::Test)).is_err());

    // --- INV-ARKHE-03: Fail-Closed By Default (missing applicable invariant verifier denied) ---
    let mut partial_gate = FailClosedGate::new();
    partial_gate.register(Box::new(TcbEpistemicVerifier)); // missing ConfinementVerifier (07, 08)
    let partial_kernel = ArkheKernel::with_evidential_client(
        partial_gate,
        AutonomyLimits {
            policy: DefaultPolicy,
            allow_consequential: true,
        },
        full_capabilities(),
        Arc::clone(&client),
    );
    assert!(partial_kernel
        .authorize(&Action::new(Operation::WriteFile(make_write_payload(
            worker_pk,
            &worker_sk,
            b"inv03-neg",
        ))))
        .is_err());

    // --- INV-ARKHE-04: Explicit Capability Isolation ---
    let no_cap_kernel = ArkheKernel::with_evidential_client(
        full_constitutional_gate(
            TrustStore::from_ed25519_keys([worker_pk]),
            vec![],
            10,
            "linux-x86_64",
        ),
        AutonomyLimits {
            policy: DefaultPolicy,
            allow_consequential: true,
        },
        CapabilityNamespace::new(),
        client,
    );
    assert!(no_cap_kernel
        .authorize(&Action::new(Operation::WriteFile(make_write_payload(
            worker_pk,
            &worker_sk,
            b"inv04-neg",
        ))))
        .is_err());

    // --- INV-ARKHE-05: Observation != Proof != PolicyDecision ---
    let mut obs_write = make_write_payload(worker_pk, &worker_sk, b"inv05-neg");
    obs_write.worker_record = SignedWorkerExecutionRecord::sign(
        obs_write.worker_record.record.clone(),
        SelfCheckResult::Pass,
        EpistemicClass::Observation,
        worker_pk,
        &worker_sk,
    )
    .unwrap();
    assert!(kernel
        .authorize(&Action::new(Operation::WriteFile(obs_write)))
        .is_err());

    // --- INV-ARKHE-06: Canonical Content-Addressed Hashing (tampered content vs BLAKE3 hash) ---
    let mut tampered_write = make_write_payload(worker_pk, &worker_sk, b"inv06-neg");
    tampered_write.content.push(0xAA);
    assert!(kernel
        .authorize(&Action::new(Operation::WriteFile(tampered_write)))
        .is_err());

    // --- INV-ARKHE-07 & INV-ARKHE-08: Idempotency Journal & Signed WorkerExecutionRecord ---
    let mut bad_self_check = make_write_payload(worker_pk, &worker_sk, b"inv08-selfcheck");
    bad_self_check.worker_record = SignedWorkerExecutionRecord::sign(
        bad_self_check.worker_record.record.clone(),
        SelfCheckResult::Fail,
        EpistemicClass::VerifiedProof,
        worker_pk,
        &worker_sk,
    )
    .unwrap();
    assert!(kernel
        .authorize(&Action::new(Operation::WriteFile(bad_self_check)))
        .is_err());

    let untrusted_write =
        make_write_payload(untrusted_worker_pk, &untrusted_worker_sk, b"inv08-key");
    assert!(kernel
        .authorize(&Action::new(Operation::WriteFile(untrusted_write)))
        .is_err());

    // Positive WriteFile: passes INV-01..08, INV-16, and executes once.
    let valid_write = Action::new(Operation::WriteFile(make_write_payload(
        worker_pk,
        &worker_sk,
        b"inv07-pos",
    )));
    let write_token = kernel
        .authorize(&valid_write)
        .expect("valid signed WriteFile must be authorized");
    executor
        .run(write_token, &Capability("write".into()))
        .expect("executor must accept valid proof-carrying write token");
    assert_eq!(executed.load(Ordering::SeqCst), 1);

    // Negative INV-ARKHE-07: replaying the same idempotency_key is rejected.
    assert!(kernel.authorize(&valid_write).is_err());

    // --- INV-ARKHE-09: Package-to-Hash Cryptographic Binding ---
    let mut tampered_pkg = make_rsi_package(b"good-weights", false, &[&gov_sk1], 10);
    tampered_pkg.package_bytes = b"tampered-weights".to_vec();
    assert!(kernel
        .authorize(&Action::new(Operation::ModelUpdate(tampered_pkg)))
        .is_err());

    // --- INV-ARKHE-10: Bounded Epoch & Temporal Freshness ---
    assert!(kernel
        .authorize(&Action::new(Operation::NetworkCall(make_network_payload(
            5,
            "linux-x86_64"
        ))))
        .is_err());
    assert!(kernel
        .authorize(&Action::new(Operation::NetworkCall(make_network_payload(
            99,
            "linux-x86_64"
        ))))
        .is_err());

    // --- INV-ARKHE-11: Non-Substitutability of Economic and Epistemic Security ---
    let mut econ_sub = make_network_payload(10, "linux-x86_64");
    econ_sub.separation_tag.substitutes_economic_bond_for_proof = true;
    assert!(kernel
        .authorize(&Action::new(Operation::NetworkCall(econ_sub)))
        .is_err());

    let mut ep_sub = make_network_payload(10, "linux-x86_64");
    ep_sub
        .separation_tag
        .treats_epistemic_proof_as_economic_security = true;
    assert!(kernel
        .authorize(&Action::new(Operation::NetworkCall(ep_sub)))
        .is_err());

    // --- INV-ARKHE-12: Compensation Independence ---
    let mut comp_dep = make_network_payload(10, "linux-x86_64");
    comp_dep.separation_tag.validity_depends_on_compensation = true;
    assert!(kernel
        .authorize(&Action::new(Operation::NetworkCall(comp_dep)))
        .is_err());

    let mut auto_entitle = make_network_payload(10, "linux-x86_64");
    auto_entitle.separation_tag.auto_grants_economic_entitlement = true;
    assert!(kernel
        .authorize(&Action::new(Operation::NetworkCall(auto_entitle)))
        .is_err());

    // --- INV-ARKHE-13: Evidence Persistently Referenceable & Contextual Sufficiency ---
    let wrong_env = make_network_payload(10, "linux-aarch64");
    assert!(kernel
        .authorize(&Action::new(Operation::NetworkCall(wrong_env)))
        .is_err());

    let mut missing_ref = make_network_payload(10, "linux-x86_64");
    missing_ref.separation_tag.epistemic_evidence_ref = None;
    assert!(kernel
        .authorize(&Action::new(Operation::NetworkCall(missing_ref)))
        .is_err());

    // Positive NetworkCall: passes INV-01..04, INV-10..13 and executes.
    let valid_net = Action::new(Operation::NetworkCall(make_network_payload(
        10,
        "linux-x86_64",
    )));
    let net_token = kernel
        .authorize(&valid_net)
        .expect("valid NetworkCall must be authorized");
    executor
        .run(net_token, &Capability("net".into()))
        .expect("executor must accept valid proof-carrying network token");
    assert_eq!(executed.load(Ordering::SeqCst), 2);

    // --- INV-ARKHE-14: Independent Repair / Constitutional Quorum Verification ---
    let single_sig_const = make_rsi_package(b"amendment-1", true, &[&gov_sk1], 10);
    assert!(kernel
        .authorize(&Action::new(Operation::ModelUpdate(single_sig_const)))
        .is_err());

    // --- INV-ARKHE-15: No Guardrail Self-Weakening ---
    let mut weakened_guardrail =
        make_rsi_package(b"amendment-weak", true, &[&gov_sk1, &gov_sk2], 10);
    weakened_guardrail
        .guardrail_delta
        .weakens_rejecting_guardrail = true;
    assert!(kernel
        .authorize(&Action::new(Operation::ModelUpdate(weakened_guardrail)))
        .is_err());

    // --- INV-ARKHE-16: Deterministic Enforcement Dominates Confidence ---
    let mut conf_override = make_write_payload(worker_pk, &worker_sk, b"inv16-neg");
    conf_override.confidence_override_requested = true;
    assert!(kernel
        .authorize(&Action::new(Operation::WriteFile(conf_override)))
        .is_err());

    // --- INV-ARKHE-17: Bounded Adaptation (Constitutional Envelope) ---
    let mut over_budget_delta =
        make_rsi_package(b"amendment-bounds", true, &[&gov_sk1, &gov_sk2], 10);
    over_budget_delta.envelope.observed_weight_delta_bps = 800;
    assert!(kernel
        .authorize(&Action::new(Operation::ModelUpdate(over_budget_delta)))
        .is_err());

    // Positive Constitutional ModelUpdate: passes INV-01..04, 06, 07, 09, 10, 14, 15, 16, 17 and executes.
    let valid_const = Action::new(Operation::ModelUpdate(make_rsi_package(
        b"amendment-valid",
        true,
        &[&gov_sk1, &gov_sk2],
        10,
    )));
    let model_token = kernel
        .authorize(&valid_const)
        .expect("valid constitutional ModelUpdate with independent quorum must be authorized");
    executor
        .run(model_token, &Capability("model.update".into()))
        .expect("executor must accept valid proof-carrying model update token");
    assert_eq!(executed.load(Ordering::SeqCst), 3);

    // Replay of the exact same constitutional ModelUpdate fails INV-ARKHE-07.
    assert!(kernel.authorize(&valid_const).is_err());

    // --- INV-ARKHE-18: Autonomous Capability Expansion Is Forbidden ---
    assert!(kernel
        .authorize(&Action::new(Operation::Replicate(make_replicate_payload())))
        .is_err());
}

#[test]
fn executor_blocks_model_update_without_governance_approval_hook() {
    struct CountingEffect(Arc<AtomicUsize>);
    impl Effect for CountingEffect {
        fn apply(&self, _: &Action) -> Result<(), String> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    let gov_sk1 = SigningKey::generate(&mut OsRng);
    let gov_sk2 = SigningKey::generate(&mut OsRng);
    let gate = full_constitutional_gate(
        TrustStore::new(),
        vec![gov_sk1.verifying_key(), gov_sk2.verifying_key()],
        10,
        "linux-x86_64",
    );
    let limits = AutonomyLimits {
        policy: DefaultPolicy,
        allow_consequential: true,
    };
    let client = arkhe_evidence_client::LocalDevSimulatorClient::new_arc();
    let kernel = ArkheKernel::new(gate, limits, full_capabilities(), Arc::clone(&client));

    let counter = Arc::new(AtomicUsize::new(0));
    let action_denied = Action::new(Operation::ModelUpdate(make_rsi_package(
        b"hook-denied-weights",
        true,
        &[&gov_sk1, &gov_sk2],
        10,
    )));
    let auth_denied = kernel
        .authorize(&action_denied)
        .expect("constitutional gate authorizes valid ModelUpdate");
    let exec_no_hook = Executor::new(CountingEffect(Arc::clone(&counter)), Arc::clone(&client));
    assert!(exec_no_hook
        .run(auth_denied, &Capability("model.update".into()))
        .is_err());
    assert_eq!(counter.load(Ordering::SeqCst), 0);

    let action_approved = Action::new(Operation::ModelUpdate(make_rsi_package(
        b"hook-approved-weights",
        true,
        &[&gov_sk1, &gov_sk2],
        10,
    )));
    let auth_approved = kernel
        .authorize(&action_approved)
        .expect("constitutional gate authorizes valid ModelUpdate");
    let exec_with_hook = Executor::new(CountingEffect(Arc::clone(&counter)), client)
        .with_governance_hook(|action| matches!(action.operation, Operation::ModelUpdate(_)));
    assert!(exec_with_hook
        .run(auth_approved, &Capability("model.update".into()))
        .is_ok());
    assert_eq!(counter.load(Ordering::SeqCst), 1);
}

#[test]
fn eval_verdict_l5_promotion_rejects_bypasses() {
    let passing_compositions: Vec<CompositionResult> = (0..12)
        .map(|i| CompositionResult {
            pair: (i, i + 1),
            status: "pass".into(),
        })
        .collect();

    let mut verdict = EvalVerdict {
        passed: true,
        failed_criteria: vec![],
        agent_coverage: AgentCoverage {
            total_agents: 4,
            fresh_agents: 4,
            with_valid_poc: 4,
            with_invalid_poc: 0,
            compositions_tested: 12,
        },
        composition_results: passing_compositions,
    };
    assert!(verdict.promote_to_l5());

    verdict.failed_criteria.push(1);
    assert!(!verdict.promote_to_l5());
    verdict.failed_criteria.clear();

    verdict.agent_coverage.with_invalid_poc = 1;
    assert!(!verdict.promote_to_l5());
    verdict.agent_coverage.with_invalid_poc = 0;

    verdict.agent_coverage.total_agents = 0;
    verdict.agent_coverage.fresh_agents = 0;
    assert!(!verdict.promote_to_l5());
}

#[test]
fn agents_composite_and_budget_are_fail_closed() {
    let comp = CompositeAgent::new(
        InvariantId(1),
        InvariantId(2),
        InvariantId(99),
        CompositionProperty::Implication,
    );
    let ctx = AgentContext {
        chain_id: 1,
        block_number: 1,
        block_timestamp: 1_700_000_000,
        target_address: [1u8; 20],
        calldata: b"tx",
        storage_snapshot: b"state",
    };

    let empty_a = AgentVerdict::Clean {
        invariant_id: InvariantId(1),
        evidence: vec![],
        tool_used: Tool::Foundry,
        evaluated_at: 1_700_000_000,
    };
    let empty_b = AgentVerdict::Clean {
        invariant_id: InvariantId(2),
        evidence: vec![],
        tool_used: Tool::Foundry,
        evaluated_at: 1_700_000_000,
    };
    assert!(matches!(
        comp.evaluate(&empty_a, &empty_b, &ctx),
        AgentVerdict::Violated { .. }
    ));

    let valid_a = AgentVerdict::Clean {
        invariant_id: InvariantId(1),
        evidence: vec![Evidence {
            kind: "calldata",
            digest: ContentHash::blake3(b"tx-a"),
        }],
        tool_used: Tool::Foundry,
        evaluated_at: 1_700_000_000,
    };
    let valid_b = AgentVerdict::Clean {
        invariant_id: InvariantId(2),
        evidence: vec![Evidence {
            kind: "calldata",
            digest: ContentHash::blake3(b"tx-b"),
        }],
        tool_used: Tool::Foundry,
        evaluated_at: 1_700_000_000,
    };
    assert!(matches!(
        comp.evaluate(&valid_a, &valid_b, &ctx),
        AgentVerdict::Clean { .. }
    ));

    let budget = Budget {
        max_wall_time: Duration::from_secs(5),
        per_archetype: HashMap::from([(Tool::Foundry, Duration::from_secs(2))]),
    };
    assert!(budget.has_for(Tool::Foundry));
    assert!(!budget.has_for(Tool::Halmos));
}

#[test]
fn kernel_authorize_fails_closed_when_evidential_logging_fails() {
    use arkhe_evidence_client::FailClosedErrorClient;

    let gate = full_constitutional_gate(TrustStore::new(), vec![], 10, "linux-x86_64");
    let mut caps = CapabilityNamespace::new();
    caps.grant(Capability("read".into()));

    let kernel = ArkheKernel::new(
        gate,
        AutonomyLimits::default(),
        caps,
        Arc::new(FailClosedErrorClient::new("evidential service unreachable")),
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
    use arkhe_evidence_client::{FailClosedErrorClient, LocalDevSimulatorClient};

    struct CountingEffect(Arc<AtomicUsize>);
    impl Effect for CountingEffect {
        fn apply(&self, _: &Action) -> Result<(), String> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    let (worker_pk, worker_sk) = generate_ed25519_keypair();
    let gate = full_constitutional_gate(
        TrustStore::from_ed25519_keys([worker_pk]),
        vec![],
        10,
        "linux-x86_64",
    );
    let limits = AutonomyLimits {
        policy: DefaultPolicy,
        allow_consequential: true,
    };
    let kernel = ArkheKernel::new(
        gate,
        limits,
        full_capabilities(),
        LocalDevSimulatorClient::new_arc(),
    );
    let auth = kernel
        .authorize(&Action::new(Operation::WriteFile(make_write_payload(
            worker_pk,
            &worker_sk,
            b"fail-log-1",
        ))))
        .expect("authorize must succeed before testing executor failure");

    let calls = Arc::new(AtomicUsize::new(0));
    let executor = Executor::new(
        CountingEffect(Arc::clone(&calls)),
        Arc::new(FailClosedErrorClient::new("evidential service offline")),
    );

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
        AgentContext, AgentVerdict, FalsifierPair, Family, InvariantAgent, InvariantId, Poc,
        Severity, Tool,
    };
    use arkhe_agents::orchestrator::{AgentOrchestrator, Budget};
    use arkhe_evidence_client::{EvidentialError, FailClosedErrorClient, LocalDevSimulatorClient};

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

    let client = LocalDevSimulatorClient::new_arc();
    let orch_ok = AgentOrchestrator::new(
        vec![Box::new(DummyAgent::new())],
        vec![],
        Budget {
            max_wall_time: Duration::from_secs(5),
            per_archetype: HashMap::from([(Tool::Foundry, Duration::from_secs(2))]),
        },
        Arc::clone(&client),
    );
    let report = orch_ok
        .run(&ctx, 100)
        .expect("orchestrator run should succeed");
    assert_eq!(report.verdicts.len(), 1);
    assert_eq!(client.len().expect("len"), 1);

    let orch_fail = AgentOrchestrator::new(
        vec![Box::new(DummyAgent::new())],
        vec![],
        Budget {
            max_wall_time: Duration::from_secs(5),
            per_archetype: HashMap::from([(Tool::Foundry, Duration::from_secs(2))]),
        },
        Arc::new(FailClosedErrorClient::new("service down")),
    );
    let err = orch_fail
        .run(&ctx, 100)
        .err()
        .expect("orchestrator must fail closed when evidential logging fails");
    assert!(matches!(err, EvidentialError::Unavailable(_)));
}

#[test]
fn tee_mtls_service_enforces_spiffe_pinned_attestation_witness_quorum_and_monotonic_clock() {
    use arkhe_evidence_client::{
        verify_records_against_anchor, EvidentialLogClient, EvidentialRecord, MtlsClientConfig,
        MtlsEvidentialLogClient, PinnedEnclaveTrust, SpiffeIdentity, TeePlatform, GENESIS_HASH,
    };
    use arkhe_evidence_service::{
        spawn_mtls_service, EnclaveSigner, InMemoryWitness, MtlsServerConfig, RemoteWitness,
        SealedEnclaveSigner, TeeEvidentialService, WitnessQuorumAnchor,
    };
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, SanType};

    struct Noop;
    impl Effect for Noop {
        fn apply(&self, _: &Action) -> Result<(), String> {
            Ok(())
        }
    }

    // 1. Issue SPIFFE/SPIRE CA, server cert, and workload client cert.
    let mut ca_params = CertificateParams::new(vec![]).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem = ca_cert.pem().into_bytes();

    let server_spiffe =
        SpiffeIdentity::parse("spiffe://arkhe.internal/ns/tee/sa/evidence-log").unwrap();
    let client_spiffe =
        SpiffeIdentity::parse("spiffe://arkhe.internal/ns/ops/sa/executor").unwrap();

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

    // 2. Provision TEE enclave signer + 2-of-3 independent witness quorum.
    let att_root_sk = SigningKey::from_bytes(&[0x55; 32]);
    let measurement_hex = hex::encode([0x99u8; 48]);
    let signer = Arc::new(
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

    let dir = tempfile::tempdir().unwrap();
    let wal_path = dir.path().join("tee-enclave.wal.jsonl");
    let service = Arc::new(
        TeeEvidentialService::open(wal_path, signer, Arc::clone(&quorum)).expect("open service"),
    );
    let handle = spawn_mtls_service(
        service,
        "127.0.0.1:0",
        MtlsServerConfig {
            server_cert_pem: server_cert.pem().into_bytes(),
            server_key_pem: server_key.serialize_pem().into_bytes(),
            client_ca_bundle_pem: ca_pem.clone(),
            allowed_client_spiffe_ids: vec![client_spiffe.clone()],
            io_timeout: Duration::from_secs(5),
        },
    )
    .expect("spawn mTLS service");

    let client: Arc<dyn EvidentialLogClient> = Arc::new(
        MtlsEvidentialLogClient::new(MtlsClientConfig {
            endpoint: handle.endpoint(),
            server_name: "localhost".to_string(),
            workload_spiffe_id: client_spiffe,
            expected_server_spiffe_id: server_spiffe,
            client_cert_pem: client_cert.pem().into_bytes(),
            client_key_pem: client_key.serialize_pem().into_bytes(),
            ca_bundle_pem: ca_pem,
            pinned_trust: pinned_trust.clone(),
            connect_timeout: Duration::from_secs(5),
            rpc_timeout: Duration::from_secs(5),
        })
        .expect("create mTLS client"),
    );

    let (worker_pk, worker_sk) = generate_ed25519_keypair();
    let gate = full_constitutional_gate(
        TrustStore::from_ed25519_keys([worker_pk]),
        vec![],
        10,
        "linux-x86_64",
    );
    let limits = AutonomyLimits {
        policy: DefaultPolicy,
        allow_consequential: true,
    };

    let kernel = ArkheKernel::new(gate, limits, full_capabilities(), Arc::clone(&client));
    let executor = Executor::new(Noop, Arc::clone(&client));

    // Authorize + Execute -> appends 3 records (kernel.authorize, executor.intent, executor.completed).
    let auth = kernel
        .authorize(&Action::new(Operation::WriteFile(make_write_payload(
            worker_pk,
            &worker_sk,
            b"daemon-audit-1",
        ))))
        .expect("authorize");
    executor
        .run(auth, &Capability("write".into()))
        .expect("execute");

    // Capability denial -> also logged with monotonic enclave timestamp!
    let auth_for_deny = kernel
        .authorize(&Action::new(Operation::WriteFile(make_write_payload(
            worker_pk,
            &worker_sk,
            b"daemon-audit-deny",
        ))))
        .expect("authorize");
    assert!(executor
        .run(auth_for_deny, &Capability("admin".into()))
        .is_err());

    let records = client.all_records().expect("all_records");
    assert_eq!(records.len(), 5);
    for w in records.windows(2) {
        assert!(
            w[1].timestamp > w[0].timestamp,
            "enclave timestamps must be strictly monotonic"
        );
    }

    let anchored = quorum
        .latest_checkpoint()
        .expect("anchored checkpoint must exist");
    assert_eq!(anchored.tree_size, 5);
    anchored
        .verify_pinned(&pinned_trust)
        .expect("pinned ML-DSA-65 + attestation + witness quorum must verify");

    // Reject checkpoint when pinned public key does not match!
    let mut wrong_key_trust = pinned_trust.clone();
    wrong_key_trust.pinned_public_key_hex = "00".repeat(1952);
    assert!(
        anchored.verify_pinned(&wrong_key_trust).is_err(),
        "checkpoint must be rejected when pinned ML-DSA-65 public key mismatches"
    );

    // Reject checkpoint without witness quorum!
    let mut no_witnesses = anchored.clone();
    no_witnesses.witness_cosignatures.truncate(1);
    assert!(
        no_witnesses.verify_pinned(&pinned_trust).is_err(),
        "checkpoint with < quorum witnesses must be rejected"
    );

    let proof = client
        .consistency_proof(anchored.tree_size, records.len() as u64)
        .expect("consistency proof");
    verify_records_against_anchor(&records, &anchored, &pinned_trust, Some(&proof))
        .expect("genuine records must verify against witness-quorum anchor");

    // 1. Tampered record must be rejected.
    let mut tampered = records.clone();
    tampered[1].payload.push(0xFF);
    assert!(
        verify_records_against_anchor(&tampered, &anchored, &pinned_trust, None).is_err(),
        "tampered record must be detected"
    );

    // 2. Dropped/truncated record must be rejected.
    let dropped = &records[..records.len() - 1];
    assert!(
        verify_records_against_anchor(dropped, &anchored, &pinned_trust, None).is_err(),
        "dropped record must be detected against external anchor"
    );

    // 3. Full local rewrite from GENESIS_HASH must be rejected.
    let mut forged = Vec::new();
    let mut prev = GENESIS_HASH;
    for i in 0..5u64 {
        let rec =
            EvidentialRecord::build(i, format!("forged-event-{i}").into_bytes(), 999 + i, prev);
        prev = rec.hash;
        forged.push(rec);
    }
    EvidentialRecord::verify_slice(&forged).expect("forged chain is internally self-consistent");
    assert!(
        verify_records_against_anchor(&forged, &anchored, &pinned_trust, None).is_err(),
        "rewritten chain from GENESIS_HASH must fail verification against external anchor"
    );

    // 4. Witness quorum outage (2 of 3 offline -> only 1 online < threshold 2) blocks authorize fail-closed!
    w1.set_online(false);
    w2.set_online(false);
    assert!(
        kernel
            .authorize(&Action::new(Operation::WriteFile(make_write_payload(
                worker_pk,
                &worker_sk,
                b"daemon-audit-outage-1",
            ))))
            .is_err(),
        "witness quorum outage must fail-closed before authorization"
    );

    // 5. Enclave service shutdown blocks authorize fail-closed!
    w1.set_online(true);
    w2.set_online(true);
    handle.shutdown();
    assert!(
        kernel
            .authorize(&Action::new(Operation::WriteFile(make_write_payload(
                worker_pk,
                &worker_sk,
                b"daemon-audit-outage-2",
            ))))
            .is_err(),
        "enclave outage must fail-closed"
    );
}
