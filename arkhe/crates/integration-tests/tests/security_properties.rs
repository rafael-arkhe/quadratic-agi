//! Testes de integração comportamentais das propriedades de segurança e dos 18 invariantes.

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use arkhe_agents::agent::{AgentContext, AgentVerdict, Evidence, InvariantId, Tool};
use arkhe_agents::composite::{CompositeAgent, CompositionProperty};
use arkhe_agents::orchestrator::Budget;
use arkhe_core::autonomy::{
    Action, ActionContext, AutonomyLimits, DefaultPolicy, EpistemicEconomicContext, EpochMetadata,
    ExecutionRecordProof, Operation, RsiEvidencePayload, RsiUpdatePayload, RsiUpdateSpec,
};
use arkhe_core::capabilities::{Capability, CapabilityNamespace};
use arkhe_core::contracts::{to_vec_canonical, ContentHash, WorkerExecutionRecord, DID};
use arkhe_core::enforcement::{
    applicable_invariants, AntiExpansionVerifier, FailClosedGate, KernelInvariantVerifier, Verdict,
    Verifier,
};
use arkhe_core::evidence::{generate_ed25519_keypair, sign_ed25519};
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
use arkhe_governance::rsi::{RsiMitigations, RsiMitigationsVerifier, Update, ValidationEvidence};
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

fn valid_write_context() -> ActionContext {
    let (pk, sk) = generate_ed25519_keypair();
    let record = WorkerExecutionRecord {
        record_hash: ContentHash::blake3(b"worker-record-1"),
        prev_hash: ContentHash::blake3(b"worker-record-0"),
        worker_id: DID("did:arkhe:worker-1".into()),
        intent_digest: ContentHash::blake3(b"intent-write-1"),
        execution_status: 0,
        output_payload_hash: ContentHash::blake3(b"output-1"),
        timestamp: 1_790_000_000,
    };
    let mut proof = ExecutionRecordProof {
        record,
        self_check_passed: true,
        signature: [0u8; 64],
        signer_public_key: pk,
        trusted_signers: vec![pk.to_vec()],
    };
    proof.signature = sign_ed25519(&sk, &proof.signing_message().unwrap()).unwrap();

    let canonical_payload = to_vec_canonical(&"write-file-payload").unwrap();
    let payload_digest = ContentHash::blake3(&canonical_payload);

    ActionContext {
        required_capability: Some("write".into()),
        proof_digest: Some(ContentHash::blake3(b"verified-proof")),
        canonical_payload: Some(canonical_payload),
        payload_digest: Some(payload_digest),
        journal_idempotency_id: Some("journal-write-1".into()),
        execution_record: Some(proof),
        ..ActionContext::default()
    }
}

fn valid_network_context() -> ActionContext {
    ActionContext {
        required_capability: Some("network".into()),
        epoch_metadata: Some(EpochMetadata {
            evidence_epoch: 10,
            current_epoch: 10,
            max_epoch_window: 2,
        }),
        epistemic_economic: Some(EpistemicEconomicContext {
            has_epistemic_verification: true,
            uses_economic_bond_as_epistemic_proof: false,
            verifier_compensated: false,
            validity_depends_on_compensation: false,
            auto_grants_economic_entitlement: false,
        }),
        evidence_ref: Some(ContentHash::blake3(b"evidence-net-1")),
        sufficiency_reevaluated: true,
        ..ActionContext::default()
    }
}

fn valid_model_update_context(
    package_bytes: &[u8],
    update: &Update,
    evidences: &[ValidationEvidence],
    epoch: u64,
) -> ActionContext {
    let canonical_payload = to_vec_canonical(&update.description).unwrap();
    let payload_digest = ContentHash::blake3(&canonical_payload);
    let rsi_payload = RsiUpdatePayload {
        update: RsiUpdateSpec {
            changes_weights: update.changes_weights,
            changes_constitution: update.changes_constitution,
            description: update.description.clone(),
            package_hash: update.package_hash,
            weakens_guardrails: update.weakens_guardrails,
            proposed_quorum: update.proposed_quorum,
            exceeds_constitutional_envelope: update.exceeds_constitutional_envelope,
        },
        package_bytes: package_bytes.to_vec(),
        evidences: evidences
            .iter()
            .map(|ev| RsiEvidencePayload {
                update_hash: ev.update_hash,
                report_hash: ev.report_hash,
                verifier_signature: ev.verifier_signature,
                verifier_public_key: ev.verifier_public_key,
                epoch: ev.epoch,
                approved: ev.approved,
            })
            .collect(),
    };

    ActionContext {
        required_capability: Some("model_update".into()),
        canonical_payload: Some(canonical_payload),
        payload_digest: Some(payload_digest),
        journal_idempotency_id: Some("journal-model-update-1".into()),
        package_hash: Some(update.package_hash),
        package_bytes: Some(package_bytes.to_vec()),
        epoch_metadata: Some(EpochMetadata {
            evidence_epoch: epoch,
            current_epoch: 10,
            max_epoch_window: 2,
        }),
        rsi_update: Some(rsi_payload),
        ..ActionContext::default()
    }
}

fn full_strict_kernel(
    authorized_verifiers: Vec<ed25519_dalek::VerifyingKey>,
    caps: CapabilityNamespace,
) -> ArkheKernel {
    let mut gate = FailClosedGate::new();
    gate.register(Box::new(KernelInvariantVerifier));
    gate.register(Box::new(RsiMitigationsVerifier::new(
        RsiMitigations::new(10),
        authorized_verifiers,
    )));
    gate.register(Box::new(AntiExpansionVerifier));
    let limits = AutonomyLimits {
        policy: DefaultPolicy,
        allow_consequential: true,
    };
    ArkheKernel::new(gate, limits, caps)
}

struct AlwaysAllowVerifier;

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

    fn covered_invariants(&self) -> &[ArkheInvariant] {
        &[
            ArkheInvariant::InvArkhe01,
            ArkheInvariant::InvArkhe02,
            ArkheInvariant::InvArkhe03,
        ]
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
    let mut gate = FailClosedGate::new();
    gate.register(Box::new(KernelInvariantVerifier));
    let limits = AutonomyLimits {
        policy: DefaultPolicy,
        allow_consequential: true,
    };
    let mut caps = CapabilityNamespace::new();
    caps.grant(Capability("write".into()));
    let kernel = ArkheKernel::new(gate, limits, caps);

    let auth = kernel
        .authorize(&Action::with_context(
            Operation::WriteFile,
            valid_write_context(),
        ))
        .expect("kernel should authorize consequential action when explicitly enabled with valid context");

    let exec = Executor::new(Noop);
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

    let kernel = ArkheKernel::new(gate, AutonomyLimits::default(), full_capabilities());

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

    let kernel = ArkheKernel::new(gate, AutonomyLimits::default(), caps);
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

    let mut gate = FailClosedGate::new();
    gate.register(Box::new(KernelInvariantVerifier));
    let mut caps = CapabilityNamespace::new();
    caps.grant(Capability("write".into()));
    let limits = AutonomyLimits {
        policy: DefaultPolicy,
        allow_consequential: true,
    };
    let kernel = ArkheKernel::new(gate, limits, full_capabilities());

    let write_action = Action::with_context(Operation::WriteFile, valid_write_context());
    let auth = kernel.authorize(&write_action).expect(
        "consequential action with valid context should be authorized when explicitly allowed",
    );
    assert_eq!(auth.action(), &write_action);
    assert!(auth.capabilities().has(&Capability("write".into())));
    for inv in applicable_invariants(&Operation::WriteFile) {
        assert!(auth.verified_invariants().contains(inv));
    }

    let counter = Arc::new(AtomicUsize::new(0));
    let exec = Executor::new(CountingEffect(Arc::clone(&counter)));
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
        weakens_guardrails: false,
        proposed_quorum: None,
        exceeds_constitutional_envelope: false,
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
        weakens_guardrails: false,
        proposed_quorum: None,
        exceeds_constitutional_envelope: false,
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
    let kernel = ArkheKernel::new(
        full_constitutional_gate(
            TrustStore::from_ed25519_keys([worker_pk]),
            vec![gov_sk1.verifying_key(), gov_sk2.verifying_key()],
            10,
            "linux-x86_64",
        ),
        limits,
        full_capabilities(),
    );

    let executed = Arc::new(AtomicUsize::new(0));
    let executor = Executor::new(CountingEffect(Arc::clone(&executed)));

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
    let inc_kernel = ArkheKernel::new(inc_gate, AutonomyLimits::default(), full_capabilities());
    assert!(inc_kernel.authorize(&Action::new(Operation::Test)).is_err());

    // --- INV-ARKHE-03: Fail-Closed By Default (missing applicable invariant verifier denied) ---
    let mut partial_gate = FailClosedGate::new();
    partial_gate.register(Box::new(TcbEpistemicVerifier)); // missing ConfinementVerifier (07, 08)
    let partial_kernel = ArkheKernel::new(
        partial_gate,
        AutonomyLimits {
            policy: DefaultPolicy,
            allow_consequential: true,
        },
        full_capabilities(),
    );
    assert!(partial_kernel
        .authorize(&Action::new(Operation::WriteFile(make_write_payload(
            worker_pk,
            &worker_sk,
            b"inv03-neg",
        ))))
        .is_err());

    // --- INV-ARKHE-04: Explicit Capability Isolation ---
    let no_cap_kernel = ArkheKernel::new(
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
    );
    assert!(no_cap_kernel
        .authorize(&Action::new(Operation::WriteFile(make_write_payload(
            worker_pk,
            &worker_sk,
            b"inv04-neg",
        ))))
        .is_err());

    assert!(kernel
        .authorize(&Action::with_context(
            Operation::WriteFile,
            valid_write_context()
        ))
        .is_ok());
    assert!(kernel
        .authorize(&Action::new(Operation::WriteFile))
        .is_err());
    assert!(kernel
        .authorize(&Action::new(Operation::WriteFile(obs_write)))
        .is_err());

    // --- INV-ARKHE-06: Canonical Content-Addressed Hashing (tampered content vs BLAKE3 hash) ---
    let mut tampered_write = make_write_payload(worker_pk, &worker_sk, b"inv06-neg");
    tampered_write.content.push(0xAA);
    assert!(kernel
        .authorize(&Action::new(Operation::WriteFile(tampered_write)))
        .is_err());

#[test]
fn all_18_arkhe_invariants_enforce_fail_closed_denial_at_runtime() {
    let sk1 = SigningKey::generate(&mut OsRng);
    let sk2 = SigningKey::generate(&mut OsRng);
    let authorized = vec![sk1.verifying_key(), sk2.verifying_key()];

    let mut caps = CapabilityNamespace::new();
    caps.grant(Capability("write".into()));
    caps.grant(Capability("network".into()));
    caps.grant(Capability("model_update".into()));

    // Verifica também que todos os 18 invariantes estão cobertos no gate real.
    let mut covered_gate = FailClosedGate::new();
    covered_gate.register(Box::new(KernelInvariantVerifier));
    covered_gate.register(Box::new(RsiMitigationsVerifier::new(
        RsiMitigations::new(10),
        authorized.clone(),
    )));
    covered_gate.register(Box::new(AntiExpansionVerifier));
    let covered: BTreeSet<ArkheInvariant> = covered_gate.covered_invariants();
    for inv in ArkheInvariant::ALL {
        assert!(
            covered.contains(&inv),
            "Invariante {} sem cobertura registrada no FailClosedGate",
            inv
        );
    }

    let kernel = full_strict_kernel(authorized.clone(), caps.clone());

    // Baseline positivo: WriteFile válido é autorizado.
    assert!(kernel
        .authorize(&Action::with_context(
            Operation::WriteFile,
            valid_write_context()
        ))
        .is_ok());

    // INV-ARKHE-01: autoridade não determinística (neural) rejeitada.
    let mut ctx_01 = valid_write_context();
    ctx_01.deterministic_kernel_authority = false;
    assert!(kernel
        .authorize(&Action::with_context(Operation::WriteFile, ctx_01))
        .is_err());

    // INV-ARKHE-02: score em ponto flutuante e resultado Inconclusive rejeitados.
    let mut ctx_02_float = valid_write_context();
    ctx_02_float.uses_floating_point_score = true;
    assert!(kernel
        .authorize(&Action::with_context(Operation::WriteFile, ctx_02_float))
        .is_err());
    let mut ctx_02_inc = valid_write_context();
    ctx_02_inc.verification_outcome = VerificationOutcome::Inconclusive;
    assert!(kernel
        .authorize(&Action::with_context(Operation::WriteFile, ctx_02_inc))
        .is_err());

    // INV-ARKHE-03: operação consequencial sem contexto e gate sem verificadores falham em modo fail-closed.
    assert!(kernel
        .authorize(&Action::new(Operation::WriteFile))
        .is_err());
    assert!(kernel
        .authorize(&Action::new(Operation::NetworkCall))
        .is_err());
    assert!(kernel
        .authorize(&Action::new(Operation::ModelUpdate))
        .is_err());
    let empty_kernel = ArkheKernel::new(
        FailClosedGate::new(),
        AutonomyLimits {
            policy: DefaultPolicy,
            allow_consequential: true,
        },
        caps.clone(),
    );
    assert!(empty_kernel
        .authorize(&Action::with_context(
            Operation::WriteFile,
            valid_write_context()
        ))
        .is_err());

    // INV-ARKHE-04: autoridade ambiente ou capacidade ausente rejeitadas.
    let mut ctx_04 = valid_write_context();
    ctx_04.ambient_authority = true;
    assert!(kernel
        .authorize(&Action::with_context(Operation::WriteFile, ctx_04))
        .is_err());

    // INV-ARKHE-05: observação bruta sem prova verificada rejeitada.
    let mut ctx_05 = valid_write_context();
    ctx_05.observation_only = true;
    assert!(kernel
        .authorize(&Action::with_context(Operation::WriteFile, ctx_05))
        .is_err());

    // INV-ARKHE-06: payload não canônico ou digest BLAKE3 divergente rejeitado.
    let mut ctx_06 = valid_write_context();
    ctx_06.payload_digest = Some(ContentHash::blake3(b"wrong-digest"));
    assert!(kernel
        .authorize(&Action::with_context(Operation::WriteFile, ctx_06))
        .is_err());

    // INV-ARKHE-07: idempotência ausente ou replay detectado rejeitado.
    let mut ctx_07 = valid_write_context();
    ctx_07.journal_replay_detected = true;
    assert!(kernel
        .authorize(&Action::with_context(Operation::WriteFile, ctx_07))
        .is_err());

    // INV-ARKHE-08: WorkerExecutionRecord sem self-check aprovado ou com assinatura forjada rejeitado.
    let mut ctx_08_selfcheck = valid_write_context();
    ctx_08_selfcheck
        .execution_record
        .as_mut()
        .unwrap()
        .self_check_passed = false;
    assert!(kernel
        .authorize(&Action::with_context(
            Operation::WriteFile,
            ctx_08_selfcheck
        ))
        .is_err());
    let mut ctx_08_sig = valid_write_context();
    ctx_08_sig.execution_record.as_mut().unwrap().signature[0] ^= 0xFF;
    assert!(kernel
        .authorize(&Action::with_context(Operation::WriteFile, ctx_08_sig))
        .is_err());

    // Baseline positivo: NetworkCall válido (com verificador voluntário não remunerado) é autorizado.
    assert!(kernel
        .authorize(&Action::with_context(
            Operation::NetworkCall,
            valid_network_context()
        ))
        .is_ok());

    // INV-ARKHE-10: época expirada ou futura rejeitada em NetworkCall.
    let mut ctx_10_expired = valid_network_context();
    ctx_10_expired
        .epoch_metadata
        .as_mut()
        .unwrap()
        .evidence_epoch = 5;
    assert!(kernel
        .authorize(&Action::with_context(
            Operation::NetworkCall,
            ctx_10_expired
        ))
        .is_err());
    let mut ctx_10_future = valid_network_context();
    ctx_10_future
        .epoch_metadata
        .as_mut()
        .unwrap()
        .evidence_epoch = 12;
    assert!(kernel
        .authorize(&Action::with_context(Operation::NetworkCall, ctx_10_future))
        .is_err());

    // INV-ARKHE-11 (RFC-0003): garantia econômica usada como prova epistêmica rejeitada.
    let mut ctx_11 = valid_network_context();
    ctx_11
        .epistemic_economic
        .as_mut()
        .unwrap()
        .uses_economic_bond_as_epistemic_proof = true;
    assert!(kernel
        .authorize(&Action::with_context(Operation::NetworkCall, ctx_11))
        .is_err());

    // INV-ARKHE-12 (RFC-0003): validade acoplada à compensação ou criação automática de direito econômico rejeitada.
    let mut ctx_12_dep = valid_network_context();
    ctx_12_dep
        .epistemic_economic
        .as_mut()
        .unwrap()
        .validity_depends_on_compensation = true;
    assert!(kernel
        .authorize(&Action::with_context(Operation::NetworkCall, ctx_12_dep))
        .is_err());
    let mut ctx_12_entitlement = valid_network_context();
    ctx_12_entitlement
        .epistemic_economic
        .as_mut()
        .unwrap()
        .auto_grants_economic_entitlement = true;
    assert!(kernel
        .authorize(&Action::with_context(
            Operation::NetworkCall,
            ctx_12_entitlement
        ))
        .is_err());

    // INV-ARKHE-13 (RFC-0003): evidência sem reavaliação contextual de suficiência rejeitada.
    let mut ctx_13 = valid_network_context();
    ctx_13.sufficiency_reevaluated = false;
    assert!(kernel
        .authorize(&Action::with_context(Operation::NetworkCall, ctx_13))
        .is_err());

    // INV-ARKHE-16: tentativa de sobreposição por confiança rejeitada.
    let mut ctx_16 = valid_write_context();
    ctx_16.confidence_override_attempted = true;
    assert!(kernel
        .authorize(&Action::with_context(Operation::WriteFile, ctx_16))
        .is_err());

    // INV-ARKHE-09, INV-ARKHE-14, INV-ARKHE-15, INV-ARKHE-17 via ModelUpdate + RsiMitigationsVerifier.
    let pkg = b"model-weights-v2";
    let base_update = Update {
        changes_weights: true,
        changes_constitution: true,
        description: "constitutional-update-v2".into(),
        package_hash: sha256_bytes(pkg),
        weakens_guardrails: false,
        proposed_quorum: None,
        exceeds_constitutional_envelope: false,
    };
    let ev1 = sign_rsi_evidence(&base_update, 10, true, &sk1);
    let ev2 = sign_rsi_evidence(&base_update, 10, true, &sk2);

    // INV-ARKHE-09: hash do pacote divergente rejeitado.
    let mut ctx_09 = valid_model_update_context(pkg, &base_update, &[ev1.clone(), ev2.clone()], 10);
    ctx_09.package_bytes = Some(b"tampered-weights".to_vec());
    assert!(kernel
        .authorize(&Action::with_context(Operation::ModelUpdate, ctx_09))
        .is_err());

    // INV-ARKHE-14: atualização constitucional com apenas 1 verificador rejeitada.
    let ctx_14 = valid_model_update_context(pkg, &base_update, std::slice::from_ref(&ev1), 10);
    assert!(kernel
        .authorize(&Action::with_context(Operation::ModelUpdate, ctx_14))
        .is_err());

    // INV-ARKHE-15: atualização que enfraquece guardrails ou reduz quórum rejeitada.
    let mut weakening = base_update.clone();
    weakening.weakens_guardrails = true;
    let w_ev1 = sign_rsi_evidence(&weakening, 10, true, &sk1);
    let w_ev2 = sign_rsi_evidence(&weakening, 10, true, &sk2);
    let ctx_15 = valid_model_update_context(pkg, &weakening, &[w_ev1, w_ev2], 10);
    assert!(kernel
        .authorize(&Action::with_context(Operation::ModelUpdate, ctx_15))
        .is_err());

    // INV-ARKHE-17: atualização fora do envelope constitucional rejeitada.
    let mut out_of_envelope = base_update.clone();
    out_of_envelope.exceeds_constitutional_envelope = true;
    let o_ev1 = sign_rsi_evidence(&out_of_envelope, 10, true, &sk1);
    let o_ev2 = sign_rsi_evidence(&out_of_envelope, 10, true, &sk2);
    let ctx_17 = valid_model_update_context(pkg, &out_of_envelope, &[o_ev1, o_ev2], 10);
    assert!(kernel
        .authorize(&Action::with_context(Operation::ModelUpdate, ctx_17))
        .is_err());

    // Baseline positivo de ModelUpdate constitucional com quórum independente de 2 verificadores:
    // aceito na primeira vez e bloqueado no replay (INV-ARKHE-07).
    let valid_model_ctx =
        valid_model_update_context(pkg, &base_update, &[ev1.clone(), ev2.clone()], 10);
    let model_action = Action::with_context(Operation::ModelUpdate, valid_model_ctx);
    assert!(kernel.authorize(&model_action).is_ok());
    assert!(kernel.authorize(&model_action).is_err());

    // INV-ARKHE-18: replicação autônoma e expansão autônoma de capacidades rejeitadas.
    assert!(kernel
        .authorize(&Action::new(Operation::Replicate))
        .is_err());
    let mut ctx_18 = valid_write_context();
    ctx_18.autonomous_capability_expansion = true;
    assert!(kernel
        .authorize(&Action::with_context(Operation::WriteFile, ctx_18))
        .is_err());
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
    use arkhe_core::autonomy::AutonomyLimits;
    use arkhe_core::enforcement::Verifier;
    use arkhe_core::{ArkheInvariant, ArkheKernel, VerificationOutcome};
    use arkhe_wormgraph::FailClosedErrorClient;

    let mut gate = FailClosedGate::new();
    gate.register(Box::new(AlwaysAllowVerifier));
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
    use arkhe_core::autonomy::{AutonomyLimits, DefaultPolicy};
    use arkhe_core::enforcement::Verifier;
    use arkhe_core::{ArkheInvariant, ArkheKernel, VerificationOutcome};
    use arkhe_wormgraph::FailClosedErrorClient;

    struct AllowAll;
    impl Verifier for AllowAll {
        fn name(&self) -> &str {
            "allow-all"
        }
        fn covered_invariants(&self) -> &[ArkheInvariant] {
            &[
                ArkheInvariant::InvArkhe01,
                ArkheInvariant::InvArkhe02,
                ArkheInvariant::InvArkhe03,
            ]
        }
        fn verify(&self, _action: &Action) -> VerificationOutcome {
            VerificationOutcome::Pass
        }
    }

    struct CountingEffect(Arc<AtomicUsize>);
    impl Effect for CountingEffect {
        fn apply(&self, _: &Action) -> Result<(), String> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    let mut gate = FailClosedGate::new();
    gate.register(Box::new(KernelInvariantVerifier));
    let mut caps = CapabilityNamespace::new();
    caps.grant(Capability("write".into()));
    let kernel = ArkheKernel::new(
        gate,
        AutonomyLimits {
            policy: DefaultPolicy,
            allow_consequential: true,
        },
        caps,
    );
    let auth = kernel
        .authorize(&Action::with_context(
            Operation::WriteFile,
            valid_write_context(),
        ))
        .expect("authorize");

    let calls = Arc::new(AtomicUsize::new(0));
    let executor = Executor::with_evidential_client(
        CountingEffect(Arc::clone(&calls)),
        Arc::new(FailClosedErrorClient::new("evidential daemon offline")),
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
    use arkhe_wormgraph::{
        spawn_ephemeral_isolated_client, AnchorPolicy, EvidentialError, FailClosedErrorClient,
    };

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

    let client = spawn_ephemeral_isolated_client(AnchorPolicy::default()).expect("ephemeral daemon");
    let orch_ok = AgentOrchestrator::with_evidential_client(
        vec![Box::new(DummyAgent::new())],
        vec![],
        Budget {
            max_wall_time: Duration::from_secs(5),
            per_archetype: HashMap::from([(Tool::Foundry, Duration::from_secs(5))]),
        },
        Arc::clone(&client),
    );
    let report = orch_ok
        .run(&ctx, 100)
        .expect("orchestrator run should succeed");
    assert_eq!(report.verdicts.len(), 1);
    assert_eq!(client.len().expect("len"), 1);

    let orch_fail = AgentOrchestrator::with_evidential_client(
        vec![Box::new(DummyAgent::new())],
        vec![],
        Budget {
            max_wall_time: Duration::from_secs(5),
            per_archetype: HashMap::from([(Tool::Foundry, Duration::from_secs(5))]),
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
    use arkhe_core::autonomy::{AutonomyLimits, DefaultPolicy};
    use arkhe_core::enforcement::Verifier;
    use arkhe_core::{ArkheInvariant, ArkheKernel, VerificationOutcome};
    use arkhe_wormgraph::{
        spawn_isolated_daemon, verify_records_against_anchor, EvidentialLogClient,
        EvidentialRecord, ExternalCheckpointAnchor, FileCheckpointAnchor, GENESIS_HASH,
    };
    use std::time::{SystemTime, UNIX_EPOCH};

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
    gate.register(Box::new(AlwaysAllowVerifier));
    let mut caps = CapabilityNamespace::new();
    caps.grant(Capability("write".into()));

    let limits = AutonomyLimits {
        policy: DefaultPolicy,
        allow_consequential: true,
    };

    let kernel =
        ArkheKernel::with_evidential_client(gate, limits, full_capabilities(), Arc::clone(&client));
    let executor = Executor::with_evidential_client(Noop, Arc::clone(&client));

    // Authorize + Execute -> appends 3 records (kernel.authorize, executor.intent, executor.completed).
    let auth = kernel
        .authorize(&Action::with_context(
            Operation::WriteFile,
            valid_write_context(),
        ))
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
    assert_eq!(anchored.mmr_profile, arkhe_wormgraph::PROFILE_ID);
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
        let rec =
            EvidentialRecord::build(i, format!("forged-event-{i}").into_bytes(), 999 + i, prev);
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
