//! Testes de integração das propriedades de segurança e cobertura dos 18 invariantes.

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use arkhe_agents::agent::{AgentContext, AgentVerdict, Evidence, InvariantId, Tool};
use arkhe_agents::composite::{CompositeAgent, CompositionProperty};
use arkhe_agents::orchestrator::Budget;
use arkhe_core::autonomy::{Action, AutonomyLimits, DefaultPolicy, Operation};
use arkhe_core::capabilities::{Capability, CapabilityNamespace};
use arkhe_core::contracts::ContentHash;
use arkhe_core::enforcement::{
    AntiExpansionVerifier, FailClosedGate, KernelInvariantVerifier, Verdict, Verifier,
};
use arkhe_core::executor::{Effect, Executor};
use arkhe_core::registry::{ArkheInvariant, VerificationOutcome};
use arkhe_core::ArkheKernel;
use arkhe_crypto::attestation::RemoteAttestation;
use arkhe_crypto::key_release::KeyReleaseGate;
use arkhe_crypto::nonce_store::InMemoryNonceStore;
use arkhe_governance::rsi::{RsiMitigations, Update, ValidationEvidence};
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

struct AlwaysAllowVerifier;

impl Verifier for AlwaysAllowVerifier {
    fn name(&self) -> &str {
        "always-allow"
    }

    fn covered_invariants(&self) -> &[ArkheInvariant] {
        &[ArkheInvariant::InvArkhe01]
    }

    fn verify(&self, _: &Action) -> VerificationOutcome {
        VerificationOutcome::Pass
    }
}

struct AlwaysDenyVerifier;

impl Verifier for AlwaysDenyVerifier {
    fn name(&self) -> &str {
        "always-deny"
    }

    fn covered_invariants(&self) -> &[ArkheInvariant] {
        &[ArkheInvariant::InvArkhe01]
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
fn executor_requires_authorized_action() {
    struct Noop;
    impl Effect for Noop {
        fn apply(&self, _: &Action) -> Result<(), String> {
            Ok(())
        }
    }
    let mut gate = FailClosedGate::new();
    gate.register(Box::new(AlwaysAllowVerifier));
    let limits = AutonomyLimits {
        policy: DefaultPolicy,
        allow_consequential: true,
    };
    let kernel = ArkheKernel::new(gate, limits, CapabilityNamespace::new());
    let auth = kernel
        .authorize(&Action::new(Operation::WriteFile))
        .expect("kernel should authorize consequential action when explicitly enabled");

    let exec = Executor::new(Noop);
    assert!(exec.run(auth, &Capability("write".into())).is_err());
}

#[test]
fn kernel_default_autonomy_limits_are_fail_closed() {
    let mut gate = FailClosedGate::new();
    gate.register(Box::new(AlwaysAllowVerifier));
    let mut caps = CapabilityNamespace::new();
    caps.grant(Capability("write".into()));

    let kernel = ArkheKernel::new(gate, AutonomyLimits::default(), caps);

    for op in [
        Operation::WriteFile,
        Operation::NetworkCall,
        Operation::ModelUpdate,
        Operation::Replicate,
    ] {
        assert!(matches!(
            kernel.authorize(&Action::new(op)),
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
    gate.register(Box::new(AlwaysAllowVerifier));
    let mut caps = CapabilityNamespace::new();
    caps.grant(Capability("write".into()));
    let limits = AutonomyLimits {
        policy: DefaultPolicy,
        allow_consequential: true,
    };
    let kernel = ArkheKernel::new(gate, limits, caps);

    let auth = kernel
        .authorize(&Action::new(Operation::WriteFile))
        .expect("consequential action should be authorized when explicitly allowed");
    assert_eq!(auth.action(), &Action::new(Operation::WriteFile));
    assert!(auth.capabilities().has(&Capability("write".into())));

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
    };

    // Assinatura Ed25519 válida e package_hash válido, mas approved == false -> rejeitado.
    let unapproved = sign_rsi_evidence(&update, 10, false, &sk);
    assert!(!m.permits_update(&update, package_bytes, &[unapproved], &authorized));

    // Com o mesmo pacote e update, approved == true assinado -> aceito,
    // comprovando que a rejeição acima ocorreu especificamente por approved == false.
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

    // Assinatura única rejeitada para mudança constitucional.
    assert!(!m.permits_update(
        &update,
        package_bytes,
        std::slice::from_ref(&ev1),
        &authorized
    ));

    // Quórum independente aceito uma única vez.
    assert!(m.permits_update(
        &update,
        package_bytes,
        &[ev1.clone(), ev2.clone()],
        &authorized
    ));

    // Reenvio (replay) na mesma janela de épocas rejeitado.
    assert!(!m.permits_update(&update, package_bytes, &[ev1, ev2], &authorized));
}

#[test]
fn kernel_authorize_enforces_fail_closed_invariants() {
    struct InconclusiveVerifier;
    impl Verifier for InconclusiveVerifier {
        fn name(&self) -> &str {
            "inconclusive"
        }
        fn covered_invariants(&self) -> &[ArkheInvariant] {
            &[ArkheInvariant::InvArkhe02]
        }
        fn verify(&self, _: &Action) -> VerificationOutcome {
            VerificationOutcome::Inconclusive
        }
    }

    let mut gate = FailClosedGate::new();
    gate.register(Box::new(KernelInvariantVerifier));
    gate.register(Box::new(AntiExpansionVerifier));
    let limits = AutonomyLimits {
        policy: DefaultPolicy,
        allow_consequential: true,
    };
    let kernel = ArkheKernel::new(gate, limits, CapabilityNamespace::new());

    assert!(kernel.authorize(&Action::new(Operation::WriteFile)).is_ok());
    assert!(kernel
        .authorize(&Action::new(Operation::Replicate))
        .is_err());

    let mut inconclusive_gate = FailClosedGate::new();
    inconclusive_gate.register(Box::new(KernelInvariantVerifier));
    inconclusive_gate.register(Box::new(InconclusiveVerifier));
    let inconclusive_limits = AutonomyLimits {
        policy: DefaultPolicy,
        allow_consequential: true,
    };
    let inconclusive_kernel = ArkheKernel::new(
        inconclusive_gate,
        inconclusive_limits,
        CapabilityNamespace::new(),
    );
    assert!(matches!(
        inconclusive_kernel.authorize(&Action::new(Operation::ModelUpdate)),
        Err(Verdict::Denied { ref reason }) if reason.contains("inconclusive")
    ));
}

#[test]
fn all_18_arkhe_invariants_have_executable_enforcement_mapping() {
    let mut gate = FailClosedGate::new();
    gate.register(Box::new(KernelInvariantVerifier));
    gate.register(Box::new(AntiExpansionVerifier));

    let mut mapped: BTreeSet<ArkheInvariant> = gate.covered_invariants();
    mapped.extend(RsiMitigations::covered_invariants().iter().copied());

    for inv in ArkheInvariant::ALL {
        assert!(
            mapped.contains(&inv),
            "Invariant {} has no registered verifier or governance gate mapping",
            inv
        );
    }
    assert_eq!(mapped.len(), 18);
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
