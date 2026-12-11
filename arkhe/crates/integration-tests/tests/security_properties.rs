//! Testes de integração das propriedades de segurança.

use arkhe_core::autonomy::{Action, AutonomyLimits, DefaultPolicy, Operation};
use arkhe_core::capabilities::{Capability, CapabilityNamespace};
use arkhe_core::enforcement::{FailClosedGate, Verdict, Verifier};
use arkhe_core::executor::{Effect, Executor};
use arkhe_core::ArkheKernel;
use arkhe_crypto::attestation::RemoteAttestation;
use arkhe_crypto::key_release::KeyReleaseGate;
use arkhe_crypto::nonce_store::InMemoryNonceStore;
use arkhe_governance::rsi::{RsiMitigations, Update, ValidationEvidence};
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

struct AlwaysAllowVerifier;

impl Verifier for AlwaysAllowVerifier {
    fn name(&self) -> &str {
        "always-allow"
    }

    fn verify(&self, _: &Action) -> Verdict {
        Verdict::Allowed
    }
}

struct AlwaysDenyVerifier;

impl Verifier for AlwaysDenyVerifier {
    fn name(&self) -> &str {
        "always-deny"
    }

    fn verify(&self, _: &Action) -> Verdict {
        Verdict::Denied {
            reason: "rejected by policy verifier".into(),
        }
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
