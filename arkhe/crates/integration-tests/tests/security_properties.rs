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
