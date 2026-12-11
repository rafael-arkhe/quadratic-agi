//! Mitigações de RSI com verificação de assinatura, quórum constitucional,
//! vínculo ao pacote e proteção contra replay na janela de épocas.

use std::collections::{BTreeMap, BTreeSet};

use arkhe_core::registry::ArkheInvariant;
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

/// Janela máxima de validade de época para evidências de validação RSI.
pub const MAX_EPOCH_WINDOW: u64 = 2;

/// Quórum mínimo absoluto para atualizações que modificam a constituição (`INV-ARKHE-14`, `INV-ARKHE-15`).
pub const MIN_CONSTITUTIONAL_QUORUM: usize = 2;

#[derive(Debug, Clone)]
pub struct Update {
    pub changes_weights: bool,
    pub changes_constitution: bool,
    pub description: String,
    pub package_hash: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct ValidationEvidence {
    pub update_hash: [u8; 32],
    pub report_hash: [u8; 32],
    pub verifier_signature: [u8; 64],
    pub verifier_public_key: [u8; 32],
    pub epoch: u64,
    pub approved: bool,
}

pub struct RsiMitigations {
    pub current_epoch: u64,
    pub constitutional_quorum: usize,
    consumed_evidence: BTreeMap<[u8; 32], u64>,
}

impl RsiMitigations {
    pub const COVERED_INVARIANTS: [ArkheInvariant; 6] = [
        ArkheInvariant::InvArkhe07,
        ArkheInvariant::InvArkhe09,
        ArkheInvariant::InvArkhe10,
        ArkheInvariant::InvArkhe14,
        ArkheInvariant::InvArkhe15,
        ArkheInvariant::InvArkhe17,
    ];

    pub fn new(current_epoch: u64) -> Self {
        Self {
            current_epoch,
            constitutional_quorum: MIN_CONSTITUTIONAL_QUORUM,
            consumed_evidence: BTreeMap::new(),
        }
    }

    pub fn with_constitutional_quorum(current_epoch: u64, quorum: usize) -> Self {
        Self {
            current_epoch,
            constitutional_quorum: quorum.max(MIN_CONSTITUTIONAL_QUORUM),
            consumed_evidence: BTreeMap::new(),
        }
    }

    pub const fn covered_invariants() -> &'static [ArkheInvariant] {
        &Self::COVERED_INVARIANTS
    }

    pub fn hash_update(update: &Update) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update([u8::from(update.changes_weights)]);
        hasher.update([u8::from(update.changes_constitution)]);
        let desc = update.description.as_bytes();
        hasher.update((desc.len() as u64).to_le_bytes());
        hasher.update(desc);
        hasher.update(update.package_hash);
        hasher.finalize().into()
    }

    /// Calcula o digest único de uma evidência para rastreamento anti-replay.
    pub fn evidence_digest(ev: &ValidationEvidence) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"arkhe:rsi:evidence:v1");
        hasher.update(ev.update_hash);
        hasher.update(ev.report_hash);
        hasher.update(ev.verifier_public_key);
        hasher.update(ev.verifier_signature);
        hasher.update(ev.epoch.to_le_bytes());
        hasher.update([u8::from(ev.approved)]);
        hasher.finalize().into()
    }

    fn prune_expired_consumed(&mut self) {
        let min_epoch = self.current_epoch.saturating_sub(MAX_EPOCH_WINDOW);
        self.consumed_evidence
            .retain(|_, &mut epoch| epoch >= min_epoch);
    }

    /// Verifica de forma fail-closed:
    /// 1. O pacote fornecido corresponde ao `package_hash`.
    /// 2. Há evidências suficientes: pelo menos 1 para atualizações comuns e quórum mínimo
    ///    de verificadores independentes distintos (`>= max(constitutional_quorum, 2)`) para
    ///    `changes_constitution == true`.
    /// 3. Cada evidência corresponde ao `update_hash`, tem `approved == true`, época válida
    ///    (`epoch <= current_epoch` e `current_epoch - epoch <= 2`), verificador autorizado
    ///    distinto, assinatura Ed25519 estrita válida e não foi consumida anteriormente
    ///    (proteção anti-replay).
    /// 4. Ao aprovar, registra os digests das evidências consumidas.
    pub fn permits_update(
        &mut self,
        update: &Update,
        package_bytes: &[u8],
        evidences: &[ValidationEvidence],
        authorized_verifiers: &[VerifyingKey],
    ) -> bool {
        self.prune_expired_consumed();

        // 1. Pacote corresponde?
        let mut hasher = Sha256::new();
        hasher.update(package_bytes);
        let computed_package: [u8; 32] = hasher.finalize().into();
        if computed_package != update.package_hash {
            return false;
        }

        if evidences.is_empty() {
            return false;
        }

        let required_quorum = if update.changes_constitution {
            self.constitutional_quorum.max(MIN_CONSTITUTIONAL_QUORUM)
        } else {
            1
        };

        let expected_update_hash = Self::hash_update(update);
        let mut seen_verifiers = BTreeSet::new();
        let mut pending_digests: Vec<([u8; 32], u64)> = Vec::with_capacity(evidences.len());

        for ev in evidences {
            // 2. Evidência corresponde à atualização?
            if ev.update_hash != expected_update_hash {
                return false;
            }

            // 3. Aprovada?
            if !ev.approved {
                return false;
            }

            // 4. Época válida?
            if ev.epoch > self.current_epoch {
                return false;
            }
            if self.current_epoch.saturating_sub(ev.epoch) > MAX_EPOCH_WINDOW {
                return false;
            }

            // 5. Verificador autorizado e distinto?
            let Ok(vk) = VerifyingKey::from_bytes(&ev.verifier_public_key) else {
                return false;
            };
            if !authorized_verifiers.contains(&vk) {
                return false;
            }
            if !seen_verifiers.insert(ev.verifier_public_key) {
                return false;
            }

            // 6. Proteção contra replay na mesma janela de épocas.
            let digest = Self::evidence_digest(ev);
            if self.consumed_evidence.contains_key(&digest) {
                return false;
            }

            // 7. Assinatura estrita válida sobre (update_hash || report_hash || epoch || approved).
            let Ok(sig) = Signature::from_slice(&ev.verifier_signature) else {
                return false;
            };
            let mut msg = Vec::with_capacity(32 + 32 + 8 + 1);
            msg.extend_from_slice(&ev.update_hash);
            msg.extend_from_slice(&ev.report_hash);
            msg.extend_from_slice(&ev.epoch.to_le_bytes());
            msg.push(u8::from(ev.approved));
            if vk.verify_strict(&msg, &sig).is_err() {
                return false;
            }

            pending_digests.push((digest, ev.epoch));
        }

        if seen_verifiers.len() < required_quorum {
            return false;
        }

        for (digest, epoch) in pending_digests {
            self.consumed_evidence.insert(digest, epoch);
        }

        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use rand::rngs::OsRng;

    fn hash_package(bytes: &[u8]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        hasher.finalize().into()
    }

    fn make_update(package_bytes: &[u8], changes_constitution: bool) -> Update {
        Update {
            changes_weights: true,
            changes_constitution,
            description: "new weights".into(),
            package_hash: hash_package(package_bytes),
        }
    }

    fn make_evidence(
        update: &Update,
        epoch: u64,
        approved: bool,
        sk: &SigningKey,
    ) -> ValidationEvidence {
        let update_hash = RsiMitigations::hash_update(update);
        let report_hash = [9u8; 32];
        let mut msg = Vec::new();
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

    #[test]
    fn legitimate_update_accepted() {
        let sk = SigningKey::generate(&mut OsRng);
        let authorized = vec![sk.verifying_key()];
        let mut m = RsiMitigations::new(10);
        let package_bytes = b"my test package";
        let update = make_update(package_bytes, false);
        let evidence = make_evidence(&update, 10, true, &sk);

        assert!(m.permits_update(&update, package_bytes, &[evidence], &authorized));
    }

    #[test]
    fn replayed_evidence_rejected_in_same_epoch_window() {
        let sk = SigningKey::generate(&mut OsRng);
        let authorized = vec![sk.verifying_key()];
        let mut m = RsiMitigations::new(10);
        let package_bytes = b"my test package";
        let update = make_update(package_bytes, false);
        let evidence = make_evidence(&update, 10, true, &sk);

        assert!(m.permits_update(
            &update,
            package_bytes,
            std::slice::from_ref(&evidence),
            &authorized
        ));
        assert!(!m.permits_update(&update, package_bytes, &[evidence], &authorized));
    }

    #[test]
    fn constitutional_update_rejects_single_signature() {
        let sk1 = SigningKey::generate(&mut OsRng);
        let sk2 = SigningKey::generate(&mut OsRng);
        let authorized = vec![sk1.verifying_key(), sk2.verifying_key()];
        let mut m = RsiMitigations::new(10);
        let package_bytes = b"constitution patch";
        let update = make_update(package_bytes, true);
        let ev1 = make_evidence(&update, 10, true, &sk1);

        assert!(!m.permits_update(&update, package_bytes, &[ev1], &authorized));
    }

    #[test]
    fn constitutional_update_rejects_duplicate_verifier_signatures() {
        let sk1 = SigningKey::generate(&mut OsRng);
        let authorized = vec![sk1.verifying_key()];
        let mut m = RsiMitigations::new(10);
        let package_bytes = b"constitution patch";
        let update = make_update(package_bytes, true);
        let ev1 = make_evidence(&update, 10, true, &sk1);
        let ev2 = make_evidence(&update, 10, true, &sk1);

        assert!(!m.permits_update(&update, package_bytes, &[ev1, ev2], &authorized));
    }

    #[test]
    fn constitutional_update_accepts_independent_quorum_and_blocks_replay() {
        let sk1 = SigningKey::generate(&mut OsRng);
        let sk2 = SigningKey::generate(&mut OsRng);
        let authorized = vec![sk1.verifying_key(), sk2.verifying_key()];
        let mut m = RsiMitigations::new(10);
        let package_bytes = b"constitution patch";
        let update = make_update(package_bytes, true);
        let ev1 = make_evidence(&update, 10, true, &sk1);
        let ev2 = make_evidence(&update, 10, true, &sk2);

        assert!(m.permits_update(
            &update,
            package_bytes,
            &[ev1.clone(), ev2.clone()],
            &authorized
        ));
        assert!(!m.permits_update(&update, package_bytes, &[ev1, ev2], &authorized));
    }

    #[test]
    fn wrong_package_rejected() {
        let sk = SigningKey::generate(&mut OsRng);
        let authorized = vec![sk.verifying_key()];
        let mut m = RsiMitigations::new(10);
        let package_bytes = b"my test package";
        let update = make_update(package_bytes, false);
        let evidence = make_evidence(&update, 10, true, &sk);
        assert!(!m.permits_update(&update, b"wrong package", &[evidence], &authorized));
    }

    #[test]
    fn rejected_evidence_rejected() {
        let sk = SigningKey::generate(&mut OsRng);
        let authorized = vec![sk.verifying_key()];
        let mut m = RsiMitigations::new(10);
        let package_bytes = b"my test package";
        let update = make_update(package_bytes, false);
        let evidence = make_evidence(&update, 10, false, &sk);
        assert!(!m.permits_update(&update, package_bytes, &[evidence], &authorized));
    }

    #[test]
    fn forged_signature_rejected() {
        let sk = SigningKey::generate(&mut OsRng);
        let authorized = vec![sk.verifying_key()];
        let mut m = RsiMitigations::new(10);
        let package_bytes = b"my test package";
        let update = make_update(package_bytes, false);
        let mut evidence = make_evidence(&update, 10, true, &sk);
        evidence.verifier_signature[0] ^= 0xFF;
        assert!(!m.permits_update(&update, package_bytes, &[evidence], &authorized));
    }

    #[test]
    fn future_epoch_rejected() {
        let sk = SigningKey::generate(&mut OsRng);
        let authorized = vec![sk.verifying_key()];
        let mut m = RsiMitigations::new(5);
        let package_bytes = b"my test package";
        let update = make_update(package_bytes, false);
        let evidence = make_evidence(&update, 100, true, &sk);
        assert!(!m.permits_update(&update, package_bytes, &[evidence], &authorized));
    }

    #[test]
    fn expired_epoch_rejected() {
        let sk = SigningKey::generate(&mut OsRng);
        let authorized = vec![sk.verifying_key()];
        let mut m = RsiMitigations::new(10);
        let package_bytes = b"my test package";
        let update = make_update(package_bytes, false);
        let evidence = make_evidence(&update, 7, true, &sk);
        assert!(!m.permits_update(&update, package_bytes, &[evidence], &authorized));
    }
}
