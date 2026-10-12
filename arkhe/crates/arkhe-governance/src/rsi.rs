//! Mitigações de RSI com verificação de assinatura e vínculo ao pacote.

use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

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
}

impl RsiMitigations {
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

    /// Verifica:
    /// 1. O pacote fornecido corresponde ao `package_hash`.
    /// 2. A evidência corresponde à atualização.
    /// 3. A evidência aprova a atualização (`approved == true`).
    /// 4. Época válida.
    /// 5. Verificador autorizado.
    /// 6. Assinatura válida sobre (update_hash || report_hash || epoch || approved).
    pub fn permits_update(
        &self,
        update: &Update,
        package_bytes: &[u8],
        evidence: Option<&ValidationEvidence>,
        authorized_verifiers: &[VerifyingKey],
    ) -> bool {
        // 1. Pacote corresponde?
        let mut hasher = Sha256::new();
        hasher.update(package_bytes);
        let computed_package: [u8; 32] = hasher.finalize().into();
        if computed_package != update.package_hash {
            return false;
        }

        let Some(ev) = evidence else {
            return false;
        };

        // 2. Evidência corresponde?
        if ev.update_hash != Self::hash_update(update) {
            return false;
        }

        // 3. Aprovada?
        if !ev.approved {
            return false;
        }

        // 4. Época válida.
        if ev.epoch > self.current_epoch {
            return false;
        }
        if self.current_epoch.saturating_sub(ev.epoch) > 2 {
            return false;
        }

        // 5. Verificador autorizado.
        let Ok(vk) = VerifyingKey::from_bytes(&ev.verifier_public_key) else {
            return false;
        };
        if !authorized_verifiers.contains(&vk) {
            return false;
        }

        // 6. Assinatura.
        let Ok(sig) = Signature::from_slice(&ev.verifier_signature) else {
            return false;
        };
        let mut msg = Vec::with_capacity(32 + 32 + 8 + 1);
        msg.extend_from_slice(&ev.update_hash);
        msg.extend_from_slice(&ev.report_hash);
        msg.extend_from_slice(&ev.epoch.to_le_bytes());
        msg.push(u8::from(ev.approved));
        vk.verify_strict(&msg, &sig).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use rand::rngs::OsRng;

    fn make_update() -> Update {
        Update {
            changes_weights: true,
            changes_constitution: false,
            description: "new weights".into(),
            package_hash: [7u8; 32],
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
        let m = RsiMitigations { current_epoch: 10 };
        let mut update = make_update();
        let _evidence = make_evidence(&update, 10, true, &sk);
        // Create the correct package bytes that hash to [7u8; 32] - Wait, SHA256 doesn't work like this.
        // We should fix the test so that the package hash matches the hash of the package bytes.
        let package_bytes = b"my test package";
        let mut hasher = Sha256::new();
        hasher.update(package_bytes);
        let computed_package: [u8; 32] = hasher.finalize().into();
        update.package_hash = computed_package;
        let evidence2 = make_evidence(&update, 10, true, &sk);

        assert!(m.permits_update(&update, package_bytes, Some(&evidence2), &authorized));
    }

    #[test]
    fn wrong_package_rejected() {
        let sk = SigningKey::generate(&mut OsRng);
        let authorized = vec![sk.verifying_key()];
        let m = RsiMitigations { current_epoch: 10 };
        let mut update = make_update();
        let package_bytes = b"my test package";
        let mut hasher = Sha256::new();
        hasher.update(package_bytes);
        let computed_package: [u8; 32] = hasher.finalize().into();
        update.package_hash = computed_package;
        let evidence = make_evidence(&update, 10, true, &sk);
        assert!(!m.permits_update(&update, b"wrong package", Some(&evidence), &authorized));
    }

    #[test]
    fn rejected_evidence_rejected() {
        let sk = SigningKey::generate(&mut OsRng);
        let authorized = vec![sk.verifying_key()];
        let m = RsiMitigations { current_epoch: 10 };
        let mut update = make_update();
        let package_bytes = b"my test package";
        let mut hasher = Sha256::new();
        hasher.update(package_bytes);
        let computed_package: [u8; 32] = hasher.finalize().into();
        update.package_hash = computed_package;
        let evidence = make_evidence(&update, 10, false, &sk);
        assert!(!m.permits_update(&update, package_bytes, Some(&evidence), &authorized));
    }

    #[test]
    fn forged_signature_rejected() {
        let sk = SigningKey::generate(&mut OsRng);
        let authorized = vec![sk.verifying_key()];
        let m = RsiMitigations { current_epoch: 10 };
        let mut update = make_update();
        let package_bytes = b"my test package";
        let mut hasher = Sha256::new();
        hasher.update(package_bytes);
        let computed_package: [u8; 32] = hasher.finalize().into();
        update.package_hash = computed_package;
        let mut evidence = make_evidence(&update, 10, true, &sk);
        evidence.verifier_signature[0] ^= 0xFF;
        assert!(!m.permits_update(&update, package_bytes, Some(&evidence), &authorized));
    }

    #[test]
    fn future_epoch_rejected() {
        let sk = SigningKey::generate(&mut OsRng);
        let authorized = vec![sk.verifying_key()];
        let m = RsiMitigations { current_epoch: 5 };
        let mut update = make_update();
        let package_bytes = b"my test package";
        let mut hasher = Sha256::new();
        hasher.update(package_bytes);
        let computed_package: [u8; 32] = hasher.finalize().into();
        update.package_hash = computed_package;
        let evidence = make_evidence(&update, 100, true, &sk);
        assert!(!m.permits_update(&update, package_bytes, Some(&evidence), &authorized));
    }
}
