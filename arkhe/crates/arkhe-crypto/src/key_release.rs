//! Key release gated por atestação remota com desafio emitido.

use ed25519_dalek::VerifyingKey;

use crate::attestation::RemoteAttestation;
use crate::challenge::{Challenge, ChallengeError, ChallengeIssuer};
use crate::nonce_store::NonceStore;

pub struct KeyReleaseGate<S: NonceStore> {
    sealed_key: Vec<u8>,
    expected_measurement: [u8; 32],
    issuer: ChallengeIssuer,
    nonce_store: S,
}

impl<S: NonceStore> KeyReleaseGate<S> {
    pub fn new(sealed_key: Vec<u8>, expected_measurement: [u8; 32], nonce_store: S) -> Self {
        Self {
            sealed_key,
            expected_measurement,
            issuer: ChallengeIssuer::new(),
            nonce_store,
        }
    }

    /// Cria um gate com teto explícito de desafios pendentes no emissor interno.
    pub fn with_max_pending_challenges(
        sealed_key: Vec<u8>,
        expected_measurement: [u8; 32],
        nonce_store: S,
        max_pending_challenges: usize,
    ) -> Self {
        Self {
            sealed_key,
            expected_measurement,
            issuer: ChallengeIssuer::with_max_pending(max_pending_challenges),
            nonce_store,
        }
    }

    pub fn issue_challenge(
        &self,
        recipient: [u8; 32],
        ttl_epochs: u64,
        current_epoch: u64,
    ) -> Challenge {
        self.issuer.issue(recipient, ttl_epochs, current_epoch)
    }

    /// Emite um desafio de atestação com tratamento explícito de capacidade e lock envenenado.
    pub fn try_issue_challenge(
        &self,
        recipient: [u8; 32],
        ttl_epochs: u64,
        current_epoch: u64,
    ) -> Result<Challenge, ChallengeError> {
        self.issuer.try_issue(recipient, ttl_epochs, current_epoch)
    }

    #[cfg(any(test, feature = "test-utils"))]
    pub fn poison_issuer_for_test(&self) {
        self.issuer.poison_for_test();
    }

    /// Libera a chave apenas se:
    /// 1. O desafio foi emitido por este gate e é válido.
    /// 2. A atestação é fresca, corresponde ao desafio e tem assinatura válida.
    /// 3. O nonce não foi consumido antes.
    pub fn release(
        &mut self,
        attestation: &RemoteAttestation,
        challenge_nonce: &[u8; 32],
        recipient: &[u8; 32],
        current_epoch: u64,
        trusted_vendor_keys: &[VerifyingKey],
    ) -> Option<Vec<u8>> {
        let challenge = self
            .issuer
            .validate(challenge_nonce, recipient, current_epoch)?;

        if !attestation.is_fresh_and_matches(
            &challenge.nonce,
            &self.expected_measurement,
            current_epoch,
            trusted_vendor_keys,
        ) {
            return None;
        }

        if !self.nonce_store.consume(&challenge.nonce) {
            return None;
        }

        if !self.issuer.consume(&challenge.nonce) {
            return None;
        }

        Some(self.sealed_key.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attestation::RemoteAttestation;
    use crate::nonce_store::FileNonceStore;
    use ed25519_dalek::{Signer, SigningKey};
    use rand::rngs::OsRng;

    fn make_attestation(
        nonce: [u8; 32],
        measurement: [u8; 32],
        epoch: u64,
        sk: &SigningKey,
    ) -> RemoteAttestation {
        let msg = RemoteAttestation::signed_message(&nonce, &measurement, epoch);
        let sig = sk.sign(&msg);
        RemoteAttestation {
            nonce,
            measurement,
            epoch,
            vendor_signature: sig.to_bytes(),
            vendor_public_key: sk.verifying_key().to_bytes(),
        }
    }

    #[test]
    fn legitimate_release_succeeds() {
        let dir = tempfile::tempdir().expect("criar diretório temporário");
        let store =
            FileNonceStore::new(dir.path().join("nonces.txt")).expect("abrir FileNonceStore");
        let sk = SigningKey::generate(&mut OsRng);
        let trusted = vec![sk.verifying_key()];
        let measurement = [2u8; 32];
        let recipient = [9u8; 32];
        let mut gate = KeyReleaseGate::new(vec![1, 2, 3], measurement, store);
        let ch = gate.issue_challenge(recipient, 5, 10);
        let att = make_attestation(ch.nonce, measurement, 10, &sk);
        assert!(gate
            .release(&att, &ch.nonce, &recipient, 10, &trusted)
            .is_some());
    }

    #[test]
    fn replay_rejected() {
        let dir = tempfile::tempdir().expect("criar diretório temporário");
        let store =
            FileNonceStore::new(dir.path().join("nonces.txt")).expect("abrir FileNonceStore");
        let sk = SigningKey::generate(&mut OsRng);
        let trusted = vec![sk.verifying_key()];
        let measurement = [2u8; 32];
        let recipient = [9u8; 32];
        let mut gate = KeyReleaseGate::new(vec![1, 2, 3], measurement, store);
        let ch = gate.issue_challenge(recipient, 5, 10);
        let att = make_attestation(ch.nonce, measurement, 10, &sk);
        assert!(gate
            .release(&att, &ch.nonce, &recipient, 10, &trusted)
            .is_some());
        assert!(gate
            .release(&att, &ch.nonce, &recipient, 10, &trusted)
            .is_none());
    }

    #[test]
    fn unissued_challenge_rejected() {
        let dir = tempfile::tempdir().expect("criar diretório temporário");
        let store =
            FileNonceStore::new(dir.path().join("nonces.txt")).expect("abrir FileNonceStore");
        let sk = SigningKey::generate(&mut OsRng);
        let trusted = vec![sk.verifying_key()];
        let measurement = [2u8; 32];
        let recipient = [9u8; 32];
        let mut gate = KeyReleaseGate::new(vec![1, 2, 3], measurement, store);
        let att = make_attestation([7u8; 32], measurement, 10, &sk);
        assert!(gate
            .release(&att, &[7u8; 32], &recipient, 10, &trusted)
            .is_none());
    }
}
