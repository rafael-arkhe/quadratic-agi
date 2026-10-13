//! Atestação de artefacto GGUF.
//!
//! Verifica integridade do artefacto e autenticidade da assinatura
//! contra uma âncora de confiança EXTERNA.
//!
//! ATENÇÃO: isto NÃO impede cópia de pesos. Confidencialidade requer
//! key release atestado com raiz de confiança.

use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone)]
pub struct GgufAttestation {
    pub artifact_hash: [u8; 32],
    pub signature: [u8; 64],
    pub public_key: [u8; 32],
}

impl GgufAttestation {
    pub fn hash_artifact(bytes: &[u8]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        hasher.finalize().into()
    }

    /// Verifica:
    /// 1. Hash do artefacto corresponde.
    /// 2. Chave pública está na âncora de confiança.
    /// 3. Assinatura válida (`verify_strict`).
    pub fn verify(&self, bytes: &[u8], trusted_keys: &[VerifyingKey]) -> bool {
        if Self::hash_artifact(bytes) != self.artifact_hash {
            return false;
        }

        let Ok(vk) = VerifyingKey::from_bytes(&self.public_key) else {
            return false;
        };
        if !trusted_keys.contains(&vk) {
            return false;
        }

        let Ok(sig) = Signature::from_slice(&self.signature) else {
            return false;
        };
        vk.verify_strict(&self.artifact_hash, &sig).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use rand::rngs::OsRng;

    fn make_signed_attestation(bytes: &[u8], sk: &SigningKey) -> GgufAttestation {
        let hash = GgufAttestation::hash_artifact(bytes);
        let sig = sk.sign(&hash);
        GgufAttestation {
            artifact_hash: hash,
            signature: sig.to_bytes(),
            public_key: sk.verifying_key().to_bytes(),
        }
    }

    #[test]
    fn legitimate_attestation_accepted() {
        let sk = SigningKey::generate(&mut OsRng);
        let trusted = vec![sk.verifying_key()];
        let bytes = b"model weights";
        let att = make_signed_attestation(bytes, &sk);
        assert!(att.verify(bytes, &trusted));
    }

    #[test]
    fn forged_attestation_with_untrusted_key_rejected() {
        let sk = SigningKey::generate(&mut OsRng);
        let trusted: Vec<VerifyingKey> = vec![];
        let bytes = b"model weights";
        let att = make_signed_attestation(bytes, &sk);
        assert!(!att.verify(bytes, &trusted));
    }

    #[test]
    fn invalid_signature_with_trusted_key_rejected() {
        let sk = SigningKey::generate(&mut OsRng);
        let trusted = vec![sk.verifying_key()];
        let bytes = b"model weights";
        let mut att = make_signed_attestation(bytes, &sk);
        att.signature[0] ^= 0xFF;
        assert!(!att.verify(bytes, &trusted));
    }

    #[test]
    fn tampered_bytes_rejected() {
        let sk = SigningKey::generate(&mut OsRng);
        let trusted = vec![sk.verifying_key()];
        let bytes = b"model weights";
        let att = make_signed_attestation(bytes, &sk);
        assert!(!att.verify(b"model weightz", &trusted));
    }
}
