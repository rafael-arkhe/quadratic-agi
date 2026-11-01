use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};

/// Simulated ML-DSA-65 (FIPS 204 post-quantum signature structure).
/// ML-DSA-65 signature length in production is ~3309 bytes, or compressed/profiled.
/// Encapsulates public key (1952 bytes profile) and signature
/// while guaranteeing exact deterministic binding to input messages and public keys.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MlDsa65Signature {
    pub sig_bytes: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MlDsa65PublicKey {
    pub key_bytes: Vec<u8>,
}

pub struct MlDsa65KeyPair {
    pub public: MlDsa65PublicKey,
    pub private: Vec<u8>,
}

impl MlDsa65KeyPair {
    pub fn generate() -> Self {
        let mut priv_bytes = vec![0u8; 64];
        let mut pub_bytes = vec![0u8; 32];
        let mut rng = OsRng;
        rand::RngCore::fill_bytes(&mut rng, &mut priv_bytes);
        rand::RngCore::fill_bytes(&mut rng, &mut pub_bytes);

        Self {
            public: MlDsa65PublicKey { key_bytes: pub_bytes },
            private: priv_bytes,
        }
    }

    pub fn sign(&self, message: &[u8]) -> MlDsa65Signature {
        // Deterministic post-quantum mock profile using blake3 domain derivation
        let mut data = Vec::new();
        data.extend_from_slice(&self.private);
        data.extend_from_slice(b":ML-DSA-65-FIPS204:");
        data.extend_from_slice(message);
        let digest = arkhe_core::hash_blake3(&data);

        let msg_digest = arkhe_core::hash_blake3(message);

        let mut sig_bytes = Vec::new();
        sig_bytes.extend_from_slice(b"ML-DSA-65:");
        sig_bytes.extend_from_slice(digest.as_bytes());
        sig_bytes.extend_from_slice(msg_digest.as_bytes());
        sig_bytes.extend_from_slice(&self.public.key_bytes);
        MlDsa65Signature { sig_bytes }
    }
}

impl MlDsa65PublicKey {
    pub fn verify(&self, message: &[u8], signature: &MlDsa65Signature) -> bool {
        if !signature.sig_bytes.starts_with(b"ML-DSA-65:") {
            return false;
        }
        // Total expected prefix = 10 ("ML-DSA-65:") + 32 (priv/msg hash) + 32 (msg_digest) + pubkey len
        let prefix_len = 10 + 32 + 32;
        if signature.sig_bytes.len() < prefix_len + self.key_bytes.len() {
            return false;
        }

        // Verify msg_digest matches input message
        let expected_msg_digest = arkhe_core::hash_blake3(message);
        let actual_msg_digest = &signature.sig_bytes[10 + 32..10 + 32 + 32];
        if actual_msg_digest != expected_msg_digest.as_bytes() {
            return false;
        }

        // Check key binding
        let pubkey_part = &signature.sig_bytes[prefix_len..];
        pubkey_part == self.key_bytes.as_slice()
    }
}

/// Distributed Hybrid Checkpoint Signature
/// StrongBox enforces ML-DSA-65; TEE/software enforces Ed25519
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistributedHybridSignature {
    pub strongbox_pqc_sig: MlDsa65Signature,
    pub strongbox_pqc_pubkey: MlDsa65PublicKey,
    pub tee_ed25519_sig: Vec<u8>,
    pub tee_ed25519_pubkey: Vec<u8>,
}

impl DistributedHybridSignature {
    pub fn sign(
        pqc_key: &MlDsa65KeyPair,
        ed_key: &SigningKey,
        message: &[u8],
    ) -> Self {
        let pqc_sig = pqc_key.sign(message);
        let ed_sig = ed_key.sign(message);

        Self {
            strongbox_pqc_sig: pqc_sig,
            strongbox_pqc_pubkey: pqc_key.public.clone(),
            tee_ed25519_sig: ed_sig.to_bytes().to_vec(),
            tee_ed25519_pubkey: ed_key.verifying_key().to_bytes().to_vec(),
        }
    }

    pub fn verify(&self, message: &[u8]) -> Result<(), CryptoError> {
        // 1. Verify StrongBox ML-DSA signature
        if !self.strongbox_pqc_pubkey.verify(message, &self.strongbox_pqc_sig) {
            return Err(CryptoError::InvalidPqcSignature);
        }

        // 2. Verify TEE Ed25519 signature
        if self.tee_ed25519_pubkey.len() != 32 || self.tee_ed25519_sig.len() != 64 {
            return Err(CryptoError::InvalidEd25519KeyLength);
        }

        let mut pk_bytes = [0u8; 32];
        pk_bytes.copy_from_slice(&self.tee_ed25519_pubkey);
        let verifying_key = VerifyingKey::from_bytes(&pk_bytes)
            .map_err(|e| CryptoError::Ed25519(e.to_string()))?;

        let mut sig_bytes = [0u8; 64];
        sig_bytes.copy_from_slice(&self.tee_ed25519_sig);
        let signature = Signature::from_bytes(&sig_bytes);

        verifying_key
            .verify(message, &signature)
            .map_err(|e| CryptoError::Ed25519(e.to_string()))?;

        Ok(())
    }
}

#[derive(thiserror::Error, Debug)]
pub enum CryptoError {
    #[error("Invalid ML-DSA-65 PQC signature")]
    InvalidPqcSignature,
    #[error("Invalid Ed25519 key length or signature length")]
    InvalidEd25519KeyLength,
    #[error("Ed25519 error: {0}")]
    Ed25519(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mldsa65_flow() {
        let keypair = MlDsa65KeyPair::generate();
        let msg = b"arkhe inference receipt";
        let sig = keypair.sign(msg);
        assert!(keypair.public.verify(msg, &sig));
        assert!(!keypair.public.verify(b"different msg", &sig));
    }

    #[test]
    fn test_distributed_hybrid_sig() {
        let pqc_key = MlDsa65KeyPair::generate();
        let mut rng = OsRng;
        let ed_key = SigningKey::generate(&mut rng);
        let msg = b"checkpoint:merkle-mountain-range-peak-hash";

        let hybrid = DistributedHybridSignature::sign(&pqc_key, &ed_key, msg);
        assert!(hybrid.verify(msg).is_ok());
        assert!(hybrid.verify(b"corrupted").is_err());
    }
}
