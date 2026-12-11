use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Signer as PqcSigner, Verifier as PqcVerifier};
use serde::{Deserialize, Serialize};

/// Exact FIPS 204 ML-DSA-65 public key length in bytes.
pub const MLDSA65_PUBLIC_KEY_LEN: usize = ml_dsa_65::PK_LEN;
/// Exact FIPS 204 ML-DSA-65 signature length in bytes.
pub const MLDSA65_SIGNATURE_LEN: usize = ml_dsa_65::SIG_LEN;
/// Exact FIPS 204 ML-DSA-65 private key length in bytes.
pub const MLDSA65_SECRET_KEY_LEN: usize = ml_dsa_65::SK_LEN;

/// FIPS 204 ML-DSA-65 post-quantum signature (3309 bytes).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MlDsa65Signature {
    pub sig_bytes: Vec<u8>,
}

/// FIPS 204 ML-DSA-65 public key (1952 bytes).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MlDsa65PublicKey {
    pub key_bytes: Vec<u8>,
}

/// FIPS 204 ML-DSA-65 keypair.
pub struct MlDsa65KeyPair {
    pub public: MlDsa65PublicKey,
    pub private: Vec<u8>,
}

impl MlDsa65KeyPair {
    pub fn generate() -> Self {
        let (pk, sk) = ml_dsa_65::try_keygen().expect("OS RNG failed during ML-DSA-65 keygen");
        Self {
            public: MlDsa65PublicKey {
                key_bytes: pk.into_bytes().to_vec(),
            },
            private: sk.into_bytes().to_vec(),
        }
    }

    pub fn sign(&self, message: &[u8]) -> MlDsa65Signature {
        let sk_arr: [u8; MLDSA65_SECRET_KEY_LEN] = self
            .private
            .as_slice()
            .try_into()
            .expect("invalid ML-DSA-65 secret key length");
        let sk = ml_dsa_65::PrivateKey::try_from_bytes(sk_arr)
            .expect("corrupted ML-DSA-65 secret key bytes");
        let sig = sk
            .try_sign(message, &[])
            .expect("OS RNG failed during ML-DSA-65 signing");
        MlDsa65Signature {
            sig_bytes: sig.to_vec(),
        }
    }
}

impl MlDsa65PublicKey {
    pub fn verify(&self, message: &[u8], signature: &MlDsa65Signature) -> bool {
        if self.key_bytes.len() != MLDSA65_PUBLIC_KEY_LEN {
            return false;
        }
        if signature.sig_bytes.len() != MLDSA65_SIGNATURE_LEN {
            return false;
        }
        let Ok(pk_arr): Result<[u8; MLDSA65_PUBLIC_KEY_LEN], _> =
            self.key_bytes.as_slice().try_into()
        else {
            return false;
        };
        let Ok(sig_arr): Result<[u8; MLDSA65_SIGNATURE_LEN], _> =
            signature.sig_bytes.as_slice().try_into()
        else {
            return false;
        };
        let Ok(pk) = ml_dsa_65::PublicKey::try_from_bytes(pk_arr) else {
            return false;
        };
        pk.verify(message, &sig_arr, &[])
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

    /// Verifies both signatures strictly against externally pinned trust roots.
    pub fn verify_against(
        &self,
        message: &[u8],
        trusted_pqc_keys: &[MlDsa65PublicKey],
        trusted_ed25519_keys: &[[u8; 32]],
    ) -> Result<(), CryptoError> {
        if trusted_pqc_keys.is_empty() || trusted_ed25519_keys.is_empty() {
            return Err(CryptoError::UntrustedKey);
        }

        if !trusted_pqc_keys.contains(&self.strongbox_pqc_pubkey) {
            return Err(CryptoError::UntrustedKey);
        }

        if self.tee_ed25519_pubkey.len() != 32 || self.tee_ed25519_sig.len() != 64 {
            return Err(CryptoError::InvalidEd25519KeyLength);
        }
        let mut pk_bytes = [0u8; 32];
        pk_bytes.copy_from_slice(&self.tee_ed25519_pubkey);
        if !trusted_ed25519_keys.contains(&pk_bytes) {
            return Err(CryptoError::UntrustedKey);
        }

        // 1. Verify StrongBox ML-DSA-65 signature (FIPS 204)
        if !self.strongbox_pqc_pubkey.verify(message, &self.strongbox_pqc_sig) {
            return Err(CryptoError::InvalidPqcSignature);
        }

        // 2. Verify TEE Ed25519 signature strictly
        let verifying_key = VerifyingKey::from_bytes(&pk_bytes)
            .map_err(|e| CryptoError::Ed25519(e.to_string()))?;

        let mut sig_bytes = [0u8; 64];
        sig_bytes.copy_from_slice(&self.tee_ed25519_sig);
        let signature = Signature::from_bytes(&sig_bytes);

        verifying_key
            .verify_strict(message, &signature)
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
    #[error("Embedded public key is not present in trusted root")]
    UntrustedKey,
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    #[test]
    fn test_mldsa65_flow_and_lengths() {
        let keypair = MlDsa65KeyPair::generate();
        assert_eq!(keypair.public.key_bytes.len(), 1952);
        assert_eq!(MLDSA65_PUBLIC_KEY_LEN, 1952);
        assert_eq!(MLDSA65_SIGNATURE_LEN, 3309);

        let msg = b"arkhe inference receipt";
        let sig = keypair.sign(msg);
        assert_eq!(sig.sig_bytes.len(), 3309);
        assert!(keypair.public.verify(msg, &sig));
        assert!(!keypair.public.verify(b"different msg", &sig));
    }

    #[test]
    fn test_mldsa65_rejects_forged_signature_from_pubkey_and_digest() {
        let keypair = MlDsa65KeyPair::generate();
        let msg = b"arkhe inference receipt";
        let msg_digest = arkhe_core::hash_blake3(msg);

        // Legacy mock forgery attempt using only public key + message digest
        let mut forged_legacy = Vec::new();
        forged_legacy.extend_from_slice(b"ML-DSA-65:");
        forged_legacy.extend_from_slice(&[0xAA; 32]);
        forged_legacy.extend_from_slice(msg_digest.as_bytes());
        forged_legacy.extend_from_slice(&keypair.public.key_bytes);
        assert!(!keypair.public.verify(msg, &MlDsa65Signature { sig_bytes: forged_legacy }));

        // Exact-length 3309-byte forged signature containing digest + pubkey
        let mut forged_exact = vec![0u8; MLDSA65_SIGNATURE_LEN];
        forged_exact[..32].copy_from_slice(msg_digest.as_bytes());
        forged_exact[32..32 + 1952].copy_from_slice(&keypair.public.key_bytes);
        assert!(!keypair.public.verify(msg, &MlDsa65Signature { sig_bytes: forged_exact }));
    }

    #[test]
    fn test_distributed_hybrid_sig() {
        let pqc_key = MlDsa65KeyPair::generate();
        let mut rng = OsRng;
        let ed_key = SigningKey::generate(&mut rng);
        let msg = b"checkpoint:merkle-mountain-range-peak-hash";

        let hybrid = DistributedHybridSignature::sign(&pqc_key, &ed_key, msg);
        let trusted_pqc = vec![pqc_key.public.clone()];
        let trusted_ed = vec![ed_key.verifying_key().to_bytes()];

        assert!(hybrid.verify_against(msg, &trusted_pqc, &trusted_ed).is_ok());
        assert!(hybrid.verify_against(b"corrupted", &trusted_pqc, &trusted_ed).is_err());
        assert!(hybrid.verify_against(msg, &[], &trusted_ed).is_err());
        assert!(hybrid.verify_against(msg, &trusted_pqc, &[]).is_err());
    }
}
