use crate::mmr::LocalMmr;
use crate::strongbox::HardwareKeyProvider;
use arkhe_core::Digest32;
use arkhe_crypto::{DistributedHybridSignature, MlDsa65KeyPair, MlDsa65PublicKey};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};

/// External trust root pinning allowed StrongBox ML-DSA-65 and TEE Ed25519 keys.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct CheckpointTrustRoot {
    pub trusted_strongbox_pqc_keys: Vec<MlDsa65PublicKey>,
    pub trusted_tee_ed25519_keys: Vec<[u8; 32]>,
}

/// Checkpoint of the local MMR signed with distributed hybrid keys:
/// - StrongBox handles ML-DSA-65 (Android 17 KeyMint)
/// - TEE/Software handles Ed25519
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedCheckpoint {
    pub checkpoint_seq: u64,
    pub total_leaves: usize,
    pub bagged_peak_hash: Digest32,
    pub sealed_at: u64,
    pub distributed_sig: DistributedHybridSignature,
}

impl SealedCheckpoint {
    pub fn create_and_seal(
        checkpoint_seq: u64,
        mmr: &LocalMmr,
        sealed_at: u64,
        pqc_key: &MlDsa65KeyPair,
        ed_key: &SigningKey,
    ) -> Self {
        let bagged_peak_hash = mmr.compute_bagged_peak();
        let payload =
            Self::signing_payload(checkpoint_seq, mmr.len(), &bagged_peak_hash, sealed_at);
        let distributed_sig = DistributedHybridSignature::sign(pqc_key, ed_key, &payload);

        Self {
            checkpoint_seq,
            total_leaves: mmr.len(),
            bagged_peak_hash,
            sealed_at,
            distributed_sig,
        }
    }

    /// Seals an MMR checkpoint using a [`HardwareKeyProvider`] (Android KeyMint / Titan M2 StrongBox)
    /// without ever exporting private key material out of hardware.
    pub fn create_and_seal_with_provider(
        checkpoint_seq: u64,
        mmr: &LocalMmr,
        sealed_at: u64,
        provider: &dyn HardwareKeyProvider,
    ) -> Result<Self, CheckpointError> {
        let bagged_peak_hash = mmr.compute_bagged_peak();
        let payload =
            Self::signing_payload(checkpoint_seq, mmr.len(), &bagged_peak_hash, sealed_at);

        let strongbox_pqc_pubkey = provider
            .strongbox_pqc_public_key()
            .map_err(|e| CheckpointError::Crypto(e.to_string()))?;
        let strongbox_pqc_sig = provider
            .sign_strongbox_pqc(&payload)
            .map_err(|e| CheckpointError::Crypto(e.to_string()))?;
        let tee_ed25519_pubkey = provider
            .tee_ed25519_public_key()
            .map_err(|e| CheckpointError::Crypto(e.to_string()))?;
        let tee_ed25519_sig = provider
            .sign_tee_ed25519(&payload)
            .map_err(|e| CheckpointError::Crypto(e.to_string()))?;

        let distributed_sig = DistributedHybridSignature {
            strongbox_pqc_sig,
            strongbox_pqc_pubkey,
            tee_ed25519_sig: tee_ed25519_sig.to_vec(),
            tee_ed25519_pubkey: tee_ed25519_pubkey.to_vec(),
        };

        Ok(Self {
            checkpoint_seq,
            total_leaves: mmr.len(),
            bagged_peak_hash,
            sealed_at,
            distributed_sig,
        })
    }

    pub fn signing_payload(
        checkpoint_seq: u64,
        total_leaves: usize,
        bagged_peak: &Digest32,
        sealed_at: u64,
    ) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend_from_slice(b"ARKHE:MMR_CHECKPOINT:v1:");
        data.extend_from_slice(&checkpoint_seq.to_be_bytes());
        data.extend_from_slice(&(total_leaves as u64).to_be_bytes());
        data.extend_from_slice(bagged_peak.as_bytes());
        data.extend_from_slice(&sealed_at.to_be_bytes());
        data
    }

    pub fn verify(&self, trust_root: &CheckpointTrustRoot) -> Result<(), CheckpointError> {
        let payload = Self::signing_payload(
            self.checkpoint_seq,
            self.total_leaves,
            &self.bagged_peak_hash,
            self.sealed_at,
        );
        self.distributed_sig
            .verify_against(
                &payload,
                &trust_root.trusted_strongbox_pqc_keys,
                &trust_root.trusted_tee_ed25519_keys,
            )
            .map_err(|e| CheckpointError::Crypto(e.to_string()))
    }
}

#[derive(thiserror::Error, Debug)]
pub enum CheckpointError {
    #[error("Erro na verificação criptográfica do checkpoint: {0}")]
    Crypto(String),
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    #[test]
    fn test_seal_and_verify_checkpoint() {
        let mut mmr = LocalMmr::new();
        mmr.append_leaf(arkhe_core::hash_blake3(b"leaf1"));

        let pqc_key = MlDsa65KeyPair::generate();
        let mut rng = OsRng;
        let ed_key = SigningKey::generate(&mut rng);

        let cp = SealedCheckpoint::create_and_seal(1, &mmr, 1770000000, &pqc_key, &ed_key);
        let trust_root = CheckpointTrustRoot {
            trusted_strongbox_pqc_keys: vec![pqc_key.public.clone()],
            trusted_tee_ed25519_keys: vec![ed_key.verifying_key().to_bytes()],
        };
        assert!(cp.verify(&trust_root).is_ok());

        // Untrusted / empty trust root fails closed
        assert!(cp.verify(&CheckpointTrustRoot::default()).is_err());

        let mut tampered = cp.clone();
        tampered.checkpoint_seq = 2;
        assert!(tampered.verify(&trust_root).is_err());

        // Mismatched StrongBox PQC key fails closed
        let other_pqc = MlDsa65KeyPair::generate();
        let wrong_pqc_root = CheckpointTrustRoot {
            trusted_strongbox_pqc_keys: vec![other_pqc.public],
            trusted_tee_ed25519_keys: vec![ed_key.verifying_key().to_bytes()],
        };
        assert!(cp.verify(&wrong_pqc_root).is_err());

        // Mismatched TEE Ed25519 key fails closed
        let other_ed = SigningKey::generate(&mut rng);
        let wrong_ed_root = CheckpointTrustRoot {
            trusted_strongbox_pqc_keys: vec![pqc_key.public],
            trusted_tee_ed25519_keys: vec![other_ed.verifying_key().to_bytes()],
        };
        assert!(cp.verify(&wrong_ed_root).is_err());
    }
}
