use crate::mmr::LocalMmr;
use arkhe_core::Digest32;
use arkhe_crypto::{DistributedHybridSignature, MlDsa65KeyPair};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};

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
        let payload = Self::signing_payload(checkpoint_seq, mmr.len(), &bagged_peak_hash, sealed_at);
        let distributed_sig = DistributedHybridSignature::sign(pqc_key, ed_key, &payload);

        Self {
            checkpoint_seq,
            total_leaves: mmr.len(),
            bagged_peak_hash,
            sealed_at,
            distributed_sig,
        }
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

    pub fn verify(&self) -> Result<(), CheckpointError> {
        let payload = Self::signing_payload(
            self.checkpoint_seq,
            self.total_leaves,
            &self.bagged_peak_hash,
            self.sealed_at,
        );
        self.distributed_sig
            .verify(&payload)
            .map_err(|e| CheckpointError::Crypto(e.to_string()))
    }
}

#[derive(thiserror::Error, Debug)]
pub enum CheckpointError {
    #[error("Checkpoint cryptographic verification error: {0}")]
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
        assert!(cp.verify().is_ok());

        let mut tampered = cp.clone();
        tampered.checkpoint_seq = 2;
        assert!(tampered.verify().is_err());
    }
}
