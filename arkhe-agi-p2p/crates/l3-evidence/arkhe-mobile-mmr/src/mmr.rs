use arkhe_core::Digest32;
pub use arkhe_mmr::PROFILE_ID;
use serde::{Deserialize, Serialize};

/// Lightweight, deterministic `AKG-MMR-v1` Merkle Mountain Range (MMR) adapter for local mobile storage.
/// Delegates all hashing, right-to-left peak bagging, and O(log N) proof operations to `arkhe-mmr`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalMmr {
    pub leaves: Vec<Digest32>,
}

/// Versioned `AKG-MMR-v1` O(log N) inclusion proof.
///
/// The `profile` field MUST equal `"AKG-MMR-v1"`, ensuring verifiers cleanly reject
/// legacy unversioned O(N) proofs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MmrProof {
    pub profile: String,
    pub leaf: Digest32,
    pub leaf_index: usize,
    pub total_leaves: usize,
    pub bagged_peak_hash: Digest32,
    pub siblings: Vec<Digest32>,
    pub directions: Vec<String>,
}

impl MmrProof {
    /// Converts this mobile proof into the canonical `arkhe_mmr::InclusionProof`.
    pub fn to_core_proof(&self) -> arkhe_mmr::InclusionProof {
        arkhe_mmr::InclusionProof {
            profile: self.profile.clone(),
            leaf_index: self.leaf_index as u64,
            total_leaves: self.total_leaves as u64,
            hashes: self.siblings.iter().map(|d| *d.as_bytes()).collect(),
            directions: self.directions.clone(),
        }
    }

    /// Constructs a mobile `MmrProof` from a canonical `arkhe_mmr::InclusionProof`.
    pub fn from_core_proof(
        leaf: Digest32,
        bagged_peak_hash: Digest32,
        proof: &arkhe_mmr::InclusionProof,
    ) -> Self {
        Self {
            profile: proof.profile.clone(),
            leaf,
            leaf_index: proof.leaf_index as usize,
            total_leaves: proof.total_leaves as usize,
            bagged_peak_hash,
            siblings: proof.hashes.iter().copied().map(Digest32::new).collect(),
            directions: proof.directions.clone(),
        }
    }
}

impl LocalMmr {
    pub fn new() -> Self {
        Self { leaves: Vec::new() }
    }

    pub fn append_leaf(&mut self, leaf: Digest32) -> usize {
        let index = self.leaves.len();
        self.leaves.push(leaf);
        index
    }

    pub fn len(&self) -> usize {
        self.leaves.len()
    }

    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }

    fn to_core_mmr(&self) -> arkhe_mmr::Mmr {
        let mut mmr = arkhe_mmr::Mmr::new();
        for leaf in &self.leaves {
            mmr.append(*leaf.as_bytes());
        }
        mmr
    }

    /// Computes the normative `AKG-MMR-v1` bagged root of the MMR.
    pub fn compute_bagged_peak(&self) -> Digest32 {
        Digest32::new(self.to_core_mmr().root())
    }

    /// Generates an O(log N) `AKG-MMR-v1` inclusion proof for `leaf_index`.
    pub fn generate_inclusion_proof(&self, leaf_index: usize) -> Result<MmrProof, MmrError> {
        if leaf_index >= self.leaves.len() {
            return Err(MmrError::IndexOutOfBounds);
        }

        let core_mmr = self.to_core_mmr();
        let bagged_peak_hash = Digest32::new(core_mmr.root());
        let core_proof = core_mmr
            .generate_proof(leaf_index)
            .map_err(|_| MmrError::IndexOutOfBounds)?;

        Ok(MmrProof::from_core_proof(
            self.leaves[leaf_index],
            bagged_peak_hash,
            &core_proof,
        ))
    }

    /// Verifies an `AKG-MMR-v1` inclusion proof for `leaf`.
    pub fn verify_inclusion(leaf: &Digest32, proof: &MmrProof) -> bool {
        if proof.profile != PROFILE_ID {
            return false;
        }
        if proof.leaf != *leaf {
            return false;
        }
        let core_proof = proof.to_core_proof();
        arkhe_mmr::verify_inclusion_proof(
            leaf.as_bytes(),
            &core_proof,
            proof.bagged_peak_hash.as_bytes(),
        )
    }
}

#[derive(thiserror::Error, Debug)]
pub enum MmrError {
    #[error("Leaf index out of bounds in MMR")]
    IndexOutOfBounds,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mmr_append_and_proof() {
        let mut mmr = LocalMmr::new();
        let l0 = arkhe_core::hash_blake3(b"leaf0");
        let l1 = arkhe_core::hash_blake3(b"leaf1");
        mmr.append_leaf(l0);
        mmr.append_leaf(l1);

        let proof0 = mmr.generate_inclusion_proof(0).unwrap();
        assert_eq!(proof0.profile, PROFILE_ID);
        assert_eq!(proof0.siblings.len(), 1);
        assert!(LocalMmr::verify_inclusion(&l0, &proof0));
        assert!(!LocalMmr::verify_inclusion(
            &arkhe_core::hash_blake3(b"tampered"),
            &proof0
        ));
    }

    #[test]
    fn test_matches_golden_vector_mmr_007_and_is_ologn() {
        let mut mmr = LocalMmr::new();
        for i in 1u8..=7 {
            let mut b = [0u8; 32];
            b[31] = i;
            mmr.append_leaf(Digest32::new(b));
        }
        assert_eq!(
            mmr.compute_bagged_peak().to_hex(),
            "4a31cdeab4b3724e5b70bf417f6c790d0493daa0ccacaa04fc7e74d5e2db0cfe"
        );

        let proof = mmr.generate_inclusion_proof(2).unwrap();
        assert_eq!(proof.siblings.len(), 4);
        assert_eq!(
            proof.directions,
            vec!["right", "left", "bag_peak_1", "bag_peak_2"]
        );
        assert!(LocalMmr::verify_inclusion(&mmr.leaves[2], &proof));

        // Legacy / wrong profile is rejected
        let mut bad_profile = proof.clone();
        bad_profile.profile = "legacy-v0".to_string();
        assert!(!LocalMmr::verify_inclusion(&mmr.leaves[2], &bad_profile));

        // Unversioned legacy JSON fails deserialization cleanly
        let legacy_json = r#"{"leaf_index":0,"total_leaves":2,"bagged_peak_hash":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"siblings":[]}"#;
        assert!(serde_json::from_str::<MmrProof>(legacy_json).is_err());
    }
}
