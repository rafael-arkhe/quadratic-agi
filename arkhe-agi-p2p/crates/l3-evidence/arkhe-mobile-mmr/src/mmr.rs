use arkhe_core::Digest32;
pub use arkhe_mmr::{ConsistencyProof, PROFILE_ID};
use serde::{Deserialize, Serialize};

/// Lightweight, deterministic `AKG-MMR-v2` Merkle Mountain Range (MMR) adapter for local mobile storage.
/// Delegates all hashing, right-to-left peak bagging, O(log N) inclusion proofs, and M-to-N
/// consistency proofs to `arkhe-mmr`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalMmr {
    pub leaves: Vec<Digest32>,
}

/// Versioned `AKG-MMR-v2` O(log N) inclusion proof.
///
/// The `profile` field MUST equal `"AKG-MMR-v2"`, ensuring verifiers cleanly reject
/// legacy unversioned O(N) or `AKG-MMR-v1` proofs without panicking.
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

    /// Computes the normative `AKG-MMR-v2` bagged root of the MMR.
    pub fn compute_bagged_peak(&self) -> Digest32 {
        Digest32::new(self.to_core_mmr().root())
    }

    /// Generates an O(log N) `AKG-MMR-v2` inclusion proof for `leaf_index`.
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

    /// Generates an O(log N) `AKG-MMR-v2` M-to-N consistency proof for `old_size`.
    pub fn generate_consistency_proof(
        &self,
        old_size: usize,
    ) -> Result<ConsistencyProof, MmrError> {
        self.to_core_mmr()
            .generate_consistency_proof(old_size)
            .map_err(MmrError::from)
    }

    /// Strictly validates and verifies an `AKG-MMR-v2` inclusion proof for `leaf`.
    /// Returns a typed [`MmrError`] on any malformed/out-of-bounds input and never panics.
    pub fn verify_inclusion_checked(leaf: &Digest32, proof: &MmrProof) -> Result<(), MmrError> {
        if proof.profile != PROFILE_ID {
            return Err(MmrError::InvalidProof(format!(
                "invalid profile '{}', expected '{PROFILE_ID}'",
                proof.profile
            )));
        }
        if proof.leaf != *leaf {
            return Err(MmrError::InvalidProof("leaf digest mismatch".to_string()));
        }
        if proof.total_leaves == 0 || proof.leaf_index >= proof.total_leaves {
            return Err(MmrError::IndexOutOfBounds);
        }
        if proof.siblings.len() > arkhe_mmr::MAX_INCLUSION_PROOF_HASHES
            || proof.directions.len() > arkhe_mmr::MAX_INCLUSION_PROOF_HASHES
            || proof.siblings.len() != proof.directions.len()
        {
            return Err(MmrError::InvalidProof(
                "malformed or oversized proof shape".to_string(),
            ));
        }
        let core_proof = proof.to_core_proof();
        arkhe_mmr::verify_inclusion_proof_checked(
            leaf.as_bytes(),
            &core_proof,
            proof.bagged_peak_hash.as_bytes(),
        )
        .map_err(MmrError::from)
    }

    /// Verifies an `AKG-MMR-v2` inclusion proof for `leaf`. Never panics on untrusted input.
    pub fn verify_inclusion(leaf: &Digest32, proof: &MmrProof) -> bool {
        Self::verify_inclusion_checked(leaf, proof).is_ok()
    }

    /// Verifies an `AKG-MMR-v2` M-to-N consistency proof between `old_root` and `new_root`.
    /// Never panics on untrusted input.
    pub fn verify_consistency(
        old_root: &Digest32,
        new_root: &Digest32,
        proof: &ConsistencyProof,
    ) -> Result<(), MmrError> {
        arkhe_mmr::verify_consistency_proof_checked(
            old_root.as_bytes(),
            new_root.as_bytes(),
            proof,
        )
        .map_err(MmrError::from)
    }
}

#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum MmrError {
    #[error("Índice de folha fora dos limites no MMR")]
    IndexOutOfBounds,
    #[error("Prova MMR inválida: {0}")]
    InvalidProof(String),
}

impl From<arkhe_mmr::MmrError> for MmrError {
    fn from(err: arkhe_mmr::MmrError) -> Self {
        match err {
            arkhe_mmr::MmrError::IndexOutOfBounds { .. } => Self::IndexOutOfBounds,
            other => Self::InvalidProof(other.to_string()),
        }
    }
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
        let mut root_3 = Digest32::ZERO;
        for i in 1u8..=7 {
            let mut b = [0u8; 32];
            b[31] = i;
            mmr.append_leaf(Digest32::new(b));
            if i == 3 {
                root_3 = mmr.compute_bagged_peak();
            }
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

        // Consistency proof from 3 -> 7
        let cons = mmr.generate_consistency_proof(3).unwrap();
        assert_eq!(cons.profile, PROFILE_ID);
        assert!(LocalMmr::verify_consistency(&root_3, &mmr.compute_bagged_peak(), &cons).is_ok());

        // Legacy / wrong profile is rejected
        let mut bad_profile = proof.clone();
        bad_profile.profile = "AKG-MMR-v1".to_string();
        assert!(!LocalMmr::verify_inclusion(&mmr.leaves[2], &bad_profile));

        // Out-of-bounds leaf_index and oversized siblings never panic
        let mut forged_idx = proof.clone();
        forged_idx.leaf_index = usize::MAX;
        assert_eq!(
            LocalMmr::verify_inclusion_checked(&mmr.leaves[2], &forged_idx),
            Err(MmrError::IndexOutOfBounds)
        );

        let mut oversized = proof.clone();
        oversized.siblings = vec![Digest32::ZERO; 500];
        oversized.directions = vec!["right".to_string(); 500];
        assert!(LocalMmr::verify_inclusion_checked(&mmr.leaves[2], &oversized).is_err());

        // Unversioned legacy JSON fails deserialization cleanly
        let legacy_json = r#"{"leaf_index":0,"total_leaves":2,"bagged_peak_hash":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"siblings":[]}"#;
        assert!(serde_json::from_str::<MmrProof>(legacy_json).is_err());
    }
}
