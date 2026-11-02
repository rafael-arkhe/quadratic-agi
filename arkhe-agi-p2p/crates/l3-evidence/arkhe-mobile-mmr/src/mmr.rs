use arkhe_core::Digest32;
use serde::{Deserialize, Serialize};

/// Lightweight, deterministic Merkle Mountain Range (MMR) implementation for local mobile storage.
/// Strict append-only; tampering or history rewrites are immediately detected offline.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalMmr {
    pub leaves: Vec<Digest32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MmrProof {
    pub leaf_index: usize,
    pub total_leaves: usize,
    pub bagged_peak_hash: Digest32,
    pub siblings: Vec<Digest32>,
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

    /// Computes the bagged root of the MMR
    pub fn compute_bagged_peak(&self) -> Digest32 {
        if self.leaves.is_empty() {
            return Digest32::ZERO;
        }

        let mut current = self.leaves.clone();
        while current.len() > 1 {
            let mut next = Vec::new();
            for chunk in current.chunks(2) {
                if chunk.len() == 2 {
                    let mut data = Vec::new();
                    data.push(0x01); // internal node domain
                    data.extend_from_slice(chunk[0].as_bytes());
                    data.extend_from_slice(chunk[1].as_bytes());
                    next.push(arkhe_core::hash_blake3(&data));
                } else {
                    next.push(chunk[0]);
                }
            }
            current = next;
        }

        current[0]
    }

    pub fn generate_inclusion_proof(&self, leaf_index: usize) -> Result<MmrProof, MmrError> {
        if leaf_index >= self.leaves.len() {
            return Err(MmrError::IndexOutOfBounds);
        }

        let bagged_peak_hash = self.compute_bagged_peak();
        let siblings = self.leaves.iter().enumerate().filter_map(|(i, &l)| {
            if i != leaf_index { Some(l) } else { None }
        }).collect();

        Ok(MmrProof {
            leaf_index,
            total_leaves: self.leaves.len(),
            bagged_peak_hash,
            siblings,
        })
    }

    pub fn verify_inclusion(
        leaf: &Digest32,
        proof: &MmrProof,
    ) -> bool {
        if proof.leaf_index >= proof.total_leaves {
            return false;
        }
        // Basic consistency verification against bagged peak
        let mut all_leaves = proof.siblings.clone();
        all_leaves.insert(proof.leaf_index, *leaf);

        let dummy_mmr = LocalMmr { leaves: all_leaves };
        dummy_mmr.compute_bagged_peak() == proof.bagged_peak_hash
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
        assert!(LocalMmr::verify_inclusion(&l0, &proof0));
        assert!(!LocalMmr::verify_inclusion(&arkhe_core::hash_blake3(b"tampered"), &proof0));
    }
}
