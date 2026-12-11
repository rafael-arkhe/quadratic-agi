use arkhe_jules_core::ContentHash;
pub use arkhe_mmr::{ConsistencyProof, InclusionProof, MmrError, PROFILE_ID};

/// `AKG-MMR-v2` wrapper over `arkhe-mmr` preserving `ContentHash` ergonomics.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Mmr {
    inner: arkhe_mmr::Mmr,
}

impl Mmr {
    pub fn new() -> Self {
        Self {
            inner: arkhe_mmr::Mmr::new(),
        }
    }

    pub fn append(&mut self, leaf: ContentHash) -> ContentHash {
        self.inner.append(*leaf.as_bytes());
        self.root()
    }

    pub fn root(&self) -> ContentHash {
        ContentHash(self.inner.root())
    }

    pub fn len(&self) -> usize {
        self.inner.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Generates an O(log N) `AKG-MMR-v2` inclusion proof for `leaf_index`.
    pub fn generate_proof(&self, leaf_index: usize) -> Result<InclusionProof, MmrError> {
        self.inner.generate_proof(leaf_index)
    }

    /// Generates an O(log N) `AKG-MMR-v2` M-to-N consistency proof for `old_size`.
    pub fn generate_consistency_proof(
        &self,
        old_size: usize,
    ) -> Result<ConsistencyProof, MmrError> {
        self.inner.generate_consistency_proof(old_size)
    }

    /// Verifies an `AKG-MMR-v2` inclusion proof for `leaf` against `expected_root`.
    pub fn verify_proof(
        leaf: &ContentHash,
        proof: &InclusionProof,
        expected_root: &ContentHash,
    ) -> bool {
        arkhe_mmr::verify_inclusion_proof(leaf.as_bytes(), proof, expected_root.as_bytes())
    }

    /// Verifies an `AKG-MMR-v2` M-to-N consistency proof between `old_root` and `new_root`.
    pub fn verify_consistency(
        old_root: &ContentHash,
        new_root: &ContentHash,
        proof: &ConsistencyProof,
    ) -> bool {
        arkhe_mmr::verify_consistency_proof(old_root.as_bytes(), new_root.as_bytes(), proof)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tamper_at_every_position() {
        for n in [3u8, 5, 7] {
            let base: Vec<[u8; 32]> = (1..=n)
                .map(|i| {
                    let mut l = [0u8; 32];
                    l[31] = i;
                    l
                })
                .collect();
            let mut m = Mmr::new();
            for l in &base {
                m.append(ContentHash(*l));
            }
            let good = m.root();
            for pos in 0..base.len() {
                let proof = m.generate_proof(pos).unwrap();
                assert_eq!(proof.profile, PROFILE_ID);
                assert!(Mmr::verify_proof(&ContentHash(base[pos]), &proof, &good));

                let mut altered = base.clone();
                altered[pos][31] ^= 0xFF;
                assert!(!Mmr::verify_proof(
                    &ContentHash(altered[pos]),
                    &proof,
                    &good
                ));

                let mut m2 = Mmr::new();
                for l in &altered {
                    m2.append(ContentHash(*l));
                }
                assert_ne!(m2.root(), good, "n={n} tamper pos={pos}");
            }
        }
    }

    #[test]
    fn matches_golden_vector_mmr_007_and_consistency() {
        let mut m = Mmr::new();
        let mut root_3 = ContentHash([0u8; 32]);
        for i in 1u8..=7 {
            let mut leaf = [0u8; 32];
            leaf[31] = i;
            m.append(ContentHash(leaf));
            if i == 3 {
                root_3 = m.root();
            }
        }
        assert_eq!(
            hex::encode(m.root().as_bytes()),
            "4a31cdeab4b3724e5b70bf417f6c790d0493daa0ccacaa04fc7e74d5e2db0cfe"
        );
        let proof = m.generate_proof(2).unwrap();
        assert_eq!(proof.profile, PROFILE_ID);
        assert_eq!(
            proof.directions,
            vec!["right", "left", "bag_peak_1", "bag_peak_2"]
        );
        let mut leaf2 = [0u8; 32];
        leaf2[31] = 3;
        assert!(Mmr::verify_proof(&ContentHash(leaf2), &proof, &m.root()));

        let cons = m.generate_consistency_proof(3).unwrap();
        assert_eq!(cons.profile, PROFILE_ID);
        assert!(Mmr::verify_consistency(&root_3, &m.root(), &cons));
    }
}
