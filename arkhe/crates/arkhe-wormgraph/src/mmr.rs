//! Acumulador Merkle Mountain Range (MMR) `AKG-MMR-v2` para o daemon evidencial.
//!
//! Delega integralmente a implementação criptográfica (`BLAKE3`, separadores
//! `0x00`/`0x01`/`0x02`, `total_leaves` em `u64` little-endian, bagging da
//! direita para a esquerda e raiz vazia `BLAKE3("")`) ao crate canônico
//! [`arkhe_mmr`], garantindo interoperabilidade determinística com
//! `@arkhe/mcp-server` e demais verificadores `AKG-MMR-v2`.

pub use arkhe_mmr::{
    bag_hash, bag_peaks, empty_root, leaf_hash, mountain_layout, node_hash,
    verify_consistency_proof, verify_consistency_proof_checked, verify_inclusion_proof,
    verify_inclusion_proof_checked, ConsistencyProof, InclusionProof, Mmr, MmrError,
    MAX_CONSISTENCY_PROOF_VECTOR_LEN, MAX_INCLUSION_PROOF_HASHES, PROFILE_DIGEST_HEX, PROFILE_ID,
    PROFILE_VERSION,
};

pub const BLAKE3_LEN: usize = 32;

/// Alias tipado para provas de consistência `AKG-MMR-v2`.
pub type MmrConsistencyProof = ConsistencyProof;

/// Alias tipado para provas de inclusão `AKG-MMR-v2`.
pub type MmrInclusionProof = InclusionProof;

/// Deriva o digest canônico de 32 bytes de um registro evidencial antes de
/// inseri-lo como folha `AKG-MMR-v2` (`LeafHash = BLAKE3(0x00 || digest)`).
pub fn record_leaf_digest(leaf_bytes: &[u8]) -> [u8; BLAKE3_LEN] {
    *blake3::hash(leaf_bytes).as_bytes()
}

/// Acumulador append-only `AKG-MMR-v2` apoiado no crate canônico [`arkhe_mmr::Mmr`].
///
/// Armazena apenas os nós em pós-ordem dentro de [`arkhe_mmr::Mmr`] (`2N - popcount(N) < 2N`
/// hashes de 32 bytes), sem duplicar o vetor de folhas, permitindo `push` em O(1) amortizado
/// e consultas de raiz, picos, inclusão e consistência em O(log N).
#[derive(Debug, Clone, Default)]
pub struct Blake3Mmr {
    inner: Mmr,
}

impl Blake3Mmr {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> u64 {
        self.inner.leaf_count()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Retorna o total de nós em pós-ordem armazenados (`2N - popcount(N)`).
    pub fn node_count(&self) -> usize {
        self.inner.node_count()
    }

    /// Compromete os bytes canônicos de um registro evidencial como uma folha
    /// de 32 bytes (`BLAKE3(leaf_bytes)`) no MMR `AKG-MMR-v2`.
    pub fn push(&mut self, leaf_bytes: &[u8]) -> u64 {
        let digest = record_leaf_digest(leaf_bytes);
        self.push_leaf(digest)
    }

    /// Insere diretamente uma folha de 32 bytes no MMR `AKG-MMR-v2` em O(1) amortizado.
    pub fn push_leaf(&mut self, leaf: [u8; BLAKE3_LEN]) -> u64 {
        self.inner.append(leaf)
    }

    /// Retorna os picos das montanhas (esquerda para a direita) no tamanho `size` em O(log N).
    pub fn peaks_at(&self, size: u64) -> Vec<[u8; BLAKE3_LEN]> {
        self.inner
            .peaks_at(size)
            .expect("prefix size must not exceed MMR leaf count")
    }

    /// Retorna a raiz `AKG-MMR-v2` atual em O(log N).
    pub fn root(&self) -> [u8; BLAKE3_LEN] {
        self.inner.root()
    }

    /// Retorna a raiz `AKG-MMR-v2` para o prefixo de tamanho `size` em O(log N).
    pub fn root_at(&self, size: u64) -> [u8; BLAKE3_LEN] {
        self.inner
            .root_at(size)
            .expect("prefix size must not exceed MMR leaf count")
    }

    /// Gera uma prova de inclusão `AKG-MMR-v2` O(log N) para `leaf_index`.
    pub fn inclusion_proof(&self, leaf_index: u64) -> Result<InclusionProof, MmrError> {
        let idx = usize::try_from(leaf_index).map_err(|_| MmrError::IndexOutOfBounds {
            index: leaf_index,
            len: self.len(),
        })?;
        self.inner.generate_proof(idx)
    }

    /// Calcula a raiz `AKG-MMR-v2` atual e a prova de inclusão O(log N) para `leaf_index`
    /// reutilizando a mesma extração de picos.
    pub fn root_and_inclusion_proof(
        &self,
        leaf_index: u64,
    ) -> Result<([u8; BLAKE3_LEN], InclusionProof), MmrError> {
        let idx = usize::try_from(leaf_index).map_err(|_| MmrError::IndexOutOfBounds {
            index: leaf_index,
            len: self.len(),
        })?;
        self.inner.root_and_proof(idx)
    }

    /// Gera uma prova de consistência M-para-N `AKG-MMR-v2` em O(log N) entre `first_size` e `second_size`.
    pub fn consistency_proof(
        &self,
        first_size: u64,
        second_size: u64,
    ) -> Result<ConsistencyProof, MmrError> {
        self.inner
            .generate_consistency_proof_between(first_size, second_size)
    }
}

/// Verifica uma prova de inclusão `AKG-MMR-v2` para `leaf` contra `expected_root`.
pub fn verify_mmr_inclusion(
    leaf: &[u8; BLAKE3_LEN],
    proof: &InclusionProof,
    expected_root: &[u8; BLAKE3_LEN],
) -> bool {
    verify_inclusion_proof(leaf, proof, expected_root)
}

/// Verifica uma prova de consistência `AKG-MMR-v2` entre `old_root` e `new_root`.
pub fn verify_mmr_consistency(
    old_root: &[u8; BLAKE3_LEN],
    new_root: &[u8; BLAKE3_LEN],
    proof: &ConsistencyProof,
) -> bool {
    verify_consistency_proof(old_root, new_root, proof)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_leaf(n: u8) -> [u8; 32] {
        let mut leaf = [0u8; 32];
        leaf[31] = n;
        leaf
    }

    #[test]
    fn reproduces_akg_mmr_v2_golden_vectors_mmr_000_to_007() {
        let expected_roots: &[(u8, &str)] = &[
            (
                0,
                "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
            ),
            (
                1,
                "60499eb380feaca0c5b5385982e20abe3b4b3ef7ff5037dfad344b5f8a802c7b",
            ),
            (
                2,
                "f372742b780b1e913a79685dfa797b92716f38576d35b08840a369eafb26360c",
            ),
            (
                3,
                "ec10fcf94642ccc8a34d4cf20238df552f645513a0d0edeb9b5c224dbb9c0fa6",
            ),
            (
                4,
                "ff55b1c86c203cbc5c84a79803d4f921e317a8e72c0645535db4c1cc2e7d5d94",
            ),
            (
                5,
                "0fe4f06ecbc8bde7d1b8ce50c19575f050d1d69110f1112a3109e7fccc86582f",
            ),
            (
                7,
                "4a31cdeab4b3724e5b70bf417f6c790d0493daa0ccacaa04fc7e74d5e2db0cfe",
            ),
        ];

        let mut mmr = Blake3Mmr::new();
        assert_eq!(hex::encode(mmr.root()), expected_roots[0].1);

        for count in 1u8..=7 {
            mmr.push_leaf(test_leaf(count));
            if let Some(&(_, expected_hex)) = expected_roots.iter().find(|&&(n, _)| n == count) {
                let root = mmr.root();
                assert_eq!(
                    hex::encode(root),
                    expected_hex,
                    "root mismatch at {count} leaves"
                );

                let target = if count <= 2 { (count - 1) as u64 } else { 2 };
                let proof = mmr.inclusion_proof(target).expect("inclusion proof");
                assert_eq!(proof.profile, PROFILE_ID);
                let leaf = test_leaf((target + 1) as u8);
                assert!(verify_inclusion_proof_checked(&leaf, &proof, &root).is_ok());
            }
        }
    }

    #[test]
    fn rejects_legacy_akg_mmr_v1_and_missing_profile() {
        let mut mmr = Blake3Mmr::new();
        for i in 1u8..=7 {
            mmr.push_leaf(test_leaf(i));
        }
        let root_3 = mmr.root_at(3);
        let root_7 = mmr.root();

        let mut inc = mmr.inclusion_proof(2).expect("inclusion proof");
        let leaf = test_leaf(3);
        assert!(verify_inclusion_proof_checked(&leaf, &inc, &root_7).is_ok());

        inc.profile = "AKG-MMR-v1".to_string();
        assert!(matches!(
            verify_inclusion_proof_checked(&leaf, &inc, &root_7),
            Err(MmrError::InvalidProfile { .. })
        ));

        inc.profile.clear();
        assert!(matches!(
            verify_inclusion_proof_checked(&leaf, &inc, &root_7),
            Err(MmrError::InvalidProfile { .. })
        ));

        let mut cons = mmr.consistency_proof(3, 7).expect("consistency proof");
        assert!(verify_consistency_proof_checked(&root_3, &root_7, &cons).is_ok());

        cons.profile = "AKG-MMR-v1".to_string();
        assert!(matches!(
            verify_consistency_proof_checked(&root_3, &root_7, &cons),
            Err(MmrError::InvalidProfile { .. })
        ));

        cons.profile.clear();
        assert!(matches!(
            verify_consistency_proof_checked(&root_3, &root_7, &cons),
            Err(MmrError::InvalidProfile { .. })
        ));
    }

    /// Reference leaf-only implementation that recomputes perfect subtrees on every query.
    fn ref_perfect_root(leaves: &[[u8; 32]]) -> [u8; 32] {
        debug_assert!(leaves.len().is_power_of_two());
        let mut level: Vec<[u8; 32]> = leaves.iter().map(|l| leaf_hash(l)).collect();
        while level.len() > 1 {
            let mut next = Vec::with_capacity(level.len() / 2);
            for pair in level.as_chunks::<2>().0 {
                next.push(node_hash(&pair[0], &pair[1]));
            }
            level = next;
        }
        level[0]
    }

    fn ref_peaks(leaves: &[[u8; 32]]) -> Vec<[u8; 32]> {
        mountain_layout(leaves.len() as u64)
            .into_iter()
            .map(|(start, size, _)| {
                ref_perfect_root(&leaves[start as usize..(start + size) as usize])
            })
            .collect()
    }

    fn ref_root(leaves: &[[u8; 32]]) -> [u8; 32] {
        let peaks = ref_peaks(leaves);
        bag_peaks(leaves.len() as u64, &peaks)
    }

    fn deterministic_leaf(index: usize) -> [u8; 32] {
        *blake3::hash(&index.to_le_bytes()).as_bytes()
    }

    #[test]
    fn post_order_mmr_matches_reference_recomputation_for_sizes_0_to_257() {
        let mut mmr = Blake3Mmr::new();
        let mut leaves: Vec<[u8; 32]> = Vec::new();

        // N = 0
        assert_eq!(mmr.len(), 0);
        assert_eq!(mmr.node_count(), 0);
        assert_eq!(mmr.root(), ref_root(&leaves));
        assert_eq!(mmr.peaks_at(0), ref_peaks(&leaves));
        assert_eq!(mmr.root_at(0), ref_root(&leaves));

        for n in 1usize..=257 {
            let leaf = deterministic_leaf(n - 1);
            let idx = mmr.push_leaf(leaf);
            assert_eq!(idx, (n - 1) as u64);
            leaves.push(leaf);

            // Memory bound regression: stored post-order nodes == 2N - popcount(N) < 2N.
            let expected_nodes = 2 * n - (n.count_ones() as usize);
            assert_eq!(mmr.node_count(), expected_nodes);
            assert!(mmr.node_count() < 2 * n);

            let expected_root = ref_root(&leaves);
            let actual_root = mmr.root();
            assert_eq!(actual_root, expected_root, "root mismatch at N={n}");
            assert_eq!(mmr.peaks_at(n as u64), ref_peaks(&leaves));
            assert_eq!(mmr.root_at(n as u64), expected_root);

            // Check representative inclusion proofs + combined root_and_inclusion_proof.
            let mut probe_indices = vec![0usize, n - 1, n / 2];
            if n > 2 {
                probe_indices.push(1);
                probe_indices.push(n - 2);
            }
            probe_indices.sort_unstable();
            probe_indices.dedup();
            for i in probe_indices {
                let proof = mmr.inclusion_proof(i as u64).expect("inclusion proof");
                let (combined_root, combined_proof) = mmr
                    .root_and_inclusion_proof(i as u64)
                    .expect("root_and_inclusion_proof");
                assert_eq!(combined_root, expected_root);
                assert_eq!(combined_proof, proof);
                assert!(verify_inclusion_proof_checked(&leaves[i], &proof, &expected_root).is_ok());
            }
        }

        // Verify prefix peaks_at(k), root_at(k), and consistency_proof(m, n) across all k = 0..=257
        // against fresh reference prefixes.
        let mut prefix_roots = Vec::with_capacity(258);
        for k in 0usize..=257 {
            let ref_k_peaks = ref_peaks(&leaves[..k]);
            let ref_k_root = bag_peaks(k as u64, &ref_k_peaks);
            assert_eq!(mmr.peaks_at(k as u64), ref_k_peaks, "peaks_at({k})");
            assert_eq!(mmr.root_at(k as u64), ref_k_root, "root_at({k})");
            prefix_roots.push(ref_k_root);
        }

        // Exhaustive consistency_proof(m, n) for all 0 <= m <= n <= 33 plus key larger pairs up to 257.
        for n in 0usize..=33 {
            let ref_n_mmr = Mmr::from_leaves(&leaves[..n]);
            for m in 0usize..=n {
                let proof = mmr
                    .consistency_proof(m as u64, n as u64)
                    .expect("consistency proof");
                let ref_proof = ref_n_mmr
                    .generate_consistency_proof(m)
                    .expect("ref consistency proof");
                assert_eq!(proof, ref_proof, "consistency proof mismatch ({m} -> {n})");
                assert!(verify_consistency_proof_checked(
                    &prefix_roots[m],
                    &prefix_roots[n],
                    &proof,
                )
                .is_ok());
            }
        }

        let checkpoints = [
            0usize, 1, 2, 3, 7, 8, 15, 16, 31, 63, 64, 127, 128, 255, 256, 257,
        ];
        for &n in &checkpoints {
            let ref_n_mmr = Mmr::from_leaves(&leaves[..n]);
            for &m in &checkpoints {
                if m > n {
                    continue;
                }
                let proof = mmr
                    .consistency_proof(m as u64, n as u64)
                    .expect("consistency proof");
                let ref_proof = ref_n_mmr
                    .generate_consistency_proof(m)
                    .expect("ref consistency proof");
                assert_eq!(proof, ref_proof, "consistency proof mismatch ({m} -> {n})");
                assert!(verify_consistency_proof_checked(
                    &prefix_roots[m],
                    &prefix_roots[n],
                    &proof,
                )
                .is_ok());
            }
        }
    }

    #[test]
    fn blake3_mmr_append_scales_logarithmically_not_linearly() {
        use std::time::Instant;

        fn measure_per_append_ns(n: usize) -> f64 {
            let mut mmr = Blake3Mmr::new();
            let start = Instant::now();
            for i in 0..n {
                let leaf = deterministic_leaf(i);
                mmr.push_leaf(leaf);
                let (root, proof) = mmr.root_and_inclusion_proof(i as u64).unwrap();
                std::hint::black_box((root, proof));
            }
            let elapsed = start.elapsed().as_nanos() as f64;
            elapsed / (n as f64)
        }

        let ns_100 = measure_per_append_ns(100);
        let ns_1000 = measure_per_append_ns(1_000);
        let ns_4000 = measure_per_append_ns(4_000);

        eprintln!(
            "Blake3Mmr per-append latency: N=100 -> {ns_100:.0}ns, N=1000 -> {ns_1000:.0}ns, N=4000 -> {ns_4000:.0}ns"
        );

        // Linear scaling from 100 to 4000 would be ~40x; O(log N) stays well under 8x.
        assert!(
            ns_4000 <= ns_100 * 10.0,
            "expected logarithmic scaling, got N=100: {ns_100:.0}ns vs N=4000: {ns_4000:.0}ns"
        );
    }
}
