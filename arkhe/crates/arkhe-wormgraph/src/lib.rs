//! Grafo de auditoria causal append-only sobre `AKG-MMR-v2` (`arkhe-mmr`).
//!
//! Todos os hashes causais e provas de inclusão/consistência utilizam `BLAKE3`
//! (`AKG-MMR-v2`), explicitamente separados de cadeias legadas `SHA-256`.
//!
//! LIMITAÇÃO: sem assinatura nem âncora externa, quem tem escrita
//! pode reescrever a cadeia inteira. Deteção de reescrita requer
//! âncora externa (log de transparência).

pub mod daemon;

pub use arkhe_mmr::{
    verify_consistency_proof, verify_consistency_proof_checked, verify_inclusion_proof,
    verify_inclusion_proof_bytes_checked, verify_inclusion_proof_checked, ConsistencyProof,
    InclusionProof, Mmr, MmrError, PROFILE_DIGEST_HEX, PROFILE_ID,
};
pub use daemon::{
    current_unix_timestamp, generate_and_save_keypair, load_signing_keypair, record_leaf_digest,
    spawn_isolated_daemon, verify_records_against_anchor, AnchorPolicy, EvidentialError,
    EvidentialLogClient, EvidentialReceipt, EvidentialRecord, ExternalCheckpointAnchor,
    FailClosedErrorClient, FileCheckpointAnchor, IsolatedDaemonHandle, IsolatedEvidentialDaemon,
    MemoryCheckpointAnchor, PeerCredPolicy, SignedCheckpoint, UnixEvidentialClient,
    ARKHE_EVIDENTIAL_SOCKET_ENV, CHECKPOINT_DOMAIN_V3, GENESIS_HASH, LEGACY_CHECKPOINT_DOMAIN_V2,
    LEGACY_MMR_PROFILE_V1,
};
#[cfg(any(test, feature = "ephemeral-dev"))]
pub use daemon::{spawn_ephemeral_isolated_client, spawn_ephemeral_isolated_client_with_policy};

#[derive(Debug, Clone)]
pub struct AuditNode {
    pub record_hash: [u8; 32],
    pub parent_hash: Option<[u8; 32]>,
    pub payload: Vec<u8>,
    pub timestamp: u64,
}

pub struct WormGraph {
    nodes: Vec<AuditNode>,
    mmr: Mmr,
}

impl WormGraph {
    pub fn new() -> Self {
        Self {
            nodes: Vec::new(),
            mmr: Mmr::new(),
        }
    }

    /// Appends a causal audit record and inserts its `BLAKE3` `record_hash` into the `AKG-MMR-v2` MMR.
    pub fn append(&mut self, payload: Vec<u8>, timestamp: u64) -> [u8; 32] {
        let parent = self.nodes.last().map(|n| n.record_hash);
        let record_hash = Self::compute_hash(parent, &payload, timestamp);
        self.nodes.push(AuditNode {
            record_hash,
            parent_hash: parent,
            payload,
            timestamp,
        });
        self.mmr.append(record_hash);
        record_hash
    }

    /// Appends a raw 32-byte leaf directly to the underlying `AKG-MMR-v2` MMR and returns the new root.
    pub fn append_leaf(&mut self, leaf: [u8; 32]) -> [u8; 32] {
        self.mmr.append(leaf);
        self.mmr.root()
    }

    /// Returns the current `AKG-MMR-v2` bagged root hash.
    pub fn root(&self) -> [u8; 32] {
        self.mmr.root()
    }

    /// Returns the number of leaves committed in the MMR.
    pub fn len(&self) -> usize {
        self.mmr.len()
    }

    /// Returns `true` if no leaves have been committed.
    pub fn is_empty(&self) -> bool {
        self.mmr.is_empty()
    }

    /// Generates an O(log N) `AKG-MMR-v2` inclusion proof for `leaf_index`.
    pub fn generate_proof(&self, leaf_index: usize) -> Result<InclusionProof, MmrError> {
        self.mmr.generate_proof(leaf_index)
    }

    /// Generates an O(log N) `AKG-MMR-v2` M-to-N consistency proof showing that this MMR
    /// strictly extends the prefix MMR of size `old_size`.
    pub fn generate_consistency_proof(
        &self,
        old_size: usize,
    ) -> Result<ConsistencyProof, MmrError> {
        self.mmr.generate_consistency_proof(old_size)
    }

    /// Verifies an `AKG-MMR-v2` inclusion proof for `leaf` against `expected_root`.
    pub fn verify_proof(leaf: &[u8; 32], proof: &InclusionProof, expected_root: &[u8; 32]) -> bool {
        verify_inclusion_proof(leaf, proof, expected_root)
    }

    /// Verifies an `AKG-MMR-v2` M-to-N consistency proof between `old_root` and `new_root`.
    pub fn verify_consistency(
        old_root: &[u8; 32],
        new_root: &[u8; 32],
        proof: &ConsistencyProof,
    ) -> bool {
        verify_consistency_proof(old_root, new_root, proof)
    }

    /// Alias for [`Self::verify_consistency`] matching `arkhe_mmr::verify_consistency_proof`.
    pub fn verify_consistency_proof(
        old_root: &[u8; 32],
        new_root: &[u8; 32],
        proof: &ConsistencyProof,
    ) -> bool {
        Self::verify_consistency(old_root, new_root, proof)
    }

    /// Verifies the `BLAKE3` causal hash chain and confirms it matches the `AKG-MMR-v2` root.
    pub fn verify_chain(&self) -> bool {
        let mut expected_parent: Option<[u8; 32]> = None;
        let mut rebuilt = Mmr::new();
        for node in &self.nodes {
            if node.parent_hash != expected_parent {
                return false;
            }
            let computed = Self::compute_hash(node.parent_hash, &node.payload, node.timestamp);
            if computed != node.record_hash {
                return false;
            }
            rebuilt.append(node.record_hash);
            expected_parent = Some(node.record_hash);
        }
        rebuilt.root() == self.mmr.root()
    }

    fn compute_hash(parent: Option<[u8; 32]>, payload: &[u8], timestamp: u64) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&[u8::from(parent.is_some())]);
        if let Some(p) = parent {
            hasher.update(&p);
        }
        hasher.update(&(payload.len() as u64).to_le_bytes());
        hasher.update(payload);
        hasher.update(&timestamp.to_le_bytes());
        *hasher.finalize().as_bytes()
    }

    #[cfg(test)]
    fn nodes_mut(&mut self) -> &mut Vec<AuditNode> {
        &mut self.nodes
    }
}

impl Default for WormGraph {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_chain_passes_with_inclusion_and_consistency_proofs() {
        let mut g = WormGraph::new();
        let h0 = g.append(b"a".to_vec(), 1);
        let h1 = g.append(b"b".to_vec(), 2);
        let h2 = g.append(b"c".to_vec(), 3);
        let root_3 = g.root();

        let h3 = g.append(b"d".to_vec(), 4);
        let h4 = g.append(b"e".to_vec(), 5);
        assert!(g.verify_chain());

        let root_5 = g.root();
        for (idx, h) in [h0, h1, h2, h3, h4].iter().enumerate() {
            let p = g.generate_proof(idx).unwrap();
            assert_eq!(p.profile, PROFILE_ID);
            assert!(WormGraph::verify_proof(h, &p, &root_5));
        }

        let cons = g.generate_consistency_proof(3).unwrap();
        assert_eq!(cons.profile, PROFILE_ID);
        assert!(WormGraph::verify_consistency(&root_3, &root_5, &cons));
    }

    #[test]
    fn tampered_payload_rejected() {
        let mut g = WormGraph::new();
        g.append(b"original".to_vec(), 1);
        g.append(b"data".to_vec(), 2);
        g.nodes_mut()[0].payload = b"tampered".to_vec();
        assert!(!g.verify_chain());
    }

    #[test]
    fn tampered_hash_rejected() {
        let mut g = WormGraph::new();
        g.append(b"a".to_vec(), 1);
        g.nodes_mut()[0].record_hash[0] ^= 0xFF;
        assert!(!g.verify_chain());
    }

    #[test]
    fn direct_leaves_match_arkhe_mmr_root() {
        let mut g = WormGraph::new();
        let mut core = Mmr::new();
        let mut root_3 = [0u8; 32];
        for i in 1u8..=7 {
            let mut leaf = [0u8; 32];
            leaf[31] = i;
            g.append_leaf(leaf);
            core.append(leaf);
            if i == 3 {
                root_3 = g.root();
            }
        }
        assert_eq!(g.root(), core.root());
        let proof = g.generate_proof(2).unwrap();
        let mut target = [0u8; 32];
        target[31] = 3;
        assert!(WormGraph::verify_proof(&target, &proof, &core.root()));

        let cons = g.generate_consistency_proof(3).unwrap();
        assert!(WormGraph::verify_consistency(&root_3, &g.root(), &cons));
    }

    #[test]
    fn empty_tree_and_offline_consistency_proofs() {
        let mut g = WormGraph::new();
        assert!(g.is_empty());
        let empty_root = g.root();
        assert_eq!(empty_root, *blake3::hash(b"").as_bytes());
        assert!(g.generate_proof(0).is_err());

        let mut snapshots = vec![(0usize, empty_root)];
        for i in 1u64..=9 {
            g.append(format!("event-{i}").into_bytes(), i * 10);
            snapshots.push((g.len(), g.root()));
        }

        let final_root = g.root();
        for &(old_size, old_root) in &snapshots {
            let proof = g.generate_consistency_proof(old_size).unwrap();
            assert!(WormGraph::verify_consistency(
                &old_root,
                &final_root,
                &proof
            ));

            if old_size == 0 {
                let mut bad_old_root = old_root;
                bad_old_root[0] ^= 0xFF;
                assert!(!WormGraph::verify_consistency(
                    &bad_old_root,
                    &final_root,
                    &proof
                ));
            } else {
                let mut bad_root = final_root;
                bad_root[0] ^= 0xFF;
                assert!(!WormGraph::verify_consistency(&old_root, &bad_root, &proof));
            }
        }
    }

    fn ref_perfect_root(leaves: &[[u8; 32]]) -> [u8; 32] {
        debug_assert!(leaves.len().is_power_of_two());
        let mut level: Vec<[u8; 32]> = leaves.iter().map(|l| arkhe_mmr::leaf_hash(l)).collect();
        while level.len() > 1 {
            let mut next = Vec::with_capacity(level.len() / 2);
            for pair in level.as_chunks::<2>().0 {
                next.push(arkhe_mmr::node_hash(&pair[0], &pair[1]));
            }
            level = next;
        }
        level[0]
    }

    fn ref_peaks(leaves: &[[u8; 32]]) -> Vec<[u8; 32]> {
        arkhe_mmr::mountain_layout(leaves.len() as u64)
            .into_iter()
            .map(|(start, size, _)| {
                ref_perfect_root(&leaves[start as usize..(start + size) as usize])
            })
            .collect()
    }

    fn ref_root(leaves: &[[u8; 32]]) -> [u8; 32] {
        let peaks = ref_peaks(leaves);
        arkhe_mmr::bag_peaks(leaves.len() as u64, &peaks)
    }

    fn deterministic_leaf(index: usize) -> [u8; 32] {
        *blake3::hash(&index.to_le_bytes()).as_bytes()
    }

    #[test]
    fn post_order_mmr_matches_reference_recomputation_for_sizes_0_to_257() {
        let mut mmr = Mmr::new();
        let mut leaves: Vec<[u8; 32]> = Vec::new();

        assert_eq!(mmr.leaf_count(), 0);
        assert_eq!(mmr.node_count(), 0);
        assert_eq!(mmr.root(), ref_root(&leaves));
        assert_eq!(mmr.peaks_at(0).unwrap(), ref_peaks(&leaves));
        assert_eq!(mmr.root_at(0).unwrap(), ref_root(&leaves));

        for n in 1usize..=257 {
            let leaf = deterministic_leaf(n - 1);
            let idx = mmr.append(leaf);
            assert_eq!(idx, (n - 1) as u64);
            leaves.push(leaf);

            // Memory bound regression: stored post-order nodes == 2N - popcount(N) < 2N.
            let expected_nodes = 2 * n - (n.count_ones() as usize);
            assert_eq!(mmr.node_count(), expected_nodes);
            assert!(mmr.node_count() < 2 * n);

            let expected_root = ref_root(&leaves);
            let actual_root = mmr.root();
            assert_eq!(actual_root, expected_root, "root mismatch at N={n}");
            assert_eq!(mmr.peaks_at(n as u64).unwrap(), ref_peaks(&leaves));
            assert_eq!(mmr.root_at(n as u64).unwrap(), expected_root);

            let mut probe_indices = vec![0usize, n - 1, n / 2];
            if n > 2 {
                probe_indices.push(1);
                probe_indices.push(n - 2);
            }
            probe_indices.sort_unstable();
            probe_indices.dedup();
            for i in probe_indices {
                let proof = mmr.generate_proof(i).expect("inclusion proof");
                let (combined_root, combined_proof) =
                    mmr.root_and_proof(i).expect("root_and_proof");
                assert_eq!(combined_root, expected_root);
                assert_eq!(combined_proof, proof);
                assert!(verify_inclusion_proof_checked(&leaves[i], &proof, &expected_root).is_ok());
            }
        }

        let mut prefix_roots = Vec::with_capacity(258);
        for k in 0usize..=257 {
            let ref_k_peaks = ref_peaks(&leaves[..k]);
            let ref_k_root = arkhe_mmr::bag_peaks(k as u64, &ref_k_peaks);
            assert_eq!(
                mmr.peaks_at(k as u64).unwrap(),
                ref_k_peaks,
                "peaks_at({k})"
            );
            assert_eq!(mmr.root_at(k as u64).unwrap(), ref_k_root, "root_at({k})");
            prefix_roots.push(ref_k_root);
        }

        for n in 0usize..=33 {
            let ref_n_mmr = Mmr::from_leaves(&leaves[..n]);
            for m in 0usize..=n {
                let proof = mmr
                    .generate_consistency_proof_between(m as u64, n as u64)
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
                    .generate_consistency_proof_between(m as u64, n as u64)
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
    fn mmr_append_scales_logarithmically_not_linearly() {
        use std::time::Instant;

        fn measure_per_append_ns(n: usize) -> f64 {
            let mut mmr = Mmr::new();
            let start = Instant::now();
            for i in 0..n {
                let leaf = deterministic_leaf(i);
                mmr.append(leaf);
                let (root, proof) = mmr.root_and_proof(i).unwrap();
                std::hint::black_box((root, proof));
            }
            let elapsed = start.elapsed().as_nanos() as f64;
            elapsed / (n as f64)
        }

        let ns_100 = measure_per_append_ns(100);
        let ns_1000 = measure_per_append_ns(1_000);
        let ns_4000 = measure_per_append_ns(4_000);

        eprintln!(
            "Mmr per-append latency: N=100 -> {ns_100:.0}ns, N=1000 -> {ns_1000:.0}ns, N=4000 -> {ns_4000:.0}ns"
        );

        assert!(
            ns_4000 <= ns_100 * 10.0,
            "expected logarithmic scaling, got N=100: {ns_100:.0}ns vs N=4000: {ns_4000:.0}ns"
        );
    }
}
