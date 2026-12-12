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

/// Identificador de perfil legado anterior à migração para `AKG-MMR-v2`.
pub const LEGACY_MMR_PROFILE_V1: &str = "arkhe-mmr/root/v1";

/// Alias tipado para provas de consistência `AKG-MMR-v2`.
pub type MmrConsistencyProof = ConsistencyProof;

/// Alias tipado para provas de inclusão `AKG-MMR-v2`.
pub type MmrInclusionProof = InclusionProof;

/// Deriva o digest canônico de 32 bytes de um registro evidencial antes de
/// inseri-lo como folha `AKG-MMR-v2` (`LeafHash = BLAKE3(0x00 || digest)`).
pub fn record_leaf_digest(leaf_bytes: &[u8]) -> [u8; BLAKE3_LEN] {
    *blake3::hash(leaf_bytes).as_bytes()
}

/// Bagging legado `arkhe-mmr/root/v1` (`BLAKE3("arkhe-mmr/root/v1" || leaf_count_be || peaks...)`),
/// preservado exclusivamente como fallback depreciado para auditoria de checkpoints legados `v2-pqc`.
#[deprecated(
    note = "Legacy arkhe-mmr/root/v1 bagging is retained only as a fallback for verifying existing v2-pqc archives"
)]
pub fn legacy_v1_bag_peaks(leaf_count: u64, peaks: &[[u8; BLAKE3_LEN]]) -> [u8; BLAKE3_LEN] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(LEGACY_MMR_PROFILE_V1.as_bytes());
    hasher.update(&leaf_count.to_be_bytes());
    for peak in peaks {
        hasher.update(peak);
    }
    *hasher.finalize().as_bytes()
}

/// Acumulador append-only `AKG-MMR-v2` apoiado integralmente no crate canônico [`arkhe_mmr::Mmr`].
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

    /// Compromete os bytes canônicos de um registro evidencial como uma folha
    /// de 32 bytes (`BLAKE3(leaf_bytes)`) no MMR `AKG-MMR-v2`.
    pub fn push(&mut self, leaf_bytes: &[u8]) -> u64 {
        let digest = record_leaf_digest(leaf_bytes);
        self.push_leaf(digest)
    }

    /// Insere diretamente uma folha de 32 bytes no MMR `AKG-MMR-v2`.
    pub fn push_leaf(&mut self, leaf: [u8; BLAKE3_LEN]) -> u64 {
        self.inner.append(leaf)
    }

    /// Retorna os picos das montanhas (esquerda para a direita) no tamanho `size` em tempo O(log N).
    pub fn peaks_at(&self, size: u64) -> Vec<[u8; BLAKE3_LEN]> {
        self.inner
            .peaks_at(size)
            .expect("peaks_at size must not exceed MMR length")
    }

    /// Retorna a raiz `AKG-MMR-v2` atual.
    pub fn root(&self) -> [u8; BLAKE3_LEN] {
        self.inner.root()
    }

    /// Retorna a raiz `AKG-MMR-v2` para o prefixo de tamanho `size` em tempo O(log N).
    pub fn root_at(&self, size: u64) -> [u8; BLAKE3_LEN] {
        self.inner
            .root_at(size)
            .expect("root_at size must not exceed MMR length")
    }

    /// Gera uma prova de inclusão `AKG-MMR-v2` O(log N) para `leaf_index`.
    pub fn inclusion_proof(&self, leaf_index: u64) -> Result<InclusionProof, MmrError> {
        let idx = usize::try_from(leaf_index).map_err(|_| MmrError::IndexOutOfBounds {
            index: leaf_index,
            len: self.len(),
        })?;
        self.inner.generate_proof(idx)
    }

    /// Gera uma prova de consistência M-para-N `AKG-MMR-v2` entre `first_size` e `second_size` em tempo O(log N).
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
}
