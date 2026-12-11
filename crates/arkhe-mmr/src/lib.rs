//! Normative `AKG-MMR-v1` Merkle Mountain Range (MMR) implementation.
//!
//! Parameters (per `spec/mmr-profile-v1.md`):
//! - Hash function: `BLAKE3` (32-byte digest)
//! - Leaf domain separation: `LeafHash = BLAKE3(0x00 || leaf)`
//! - Internal node domain separation: `NodeHash = BLAKE3(0x01 || left || right)`
//! - Bagging domain separation: `BagHash = BLAKE3(0x02 || total_leaves_u64_le || right_acc || left_peak)`
//! - Bagging order: right-to-left over peaks ordered left-to-right (largest mountain to smallest)
//! - Single peak: returned directly without `BagHash`
//! - Empty tree: `BLAKE3("")`

use serde::{Deserialize, Serialize};
use std::fmt;

#[cfg(feature = "wasm")]
pub mod wasm;

/// Normative MMR profile identifier.
pub const PROFILE_ID: &str = "AKG-MMR-v1";

/// Domain separation tag for leaf nodes.
pub const DOMAIN_LEAF: u8 = 0x00;

/// Domain separation tag for internal parent nodes.
pub const DOMAIN_NODE: u8 = 0x01;

/// Domain separation tag for right-to-left peak bagging.
pub const DOMAIN_BAG: u8 = 0x02;

/// Errors returned by MMR operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MmrError {
    /// Requested leaf index is out of bounds.
    IndexOutOfBounds { index: usize, len: usize },
    /// Requested consistency proof range is invalid (`old_size > new_size`).
    InvalidConsistencyRange { old_size: u64, new_size: u64 },
}

impl fmt::Display for MmrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IndexOutOfBounds { index, len } => {
                write!(
                    f,
                    "leaf index {index} out of bounds for MMR of length {len}"
                )
            }
            Self::InvalidConsistencyRange { old_size, new_size } => {
                write!(
                    f,
                    "invalid consistency range: old_size ({old_size}) > new_size ({new_size})"
                )
            }
        }
    }
}

impl std::error::Error for MmrError {}

/// Computes `LeafHash = BLAKE3(0x00 || leaf)`.
pub fn leaf_hash(leaf: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[DOMAIN_LEAF]);
    hasher.update(leaf);
    *hasher.finalize().as_bytes()
}

/// Computes `NodeHash = BLAKE3(0x01 || left || right)`.
pub fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[DOMAIN_NODE]);
    hasher.update(left);
    hasher.update(right);
    *hasher.finalize().as_bytes()
}

/// Computes `BagHash = BLAKE3(0x02 || total_leaves_u64_le || right_acc || left_peak)`.
pub fn bag_hash(total_leaves: u64, right_acc: &[u8; 32], left_peak: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[DOMAIN_BAG]);
    hasher.update(&total_leaves.to_le_bytes());
    hasher.update(right_acc);
    hasher.update(left_peak);
    *hasher.finalize().as_bytes()
}

/// Returns the normative empty-tree root digest `BLAKE3("")`.
pub fn empty_root() -> [u8; 32] {
    *blake3::hash(b"").as_bytes()
}

/// Bags peaks right-to-left per `AKG-MMR-v1`.
///
/// - 0 peaks -> `BLAKE3("")`
/// - 1 peak -> `peaks[0]`
/// - >1 peaks -> right-to-left fold using `bag_hash(total_leaves, acc, left_peak)`
pub fn bag_peaks(total_leaves: u64, peaks: &[[u8; 32]]) -> [u8; 32] {
    match peaks.len() {
        0 => empty_root(),
        1 => peaks[0],
        _ => {
            let mut acc = peaks[peaks.len() - 1];
            for peak in peaks[..peaks.len() - 1].iter().rev() {
                acc = bag_hash(total_leaves, &acc, peak);
            }
            acc
        }
    }
}

/// Decomposes `total_leaves` into mountains `(start_leaf_index, leaf_count, height)`
/// ordered left-to-right from largest power-of-two mountain to smallest.
fn mountain_layout(total_leaves: u64) -> Vec<(u64, u64, u32)> {
    let mut layout = Vec::new();
    let mut current_idx = 0u64;
    let mut remaining = total_leaves;

    while remaining > 0 {
        let height = 63 - remaining.leading_zeros();
        let size = 1u64 << height;
        layout.push((current_idx, size, height));
        current_idx += size;
        remaining -= size;
    }

    layout
}

/// Versioned `AKG-MMR-v1` O(log N) inclusion proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InclusionProof {
    /// Normative profile identifier. Must be `"AKG-MMR-v1"`.
    pub profile: String,
    /// Zero-based index of the proven leaf.
    pub leaf_index: u64,
    /// Total number of leaves in the MMR when this proof was generated.
    pub total_leaves: u64,
    /// Sibling hashes within the leaf's mountain followed by the other mountain peaks.
    pub hashes: Vec<[u8; 32]>,
    /// Directions corresponding 1:1 with `hashes`: `"right"`, `"left"`, or `"bag_peak_<i>"`.
    pub directions: Vec<String>,
}

impl InclusionProof {
    /// Returns the proof hashes encoded as lowercase hex strings.
    pub fn hashes_hex(&self) -> Vec<String> {
        self.hashes.iter().map(hex::encode).collect()
    }
}

/// Portable, offline-verifiable `AKG-MMR-v1` append-only consistency proof.
///
/// Proves that an MMR of size `new_size` (`new_root`) is a strict append-only
/// extension of an earlier MMR state of size `old_size` (`old_root`), without
/// requiring access to the full MMR state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsistencyProof {
    /// Normative profile identifier. Must be `"AKG-MMR-v1"`.
    pub profile: String,
    /// Number of leaves in the earlier MMR state.
    pub old_size: u64,
    /// Number of leaves in the newer MMR state (`old_size <= new_size`).
    pub new_size: u64,
    /// Mountain peaks of the earlier MMR state, ordered left-to-right.
    pub old_peaks: Vec<[u8; 32]>,
    /// Right-sibling subtree roots required to merge old peaks into the covering new mountain.
    pub right_siblings: Vec<[u8; 32]>,
    /// Peaks of new mountains strictly to the right of the mountain covering `old_size - 1`.
    pub new_right_peaks: Vec<[u8; 32]>,
}

/// Append-only `AKG-MMR-v1` Merkle Mountain Range.
///
/// Internally stores mountain subtrees in post-order for O(1) amortized append,
/// O(log N) root computation, and O(log N) inclusion proof generation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Mmr {
    /// Post-order node hashes across all mountains.
    nodes: Vec<[u8; 32]>,
    /// Active mountains `(start_node_offset, height)` ordered left-to-right.
    mountains: Vec<(usize, u32)>,
    /// Total number of appended leaves.
    leaf_count: u64,
}

impl Mmr {
    /// Creates a new empty MMR.
    pub fn new() -> Self {
        Self::default()
    }

    /// Builds an MMR from a slice of 32-byte leaves.
    pub fn from_leaves(leaves: &[[u8; 32]]) -> Self {
        let mut mmr = Self::new();
        for leaf in leaves {
            mmr.append(*leaf);
        }
        mmr
    }

    /// Appends a 32-byte leaf and returns its zero-based leaf index.
    pub fn append(&mut self, leaf: [u8; 32]) -> u64 {
        let leaf_idx = self.leaf_count;
        let mut current = leaf_hash(&leaf);
        let mut start_offset = self.nodes.len();
        let mut height = 0u32;

        self.nodes.push(current);

        while let Some(&(left_start, left_height)) = self.mountains.last() {
            if left_height != height {
                break;
            }
            self.mountains.pop();
            let left_root = self.nodes[start_offset - 1];
            current = node_hash(&left_root, &current);
            self.nodes.push(current);
            start_offset = left_start;
            height += 1;
        }

        self.mountains.push((start_offset, height));
        self.leaf_count += 1;
        leaf_idx
    }

    /// Returns the number of leaves in the MMR.
    pub fn len(&self) -> usize {
        self.leaf_count as usize
    }

    /// Returns `true` if the MMR contains no leaves.
    pub fn is_empty(&self) -> bool {
        self.leaf_count == 0
    }

    /// Returns the current mountain peaks ordered left-to-right.
    pub fn peaks(&self) -> Vec<[u8; 32]> {
        self.mountains
            .iter()
            .map(|&(start, height)| {
                let subtree_nodes = (1usize << (height + 1)) - 1;
                self.nodes[start + subtree_nodes - 1]
            })
            .collect()
    }

    /// Computes the bagged `AKG-MMR-v1` root hash.
    pub fn root(&self) -> [u8; 32] {
        let peaks = self.peaks();
        bag_peaks(self.leaf_count, &peaks)
    }

    /// Generates an O(log N) `AKG-MMR-v1` inclusion proof for `leaf_index`.
    pub fn generate_proof(&self, leaf_index: usize) -> Result<InclusionProof, MmrError> {
        if leaf_index >= self.len() {
            return Err(MmrError::IndexOutOfBounds {
                index: leaf_index,
                len: self.len(),
            });
        }

        let target_idx = leaf_index as u64;
        let mut leaf_start = 0u64;
        let mut target_peak_idx = 0usize;
        let mut target_mountain_offset = 0usize;
        let mut target_height = 0u32;
        let mut local_leaf_idx = 0u64;

        for (i, &(node_offset, height)) in self.mountains.iter().enumerate() {
            let mountain_leaves = 1u64 << height;
            if target_idx >= leaf_start && target_idx < leaf_start + mountain_leaves {
                target_peak_idx = i;
                target_mountain_offset = node_offset;
                target_height = height;
                local_leaf_idx = target_idx - leaf_start;
                break;
            }
            leaf_start += mountain_leaves;
        }

        // Navigate top-down through the post-order mountain to collect siblings in O(height),
        // then reverse to produce bottom-up proof order.
        let mut mountain_hashes = Vec::with_capacity(target_height as usize);
        let mut mountain_dirs = Vec::with_capacity(target_height as usize);
        let mut offset = target_mountain_offset;

        for h in (1..=target_height).rev() {
            let child_nodes = (1usize << h) - 1;
            let go_right = ((local_leaf_idx >> (h - 1)) & 1) == 1;
            if go_right {
                let left_sibling_root = self.nodes[offset + child_nodes - 1];
                mountain_hashes.push(left_sibling_root);
                mountain_dirs.push("left".to_string());
                offset += child_nodes;
            } else {
                let right_sibling_root = self.nodes[offset + 2 * child_nodes - 1];
                mountain_hashes.push(right_sibling_root);
                mountain_dirs.push("right".to_string());
            }
        }

        mountain_hashes.reverse();
        mountain_dirs.reverse();

        let peaks = self.peaks();
        let mut hashes = mountain_hashes;
        let mut directions = mountain_dirs;

        for (i, peak) in peaks.into_iter().enumerate() {
            if i != target_peak_idx {
                hashes.push(peak);
                directions.push(format!("bag_peak_{i}"));
            }
        }

        Ok(InclusionProof {
            profile: PROFILE_ID.to_string(),
            leaf_index: target_idx,
            total_leaves: self.leaf_count,
            hashes,
            directions,
        })
    }

    /// Locates the root hash of the complete power-of-two subtree covering
    /// `[target_start, target_start + 2^target_h)` in O(log N) time.
    fn subtree_root(&self, target_start: u64, target_h: u32) -> [u8; 32] {
        let mut leaf_start = 0u64;
        for &(node_offset, height) in &self.mountains {
            let mountain_leaves = 1u64 << height;
            if target_start >= leaf_start && target_start < leaf_start + mountain_leaves {
                let mut offset = node_offset;
                let local = target_start - leaf_start;
                for h in (target_h + 1..=height).rev() {
                    let child_nodes = (1usize << h) - 1;
                    let go_right = ((local >> (h - 1)) & 1) == 1;
                    if go_right {
                        offset += child_nodes;
                    }
                }
                let subtree_nodes = (1usize << (target_h + 1)) - 1;
                return self.nodes[offset + subtree_nodes - 1];
            }
            leaf_start += mountain_leaves;
        }
        unreachable!("target_start must lie within active MMR mountains");
    }

    /// Generates an O(log N) portable `AKG-MMR-v1` consistency proof showing that the current
    /// MMR (`self.len()`) is a strict append-only extension of the prefix of length `old_size`.
    pub fn generate_consistency_proof(
        &self,
        old_size: usize,
    ) -> Result<ConsistencyProof, MmrError> {
        let old_size_u64 = old_size as u64;
        if old_size_u64 > self.leaf_count {
            return Err(MmrError::InvalidConsistencyRange {
                old_size: old_size_u64,
                new_size: self.leaf_count,
            });
        }

        if old_size_u64 == 0 {
            return Ok(ConsistencyProof {
                profile: PROFILE_ID.to_string(),
                old_size: 0,
                new_size: self.leaf_count,
                old_peaks: Vec::new(),
                right_siblings: Vec::new(),
                new_right_peaks: self.peaks(),
            });
        }

        let old_layout = mountain_layout(old_size_u64);
        let old_peaks: Vec<[u8; 32]> = old_layout
            .iter()
            .map(|&(start, _, h)| self.subtree_root(start, h))
            .collect();

        let new_layout = mountain_layout(self.leaf_count);
        let last_old_leaf = old_size_u64 - 1;
        let j_star = new_layout
            .iter()
            .position(|&(start, size, _)| last_old_leaf >= start && last_old_leaf < start + size)
            .expect("old_size - 1 must belong to a mountain in new_layout");
        let (m_start, _, m_height) = new_layout[j_star];

        let r = old_layout
            .iter()
            .position(|&(start, _, _)| start >= m_start)
            .expect("at least one old peak must lie inside covering new mountain");

        let mut right_siblings = Vec::new();
        let mut left_idx = old_layout.len() - 1;
        let mut cur_start = old_layout[left_idx].0;
        let mut cur_h = old_layout[left_idx].2;

        while cur_h < m_height {
            if left_idx > r && old_layout[left_idx - 1].2 == cur_h {
                left_idx -= 1;
                cur_start = old_layout[left_idx].0;
            } else {
                let sibling_start = cur_start + (1u64 << cur_h);
                right_siblings.push(self.subtree_root(sibling_start, cur_h));
            }
            cur_h += 1;
        }

        let all_new_peaks = self.peaks();
        let new_right_peaks = all_new_peaks[(j_star + 1)..].to_vec();

        Ok(ConsistencyProof {
            profile: PROFILE_ID.to_string(),
            old_size: old_size_u64,
            new_size: self.leaf_count,
            old_peaks,
            right_siblings,
            new_right_peaks,
        })
    }
}

/// Verifies a portable `AKG-MMR-v1` consistency proof offline against `old_root` and `new_root`.
pub fn verify_consistency_proof(
    old_root: &[u8; 32],
    new_root: &[u8; 32],
    proof: &ConsistencyProof,
) -> bool {
    if proof.profile != PROFILE_ID || proof.old_size > proof.new_size {
        return false;
    }

    if proof.old_size == 0 {
        if *old_root != empty_root()
            || !proof.old_peaks.is_empty()
            || !proof.right_siblings.is_empty()
        {
            return false;
        }
        let new_layout = mountain_layout(proof.new_size);
        if proof.new_right_peaks.len() != new_layout.len() {
            return false;
        }
        return bag_peaks(proof.new_size, &proof.new_right_peaks) == *new_root;
    }

    let old_layout = mountain_layout(proof.old_size);
    if proof.old_peaks.len() != old_layout.len() {
        return false;
    }
    if bag_peaks(proof.old_size, &proof.old_peaks) != *old_root {
        return false;
    }

    let new_layout = mountain_layout(proof.new_size);
    let last_old_leaf = proof.old_size - 1;
    let Some(j_star) = new_layout
        .iter()
        .position(|&(start, size, _)| last_old_leaf >= start && last_old_leaf < start + size)
    else {
        return false;
    };
    let (m_start, _, m_height) = new_layout[j_star];

    let Some(r) = old_layout
        .iter()
        .position(|&(start, _, _)| start >= m_start)
    else {
        return false;
    };
    if r != j_star {
        return false;
    }

    let mut left_idx = old_layout.len() - 1;
    let mut current = proof.old_peaks[left_idx];
    let mut cur_h = old_layout[left_idx].2;
    let mut sib_iter = proof.right_siblings.iter();

    while cur_h < m_height {
        if left_idx > r && old_layout[left_idx - 1].2 == cur_h {
            left_idx -= 1;
            current = node_hash(&proof.old_peaks[left_idx], &current);
        } else {
            let Some(right_sib) = sib_iter.next() else {
                return false;
            };
            current = node_hash(&current, right_sib);
        }
        cur_h += 1;
    }

    if left_idx != r || sib_iter.next().is_some() {
        return false;
    }

    let expected_right_peaks = new_layout.len() - 1 - j_star;
    if proof.new_right_peaks.len() != expected_right_peaks {
        return false;
    }

    let mut reconstructed_new_peaks = Vec::with_capacity(new_layout.len());
    reconstructed_new_peaks.extend_from_slice(&proof.old_peaks[..r]);
    reconstructed_new_peaks.push(current);
    reconstructed_new_peaks.extend_from_slice(&proof.new_right_peaks);

    bag_peaks(proof.new_size, &reconstructed_new_peaks) == *new_root
}

/// Verifies an `AKG-MMR-v1` inclusion proof for a raw 32-byte `leaf` against `expected_root`.
pub fn verify_inclusion_proof(
    leaf: &[u8; 32],
    proof: &InclusionProof,
    expected_root: &[u8; 32],
) -> bool {
    if proof.profile != PROFILE_ID {
        return false;
    }
    if proof.total_leaves == 0 || proof.leaf_index >= proof.total_leaves {
        return false;
    }
    if proof.hashes.len() != proof.directions.len() {
        return false;
    }

    let layout = mountain_layout(proof.total_leaves);
    let mut target_peak_idx = None;
    let mut target_start = 0u64;
    let mut target_height = 0u32;

    for (i, &(start, size, height)) in layout.iter().enumerate() {
        if proof.leaf_index >= start && proof.leaf_index < start + size {
            target_peak_idx = Some(i);
            target_start = start;
            target_height = height;
            break;
        }
    }

    let Some(target_peak_idx) = target_peak_idx else {
        return false;
    };

    let expected_steps = target_height as usize + (layout.len() - 1);
    if proof.hashes.len() != expected_steps {
        return false;
    }

    let mut current = leaf_hash(leaf);
    let mut pos = proof.leaf_index - target_start;

    for step in 0..(target_height as usize) {
        let sibling = &proof.hashes[step];
        let dir = proof.directions[step].as_str();
        let expect_right = (pos & 1) == 0;

        if expect_right {
            if dir != "right" {
                return false;
            }
            current = node_hash(&current, sibling);
        } else {
            if dir != "left" {
                return false;
            }
            current = node_hash(sibling, &current);
        }
        pos >>= 1;
    }

    let mut peaks: Vec<Option<[u8; 32]>> = vec![None; layout.len()];
    peaks[target_peak_idx] = Some(current);

    for step in (target_height as usize)..proof.hashes.len() {
        let dir = proof.directions[step].as_str();
        let Some(idx_str) = dir.strip_prefix("bag_peak_") else {
            return false;
        };
        let Ok(peak_idx) = idx_str.parse::<usize>() else {
            return false;
        };
        if peak_idx >= layout.len() || peak_idx == target_peak_idx || peaks[peak_idx].is_some() {
            return false;
        }
        peaks[peak_idx] = Some(proof.hashes[step]);
    }

    let resolved_peaks: Vec<[u8; 32]> = match peaks.into_iter().collect::<Option<Vec<_>>>() {
        Some(p) => p,
        None => return false,
    };

    bag_peaks(proof.total_leaves, &resolved_peaks) == *expected_root
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_seq_leaves(n: usize) -> Vec<[u8; 32]> {
        (1..=n)
            .map(|i| {
                let hex_str = format!("{i:0>64}");
                let bytes = hex::decode(hex_str).unwrap();
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&bytes);
                arr
            })
            .collect()
    }

    #[test]
    fn empty_tree_matches_blake3_empty() {
        let mmr = Mmr::new();
        assert!(mmr.is_empty());
        assert_eq!(mmr.len(), 0);
        assert_eq!(
            hex::encode(mmr.root()),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
        assert!(mmr.generate_proof(0).is_err());
    }

    #[test]
    fn golden_vectors_mmr_001_through_007() {
        struct GoldenCase {
            size: usize,
            target_idx: usize,
            expected_root: &'static str,
            expected_hashes: &'static [&'static str],
            expected_dirs: &'static [&'static str],
        }

        let cases = &[
            GoldenCase {
                size: 1,
                target_idx: 0,
                expected_root: "60499eb380feaca0c5b5385982e20abe3b4b3ef7ff5037dfad344b5f8a802c7b",
                expected_hashes: &[],
                expected_dirs: &[],
            },
            GoldenCase {
                size: 3,
                target_idx: 2,
                expected_root: "ec10fcf94642ccc8a34d4cf20238df552f645513a0d0edeb9b5c224dbb9c0fa6",
                expected_hashes: &[
                    "f372742b780b1e913a79685dfa797b92716f38576d35b08840a369eafb26360c",
                ],
                expected_dirs: &["bag_peak_0"],
            },
            GoldenCase {
                size: 4,
                target_idx: 2,
                expected_root: "ff55b1c86c203cbc5c84a79803d4f921e317a8e72c0645535db4c1cc2e7d5d94",
                expected_hashes: &[
                    "ae0a16419db8f57ecc730b1fcd8c2957637e5a5dbd83078960759a9b9bf8b637",
                    "f372742b780b1e913a79685dfa797b92716f38576d35b08840a369eafb26360c",
                ],
                expected_dirs: &["right", "left"],
            },
            GoldenCase {
                size: 5,
                target_idx: 2,
                expected_root: "0fe4f06ecbc8bde7d1b8ce50c19575f050d1d69110f1112a3109e7fccc86582f",
                expected_hashes: &[
                    "ae0a16419db8f57ecc730b1fcd8c2957637e5a5dbd83078960759a9b9bf8b637",
                    "f372742b780b1e913a79685dfa797b92716f38576d35b08840a369eafb26360c",
                    "014486f26ca863608c1ffb242275bbcbcf1479a662124e631d1719a0b795f71a",
                ],
                expected_dirs: &["right", "left", "bag_peak_1"],
            },
            GoldenCase {
                size: 7,
                target_idx: 2,
                expected_root: "4a31cdeab4b3724e5b70bf417f6c790d0493daa0ccacaa04fc7e74d5e2db0cfe",
                expected_hashes: &[
                    "ae0a16419db8f57ecc730b1fcd8c2957637e5a5dbd83078960759a9b9bf8b637",
                    "f372742b780b1e913a79685dfa797b92716f38576d35b08840a369eafb26360c",
                    "3e405514d5bd48d670e457b92c484d3f6089cb692472e9c2ffc6a68415ba1543",
                    "fbb0dc973121b4536952de0370b3dfd5cc1eb45c432d8b7c33e8142cc9fb91ed",
                ],
                expected_dirs: &["right", "left", "bag_peak_1", "bag_peak_2"],
            },
        ];

        for c in cases {
            let leaves = make_seq_leaves(c.size);
            let mmr = Mmr::from_leaves(&leaves);
            let root = mmr.root();
            assert_eq!(
                hex::encode(root),
                c.expected_root,
                "root mismatch for size={}",
                c.size
            );

            let proof = mmr.generate_proof(c.target_idx).unwrap();
            assert_eq!(proof.profile, PROFILE_ID);
            assert_eq!(
                proof.hashes_hex(),
                c.expected_hashes,
                "hashes mismatch for size={}",
                c.size
            );
            assert_eq!(
                proof.directions, c.expected_dirs,
                "dirs mismatch for size={}",
                c.size
            );
            assert!(verify_inclusion_proof(&leaves[c.target_idx], &proof, &root));
        }
    }

    #[test]
    fn exhaustive_all_leaves_up_to_33() {
        for n in 1..=33 {
            let leaves = make_seq_leaves(n);
            let mmr = Mmr::from_leaves(&leaves);
            let root = mmr.root();

            for (idx, leaf) in leaves.iter().enumerate() {
                let proof = mmr.generate_proof(idx).unwrap();
                assert!(
                    verify_inclusion_proof(leaf, &proof, &root),
                    "valid proof failed for n={n}, idx={idx}"
                );

                // Tampered leaf must fail
                let mut bad_leaf = *leaf;
                bad_leaf[0] ^= 0x01;
                assert!(!verify_inclusion_proof(&bad_leaf, &proof, &root));

                // Tampered root must fail
                let mut bad_root = root;
                bad_root[31] ^= 0x01;
                assert!(!verify_inclusion_proof(leaf, &proof, &bad_root));

                // Tampered profile must fail
                let mut bad_profile = proof.clone();
                bad_profile.profile = "LEGACY".to_string();
                assert!(!verify_inclusion_proof(leaf, &bad_profile, &root));

                // Tampered sibling must fail
                if !proof.hashes.is_empty() {
                    let mut bad_sibling = proof.clone();
                    bad_sibling.hashes[0][0] ^= 0x80;
                    assert!(!verify_inclusion_proof(leaf, &bad_sibling, &root));
                }
            }
        }
    }

    #[test]
    fn exhaustive_consistency_proofs_all_pairs_up_to_20() {
        let all_leaves = make_seq_leaves(20);
        let mut roots = Vec::with_capacity(21);
        let mut mmr = Mmr::new();
        roots.push(mmr.root());
        for leaf in &all_leaves {
            mmr.append(*leaf);
            roots.push(mmr.root());
        }

        for new_size in 0..=20 {
            let new_mmr = Mmr::from_leaves(&all_leaves[..new_size]);
            assert_eq!(new_mmr.root(), roots[new_size]);

            // Out-of-bounds old_size must fail
            assert!(new_mmr.generate_consistency_proof(new_size + 1).is_err());

            for old_size in 0..=new_size {
                let proof = new_mmr
                    .generate_consistency_proof(old_size)
                    .expect("valid consistency proof");
                assert!(
                    verify_consistency_proof(&roots[old_size], &roots[new_size], &proof),
                    "valid consistency proof failed for old_size={old_size}, new_size={new_size}"
                );

                // Tampered old root must fail
                let mut bad_old = roots[old_size];
                bad_old[0] ^= 0x01;
                assert!(!verify_consistency_proof(
                    &bad_old,
                    &roots[new_size],
                    &proof
                ));

                // Tampered new root must fail
                let mut bad_new = roots[new_size];
                bad_new[31] ^= 0x01;
                assert!(!verify_consistency_proof(
                    &roots[old_size],
                    &bad_new,
                    &proof
                ));

                // Tampered profile must fail
                let mut bad_profile = proof.clone();
                bad_profile.profile = "LEGACY".into();
                assert!(!verify_consistency_proof(
                    &roots[old_size],
                    &roots[new_size],
                    &bad_profile
                ));
            }
        }
    }

    #[test]
    fn consistency_proof_rejects_forked_history_and_trailing_siblings() {
        let leaves_a = make_seq_leaves(7);
        let mut leaves_b = leaves_a.clone();
        leaves_b[1][0] ^= 0xFF; // Mutate historical leaf 1

        let old_mmr = Mmr::from_leaves(&leaves_a[..4]);
        let forked_mmr = Mmr::from_leaves(&leaves_b);
        let forked_proof = forked_mmr.generate_consistency_proof(4).unwrap();

        // Proof from forked history cannot verify against honest old_root!
        assert!(!verify_consistency_proof(
            &old_mmr.root(),
            &forked_mmr.root(),
            &forked_proof
        ));

        // Trailing unused right sibling must be rejected (fail-closed)
        let honest_mmr = Mmr::from_leaves(&leaves_a);
        let mut bloated = honest_mmr.generate_consistency_proof(4).unwrap();
        bloated.right_siblings.push([0xAA; 32]);
        assert!(!verify_consistency_proof(
            &old_mmr.root(),
            &honest_mmr.root(),
            &bloated
        ));
    }
}
