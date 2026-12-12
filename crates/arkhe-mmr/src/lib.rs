//! Normative `AKG-MMR-v2` Merkle Mountain Range (MMR) implementation (`no_std` + `alloc`).
//!
//! Parameters (per `spec/mmr-profile-v2.md`):
//! - Hash function: `BLAKE3` (32-byte digest)
//! - Leaf domain separation: `LeafHash = BLAKE3(0x00 || leaf)`
//! - Internal node domain separation: `NodeHash = BLAKE3(0x01 || left || right)`
//! - Bagging domain separation: `BagHash = BLAKE3(0x02 || total_leaves_u64_le || right_acc || left_peak)`
//! - Bagging order: right-to-left over peaks ordered left-to-right (largest mountain to smallest)
//! - Single peak: returned directly without `BagHash`
//! - Empty tree (`total_leaves == 0`): `BLAKE3("")`
//! - Inclusion proofs: O(log N), versioned with `profile = "AKG-MMR-v2"`
//! - Consistency proofs: O(log N) M-to-N append-only proofs, versioned with `profile = "AKG-MMR-v2"`
//!
//! All verification functions perform strict input validation before hashing and
//! never panic on untrusted inputs.

#![cfg_attr(not(feature = "std"), no_std)]
#![deny(unsafe_code)]

extern crate alloc;

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use serde::{Deserialize, Serialize};

#[cfg(feature = "wasm")]
pub mod wasm;

/// Normative MMR profile identifier.
pub const PROFILE_ID: &str = "AKG-MMR-v2";

/// Normative MMR profile numeric version.
pub const PROFILE_VERSION: u16 = 2;

/// Deterministic `BLAKE3("AKG-MMR-v2")` profile reference digest (lowercase hex).
pub const PROFILE_DIGEST_HEX: &str =
    "bc41aa7e27ef8ae51274f5c7ace829c5635e58ddcfcc02d9f7939ad88991143d";

/// Domain separation tag for leaf nodes.
pub const DOMAIN_LEAF: u8 = 0x00;

/// Domain separation tag for internal parent nodes.
pub const DOMAIN_NODE: u8 = 0x01;

/// Domain separation tag for right-to-left peak bagging.
pub const DOMAIN_BAG: u8 = 0x02;

/// Maximum number of hashes accepted in any inclusion proof (for `u64` leaf counts:
/// at most 63 internal siblings + 63 other peaks = 126).
pub const MAX_INCLUSION_PROOF_HASHES: usize = 128;

/// Maximum number of hashes accepted in any single consistency proof vector
/// (at most 64 peaks or 64 right siblings for `u64` leaf counts).
pub const MAX_CONSISTENCY_PROOF_VECTOR_LEN: usize = 64;

/// Typed errors returned by MMR proof generation and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MmrError {
    /// Requested leaf index is out of bounds.
    IndexOutOfBounds { index: u64, len: u64 },
    /// Consistency proof range `(old_size, new_size)` is invalid.
    InvalidConsistencyRange { old_size: u64, new_size: u64 },
    /// Proof profile identifier does not match `AKG-MMR-v2`.
    InvalidProfile {
        expected: &'static str,
        actual: String,
    },
    /// Inclusion proof cannot be verified against an empty tree (`total_leaves == 0`).
    EmptyTree,
    /// Proof vector exceeds the O(log N) safety bound.
    ProofSizeLimitExceeded { actual: usize, max: usize },
    /// Proof hashes/directions or consistency vector length does not match expected tree geometry.
    MismatchedProofShape { expected: usize, actual: usize },
    /// Proof direction token is malformed or inconsistent with the leaf's bit path.
    InvalidDirection { step: usize, direction: String },
    /// Bagged peak index is out of range, targets the leaf's own peak, or is duplicated.
    InvalidPeakIndex {
        peak_index: usize,
        peak_count: usize,
    },
    /// Recomputed root does not match the expected root.
    RootMismatch,
    /// Integer arithmetic overflow prevented on untrusted input.
    IntegerOverflow,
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
            Self::InvalidProfile { expected, actual } => {
                write!(
                    f,
                    "invalid MMR profile: expected '{expected}', got '{actual}'"
                )
            }
            Self::EmptyTree => write!(f, "cannot verify inclusion proof for an empty MMR"),
            Self::ProofSizeLimitExceeded { actual, max } => {
                write!(f, "MMR proof length {actual} exceeds maximum bound {max}")
            }
            Self::MismatchedProofShape { expected, actual } => {
                write!(
                    f,
                    "MMR proof shape mismatch: expected {expected} elements, got {actual}"
                )
            }
            Self::InvalidDirection { step, direction } => {
                write!(
                    f,
                    "invalid MMR proof direction '{direction}' at step {step}"
                )
            }
            Self::InvalidPeakIndex {
                peak_index,
                peak_count,
            } => {
                write!(
                    f,
                    "invalid or duplicate bag peak index {peak_index} for {peak_count} peaks"
                )
            }
            Self::RootMismatch => write!(f, "recomputed MMR root does not match expected root"),
            Self::IntegerOverflow => write!(f, "integer overflow in MMR proof bounds"),
        }
    }
}

impl core::error::Error for MmrError {}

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

/// Bags peaks right-to-left per `AKG-MMR-v2`.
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
pub fn mountain_layout(total_leaves: u64) -> Vec<(u64, u64, u32)> {
    let mut layout = Vec::new();
    let mut current_idx = 0u64;
    let mut remaining = total_leaves;

    while remaining > 0 {
        let height = 63 - remaining.leading_zeros();
        let size = 1u64 << height;
        layout.push((current_idx, size, height));
        current_idx = current_idx.wrapping_add(size);
        remaining -= size;
    }

    layout
}

/// Versioned `AKG-MMR-v2` O(log N) inclusion proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InclusionProof {
    /// Normative profile identifier. Must be `"AKG-MMR-v2"`.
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

/// Versioned `AKG-MMR-v2` O(log N) append-only consistency proof between size `old_size` (M)
/// and size `new_size` (N), with `0 <= M <= N`.
///
/// Proves that the MMR of size `N` strictly extends the MMR of size `M` without modifying
/// or deleting any of the first `M` leaves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsistencyProof {
    /// Normative profile identifier. Must be `"AKG-MMR-v2"`.
    pub profile: String,
    /// Earlier tree leaf count (M).
    pub old_size: u64,
    /// Newer tree leaf count (N), where `old_size <= new_size`.
    pub new_size: u64,
    /// All mountain peaks of the tree of size M, ordered left-to-right.
    /// Empty when `old_size == 0` or `old_size == new_size`.
    pub old_peaks: Vec<[u8; 32]>,
    /// Right-sibling subtree hashes needed to merge the trailing peaks of M
    /// into the single enclosing mountain of N.
    pub right_siblings: Vec<[u8; 32]>,
    /// Trailing new mountain peaks of N that lie strictly after the first M leaves.
    pub new_peaks: Vec<[u8; 32]>,
}

impl ConsistencyProof {
    /// Returns the total number of 32-byte hashes carried by this proof.
    pub fn hash_count(&self) -> usize {
        self.old_peaks.len() + self.right_siblings.len() + self.new_peaks.len()
    }

    /// Returns `old_peaks` encoded as lowercase hex strings.
    pub fn old_peaks_hex(&self) -> Vec<String> {
        self.old_peaks.iter().map(hex::encode).collect()
    }

    /// Returns `right_siblings` encoded as lowercase hex strings.
    pub fn right_siblings_hex(&self) -> Vec<String> {
        self.right_siblings.iter().map(hex::encode).collect()
    }

    /// Returns `new_peaks` encoded as lowercase hex strings.
    pub fn new_peaks_hex(&self) -> Vec<String> {
        self.new_peaks.iter().map(hex::encode).collect()
    }
}

/// Append-only `AKG-MMR-v2` Merkle Mountain Range.
///
/// Internally stores mountain subtrees in post-order for O(1) amortized append,
/// O(log N) root computation, O(log N) inclusion proof generation, and O(log N)
/// M-to-N consistency proof generation.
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

    /// Builds an MMR from arbitrary byte-slice leaves.
    pub fn from_raw_leaves<T: AsRef<[u8]>>(leaves: &[T]) -> Self {
        let mut mmr = Self::new();
        for leaf in leaves {
            mmr.append_bytes(leaf.as_ref());
        }
        mmr
    }

    /// Appends a 32-byte leaf and returns its zero-based leaf index.
    pub fn append(&mut self, leaf: [u8; 32]) -> u64 {
        self.append_bytes(&leaf)
    }

    /// Appends an arbitrary byte-slice leaf (`LeafHash = BLAKE3(0x00 || leaf)`)
    /// and returns its zero-based leaf index.
    pub fn append_bytes(&mut self, leaf: &[u8]) -> u64 {
        let leaf_idx = self.leaf_count;
        let mut current = leaf_hash(leaf);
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

    /// Returns the number of leaves as `u64`.
    pub fn leaf_count(&self) -> u64 {
        self.leaf_count
    }

    /// Returns `true` if the MMR contains no leaves.
    pub fn is_empty(&self) -> bool {
        self.leaf_count == 0
    }

    /// Returns the number of stored post-order nodes (`2N - popcount(N)`).
    pub fn node_count(&self) -> usize {
        self.nodes.len()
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

    /// Returns the mountain peaks (left-to-right) for the historical prefix of `size` leaves
    /// in O(log N) time without rebuilding the MMR.
    pub fn peaks_at(&self, size: u64) -> Result<Vec<[u8; 32]>, MmrError> {
        if size > self.leaf_count {
            return Err(MmrError::IndexOutOfBounds {
                index: size,
                len: self.leaf_count,
            });
        }
        if size == 0 {
            return Ok(Vec::new());
        }
        if size == self.leaf_count {
            return Ok(self.peaks());
        }

        let target_layout = mountain_layout(size);
        let mut peaks = Vec::with_capacity(target_layout.len());
        let mut m_idx = 0usize;
        let mut m_leaf_start = 0u64;

        for (p_start, _p_size, p_height) in target_layout {
            while m_idx < self.mountains.len() {
                let m_leaves = 1u64 << self.mountains[m_idx].1;
                if p_start < m_leaf_start + m_leaves {
                    break;
                }
                m_leaf_start += m_leaves;
                m_idx += 1;
            }
            let (m_offset, m_height) = self.mountains[m_idx];
            if p_height == m_height && p_start == m_leaf_start {
                let subtree_nodes = (1usize << (m_height + 1)) - 1;
                peaks.push(self.nodes[m_offset + subtree_nodes - 1]);
            } else {
                let local_start = p_start - m_leaf_start;
                peaks.push(self.subtree_root(m_offset, m_height, local_start, p_height));
            }
        }

        Ok(peaks)
    }

    /// Computes the bagged `AKG-MMR-v2` root hash.
    pub fn root(&self) -> [u8; 32] {
        let peaks = self.peaks();
        bag_peaks(self.leaf_count, &peaks)
    }

    /// Computes the bagged `AKG-MMR-v2` root hash for the historical prefix of `size` leaves
    /// in O(log N) time without rebuilding the MMR.
    pub fn root_at(&self, size: u64) -> Result<[u8; 32], MmrError> {
        let peaks = self.peaks_at(size)?;
        Ok(bag_peaks(size, &peaks))
    }

    /// Returns the post-order start offset of a complete subtree at `(local_start, sub_height)`
    /// inside the post-order mountain `(mountain_offset, mountain_height)`.
    fn subtree_offset(
        mountain_offset: usize,
        mountain_height: u32,
        local_start: u64,
        sub_height: u32,
    ) -> usize {
        let mut offset = mountain_offset;
        for h in (sub_height + 1..=mountain_height).rev() {
            let child_nodes = (1usize << h) - 1;
            if ((local_start >> (h - 1)) & 1) == 1 {
                offset += child_nodes;
            }
        }
        offset
    }

    /// Returns the root hash of a complete subtree at `(local_start, sub_height)`
    /// inside the post-order mountain `(mountain_offset, mountain_height)`.
    fn subtree_root(
        &self,
        mountain_offset: usize,
        mountain_height: u32,
        local_start: u64,
        sub_height: u32,
    ) -> [u8; 32] {
        let offset =
            Self::subtree_offset(mountain_offset, mountain_height, local_start, sub_height);
        let sub_nodes = (1usize << (sub_height + 1)) - 1;
        self.nodes[offset + sub_nodes - 1]
    }

    /// Finds the enclosing mountain `(node_offset, height, mountain_leaf_start)` containing `leaf_idx`.
    fn enclosing_mountain(&self, leaf_idx: u64) -> (usize, u32, u64) {
        let mut leaf_start = 0u64;
        for &(node_offset, height) in &self.mountains {
            let mountain_leaves = 1u64 << height;
            if leaf_idx >= leaf_start && leaf_idx - leaf_start < mountain_leaves {
                return (node_offset, height, leaf_start);
            }
            leaf_start += mountain_leaves;
        }
        unreachable!("leaf_idx must be strictly less than self.leaf_count")
    }

    fn generate_proof_with_peaks(
        &self,
        leaf_index: usize,
        peaks: &[[u8; 32]],
    ) -> Result<InclusionProof, MmrError> {
        let target_idx = leaf_index as u64;
        if target_idx >= self.leaf_count {
            return Err(MmrError::IndexOutOfBounds {
                index: target_idx,
                len: self.leaf_count,
            });
        }

        let mut leaf_start = 0u64;
        let mut target_peak_idx = 0usize;
        let mut target_mountain_offset = 0usize;
        let mut target_height = 0u32;
        let mut local_leaf_idx = 0u64;

        for (i, &(node_offset, height)) in self.mountains.iter().enumerate() {
            let mountain_leaves = 1u64 << height;
            if target_idx >= leaf_start && target_idx - leaf_start < mountain_leaves {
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

        let mut hashes = mountain_hashes;
        let mut directions = mountain_dirs;

        for (i, &peak) in peaks.iter().enumerate() {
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

    /// Generates an O(log N) `AKG-MMR-v2` inclusion proof for `leaf_index`.
    pub fn generate_proof(&self, leaf_index: usize) -> Result<InclusionProof, MmrError> {
        let target_idx = leaf_index as u64;
        if target_idx >= self.leaf_count {
            return Err(MmrError::IndexOutOfBounds {
                index: target_idx,
                len: self.leaf_count,
            });
        }
        let peaks = self.peaks();
        self.generate_proof_with_peaks(leaf_index, &peaks)
    }

    /// Computes both the bagged `AKG-MMR-v2` root and an O(log N) inclusion proof for
    /// `leaf_index` in a single peak extraction pass.
    pub fn root_and_proof(
        &self,
        leaf_index: usize,
    ) -> Result<([u8; 32], InclusionProof), MmrError> {
        let target_idx = leaf_index as u64;
        if target_idx >= self.leaf_count {
            return Err(MmrError::IndexOutOfBounds {
                index: target_idx,
                len: self.leaf_count,
            });
        }
        let peaks = self.peaks();
        let root = bag_peaks(self.leaf_count, &peaks);
        let proof = self.generate_proof_with_peaks(leaf_index, &peaks)?;
        Ok((root, proof))
    }

    /// Generates an O(log N) `AKG-MMR-v2` append-only consistency proof showing that
    /// this MMR (of size `N = self.len()`) strictly extends the prefix MMR of size `old_size` (`M`).
    pub fn generate_consistency_proof(
        &self,
        old_size: usize,
    ) -> Result<ConsistencyProof, MmrError> {
        self.generate_consistency_proof_between(old_size as u64, self.leaf_count)
    }

    /// Generates an O(log N) `AKG-MMR-v2` append-only consistency proof between any two
    /// prefix sizes `old_size <= new_size <= self.leaf_count()` without rebuilding the MMR.
    pub fn generate_consistency_proof_between(
        &self,
        old_size: u64,
        new_size: u64,
    ) -> Result<ConsistencyProof, MmrError> {
        if old_size > new_size || new_size > self.leaf_count {
            return Err(MmrError::InvalidConsistencyRange { old_size, new_size });
        }

        if old_size == 0 || old_size == new_size {
            return Ok(ConsistencyProof {
                profile: PROFILE_ID.to_string(),
                old_size,
                new_size,
                old_peaks: Vec::new(),
                right_siblings: Vec::new(),
                new_peaks: Vec::new(),
            });
        }

        let old_layout = mountain_layout(old_size);
        let new_layout = mountain_layout(new_size);
        let all_new_peaks = self.peaks_at(new_size)?;

        // Count leading mountains that are identical in both M and N.
        let mut common = 0usize;
        while common < old_layout.len()
            && common < new_layout.len()
            && old_layout[common] == new_layout[common]
        {
            common += 1;
        }

        let mut old_peaks = Vec::with_capacity(old_layout.len());
        for peak in all_new_peaks.iter().take(common) {
            old_peaks.push(*peak);
        }

        let mut right_siblings = Vec::new();
        let new_peaks = if common == old_layout.len() {
            // M's mountains are an exact prefix of N's mountains.
            all_new_peaks[common..].to_vec()
        } else {
            // All remaining mountains of M lie inside the single mountain `new_layout[common]`.
            let (qc_leaf_start, _, qc_height) = new_layout[common];
            let qc_node_offset = if new_size == self.leaf_count {
                self.mountains[common].0
            } else {
                let (m_offset, m_height, m_leaf_start) = self.enclosing_mountain(qc_leaf_start);
                Self::subtree_offset(m_offset, m_height, qc_leaf_start - m_leaf_start, qc_height)
            };

            for &(p_start, _, p_height) in &old_layout[common..] {
                let local_start = p_start - qc_leaf_start;
                old_peaks.push(self.subtree_root(qc_node_offset, qc_height, local_start, p_height));
            }

            // Walk up from the rightmost old peak inside Q_c to height `qc_height`,
            // collecting right siblings whenever the current subtree is a left child.
            let &(last_start, last_size, last_height) = old_layout.last().unwrap();
            let mut cur_start = last_start - qc_leaf_start;
            let mut h = last_height;

            // The rightmost old peak is always a left child inside Q_c; collect its right sibling.
            right_siblings.push(self.subtree_root(
                qc_node_offset,
                qc_height,
                cur_start + last_size,
                h,
            ));
            h += 1;

            while h < qc_height {
                if ((cur_start >> h) & 1) == 1 {
                    // Left sibling is one of `old_peaks`; merge without adding a right sibling.
                    cur_start -= 1u64 << h;
                } else {
                    // Current subtree is a left child; include its right sibling.
                    let sib_start = cur_start + (1u64 << h);
                    right_siblings.push(self.subtree_root(qc_node_offset, qc_height, sib_start, h));
                }
                h += 1;
            }

            all_new_peaks[common + 1..].to_vec()
        };

        Ok(ConsistencyProof {
            profile: PROFILE_ID.to_string(),
            old_size,
            new_size,
            old_peaks,
            right_siblings,
            new_peaks,
        })
    }
}

/// Strictly validates and verifies an `AKG-MMR-v2` inclusion proof for an arbitrary byte-slice
/// `leaf` against `expected_root`. Returns a typed [`MmrError`] and never panics.
pub fn verify_inclusion_proof_bytes_checked(
    leaf: &[u8],
    proof: &InclusionProof,
    expected_root: &[u8; 32],
) -> Result<(), MmrError> {
    if proof.profile != PROFILE_ID {
        return Err(MmrError::InvalidProfile {
            expected: PROFILE_ID,
            actual: proof.profile.clone(),
        });
    }
    if proof.total_leaves == 0 {
        return Err(MmrError::EmptyTree);
    }
    if proof.leaf_index >= proof.total_leaves {
        return Err(MmrError::IndexOutOfBounds {
            index: proof.leaf_index,
            len: proof.total_leaves,
        });
    }
    if proof.hashes.len() > MAX_INCLUSION_PROOF_HASHES {
        return Err(MmrError::ProofSizeLimitExceeded {
            actual: proof.hashes.len(),
            max: MAX_INCLUSION_PROOF_HASHES,
        });
    }
    if proof.directions.len() > MAX_INCLUSION_PROOF_HASHES {
        return Err(MmrError::ProofSizeLimitExceeded {
            actual: proof.directions.len(),
            max: MAX_INCLUSION_PROOF_HASHES,
        });
    }
    if proof.hashes.len() != proof.directions.len() {
        return Err(MmrError::MismatchedProofShape {
            expected: proof.hashes.len(),
            actual: proof.directions.len(),
        });
    }

    let layout = mountain_layout(proof.total_leaves);
    let mut target_peak_idx = None;
    let mut target_start = 0u64;
    let mut target_height = 0u32;

    for (i, &(start, size, height)) in layout.iter().enumerate() {
        if proof.leaf_index >= start && proof.leaf_index - start < size {
            target_peak_idx = Some(i);
            target_start = start;
            target_height = height;
            break;
        }
    }

    let target_peak_idx = target_peak_idx.ok_or(MmrError::IndexOutOfBounds {
        index: proof.leaf_index,
        len: proof.total_leaves,
    })?;

    let expected_steps = (target_height as usize)
        .checked_add(layout.len().saturating_sub(1))
        .ok_or(MmrError::IntegerOverflow)?;
    if proof.hashes.len() != expected_steps {
        return Err(MmrError::MismatchedProofShape {
            expected: expected_steps,
            actual: proof.hashes.len(),
        });
    }

    let mut current = leaf_hash(leaf);
    let mut pos = proof.leaf_index - target_start;

    for step in 0..(target_height as usize) {
        let sibling = &proof.hashes[step];
        let dir = proof.directions[step].as_str();
        let expect_right = (pos & 1) == 0;

        if expect_right {
            if dir != "right" {
                return Err(MmrError::InvalidDirection {
                    step,
                    direction: dir.to_string(),
                });
            }
            current = node_hash(&current, sibling);
        } else {
            if dir != "left" {
                return Err(MmrError::InvalidDirection {
                    step,
                    direction: dir.to_string(),
                });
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
            return Err(MmrError::InvalidDirection {
                step,
                direction: dir.to_string(),
            });
        };
        let Ok(peak_idx) = idx_str.parse::<usize>() else {
            return Err(MmrError::InvalidDirection {
                step,
                direction: dir.to_string(),
            });
        };
        if peak_idx >= layout.len() || peak_idx == target_peak_idx || peaks[peak_idx].is_some() {
            return Err(MmrError::InvalidPeakIndex {
                peak_index: peak_idx,
                peak_count: layout.len(),
            });
        }
        peaks[peak_idx] = Some(proof.hashes[step]);
    }

    let resolved_peaks: Vec<[u8; 32]> =
        peaks
            .into_iter()
            .collect::<Option<Vec<_>>>()
            .ok_or(MmrError::MismatchedProofShape {
                expected: layout.len(),
                actual: 0,
            })?;

    if bag_peaks(proof.total_leaves, &resolved_peaks) == *expected_root {
        Ok(())
    } else {
        Err(MmrError::RootMismatch)
    }
}

/// Strictly validates and verifies an `AKG-MMR-v2` inclusion proof for a 32-byte `leaf`
/// against `expected_root`. Returns a typed [`MmrError`] and never panics.
pub fn verify_inclusion_proof_checked(
    leaf: &[u8; 32],
    proof: &InclusionProof,
    expected_root: &[u8; 32],
) -> Result<(), MmrError> {
    verify_inclusion_proof_bytes_checked(leaf, proof, expected_root)
}

/// Verifies an `AKG-MMR-v2` inclusion proof for a raw 32-byte `leaf` against `expected_root`.
/// Never panics on untrusted input.
pub fn verify_inclusion_proof(
    leaf: &[u8; 32],
    proof: &InclusionProof,
    expected_root: &[u8; 32],
) -> bool {
    verify_inclusion_proof_checked(leaf, proof, expected_root).is_ok()
}

/// Strictly validates and verifies an `AKG-MMR-v2` M-to-N consistency proof between
/// `old_root` (tree of size `proof.old_size`) and `new_root` (tree of size `proof.new_size`).
/// Returns a typed [`MmrError`] and never panics on untrusted input.
pub fn verify_consistency_proof_checked(
    old_root: &[u8; 32],
    new_root: &[u8; 32],
    proof: &ConsistencyProof,
) -> Result<(), MmrError> {
    if proof.profile != PROFILE_ID {
        return Err(MmrError::InvalidProfile {
            expected: PROFILE_ID,
            actual: proof.profile.clone(),
        });
    }
    if proof.old_size > proof.new_size {
        return Err(MmrError::InvalidConsistencyRange {
            old_size: proof.old_size,
            new_size: proof.new_size,
        });
    }
    if proof.old_peaks.len() > MAX_CONSISTENCY_PROOF_VECTOR_LEN {
        return Err(MmrError::ProofSizeLimitExceeded {
            actual: proof.old_peaks.len(),
            max: MAX_CONSISTENCY_PROOF_VECTOR_LEN,
        });
    }
    if proof.right_siblings.len() > MAX_CONSISTENCY_PROOF_VECTOR_LEN {
        return Err(MmrError::ProofSizeLimitExceeded {
            actual: proof.right_siblings.len(),
            max: MAX_CONSISTENCY_PROOF_VECTOR_LEN,
        });
    }
    if proof.new_peaks.len() > MAX_CONSISTENCY_PROOF_VECTOR_LEN {
        return Err(MmrError::ProofSizeLimitExceeded {
            actual: proof.new_peaks.len(),
            max: MAX_CONSISTENCY_PROOF_VECTOR_LEN,
        });
    }

    if proof.old_size == 0 {
        if !proof.old_peaks.is_empty()
            || !proof.right_siblings.is_empty()
            || !proof.new_peaks.is_empty()
        {
            return Err(MmrError::MismatchedProofShape {
                expected: 0,
                actual: proof.hash_count(),
            });
        }
        if *old_root != empty_root() {
            return Err(MmrError::RootMismatch);
        }
        if proof.new_size == 0 && *new_root != empty_root() {
            return Err(MmrError::RootMismatch);
        }
        return Ok(());
    }

    if proof.old_size == proof.new_size {
        if !proof.old_peaks.is_empty()
            || !proof.right_siblings.is_empty()
            || !proof.new_peaks.is_empty()
        {
            return Err(MmrError::MismatchedProofShape {
                expected: 0,
                actual: proof.hash_count(),
            });
        }
        return if old_root == new_root {
            Ok(())
        } else {
            Err(MmrError::RootMismatch)
        };
    }

    let old_layout = mountain_layout(proof.old_size);
    let new_layout = mountain_layout(proof.new_size);

    if proof.old_peaks.len() != old_layout.len() {
        return Err(MmrError::MismatchedProofShape {
            expected: old_layout.len(),
            actual: proof.old_peaks.len(),
        });
    }

    // 1. Verify that `old_peaks` bags to `old_root` for size M.
    if bag_peaks(proof.old_size, &proof.old_peaks) != *old_root {
        return Err(MmrError::RootMismatch);
    }

    // 2. Determine common leading peaks between M and N.
    let mut common = 0usize;
    while common < old_layout.len()
        && common < new_layout.len()
        && old_layout[common] == new_layout[common]
    {
        common += 1;
    }

    let mut reconstructed_new_peaks = Vec::with_capacity(new_layout.len());
    reconstructed_new_peaks.extend_from_slice(&proof.old_peaks[..common]);

    if common == old_layout.len() {
        // No merging needed; M's mountains are an exact prefix of N's mountains.
        if !proof.right_siblings.is_empty() {
            return Err(MmrError::MismatchedProofShape {
                expected: 0,
                actual: proof.right_siblings.len(),
            });
        }
        let expected_new_peaks = new_layout.len() - common;
        if proof.new_peaks.len() != expected_new_peaks {
            return Err(MmrError::MismatchedProofShape {
                expected: expected_new_peaks,
                actual: proof.new_peaks.len(),
            });
        }
        reconstructed_new_peaks.extend_from_slice(&proof.new_peaks);
    } else {
        // Merge `old_peaks[common..]` with `right_siblings` to reconstruct `Q_c`.
        let (qc_leaf_start, _, qc_height) = new_layout[common];
        let &(last_start, _, last_height) = old_layout.last().unwrap();

        let mut cur = *proof.old_peaks.last().unwrap();
        let mut cur_start = last_start - qc_leaf_start;
        let mut old_peak_cursor = proof.old_peaks.len() - 1;
        let mut sib_cursor = 0usize;

        // First merge: rightmost old peak with its right sibling.
        let first_sib =
            proof
                .right_siblings
                .get(sib_cursor)
                .ok_or(MmrError::MismatchedProofShape {
                    expected: sib_cursor + 1,
                    actual: proof.right_siblings.len(),
                })?;
        sib_cursor += 1;
        cur = node_hash(&cur, first_sib);
        let mut h = last_height + 1;

        while h < qc_height {
            if ((cur_start >> h) & 1) == 1 {
                if old_peak_cursor <= common {
                    return Err(MmrError::MismatchedProofShape {
                        expected: old_layout.len(),
                        actual: proof.old_peaks.len(),
                    });
                }
                old_peak_cursor -= 1;
                cur = node_hash(&proof.old_peaks[old_peak_cursor], &cur);
                cur_start -= 1u64 << h;
            } else {
                let sib =
                    proof
                        .right_siblings
                        .get(sib_cursor)
                        .ok_or(MmrError::MismatchedProofShape {
                            expected: sib_cursor + 1,
                            actual: proof.right_siblings.len(),
                        })?;
                sib_cursor += 1;
                cur = node_hash(&cur, sib);
            }
            h += 1;
        }

        if old_peak_cursor != common || sib_cursor != proof.right_siblings.len() {
            return Err(MmrError::MismatchedProofShape {
                expected: sib_cursor,
                actual: proof.right_siblings.len(),
            });
        }

        let expected_new_peaks = new_layout.len() - common - 1;
        if proof.new_peaks.len() != expected_new_peaks {
            return Err(MmrError::MismatchedProofShape {
                expected: expected_new_peaks,
                actual: proof.new_peaks.len(),
            });
        }

        reconstructed_new_peaks.push(cur);
        reconstructed_new_peaks.extend_from_slice(&proof.new_peaks);
    }

    if bag_peaks(proof.new_size, &reconstructed_new_peaks) == *new_root {
        Ok(())
    } else {
        Err(MmrError::RootMismatch)
    }
}

/// Verifies an `AKG-MMR-v2` M-to-N consistency proof. Never panics on untrusted input.
pub fn verify_consistency_proof(
    old_root: &[u8; 32],
    new_root: &[u8; 32],
    proof: &ConsistencyProof,
) -> bool {
    verify_consistency_proof_checked(old_root, new_root, proof).is_ok()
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

    /// Deterministic PRNG (xorshift64*) for property and fuzz-style tests without external deps.
    struct Rng(u64);
    impl Rng {
        fn next_u64(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            x.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }
        fn next_hash(&mut self) -> [u8; 32] {
            let mut out = [0u8; 32];
            for chunk in out.as_chunks_mut::<8>().0 {
                chunk.copy_from_slice(&self.next_u64().to_le_bytes());
            }
            out
        }
    }

    #[test]
    fn profile_digest_matches_blake3_of_profile_id() {
        let computed = hex::encode(blake3::hash(PROFILE_ID.as_bytes()).as_bytes());
        assert_eq!(computed, PROFILE_DIGEST_HEX);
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
        assert_eq!(
            mmr.generate_proof(0),
            Err(MmrError::IndexOutOfBounds { index: 0, len: 0 })
        );
        let cproof = mmr.generate_consistency_proof(0).unwrap();
        assert!(verify_consistency_proof(&mmr.root(), &mmr.root(), &cproof));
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
            assert_eq!(hex::encode(root), c.expected_root);

            let proof = mmr.generate_proof(c.target_idx).unwrap();
            assert_eq!(proof.profile, PROFILE_ID);
            assert_eq!(proof.hashes_hex(), c.expected_hashes);
            assert_eq!(proof.directions, c.expected_dirs);
            assert_eq!(
                verify_inclusion_proof_checked(&leaves[c.target_idx], &proof, &root),
                Ok(())
            );
        }
    }

    #[test]
    fn exhaustive_inclusion_and_consistency_up_to_33() {
        let leaves = make_seq_leaves(33);
        let mut roots = Vec::with_capacity(34);
        let mut mmr = Mmr::new();
        roots.push(mmr.root());

        for (n_minus_1, leaf) in leaves.iter().enumerate() {
            mmr.append(*leaf);
            let n = n_minus_1 + 1;
            let root = mmr.root();
            roots.push(root);

            // Inclusion proofs for every leaf in 0..n
            for (idx, target_leaf) in leaves[..n].iter().enumerate() {
                let proof = mmr.generate_proof(idx).unwrap();
                assert!(
                    proof.hashes.len() <= 2 * (usize::BITS as usize),
                    "proof must remain O(log N)"
                );
                assert_eq!(
                    verify_inclusion_proof_checked(target_leaf, &proof, &root),
                    Ok(())
                );

                // Tampered leaf must fail
                let mut bad_leaf = *target_leaf;
                bad_leaf[0] ^= 0x01;
                assert_eq!(
                    verify_inclusion_proof_checked(&bad_leaf, &proof, &root),
                    Err(MmrError::RootMismatch)
                );
            }

            // Consistency proofs for every M in 0..=n
            for (m, old_root) in roots.iter().enumerate().take(n + 1) {
                let cproof = mmr.generate_consistency_proof(m).unwrap();
                assert_eq!(cproof.profile, PROFILE_ID);
                assert_eq!(
                    verify_consistency_proof_checked(old_root, &root, &cproof),
                    Ok(()),
                    "consistency failed for m={m}, n={n}"
                );

                // Tampered old root must fail
                let mut bad_old = *old_root;
                bad_old[0] ^= 0xFF;
                assert_eq!(
                    verify_consistency_proof_checked(&bad_old, &root, &cproof),
                    Err(MmrError::RootMismatch)
                );

                // Tampered new root must fail (except m == 0 && n > 0 where empty tree extends to any root)
                if m > 0 || n == 0 {
                    let mut bad_new = root;
                    bad_new[31] ^= 0xFF;
                    assert_eq!(
                        verify_consistency_proof_checked(old_root, &bad_new, &cproof),
                        Err(MmrError::RootMismatch)
                    );
                }
            }
        }
    }

    #[test]
    fn consistency_rejects_history_rewrite() {
        let mut leaves_a = make_seq_leaves(10);
        let mmr_old = Mmr::from_leaves(&leaves_a[..5]);
        let old_root = mmr_old.root();

        // Rewrite leaf 2 in the newer tree of size 10
        leaves_a[2][15] ^= 0x42;
        let mmr_rewritten = Mmr::from_leaves(&leaves_a);
        let rewritten_root = mmr_rewritten.root();

        let proof_from_rewritten = mmr_rewritten.generate_consistency_proof(5).unwrap();
        assert_eq!(
            verify_consistency_proof_checked(&old_root, &rewritten_root, &proof_from_rewritten),
            Err(MmrError::RootMismatch)
        );
    }

    #[test]
    fn o_log_n_proof_size_bound_for_large_tree() {
        let mut rng = Rng(0xDEAD_BEEF_CAFE_BABEu64);
        let mut mmr = Mmr::new();
        let n = 1023usize; // 10 peaks: worst-case non-power-of-two
        let mut leaves = Vec::with_capacity(n);
        let mut root_500 = [0u8; 32];
        for i in 0..n {
            let l = rng.next_hash();
            mmr.append(l);
            leaves.push(l);
            if i + 1 == 500 {
                root_500 = mmr.root();
            }
        }
        let root = mmr.root();
        let inc = mmr.generate_proof(0).unwrap();
        // height(512) = 9 + 9 other peaks = 18 hashes (vs 1022 for O(N))
        assert_eq!(inc.hashes.len(), 18);
        assert!(verify_inclusion_proof(&leaves[0], &inc, &root));

        let cons = mmr.generate_consistency_proof(500).unwrap();
        assert!(
            cons.hash_count() <= 30,
            "consistency proof must be O(log N)"
        );
        assert!(verify_consistency_proof(&root_500, &root, &cons));
    }

    #[test]
    fn fuzz_malformed_and_adversarial_proofs_never_panic() {
        let mut rng = Rng(0x1234_5678_9ABC_DEF0u64);
        let leaf = rng.next_hash();
        let root = rng.next_hash();

        // Explicit edge cases: zero leaves, u64::MAX, oversized vectors, invalid directions, duplicate peaks
        let edge_inclusion_proofs = vec![
            InclusionProof {
                profile: "AKG-MMR-v1".into(),
                leaf_index: 0,
                total_leaves: 1,
                hashes: vec![],
                directions: vec![],
            },
            InclusionProof {
                profile: PROFILE_ID.into(),
                leaf_index: 0,
                total_leaves: 0,
                hashes: vec![],
                directions: vec![],
            },
            InclusionProof {
                profile: PROFILE_ID.into(),
                leaf_index: u64::MAX,
                total_leaves: u64::MAX,
                hashes: vec![],
                directions: vec![],
            },
            InclusionProof {
                profile: PROFILE_ID.into(),
                leaf_index: u64::MAX - 1,
                total_leaves: u64::MAX,
                hashes: vec![[0u8; 32]; 63],
                directions: (0..63).map(|i| format!("bag_peak_{i}")).collect(),
            },
            InclusionProof {
                profile: PROFILE_ID.into(),
                leaf_index: 0,
                total_leaves: 10,
                hashes: vec![[0u8; 32]; MAX_INCLUSION_PROOF_HASHES + 1],
                directions: vec!["right".into(); MAX_INCLUSION_PROOF_HASHES + 1],
            },
            InclusionProof {
                profile: PROFILE_ID.into(),
                leaf_index: 0,
                total_leaves: 7,
                hashes: vec![[0u8; 32]; 4],
                directions: vec![
                    "right".into(),
                    "right".into(),
                    "bag_peak_1".into(),
                    "bag_peak_1".into(),
                ],
            },
            InclusionProof {
                profile: PROFILE_ID.into(),
                leaf_index: 0,
                total_leaves: 7,
                hashes: vec![[0u8; 32]; 4],
                directions: vec![
                    "right".into(),
                    "right".into(),
                    "bag_peak_0".into(),
                    "bag_peak_2".into(),
                ],
            },
            InclusionProof {
                profile: PROFILE_ID.into(),
                leaf_index: 0,
                total_leaves: 7,
                hashes: vec![[0u8; 32]; 4],
                directions: vec![
                    "right".into(),
                    "right".into(),
                    "bag_peak_999".into(),
                    "bag_peak_2".into(),
                ],
            },
        ];

        for p in &edge_inclusion_proofs {
            assert!(verify_inclusion_proof_checked(&leaf, p, &root).is_err());
        }

        // Explicit edge cases for consistency proofs
        let edge_consistency_proofs = vec![
            ConsistencyProof {
                profile: "AKG-MMR-v1".into(),
                old_size: 1,
                new_size: 2,
                old_peaks: vec![],
                right_siblings: vec![],
                new_peaks: vec![],
            },
            ConsistencyProof {
                profile: PROFILE_ID.into(),
                old_size: 5,
                new_size: 3,
                old_peaks: vec![],
                right_siblings: vec![],
                new_peaks: vec![],
            },
            ConsistencyProof {
                profile: PROFILE_ID.into(),
                old_size: u64::MAX - 5,
                new_size: u64::MAX,
                old_peaks: vec![[0u8; 32]; 64],
                right_siblings: vec![[0u8; 32]; 64],
                new_peaks: vec![[0u8; 32]; 64],
            },
            ConsistencyProof {
                profile: PROFILE_ID.into(),
                old_size: 1,
                new_size: 2,
                old_peaks: vec![[0u8; 32]; MAX_CONSISTENCY_PROOF_VECTOR_LEN + 1],
                right_siblings: vec![],
                new_peaks: vec![],
            },
            ConsistencyProof {
                profile: PROFILE_ID.into(),
                old_size: 0,
                new_size: 5,
                old_peaks: vec![[0u8; 32]],
                right_siblings: vec![],
                new_peaks: vec![],
            },
        ];

        for cp in &edge_consistency_proofs {
            assert!(verify_consistency_proof_checked(&leaf, &root, cp).is_err());
        }

        // Randomized fuzz-style loop (500 iterations)
        for _ in 0..500 {
            let total = rng.next_u64();
            let idx = rng.next_u64();
            let h_len = (rng.next_u64() % 140) as usize;
            let d_len = (rng.next_u64() % 140) as usize;
            let proof = InclusionProof {
                profile: PROFILE_ID.into(),
                leaf_index: idx,
                total_leaves: total,
                hashes: (0..h_len).map(|_| rng.next_hash()).collect(),
                directions: (0..d_len)
                    .map(|k| match rng.next_u64() % 4 {
                        0 => "left".into(),
                        1 => "right".into(),
                        2 => format!("bag_peak_{}", rng.next_u64() % 80),
                        _ => format!("bogus_{k}"),
                    })
                    .collect(),
            };
            let _ = verify_inclusion_proof_checked(&leaf, &proof, &root);

            let cproof = ConsistencyProof {
                profile: PROFILE_ID.into(),
                old_size: rng.next_u64(),
                new_size: rng.next_u64(),
                old_peaks: (0..(rng.next_u64() % 70) as usize)
                    .map(|_| rng.next_hash())
                    .collect(),
                right_siblings: (0..(rng.next_u64() % 70) as usize)
                    .map(|_| rng.next_hash())
                    .collect(),
                new_peaks: (0..(rng.next_u64() % 70) as usize)
                    .map(|_| rng.next_hash())
                    .collect(),
            };
            let _ = verify_consistency_proof_checked(&leaf, &root, &cproof);
        }
    }

    #[test]
    fn historical_peaks_at_root_at_and_consistency_between_exhaustive() {
        let leaves = make_seq_leaves(33);
        let mut snapshots_peaks = Vec::with_capacity(34);
        let mut snapshots_roots = Vec::with_capacity(34);
        let mut mmr = Mmr::new();
        snapshots_peaks.push(mmr.peaks());
        snapshots_roots.push(mmr.root());

        for leaf in &leaves {
            mmr.append(*leaf);
            snapshots_peaks.push(mmr.peaks());
            snapshots_roots.push(mmr.root());
        }

        // Verify peaks_at and root_at for every historical prefix 0..=33
        for size in 0..=33u64 {
            assert_eq!(
                mmr.peaks_at(size).unwrap(),
                snapshots_peaks[size as usize],
                "peaks_at mismatch at size={size}"
            );
            assert_eq!(
                mmr.root_at(size).unwrap(),
                snapshots_roots[size as usize],
                "root_at mismatch at size={size}"
            );
        }

        // Verify out-of-bounds rejection
        assert_eq!(
            mmr.peaks_at(34),
            Err(MmrError::IndexOutOfBounds { index: 34, len: 33 })
        );
        assert_eq!(
            mmr.root_at(34),
            Err(MmrError::IndexOutOfBounds { index: 34, len: 33 })
        );
        assert_eq!(
            mmr.generate_consistency_proof_between(10, 5),
            Err(MmrError::InvalidConsistencyRange {
                old_size: 10,
                new_size: 5
            })
        );
        assert_eq!(
            mmr.generate_consistency_proof_between(5, 34),
            Err(MmrError::InvalidConsistencyRange {
                old_size: 5,
                new_size: 34
            })
        );

        // Verify golden vectors via root_at on the full 33-leaf tree
        let golden_roots: &[(u64, &str)] = &[
            (
                0,
                "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
            ),
            (
                1,
                "60499eb380feaca0c5b5385982e20abe3b4b3ef7ff5037dfad344b5f8a802c7b",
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
        for &(size, expected_hex) in golden_roots {
            assert_eq!(hex::encode(mmr.root_at(size).unwrap()), expected_hex);
        }

        // Verify generate_consistency_proof_between for every (first_size, second_size) pair
        for second_size in 0..=33u64 {
            let new_root = snapshots_roots[second_size as usize];
            for first_size in 0..=second_size {
                let old_root = snapshots_roots[first_size as usize];
                let proof = mmr
                    .generate_consistency_proof_between(first_size, second_size)
                    .unwrap();
                assert_eq!(proof.profile, PROFILE_ID);
                assert_eq!(proof.old_size, first_size);
                assert_eq!(proof.new_size, second_size);
                assert_eq!(
                    verify_consistency_proof_checked(&old_root, &new_root, &proof),
                    Ok(()),
                    "consistency_between failed for ({first_size}, {second_size})"
                );
            }
        }
    }

    #[test]
    fn prefix_queries_and_root_and_proof_match_rebuilt_prefixes() {
        let mut mmr = Mmr::new();
        let mut leaves = Vec::new();
        assert_eq!(mmr.node_count(), 0);
        for i in 1usize..=65 {
            let leaf = *blake3::hash(&i.to_le_bytes()).as_bytes();
            mmr.append(leaf);
            leaves.push(leaf);
            assert_eq!(mmr.node_count(), 2 * i - (i.count_ones() as usize));
        }

        let total = leaves.len() as u64;
        assert_eq!(
            mmr.node_count(),
            2 * leaves.len() - (leaves.len().count_ones() as usize)
        );
        assert!(mmr.peaks_at(total + 1).is_err());
        assert!(mmr.root_at(total + 1).is_err());

        for k in 0..=leaves.len() {
            let prefix = Mmr::from_leaves(&leaves[..k]);
            assert_eq!(mmr.peaks_at(k as u64).unwrap(), prefix.peaks());
            assert_eq!(mmr.root_at(k as u64).unwrap(), prefix.root());
        }

        for i in [0usize, 1, 7, 31, 32, 63, 64] {
            let (root, proof) = mmr.root_and_proof(i).unwrap();
            assert_eq!(root, mmr.root());
            assert_eq!(proof, mmr.generate_proof(i).unwrap());
            assert!(verify_inclusion_proof(&leaves[i], &proof, &root));
        }

        for &(m, n) in &[
            (0u64, 0u64),
            (0, 17),
            (1, 17),
            (7, 17),
            (15, 33),
            (17, 64),
            (32, 65),
        ] {
            let prefix = Mmr::from_leaves(&leaves[..n as usize]);
            let expected = prefix.generate_consistency_proof(m as usize).unwrap();
            let actual = mmr.generate_consistency_proof_between(m, n).unwrap();
            assert_eq!(actual, expected);
            let old_root = mmr.root_at(m).unwrap();
            let new_root = mmr.root_at(n).unwrap();
            assert!(verify_consistency_proof(&old_root, &new_root, &actual));
        }
    }
}
