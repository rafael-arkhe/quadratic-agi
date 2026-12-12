//! Pure-Rust BLAKE3 Merkle Mountain Range (MMR) for append-only evidential storage.

use serde::{Deserialize, Serialize};

pub const BLAKE3_LEN: usize = 32;
const MMR_ROOT_DOMAIN: &[u8] = b"arkhe-mmr/root/v1";

pub fn mmr_leaf_hash(leaf: &[u8]) -> [u8; BLAKE3_LEN] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[0x00]);
    hasher.update(leaf);
    *hasher.finalize().as_bytes()
}

pub fn mmr_node_hash(left: &[u8; BLAKE3_LEN], right: &[u8; BLAKE3_LEN]) -> [u8; BLAKE3_LEN] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[0x01]);
    hasher.update(left);
    hasher.update(right);
    *hasher.finalize().as_bytes()
}

pub fn bag_mmr_peaks(leaf_count: u64, peaks: &[[u8; BLAKE3_LEN]]) -> [u8; BLAKE3_LEN] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(MMR_ROOT_DOMAIN);
    hasher.update(&leaf_count.to_be_bytes());
    for peak in peaks {
        hasher.update(peak);
    }
    *hasher.finalize().as_bytes()
}

pub fn mountain_ranges(leaf_count: u64) -> Vec<(u64, u32)> {
    let mut ranges = Vec::new();
    let mut offset = 0u64;
    for bit in (0..64u32).rev() {
        let size = 1u64 << bit;
        if (leaf_count & size) != 0 {
            ranges.push((offset, bit));
            offset += size;
        }
    }
    ranges
}

fn perfect_tree_root(leaf_hashes: &[[u8; BLAKE3_LEN]]) -> [u8; BLAKE3_LEN] {
    debug_assert!(!leaf_hashes.is_empty() && leaf_hashes.len().is_power_of_two());
    let mut level = leaf_hashes.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len() / 2);
        #[allow(clippy::chunks_exact_to_as_chunks)]
        for pair in level.chunks_exact(2) {
            next.push(mmr_node_hash(&pair[0], &pair[1]));
        }
        level = next;
    }
    level[0]
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MmrConsistencyProof {
    pub old_peaks_hex: Vec<String>,
    pub right_siblings_hex: Vec<String>,
    pub new_only_peaks_hex: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct Blake3Mmr {
    leaf_hashes: Vec<[u8; BLAKE3_LEN]>,
}

impl Blake3Mmr {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> u64 {
        self.leaf_hashes.len() as u64
    }

    pub fn is_empty(&self) -> bool {
        self.leaf_hashes.is_empty()
    }

    pub fn push(&mut self, leaf: &[u8]) -> u64 {
        let idx = self.leaf_hashes.len() as u64;
        self.leaf_hashes.push(mmr_leaf_hash(leaf));
        idx
    }

    pub fn peaks_at(&self, size: u64) -> Vec<[u8; BLAKE3_LEN]> {
        let mut peaks = Vec::new();
        for (start, height) in mountain_ranges(size) {
            let len = 1usize << height;
            peaks.push(perfect_tree_root(
                &self.leaf_hashes[start as usize..start as usize + len],
            ));
        }
        peaks
    }

    pub fn root(&self) -> [u8; BLAKE3_LEN] {
        self.root_at(self.len())
    }

    pub fn root_at(&self, size: u64) -> [u8; BLAKE3_LEN] {
        let peaks = self.peaks_at(size);
        bag_mmr_peaks(size, &peaks)
    }

    pub fn inclusion_proof(&self, leaf_index: u64) -> Option<Vec<u8>> {
        let tree_size = self.len();
        if leaf_index >= tree_size {
            return None;
        }
        let ranges = mountain_ranges(tree_size);
        let mut mountain_idx = 0usize;
        let mut mountain_start = 0u64;
        let mut mountain_height = 0u32;
        let mut peaks = Vec::with_capacity(ranges.len());

        for (i, &(start, height)) in ranges.iter().enumerate() {
            let size = 1u64 << height;
            let peak =
                perfect_tree_root(&self.leaf_hashes[start as usize..(start + size) as usize]);
            peaks.push(peak);
            if leaf_index >= start && leaf_index < start + size {
                mountain_idx = i;
                mountain_start = start;
                mountain_height = height;
            }
        }

        let mountain_size = 1usize << mountain_height;
        let mut level = self.leaf_hashes
            [mountain_start as usize..mountain_start as usize + mountain_size]
            .to_vec();
        let mut pos = (leaf_index - mountain_start) as usize;
        let mut proof =
            Vec::with_capacity(((mountain_height as usize) + peaks.len().saturating_sub(1)) * 32);

        for _ in 0..mountain_height {
            let sibling_pos = pos ^ 1;
            proof.extend_from_slice(&level[sibling_pos]);
            let mut next = Vec::with_capacity(level.len() / 2);
            #[allow(clippy::chunks_exact_to_as_chunks)]
            for pair in level.chunks_exact(2) {
                next.push(mmr_node_hash(&pair[0], &pair[1]));
            }
            level = next;
            pos /= 2;
        }

        for (i, peak) in peaks.iter().enumerate() {
            if i != mountain_idx {
                proof.extend_from_slice(peak);
            }
        }

        Some(proof)
    }

    pub fn consistency_proof(
        &self,
        first_size: u64,
        second_size: u64,
    ) -> Option<MmrConsistencyProof> {
        if first_size > second_size || second_size > self.len() {
            return None;
        }
        let old_ranges = mountain_ranges(first_size);
        let new_ranges = mountain_ranges(second_size);

        let old_peaks_hex: Vec<String> = old_ranges
            .iter()
            .map(|&(start, height)| {
                let len = 1usize << height;
                hex::encode(perfect_tree_root(
                    &self.leaf_hashes[start as usize..start as usize + len],
                ))
            })
            .collect();

        if first_size == 0 {
            let new_only_peaks_hex: Vec<String> = new_ranges
                .iter()
                .map(|&(start, height)| {
                    let len = 1usize << height;
                    hex::encode(perfect_tree_root(
                        &self.leaf_hashes[start as usize..start as usize + len],
                    ))
                })
                .collect();
            return Some(MmrConsistencyProof {
                old_peaks_hex,
                right_siblings_hex: Vec::new(),
                new_only_peaks_hex,
            });
        }

        let mut right_siblings_hex = Vec::new();
        let mut new_only_peaks_hex = Vec::new();

        for &(new_start, new_height) in &new_ranges {
            let new_end = new_start + (1u64 << new_height);
            if new_end <= first_size {
                continue;
            }
            if new_start >= first_size {
                let len = 1usize << new_height;
                new_only_peaks_hex.push(hex::encode(perfect_tree_root(
                    &self.leaf_hashes[new_start as usize..new_start as usize + len],
                )));
                continue;
            }
            let mut cursor = first_size;
            while cursor < new_end {
                let step = 1u64 << cursor.trailing_zeros();
                let right =
                    perfect_tree_root(&self.leaf_hashes[cursor as usize..(cursor + step) as usize]);
                right_siblings_hex.push(hex::encode(right));
                cursor += step;
            }
        }

        Some(MmrConsistencyProof {
            old_peaks_hex,
            right_siblings_hex,
            new_only_peaks_hex,
        })
    }
}

pub fn verify_mmr_consistency(
    first_size: u64,
    second_size: u64,
    first_root: &[u8; BLAKE3_LEN],
    second_root: &[u8; BLAKE3_LEN],
    proof: &MmrConsistencyProof,
) -> bool {
    if first_size > second_size {
        return false;
    }
    if first_size == second_size {
        return first_root == second_root;
    }

    let old_ranges = mountain_ranges(first_size);
    let new_ranges = mountain_ranges(second_size);

    if proof.old_peaks_hex.len() != old_ranges.len() {
        return false;
    }

    let mut old_peaks = Vec::with_capacity(old_ranges.len());
    for h in &proof.old_peaks_hex {
        let Ok(bytes) = hex::decode(h) else {
            return false;
        };
        let Ok(arr) = <[u8; BLAKE3_LEN]>::try_from(bytes.as_slice()) else {
            return false;
        };
        old_peaks.push(arr);
    }

    if &bag_mmr_peaks(first_size, &old_peaks) != first_root {
        return false;
    }

    let mut right_siblings = proof.right_siblings_hex.iter();
    let mut new_only_peaks = proof.new_only_peaks_hex.iter();
    let mut reconstructed_new_peaks = Vec::with_capacity(new_ranges.len());
    let mut old_idx = 0usize;

    for &(new_start, new_height) in &new_ranges {
        let new_end = new_start + (1u64 << new_height);
        if new_end <= first_size {
            let Some(&(old_start, old_height)) = old_ranges.get(old_idx) else {
                return false;
            };
            if old_start != new_start || old_height != new_height {
                return false;
            }
            reconstructed_new_peaks.push(old_peaks[old_idx]);
            old_idx += 1;
        } else if new_start >= first_size {
            let Some(h) = new_only_peaks.next() else {
                return false;
            };
            let Ok(bytes) = hex::decode(h) else {
                return false;
            };
            let Ok(arr) = <[u8; BLAKE3_LEN]>::try_from(bytes.as_slice()) else {
                return false;
            };
            reconstructed_new_peaks.push(arr);
        } else {
            let mut stack: Vec<(u32, [u8; BLAKE3_LEN])> = Vec::new();
            while old_idx < old_ranges.len() {
                let (old_start, old_height) = old_ranges[old_idx];
                if old_start < new_start || old_start >= new_end {
                    return false;
                }
                stack.push((old_height, old_peaks[old_idx]));
                old_idx += 1;
            }
            let mut cursor = first_size;
            while cursor < new_end {
                let step_height = cursor.trailing_zeros();
                let Some(h) = right_siblings.next() else {
                    return false;
                };
                let Ok(bytes) = hex::decode(h) else {
                    return false;
                };
                let Ok(right) = <[u8; BLAKE3_LEN]>::try_from(bytes.as_slice()) else {
                    return false;
                };
                let mut cur_height = step_height;
                let mut cur_hash = right;
                while let Some(&(top_height, top_hash)) = stack.last() {
                    if top_height == cur_height {
                        stack.pop();
                        cur_hash = mmr_node_hash(&top_hash, &cur_hash);
                        cur_height += 1;
                    } else {
                        break;
                    }
                }
                stack.push((cur_height, cur_hash));
                cursor += 1u64 << step_height;
            }
            if stack.len() != 1 || stack[0].0 != new_height {
                return false;
            }
            reconstructed_new_peaks.push(stack[0].1);
        }
    }

    if old_idx != old_ranges.len()
        || right_siblings.next().is_some()
        || new_only_peaks.next().is_some()
    {
        return false;
    }

    &bag_mmr_peaks(second_size, &reconstructed_new_peaks) == second_root
}
