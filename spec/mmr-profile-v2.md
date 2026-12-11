# Arkhe MMR Profile v2 (`AKG-MMR-v2`)

**Status:** Normative (supersedes `spec/mmr-profile-v1.md`)

This document defines the single canonical Merkle Mountain Range (MMR) specification shared across all Arkhe native, mobile, and WASM stacks (`arkhe-mmr`, `arkhe-wormgraph`, `arkhe-mobile-mmr`, `arkhe-mobile-verify`, `arkhe-jules-wormgraph`, `arkhe-verify-core`, and `arkhe-verify-wasm`).

## 1. Normative Parameters

| Parameter | Normative Value | Rationale |
| :--- | :--- | :--- |
| **Profile ID** | `AKG-MMR-v2` | Explicit version tag carried in every serialized proof; verifiers MUST reject unknown or unversioned profiles. |
| **Hash Function** | `BLAKE3` (32-byte digest) | High-throughput, deterministic, `no_std`-friendly across native, mobile, and WASM. |
| **Leaf Domain Separation** | `LeafHash = BLAKE3(0x00 \|\| leaf)` | Prevents second-preimage confusion between leaves, internal nodes, and bagged peaks. |
| **Node Domain Separation** | `NodeHash = BLAKE3(0x01 \|\| left \|\| right)` | Unambiguous binary tree internal node hashing. |
| **Bagging Domain Separation** | `BagHash = BLAKE3(0x02 \|\| total_leaves_u64_le \|\| right_acc \|\| left_peak)` | Little-endian 8-byte `total_leaves` prefix prevents cross-size peak-bagging confusion. |
| **Peak Ordering** | Left-to-right (largest power-of-two mountain to smallest) | Matches the binary decomposition of `total_leaves` from MSB to LSB. |
| **Bagging Direction** | Right-to-left | Accumulator starts at the rightmost peak and folds leftward using `BagHash(total_leaves, acc, left_peak)`. |
| **Single Peak** | Returned directly | When `total_leaves` is a power of two (1 peak), the root hash is that peak directly without applying `BagHash`. |
| **Empty Tree** | `BLAKE3("")` = `af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262` | Deterministic root when `total_leaves == 0`. |
| **Index Convention** | 0-based leftmost leaf | Append-only semantics adding leaves on the right. |

## 2. O(log N) Inclusion Proof Format

An inclusion proof attests that `leaf` exists at 0-based `leaf_index` in an MMR of size `total_leaves`:

- `profile`: MUST equal `"AKG-MMR-v2"`.
- `leaf_index`: `u64`, MUST satisfy `leaf_index < total_leaves`.
- `total_leaves`: `u64`, MUST satisfy `total_leaves > 0`.
- `hashes`: `Vec<[u8; 32]>`, sibling hashes bottom-up inside the leaf's mountain followed by all other mountain peaks in left-to-right peak index order.
- `directions`: `Vec<String>`, 1:1 with `hashes`:
  - `"right"` / `"left"` for internal mountain siblings (determined uniquely by the bits of `leaf_index - mountain_start`).
  - `"bag_peak_<i>"` for each other mountain peak `i != target_peak_idx`.

Proof length is strictly `target_height + (peak_count - 1) <= 2 * floor(log2(total_leaves)) = O(log N)`.

## 3. O(log N) M-to-N Consistency Proof Format

A consistency proof attests that an MMR of size `new_size` (`N`) with root `new_root` strictly extends an earlier MMR of size `old_size` (`M <= N`) with root `old_root` without modifying or deleting any of the first `M` leaves:

- `profile`: MUST equal `"AKG-MMR-v2"`.
- `old_size`: `u64` (`M`).
- `new_size`: `u64` (`N`), MUST satisfy `old_size <= new_size`.
- `old_peaks`: `Vec<[u8; 32]>`, all peaks of size `M` left-to-right (empty if `M == 0` or `M == N`).
- `right_siblings`: `Vec<[u8; 32]>`, right-sibling subtree hashes required to fold the trailing peaks of `M` into the enclosing mountain `Q_c` of `N`.
- `new_peaks`: `Vec<[u8; 32]>`, trailing peaks of `N` strictly to the right of `Q_c` (or after common prefix peaks when `M`'s mountains are an exact prefix of `N`'s mountains).

Verification rules:
1. If `M == 0`: all three vectors MUST be empty, `old_root == empty_root()`, and if `N == 0`, `new_root == empty_root()`.
2. If `M == N`: all three vectors MUST be empty and `old_root == new_root`.
3. If `0 < M < N`:
   - `old_peaks.len()` MUST equal `popcount(M)` and `bag_peaks(M, old_peaks) == old_root`.
   - Common leading peaks `0..c` (identical `(start, size)` in `M` and `N`) are copied verbatim.
   - If `c < popcount(M)`, the remaining `old_peaks[c..]` are folded bottom-up with `right_siblings` using `NodeHash` according to the unique bit geometry of `(M, N)` to reconstruct `Q_c`.
   - Concatenating common peaks, optional reconstructed `Q_c`, and `new_peaks` MUST yield `popcount(N)` peaks whose `bag_peaks(N, ...)` equals `new_root`.

Total proof size is at most `3 * (floor(log2(N)) + 1) = O(log N)` hashes.

## 4. Mandatory Input Validation (No-Panic Guarantee)

All verifiers MUST validate untrusted inputs before hashing and return typed errors (never panic):
- Reject profiles other than `"AKG-MMR-v2"`.
- Reject `total_leaves == 0` or `leaf_index >= total_leaves` on inclusion proofs.
- Reject `old_size > new_size` on consistency proofs.
- Enforce upper bounds on proof vector lengths (`<= 128` for inclusion proofs; `<= 64` per vector for consistency proofs).
- Reject mismatched vector lengths, invalid direction strings, out-of-range or duplicate `bag_peak_<i>` indices, and any potential integer overflow.

## 5. ProfileRef Digest

`BLAKE3("AKG-MMR-v2")` = `bc41aa7e27ef8ae51274f5c7ace829c5635e58ddcfcc02d9f7939ad88991143d`
