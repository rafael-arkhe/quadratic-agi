# Arkhe MMR Profile v1 (AKG-MMR-v1)

This document defines the normative parameters for the Arkhe Merkle Mountain Range (MMR) implementation, specifically designed to eliminate ambiguity in trees that are not powers of two.

## Profile Parameters

| Parameter | Value | Justification |
| :--- | :--- | :--- |
| **Domain Separation** | `LeafHash = BLAKE3(0x00 || leaf)`<br>`NodeHash = BLAKE3(0x01 || left || right)`<br>`BagHash = BLAKE3(0x02 || size_prefix || right_peak || acc_left_peaks)` | Strict domain separation between leaves, internal nodes, and bagging hashes. |
| **Bagging Order** | **Right to left** | Peaks are combined iteratively starting from the rightmost peak. |
| **Single Peak** | **Returned directly** | When the tree contains a single peak (power-of-two leaf count), the root hash is that peak directly without applying `BagHash`. |
| **Empty Tree** | `BLAKE3("")` = `af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262` | When `total_leaves == 0`, the deterministic root hash is the 32-byte `BLAKE3` digest of the empty byte slice. |
| **Size Prefix** | **Included** | The total leaf count (as an 8-byte little-endian `u64`) is included in the bagging hash to prevent cross-size confusion. |
| **Index Convention** | **Leftmost leaf is 0** | Append-only convention, adding to the right. |

## ProfileRef Digest
3b40ead9d6cc0d6bee7aa16bd690e504b0b468672c2e8f388238a40de6a79223
