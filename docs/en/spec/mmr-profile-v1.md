# Arkhe MMR Profile v1 (AKG-MMR-v1) — SUPERSEDED

Language: [Português (referência)](../../pt-br/spec/mmr-profile-v1.md) | English (reference mirror)

> **Status: SUPERSEDED.** This document is superseded by [`spec/mmr-profile-v2.md`](../../../spec/mmr-profile-v2.md) (**`AKG-MMR-v2`**), which freezes the single canonical specification for leaves, internal nodes, right-to-left peak bagging, O(log N) inclusion proofs, O(log N) M-to-N consistency proofs, and strict no-panic input validation across all native, mobile, and WASM stacks.
>
> All verifiers MUST require `profile == "AKG-MMR-v2"` and reject legacy `AKG-MMR-v1` or unversioned proofs.

## Historical Reference (`AKG-MMR-v1`)

| Parameter | Value |
| :--- | :--- |
| **Domain Separation** | `LeafHash = BLAKE3(0x00 \|\| leaf)`<br>`NodeHash = BLAKE3(0x01 \|\| left \|\| right)`<br>`BagHash = BLAKE3(0x02 \|\| size_prefix \|\| right_peak \|\| acc_left_peaks)` |
| **Bagging Order** | Right to left |
| **Single Peak** | Returned directly |
| **Empty Tree** | `BLAKE3("")` = `af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262` |
| **Size Prefix** | Included (`u64` little-endian) |
| **Index Convention** | Leftmost leaf is 0 |
| **Historical ProfileRef Digest** | `3b40ead9d6cc0d6bee7aa16bd690e504b0b468672c2e8f388238a40de6a79223` |
