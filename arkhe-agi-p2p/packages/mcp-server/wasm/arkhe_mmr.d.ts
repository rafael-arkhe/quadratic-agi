/* tslint:disable */
/* eslint-disable */

/**
 * Computes the `AKG-MMR-v2` root hash from a JSON array of 64-char hex leaf strings.
 */
export function compute_mmr_root_json(leaves_hex_json: string): string;

/**
 * Generates an `AKG-MMR-v2` M-to-N consistency proof JSON from a JSON array of 64-char hex leaves.
 */
export function mmr_consistency_proof_json(leaves_hex_json: string, old_size: number): string;

/**
 * Computes the `AKG-MMR-v2` root and O(log N) inclusion proof for `target_index`
 * from a JSON array of 64-char hex leaf strings.
 */
export function mmr_root_and_proof_json(leaves_hex_json: string, target_index: number): string;

/**
 * Verifies a serialized `AKG-MMR-v2` consistency proof JSON against `old_root_hex` and `new_root_hex`.
 * Never panics on untrusted input.
 */
export function verify_consistency_proof_json(old_root_hex: string, new_root_hex: string, proof_json: string): boolean;

/**
 * Verifies a serialized `AKG-MMR-v2` inclusion proof JSON against a hex leaf and hex root.
 *
 * Accepts proof hashes encoded either as 64-char hex strings or 32-byte integer arrays
 * (matching `Digest32` serde JSON representation). Rejects unversioned or mismatched profiles
 * and never panics on untrusted input.
 */
export function verify_inclusion_proof_json(leaf_hex: string, proof_json: string, expected_root_hex: string): boolean;
