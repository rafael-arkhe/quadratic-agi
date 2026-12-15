//! Categoria 1: vetores normativos BLAKE3.

use super::verifier::{
    load_golden_vectors, ArkheVerifier, GoldenVector, NativeVerifier, WasmVerifier,
};

pub fn verify_vector(v: &GoldenVector, verifiers: &[(&str, &dyn ArkheVerifier)]) {
    let data_hex = v.input["data_hex"].as_str().unwrap();
    let data = hex::decode(data_hex).unwrap();
    let expected = v.expected_output["hash_hex"].as_str().unwrap();
    for (name, verifier) in verifiers {
        assert_eq!(
            verifier.blake3_hash(&data),
            expected,
            "{name} BLAKE3 failed on {}",
            v.id
        );
    }
}

#[test]
fn verify_blake3_golden_vectors() {
    let vectors = load_golden_vectors();
    let native = NativeVerifier::new();
    let wasm = WasmVerifier::new();
    let verifiers: [(&str, &dyn ArkheVerifier); 2] = [("Native", &native), ("WASM", &wasm)];

    let mut checked = 0usize;
    for v in &vectors.vectors {
        if v.component == "BLAKE3" {
            verify_vector(v, &verifiers);
            checked += 1;
        }
    }
    assert_eq!(checked, 2, "Expected 2 BLAKE3 vectors");
}
