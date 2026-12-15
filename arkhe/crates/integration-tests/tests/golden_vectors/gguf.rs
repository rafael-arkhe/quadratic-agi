//! Categoria 2: vetores normativos de canonicalização GGUF (`AKG-CBOR-v1`).

use arkhe_core::canonical::decode_canonical;

use super::verifier::{
    load_golden_vectors, ArkheVerifier, GoldenVector, NativeVerifier, WasmVerifier,
};

pub fn verify_vector(v: &GoldenVector, verifiers: &[(&str, &dyn ArkheVerifier)]) {
    let expected_cbor = v.expected_output["canonical_cbor_hex"].as_str().unwrap();
    let expected_hash = v.expected_output["canonical_hash_hex"].as_str().unwrap();
    for (name, verifier) in verifiers {
        let actual_cbor = verifier.canonicalize_gguf(&v.input["metadata"]);
        assert_eq!(
            actual_cbor, expected_cbor,
            "{name} GGUF canonical CBOR failed on {}",
            v.id
        );
        let cbor_bytes = hex::decode(&actual_cbor).unwrap();
        decode_canonical(&cbor_bytes).expect("GGUF canonical CBOR must decode under AKG-CBOR-v1");
        assert_eq!(
            verifier.blake3_hash(&cbor_bytes),
            expected_hash,
            "{name} GGUF canonical hash failed on {}",
            v.id
        );
    }
}

#[test]
fn verify_gguf_golden_vectors() {
    let vectors = load_golden_vectors();
    let native = NativeVerifier::new();
    let wasm = WasmVerifier::new();
    let verifiers: [(&str, &dyn ArkheVerifier); 2] = [("Native", &native), ("WASM", &wasm)];

    let mut checked = 0usize;
    for v in &vectors.vectors {
        if v.component == "GGUF Canonicalization" {
            verify_vector(v, &verifiers);
            checked += 1;
        }
    }
    assert_eq!(checked, 1, "Expected 1 GGUF canonicalization vector");
}
