//! Categoria 7: vetores normativos de parsing de manifestos C2PA.

use arkhe_core::canonical::decode_canonical;

use super::verifier::{
    load_golden_vectors, ArkheVerifier, GoldenVector, NativeVerifier, WasmVerifier,
};

pub fn verify_vector(v: &GoldenVector, verifiers: &[(&str, &dyn ArkheVerifier)]) {
    let expected = v.expected_output["canonical_cbor_hex"]
        .as_str()
        .unwrap_or("");
    let expected_hash = v.expected_output["claim_hash_hex"].as_str().unwrap_or("");
    for (name, verifier) in verifiers {
        let result = verifier.canonicalize_c2pa(&v.input["claim_json"]);
        if v.id == "C2PA-NEG-001" {
            assert_eq!(result, "", "{name} C2PA negative test failed on {}", v.id);
        } else {
            assert_eq!(result, expected, "{name} C2PA failed on {}", v.id);
            let claim_bytes = hex::decode(&result).unwrap();
            decode_canonical(&claim_bytes)
                .expect("C2PA canonical CBOR must decode under AKG-CBOR-v1");
            assert_eq!(
                verifier.blake3_hash(&claim_bytes),
                expected_hash,
                "{name} C2PA hash failed on {}",
                v.id
            );
        }
    }
}

#[test]
fn verify_c2pa_golden_vectors() {
    let vectors = load_golden_vectors();
    let native = NativeVerifier::new();
    let wasm = WasmVerifier::new();
    let verifiers: [(&str, &dyn ArkheVerifier); 2] = [("Native", &native), ("WASM", &wasm)];

    let mut checked = 0usize;
    for v in &vectors.vectors {
        if v.component == "C2PA Manifest Parsing" {
            verify_vector(v, &verifiers);
            checked += 1;
        }
    }
    assert_eq!(checked, 2, "Expected 2 C2PA manifest parsing vectors");
}

#[test]
fn c2pa_rejects_non_array_claim_generator_info() {
    let native = NativeVerifier::new();
    let wasm = WasmVerifier::new();
    let verifiers: [(&str, &dyn ArkheVerifier); 2] = [("Native", &native), ("WASM", &wasm)];
    let legacy_claim = serde_json::json!({
        "claim_generator_info": "arkhe-signer/1.0",
        "instanceID": "xmp:iid:legacy-001",
        "signature": "c2pa.signature",
        "alg": "es256"
    });
    for (name, verifier) in verifiers {
        assert_eq!(
            verifier.canonicalize_c2pa(&legacy_claim),
            "",
            "{name}: C2PA 2.3 requires claim_generator_info to be a non-empty array of objects"
        );
    }
}
