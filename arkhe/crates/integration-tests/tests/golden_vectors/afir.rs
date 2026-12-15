//! Categoria 8: vetores normativos de recibos AFiR assinados com ML-DSA-65 (FIPS 204).

use arkhe_core::canonical::encode_value;

use super::verifier::{
    load_golden_vectors, verify_ml_dsa_65_hex, ArkheVerifier, GoldenVector, NativeVerifier,
    WasmVerifier,
};

pub fn verify_vector(v: &GoldenVector, verifiers: &[(&str, &dyn ArkheVerifier)]) {
    let payload_hex = v.input["payload_hex"].as_str().unwrap();
    let sig_hex = v.input["signature_hex"].as_str().unwrap();
    let pk_hex = v.input["public_key_hex"].as_str().unwrap();
    let ctx_hex = v.input["fips204_context_hex"].as_str().unwrap();
    let expected_valid = v.expected_output["valid"].as_bool().unwrap();

    if let Some(receipt) = v.input.get("receipt") {
        let profile_byte =
            u8::from_str_radix(v.input["profile_byte"].as_str().unwrap(), 16).unwrap();
        let mut recomputed = vec![profile_byte];
        recomputed.extend_from_slice(&encode_value(receipt));
        assert_eq!(hex::encode(&recomputed), payload_hex, "{} payload", v.id);
        let expected_blake3 = v.input["payload_blake3_hex"].as_str().unwrap();
        for (name, verifier) in verifiers {
            assert_eq!(
                verifier.blake3_hash(&recomputed),
                expected_blake3,
                "{name} {} payload_blake3_hex",
                v.id
            );
        }
    }

    let actual_valid = verify_ml_dsa_65_hex(payload_hex, sig_hex, pk_hex, ctx_hex);
    assert_eq!(
        actual_valid, expected_valid,
        "ML-DSA-65 verification mismatch on {}",
        v.id
    );
}

#[test]
fn verify_afir_golden_vectors() {
    let vectors = load_golden_vectors();
    let native = NativeVerifier::new();
    let wasm = WasmVerifier::new();
    let verifiers: [(&str, &dyn ArkheVerifier); 2] = [("Native", &native), ("WASM", &wasm)];

    let mut checked = 0usize;
    for v in &vectors.vectors {
        if v.component == "AFiR Receipt ML-DSA-65" {
            verify_vector(v, &verifiers);
            checked += 1;
        }
    }
    assert_eq!(checked, 4, "Expected 4 AFiR ML-DSA-65 vectors");
}
