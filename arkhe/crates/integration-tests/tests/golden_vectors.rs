//! Harness agregador de conformidade de vetores golden (`golden-vectors-v2`)
//! apoiado nos crates canônicos `arkhe-core`, `arkhe-wormgraph`, `arkhe-mmr` e `arkhe-pqc-core`.
//!
//! Preserva o alvo público `--test golden_vectors` agregando as 10 categorias
//! organizadas em módulos dedicados em `tests/golden_vectors/`:
//! 1. BLAKE3 (`blake3`)
//! 2. GGUF Canonicalization (`gguf`)
//! 3. WormGraph MMR Empty (`mmr`)
//! 4. WormGraph MMR Inclusion (`mmr`)
//! 5. WormGraph MMR Consistency (`mmr`)
//! 6. WormGraph MMR Negative (`mmr`)
//! 7. C2PA Manifest Parsing (`c2pa`)
//! 8. AFiR Receipt ML-DSA-65 (`afir`)
//! 9. TEE Collateral Decision (`tee`)
//! 10. RFC-0002 Conformance (`rfc0002`)

#[path = "golden_vectors/afir.rs"]
mod afir;
#[path = "golden_vectors/blake3.rs"]
mod blake3;
#[path = "golden_vectors/c2pa.rs"]
mod c2pa;
#[path = "golden_vectors/gguf.rs"]
mod gguf;
#[path = "golden_vectors/mmr.rs"]
mod mmr;
#[path = "golden_vectors/rfc0002.rs"]
mod rfc0002;
#[path = "golden_vectors/tee.rs"]
mod tee;
#[path = "golden_vectors/verifier.rs"]
mod verifier;

use verifier::{load_golden_vectors, ArkheVerifier, NativeVerifier, WasmVerifier};

#[test]
fn run_all_39_golden_vectors() {
    let vectors = load_golden_vectors();
    assert_eq!(vectors.version, "golden-vectors-v2");
    assert_eq!(
        vectors.schema.as_deref(),
        Some("https://arkhe.dev/schemas/golden-vectors-v2.json")
    );
    assert_eq!(
        vectors.vectors.len(),
        39,
        "golden_vectors.json must contain all 39 normative v2 vectors"
    );

    let native = NativeVerifier::new();
    let wasm = WasmVerifier::new();
    let verifiers: [(&str, &dyn ArkheVerifier); 2] = [("Native", &native), ("WASM", &wasm)];

    let mut blake3_checked = 0usize;
    let mut gguf_checked = 0usize;
    let mut mmr_empty_checked = 0usize;
    let mut mmr_inclusion_checked = 0usize;
    let mut mmr_consistency_checked = 0usize;
    let mut mmr_negative_checked = 0usize;
    let mut c2pa_checked = 0usize;
    let mut afir_checked = 0usize;
    let mut tee_checked = 0usize;
    let mut rfc0002_checked = 0usize;

    for v in &vectors.vectors {
        match v.component.as_str() {
            "BLAKE3" => {
                blake3::verify_vector(v, &verifiers);
                blake3_checked += 1;
            }
            "GGUF Canonicalization" => {
                gguf::verify_vector(v, &verifiers);
                gguf_checked += 1;
            }
            "WormGraph MMR Empty" => {
                mmr::verify_empty_vector(v, &verifiers);
                mmr_empty_checked += 1;
            }
            "WormGraph MMR" => {
                mmr::verify_inclusion_vector(v, &verifiers);
                mmr_inclusion_checked += 1;
            }
            "WormGraph MMR Consistency" => {
                mmr::verify_consistency_vector(v, &verifiers);
                mmr_consistency_checked += 1;
            }
            "WormGraph MMR Negative" => {
                mmr::verify_negative_vector(v, &verifiers);
                mmr_negative_checked += 1;
            }
            "C2PA Manifest Parsing" => {
                c2pa::verify_vector(v, &verifiers);
                c2pa_checked += 1;
            }
            "AFiR Receipt ML-DSA-65" => {
                afir::verify_vector(v, &verifiers);
                afir_checked += 1;
            }
            "TEE Collateral Decision" => {
                tee::verify_vector(v);
                tee_checked += 1;
            }
            "RFC-0002 Conformance" => {
                rfc0002::verify_vector(v);
                rfc0002_checked += 1;
            }
            other => panic!("Unknown golden vector component: {other}"),
        }
    }

    assert_eq!(blake3_checked, 2, "Expected 2 BLAKE3 vectors");
    assert_eq!(gguf_checked, 1, "Expected 1 GGUF canonicalization vector");
    assert_eq!(
        mmr_empty_checked, 1,
        "Expected 1 empty MMR vector (MMR-000)"
    );
    assert_eq!(mmr_inclusion_checked, 7, "Expected 7 MMR inclusion vectors");
    assert_eq!(
        mmr_consistency_checked, 5,
        "Expected 5 MMR consistency vectors"
    );
    assert_eq!(
        mmr_negative_checked, 4,
        "Expected 4 negative MMR tamper vectors"
    );
    assert_eq!(c2pa_checked, 2, "Expected 2 C2PA manifest parsing vectors");
    assert_eq!(afir_checked, 4, "Expected 4 AFiR ML-DSA-65 vectors");
    assert_eq!(tee_checked, 5, "Expected 5 TEE collateral decision vectors");
    assert_eq!(
        rfc0002_checked, 8,
        "Expected 8 RFC-0002 conformance vectors"
    );
    assert_eq!(
        blake3_checked
            + gguf_checked
            + mmr_empty_checked
            + mmr_inclusion_checked
            + mmr_consistency_checked
            + mmr_negative_checked
            + c2pa_checked
            + afir_checked
            + tee_checked
            + rfc0002_checked,
        39
    );
}
