//! Suíte de validação determinística dos 39 vetores dourados (`tests/golden_vectors.json`).
//!
//! Valida todas as 10 categorias normativas (`golden-vectors-v2`) utilizando as
//! APIs canônicas de `arkhe-core` (`encode_value`, `decode_canonical`, `Digest32`),
//! `arkhe-mmr` (`Mmr`, provas de inclusão e consistência) e `fips204::ml_dsa_65`.

use std::fs;
use std::path::PathBuf;

use arkhe_core::canonical::{decode_canonical, encode_value};
use arkhe_core::Digest32;
use arkhe_mmr::{
    verify_consistency_proof, verify_inclusion_proof, ConsistencyProof, InclusionProof, Mmr,
    PROFILE_ID,
};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Verifier as PqcVerifier};
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
struct GoldenVector {
    id: String,
    component: String,
    normative_source: String,
    description: String,
    input: serde_json::Value,
    expected_output: serde_json::Value,
}

#[derive(Debug, Serialize, Deserialize)]
struct GoldenVectorSet {
    #[serde(rename = "$schema")]
    schema: Option<String>,
    version: String,
    generated_by: String,
    vectors: Vec<GoldenVector>,
}

fn decode_hex_32(hex_str: &str) -> Option<[u8; 32]> {
    let bytes = hex::decode(hex_str).ok()?;
    bytes.try_into().ok()
}

fn blake3_hex(data: &[u8]) -> String {
    Digest32::blake3(b"", data).to_hex()
}

fn canonicalize_json(value: &serde_json::Value) -> String {
    hex::encode(encode_value(value))
}

fn canonicalize_c2pa(claim: &serde_json::Value) -> String {
    const REQUIRED_STRING_FIELDS: [&str; 3] = ["instanceID", "signature", "alg"];
    let Some(obj) = claim.as_object() else {
        return String::new();
    };
    let has_valid_generator_info = obj
        .get("claim_generator_info")
        .and_then(|v| v.as_array())
        .is_some_and(|entries| {
            !entries.is_empty()
                && entries.iter().all(|entry| {
                    entry.as_object().is_some_and(|map| {
                        let has_name = map
                            .get("name")
                            .and_then(|v| v.as_str())
                            .is_some_and(|s| !s.is_empty());
                        let version_valid = map
                            .get("version")
                            .is_none_or(|v| v.as_str().is_some_and(|s| !s.is_empty()));
                        has_name && version_valid
                    })
                })
        });
    let has_all_string_fields = REQUIRED_STRING_FIELDS.iter().all(|field| {
        obj.get(*field)
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.is_empty())
    });
    if !has_valid_generator_info || !has_all_string_fields {
        return String::new();
    }
    hex::encode(encode_value(claim))
}

fn mmr_root_only(leaves: &[String]) -> String {
    let mut mmr = Mmr::new();
    for leaf in leaves {
        mmr.append(decode_hex_32(leaf).expect("folha hexadecimal de 32 bytes válida"));
    }
    hex::encode(mmr.root())
}

fn mmr_root_and_proof(leaves: &[String], index: usize) -> (String, Vec<String>, Vec<String>) {
    let mut mmr = Mmr::new();
    for leaf in leaves {
        mmr.append(decode_hex_32(leaf).expect("folha hexadecimal de 32 bytes válida"));
    }
    let root = hex::encode(mmr.root());
    let proof = mmr.generate_proof(index).expect("índice de folha válido");
    assert_eq!(proof.profile, PROFILE_ID);
    (root, proof.hashes_hex(), proof.directions)
}

fn verify_mmr_proof_hex(
    profile: &str,
    leaf_hex: &str,
    leaf_index: u64,
    total_leaves: u64,
    hashes: &[String],
    directions: &[String],
    expected_root_hex: &str,
) -> bool {
    let Some(leaf) = decode_hex_32(leaf_hex) else {
        return false;
    };
    let Some(expected_root) = decode_hex_32(expected_root_hex) else {
        return false;
    };
    let Some(decoded_hashes) = hashes
        .iter()
        .map(|h| decode_hex_32(h))
        .collect::<Option<Vec<_>>>()
    else {
        return false;
    };
    let proof = InclusionProof {
        profile: profile.to_string(),
        leaf_index,
        total_leaves,
        hashes: decoded_hashes,
        directions: directions.to_vec(),
    };
    verify_inclusion_proof(&leaf, &proof, &expected_root)
}

fn mmr_consistency(
    leaves: &[String],
    old_size: usize,
) -> (String, String, Vec<String>, Vec<String>, Vec<String>) {
    let mut mmr = Mmr::new();
    let mut old_root = mmr.root();
    for (idx, leaf) in leaves.iter().enumerate() {
        mmr.append(decode_hex_32(leaf).expect("folha hexadecimal de 32 bytes válida"));
        if idx + 1 == old_size {
            old_root = mmr.root();
        }
    }
    let new_root = mmr.root();
    let proof = mmr
        .generate_consistency_proof(old_size)
        .expect("intervalo de consistência válido");
    assert_eq!(proof.profile, PROFILE_ID);
    (
        hex::encode(old_root),
        hex::encode(new_root),
        proof.old_peaks_hex(),
        proof.right_siblings_hex(),
        proof.new_peaks_hex(),
    )
}

#[allow(clippy::too_many_arguments)]
fn verify_mmr_consistency_hex(
    profile: &str,
    old_size: u64,
    new_size: u64,
    old_root_hex: &str,
    new_root_hex: &str,
    old_peaks: &[String],
    right_siblings: &[String],
    new_peaks: &[String],
) -> bool {
    let Some(old_root) = decode_hex_32(old_root_hex) else {
        return false;
    };
    let Some(new_root) = decode_hex_32(new_root_hex) else {
        return false;
    };
    let Some(old_peaks) = old_peaks
        .iter()
        .map(|h| decode_hex_32(h))
        .collect::<Option<Vec<_>>>()
    else {
        return false;
    };
    let Some(right_siblings) = right_siblings
        .iter()
        .map(|h| decode_hex_32(h))
        .collect::<Option<Vec<_>>>()
    else {
        return false;
    };
    let Some(new_peaks) = new_peaks
        .iter()
        .map(|h| decode_hex_32(h))
        .collect::<Option<Vec<_>>>()
    else {
        return false;
    };
    let proof = ConsistencyProof {
        profile: profile.to_string(),
        old_size,
        new_size,
        old_peaks,
        right_siblings,
        new_peaks,
    };
    verify_consistency_proof(&old_root, &new_root, &proof)
}

fn verify_ml_dsa_65_hex(payload_hex: &str, sig_hex: &str, pk_hex: &str, ctx_hex: &str) -> bool {
    let Ok(payload) = hex::decode(payload_hex) else {
        return false;
    };
    let Ok(ctx) = hex::decode(ctx_hex) else {
        return false;
    };
    let Ok(pk_vec) = hex::decode(pk_hex) else {
        return false;
    };
    let Ok(sig_vec) = hex::decode(sig_hex) else {
        return false;
    };
    let Ok(pk_arr): Result<[u8; ml_dsa_65::PK_LEN], _> = pk_vec.try_into() else {
        return false;
    };
    let Ok(sig_arr): Result<[u8; ml_dsa_65::SIG_LEN], _> = sig_vec.try_into() else {
        return false;
    };
    let Ok(pk) = ml_dsa_65::PublicKey::try_from_bytes(pk_arr) else {
        return false;
    };
    pk.verify(&payload, &sig_arr, &ctx)
}

fn load_golden_vectors() -> GoldenVectorSet {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let path = manifest_dir.join("../../../tests/golden_vectors.json");
    let json_data = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("falha ao ler golden_vectors.json em {path:?}: {e}"));
    assert!(
        !json_data.is_empty(),
        "golden_vectors.json não pode estar vazio"
    );
    serde_json::from_str(&json_data).expect("falha ao interpretar golden_vectors.json")
}

fn json_str_array(val: &serde_json::Value) -> Vec<String> {
    val.as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_string())
        .collect()
}

/// Avalia a política de decisão de colateral TEE conforme a invariante TEE-03
/// e o padrão fail-closed em `StaleCache`.
fn evaluate_tee_collateral_decision(
    pccs_available: bool,
    cache_present: bool,
    cache_age_secs: Option<u64>,
    ttl_secs: u64,
    policy: &str,
) -> (
    bool,
    Option<&'static str>,
    Option<bool>,
    Option<&'static str>,
) {
    if pccs_available {
        return (true, Some("Fresh"), Some(false), None);
    }
    if !cache_present {
        return (false, None, None, Some("NoCollateralAvailable"));
    }
    let age = cache_age_secs.expect("cache_present implica cache_age_secs");
    if age <= ttl_secs {
        // TEE-03: cache local nunca é Fresh e sempre é degradado.
        return (true, Some("LocalCache"), Some(true), None);
    }
    match policy {
        "FailClosedOnStale" => (false, None, None, Some("StaleCollateralRejected")),
        "AllowStaleDegraded" => (true, Some("StaleCache"), Some(true), None),
        other => panic!("política TEE desconhecida: {other}"),
    }
}

#[test]
fn run_all_39_golden_vectors_canonical() {
    let vectors = load_golden_vectors();
    assert_eq!(vectors.version, "golden-vectors-v2");
    assert_eq!(
        vectors.schema.as_deref(),
        Some("https://arkhe.dev/schemas/golden-vectors-v2.json")
    );
    assert_eq!(
        vectors.vectors.len(),
        39,
        "golden_vectors.json deve conter todos os 39 vetores normativos v2"
    );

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
                let data_hex = v.input["data_hex"].as_str().unwrap();
                let data = hex::decode(data_hex).unwrap();
                let expected = v.expected_output["hash_hex"].as_str().unwrap();
                assert_eq!(blake3_hex(&data), expected, "BLAKE3 falhou em {}", v.id);
                blake3_checked += 1;
            }
            "GGUF Canonicalization" => {
                let expected_cbor = v.expected_output["canonical_cbor_hex"].as_str().unwrap();
                let expected_hash = v.expected_output["canonical_hash_hex"].as_str().unwrap();
                let actual_cbor = canonicalize_json(&v.input["metadata"]);
                assert_eq!(
                    actual_cbor, expected_cbor,
                    "CBOR canônico GGUF falhou em {}",
                    v.id
                );
                let cbor_bytes = hex::decode(&actual_cbor).unwrap();
                decode_canonical(&cbor_bytes)
                    .expect("CBOR canônico GGUF deve decodificar em AKG-CBOR-v1");
                assert_eq!(
                    blake3_hex(&cbor_bytes),
                    expected_hash,
                    "hash canônico GGUF falhou em {}",
                    v.id
                );
                gguf_checked += 1;
            }
            "WormGraph MMR Empty" => {
                let leaves = json_str_array(&v.input["leaves"]);
                let expected_root = v.expected_output["root_hash_hex"].as_str().unwrap();
                assert_eq!(
                    mmr_root_only(&leaves),
                    expected_root,
                    "raiz MMR vazia falhou em {}",
                    v.id
                );
                mmr_empty_checked += 1;
            }
            "WormGraph MMR" => {
                let leaves = json_str_array(&v.input["leaves"]);
                let index = v.input["target_index"].as_u64().unwrap() as usize;
                let profile = v.expected_output["profile"].as_str().unwrap();
                let expected_root = v.expected_output["root_hash_hex"].as_str().unwrap();
                let expected_hashes = json_str_array(&v.expected_output["inclusion_proof_hashes"]);
                let expected_dirs =
                    json_str_array(&v.expected_output["inclusion_proof_directions"]);
                let mut tampered_leaf =
                    decode_hex_32(&leaves[index]).expect("folha hexadecimal de 32 bytes válida");
                tampered_leaf[0] ^= 0x01;
                let tampered_leaf_hex = hex::encode(tampered_leaf);

                let (actual_root, actual_hashes, actual_dirs) = mmr_root_and_proof(&leaves, index);
                assert_eq!(actual_root, expected_root, "raiz MMR falhou em {}", v.id);
                assert_eq!(
                    actual_hashes, expected_hashes,
                    "hashes de prova MMR falharam em {}",
                    v.id
                );
                assert_eq!(
                    actual_dirs, expected_dirs,
                    "direções de prova MMR falharam em {}",
                    v.id
                );
                assert!(
                    verify_mmr_proof_hex(
                        profile,
                        &leaves[index],
                        index as u64,
                        leaves.len() as u64,
                        &actual_hashes,
                        &actual_dirs,
                        &actual_root,
                    ),
                    "verificação de prova de inclusão MMR falhou em {}",
                    v.id
                );
                // Verificação negativa: folha adulterada deve falhar (fail-closed).
                assert!(
                    !verify_mmr_proof_hex(
                        profile,
                        &tampered_leaf_hex,
                        index as u64,
                        leaves.len() as u64,
                        &actual_hashes,
                        &actual_dirs,
                        &actual_root,
                    ),
                    "verificador MMR aceitou folha adulterada em {}",
                    v.id
                );
                mmr_inclusion_checked += 1;
            }
            "WormGraph MMR Consistency" => {
                let leaves = json_str_array(&v.input["leaves"]);
                let old_size = v.input["old_size"].as_u64().unwrap();
                let new_size = v.input["new_size"].as_u64().unwrap();
                let profile = v.expected_output["profile"].as_str().unwrap();
                let expected_old_root = v.expected_output["old_root_hex"].as_str().unwrap();
                let expected_new_root = v.expected_output["new_root_hex"].as_str().unwrap();
                let expected_old_peaks = json_str_array(&v.expected_output["old_peaks"]);
                let expected_right_sibs = json_str_array(&v.expected_output["right_siblings"]);
                let expected_new_peaks = json_str_array(&v.expected_output["new_peaks"]);

                let (old_root, new_root, old_peaks, right_sibs, new_peaks) =
                    mmr_consistency(&leaves, old_size as usize);
                assert_eq!(old_root, expected_old_root, "old_root divergiu em {}", v.id);
                assert_eq!(new_root, expected_new_root, "new_root divergiu em {}", v.id);
                assert_eq!(
                    old_peaks, expected_old_peaks,
                    "old_peaks divergiu em {}",
                    v.id
                );
                assert_eq!(
                    right_sibs, expected_right_sibs,
                    "right_siblings divergiu em {}",
                    v.id
                );
                assert_eq!(
                    new_peaks, expected_new_peaks,
                    "new_peaks divergiu em {}",
                    v.id
                );
                assert!(
                    verify_mmr_consistency_hex(
                        profile,
                        old_size,
                        new_size,
                        &old_root,
                        &new_root,
                        &old_peaks,
                        &right_sibs,
                        &new_peaks,
                    ),
                    "verificação de consistência MMR falhou em {}",
                    v.id
                );
                mmr_consistency_checked += 1;
            }
            "WormGraph MMR Negative" => {
                let expected_valid = v.expected_output["valid"].as_bool().unwrap();
                assert!(!expected_valid, "vetor negativo deve esperar valid=false");
                let kind = v.input["kind"].as_str().unwrap();
                let profile = v.input["profile"].as_str().unwrap();

                let actual = match kind {
                    "inclusion" => verify_mmr_proof_hex(
                        profile,
                        v.input["leaf_hex"].as_str().unwrap(),
                        v.input["leaf_index"].as_u64().unwrap(),
                        v.input["total_leaves"].as_u64().unwrap(),
                        &json_str_array(&v.input["hashes"]),
                        &json_str_array(&v.input["directions"]),
                        v.input["expected_root_hex"].as_str().unwrap(),
                    ),
                    "consistency" => verify_mmr_consistency_hex(
                        profile,
                        v.input["old_size"].as_u64().unwrap(),
                        v.input["new_size"].as_u64().unwrap(),
                        v.input["old_root_hex"].as_str().unwrap(),
                        v.input["new_root_hex"].as_str().unwrap(),
                        &json_str_array(&v.input["old_peaks"]),
                        &json_str_array(&v.input["right_siblings"]),
                        &json_str_array(&v.input["new_peaks"]),
                    ),
                    other => panic!("tipo de vetor negativo desconhecido: {other}"),
                };
                assert!(
                    !actual,
                    "verificador MMR aceitou indevidamente vetor negativo {}",
                    v.id
                );
                mmr_negative_checked += 1;
            }
            "C2PA Manifest Parsing" => {
                let expected = v.expected_output["canonical_cbor_hex"]
                    .as_str()
                    .unwrap_or("");
                let expected_hash = v.expected_output["claim_hash_hex"].as_str().unwrap_or("");
                let result = canonicalize_c2pa(&v.input["claim_json"]);
                if v.id == "C2PA-NEG-001" {
                    assert_eq!(result, "", "teste negativo C2PA falhou em {}", v.id);
                } else {
                    assert_eq!(result, expected, "CBOR canônico C2PA falhou em {}", v.id);
                    let claim_bytes = hex::decode(&result).unwrap();
                    decode_canonical(&claim_bytes)
                        .expect("CBOR canônico C2PA deve decodificar em AKG-CBOR-v1");
                    assert_eq!(
                        blake3_hex(&claim_bytes),
                        expected_hash,
                        "hash C2PA falhou em {}",
                        v.id
                    );
                }
                c2pa_checked += 1;
            }
            "AFiR Receipt ML-DSA-65" => {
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
                    assert_eq!(
                        blake3_hex(&recomputed),
                        v.input["payload_blake3_hex"].as_str().unwrap(),
                        "{} payload_blake3_hex",
                        v.id
                    );
                }

                let actual_valid = verify_ml_dsa_65_hex(payload_hex, sig_hex, pk_hex, ctx_hex);
                assert_eq!(
                    actual_valid, expected_valid,
                    "verificação ML-DSA-65 divergiu em {}",
                    v.id
                );
                afir_checked += 1;
            }
            "TEE Collateral Decision" => {
                let pccs = v.input["pccs_available"].as_bool().unwrap();
                let cache_present = v.input["cache_present"].as_bool().unwrap();
                let cache_age = v.input["cache_age_secs"].as_u64();
                let ttl_secs = v.input["ttl_secs"].as_u64().unwrap();
                let policy = v.input["policy"].as_str().unwrap();

                let (accepted, validity, degraded, error) = evaluate_tee_collateral_decision(
                    pccs,
                    cache_present,
                    cache_age,
                    ttl_secs,
                    policy,
                );
                assert_eq!(
                    accepted,
                    v.expected_output["accepted"].as_bool().unwrap(),
                    "{} accepted",
                    v.id
                );
                assert_eq!(
                    validity,
                    v.expected_output["validity"].as_str(),
                    "{} validity",
                    v.id
                );
                assert_eq!(
                    degraded,
                    v.expected_output["degraded"].as_bool(),
                    "{} degraded",
                    v.id
                );
                assert_eq!(error, v.expected_output["error"].as_str(), "{} error", v.id);
                // Invariante TEE-03: colateral fora do PCCS nunca é Fresh.
                if !pccs && accepted {
                    assert_ne!(validity, Some("Fresh"));
                    assert_eq!(degraded, Some(true));
                }
                tee_checked += 1;
            }
            "RFC-0002 Conformance" => {
                let case = v.input["case"].as_str().unwrap();
                match case {
                    "DOM-001" => {
                        let sample_body =
                            hex::decode(v.input["sample_body_cbor_hex"].as_str().unwrap()).unwrap();
                        let separators = v.expected_output["separators"].as_object().unwrap();
                        assert_eq!(separators.len(), 8);
                        for (name, spec) in separators {
                            let raw = hex::decode(spec["hex"].as_str().unwrap()).unwrap();
                            assert_eq!(
                                raw.len() as u64,
                                spec["byte_len"].as_u64().unwrap(),
                                "comprimento do domínio {name}"
                            );
                            let mut combined = raw;
                            combined.extend_from_slice(&sample_body);
                            assert_eq!(
                                blake3_hex(&combined),
                                spec["sample_blake3_hex"].as_str().unwrap(),
                                "digest BLAKE3 do domínio {name}"
                            );
                        }
                    }
                    "C01" | "C02" => {
                        let sig_valid = verify_ml_dsa_65_hex(
                            v.input["signing_payload_hex"].as_str().unwrap(),
                            v.input["signature_hex"].as_str().unwrap(),
                            v.input["public_key_hex"].as_str().unwrap(),
                            v.input["fips204_context_hex"].as_str().unwrap(),
                        );
                        assert_eq!(
                            sig_valid,
                            v.expected_output["signature_valid"].as_bool().unwrap(),
                            "{} signature_valid",
                            v.id
                        );
                        let decision = if sig_valid {
                            "VALID"
                        } else {
                            "SIGNATURE_INVALID"
                        };
                        assert_eq!(decision, v.expected_output["decision"].as_str().unwrap());
                    }
                    "C04" => {
                        let same = v.input["author"] == v.input["verifier"];
                        let decision = if same { "REJECTED" } else { "VALID" };
                        assert_eq!(decision, v.expected_output["decision"].as_str().unwrap());
                    }
                    "C07" => {
                        let verified_at = v.input["verified_at"].as_u64().unwrap();
                        let max_age = v.input["max_age_secs"].as_u64().unwrap();
                        let now = v.input["now"].as_u64().unwrap();
                        let decision = if now > verified_at + max_age {
                            "INSUFFICIENT"
                        } else {
                            "SUFFICIENT"
                        };
                        assert_eq!(decision, v.expected_output["decision"].as_str().unwrap());
                    }
                    "C16" => {
                        let env = v.input["environment"].as_str().unwrap();
                        let cls = v.input["evidence_class"].as_str().unwrap();
                        let decision = if env == "production" && cls == "bootstrap" {
                            "REJECTED"
                        } else {
                            "ALLOWED"
                        };
                        assert_eq!(decision, v.expected_output["decision"].as_str().unwrap());
                    }
                    "C20" => {
                        let records = v.input["records"].as_array().unwrap();
                        let has_certified = records
                            .iter()
                            .any(|r| r["status"] == "CERTIFIED" && r["signature_valid"] == true);
                        let has_falsified = records
                            .iter()
                            .any(|r| r["status"] == "FALSIFIED" && r["signature_valid"] == true);
                        let has_rule = !v.input["resolution_rule"].is_null();
                        let decision = if has_certified && has_falsified && !has_rule {
                            "DISPUTED"
                        } else {
                            "RESOLVED"
                        };
                        assert_eq!(decision, v.expected_output["decision"].as_str().unwrap());
                    }
                    "C21" => {
                        let cert = &v.input["certified_record"];
                        let fals = &v.input["falsified_record"];
                        let cert_ok = verify_ml_dsa_65_hex(
                            cert["signing_payload_hex"].as_str().unwrap(),
                            cert["signature_hex"].as_str().unwrap(),
                            cert["public_key_hex"].as_str().unwrap(),
                            cert["fips204_context_hex"].as_str().unwrap(),
                        );
                        let fals_ok = verify_ml_dsa_65_hex(
                            fals["signing_payload_hex"].as_str().unwrap(),
                            fals["signature_hex"].as_str().unwrap(),
                            fals["public_key_hex"].as_str().unwrap(),
                            fals["fips204_context_hex"].as_str().unwrap(),
                        );
                        assert!(cert_ok);
                        assert!(!fals_ok);
                        let discarded = u64::from(!cert_ok) + u64::from(!fals_ok);
                        assert_eq!(
                            discarded,
                            v.expected_output["discarded_invalid_records"]
                                .as_u64()
                                .unwrap()
                        );
                        assert_eq!("CERTIFIED", v.expected_output["decision"].as_str().unwrap());
                    }
                    other => panic!("caso RFC-0002 desconhecido: {other}"),
                }
                rfc0002_checked += 1;
            }
            other => panic!("componente desconhecido em golden_vectors.json: {other}"),
        }
    }

    assert_eq!(mmr_empty_checked, 1, "esperado 1 vetor MMR vazio (MMR-000)");
    assert_eq!(
        mmr_inclusion_checked, 7,
        "esperados 7 vetores de inclusão MMR"
    );
    assert_eq!(
        mmr_consistency_checked, 5,
        "esperados 5 vetores de consistência MMR"
    );
    assert_eq!(
        mmr_negative_checked, 4,
        "esperados 4 vetores negativos de adulteração MMR"
    );
    assert_eq!(afir_checked, 4, "esperados 4 vetores AFiR ML-DSA-65");
    assert_eq!(
        tee_checked, 5,
        "esperados 5 vetores de decisão de colateral TEE"
    );
    assert_eq!(
        rfc0002_checked, 8,
        "esperados 8 vetores de conformidade RFC-0002"
    );
    assert!(blake3_checked > 0, "esperado ao menos 1 vetor BLAKE3");
    assert!(gguf_checked > 0, "esperado ao menos 1 vetor GGUF");
    assert!(c2pa_checked > 0, "esperado ao menos 1 vetor C2PA");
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
        39,
        "todos os 39 vetores devem ser validados"
    );
}

#[test]
fn c2pa_rejects_non_array_claim_generator_info() {
    let legacy_claim = serde_json::json!({
        "claim_generator_info": "arkhe-signer/1.0",
        "instanceID": "xmp:iid:legacy-001",
        "signature": "c2pa.signature",
        "alg": "es256"
    });
    assert_eq!(
        canonicalize_c2pa(&legacy_claim),
        "",
        "C2PA 2.3 exige que claim_generator_info seja um array não vazio de objetos"
    );
}

#[test]
fn mmr_consistency_proofs_across_golden_vector_prefixes() {
    let vectors = load_golden_vectors();
    let mut snapshots: Vec<(usize, [u8; 32])> = Vec::new();
    let mut full_leaves: Vec<[u8; 32]> = Vec::new();

    for v in &vectors.vectors {
        if v.component == "WormGraph MMR" {
            let leaves: Vec<[u8; 32]> = v.input["leaves"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| decode_hex_32(s.as_str().unwrap()).expect("folha de 32 bytes válida"))
                .collect();
            let root = decode_hex_32(v.expected_output["root_hash_hex"].as_str().unwrap())
                .expect("raiz de 32 bytes válida");
            if leaves.len() > full_leaves.len() {
                full_leaves = leaves.clone();
            }
            snapshots.push((leaves.len(), root));
        }
    }

    let mut mmr = Mmr::new();
    for leaf in &full_leaves {
        mmr.append(*leaf);
    }
    let final_root = mmr.root();

    for &(old_size, old_root) in &snapshots {
        let proof = mmr
            .generate_consistency_proof(old_size)
            .expect("prova de consistência para prefixo dos vetores dourados");
        assert!(
            verify_consistency_proof(&old_root, &final_root, &proof),
            "prova de consistência offline falhou para prefixo size={old_size}"
        );
    }
}
