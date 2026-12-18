//! Executor unificado de testes de conformidade para todos os vetores registrados
//! em `tests/vectors/index.json` (esquema v2).
//!
//! Valida todos os domínios sobre as APIs canônicas de `arkhe-core`, `arkhe-mmr`
//! e `fips204`, agregando falhas por domínio em vez de abortar no primeiro erro.

use arkhe_core::canonical::encode_value;
use arkhe_core::Digest32;
use arkhe_mmr::{
    empty_root, verify_consistency_proof, verify_inclusion_proof, ConsistencyProof, InclusionProof,
    Mmr, PROFILE_ID,
};
use arkhe_verify_primitives::Fips204Context;
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Verifier};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

const EXPECTED_DOMAINS: &[&str] = &[
    "blake3",
    "gguf_cbor",
    "wormgraph_mmr",
    "c2pa_manifest",
    "afir_mldsa65",
    "tee_collateral",
    "rfc0002_conformance",
];

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("raiz do repositório quadratic-agi")
}

#[derive(Deserialize)]
struct IndexManifestEntry {
    domain: String,
    path: String,
    vector_count: usize,
    sha256: String,
}

#[derive(Deserialize)]
struct Fips204ContextEntry {
    id: String,
    ascii: String,
    fips204_context_hex: String,
}

#[derive(Deserialize)]
struct VectorIndex {
    schema_version: u32,
    generator: String,
    unified_entrypoint: String,
    fips204_contexts: Vec<Fips204ContextEntry>,
    manifests: Vec<IndexManifestEntry>,
}

fn validate_index_entrypoint(root: &Path, field: &str, value: &str, errors: &mut Vec<String>) {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        errors.push(format!(
            "campo '{field}' em tests/vectors/index.json não pode estar vazio"
        ));
        return;
    }
    if trimmed.starts_with("scripts/") && trimmed.ends_with(".py") {
        let local_path = root.join(trimmed);
        if !local_path.is_file() {
            errors.push(format!(
                "campo '{field}' em tests/vectors/index.json aponta para gerador local inexistente: {trimmed}"
            ));
        }
    }
}

fn sha256_file_hex(path: &Path) -> Result<String, String> {
    let bytes = fs::read(path).map_err(|e| format!("falha ao ler {}: {e}", path.display()))?;
    Ok(hex::encode(Sha256::digest(&bytes)))
}

fn decode_hex_32(hex_str: &str, label: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(hex_str).map_err(|e| format!("hex inválido em {label}: {e}"))?;
    bytes
        .try_into()
        .map_err(|v: Vec<u8>| format!("{label} deve ter 32 bytes, recebeu {}", v.len()))
}

fn contains_float(value: &Value) -> bool {
    match value {
        Value::Number(n) => n.as_u64().is_none() && n.as_i64().is_none(),
        Value::Array(items) => items.iter().any(contains_float),
        Value::Object(map) => map.values().any(contains_float),
        _ => false,
    }
}

fn encode_akg_cbor_checked(value: &Value) -> Result<Vec<u8>, &'static str> {
    if contains_float(value) {
        return Err("float_forbidden");
    }
    Ok(encode_value(value))
}

fn verify_mldsa65_raw(
    pk_hex: &str,
    msg: &[u8],
    sig_hex: &str,
    ctx_hex: &str,
    label: &str,
) -> Result<bool, String> {
    let ctx = hex::decode(ctx_hex)
        .map_err(|e| format!("fips204_context_hex inválido em {label}: {e}"))?;
    let pk_bytes: [u8; ml_dsa_65::PK_LEN] = hex::decode(pk_hex)
        .map_err(|e| format!("public_key_hex inválido em {label}: {e}"))?
        .try_into()
        .map_err(|v: Vec<u8>| {
            format!("tamanho de chave pública inválido em {label}: {}", v.len())
        })?;
    let sig_bytes: [u8; ml_dsa_65::SIG_LEN] = hex::decode(sig_hex)
        .map_err(|e| format!("signature_hex inválido em {label}: {e}"))?
        .try_into()
        .map_err(|v: Vec<u8>| format!("tamanho de assinatura inválido em {label}: {}", v.len()))?;
    let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_bytes)
        .map_err(|e| format!("chave pública ML-DSA-65 malformada em {label}: {e}"))?;
    Ok(pk.verify(msg, &sig_bytes, &ctx))
}

fn verify_blake3_domain(vectors: &[Value], errors: &mut Vec<String>) {
    for vec in vectors {
        let id = vec["id"].as_str().unwrap_or("<sem-id>");
        let Some(data_hex) = vec["input"]["data_hex"].as_str() else {
            errors.push(format!("{id}: campo input.data_hex ausente"));
            continue;
        };
        let Some(expected_hex) = vec["expected_output"]["hash_hex"].as_str() else {
            errors.push(format!("{id}: campo expected_output.hash_hex ausente"));
            continue;
        };
        let data = match hex::decode(data_hex) {
            Ok(d) => d,
            Err(e) => {
                errors.push(format!("{id}: data_hex inválido: {e}"));
                continue;
            }
        };
        let actual_hex = Digest32::blake3(b"", &data).to_hex();
        if actual_hex != expected_hex {
            errors.push(format!(
                "{id}: digest BLAKE3 divergente (esperado {expected_hex}, obtido {actual_hex})"
            ));
        }
        // Asserção negativa: entrada adulterada não pode produzir o mesmo digest.
        let mut tampered = data;
        tampered.push(0xFF);
        if Digest32::blake3(b"", &tampered).to_hex() == expected_hex {
            errors.push(format!(
                "{id}: entrada adulterada colidiu com digest esperado"
            ));
        }
    }
}

fn verify_gguf_cbor_domain(vectors: &[Value], errors: &mut Vec<String>) {
    for vec in vectors {
        let id = vec["id"].as_str().unwrap_or("<sem-id>");
        let metadata = &vec["input"]["metadata"];
        let expected = &vec["expected_output"];

        if expected.get("valid").and_then(Value::as_bool) == Some(false) {
            match encode_akg_cbor_checked(metadata) {
                Ok(_) => errors.push(format!(
                    "{id}: entrada inválida com float deveria ser rejeitada"
                )),
                Err(code) => {
                    if let Some(exp_err) = expected.get("error").and_then(Value::as_str) {
                        if code != exp_err {
                            errors.push(format!(
                                "{id}: código de erro divergente (esperado {exp_err}, obtido {code})"
                            ));
                        }
                    }
                }
            }
            continue;
        }

        let encoded = match encode_akg_cbor_checked(metadata) {
            Ok(bytes) => bytes,
            Err(e) => {
                errors.push(format!("{id}: falha ao codificar AKG-CBOR-v1: {e}"));
                continue;
            }
        };
        let encoded_hex = hex::encode(&encoded);
        let expected_cbor = expected["canonical_cbor_hex"].as_str().unwrap_or("");
        if encoded_hex != expected_cbor {
            errors.push(format!(
                "{id}: CBOR canônico divergente (esperado {expected_cbor}, obtido {encoded_hex})"
            ));
        }
        let actual_hash = Digest32::blake3(b"", &encoded).to_hex();
        let expected_hash = expected["canonical_hash_hex"].as_str().unwrap_or("");
        if actual_hash != expected_hash {
            errors.push(format!(
                "{id}: hash BLAKE3 do CBOR divergente (esperado {expected_hash}, obtido {actual_hash})"
            ));
        }
    }
}

fn verify_wormgraph_mmr_domain(vectors: &[Value], errors: &mut Vec<String>) {
    for vec in vectors {
        let id = vec["id"].as_str().unwrap_or("<sem-id>");
        let component = vec["component"].as_str().unwrap_or("");
        let input = &vec["input"];
        let expected = &vec["expected_output"];

        match component {
            "WormGraph MMR Empty" => {
                let mmr = Mmr::new();
                let root_hex = hex::encode(mmr.root());
                let empty_hex = hex::encode(empty_root());
                let exp_hex = expected["root_hash_hex"].as_str().unwrap_or("");
                if root_hex != exp_hex || empty_hex != exp_hex {
                    errors.push(format!(
                        "{id}: raiz MMR vazia divergente (esperado {exp_hex}, obtido {root_hex})"
                    ));
                }
            }
            "WormGraph MMR" => {
                let Some(leaves_arr) = input["leaves"].as_array() else {
                    errors.push(format!("{id}: input.leaves ausente"));
                    continue;
                };
                let mut leaves = Vec::with_capacity(leaves_arr.len());
                for (idx, item) in leaves_arr.iter().enumerate() {
                    match decode_hex_32(item.as_str().unwrap_or(""), &format!("{id}.leaves[{idx}]"))
                    {
                        Ok(b) => leaves.push(b),
                        Err(e) => errors.push(e),
                    }
                }
                if leaves.len() != leaves_arr.len() {
                    continue;
                }
                let raw_slices: Vec<&[u8]> = leaves.iter().map(|l| l.as_slice()).collect();
                let mmr = Mmr::from_raw_leaves(&raw_slices);
                let expected_root = match decode_hex_32(
                    expected["root_hash_hex"].as_str().unwrap_or(""),
                    &format!("{id}.root_hash_hex"),
                ) {
                    Ok(r) => r,
                    Err(e) => {
                        errors.push(e);
                        continue;
                    }
                };
                if mmr.root() != expected_root {
                    errors.push(format!("{id}: raiz MMR divergente"));
                }

                let target_index = input["target_index"].as_u64().unwrap_or(0);
                let proof = match mmr.generate_proof(target_index as usize) {
                    Ok(p) => p,
                    Err(e) => {
                        errors.push(format!("{id}: falha ao gerar prova de inclusão: {e}"));
                        continue;
                    }
                };
                let got_hashes: Vec<String> = proof.hashes.iter().map(hex::encode).collect();
                let exp_hashes: Vec<String> = expected["inclusion_proof_hashes"]
                    .as_array()
                    .unwrap_or(&Vec::new())
                    .iter()
                    .filter_map(Value::as_str)
                    .map(ToString::to_string)
                    .collect();
                let exp_dirs: Vec<String> = expected["inclusion_proof_directions"]
                    .as_array()
                    .unwrap_or(&Vec::new())
                    .iter()
                    .filter_map(Value::as_str)
                    .map(ToString::to_string)
                    .collect();
                if proof.profile != PROFILE_ID
                    || got_hashes != exp_hashes
                    || proof.directions != exp_dirs
                {
                    errors.push(format!(
                        "{id}: prova de inclusão divergiu do vetor normativo"
                    ));
                }
                let target_leaf = &leaves[target_index as usize];
                if !verify_inclusion_proof(target_leaf, &proof, &expected_root) {
                    errors.push(format!(
                        "{id}: verify_inclusion_proof rejeitou prova válida"
                    ));
                }
                let mut bad_root = expected_root;
                bad_root[0] ^= 0xFF;
                if verify_inclusion_proof(target_leaf, &proof, &bad_root) {
                    errors.push(format!(
                        "{id}: verify_inclusion_proof aceitou raiz adulterada"
                    ));
                }
            }
            "WormGraph MMR Consistency" => {
                let Some(leaves_arr) = input["leaves"].as_array() else {
                    errors.push(format!("{id}: input.leaves ausente"));
                    continue;
                };
                let mut leaves = Vec::with_capacity(leaves_arr.len());
                for (idx, item) in leaves_arr.iter().enumerate() {
                    match decode_hex_32(item.as_str().unwrap_or(""), &format!("{id}.leaves[{idx}]"))
                    {
                        Ok(b) => leaves.push(b),
                        Err(e) => errors.push(e),
                    }
                }
                if leaves.len() != leaves_arr.len() {
                    continue;
                }
                let old_size = input["old_size"].as_u64().unwrap_or(0);
                let new_size = input["new_size"].as_u64().unwrap_or(0);
                let raw_slices: Vec<&[u8]> = leaves.iter().map(|l| l.as_slice()).collect();
                let mmr = Mmr::from_raw_leaves(&raw_slices);
                let old_mmr = Mmr::from_raw_leaves(&raw_slices[..old_size as usize]);

                let expected_old_root = match decode_hex_32(
                    expected["old_root_hex"].as_str().unwrap_or(""),
                    &format!("{id}.old_root_hex"),
                ) {
                    Ok(r) => r,
                    Err(e) => {
                        errors.push(e);
                        continue;
                    }
                };
                let expected_new_root = match decode_hex_32(
                    expected["new_root_hex"].as_str().unwrap_or(""),
                    &format!("{id}.new_root_hex"),
                ) {
                    Ok(r) => r,
                    Err(e) => {
                        errors.push(e);
                        continue;
                    }
                };
                if old_mmr.root() != expected_old_root {
                    errors.push(format!("{id}: old_root divergente"));
                }
                if mmr.root() != expected_new_root {
                    errors.push(format!("{id}: new_root divergente"));
                }
                let proof = match mmr.generate_consistency_proof(old_size as usize) {
                    Ok(p) => p,
                    Err(e) => {
                        errors.push(format!("{id}: falha ao gerar prova de consistência: {e}"));
                        continue;
                    }
                };
                if proof.old_size != old_size || proof.new_size != new_size {
                    errors.push(format!(
                        "{id}: tamanhos da prova de consistência divergentes"
                    ));
                }
                let got_old_peaks: Vec<String> = proof.old_peaks.iter().map(hex::encode).collect();
                let got_right: Vec<String> = proof.right_siblings.iter().map(hex::encode).collect();
                let got_new_peaks: Vec<String> = proof.new_peaks.iter().map(hex::encode).collect();
                let to_vec = |val: &Value| -> Vec<String> {
                    val.as_array()
                        .unwrap_or(&Vec::new())
                        .iter()
                        .filter_map(Value::as_str)
                        .map(ToString::to_string)
                        .collect()
                };
                if got_old_peaks != to_vec(&expected["old_peaks"])
                    || got_right != to_vec(&expected["right_siblings"])
                    || got_new_peaks != to_vec(&expected["new_peaks"])
                {
                    errors.push(format!(
                        "{id}: componentes da prova de consistência divergentes"
                    ));
                }
                if !verify_consistency_proof(&expected_old_root, &expected_new_root, &proof) {
                    errors.push(format!(
                        "{id}: verify_consistency_proof rejeitou prova válida"
                    ));
                }
                if old_size == 0 {
                    let mut bad_old_root = expected_old_root;
                    bad_old_root[0] ^= 0xFF;
                    if verify_consistency_proof(&bad_old_root, &expected_new_root, &proof) {
                        errors.push(format!(
                            "{id}: verify_consistency_proof aceitou old_root adulterada para old_size=0"
                        ));
                    }
                } else {
                    let mut bad_new_root = expected_new_root;
                    bad_new_root[0] ^= 0xFF;
                    if verify_consistency_proof(&expected_old_root, &bad_new_root, &proof) {
                        errors.push(format!(
                            "{id}: verify_consistency_proof aceitou new_root adulterada"
                        ));
                    }
                }
            }
            "WormGraph MMR Negative" => {
                let kind = input["kind"].as_str().unwrap_or("");
                let expected_valid = expected["valid"].as_bool().unwrap_or(false);
                match kind {
                    "inclusion" => {
                        let leaf = match decode_hex_32(
                            input["leaf_hex"].as_str().unwrap_or(""),
                            &format!("{id}.leaf_hex"),
                        ) {
                            Ok(l) => l,
                            Err(e) => {
                                errors.push(e);
                                continue;
                            }
                        };
                        let expected_root = match decode_hex_32(
                            input["expected_root_hex"].as_str().unwrap_or(""),
                            &format!("{id}.expected_root_hex"),
                        ) {
                            Ok(r) => r,
                            Err(e) => {
                                errors.push(e);
                                continue;
                            }
                        };
                        let hashes: Result<Vec<[u8; 32]>, String> = input["hashes"]
                            .as_array()
                            .unwrap_or(&Vec::new())
                            .iter()
                            .enumerate()
                            .map(|(i, h)| {
                                decode_hex_32(
                                    h.as_str().unwrap_or(""),
                                    &format!("{id}.hashes[{i}]"),
                                )
                            })
                            .collect();
                        let hashes = match hashes {
                            Ok(h) => h,
                            Err(e) => {
                                errors.push(e);
                                continue;
                            }
                        };
                        let directions: Vec<String> = input["directions"]
                            .as_array()
                            .unwrap_or(&Vec::new())
                            .iter()
                            .filter_map(Value::as_str)
                            .map(ToString::to_string)
                            .collect();
                        let proof = InclusionProof {
                            profile: input["profile"].as_str().unwrap_or("").to_string(),
                            leaf_index: input["leaf_index"].as_u64().unwrap_or(0),
                            total_leaves: input["total_leaves"].as_u64().unwrap_or(0),
                            hashes,
                            directions,
                        };
                        let ok = verify_inclusion_proof(&leaf, &proof, &expected_root);
                        if ok != expected_valid {
                            errors.push(format!(
                                "{id}: resultado negativo de inclusão divergente (esperado {expected_valid}, obtido {ok})"
                            ));
                        }
                    }
                    "consistency" => {
                        let old_root = match decode_hex_32(
                            input["old_root_hex"].as_str().unwrap_or(""),
                            &format!("{id}.old_root_hex"),
                        ) {
                            Ok(r) => r,
                            Err(e) => {
                                errors.push(e);
                                continue;
                            }
                        };
                        let new_root = match decode_hex_32(
                            input["new_root_hex"].as_str().unwrap_or(""),
                            &format!("{id}.new_root_hex"),
                        ) {
                            Ok(r) => r,
                            Err(e) => {
                                errors.push(e);
                                continue;
                            }
                        };
                        let decode_list = |field: &str| -> Result<Vec<[u8; 32]>, String> {
                            input[field]
                                .as_array()
                                .unwrap_or(&Vec::new())
                                .iter()
                                .enumerate()
                                .map(|(i, h)| {
                                    decode_hex_32(
                                        h.as_str().unwrap_or(""),
                                        &format!("{id}.{field}[{i}]"),
                                    )
                                })
                                .collect()
                        };
                        let (old_peaks, right_siblings, new_peaks) = match (
                            decode_list("old_peaks"),
                            decode_list("right_siblings"),
                            decode_list("new_peaks"),
                        ) {
                            (Ok(a), Ok(b), Ok(c)) => (a, b, c),
                            (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => {
                                errors.push(e);
                                continue;
                            }
                        };
                        let proof = ConsistencyProof {
                            profile: input["profile"].as_str().unwrap_or("").to_string(),
                            old_size: input["old_size"].as_u64().unwrap_or(0),
                            new_size: input["new_size"].as_u64().unwrap_or(0),
                            old_peaks,
                            right_siblings,
                            new_peaks,
                        };
                        let ok = verify_consistency_proof(&old_root, &new_root, &proof);
                        if ok != expected_valid {
                            errors.push(format!(
                                "{id}: resultado negativo de consistência divergente (esperado {expected_valid}, obtido {ok})"
                            ));
                        }
                    }
                    other => errors.push(format!("{id}: tipo negativo MMR desconhecido '{other}'")),
                }
            }
            other => errors.push(format!("{id}: componente MMR desconhecido '{other}'")),
        }
    }
}

fn verify_c2pa_domain(vectors: &[Value], errors: &mut Vec<String>) {
    const REQUIRED_FIELDS: &[&str] = &["claim_generator_info", "instanceID", "signature", "alg"];
    for vec in vectors {
        let id = vec["id"].as_str().unwrap_or("<sem-id>");
        let claim = &vec["input"]["claim_json"];
        let expected_cbor = vec["expected_output"]["canonical_cbor_hex"]
            .as_str()
            .unwrap_or("");
        let expected_hash = vec["expected_output"]["claim_hash_hex"]
            .as_str()
            .unwrap_or("");

        let has_required = claim
            .as_object()
            .is_some_and(|obj| REQUIRED_FIELDS.iter().all(|f| obj.contains_key(*f)));

        if expected_cbor.is_empty() && expected_hash.is_empty() {
            if has_required {
                errors.push(format!(
                    "{id}: claim C2PA malformado deveria faltar campos obrigatórios"
                ));
            }
            continue;
        }

        if !has_required {
            errors.push(format!("{id}: claim C2PA válido sem campos obrigatórios"));
            continue;
        }
        let encoded = match encode_akg_cbor_checked(claim) {
            Ok(bytes) => bytes,
            Err(e) => {
                errors.push(format!("{id}: falha ao codificar claim C2PA: {e}"));
                continue;
            }
        };
        let actual_cbor = hex::encode(&encoded);
        let actual_hash = Digest32::blake3(b"", &encoded).to_hex();
        if actual_cbor != expected_cbor {
            errors.push(format!(
                "{id}: canonical_cbor_hex divergente (esperado {expected_cbor}, obtido {actual_cbor})"
            ));
        }
        if actual_hash != expected_hash {
            errors.push(format!(
                "{id}: claim_hash_hex divergente (esperado {expected_hash}, obtido {actual_hash})"
            ));
        }
    }
}

fn verify_afir_domain(vectors: &[Value], errors: &mut Vec<String>) {
    for vec in vectors {
        let id = vec["id"].as_str().unwrap_or("<sem-id>");
        let alg = vec["algorithm"].as_str().unwrap_or("");
        if alg != "ML-DSA-65" {
            errors.push(format!("{id}: algoritmo inesperado '{alg}'"));
            continue;
        }
        let Some(ctx_hex) = vec["fips204_context_hex"].as_str() else {
            errors.push(format!(
                "{id}: campo obrigatório fips204_context_hex ausente"
            ));
            continue;
        };
        let msg = match hex::decode(vec["message_hex"].as_str().unwrap_or("")) {
            Ok(m) => m,
            Err(e) => {
                errors.push(format!("{id}: message_hex inválido: {e}"));
                continue;
            }
        };

        // Para recibos AFiR (perfis 0x01 / 0x03), valida reconstrução canônica via arkhe-core.
        if let (Some(profile_hex), Some(receipt)) = (
            vec.get("profile_byte").and_then(Value::as_str),
            vec.get("receipt"),
        ) {
            match (hex::decode(profile_hex), encode_akg_cbor_checked(receipt)) {
                (Ok(mut prefix), Ok(cbor)) => {
                    prefix.extend_from_slice(&cbor);
                    if prefix != msg {
                        errors.push(format!(
                            "{id}: payload AFiR reconstruído (profile || AKG-CBOR-v1) divergiu de message_hex"
                        ));
                    }
                }
                (Err(e), _) => errors.push(format!("{id}: profile_byte inválido: {e}")),
                (_, Err(e)) => errors.push(format!("{id}: falha CBOR no recibo AFiR: {e}")),
            }
        }

        let actual_b3 = Digest32::blake3(b"", &msg).to_hex();
        let expected_b3 = vec["payload_blake3_hex"].as_str().unwrap_or("");
        if actual_b3 != expected_b3 {
            errors.push(format!(
                "{id}: payload_blake3_hex divergente (esperado {expected_b3}, obtido {actual_b3})"
            ));
        }

        let expected_valid = vec["expected_valid"].as_bool().unwrap_or(false);
        match verify_mldsa65_raw(
            vec["public_key_hex"].as_str().unwrap_or(""),
            &msg,
            vec["signature_hex"].as_str().unwrap_or(""),
            ctx_hex,
            id,
        ) {
            Ok(verified) => {
                if verified != expected_valid {
                    errors.push(format!(
                        "{id}: verificação ML-DSA-65 divergente (esperado {expected_valid}, obtido {verified})"
                    ));
                }
            }
            Err(e) => errors.push(e),
        }
    }
}

fn verify_tee_domain(vectors: &[Value], errors: &mut Vec<String>) {
    for vec in vectors {
        let id = vec["id"].as_str().unwrap_or("<sem-id>");
        let collateral_validity = vec["collateral_validity"].as_str();
        let degraded = vec["degraded"].as_bool().unwrap_or(false);
        let expected_async = vec["expected_verify_async"].as_str().unwrap_or("");
        let expected_strict = vec["expected_verify_async_strict"].as_str().unwrap_or("");

        let strict_should_reject =
            collateral_validity.is_none() || degraded || collateral_validity == Some("StaleCache");
        let computed_strict = if strict_should_reject {
            "reject"
        } else {
            "accept"
        };
        if expected_strict != computed_strict {
            errors.push(format!(
                "{id}: política fail-closed divergente (esperado {computed_strict}, no manifesto {expected_strict})"
            ));
        }
        if collateral_validity.is_none() && expected_async != "reject" {
            errors.push(format!(
                "{id}: ausência de colateral deve falhar em verify_async"
            ));
        }
    }
}

fn verify_rfc0002_domain(vectors: &[Value], errors: &mut Vec<String>) {
    for vec in vectors {
        let id = vec["id"].as_str().unwrap_or("<sem-id>");
        let kind = vec["kind"].as_str().unwrap_or("mldsa65_signature");

        if kind == "mldsa65_signature" {
            verify_afir_domain(std::slice::from_ref(vec), errors);
            continue;
        }

        let input = &vec["input"];
        let expected = &vec["expected_output"];
        let case = input["case"].as_str().unwrap_or("");

        match case {
            "DOM-001" => {
                let sample_body =
                    match hex::decode(input["sample_body_cbor_hex"].as_str().unwrap_or("")) {
                        Ok(b) => b,
                        Err(e) => {
                            errors.push(format!("{id}: sample_body_cbor_hex inválido: {e}"));
                            continue;
                        }
                    };
                let Some(seps) = expected["separators"].as_object() else {
                    errors.push(format!("{id}: expected_output.separators ausente"));
                    continue;
                };
                for (name, spec) in seps {
                    let sep_bytes = match hex::decode(spec["hex"].as_str().unwrap_or("")) {
                        Ok(b) => b,
                        Err(e) => {
                            errors.push(format!("{id}.{name}: hex inválido: {e}"));
                            continue;
                        }
                    };
                    if sep_bytes.len() as u64 != spec["byte_len"].as_u64().unwrap_or(0) {
                        errors.push(format!("{id}.{name}: byte_len divergente"));
                    }
                    let actual = Digest32::blake3(&sep_bytes, &sample_body).to_hex();
                    let exp = spec["sample_blake3_hex"].as_str().unwrap_or("");
                    if actual != exp {
                        errors.push(format!(
                            "{id}.{name}: digest BLAKE3 com separador divergente (esperado {exp}, obtido {actual})"
                        ));
                    }
                }
            }
            "C01" | "C02" => {
                let sep = match hex::decode(input["domain_separator_hex"].as_str().unwrap_or("")) {
                    Ok(b) => b,
                    Err(e) => {
                        errors.push(format!("{id}: domain_separator_hex inválido: {e}"));
                        continue;
                    }
                };
                let cbor = match encode_akg_cbor_checked(&input["record"]) {
                    Ok(b) => b,
                    Err(e) => {
                        errors.push(format!("{id}: falha CBOR em record: {e}"));
                        continue;
                    }
                };
                let mut rebuilt = sep;
                rebuilt.extend_from_slice(&cbor);
                let payload_hex = input["signing_payload_hex"].as_str().unwrap_or("");
                if hex::encode(&rebuilt) != payload_hex {
                    errors.push(format!(
                        "{id}: signing_payload_hex divergiu de DomainVerifySig || CBOR(record)"
                    ));
                }
                let expected_sig_valid = expected["signature_valid"].as_bool().unwrap_or(false);
                match verify_mldsa65_raw(
                    input["public_key_hex"].as_str().unwrap_or(""),
                    &rebuilt,
                    input["signature_hex"].as_str().unwrap_or(""),
                    input["fips204_context_hex"].as_str().unwrap_or(""),
                    id,
                ) {
                    Ok(ok) => {
                        if ok != expected_sig_valid {
                            errors.push(format!(
                                "{id}: verificação ML-DSA-65 divergente (esperado {expected_sig_valid}, obtido {ok})"
                            ));
                        }
                    }
                    Err(e) => errors.push(e),
                }
            }
            "C04" => {
                let same = input["author"].as_str() == input["verifier"].as_str();
                if !same || expected["decision"].as_str() != Some("REJECTED") {
                    errors.push(format!("{id}: invariante C04 (same_principal) violada"));
                }
            }
            "C07" => {
                let verified_at = input["verified_at"].as_u64().unwrap_or(0);
                let max_age = input["max_age_secs"].as_u64().unwrap_or(0);
                let now = input["now"].as_u64().unwrap_or(0);
                let stale = now > verified_at.saturating_add(max_age);
                if !stale || expected["decision"].as_str() != Some("INSUFFICIENT") {
                    errors.push(format!("{id}: invariante C07 (freshness_failed) violada"));
                }
            }
            "C16" => {
                let is_prod_bootstrap = input["environment"].as_str() == Some("production")
                    && input["evidence_class"].as_str() == Some("bootstrap");
                if !is_prod_bootstrap || expected["decision"].as_str() != Some("REJECTED") {
                    errors.push(format!(
                        "{id}: invariante C16 (bootstrap_in_production) violada"
                    ));
                }
            }
            "C20" => {
                let records = input["records"].as_array().cloned().unwrap_or_default();
                let has_cert = records.iter().any(|r| {
                    r["status"].as_str() == Some("CERTIFIED")
                        && r["signature_valid"].as_bool() == Some(true)
                });
                let has_fals = records.iter().any(|r| {
                    r["status"].as_str() == Some("FALSIFIED")
                        && r["signature_valid"].as_bool() == Some(true)
                });
                let no_rule = input["resolution_rule"].is_null();
                if !(has_cert && has_fals && no_rule)
                    || expected["decision"].as_str() != Some("DISPUTED")
                {
                    errors.push(format!("{id}: invariante C20 (DISPUTED CE-4a) violada"));
                }
            }
            "C21" => {
                let cert = &input["certified_record"];
                let fals = &input["falsified_record"];
                let cert_msg = hex::decode(cert["signing_payload_hex"].as_str().unwrap_or(""));
                let fals_msg = hex::decode(fals["signing_payload_hex"].as_str().unwrap_or(""));
                match (cert_msg, fals_msg) {
                    (Ok(cm), Ok(fm)) => {
                        let cert_ok = verify_mldsa65_raw(
                            cert["public_key_hex"].as_str().unwrap_or(""),
                            &cm,
                            cert["signature_hex"].as_str().unwrap_or(""),
                            cert["fips204_context_hex"].as_str().unwrap_or(""),
                            &format!("{id}.certified_record"),
                        );
                        let fals_ok = verify_mldsa65_raw(
                            fals["public_key_hex"].as_str().unwrap_or(""),
                            &fm,
                            fals["signature_hex"].as_str().unwrap_or(""),
                            fals["fips204_context_hex"].as_str().unwrap_or(""),
                            &format!("{id}.falsified_record"),
                        );
                        match (cert_ok, fals_ok) {
                            (Ok(true), Ok(false)) => {
                                if expected["decision"].as_str() != Some("CERTIFIED")
                                    || expected["discarded_invalid_records"].as_u64() != Some(1)
                                {
                                    errors.push(format!("{id}: decisão esperada C21 divergente"));
                                }
                            }
                            (Ok(c), Ok(f)) => errors.push(format!(
                                "{id}: verificação C21 inesperada (certified={c}, falsified={f})"
                            )),
                            (Err(e), _) | (_, Err(e)) => errors.push(e),
                        }
                    }
                    (Err(e), _) | (_, Err(e)) => {
                        errors.push(format!("{id}: hex inválido em C21: {e}"))
                    }
                }
            }
            other => errors.push(format!("{id}: caso RFC-0002 desconhecido '{other}'")),
        }
    }
}

#[test]
fn unified_index_and_all_domain_manifests_are_consistent_and_valid() {
    let root = repo_root();
    let index_path = root.join("tests/vectors/index.json");
    let index: VectorIndex = serde_json::from_str(
        &fs::read_to_string(&index_path).expect("leitura de tests/vectors/index.json"),
    )
    .expect("parse de tests/vectors/index.json");

    let mut failures: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut coverage: BTreeMap<String, usize> = BTreeMap::new();

    if index.schema_version != 2 {
        failures
            .entry("index".to_string())
            .or_default()
            .push(format!(
                "schema_version esperado 2, encontrado {}",
                index.schema_version
            ));
    }

    {
        let index_errors = failures.entry("index".to_string()).or_default();
        validate_index_entrypoint(&root, "generator", &index.generator, index_errors);
        validate_index_entrypoint(
            &root,
            "unified_entrypoint",
            &index.unified_entrypoint,
            index_errors,
        );
    }

    let registered: BTreeSet<&str> = index.manifests.iter().map(|m| m.domain.as_str()).collect();
    for expected_domain in EXPECTED_DOMAINS {
        if !registered.contains(expected_domain) {
            failures
                .entry("index".to_string())
                .or_default()
                .push(format!(
                    "domínio obrigatório ausente em tests/vectors/index.json: {expected_domain}"
                ));
        }
    }

    for entry in &index.manifests {
        let domain_errors = failures.entry(entry.domain.clone()).or_default();
        let full_path = root.join(&entry.path);

        match sha256_file_hex(&full_path) {
            Ok(actual_sha) => {
                if actual_sha != entry.sha256 {
                    domain_errors.push(format!(
                        "SHA-256 divergente no índice para {} (esperado {}, obtido {})",
                        entry.path, entry.sha256, actual_sha
                    ));
                }
            }
            Err(e) => {
                domain_errors.push(e);
                continue;
            }
        }

        let raw_text = match fs::read_to_string(&full_path) {
            Ok(t) => t,
            Err(e) => {
                domain_errors.push(format!("falha ao ler {}: {e}", entry.path));
                continue;
            }
        };
        let manifest: Value = match serde_json::from_str(&raw_text) {
            Ok(v) => v,
            Err(e) => {
                domain_errors.push(format!("JSON inválido em {}: {e}", entry.path));
                continue;
            }
        };

        if manifest["domain"].as_str() != Some(entry.domain.as_str()) {
            domain_errors.push(format!(
                "campo domain divergente em {} (esperado '{}', obtido '{:?}')",
                entry.path, entry.domain, manifest["domain"]
            ));
        }

        let Some(vectors) = manifest["vectors"].as_array() else {
            domain_errors.push(format!("array 'vectors' ausente em {}", entry.path));
            continue;
        };
        if vectors.len() != entry.vector_count {
            domain_errors.push(format!(
                "contagem de vetores divergente em {} (índice={}, manifesto={})",
                entry.path,
                entry.vector_count,
                vectors.len()
            ));
        }
        if vectors.is_empty() {
            domain_errors.push(format!("manifesto {} não pode estar vazio", entry.path));
            continue;
        }

        coverage.insert(entry.domain.clone(), vectors.len());

        match entry.domain.as_str() {
            "blake3" => verify_blake3_domain(vectors, domain_errors),
            "gguf_cbor" => verify_gguf_cbor_domain(vectors, domain_errors),
            "wormgraph_mmr" => verify_wormgraph_mmr_domain(vectors, domain_errors),
            "c2pa_manifest" => verify_c2pa_domain(vectors, domain_errors),
            "afir_mldsa65" => verify_afir_domain(vectors, domain_errors),
            "tee_collateral" => verify_tee_domain(vectors, domain_errors),
            "rfc0002_conformance" => verify_rfc0002_domain(vectors, domain_errors),
            other => domain_errors.push(format!("domínio não suportado pelo executor: {other}")),
        }
    }

    failures.retain(|_, errs| !errs.is_empty());

    let total_vectors: usize = coverage.values().sum();
    eprintln!(
        "Cobertura unificada de vetores ({} domínios, {} vetores): {:?}",
        coverage.len(),
        total_vectors,
        coverage
    );

    if !failures.is_empty() {
        let mut report = String::from("Falhas agregadas na validação dos vetores unificados:\n");
        for (domain, errs) in &failures {
            report.push_str(&format!("  [{domain}] ({} falha(s)):\n", errs.len()));
            for err in errs {
                report.push_str(&format!("    - {err}\n"));
            }
        }
        panic!("{report}");
    }
}

#[test]
fn fips204_registry_matches_index_and_spec() {
    let root = repo_root();
    let index_path = root.join("tests/vectors/index.json");
    let index: VectorIndex = serde_json::from_str(
        &fs::read_to_string(&index_path).expect("leitura de tests/vectors/index.json"),
    )
    .expect("parse de index.json");

    assert_eq!(
        index.fips204_contexts.len(),
        Fips204Context::ALL.len(),
        "tests/vectors/index.json deve listar exatamente os {} contextos de Fips204Context::ALL",
        Fips204Context::ALL.len()
    );

    let spec_path = root.join("spec/fips-204-contexts-v1.md");
    let spec = fs::read_to_string(&spec_path).expect("leitura de spec/fips-204-contexts-v1.md");

    let mut spec_rows = Vec::new();
    for line in spec.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('|')
            || trimmed.starts_with("| Identificador")
            || trimmed.starts_with("| :---")
        {
            continue;
        }
        let cols: Vec<&str> = trimmed.split('|').map(str::trim).collect();
        if cols.len() >= 6 {
            let id_cell = cols[1].trim_matches('`').to_string();
            let hex_cell = cols[4].trim_matches('`').trim_matches('"').to_string();
            let len_cell: usize = cols[5]
                .trim_matches('`')
                .parse()
                .expect("comprimento em bytes deve ser inteiro válido");
            spec_rows.push((id_cell, hex_cell, len_cell));
        }
    }

    assert_eq!(
        spec_rows.len(),
        Fips204Context::ALL.len(),
        "spec/fips-204-contexts-v1.md deve listar exatamente {} linhas na tabela de contextos",
        Fips204Context::ALL.len()
    );

    for (idx, ctx) in Fips204Context::ALL.iter().enumerate() {
        let bytes = ctx.as_bytes();
        let expected_ascii = std::str::from_utf8(bytes).expect("contexto ASCII válido");
        let expected_hex = hex::encode(bytes);

        let entry = &index.fips204_contexts[idx];
        let (spec_id, spec_hex, spec_len) = &spec_rows[idx];
        assert_eq!(
            &entry.id, spec_id,
            "id divergente em tests/vectors/index.json[{idx}]"
        );
        assert_eq!(
            entry.ascii, expected_ascii,
            "ascii divergente em tests/vectors/index.json[{idx}]"
        );
        assert_eq!(
            entry.fips204_context_hex, expected_hex,
            "hex divergente em tests/vectors/index.json[{idx}]"
        );

        assert_eq!(
            spec_hex, &expected_hex,
            "hex divergente em spec/fips-204-contexts-v1.md linha {idx}"
        );
        assert_eq!(
            *spec_len,
            bytes.len(),
            "comprimento divergente em spec/fips-204-contexts-v1.md linha {idx}"
        );
    }
}
