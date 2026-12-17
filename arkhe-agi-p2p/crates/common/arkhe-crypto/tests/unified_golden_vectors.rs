use arkhe_mmr::{verify_inclusion_proof, InclusionProof, Mmr, PROFILE_DIGEST_HEX, PROFILE_ID};
use arkhe_pqc_core::ml_dsa_65::{verify_ml_dsa_65, ML_DSA_65_PK_LEN, ML_DSA_65_SIG_LEN};
use arkhe_pqc_core::PqcError;
use serde_json::Value;

const VECTORS_JSON: &str = include_str!("../../../../../tests/vectors/akg_unified_v1.json");

fn decode_hex_32(hex_str: &str) -> [u8; 32] {
    let bytes = hex::decode(hex_str).expect("hex válido");
    bytes.try_into().expect("digest deve ter 32 bytes")
}

fn is_registered_fips204_context(ctx: &[u8]) -> bool {
    matches!(
        ctx,
        b"" | b"arkhe-wormgraph-v1"
            | b"arkhe-evidential-v2"
            | b"arkhe-afir-v2"
            | b"arkhe-rfc0002-v1"
            | b"arkhe-c2pa-claim-v1"
            | b"ARKHE_RBB_EVIDENCE_V3"
            | b"ARKHE_RBB_ATTEST_V1"
    )
}

fn verify_mldsa65_strict(
    pk: &[u8],
    msg: &[u8],
    sig: &[u8],
    ctx: &[u8],
) -> Result<(), &'static str> {
    if ctx.len() > 255 || !is_registered_fips204_context(ctx) {
        return Err("unregistered_context");
    }
    if pk.len() != ML_DSA_65_PK_LEN {
        return Err("invalid_pk_len");
    }
    if sig.len() != ML_DSA_65_SIG_LEN {
        return Err("invalid_sig_len");
    }
    match verify_ml_dsa_65(pk, msg, sig, ctx) {
        Ok(()) => Ok(()),
        Err(PqcError::InvalidPublicKey) => Err("malformed_pk"),
        Err(_) => Err("invalid_signature"),
    }
}

fn encode_akg_cbor_v1(value: &Value) -> Result<Vec<u8>, &'static str> {
    let mut out = Vec::new();
    encode_value(value, &mut out)?;
    Ok(out)
}

fn write_type_and_len(major: u8, val: u64, out: &mut Vec<u8>) {
    let m = major << 5;
    if val < 24 {
        out.push(m | (val as u8));
    } else if val <= u8::MAX as u64 {
        out.push(m | 24);
        out.push(val as u8);
    } else if val <= u16::MAX as u64 {
        out.push(m | 25);
        out.extend_from_slice(&(val as u16).to_be_bytes());
    } else if val <= u32::MAX as u64 {
        out.push(m | 26);
        out.extend_from_slice(&(val as u32).to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend_from_slice(&val.to_be_bytes());
    }
}

fn encode_value(value: &Value, out: &mut Vec<u8>) -> Result<(), &'static str> {
    match value {
        Value::Null => out.push(0xf6),
        Value::Bool(false) => out.push(0xf4),
        Value::Bool(true) => out.push(0xf5),
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                write_type_and_len(0, u, out);
            } else if let Some(i) = n.as_i64() {
                if i >= 0 {
                    write_type_and_len(0, i as u64, out);
                } else {
                    write_type_and_len(1, (-1i128 - i as i128) as u64, out);
                }
            } else {
                return Err("float_forbidden");
            }
        }
        Value::String(s) => {
            write_type_and_len(3, s.len() as u64, out);
            out.extend_from_slice(s.as_bytes());
        }
        Value::Array(items) => {
            write_type_and_len(4, items.len() as u64, out);
            for item in items {
                encode_value(item, out)?;
            }
        }
        Value::Object(map) => {
            let mut entries: Vec<(Vec<u8>, &Value)> = Vec::with_capacity(map.len());
            for (k, v) in map {
                let mut kb = Vec::new();
                write_type_and_len(3, k.len() as u64, &mut kb);
                kb.extend_from_slice(k.as_bytes());
                entries.push((kb, v));
            }
            entries.sort_by(|a, b| a.0.len().cmp(&b.0.len()).then_with(|| a.0.cmp(&b.0)));
            write_type_and_len(5, entries.len() as u64, out);
            for (kb, v) in entries {
                out.extend_from_slice(&kb);
                encode_value(v, out)?;
            }
        }
    }
    Ok(())
}

#[test]
fn unified_golden_vectors_mldsa65_mmr_v2_cbor_v1_and_legacy_rejection() {
    let doc: Value = serde_json::from_str(VECTORS_JSON).expect("akg_unified_v1.json válido");
    assert_eq!(doc["schema"], "akg-unified-golden-vectors/v1");
    assert_eq!(doc["profile"]["signature"], "ML-DSA-65");
    assert_eq!(doc["profile"]["fips204_version"], "0.4.6");
    assert_eq!(doc["profile"]["mmr"], PROFILE_ID);
    assert_eq!(doc["profile"]["mmr_profile_digest_hex"], PROFILE_DIGEST_HEX);

    let pk = hex::decode(doc["ml_dsa_65"]["public_key_hex"].as_str().unwrap()).unwrap();
    for vec_entry in doc["ml_dsa_65"]["valid_vectors"].as_array().unwrap() {
        let ctx = hex::decode(vec_entry["context_hex"].as_str().unwrap()).unwrap();
        let msg = hex::decode(vec_entry["message_hex"].as_str().unwrap()).unwrap();
        let sig = hex::decode(vec_entry["signature_hex"].as_str().unwrap()).unwrap();
        verify_mldsa65_strict(&pk, &msg, &sig, &ctx)
            .unwrap_or_else(|e| panic!("vetor {} falhou: {e}", vec_entry["id"]));
    }

    for vec_entry in doc["ml_dsa_65"]["invalid_vectors"].as_array().unwrap() {
        let bad_pk = hex::decode(vec_entry["public_key_hex"].as_str().unwrap()).unwrap();
        let ctx = hex::decode(vec_entry["context_hex"].as_str().unwrap()).unwrap();
        let msg = hex::decode(vec_entry["message_hex"].as_str().unwrap()).unwrap();
        let sig = hex::decode(vec_entry["signature_hex"].as_str().unwrap()).unwrap();
        assert!(
            verify_mldsa65_strict(&bad_pk, &msg, &sig, &ctx).is_err(),
            "vetor inválido {} deve ser rejeitado",
            vec_entry["id"]
        );
    }

    let leaves: Vec<[u8; 32]> = doc["akg_mmr_v2"]["leaves_hex"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| decode_hex_32(v.as_str().unwrap()))
        .collect();
    let raw_slices: Vec<&[u8]> = leaves.iter().map(|l| l.as_slice()).collect();
    let mmr = Mmr::from_raw_leaves(&raw_slices);
    let expected_root = decode_hex_32(doc["akg_mmr_v2"]["root_hex"].as_str().unwrap());
    assert_eq!(mmr.root(), expected_root);

    let vp = &doc["akg_mmr_v2"]["valid_proof"];
    let proof = InclusionProof {
        profile: vp["profile"].as_str().unwrap().to_string(),
        leaf_index: vp["leaf_index"].as_u64().unwrap(),
        total_leaves: vp["total_leaves"].as_u64().unwrap(),
        hashes: vp["hashes_hex"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| decode_hex_32(h.as_str().unwrap()))
            .collect(),
        directions: vp["directions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| d.as_str().unwrap().to_string())
            .collect(),
    };
    let leaf = decode_hex_32(vp["leaf_hex"].as_str().unwrap());
    assert!(verify_inclusion_proof(&leaf, &proof, &expected_root));
    let bad_root = decode_hex_32(doc["akg_mmr_v2"]["invalid_root_hex"].as_str().unwrap());
    assert!(!verify_inclusion_proof(&leaf, &proof, &bad_root));

    let cbor_vec = &doc["akg_cbor_v1"];
    let encoded = encode_akg_cbor_v1(&cbor_vec["payload_json"]).expect("cbor canônico");
    assert_eq!(
        hex::encode(&encoded),
        cbor_vec["canonical_cbor_hex"].as_str().unwrap()
    );
    let domain = hex::decode(cbor_vec["domain_hex"].as_str().unwrap()).unwrap();
    let mut hasher = blake3::Hasher::new();
    hasher.update(&domain);
    hasher.update(&encoded);
    assert_eq!(
        hex::encode(hasher.finalize().as_bytes()),
        cbor_vec["blake3_digest_hex"].as_str().unwrap()
    );
    assert!(encode_akg_cbor_v1(&cbor_vec["invalid_float_json"]).is_err());
}
