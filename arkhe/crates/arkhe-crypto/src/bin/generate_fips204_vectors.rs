//! Gerador determinístico de vetores FIPS 204 (ML-DSA-65) para os domínios
//! AFiR (`afir_mldsa65_v1.json`) e RFC-0002 (`rfc0002_conformance_v1.json`).
//!
//! Todos os vetores usam exclusivamente contextos FIPS 204 registrados e não
//! vazios (`Fips204Context::ALL`). O contexto legado vazio (`b""`) foi removido.
//!
//! Usa `arkhe_pqc_core` em modo determinístico (`keygen_ml_dsa_65_from_seed` e
//! `sign_deterministic(message, ctx)`) para garantir reprodutibilidade
//! bit a bit em CI.

use arkhe_pqc_core::keygen_ml_dsa_65_from_seed;
use serde::Serialize;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};

const CANONICAL_GENERATOR: &str = "arkhe/crates/arkhe-crypto/src/bin/generate_fips204_vectors.rs";
const AFIR_MANIFEST_REL_PATH: &str = "tests/vectors/afir_mldsa65_v1.json";
const RFC0002_MANIFEST_REL_PATH: &str = "tests/vectors/rfc0002_conformance_v1.json";

const CTX_WORMGRAPH_V1: &[u8] = b"arkhe-wormgraph-v1";
const CTX_EVIDENTIAL_V2: &[u8] = b"arkhe-evidential-v2";
const CTX_EVIDENTIAL_V3: &[u8] = b"arkhe-evidential-v3";
const CTX_AFIR_V2: &[u8] = b"arkhe-afir-v2";
const CTX_RFC0002_V1: &[u8] = b"arkhe-rfc0002-v1";
const CTX_C2PA_CLAIM_V1: &[u8] = b"arkhe-c2pa-claim-v1";
const CTX_RBB_EVIDENCE_V3: &[u8] = b"ARKHE_RBB_EVIDENCE_V3";
const CTX_RBB_ATTEST_V1: &[u8] = b"ARKHE_RBB_ATTEST_V1";
const CTX_CHAIN_MLDSA65_V1: &[u8] = b"AKG:CHAIN:MLDSA65:v1";
const CTX_RECEIPT_ENVELOPE_V1: &[u8] = b"arkhe-receipt-envelope-v1";
const CTX_HYBRID_PQC_V1: &[u8] = b"arkhe-hybrid-pqc-v1";
const CTX_PQC_MLDSA87_V1: &[u8] = b"arkhe-pqc-mldsa87-v1";
const CTX_ARKHE_PQC_V1: &[u8] = b"arkhe-pqc-v1";
const CTX_IDENTITY_V1: &[u8] = b"arkhe-identity-v1";
const CTX_AID_V1: &[u8] = b"arkhe-aid-v1";

#[derive(Serialize)]
struct ContextEntry {
    id: &'static str,
    source: &'static str,
    ascii: &'static str,
    fips204_context_hex: String,
    length_bytes: usize,
}

#[derive(Serialize)]
struct MlDsa65Vector {
    id: &'static str,
    description: &'static str,
    algorithm: &'static str,
    context_id: &'static str,
    fips204_context_hex: String,
    fips204_context_ascii: &'static str,
    seed_hex: String,
    message_utf8: &'static str,
    message_hex: String,
    payload_blake3_hex: String,
    public_key_hex: String,
    signature_hex: String,
    expected_valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    failure_reason: Option<&'static str>,
}

#[derive(Serialize)]
struct AfirReceipt01 {
    profile: u64,
    receipt_id: &'static str,
    agent_id: &'static str,
    action_hash: String,
    timestamp_us: u64,
}

#[derive(Serialize)]
struct AfirReceipt03 {
    profile: u64,
    receipt_id: &'static str,
    agent_id: &'static str,
    action_hash: String,
    tee_quote_hash: String,
    timestamp_us: u64,
}

#[derive(Serialize)]
struct AfirReceiptVector {
    id: &'static str,
    description: &'static str,
    algorithm: &'static str,
    context_id: &'static str,
    fips204_context_hex: String,
    fips204_context_ascii: &'static str,
    profile_byte: &'static str,
    receipt: Value,
    seed_hex: String,
    sign_seed_hex: String,
    message_hex: String,
    payload_blake3_hex: String,
    public_key_hex: String,
    signature_hex: String,
    expected_valid: bool,
}

#[derive(Serialize)]
#[serde(untagged)]
enum AfirVector {
    MlDsa65(MlDsa65Vector),
    Receipt(AfirReceiptVector),
}

#[derive(Serialize)]
struct AfirManifest {
    schema_version: u32,
    domain: &'static str,
    manifest_id: &'static str,
    version: &'static str,
    algorithm: &'static str,
    fips_standard: &'static str,
    generator: &'static str,
    fips204_contexts_spec: &'static str,
    active_contexts: Vec<ContextEntry>,
    vectors: Vec<AfirVector>,
}

#[derive(Serialize)]
struct Rfc0002MlDsa65Vector {
    #[serde(flatten)]
    vector: MlDsa65Vector,
    kind: &'static str,
}

#[derive(Serialize)]
struct Rfc0002AppendixB1Vector {
    id: &'static str,
    kind: &'static str,
    normative_source: &'static str,
    description: &'static str,
    input: Value,
    expected_output: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    fips204_context_hex: Option<String>,
}

#[derive(Serialize)]
#[serde(untagged)]
enum Rfc0002Vector {
    MlDsa65(Rfc0002MlDsa65Vector),
    AppendixB1(Rfc0002AppendixB1Vector),
}

#[derive(Serialize)]
struct Rfc0002Manifest {
    schema_version: u32,
    domain: &'static str,
    manifest_id: &'static str,
    version: &'static str,
    rfc: &'static str,
    algorithm: &'static str,
    hash_algorithm: &'static str,
    fips_standard: &'static str,
    generator: &'static str,
    fips204_contexts_spec: &'static str,
    active_contexts: Vec<ContextEntry>,
    vectors: Vec<Rfc0002Vector>,
}

#[derive(Serialize)]
struct DomainSeparatorOut {
    hex: String,
    byte_len: usize,
    sample_blake3_hex: String,
}

#[derive(Serialize)]
struct DomainSeparatorsOut {
    #[serde(rename = "DomainIntent")]
    domain_intent: DomainSeparatorOut,
    #[serde(rename = "DomainIntentSig")]
    domain_intent_sig: DomainSeparatorOut,
    #[serde(rename = "DomainVerify")]
    domain_verify: DomainSeparatorOut,
    #[serde(rename = "DomainVerifySig")]
    domain_verify_sig: DomainSeparatorOut,
    #[serde(rename = "DomainAssess")]
    domain_assess: DomainSeparatorOut,
    #[serde(rename = "DomainAssessSig")]
    domain_assess_sig: DomainSeparatorOut,
    #[serde(rename = "DomainBranch")]
    domain_branch: DomainSeparatorOut,
    #[serde(rename = "DomainBranchSig")]
    domain_branch_sig: DomainSeparatorOut,
}

#[derive(Clone, Serialize)]
struct Rfc0002VerificationRecord {
    author: &'static str,
    claim_ref: &'static str,
    environment: &'static str,
    evidence_class: &'static str,
    max_age_secs: u64,
    status: &'static str,
    verified_at: u64,
    verifier: &'static str,
}

fn encode_cbor_major_and_arg(major: u8, val: u64, out: &mut Vec<u8>) {
    let mt = major << 5;
    if val < 24 {
        out.push(mt | (val as u8));
    } else if val <= u8::MAX as u64 {
        out.push(mt | 24);
        out.push(val as u8);
    } else if val <= u16::MAX as u64 {
        out.push(mt | 25);
        out.extend_from_slice(&(val as u16).to_be_bytes());
    } else if val <= u32::MAX as u64 {
        out.push(mt | 26);
        out.extend_from_slice(&(val as u32).to_be_bytes());
    } else {
        out.push(mt | 27);
        out.extend_from_slice(&val.to_be_bytes());
    }
}

/// Codificador canônico determinístico AKG-CBOR-v1 (RFC 8949 §4.2.1).
fn encode_canonical_cbor(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    match value {
        Value::Null => out.push(0xf6),
        Value::Bool(b) => out.push(if *b { 0xf5 } else { 0xf4 }),
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                encode_cbor_major_and_arg(0, u, &mut out);
            } else if let Some(i) = n.as_i64() {
                let mag = (-1i128 - i as i128) as u64;
                encode_cbor_major_and_arg(1, mag, &mut out);
            } else {
                panic!("números de ponto flutuante são proibidos em AKG-CBOR-v1");
            }
        }
        Value::String(s) => {
            let bytes = s.as_bytes();
            encode_cbor_major_and_arg(3, bytes.len() as u64, &mut out);
            out.extend_from_slice(bytes);
        }
        Value::Array(items) => {
            encode_cbor_major_and_arg(4, items.len() as u64, &mut out);
            for item in items {
                out.extend_from_slice(&encode_canonical_cbor(item));
            }
        }
        Value::Object(map) => {
            let mut entries: Vec<(Vec<u8>, Vec<u8>)> = map
                .iter()
                .map(|(k, v)| {
                    (
                        encode_canonical_cbor(&Value::String(k.clone())),
                        encode_canonical_cbor(v),
                    )
                })
                .collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            encode_cbor_major_and_arg(5, entries.len() as u64, &mut out);
            for (ek, ev) in entries {
                out.extend_from_slice(&ek);
                out.extend_from_slice(&ev);
            }
        }
    }
    out
}

fn make_afir_receipt_vector(
    id: &'static str,
    description: &'static str,
    profile_byte: u8,
    profile_byte_hex: &'static str,
    receipt: Value,
    keygen_seed: [u8; 32],
    sign_seed: [u8; 32],
) -> AfirReceiptVector {
    let mut payload = Vec::with_capacity(1 + 256);
    payload.push(profile_byte);
    payload.extend_from_slice(&encode_canonical_cbor(&receipt));

    let (pk, sk) = keygen_ml_dsa_65_from_seed(&keygen_seed);
    let sig = sk
        .sign_deterministic(&payload, CTX_AFIR_V2)
        .expect("assinatura determinística ML-DSA-65 para recibo AFiR deve suceder");
    assert!(
        pk.verify(&payload, &sig, CTX_AFIR_V2).is_ok(),
        "autoverificação positiva falhou para {id}"
    );

    AfirReceiptVector {
        id,
        description,
        algorithm: "ML-DSA-65",
        context_id: "afir-v2",
        fips204_context_hex: hex::encode(CTX_AFIR_V2),
        fips204_context_ascii: "arkhe-afir-v2",
        profile_byte: profile_byte_hex,
        receipt,
        seed_hex: hex::encode(keygen_seed),
        sign_seed_hex: hex::encode(sign_seed),
        message_hex: hex::encode(&payload),
        payload_blake3_hex: blake3::hash(&payload).to_hex().to_string(),
        public_key_hex: hex::encode(pk.to_bytes()),
        signature_hex: hex::encode(sig),
        expected_valid: true,
    }
}

fn migrated_afir_receipt_vectors() -> Vec<AfirVector> {
    let receipt_01 = serde_json::to_value(AfirReceipt01 {
        profile: 1,
        receipt_id: "afir-rec-0x01-0001",
        agent_id: "agent:arkhe-alpha",
        action_hash: blake3::hash(b"action:infer:v1").to_hex().to_string(),
        timestamp_us: 1_735_689_600_000_000,
    })
    .expect("serialize receipt_01");

    let receipt_03 = serde_json::to_value(AfirReceipt03 {
        profile: 3,
        receipt_id: "afir-rec-0x03-0001",
        agent_id: "agent:arkhe-tdx-enclave",
        action_hash: blake3::hash(b"action:attest-infer:v3").to_hex().to_string(),
        tee_quote_hash: blake3::hash(b"tdx-quote-v4:sample").to_hex().to_string(),
        timestamp_us: 1_735_689_660_000_000,
    })
    .expect("serialize receipt_03");

    vec![
        AfirVector::Receipt(make_afir_receipt_vector(
            "AFIR-001",
            "Valid AFiR profile 0x01 receipt signed with ML-DSA-65 under context arkhe-afir-v2",
            0x01,
            "01",
            receipt_01,
            [0x11u8; 32],
            [0u8; 32],
        )),
        AfirVector::Receipt(make_afir_receipt_vector(
            "AFIR-003",
            "Valid AFiR profile 0x03 TEE-bound receipt signed with ML-DSA-65 under context arkhe-afir-v2",
            0x03,
            "03",
            receipt_03,
            [0x33u8; 32],
            [0u8; 32],
        )),
    ]
}

fn domain_separator_out(sep: &[u8], sample_body: &[u8]) -> DomainSeparatorOut {
    let mut preimage = Vec::with_capacity(sep.len() + sample_body.len());
    preimage.extend_from_slice(sep);
    preimage.extend_from_slice(sample_body);
    DomainSeparatorOut {
        hex: hex::encode(sep),
        byte_len: sep.len(),
        sample_blake3_hex: blake3::hash(&preimage).to_hex().to_string(),
    }
}

fn migrated_rfc0002_appendix_vectors() -> Vec<Rfc0002Vector> {
    let sample_body = encode_canonical_cbor(&json!({
        "record": "rfc0002-domain-check",
        "version": 1
    }));
    let separators = DomainSeparatorsOut {
        domain_intent: domain_separator_out(b"AKG:INTENT:v1\0", &sample_body),
        domain_intent_sig: domain_separator_out(b"AKG:INTENT-SIG:v1\0", &sample_body),
        domain_verify: domain_separator_out(b"AKG:VERIFY:v1\0", &sample_body),
        domain_verify_sig: domain_separator_out(b"AKG:VERIFY-SIG:v1\0", &sample_body),
        domain_assess: domain_separator_out(b"AKG:ASSESS:v1\0", &sample_body),
        domain_assess_sig: domain_separator_out(b"AKG:ASSESS-SIG:v1\0", &sample_body),
        domain_branch: domain_separator_out(b"AKG:BRANCH:v1\0", &sample_body),
        domain_branch_sig: domain_separator_out(b"AKG:BRANCH-SIG:v1\0", &sample_body),
    };

    let domain_verify_sig: &[u8] = b"AKG:VERIFY-SIG:v1\0";
    let keygen_seed = [0x55u8; 32];

    let record_c01 = Rfc0002VerificationRecord {
        author: "principal:alice",
        claim_ref: "claim:sha256:aaaa0001",
        environment: "production",
        evidence_class: "certified",
        max_age_secs: 3600,
        status: "CERTIFIED",
        verified_at: 1_735_689_600,
        verifier: "principal:bob",
    };
    let record_c01_val = serde_json::to_value(&record_c01).expect("serialize record_c01");
    let mut signing_bytes_c01 = Vec::from(domain_verify_sig);
    signing_bytes_c01.extend_from_slice(&encode_canonical_cbor(&record_c01_val));

    let (pk_c01, sk_c01) = keygen_ml_dsa_65_from_seed(&keygen_seed);
    let sig_c01 = sk_c01
        .sign_deterministic(&signing_bytes_c01, CTX_RFC0002_V1)
        .expect("assinatura determinística RFC0002-C01 deve suceder");
    assert!(
        pk_c01
            .verify(&signing_bytes_c01, &sig_c01, CTX_RFC0002_V1)
            .is_ok(),
        "autoverificação positiva falhou para RFC0002-C01"
    );

    let mut record_c02 = record_c01.clone();
    record_c02.claim_ref = "claim:sha256:bbbb9999";
    let record_c02_val = serde_json::to_value(&record_c02).expect("serialize record_c02");
    let mut signing_bytes_c02 = Vec::from(domain_verify_sig);
    signing_bytes_c02.extend_from_slice(&encode_canonical_cbor(&record_c02_val));
    assert!(
        pk_c01
            .verify(&signing_bytes_c02, &sig_c01, CTX_RFC0002_V1)
            .is_err(),
        "autoverificação negativa falhou para RFC0002-C02"
    );

    let mut record_c21_falsified = record_c01;
    record_c21_falsified.status = "FALSIFIED";
    record_c21_falsified.verifier = "principal:mallory";
    let record_c21_val =
        serde_json::to_value(&record_c21_falsified).expect("serialize record_c21_falsified");
    let mut signing_bytes_c21_bad = Vec::from(domain_verify_sig);
    signing_bytes_c21_bad.extend_from_slice(&encode_canonical_cbor(&record_c21_val));
    let mut sig_c21_bad = sig_c01;
    sig_c21_bad[0] ^= 0xFF;
    assert!(
        pk_c01
            .verify(&signing_bytes_c21_bad, &sig_c21_bad, CTX_RFC0002_V1)
            .is_err(),
        "autoverificação negativa falhou para RFC0002-C21"
    );

    let pk_c01_hex = hex::encode(pk_c01.to_bytes());
    let sig_c01_hex = hex::encode(sig_c01);
    let sig_c21_bad_hex = hex::encode(sig_c21_bad);
    let rfc_ctx_hex = hex::encode(CTX_RFC0002_V1);

    vec![
        Rfc0002Vector::AppendixB1(Rfc0002AppendixB1Vector {
            id: "RFC0002-DOM-001",
            kind: "appendix_b1",
            normative_source: "AKG-RFC-0002 Appendix B.1 (Domain Separators)",
            description: "Exact normative domain separator byte encodings and domain-separated BLAKE3 digests",
            input: json!({
                "case": "DOM-001",
                "sample_body_cbor_hex": hex::encode(&sample_body),
            }),
            expected_output: json!({
                "separators": serde_json::to_value(separators).expect("serialize separators"),
            }),
            fips204_context_hex: None,
        }),
        Rfc0002Vector::AppendixB1(Rfc0002AppendixB1Vector {
            id: "RFC0002-C01",
            kind: "appendix_b1",
            normative_source: "AKG-RFC-0002 Appendix B.1 (C01)",
            description: "C01: Valid VerificationRecord with ML-DSA-65 signature over DomainVerifySig || CBOR(record)",
            input: json!({
                "case": "C01",
                "record": record_c01_val,
                "domain_separator_hex": hex::encode(domain_verify_sig),
                "signing_payload_hex": hex::encode(&signing_bytes_c01),
                "algorithm": "ML-DSA-65",
                "fips204_context": "arkhe-rfc0002-v1",
                "fips204_context_hex": rfc_ctx_hex,
                "public_key_hex": pk_c01_hex,
                "signature_hex": sig_c01_hex,
                "now": 1_735_690_000u64,
            }),
            expected_output: json!({
                "decision": "VALID",
                "signature_valid": true,
            }),
            fips204_context_hex: Some(rfc_ctx_hex.clone()),
        }),
        Rfc0002Vector::AppendixB1(Rfc0002AppendixB1Vector {
            id: "RFC0002-C02",
            kind: "appendix_b1",
            normative_source: "AKG-RFC-0002 Appendix B.1 (C02)",
            description: "C02: claim_ref mutated after signing must fail ML-DSA-65 signature verification",
            input: json!({
                "case": "C02",
                "record": record_c02_val,
                "domain_separator_hex": hex::encode(domain_verify_sig),
                "signing_payload_hex": hex::encode(&signing_bytes_c02),
                "algorithm": "ML-DSA-65",
                "fips204_context": "arkhe-rfc0002-v1",
                "fips204_context_hex": rfc_ctx_hex,
                "public_key_hex": pk_c01_hex,
                "signature_hex": sig_c01_hex,
                "now": 1_735_690_000u64,
            }),
            expected_output: json!({
                "decision": "SIGNATURE_INVALID",
                "signature_valid": false,
            }),
            fips204_context_hex: Some(rfc_ctx_hex.clone()),
        }),
        Rfc0002Vector::AppendixB1(Rfc0002AppendixB1Vector {
            id: "RFC0002-C04",
            kind: "appendix_b1",
            normative_source: "AKG-RFC-0002 Appendix B.1 (C04)",
            description: "C04: author and verifier being the same principal must be REJECTED",
            input: json!({
                "case": "C04",
                "author": "principal:alice",
                "verifier": "principal:alice",
            }),
            expected_output: json!({
                "decision": "REJECTED",
                "reason": "same_principal",
            }),
            fips204_context_hex: None,
        }),
        Rfc0002Vector::AppendixB1(Rfc0002AppendixB1Vector {
            id: "RFC0002-C07",
            kind: "appendix_b1",
            normative_source: "AKG-RFC-0002 Appendix B.1 (C07)",
            description: "C07: Freshness window exceeded must yield INSUFFICIENT",
            input: json!({
                "case": "C07",
                "verified_at": 1_735_689_600u64,
                "max_age_secs": 3600u64,
                "now": 1_735_693_201u64,
            }),
            expected_output: json!({
                "decision": "INSUFFICIENT",
                "reason": "freshness_failed",
            }),
            fips204_context_hex: None,
        }),
        Rfc0002Vector::AppendixB1(Rfc0002AppendixB1Vector {
            id: "RFC0002-C16",
            kind: "appendix_b1",
            normative_source: "AKG-RFC-0002 Appendix B.1 (C16)",
            description: "C16: Bootstrap evidence presented in production environment must be REJECTED",
            input: json!({
                "case": "C16",
                "environment": "production",
                "evidence_class": "bootstrap",
            }),
            expected_output: json!({
                "decision": "REJECTED",
                "reason": "bootstrap_in_production",
            }),
            fips204_context_hex: None,
        }),
        Rfc0002Vector::AppendixB1(Rfc0002AppendixB1Vector {
            id: "RFC0002-C20",
            kind: "appendix_b1",
            normative_source: "AKG-RFC-0002 Appendix B.1 (C20)",
            description: "C20: Independent CERTIFIED and FALSIFIED records without resolution rule yield DISPUTED (CE-4a)",
            input: json!({
                "case": "C20",
                "records": [
                    {"verifier": "principal:bob", "status": "CERTIFIED", "signature_valid": true},
                    {"verifier": "principal:carol", "status": "FALSIFIED", "signature_valid": true},
                ],
                "resolution_rule": Value::Null,
            }),
            expected_output: json!({
                "decision": "DISPUTED",
                "reason": "CE-4a",
            }),
            fips204_context_hex: None,
        }),
        Rfc0002Vector::AppendixB1(Rfc0002AppendixB1Vector {
            id: "RFC0002-C21",
            kind: "appendix_b1",
            normative_source: "AKG-RFC-0002 Appendix B.1 (C21)",
            description: "C21: FALSIFIED record with invalid signature is discarded and remaining valid CERTIFIED record prevails",
            input: json!({
                "case": "C21",
                "certified_record": {
                    "signing_payload_hex": hex::encode(&signing_bytes_c01),
                    "public_key_hex": pk_c01_hex,
                    "signature_hex": sig_c01_hex,
                    "fips204_context_hex": rfc_ctx_hex,
                },
                "falsified_record": {
                    "signing_payload_hex": hex::encode(&signing_bytes_c21_bad),
                    "public_key_hex": pk_c01_hex,
                    "signature_hex": sig_c21_bad_hex,
                    "fips204_context_hex": rfc_ctx_hex,
                },
            }),
            expected_output: json!({
                "decision": "CERTIFIED",
                "discarded_invalid_records": 1u64,
            }),
            fips204_context_hex: None,
        }),
    ]
}

fn active_contexts() -> Vec<ContextEntry> {
    vec![
        ContextEntry {
            id: "wormgraph-v1",
            source: "arkhe-verify-primitives/src/signature.rs",
            ascii: "arkhe-wormgraph-v1",
            fips204_context_hex: hex::encode(CTX_WORMGRAPH_V1),
            length_bytes: CTX_WORMGRAPH_V1.len(),
        },
        ContextEntry {
            id: "evidential-v2",
            source: "arkhe-verify-primitives/src/signature.rs",
            ascii: "arkhe-evidential-v2",
            fips204_context_hex: hex::encode(CTX_EVIDENTIAL_V2),
            length_bytes: CTX_EVIDENTIAL_V2.len(),
        },
        ContextEntry {
            id: "evidential-v3",
            source: "arkhe-evidence-client/src/types.rs",
            ascii: "arkhe-evidential-v3",
            fips204_context_hex: hex::encode(CTX_EVIDENTIAL_V3),
            length_bytes: CTX_EVIDENTIAL_V3.len(),
        },
        ContextEntry {
            id: "afir-v2",
            source: "arkhe-afir/src/signer.rs",
            ascii: "arkhe-afir-v2",
            fips204_context_hex: hex::encode(CTX_AFIR_V2),
            length_bytes: CTX_AFIR_V2.len(),
        },
        ContextEntry {
            id: "rfc0002-v1",
            source: "arkhe-verify-primitives/src/signature.rs",
            ascii: "arkhe-rfc0002-v1",
            fips204_context_hex: hex::encode(CTX_RFC0002_V1),
            length_bytes: CTX_RFC0002_V1.len(),
        },
        ContextEntry {
            id: "c2pa-claim-v1",
            source: "arkhe-verify-primitives/src/signature.rs",
            ascii: "arkhe-c2pa-claim-v1",
            fips204_context_hex: hex::encode(CTX_C2PA_CLAIM_V1),
            length_bytes: CTX_C2PA_CLAIM_V1.len(),
        },
        ContextEntry {
            id: "rbb-evidence-v3",
            source: "arkhe-verify-primitives/src/signature.rs",
            ascii: "ARKHE_RBB_EVIDENCE_V3",
            fips204_context_hex: hex::encode(CTX_RBB_EVIDENCE_V3),
            length_bytes: CTX_RBB_EVIDENCE_V3.len(),
        },
        ContextEntry {
            id: "rbb-attest-v1",
            source: "arkhe-verify-primitives/src/signature.rs",
            ascii: "ARKHE_RBB_ATTEST_V1",
            fips204_context_hex: hex::encode(CTX_RBB_ATTEST_V1),
            length_bytes: CTX_RBB_ATTEST_V1.len(),
        },
        ContextEntry {
            id: "chain-mldsa65-v1",
            source: "arkhe-verify-primitives/src/signature.rs",
            ascii: "AKG:CHAIN:MLDSA65:v1",
            fips204_context_hex: hex::encode(CTX_CHAIN_MLDSA65_V1),
            length_bytes: CTX_CHAIN_MLDSA65_V1.len(),
        },
        ContextEntry {
            id: "receipt-envelope-v1",
            source: "arkhe-verify-primitives/src/signature.rs",
            ascii: "arkhe-receipt-envelope-v1",
            fips204_context_hex: hex::encode(CTX_RECEIPT_ENVELOPE_V1),
            length_bytes: CTX_RECEIPT_ENVELOPE_V1.len(),
        },
        ContextEntry {
            id: "hybrid-pqc-v1",
            source: "arkhe-crypto-pqc/src/signature.rs",
            ascii: "arkhe-hybrid-pqc-v1",
            fips204_context_hex: hex::encode(CTX_HYBRID_PQC_V1),
            length_bytes: CTX_HYBRID_PQC_V1.len(),
        },
        ContextEntry {
            id: "pqc-mldsa87-v1",
            source: "arkhe-verify-primitives/src/signature.rs",
            ascii: "arkhe-pqc-mldsa87-v1",
            fips204_context_hex: hex::encode(CTX_PQC_MLDSA87_V1),
            length_bytes: CTX_PQC_MLDSA87_V1.len(),
        },
        ContextEntry {
            id: "arkhe-pqc-v1",
            source: "arkhe-verify-primitives/src/signature.rs",
            ascii: "arkhe-pqc-v1",
            fips204_context_hex: hex::encode(CTX_ARKHE_PQC_V1),
            length_bytes: CTX_ARKHE_PQC_V1.len(),
        },
        ContextEntry {
            id: "identity-v1",
            source: "arkhe-verify-primitives/src/signature.rs",
            ascii: "arkhe-identity-v1",
            fips204_context_hex: hex::encode(CTX_IDENTITY_V1),
            length_bytes: CTX_IDENTITY_V1.len(),
        },
        ContextEntry {
            id: "aid-v1",
            source: "arkhe-verify-primitives/src/signature.rs",
            ascii: "arkhe-aid-v1",
            fips204_context_hex: hex::encode(CTX_AID_V1),
            length_bytes: CTX_AID_V1.len(),
        },
    ]
}

fn make_valid_vector(
    id: &'static str,
    description: &'static str,
    context_id: &'static str,
    ctx: &'static [u8],
    ctx_ascii: &'static str,
    seed: [u8; 32],
    message_utf8: &'static str,
) -> MlDsa65Vector {
    assert!(
        !ctx.is_empty(),
        "contexto FIPS 204 não pode ser vazio em {id}"
    );
    let (pk, sk) = keygen_ml_dsa_65_from_seed(&seed);
    let msg = message_utf8.as_bytes();
    let sig = sk
        .sign_deterministic(msg, ctx)
        .expect("assinatura determinística ML-DSA-65 deve suceder");
    assert!(
        pk.verify(msg, &sig, ctx).is_ok(),
        "autoverificação positiva falhou para {id}"
    );
    let pk_bytes = pk.to_bytes();
    MlDsa65Vector {
        id,
        description,
        algorithm: "ML-DSA-65",
        context_id,
        fips204_context_hex: hex::encode(ctx),
        fips204_context_ascii: ctx_ascii,
        seed_hex: hex::encode(seed),
        message_utf8,
        message_hex: hex::encode(msg),
        payload_blake3_hex: blake3::hash(msg).to_hex().to_string(),
        public_key_hex: hex::encode(pk_bytes),
        signature_hex: hex::encode(sig),
        expected_valid: true,
        failure_reason: None,
    }
}

fn generate_afir() -> AfirManifest {
    let v1 = make_valid_vector(
        "AFIR-MLDSA65-001",
        "Assinatura ML-DSA-65 válida para registro AFiR sob contexto normativo arkhe-afir-v2",
        "afir-v2",
        CTX_AFIR_V2,
        "arkhe-afir-v2",
        [0x11u8; 32],
        "arkhe:afir:v2:record:0000000000000001",
    );
    let v2 = make_valid_vector(
        "AFIR-MLDSA65-002",
        "Assinatura ML-DSA-65 válida sob contexto normativo arkhe-wormgraph-v1",
        "wormgraph-v1",
        CTX_WORMGRAPH_V1,
        "arkhe-wormgraph-v1",
        [0x22u8; 32],
        "arkhe:afir:v2:wormgraph:edge:0001",
    );
    let v3 = make_valid_vector(
        "AFIR-MLDSA65-003",
        "Assinatura ML-DSA-65 válida sob contexto normativo arkhe-evidential-v3",
        "evidential-v3",
        CTX_EVIDENTIAL_V3,
        "arkhe-evidential-v3",
        [0x33u8; 32],
        "arkhe:afir:v2:evidential:receipt:0001",
    );

    // Negativo 1: mensagem adulterada
    let seed4 = [0x44u8; 32];
    let (pk4, sk4) = keygen_ml_dsa_65_from_seed(&seed4);
    let orig_msg4 = "arkhe:afir:v2:record:original";
    let tampered_msg4 = "arkhe:afir:v2:record:tampered";
    let sig4 = sk4
        .sign_deterministic(orig_msg4.as_bytes(), CTX_AFIR_V2)
        .expect("sign");
    assert!(pk4
        .verify(tampered_msg4.as_bytes(), &sig4, CTX_AFIR_V2)
        .is_err());
    let v4 = MlDsa65Vector {
        id: "AFIR-MLDSA65-004",
        description: "Assinatura ML-DSA-65 rejeitada quando a mensagem AFiR é adulterada",
        algorithm: "ML-DSA-65",
        context_id: "afir-v2",
        fips204_context_hex: hex::encode(CTX_AFIR_V2),
        fips204_context_ascii: "arkhe-afir-v2",
        seed_hex: hex::encode(seed4),
        message_utf8: tampered_msg4,
        message_hex: hex::encode(tampered_msg4.as_bytes()),
        payload_blake3_hex: blake3::hash(tampered_msg4.as_bytes()).to_hex().to_string(),
        public_key_hex: hex::encode(pk4.to_bytes()),
        signature_hex: hex::encode(sig4),
        expected_valid: false,
        failure_reason: Some("tampered_message"),
    };

    // Negativo 2: assinatura adulterada
    let seed5 = [0x55u8; 32];
    let (pk5, sk5) = keygen_ml_dsa_65_from_seed(&seed5);
    let msg5 = "arkhe:afir:v2:record:sig-tamper";
    let mut sig5 = sk5
        .sign_deterministic(msg5.as_bytes(), CTX_AFIR_V2)
        .expect("sign");
    sig5[0] ^= 0x01;
    assert!(pk5.verify(msg5.as_bytes(), &sig5, CTX_AFIR_V2).is_err());
    let v5 = MlDsa65Vector {
        id: "AFIR-MLDSA65-005",
        description: "Assinatura ML-DSA-65 rejeitada quando um bit da assinatura é alterado",
        algorithm: "ML-DSA-65",
        context_id: "afir-v2",
        fips204_context_hex: hex::encode(CTX_AFIR_V2),
        fips204_context_ascii: "arkhe-afir-v2",
        seed_hex: hex::encode(seed5),
        message_utf8: msg5,
        message_hex: hex::encode(msg5.as_bytes()),
        payload_blake3_hex: blake3::hash(msg5.as_bytes()).to_hex().to_string(),
        public_key_hex: hex::encode(pk5.to_bytes()),
        signature_hex: hex::encode(sig5),
        expected_valid: false,
        failure_reason: Some("tampered_signature"),
    };

    // Negativo 3: divergência de contexto FIPS 204
    let seed6 = [0x66u8; 32];
    let (pk6, sk6) = keygen_ml_dsa_65_from_seed(&seed6);
    let msg6 = "arkhe:afir:v2:cross-context-isolation";
    let sig6 = sk6
        .sign_deterministic(msg6.as_bytes(), CTX_WORMGRAPH_V1)
        .expect("sign");
    assert!(pk6
        .verify(msg6.as_bytes(), &sig6, CTX_EVIDENTIAL_V3)
        .is_err());
    let v6 = MlDsa65Vector {
        id: "AFIR-MLDSA65-006",
        description: "Assinatura gerada sob arkhe-wormgraph-v1 rejeitada ao verificar sob arkhe-evidential-v3",
        algorithm: "ML-DSA-65",
        context_id: "evidential-v3",
        fips204_context_hex: hex::encode(CTX_EVIDENTIAL_V3),
        fips204_context_ascii: "arkhe-evidential-v3",
        seed_hex: hex::encode(seed6),
        message_utf8: msg6,
        message_hex: hex::encode(msg6.as_bytes()),
        payload_blake3_hex: blake3::hash(msg6.as_bytes()).to_hex().to_string(),
        public_key_hex: hex::encode(pk6.to_bytes()),
        signature_hex: hex::encode(sig6),
        expected_valid: false,
        failure_reason: Some("fips204_context_mismatch"),
    };

    let mut vectors = vec![
        AfirVector::MlDsa65(v1),
        AfirVector::MlDsa65(v2),
        AfirVector::MlDsa65(v3),
        AfirVector::MlDsa65(v4),
        AfirVector::MlDsa65(v5),
        AfirVector::MlDsa65(v6),
    ];
    vectors.extend(migrated_afir_receipt_vectors());

    AfirManifest {
        schema_version: 1,
        domain: "afir_mldsa65",
        manifest_id: "afir_mldsa65_v1",
        version: "2.0.0",
        algorithm: "ML-DSA-65",
        fips_standard: "FIPS 204",
        generator: CANONICAL_GENERATOR,
        fips204_contexts_spec: "spec/fips-204-contexts-v1.md",
        active_contexts: active_contexts(),
        vectors,
    }
}

fn generate_rfc0002() -> Rfc0002Manifest {
    let v1 = make_valid_vector(
        "RFC0002-MLDSA65-001",
        "Envelope RFC-0002 de entrada Wormgraph assinado com ML-DSA-65 e contexto arkhe-wormgraph-v1",
        "wormgraph-v1",
        CTX_WORMGRAPH_V1,
        "arkhe-wormgraph-v1",
        [0xA1u8; 32],
        "rfc0002:v1:wormgraph:entry:seq=1:prev=0000000000000000",
    );
    let v2 = make_valid_vector(
        "RFC0002-MLDSA65-002",
        "Recibo RFC-0002 do daemon evidencial assinado com ML-DSA-65 e contexto arkhe-evidential-v3",
        "evidential-v3",
        CTX_EVIDENTIAL_V3,
        "arkhe-evidential-v3",
        [0xA2u8; 32],
        "rfc0002:v3:evidential:receipt:epoch=42:root=deadbeef",
    );
    let v3 = make_valid_vector(
        "RFC0002-MLDSA65-003",
        "Atestação RFC-0002 com contexto FIPS 204 não vazio arkhe-hybrid-pqc-v1 compatível com arkhe-crypto-pqc",
        "hybrid-pqc-v1",
        CTX_HYBRID_PQC_V1,
        "arkhe-hybrid-pqc-v1",
        [0xA3u8; 32],
        "rfc0002:v1:pqc:attestation:suite=ml-dsa-65",
    );

    // Negativo 1: envelope Wormgraph verificado com contexto divergente (arkhe-hybrid-pqc-v1)
    let seed4 = [0xA4u8; 32];
    let (pk4, sk4) = keygen_ml_dsa_65_from_seed(&seed4);
    let msg4 = "rfc0002:v1:wormgraph:entry:seq=2:context-check";
    let sig4 = sk4
        .sign_deterministic(msg4.as_bytes(), CTX_WORMGRAPH_V1)
        .expect("sign");
    assert!(pk4
        .verify(msg4.as_bytes(), &sig4, CTX_HYBRID_PQC_V1)
        .is_err());
    let v4 = MlDsa65Vector {
        id: "RFC0002-MLDSA65-004",
        description:
            "Envelope RFC-0002 assinado com arkhe-wormgraph-v1 rejeitado sob arkhe-hybrid-pqc-v1",
        algorithm: "ML-DSA-65",
        context_id: "hybrid-pqc-v1",
        fips204_context_hex: hex::encode(CTX_HYBRID_PQC_V1),
        fips204_context_ascii: "arkhe-hybrid-pqc-v1",
        seed_hex: hex::encode(seed4),
        message_utf8: msg4,
        message_hex: hex::encode(msg4.as_bytes()),
        payload_blake3_hex: blake3::hash(msg4.as_bytes()).to_hex().to_string(),
        public_key_hex: hex::encode(pk4.to_bytes()),
        signature_hex: hex::encode(sig4),
        expected_valid: false,
        failure_reason: Some("fips204_context_mismatch"),
    };

    // Negativo 2: recibo evidencial com assinatura adulterada
    let seed5 = [0xA5u8; 32];
    let (pk5, sk5) = keygen_ml_dsa_65_from_seed(&seed5);
    let msg5 = "rfc0002:v3:evidential:receipt:epoch=43:tampered-sig";
    let mut sig5 = sk5
        .sign_deterministic(msg5.as_bytes(), CTX_EVIDENTIAL_V3)
        .expect("sign");
    sig5[10] ^= 0x80;
    assert!(pk5
        .verify(msg5.as_bytes(), &sig5, CTX_EVIDENTIAL_V3)
        .is_err());
    let v5 = MlDsa65Vector {
        id: "RFC0002-MLDSA65-005",
        description:
            "Recibo RFC-0002 evidencial rejeitado quando a assinatura ML-DSA-65 é adulterada",
        algorithm: "ML-DSA-65",
        context_id: "evidential-v3",
        fips204_context_hex: hex::encode(CTX_EVIDENTIAL_V3),
        fips204_context_ascii: "arkhe-evidential-v3",
        seed_hex: hex::encode(seed5),
        message_utf8: msg5,
        message_hex: hex::encode(msg5.as_bytes()),
        payload_blake3_hex: blake3::hash(msg5.as_bytes()).to_hex().to_string(),
        public_key_hex: hex::encode(pk5.to_bytes()),
        signature_hex: hex::encode(sig5),
        expected_valid: false,
        failure_reason: Some("tampered_signature"),
    };

    let mut vectors: Vec<Rfc0002Vector> = vec![v1, v2, v3, v4, v5]
        .into_iter()
        .map(|vector| {
            Rfc0002Vector::MlDsa65(Rfc0002MlDsa65Vector {
                vector,
                kind: "mldsa65_signature",
            })
        })
        .collect();
    vectors.extend(migrated_rfc0002_appendix_vectors());

    Rfc0002Manifest {
        schema_version: 1,
        domain: "rfc0002_conformance",
        manifest_id: "rfc0002_conformance_v1",
        version: "2.0.0",
        rfc: "RFC-0002",
        algorithm: "ML-DSA-65",
        hash_algorithm: "BLAKE3-256",
        fips_standard: "FIPS 204",
        generator: CANONICAL_GENERATOR,
        fips204_contexts_spec: "spec/fips-204-contexts-v1.md",
        active_contexts: active_contexts(),
        vectors,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CliMode {
    Check,
    Write,
    Stdout,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DomainTarget {
    Afir,
    Rfc0002,
    All,
}

impl DomainTarget {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "afir" => Ok(Self::Afir),
            "rfc0002" => Ok(Self::Rfc0002),
            "all" => Ok(Self::All),
            other => Err(format!(
                "Domínio desconhecido: '{other}'. Use 'afir', 'rfc0002' ou 'all'."
            )),
        }
    }

    fn selected_domains(self) -> &'static [DomainTarget] {
        match self {
            Self::Afir => &[Self::Afir],
            Self::Rfc0002 => &[Self::Rfc0002],
            Self::All => &[Self::Afir, Self::Rfc0002],
        }
    }

    fn rel_path(self) -> &'static str {
        match self {
            Self::Afir => AFIR_MANIFEST_REL_PATH,
            Self::Rfc0002 => RFC0002_MANIFEST_REL_PATH,
            Self::All => unreachable!("DomainTarget::All não possui caminho único"),
        }
    }
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("raiz do repositório quadratic-agi")
}

fn render_domain_json(domain: DomainTarget) -> String {
    let body = match domain {
        DomainTarget::Afir => {
            serde_json::to_string_pretty(&generate_afir()).expect("serialize afir")
        }
        DomainTarget::Rfc0002 => {
            serde_json::to_string_pretty(&generate_rfc0002()).expect("serialize rfc0002")
        }
        DomainTarget::All => unreachable!("render_domain_json requer domínio único"),
    };
    format!("{body}\n")
}

fn print_usage() {
    eprintln!(
        "Uso:\n  \
         generate_fips204_vectors --check <afir|rfc0002|all>\n  \
         generate_fips204_vectors --write <afir|rfc0002|all>\n  \
         generate_fips204_vectors <afir|rfc0002>"
    );
}

fn parse_cli(args: &[String]) -> Result<(CliMode, DomainTarget), String> {
    match args {
        [] => Err("Argumentos insuficientes.".to_string()),
        [flag] if flag == "--help" || flag == "-h" => {
            print_usage();
            std::process::exit(0);
        }
        [mode] if mode == "--check" => Ok((CliMode::Check, DomainTarget::All)),
        [mode] if mode == "--write" => Ok((CliMode::Write, DomainTarget::All)),
        [domain] => match DomainTarget::parse(domain)? {
            DomainTarget::All => Err("O domínio 'all' requer '--check' ou '--write'.".to_string()),
            single => Ok((CliMode::Stdout, single)),
        },
        [mode, domain] if mode == "--check" => Ok((CliMode::Check, DomainTarget::parse(domain)?)),
        [mode, domain] if mode == "--write" => Ok((CliMode::Write, DomainTarget::parse(domain)?)),
        _ => Err(format!("Argumentos inválidos: {}", args.join(" "))),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (mode, target) = match parse_cli(&args) {
        Ok(parsed) => parsed,
        Err(err) => {
            eprintln!("ERRO: {err}");
            print_usage();
            std::process::exit(2);
        }
    };

    match mode {
        CliMode::Stdout => {
            print!("{}", render_domain_json(target));
        }
        CliMode::Write => {
            let root = repo_root();
            for &domain in target.selected_domains() {
                let rel_path = domain.rel_path();
                let full_path = root.join(rel_path);
                if let Some(parent) = full_path.parent() {
                    fs::create_dir_all(parent).expect("criar diretório de vetores");
                }
                let content = render_domain_json(domain);
                fs::write(&full_path, content).expect("gravar manifesto de vetores");
                println!("OK: manifesto atualizado em {rel_path}");
            }
        }
        CliMode::Check => {
            let root = repo_root();
            let mut has_drift = false;
            for &domain in target.selected_domains() {
                let rel_path = domain.rel_path();
                let full_path = root.join(rel_path);
                let expected = render_domain_json(domain);
                match fs::read_to_string(&full_path) {
                    Ok(actual) if actual == expected => {
                        println!("OK: {rel_path} está sincronizado com o gerador.");
                    }
                    Ok(_) => {
                        eprintln!(
                            "ERRO: divergência detectada em {rel_path}. \
                             Execute `cargo run --locked -p arkhe-crypto --bin generate_fips204_vectors -- --write all`."
                        );
                        has_drift = true;
                    }
                    Err(err) => {
                        eprintln!("ERRO: falha ao ler {rel_path}: {err}");
                        has_drift = true;
                    }
                }
            }
            if has_drift {
                std::process::exit(1);
            }
        }
    }
}
