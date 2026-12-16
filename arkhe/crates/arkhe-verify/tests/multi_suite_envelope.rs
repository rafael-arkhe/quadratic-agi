//! Cross-suite golden vector and downgrade rejection tests for `quadratic-agi/arkhe`.

use arkhe_pqc_core::keygen_ml_dsa_65_from_seed;
use arkhe_verify::{
    blake3_bytes, decode_and_verify_receipt_envelope, verify_receipt_envelope, EnvelopeError,
    Fips204Context, MmrProofRef, ReceiptEnvelope, SuiteId, SuitePolicy,
    RECEIPT_ENVELOPE_VERSION_V1,
};

#[test]
fn verifies_ml_dsa_65_envelope_and_rejects_downgrade() {
    let payload_digest = blake3_bytes(b"arkhe-cross-repo-golden-receipt-v1");
    let mmr = Some(MmrProofRef {
        root: [0x5Au8; 32],
        leaf_index: 1,
        total_leaves: 4,
    });
    let (pk, sk) = keygen_ml_dsa_65_from_seed(&[0x65u8; 32]);
    let pk_bytes = pk.to_bytes();

    let mut env = ReceiptEnvelope::new_ml_dsa_65(
        Fips204Context::ReceiptEnvelopeV1,
        payload_digest,
        mmr,
        Vec::new(),
    );
    let digest = env.canonical_digest();
    env.signature = sk
        .sign_deterministic(&digest, env.context.as_bytes())
        .expect("sign 65")
        .to_vec();

    let (decoded, verified_digest) = decode_and_verify_receipt_envelope(
        &env.encode_cbor(),
        &pk_bytes,
        &SuitePolicy::mldsa65_only(),
    )
    .expect("ml-dsa-65 must verify");
    assert_eq!(decoded, env);
    assert_eq!(verified_digest, digest);

    // Downgrade to MlDsa44 and Ed25519 must fail deterministically.
    let downgrade_44 = ReceiptEnvelope {
        version: RECEIPT_ENVELOPE_VERSION_V1,
        suite: SuiteId::MlDsa44,
        context: Fips204Context::RbbEvidenceV3,
        payload_digest,
        mmr_proof: mmr,
        signature: vec![0u8; 2420],
    };
    assert_eq!(
        verify_receipt_envelope(&downgrade_44, &pk_bytes, &SuitePolicy::mldsa65_only()),
        Err(EnvelopeError::DisallowedSuite {
            suite: SuiteId::MlDsa44
        })
    );

    let downgrade_ed = ReceiptEnvelope {
        suite: SuiteId::Ed25519,
        ..downgrade_44
    };
    assert_eq!(
        verify_receipt_envelope(&downgrade_ed, &[0u8; 32], &SuitePolicy::mldsa65_only()),
        Err(EnvelopeError::DisallowedSuite {
            suite: SuiteId::Ed25519
        })
    );
}

#[cfg(feature = "slh-dsa")]
#[test]
fn verifies_slh_dsa_sha2_128s_envelope_and_enforces_suite_policy() {
    let seed = [0x5Au8; arkhe_pqc_core::SLH_DSA_SHA2_128S_SEED_LEN];
    let (pk, sk) = arkhe_pqc_core::keygen_slh_dsa_sha2_128s_from_seed(&seed)
        .expect("keygen slh-dsa-sha2-128s");
    let payload_digest = blake3_bytes(b"quadratic-agi-slh-dsa-sha2-128s-receipt-v1");
    let mut env = ReceiptEnvelope {
        version: RECEIPT_ENVELOPE_VERSION_V1,
        suite: SuiteId::SlhDsaSha2_128s,
        context: Fips204Context::ReceiptEnvelopeV1,
        payload_digest,
        mmr_proof: None,
        signature: Vec::new(),
    };
    let digest = env.canonical_digest();
    env.signature = sk
        .sign_deterministic(&digest, env.context.as_bytes())
        .expect("sign slh-dsa-sha2-128s")
        .to_vec();

    let policy = SuitePolicy::from_allowed(&[SuiteId::MlDsa65, SuiteId::SlhDsaSha2_128s]);
    let (decoded, verified_digest) =
        decode_and_verify_receipt_envelope(&env.encode_cbor(), &pk.to_bytes(), &policy)
            .expect("slh-dsa-sha2-128s must verify when allowed");
    assert_eq!(decoded, env);
    assert_eq!(verified_digest, digest);

    assert_eq!(
        verify_receipt_envelope(&env, &pk.to_bytes(), &SuitePolicy::mldsa65_only()),
        Err(EnvelopeError::DisallowedSuite {
            suite: SuiteId::SlhDsaSha2_128s
        })
    );
}
