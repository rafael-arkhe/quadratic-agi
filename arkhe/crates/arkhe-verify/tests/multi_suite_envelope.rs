//! Cross-suite golden vector and downgrade rejection tests for `quadratic-agi/arkhe`.

use arkhe_verify::{
    blake3_bytes, decode_and_verify_receipt_envelope, verify_receipt_envelope, EnvelopeError,
    Fips204Context, MmrProofRef, ReceiptEnvelope, SuiteId, SuitePolicy,
    RECEIPT_ENVELOPE_VERSION_V1,
};
use fips204::traits::{KeyGen, SerDes, Signer};

#[test]
fn verifies_ml_dsa_65_envelope_and_rejects_downgrade() {
    let payload_digest = blake3_bytes(b"arkhe-cross-repo-golden-receipt-v1");
    let mmr = Some(MmrProofRef {
        root: [0x5Au8; 32],
        leaf_index: 1,
        total_leaves: 4,
    });
    let (pk, sk) = fips204::ml_dsa_65::KG::keygen_from_seed(&[0x65u8; 32]);
    let pk_bytes = pk.into_bytes();

    let mut env = ReceiptEnvelope::new_ml_dsa_65(
        Fips204Context::ReceiptEnvelopeV1,
        payload_digest,
        mmr,
        Vec::new(),
    );
    let digest = env.canonical_digest();
    env.signature = sk
        .try_sign_with_seed(&[0u8; 32], &digest, env.context.as_bytes())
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
