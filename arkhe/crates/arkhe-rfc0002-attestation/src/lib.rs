//! Reexportação enxuta do kernel canônico de atestação RFC-0002 em [`arkhe_core::rfc0002`].
//!
//! Toda a implementação normativa (`AKG-CBOR-v1`, digests BLAKE3 separados por domínio,
//! `AttestationRecord` com assinaturas únicas e híbridas Ed25519 + FIPS 204 ML-DSA-65 e
//! conformidade RFC-0002) reside em `arkhe-chain/kernel/arkhe-core/src/rfc0002.rs`.

pub use arkhe_core::canonical::{decode_canonical, Cbor, DecodeError};
pub use arkhe_core::rfc0002 as evidence;
pub use arkhe_core::rfc0002::*;
pub use arkhe_core::Digest32;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reexported_attestation_record_supports_hybrid_cbor_roundtrip() {
        let mut rec = AttestationRecord {
            name: "arkhe-rfc0002-reexport-test".into(),
            item_count: 2,
            falsifier_count: 2,
            status: "verified".into(),
            artifact_hash: "a".repeat(64),
            tree_commit: "b".repeat(40),
            counterexamples_executed: 4,
            counterexamples_survived: 0,
            counterexamples_equivalent: 0,
            record_hash: None,
            signature_algorithm: None,
            signer_public_key: None,
            signature: None,
            ed25519_public_key: None,
            ed25519_signature: None,
            mldsa65_public_key: None,
            mldsa65_signature: None,
        };

        let digest = rec.compute_digest();
        let msg = rec.signing_message();
        let (ed_pk, ed_sk) = generate_ed25519_keypair();
        let ed_sig = sign_ed25519(&ed_sk, &msg).unwrap();
        let (pq_pk, pq_sk) = generate_mldsa65_keypair().unwrap();
        let pq_sig = sign_mldsa65(&pq_sk, &msg).unwrap();

        rec.record_hash = Some(hex::encode(digest));
        rec.ed25519_public_key = Some(ed_pk.to_vec());
        rec.ed25519_signature = Some(ed_sig.to_vec());
        rec.mldsa65_public_key = Some(pq_pk.clone());
        rec.mldsa65_signature = Some(pq_sig.clone());

        let cbor = rec.to_canonical_cbor();
        let decoded = AttestationRecord::from_canonical_cbor(&cbor).unwrap();
        assert_eq!(decoded, rec);
        assert_eq!(decoded.compute_digest(), digest);
        assert!(verify_ed25519(
            &ed_pk,
            &decoded.signing_message(),
            &ed_sig,
            &[ed_pk.to_vec()]
        ));
        assert!(verify_mldsa65(
            &pq_pk,
            &decoded.signing_message(),
            &pq_sig,
            std::slice::from_ref(&pq_pk)
        ));
    }

    #[test]
    fn mldsa65_uses_rfc0002_v1_context_and_rejects_empty_context() {
        use fips204::ml_dsa_65;
        use fips204::traits::{SerDes, Signer, Verifier};

        assert_eq!(FIPS204_CTX_RFC0002_V1, b"arkhe-rfc0002-v1");

        let (pk, sk) = generate_mldsa65_keypair().unwrap();
        let msg = b"arkhe-rfc0002-context-check";
        let sig = sign_mldsa65(&sk, msg).unwrap();

        assert!(verify_mldsa65(&pk, msg, &sig, std::slice::from_ref(&pk)));

        let sk_arr: [u8; MLDSA65_SECRET_KEY_LEN] = sk.as_slice().try_into().unwrap();
        let raw_sk = ml_dsa_65::PrivateKey::try_from_bytes(sk_arr).unwrap();
        let empty_ctx_sig = raw_sk.try_sign(msg, &[]).unwrap();
        assert!(!verify_mldsa65(
            &pk,
            msg,
            &empty_ctx_sig,
            std::slice::from_ref(&pk)
        ));

        let pk_arr: [u8; MLDSA65_PUBLIC_KEY_LEN] = pk.as_slice().try_into().unwrap();
        let raw_pk = ml_dsa_65::PublicKey::try_from_bytes(pk_arr).unwrap();
        let sig_arr: [u8; MLDSA65_SIGNATURE_LEN] = sig.as_slice().try_into().unwrap();
        assert!(raw_pk.verify(msg, &sig_arr, b"arkhe-rfc0002-v1"));
        assert!(!raw_pk.verify(msg, &sig_arr, &[]));
    }
}
