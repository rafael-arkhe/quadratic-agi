//! Reexportação enxuta do kernel canônico de atestação RFC-0002 em [`arkhe_core::rfc0002`].
//!
//! Toda a implementação normativa (`AKG-CBOR-v1`, digests BLAKE3 separados por domínio,
//! `AttestationRecord` com assinaturas únicas e híbridas Ed25519 + FIPS 204 ML-DSA-65 e
//! conformidade RFC-0002) reside em `arkhe-chain/kernel/arkhe-core/src/rfc0002.rs`.

use arkhe_verify_primitives::{verify_ml_dsa_65, Fips204Context as CanonicalFips204Context};
use serde::{Deserialize, Serialize};

pub use arkhe_core::canonical::{decode_canonical, Cbor, DecodeError};
pub use arkhe_core::rfc0002 as evidence;
pub use arkhe_core::rfc0002::*;
pub use arkhe_core::Digest32;

/// Structured warning code emitted when `ContextPolicy::LegacyAudit` accepts a pre-cutover
/// RFC-0002 ML-DSA-65 signature created with an empty (`&[]`) FIPS 204 context.
pub const RFC0002_LEGACY_EMPTY_CONTEXT_USED: &str = "RFC0002_LEGACY_EMPTY_CONTEXT_USED";

/// Sunset date for `legacy-fips204-context-audit` fallback verification.
pub const LEGACY_FIPS204_CONTEXT_SUNSET_DATE: &str = "2027-06-30";

/// Tracking ticket for removing `legacy-fips204-context-audit`.
pub const LEGACY_FIPS204_CONTEXT_REMOVAL_TICKET: &str = "ARKHE-FIPS204-LEGACY-SUNSET";

/// FIPS 204 context verification policy.
///
/// Defaults to [`ContextPolicy::Strict`], which requires `FIPS204_CTX_RFC0002_V1`
/// and rejects empty (`&[]`) or mismatched contexts fail-closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ContextPolicy {
    /// Strict mode (default): require the canonical registered FIPS 204 context.
    #[default]
    Strict,
    /// Opt-in legacy audit mode for verifying pre-cutover signatures created with `&[]`.
    /// Sunset date: `2027-06-30` (`ARKHE-FIPS204-LEGACY-SUNSET`).
    #[cfg(feature = "legacy-fips204-context-audit")]
    LegacyAudit,
}

/// Structured warning emitted when a legacy context fallback is used during audit verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyContextWarning {
    pub code: String,
    pub message: String,
    pub sunset_date: String,
    pub removal_ticket: String,
}

/// Result of policy-aware ML-DSA-65 signature verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationOutcome {
    pub verified: bool,
    pub warnings: Vec<LegacyContextWarning>,
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Verifies a FIPS 204 ML-DSA-65 signature under an explicit [`ContextPolicy`].
///
/// Under [`ContextPolicy::Strict`], only `FIPS204_CTX_RFC0002_V1` is accepted.
/// Under `ContextPolicy::LegacyAudit` (requires Cargo feature `legacy-fips204-context-audit`),
/// if canonical context verification fails, a fallback check against `&[]` is attempted and,
/// when valid, emits a [`RFC0002_LEGACY_EMPTY_CONTEXT_USED`] warning.
pub fn verify_mldsa65_with_policy(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    trusted_keys: &[Vec<u8>],
    policy: ContextPolicy,
) -> VerificationOutcome {
    let rejected = VerificationOutcome {
        verified: false,
        warnings: Vec::new(),
    };
    if public_key.len() != MLDSA65_PUBLIC_KEY_LEN || signature.len() != MLDSA65_SIGNATURE_LEN {
        return rejected;
    }
    if trusted_keys.is_empty()
        || !trusted_keys
            .iter()
            .any(|k| constant_time_eq(k.as_slice(), public_key))
    {
        return rejected;
    }
    if verify_ml_dsa_65(
        message,
        signature,
        public_key,
        CanonicalFips204Context::Rfc0002V1,
    )
    .is_ok()
    {
        return VerificationOutcome {
            verified: true,
            warnings: Vec::new(),
        };
    }

    #[cfg(feature = "legacy-fips204-context-audit")]
    if matches!(policy, ContextPolicy::LegacyAudit) {
        use fips204::ml_dsa_65;
        use fips204::traits::{SerDes as _, Verifier as _};

        let Ok(pk_arr): Result<[u8; MLDSA65_PUBLIC_KEY_LEN], _> = public_key.try_into() else {
            return rejected;
        };
        let Ok(sig_arr): Result<[u8; MLDSA65_SIGNATURE_LEN], _> = signature.try_into() else {
            return rejected;
        };
        let Ok(pk) = ml_dsa_65::PublicKey::try_from_bytes(pk_arr) else {
            return rejected;
        };
        if pk.verify(message, &sig_arr, &[]) {
            return VerificationOutcome {
                verified: true,
                warnings: vec![LegacyContextWarning {
                    code: RFC0002_LEGACY_EMPTY_CONTEXT_USED.to_string(),
                    message: "Verified pre-cutover RFC-0002 ML-DSA-65 signature using legacy empty FIPS 204 context (&[]); expected arkhe-rfc0002-v1.".to_string(),
                    sunset_date: LEGACY_FIPS204_CONTEXT_SUNSET_DATE.to_string(),
                    removal_ticket: LEGACY_FIPS204_CONTEXT_REMOVAL_TICKET.to_string(),
                }],
            };
        }
    }

    let _ = policy;
    rejected
}

/// Extension trait adding policy-aware ML-DSA-65 verification to [`TrustStore`].
pub trait TrustStorePolicyExt {
    fn verify_mldsa65_with_policy(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
        policy: ContextPolicy,
    ) -> VerificationOutcome;
}

impl TrustStorePolicyExt for TrustStore {
    fn verify_mldsa65_with_policy(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
        policy: ContextPolicy,
    ) -> VerificationOutcome {
        if !self.contains_mldsa65(public_key) {
            return VerificationOutcome {
                verified: false,
                warnings: Vec::new(),
            };
        }
        verify_mldsa65_with_policy(
            public_key,
            message,
            signature,
            &[public_key.to_vec()],
            policy,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fips204::ml_dsa_65;
    use fips204::traits::SerDes as _;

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

    #[test]
    fn mldsa65_strict_verification_rejects_empty_and_wrong_contexts() {
        use fips204::traits::Signer as _;

        let msg = b"rfc0002-context-separation-test";
        let (pq_pk, pq_sk) = generate_mldsa65_keypair().unwrap();
        let sk_arr: [u8; MLDSA65_SECRET_KEY_LEN] = pq_sk.as_slice().try_into().unwrap();
        let sk = ml_dsa_65::PrivateKey::try_from_bytes(sk_arr).unwrap();

        // Active signer always emits FIPS204_CTX_RFC0002_V1.
        let strict_sig = sign_mldsa65(&pq_sk, msg).unwrap();
        let strict_outcome = verify_mldsa65_with_policy(
            &pq_pk,
            msg,
            &strict_sig,
            std::slice::from_ref(&pq_pk),
            ContextPolicy::Strict,
        );
        assert!(strict_outcome.verified);
        assert!(strict_outcome.warnings.is_empty());

        // Pre-cutover empty-context signature MUST be rejected in strict mode.
        let legacy_empty_sig = sk.try_sign(msg, &[]).unwrap();
        #[cfg(not(feature = "legacy-empty-ctx-verify"))]
        assert!(!verify_mldsa65(
            &pq_pk,
            msg,
            &legacy_empty_sig,
            std::slice::from_ref(&pq_pk)
        ));
        let empty_strict = verify_mldsa65_with_policy(
            &pq_pk,
            msg,
            &legacy_empty_sig,
            std::slice::from_ref(&pq_pk),
            ContextPolicy::Strict,
        );
        assert!(!empty_strict.verified);
        assert!(empty_strict.warnings.is_empty());

        // Wrong non-empty context MUST always be rejected.
        let wrong_ctx_sig = sk.try_sign(msg, b"arkhe-afir-v2").unwrap();
        assert!(!verify_mldsa65(
            &pq_pk,
            msg,
            &wrong_ctx_sig,
            std::slice::from_ref(&pq_pk)
        ));
    }

    #[cfg(feature = "legacy-fips204-context-audit")]
    #[test]
    fn mldsa65_legacy_audit_accepts_empty_context_with_warning_and_rejects_wrong_context() {
        use fips204::traits::Signer as _;

        let msg = b"rfc0002-legacy-audit-test";
        let (pq_pk, pq_sk) = generate_mldsa65_keypair().unwrap();
        let sk_arr: [u8; MLDSA65_SECRET_KEY_LEN] = pq_sk.as_slice().try_into().unwrap();
        let sk = ml_dsa_65::PrivateKey::try_from_bytes(sk_arr).unwrap();

        let legacy_empty_sig = sk.try_sign(msg, &[]).unwrap();
        let outcome = verify_mldsa65_with_policy(
            &pq_pk,
            msg,
            &legacy_empty_sig,
            std::slice::from_ref(&pq_pk),
            ContextPolicy::LegacyAudit,
        );
        assert!(outcome.verified);
        assert_eq!(outcome.warnings.len(), 1);
        assert_eq!(outcome.warnings[0].code, RFC0002_LEGACY_EMPTY_CONTEXT_USED);
        assert_eq!(
            outcome.warnings[0].sunset_date,
            LEGACY_FIPS204_CONTEXT_SUNSET_DATE
        );
        assert_eq!(
            outcome.warnings[0].removal_ticket,
            LEGACY_FIPS204_CONTEXT_REMOVAL_TICKET
        );

        // Wrong non-empty context MUST still be rejected even in LegacyAudit mode.
        let wrong_ctx_sig = sk.try_sign(msg, b"arkhe-afir-v2").unwrap();
        let wrong_outcome = verify_mldsa65_with_policy(
            &pq_pk,
            msg,
            &wrong_ctx_sig,
            std::slice::from_ref(&pq_pk),
            ContextPolicy::LegacyAudit,
        );
        assert!(!wrong_outcome.verified);
        assert!(wrong_outcome.warnings.is_empty());
    }

    #[test]
    fn default_manifest_never_enables_legacy_fips204_context_audit() {
        let cargo_toml = include_str!("../Cargo.toml");
        for line in cargo_toml.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("default") && trimmed.contains('=') {
                assert!(
                    !trimmed.contains("legacy-fips204-context-audit"),
                    "arkhe-rfc0002-attestation default feature must never enable legacy-fips204-context-audit"
                );
            }
        }
    }
}
