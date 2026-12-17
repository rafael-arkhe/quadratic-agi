//! Verificador canônico `SafetyEpochLease` v2 e barramento de memória compartilhada
//! para `arkhe-jules-safety-sidecar`.
//!
//! Delega diretamente ao crate compartilhado `arkhe-safety-lease-core`
//! (`ARKHE:SAFETY:EPOCH_LEASE:v2\0`), garantindo compatibilidade binária exata
//! (incluindo tag `Option` em `revocation_reason`) entre `arkhe-chain`, `arkhe`
//! e `quadratic-agi`.

pub use arkhe_safety_lease_core::{
    derive_evm_proof_hash, encode_canonical_signing_bytes_v2, LeaseSignature, SafetyEpochLease,
    SafetyEpochLeaseVerifier, SafetyLeaseError, SharedMemoryLeaseBus, DEFAULT_MAX_CLOCK_SKEW_SECS,
    DEFAULT_SAFETY_LEASE_BUS_PATH, EVM_HEARTBEAT_PROOF_DOMAIN, GOLDEN_VECTORS_V2_JSON,
    SAFETY_EPOCH_LEASE_DOMAIN, SAFETY_EPOCH_LEASE_VERSION, SAFETY_LEASE_BUS_PATH_ENV,
};

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{SigningKey, VerifyingKey};
    use serde::Deserialize;
    use std::time::{Instant, SystemTime, UNIX_EPOCH};

    #[test]
    fn poisoned_state_mutex_fails_closed_with_unavailable() {
        let signing_key = SigningKey::from_bytes(&[0x42u8; 32]);
        let verifier = SafetyEpochLeaseVerifier::with_single_key(
            "dist-poison-v1",
            signing_key.verifying_key(),
        );

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut lease = SafetyEpochLease {
            version: SAFETY_EPOCH_LEASE_VERSION,
            epoch_id: 1,
            juno_block_height: 100,
            juno_block_time_secs: now,
            juno_block_hash: "juno_hash_poison".into(),
            evm_proof_hash: "ef".repeat(32),
            global_estop: false,
            safety_veto_active: false,
            local_estop_revoked: false,
            revocation_reason: None,
            issued_at_unix_secs: now,
            ttl_secs: 60,
            max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
            threshold: 1,
            signatures: Vec::new(),
        };
        lease.sign_with("dist-poison-v1", &signing_key);

        verifier.poison_state_for_test();

        let err = verifier
            .verify_lease_at(&lease, now, Instant::now())
            .expect_err("poisoned mutex must fail closed");
        assert!(
            matches!(err, SafetyLeaseError::Unavailable(_)),
            "expected SafetyLeaseError::Unavailable on poisoned mutex, got: {err:?}"
        );
    }

    #[test]
    fn golden_vectors_v2_match_canonical_encoding_and_verification() {
        #[derive(Deserialize)]
        struct VectorEntry {
            now_unix_secs: u64,
            expected_evm_proof_hash: String,
            canonical_signing_bytes_hex: String,
            lease: SafetyEpochLease,
        }

        #[derive(Deserialize)]
        struct GoldenVectors {
            signer_key_id: String,
            signer_verifying_key_hex: String,
            nominal_none: VectorEntry,
            revoked_some: VectorEntry,
            legacy_v1: VectorEntry,
        }

        let vectors: GoldenVectors =
            serde_json::from_str(GOLDEN_VECTORS_V2_JSON).expect("parse golden v2 vectors");
        let vk_bytes: [u8; 32] = hex::decode(&vectors.signer_verifying_key_hex)
            .unwrap()
            .try_into()
            .unwrap();
        let vk = VerifyingKey::from_bytes(&vk_bytes).unwrap();
        let verifier = SafetyEpochLeaseVerifier::with_single_key(&vectors.signer_key_id, vk);
        let mono = Instant::now();

        let nominal = &vectors.nominal_none;
        assert_eq!(
            hex::encode(derive_evm_proof_hash(
                nominal.lease.juno_block_height,
                nominal.lease.juno_block_time_secs,
                &nominal.lease.juno_block_hash,
            )),
            nominal.expected_evm_proof_hash
        );
        assert_eq!(
            hex::encode(nominal.lease.canonical_signing_bytes()),
            nominal.canonical_signing_bytes_hex
        );
        verifier
            .verify_lease_at(&nominal.lease, nominal.now_unix_secs, mono)
            .expect("golden nominal v2 lease must verify");

        let revoked = &vectors.revoked_some;
        assert_eq!(
            hex::encode(revoked.lease.canonical_signing_bytes()),
            revoked.canonical_signing_bytes_hex
        );
        let mut stripped = revoked.lease.clone();
        stripped.local_estop_revoked = false;
        stripped.revocation_reason = None;
        assert!(matches!(
            verifier.verify_lease_at(&stripped, revoked.now_unix_secs, mono),
            Err(SafetyLeaseError::InvalidSignature { .. })
        ));

        let legacy = &vectors.legacy_v1;
        assert_eq!(
            verifier.verify_lease_at(&legacy.lease, legacy.now_unix_secs, mono),
            Err(SafetyLeaseError::UnsupportedVersion(1))
        );
    }
}
