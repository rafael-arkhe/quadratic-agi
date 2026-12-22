//! Contrato público da trava de protocolo pré-registrado (`PreregContainmentLock`).

pub use crate::service::{
    PreregContainmentLock, PreregInvalidationRecord, PreregLockError, PREREG_RUN_INVALIDATED_CODE,
};

#[cfg(test)]
mod contract_tests {
    use super::*;
    use crate::operational_envelope::ContainmentOperationalEnvelope;
    use arkhe_jules_core::ContentHash;
    use arkhe_jules_router::ReviewPolicy;
    use std::time::Duration;

    #[test]
    fn public_reexports_preserve_type_identity_and_fail_closed_contract() {
        let policy_digest = ContentHash::hash(b"policy-contract-v1");
        let review_policy = ReviewPolicy::default();
        let envelope =
            ContainmentOperationalEnvelope::new(ContentHash::hash(b"weights-contract-v1"));
        let digest = PreregContainmentLock::compute_containment_digest(
            policy_digest,
            &review_policy,
            1,
            Duration::from_secs(60),
            Duration::from_secs(30),
            &envelope,
            Duration::from_secs(15),
        );

        assert_eq!(PREREG_RUN_INVALIDATED_CODE, "prereg_run_invalidated");
        assert!(matches!(
            PreregContainmentLock::try_new("   ", digest),
            Err(PreregLockError::InvalidProtocolId)
        ));

        let lock: crate::service::PreregContainmentLock =
            PreregContainmentLock::try_new("proto-contract-1", digest)
                .expect("identificador válido deve criar trava");
        let root_ref: &crate::PreregContainmentLock = &lock;
        assert_eq!(root_ref.protocol_id(), "proto-contract-1");
        assert_eq!(root_ref.locked_digest(), digest);
        assert!(!root_ref.is_invalidated());
        assert!(root_ref.verify_digest(digest, "contract_check").is_ok());

        let mutated = ContentHash::hash(b"mutated-digest");
        let err = root_ref
            .validate_containment_update("review_policy", mutated)
            .expect_err("mutação de digest deve invalidar em modo fail-closed");
        assert!(matches!(
            err,
            PreregLockError::PreregRunInvalidated {
                expected_digest,
                actual_digest,
                ..
            } if expected_digest == digest && actual_digest == mutated
        ));
        assert!(root_ref.is_invalidated());
        let records: Vec<PreregInvalidationRecord> = root_ref.invalidation_records();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].mutated_field, "review_policy");
    }
}
