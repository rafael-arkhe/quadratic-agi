#[cfg(test)]
mod tests {
    use arkhe_ann_spec::{
        verify_rsi_evidence_bundle_with_policy, ConvergenceBounds, RsiEvidenceBundle,
        RsiEvidenceError, WindingAccumulatorState, FIXED_POINT_SCALE,
    };
    use arkhe_crypto::TrustRootRegistry;
    use k256::schnorr::SigningKey as SchnorrSigningKey;

    const RSI_STEP_DELTA_FIXTURE: &str = include_str!("../fixtures/rsi_step_delta_v3_3_sharp.json");
    const FIXTURE_PUBKEY_HEX: &str =
        "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";

    #[test]
    fn test_e2e_l4_rsi_step_delta_convergence_verification() {
        let bundle: RsiEvidenceBundle =
            serde_json::from_str(RSI_STEP_DELTA_FIXTURE).expect("parse RSI fixture");
        let policy = ConvergenceBounds::default();
        let trusted_pubkey = Ed25519SigningKey::from_bytes(&[0x42u8; 32])
            .verifying_key()
            .to_bytes();

        let verified = verify_rsi_evidence_bundle_with_policy(&bundle, &policy, &[trusted_pubkey])
            .expect("canonical signed RSI v2 step-delta fixture must verify cleanly");

        let mut acc = WindingAccumulatorState::try_new(
            bundle.quasi_periodic_modulus,
            bundle.steps.len().max(1),
            bundle.convergence_bounds,
        )
        .expect("valid accumulator state");
        for rec in &bundle.steps {
            let delta = rec.payload.to_canonical_json_bytes().unwrap();
            let metrics = rec.payload.to_step_metrics(rec.payload.step_index).unwrap();
            let prev = acc.accumulator_hash();
            let next = acc
                .wind_step(&delta, &metrics)
                .expect("wind_step must succeed");
            assert!(acc
                .verify_state_transition(&prev, &delta, &next, rec.winding_index, &metrics)
                .is_ok());
        }

        assert_eq!(acc.accumulator_hash(), verified.accumulator_hash());
        assert_eq!(
            acc.accumulator_hash().to_hex(),
            bundle.final_accumulator_hash
        );

        // Strict bounds (default max_weight_norm_fp = 100.0) must reject step 1 grad_norm (~3028.51)
        assert_eq!(
            verify_rsi_evidence_bundle(&bundle, ConvergenceBounds::default(), &[pubkey]),
            Err(RsiEvidenceError::ConvergenceViolation { step: 1 })
        );

        // Tampering with final accumulator hash in nostr telemetry and re-signing must fail closed
        let mut tampered = bundle.clone();
        let mut content = tampered.nostr_event.parse_content().unwrap();
        content.accumulator_hash = Some("00".repeat(32));
        tampered.nostr_event = RsiNostrEvent::sign_new(
            &fixture_signing_key(),
            tampered.nostr_event.created_at,
            tampered.nostr_event.kind,
            tampered.nostr_event.tags.clone(),
            &content,
            &[0u8; 32],
        )
        .unwrap();
        assert!(matches!(
            verify_rsi_evidence_bundle_with_policy(&tampered, &policy, &[trusted_pubkey]),
            Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(_))
        ));

        // Stricter node policy ceiling must reject a bundle with weaker committed bounds
        let stricter_policy =
            ConvergenceBounds::try_new(10 * FIXED_POINT_SCALE, 100_000, 0, 100 * FIXED_POINT_SCALE)
                .unwrap();
        assert_eq!(
            verify_rsi_evidence_bundle_with_policy(&bundle, &stricter_policy, &[trusted_pubkey]),
            Err(RsiEvidenceError::PolicyCeilingExceeded)
        );
    }
}
