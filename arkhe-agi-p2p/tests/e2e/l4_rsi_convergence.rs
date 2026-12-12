#[cfg(test)]
mod tests {
    use arkhe_ann_spec::{
        extract_step_metrics, verify_rsi_evidence_bundle_with_bounds,
        verify_rsi_evidence_bundle_with_policy, ConvergenceBounds, RsiConvergencePolicy,
        RsiEvidenceBundle, RsiEvidenceError, WindingAccumulatorState, FIXED_POINT_SCALE,
    };
    use arkhe_crypto::Ed25519SigningKey;

    const RSI_STEP_DELTA_FIXTURE: &str = include_str!("../fixtures/rsi_step_delta_v3_3_sharp.json");

    #[test]
    fn test_e2e_l4_rsi_step_delta_convergence_verification() {
        let bundle: RsiEvidenceBundle =
            serde_json::from_str(RSI_STEP_DELTA_FIXTURE).expect("parse RSI fixture");
        let trusted_pubkey = Ed25519SigningKey::from_bytes(&[0x42u8; 32])
            .verifying_key()
            .to_bytes();
        let bounds = ConvergenceBounds::try_new(
            4_000 * FIXED_POINT_SCALE,
            100_000,
            0,
            100 * FIXED_POINT_SCALE,
        )
        .expect("valid convergence bounds");

        let verified = verify_rsi_evidence_bundle_with_policy(&bundle, bounds, &[trusted_pubkey])
            .expect("canonical signed RSI step-delta fixture must verify cleanly");

        let policy = RsiConvergencePolicy::default();
        let verified_with_bounds =
            verify_rsi_evidence_bundle_with_bounds(&bundle, &policy, &[trusted_pubkey])
                .expect("canonical signed RSI fixture must satisfy default convergence policy");
        assert_eq!(
            verified_with_bounds.accumulator_hash,
            verified.accumulator_hash
        );

        let mut acc = WindingAccumulatorState::try_new(
            bundle.quasi_periodic_modulus,
            bundle.steps.len().max(1),
            bounds,
        )
        .expect("valid accumulator state");
        let mut prev_loss_e6 = None;
        for rec in &bundle.steps {
            let delta = rec.payload.to_canonical_json_bytes().unwrap();
            let metrics = extract_step_metrics(&rec.payload, prev_loss_e6).unwrap();
            prev_loss_e6 = Some(rec.payload.loss_e6);
            let prev = acc.accumulator_hash;
            let next = acc
                .wind_step(&delta, &metrics)
                .expect("wind_step must succeed");
            assert!(acc
                .verify_state_transition(&prev, &delta, &next, rec.winding_index, &metrics)
                .is_ok());
        }

        assert_eq!(acc.accumulator_hash, verified.accumulator_hash);
        assert_eq!(acc.accumulator_hash.to_hex(), bundle.final_accumulator_hash);

        // Tampering with final accumulator hash in nostr telemetry must fail closed
        let mut tampered = bundle.clone();
        tampered.nostr_event.content.accumulator_hash = Some("00".repeat(32));
        assert!(matches!(
            verify_rsi_evidence_bundle_with_policy(&tampered, bounds, &[trusted_pubkey]),
            Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(_))
        ));
    }
}
