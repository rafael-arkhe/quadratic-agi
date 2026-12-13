#[cfg(test)]
mod tests {
    use arkhe_ann_spec::{
        verify_rsi_evidence_bundle, verify_rsi_evidence_bundle_with_bounds, ConvergenceBounds,
        RsiEvidenceBundle, RsiEvidenceError, WindingAccumulatorState, FIXED_POINT_SCALE,
    };

    const RSI_STEP_DELTA_FIXTURE: &str = include_str!("../fixtures/rsi_step_delta_v3_3_sharp.json");

    #[test]
    fn test_e2e_l4_rsi_step_delta_convergence_verification() {
        let bundle: RsiEvidenceBundle =
            serde_json::from_str(RSI_STEP_DELTA_FIXTURE).expect("parse RSI fixture");

        let verified = verify_rsi_evidence_bundle(&bundle)
            .expect("canonical RSI step-delta fixture must verify cleanly");

        let mut acc = WindingAccumulatorState::try_new(
            bundle.quasi_periodic_modulus,
            bundle.steps.len().max(1),
            bundle.convergence_bounds,
        )
        .expect("valid accumulator state");
        for rec in &bundle.steps {
            let delta = rec.payload.to_canonical_json_bytes().unwrap();
            let prev = acc.accumulator_hash();
            let metrics = rec.payload.to_step_metrics(rec.payload.step_index).unwrap();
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

        // Tampering with NIP-01 nostr signature must fail closed
        let mut tampered = bundle.clone();
        tampered.nostr_event.sig = "00".repeat(64);
        assert!(matches!(
            verify_rsi_evidence_bundle(&tampered),
            Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(_))
        ));

        // Stricter node policy ceiling must reject a bundle with weaker committed bounds
        let stricter_policy =
            ConvergenceBounds::try_new(10 * FIXED_POINT_SCALE, 100_000, 0, 100 * FIXED_POINT_SCALE)
                .unwrap();
        assert!(matches!(
            verify_rsi_evidence_bundle_with_bounds(&bundle, &stricter_policy),
            Err(RsiEvidenceError::PolicyCeilingExceeded { .. })
        ));
    }
}
