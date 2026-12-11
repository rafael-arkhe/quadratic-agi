#[cfg(test)]
mod tests {
    use arkhe_ann_spec::{
        verify_rsi_evidence_bundle, RsiEvidenceBundle, RsiEvidenceError, WindingAccumulatorState,
    };

    const RSI_STEP_DELTA_FIXTURE: &str =
        include_str!("../fixtures/rsi_step_delta_v3_3_sharp.json");

    #[test]
    fn test_e2e_l4_rsi_step_delta_convergence_verification() {
        let bundle: RsiEvidenceBundle =
            serde_json::from_str(RSI_STEP_DELTA_FIXTURE).expect("parse RSI fixture");

        let verified = verify_rsi_evidence_bundle(&bundle)
            .expect("canonical RSI step-delta fixture must verify cleanly");

        let mut acc = WindingAccumulatorState::new(bundle.quasi_periodic_modulus);
        for rec in &bundle.steps {
            let delta = rec.payload.to_canonical_json_bytes().unwrap();
            let prev = acc.accumulator_hash;
            let next = acc.wind_step(&delta);
            assert!(acc.verify_state_transition(&prev, &delta, &next, rec.winding_index));
        }

        assert_eq!(acc.accumulator_hash, verified.accumulator_hash);
        assert_eq!(acc.accumulator_hash.to_hex(), bundle.final_accumulator_hash);

        // Tampering with final accumulator hash in nostr telemetry must fail closed
        let mut tampered = bundle.clone();
        tampered.nostr_event.content.accumulator_hash = Some("00".repeat(32));
        assert!(matches!(
            verify_rsi_evidence_bundle(&tampered),
            Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(_))
        ));
    }
}
