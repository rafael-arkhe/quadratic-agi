#[cfg(test)]
mod tests {
    use arkhe_ann_spec::{
        verify_rsi_evidence_bundle, RsiConvergencePolicy, RsiEvidenceBundle, RsiEvidenceError,
        WindingAccumulatorState,
    };

    const RSI_STEP_DELTA_FIXTURE: &str = include_str!("../fixtures/rsi_step_delta_v3_3_sharp.json");

    #[test]
    fn test_e2e_l4_rsi_step_delta_convergence_verification() {
        let bundle: RsiEvidenceBundle =
            serde_json::from_str(RSI_STEP_DELTA_FIXTURE).expect("parse RSI fixture");

        let verified = verify_rsi_evidence_bundle(&bundle)
            .expect("canonical RSI step-delta fixture must verify cleanly");

        let policy = RsiConvergencePolicy::default();
        let mut acc = WindingAccumulatorState::try_new(
            bundle.quasi_periodic_modulus,
            bundle.steps.len().max(1),
            policy.accumulator_bounds,
        )
        .expect("valid accumulator state");
        let mut prev_loss_e6: Option<i64> = None;
        for rec in &bundle.steps {
            let delta = rec.payload.to_canonical_json_bytes().unwrap();
            let metrics = rec
                .payload
                .to_step_metrics(prev_loss_e6, bundle.dim, &policy)
                .expect("fixture metrics must satisfy default convergence policy");
            let prev = acc.accumulator_hash;
            let next = acc
                .wind_step(&delta, &metrics)
                .expect("wind_step must succeed");
            assert!(acc
                .verify_state_transition(&prev, &delta, &next, rec.winding_index, &metrics)
                .is_ok());
            prev_loss_e6 = Some(rec.payload.loss_e6);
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
