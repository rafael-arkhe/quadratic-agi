#[cfg(test)]
mod tests {
    use arkhe_ann_spec::{
        verify_rsi_evidence_bundle, ConvergenceBounds, RsiEvidenceBundle, RsiEvidenceError,
        RsiVerificationPolicy, WindingAccumulatorState,
    };

    const RSI_STEP_DELTA_FIXTURE: &str = include_str!("../fixtures/rsi_step_delta_v3_3_sharp.json");

    #[test]
    fn test_e2e_l4_rsi_step_delta_convergence_verification() {
        let bundle: RsiEvidenceBundle =
            serde_json::from_str(RSI_STEP_DELTA_FIXTURE).expect("parse RSI fixture");
        let pubkey = bundle
            .nostr_event
            .pubkey
            .clone()
            .expect("v2 signed fixture has pubkey");
        let policy = RsiVerificationPolicy::new([pubkey]);

        let verified = verify_rsi_evidence_bundle(&bundle, &policy)
            .expect("canonical signed v2 RSI step-delta fixture must verify cleanly");

        let mut acc = WindingAccumulatorState::try_new(
            bundle.quasi_periodic_modulus,
            bundle.steps.len().max(1),
            ConvergenceBounds::default(),
        )
        .expect("valid accumulator state");
        let mut prev_loss = None;
        for rec in &bundle.steps {
            let delta = rec.payload.to_canonical_json_bytes().unwrap();
            let metrics = rec.payload.to_step_metrics(prev_loss, false).unwrap();
            prev_loss = Some(rec.payload.loss_e6);
            let prev = acc.accumulator_hash;
            let next = acc
                .wind_step(&delta, &metrics)
                .expect("wind_step must succeed");
            assert!(acc
                .verify_state_transition(&prev, &delta, &next, rec.winding_index)
                .is_ok());
        }

        assert_eq!(acc.accumulator_hash, verified.accumulator_hash);
        assert_eq!(acc.accumulator_hash.to_hex(), bundle.final_accumulator_hash);

        // Tampering with final accumulator hash in nostr telemetry must fail closed
        let mut tampered = bundle.clone();
        tampered.nostr_event.content.accumulator_hash = Some("00".repeat(32));
        assert!(matches!(
            verify_rsi_evidence_bundle(&tampered, &policy),
            Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(_))
        ));
    }
}
