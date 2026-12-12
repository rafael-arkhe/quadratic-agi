#[cfg(test)]
mod tests {
    use arkhe_ann_spec::{
        verify_rsi_evidence_bundle, verify_rsi_evidence_bundle_with_registry, ConvergenceBounds,
        RsiEvidenceBundle, RsiEvidenceError, RsiNostrEvent, StepMetrics, WindingAccumulatorState,
        FIXED_POINT_SCALE,
    };
    use arkhe_crypto::TrustRootRegistry;
    use k256::schnorr::SigningKey as SchnorrSigningKey;

    const RSI_STEP_DELTA_FIXTURE: &str = include_str!("../fixtures/rsi_step_delta_v3_3_sharp.json");
    const FIXTURE_PUBKEY_HEX: &str =
        "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";

    fn fixture_pubkey() -> [u8; 32] {
        hex::decode(FIXTURE_PUBKEY_HEX)
            .expect("valid fixture pubkey hex")
            .try_into()
            .expect("32-byte x-only pubkey")
    }

    fn fixture_signing_key() -> SchnorrSigningKey {
        let mut sk = [0u8; 32];
        sk[31] = 3;
        SchnorrSigningKey::from_bytes(&sk).expect("valid test secp256k1 secret key")
    }

    fn fixture_bounds() -> ConvergenceBounds {
        // Step 1 in the sharp fixture has grad_norm_e6 = 3_028_509_766 (~3028.51)
        ConvergenceBounds::try_new(
            5_000 * FIXED_POINT_SCALE,
            100_000,
            0,
            100 * FIXED_POINT_SCALE,
        )
        .expect("valid bounds")
    }

    #[test]
    fn test_e2e_l4_rsi_step_delta_convergence_verification() {
        let bundle: RsiEvidenceBundle =
            serde_json::from_str(RSI_STEP_DELTA_FIXTURE).expect("parse RSI fixture");
        let pubkey = fixture_pubkey();
        let bounds = fixture_bounds();

        let mut registry = TrustRootRegistry::new();
        registry
            .register_secp256k1_xonly(pubkey)
            .expect("register pinned NIP-01 pubkey");

        let verified = verify_rsi_evidence_bundle_with_registry(&bundle, bounds, &registry)
            .expect("canonical signed RSI step-delta fixture must verify cleanly");

        let mut acc = WindingAccumulatorState::try_new(
            bundle.quasi_periodic_modulus,
            bundle.steps.len().max(1),
            bounds,
        )
        .expect("valid accumulator state");
        let mut prev_loss: Option<i64> = None;
        for rec in &bundle.steps {
            let delta = rec.payload.to_canonical_json_bytes().unwrap();
            let loss_delta = match prev_loss {
                None => 0,
                Some(prev) => rec.payload.loss_e6.checked_sub(prev).unwrap(),
            };
            prev_loss = Some(rec.payload.loss_e6);
            let metrics = StepMetrics::new(
                u64::try_from(rec.payload.grad_norm_e6).unwrap(),
                loss_delta,
                u64::try_from(rec.payload.entropy_e6).unwrap(),
            );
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
            verify_rsi_evidence_bundle(&tampered, bounds, &[pubkey]),
            Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(_))
        ));

        // Forged signature without re-signing must fail closed
        let mut forged_sig = bundle.clone();
        forged_sig.nostr_event.sig = "00".repeat(64);
        assert!(matches!(
            verify_rsi_evidence_bundle(&forged_sig, bounds, &[pubkey]),
            Err(RsiEvidenceError::InvalidNostrSignature(_))
        ));
    }
}
