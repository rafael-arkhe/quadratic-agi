#[cfg(test)]
mod tests {
    use arkhe_ann_spec::{
        verify_rsi_evidence_bundle, verify_rsi_evidence_bundle_with_bounds, ConvergenceBounds,
        RsiEvidenceBundle, RsiEvidenceError, WindingAccumulatorState, FIXED_POINT_SCALE,
    };

    const RSI_STEP_DELTA_FIXTURE: &str = include_str!("../fixtures/rsi_step_delta_v3_3_sharp.json");

    fn recompute_bundle_hashes(bundle: &mut RsiEvidenceBundle) {
        let mut prev_hash = Digest32::ZERO;
        let mut winding_index: u64 = 0;
        let mut concatenated_delta_digests = Vec::with_capacity(bundle.steps.len() * 32);

        for record in &mut bundle.steps {
            record.payload.metric_delta_hash = record
                .payload
                .compute_metric_delta_hash()
                .expect("canonical metric digest")
                .to_hex();
            let canonical_delta = record
                .payload
                .to_canonical_json_bytes()
                .expect("canonical delta JSON");
            let delta_digest = hash_blake3(&canonical_delta);
            concatenated_delta_digests.extend_from_slice(delta_digest.as_bytes());

            winding_index = (winding_index + 1) % bundle.quasi_periodic_modulus;
            let mut transition_input = Vec::with_capacity(32 + 8 + canonical_delta.len());
            transition_input.extend_from_slice(prev_hash.as_bytes());
            transition_input.extend_from_slice(&winding_index.to_be_bytes());
            transition_input.extend_from_slice(&canonical_delta);
            let next_hash = hash_blake3(&transition_input);

            record.previous_accumulator_hash = prev_hash.to_hex();
            record.delta_digest = delta_digest.to_hex();
            record.winding_index = winding_index;
            record.accumulator_hash = next_hash.to_hex();
            prev_hash = next_hash;
        }

        bundle.final_accumulator_hash = prev_hash.to_hex();
        bundle.nostr_event.content.accumulator_hash = Some(prev_hash.to_hex());
        bundle.nostr_event.content.delta_bundle_digest =
            Some(hash_blake3(&concatenated_delta_digests).to_hex());
        let signing_key = Ed25519SigningKey::from_bytes(&[0x42u8; 32]);
        let created_at = bundle.nostr_event.created_at.unwrap_or(1_765_423_038);
        bundle
            .nostr_event
            .sign(&signing_key, created_at)
            .expect("re-sign nostr telemetry");
    }

    #[test]
    fn test_e2e_l4_rsi_step_delta_convergence_verification() {
        let bundle: RsiEvidenceBundle =
            serde_json::from_str(RSI_STEP_DELTA_FIXTURE).expect("parse RSI fixture");

        let trusted_pubkeys = vec![bundle.nostr_event.pubkey.clone()];
        let verified = verify_rsi_evidence_bundle(&bundle, &trusted_pubkeys)
            .expect("canonical RSI step-delta fixture must verify cleanly");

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
            prev_loss_e6 = Some(rec.payload.loss_e6);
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
            verify_rsi_evidence_bundle(&tampered, &trusted_pubkeys),
            Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(_))
        ));

        // Stricter node policy ceiling must reject a bundle with weaker committed bounds
        let stricter_policy =
            ConvergenceBounds::try_new(10 * FIXED_POINT_SCALE, 100_000, 0, 100 * FIXED_POINT_SCALE)
                .unwrap();
        assert!(matches!(
            verify_rsi_evidence_bundle_with_bounds(&bundle, &stricter_policy, &trusted_pubkeys),
            Err(RsiEvidenceError::PolicyCeilingExceeded { .. })
        ));
    }

    #[test]
    fn test_e2e_l4_rsi_rejects_divergent_payload_metrics() {
        let base: RsiEvidenceBundle =
            serde_json::from_str(RSI_STEP_DELTA_FIXTURE).expect("parse RSI fixture");
        let trusted_pubkey = Ed25519SigningKey::from_bytes(&[0x42u8; 32])
            .verifying_key()
            .to_bytes();
        let v1_bounds = default_v1_convergence_bounds();

        // grad_norm_e6 excessivo
        let mut excessive_grad = base.clone();
        excessive_grad.steps[0].payload.grad_norm_e6 = (DEFAULT_V1_MAX_GRAD_NORM_FP + 1) as i64;
        recompute_bundle_hashes(&mut excessive_grad);
        assert_eq!(
            verify_rsi_evidence_bundle_with_policy(&excessive_grad, v1_bounds, &[trusted_pubkey]),
            Err(RsiEvidenceError::ConvergenceViolation {
                step: 1,
                source: AnnSpecError::ConvergenceViolation,
            })
        );

        // Salto positivo excessivo em loss_e6
        let mut excessive_loss_jump = base.clone();
        excessive_loss_jump.steps[1].payload.loss_e6 =
            excessive_loss_jump.steps[0].payload.loss_e6 + 100_001;
        recompute_bundle_hashes(&mut excessive_loss_jump);
        assert_eq!(
            verify_rsi_evidence_bundle_with_policy(
                &excessive_loss_jump,
                v1_bounds,
                &[trusted_pubkey]
            ),
            Err(RsiEvidenceError::ConvergenceViolation {
                step: 2,
                source: AnnSpecError::ConvergenceViolation,
            })
        );

        // entropy_e6 fora dos limites
        let mut out_of_range_entropy = base.clone();
        out_of_range_entropy.steps[2].payload.entropy_e6 = (100 * FIXED_POINT_SCALE + 1) as i64;
        recompute_bundle_hashes(&mut out_of_range_entropy);
        assert_eq!(
            verify_rsi_evidence_bundle_with_policy(
                &out_of_range_entropy,
                v1_bounds,
                &[trusted_pubkey]
            ),
            Err(RsiEvidenceError::ConvergenceViolation {
                step: 3,
                source: AnnSpecError::ConvergenceViolation,
            })
        );

        // entropy_e6 negativo
        let mut negative_entropy = base.clone();
        negative_entropy.steps[3].payload.entropy_e6 = -1;
        recompute_bundle_hashes(&mut negative_entropy);
        assert_eq!(
            verify_rsi_evidence_bundle_with_policy(&negative_entropy, v1_bounds, &[trusted_pubkey]),
            Err(RsiEvidenceError::ConvergenceViolation {
                step: 4,
                source: AnnSpecError::ConvergenceViolation,
            })
        );

        // grad_norm_e6 negativo
        let mut negative_grad = base;
        negative_grad.steps[4].payload.grad_norm_e6 = -1;
        recompute_bundle_hashes(&mut negative_grad);
        assert_eq!(
            verify_rsi_evidence_bundle_with_policy(&negative_grad, v1_bounds, &[trusted_pubkey]),
            Err(RsiEvidenceError::ConvergenceViolation {
                step: 5,
                source: AnnSpecError::ConvergenceViolation,
            })
        );
    }
}
