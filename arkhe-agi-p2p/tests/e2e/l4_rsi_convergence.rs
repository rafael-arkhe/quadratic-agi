#[cfg(test)]
mod tests {
    use arkhe_ann_spec::{
        extract_step_metrics, rsi_evidence::RsiNostrEventContent,
        verify_rsi_evidence_bundle_with_policy, verify_signed_rsi_evidence_envelope,
        ConvergenceBounds, RsiEvidenceBundle, RsiEvidenceError, RsiNostrEvent, RsiTrustRoots,
        RsiVerificationPolicy, SignedRsiEvidenceEnvelope, WindingAccumulatorState,
        FIXED_POINT_SCALE,
    };
    use arkhe_crypto::{Ed25519SigningKey as SigningKey, MlDsa65KeyPair};
    use arkhe_openclaw::{
        BftConsensusSimulator, BftError, BftRoundState, BftVote, SelfImprovementProposal,
    };
    use std::collections::HashMap;

    const RSI_STEP_DELTA_FIXTURE: &str = include_str!("../fixtures/rsi_step_delta_v3_3_sharp.json");
    const RSI_SIGNED_ENVELOPE_FIXTURE: &str =
        include_str!("../fixtures/rsi_step_delta_v3_3_sharp_envelope.json");
    const TRUSTED_PRIVKEY_BYTES: [u8; 32] = [0x11; 32];
    const TRUSTED_PUBKEY_HEX: &str =
        "4f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa";

    #[test]
    fn test_e2e_l4_rsi_step_delta_convergence_verification() {
        let bundle: RsiEvidenceBundle =
            serde_json::from_str(RSI_STEP_DELTA_FIXTURE).expect("parse RSI fixture");
        let policy =
            RsiVerificationPolicy::with_training_defaults(vec![TRUSTED_PUBKEY_HEX.to_string()]);

        let verified = verify_rsi_evidence_bundle_with_policy(&bundle, &policy)
            .expect("canonical signed RSI v2 step-delta fixture must verify cleanly");

        let mut acc = WindingAccumulatorState::try_new(
            bundle.quasi_periodic_modulus,
            bundle.steps.len().max(1),
            policy.convergence_bounds,
        )
        .expect("valid accumulator state");
        let mut prev_loss: Option<i64> = None;
        for rec in &bundle.steps {
            let delta = rec.payload.to_canonical_json_bytes().unwrap();
            let metrics = extract_step_metrics(&rec.payload, prev_loss).unwrap();
            let prev = acc.accumulator_hash();
            let next = acc
                .wind_step(&delta, &metrics)
                .expect("wind_step must succeed");
            assert!(acc
                .verify_state_transition(&prev, &delta, &next, rec.winding_index, &metrics)
                .is_ok());
            prev_loss = Some(rec.payload.loss_e6);
        }

        assert_eq!(
            acc.accumulator_hash(),
            verified.accumulator.accumulator_hash()
        );
        assert_eq!(
            acc.accumulator_hash().to_hex(),
            bundle.final_accumulator_hash
        );

        // Strict bounds (default max_weight_norm_fp = 100.0) must reject step 1 grad_norm (~3028.51)
        let strict_policy = RsiVerificationPolicy::new(
            vec![TRUSTED_PUBKEY_HEX.to_string()],
            ConvergenceBounds::try_new(
                100 * FIXED_POINT_SCALE,
                100_000,
                0,
                100 * FIXED_POINT_SCALE,
            )
            .unwrap(),
        );
        assert!(matches!(
            verify_rsi_evidence_bundle_with_policy(&bundle, &strict_policy),
            Err(RsiEvidenceError::ConvergenceViolation { step: 1, .. })
        ));

        // Tampering with final accumulator hash in nostr telemetry and re-signing must fail closed
        let mut tampered = bundle.clone();
        let mut content = tampered.nostr_event.parsed_content().unwrap();
        content.accumulator_hash = Some("00".repeat(32));
        tampered.nostr_event = RsiNostrEvent::sign_nip01(
            &content,
            &TRUSTED_PRIVKEY_BYTES,
            tampered.nostr_event.created_at,
            tampered.nostr_event.tags.clone(),
        )
        .unwrap();
        assert!(matches!(
            verify_rsi_evidence_bundle_with_policy(&tampered, &policy),
            Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(_))
        ));

        // Empty trusted publisher list fails closed
        let empty_policy = RsiVerificationPolicy::with_training_defaults(vec![]);
        assert!(matches!(
            verify_rsi_evidence_bundle_with_policy(&bundle, &empty_policy),
            Err(RsiEvidenceError::UntrustedPublisher(_))
        ));
    }

    #[test]
    fn test_e2e_python_signed_envelope_verifies_in_rust_and_openclaw_bft() {
        let envelope: SignedRsiEvidenceEnvelope = serde_json::from_str(RSI_SIGNED_ENVELOPE_FIXTURE)
            .expect("parse Python-produced SignedRsiEvidenceEnvelope fixture");
        let producer_key = SigningKey::from_bytes(&[7u8; 32]);
        let trust_roots =
            RsiTrustRoots::ed25519_only(vec![producer_key.verifying_key().to_bytes()]);

        // 1. Direct Rust verification of Python-produced Ed25519 envelope
        let verified_acc = verify_signed_rsi_evidence_envelope(
            &envelope,
            &trust_roots,
            ConvergenceBounds::rsi_training_default(),
        )
        .expect("Python-signed envelope must verify byte-for-byte in Rust");
        assert_eq!(
            verified_acc.accumulator_hash().to_hex(),
            envelope.bundle.final_accumulator_hash
        );

        // 2. Empty trust roots fail closed
        assert_eq!(
            verify_signed_rsi_evidence_envelope(
                &envelope,
                &RsiTrustRoots::default(),
                ConvergenceBounds::rsi_training_default(),
            ),
            Err(RsiEvidenceError::UntrustedKey)
        );

        // 3. Full OpenCLAW BFT admission -> supermajority commit -> hybrid PQC approval receipt
        let mut validators = HashMap::new();
        let mut validator_keys = Vec::new();
        for i in 0..4u64 {
            let mut seed = [0u8; 32];
            seed[..8].copy_from_slice(&(i + 100).to_le_bytes());
            let sk = SigningKey::from_bytes(&seed);
            let id = format!("l4-val-{i}");
            validators.insert(id.clone(), sk.verifying_key());
            validator_keys.push((id, sk));
        }
        let mut bft = BftConsensusSimulator::new_with_rsi_governance(
            validators,
            1,
            trust_roots,
            ConvergenceBounds::rsi_training_default(),
        )
        .expect("valid BFT simulator");

        // Tampered envelope rejected before BFT voting starts
        let mut tampered_env = envelope.clone();
        let mut content = tampered_env.bundle.nostr_event.parsed_content().unwrap();
        content.timestamp = "2026-01-01T00:00:00Z".into();
        tampered_env.bundle.nostr_event.content =
            RsiNostrEventContent::Structured(Box::new(content));
        let tampered_prop = SelfImprovementProposal::from_rsi_envelope(
            "rsi-producer".into(),
            "tampered".into(),
            "cid-tampered".into(),
            1770000000,
            tampered_env,
        )
        .unwrap();
        assert_eq!(
            bft.admit_proposal(&tampered_prop),
            Err(BftError::InvalidRsiEvidence(
                RsiEvidenceError::EnvelopeDigestMismatch
            ))
        );

        // Authentic Python-signed envelope admitted, approved by BFT quorum, and co-signed with ML-DSA-65
        let proposal = SelfImprovementProposal::from_rsi_envelope(
            "rsi-producer".into(),
            "verified python RSI run".into(),
            "cid-verified-py".into(),
            1770000001,
            envelope,
        )
        .unwrap();
        let admitted_acc = bft.admit_proposal(&proposal).expect("admit valid proposal");
        assert_eq!(
            admitted_acc.accumulator_hash(),
            verified_acc.accumulator_hash()
        );

        for (id, sk) in &validator_keys[0..3] {
            let vote = BftVote::new_signed(id.clone(), proposal.proposal_id, true, 1, sk).unwrap();
            bft.cast_vote(vote).unwrap();
        }
        assert_eq!(
            bft.evaluate_proposal(&proposal.proposal_id, 1),
            BftRoundState::FinalizedCommit
        );

        let pqc_key = MlDsa65KeyPair::generate();
        let receipt = bft
            .issue_approval_receipt(&proposal.proposal_id, 1, &pqc_key, &validator_keys[0].1)
            .expect("emit hybrid approval receipt");
        assert!(receipt
            .verify_against(
                std::slice::from_ref(&pqc_key.public),
                &[validator_keys[0].1.verifying_key().to_bytes()],
            )
            .is_ok());
    }
}
