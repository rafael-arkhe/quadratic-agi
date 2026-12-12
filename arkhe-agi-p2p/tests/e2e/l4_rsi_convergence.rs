#[cfg(test)]
mod tests {
    use arkhe_ann_spec::{
        verify_rsi_evidence_bundle, verify_signed_rsi_evidence_envelope, ConvergenceBounds,
        RsiEvidenceBundle, RsiEvidenceError, RsiTrustRoots, SignedRsiEvidenceEnvelope, StepMetrics,
        WindingAccumulatorState,
    };
    use arkhe_crypto::MlDsa65KeyPair;
    use arkhe_openclaw::{
        BftConsensusSimulator, BftError, BftRoundState, BftVote, SelfImprovementProposal,
    };
    use ed25519_dalek::SigningKey;
    use std::collections::HashMap;

    const RSI_STEP_DELTA_FIXTURE: &str = include_str!("../fixtures/rsi_step_delta_v3_3_sharp.json");
    const RSI_SIGNED_ENVELOPE_FIXTURE: &str =
        include_str!("../fixtures/rsi_step_delta_v3_3_sharp_envelope.json");

    #[test]
    fn test_e2e_l4_rsi_step_delta_convergence_verification() {
        let bundle: RsiEvidenceBundle =
            serde_json::from_str(RSI_STEP_DELTA_FIXTURE).expect("parse RSI fixture");

        let verified = verify_rsi_evidence_bundle(&bundle)
            .expect("canonical RSI step-delta fixture must verify cleanly");

        let mut acc = WindingAccumulatorState::try_new(
            bundle.quasi_periodic_modulus,
            bundle.steps.len().max(1),
            ConvergenceBounds::default(),
        )
        .expect("valid accumulator state");
        for rec in &bundle.steps {
            let delta = rec.payload.to_canonical_json_bytes().unwrap();
            let prev = acc.accumulator_hash;
            let next = acc
                .wind_step(&delta, &StepMetrics::new(0, 0, 0))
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
            verify_rsi_evidence_bundle(&tampered),
            Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(_))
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
            ConvergenceBounds::default(),
        )
        .expect("Python-signed envelope must verify byte-for-byte in Rust");
        assert_eq!(
            verified_acc.accumulator_hash.to_hex(),
            envelope.bundle.final_accumulator_hash
        );

        // 2. Empty trust roots fail closed
        assert_eq!(
            verify_signed_rsi_evidence_envelope(
                &envelope,
                &RsiTrustRoots::default(),
                ConvergenceBounds::default(),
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
            ConvergenceBounds::default(),
        )
        .expect("valid BFT simulator");

        // Tampered envelope rejected before BFT voting starts
        let mut tampered_env = envelope.clone();
        tampered_env.bundle.nostr_event.content.timestamp = "2026-01-01T00:00:00Z".into();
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
        assert_eq!(admitted_acc.accumulator_hash, verified_acc.accumulator_hash);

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
