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
