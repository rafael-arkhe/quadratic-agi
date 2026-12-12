use std::collections::HashMap;

use arkhe_afir::AfirSigner;
use arkhe_ann_spec::{
    verify_rsi_evidence_bundle, verify_rsi_evidence_bundle_with_policy, ConvergenceBounds,
    RsiEvidenceBundle, RsiEvidenceError, StepMetrics, WindingAccumulatorState, FIXED_POINT_SCALE,
    RSI_STEP_DELTA_SCHEMA_VERSION,
};
use arkhe_core::{hash_blake3, Digest32};
use arkhe_crypto::{Ed25519SigningKey, MlDsa65KeyPair};
use arkhe_mobile_mmr::{SealedCheckpoint, StrongBoxKeyStore};
use arkhe_openclaw::{
    BftConsensusSimulator, BftError, BftRoundState, BftVote, SelfImprovementProposal,
};
use arkhe_test::rollback::{RollbackError, RollbackSimulator, RollbackState};
use k256::schnorr::SigningKey as SchnorrSigningKey;

const REAL_RSI_FIXTURE: &str = include_str!("../../tests/fixtures/rsi_step_delta_v3_3_sharp.json");
const FIXTURE_PUBKEY_HEX: &str = "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";

fn load_fixture() -> RsiEvidenceBundle {
    serde_json::from_str(REAL_RSI_FIXTURE).expect("valid canonical v2 RSI evidence fixture JSON")
}

fn fixture_pubkey() -> [u8; 32] {
    hex::decode(FIXTURE_PUBKEY_HEX)
        .expect("valid fixture pubkey hex")
        .try_into()
        .expect("32-byte x-only pubkey")
}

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
    let created_at = bundle.nostr_event.created_at.unwrap_or(1_765_423_038);
    bundle
        .nostr_event
        .sign(&fixture_signing_key(), created_at)
        .expect("re-sign nostr telemetry");
}

/// Verifies cross-repository byte-identical canonical JSON and BLAKE3 parity between
/// Python (`arkhe-rsi-jax/arkhe_rsi_v3_3.py`) and Rust (`arkhe-ann-spec`) under schema v2.
#[test]
fn test_rsi_step_delta_fixture_winds_and_verifies_in_accumulator() {
    let bundle = load_fixture();
    let policy = ConvergenceBounds::default();
    let trusted_pubkeys = [fixture_trusted_pubkey()];
    assert_eq!(bundle.schema_version, RSI_STEP_DELTA_SCHEMA_VERSION);
    assert_eq!(bundle.script_version, "RSI-v3.3");
    assert_eq!(bundle.steps.len(), 6);
    assert_eq!(bundle.nostr_event.pubkey, TRUSTED_FIXTURE_PUBKEY);

    // 1. High-level canonical verifier replays all steps with exact StepMetrics and checks
    //    convergence_bounds against policy ceiling + signed kind:39000 policy_digest binding.
    let verified_acc = verify_rsi_evidence_bundle_with_policy(&bundle, &policy, &trusted_pubkeys)
        .expect("real signed RSI v2 fixture must verify cleanly");
    assert_eq!(verified_acc.winding_index(), 6);
    assert_eq!(verified_acc.invariant_roots().len(), 6);
    assert_eq!(
        verified_acc.accumulator_hash().to_hex(),
        bundle.final_accumulator_hash
    );
    assert_eq!(verified_acc.convergence_bounds(), bundle.convergence_bounds);

    // 1b. Policy-injected verifier with default RsiConvergencePolicy also verifies cleanly
    let policy_verified_acc = verify_rsi_evidence_bundle_with_bounds(
        &bundle,
        &RsiConvergencePolicy::default(),
        &trusted_pubkeys,
    )
    .expect("real signed RSI fixture must satisfy default RsiConvergencePolicy");
    assert_eq!(
        policy_verified_acc.accumulator_hash,
        verified_acc.accumulator_hash
    );

    // 2. Direct manual replay through WindingAccumulatorState::wind_step + verify_state_transition
    let mut manual_acc = WindingAccumulatorState::try_new(
        bundle.quasi_periodic_modulus,
        bundle.steps.len().max(1),
        bundle.convergence_bounds,
    )
    .expect("valid accumulator state");
    for record in &bundle.steps {
        let canonical_bytes = record
            .payload
            .to_canonical_json_bytes()
            .expect("canonical serialization");
        let metrics = record
            .payload
            .to_step_metrics(record.payload.step_index)
            .expect("exact step metrics");
        assert!(metrics.weight_norm_fp > 0);
        let prev_hash = manual_acc.accumulator_hash();
        assert_eq!(prev_hash.to_hex(), record.previous_accumulator_hash);

        let next_hash = manual_acc
            .wind_step(&canonical_bytes, &metrics)
            .expect("wind_step must succeed");
        prev_loss_e6 = Some(record.payload.loss_e6);
        assert_eq!(next_hash.to_hex(), record.accumulator_hash);
        assert_eq!(manual_acc.winding_index(), record.winding_index);
        assert!(
            manual_acc
                .verify_state_transition(
                    &prev_hash,
                    &canonical_bytes,
                    &next_hash,
                    record.winding_index,
                    &metrics,
                )
                .is_ok(),
            "verify_state_transition failed at step {}",
            record.payload.step_index
        );
    }
    assert_eq!(manual_acc, verified.accumulator);
}

/// Fail-closed adversarial checks: tampered deltas, tampered digests, weakened convergence bounds,
/// diverging metrics, and unsigned/forged/untrusted telemetry must all be rejected by L4 governance.
#[test]
fn test_rsi_governance_rejects_tampered_transitions_and_unsigned_telemetry() {
    let policy = ConvergenceBounds::default();
    let trusted_pubkeys = [fixture_trusted_pubkey()];

    // 0. Legacy entrypoint without pinned trust roots fails closed
    let baseline = load_fixture();
    assert!(verify_rsi_evidence_bundle(&baseline).is_err());

    // 0b. Strict ConvergenceBounds exceeding real grad_norm_e6 fails closed
    let tight_bounds =
        ConvergenceBounds::try_new(100 * FIXED_POINT_SCALE, 100_000, 0, 100 * FIXED_POINT_SCALE)
            .unwrap(); // max_weight_norm_fp = 100e6 < 3028e6
    assert!(matches!(
        verify_rsi_evidence_bundle_with_policy(&baseline, tight_bounds, &trusted_pubkeys),
        Err(RsiEvidenceError::ConvergenceViolation { step: 1, .. })
    ));

    // 0b. Untrusted publisher pubkey fails closed
    let other_policy = RsiVerificationPolicy::new(["11".repeat(32)]);
    assert!(matches!(
        verify_rsi_evidence_bundle(&base_bundle, &other_policy),
        Err(RsiEvidenceError::UntrustedPublisherPubkey { .. })
    ));

    // 1. Mutating a metric breaks metric_delta_hash / canonical digest
    let mut tampered_metric = load_fixture();
    tampered_metric.steps[2].payload.entropy_e6 += 1;
    assert_eq!(
        verify_rsi_evidence_bundle_with_policy(&tampered_metric, &policy, &trusted_pubkeys),
        Err(RsiEvidenceError::MetricDeltaHashMismatch { step: 3 })
    );

    // 2. Mutating param_delta_hash breaks canonical delta_digest
    let mut tampered_param = load_fixture();
    tampered_param.steps[0].payload.param_delta_hash = "ff".repeat(32);
    assert_eq!(
        verify_rsi_evidence_bundle_with_policy(&tampered_param, &policy, &trusted_pubkeys),
        Err(RsiEvidenceError::DeltaDigestMismatch { step: 1 })
    );

    // 3. Mutating an intermediate accumulator_hash fails transition check
    let mut tampered_acc = load_fixture();
    tampered_acc.steps[1].accumulator_hash = "aa".repeat(32);
    assert_eq!(
        verify_rsi_evidence_bundle_with_policy(&tampered_acc, &policy, &trusted_pubkeys),
        Err(RsiEvidenceError::AccumulatorHashMismatch { step: 2 })
    );

    // 4. Tampering with winding_index fails
    let mut tampered_winding = load_fixture();
    tampered_winding.steps[0].winding_index = 99;
    assert_eq!(
        verify_rsi_evidence_bundle_with_policy(&tampered_winding, &policy, &trusted_pubkeys),
        Err(RsiEvidenceError::WindingIndexMismatch {
            step: 1,
            expected: 1,
            actual: 99,
        })
    );

    // 5. Legacy unsigned / unbound kind:39000 telemetry without digest, policy_digest, or signature is rejected
    let mut unsigned_nostr = load_fixture();
    let mut content = unsigned_nostr.nostr_event.parse_content().unwrap();
    content.state_digest = None;
    unsigned_nostr.nostr_event = resign_nostr_event(&unsigned_nostr.nostr_event, &content);
    assert!(matches!(
        verify_rsi_evidence_bundle_with_policy(&unsigned_nostr, &policy, &trusted_pubkeys),
        Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(_))
    ));

    let mut tampered_samples = load_fixture();
    tampered_samples.n_samples = 9999;
    assert!(matches!(
        verify_rsi_evidence_bundle_with_policy(&unbound_nostr, &policy, &trusted_pubkeys),
        Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(_))
    ));

    // 6. Corrupted BIP-340 signature or empty/untrusted allowlist fails closed
    let mut bad_sig = load_fixture();
    bad_sig.nostr_event.sig = "00".repeat(64);
    assert!(matches!(
        verify_rsi_evidence_bundle_with_policy(&missing_sig, &policy, &trusted_pubkeys),
        Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(_))
    ));

    // 5b. Untrusted pubkey and forged Schnorr signature are rejected
    let bundle = load_fixture();
    assert_eq!(
        verify_rsi_evidence_bundle(&bundle, bounds, &[[0x22; 32]]),
        Err(RsiEvidenceError::UntrustedNostrPubkey)
    );
    let mut forged_sig = load_fixture();
    forged_sig.nostr_event.sig = "ab".repeat(64);
    assert!(matches!(
        verify_rsi_evidence_bundle_with_policy(&forged_sig, &policy, &trusted_pubkeys),
        Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(_))
    ));
    assert!(matches!(
        verify_rsi_evidence_bundle_with_policy(&baseline, &policy, &[untrusted_pk]),
        Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(_))
    ));

    let mut bad_policy_digest = load_fixture();
    bad_policy_digest.nostr_event.content.policy_digest = Some("cc".repeat(32));
    assert!(matches!(
        verify_rsi_evidence_bundle_with_policy(&bad_policy_digest, &policy, &trusted_pubkeys),
        Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(_))
    ));

    // 6. Schema version drift (including v1) is rejected
    let mut drifted_schema = load_fixture();
    drifted_schema.schema_version = "arkhe.rsi.step_delta.v1".to_string();
    assert!(matches!(
        verify_rsi_evidence_bundle_with_policy(&drifted_schema, &policy, &trusted_pubkeys),
        Err(RsiEvidenceError::UnsupportedSchemaVersion { .. })
    ));

    // 7. Bundle whose committed bounds are weaker than node policy ceiling is rejected
    let bundle = load_fixture();
    let stricter_policy = ConvergenceBounds::try_new(
        10 * FIXED_POINT_SCALE, // stricter than fixture's 100.0
        100_000,
        0,
        100 * FIXED_POINT_SCALE,
    )
    .unwrap();
    assert_eq!(
        verify_rsi_evidence_bundle_with_policy(&bundle, &stricter_policy, &trusted_pubkeys),
        Err(RsiEvidenceError::PolicyCeilingExceeded)
    );

    // 8. Recomputed bundle with diverging metrics exceeding its committed bounds fails closed
    let mut diverging = load_fixture();
    diverging.steps[0].payload.weight_norm_e6 = (101 * FIXED_POINT_SCALE) as i64;
    diverging.steps[0].payload.metric_delta_hash = diverging.steps[0]
        .payload
        .compute_metric_delta_hash()
        .unwrap()
        .to_hex();
    let delta0_bytes = diverging.steps[0]
        .payload
        .to_canonical_json_bytes()
        .unwrap();
    diverging.steps[0].delta_digest = hash_blake3(&delta0_bytes).to_hex();
    assert_eq!(
        verify_rsi_evidence_bundle_with_policy(&diverging, &policy, &trusted_pubkeys),
        Err(RsiEvidenceError::ConvergenceBoundsViolation { step: 1 })
    );

    // 9. Direct WindingAccumulatorState::verify_state_transition rejects tampered delta bytes
    //    and diverging StepMetrics
    let mut acc = WindingAccumulatorState::try_new(
        bundle.quasi_periodic_modulus,
        bundle.steps.len().max(1),
        bundle.convergence_bounds,
    )
    .expect("valid accumulator state");
    let step0 = &bundle.steps[0];
    let delta0 = step0.payload.to_canonical_json_bytes().unwrap();
    let metrics0 = step0.payload.to_step_metrics(1).unwrap();
    let h0 = acc.accumulator_hash();
    let h1 = acc
        .wind_step(&delta0, &metrics0)
        .expect("wind_step must succeed");
    let mut corrupted_delta = delta0.clone();
    corrupted_delta[0] ^= 0x01;
    assert!(acc
        .verify_state_transition(&h0, &corrupted_delta, &h1, step0.winding_index, &metrics0)
        .is_err());

    let diverging_metrics = StepMetrics::new(101 * FIXED_POINT_SCALE, 0, FIXED_POINT_SCALE);
    assert!(acc
        .verify_state_transition(&h0, &delta0, &h1, step0.winding_index, &diverging_metrics)
        .is_err());
}

/// End-to-end L4 BFT governance admission gate:
/// `arkhe-openclaw` refuses to register or vote on proposals whose RSI evidence fails verification,
/// and finalizes commit once a verified proposal reaches 2/3+ BFT quorum.
#[test]
fn test_openclaw_bft_enforces_rsi_admission_before_voting() {
    let bundle = load_fixture();
    let policy = policy_for_bundle(&bundle);
    let (registry, keys) = make_validator_swarm(20);
    let mut bft = BftConsensusSimulator::new_with_rsi_policy(registry, 4, policy.clone())
        .expect("valid BFT simulator");

    // Unbound proposal (created without RSI evidence) cannot be registered or voted on
    let unbound_proposal = SelfImprovementProposal::new(
        "rogue-proposer".into(),
        "Unverified weights".into(),
        "bafk2-rogue".into(),
        arkhe_core::hash_blake3(b"fake-eval"),
        1770000000,
    );
    assert!(matches!(
        bft.register_rsi_proposal(&unbound_proposal, &bundle),
        Err(BftError::RsiEvidenceRejected(
            RsiEvidenceError::UnsignedOrUnboundTelemetry(_)
        ))
    ));
    let rogue_vote = BftVote::new_signed(
        keys[0].0.clone(),
        unbound_proposal.proposal_id,
        true,
        1,
        &keys[0].1,
    )
    .unwrap();
    assert_eq!(
        bft.cast_vote(rogue_vote),
        Err(BftError::ProposalNotAdmitted(unbound_proposal.proposal_id))
    );

    // Verified proposal bound to signed v2 RSI evidence bundle
    let (proposal, _) = SelfImprovementProposal::new_with_rsi_evidence(
        "honest-trainer".into(),
        "RSI-v3.3 sharp convergence weights".into(),
        "bafk2-verified-v3-3".into(),
        arkhe_core::hash_blake3(b"verified-eval"),
        1770000000,
        &bundle,
        &policy,
    )
    .expect("verified bundle creates bound proposal");

    // Tampered bundle is rejected at BFT registration
    let mut tampered = bundle.clone();
    tampered.optimizer = "sgd".to_string();
    assert!(matches!(
        bft.register_rsi_proposal(&proposal, &tampered),
        Err(BftError::RsiEvidenceRejected(
            RsiEvidenceError::MetadataMismatch { .. }
        ))
    ));
    assert!(!bft.is_proposal_admitted(&proposal.proposal_id));

    // Registering with authentic signed bundle succeeds and enables BFT quorum voting
    let acc = bft
        .register_rsi_proposal(&proposal, &bundle)
        .expect("authentic signed RSI bundle must be admitted");
    assert_eq!(acc.accumulator_hash.to_hex(), bundle.final_accumulator_hash);
    assert!(bft.is_proposal_admitted(&proposal.proposal_id));

    for (voter_id, signing_key) in &keys[0..14] {
        let vote =
            BftVote::new_signed(voter_id.clone(), proposal.proposal_id, true, 1, signing_key)
                .unwrap();
        bft.cast_vote(vote).unwrap();
    }
    assert_eq!(
        bft.evaluate_proposal(&proposal.proposal_id, 1),
        BftRoundState::FinalizedCommit
    );
}

/// Recomputes all cryptographic hashes (metric_delta_hash, delta_digest, accumulator chain,
/// and kind:39000 telemetry bindings) after mutating payload metrics, producing a syntactically
/// and cryptographically valid v1 bundle for adversarial convergence testing.
fn rehash_bundle(bundle: &mut RsiEvidenceBundle) {
    let mut prev_hash = Digest32::ZERO;
    let mut winding_index: u64 = 0;
    let mut concat_digests = Vec::with_capacity(bundle.steps.len() * 32);

    for record in &mut bundle.steps {
        record.payload.metric_delta_hash = record
            .payload
            .compute_metric_delta_hash()
            .expect("metric hash")
            .to_hex();
        let canonical = record
            .payload
            .to_canonical_json_bytes()
            .expect("canonical json");
        let delta_digest = hash_blake3(&canonical);
        record.delta_digest = delta_digest.to_hex();
        concat_digests.extend_from_slice(delta_digest.as_bytes());

        winding_index =
            ((winding_index as u128 + 1) % (bundle.quasi_periodic_modulus as u128)) as u64;
        record.previous_accumulator_hash = prev_hash.to_hex();
        record.winding_index = winding_index;

        let mut data = Vec::with_capacity(32 + 8 + canonical.len());
        data.extend_from_slice(prev_hash.as_bytes());
        data.extend_from_slice(&winding_index.to_be_bytes());
        data.extend_from_slice(&canonical);
        let next_hash = hash_blake3(&data);
        record.accumulator_hash = next_hash.to_hex();
        prev_hash = next_hash;
    }

    bundle.final_accumulator_hash = prev_hash.to_hex();
    bundle.nostr_event.content.accumulator_hash = Some(prev_hash.to_hex());
    bundle.nostr_event.content.delta_bundle_digest = Some(hash_blake3(&concat_digests).to_hex());
    let sk = Ed25519SigningKey::from_bytes(&[0x42u8; 32]);
    let created_at = bundle.nostr_event.created_at.unwrap_or(1_765_423_038);
    bundle
        .nostr_event
        .sign(&sk, created_at)
        .expect("re-sign nostr_event");
}

/// Adversarial convergence tests: syntactically and cryptographically valid signed v1 bundles with
/// diverging or unphysical metrics must be rejected with `RsiEvidenceError::ConvergenceViolation`.
#[test]
fn test_rsi_governance_rejects_diverging_and_unphysical_bundles() {
    let policy = RsiConvergencePolicy::default();
    let trusted_pubkeys = [fixture_trusted_pubkey()];

    // 1. Negative entropy (-999.0)
    let mut neg_entropy = load_fixture();
    neg_entropy.steps[0].payload.entropy_e6 = -999 * FIXED_POINT_SCALE as i64;
    rehash_bundle(&mut neg_entropy);
    assert!(matches!(
        verify_rsi_evidence_bundle_with_bounds(&neg_entropy, &policy, &trusted_pubkeys),
        Err(RsiEvidenceError::ConvergenceViolation { step: 1, .. })
    ));

    // 2. Exploding loss delta on step 2 (loss = 999999.0)
    let mut exploding_loss = load_fixture();
    exploding_loss.steps[1].payload.loss_e6 = 999_999 * FIXED_POINT_SCALE as i64;
    rehash_bundle(&mut exploding_loss);
    assert!(matches!(
        verify_rsi_evidence_bundle_with_bounds(&exploding_loss, &policy, &trusted_pubkeys),
        Err(RsiEvidenceError::ConvergenceViolation { step: 2, .. })
    ));

    // 3. Excessive gradient norm (1e9) and negative gradient norm
    let mut huge_grad = load_fixture();
    huge_grad.steps[0].payload.grad_norm_e6 = 1_000_000_000 * FIXED_POINT_SCALE as i64;
    rehash_bundle(&mut huge_grad);
    assert!(matches!(
        verify_rsi_evidence_bundle_with_bounds(&huge_grad, &policy, &trusted_pubkeys),
        Err(RsiEvidenceError::ConvergenceViolation { step: 1, .. })
    ));

    let mut neg_grad = load_fixture();
    neg_grad.steps[0].payload.grad_norm_e6 = -1;
    rehash_bundle(&mut neg_grad);
    assert!(matches!(
        verify_rsi_evidence_bundle_with_bounds(&neg_grad, &policy, &trusted_pubkeys),
        Err(RsiEvidenceError::ConvergenceViolation { step: 1, .. })
    ));

    // 4. Unphysical effective_rank (-50.0), purity (> 1.0), and visibility (< 0.0)
    let mut bad_rank = load_fixture();
    bad_rank.steps[0].payload.effective_rank_e6 = -50 * FIXED_POINT_SCALE as i64;
    rehash_bundle(&mut bad_rank);
    assert!(matches!(
        verify_rsi_evidence_bundle_with_bounds(&bad_rank, &policy, &trusted_pubkeys),
        Err(RsiEvidenceError::ConvergenceViolation { step: 1, .. })
    ));

    let mut bad_purity = load_fixture();
    bad_purity.steps[0].payload.purity_e6 = FIXED_POINT_SCALE as i64 + 1;
    rehash_bundle(&mut bad_purity);
    assert!(matches!(
        verify_rsi_evidence_bundle_with_bounds(&bad_purity, &policy, &trusted_pubkeys),
        Err(RsiEvidenceError::ConvergenceViolation { step: 1, .. })
    ));

    let mut bad_visibility = load_fixture();
    bad_visibility.steps[0].payload.visibility_e6 = -1;
    rehash_bundle(&mut bad_visibility);
    assert!(matches!(
        verify_rsi_evidence_bundle_with_bounds(&bad_visibility, &policy, &trusted_pubkeys),
        Err(RsiEvidenceError::ConvergenceViolation { step: 1, .. })
    ));

    // 5. Policy injection: tightening max_grad_norm_fp below fixture's step-1 gradient (~3028.51)
    // rejects the otherwise valid fixture at step 1.
    let valid_bundle = load_fixture();
    let tight_grad_policy = RsiConvergencePolicy::try_new(
        ConvergenceBounds::default(),
        1_000 * FIXED_POINT_SCALE, // 1000.0 < 3028.51
    )
    .expect("valid policy");
    assert!(matches!(
        verify_rsi_evidence_bundle_with_bounds(&valid_bundle, &tight_grad_policy, &trusted_pubkeys),
        Err(RsiEvidenceError::ConvergenceViolation { step: 1, .. })
    ));
}

/// Invariant I-T05 + L4 Winding Accumulator:
/// Appending verified RSI accumulator invariant roots into RollbackState MMR and sealing a
/// checkpoint must remain intact, append-only, and verifiable across version rollbacks.
#[test]
fn test_rsi_accumulator_roots_preserve_append_only_rollback_invariant() {
    let bundle = load_fixture();
    let acc = verify_rsi_evidence_bundle_with_policy(
        &bundle,
        &ConvergenceBounds::default(),
        &[fixture_trusted_pubkey()],
    )
    .expect("valid signed v2 fixture");
    let keystore = StrongBoxKeyStore::init_keystore();

    let mut rollback_state = RollbackState::new("3.3.0");
    for root in acc.invariant_roots() {
        rollback_state.mmr.append_leaf(*root);
    }

    let signer = AfirSigner::new(MlDsa65KeyPair::generate());
    let receipt = signer
        .issue_receipt(
            "rsi-v3.3-sharp-seed42",
            acc.winding_index(),
            1770000000,
            [0x02; 16],
            "arkhe-rsi-v3.3-sharp",
            acc.invariant_roots()[0],
            *acc.invariant_roots().back().unwrap(),
            rollback_state.mmr.compute_bagged_peak(),
        )
        .unwrap();
    rollback_state.receipts.push(receipt);

    let checkpoint = SealedCheckpoint::create_and_seal(
        1,
        &rollback_state.mmr,
        1770000000,
        keystore.strongbox_pqc(),
        keystore.tee_ed25519(),
    );
    rollback_state.checkpoints.push(checkpoint);

    let initial_peak = rollback_state.mmr.compute_bagged_peak();
    let expected_final_root = Digest32::from_hex(&bundle.final_accumulator_hash).unwrap();

    // Safe rollback from 3.3.0 -> 3.1.0 preserves all MMR leaves, receipts, and sealed checkpoints
    let rolled_back = RollbackSimulator::execute_rollback("3.1.0", rollback_state.clone(), false)
        .expect("safe rollback must succeed");
    assert_eq!(rolled_back.version, "3.1.0");
    assert_eq!(rolled_back.mmr.len(), acc.invariant_roots().len());
    assert_eq!(rolled_back.mmr.compute_bagged_peak(), initial_peak);
    assert_eq!(*rolled_back.mmr.leaves.last().unwrap(), expected_final_root);
    assert_eq!(rolled_back.receipts.len(), 1);
    assert_eq!(rolled_back.checkpoints.len(), 1);

    // Attempting to rewrite/truncate sealed RSI evidence during rollback fails closed (I-T05)
    let forbidden = RollbackSimulator::execute_rollback("3.1.0", rolled_back, true);
    assert_eq!(forbidden, Err(RollbackError::EvidenceMutationForbidden));
}

fn rebuild_bundle_hashes(bundle: &mut RsiEvidenceBundle) {
    let mut acc_hash = Digest32::ZERO;
    let mut winding_index: u64 = 0;
    let mut concatenated_delta_digests = Vec::with_capacity(bundle.steps.len() * 32);

    for record in &mut bundle.steps {
        let metric_hash = record.payload.compute_metric_delta_hash().unwrap();
        record.payload.metric_delta_hash = metric_hash.to_hex();

        let canonical_delta = record.payload.to_canonical_json_bytes().unwrap();
        let delta_digest = arkhe_core::hash_blake3(&canonical_delta);
        record.delta_digest = delta_digest.to_hex();
        concatenated_delta_digests.extend_from_slice(delta_digest.as_bytes());

        record.previous_accumulator_hash = acc_hash.to_hex();
        winding_index =
            (((winding_index as u128) + 1) % (bundle.quasi_periodic_modulus as u128)) as u64;
        record.winding_index = winding_index;

        let mut data = Vec::with_capacity(32 + 8 + canonical_delta.len());
        data.extend_from_slice(acc_hash.as_bytes());
        data.extend_from_slice(&winding_index.to_be_bytes());
        data.extend_from_slice(&canonical_delta);
        acc_hash = arkhe_core::hash_blake3(&data);
        record.accumulator_hash = acc_hash.to_hex();
    }

    bundle.final_accumulator_hash = acc_hash.to_hex();
    bundle.nostr_event.content.accumulator_hash = Some(acc_hash.to_hex());
    bundle.nostr_event.content.delta_bundle_digest =
        Some(arkhe_core::hash_blake3(&concatenated_delta_digests).to_hex());
}

/// Verifies that `verify_rsi_evidence_bundle` and `verify_rsi_evidence_bundle_with_bounds`
/// enforce real step convergence metrics and fail closed with `ConvergenceViolation`.
#[test]
fn test_rsi_governance_rejects_diverging_step_metrics() {
    use arkhe_ann_spec::{verify_rsi_evidence_bundle_with_bounds, FIXED_POINT_SCALE};

    // 1. Diverging loss spike (delta > default +0.100000) with valid hashes must be rejected.
    let mut diverging_loss = load_fixture();
    diverging_loss.steps[2].payload.loss_e6 = diverging_loss.steps[1].payload.loss_e6 + 500_000;
    rebuild_bundle_hashes(&mut diverging_loss);
    match verify_rsi_evidence_bundle(&diverging_loss) {
        Err(RsiEvidenceError::ConvergenceViolation { step, reason }) => {
            assert_eq!(step, 3);
            assert!(
                reason.contains("loss_delta_e6"),
                "unexpected reason: {reason}"
            );
        }
        other => panic!("expected ConvergenceViolation at step 3, got {other:?}"),
    }

    // 2. Exploding gradient norm (> default 10,000.0) with valid hashes must be rejected.
    let mut exploding_grad = load_fixture();
    exploding_grad.steps[1].payload.grad_norm_e6 = (20_000 * FIXED_POINT_SCALE) as i64;
    rebuild_bundle_hashes(&mut exploding_grad);
    match verify_rsi_evidence_bundle(&exploding_grad) {
        Err(RsiEvidenceError::ConvergenceViolation { step, reason }) => {
            assert_eq!(step, 2);
            assert!(
                reason.contains("grad_norm_e6"),
                "unexpected reason: {reason}"
            );
        }
        other => panic!("expected ConvergenceViolation at step 2, got {other:?}"),
    }

    // 3. Stricter caller-provided ConvergenceBounds reject valid fixture on step 1.
    let fixture = load_fixture();
    let strict_bounds =
        ConvergenceBounds::try_new(100 * FIXED_POINT_SCALE, 100_000, 0, 100 * FIXED_POINT_SCALE)
            .unwrap();
    match verify_rsi_evidence_bundle_with_bounds(&fixture, &strict_bounds) {
        Err(RsiEvidenceError::ConvergenceViolation { step, reason }) => {
            assert_eq!(step, 1);
            assert!(
                reason.contains("grad_norm_e6"),
                "unexpected reason: {reason}"
            );
        }
        other => panic!("expected ConvergenceViolation at step 1, got {other:?}"),
    }
}
