use std::collections::HashMap;

use arkhe_afir::AfirSigner;
use arkhe_ann_spec::{
    verify_rsi_evidence_bundle, AnnSpecError, ConvergenceBounds, RsiEvidenceBundle,
    RsiEvidenceError, RsiVerificationPolicy, WindingAccumulatorState,
    RSI_STEP_DELTA_SCHEMA_VERSION, RSI_STEP_DELTA_SCHEMA_VERSION_V1,
};
use arkhe_core::Digest32;
use arkhe_crypto::MlDsa65KeyPair;
use arkhe_mobile_mmr::{SealedCheckpoint, StrongBoxKeyStore};
use arkhe_openclaw::{
    BftConsensusSimulator, BftError, BftRoundState, BftVote, SelfImprovementProposal,
};
use arkhe_test::rollback::{RollbackError, RollbackSimulator, RollbackState};
use ed25519_dalek::{SigningKey, VerifyingKey};

const REAL_RSI_FIXTURE: &str = include_str!("../../tests/fixtures/rsi_step_delta_v3_3_sharp.json");

fn load_fixture() -> RsiEvidenceBundle {
    serde_json::from_str(REAL_RSI_FIXTURE).expect("valid canonical RSI evidence fixture JSON")
}

fn policy_for_bundle(bundle: &RsiEvidenceBundle) -> RsiVerificationPolicy {
    let pubkey = bundle
        .nostr_event
        .pubkey
        .clone()
        .expect("v2 signed fixture must include nostr_event.pubkey");
    RsiVerificationPolicy::new([pubkey])
}

fn make_validator_swarm(
    count: usize,
) -> (HashMap<String, VerifyingKey>, Vec<(String, SigningKey)>) {
    let mut registry = HashMap::with_capacity(count);
    let mut keys = Vec::with_capacity(count);
    for i in 0..count {
        let mut seed = [0u8; 32];
        seed[..8].copy_from_slice(&(i as u64 + 1).to_le_bytes());
        let signing_key = SigningKey::from_bytes(&seed);
        let voter_id = format!("node_{}", i);
        registry.insert(voter_id.clone(), signing_key.verifying_key());
        keys.push((voter_id, signing_key));
    }
    (registry, keys)
}

/// Verifies cross-repository byte-identical canonical JSON, BLAKE3, NIP-01 SHA-256 event ID,
/// and BIP-340 Schnorr signature parity between Python (`arkhe-rsi-jax/arkhe_rsi_v3_3.py`)
/// and Rust (`arkhe-ann-spec`).
#[test]
fn test_rsi_step_delta_fixture_winds_and_verifies_in_accumulator() {
    let bundle = load_fixture();
    let policy = policy_for_bundle(&bundle);
    assert_eq!(bundle.schema_version, RSI_STEP_DELTA_SCHEMA_VERSION);
    assert_eq!(bundle.script_version, "RSI-v3.3");
    assert_eq!(bundle.steps.len(), 6);

    // 1. High-level canonical verifier replays all steps with real StepMetrics and checks NIP-01 BIP-340 sig
    let verified_acc = verify_rsi_evidence_bundle(&bundle, &policy)
        .expect("real signed v2 RSI fixture must verify cleanly");
    assert_eq!(verified_acc.winding_index, 6);
    assert_eq!(verified_acc.invariant_roots.len(), 6);
    assert_eq!(
        verified_acc.accumulator_hash.to_hex(),
        bundle.final_accumulator_hash
    );

    // 2. Direct manual replay through WindingAccumulatorState::wind_step + verify_state_transition
    let mut manual_acc = WindingAccumulatorState::try_new(
        bundle.quasi_periodic_modulus,
        bundle.steps.len().max(1),
        ConvergenceBounds::default(),
    )
    .expect("valid accumulator state");
    let mut prev_loss = None;
    for record in &bundle.steps {
        let canonical_bytes = record
            .payload
            .to_canonical_json_bytes()
            .expect("canonical serialization");
        let prev_hash = manual_acc.accumulator_hash;
        assert_eq!(prev_hash.to_hex(), record.previous_accumulator_hash);

        let metrics = record
            .payload
            .to_step_metrics(prev_loss, false)
            .expect("real step metrics must convert cleanly");
        prev_loss = Some(record.payload.loss_e6);

        let next_hash = manual_acc
            .wind_step(&canonical_bytes, &metrics)
            .expect("wind_step must succeed");
        assert_eq!(next_hash.to_hex(), record.accumulator_hash);
        assert_eq!(manual_acc.winding_index, record.winding_index);
        assert!(
            manual_acc
                .verify_state_transition(
                    &prev_hash,
                    &canonical_bytes,
                    &next_hash,
                    record.winding_index,
                )
                .is_ok(),
            "verify_state_transition failed at step {}",
            record.payload.step_index
        );
    }
    assert_eq!(manual_acc, verified_acc);
}

/// Fail-closed adversarial checks: unsigned/forged NIP-01 signatures, untrusted pubkeys,
/// empty allowlists, mutated top-level/nostr metadata, and legacy v1 bundles must all be rejected.
#[test]
fn test_rsi_governance_rejects_tampered_transitions_and_unsigned_telemetry() {
    let base_bundle = load_fixture();
    let policy = policy_for_bundle(&base_bundle);

    // 0. Empty trusted publisher allowlist fails closed
    assert_eq!(
        verify_rsi_evidence_bundle(&base_bundle, &RsiVerificationPolicy::fail_closed_empty()),
        Err(RsiEvidenceError::EmptyTrustedPubkeys)
    );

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
        verify_rsi_evidence_bundle(&tampered_metric, &policy),
        Err(RsiEvidenceError::MetricDeltaHashMismatch { step: 3 })
    );

    // 2. Mutating param_delta_hash breaks canonical delta_digest
    let mut tampered_param = load_fixture();
    tampered_param.steps[0].payload.param_delta_hash = "ff".repeat(32);
    assert_eq!(
        verify_rsi_evidence_bundle(&tampered_param, &policy),
        Err(RsiEvidenceError::DeltaDigestMismatch { step: 1 })
    );

    // 3. Mutating an intermediate accumulator_hash fails transition check
    let mut tampered_acc = load_fixture();
    tampered_acc.steps[1].accumulator_hash = "aa".repeat(32);
    assert_eq!(
        verify_rsi_evidence_bundle(&tampered_acc, &policy),
        Err(RsiEvidenceError::AccumulatorHashMismatch { step: 2 })
    );

    // 4. Tampering with winding_index fails
    let mut tampered_winding = load_fixture();
    tampered_winding.steps[0].winding_index = 99;
    assert_eq!(
        verify_rsi_evidence_bundle(&tampered_winding, &policy),
        Err(RsiEvidenceError::WindingIndexMismatch {
            step: 1,
            expected: 1,
            actual: 99,
        })
    );

    // 5. Missing NIP-01 signature, invalid BIP-340 signature, wrong event ID, or unbound telemetry
    let mut missing_sig = load_fixture();
    missing_sig.nostr_event.sig = None;
    assert!(matches!(
        verify_rsi_evidence_bundle(&missing_sig, &policy),
        Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(_))
    ));

    let mut invalid_sig = load_fixture();
    invalid_sig.nostr_event.sig = Some("00".repeat(64));
    assert!(matches!(
        verify_rsi_evidence_bundle(&invalid_sig, &policy),
        Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(_))
    ));

    let mut wrong_id = load_fixture();
    wrong_id.nostr_event.id = Some("aa".repeat(32));
    assert!(matches!(
        verify_rsi_evidence_bundle(&wrong_id, &policy),
        Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(_))
    ));

    let mut unsigned_nostr = load_fixture();
    unsigned_nostr.nostr_event.content.state_digest = None;
    assert!(matches!(
        verify_rsi_evidence_bundle(&unsigned_nostr, &policy),
        Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(_))
    ));

    let mut unbound_nostr = load_fixture();
    unbound_nostr.nostr_event.content.accumulator_hash = None;
    assert!(matches!(
        verify_rsi_evidence_bundle(&unbound_nostr, &policy),
        Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(_))
    ));

    // 6. Mutating ANY top-level bundle metadata field fails closed
    let mut bad_dim = load_fixture();
    bad_dim.dim = 32;
    assert!(matches!(
        verify_rsi_evidence_bundle(&bad_dim, &policy),
        Err(RsiEvidenceError::MetadataMismatch { .. })
    ));

    let mut bad_samples = load_fixture();
    bad_samples.n_samples = 16;
    assert!(matches!(
        verify_rsi_evidence_bundle(&bad_samples, &policy),
        Err(RsiEvidenceError::MetadataMismatch { .. })
    ));

    let mut bad_seed = load_fixture();
    bad_seed.seed = 999;
    assert!(matches!(
        verify_rsi_evidence_bundle(&bad_seed, &policy),
        Err(RsiEvidenceError::MetadataMismatch { .. })
    ));

    let mut bad_mode = load_fixture();
    bad_mode.mode = "explore".to_string();
    assert!(matches!(
        verify_rsi_evidence_bundle(&bad_mode, &policy),
        Err(RsiEvidenceError::MetadataMismatch { .. })
    ));

    let mut bad_opt = load_fixture();
    bad_opt.optimizer = "sgd".to_string();
    assert!(matches!(
        verify_rsi_evidence_bundle(&bad_opt, &policy),
        Err(RsiEvidenceError::MetadataMismatch { .. })
    ));

    let mut bad_script = load_fixture();
    bad_script.script_version = "RSI-v9.9".to_string();
    assert!(matches!(
        verify_rsi_evidence_bundle(&bad_script, &policy),
        Err(RsiEvidenceError::MetadataMismatch { .. })
    ));

    // 7. Mutating nostr_event.content timestamp or lambda_ratio fails closed
    let mut bad_ts = load_fixture();
    bad_ts.nostr_event.content.timestamp = "2099-01-01T00:00:00Z".to_string();
    assert!(matches!(
        verify_rsi_evidence_bundle(&bad_ts, &policy),
        Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(_))
    ));

    let mut bad_lr = load_fixture();
    bad_lr.nostr_event.content.lambda_ratio = Some(1.2345);
    assert!(matches!(
        verify_rsi_evidence_bundle(&bad_lr, &policy),
        Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(_))
    ));

    // 8. Legacy v1 schema fails closed without explicit migration mode
    let mut legacy_v1 = load_fixture();
    legacy_v1.schema_version = RSI_STEP_DELTA_SCHEMA_VERSION_V1.to_string();
    assert!(matches!(
        verify_rsi_evidence_bundle(&legacy_v1, &policy),
        Err(RsiEvidenceError::UnsupportedSchemaVersion { .. })
    ));

    // 9. Unstable RSI run violating ConvergenceBounds fails with AnnSpecError::ConvergenceViolation
    let tight_bounds = ConvergenceBounds::try_new(
        1_000, // 0.001 max weight norm — real fixture weights exceed this
        0,     // strict non-increasing loss
        0,
        100_000_000,
    )
    .expect("valid tight bounds");
    let tight_policy = policy.clone().with_convergence_bounds(tight_bounds);
    assert_eq!(
        verify_rsi_evidence_bundle(&base_bundle, &tight_policy),
        Err(RsiEvidenceError::ConvergenceViolation {
            step: 1,
            source: AnnSpecError::ConvergenceViolation,
        })
    );

    // 10. Direct WindingAccumulatorState::verify_state_transition rejects tampered delta bytes
    let bundle = load_fixture();
    let mut acc = WindingAccumulatorState::try_new(
        bundle.quasi_periodic_modulus,
        bundle.steps.len().max(1),
        ConvergenceBounds::default(),
    )
    .expect("valid accumulator state");
    let step0 = &bundle.steps[0];
    let delta0 = step0.payload.to_canonical_json_bytes().unwrap();
    let metrics0 = step0.payload.to_step_metrics(None, false).unwrap();
    let h0 = acc.accumulator_hash;
    let h1 = acc
        .wind_step(&delta0, &metrics0)
        .expect("wind_step must succeed");
    let mut corrupted_delta = delta0.clone();
    corrupted_delta[0] ^= 0x01;
    assert!(acc
        .verify_state_transition(&h0, &corrupted_delta, &h1, step0.winding_index)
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

/// Invariant I-T05 + L4 Winding Accumulator:
/// Appending verified RSI accumulator invariant roots into RollbackState MMR and sealing a
/// checkpoint must remain intact, append-only, and verifiable across version rollbacks.
#[test]
fn test_rsi_accumulator_roots_preserve_append_only_rollback_invariant() {
    let bundle = load_fixture();
    let policy = policy_for_bundle(&bundle);
    let acc = verify_rsi_evidence_bundle(&bundle, &policy).expect("valid fixture");
    let keystore = StrongBoxKeyStore::init_keystore();

    let mut rollback_state = RollbackState::new("3.3.0");
    for root in &acc.invariant_roots {
        rollback_state.mmr.append_leaf(*root);
    }

    let signer = AfirSigner::new(MlDsa65KeyPair::generate());
    let receipt = signer
        .issue_receipt(
            "rsi-v3.3-sharp-seed42",
            acc.winding_index,
            1770000000,
            [0x02; 16],
            "arkhe-rsi-v3.3-sharp",
            acc.invariant_roots[0],
            *acc.invariant_roots.back().unwrap(),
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
    assert_eq!(rolled_back.mmr.len(), acc.invariant_roots.len());
    assert_eq!(rolled_back.mmr.compute_bagged_peak(), initial_peak);
    assert_eq!(*rolled_back.mmr.leaves.last().unwrap(), expected_final_root);
    assert_eq!(rolled_back.receipts.len(), 1);
    assert_eq!(rolled_back.checkpoints.len(), 1);

    // Attempting to rewrite/truncate sealed RSI evidence during rollback fails closed (I-T05)
    let forbidden = RollbackSimulator::execute_rollback("3.1.0", rolled_back, true);
    assert_eq!(forbidden, Err(RollbackError::EvidenceMutationForbidden));
}
