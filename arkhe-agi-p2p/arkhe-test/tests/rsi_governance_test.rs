use arkhe_afir::AfirSigner;
use arkhe_ann_spec::{
    verify_rsi_evidence_bundle, verify_rsi_evidence_bundle_with_policy, ConvergenceBounds,
    RsiEvidenceBundle, RsiEvidenceError, StepMetrics, WindingAccumulatorState, FIXED_POINT_SCALE,
    RSI_STEP_DELTA_SCHEMA_VERSION,
};
use arkhe_core::{hash_blake3, Digest32};
use arkhe_crypto::{Ed25519SigningKey, MlDsa65KeyPair};
use arkhe_mobile_mmr::{SealedCheckpoint, StrongBoxKeyStore};
use arkhe_test::rollback::{RollbackError, RollbackSimulator, RollbackState};

const REAL_RSI_FIXTURE: &str = include_str!("../../tests/fixtures/rsi_step_delta_v3_3_sharp.json");

fn load_fixture() -> RsiEvidenceBundle {
    serde_json::from_str(REAL_RSI_FIXTURE).expect("valid canonical RSI evidence fixture JSON")
}

fn fixture_trusted_pubkey() -> [u8; 32] {
    Ed25519SigningKey::from_bytes(&[0x42u8; 32])
        .verifying_key()
        .to_bytes()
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
    assert_eq!(manual_acc, verified_acc);
}

/// Fail-closed adversarial checks: tampered deltas, tampered digests, weakened convergence bounds,
/// diverging metrics, and unsigned/forged/untrusted telemetry must all be rejected by L4 governance.
#[test]
fn test_rsi_governance_rejects_tampered_transitions_and_unsigned_telemetry() {
    let policy = ConvergenceBounds::default();
    let trusted_pubkeys = [fixture_trusted_pubkey()];

    // 0. Legacy entrypoint without pinned trust roots fails closed
    let baseline = load_fixture();
    assert!(matches!(
        verify_rsi_evidence_bundle(&baseline, &policy),
        Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(_))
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
    unsigned_nostr.nostr_event.content.state_digest = None;
    assert!(matches!(
        verify_rsi_evidence_bundle_with_policy(&unsigned_nostr, &policy, &trusted_pubkeys),
        Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(_))
    ));

    let mut unbound_nostr = load_fixture();
    unbound_nostr.nostr_event.content.accumulator_hash = None;
    assert!(matches!(
        verify_rsi_evidence_bundle_with_policy(&unbound_nostr, &policy, &trusted_pubkeys),
        Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(_))
    ));

    let mut missing_sig = load_fixture();
    missing_sig.nostr_event.signature = None;
    assert!(matches!(
        verify_rsi_evidence_bundle_with_policy(&missing_sig, &policy, &trusted_pubkeys),
        Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(_))
    ));

    let mut forged_sig = load_fixture();
    forged_sig.nostr_event.signature = Some("ab".repeat(64));
    assert!(matches!(
        verify_rsi_evidence_bundle_with_policy(&forged_sig, &policy, &trusted_pubkeys),
        Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(_))
    ));

    let untrusted_pk = Ed25519SigningKey::from_bytes(&[0x99u8; 32])
        .verifying_key()
        .to_bytes();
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
