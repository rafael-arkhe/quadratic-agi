use arkhe_afir::AfirSigner;
use arkhe_ann_spec::{
    default_v1_convergence_bounds, verify_rsi_evidence_bundle,
    verify_rsi_evidence_bundle_with_bounds, AnnSpecError, ConvergenceBounds, RsiEvidenceBundle,
    RsiEvidenceError, WindingAccumulatorState, DEFAULT_V1_MAX_GRAD_NORM_FP, FIXED_POINT_SCALE,
    RSI_STEP_DELTA_SCHEMA_VERSION,
};
use arkhe_core::{hash_blake3, Digest32};
use arkhe_crypto::MlDsa65KeyPair;
use arkhe_mobile_mmr::{SealedCheckpoint, StrongBoxKeyStore};
use arkhe_test::rollback::{RollbackError, RollbackSimulator, RollbackState};

const REAL_RSI_FIXTURE: &str = include_str!("../../tests/fixtures/rsi_step_delta_v3_3_sharp.json");

fn load_fixture() -> RsiEvidenceBundle {
    serde_json::from_str(REAL_RSI_FIXTURE).expect("valid canonical RSI evidence fixture JSON")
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
}

/// Verifies cross-repository byte-identical canonical JSON and BLAKE3 parity between
/// Python (`arkhe-rsi-jax/arkhe_rsi_v3_3.py`) and Rust (`arkhe-ann-spec`).
#[test]
fn test_rsi_step_delta_fixture_winds_and_verifies_in_accumulator() {
    let bundle = load_fixture();
    assert_eq!(bundle.schema_version, RSI_STEP_DELTA_SCHEMA_VERSION);
    assert_eq!(bundle.script_version, "RSI-v3.3");
    assert_eq!(bundle.steps.len(), 6);

    // 1. High-level canonical verifier replays all steps and checks kind:39000 binding
    let verified_acc =
        verify_rsi_evidence_bundle(&bundle).expect("real RSI fixture must verify cleanly");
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
        default_v1_convergence_bounds(),
    )
    .expect("valid accumulator state");
    let mut prev_loss_e6: Option<i64> = None;
    for record in &bundle.steps {
        let canonical_bytes = record
            .payload
            .to_canonical_json_bytes()
            .expect("canonical serialization");
        let step_metrics = record
            .payload
            .to_step_metrics(prev_loss_e6)
            .expect("valid step metrics");
        let prev_hash = manual_acc.accumulator_hash;
        assert_eq!(prev_hash.to_hex(), record.previous_accumulator_hash);

        let next_hash = manual_acc
            .wind_step(&canonical_bytes, &step_metrics)
            .expect("wind_step must succeed");
        prev_loss_e6 = Some(record.payload.loss_e6);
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

/// Fail-closed adversarial checks: tampered deltas, tampered digests, and unsigned telemetry
/// must all be rejected by L4 governance verification.
#[test]
fn test_rsi_governance_rejects_tampered_transitions_and_unsigned_telemetry() {
    // 1. Mutating a metric breaks metric_delta_hash / canonical digest
    let mut tampered_metric = load_fixture();
    tampered_metric.steps[2].payload.entropy_e6 += 1;
    assert_eq!(
        verify_rsi_evidence_bundle(&tampered_metric),
        Err(RsiEvidenceError::MetricDeltaHashMismatch { step: 3 })
    );

    // 2. Mutating param_delta_hash breaks canonical delta_digest
    let mut tampered_param = load_fixture();
    tampered_param.steps[0].payload.param_delta_hash = "ff".repeat(32);
    assert_eq!(
        verify_rsi_evidence_bundle(&tampered_param),
        Err(RsiEvidenceError::DeltaDigestMismatch { step: 1 })
    );

    // 3. Mutating an intermediate accumulator_hash fails transition check
    let mut tampered_acc = load_fixture();
    tampered_acc.steps[1].accumulator_hash = "aa".repeat(32);
    assert_eq!(
        verify_rsi_evidence_bundle(&tampered_acc),
        Err(RsiEvidenceError::AccumulatorHashMismatch { step: 2 })
    );

    // 4. Tampering with winding_index fails
    let mut tampered_winding = load_fixture();
    tampered_winding.steps[0].winding_index = 99;
    assert_eq!(
        verify_rsi_evidence_bundle(&tampered_winding),
        Err(RsiEvidenceError::WindingIndexMismatch {
            step: 1,
            expected: 1,
            actual: 99,
        })
    );

    // 5. Legacy unsigned / unbound kind:39000 telemetry without digest fields is rejected
    let mut unsigned_nostr = load_fixture();
    unsigned_nostr.nostr_event.content.state_digest = None;
    assert!(matches!(
        verify_rsi_evidence_bundle(&unsigned_nostr),
        Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(_))
    ));

    let mut unbound_nostr = load_fixture();
    unbound_nostr.nostr_event.content.accumulator_hash = None;
    assert!(matches!(
        verify_rsi_evidence_bundle(&unbound_nostr),
        Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(_))
    ));

    // 6. Schema version drift is rejected
    let mut drifted_schema = load_fixture();
    drifted_schema.schema_version = "arkhe.rsi.step_delta.v0".to_string();
    assert!(matches!(
        verify_rsi_evidence_bundle(&drifted_schema),
        Err(RsiEvidenceError::UnsupportedSchemaVersion { .. })
    ));

    // 7. Direct WindingAccumulatorState::verify_state_transition rejects tampered delta bytes
    let bundle = load_fixture();
    let mut acc = WindingAccumulatorState::try_new(
        bundle.quasi_periodic_modulus,
        bundle.steps.len().max(1),
        default_v1_convergence_bounds(),
    )
    .expect("valid accumulator state");
    let step0 = &bundle.steps[0];
    let delta0 = step0.payload.to_canonical_json_bytes().unwrap();
    let step0_metrics = step0
        .payload
        .to_step_metrics(None)
        .expect("valid step metrics");
    let h0 = acc.accumulator_hash;
    let h1 = acc
        .wind_step(&delta0, &step0_metrics)
        .expect("wind_step must succeed");
    let mut corrupted_delta = delta0.clone();
    corrupted_delta[0] ^= 0x01;
    assert!(acc
        .verify_state_transition(&h0, &corrupted_delta, &h1, step0.winding_index)
        .is_err());
}

/// Garante que pacotes com hashes válidos e métricas divergentes falhem com
/// `RsiEvidenceError::ConvergenceViolation` encapsulando `AnnSpecError::ConvergenceViolation`.
#[test]
fn test_rsi_governance_rejects_convergence_bound_violations_with_valid_hashes() {
    // 1. grad_norm_e6 acima do teto v1
    let mut high_grad = load_fixture();
    high_grad.steps[0].payload.grad_norm_e6 = (DEFAULT_V1_MAX_GRAD_NORM_FP + 1) as i64;
    recompute_bundle_hashes(&mut high_grad);
    assert_eq!(
        verify_rsi_evidence_bundle(&high_grad),
        Err(RsiEvidenceError::ConvergenceViolation {
            step: 1,
            source: AnnSpecError::ConvergenceViolation,
        })
    );

    // 2. Salto positivo excessivo em loss_e6 (> max_loss_delta_fp = 100_000)
    let mut loss_jump = load_fixture();
    loss_jump.steps[2].payload.loss_e6 = loss_jump.steps[1].payload.loss_e6 + 100_001;
    recompute_bundle_hashes(&mut loss_jump);
    assert_eq!(
        verify_rsi_evidence_bundle(&loss_jump),
        Err(RsiEvidenceError::ConvergenceViolation {
            step: 3,
            source: AnnSpecError::ConvergenceViolation,
        })
    );

    // 3. entropy_e6 acima do teto padrão (100 * FIXED_POINT_SCALE)
    let mut high_entropy = load_fixture();
    high_entropy.steps[1].payload.entropy_e6 = (100 * FIXED_POINT_SCALE + 1) as i64;
    recompute_bundle_hashes(&mut high_entropy);
    assert_eq!(
        verify_rsi_evidence_bundle(&high_entropy),
        Err(RsiEvidenceError::ConvergenceViolation {
            step: 2,
            source: AnnSpecError::ConvergenceViolation,
        })
    );

    // 4. entropy_e6 abaixo do mínimo personalizado
    let strict_bounds = ConvergenceBounds::try_new(
        DEFAULT_V1_MAX_GRAD_NORM_FP,
        100_000,
        1_000,
        100 * FIXED_POINT_SCALE,
    )
    .expect("valid strict bounds");
    let fixture = load_fixture();
    assert_eq!(
        verify_rsi_evidence_bundle_with_bounds(&fixture, strict_bounds),
        Err(RsiEvidenceError::ConvergenceViolation {
            step: 3,
            source: AnnSpecError::ConvergenceViolation,
        })
    );

    // 5. entropy_e6 negativo
    let mut neg_entropy = load_fixture();
    neg_entropy.steps[3].payload.entropy_e6 = -1;
    recompute_bundle_hashes(&mut neg_entropy);
    assert_eq!(
        verify_rsi_evidence_bundle(&neg_entropy),
        Err(RsiEvidenceError::ConvergenceViolation {
            step: 4,
            source: AnnSpecError::ConvergenceViolation,
        })
    );

    // 6. grad_norm_e6 negativo
    let mut neg_grad = load_fixture();
    neg_grad.steps[4].payload.grad_norm_e6 = -10;
    recompute_bundle_hashes(&mut neg_grad);
    assert_eq!(
        verify_rsi_evidence_bundle(&neg_grad),
        Err(RsiEvidenceError::ConvergenceViolation {
            step: 5,
            source: AnnSpecError::ConvergenceViolation,
        })
    );
}

/// Invariant I-T05 + L4 Winding Accumulator:
/// Appending verified RSI accumulator invariant roots into RollbackState MMR and sealing a
/// checkpoint must remain intact, append-only, and verifiable across version rollbacks.
#[test]
fn test_rsi_accumulator_roots_preserve_append_only_rollback_invariant() {
    let bundle = load_fixture();
    let acc = verify_rsi_evidence_bundle(&bundle).expect("valid fixture");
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
