use arkhe_afir::AfirSigner;
use arkhe_ann_spec::{
    compute_bundle_header_digest, compute_nostr_state_digest, extract_step_metrics,
    verify_rsi_evidence_bundle, verify_rsi_evidence_bundle_with_bounds,
    verify_rsi_evidence_bundle_with_policy, verify_signed_rsi_evidence_envelope, ConvergenceBounds,
    RsiEvidenceBundle, RsiEvidenceError, RsiNostrEvent, RsiTrustRoots, RsiVerificationPolicy,
    SignedRsiEvidenceEnvelope, StepMetrics, WindingAccumulatorState, FIXED_POINT_SCALE,
    RSI_STEP_DELTA_SCHEMA_VERSION,
};
use arkhe_core::Digest32;
use arkhe_crypto::MlDsa65KeyPair;
use arkhe_mobile_mmr::{SealedCheckpoint, StrongBoxKeyStore};
use arkhe_test::rollback::{RollbackError, RollbackSimulator, RollbackState};
use ed25519_dalek::SigningKey;

const REAL_RSI_FIXTURE: &str = include_str!("../../tests/fixtures/rsi_step_delta_v3_3_sharp.json");
const TRUSTED_PRIVKEY_BYTES: [u8; 32] = [0x11; 32];
const TRUSTED_PUBKEY_HEX: &str = "4f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa";

fn load_fixture() -> RsiEvidenceBundle {
    serde_json::from_str(REAL_RSI_FIXTURE).expect("valid canonical v2 RSI evidence fixture JSON")
}

/// Verifies cross-repository byte-identical canonical JSON and BLAKE3 parity between
/// Python (`arkhe-rsi-jax/arkhe_rsi_v3_3.py`) and Rust (`arkhe-ann-spec`) under schema v2.
#[test]
fn test_rsi_step_delta_fixture_winds_and_verifies_in_accumulator() {
    let bundle = load_fixture();
    let policy =
        RsiVerificationPolicy::with_training_defaults(vec![TRUSTED_PUBKEY_HEX.to_string()]);
    assert_eq!(bundle.schema_version, RSI_STEP_DELTA_SCHEMA_VERSION);
    assert_eq!(bundle.script_version, "RSI-v3.3");
    assert_eq!(bundle.steps.len(), 6);
    assert_eq!(bundle.nostr_event.pubkey, TRUSTED_PUBKEY_HEX);

    // 1. High-level canonical verifier replays all steps with exact StepMetrics and checks
    //    convergence_bounds + signed NIP-01 kind:39000 telemetry binding.
    let verified = verify_rsi_evidence_bundle_with_policy(&bundle, &policy)
        .expect("real signed RSI v2 fixture must verify cleanly");
    assert_eq!(verified.accumulator.winding_index(), 6);
    assert_eq!(verified.accumulator.invariant_roots().len(), 6);
    assert_eq!(
        verified.accumulator.accumulator_hash().to_hex(),
        bundle.final_accumulator_hash
    );

    // 2. Direct manual replay through WindingAccumulatorState::wind_step + verify_state_transition
    let mut manual_acc = WindingAccumulatorState::try_new(
        bundle.quasi_periodic_modulus,
        bundle.steps.len().max(1),
        policy.convergence_bounds,
    )
    .expect("valid accumulator state");
    let mut prev_loss: Option<i64> = None;
    for record in &bundle.steps {
        let canonical_bytes = record
            .payload
            .to_canonical_json_bytes()
            .expect("canonical serialization");
        let metrics = extract_step_metrics(&record.payload, prev_loss).expect("exact step metrics");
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
        prev_loss = Some(record.payload.loss_e6);
    }
    assert_eq!(manual_acc, verified.accumulator);
}

/// Fail-closed adversarial checks: tampered deltas, tampered digests, weakened convergence bounds,
/// diverging metrics, and unsigned/forged/untrusted telemetry must all be rejected by L4 governance.
#[test]
fn test_rsi_governance_rejects_tampered_transitions_and_unsigned_telemetry() {
    let policy =
        RsiVerificationPolicy::with_training_defaults(vec![TRUSTED_PUBKEY_HEX.to_string()]);

    // 0. Strict ConvergenceBounds exceeding real grad_norm_e6 fails closed
    let baseline = load_fixture();
    let tight_policy = RsiVerificationPolicy::new(
        vec![TRUSTED_PUBKEY_HEX.to_string()],
        ConvergenceBounds::try_new(100 * FIXED_POINT_SCALE, 100_000, 0, 100 * FIXED_POINT_SCALE)
            .unwrap(),
    );
    assert!(matches!(
        verify_rsi_evidence_bundle_with_policy(&baseline, &tight_policy),
        Err(RsiEvidenceError::ConvergenceViolation { step: 1, .. })
    ));

    // 1. Mutating a metric breaks metric_delta_hash / canonical digest
    let mut tampered_metric = load_fixture();
    tampered_metric.steps[2].payload.entropy_e6 += 1;
    assert_eq!(
        verify_rsi_evidence_bundle_with_policy(&tampered_metric, &policy),
        Err(RsiEvidenceError::MetricDeltaHashMismatch { step: 3 })
    );

    // 2. Mutating param_delta_hash breaks canonical delta_digest
    let mut tampered_param = load_fixture();
    tampered_param.steps[0].payload.param_delta_hash = "ff".repeat(32);
    assert_eq!(
        verify_rsi_evidence_bundle_with_policy(&tampered_param, &policy),
        Err(RsiEvidenceError::DeltaDigestMismatch { step: 1 })
    );

    // 3. Mutating an intermediate accumulator_hash fails transition check
    let mut tampered_acc = load_fixture();
    tampered_acc.steps[1].accumulator_hash = "aa".repeat(32);
    assert_eq!(
        verify_rsi_evidence_bundle_with_policy(&tampered_acc, &policy),
        Err(RsiEvidenceError::AccumulatorHashMismatch { step: 2 })
    );

    // 4. Tampering with winding_index fails
    let mut tampered_winding = load_fixture();
    tampered_winding.steps[0].winding_index = 99;
    assert_eq!(
        verify_rsi_evidence_bundle_with_policy(&tampered_winding, &policy),
        Err(RsiEvidenceError::WindingIndexMismatch {
            step: 1,
            expected: 1,
            actual: 99,
        })
    );

    // 5. Telemetry without state_digest or with tampered header metadata is rejected
    let mut unsigned_nostr = load_fixture();
    let mut content = unsigned_nostr.nostr_event.parsed_content().unwrap();
    content.state_digest = None;
    unsigned_nostr.nostr_event = RsiNostrEvent::sign_nip01(
        &content,
        &TRUSTED_PRIVKEY_BYTES,
        unsigned_nostr.nostr_event.created_at,
        unsigned_nostr.nostr_event.tags.clone(),
    )
    .unwrap();
    assert!(matches!(
        verify_rsi_evidence_bundle_with_policy(&unsigned_nostr, &policy),
        Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(_))
    ));

    let mut tampered_samples = load_fixture();
    tampered_samples.n_samples = 9999;
    assert!(matches!(
        verify_rsi_evidence_bundle_with_policy(&tampered_samples, &policy),
        Err(RsiEvidenceError::MetadataMismatch(_))
    ));

    // 6. Corrupted BIP-340 signature or untrusted allowlist fails closed
    let mut forged_sig = load_fixture();
    forged_sig.nostr_event.sig = "ab".repeat(64);
    assert!(matches!(
        verify_rsi_evidence_bundle_with_policy(&forged_sig, &policy),
        Err(RsiEvidenceError::InvalidNostrSignature(_))
    ));

    let untrusted_policy = RsiVerificationPolicy::with_training_defaults(vec!["22".repeat(32)]);
    assert!(matches!(
        verify_rsi_evidence_bundle_with_policy(&baseline, &untrusted_policy),
        Err(RsiEvidenceError::UntrustedPublisher(_))
    ));

    // 7. Schema version drift (including v1) is rejected by policy verifier
    let mut drifted_schema = load_fixture();
    drifted_schema.schema_version = "arkhe.rsi.step_delta.v1".to_string();
    assert!(matches!(
        verify_rsi_evidence_bundle_with_policy(&drifted_schema, &policy),
        Err(RsiEvidenceError::UnsupportedSchemaVersion { .. })
    ));

    // 8. Direct WindingAccumulatorState::verify_state_transition rejects tampered delta bytes
    //    and diverging StepMetrics
    let bundle = load_fixture();
    let mut acc = WindingAccumulatorState::try_new(
        bundle.quasi_periodic_modulus,
        bundle.steps.len().max(1),
        policy.convergence_bounds,
    )
    .expect("valid accumulator state");
    let step0 = &bundle.steps[0];
    let delta0 = step0.payload.to_canonical_json_bytes().unwrap();
    let metrics0 = extract_step_metrics(&step0.payload, None).unwrap();
    let h0 = acc.accumulator_hash();
    let h1 = acc
        .wind_step(&delta0, &metrics0)
        .expect("wind_step must succeed");
    let mut corrupted_delta = delta0.clone();
    corrupted_delta[0] ^= 0x01;
    assert!(acc
        .verify_state_transition(&h0, &corrupted_delta, &h1, step0.winding_index, &metrics0)
        .is_err());

    let diverging_metrics = StepMetrics::new(20_000 * FIXED_POINT_SCALE, 0, FIXED_POINT_SCALE);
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
    let policy =
        RsiVerificationPolicy::with_training_defaults(vec![TRUSTED_PUBKEY_HEX.to_string()]);
    let verified =
        verify_rsi_evidence_bundle_with_policy(&bundle, &policy).expect("valid signed v2 fixture");
    let acc = verified.accumulator;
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

#[test]
fn test_python_signed_envelope_and_hybrid_envelope_parity() {
    const PYTHON_ENVELOPE_FIXTURE: &str =
        include_str!("../../tests/fixtures/rsi_step_delta_v3_3_sharp_envelope.json");

    let py_envelope: SignedRsiEvidenceEnvelope =
        serde_json::from_str(PYTHON_ENVELOPE_FIXTURE).expect("parse Python envelope");
    let ed_key = SigningKey::from_bytes(&[7u8; 32]);
    let ed_roots = RsiTrustRoots::ed25519_only(vec![ed_key.verifying_key().to_bytes()]);

    let verified_acc = verify_signed_rsi_evidence_envelope(
        &py_envelope,
        &ed_roots,
        ConvergenceBounds::rsi_training_default(),
    )
    .expect("Python Ed25519 envelope must verify in Rust");
    assert_eq!(
        verified_acc.accumulator_hash().to_hex(),
        py_envelope.bundle.final_accumulator_hash
    );

    // Hybrid ML-DSA-65 + Ed25519 envelope over the same bundle
    let pqc_key = MlDsa65KeyPair::generate();
    let hybrid_env =
        SignedRsiEvidenceEnvelope::sign_hybrid(py_envelope.bundle, &pqc_key, &ed_key).unwrap();
    let hybrid_roots = RsiTrustRoots::hybrid(
        vec![pqc_key.public.clone()],
        vec![ed_key.verifying_key().to_bytes()],
    );
    assert!(hybrid_env
        .verify_against(&hybrid_roots, ConvergenceBounds::rsi_training_default())
        .is_ok());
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
    let mut content = bundle.nostr_event.parsed_content().unwrap();
    content.accumulator_hash = Some(acc_hash.to_hex());
    content.delta_bundle_digest =
        Some(arkhe_core::hash_blake3(&concatenated_delta_digests).to_hex());
    content.bundle_header_digest = Some(compute_bundle_header_digest(bundle).unwrap().to_hex());
    content.state_digest = Some(compute_nostr_state_digest(&content).unwrap().to_hex());
    bundle.nostr_event = RsiNostrEvent::sign_nip01(
        &content,
        &TRUSTED_PRIVKEY_BYTES,
        bundle.nostr_event.created_at,
        bundle.nostr_event.tags.clone(),
    )
    .unwrap();
}

/// Verifies that `verify_rsi_evidence_bundle` and `verify_rsi_evidence_bundle_with_bounds`
/// enforce real step convergence metrics and fail closed with `ConvergenceViolation`.
#[test]
fn test_rsi_governance_rejects_diverging_step_metrics() {
    let trusted = [TRUSTED_PUBKEY_HEX.to_string()];

    // 1. Diverging loss spike (delta > default +0.100000) with valid hashes must be rejected.
    let mut diverging_loss = load_fixture();
    diverging_loss.steps[2].payload.loss_e6 = diverging_loss.steps[1].payload.loss_e6 + 500_000;
    rebuild_bundle_hashes(&mut diverging_loss);
    match verify_rsi_evidence_bundle(&diverging_loss, &trusted) {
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
    match verify_rsi_evidence_bundle(&exploding_grad, &trusted) {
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
