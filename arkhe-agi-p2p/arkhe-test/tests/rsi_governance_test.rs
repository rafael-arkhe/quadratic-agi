use arkhe_afir::AfirSigner;
use arkhe_ann_spec::{
    verify_rsi_evidence_bundle, verify_rsi_evidence_bundle_with_policy, ConvergenceBounds,
    RsiEvidenceBundle, RsiEvidenceError, RsiVerificationPolicy, StepMetrics,
    WindingAccumulatorState, FIXED_POINT_SCALE, RSI_STEP_DELTA_SCHEMA_VERSION,
};
use arkhe_core::Digest32;
use arkhe_crypto::MlDsa65KeyPair;
use arkhe_mobile_mmr::{SealedCheckpoint, StrongBoxKeyStore};
use arkhe_test::rollback::{RollbackError, RollbackSimulator, RollbackState};

const REAL_RSI_FIXTURE: &str = include_str!("../../tests/fixtures/rsi_step_delta_v3_3_sharp.json");
// x-only secp256k1 pubkey derived from test private key "11"*32 used to sign the real fixture
const TRUSTED_FIXTURE_PUBKEY: &str =
    "4f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa";

fn load_fixture() -> RsiEvidenceBundle {
    serde_json::from_str(REAL_RSI_FIXTURE).expect("valid canonical v2 RSI evidence fixture JSON")
}

fn trusted_pubkeys() -> Vec<String> {
    vec![TRUSTED_FIXTURE_PUBKEY.to_string()]
}

/// Verifies cross-repository byte-identical canonical JSON, NIP-01 BIP-340 signature,
/// bundle_header_digest, and BLAKE3 parity between Python (`arkhe-rsi-jax/arkhe_rsi_v3_3.py`)
/// and Rust (`arkhe-ann-spec`).
#[test]
fn test_rsi_step_delta_fixture_winds_and_verifies_in_accumulator() {
    let bundle = load_fixture();
    assert_eq!(bundle.schema_version, RSI_STEP_DELTA_SCHEMA_VERSION);
    assert_eq!(bundle.script_version, "RSI-v3.3");
    assert_eq!(bundle.steps.len(), 6);
    assert_eq!(bundle.nostr_event.pubkey, TRUSTED_FIXTURE_PUBKEY);

    // 1. High-level canonical verifier replays all steps, enforces real StepMetrics bounds,
    //    verifies BIP-340 NIP-01 signature, and checks bundle_header_digest + kind:39000 bindings.
    let verified = verify_rsi_evidence_bundle(&bundle, &trusted_pubkeys())
        .expect("real signed v2 RSI fixture must verify cleanly");
    assert_eq!(verified.accumulator.winding_index, 6);
    assert_eq!(verified.accumulator.invariant_roots.len(), 6);
    assert_eq!(
        verified.final_accumulator_hash.to_hex(),
        bundle.final_accumulator_hash
    );

    // 2. Direct manual replay through WindingAccumulatorState::wind_step + verify_state_transition
    let mut manual_acc = WindingAccumulatorState::try_new(
        bundle.quasi_periodic_modulus,
        bundle.steps.len().max(1),
        ConvergenceBounds::rsi_training_default(),
    )
    .expect("valid accumulator state");
    let mut prev_loss_e6: Option<i64> = None;
    for record in &bundle.steps {
        let canonical_bytes = record
            .payload
            .to_canonical_json_bytes()
            .expect("canonical serialization");
        let prev_hash = manual_acc.accumulator_hash;
        assert_eq!(prev_hash.to_hex(), record.previous_accumulator_hash);

        let loss_delta_fp = prev_loss_e6.map_or(0, |prev| record.payload.loss_e6 - prev);
        prev_loss_e6 = Some(record.payload.loss_e6);
        let metrics = StepMetrics::new(
            record.payload.grad_norm_e6 as u64,
            loss_delta_fp,
            record.payload.entropy_e6 as u64,
        );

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
    assert_eq!(manual_acc, verified.accumulator);
}

/// Fail-closed adversarial checks: tampered deltas, tampered top-level metadata, untrusted pubkeys,
/// invalid BIP-340 signatures, and ConvergenceBounds violations must all be rejected.
#[test]
fn test_rsi_governance_rejects_tampered_transitions_and_unsigned_telemetry() {
    let allowlist = trusted_pubkeys();

    // 1. Mutating a metric breaks metric_delta_hash / canonical digest
    let mut tampered_metric = load_fixture();
    tampered_metric.steps[2].payload.entropy_e6 += 1;
    assert_eq!(
        verify_rsi_evidence_bundle(&tampered_metric, &allowlist),
        Err(RsiEvidenceError::MetricDeltaHashMismatch { step: 3 })
    );

    // 2. Mutating param_delta_hash breaks canonical delta_digest
    let mut tampered_param = load_fixture();
    tampered_param.steps[0].payload.param_delta_hash = "ff".repeat(32);
    assert_eq!(
        verify_rsi_evidence_bundle(&tampered_param, &allowlist),
        Err(RsiEvidenceError::DeltaDigestMismatch { step: 1 })
    );

    // 3. Mutating an intermediate accumulator_hash fails transition check
    let mut tampered_acc = load_fixture();
    tampered_acc.steps[1].accumulator_hash = "aa".repeat(32);
    assert_eq!(
        verify_rsi_evidence_bundle(&tampered_acc, &allowlist),
        Err(RsiEvidenceError::AccumulatorHashMismatch { step: 2 })
    );

    // 4. Tampering with winding_index fails
    let mut tampered_winding = load_fixture();
    tampered_winding.steps[0].winding_index = 99;
    assert_eq!(
        verify_rsi_evidence_bundle(&tampered_winding, &allowlist),
        Err(RsiEvidenceError::WindingIndexMismatch {
            step: 1,
            expected: 1,
            actual: 99,
        })
    );

    // 5. Tampering top-level metadata (seed, n_samples, dim) is caught by bundle_header_digest
    let mut tampered_seed = load_fixture();
    tampered_seed.seed = 9999;
    assert!(matches!(
        verify_rsi_evidence_bundle(&tampered_seed, &allowlist),
        Err(RsiEvidenceError::MetadataMismatch(_))
    ));

    let mut tampered_samples = load_fixture();
    tampered_samples.n_samples = 9999;
    assert!(matches!(
        verify_rsi_evidence_bundle(&tampered_samples, &allowlist),
        Err(RsiEvidenceError::MetadataMismatch(_))
    ));

    // 6. Corrupted BIP-340 signature or empty/untrusted allowlist fails closed
    let mut bad_sig = load_fixture();
    bad_sig.nostr_event.sig = "00".repeat(64);
    assert!(matches!(
        verify_rsi_evidence_bundle(&bad_sig, &allowlist),
        Err(RsiEvidenceError::InvalidNostrSignature(_))
    ));

    let valid = load_fixture();
    assert!(matches!(
        verify_rsi_evidence_bundle(&valid, &[]),
        Err(RsiEvidenceError::UntrustedPublisher(_))
    ));
    assert!(matches!(
        verify_rsi_evidence_bundle(&valid, &["aa".repeat(32)]),
        Err(RsiEvidenceError::UntrustedPublisher(_))
    ));

    // 7. ConvergenceBounds enforcement rejects runs that exceed max_weight_norm_fp
    let strict_policy = RsiVerificationPolicy::new(
        allowlist.clone(),
        ConvergenceBounds::try_new(
            10 * FIXED_POINT_SCALE, // step 1 grad_norm is ~3028.5 -> must fail!
            100_000,
            0,
            100 * FIXED_POINT_SCALE,
        )
        .unwrap(),
    );
    assert_eq!(
        verify_rsi_evidence_bundle_with_policy(&valid, &strict_policy),
        Err(RsiEvidenceError::ConvergenceViolation { step: 1 })
    );

    // 8. Schema version drift (including v1 downgrade) is rejected
    let mut drifted_schema = load_fixture();
    drifted_schema.schema_version = "arkhe.rsi.step_delta.v1".to_string();
    assert!(matches!(
        verify_rsi_evidence_bundle(&drifted_schema, &allowlist),
        Err(RsiEvidenceError::UnsupportedSchemaVersion { .. })
    ));

    // 9. Direct WindingAccumulatorState::verify_state_transition rejects tampered delta bytes
    let bundle = load_fixture();
    let mut acc = WindingAccumulatorState::try_new(
        bundle.quasi_periodic_modulus,
        bundle.steps.len().max(1),
        ConvergenceBounds::rsi_training_default(),
    )
    .expect("valid accumulator state");
    let step0 = &bundle.steps[0];
    let delta0 = step0.payload.to_canonical_json_bytes().unwrap();
    let h0 = acc.accumulator_hash;
    let h1 = acc
        .wind_step(
            &delta0,
            &StepMetrics::new(
                step0.payload.grad_norm_e6 as u64,
                0,
                step0.payload.entropy_e6 as u64,
            ),
        )
        .expect("wind_step must succeed");
    let mut corrupted_delta = delta0.clone();
    corrupted_delta[0] ^= 0x01;
    assert!(acc
        .verify_state_transition(&h0, &corrupted_delta, &h1, step0.winding_index)
        .is_err());
}

/// Invariant I-T05 + L4 Winding Accumulator:
/// Appending verified RSI accumulator invariant roots into RollbackState MMR and sealing a
/// checkpoint must remain intact, append-only, and verifiable across version rollbacks.
#[test]
fn test_rsi_accumulator_roots_preserve_append_only_rollback_invariant() {
    let bundle = load_fixture();
    let verified = verify_rsi_evidence_bundle(&bundle, &trusted_pubkeys()).expect("valid fixture");
    let acc = verified.accumulator;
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
