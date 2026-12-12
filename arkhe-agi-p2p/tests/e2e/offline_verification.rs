use arkhe_afir::AfirSigner;
use arkhe_crypto::MlDsa65KeyPair;
use arkhe_mobile_mmr::{LocalMmr, SealedCheckpoint};
use arkhe_mobile_verify::{OfflineBundleVerifier, OfflineTrustRoot, OfflineVerificationBundle};
use arkhe_mobile_wer::{MobileAction, MobileWER, MOBILE_WER_VERSION};
use arkhe_test_utils::TestDeviceIdentity;

#[test]
fn test_offline_verification_detects_history_rewrite() {
    let dev = TestDeviceIdentity::new_mock("pixel-9-pro");
    let dev_hash = dev.compute_device_attestation_hash();

    // Setup 3 sequential inferences registered in local MMR
    let mut mmr = LocalMmr::new();
    let mut wers = Vec::new();

    let afir_signer = AfirSigner::new(MlDsa65KeyPair::generate());

    for i in 0..3 {
        let input_d = arkhe_core::hash_blake3(format!("prompt_{}", i).as_bytes());
        let output_d = arkhe_core::hash_blake3(format!("response_{}", i).as_bytes());

        let wer = MobileWER {
            version: MOBILE_WER_VERSION,
            device_attestation_hash: dev_hash,
            app_id: dev.app_measurement,
            action: MobileAction::InferenceExecution {
                model_name: "llama3-small".into(),
                token_count: 50,
            },
            input_digest: input_d,
            output_digest: output_d,
            policy_digest: arkhe_core::hash_blake3(b"default_policy"),
            performed_at: 1770000000 + i as u64,
            evidence_refs: vec![],
        };

        let wer_hash = wer.compute_hash().unwrap();
        mmr.append_leaf(wer_hash);
        wers.push((wer, input_d, output_d));
    }

    // Seal checkpoint with distributed hybrid signature (StrongBox ML-DSA + TEE Ed25519)
    let checkpoint = SealedCheckpoint::create_and_seal(
        1,
        &mmr,
        1770000050,
        &dev.strongbox_pqc_key,
        &dev.tee_ed25519_key,
    );

    // Build valid bundle for inference #1
    let target_idx = 1;
    let (target_wer, in_d, out_d) = &wers[target_idx];
    let proof = mmr.generate_inclusion_proof(target_idx).unwrap();
    let receipt = afir_signer
        .issue_receipt(
            "sess-seq-1",
            1,
            1770000001,
            [0x23; 16],
            "bafk2-blake3-model",
            *in_d,
            *out_d,
            arkhe_core::hash_blake3(b"chain_root"),
        )
        .unwrap();

    let bundle = OfflineVerificationBundle {
        wer: target_wer.clone(),
        mmr_proof: proof,
        sealed_checkpoint: checkpoint.clone(),
        afir_receipt: Some(receipt),
        titan_m2_attestation_blob: dev.titan_m2_attestation_blob.clone(),
        first_wer_nonce: dev.first_wer_nonce,
        app_measurement: dev.app_measurement,
        tee_quote: None,
        tee_collateral_json: None,
        zkml_proof: None,
        expected_inference_root: None,
        x509_attestation_chain_der: vec![],
    };

    let trust_root = OfflineTrustRoot::strict(
        vec![dev.strongbox_pqc_key.public.clone()],
        vec![dev.tee_ed25519_key.verifying_key().to_bytes()],
        vec![afir_signer.public_key().clone()],
    );

    // 1. Honest bundle passes all checks offline
    let report = OfflineBundleVerifier::verify_bundle(&bundle, &trust_root);
    assert!(report.overall_valid);

    // 2. An adversary tries to rewrite history by replacing a past WER (history rewrite attack)
    let mut rewritten_bundle = bundle.clone();
    rewritten_bundle.wer.output_digest = arkhe_core::hash_blake3(b"forged_malicious_output");

    let report_rewritten = OfflineBundleVerifier::verify_bundle(&rewritten_bundle, &trust_root);
    // Offline verifier detects the rewrite because the forged WER does not match the MMR proof/checkpoint
    assert!(!report_rewritten.overall_valid);
    assert!(!report_rewritten.mmr_inclusion_valid);
}
