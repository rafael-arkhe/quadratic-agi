use arkhe_afir::AfirSigner;
use arkhe_crypto::MlDsa65KeyPair;
use arkhe_mobile_wer::{MobileAction, MobileWER, TitanM2AttestationBinding};
use arkhe_test_utils::TestDeviceIdentity;

#[test]
fn test_l2_to_l3_binding() {
    let dev = TestDeviceIdentity::new_mock("pixel-8-pro-arkheos");
    let dev_attestation_hash = dev.compute_device_attestation_hash();

    let input_digest = arkhe_core::hash_blake3(b"local_query");
    let output_digest = arkhe_core::hash_blake3(b"local_response");

    // L2 AFiR Receipt
    let afir_key = MlDsa65KeyPair::generate();
    let signer = AfirSigner::new(afir_key);
    let receipt = signer
        .issue_receipt(
            "sess-binding-002",
            1,
            1770001000,
            [0x22; 16],
            "bafk2-blake3-local-model",
            input_digest,
            output_digest,
            arkhe_core::hash_blake3(b"spice_root"),
        )
        .unwrap();

    // L3 MobileWER anchors L2 digests and hardware attestation
    let wer = MobileWER {
        version: 1,
        device_attestation_hash: dev_attestation_hash,
        app_id: dev.app_measurement,
        action: MobileAction::InferenceExecution {
            model_name: "llama3-mobile".into(),
            token_count: 32,
        },
        input_digest: receipt.input_digest,
        output_digest: receipt.output_digest,
        policy_digest: arkhe_core::hash_blake3(b"strict_sandboxing_policy"),
        performed_at: 1770001000,
        evidence_refs: vec![receipt.inference_root],
    };

    let titan_policy = dev.titan_m2_policy();

    // Verify Titan M2 binding matches WER
    assert!(TitanM2AttestationBinding::verify_binding(
        &wer.device_attestation_hash,
        &dev.titan_m2_attestation_blob,
        dev.first_wer_nonce,
        &dev.app_measurement,
        &titan_policy,
    ));

    // A modified or replayed app measurement fails the binding
    let tampered_app = arkhe_core::hash_blake3(b"malicious_app_apk");
    assert!(!TitanM2AttestationBinding::verify_binding(
        &wer.device_attestation_hash,
        &dev.titan_m2_attestation_blob,
        dev.first_wer_nonce,
        &tampered_app,
        &titan_policy,
    ));
}
