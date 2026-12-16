use arkhe_afir::{AfirReplayPolicy, AfirSigner};
use arkhe_core::Digest32;
use arkhe_crypto::MlDsa65KeyPair;
use arkhe_inference_router::{
    AttestationProof, ProvenanceRoute, SemanticInferenceRouter, VerifiedProofArtifact,
};
use arkhe_mobile_mmr::{LocalMmr, SealedCheckpoint};
use arkhe_mobile_verify::{OfflineBundleVerifier, OfflineTrustRoot, OfflineVerificationBundle};
use arkhe_mobile_wer::{
    build_keymint_attestation_chain, MobileAction, MobileWER, TitanM2AttestationBinding,
    MOBILE_WER_VERSION,
};
use arkhe_spice::{
    derive_tdx_report_data, AllowedTdxMeasurement, Digest48, EmbeddedDcapCollateral, TcbPolicy,
    TdxMeasurementAllowlist, TeeQuote, ZkmlBackend, ZkmlError, ZkmlProof, ZkmlVerifier,
    INTEL_TDX_VENDOR,
};
use arkhe_test_utils::TestDeviceIdentity;
use dcap_qvl::quote::{
    AuthData, AuthDataV4, CertificationData, Data, Header, QEReportCertificationData, Quote,
    Report, TDReport10,
};
use omninode_service::server::{send_request, OmniNodeRequest, OmniNodeResponse, OmniNodeServer};
use omninode_service::storage::ChunkStorage;
use scale::Encode;
use tokio::sync::oneshot;

const E2E_NOW: u64 = 1_770_000_050;

fn synthetic_tdx_v4_quote(mr_td: [u8; 48], rtmrs: [[u8; 48]; 4], report_data: [u8; 64]) -> Vec<u8> {
    Quote {
        header: Header {
            version: 4,
            attestation_key_type: 2,
            tee_type: 0x81, // Intel TDX
            qe_svn: 0,
            pce_svn: 0,
            qe_vendor_id: [0u8; 16],
            user_data: [0u8; 20],
        },
        report: Report::TD10(TDReport10 {
            tee_tcb_svn: [0u8; 16],
            mr_seam: [0u8; 48],
            mr_signer_seam: [0u8; 48],
            seam_attributes: [0u8; 8],
            td_attributes: [0u8; 8],
            xfam: [0u8; 8],
            mr_td,
            mr_config_id: [0x10; 48],
            mr_owner: [0x11; 48],
            mr_owner_config: [0x12; 48],
            rt_mr0: rtmrs[0],
            rt_mr1: rtmrs[1],
            rt_mr2: rtmrs[2],
            rt_mr3: rtmrs[3],
            report_data,
        }),
        auth_data: AuthData::V4(AuthDataV4 {
            ecdsa_signature: [0u8; 64],
            ecdsa_attestation_key: [0u8; 64],
            certification_data: CertificationData {
                cert_type: 5,
                body: Data::new(Vec::new()),
            },
            qe_report_data: QEReportCertificationData {
                qe_report: [0u8; 384],
                qe_report_signature: [0u8; 64],
                qe_auth_data: Data::new(Vec::new()),
                certification_data: CertificationData {
                    cert_type: 5,
                    body: Data::new(Vec::new()),
                },
            },
        }),
    }
    .encode()
}

fn synthetic_collateral() -> EmbeddedDcapCollateral {
    EmbeddedDcapCollateral {
        pck_crl_issuer_chain: "issuer".into(),
        root_ca_crl: vec![1],
        pck_crl: vec![2],
        tcb_info_issuer_chain: "tcb-issuer".into(),
        tcb_info: "{}".into(),
        tcb_info_signature: vec![3],
        qe_identity_issuer_chain: "qe-issuer".into(),
        qe_identity: "{}".into(),
        qe_identity_signature: vec![4],
        pck_certificate_chain: None,
    }
}

#[test]
fn test_offline_verification_detects_history_rewrite() {
    let dev = TestDeviceIdentity::new_mock("pixel-9-pro");
    let dev_hash = dev.compute_device_attestation_hash();

    // Setup 3 sequential inferences registered in local MMR
    let mut mmr = LocalMmr::new();
    let mut wers = Vec::new();

    let afir_signer = AfirSigner::new(MlDsa65KeyPair::generate());
    let chain_root = arkhe_core::hash_blake3(b"chain_root");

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
            evidence_refs: vec![chain_root],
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
            chain_root,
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
        dcap_collateral: None,
        zkml_proof: None,
    };

    let trust_root = OfflineTrustRoot::strict(
        vec![dev.strongbox_pqc_key.public.clone()],
        vec![dev.tee_ed25519_key.verifying_key().to_bytes()],
        vec![afir_signer.public_key().clone()],
    )
    .with_titan_m2_policy(dev.titan_m2_policy());

    // 1. Honest bundle passes all checks offline
    let report = OfflineBundleVerifier::verify_bundle(&bundle, &trust_root);
    assert!(report.overall_valid);
    assert!(report.hardware_binding_valid);
    assert!(report.afir_provenance_valid);
    assert!(report.tee_attestation_valid);
    assert!(report.zkml_proof_valid);

    // 2. An adversary tries to rewrite history by replacing a past WER (history rewrite attack)
    let mut rewritten_bundle = bundle.clone();
    rewritten_bundle.wer.output_digest = arkhe_core::hash_blake3(b"forged_malicious_output");

    let report_rewritten = OfflineBundleVerifier::verify_bundle(&rewritten_bundle, &trust_root);
    // Offline verifier detects the rewrite because the forged WER does not match the MMR proof/checkpoint
    assert!(!report_rewritten.overall_valid);
    assert!(!report_rewritten.mmr_inclusion_valid);
}

#[tokio::test]
async fn test_e2e_omninode_routing_replay_rejection_and_offline_bundle_hardening() {
    let dev = TestDeviceIdentity::new_mock("pixel-9-pro-e2e");
    let dev_hash = dev.compute_device_attestation_hash();
    let afir_signer = AfirSigner::new(MlDsa65KeyPair::generate());

    // 1. Start real OmniNodeServer over TCP backed by SemanticInferenceRouter + AfirReplayPolicy
    let router = SemanticInferenceRouter::new()
        .with_trusted_afir_keys(vec![afir_signer.public_key().clone()])
        .with_replay_policy_and_clock(
            AfirReplayPolicy {
                max_receipt_age_secs: 60,
                max_clock_skew_secs: 10,
                max_tracked_nonces: 32,
            },
            || E2E_NOW,
        );
    let server = OmniNodeServer::with_router(ChunkStorage::new(), 0, router);
    let listener = server.bind_loopback().await.expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");

    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let server_handle = tokio::spawn({
        let server = server.clone();
        async move { server.serve_until(listener, shutdown_rx).await }
    });

    let input_d = arkhe_core::hash_blake3(b"prompt_clinico_autenticado");
    let output_d = arkhe_core::hash_blake3(b"resposta_verificada_omninode");

    // 2. Preview candidate inference_root over TCP
    let candidate_root = match send_request(
        addr,
        &OmniNodeRequest::PreviewNextRoot {
            input_digest: input_d,
            output_digest: output_d,
        },
    )
    .await
    .expect("preview")
    {
        OmniNodeResponse::NextRoot {
            inference_root,
            chain_len,
        } => {
            assert_eq!(chain_len, 0);
            inference_root
        }
        other => panic!("expected NextRoot, got {other:?}"),
    };

    // 3. Issue and route authenticated AFiR receipt via OmniNodeServer -> SemanticInferenceRouter::route_inference_async
    let receipt = afir_signer
        .issue_receipt(
            "sess-e2e-01",
            1,
            E2E_NOW,
            [0x77; 16],
            "bafk2-blake3-llama3-8b",
            input_d,
            output_d,
            candidate_root,
        )
        .expect("issue receipt");

    let envelope = match send_request(
        addr,
        &OmniNodeRequest::RouteInference {
            session_id: "sess-e2e-01".to_string(),
            input_digest: input_d,
            output_digest: output_d,
            proof: AttestationProof::Afir(receipt.clone()),
        },
    )
    .await
    .expect("route")
    {
        OmniNodeResponse::Routed { envelope } => envelope,
        other => panic!("expected Routed envelope, got {other:?}"),
    };
    assert_eq!(envelope.route, ProvenanceRoute::AfirDefault);
    assert_eq!(envelope.inference_root, candidate_root);
    let verified_receipt = match envelope.proof {
        VerifiedProofArtifact::Afir(r) => r,
        other => panic!("expected AFiR artifact, got {other:?}"),
    };

    // 4. Replay attack with identical receipt/nonce MUST be rejected without mutating InferenceChain
    let replay_resp = send_request(
        addr,
        &OmniNodeRequest::RouteInference {
            session_id: "sess-e2e-01".to_string(),
            input_digest: input_d,
            output_digest: output_d,
            proof: AttestationProof::Afir(receipt.clone()),
        },
    )
    .await
    .expect("replay");
    assert!(matches!(replay_resp, OmniNodeResponse::Error { .. }));

    // 5. Expired timestamp receipt MUST be rejected without mutating InferenceChain
    let next_root = match send_request(
        addr,
        &OmniNodeRequest::PreviewNextRoot {
            input_digest: input_d,
            output_digest: output_d,
        },
    )
    .await
    .expect("preview 2")
    {
        OmniNodeResponse::NextRoot {
            inference_root,
            chain_len,
        } => {
            assert_eq!(chain_len, 1);
            inference_root
        }
        other => panic!("expected NextRoot, got {other:?}"),
    };
    let expired_receipt = afir_signer
        .issue_receipt(
            "sess-e2e-01",
            2,
            E2E_NOW - 300,
            [0x88; 16],
            "bafk2-blake3-llama3-8b",
            input_d,
            output_d,
            next_root,
        )
        .expect("issue expired receipt");
    let expired_resp = send_request(
        addr,
        &OmniNodeRequest::RouteInference {
            session_id: "sess-e2e-01".to_string(),
            input_digest: input_d,
            output_digest: output_d,
            proof: AttestationProof::Afir(expired_receipt),
        },
    )
    .await
    .expect("expired");
    assert!(matches!(expired_resp, OmniNodeResponse::Error { .. }));

    // 6. Forged Intel TDX quote sent to omninode MUST be rejected without mutating InferenceChain
    let mr_td = [0xAA; 48];
    let rtmrs = [[0x01; 48], [0x02; 48], [0x03; 48], [0x04; 48]];
    let forged_tdx_quote = TeeQuote {
        vendor: INTEL_TDX_VENDOR.to_string(),
        enclave_measurement: Digest32::ZERO,
        report_data: next_root,
        raw_quote: synthetic_tdx_v4_quote(
            mr_td,
            rtmrs,
            derive_tdx_report_data(next_root.as_bytes()),
        ),
    };
    let forged_tee_resp = send_request(
        addr,
        &OmniNodeRequest::RouteInference {
            session_id: "sess-e2e-tee".to_string(),
            input_digest: input_d,
            output_digest: output_d,
            proof: AttestationProof::Tee(forged_tdx_quote.clone()),
        },
    )
    .await
    .expect("forged tee");
    assert!(matches!(forged_tee_resp, OmniNodeResponse::Error { .. }));

    // Verify InferenceChain stayed at length 1
    let (snap_root, snap_len) = server.router_snapshot().await;
    assert_eq!(snap_len, 1);
    assert_eq!(snap_root, candidate_root);

    let _ = shutdown_tx.send(());
    server_handle.await.expect("join").expect("clean shutdown");

    // 7. Package routed envelope into OfflineVerificationBundle and verify offline
    let wer = MobileWER {
        version: MOBILE_WER_VERSION,
        device_attestation_hash: dev_hash,
        app_id: dev.app_measurement,
        action: MobileAction::InferenceExecution {
            model_name: "llama3-8b".into(),
            token_count: 128,
        },
        input_digest: input_d,
        output_digest: output_d,
        policy_digest: arkhe_core::hash_blake3(b"strict_policy"),
        performed_at: E2E_NOW,
        evidence_refs: vec![envelope.inference_root],
    };

    let mut mmr = LocalMmr::new();
    let idx = mmr.append_leaf(wer.compute_hash().unwrap());
    let mmr_proof = mmr.generate_inclusion_proof(idx).unwrap();
    let checkpoint = SealedCheckpoint::create_and_seal(
        1,
        &mmr,
        E2E_NOW,
        &dev.strongbox_pqc_key,
        &dev.tee_ed25519_key,
    );

    let bundle = OfflineVerificationBundle {
        wer,
        mmr_proof,
        sealed_checkpoint: checkpoint,
        afir_receipt: Some(verified_receipt),
        titan_m2_attestation_blob: dev.titan_m2_attestation_blob.clone(),
        first_wer_nonce: dev.first_wer_nonce,
        app_measurement: dev.app_measurement,
        tee_quote: None,
        dcap_collateral: None,
        zkml_proof: None,
    };

    let trust_root = OfflineTrustRoot::strict(
        vec![dev.strongbox_pqc_key.public.clone()],
        vec![dev.tee_ed25519_key.verifying_key().to_bytes()],
        vec![afir_signer.public_key().clone()],
    )
    .with_titan_m2_policy(dev.titan_m2_policy())
    .with_verification_time(E2E_NOW);

    let ok_report = OfflineBundleVerifier::verify_bundle(&bundle, &trust_root);
    assert!(ok_report.overall_valid);
    assert!(ok_report.mmr_inclusion_valid);
    assert!(ok_report.checkpoint_signature_valid);
    assert!(ok_report.hardware_binding_valid);
    assert!(ok_report.afir_provenance_valid);
    assert!(ok_report.tee_attestation_valid);
    assert!(ok_report.zkml_proof_valid);

    // 8. Input digest substitution attack (receipt.input_digest != wer.input_digest) MUST fail
    let swapped_receipt = afir_signer
        .issue_receipt(
            "sess-e2e-01",
            3,
            E2E_NOW,
            [0x99; 16],
            "bafk2-blake3-llama3-8b",
            arkhe_core::hash_blake3(b"prompt_substituido"),
            output_d,
            envelope.inference_root,
        )
        .unwrap();
    let mut swapped_input_bundle = bundle.clone();
    swapped_input_bundle.afir_receipt = Some(swapped_receipt);
    let swapped_report = OfflineBundleVerifier::verify_bundle(&swapped_input_bundle, &trust_root);
    assert!(!swapped_report.overall_valid);
    assert!(!swapped_report.afir_provenance_valid);

    // 9. Invalid / untrusted Titan M2 X.509 certificate chain MUST fail
    let challenge = TitanM2AttestationBinding::compute_attestation_challenge(
        dev.first_wer_nonce,
        &dev.app_measurement,
    );
    let (rogue_chain, _rogue_root) =
        build_keymint_attestation_chain(b"rogue-device-ca", &challenge, b"boot-key", true, 0);
    let mut rogue_x509_bundle = bundle.clone();
    rogue_x509_bundle.titan_m2_attestation_blob = rogue_chain;
    let rogue_x509_report = OfflineBundleVerifier::verify_bundle(&rogue_x509_bundle, &trust_root);
    assert!(!rogue_x509_report.overall_valid);
    assert!(!rogue_x509_report.hardware_binding_valid);

    // 10. Forged TDX quote with embedded DCAP collateral MUST fail cryptographically offline
    let mut forged_tdx_bundle = bundle.clone();
    forged_tdx_bundle.tee_quote = Some(TeeQuote {
        vendor: INTEL_TDX_VENDOR.to_string(),
        enclave_measurement: Digest32::ZERO,
        report_data: envelope.inference_root,
        raw_quote: synthetic_tdx_v4_quote(
            mr_td,
            rtmrs,
            derive_tdx_report_data(envelope.inference_root.as_bytes()),
        ),
    });
    forged_tdx_bundle.dcap_collateral = Some(synthetic_collateral());
    let strict_tee_trust = trust_root.clone().with_tee_policy(
        true,
        TdxMeasurementAllowlist::new(vec![AllowedTdxMeasurement::exact(
            Digest48::from(mr_td),
            rtmrs.map(Digest48::from),
        )]),
        TcbPolicy::strict(),
    );
    let forged_tdx_report =
        OfflineBundleVerifier::verify_bundle(&forged_tdx_bundle, &strict_tee_trust);
    assert!(!forged_tdx_report.overall_valid);
    assert!(!forged_tdx_report.tee_attestation_valid);

    // 11. ZKML proof in default build MUST fail closed, and succeed with a pluggable backend
    let zkml_proof = ZkmlProof {
        proof_system: "Halo2-KZG".into(),
        model_commitment: arkhe_core::hash_blake3(b"llama3-8b-weights"),
        proof_bytes: vec![0xDE, 0xAD, 0xBE, 0xEF],
    };
    let mut zkml_bundle = bundle.clone();
    zkml_bundle.zkml_proof = Some(zkml_proof);
    let strict_zkml_trust = trust_root.clone().with_zkml_required(true);

    let fail_closed_zkml = OfflineBundleVerifier::verify_bundle(&zkml_bundle, &strict_zkml_trust);
    assert!(!fail_closed_zkml.overall_valid);
    assert!(!fail_closed_zkml.zkml_proof_valid);

    struct AcceptingTestBackend;
    impl ZkmlBackend for AcceptingTestBackend {
        fn verify(
            &self,
            _proof: &ZkmlProof,
            _input_digest: &Digest32,
            _output_digest: &Digest32,
        ) -> Result<(), ZkmlError> {
            Ok(())
        }
    }
    let pluggable_verifier = ZkmlVerifier::with_backend(AcceptingTestBackend);
    let pluggable_zkml = OfflineBundleVerifier::verify_bundle_with_zkml(
        &zkml_bundle,
        &strict_zkml_trust,
        &pluggable_verifier,
    );
    assert!(pluggable_zkml.overall_valid);
    assert!(pluggable_zkml.zkml_proof_valid);
}
