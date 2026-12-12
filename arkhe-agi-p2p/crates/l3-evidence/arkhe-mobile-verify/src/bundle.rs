use arkhe_afir::{AfirReceipt, AfirVerifier};
use arkhe_core::Digest32;
use arkhe_crypto::MlDsa65PublicKey;
use arkhe_mobile_mmr::{CheckpointTrustRoot, LocalMmr, MmrProof, SealedCheckpoint};
use arkhe_mobile_wer::{GoogleAttestationPolicy, MobileWER, TitanM2AttestationBinding};
use arkhe_spice::{
    TdxMeasurementAllowlist, TeeQuote, TeeQuoteVerifier, TeeVerifierBackend, TeeVerifierConfig,
    ZkmlProof, ZkmlVerifier,
};
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// External trust root supplied by an offline auditor or verifier.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfflineTrustRoot {
    pub checkpoint_trust_root: CheckpointTrustRoot,
    pub trusted_afir_keys: Vec<MlDsa65PublicKey>,
    pub require_afir_provenance: bool,
    #[serde(default)]
    pub require_tee_attestation: bool,
    #[serde(default)]
    pub require_zkml_proof: bool,
    #[serde(default)]
    pub require_x509_attestation: bool,
    #[serde(default)]
    pub x509_policy: Option<GoogleAttestationPolicy>,
    #[serde(default)]
    pub tdx_allowlist: Option<TdxMeasurementAllowlist>,
}

impl OfflineTrustRoot {
    /// Strict policy: requires pinned checkpoint keys AND a valid AFiR receipt from a pinned key.
    pub fn strict(
        trusted_strongbox_pqc_keys: Vec<MlDsa65PublicKey>,
        trusted_tee_ed25519_keys: Vec<[u8; 32]>,
        trusted_afir_keys: Vec<MlDsa65PublicKey>,
    ) -> Self {
        Self {
            checkpoint_trust_root: CheckpointTrustRoot {
                trusted_strongbox_pqc_keys,
                trusted_tee_ed25519_keys,
            },
            trusted_afir_keys,
            require_afir_provenance: true,
            require_tee_attestation: false,
            require_zkml_proof: false,
            require_x509_attestation: false,
            x509_policy: None,
            tdx_allowlist: None,
        }
    }

    /// Full zero-trust policy requiring ALL layers:
    /// pinned checkpoint keys + AFiR receipt + Intel TDX quote + real ZKML SNARK + mobile X.509 chain.
    pub fn full_zero_trust(
        trusted_strongbox_pqc_keys: Vec<MlDsa65PublicKey>,
        trusted_tee_ed25519_keys: Vec<[u8; 32]>,
        trusted_afir_keys: Vec<MlDsa65PublicKey>,
        x509_policy: GoogleAttestationPolicy,
        tdx_allowlist: TdxMeasurementAllowlist,
    ) -> Self {
        Self {
            checkpoint_trust_root: CheckpointTrustRoot {
                trusted_strongbox_pqc_keys,
                trusted_tee_ed25519_keys,
            },
            trusted_afir_keys,
            require_afir_provenance: true,
            require_tee_attestation: true,
            require_zkml_proof: true,
            require_x509_attestation: true,
            x509_policy: Some(x509_policy),
            tdx_allowlist: Some(tdx_allowlist),
        }
    }

    /// Policy for bundles without inference receipts (still enforces pinned checkpoint keys).
    pub fn without_required_afir(
        trusted_strongbox_pqc_keys: Vec<MlDsa65PublicKey>,
        trusted_tee_ed25519_keys: Vec<[u8; 32]>,
        trusted_afir_keys: Vec<MlDsa65PublicKey>,
    ) -> Self {
        Self {
            checkpoint_trust_root: CheckpointTrustRoot {
                trusted_strongbox_pqc_keys,
                trusted_tee_ed25519_keys,
            },
            trusted_afir_keys,
            require_afir_provenance: false,
            require_tee_attestation: false,
            require_zkml_proof: false,
            require_x509_attestation: false,
            x509_policy: None,
            tdx_allowlist: None,
        }
    }
}

/// OfflineVerificationBundle: allows any 3rd party (auditor, regulator, peer agent)
/// to verify offline without querying any central server:
/// 1. MMR consistency and append-only property (history has not been rewritten)
/// 2. Valid AFiR receipt for inference provenance + `input_digest`, `output_digest`, `inference_root`
/// 3. Intel TDX `TeeQuote` with DCAP collateral
/// 4. Real Halo2-KZG `ZkmlProof`
/// 5. Titan M2 attestation binding + full X.509 certificate chain & ASN.1 KeyDescription
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfflineVerificationBundle {
    pub wer: MobileWER,
    pub mmr_proof: MmrProof,
    pub sealed_checkpoint: SealedCheckpoint,
    pub afir_receipt: Option<AfirReceipt>,
    pub titan_m2_attestation_blob: Vec<u8>,
    pub first_wer_nonce: u64,
    pub app_measurement: Digest32,
    #[serde(default)]
    pub tee_quote: Option<TeeQuote>,
    #[serde(default)]
    pub tee_collateral_json: Option<String>,
    #[serde(default)]
    pub zkml_proof: Option<ZkmlProof>,
    #[serde(default)]
    pub expected_inference_root: Option<Digest32>,
    #[serde(default)]
    pub x509_attestation_chain_der: Vec<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationReport {
    pub wer_hash: Digest32,
    pub mmr_inclusion_valid: bool,
    pub checkpoint_signature_valid: bool,
    pub afir_provenance_valid: bool,
    pub input_digest_valid: bool,
    pub output_digest_valid: bool,
    pub inference_root_valid: bool,
    pub tee_attestation_valid: bool,
    pub zkml_proof_valid: bool,
    pub hardware_binding_valid: bool,
    pub x509_chain_valid: bool,
    pub overall_valid: bool,
}

pub struct OfflineBundleVerifier;

impl OfflineBundleVerifier {
    pub fn verify_bundle(
        bundle: &OfflineVerificationBundle,
        trust_root: &OfflineTrustRoot,
    ) -> VerificationReport {
        let tee_verifier = if let Some(ref allowlist) = trust_root.tdx_allowlist {
            TeeQuoteVerifier::new(TeeVerifierConfig::offline(
                None,
                allowlist.clone(),
                Duration::from_secs(24 * 3600),
            ))
        } else {
            TeeQuoteVerifier::strict_default()
        };

        #[cfg(feature = "zkml-halo2")]
        let zkml_verifier = ZkmlVerifier::halo2_kzg();
        #[cfg(not(feature = "zkml-halo2"))]
        let zkml_verifier = ZkmlVerifier::new();

        Self::verify_bundle_with_verifiers(bundle, trust_root, &tee_verifier, &zkml_verifier)
    }

    pub fn verify_bundle_with_verifiers(
        bundle: &OfflineVerificationBundle,
        trust_root: &OfflineTrustRoot,
        tee_verifier: &dyn TeeVerifierBackend,
        zkml_verifier: &ZkmlVerifier,
    ) -> VerificationReport {
        let (wer_hash, wer_hash_valid) = match bundle.wer.compute_hash() {
            Ok(h) => (h, true),
            Err(_) => (Digest32::ZERO, false),
        };

        // 1. Verify MMR inclusion against checkpoint bagged peak
        let mmr_inclusion_valid = wer_hash_valid
            && bundle.mmr_proof.profile == arkhe_mobile_mmr::PROFILE_ID
            && LocalMmr::verify_inclusion(&wer_hash, &bundle.mmr_proof)
            && bundle.mmr_proof.bagged_peak_hash == bundle.sealed_checkpoint.bagged_peak_hash
            && bundle.mmr_proof.total_leaves == bundle.sealed_checkpoint.total_leaves;

        // 2. Verify checkpoint signature against external trust root (StrongBox ML-DSA-65 + TEE Ed25519)
        let checkpoint_signature_valid = bundle
            .sealed_checkpoint
            .verify(&trust_root.checkpoint_trust_root)
            .is_ok();

        // 3. Verify hardware binding: device_attestation_hash == H(attestation_blob || nonce || app_measurement)
        let hardware_binding_valid = TitanM2AttestationBinding::verify_binding(
            &bundle.wer.device_attestation_hash,
            &bundle.titan_m2_attestation_blob,
            bundle.first_wer_nonce,
            &bundle.app_measurement,
        );

        // 4. Verify X.509 mobile attestation chain & ASN.1 KeyDescription when required or present
        let x509_chain_valid = if !bundle.x509_attestation_chain_der.is_empty()
            || trust_root.require_x509_attestation
        {
            match trust_root.x509_policy {
                Some(ref policy) => TitanM2AttestationBinding::verify_x509_chain(
                    &bundle.x509_attestation_chain_der,
                    policy,
                )
                .is_ok(),
                None => false,
            }
        } else {
            true
        };

        // 5. Verify AFiR receipt + input_digest, output_digest, and inference_root equality
        let (afir_provenance_valid, input_digest_valid, output_digest_valid, inference_root_valid, resolved_root) =
            if let Some(ref receipt) = bundle.afir_receipt {
                let sig_ok =
                    AfirVerifier::verify_offline(receipt, &trust_root.trusted_afir_keys).is_ok();
                let in_ok = receipt.input_digest == bundle.wer.input_digest;
                let out_ok = receipt.output_digest == bundle.wer.output_digest;
                let root_ok = match bundle.expected_inference_root {
                    Some(expected_root) => receipt.inference_root == expected_root,
                    None => receipt.inference_root != Digest32::ZERO,
                };
                (
                    sig_ok && in_ok && out_ok && root_ok,
                    in_ok,
                    out_ok,
                    root_ok,
                    Some(receipt.inference_root),
                )
            } else {
                let allowed = !trust_root.require_afir_provenance;
                (allowed, allowed, allowed, allowed, bundle.expected_inference_root)
            };

        // 6. Verify Intel TDX TeeQuote (with DCAP collateral when supplied) bound to inference_root
        let tee_attestation_valid = if let Some(ref quote) = bundle.tee_quote {
            match resolved_root {
                Some(ref root) => {
                    if let Some(ref collateral_json) = bundle.tee_collateral_json {
                        if let Some(ref allowlist) = trust_root.tdx_allowlist {
                            let cfg = TeeVerifierConfig::offline(
                                None,
                                allowlist.clone(),
                                Duration::from_secs(24 * 3600),
                            );
                            let dcap_verifier = TeeQuoteVerifier::new(cfg);
                            dcap_verifier
                                .verify_quote_with_collateral(quote, root, collateral_json)
                                .is_ok()
                        } else {
                            false
                        }
                    } else {
                        tee_verifier.verify_quote(quote, root).is_ok()
                    }
                }
                None => false,
            }
        } else {
            !trust_root.require_tee_attestation
        };

        // 7. Verify real ZKML proof bound to wer.input_digest and wer.output_digest
        let zkml_proof_valid = if let Some(ref proof) = bundle.zkml_proof {
            zkml_verifier
                .verify(proof, &bundle.wer.input_digest, &bundle.wer.output_digest)
                .is_ok()
        } else {
            !trust_root.require_zkml_proof
        };

        let overall_valid = mmr_inclusion_valid
            && checkpoint_signature_valid
            && hardware_binding_valid
            && x509_chain_valid
            && afir_provenance_valid
            && input_digest_valid
            && output_digest_valid
            && inference_root_valid
            && tee_attestation_valid
            && zkml_proof_valid;

        VerificationReport {
            wer_hash,
            mmr_inclusion_valid,
            checkpoint_signature_valid,
            afir_provenance_valid,
            input_digest_valid,
            output_digest_valid,
            inference_root_valid,
            tee_attestation_valid,
            zkml_proof_valid,
            hardware_binding_valid,
            x509_chain_valid,
            overall_valid,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_afir::AfirSigner;
    use arkhe_crypto::MlDsa65KeyPair;
    use arkhe_mobile_mmr::StrongBoxKeyStore;
    use arkhe_mobile_wer::{MobileAction, MOBILE_WER_VERSION};

    #[test]
    fn test_offline_bundle_verification_with_trust_root() {
        let keystore = StrongBoxKeyStore::init_keystore();
        let attestation_blob = b"TITAN-M2-ATTESTED-BOOT".to_vec();
        let nonce = 12345u64;
        let app_meas = arkhe_core::hash_blake3(b"app_apk_hash");
        let dev_hash = TitanM2AttestationBinding::compute_device_attestation_hash(
            &attestation_blob,
            nonce,
            &app_meas,
        );

        let input_d = arkhe_core::hash_blake3(b"user_prompt");
        let output_d = arkhe_core::hash_blake3(b"agent_reply");

        // AFiR receipt
        let afir_key = MlDsa65KeyPair::generate();
        let afir_pub = afir_key.public.clone();
        let signer = AfirSigner::new(afir_key);
        let receipt = signer
            .issue_receipt(
                "sess-1",
                1,
                1770000000,
                [0x2A; 16],
                "bafk2-blake3-llama",
                input_d,
                output_d,
                arkhe_core::hash_blake3(b"root"),
            )
            .unwrap();

        let wer = MobileWER {
            version: MOBILE_WER_VERSION,
            device_attestation_hash: dev_hash,
            app_id: arkhe_core::hash_blake3(b"arkhe.mobile"),
            action: MobileAction::InferenceExecution {
                model_name: "llama3".into(),
                token_count: 64,
            },
            input_digest: input_d,
            output_digest: output_d,
            policy_digest: arkhe_core::hash_blake3(b"policy"),
            performed_at: 1770000000,
            evidence_refs: vec![],
        };

        let mut mmr = LocalMmr::new();
        let wer_hash = wer.compute_hash().unwrap();
        let idx = mmr.append_leaf(wer_hash);

        let mmr_proof = mmr.generate_inclusion_proof(idx).unwrap();
        let checkpoint = SealedCheckpoint::create_and_seal(
            1,
            &mmr,
            1770000000,
            keystore.strongbox_pqc(),
            keystore.tee_ed25519(),
        );

        let bundle = OfflineVerificationBundle {
            wer,
            mmr_proof,
            sealed_checkpoint: checkpoint,
            afir_receipt: Some(receipt),
            titan_m2_attestation_blob: attestation_blob,
            first_wer_nonce: nonce,
            app_measurement: app_meas,
            tee_quote: None,
            tee_collateral_json: None,
            zkml_proof: None,
            expected_inference_root: None,
            x509_attestation_chain_der: vec![],
        };

        let trust_root = OfflineTrustRoot::strict(
            vec![keystore.strongbox_pqc().public.clone()],
            vec![keystore.tee_ed25519().verifying_key().to_bytes()],
            vec![afir_pub],
        );

        let report = OfflineBundleVerifier::verify_bundle(&bundle, &trust_root);
        assert!(report.overall_valid);
        assert!(report.mmr_inclusion_valid);
        assert!(report.checkpoint_signature_valid);
        assert!(report.hardware_binding_valid);
        assert!(report.afir_provenance_valid);

        // Self-signed bundle whose keys are absent from trust root MUST be rejected
        let empty_trust_root = OfflineTrustRoot::strict(vec![], vec![], vec![]);
        let untrusted_report = OfflineBundleVerifier::verify_bundle(&bundle, &empty_trust_root);
        assert!(!untrusted_report.overall_valid);
        assert!(!untrusted_report.checkpoint_signature_valid);
        assert!(!untrusted_report.afir_provenance_valid);

        // Absent afir_receipt under strict provenance policy MUST fail closed
        let mut no_afir_bundle = bundle.clone();
        no_afir_bundle.afir_receipt = None;
        let strict_no_afir_report =
            OfflineBundleVerifier::verify_bundle(&no_afir_bundle, &trust_root);
        assert!(!strict_no_afir_report.overall_valid);
        assert!(!strict_no_afir_report.afir_provenance_valid);

        // Forged out-of-bounds leaf_index MUST NOT panic and MUST fail closed
        let mut forged_index_bundle = bundle.clone();
        forged_index_bundle.mmr_proof.leaf_index = usize::MAX;
        let forged_index_report =
            OfflineBundleVerifier::verify_bundle(&forged_index_bundle, &trust_root);
        assert!(!forged_index_report.overall_valid);
        assert!(!forged_index_report.mmr_inclusion_valid);

        // Forged oversized siblings/directions MUST NOT panic and MUST fail closed
        let mut forged_siblings_bundle = bundle.clone();
        forged_siblings_bundle.mmr_proof.siblings = vec![Digest32::ZERO; 512];
        forged_siblings_bundle.mmr_proof.directions = vec!["right".into(); 512];
        let forged_siblings_report =
            OfflineBundleVerifier::verify_bundle(&forged_siblings_bundle, &trust_root);
        assert!(!forged_siblings_report.overall_valid);
        assert!(!forged_siblings_report.mmr_inclusion_valid);

        // Mismatched siblings vs directions length MUST NOT panic and MUST fail closed
        let mut mismatched_len_bundle = bundle.clone();
        mismatched_len_bundle.mmr_proof.siblings = vec![Digest32::ZERO; 3];
        mismatched_len_bundle.mmr_proof.directions = vec![];
        let mismatched_len_report =
            OfflineBundleVerifier::verify_bundle(&mismatched_len_bundle, &trust_root);
        assert!(!mismatched_len_report.overall_valid);
        assert!(!mismatched_len_report.mmr_inclusion_valid);

        // Zero total_leaves MUST NOT panic and MUST fail closed
        let mut zero_leaves_bundle = bundle.clone();
        zero_leaves_bundle.mmr_proof.total_leaves = 0;
        let zero_leaves_report =
            OfflineBundleVerifier::verify_bundle(&zero_leaves_bundle, &trust_root);
        assert!(!zero_leaves_report.overall_valid);
        assert!(!zero_leaves_report.mmr_inclusion_valid);

        // Self-signed AFiR receipt from an untrusted worker key MUST be rejected
        let attacker_signer = AfirSigner::new(MlDsa65KeyPair::generate());
        let attacker_receipt = attacker_signer
            .issue_receipt(
                "sess-1",
                1,
                1770000000,
                [0x3B; 16],
                "bafk2-blake3-llama",
                input_d,
                output_d,
                arkhe_core::hash_blake3(b"root"),
            )
            .unwrap();
        let mut untrusted_afir_bundle = bundle.clone();
        untrusted_afir_bundle.afir_receipt = Some(attacker_receipt);
        let untrusted_afir_report =
            OfflineBundleVerifier::verify_bundle(&untrusted_afir_bundle, &trust_root);
        assert!(!untrusted_afir_report.overall_valid);
        assert!(!untrusted_afir_report.afir_provenance_valid);

        // Zero-nonce AFiR receipt MUST be rejected
        let mut zero_nonce_bundle = bundle.clone();
        zero_nonce_bundle.afir_receipt.as_mut().unwrap().nonce = [0u8; 16];
        let zero_nonce_report =
            OfflineBundleVerifier::verify_bundle(&zero_nonce_bundle, &trust_root);
        assert!(!zero_nonce_report.overall_valid);
        assert!(!zero_nonce_report.afir_provenance_valid);

        // Mismatched checkpoint keys MUST be rejected
        let other_keystore = StrongBoxKeyStore::init_keystore();
        let wrong_checkpoint_root = OfflineTrustRoot::strict(
            vec![other_keystore.strongbox_pqc().public.clone()],
            vec![other_keystore.tee_ed25519().verifying_key().to_bytes()],
            trust_root.trusted_afir_keys.clone(),
        );
        let wrong_ckpt_report =
            OfflineBundleVerifier::verify_bundle(&bundle, &wrong_checkpoint_root);
        assert!(!wrong_ckpt_report.overall_valid);
        assert!(!wrong_ckpt_report.checkpoint_signature_valid);
    }

    struct AcceptingTestTdxBackend;

    #[async_trait::async_trait]
    impl TeeVerifierBackend for AcceptingTestTdxBackend {
        fn verify_quote(
            &self,
            quote: &TeeQuote,
            expected_inference_root: &Digest32,
        ) -> Result<arkhe_spice::VerifiedTeeAttestation, arkhe_spice::TeeVerificationError> {
            if quote.vendor != arkhe_spice::INTEL_TDX_VENDOR {
                return Err(arkhe_spice::TeeVerificationError::UnsupportedVendor {
                    vendor: quote.vendor.clone(),
                });
            }
            if quote.report_data != *expected_inference_root {
                return Err(arkhe_spice::TeeVerificationError::ClaimedReportDataMismatch {
                    expected: *expected_inference_root,
                    claimed: quote.report_data,
                });
            }
            if quote.raw_quote != b"VALID_TDX_QUOTE_BYTES" {
                return Err(arkhe_spice::TeeVerificationError::EmptyQuote);
            }
            Ok(arkhe_spice::VerifiedTeeAttestation {
                vendor: arkhe_spice::INTEL_TDX_VENDOR.into(),
                quote_version: 4,
                report_kind: arkhe_tee::TdReportKind::Td10,
                mr_td: arkhe_tee::Digest48::from([0xaa; 48]),
                rtmrs: [arkhe_tee::Digest48::from([0x11; 48]); 4],
                report_data: arkhe_tee::ReportData64::from(arkhe_tee::derive_report_data(
                    expected_inference_root.as_bytes(),
                )),
                tcb_status: "UpToDate".into(),
                advisory_ids: vec![],
                collateral_source: arkhe_tee::CollateralSource::LocalCache {
                    path: "test".into(),
                },
                collateral_validity: arkhe_tee::CollateralValidity::Fresh,
                degraded: false,
                verified_at_unix_us: 1_770_000_000_000_000,
                quote_digest: arkhe_core::hash_blake3(&quote.raw_quote),
            })
        }
    }

    #[cfg(feature = "zkml-halo2")]
    #[test]
    fn test_full_zero_trust_offline_bundle_verifies_all_layers_and_rejects_tampering() {
        use arkhe_mobile_wer::{
            build_signed_attestation_chain, AndroidKeyDescription, SecurityLevel, VerifiedBootState,
        };
        use arkhe_spice::{Halo2KzgZkmlProver, INTEL_TDX_VENDOR};

        let keystore = StrongBoxKeyStore::init_keystore();
        let vbk = arkhe_core::hash_blake3(b"pixel-9-vbk");
        let key_desc = AndroidKeyDescription {
            attestation_version: 300,
            attestation_security_level: SecurityLevel::StrongBox,
            keymint_version: 300,
            keymint_security_level: SecurityLevel::StrongBox,
            attestation_challenge: b"bundle-challenge".to_vec(),
            verified_boot_state: VerifiedBootState::Verified,
            verified_boot_key: vbk,
            device_locked: true,
            os_patch_level: 202612,
        };
        let (x509_chain, root_der) = build_signed_attestation_chain(&key_desc, &[0x99, 0x01]);
        let mut x509_policy = GoogleAttestationPolicy::strict(vec![root_der], 202601);
        x509_policy.expected_verified_boot_key = Some(vbk);

        let attestation_blob = b"TITAN-M2-ATTESTED-BOOT".to_vec();
        let nonce = 9999u64;
        let app_meas = arkhe_core::hash_blake3(b"app_apk_hash");
        let dev_hash = TitanM2AttestationBinding::compute_device_attestation_hash(
            &attestation_blob,
            nonce,
            &app_meas,
        );

        let input_d = arkhe_core::hash_blake3(b"critical_user_prompt");
        let output_d = arkhe_core::hash_blake3(b"critical_model_reply");
        let model_commit = arkhe_core::hash_blake3(b"llama3-70b-frozen-weights");
        let inference_root = arkhe_core::hash_blake3(b"spice_inference_root_1");

        let afir_key = MlDsa65KeyPair::generate();
        let afir_pub = afir_key.public.clone();
        let signer = AfirSigner::new(afir_key);
        let receipt = signer
            .issue_receipt(
                "sess-zt-1",
                1,
                1_770_000_000,
                [0x77; 16],
                "bafk2-blake3-llama3",
                input_d,
                output_d,
                inference_root,
            )
            .unwrap();

        let tee_quote = TeeQuote {
            vendor: INTEL_TDX_VENDOR.into(),
            enclave_measurement: arkhe_core::hash_blake3(b"tdx_mrtd"),
            report_data: inference_root,
            raw_quote: b"VALID_TDX_QUOTE_BYTES".to_vec(),
        };
        let zkml_proof = Halo2KzgZkmlProver::prove(&model_commit, &input_d, &output_d).unwrap();

        let wer = MobileWER {
            version: MOBILE_WER_VERSION,
            device_attestation_hash: dev_hash,
            app_id: arkhe_core::hash_blake3(b"arkhe.mobile"),
            action: MobileAction::InferenceExecution {
                model_name: "llama3-70b".into(),
                token_count: 128,
            },
            input_digest: input_d,
            output_digest: output_d,
            policy_digest: arkhe_core::hash_blake3(b"strict_policy"),
            performed_at: 1_770_000_000,
            evidence_refs: vec![],
        };

        let mut mmr = LocalMmr::new();
        let idx = mmr.append_leaf(wer.compute_hash().unwrap());
        let mmr_proof = mmr.generate_inclusion_proof(idx).unwrap();
        let checkpoint = SealedCheckpoint::create_and_seal(
            1,
            &mmr,
            1_770_000_000,
            keystore.strongbox_pqc(),
            keystore.tee_ed25519(),
        );

        let bundle = OfflineVerificationBundle {
            wer,
            mmr_proof,
            sealed_checkpoint: checkpoint,
            afir_receipt: Some(receipt),
            titan_m2_attestation_blob: attestation_blob,
            first_wer_nonce: nonce,
            app_measurement: app_meas,
            tee_quote: Some(tee_quote),
            tee_collateral_json: None,
            zkml_proof: Some(zkml_proof),
            expected_inference_root: Some(inference_root),
            x509_attestation_chain_der: x509_chain,
        };

        let trust_root = OfflineTrustRoot::full_zero_trust(
            vec![keystore.strongbox_pqc().public.clone()],
            vec![keystore.tee_ed25519().verifying_key().to_bytes()],
            vec![afir_pub],
            x509_policy,
            TdxMeasurementAllowlist::default(),
        );

        let zkml_verifier = ZkmlVerifier::halo2_kzg();
        let report = OfflineBundleVerifier::verify_bundle_with_verifiers(
            &bundle,
            &trust_root,
            &AcceptingTestTdxBackend,
            &zkml_verifier,
        );
        assert!(report.overall_valid);
        assert!(report.input_digest_valid);
        assert!(report.output_digest_valid);
        assert!(report.inference_root_valid);
        assert!(report.tee_attestation_valid);
        assert!(report.zkml_proof_valid);
        assert!(report.x509_chain_valid);

        // 1. Tampering with expected_inference_root MUST fail closed
        let mut bad_root = bundle.clone();
        bad_root.expected_inference_root = Some(arkhe_core::hash_blake3(b"wrong_root"));
        let r_root = OfflineBundleVerifier::verify_bundle_with_verifiers(
            &bad_root,
            &trust_root,
            &AcceptingTestTdxBackend,
            &zkml_verifier,
        );
        assert!(!r_root.overall_valid);
        assert!(!r_root.inference_root_valid);

        // 2. Tampering with input_digest MUST fail closed (AFiR + ZKML + MMR)
        let mut bad_in = bundle.clone();
        bad_in.wer.input_digest = arkhe_core::hash_blake3(b"tampered_input");
        let r_in = OfflineBundleVerifier::verify_bundle_with_verifiers(
            &bad_in,
            &trust_root,
            &AcceptingTestTdxBackend,
            &zkml_verifier,
        );
        assert!(!r_in.overall_valid);
        assert!(!r_in.input_digest_valid);
        assert!(!r_in.zkml_proof_valid);

        // 3. Missing TEE quote under full_zero_trust MUST fail closed
        let mut no_tee = bundle.clone();
        no_tee.tee_quote = None;
        let r_no_tee = OfflineBundleVerifier::verify_bundle_with_verifiers(
            &no_tee,
            &trust_root,
            &AcceptingTestTdxBackend,
            &zkml_verifier,
        );
        assert!(!r_no_tee.overall_valid);
        assert!(!r_no_tee.tee_attestation_valid);

        // 4. Tampered ZKML proof MUST fail closed
        let mut bad_zk = bundle.clone();
        bad_zk.zkml_proof.as_mut().unwrap().proof_bytes[0] ^= 0xFF;
        let r_zk = OfflineBundleVerifier::verify_bundle_with_verifiers(
            &bad_zk,
            &trust_root,
            &AcceptingTestTdxBackend,
            &zkml_verifier,
        );
        assert!(!r_zk.overall_valid);
        assert!(!r_zk.zkml_proof_valid);

        // 5. Missing X.509 chain under full_zero_trust MUST fail closed
        let mut no_x509 = bundle.clone();
        no_x509.x509_attestation_chain_der.clear();
        let r_x509 = OfflineBundleVerifier::verify_bundle_with_verifiers(
            &no_x509,
            &trust_root,
            &AcceptingTestTdxBackend,
            &zkml_verifier,
        );
        assert!(!r_x509.overall_valid);
        assert!(!r_x509.x509_chain_valid);
    }
}
