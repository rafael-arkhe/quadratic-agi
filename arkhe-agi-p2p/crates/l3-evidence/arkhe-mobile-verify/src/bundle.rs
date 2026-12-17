use arkhe_afir::{AfirReceipt, AfirVerifier};
use arkhe_core::Digest32;
use arkhe_crypto::MlDsa65PublicKey;
use arkhe_mobile_mmr::{CheckpointTrustRoot, LocalMmr, MmrProof, SealedCheckpoint};
use arkhe_mobile_wer::{MobileWER, TitanM2AttestationBinding, TitanM2Policy};
use arkhe_spice::{
    verify_tdx_quote_offline, EmbeddedDcapCollateral, TcbPolicy, TdxMeasurementAllowlist, TeeQuote,
    ZkmlProof, ZkmlVerifier,
};
use serde::{Deserialize, Serialize};

/// External trust root supplied by an offline auditor or verifier.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfflineTrustRoot {
    pub checkpoint_trust_root: CheckpointTrustRoot,
    pub trusted_afir_keys: Vec<MlDsa65PublicKey>,
    pub require_afir_provenance: bool,
    /// Política X.509 KeyMint / Titan M2 com certificados raiz confiáveis.
    #[serde(default)]
    pub titan_m2_policy: TitanM2Policy,
    /// Exige presença e verificação criptográfica de cotação Intel TDX no bundle.
    #[serde(default)]
    pub require_tee_attestation: bool,
    /// Lista de permissões de medições TDX (`MRTD` e `RTMR0..3`). Falha fechada quando vazia.
    #[serde(default)]
    pub tee_measurement_allowlist: TdxMeasurementAllowlist,
    /// Política de status TCB e avisos Intel DCAP.
    #[serde(default)]
    pub tee_tcb_policy: TcbPolicy,
    /// Exige presença e verificação criptográfica de prova ZKML no bundle.
    #[serde(default)]
    pub require_zkml_proof: bool,
    /// Timestamp determinístico opcional (em segundos Unix) para verificação DCAP offline.
    #[serde(default)]
    pub verification_time_unix_secs: Option<u64>,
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
            titan_m2_policy: TitanM2Policy::default(),
            require_tee_attestation: false,
            tee_measurement_allowlist: TdxMeasurementAllowlist::default(),
            tee_tcb_policy: TcbPolicy::strict(),
            require_zkml_proof: false,
            verification_time_unix_secs: None,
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
            titan_m2_policy: TitanM2Policy::default(),
            require_tee_attestation: false,
            tee_measurement_allowlist: TdxMeasurementAllowlist::default(),
            tee_tcb_policy: TcbPolicy::strict(),
            require_zkml_proof: false,
            verification_time_unix_secs: None,
        }
    }

    pub fn with_titan_m2_roots(mut self, trusted_root_certs_der: Vec<Vec<u8>>) -> Self {
        self.titan_m2_policy = TitanM2Policy::strict(trusted_root_certs_der);
        self
    }

    pub fn with_titan_m2_policy(mut self, policy: TitanM2Policy) -> Self {
        self.titan_m2_policy = policy;
        self
    }

    pub fn with_tee_policy(
        mut self,
        require_tee_attestation: bool,
        allowlist: TdxMeasurementAllowlist,
        tcb_policy: TcbPolicy,
    ) -> Self {
        self.require_tee_attestation = require_tee_attestation;
        self.tee_measurement_allowlist = allowlist;
        self.tee_tcb_policy = tcb_policy;
        self
    }

    pub fn with_zkml_required(mut self, require_zkml_proof: bool) -> Self {
        self.require_zkml_proof = require_zkml_proof;
        self
    }

    pub fn with_verification_time(mut self, unix_secs: u64) -> Self {
        self.verification_time_unix_secs = Some(unix_secs);
        self
    }
}

/// OfflineVerificationBundle: allows any 3rd party (auditor, regulator, peer agent)
/// to verify offline without querying any central server:
/// 1. MMR consistency and append-only property (history has not been rewritten)
/// 2. Valid AFiR receipt for inference provenance (bound to input_digest, output_digest, inference_root)
/// 3. Titan M2 X.509 KeyMint attestation chain verifying device and app integrity
/// 4. Optional Intel TDX quote + embedded DCAP collateral
/// 5. Optional ZKML proof (fail-closed unless a backend feature is active)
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
    pub dcap_collateral: Option<EmbeddedDcapCollateral>,
    #[serde(default)]
    pub zkml_proof: Option<ZkmlProof>,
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
    pub overall_valid: bool,
}

pub struct OfflineBundleVerifier;

impl OfflineBundleVerifier {
    pub fn verify_bundle(
        bundle: &OfflineVerificationBundle,
        trust_root: &OfflineTrustRoot,
    ) -> VerificationReport {
        let zkml_verifier = ZkmlVerifier::new();
        Self::verify_bundle_with_zkml(bundle, trust_root, &zkml_verifier)
    }

    /// Verifica um bundle offline injetando um [`arkhe_spice::Halo2ZkmlBackend`] configurado
    /// com SRS de cerimônia verificado e registro de artefatos de modelo.
    #[cfg(feature = "zkml-halo2")]
    pub fn verify_bundle_with_halo2(
        bundle: &OfflineVerificationBundle,
        trust_root: &OfflineTrustRoot,
        halo2_backend: &arkhe_spice::Halo2ZkmlBackend,
    ) -> VerificationReport {
        let zkml_verifier = ZkmlVerifier::with_backend(halo2_backend.clone());
        Self::verify_bundle_with_zkml(bundle, trust_root, &zkml_verifier)
    }

    pub fn verify_bundle_with_zkml(
        bundle: &OfflineVerificationBundle,
        trust_root: &OfflineTrustRoot,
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

        // 3. Verify Titan M2 X.509 KeyMint certificate chain, attestationChallenge, and device hash binding
        let hardware_binding_valid = TitanM2AttestationBinding::verify_binding(
            &bundle.wer.device_attestation_hash,
            &bundle.titan_m2_attestation_blob,
            bundle.first_wer_nonce,
            &bundle.app_measurement,
            &trust_root.titan_m2_policy,
        );

        // 4. Verify AFiR receipt against pinned AFiR keys and full input/output/inference_root bindings
        let (afir_provenance_valid, input_digest_valid, output_digest_valid, inference_root_valid) =
            if let Some(ref receipt) = bundle.afir_receipt {
                let in_ok = receipt.input_digest == bundle.wer.input_digest;
                let out_ok = receipt.output_digest == bundle.wer.output_digest;
                let ref_ok = bundle.wer.evidence_refs.is_empty()
                    || bundle.wer.evidence_refs.contains(&receipt.inference_root);
                let sig_ok =
                    AfirVerifier::verify_offline(receipt, &trust_root.trusted_afir_keys).is_ok();
                (sig_ok && in_ok && out_ok && ref_ok, in_ok, out_ok, ref_ok)
            } else {
                let allowed = !trust_root.require_afir_provenance;
                (allowed, allowed, allowed, allowed)
            };

        // 5. Verify Intel TDX quote + embedded DCAP collateral offline (fail-closed)
        let tee_attestation_valid = if let Some(ref quote) = bundle.tee_quote {
            let expected_root = if let Some(ref receipt) = bundle.afir_receipt {
                if quote.report_data != receipt.inference_root
                    || (!bundle.wer.evidence_refs.is_empty()
                        && !bundle.wer.evidence_refs.contains(&receipt.inference_root))
                {
                    None
                } else {
                    Some(receipt.inference_root)
                }
            } else if bundle.wer.evidence_refs.contains(&quote.report_data) {
                Some(quote.report_data)
            } else {
                None
            };

            match (expected_root, bundle.dcap_collateral.as_ref()) {
                (Some(root), Some(collateral)) => {
                    let now_secs = trust_root
                        .verification_time_unix_secs
                        .unwrap_or(bundle.wer.performed_at);
                    verify_tdx_quote_offline(
                        quote,
                        collateral,
                        &root,
                        &trust_root.tee_measurement_allowlist,
                        &trust_root.tee_tcb_policy,
                        now_secs,
                    )
                    .is_ok()
                }
                _ => false,
            }
        } else {
            !trust_root.require_tee_attestation
        };

        // 6. Verify ZKML proof (fail-closed by default unless pluggable backend accepts)
        let zkml_proof_valid = if let Some(ref zkml_proof) = bundle.zkml_proof {
            zkml_verifier
                .verify(
                    zkml_proof,
                    &bundle.wer.input_digest,
                    &bundle.wer.output_digest,
                )
                .is_ok()
        } else {
            !trust_root.require_zkml_proof
        };

        let overall_valid = mmr_inclusion_valid
            && checkpoint_signature_valid
            && hardware_binding_valid
            && afir_provenance_valid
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
    use arkhe_mobile_wer::{build_keymint_attestation_chain, MobileAction, MOBILE_WER_VERSION};
    use arkhe_spice::{AllowedTdxMeasurement, Digest48, INTEL_TDX_VENDOR};

    #[test]
    fn test_offline_bundle_verification_with_trust_root() {
        let keystore = StrongBoxKeyStore::init_keystore();
        let nonce = 12345u64;
        let app_meas = arkhe_core::hash_blake3(b"app_apk_hash");
        let challenge = TitanM2AttestationBinding::compute_attestation_challenge(nonce, &app_meas);
        let (attestation_blob, titan_root_cert) =
            build_keymint_attestation_chain(b"test-device", &challenge, b"boot-key", true, 0);
        let dev_hash = TitanM2AttestationBinding::compute_device_attestation_hash(
            &attestation_blob,
            nonce,
            &app_meas,
        );

        let input_d = arkhe_core::hash_blake3(b"user_prompt");
        let output_d = arkhe_core::hash_blake3(b"agent_reply");
        let inference_root = arkhe_core::hash_blake3(b"root");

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
                inference_root,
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
            evidence_refs: vec![inference_root],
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
            dcap_collateral: None,
            zkml_proof: None,
        };

        let trust_root = OfflineTrustRoot::strict(
            vec![keystore.strongbox_pqc().public.clone()],
            vec![keystore.tee_ed25519().verifying_key().to_bytes()],
            vec![afir_pub],
        )
        .with_titan_m2_roots(vec![titan_root_cert]);

        let report = OfflineBundleVerifier::verify_bundle(&bundle, &trust_root);
        assert!(report.overall_valid);
        assert!(report.mmr_inclusion_valid);
        assert!(report.checkpoint_signature_valid);
        assert!(report.hardware_binding_valid);
        assert!(report.afir_provenance_valid);
        assert!(report.tee_attestation_valid);
        assert!(report.zkml_proof_valid);

        // Input digest substitution MUST be rejected
        let substituted_receipt = signer
            .issue_receipt(
                "sess-1",
                2,
                1770000000,
                [0x2B; 16],
                "bafk2-blake3-llama",
                arkhe_core::hash_blake3(b"different_prompt"),
                output_d,
                inference_root,
            )
            .unwrap();
        let mut sub_input_bundle = bundle.clone();
        sub_input_bundle.afir_receipt = Some(substituted_receipt);
        let sub_input_report = OfflineBundleVerifier::verify_bundle(&sub_input_bundle, &trust_root);
        assert!(!sub_input_report.overall_valid);
        assert!(!sub_input_report.afir_provenance_valid);

        // TeeQuote with report_data != receipt.inference_root MUST be rejected
        let mut bad_tee_bundle = bundle.clone();
        bad_tee_bundle.tee_quote = Some(TeeQuote {
            vendor: INTEL_TDX_VENDOR.into(),
            enclave_measurement: Digest32::ZERO,
            report_data: arkhe_core::hash_blake3(b"wrong_root"),
            raw_quote: b"forged-quote".to_vec(),
        });
        let tee_trust = trust_root.clone().with_tee_policy(
            true,
            TdxMeasurementAllowlist::new(vec![AllowedTdxMeasurement::exact(
                Digest48::from([0xAA; 48]),
                [Digest48::from([0x11; 48]); 4],
            )]),
            TcbPolicy::strict(),
        );
        let bad_tee_report = OfflineBundleVerifier::verify_bundle(&bad_tee_bundle, &tee_trust);
        assert!(!bad_tee_report.overall_valid);
        assert!(!bad_tee_report.tee_attestation_valid);

        // Self-signed bundle whose keys are absent from trust root MUST be rejected
        let empty_trust_root = OfflineTrustRoot::strict(vec![], vec![], vec![]);
        let untrusted_report = OfflineBundleVerifier::verify_bundle(&bundle, &empty_trust_root);
        assert!(!untrusted_report.overall_valid);
        assert!(!untrusted_report.checkpoint_signature_valid);
        assert!(!untrusted_report.afir_provenance_valid);
        assert!(!untrusted_report.hardware_binding_valid);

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
                inference_root,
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
        )
        .with_titan_m2_policy(trust_root.titan_m2_policy.clone());
        let wrong_ckpt_report =
            OfflineBundleVerifier::verify_bundle(&bundle, &wrong_checkpoint_root);
        assert!(!wrong_ckpt_report.overall_valid);
        assert!(!wrong_ckpt_report.checkpoint_signature_valid);
    }

    #[test]
    fn default_offline_bundle_verifier_rejects_forged_blake3_halo2_v1_payload() {
        let keystore = StrongBoxKeyStore::init_keystore();
        let nonce = 54321u64;
        let app_meas = arkhe_core::hash_blake3(b"app_apk_hash_zkml");
        let challenge = TitanM2AttestationBinding::compute_attestation_challenge(nonce, &app_meas);
        let (attestation_blob, titan_root_cert) =
            build_keymint_attestation_chain(b"test-device", &challenge, b"boot-key", true, 0);
        let dev_hash = TitanM2AttestationBinding::compute_device_attestation_hash(
            &attestation_blob,
            nonce,
            &app_meas,
        );

        let input_d = arkhe_core::hash_blake3(b"user_prompt_zkml");
        let output_d = arkhe_core::hash_blake3(b"agent_reply_zkml");
        let inference_root = arkhe_core::hash_blake3(b"root_zkml");

        let afir_key = MlDsa65KeyPair::generate();
        let afir_pub = afir_key.public.clone();
        let signer = AfirSigner::new(afir_key);
        let receipt = signer
            .issue_receipt(
                "sess-zkml-1",
                1,
                1770000000,
                [0x4A; 16],
                "bafk2-blake3-llama",
                input_d,
                output_d,
                inference_root,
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
            evidence_refs: vec![inference_root],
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

        let model_commit = arkhe_core::hash_blake3(b"llama3-frozen-weights");
        let vk_digest = arkhe_core::hash_blake3(b"attacker-vk");
        let commitment = b"forged-halo2-commitment-bytes-32";

        let mut transcript = Vec::new();
        transcript.extend_from_slice(b"ARKHE:ZKML:HALO2:v1:");
        transcript.extend_from_slice(vk_digest.as_bytes());
        transcript.extend_from_slice(model_commit.as_bytes());
        transcript.extend_from_slice(input_d.as_bytes());
        transcript.extend_from_slice(output_d.as_bytes());
        transcript.extend_from_slice(&(commitment.len() as u32).to_be_bytes());
        transcript.extend_from_slice(commitment);
        let forged_tag = arkhe_core::hash_blake3(&transcript);

        let mut proof_bytes = Vec::with_capacity(14 + 32 + 32 + commitment.len());
        proof_bytes.extend_from_slice(b"ARKHE-HALO2-v1");
        proof_bytes.extend_from_slice(vk_digest.as_bytes());
        proof_bytes.extend_from_slice(forged_tag.as_bytes());
        proof_bytes.extend_from_slice(commitment);

        let forged_zkml = ZkmlProof {
            proof_system: arkhe_spice::HALO2_PROOF_SYSTEM.into(),
            model_commitment: model_commit,
            proof_bytes,
        };

        let bundle = OfflineVerificationBundle {
            wer,
            mmr_proof,
            sealed_checkpoint: checkpoint,
            afir_receipt: Some(receipt),
            titan_m2_attestation_blob: attestation_blob,
            first_wer_nonce: nonce,
            app_measurement: app_meas,
            tee_quote: None,
            dcap_collateral: None,
            zkml_proof: Some(forged_zkml),
        };

        let trust_root = OfflineTrustRoot::strict(
            vec![keystore.strongbox_pqc().public.clone()],
            vec![keystore.tee_ed25519().verifying_key().to_bytes()],
            vec![afir_pub],
        )
        .with_titan_m2_roots(vec![titan_root_cert])
        .with_zkml_required(true);

        let report = OfflineBundleVerifier::verify_bundle(&bundle, &trust_root);
        assert!(
            !report.zkml_proof_valid,
            "verificador offline padrão deve rejeitar payload ARKHE-HALO2-v1 forjado com BLAKE3"
        );
        assert!(
            !report.overall_valid,
            "overall_valid deve falhar de forma fechada quando a prova ZKML é forjada"
        );
    }
}
