use arkhe_afir::{AfirReceipt, AfirVerifier};
use arkhe_core::Digest32;
use arkhe_crypto::MlDsa65PublicKey;
use arkhe_mobile_mmr::{CheckpointTrustRoot, LocalMmr, MmrProof, SealedCheckpoint};
use arkhe_mobile_wer::{MobileWER, TitanM2AttestationBinding};
use serde::{Deserialize, Serialize};

/// External trust root supplied by an offline auditor or verifier.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfflineTrustRoot {
    pub checkpoint_trust_root: CheckpointTrustRoot,
    pub trusted_afir_keys: Vec<MlDsa65PublicKey>,
    pub require_afir_provenance: bool,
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
        }
    }
}

/// OfflineVerificationBundle: allows any 3rd party (auditor, regulator, peer agent)
/// to verify offline without querying any central server:
/// 1. MMR consistency and append-only property (history has not been rewritten)
/// 2. Valid AFiR receipt for inference provenance
/// 3. Titan M2 attestation binding verifying device and app integrity
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfflineVerificationBundle {
    pub wer: MobileWER,
    pub mmr_proof: MmrProof,
    pub sealed_checkpoint: SealedCheckpoint,
    pub afir_receipt: Option<AfirReceipt>,
    pub titan_m2_attestation_blob: Vec<u8>,
    pub first_wer_nonce: u64,
    pub app_measurement: Digest32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationReport {
    pub wer_hash: Digest32,
    pub mmr_inclusion_valid: bool,
    pub checkpoint_signature_valid: bool,
    pub afir_provenance_valid: bool,
    pub hardware_binding_valid: bool,
    pub overall_valid: bool,
}

pub struct OfflineBundleVerifier;

impl OfflineBundleVerifier {
    pub fn verify_bundle(
        bundle: &OfflineVerificationBundle,
        trust_root: &OfflineTrustRoot,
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

        // 4. Verify AFiR receipt against pinned AFiR keys; fail closed if required by policy
        let afir_provenance_valid = if let Some(ref receipt) = bundle.afir_receipt {
            AfirVerifier::verify_offline(receipt, &trust_root.trusted_afir_keys).is_ok()
                && receipt.output_digest == bundle.wer.output_digest
        } else {
            !trust_root.require_afir_provenance
        };

        let overall_valid = mmr_inclusion_valid
            && checkpoint_signature_valid
            && hardware_binding_valid
            && afir_provenance_valid;

        VerificationReport {
            wer_hash,
            mmr_inclusion_valid,
            checkpoint_signature_valid,
            afir_provenance_valid,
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
}
