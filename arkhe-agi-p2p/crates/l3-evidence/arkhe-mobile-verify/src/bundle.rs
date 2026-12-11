use arkhe_afir::{AfirReceipt, AfirVerifier};
use arkhe_core::Digest32;
use arkhe_mobile_mmr::{LocalMmr, MmrProof, SealedCheckpoint};
use arkhe_mobile_wer::{MobileWER, TitanM2AttestationBinding};
use serde::{Deserialize, Serialize};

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
    pub fn verify_bundle(bundle: &OfflineVerificationBundle) -> VerificationReport {
        let wer_hash = bundle.wer.compute_hash();

        // 1. Verify MMR inclusion against checkpoint bagged peak
        let mmr_inclusion_valid = bundle.mmr_proof.profile == arkhe_mobile_mmr::PROFILE_ID
            && LocalMmr::verify_inclusion(&wer_hash, &bundle.mmr_proof)
            && bundle.mmr_proof.bagged_peak_hash == bundle.sealed_checkpoint.bagged_peak_hash
            && bundle.mmr_proof.total_leaves == bundle.sealed_checkpoint.total_leaves;

        // 2. Verify checkpoint signature (StrongBox ML-DSA + TEE Ed25519)
        let checkpoint_signature_valid = bundle.sealed_checkpoint.verify().is_ok();

        // 3. Verify hardware binding: device_attestation_hash == H(attestation_blob || nonce || app_measurement)
        let hardware_binding_valid = TitanM2AttestationBinding::verify_binding(
            &bundle.wer.device_attestation_hash,
            &bundle.titan_m2_attestation_blob,
            bundle.first_wer_nonce,
            &bundle.app_measurement,
        );

        // 4. Verify AFiR receipt if present
        let afir_provenance_valid = if let Some(ref receipt) = bundle.afir_receipt {
            AfirVerifier::verify_offline(receipt).is_ok()
                && receipt.output_digest == bundle.wer.output_digest
        } else {
            true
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
    use arkhe_mobile_wer::MobileAction;

    #[test]
    fn test_offline_bundle_verification() {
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
        let signer = AfirSigner::new(afir_key);
        let receipt = signer.issue_receipt(
            "sess-1",
            1,
            "bafk2-blake3-llama",
            input_d,
            output_d,
            arkhe_core::hash_blake3(b"root"),
        );

        let wer = MobileWER {
            version: 1,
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
        let wer_hash = wer.compute_hash();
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

        let report = OfflineBundleVerifier::verify_bundle(&bundle);
        assert!(report.overall_valid);
        assert!(report.mmr_inclusion_valid);
        assert!(report.checkpoint_signature_valid);
        assert!(report.hardware_binding_valid);
        assert!(report.afir_provenance_valid);
    }
}
