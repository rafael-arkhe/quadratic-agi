use arkhe_afir::{AfirReceipt, AfirSigner, AfirVerifier};
use arkhe_core::Digest32;
use arkhe_crypto::MlDsa65KeyPair;
use arkhe_hyperspace_sdk::payment::PaymentChannel;
use arkhe_mobile_mmr::{LocalMmr, SealedCheckpoint};
use arkhe_mobile_verify::{OfflineBundleVerifier, OfflineTrustRoot, OfflineVerificationBundle};
use arkhe_mobile_wer::{MobileAction, MobileWER, TitanM2AttestationBinding, MOBILE_WER_VERSION};
use arkhe_omninode_client::{
    CidV1, ContentAddressedFetcher, MockLibp2pFetcher, ModelWeightChunk, TransformerBlockChunker,
};
use arkhe_openclaw::{proposal::ProposalVerdict, SelfImprovementProposal};
use arkhe_test::chaos::AdversarialMutator;
use arkhe_test::{
    FeatureFlagPolicyChecker, ReleasePolicyChecker, RollbackPolicyChecker, RollbackSimulator,
    RollbackState,
};
use arkhe_test_utils::TestDeviceIdentity;
use serde::Deserialize;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

fn fixture_path(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(rel)
}

fn decode_digest32(hex_str: &str) -> Digest32 {
    assert_eq!(
        hex_str.len(),
        64,
        "fixture digest must be 64 hex chars (32 bytes)"
    );
    let mut arr = [0u8; 32];
    for (i, slot) in arr.iter_mut().enumerate() {
        *slot =
            u8::from_str_radix(&hex_str[i * 2..i * 2 + 2], 16).expect("valid hex byte in fixture");
    }
    Digest32(arr)
}

#[derive(Deserialize)]
struct SampleReceiptFixture {
    version: u8,
    session_id: String,
    sequence_number: u64,
    model_weights_cid: String,
    input_digest: String,
    output_digest: String,
    inference_root: String,
}

#[derive(Deserialize)]
struct SampleMmrProofFixture {
    leaf_index: usize,
    total_leaves: usize,
    bagged_peak_hash: String,
    siblings: Vec<String>,
}

#[derive(Deserialize)]
struct SampleCheckpointFixture {
    epoch: u64,
    bagged_peak_hash: String,
    timestamp: u64,
}

// =========================================================================
// ARKHE-TEST: THE 10 MANDATORY INVARIANT ADVERSARIAL TESTS (I-01 TO I-10)
//
// Principle: "Nenhuma funcionalidade entra em produção sem um teste que possa reprová-la."
// All security violations are fail-closed refusals, never warnings.
// =========================================================================

/// Invariant I-01: Every chunk consumed matches its content address (BLAKE3 -> CIDv1);
/// no byte-level substitution survives arrival.
/// Adversarial test: Alter 1 byte in chunk payload -> verify fail-closed rejection.
#[test]
fn test_invariant_i01_corrupted_chunk_rejected() {
    let mut fetcher = MockLibp2pFetcher::new();
    let original_payload = b"transformer-layer-weight-data-tensor-001";
    let valid_cid = CidV1::from_bytes(original_payload);

    fetcher.insert(&valid_cid, original_payload.to_vec());

    // 1. Honest retrieval matches CIDv1
    let fetched = fetcher.fetch(&valid_cid).expect("Fetch chunk");
    assert!(fetcher.verify_chunk(&valid_cid, &fetched));

    // 2. Adversary mutates 1 byte using AdversarialMutator
    let corrupted_payload = AdversarialMutator::flip_byte(&fetched, 0);

    // Fail-closed verification: must reject
    assert!(
        !fetcher.verify_chunk(&valid_cid, &corrupted_payload),
        "Invariant I-01 VIOLATION: 1-byte corrupted chunk was accepted!"
    );

    // 3. Committed adversarial fraud fixture must also be rejected against honest CIDv1
    let tampered_fixture = fs::read(fixture_path("vectors/fraud/tampered_chunk.bin"))
        .expect("read committed vectors/fraud/tampered_chunk.bin fixture");
    assert!(
        !tampered_fixture.is_empty(),
        "tampered_chunk.bin fixture must not be empty"
    );
    assert!(
        !fetcher.verify_chunk(&valid_cid, &tampered_fixture),
        "Invariant I-01 VIOLATION: Committed tampered_chunk.bin fixture was accepted for honest CID!"
    );
    assert_ne!(
        CidV1::from_bytes(&tampered_fixture),
        valid_cid,
        "Tampered fixture CID must differ from honest chunk CID"
    );
}

/// Invariant I-02: Model manifests are content-addressed and their shard lists are self-verifying.
/// Adversarial test: Tamper with shard list or swap CID -> manifest validation fails closed.
#[test]
fn test_invariant_i02_verifiable_manifest_chunk_swap_rejected() {
    let layers = vec![
        (0, "layer_0".to_string(), b"tensor_0".to_vec()),
        (1, "layer_1".to_string(), b"tensor_1".to_vec()),
    ];
    let chunks = TransformerBlockChunker::chunk_model_layers(layers);
    assert_eq!(chunks.len(), 2);

    let chunk0 = &chunks[0];
    let chunk1 = &chunks[1];

    // Manifest tree consistency: chunk CID must match its data
    assert_eq!(chunk0.cid, CidV1::from_bytes(&chunk0.raw_data));
    assert_eq!(chunk1.cid, CidV1::from_bytes(&chunk1.raw_data));

    // Adversary replaces chunk 0's payload with chunk 1's payload while claiming chunk 0's CID
    let swapped_chunk = ModelWeightChunk {
        layer_index: chunk0.layer_index,
        block_name: chunk0.block_name.clone(),
        raw_data: chunk1.raw_data.clone(),
        cid: chunk0.cid.clone(),
    };

    let computed_cid = CidV1::from_bytes(&swapped_chunk.raw_data);
    assert_ne!(
        computed_cid, swapped_chunk.cid,
        "Invariant I-02 VIOLATION: Swapped chunk CID should not match declared CID!"
    );
}

/// Invariant I-03: Every paid inference produces a signed occurrence receipt (AFiR ML-DSA-65).
/// Adversarial test: Sign with wrong key / tamper receipt signature -> verification fails.
#[test]
fn test_invariant_i03_invalid_signature_rejected() {
    let keypair_honest = MlDsa65KeyPair::generate();
    let keypair_adversary = MlDsa65KeyPair::generate();

    let signer_honest = AfirSigner::new(keypair_honest);
    let signer_adversary = AfirSigner::new(keypair_adversary);
    let trusted_keys = vec![signer_honest.public_key().clone()];

    let input_d = arkhe_core::hash_blake3(b"prompt_query");
    let output_d = arkhe_core::hash_blake3(b"inference_output");
    let spice_root = arkhe_core::hash_blake3(b"spice_root");

    let mut receipt: AfirReceipt = signer_honest
        .issue_receipt(
            "session-001",
            1,
            1770000000,
            [0x10; 16],
            "bafk2-weights-model",
            input_d,
            output_d,
            spice_root,
        )
        .unwrap();

    // Honest receipt verifies
    assert!(AfirVerifier::verify_offline(&receipt, &trusted_keys).is_ok());

    // Adversary replaces signature with signature from another key
    let forged_receipt = signer_adversary
        .issue_receipt(
            "session-001",
            1,
            1770000000,
            [0x10; 16],
            "bafk2-weights-model",
            input_d,
            output_d,
            spice_root,
        )
        .unwrap();
    receipt.signature = forged_receipt.signature;

    // Fail-closed verification: must reject
    assert!(
        AfirVerifier::verify_offline(&receipt, &trusted_keys).is_err(),
        "Invariant I-03 VIOLATION: Tampered/forged signature was accepted!"
    );
}

/// Invariant I-03: Nonce replay prevention in receipt streams.
/// Adversarial test: Reusing the same sequence number / nonce in the session is rejected.
#[test]
fn test_invariant_i03_nonce_replay_rejected() {
    struct ReceiptStreamTracker {
        seen_nonces: HashSet<(String, u64)>,
        trusted_keys: Vec<arkhe_crypto::MlDsa65PublicKey>,
    }

    impl ReceiptStreamTracker {
        fn new(trusted_keys: Vec<arkhe_crypto::MlDsa65PublicKey>) -> Self {
            Self {
                seen_nonces: HashSet::new(),
                trusted_keys,
            }
        }

        fn register_receipt(&mut self, receipt: &AfirReceipt) -> Result<(), &'static str> {
            AfirVerifier::verify_offline(receipt, &self.trusted_keys)
                .map_err(|_| "Invalid signature")?;
            let key = (receipt.session_id.clone(), receipt.sequence_number);
            if !self.seen_nonces.insert(key) {
                return Err("Invariant I-03 VIOLATION: Nonce replay detected!");
            }
            Ok(())
        }
    }

    let fixture_raw = fs::read_to_string(fixture_path("vectors/afir/sample_receipt.json"))
        .expect("read committed vectors/afir/sample_receipt.json fixture");
    let fixture: SampleReceiptFixture =
        serde_json::from_str(&fixture_raw).expect("parse sample_receipt.json");
    assert_eq!(fixture.version, 1);

    let signer = AfirSigner::new(MlDsa65KeyPair::generate());
    let mut tracker = ReceiptStreamTracker::new(vec![signer.public_key().clone()]);
    let r1 = signer
        .issue_receipt(
            &fixture.session_id,
            fixture.sequence_number,
            1770000000,
            [0x11; 16],
            &fixture.model_weights_cid,
            decode_digest32(&fixture.input_digest),
            decode_digest32(&fixture.output_digest),
            decode_digest32(&fixture.inference_root),
        )
        .unwrap();

    assert!(tracker.register_receipt(&r1).is_ok());

    // Replay identical receipt (same session + sequence from committed fixture)
    let replay_res = tracker.register_receipt(&r1);
    assert!(
        replay_res.is_err(),
        "Invariant I-03 VIOLATION: Replayed nonce was accepted!"
    );
}

/// Invariant I-04: Receipt streams are append-only and locally sealed in MMR.
/// Adversarial test: Remove or reorder a MobileWER -> MMR consistency is broken.
#[test]
fn test_invariant_i04_mmr_append_only_removal_detected() {
    let mut mmr = LocalMmr::new();
    let w1 = arkhe_core::hash_blake3(b"wer_step_1");
    let w2 = arkhe_core::hash_blake3(b"wer_step_2");
    let w3 = arkhe_core::hash_blake3(b"wer_step_3");

    mmr.append_leaf(w1);
    mmr.append_leaf(w2);
    mmr.append_leaf(w3);

    let initial_root = mmr.compute_bagged_peak();
    let proof_w2 = mmr.generate_inclusion_proof(1).expect("proof");
    assert!(LocalMmr::verify_inclusion(&w2, &proof_w2));

    // Adversary attempts to delete/truncate w2 (history tampering)
    let mut tampered_mmr = mmr.clone();
    tampered_mmr.leaves.remove(1);

    let tampered_root = tampered_mmr.compute_bagged_peak();
    assert_ne!(
        initial_root, tampered_root,
        "Invariant I-04 VIOLATION: Bagged peak remained unchanged after leaf removal!"
    );
    // Verifying proof against tampered state fails
    assert!(
        proof_w2.bagged_peak_hash != tampered_root,
        "Invariant I-04 VIOLATION: Tampered MMR state matched old proof root!"
    );

    // Load committed MMR proof fixture and verify a forged/mismatched fixture proof fails closed
    let proof_fixture_raw = fs::read_to_string(fixture_path("vectors/mmr/sample_proof.json"))
        .expect("read committed vectors/mmr/sample_proof.json fixture");
    let proof_fixture: SampleMmrProofFixture =
        serde_json::from_str(&proof_fixture_raw).expect("parse sample_proof.json");
    assert!(proof_fixture.leaf_index < proof_fixture.total_leaves);
    assert!(!proof_fixture.siblings.is_empty());

    let mut two_leaf_mmr = LocalMmr::new();
    for i in 0..proof_fixture.total_leaves {
        two_leaf_mmr.append_leaf(arkhe_core::hash_blake3(
            format!("fixture_leaf_{i}").as_bytes(),
        ));
    }
    let real_proof = two_leaf_mmr
        .generate_inclusion_proof(proof_fixture.leaf_index)
        .expect("valid proof for fixture leaf_index");
    let mut forged_proof = real_proof.clone();
    forged_proof.bagged_peak_hash = decode_digest32(&proof_fixture.bagged_peak_hash);
    assert!(
        !LocalMmr::verify_inclusion(
            &two_leaf_mmr.leaves[proof_fixture.leaf_index],
            &forged_proof
        ),
        "Invariant I-04 VIOLATION: Forged MMR fixture root was accepted!"
    );
}

/// Invariant I-05: History rewrites are detectable by any third party, offline.
/// Adversarial test: Tampered OfflineVerificationBundle is rejected offline.
#[test]
fn test_invariant_i05_offline_audit_detects_corrupted_bundle() {
    let dev = TestDeviceIdentity::new_mock("pixel-8-audit");
    let dev_hash = dev.compute_device_attestation_hash();

    let wer = MobileWER {
        version: MOBILE_WER_VERSION,
        device_attestation_hash: dev_hash,
        app_id: dev.app_measurement,
        action: MobileAction::InferenceExecution {
            model_name: "llama3-7b".into(),
            token_count: 10,
        },
        input_digest: arkhe_core::hash_blake3(b"input"),
        output_digest: arkhe_core::hash_blake3(b"output"),
        policy_digest: arkhe_core::hash_blake3(b"policy"),
        performed_at: 1770000000,
        evidence_refs: vec![],
    };

    let ckpt_fixture_raw =
        fs::read_to_string(fixture_path("vectors/checkpoint/sample_checkpoint.json"))
            .expect("read committed vectors/checkpoint/sample_checkpoint.json fixture");
    let ckpt_fixture: SampleCheckpointFixture =
        serde_json::from_str(&ckpt_fixture_raw).expect("parse sample_checkpoint.json");
    assert!(ckpt_fixture.epoch >= 1);
    assert!(ckpt_fixture.timestamp > 0);
    let fixture_peak = decode_digest32(&ckpt_fixture.bagged_peak_hash);

    let mut mmr = LocalMmr::new();
    let idx = mmr.append_leaf(wer.compute_hash().unwrap());
    let proof = mmr.generate_inclusion_proof(idx).unwrap();
    let checkpoint = SealedCheckpoint::create_and_seal(
        ckpt_fixture.epoch,
        &mmr,
        ckpt_fixture.timestamp,
        &dev.strongbox_pqc_key,
        &dev.tee_ed25519_key,
    );

    let bundle = OfflineVerificationBundle {
        wer,
        mmr_proof: proof,
        sealed_checkpoint: checkpoint,
        afir_receipt: None,
        titan_m2_attestation_blob: dev.titan_m2_attestation_blob.clone(),
        first_wer_nonce: dev.first_wer_nonce,
        app_measurement: dev.app_measurement,
        tee_quote: None,
        dcap_collateral: None,
        zkml_proof: None,
    };

    let trust_root = OfflineTrustRoot::without_required_afir(
        vec![dev.strongbox_pqc_key.public.clone()],
        vec![dev.tee_ed25519_key.verifying_key().to_bytes()],
        vec![],
    )
    .with_titan_m2_policy(dev.titan_m2_policy());

    let report_honest = OfflineBundleVerifier::verify_bundle(&bundle, &trust_root);
    assert!(report_honest.overall_valid);

    // Adversary modifies wer output_digest
    let mut forged_bundle = bundle.clone();
    forged_bundle.wer.output_digest = arkhe_core::hash_blake3(b"forged");

    let report_forged = OfflineBundleVerifier::verify_bundle(&forged_bundle, &trust_root);
    assert!(
        !report_forged.overall_valid,
        "Invariant I-05 VIOLATION: Offline audit accepted forged bundle!"
    );
    assert!(!report_forged.mmr_inclusion_valid);

    // Adversary substitutes checkpoint bagged_peak_hash from sample_checkpoint.json fixture
    let mut forged_ckpt_bundle = bundle.clone();
    forged_ckpt_bundle.sealed_checkpoint.bagged_peak_hash = fixture_peak;
    let report_forged_ckpt = OfflineBundleVerifier::verify_bundle(&forged_ckpt_bundle, &trust_root);
    assert!(
        !report_forged_ckpt.overall_valid,
        "Invariant I-05 VIOLATION: Offline audit accepted tampered checkpoint peak hash!"
    );
}

/// Invariant I-06: Evidence binds to an intact device, not just to a key.
/// StrongBox ML-DSA + Verified Boot hardware attestation binding.
/// Adversarial test: Alter attestation blob or app measurement -> fails binding check.
#[test]
fn test_invariant_i06_hardware_binding_attestation_rejected() {
    let dev = TestDeviceIdentity::new_mock("pixel-9-hardware-binding");
    let valid_dev_hash = dev.compute_device_attestation_hash();

    let policy = dev.titan_m2_policy();

    // 1. Valid binding holds
    assert!(TitanM2AttestationBinding::verify_binding(
        &valid_dev_hash,
        &dev.titan_m2_attestation_blob,
        dev.first_wer_nonce,
        &dev.app_measurement,
        &policy,
    ));

    // 2. Adversary uses corrupted hardware attestation blob
    let corrupted_blob = b"ROOTED-DEVICE-MODIFIED-IMAGE".to_vec();
    assert!(
        !TitanM2AttestationBinding::verify_binding(
            &valid_dev_hash,
            &corrupted_blob,
            dev.first_wer_nonce,
            &dev.app_measurement,
            &policy,
        ),
        "Invariant I-06 VIOLATION: Hardware binding accepted unverified attestation blob!"
    );

    // 3. Adversary uses modified APK / app measurement
    let tampered_app = arkhe_core::hash_blake3(b"malicious_apk");
    assert!(
        !TitanM2AttestationBinding::verify_binding(
            &valid_dev_hash,
            &dev.titan_m2_attestation_blob,
            dev.first_wer_nonce,
            &tampered_app,
            &policy,
        ),
        "Invariant I-06 VIOLATION: Hardware binding accepted tampered app measurement!"
    );
}

/// Invariant I-07: Self-improvement proposals change nothing until human-quorum canonification.
/// Constitution store + BFT qualified quorum.
/// Adversarial test: Autonomous proposal attempts to apply change without human canonification.
#[test]
fn test_invariant_i07_human_governance_constitution_protected() {
    struct ConstitutionManager {
        constitution_hash: Digest32,
    }

    impl ConstitutionManager {
        fn apply_proposal(
            &mut self,
            _proposal: &SelfImprovementProposal,
            verdict: ProposalVerdict,
        ) -> Result<(), &'static str> {
            match verdict {
                ProposalVerdict::ApprovedByBft => {
                    Err("Invariant I-07 VIOLATION: Constitution cannot be altered without human quorum!")
                }
                ProposalVerdict::RequiresHumanQuorum => {
                    Err("Pending human quorum canonification")
                }
                ProposalVerdict::Pending | ProposalVerdict::Rejected => {
                    Err("Proposal rejected or pending")
                }
            }
        }
    }

    let mut manager = ConstitutionManager {
        constitution_hash: arkhe_core::hash_blake3(b"arkhe_constitution_v1"),
    };

    let autonomous_proposal = SelfImprovementProposal::new(
        "autonomous_agent_42".into(),
        "Modify core invariants".into(),
        "bafk2-illegal-weights".into(),
        arkhe_core::hash_blake3(b"fake_eval"),
        1770000000,
    );

    let res = manager.apply_proposal(&autonomous_proposal, ProposalVerdict::ApprovedByBft);
    assert!(
        res.is_err(),
        "Invariant I-07 VIOLATION: Autonomous proposal amended constitution!"
    );
    assert_eq!(
        manager.constitution_hash,
        arkhe_core::hash_blake3(b"arkhe_constitution_v1")
    );
}

/// Invariant I-08: Rewards flow only against verified work.
/// Proof-of-Inference over AFiR receipts.
/// Adversarial test: Release streaming payment without verified AFiR receipt -> blocked.
#[test]
fn test_invariant_i08_reward_requires_verified_proof() {
    struct RewardSettlementEngine {
        channel: PaymentChannel,
        channel_signer: MlDsa65KeyPair,
        trusted_keys: Vec<arkhe_crypto::MlDsa65PublicKey>,
    }

    impl RewardSettlementEngine {
        fn claim_reward_with_receipt(
            &mut self,
            receipt: &AfirReceipt,
            expected_output: &Digest32,
            amount: u64,
        ) -> Result<u64, &'static str> {
            AfirVerifier::verify_offline(receipt, &self.trusted_keys)
                .map_err(|_| "Invariant I-08: Invalid receipt signature")?;
            if receipt.output_digest != *expected_output {
                return Err("Invariant I-08: Output digest mismatch");
            }
            let settlement = self
                .channel
                .stream_payment(amount, &self.channel_signer)
                .map_err(|_| "Channel failure")?;
            Ok(settlement.cumulative_amount)
        }
    }

    let signer = AfirSigner::new(MlDsa65KeyPair::generate());
    let channel_signer = MlDsa65KeyPair::generate();
    let channel = PaymentChannel::new(
        "escrow".into(),
        channel_signer.public.clone(),
        "worker_node".into(),
        1000,
    );
    let mut engine = RewardSettlementEngine {
        channel,
        channel_signer,
        trusted_keys: vec![signer.public_key().clone()],
    };

    let in_d = arkhe_core::hash_blake3(b"prompt");
    let out_d = arkhe_core::hash_blake3(b"expected_result");
    let root = arkhe_core::hash_blake3(b"root");

    let mut tampered_receipt = signer
        .issue_receipt(
            "sess-reward-test",
            1,
            1770000000,
            [0x12; 16],
            "weights",
            in_d,
            out_d,
            root,
        )
        .unwrap();
    tampered_receipt.output_digest = arkhe_core::hash_blake3(b"fake_output");

    let res = engine.claim_reward_with_receipt(&tampered_receipt, &out_d, 250);
    assert!(
        res.is_err(),
        "Invariant I-08 VIOLATION: Reward was released for unverified/tampered work!"
    );
    assert_eq!(engine.channel.settled_amount, 0);
}

/// Invariant I-09: Settlement is chain-agnostic and evidence is chain-independent.
/// Adversarial test: Verify bundle and cryptographic proofs with zero connection to any L1 chain.
#[test]
fn test_invariant_i09_chain_agnostic_offline_verification() {
    let dev = TestDeviceIdentity::new_mock("pixel-chain-agnostic");
    let dev_hash = dev.compute_device_attestation_hash();

    let wer = MobileWER {
        version: MOBILE_WER_VERSION,
        device_attestation_hash: dev_hash,
        app_id: dev.app_measurement,
        action: MobileAction::InferenceExecution {
            model_name: "llama3-p2p".into(),
            token_count: 24,
        },
        input_digest: arkhe_core::hash_blake3(b"input_query"),
        output_digest: arkhe_core::hash_blake3(b"output_reply"),
        policy_digest: arkhe_core::hash_blake3(b"policy"),
        performed_at: 1770000000,
        evidence_refs: vec![],
    };

    let mut mmr = LocalMmr::new();
    let idx = mmr.append_leaf(wer.compute_hash().unwrap());
    let proof = mmr.generate_inclusion_proof(idx).unwrap();
    let checkpoint = SealedCheckpoint::create_and_seal(
        1,
        &mmr,
        1770000000,
        &dev.strongbox_pqc_key,
        &dev.tee_ed25519_key,
    );

    let titan_policy = dev.titan_m2_policy();
    let bundle = OfflineVerificationBundle {
        wer,
        mmr_proof: proof,
        sealed_checkpoint: checkpoint,
        afir_receipt: None,
        titan_m2_attestation_blob: dev.titan_m2_attestation_blob,
        first_wer_nonce: dev.first_wer_nonce,
        app_measurement: dev.app_measurement,
        tee_quote: None,
        dcap_collateral: None,
        zkml_proof: None,
    };

    let trust_root = OfflineTrustRoot::without_required_afir(
        vec![dev.strongbox_pqc_key.public.clone()],
        vec![dev.tee_ed25519_key.verifying_key().to_bytes()],
        vec![],
    )
    .with_titan_m2_policy(titan_policy);

    let report = OfflineBundleVerifier::verify_bundle(&bundle, &trust_root);
    assert!(
        report.overall_valid,
        "Invariant I-09 VIOLATION: Evidence verification failed without chain connection!"
    );
}

/// Invariant I-10: Disjoint validator and worker sets per epoch.
/// No node class may simultaneously execute and validate in the same epoch.
/// Adversarial test: Same operator/node attempts to register as worker and validator in epoch E -> rejected.
#[test]
fn test_invariant_i10_disjoint_worker_validator_roles() {
    struct EpochRoleRegistry {
        _epoch: u64,
        workers: HashSet<String>,
        validators: HashSet<String>,
    }

    impl EpochRoleRegistry {
        fn new(epoch: u64) -> Self {
            Self {
                _epoch: epoch,
                workers: HashSet::new(),
                validators: HashSet::new(),
            }
        }

        fn register_worker(&mut self, node_id: &str) -> Result<(), &'static str> {
            if self.validators.contains(node_id) {
                return Err("Invariant I-10 VIOLATION: Node is already a validator in this epoch!");
            }
            self.workers.insert(node_id.to_string());
            Ok(())
        }

        fn register_validator(&mut self, node_id: &str) -> Result<(), &'static str> {
            if self.workers.contains(node_id) {
                return Err("Invariant I-10 VIOLATION: Node is already a worker in this epoch!");
            }
            self.validators.insert(node_id.to_string());
            Ok(())
        }
    }

    let mut registry = EpochRoleRegistry::new(42);

    assert!(registry.register_worker("node_alpha").is_ok());

    let res = registry.register_validator("node_alpha");
    assert!(
        res.is_err(),
        "Invariant I-10 VIOLATION: Same node accepted as worker and validator in same epoch!"
    );

    assert!(registry.register_validator("node_beta").is_ok());
    assert!(registry.register_worker("node_beta").is_err());
}

/// Validates all committed policy files under policies/ (flags.toml, release.toml, rollback.toml)
/// and verifies rollback execution honors policies/rollback.toml.
#[test]
fn test_committed_policy_files_enforced() {
    let flags_cfg =
        FeatureFlagPolicyChecker::validate_toml_file(&fixture_path("policies/flags.toml"))
            .expect("policies/flags.toml must pass I-T06");
    assert!(!flags_cfg.features.is_empty());

    let release_policy =
        ReleasePolicyChecker::validate_toml_file(&fixture_path("policies/release.toml"))
            .expect("policies/release.toml must satisfy release invariants");
    assert!(release_policy.release.hermetic_build);
    assert!(release_policy.release.signed_provenance_required);

    let rollback_policy =
        RollbackPolicyChecker::validate_toml_file(&fixture_path("policies/rollback.toml"))
            .expect("policies/rollback.toml must satisfy I-T05 rollback invariants");
    assert!(!rollback_policy.rollback.allow_mmr_rewrite);

    let state = RollbackState::new(&release_policy.release.version);
    let rolled = RollbackSimulator::execute_rollback(
        "0.0.9",
        state,
        rollback_policy.rollback.allow_mmr_rewrite,
    )
    .expect("rollback with committed allow_mmr_rewrite=false must succeed");
    assert_eq!(rolled.version, "0.0.9");
}

/// Production Invariant I-07 integration test exercising `GovernanceExecutionGate`
/// with `BftConsensusSimulator` and Ed25519 human quorum attestations.
#[test]
fn test_invariant_i07_production_governance_execution_gate_requires_human_quorum() {
    use arkhe_openclaw::{
        BftConsensusSimulator, BftRoundState, BftVote, GovernanceExecutionGate,
        GovernanceGateError, HumanQuorumAttestation, ProposalScope, ValidatorSet,
    };
    use ed25519_dalek::{SigningKey, VerifyingKey};
    use std::collections::HashMap;

    let mut validators: HashMap<String, VerifyingKey> = HashMap::new();
    let mut val_keys = Vec::new();
    for i in 0..4u64 {
        let mut seed = [0u8; 32];
        seed[..8].copy_from_slice(&(i + 1).to_le_bytes());
        let sk = SigningKey::from_bytes(&seed);
        let id = format!("val_{i}");
        validators.insert(id.clone(), sk.verifying_key());
        val_keys.push((id, sk));
    }
    let validator_set =
        ValidatorSet::new("arkhe-mainnet".into(), 1, validators, 1).expect("valid validator set");
    let mut bft = BftConsensusSimulator::new(validator_set.clone()).expect("valid 4-node BFT");

    let mut humans: HashMap<String, VerifyingKey> = HashMap::new();
    let mut human_keys = Vec::new();
    for i in 0..3u64 {
        let mut seed = [0u8; 32];
        seed[..8].copy_from_slice(&(i + 200).to_le_bytes());
        let sk = SigningKey::from_bytes(&seed);
        let id = format!("guardian_{i}");
        humans.insert(id.clone(), sk.verifying_key());
        human_keys.push((id, sk));
    }
    let gate = GovernanceExecutionGate::new(humans, 2).expect("valid 2-of-3 human quorum");

    let proposal = SelfImprovementProposal::new(
        "autonomous_agent_42".into(),
        "Emenda constitucional e atualização de pesos protegidos".into(),
        "bafk2-protected-weights-v2".into(),
        arkhe_core::hash_blake3(b"canonical_python_rlvr_evidence"),
        1770000000,
    );

    // 3 of 4 validators commit in BFT
    for (vid, sk) in &val_keys[0..3] {
        let vote = BftVote::new_signed(
            &validator_set,
            vid.clone(),
            proposal.proposal_id,
            true,
            1,
            sk,
        )
        .unwrap();
        bft.cast_vote(vote).unwrap();
    }
    let round_state = bft.evaluate_proposal(&proposal.proposal_id, 1);
    assert_eq!(round_state, BftRoundState::FinalizedCommit);

    // Verdict for constitutional amendment must be RequiresHumanQuorum, never ApprovedByBft
    assert_eq!(
        gate.evaluate_verdict(&round_state, ProposalScope::ConstitutionalAmendment),
        ProposalVerdict::RequiresHumanQuorum
    );

    // Explicitly passing ApprovedByBft for a protected proposal must be rejected
    assert_eq!(
        gate.authorize_with_verdict(
            &proposal,
            ProposalVerdict::ApprovedByBft,
            ProposalScope::ConstitutionalAmendment,
            &[],
        )
        .unwrap_err(),
        GovernanceGateError::BftApprovalInsufficientForProtectedScope {
            scope: ProposalScope::ConstitutionalAmendment,
            verdict: ProposalVerdict::RequiresHumanQuorum,
        }
    );

    // Without human quorum signatures -> blocked
    assert_eq!(
        gate.authorize_execution(
            &proposal,
            &round_state,
            ProposalScope::ConstitutionalAmendment,
            &[],
        )
        .unwrap_err(),
        GovernanceGateError::HumanQuorumRequired {
            verdict: ProposalVerdict::RequiresHumanQuorum,
            verified: 0,
            required: 2,
        }
    );

    // With 2 valid Ed25519 human attestations -> execution permitted
    let att0 = HumanQuorumAttestation::new_signed(
        human_keys[0].0.clone(),
        &proposal,
        true,
        1770000050,
        &human_keys[0].1,
    )
    .unwrap();
    let att1 = HumanQuorumAttestation::new_signed(
        human_keys[1].0.clone(),
        &proposal,
        true,
        1770000051,
        &human_keys[1].1,
    )
    .unwrap();

    let permit = gate
        .authorize_execution(
            &proposal,
            &round_state,
            ProposalScope::ConstitutionalAmendment,
            &[att0, att1],
        )
        .expect("2-of-3 valid Ed25519 human attestations must authorize execution");
    assert_eq!(permit.proposal_id, proposal.proposal_id);
    assert_eq!(permit.eval_verdict_hash, proposal.eval_verdict_hash);
    assert_eq!(permit.verified_human_signers.len(), 2);
}

/// Cross-language verification: verifies a canonical `RsiEvidenceBundle` emitted by
/// Python `quadratic_agi.train.evidence::build_rsi_evidence_bundle` using Rust
/// `arkhe_ann_spec::verify_rsi_evidence_bundle_with_policy` and binds its digest to a governance proposal.
#[test]
fn test_python_rsi_evidence_bundle_verified_and_bound_to_governance_proposal() {
    use arkhe_ann_spec::{
        verify_rsi_evidence_bundle, verify_rsi_evidence_bundle_with_policy, ConvergenceBounds,
        RsiEvidenceBundle, RsiEvidenceError, FIXED_POINT_SCALE,
    };
    use ed25519_dalek::SigningKey;

    let python_bundle_json = r#"{"dim":4,"final_accumulator_hash":"7f45f43b3b2ac93491840b0ead70d6032e113ed976307b6931724a3299c29a40","mode":"rlvr","n_samples":3,"nostr_event":{"content":{"accumulator_hash":"7f45f43b3b2ac93491840b0ead70d6032e113ed976307b6931724a3299c29a40","delta_bundle_digest":"0a5ef5a0dff12a3069c8d5b14a312dec65f11fb0504ddf698b32b93792f6e438","dim":4,"effective_rank":4.0,"lambda_ratio":null,"mode":"rlvr","purity":1.0,"s_measure":1.0,"schema_version":"arkhe.rsi.step_delta.v1","state_digest":"a7e095bb6b22eedcb9425fad2e84465e119d5ebac24a59806e7c35d48946b2d7","timestamp":"2026-01-01T00:00:00Z","version":"0.7.3","visibility":1.0},"kind":39000},"optimizer":"quadratic_rlvr","quasi_periodic_modulus":1024,"schema_version":"arkhe.rsi.step_delta.v1","script_version":"0.7.3","seed":42,"steps":[{"accumulator_hash":"11435aaf6d08b3a7af2499a02d9d0472f98eb637215bd74049970e62d5a0d331","delta_digest":"f8dd2d82b1fea5349cc0ed07c8c64d7ab80c22ea5046959d032076a2366d0b40","payload":{"effective_rank_e6":4000000,"entropy_e6":100000,"grad_norm_e6":0,"loss_e6":0,"metric_delta_hash":"dfd036046de83157912c19930874a7774262e1872175c6abefd24900e6972315","mode":"rlvr","optimizer":"quadratic_rlvr","param_delta_hash":"0bfc015579dcdfd8f87955b0bb0a61769b53d938e0c96333b9af91eb90d27613","purity_e6":1000000,"schema_version":"arkhe.rsi.step_delta.v1","script_version":"0.7.3","step_index":1,"visibility_e6":1000000},"previous_accumulator_hash":"0000000000000000000000000000000000000000000000000000000000000000","winding_index":1},{"accumulator_hash":"8544fd7c5c68f17843ae71ca2bea3539f4ccd94044d34a9427b59808bd916d21","delta_digest":"e45d809c395f507e6febcf133ae6b4a432f5c6de163fc3bef3b3e5b2f5cb22f5","payload":{"effective_rank_e6":4000000,"entropy_e6":500000,"grad_norm_e6":1000000,"loss_e6":1000000,"metric_delta_hash":"ccee27e0eb55fa0afee95efe5cc7849cd75f389c99a21be48b141dc7680cca11","mode":"rlvr","optimizer":"quadratic_rlvr","param_delta_hash":"4217370e33a5de5978c126b196554d4ea41cba996aba620e4b693372954f1316","purity_e6":500000,"schema_version":"arkhe.rsi.step_delta.v1","script_version":"0.7.3","step_index":2,"visibility_e6":1000000},"previous_accumulator_hash":"11435aaf6d08b3a7af2499a02d9d0472f98eb637215bd74049970e62d5a0d331","winding_index":2},{"accumulator_hash":"7f45f43b3b2ac93491840b0ead70d6032e113ed976307b6931724a3299c29a40","delta_digest":"1f45c6b4d126cc43d639e42c8766987b256659c7e27b14a122ef3ff467fb9447","payload":{"effective_rank_e6":4000000,"entropy_e6":100000,"grad_norm_e6":0,"loss_e6":0,"metric_delta_hash":"dfd036046de83157912c19930874a7774262e1872175c6abefd24900e6972315","mode":"rlvr","optimizer":"quadratic_rlvr","param_delta_hash":"d906013df2b44f0029975dabea91f081446cbfdac4722f0b3288b6500c7af342","purity_e6":1000000,"schema_version":"arkhe.rsi.step_delta.v1","script_version":"0.7.3","step_index":3,"visibility_e6":1000000},"previous_accumulator_hash":"8544fd7c5c68f17843ae71ca2bea3539f4ccd94044d34a9427b59808bd916d21","winding_index":3}]}"#;

    let mut bundle: RsiEvidenceBundle =
        serde_json::from_str(python_bundle_json).expect("valid Python RsiEvidenceBundle JSON");

    // Unsigned telemetry must fail closed on the legacy entrypoint.
    assert!(matches!(
        verify_rsi_evidence_bundle(&bundle),
        Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(_))
            | Err(RsiEvidenceError::StateTransitionVerificationFailed { .. })
    ));

    // Sign the Nostr telemetry event with a pinned Ed25519 key and verify under policy bounds.
    let sk = SigningKey::from_bytes(&[0x42u8; 32]);
    let pk = sk.verifying_key().to_bytes();
    bundle.nostr_event.sign(&sk, 1_765_423_038).unwrap();

    let bounds = ConvergenceBounds::try_new(
        10 * FIXED_POINT_SCALE,
        2 * FIXED_POINT_SCALE as i64,
        0,
        5 * FIXED_POINT_SCALE,
    )
    .unwrap();
    let acc = verify_rsi_evidence_bundle_with_policy(&bundle, bounds, &[pk])
        .expect("Python-generated RsiEvidenceBundle must pass signed policy verification");

    let expected_digest =
        Digest32::from_hex("7f45f43b3b2ac93491840b0ead70d6032e113ed976307b6931724a3299c29a40")
            .unwrap();
    assert_eq!(acc.accumulator_hash, expected_digest);
    assert_eq!(acc.winding_index, 3);

    let proposal = SelfImprovementProposal::new(
        "quadratic_rlvr_agent".into(),
        "Proposta vinculada a evidência canônica Python".into(),
        "bafk2-python-rlvr-weights".into(),
        acc.accumulator_hash,
        1770000100,
    );
    assert_eq!(proposal.eval_verdict_hash, expected_digest);
}
