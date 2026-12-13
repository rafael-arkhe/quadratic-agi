use arkhe_zkvm_guest::{
    afir_claim_payload, compute_quorum_certificate_hash, compute_validator_set_hash,
    compute_vote_signing_digest, execute_guest_request, hash_blake3, settlement_canonical_payload,
    verify_inference_claim, verify_mldsa65_settlement_batch, verify_openclaw_bft_quorum,
    BftQuorumInput, GuestBftVote, GuestError, GuestProvenanceRoute, GuestQuorumCertificate,
    GuestRequest, GuestValidatorSet, InferenceClaimInput, SettlementBatchInput, SettlementVoucher,
};
use ed25519_dalek::{Signer as Ed25519Signer, SigningKey};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer as MlDsaSigner};
use std::collections::BTreeMap;

fn make_mldsa65_voucher(
    sk: &ml_dsa_65::PrivateKey,
    chain_id: u64,
    verifying_contract: [u8; 20],
    channel_id: [u8; 32],
    cumulative_amount: u64,
    nonce: u64,
) -> SettlementVoucher {
    let payload = settlement_canonical_payload(
        chain_id,
        &verifying_contract,
        &channel_id,
        cumulative_amount,
        nonce,
    );
    let settlement_digest = hash_blake3(&payload);
    let signature = sk
        .try_sign(&payload, &[])
        .expect("ML-DSA-65 signing must succeed")
        .to_vec();

    SettlementVoucher {
        chain_id,
        verifying_contract,
        channel_id,
        cumulative_amount,
        nonce,
        settlement_digest,
        signature,
    }
}

#[test]
fn test_guest_verifies_real_mldsa65_settlement_batch_and_rejects_forgeries() {
    let (pk, sk) = ml_dsa_65::KG::try_keygen().expect("ML-DSA-65 keygen must succeed");
    let pk_bytes = pk.into_bytes().to_vec();
    let pk_hash = hash_blake3(&pk_bytes);

    let chain_id = 31337u64;
    let verifying_contract = [0xABu8; 20];
    let channel_id = hash_blake3(b"arkhe-channel-1");

    let v1 = make_mldsa65_voucher(&sk, chain_id, verifying_contract, channel_id, 250, 1);
    let v2 = make_mldsa65_voucher(&sk, chain_id, verifying_contract, channel_id, 600, 2);
    let v3 = make_mldsa65_voucher(&sk, chain_id, verifying_contract, channel_id, 950, 3);

    let batch = SettlementBatchInput {
        chain_id,
        verifying_contract,
        channel_id,
        sender_pubkey: pk_bytes.clone(),
        expected_sender_pubkey_hash: pk_hash,
        max_deposit: 1000,
        vouchers: vec![v1.clone(), v2.clone(), v3.clone()],
    };

    let public_values = verify_mldsa65_settlement_batch(&batch).expect("valid batch must verify");
    assert_eq!(public_values.chain_id, chain_id);
    assert_eq!(public_values.verifying_contract, verifying_contract);
    assert_eq!(public_values.channel_id, channel_id);
    assert_eq!(public_values.sender_pubkey_hash, pk_hash);
    assert_eq!(public_values.cumulative_amount, 950);
    assert_eq!(public_values.nonce, 3);

    // ABI encoding must be exactly 6 x 32 = 192 bytes matching PaymentChannel.sol
    let abi = execute_guest_request(&GuestRequest::SettlementBatch(batch.clone())).unwrap();
    assert_eq!(abi.len(), 192);

    // Reject wrong sender_pubkey_hash
    let mut wrong_pk_hash = batch.clone();
    wrong_pk_hash.expected_sender_pubkey_hash = [0xFFu8; 32];
    assert_eq!(
        verify_mldsa65_settlement_batch(&wrong_pk_hash),
        Err(GuestError::InvalidSenderPubkey)
    );

    // Reject forged ML-DSA-65 signature (1-bit flip)
    let mut forged = batch.clone();
    forged.vouchers[2].signature[0] ^= 0x01;
    assert_eq!(
        verify_mldsa65_settlement_batch(&forged),
        Err(GuestError::InvalidMlDsa65Signature { nonce: 3 })
    );

    // Reject non-monotonic nonce
    let mut stale = batch.clone();
    stale.vouchers = vec![v2, v1];
    assert_eq!(
        verify_mldsa65_settlement_batch(&stale),
        Err(GuestError::NonMonotonicNonce {
            previous: 2,
            current: 1,
        })
    );

    // Reject voucher exceeding deposit
    let over_deposit_v =
        make_mldsa65_voucher(&sk, chain_id, verifying_contract, channel_id, 1500, 4);
    let mut over = batch;
    over.vouchers.push(over_deposit_v);
    assert_eq!(
        verify_mldsa65_settlement_batch(&over),
        Err(GuestError::InvalidCumulativeAmount)
    );
}

#[test]
fn test_guest_verifies_real_openclaw_bft_quorum_certificate_and_rejects_attacks() {
    let chain_id = "arkhe-testnet-1".to_string();
    let epoch = 1u64;
    let byzantine_nodes = 1usize; // 4 validators -> f=1, quorum > 2/3 => 3

    let mut signing_keys = BTreeMap::new();
    let mut validators = BTreeMap::new();
    for i in 1..=4u8 {
        let voter_id = format!("validator-{i}");
        let sk = SigningKey::from_bytes(&[i * 17; 32]);
        let vk_bytes = sk.verifying_key().to_bytes();
        validators.insert(voter_id.clone(), vk_bytes);
        signing_keys.insert(voter_id, sk);
    }

    let validator_set_hash =
        compute_validator_set_hash(&chain_id, epoch, byzantine_nodes, &validators).unwrap();
    let validator_set = GuestValidatorSet {
        chain_id: chain_id.clone(),
        epoch,
        byzantine_nodes,
        validators,
        validator_set_hash,
    };

    let proposal_id = hash_blake3(b"governance-proposal-rotate-vkey");
    let round = 1u64;
    let approve = true;

    let mut votes = Vec::new();
    for voter_id in ["validator-1", "validator-2", "validator-3"] {
        let mut vote = GuestBftVote {
            chain_id: chain_id.clone(),
            epoch,
            validator_set_hash,
            voter_id: voter_id.to_string(),
            proposal_id,
            approve,
            round,
            signature: Vec::new(),
        };
        let digest = compute_vote_signing_digest(&vote).unwrap();
        let sig = signing_keys[voter_id].sign(&digest);
        vote.signature = sig.to_bytes().to_vec();
        votes.push(vote);
    }

    let mut cert = GuestQuorumCertificate {
        chain_id: chain_id.clone(),
        epoch,
        validator_set_hash,
        proposal_id,
        round,
        approve,
        votes,
        certificate_hash: [0u8; 32],
    };
    cert.certificate_hash = compute_quorum_certificate_hash(&cert).unwrap();

    let input = BftQuorumInput {
        evm_chain_id: 31337,
        governance_contract: [0x11u8; 20],
        expected_validator_set_hash: validator_set_hash,
        expected_epoch: epoch,
        validator_set,
        certificate: cert,
    };

    let pv = verify_openclaw_bft_quorum(&input).expect("valid OpenCLAW BFT QC must verify");
    assert_eq!(pv.validator_set_hash, validator_set_hash);
    assert_eq!(pv.epoch, 1);
    assert_eq!(pv.signed_weight, 3);
    assert_eq!(pv.total_weight, 4);
    assert!(pv.approve);

    // ABI encoding must be exactly 10 x 32 = 320 bytes matching Governance.sol
    let abi = execute_guest_request(&GuestRequest::BftQuorum(input.clone())).unwrap();
    assert_eq!(abi.len(), 320);

    // Reject wrong expected_validator_set_hash
    let mut wrong_vs = input.clone();
    wrong_vs.expected_validator_set_hash = [0x99u8; 32];
    assert_eq!(
        verify_openclaw_bft_quorum(&wrong_vs),
        Err(GuestError::ValidatorSetHashMismatch)
    );

    // Reject stale epoch
    let mut stale_epoch = input.clone();
    stale_epoch.expected_epoch = 2;
    assert_eq!(
        verify_openclaw_bft_quorum(&stale_epoch),
        Err(GuestError::BftDomainMismatch)
    );

    // Reject below-quorum certificate (2/4 <= 2/3)
    let mut low_quorum = input.clone();
    low_quorum.certificate.votes.pop();
    low_quorum.certificate.certificate_hash =
        compute_quorum_certificate_hash(&low_quorum.certificate).unwrap();
    assert_eq!(
        verify_openclaw_bft_quorum(&low_quorum),
        Err(GuestError::InsufficientBftQuorum {
            signed: 2,
            total: 4,
        })
    );

    // Reject forged Ed25519 signature
    let mut forged_sig = input;
    forged_sig.certificate.votes[0].signature[0] ^= 0xFF;
    forged_sig.certificate.certificate_hash =
        compute_quorum_certificate_hash(&forged_sig.certificate).unwrap();
    assert_eq!(
        verify_openclaw_bft_quorum(&forged_sig),
        Err(GuestError::InvalidEd25519Signature {
            voter_id: "validator-1".into(),
        })
    );
}

#[test]
fn test_guest_verifies_inference_claims_across_all_routes() {
    let (pk, sk) = ml_dsa_65::KG::try_keygen().expect("ML-DSA-65 keygen must succeed");
    let chain_id = 31337u64;
    let contract = [0x77u8; 20];
    let root = hash_blake3(b"spice-inference-root");
    let cid_hash = hash_blake3(b"bafk2-llama3-weights");
    let proof_digest = hash_blake3(b"afir-receipt-body");

    let payload = afir_claim_payload(chain_id, &contract, &root, &cid_hash, &proof_digest);
    let sig = sk.try_sign(&payload, &[]).unwrap().to_vec();

    let afir = InferenceClaimInput {
        chain_id,
        verifying_contract: contract,
        inference_root: root,
        model_weights_cid_hash: cid_hash,
        provenance_route: GuestProvenanceRoute::AfirDefault,
        proof_digest,
        measurement_digest: [0u8; 32],
        prover_pubkey: pk.into_bytes().to_vec(),
        signature_or_evidence: sig,
    };
    let afir_pv = verify_inference_claim(&afir).expect("valid AFiR claim must verify");
    assert_eq!(afir_pv.abi_encode().len(), 256);

    let quote = b"intel-tdx-dcap-quote-v4".to_vec();
    let tdx = InferenceClaimInput {
        chain_id,
        verifying_contract: contract,
        inference_root: root,
        model_weights_cid_hash: cid_hash,
        provenance_route: GuestProvenanceRoute::TeeAccelerated,
        proof_digest: hash_blake3(&quote),
        measurement_digest: hash_blake3(b"tdx-mrtd"),
        prover_pubkey: b"tdx-enclave-key".to_vec(),
        signature_or_evidence: quote,
    };
    assert!(verify_inference_claim(&tdx).is_ok());

    let zkml_bytes = b"ezkl-halo2-proof".to_vec();
    let zkml = InferenceClaimInput {
        chain_id,
        verifying_contract: contract,
        inference_root: root,
        model_weights_cid_hash: cid_hash,
        provenance_route: GuestProvenanceRoute::ZkmlCertified,
        proof_digest: hash_blake3(&zkml_bytes),
        measurement_digest: [0u8; 32],
        prover_pubkey: b"zkml-prover".to_vec(),
        signature_or_evidence: zkml_bytes,
    };
    assert!(verify_inference_claim(&zkml).is_ok());
}
