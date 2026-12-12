#[cfg(test)]
mod tests {
    use arkhe_ann_spec::{
        verify_rsi_evidence_bundle, RsiEvidenceBundle, RsiEvidenceError, RsiVerificationPolicy,
    };
    use arkhe_core::Digest32;
    use arkhe_crypto::GatewayTrustPolicy;
    use arkhe_omninode_client::CidV1;
    use arkhe_openclaw::{BftConsensusSimulator, BftRoundState, BftVote};
    use ed25519_dalek::SigningKey;
    use hyperspace_node_service::consensus::{ConsensusAdmissionError, MysticetiConsensusEngine};
    use l4_governance_gateway::{
        GatewayError, IngestRsiRequest, IsolatedGatewayKeystore, L4GatewayService, ReplayError,
    };
    use omninode_service::server::{OmniNodeAdmissionError, OmniNodeServer};
    use omninode_service::storage::ChunkStorage;
    use std::collections::HashMap;
    use std::time::{SystemTime, UNIX_EPOCH};

    const RSI_STEP_DELTA_FIXTURE: &str = include_str!("../fixtures/rsi_step_delta_v3_3_sharp.json");
    const TRUSTED_FIXTURE_PUBKEY: &str =
        "4f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa";

    fn unique_replay_store_path(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "arkhe_l4_e2e_{tag}_{}_{nanos}.json",
            std::process::id()
        ))
    }

    #[test]
    fn test_e2e_l4_rsi_step_delta_convergence_verification() {
        let bundle: RsiEvidenceBundle =
            serde_json::from_str(RSI_STEP_DELTA_FIXTURE).expect("parse v2 RSI fixture");
        let trusted = vec![TRUSTED_FIXTURE_PUBKEY.to_string()];

        let verified = verify_rsi_evidence_bundle(&bundle, &trusted)
            .expect("canonical signed v2 RSI fixture must verify cleanly");
        assert_eq!(
            verified.final_accumulator_hash.to_hex(),
            bundle.final_accumulator_hash
        );

        // Tampering with top-level metadata must fail closed
        let mut tampered = bundle.clone();
        tampered.seed = 123456;
        assert!(matches!(
            verify_rsi_evidence_bundle(&tampered, &trusted),
            Err(RsiEvidenceError::MetadataMismatch(_))
        ));
    }

    /// Full end-to-end flow:
    /// `arkhe-rsi-jax` signed v2 bundle -> `l4-governance-gateway` verification & hybrid cert ->
    /// `hyperspace-node` proposal admission + `omninode` weight chunk admission ->
    /// `arkhe-openclaw` 2/3+ BFT approval.
    #[test]
    fn test_e2e_rsi_jax_bundle_through_gateway_to_p2p_nodes_and_openclaw_bft() {
        let bundle: RsiEvidenceBundle =
            serde_json::from_str(RSI_STEP_DELTA_FIXTURE).expect("parse v2 RSI fixture");
        let replay_path = unique_replay_store_path("full_pipeline");

        // 1. Start standalone L4 Governance Gateway with allowlisted publisher pubkey
        let keystore = IsolatedGatewayKeystore::generate("l4-gateway-prod-1");
        let policy =
            RsiVerificationPolicy::with_training_defaults(vec![TRUSTED_FIXTURE_PUBKEY.to_string()]);
        let gateway =
            L4GatewayService::new(keystore, policy, &replay_path).expect("gateway initialization");
        let gateway_trust_policy = GatewayTrustPolicy::single(gateway.trust_root());

        // 2. Prepare weight chunk CID and ingest signed v2 bundle through the gateway
        let weights_bytes = b"arkhe-rsi-v3.3-verified-lora-weights-chunk".to_vec();
        let weights_cid = CidV1::from_bytes(&weights_bytes);
        let ingest_resp = gateway
            .ingest_and_certify(IngestRsiRequest {
                bundle: bundle.clone(),
                proposer_id: "trainer-jax-node-01".to_string(),
                description: "RSI-v3.3 sharp convergence weight update".to_string(),
                new_weights_cid: weights_cid.to_string_repr(),
            })
            .expect("gateway must certify valid signed v2 bundle");

        let delta_digest = Digest32::from_hex(&ingest_resp.delta_bundle_digest).unwrap();
        let final_acc_hash = Digest32::from_hex(&ingest_resp.final_accumulator_hash).unwrap();

        // 3. Replaying the same bundle immediately fails closed with ReplayError
        let replay_err = gateway.ingest_and_certify(IngestRsiRequest {
            bundle,
            proposer_id: "trainer-jax-node-01".to_string(),
            description: "replayed submission".to_string(),
            new_weights_cid: weights_cid.to_string_repr(),
        });
        assert!(matches!(
            replay_err,
            Err(GatewayError::Replay(ReplayError::DuplicateEventId(_)))
        ));

        // 4. Hyperspace-node rejects uncertified proposal, then admits certified proposal
        let mut hyperspace = MysticetiConsensusEngine::new("hyperspace-val-1".into())
            .with_gateway_policy(gateway_trust_policy.clone());
        assert_eq!(
            hyperspace.admit_rsi_proposal(ingest_resp.proposal.clone(), &[], &delta_digest),
            Err(ConsensusAdmissionError::MissingAdmissionCertificate)
        );
        let admitted_id = hyperspace
            .admit_rsi_proposal(
                ingest_resp.proposal.clone(),
                std::slice::from_ref(&ingest_resp.certificate),
                &delta_digest,
            )
            .expect("hyperspace-node must admit certified proposal");
        assert_eq!(admitted_id, ingest_resp.proposal.proposal_id);

        // 5. OmniNode rejects uncertified chunk, then admits certified weight chunk
        let omninode = OmniNodeServer::new(ChunkStorage::new(), 9001)
            .with_gateway_policy(gateway_trust_policy);
        assert_eq!(
            omninode.admit_weight_chunk(
                weights_cid.clone(),
                weights_bytes.clone(),
                &[],
                &ingest_resp.proposal.proposal_id,
                &final_acc_hash,
                &delta_digest,
            ),
            Err(OmniNodeAdmissionError::MissingAdmissionCertificate)
        );
        omninode
            .admit_weight_chunk(
                weights_cid.clone(),
                weights_bytes.clone(),
                std::slice::from_ref(&ingest_resp.certificate),
                &ingest_resp.proposal.proposal_id,
                &final_acc_hash,
                &delta_digest,
            )
            .expect("omninode must admit certified weight chunk");
        assert_eq!(omninode.storage.get(&weights_cid), Some(weights_bytes));

        // 6. OpenCLAW BFT 20-validator swarm approves the admitted proposal (14/20 >= 2/3 quorum)
        let mut registry = HashMap::with_capacity(20);
        let mut keys = Vec::with_capacity(20);
        for i in 0..20usize {
            let mut seed = [0u8; 32];
            seed[..8].copy_from_slice(&(i as u64 + 100).to_le_bytes());
            let sk = SigningKey::from_bytes(&seed);
            let voter_id = format!("openclaw_val_{i}");
            registry.insert(voter_id.clone(), sk.verifying_key());
            keys.push((voter_id, sk));
        }
        let mut bft = BftConsensusSimulator::new(registry, 4).unwrap();
        for (voter_id, sk) in &keys[0..14] {
            let vote = BftVote::new_signed(voter_id.clone(), admitted_id, true, 1, sk).unwrap();
            bft.cast_vote(vote).unwrap();
        }
        assert_eq!(
            bft.evaluate_proposal(&admitted_id, 1),
            BftRoundState::FinalizedCommit
        );

        let _ = std::fs::remove_file(&replay_path);
    }
}
