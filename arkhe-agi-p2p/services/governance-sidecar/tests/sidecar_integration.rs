use arkhe_ann_spec::rsi_evidence::{
    compute_nostr_state_digest, RsiEvidenceBundle, RsiNostrContent, RsiNostrEvent,
    RsiStepDeltaPayload, RsiStepDeltaRecord, RSI_STEP_DELTA_SCHEMA_VERSION,
};
use arkhe_ann_spec::{ConvergenceBounds, StepMetrics, WindingAccumulatorState};
use arkhe_core::hash_blake3;
use arkhe_openclaw::{BftVote, ProposalVerdict, SelfImprovementProposal, ValidatorSet};
use ed25519_dalek::{SigningKey, VerifyingKey};
use governance_sidecar::{
    current_unix_timestamp, GateAction, GovernanceConfig, GovernanceEngine, HumanQuorumSignature,
    IpcRequest, IpcResponse, MetacognitiveProfile, SidecarIpcClient, SidecarServer,
    VerificationOutcome,
};
use std::collections::{BTreeMap, HashMap};

fn deterministic_key(seed: u64) -> SigningKey {
    let mut bytes = [0u8; 32];
    bytes[..8].copy_from_slice(&seed.to_le_bytes());
    SigningKey::from_bytes(&bytes)
}

fn make_valid_evidence_bundle(telemetry_sk: &SigningKey) -> RsiEvidenceBundle {
    let modulus = 64u64;
    let mut acc =
        WindingAccumulatorState::try_new(modulus, 8, ConvergenceBounds::default()).unwrap();
    let prev_hash = acc.accumulator_hash.to_hex();

    let mut payload = RsiStepDeltaPayload {
        effective_rank_e6: 3_500_000,
        entropy_e6: 1_200_000,
        grad_norm_e6: 250_000,
        loss_e6: 450_000,
        metric_delta_hash: String::new(),
        mode: "quadratic_rlvr".to_string(),
        optimizer: "adamw".to_string(),
        param_delta_hash: hash_blake3(b"param-delta-step-1").to_hex(),
        purity_e6: 950_000,
        schema_version: RSI_STEP_DELTA_SCHEMA_VERSION.to_string(),
        script_version: "0.7.3".to_string(),
        step_index: 1,
        visibility_e6: 900_000,
    };
    payload.metric_delta_hash = payload.compute_metric_delta_hash().unwrap().to_hex();
    let canonical_delta = payload.to_canonical_json_bytes().unwrap();
    let delta_digest = hash_blake3(&canonical_delta);
    let next_hash = acc
        .wind_step(&canonical_delta, &StepMetrics::new(0, 0, 0))
        .unwrap();

    let record = RsiStepDeltaRecord {
        accumulator_hash: next_hash.to_hex(),
        delta_digest: delta_digest.to_hex(),
        payload,
        previous_accumulator_hash: prev_hash,
        winding_index: acc.winding_index,
    };

    let delta_bundle_digest = hash_blake3(delta_digest.as_bytes()).to_hex();
    let mut nostr_content = RsiNostrContent {
        accumulator_hash: Some(next_hash.to_hex()),
        delta_bundle_digest: Some(delta_bundle_digest),
        dim: 4,
        effective_rank: 3.5,
        lambda_ratio: Some(0.1),
        mode: "quadratic_rlvr".to_string(),
        purity: 0.95,
        s_measure: 0.99,
        schema_version: Some(RSI_STEP_DELTA_SCHEMA_VERSION.to_string()),
        state_digest: None,
        timestamp: "2026-12-12T00:00:00Z".to_string(),
        version: "0.7.3".to_string(),
        visibility: 0.9,
    };
    nostr_content.state_digest = Some(compute_nostr_state_digest(&nostr_content).unwrap().to_hex());

    let mut nostr_event = RsiNostrEvent {
        content: nostr_content,
        created_at: None,
        kind: 39000,
        pubkey: None,
        signature: None,
    };
    nostr_event
        .sign(telemetry_sk, current_unix_timestamp())
        .unwrap();

    RsiEvidenceBundle {
        dim: 4,
        final_accumulator_hash: next_hash.to_hex(),
        mode: "quadratic_rlvr".to_string(),
        n_samples: 16,
        nostr_event,
        optimizer: "adamw".to_string(),
        quasi_periodic_modulus: modulus,
        schema_version: RSI_STEP_DELTA_SCHEMA_VERSION.to_string(),
        script_version: "0.7.3".to_string(),
        seed: 42,
        steps: vec![record],
    }
}

type KeyList = Vec<(String, SigningKey)>;

fn build_test_engine() -> (GovernanceEngine, KeyList, KeyList) {
    let sidecar_key = deterministic_key(1000);
    let mut validators = HashMap::new();
    let mut val_keys = Vec::new();
    for i in 0..4u64 {
        let sk = deterministic_key(10 + i);
        let id = format!("val_{i}");
        validators.insert(id.clone(), sk.verifying_key());
        val_keys.push((id, sk));
    }

    let mut human_ops: HashMap<String, VerifyingKey> = HashMap::new();
    let mut op_keys = Vec::new();
    for i in 0..3u64 {
        let sk = deterministic_key(200 + i);
        let id = format!("human_op_{i}");
        human_ops.insert(id.clone(), sk.verifying_key());
        op_keys.push((id, sk));
    }

    let telemetry_sk = deterministic_key(500);
    let engine = GovernanceEngine::new(GovernanceConfig {
        sidecar_signing_key: sidecar_key,
        validators,
        byzantine_nodes: 1,
        human_operators: human_ops,
        human_quorum_threshold: 2,
        lease_ttl_secs: 120,
        ledger_path: None,
        trusted_telemetry_pubkeys: vec![telemetry_sk.verifying_key().to_bytes()],
    })
    .unwrap();

    (engine, val_keys, op_keys)
}

#[tokio::test]
async fn test_sidecar_ipc_gate_evidence_and_human_quorum_flow() {
    let (engine, val_keys, op_keys) = build_test_engine();
    let verifier = engine.verifier();
    let sock_path = std::env::temp_dir().join(format!(
        "arkhe_sidecar_integ_{}_{}.sock",
        std::process::id(),
        current_unix_timestamp()
    ));

    let server = SidecarServer::bind(&sock_path, engine).unwrap();
    let server_handle = tokio::spawn(async move {
        let _ = server.serve().await;
    });

    let client = SidecarIpcClient::new(&sock_path);

    // 1. Health check
    let health = client.send(&IpcRequest::Health).await.unwrap();
    match health {
        IpcResponse::Health {
            sidecar_pubkey_hex,
            validator_count,
            human_quorum_threshold,
            ..
        } => {
            assert_eq!(sidecar_pubkey_hex, verifier.sidecar_pubkey_hex());
            assert_eq!(validator_count, 4);
            assert_eq!(human_quorum_threshold, 2);
        }
        other => panic!("Expected Health response, got {other:?}"),
    }

    // 2. Valid gate evaluation with valid RsiEvidenceBundle -> signed lease
    let valid_bundle = make_valid_evidence_bundle(&deterministic_key(500));
    let mut constraints = BTreeMap::new();
    constraints.insert("non_harm".to_string(), VerificationOutcome::Pass);
    let gate_resp = client
        .send(&IpcRequest::EvaluateGate {
            runtime_id: "quadratic-agi".to_string(),
            checkpoint_digest: "cp-digest-1".to_string(),
            profile: MetacognitiveProfile {
                metacognitive_accuracy: VerificationOutcome::Pass,
                error_recovery: VerificationOutcome::Pass,
            },
            constraint_outcomes: constraints.clone(),
            evidence_bundle: Some(valid_bundle.clone()),
        })
        .await
        .unwrap();

    match gate_resp {
        IpcResponse::GateLease { lease } => {
            assert!(lease.decision.allowed);
            assert_eq!(lease.decision.action, GateAction::Continue);
            assert_eq!(lease.evidence_hash, valid_bundle.final_accumulator_hash);
            verifier
                .verify_lease(&lease, Some("cp-digest-1"), current_unix_timestamp())
                .unwrap();
        }
        other => panic!("Expected GateLease, got {other:?}"),
    }

    // 3. Tampered RsiEvidenceBundle -> denied with rollback & recorded in ledger
    let mut tampered_bundle = valid_bundle.clone();
    tampered_bundle.steps[0].payload.loss_e6 += 1;
    let bad_resp = client
        .send(&IpcRequest::EvaluateGate {
            runtime_id: "quadratic-agi".to_string(),
            checkpoint_digest: "cp-digest-2".to_string(),
            profile: MetacognitiveProfile {
                metacognitive_accuracy: VerificationOutcome::Pass,
                error_recovery: VerificationOutcome::Pass,
            },
            constraint_outcomes: constraints.clone(),
            evidence_bundle: Some(tampered_bundle),
        })
        .await
        .unwrap();

    match bad_resp {
        IpcResponse::GateLease { lease } => {
            assert!(!lease.decision.allowed);
            assert_eq!(lease.decision.action, GateAction::Rollback);
            assert!(verifier
                .verify_lease(&lease, Some("cp-digest-2"), current_unix_timestamp())
                .is_err());
        }
        other => panic!("Expected GateLease denial, got {other:?}"),
    }

    // 4. Protected SelfImprovementProposal: reject ApprovedByBft assertion without human quorum
    let proposal = SelfImprovementProposal::new(
        "quadratic-agi".to_string(),
        "Update LoRA policy weights".to_string(),
        "bafk2-weights-v2".to_string(),
        hash_blake3(b"eval-verdict"),
        current_unix_timestamp(),
    );

    let validator_set = ValidatorSet::new(
        "arkhe-governance-sidecar".to_string(),
        1,
        val_keys
            .iter()
            .map(|(vid, sk)| (vid.clone(), sk.verifying_key()))
            .collect::<Vec<_>>(),
        1,
    )
    .unwrap();
    let bft_votes: Vec<BftVote> = val_keys[0..3]
        .iter()
        .map(|(vid, sk)| {
            BftVote::new_signed(
                &validator_set,
                vid.clone(),
                proposal.proposal_id,
                true,
                1,
                sk,
            )
            .unwrap()
        })
        .collect();

    let rejected_bypass = client
        .send(&IpcRequest::SubmitProposal {
            runtime_id: "quadratic-agi".to_string(),
            proposal: proposal.clone(),
            round: 1,
            is_protected: true,
            evidence_bundle: Some(valid_bundle.clone()),
            bft_votes: bft_votes.clone(),
            requested_verdict: Some(ProposalVerdict::ApprovedByBft),
        })
        .await
        .unwrap();
    assert!(matches!(rejected_bypass, IpcResponse::Error { .. }));

    // 5. Submit protected proposal properly -> RequiresHumanQuorum, no lease yet
    let prop_resp = client
        .send(&IpcRequest::SubmitProposal {
            runtime_id: "quadratic-agi".to_string(),
            proposal: proposal.clone(),
            round: 1,
            is_protected: true,
            evidence_bundle: Some(valid_bundle.clone()),
            bft_votes,
            requested_verdict: None,
        })
        .await
        .unwrap();

    let prop_id_hex = match prop_resp {
        IpcResponse::ProposalEvaluated { result } => {
            assert_eq!(result.verdict, ProposalVerdict::RequiresHumanQuorum);
            assert!(result.human_quorum_certificate.is_none());
            assert!(result.lease.is_none());
            result.proposal_id
        }
        other => panic!("Expected ProposalEvaluated, got {other:?}"),
    };

    // 6. Submit 2 valid human operator Ed25519 signatures -> receives certificate + signed lease
    let sig0 = HumanQuorumSignature::new_signed(
        op_keys[0].0.clone(),
        &proposal,
        &valid_bundle.final_accumulator_hash,
        &op_keys[0].1,
    )
    .unwrap();
    let sig1 = HumanQuorumSignature::new_signed(
        op_keys[1].0.clone(),
        &proposal,
        &valid_bundle.final_accumulator_hash,
        &op_keys[1].1,
    )
    .unwrap();

    let quorum_resp = client
        .send(&IpcRequest::SubmitHumanQuorumSignatures {
            runtime_id: "quadratic-agi".to_string(),
            proposal_id: prop_id_hex,
            signatures: vec![sig0, sig1],
        })
        .await
        .unwrap();

    match quorum_resp {
        IpcResponse::ProposalEvaluated { result } => {
            assert_eq!(result.human_signatures_collected, 2);
            let cert = result.human_quorum_certificate.expect("certificate issued");
            let lease = result.lease.expect("commit lease issued");
            verifier
                .verify_proposal_commit(
                    &proposal,
                    &ProposalVerdict::RequiresHumanQuorum,
                    true,
                    &lease,
                    Some(&cert),
                    current_unix_timestamp(),
                )
                .unwrap();
        }
        other => panic!("Expected certified ProposalEvaluated, got {other:?}"),
    }

    // 7. Verify hash-chained audit ledger
    let ledger_resp = client.send(&IpcRequest::GetAuditLedger).await.unwrap();
    match ledger_resp {
        IpcResponse::AuditLedger {
            chain_valid,
            entries,
            ..
        } => {
            assert!(chain_valid);
            assert!(entries.len() >= 8);
        }
        other => panic!("Expected AuditLedger, got {other:?}"),
    }

    server_handle.abort();
    let _ = std::fs::remove_file(&sock_path);
}
