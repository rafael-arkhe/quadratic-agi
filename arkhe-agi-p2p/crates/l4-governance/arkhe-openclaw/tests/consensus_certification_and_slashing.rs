use arkhe_consensus_core::{
    CertifiedVote, QuorumCertificate, ValidatorSet, ViewChangeConfig, ViewChangeDriver,
    CONSERVATIVE_INITIAL_REPUTATION_BPS,
};
use arkhe_crypto::{MlDsa65KeyPair, MlDsa65PublicKey};
use arkhe_hyperspace_sdk::{ConsensusError, DagBlock, MysticetiDagState};
use arkhe_openclaw::{
    AgentReputationTracker, GovernanceExecutionGate, GovernanceGateError, HumanQuorumAttestation,
    ProposalScope, ProposalVerdict, SelfImprovementProposal, ValidatorSet as BftValidatorSet,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use std::collections::{BTreeMap, HashMap};

fn make_validators(count: usize) -> (ValidatorSet, Vec<(String, SigningKey)>) {
    let mut validators = Vec::with_capacity(count);
    let mut keys = Vec::with_capacity(count);
    for i in 0..count {
        let sk = SigningKey::from_bytes(&[0xA0 + i as u8; 32]);
        let id = format!("val{}", i + 1);
        validators.push((id.clone(), sk.verifying_key()));
        keys.push((id, sk));
    }
    let vs = ValidatorSet::new("arkhe-l4", 1, validators, 1).unwrap();
    (vs, keys)
}

fn make_human_gate() -> (GovernanceExecutionGate, Vec<(String, SigningKey)>) {
    let mut bft_validators = Vec::new();
    for i in 0..4u8 {
        let sk = SigningKey::from_bytes(&[0xA0 + i; 32]);
        bft_validators.push((format!("val{}", i + 1), sk.verifying_key()));
    }
    let bft_vs = BftValidatorSet::new("arkhe-l4", 1, bft_validators, 1).unwrap();

    let mut registry: HashMap<String, VerifyingKey> = HashMap::new();
    let mut keys = Vec::new();
    for i in 0..3u8 {
        let sk = SigningKey::from_bytes(&[0xC0 + i; 32]);
        let id = format!("human_{i}");
        registry.insert(id.clone(), sk.verifying_key());
        keys.push((id, sk));
    }
    let gate = GovernanceExecutionGate::new(bft_vs, registry, 2).unwrap();
    (gate, keys)
}

#[test]
fn cross_crate_quorum_certificate_authorizes_gate_and_rejects_uncertified_verdicts() {
    let (vs, val_keys) = make_validators(4);
    let (gate, human_keys) = make_human_gate();

    let proposal = SelfImprovementProposal::new(
        "val1".into(),
        "Update protected model weights".into(),
        "bafk2-weights-v2".into(),
        arkhe_core::hash_blake3(b"verified-eval-verdict"),
        1_770_000_200,
    );

    // Simulate round-0 split -> ViewChangeDriver advances to round 1 where 2f+1 quorum forms.
    let mut driver = ViewChangeDriver::new(1, ViewChangeConfig::default());
    assert_eq!(driver.current_round(), 0);
    let _timeout = driver.on_round_timeout().unwrap();
    assert_eq!(driver.current_round(), 1);

    let block_id = *proposal.proposal_id.as_bytes();
    let votes: Vec<CertifiedVote> = val_keys[..3]
        .iter()
        .map(|(id, sk)| {
            CertifiedVote::new_signed(
                &vs,
                id.clone(),
                1,
                driver.current_round(),
                block_id,
                true,
                sk,
            )
            .unwrap()
        })
        .collect();
    let cert =
        QuorumCertificate::seal(&vs, 1, driver.current_round(), block_id, true, votes).unwrap();
    driver.on_height_committed(1);

    // 1. Mismatched QuorumCertificate bound to another proposal MUST be rejected fail-closed.
    let other_proposal = SelfImprovementProposal::new(
        "val1".into(),
        "Other proposal".into(),
        "bafk2-other".into(),
        arkhe_core::hash_blake3(b"other-eval-verdict"),
        1_770_000_201,
    );
    assert_eq!(
        gate.authorize_with_certificate(&other_proposal, &cert, &vs, ProposalScope::Standard, &[])
            .unwrap_err(),
        GovernanceGateError::CertificateProposalMismatch
    );

    // 2. Certified Standard scope succeeds without human signatures.
    let std_permit = gate
        .authorize_with_certificate(&proposal, &cert, &vs, ProposalScope::Standard, &[])
        .unwrap();
    assert_eq!(std_permit.verdict, ProposalVerdict::ApprovedByBft);
    assert_eq!(std_permit.quorum_certificate_hash, cert.certificate_hash);

    // 3. Certified ProtectedWeights scope still requires 2-of-3 Ed25519 human quorum.
    assert!(matches!(
        gate.authorize_with_certificate(
            &proposal,
            &cert,
            &vs,
            ProposalScope::ProtectedWeights,
            &[],
        ),
        Err(GovernanceGateError::HumanQuorumRequired {
            verified: 0,
            required: 2,
            ..
        })
    ));

    let att0 = HumanQuorumAttestation::new_signed(
        human_keys[0].0.clone(),
        &proposal,
        true,
        1_770_000_210,
        &human_keys[0].1,
    )
    .unwrap();
    let att1 = HumanQuorumAttestation::new_signed(
        human_keys[1].0.clone(),
        &proposal,
        true,
        1_770_000_211,
        &human_keys[1].1,
    )
    .unwrap();
    let protected_permit = gate
        .authorize_with_certificate(
            &proposal,
            &cert,
            &vs,
            ProposalScope::ProtectedWeights,
            &[att0, att1],
        )
        .unwrap();
    assert_eq!(
        protected_permit.verdict,
        ProposalVerdict::RequiresHumanQuorum
    );
    assert_eq!(protected_permit.verified_human_signers.len(), 2);

    // 4. Tampered QuorumCertificate is rejected.
    let mut tampered = cert.clone();
    tampered.round = 99;
    assert!(matches!(
        gate.authorize_with_certificate(&proposal, &tampered, &vs, ProposalScope::Standard, &[]),
        Err(GovernanceGateError::InvalidCanonicalQuorumCertificate(_))
    ));
}

#[test]
fn end_to_end_byzantine_equivocation_jails_slashes_and_rotates_epoch() {
    // 1. Setup 4-validator DAG committee + matching Ed25519 ValidatorSet + AgentReputationTracker.
    let dag_validators: Vec<(String, MlDsa65KeyPair)> = (1..=4)
        .map(|i| (format!("val{i}"), MlDsa65KeyPair::generate()))
        .collect();
    let committee: BTreeMap<String, MlDsa65PublicKey> = dag_validators
        .iter()
        .map(|(id, kp)| (id.clone(), kp.public.clone()))
        .collect();
    let mut dag = MysticetiDagState::from_committee(committee).unwrap();
    let (epoch1_set, ed_keys) = make_validators(4);

    let mut tracker = AgentReputationTracker::new();
    for (id, sk) in &ed_keys {
        let rep = tracker
            .register_bonded(id, sk.verifying_key().to_bytes(), 1_000)
            .unwrap();
        assert_eq!(rep.reputation_bps(), CONSERVATIVE_INITIAL_REPUTATION_BPS);
        assert_eq!(rep.reputation_bps(), 2_000);
    }

    // Before equivocation, val1 is wave 1 leader.
    assert_eq!(dag.wave_leader(1), Some("val1"));

    // 2. val1 equivocates by signing two conflicting blocks at round 1.
    let (byz_id, byz_kp) = &dag_validators[0];
    let b1 = DagBlock::new_signed(1, byz_id.clone(), vec![], b"branch-A", byz_kp);
    let b2 = DagBlock::new_signed(1, byz_id.clone(), vec![], b"branch-B", byz_kp);
    dag.insert_block(b1.clone()).unwrap();

    let proof = match dag.insert_block(b2).unwrap_err() {
        ConsensusError::EquivocationDetected { proof, .. } => proof,
        other => panic!("expected EquivocationDetected, got {other:?}"),
    };
    assert!(proof.verify(dag.trust_roots()).is_ok());

    // 3. val1 is immediately jailed in DAG's ValidatorRegistry and excluded from wave_leader.
    assert!(dag.is_validator_jailed("val1"));
    assert_eq!(dag.wave_leader(1), Some("val2"));

    // Subsequent block from jailed val1 is rejected immediately.
    let b3 = DagBlock::new_signed(2, byz_id.clone(), vec![b1.block_hash], b"post-jail", byz_kp);
    assert_eq!(
        dag.insert_block(b3),
        Err(ConsensusError::JailedValidator("val1".into()))
    );

    // 4. Forward canonical EquivocationEvidence into AgentReputationTracker -> slashed from 2_000 to 0 bps.
    let evidence = proof.to_evidence().unwrap();
    let slash = tracker.slash_for_equivocation(&evidence).unwrap();
    assert_eq!(slash.previous_reputation_bps, 2_000);
    assert_eq!(slash.new_reputation_bps, 0);
    assert!(slash.jailed);
    assert_eq!(tracker.get("val1").unwrap().reputation_bps(), 0);
    assert!(tracker.get("val1").unwrap().is_jailed());

    // 5. Prepare next-epoch ValidatorSet -> val1 is removed from active validator set!
    let epoch2_set = dag.prepare_next_epoch(&epoch1_set, 0).unwrap();
    assert_eq!(epoch2_set.epoch(), 2);
    assert!(!epoch2_set.validators().contains_key("val1"));
    assert_eq!(epoch2_set.validators().len(), 3);
}
