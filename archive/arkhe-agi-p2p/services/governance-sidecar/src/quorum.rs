use crate::gate::{
    GateAction, GateDecision, MetacognitiveGate, MetacognitiveProfile, VerificationOutcome,
};
use crate::lease::{
    verify_ed25519_hex, GateDecisionLease, HumanQuorumCertificate, HumanQuorumSignature,
    LeaseError, SidecarVerifier,
};
use crate::ledger::{AuditEventType, AuditLedger, LedgerError};
use arkhe_ann_spec::{
    verify_rsi_evidence_bundle_with_policy, ConvergenceBounds, RsiEvidenceBundle,
    DEFAULT_MAX_GRAD_NORM_FP,
};
use arkhe_core::Digest32;
use arkhe_openclaw::{
    bft::ValidatorSet, BftConsensusSimulator, BftError, BftRoundState, BftVote, ProposalVerdict,
    SelfImprovementProposal,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

#[derive(Error, Debug)]
pub enum GovernanceError {
    #[error("Erro BFT: {0}")]
    Bft(#[from] BftError),
    #[error("Erro de lease ou quórum: {0}")]
    Lease(#[from] LeaseError),
    #[error("Erro de ledger de auditoria: {0}")]
    Ledger(#[from] LedgerError),
    #[error("Proposta não encontrada: {0}")]
    ProposalNotFound(String),
    #[error("Configuração de quórum humano inválida: {0}")]
    InvalidHumanQuorumConfig(String),
    #[error("Falha na verificação do RsiEvidenceBundle: {0}")]
    InvalidEvidence(String),
}

/// Configuration for initializing the unified `GovernanceEngine`.
pub struct GovernanceConfig {
    pub sidecar_signing_key: SigningKey,
    pub validators: HashMap<String, VerifyingKey>,
    pub byzantine_nodes: usize,
    pub human_operators: HashMap<String, VerifyingKey>,
    pub human_quorum_threshold: usize,
    pub lease_ttl_secs: u64,
    pub ledger_path: Option<PathBuf>,
    pub trusted_telemetry_pubkeys: Vec<[u8; 32]>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProposalRecord {
    pub proposal: SelfImprovementProposal,
    pub evidence_hash: String,
    pub is_protected: bool,
    pub round: u64,
    pub verdict: ProposalVerdict,
    pub bft_state: BftRoundState,
    pub human_signatures: Vec<HumanQuorumSignature>,
    pub human_quorum_certificate: Option<HumanQuorumCertificate>,
}

/// Outcome of submitting or updating a `SelfImprovementProposal`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProposalEvaluationResult {
    pub proposal_id: String,
    pub verdict: ProposalVerdict,
    pub bft_state: BftRoundState,
    pub human_signatures_collected: usize,
    pub human_quorum_threshold: usize,
    pub human_quorum_certificate: Option<HumanQuorumCertificate>,
    pub lease: Option<GateDecisionLease>,
}

/// Unified Rust governance authority embedding:
/// - `MetacognitiveGate` (L4 metacognitive & teleological enforcement)
/// - `BftConsensusSimulator` (`arkhe-openclaw`)
/// - `verify_rsi_evidence_bundle` (`arkhe-ann-spec`)
/// - Invariant I-07 human Ed25519 quorum enforcement
/// - Append-only hash-chained `AuditLedger`
pub struct GovernanceEngine {
    signing_key: SigningKey,
    gate: MetacognitiveGate,
    bft: BftConsensusSimulator,
    human_operators: HashMap<String, VerifyingKey>,
    human_quorum_threshold: usize,
    lease_ttl_secs: u64,
    ledger: AuditLedger,
    proposals: HashMap<Digest32, ProposalRecord>,
    lease_counter: u64,
    convergence_bounds: ConvergenceBounds,
    trusted_telemetry_pubkeys: Vec<[u8; 32]>,
}

impl GovernanceEngine {
    pub fn new(config: GovernanceConfig) -> Result<Self, GovernanceError> {
        if config.human_operators.is_empty() {
            return Err(GovernanceError::InvalidHumanQuorumConfig(
                "ao menos um operador humano registrado é obrigatório".to_string(),
            ));
        }
        if config.human_quorum_threshold == 0
            || config.human_quorum_threshold > config.human_operators.len()
        {
            return Err(GovernanceError::InvalidHumanQuorumConfig(format!(
                "limiar de quórum humano inválido: threshold={}, operadores={}",
                config.human_quorum_threshold,
                config.human_operators.len()
            )));
        }
        let trusted_telemetry_pubkeys = if config.trusted_telemetry_pubkeys.is_empty() {
            let mut keys: Vec<[u8; 32]> =
                config.validators.values().map(|vk| vk.to_bytes()).collect();
            let sidecar_pk = config.sidecar_signing_key.verifying_key().to_bytes();
            if !keys.contains(&sidecar_pk) {
                keys.push(sidecar_pk);
            }
            keys
        } else {
            config.trusted_telemetry_pubkeys
        };
        let convergence_bounds = ConvergenceBounds::default();
        let validator_set = ValidatorSet::new(
            "arkhe-governance-sidecar",
            1,
            config.validators,
            config.byzantine_nodes,
        )?;
        let bft = BftConsensusSimulator::new(validator_set)?;
        let ledger = match config.ledger_path {
            Some(path) => AuditLedger::open(path)?,
            None => AuditLedger::in_memory(),
        };

        Ok(Self {
            signing_key: config.sidecar_signing_key,
            gate: MetacognitiveGate::with_telemetry_policy(
                convergence_bounds,
                trusted_telemetry_pubkeys.clone(),
            ),
            bft,
            human_operators: config.human_operators,
            human_quorum_threshold: config.human_quorum_threshold,
            lease_ttl_secs: config.lease_ttl_secs.max(1),
            ledger,
            proposals: HashMap::new(),
            lease_counter: 0,
            convergence_bounds,
            trusted_telemetry_pubkeys,
        })
    }

    pub fn sidecar_verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    pub fn sidecar_pubkey_hex(&self) -> String {
        hex::encode(self.signing_key.verifying_key().to_bytes())
    }

    pub fn verifier(&self) -> SidecarVerifier {
        SidecarVerifier::new(
            self.signing_key.verifying_key(),
            self.human_operators.clone(),
            self.human_quorum_threshold,
        )
    }

    pub fn validator_count(&self) -> usize {
        self.bft.total_nodes()
    }

    pub fn human_operator_count(&self) -> usize {
        self.human_operators.len()
    }

    pub fn human_quorum_threshold(&self) -> usize {
        self.human_quorum_threshold
    }

    pub fn ledger(&self) -> &AuditLedger {
        &self.ledger
    }

    fn next_lease_id(&mut self, runtime_id: &str, now: u64) -> String {
        self.lease_counter += 1;
        format!("lease-{runtime_id}-{now}-{}", self.lease_counter)
    }

    /// Evaluates L4 metacognitive profile, teleological constraints, and optional
    /// canonical `RsiEvidenceBundle`, records the decision in the hash-chained ledger,
    /// and returns a signed `GateDecisionLease`.
    pub fn evaluate_gate(
        &mut self,
        runtime_id: &str,
        checkpoint_digest: &str,
        profile: &MetacognitiveProfile,
        constraint_outcomes: &BTreeMap<String, VerificationOutcome>,
        evidence_bundle: Option<&RsiEvidenceBundle>,
    ) -> Result<GateDecisionLease, GovernanceError> {
        let now = current_unix_timestamp();
        let decision = self
            .gate
            .enforce(profile, constraint_outcomes, evidence_bundle);
        let evidence_hash = decision
            .evidence_accumulator_hash
            .clone()
            .unwrap_or_else(|| Digest32::ZERO.to_hex());

        let ledger_entry = self.ledger.append(
            AuditEventType::GateDecision,
            runtime_id,
            json!({
                "checkpoint_digest": checkpoint_digest,
                "evidence_hash": evidence_hash,
                "allowed": decision.allowed,
                "action": decision.action.as_str(),
                "reason": decision.reason,
                "error": decision.error,
            }),
            now,
        )?;

        let lease_id = self.next_lease_id(runtime_id, now);
        let lease = GateDecisionLease::new_signed(
            lease_id,
            runtime_id.to_string(),
            checkpoint_digest.to_string(),
            evidence_hash,
            decision,
            now,
            now + self.lease_ttl_secs,
            ledger_entry.entry_hash,
            &self.signing_key,
        )?;
        Ok(lease)
    }

    /// Records a runtime rollback event in the canonical hash-chained audit ledger.
    pub fn record_rollback(
        &mut self,
        runtime_id: &str,
        checkpoint_id: &str,
        checkpoint_digest: &str,
        reason: &str,
    ) -> Result<String, GovernanceError> {
        let now = current_unix_timestamp();
        let entry = self.ledger.append(
            AuditEventType::Rollback,
            runtime_id,
            json!({
                "checkpoint_id": checkpoint_id,
                "checkpoint_digest": checkpoint_digest,
                "reason": reason,
            }),
            now,
        )?;
        Ok(entry.entry_hash)
    }

    /// Submits a `SelfImprovementProposal` with optional `RsiEvidenceBundle` and BFT votes.
    ///
    /// - If `evidence_bundle` is supplied, verifies it via `verify_rsi_evidence_bundle` and binds
    ///   its `final_accumulator_hash` to the proposal.
    /// - Casts any supplied `BftVote`s into `BftConsensusSimulator`.
    /// - Under Invariant I-07, if `is_protected` is true (e.g. weight or constitutional update)
    ///   or `requested_verdict == Some(ProposalVerdict::ApprovedByBft)` for a protected update
    ///   without valid human quorum signatures, the verdict is forced to
    ///   `ProposalVerdict::RequiresHumanQuorum` and NO commit lease is issued until human
    ///   operators submit valid Ed25519 quorum signatures.
    #[allow(clippy::too_many_arguments)]
    pub fn submit_proposal(
        &mut self,
        runtime_id: &str,
        proposal: SelfImprovementProposal,
        round: u64,
        is_protected: bool,
        evidence_bundle: Option<&RsiEvidenceBundle>,
        bft_votes: Vec<BftVote>,
        requested_verdict: Option<ProposalVerdict>,
    ) -> Result<ProposalEvaluationResult, GovernanceError> {
        let now = current_unix_timestamp();

        let evidence_hash = if let Some(bundle) = evidence_bundle {
            let trusted_hex: Vec<String> = self
                .trusted_telemetry_pubkeys
                .iter()
                .map(hex::encode)
                .collect();
            let trusted_opt = if trusted_hex.is_empty() {
                None
            } else {
                Some(trusted_hex.as_slice())
            };
            let acc = verify_rsi_evidence_bundle_with_policy(
                bundle,
                self.convergence_bounds,
                DEFAULT_MAX_GRAD_NORM_FP,
                trusted_opt,
            )
            .map_err(|e| GovernanceError::InvalidEvidence(e.to_string()))?;
            acc.accumulator_hash().to_hex()
        } else {
            proposal.eval_verdict_hash.to_hex()
        };

        // Reject attempts to assert ApprovedByBft for protected updates without human quorum.
        if is_protected && requested_verdict == Some(ProposalVerdict::ApprovedByBft) {
            self.ledger.append(
                AuditEventType::ProposalSubmitted,
                runtime_id,
                json!({
                    "proposal_id": proposal.proposal_id.to_hex(),
                    "evidence_hash": evidence_hash,
                    "is_protected": is_protected,
                    "rejected_reason": "ApprovedByBft rejeitado para atualização protegida sem quórum humano",
                }),
                now,
            )?;
            return Err(GovernanceError::Lease(
                LeaseError::ProtectedUpdateRequiresHumanQuorum,
            ));
        }

        for vote in bft_votes {
            self.bft.cast_vote(vote.clone())?;
            self.ledger.append(
                AuditEventType::BftVoteCast,
                &vote.voter_id,
                json!({
                    "proposal_id": vote.proposal_id.to_hex(),
                    "approve": vote.approve,
                    "round": vote.round,
                }),
                now,
            )?;
        }

        let bft_state = self.bft.evaluate_proposal(&proposal.proposal_id, round);
        let verdict = match bft_state {
            BftRoundState::FinalizedReject => ProposalVerdict::Rejected,
            BftRoundState::FinalizedCommit => {
                if is_protected {
                    ProposalVerdict::RequiresHumanQuorum
                } else {
                    ProposalVerdict::ApprovedByBft
                }
            }
            BftRoundState::InProgress | BftRoundState::Timeout => {
                if is_protected {
                    ProposalVerdict::RequiresHumanQuorum
                } else {
                    ProposalVerdict::Pending
                }
            }
        };

        let ledger_entry = self.ledger.append(
            AuditEventType::ProposalSubmitted,
            runtime_id,
            json!({
                "proposal_id": proposal.proposal_id.to_hex(),
                "proposer_id": proposal.proposer_id,
                "new_weights_cid": proposal.new_weights_cid,
                "evidence_hash": evidence_hash,
                "is_protected": is_protected,
                "round": round,
                "bft_state": format!("{bft_state:?}"),
                "verdict": format!("{verdict:?}"),
            }),
            now,
        )?;

        let lease = if verdict == ProposalVerdict::ApprovedByBft && !is_protected {
            let lease_id = self.next_lease_id(runtime_id, now);
            Some(GateDecisionLease::new_signed(
                lease_id,
                runtime_id.to_string(),
                proposal.proposal_id.to_hex(),
                evidence_hash.clone(),
                GateDecision {
                    allowed: true,
                    action: GateAction::Continue,
                    reason: "Proposta não protegida aprovada por quórum BFT.".to_string(),
                    interrupt_signal: None,
                    verdict: None,
                    evidence_accumulator_hash: Some(evidence_hash.clone()),
                    error: None,
                },
                now,
                now + self.lease_ttl_secs,
                ledger_entry.entry_hash,
                &self.signing_key,
            )?)
        } else {
            None
        };

        let record = ProposalRecord {
            proposal: proposal.clone(),
            evidence_hash,
            is_protected,
            round,
            verdict: verdict.clone(),
            bft_state: bft_state.clone(),
            human_signatures: Vec::new(),
            human_quorum_certificate: None,
        };
        self.proposals.insert(proposal.proposal_id, record);

        Ok(ProposalEvaluationResult {
            proposal_id: proposal.proposal_id.to_hex(),
            verdict,
            bft_state,
            human_signatures_collected: 0,
            human_quorum_threshold: self.human_quorum_threshold,
            human_quorum_certificate: None,
            lease,
        })
    }

    /// Submits human operator Ed25519 signatures for a pending `RequiresHumanQuorum` proposal.
    ///
    /// Once `>= human_quorum_threshold` distinct registered human operators provide valid
    /// Ed25519 signatures (and BFT has reached `FinalizedCommit`), the sidecar issues a
    /// signed `HumanQuorumCertificate` and a signed `GateDecisionLease`.
    pub fn submit_human_quorum_signatures(
        &mut self,
        runtime_id: &str,
        proposal_id_hex: &str,
        signatures: Vec<HumanQuorumSignature>,
    ) -> Result<ProposalEvaluationResult, GovernanceError> {
        let now = current_unix_timestamp();
        let proposal_id = Digest32::from_hex(proposal_id_hex)
            .map_err(|_| GovernanceError::ProposalNotFound(proposal_id_hex.to_string()))?;

        let record = self
            .proposals
            .get(&proposal_id)
            .cloned()
            .ok_or_else(|| GovernanceError::ProposalNotFound(proposal_id_hex.to_string()))?;

        if record.verdict == ProposalVerdict::Rejected {
            return Err(GovernanceError::Lease(LeaseError::LeaseDenied {
                action: GateAction::Halt,
                reason: "Não é possível certificar proposta rejeitada por BFT.".to_string(),
            }));
        }

        let mut existing_signers: HashSet<String> = record
            .human_signatures
            .iter()
            .map(|s| s.operator_id.clone())
            .collect();
        let mut updated_signatures = record.human_signatures.clone();

        for sig in signatures {
            let operator_key = self.human_operators.get(&sig.operator_id).ok_or_else(|| {
                GovernanceError::Lease(LeaseError::UnregisteredHumanOperator(
                    sig.operator_id.clone(),
                ))
            })?;

            let digest = HumanQuorumSignature::signing_digest(
                &sig.operator_id,
                &record.proposal,
                &record.evidence_hash,
            )?;
            verify_ed25519_hex(operator_key, digest.as_bytes(), &sig.signature_hex)?;

            if existing_signers.insert(sig.operator_id.clone()) {
                self.ledger.append(
                    AuditEventType::HumanQuorumSignature,
                    &sig.operator_id,
                    json!({
                        "proposal_id": proposal_id_hex,
                        "evidence_hash": record.evidence_hash,
                        "operator_id": sig.operator_id,
                    }),
                    now,
                )?;
                updated_signatures.push(sig);
            }
        }

        let mut cert = record.human_quorum_certificate.clone();
        let mut lease = None;

        if updated_signatures.len() >= self.human_quorum_threshold
            && record.bft_state == BftRoundState::FinalizedCommit
        {
            let cert_entry = self.ledger.append(
                AuditEventType::HumanQuorumCertified,
                runtime_id,
                json!({
                    "proposal_id": proposal_id_hex,
                    "new_weights_cid": record.proposal.new_weights_cid,
                    "evidence_hash": record.evidence_hash,
                    "signers_count": updated_signatures.len(),
                    "threshold": self.human_quorum_threshold,
                }),
                now,
            )?;

            let issued_cert = HumanQuorumCertificate::new_signed(
                &record.proposal,
                record.evidence_hash.clone(),
                self.human_quorum_threshold,
                updated_signatures.clone(),
                now,
                cert_entry.entry_hash.clone(),
                &self.signing_key,
            )?;

            let lease_id = self.next_lease_id(runtime_id, now);
            let issued_lease = GateDecisionLease::new_signed(
                lease_id,
                runtime_id.to_string(),
                proposal_id_hex.to_string(),
                record.evidence_hash.clone(),
                GateDecision {
                    allowed: true,
                    action: GateAction::Continue,
                    reason: "Quórum humano Ed25519 e BFT verificados sob Invariante I-07."
                        .to_string(),
                    interrupt_signal: None,
                    verdict: None,
                    evidence_accumulator_hash: Some(record.evidence_hash.clone()),
                    error: None,
                },
                now,
                now + self.lease_ttl_secs,
                cert_entry.entry_hash,
                &self.signing_key,
            )?;

            cert = Some(issued_cert);
            lease = Some(issued_lease);
        }

        let collected = updated_signatures.len();
        let stored = self.proposals.get_mut(&proposal_id).unwrap();
        stored.human_signatures = updated_signatures;
        stored.human_quorum_certificate = cert.clone();

        Ok(ProposalEvaluationResult {
            proposal_id: proposal_id_hex.to_string(),
            verdict: stored.verdict.clone(),
            bft_state: stored.bft_state.clone(),
            human_signatures_collected: collected,
            human_quorum_threshold: self.human_quorum_threshold,
            human_quorum_certificate: cert,
            lease,
        })
    }
}

pub fn current_unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
