use crate::bft::{BftConsensusSimulator, BftRoundState};
pub use crate::proposal::ProposalScope;
use crate::proposal::{ProposalVerdict, SelfImprovementProposal};
use arkhe_ann_spec::canonical_codec::{hash_domain, to_canonical_cbor};
use arkhe_core::Digest32;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

const HUMAN_QUORUM_DOMAIN: &str = "ARKHE:OPENCLAW:HUMAN_QUORUM_ATTESTATION:v2";

#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum GovernanceGateError {
    #[error("O portão de governança requer pelo menos um signatário humano registrado")]
    ZeroHumanSigners,
    #[error(
        "Limiar de quórum humano inválido: threshold ({threshold}) deve estar entre 1 e total_signers ({total_signers})"
    )]
    InvalidQuorumThreshold {
        threshold: usize,
        total_signers: usize,
    },
    #[error("A proposta deve vincular um eval_verdict_hash canônico não nulo")]
    ZeroEvalVerdictHash,
    #[error("Resumo proposal_id inválido ou adulterado: esperado {expected}, obtido {actual}")]
    InvalidProposalId { expected: String, actual: String },
    #[error("Execução bloqueada: veredito da proposta é {verdict:?}")]
    ProposalNotApproved { verdict: ProposalVerdict },
    #[error(
        "Violação da Invariante I-07: ApprovedByBft é insuficiente para escopo protegido {scope:?}; veredito exigido: {verdict:?}"
    )]
    BftApprovalInsufficientForProtectedScope {
        scope: ProposalScope,
        verdict: ProposalVerdict,
    },
    #[error(
        "Quórum humano insuficiente ({verified}/{required} assinaturas válidas); veredito: {verdict:?}"
    )]
    HumanQuorumRequired {
        verdict: ProposalVerdict,
        verified: usize,
        required: usize,
    },
    #[error("Signatário humano não registrado: {0}")]
    UnregisteredHumanSigner(String),
    #[error("Atestado humano não assinado para signatário: {signer_id}")]
    UnsignedAttestation { signer_id: String },
    #[error(
        "Assinatura Ed25519 malformada do signatário '{signer_id}': esperado {expected} bytes, obtido {actual}"
    )]
    MalformedSignature {
        signer_id: String,
        expected: usize,
        actual: usize,
    },
    #[error("Assinatura Ed25519 inválida para signatário humano: {signer_id}")]
    InvalidSignature { signer_id: String },
    #[error("Atestado humano do signatário '{signer_id}' referencia proposal_id divergente")]
    ProposalIdMismatch { signer_id: String },
    #[error("Atestado humano do signatário '{signer_id}' referencia eval_verdict_hash divergente")]
    EvalVerdictHashMismatch { signer_id: String },
    #[error(
        "Atestado humano do signatário '{signer_id}' referencia escopo divergente: esperado {expected:?}, obtido {actual:?}"
    )]
    ProposalScopeMismatch {
        signer_id: String,
        expected: ProposalScope,
        actual: ProposalScope,
    },
    #[error("Signatário humano '{signer_id}' não aprovou a proposta")]
    AttestationNotApproved { signer_id: String },
    #[error("Atestado humano duplicado para o signatário: {0}")]
    DuplicateHumanSigner(String),
    #[error("Erro de serialização CBOR canônica: {0}")]
    SerializationError(String),
}

#[derive(Serialize)]
struct HumanAttestationSigningPayload<'a> {
    signer_id: &'a str,
    proposal_id: &'a Digest32,
    eval_verdict_hash: &'a Digest32,
    scope: ProposalScope,
    approved: bool,
    signed_at: u64,
}

/// Cryptographically signed Ed25519 human quorum attestation bound to a proposal,
/// its canonical evaluation evidence digest, and its committed `ProposalScope`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HumanQuorumAttestation {
    pub signer_id: String,
    pub proposal_id: Digest32,
    pub eval_verdict_hash: Digest32,
    pub scope: ProposalScope,
    pub approved: bool,
    pub signed_at: u64,
    pub signature: Vec<u8>,
}

impl HumanQuorumAttestation {
    /// Computes the domain-separated canonical CBOR digest for signing/verifying.
    pub fn signing_digest(&self) -> Result<Digest32, GovernanceGateError> {
        let payload = HumanAttestationSigningPayload {
            signer_id: &self.signer_id,
            proposal_id: &self.proposal_id,
            eval_verdict_hash: &self.eval_verdict_hash,
            scope: self.scope,
            approved: self.approved,
            signed_at: self.signed_at,
        };
        let encoded =
            to_canonical_cbor(&payload).map_err(GovernanceGateError::SerializationError)?;
        Ok(hash_domain(HUMAN_QUORUM_DOMAIN, &encoded))
    }

    /// Creates a new Ed25519-signed human quorum attestation bound to `proposal.scope`.
    pub fn new_signed(
        signer_id: String,
        proposal: &SelfImprovementProposal,
        approved: bool,
        signed_at: u64,
        signing_key: &SigningKey,
    ) -> Result<Self, GovernanceGateError> {
        let mut att = Self {
            signer_id,
            proposal_id: proposal.proposal_id,
            eval_verdict_hash: proposal.eval_verdict_hash,
            scope: proposal.scope,
            approved,
            signed_at,
            signature: Vec::new(),
        };
        let digest = att.signing_digest()?;
        let sig = signing_key.sign(&digest.0);
        att.signature = sig.to_bytes().to_vec();
        Ok(att)
    }
}

/// Verified authorization receipt emitted only when all BFT and human-quorum
/// invariants pass.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernanceExecutionPermit {
    pub proposal_id: Digest32,
    pub eval_verdict_hash: Digest32,
    pub verdict: ProposalVerdict,
    pub scope: ProposalScope,
    pub verified_human_signers: Vec<String>,
}

/// Fail-closed L4 governance execution gate enforcing BFT consensus and
/// Ed25519 human quorum canonification for protected proposals (Invariant I-07).
#[derive(Clone, Debug)]
pub struct GovernanceExecutionGate {
    human_signers: HashMap<String, VerifyingKey>,
    human_quorum_threshold: usize,
}

impl GovernanceExecutionGate {
    /// Constructs a fail-closed `GovernanceExecutionGate`.
    ///
    /// Rejects empty human signer registries and out-of-range thresholds.
    pub fn new(
        human_signers: HashMap<String, VerifyingKey>,
        human_quorum_threshold: usize,
    ) -> Result<Self, GovernanceGateError> {
        if human_signers.is_empty() {
            return Err(GovernanceGateError::ZeroHumanSigners);
        }
        if human_quorum_threshold == 0 || human_quorum_threshold > human_signers.len() {
            return Err(GovernanceGateError::InvalidQuorumThreshold {
                threshold: human_quorum_threshold,
                total_signers: human_signers.len(),
            });
        }
        Ok(Self {
            human_signers,
            human_quorum_threshold,
        })
    }

    pub fn human_quorum_threshold(&self) -> usize {
        self.human_quorum_threshold
    }

    pub fn human_signer_count(&self) -> usize {
        self.human_signers.len()
    }

    /// Maps a BFT consensus round state and proposal scope to a `ProposalVerdict`.
    ///
    /// Protected weights and constitutional amendments always map `FinalizedCommit`
    /// to `ProposalVerdict::RequiresHumanQuorum`, never `ApprovedByBft`.
    pub fn evaluate_verdict(
        &self,
        bft_state: &BftRoundState,
        scope: ProposalScope,
    ) -> ProposalVerdict {
        match bft_state {
            BftRoundState::InProgress | BftRoundState::Timeout => ProposalVerdict::Pending,
            BftRoundState::FinalizedReject => ProposalVerdict::Rejected,
            BftRoundState::FinalizedCommit => {
                if scope.requires_human_quorum() {
                    ProposalVerdict::RequiresHumanQuorum
                } else {
                    ProposalVerdict::ApprovedByBft
                }
            }
        }
    }

    /// Convenience helper evaluating BFT consensus directly from a `BftConsensusSimulator`.
    pub fn evaluate_from_bft(
        &self,
        bft: &BftConsensusSimulator,
        proposal: &SelfImprovementProposal,
        round: u64,
    ) -> ProposalVerdict {
        let state = bft.evaluate_proposal(&proposal.proposal_id, round);
        self.evaluate_verdict(&state, proposal.scope)
    }

    /// Authorizes execution directly from a verified `SelfImprovementProposal`,
    /// `BftRoundState`, and Ed25519 human attestations.
    ///
    /// Reads `proposal.scope` directly after verifying canonical `proposal_id` integrity.
    pub fn authorize_execution(
        &self,
        proposal: &SelfImprovementProposal,
        bft_state: &BftRoundState,
        attestations: &[HumanQuorumAttestation],
    ) -> Result<GovernanceExecutionPermit, GovernanceGateError> {
        let verdict = self.evaluate_verdict(bft_state, proposal.scope);
        self.authorize_with_verdict(proposal, verdict, attestations)
    }

    /// Authorizes execution given an explicit `ProposalVerdict`, verifying canonical
    /// `proposal_id` integrity, rejecting `ApprovedByBft` for protected scopes, and
    /// enforcing Ed25519 human quorum verification for `RequiresHumanQuorum`.
    pub fn authorize_with_verdict(
        &self,
        proposal: &SelfImprovementProposal,
        verdict: ProposalVerdict,
        attestations: &[HumanQuorumAttestation],
    ) -> Result<GovernanceExecutionPermit, GovernanceGateError> {
        if proposal.eval_verdict_hash == Digest32::ZERO {
            return Err(GovernanceGateError::ZeroEvalVerdictHash);
        }

        let computed_id = proposal
            .compute_proposal_id()
            .map_err(GovernanceGateError::SerializationError)?;
        if computed_id != proposal.proposal_id {
            return Err(GovernanceGateError::InvalidProposalId {
                expected: computed_id.to_hex(),
                actual: proposal.proposal_id.to_hex(),
            });
        }

        let scope = proposal.scope;

        match verdict {
            ProposalVerdict::Pending | ProposalVerdict::Rejected => {
                Err(GovernanceGateError::ProposalNotApproved { verdict })
            }
            ProposalVerdict::ApprovedByBft => {
                if scope.requires_human_quorum() {
                    return Err(
                        GovernanceGateError::BftApprovalInsufficientForProtectedScope {
                            scope,
                            verdict: ProposalVerdict::RequiresHumanQuorum,
                        },
                    );
                }
                Ok(GovernanceExecutionPermit {
                    proposal_id: proposal.proposal_id,
                    eval_verdict_hash: proposal.eval_verdict_hash,
                    verdict,
                    scope,
                    verified_human_signers: Vec::new(),
                })
            }
            ProposalVerdict::RequiresHumanQuorum => {
                let verified_human_signers = self.verify_human_quorum(proposal, attestations)?;
                Ok(GovernanceExecutionPermit {
                    proposal_id: proposal.proposal_id,
                    eval_verdict_hash: proposal.eval_verdict_hash,
                    verdict,
                    scope,
                    verified_human_signers,
                })
            }
        }
    }

    fn verify_human_quorum(
        &self,
        proposal: &SelfImprovementProposal,
        attestations: &[HumanQuorumAttestation],
    ) -> Result<Vec<String>, GovernanceGateError> {
        let mut seen_signers: HashSet<String> = HashSet::new();
        let mut verified_signers: Vec<String> = Vec::new();

        for att in attestations {
            let verifying_key = self.human_signers.get(&att.signer_id).ok_or_else(|| {
                GovernanceGateError::UnregisteredHumanSigner(att.signer_id.clone())
            })?;

            if !seen_signers.insert(att.signer_id.clone()) {
                return Err(GovernanceGateError::DuplicateHumanSigner(
                    att.signer_id.clone(),
                ));
            }

            if att.proposal_id != proposal.proposal_id {
                return Err(GovernanceGateError::ProposalIdMismatch {
                    signer_id: att.signer_id.clone(),
                });
            }

            if att.eval_verdict_hash != proposal.eval_verdict_hash {
                return Err(GovernanceGateError::EvalVerdictHashMismatch {
                    signer_id: att.signer_id.clone(),
                });
            }

            if att.scope != proposal.scope {
                return Err(GovernanceGateError::ProposalScopeMismatch {
                    signer_id: att.signer_id.clone(),
                    expected: proposal.scope,
                    actual: att.scope,
                });
            }

            if !att.approved {
                return Err(GovernanceGateError::AttestationNotApproved {
                    signer_id: att.signer_id.clone(),
                });
            }

            if att.signature.is_empty() {
                return Err(GovernanceGateError::UnsignedAttestation {
                    signer_id: att.signer_id.clone(),
                });
            }

            if att.signature.len() != 64 {
                return Err(GovernanceGateError::MalformedSignature {
                    signer_id: att.signer_id.clone(),
                    expected: 64,
                    actual: att.signature.len(),
                });
            }

            let mut sig_bytes = [0u8; 64];
            sig_bytes.copy_from_slice(&att.signature);
            let signature = Signature::from_bytes(&sig_bytes);

            let digest = att.signing_digest()?;
            verifying_key
                .verify_strict(&digest.0, &signature)
                .map_err(|_| GovernanceGateError::InvalidSignature {
                    signer_id: att.signer_id.clone(),
                })?;

            verified_signers.push(att.signer_id.clone());
        }

        if verified_signers.len() < self.human_quorum_threshold {
            return Err(GovernanceGateError::HumanQuorumRequired {
                verdict: ProposalVerdict::RequiresHumanQuorum,
                verified: verified_signers.len(),
                required: self.human_quorum_threshold,
            });
        }

        verified_signers.sort();
        Ok(verified_signers)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_ann_spec::canonical_codec::hash_blake3;

    fn make_human_signers(
        count: usize,
    ) -> (HashMap<String, VerifyingKey>, Vec<(String, SigningKey)>) {
        let mut registry = HashMap::with_capacity(count);
        let mut keys = Vec::with_capacity(count);
        for i in 0..count {
            let mut seed = [0u8; 32];
            seed[..8].copy_from_slice(&(i as u64 + 100).to_le_bytes());
            let signing_key = SigningKey::from_bytes(&seed);
            let signer_id = format!("human_{}", i);
            registry.insert(signer_id.clone(), signing_key.verifying_key());
            keys.push((signer_id, signing_key));
        }
        (registry, keys)
    }

    fn make_proposal(scope: ProposalScope) -> SelfImprovementProposal {
        SelfImprovementProposal::new(
            "agent-alpha".into(),
            "Atualização de pesos protegidos após RLVR".into(),
            "bafk2-protected-weights".into(),
            hash_blake3(b"canonical_rsi_evidence_digest"),
            1770000000,
            scope,
        )
    }

    #[test]
    fn test_gate_constructor_fail_closed_validation() {
        assert_eq!(
            GovernanceExecutionGate::new(HashMap::new(), 1).unwrap_err(),
            GovernanceGateError::ZeroHumanSigners
        );

        let (signers, _) = make_human_signers(3);
        assert_eq!(
            GovernanceExecutionGate::new(signers.clone(), 0).unwrap_err(),
            GovernanceGateError::InvalidQuorumThreshold {
                threshold: 0,
                total_signers: 3,
            }
        );
        assert_eq!(
            GovernanceExecutionGate::new(signers, 4).unwrap_err(),
            GovernanceGateError::InvalidQuorumThreshold {
                threshold: 4,
                total_signers: 3,
            }
        );
    }

    #[test]
    fn test_evaluate_verdict_maps_bft_state_and_scope() {
        let (signers, _) = make_human_signers(3);
        let gate = GovernanceExecutionGate::new(signers, 2).unwrap();

        assert_eq!(
            gate.evaluate_verdict(&BftRoundState::InProgress, ProposalScope::Standard),
            ProposalVerdict::Pending
        );
        assert_eq!(
            gate.evaluate_verdict(&BftRoundState::Timeout, ProposalScope::ProtectedWeights),
            ProposalVerdict::Pending
        );
        assert_eq!(
            gate.evaluate_verdict(
                &BftRoundState::FinalizedReject,
                ProposalScope::ConstitutionalAmendment
            ),
            ProposalVerdict::Rejected
        );
        assert_eq!(
            gate.evaluate_verdict(&BftRoundState::FinalizedCommit, ProposalScope::Standard),
            ProposalVerdict::ApprovedByBft
        );
        assert_eq!(
            gate.evaluate_verdict(
                &BftRoundState::FinalizedCommit,
                ProposalScope::ProtectedWeights
            ),
            ProposalVerdict::RequiresHumanQuorum
        );
        assert_eq!(
            gate.evaluate_verdict(
                &BftRoundState::FinalizedCommit,
                ProposalScope::ConstitutionalAmendment
            ),
            ProposalVerdict::RequiresHumanQuorum
        );
    }

    #[test]
    fn test_rejects_approved_by_bft_for_protected_and_constitutional_proposals() {
        let (signers, _) = make_human_signers(3);
        let gate = GovernanceExecutionGate::new(signers, 2).unwrap();

        for scope in [
            ProposalScope::ProtectedWeights,
            ProposalScope::ConstitutionalAmendment,
        ] {
            let proposal = make_proposal(scope);
            let err = gate
                .authorize_with_verdict(&proposal, ProposalVerdict::ApprovedByBft, &[])
                .unwrap_err();
            assert_eq!(
                err,
                GovernanceGateError::BftApprovalInsufficientForProtectedScope {
                    scope,
                    verdict: ProposalVerdict::RequiresHumanQuorum,
                }
            );
        }
    }

    #[test]
    fn test_rejects_tampered_proposal_scope_or_proposal_id() {
        let (signers, _) = make_human_signers(3);
        let gate = GovernanceExecutionGate::new(signers, 2).unwrap();

        // Attacker attempts to downgrade a ProtectedWeights proposal to Standard in place
        let mut downgraded = make_proposal(ProposalScope::ProtectedWeights);
        downgraded.scope = ProposalScope::Standard;
        assert!(matches!(
            gate.authorize_execution(&downgraded, &BftRoundState::FinalizedCommit, &[]),
            Err(GovernanceGateError::InvalidProposalId { .. })
        ));

        // Attacker tampers with proposal_id directly
        let mut bad_id = make_proposal(ProposalScope::Standard);
        bad_id.proposal_id = hash_blake3(b"forged_id");
        assert!(matches!(
            gate.authorize_execution(&bad_id, &BftRoundState::FinalizedCommit, &[]),
            Err(GovernanceGateError::InvalidProposalId { .. })
        ));
    }

    #[test]
    fn test_rejects_mismatched_attestation_scope() {
        let (signers, keys) = make_human_signers(3);
        let gate = GovernanceExecutionGate::new(signers, 2).unwrap();
        let proposal = make_proposal(ProposalScope::ConstitutionalAmendment);

        let att0 = HumanQuorumAttestation::new_signed(
            keys[0].0.clone(),
            &proposal,
            true,
            1770000010,
            &keys[0].1,
        )
        .unwrap();

        // Attestation signed for ProtectedWeights but submitted for ConstitutionalAmendment
        let mut wrong_scope_att = HumanQuorumAttestation {
            signer_id: keys[1].0.clone(),
            proposal_id: proposal.proposal_id,
            eval_verdict_hash: proposal.eval_verdict_hash,
            scope: ProposalScope::ProtectedWeights,
            approved: true,
            signed_at: 1770000011,
            signature: Vec::new(),
        };
        let digest = wrong_scope_att.signing_digest().unwrap();
        wrong_scope_att.signature = keys[1].1.sign(&digest.0).to_bytes().to_vec();

        assert_eq!(
            gate.authorize_execution(
                &proposal,
                &BftRoundState::FinalizedCommit,
                &[att0.clone(), wrong_scope_att.clone()],
            )
            .unwrap_err(),
            GovernanceGateError::ProposalScopeMismatch {
                signer_id: keys[1].0.clone(),
                expected: ProposalScope::ConstitutionalAmendment,
                actual: ProposalScope::ProtectedWeights,
            }
        );

        // Mutating att.scope in transit to match proposal.scope breaks Ed25519 signature verification
        let mut mutated_scope_att = wrong_scope_att;
        mutated_scope_att.scope = ProposalScope::ConstitutionalAmendment;
        assert_eq!(
            gate.authorize_execution(
                &proposal,
                &BftRoundState::FinalizedCommit,
                &[att0, mutated_scope_att],
            )
            .unwrap_err(),
            GovernanceGateError::InvalidSignature {
                signer_id: keys[1].0.clone(),
            }
        );
    }

    #[test]
    fn test_requires_valid_ed25519_human_quorum_attestations() {
        let (signers, keys) = make_human_signers(3);
        let gate = GovernanceExecutionGate::new(signers, 2).unwrap();
        let proposal = make_proposal(ProposalScope::ConstitutionalAmendment);

        // 0 signatures -> blocked
        assert_eq!(
            gate.authorize_execution(&proposal, &BftRoundState::FinalizedCommit, &[])
                .unwrap_err(),
            GovernanceGateError::HumanQuorumRequired {
                verdict: ProposalVerdict::RequiresHumanQuorum,
                verified: 0,
                required: 2,
            }
        );

        // 1 valid signature -> still blocked
        let att0 = HumanQuorumAttestation::new_signed(
            keys[0].0.clone(),
            &proposal,
            true,
            1770000010,
            &keys[0].1,
        )
        .unwrap();
        assert_eq!(
            gate.authorize_execution(
                &proposal,
                &BftRoundState::FinalizedCommit,
                std::slice::from_ref(&att0),
            )
            .unwrap_err(),
            GovernanceGateError::HumanQuorumRequired {
                verdict: ProposalVerdict::RequiresHumanQuorum,
                verified: 1,
                required: 2,
            }
        );

        // Duplicate signer replay -> rejected
        assert_eq!(
            gate.authorize_execution(
                &proposal,
                &BftRoundState::FinalizedCommit,
                &[att0.clone(), att0.clone()],
            )
            .unwrap_err(),
            GovernanceGateError::DuplicateHumanSigner(keys[0].0.clone())
        );

        // Forged signature -> rejected
        let mut forged = HumanQuorumAttestation::new_signed(
            keys[1].0.clone(),
            &proposal,
            true,
            1770000011,
            &keys[1].1,
        )
        .unwrap();
        forged.signature[0] ^= 0xFF;
        assert_eq!(
            gate.authorize_execution(
                &proposal,
                &BftRoundState::FinalizedCommit,
                &[att0.clone(), forged],
            )
            .unwrap_err(),
            GovernanceGateError::InvalidSignature {
                signer_id: keys[1].0.clone(),
            }
        );

        // 2 distinct valid signatures -> authorized!
        let att1 = HumanQuorumAttestation::new_signed(
            keys[1].0.clone(),
            &proposal,
            true,
            1770000012,
            &keys[1].1,
        )
        .unwrap();
        let permit = gate
            .authorize_execution(&proposal, &BftRoundState::FinalizedCommit, &[att0, att1])
            .unwrap();
        assert_eq!(permit.proposal_id, proposal.proposal_id);
        assert_eq!(permit.verdict, ProposalVerdict::RequiresHumanQuorum);
        assert_eq!(permit.scope, ProposalScope::ConstitutionalAmendment);
        assert_eq!(
            permit.verified_human_signers,
            vec!["human_0".to_string(), "human_1".to_string()]
        );
    }

    #[test]
    fn test_rejects_zero_eval_verdict_hash_and_pending_or_rejected() {
        let (signers, _) = make_human_signers(2);
        let gate = GovernanceExecutionGate::new(signers, 1).unwrap();

        let zero_prop = SelfImprovementProposal::new(
            "agent-zero".into(),
            "Proposta sem resumo de evidência".into(),
            "cid".into(),
            Digest32::ZERO,
            1770000000,
            ProposalScope::Standard,
        );
        assert_eq!(
            gate.authorize_execution(&zero_prop, &BftRoundState::FinalizedCommit, &[])
                .unwrap_err(),
            GovernanceGateError::ZeroEvalVerdictHash
        );

        let proposal = make_proposal(ProposalScope::Standard);
        assert_eq!(
            gate.authorize_execution(&proposal, &BftRoundState::InProgress, &[])
                .unwrap_err(),
            GovernanceGateError::ProposalNotApproved {
                verdict: ProposalVerdict::Pending,
            }
        );
        assert_eq!(
            gate.authorize_execution(&proposal, &BftRoundState::FinalizedReject, &[])
                .unwrap_err(),
            GovernanceGateError::ProposalNotApproved {
                verdict: ProposalVerdict::Rejected,
            }
        );
    }
}
