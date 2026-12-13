use crate::bft::{BftConsensusSimulator, BftError, BftRoundState, QuorumCertificate, ValidatorSet};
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
    #[error("Conjunto de validadores BFT inválido: {0}")]
    InvalidValidatorSet(BftError),
    #[error("Certificado de quórum BFT inválido: {0}")]
    InvalidQuorumCertificate(BftError),
    #[error("Certificado de quórum referencia proposal_id divergente: esperado {expected:?}, obtido {actual:?}")]
    CertificateProposalIdMismatch {
        expected: Digest32,
        actual: Digest32,
    },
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

/// Verified authorization receipt emitted only when a valid BFT `QuorumCertificate`
/// and (when required by scope) Ed25519 human-quorum invariants pass.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernanceExecutionPermit {
    pub proposal_id: Digest32,
    pub eval_verdict_hash: Digest32,
    pub verdict: ProposalVerdict,
    pub scope: ProposalScope,
    pub bft_certificate_hash: Digest32,
    pub bft_round: u64,
    pub bft_epoch: u64,
    pub verified_human_signers: Vec<String>,
}

/// Fail-closed L4 governance execution gate bound to a BFT `ValidatorSet` and
/// enforcing verified `QuorumCertificate`s for all scopes plus Ed25519 human
/// quorum canonification for protected proposals (Invariant I-07).
#[derive(Clone, Debug)]
pub struct GovernanceExecutionGate {
    validator_set: ValidatorSet,
    human_signers: HashMap<String, VerifyingKey>,
    human_quorum_threshold: usize,
}

impl GovernanceExecutionGate {
    /// Constructs a fail-closed `GovernanceExecutionGate` bound to `validator_set`.
    ///
    /// Rejects invalid validator sets, empty human signer registries, and out-of-range thresholds.
    pub fn new(
        validator_set: ValidatorSet,
        human_signers: HashMap<String, VerifyingKey>,
        human_quorum_threshold: usize,
    ) -> Result<Self, GovernanceGateError> {
        validator_set
            .validate()
            .map_err(GovernanceGateError::InvalidValidatorSet)?;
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
            validator_set,
            human_signers,
            human_quorum_threshold,
        })
    }

    pub fn validator_set(&self) -> &ValidatorSet {
        &self.validator_set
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

    /// Authorizes execution ONLY with a cryptographically verified `QuorumCertificate`
    /// bound to `self.validator_set` and `proposal.proposal_id`.
    ///
    /// Reads `proposal.scope` directly after verifying canonical `proposal_id` integrity:
    /// - `ProposalScope::Standard` requires a verified approving `QuorumCertificate`.
    /// - `ProposalScope::ProtectedWeights` and `ProposalScope::ConstitutionalAmendment`
    ///   require BOTH a verified approving `QuorumCertificate` AND a verified Ed25519
    ///   human quorum (`verify_human_quorum`).
    pub fn authorize_execution(
        &self,
        proposal: &SelfImprovementProposal,
        quorum_cert: &QuorumCertificate,
        attestations: &[HumanQuorumAttestation],
    ) -> Result<GovernanceExecutionPermit, GovernanceGateError> {
        let bft_state = quorum_cert.verdict();
        let verdict = self.evaluate_verdict(&bft_state, proposal.scope);
        self.authorize_with_verdict(proposal, quorum_cert, verdict, attestations)
    }

    /// Authorizes execution given an explicit `ProposalVerdict` and `QuorumCertificate`,
    /// always verifying canonical `proposal_id` integrity and the `QuorumCertificate`
    /// against `self.validator_set`, rejecting `ApprovedByBft` for protected scopes, and
    /// enforcing Ed25519 human quorum verification for `RequiresHumanQuorum`.
    pub fn authorize_with_verdict(
        &self,
        proposal: &SelfImprovementProposal,
        quorum_cert: &QuorumCertificate,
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

        // Always verify the BFT QuorumCertificate against the pinned ValidatorSet.
        quorum_cert
            .verify(&self.validator_set)
            .map_err(GovernanceGateError::InvalidQuorumCertificate)?;
        if quorum_cert.proposal_id != proposal.proposal_id {
            return Err(GovernanceGateError::CertificateProposalIdMismatch {
                expected: proposal.proposal_id,
                actual: quorum_cert.proposal_id,
            });
        }
        if !quorum_cert.approve {
            return Err(GovernanceGateError::ProposalNotApproved {
                verdict: ProposalVerdict::Rejected,
            });
        }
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
                    bft_certificate_hash: quorum_cert.certificate_hash,
                    bft_round: quorum_cert.round,
                    bft_epoch: quorum_cert.epoch,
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
                    bft_certificate_hash: quorum_cert.certificate_hash,
                    bft_round: quorum_cert.round,
                    bft_epoch: quorum_cert.epoch,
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
    use crate::bft::BftVote;
    use arkhe_ann_spec::canonical_codec::hash_blake3;

    fn make_validator_set(
        chain_id: &str,
        epoch: u64,
        count: usize,
        byzantine_nodes: usize,
    ) -> (ValidatorSet, Vec<(String, SigningKey)>) {
        let mut keys = Vec::with_capacity(count);
        let mut entries = Vec::with_capacity(count);
        for i in 0..count {
            let mut seed = [0u8; 32];
            seed[..8].copy_from_slice(&(i as u64 + 1).to_le_bytes());
            seed[8..16].copy_from_slice(&epoch.to_le_bytes());
            let signing_key = SigningKey::from_bytes(&seed);
            let voter_id = format!("val_{}", i);
            entries.push((voter_id.clone(), signing_key.verifying_key()));
            keys.push((voter_id, signing_key));
        }
        let vs = ValidatorSet::new(chain_id, epoch, entries, byzantine_nodes).unwrap();
        (vs, keys)
    }

    fn make_quorum_cert(
        vs: &ValidatorSet,
        keys: &[(String, SigningKey)],
        proposal_id: Digest32,
        round: u64,
        approve: bool,
    ) -> QuorumCertificate {
        let mut sim = BftConsensusSimulator::new(vs.clone()).unwrap();
        for (voter_id, sk) in keys.iter().take(vs.quorum()) {
            let vote =
                BftVote::new_signed(vs, voter_id.clone(), proposal_id, approve, round, sk).unwrap();
            sim.cast_vote(vote).unwrap();
        }
        sim.quorum_certificate(&proposal_id, round).unwrap().clone()
    }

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
        let (vs, _) = make_validator_set("arkhe-main", 1, 4, 1);
        assert_eq!(
            GovernanceExecutionGate::new(vs.clone(), HashMap::new(), 1).unwrap_err(),
            GovernanceGateError::ZeroHumanSigners
        );

        let (signers, _) = make_human_signers(3);
        assert_eq!(
            GovernanceExecutionGate::new(vs.clone(), signers.clone(), 0).unwrap_err(),
            GovernanceGateError::InvalidQuorumThreshold {
                threshold: 0,
                total_signers: 3,
            }
        );
        assert_eq!(
            GovernanceExecutionGate::new(vs, signers, 4).unwrap_err(),
            GovernanceGateError::InvalidQuorumThreshold {
                threshold: 4,
                total_signers: 3,
            }
        );
    }

    #[test]
    fn test_standard_scope_requires_verified_quorum_certificate() {
        let (vs, val_keys) = make_validator_set("arkhe-main", 1, 4, 1);
        let (signers, _) = make_human_signers(3);
        let gate = GovernanceExecutionGate::new(vs.clone(), signers, 2).unwrap();
        let proposal = make_proposal(ProposalScope::Standard);

        // 1. Valid approving QC authorizes Standard scope
        let valid_qc = make_quorum_cert(&vs, &val_keys, proposal.proposal_id, 1, true);
        let permit = gate.authorize_execution(&proposal, &valid_qc, &[]).unwrap();
        assert_eq!(permit.proposal_id, proposal.proposal_id);
        assert_eq!(permit.verdict, ProposalVerdict::ApprovedByBft);
        assert_eq!(permit.scope, ProposalScope::Standard);
        assert_eq!(permit.bft_certificate_hash, valid_qc.certificate_hash);
        assert_eq!(permit.bft_round, 1);
        assert_eq!(permit.bft_epoch, 1);
        assert!(permit.verified_human_signers.is_empty());

        // 2. Tampered QC signature is rejected
        let mut forged_qc = valid_qc.clone();
        forged_qc.votes[0].signature[0] ^= 0xFF;
        assert!(matches!(
            gate.authorize_execution(&proposal, &forged_qc, &[]),
            Err(GovernanceGateError::InvalidQuorumCertificate(_))
        ));

        // 3. QC signed by a different validator set / epoch is rejected
        let (other_vs, other_keys) = make_validator_set("arkhe-main", 2, 4, 1);
        let wrong_epoch_qc =
            make_quorum_cert(&other_vs, &other_keys, proposal.proposal_id, 1, true);
        assert!(matches!(
            gate.authorize_execution(&proposal, &wrong_epoch_qc, &[]),
            Err(GovernanceGateError::InvalidQuorumCertificate(
                BftError::EpochMismatch { .. }
            ))
        ));

        // 4. QC bound to a different proposal_id is rejected
        let other_proposal_id = hash_blake3(b"other-proposal");
        let wrong_prop_qc = make_quorum_cert(&vs, &val_keys, other_proposal_id, 1, true);
        assert_eq!(
            gate.authorize_execution(&proposal, &wrong_prop_qc, &[])
                .unwrap_err(),
            GovernanceGateError::CertificateProposalIdMismatch {
                expected: proposal.proposal_id,
                actual: other_proposal_id,
            }
        );

        // 5. Rejecting QC is blocked
        let reject_qc = make_quorum_cert(&vs, &val_keys, proposal.proposal_id, 2, false);
        assert_eq!(
            gate.authorize_execution(&proposal, &reject_qc, &[])
                .unwrap_err(),
            GovernanceGateError::ProposalNotApproved {
                verdict: ProposalVerdict::Rejected,
            }
        );
    }

    #[test]
    fn test_rejects_approved_by_bft_for_protected_and_constitutional_proposals() {
        let (vs, val_keys) = make_validator_set("arkhe-main", 1, 4, 1);
        let (signers, _) = make_human_signers(3);
        let gate = GovernanceExecutionGate::new(vs.clone(), signers, 2).unwrap();

        for scope in [
            ProposalScope::ProtectedWeights,
            ProposalScope::ConstitutionalAmendment,
        ] {
            let proposal = make_proposal(scope);
            let valid_qc = make_quorum_cert(&vs, &val_keys, proposal.proposal_id, 1, true);
            let err = gate
                .authorize_with_verdict(&proposal, &valid_qc, ProposalVerdict::ApprovedByBft, &[])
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
        let (vs, val_keys) = make_validator_set("arkhe-main", 1, 4, 1);
        let (signers, _) = make_human_signers(3);
        let gate = GovernanceExecutionGate::new(vs.clone(), signers, 2).unwrap();

        // Attacker attempts to downgrade a ProtectedWeights proposal to Standard in place
        let mut downgraded = make_proposal(ProposalScope::ProtectedWeights);
        let downgraded_qc = make_quorum_cert(&vs, &val_keys, downgraded.proposal_id, 1, true);
        downgraded.scope = ProposalScope::Standard;
        assert!(matches!(
            gate.authorize_execution(&downgraded, &downgraded_qc, &[]),
            Err(GovernanceGateError::InvalidProposalId { .. })
        ));

        // Attacker tampers with proposal_id directly
        let mut bad_id = make_proposal(ProposalScope::Standard);
        bad_id.proposal_id = hash_blake3(b"forged_id");
        let bad_id_qc = make_quorum_cert(&vs, &val_keys, bad_id.proposal_id, 1, true);
        assert!(matches!(
            gate.authorize_execution(&bad_id, &bad_id_qc, &[]),
            Err(GovernanceGateError::InvalidProposalId { .. })
        ));
    }

    #[test]
    fn test_rejects_mismatched_attestation_scope() {
        let (vs, val_keys) = make_validator_set("arkhe-main", 1, 4, 1);
        let (signers, keys) = make_human_signers(3);
        let gate = GovernanceExecutionGate::new(vs.clone(), signers, 2).unwrap();
        let proposal = make_proposal(ProposalScope::ConstitutionalAmendment);
        let valid_qc = make_quorum_cert(&vs, &val_keys, proposal.proposal_id, 1, true);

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
                &valid_qc,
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
            gate.authorize_execution(&proposal, &valid_qc, &[att0, mutated_scope_att])
                .unwrap_err(),
            GovernanceGateError::InvalidSignature {
                signer_id: keys[1].0.clone(),
            }
        );
    }

    #[test]
    fn test_requires_valid_ed25519_human_quorum_attestations_and_qc() {
        let (vs, val_keys) = make_validator_set("arkhe-main", 1, 4, 1);
        let (signers, keys) = make_human_signers(3);
        let gate = GovernanceExecutionGate::new(vs.clone(), signers, 2).unwrap();
        let proposal = make_proposal(ProposalScope::ConstitutionalAmendment);
        let valid_qc = make_quorum_cert(&vs, &val_keys, proposal.proposal_id, 1, true);

        // 0 human signatures -> blocked
        assert_eq!(
            gate.authorize_execution(&proposal, &valid_qc, &[])
                .unwrap_err(),
            GovernanceGateError::HumanQuorumRequired {
                verdict: ProposalVerdict::RequiresHumanQuorum,
                verified: 0,
                required: 2,
            }
        );

        // 1 valid human signature -> still blocked
        let att0 = HumanQuorumAttestation::new_signed(
            keys[0].0.clone(),
            &proposal,
            true,
            1770000010,
            &keys[0].1,
        )
        .unwrap();
        assert_eq!(
            gate.authorize_execution(&proposal, &valid_qc, std::slice::from_ref(&att0))
                .unwrap_err(),
            GovernanceGateError::HumanQuorumRequired {
                verdict: ProposalVerdict::RequiresHumanQuorum,
                verified: 1,
                required: 2,
            }
        );

        // Duplicate signer replay -> rejected
        assert_eq!(
            gate.authorize_execution(&proposal, &valid_qc, &[att0.clone(), att0.clone()])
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
            gate.authorize_execution(&proposal, &valid_qc, &[att0.clone(), forged])
                .unwrap_err(),
            GovernanceGateError::InvalidSignature {
                signer_id: keys[1].0.clone(),
            }
        );

        // 2 distinct valid human signatures + valid QC -> authorized!
        let att1 = HumanQuorumAttestation::new_signed(
            keys[1].0.clone(),
            &proposal,
            true,
            1770000012,
            &keys[1].1,
        )
        .unwrap();
        let permit = gate
            .authorize_execution(&proposal, &valid_qc, &[att0, att1])
            .unwrap();
        assert_eq!(permit.proposal_id, proposal.proposal_id);
        assert_eq!(permit.verdict, ProposalVerdict::RequiresHumanQuorum);
        assert_eq!(permit.scope, ProposalScope::ConstitutionalAmendment);
        assert_eq!(permit.bft_certificate_hash, valid_qc.certificate_hash);
        assert_eq!(
            permit.verified_human_signers,
            vec!["human_0".to_string(), "human_1".to_string()]
        );
    }

    #[test]
    fn test_rejects_zero_eval_verdict_hash() {
        let (vs, val_keys) = make_validator_set("arkhe-main", 1, 4, 1);
        let (signers, _) = make_human_signers(2);
        let gate = GovernanceExecutionGate::new(vs.clone(), signers, 1).unwrap();

        let zero_prop = SelfImprovementProposal::new(
            "agent-zero".into(),
            "Proposta sem resumo de evidência".into(),
            "cid".into(),
            Digest32::ZERO,
            1770000000,
            ProposalScope::Standard,
        );
        let qc = make_quorum_cert(&vs, &val_keys, zero_prop.proposal_id, 1, true);
        assert_eq!(
            gate.authorize_execution(&zero_prop, &qc, &[]).unwrap_err(),
            GovernanceGateError::ZeroEvalVerdictHash
        );
    }
}
