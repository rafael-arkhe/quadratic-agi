use crate::bft::{BftConsensusSimulator, BftError, BftRoundState, QuorumCertificate, ValidatorSet};
use crate::proposal::{ProposalVerdict, SelfImprovementProposal};
use arkhe_consensus_core::{
    QuorumCertificate as CanonicalQuorumCertificate, ValidatorSet as CanonicalValidatorSet,
};
use arkhe_core::Digest32;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

const HUMAN_QUORUM_DOMAIN: &str = "ARKHE:OPENCLAW:HUMAN_QUORUM_ATTESTATION:v1";

/// Governance impact scope of a self-improvement proposal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProposalScope {
    /// Routine non-protected heuristic or runtime parameter update.
    Standard,
    /// Protected model weights update requiring human quorum canonification (I-07).
    ProtectedWeights,
    /// Constitutional invariant or governance rule amendment requiring human quorum (I-07).
    ConstitutionalAmendment,
}

impl ProposalScope {
    /// Returns `true` when this scope cannot execute on BFT approval alone.
    pub const fn requires_human_quorum(self) -> bool {
        matches!(self, Self::ProtectedWeights | Self::ConstitutionalAmendment)
    }
}

#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum GovernanceGateError {
    #[error("Conjunto de validadores BFT inválido: {0}")]
    InvalidValidatorSet(BftError),
    #[error("Certificado de quórum BFT inválido: {0}")]
    InvalidQuorumCertificate(BftError),
    #[error("Certificado de quórum referencia proposal_id divergente: esperado {expected}, obtido {actual}")]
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
    #[error("Signatário humano '{signer_id}' não aprovou a proposta")]
    AttestationNotApproved { signer_id: String },
    #[error("Atestado humano duplicado para o signatário: {0}")]
    DuplicateHumanSigner(String),
    #[error("Erro de serialização CBOR canônica: {0}")]
    SerializationError(String),
    #[error(
        "Certificado de quórum canônico (QuorumCertificate) obrigatório ausente: vereditos não certificados são rejeitados"
    )]
    MissingQuorumCertificate,
    #[error("Certificado de quórum canônico inválido: {0}")]
    InvalidCanonicalQuorumCertificate(String),
    #[error("Certificado de quórum referencia bloco/proposta divergente")]
    CertificateProposalMismatch,
    #[error("Certificado de quórum rejeitou a proposta")]
    CertificateRejectedProposal,
}

#[derive(Serialize)]
struct HumanAttestationSigningPayload<'a> {
    signer_id: &'a str,
    proposal_id: &'a Digest32,
    eval_verdict_hash: &'a Digest32,
    approved: bool,
    signed_at: u64,
}

/// Cryptographically signed Ed25519 human quorum attestation bound to a proposal
/// and its canonical evaluation evidence digest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HumanQuorumAttestation {
    pub signer_id: String,
    pub proposal_id: Digest32,
    pub eval_verdict_hash: Digest32,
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
            approved: self.approved,
            signed_at: self.signed_at,
        };
        let encoded = arkhe_core::to_canonical_cbor(&payload)
            .map_err(|e| GovernanceGateError::SerializationError(e.to_string()))?;
        Ok(arkhe_core::hash_domain(HUMAN_QUORUM_DOMAIN, &encoded))
    }

    /// Creates a new Ed25519-signed human quorum attestation.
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
            approved,
            signed_at,
            signature: Vec::new(),
        };
        let digest = att.signing_digest()?;
        let sig = signing_key.sign(digest.as_bytes());
        att.signature = sig.to_bytes().to_vec();
        Ok(att)
    }
}

/// Verified authorization receipt emitted only when a valid BFT or canonical
/// `QuorumCertificate` and (when required by scope) Ed25519 human-quorum invariants pass.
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
    pub quorum_certificate_hash: [u8; 32],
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
        proposal_id: &Digest32,
        round: u64,
        scope: ProposalScope,
    ) -> ProposalVerdict {
        let state = bft.evaluate_proposal(proposal_id, round);
        self.evaluate_verdict(&state, scope)
    }

    /// Authorizes execution ONLY after verifying an `arkhe-consensus-core`
    /// [`CanonicalQuorumCertificate`] against the active [`CanonicalValidatorSet`],
    /// and enforcing Ed25519 human quorum attestations for `ProtectedWeights` and
    /// `ConstitutionalAmendment` scopes (Invariant I-07).
    pub fn authorize_with_certificate(
        &self,
        proposal: &SelfImprovementProposal,
        cert: &CanonicalQuorumCertificate,
        validator_set: &CanonicalValidatorSet,
        scope: ProposalScope,
        attestations: &[HumanQuorumAttestation],
    ) -> Result<GovernanceExecutionPermit, GovernanceGateError> {
        if proposal.eval_verdict_hash == Digest32::ZERO {
            return Err(GovernanceGateError::ZeroEvalVerdictHash);
        }

        cert.verify(validator_set).map_err(|err| {
            GovernanceGateError::InvalidCanonicalQuorumCertificate(err.to_string())
        })?;

        if cert.block_id != *proposal.proposal_id.as_bytes() {
            return Err(GovernanceGateError::CertificateProposalMismatch);
        }
        if !cert.approve {
            return Err(GovernanceGateError::CertificateRejectedProposal);
        }

        if scope.requires_human_quorum() {
            let verified_human_signers = self.verify_human_quorum(proposal, attestations)?;
            Ok(GovernanceExecutionPermit {
                proposal_id: proposal.proposal_id,
                eval_verdict_hash: proposal.eval_verdict_hash,
                verdict: ProposalVerdict::RequiresHumanQuorum,
                scope,
                bft_certificate_hash: Digest32::new(cert.certificate_hash),
                bft_round: u64::from(cert.round),
                bft_epoch: cert.epoch,
                verified_human_signers,
                quorum_certificate_hash: cert.certificate_hash,
            })
        } else {
            Ok(GovernanceExecutionPermit {
                proposal_id: proposal.proposal_id,
                eval_verdict_hash: proposal.eval_verdict_hash,
                verdict: ProposalVerdict::ApprovedByBft,
                scope,
                bft_certificate_hash: Digest32::new(cert.certificate_hash),
                bft_round: u64::from(cert.round),
                bft_epoch: cert.epoch,
                verified_human_signers: Vec::new(),
                quorum_certificate_hash: cert.certificate_hash,
            })
        }
    }

    /// Authorizes execution ONLY with a cryptographically verified `QuorumCertificate`
    /// bound to `self.validator_set` and `proposal.proposal_id`.
    ///
    /// - `ProposalScope::Standard` requires a verified approving `QuorumCertificate`.
    /// - `ProposalScope::ProtectedWeights` and `ProposalScope::ConstitutionalAmendment`
    ///   require BOTH a verified approving `QuorumCertificate` AND a verified Ed25519
    ///   human quorum (`verify_human_quorum`).
    pub fn authorize_execution(
        &self,
        proposal: &SelfImprovementProposal,
        quorum_cert: &QuorumCertificate,
        scope: ProposalScope,
        attestations: &[HumanQuorumAttestation],
    ) -> Result<GovernanceExecutionPermit, GovernanceGateError> {
        let bft_state = quorum_cert.verdict();
        let verdict = self.evaluate_verdict(&bft_state, scope);
        self.authorize_with_verdict(proposal, quorum_cert, verdict, scope, attestations)
    }

    /// Authorizes execution given an explicit `ProposalVerdict` and `QuorumCertificate`,
    /// always verifying the `QuorumCertificate` against `self.validator_set`, rejecting
    /// `ApprovedByBft` for protected scopes, and enforcing Ed25519 human quorum
    /// verification for `RequiresHumanQuorum`.
    pub fn authorize_with_verdict(
        &self,
        proposal: &SelfImprovementProposal,
        quorum_cert: &QuorumCertificate,
        verdict: ProposalVerdict,
        scope: ProposalScope,
        attestations: &[HumanQuorumAttestation],
    ) -> Result<GovernanceExecutionPermit, GovernanceGateError> {
        if proposal.eval_verdict_hash == Digest32::ZERO {
            return Err(GovernanceGateError::ZeroEvalVerdictHash);
        }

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
                    quorum_certificate_hash: *quorum_cert.certificate_hash.as_bytes(),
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
                    quorum_certificate_hash: *quorum_cert.certificate_hash.as_bytes(),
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
                .verify_strict(digest.as_bytes(), &signature)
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

    fn make_proposal() -> SelfImprovementProposal {
        SelfImprovementProposal::new(
            "agent-alpha".into(),
            "Atualização de pesos protegidos após RLVR".into(),
            "bafk2-protected-weights".into(),
            arkhe_core::hash_blake3(b"canonical_rsi_evidence_digest"),
            1770000000,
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
        let proposal = make_proposal();

        // 1. Valid approving QC authorizes Standard scope
        let valid_qc = make_quorum_cert(&vs, &val_keys, proposal.proposal_id, 1, true);
        let permit = gate
            .authorize_execution(&proposal, &valid_qc, ProposalScope::Standard, &[])
            .unwrap();
        assert_eq!(permit.proposal_id, proposal.proposal_id);
        assert_eq!(permit.verdict, ProposalVerdict::ApprovedByBft);
        assert_eq!(permit.bft_certificate_hash, valid_qc.certificate_hash);
        assert_eq!(permit.bft_round, 1);
        assert_eq!(permit.bft_epoch, 1);
        assert!(permit.verified_human_signers.is_empty());

        // 2. Tampered QC signature is rejected
        let mut forged_qc = valid_qc.clone();
        forged_qc.votes[0].signature[0] ^= 0xFF;
        assert!(matches!(
            gate.authorize_execution(&proposal, &forged_qc, ProposalScope::Standard, &[]),
            Err(GovernanceGateError::InvalidQuorumCertificate(_))
        ));

        // 3. QC signed by a different validator set / epoch is rejected
        let (other_vs, other_keys) = make_validator_set("arkhe-main", 2, 4, 1);
        let wrong_epoch_qc =
            make_quorum_cert(&other_vs, &other_keys, proposal.proposal_id, 1, true);
        assert!(matches!(
            gate.authorize_execution(&proposal, &wrong_epoch_qc, ProposalScope::Standard, &[]),
            Err(GovernanceGateError::InvalidQuorumCertificate(
                BftError::EpochMismatch { .. }
            ))
        ));

        // 4. QC bound to a different proposal_id is rejected
        let other_proposal_id = arkhe_core::hash_blake3(b"other-proposal");
        let wrong_prop_qc = make_quorum_cert(&vs, &val_keys, other_proposal_id, 1, true);
        assert_eq!(
            gate.authorize_execution(&proposal, &wrong_prop_qc, ProposalScope::Standard, &[])
                .unwrap_err(),
            GovernanceGateError::CertificateProposalIdMismatch {
                expected: proposal.proposal_id,
                actual: other_proposal_id,
            }
        );

        // 5. Rejecting QC is blocked
        let reject_qc = make_quorum_cert(&vs, &val_keys, proposal.proposal_id, 2, false);
        assert_eq!(
            gate.authorize_execution(&proposal, &reject_qc, ProposalScope::Standard, &[])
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
        let proposal = make_proposal();
        let valid_qc = make_quorum_cert(&vs, &val_keys, proposal.proposal_id, 1, true);

        for scope in [
            ProposalScope::ProtectedWeights,
            ProposalScope::ConstitutionalAmendment,
        ] {
            let err = gate
                .authorize_with_verdict(
                    &proposal,
                    &valid_qc,
                    ProposalVerdict::ApprovedByBft,
                    scope,
                    &[],
                )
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

    fn make_validator_set_and_cert(
        proposal: &SelfImprovementProposal,
        approved: bool,
    ) -> (CanonicalValidatorSet, CanonicalQuorumCertificate) {
        let mut validators = Vec::new();
        let mut signing_keys = Vec::new();
        for i in 0..4u8 {
            let sk = SigningKey::from_bytes(&[0xD0 + i; 32]);
            let id = format!("val_{i}");
            validators.push((id.clone(), sk.verifying_key()));
            signing_keys.push((id, sk));
        }
        let vs = CanonicalValidatorSet::new("arkhe-l4", 1, validators, 1).unwrap();
        let block_id = *proposal.proposal_id.as_bytes();
        let votes: Vec<arkhe_consensus_core::CertifiedVote> = signing_keys[..3]
            .iter()
            .map(|(id, sk)| {
                arkhe_consensus_core::CertifiedVote::new_signed(
                    &vs,
                    id.clone(),
                    1,
                    1,
                    block_id,
                    approved,
                    sk,
                )
                .unwrap()
            })
            .collect();
        let cert = CanonicalQuorumCertificate::seal(&vs, 1, 1, block_id, approved, votes).unwrap();
        (vs, cert)
    }

    #[test]
    fn test_requires_valid_ed25519_human_quorum_attestations_and_qc() {
        let (vs, val_keys) = make_validator_set("arkhe-main", 1, 4, 1);
        let (signers, keys) = make_human_signers(3);
        let gate = GovernanceExecutionGate::new(vs.clone(), signers, 2).unwrap();
        let proposal = make_proposal();
        let valid_qc = make_quorum_cert(&vs, &val_keys, proposal.proposal_id, 1, true);

        // 0 human signatures -> blocked
        assert_eq!(
            gate.authorize_execution(
                &proposal,
                &valid_qc,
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
            gate.authorize_execution(
                &proposal,
                &valid_qc,
                ProposalScope::ConstitutionalAmendment,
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
                &valid_qc,
                ProposalScope::ConstitutionalAmendment,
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
                &valid_qc,
                ProposalScope::ConstitutionalAmendment,
                &[att0.clone(), forged],
            )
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
            .authorize_execution(
                &proposal,
                &valid_qc,
                ProposalScope::ConstitutionalAmendment,
                &[att0.clone(), att1.clone()],
            )
            .unwrap();
        assert_eq!(permit.proposal_id, proposal.proposal_id);
        assert_eq!(permit.verdict, ProposalVerdict::RequiresHumanQuorum);
        assert_eq!(permit.bft_certificate_hash, valid_qc.certificate_hash);
        assert_eq!(
            permit.verified_human_signers,
            vec!["human_0".to_string(), "human_1".to_string()]
        );

        // Canonical arkhe-consensus-core QuorumCertificate also enforces human quorum
        let (canonical_vs, canonical_cert) = make_validator_set_and_cert(&proposal, true);
        assert_eq!(
            gate.authorize_with_certificate(
                &proposal,
                &canonical_cert,
                &canonical_vs,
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
        let canonical_permit = gate
            .authorize_with_certificate(
                &proposal,
                &canonical_cert,
                &canonical_vs,
                ProposalScope::ConstitutionalAmendment,
                &[att0, att1],
            )
            .unwrap();
        assert_eq!(
            canonical_permit.quorum_certificate_hash,
            canonical_cert.certificate_hash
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
        );
        let qc = make_quorum_cert(&vs, &val_keys, zero_prop.proposal_id, 1, true);
        assert_eq!(
            gate.authorize_execution(&zero_prop, &qc, ProposalScope::Standard, &[])
                .unwrap_err(),
            GovernanceGateError::ZeroEvalVerdictHash
        );
    }
}
