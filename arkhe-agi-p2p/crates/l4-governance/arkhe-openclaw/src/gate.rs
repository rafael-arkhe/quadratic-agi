use crate::bft::{BftConsensusSimulator, BftError, BftRoundState, QuorumCertificate, ValidatorSet};
use crate::canonical_hash_domain;
pub use crate::proposal::{
    ProposalScope, ProposalTargetMetadata, ProposalVerdict, ScopeClassificationError,
    ScopeClassifier, SelfImprovementProposal,
};
use crate::registry::{GovernanceRegistry, GovernanceRegistryStore, RegistryError};
use arkhe_core::Digest32;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

pub const HUMAN_QUORUM_DOMAIN: &str = "ARKHE:OPENCLAW:HUMAN_QUORUM_ATTESTATION:v2";

#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum GovernanceGateError {
    #[error("Erro no registro de governança: {0}")]
    Registry(#[from] RegistryError),
    #[error("Conjunto de validadores BFT inválido: {0}")]
    InvalidValidatorSet(BftError),
    #[error("Certificado de quórum BFT inválido: {0}")]
    InvalidQuorumCertificate(BftError),
    #[error("Certificado de quórum referencia proposal_id divergente: esperado {expected:?}, obtido {actual:?}")]
    CertificateProposalIdMismatch {
        expected: Digest32,
        actual: Digest32,
    },
    #[error(
        "A proposta apresenta proposal_id adulterado ou incompatível com os campos canônicos v2"
    )]
    ProposalIdTampered,
    #[error("Proponente não admitido no registro de governança ativo: '{0}'")]
    UnregisteredProposer(String),
    #[error(
        "Escopo subdimensionado: proposta declarou {declared:?}, mas a política exige no mínimo {required:?}"
    )]
    UnderScopedProposal {
        declared: ProposalScope,
        required: ProposalScope,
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
    #[error("Signatário humano não registrado no registro ativo: {0}")]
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
    #[error("Atestado humano do signatário '{signer_id}' referencia chain_id divergente")]
    AttestationChainIdMismatch { signer_id: String },
    #[error("Atestado humano do signatário '{signer_id}' referencia época de registro divergente")]
    AttestationEpochMismatch { signer_id: String },
    #[error("Atestado humano do signatário '{signer_id}' referencia hash de registro divergente")]
    AttestationRegistryHashMismatch { signer_id: String },
    #[error("Atestado humano do signatário '{signer_id}' referencia escopo divergente")]
    AttestationScopeMismatch { signer_id: String },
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
}

impl From<ScopeClassificationError> for GovernanceGateError {
    fn from(err: ScopeClassificationError) -> Self {
        match err {
            ScopeClassificationError::UnderScopedProposal { declared, required } => {
                Self::UnderScopedProposal { declared, required }
            }
        }
    }
}

#[derive(Serialize)]
struct HumanAttestationSigningPayload<'a> {
    chain_id: &'a str,
    registry_epoch: u64,
    registry_hash: &'a Digest32,
    signer_id: &'a str,
    proposal_id: &'a Digest32,
    eval_verdict_hash: &'a Digest32,
    scope: ProposalScope,
    approved: bool,
    signed_at: u64,
}

/// Cryptographically signed Ed25519 human quorum attestation bound to a proposal,
/// its policy-classified `ProposalScope`, its evaluation digest, and the active
/// `GovernanceRegistry` epoch/hash.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HumanQuorumAttestation {
    pub chain_id: String,
    pub registry_epoch: u64,
    pub registry_hash: Digest32,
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
            chain_id: &self.chain_id,
            registry_epoch: self.registry_epoch,
            registry_hash: &self.registry_hash,
            signer_id: &self.signer_id,
            proposal_id: &self.proposal_id,
            eval_verdict_hash: &self.eval_verdict_hash,
            scope: self.scope,
            approved: self.approved,
            signed_at: self.signed_at,
        };
        canonical_hash_domain(HUMAN_QUORUM_DOMAIN, &payload)
            .map_err(GovernanceGateError::SerializationError)
    }

    /// Creates a new Ed25519-signed human quorum attestation bound to `registry`, `proposal`,
    /// and its policy-validated `scope`.
    #[allow(clippy::too_many_arguments)]
    pub fn new_signed(
        registry: &GovernanceRegistry,
        signer_id: String,
        proposal: &SelfImprovementProposal,
        scope: ProposalScope,
        approved: bool,
        signed_at: u64,
        signing_key: &SigningKey,
    ) -> Result<Self, GovernanceGateError> {
        let mut att = Self {
            chain_id: registry.chain_id.clone(),
            registry_epoch: registry.epoch,
            registry_hash: registry.registry_hash,
            signer_id,
            proposal_id: proposal.proposal_id,
            eval_verdict_hash: proposal.eval_verdict_hash,
            scope,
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

/// Verified authorization receipt emitted only when a valid BFT `QuorumCertificate`,
/// policy-derived `ScopeClassifier`, active `GovernanceRegistry`, and (when required by scope)
/// Ed25519 human-quorum invariants pass.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernanceExecutionPermit {
    pub proposal_id: Digest32,
    pub eval_verdict_hash: Digest32,
    pub registry_epoch: u64,
    pub registry_hash: Digest32,
    pub verdict: ProposalVerdict,
    pub scope: ProposalScope,
    pub bft_certificate_hash: Digest32,
    pub bft_round: u64,
    pub bft_epoch: u64,
    pub verified_human_signers: Vec<String>,
}

/// Fail-closed L4 governance execution gate enforcing signed `GovernanceRegistry` trust roots,
/// verified BFT `QuorumCertificate`s bound to the active registry's validator set, policy-derived
/// `ScopeClassifier` validation, and Ed25519 human quorum canonification for protected proposals
/// (Invariant I-07).
#[derive(Clone, Debug)]
pub struct GovernanceExecutionGate {
    registry_store: GovernanceRegistryStore,
    validator_set: ValidatorSet,
}

impl GovernanceExecutionGate {
    fn validator_set_from_registry(
        registry: &GovernanceRegistry,
        byzantine_nodes: usize,
    ) -> Result<ValidatorSet, GovernanceGateError> {
        let mut validators = Vec::with_capacity(registry.admitted_agents.len());
        for (agent_id, key_bytes) in &registry.admitted_agents {
            let vk = VerifyingKey::from_bytes(key_bytes).map_err(|_| {
                GovernanceGateError::InvalidValidatorSet(BftError::InvalidVerifyingKey {
                    voter_id: agent_id.clone(),
                })
            })?;
            validators.push((agent_id.clone(), vk));
        }
        ValidatorSet::new(
            registry.chain_id.clone(),
            registry.epoch,
            validators,
            byzantine_nodes,
        )
        .map_err(GovernanceGateError::InvalidValidatorSet)
    }

    /// Constructs a fail-closed `GovernanceExecutionGate` anchored to a verified genesis
    /// `GovernanceRegistry` snapshot, deriving the BFT `ValidatorSet` with maximum safe
    /// Byzantine tolerance `f = (n - 1) / 3`.
    pub fn from_registry(registry: GovernanceRegistry) -> Result<Self, GovernanceGateError> {
        let byzantine_nodes = registry.admitted_agents.len().saturating_sub(1) / 3;
        Self::from_registry_with_byzantine_nodes(registry, byzantine_nodes)
    }

    /// Constructs a fail-closed `GovernanceExecutionGate` anchored to a verified genesis
    /// `GovernanceRegistry` snapshot with an explicit BFT `byzantine_nodes` bound.
    pub fn from_registry_with_byzantine_nodes(
        registry: GovernanceRegistry,
        byzantine_nodes: usize,
    ) -> Result<Self, GovernanceGateError> {
        let registry_store = GovernanceRegistryStore::from_genesis(registry)?;
        let validator_set =
            Self::validator_set_from_registry(registry_store.active(), byzantine_nodes)?;
        Ok(Self {
            registry_store,
            validator_set,
        })
    }

    /// Rotates the active `GovernanceRegistry` and BFT `ValidatorSet` to a strictly monotonic
    /// successor epoch co-signed by the currently active human committee.
    pub fn rotate_registry(
        &mut self,
        next_registry: GovernanceRegistry,
    ) -> Result<(), GovernanceGateError> {
        let byzantine_nodes = next_registry.admitted_agents.len().saturating_sub(1) / 3;
        self.rotate_registry_with_byzantine_nodes(next_registry, byzantine_nodes)
    }

    /// Rotates the active `GovernanceRegistry` and BFT `ValidatorSet` with an explicit
    /// `byzantine_nodes` bound.
    pub fn rotate_registry_with_byzantine_nodes(
        &mut self,
        next_registry: GovernanceRegistry,
        byzantine_nodes: usize,
    ) -> Result<(), GovernanceGateError> {
        let next_validator_set =
            Self::validator_set_from_registry(&next_registry, byzantine_nodes)?;
        self.registry_store.activate(next_registry)?;
        self.validator_set = next_validator_set;
        Ok(())
    }

    pub fn active_registry(&self) -> &GovernanceRegistry {
        self.registry_store.active()
    }

    pub fn validator_set(&self) -> &ValidatorSet {
        &self.validator_set
    }

    pub fn human_quorum_threshold(&self) -> usize {
        self.active_registry().human_quorum_threshold as usize
    }

    pub fn human_signer_count(&self) -> usize {
        self.active_registry().human_signers.len()
    }

    /// Validates proposal hash integrity, proposer admission in the active registry,
    /// and policy-derived scope classification.
    pub fn validate_proposal(
        &self,
        proposal: &SelfImprovementProposal,
    ) -> Result<ProposalScope, GovernanceGateError> {
        if !proposal.verify_id() {
            return Err(GovernanceGateError::ProposalIdTampered);
        }
        if !self
            .active_registry()
            .is_agent_admitted(&proposal.proposer_id)
        {
            return Err(GovernanceGateError::UnregisteredProposer(
                proposal.proposer_id.clone(),
            ));
        }
        let scope = ScopeClassifier::validate_declared_scope(proposal)?;
        Ok(scope)
    }

    /// Maps a BFT consensus round state and policy-classified proposal to a `ProposalVerdict`.
    ///
    /// Protected weights and constitutional amendments always map `FinalizedCommit`
    /// to `ProposalVerdict::RequiresHumanQuorum`, never `ApprovedByBft`.
    pub fn evaluate_verdict(
        &self,
        proposal: &SelfImprovementProposal,
        bft_state: &BftRoundState,
    ) -> Result<ProposalVerdict, GovernanceGateError> {
        let scope = self.validate_proposal(proposal)?;
        Ok(Self::verdict_for_scope(bft_state, scope))
    }

    fn verdict_for_scope(bft_state: &BftRoundState, scope: ProposalScope) -> ProposalVerdict {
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
    ) -> Result<ProposalVerdict, GovernanceGateError> {
        let state = bft.evaluate_proposal(&proposal.proposal_id, round);
        self.evaluate_verdict(proposal, &state)
    }

    /// Authorizes execution ONLY with a cryptographically verified `QuorumCertificate`
    /// bound to `self.validator_set` and `proposal.proposal_id`, deriving the required
    /// scope deterministically via `ScopeClassifier`.
    ///
    /// - `ProposalScope::Standard` requires a verified approving `QuorumCertificate`.
    /// - `ProposalScope::ProtectedWeights` and `ProposalScope::ConstitutionalAmendment`
    ///   require BOTH a verified approving `QuorumCertificate` AND a verified Ed25519
    ///   human quorum (`verify_human_quorum`) bound to the active `GovernanceRegistry`.
    pub fn authorize_execution(
        &self,
        proposal: &SelfImprovementProposal,
        quorum_cert: &QuorumCertificate,
        attestations: &[HumanQuorumAttestation],
    ) -> Result<GovernanceExecutionPermit, GovernanceGateError> {
        let scope = self.validate_proposal(proposal)?;
        let bft_state = quorum_cert.verdict();
        let verdict = Self::verdict_for_scope(&bft_state, scope);
        self.authorize_with_validated_scope(proposal, quorum_cert, verdict, scope, attestations)
    }

    /// Authorizes execution given an explicit `ProposalVerdict` and `QuorumCertificate`,
    /// always deriving and validating proposal scope via `ScopeClassifier`, verifying the
    /// `QuorumCertificate` against `self.validator_set`, rejecting `ApprovedByBft` for
    /// protected scopes, and enforcing Ed25519 human quorum verification for `RequiresHumanQuorum`.
    pub fn authorize_with_verdict(
        &self,
        proposal: &SelfImprovementProposal,
        quorum_cert: &QuorumCertificate,
        verdict: ProposalVerdict,
        attestations: &[HumanQuorumAttestation],
    ) -> Result<GovernanceExecutionPermit, GovernanceGateError> {
        let scope = self.validate_proposal(proposal)?;
        self.authorize_with_validated_scope(proposal, quorum_cert, verdict, scope, attestations)
    }

    fn authorize_with_validated_scope(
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

        let registry = self.active_registry();

        // Always verify the BFT QuorumCertificate against the active registry's ValidatorSet.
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
                    registry_epoch: registry.epoch,
                    registry_hash: registry.registry_hash,
                    verdict,
                    scope,
                    bft_certificate_hash: quorum_cert.certificate_hash,
                    bft_round: quorum_cert.round,
                    bft_epoch: quorum_cert.epoch,
                    verified_human_signers: Vec::new(),
                })
            }
            ProposalVerdict::RequiresHumanQuorum => {
                let verified_human_signers =
                    self.verify_human_quorum(proposal, scope, attestations)?;
                Ok(GovernanceExecutionPermit {
                    proposal_id: proposal.proposal_id,
                    eval_verdict_hash: proposal.eval_verdict_hash,
                    registry_epoch: registry.epoch,
                    registry_hash: registry.registry_hash,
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
        required_scope: ProposalScope,
        attestations: &[HumanQuorumAttestation],
    ) -> Result<Vec<String>, GovernanceGateError> {
        let registry = self.active_registry();
        let mut seen_signers: HashSet<String> = HashSet::new();
        let mut verified_signers: Vec<String> = Vec::new();

        for att in attestations {
            let verifying_key = registry
                .human_verifying_key(&att.signer_id)
                .ok_or_else(|| {
                    GovernanceGateError::UnregisteredHumanSigner(att.signer_id.clone())
                })?;

            if !seen_signers.insert(att.signer_id.clone()) {
                return Err(GovernanceGateError::DuplicateHumanSigner(
                    att.signer_id.clone(),
                ));
            }

            if att.chain_id != registry.chain_id {
                return Err(GovernanceGateError::AttestationChainIdMismatch {
                    signer_id: att.signer_id.clone(),
                });
            }

            if att.registry_epoch != registry.epoch {
                return Err(GovernanceGateError::AttestationEpochMismatch {
                    signer_id: att.signer_id.clone(),
                });
            }

            if att.registry_hash != registry.registry_hash {
                return Err(GovernanceGateError::AttestationRegistryHashMismatch {
                    signer_id: att.signer_id.clone(),
                });
            }

            if att.scope != required_scope {
                return Err(GovernanceGateError::AttestationScopeMismatch {
                    signer_id: att.signer_id.clone(),
                });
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
                .verify_strict(&digest.0, &signature)
                .map_err(|_| GovernanceGateError::InvalidSignature {
                    signer_id: att.signer_id.clone(),
                })?;

            verified_signers.push(att.signer_id.clone());
        }

        let threshold = self.human_quorum_threshold();
        if verified_signers.len() < threshold {
            return Err(GovernanceGateError::HumanQuorumRequired {
                verdict: ProposalVerdict::RequiresHumanQuorum,
                verified: verified_signers.len(),
                required: threshold,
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
    use crate::registry::test_helpers::*;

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

    fn make_standard_proposal() -> SelfImprovementProposal {
        SelfImprovementProposal::new(
            "agent_0".into(),
            "Ajuste rotineiro de cache de inferência".into(),
            "".into(),
            Digest32::blake3(b"", b"standard_eval_digest"),
            1770000000,
            ProposalScope::Standard,
            ProposalTargetMetadata {
                target_paths: vec!["runtime/cache".into()],
                ..Default::default()
            },
        )
    }

    fn make_protected_weights_proposal() -> SelfImprovementProposal {
        SelfImprovementProposal::new(
            "agent_0".into(),
            "Atualização de pesos protegidos após RLVR".into(),
            "bafk2-protected-weights".into(),
            Digest32::blake3(b"", b"canonical_rsi_evidence_digest"),
            1770000000,
            ProposalScope::ProtectedWeights,
            ProposalTargetMetadata {
                target_paths: vec!["weights/lora_v2".into()],
                modifies_protected_weights: true,
                ..Default::default()
            },
        )
    }

    fn make_constitutional_proposal() -> SelfImprovementProposal {
        SelfImprovementProposal::new(
            "agent_0".into(),
            "Emenda de política de quórum I-07".into(),
            "".into(),
            Digest32::blake3(b"", b"constitutional_eval_digest"),
            1770000000,
            ProposalScope::ConstitutionalAmendment,
            ProposalTargetMetadata {
                target_paths: vec!["constitution/invariant_i07".into()],
                modifies_constitutional_invariants: true,
                ..Default::default()
            },
        )
    }

    #[test]
    fn test_rejects_mislabeled_protected_weights_proposal_as_standard() {
        let (registry, _, agents) = make_test_genesis_registry();
        let gate = GovernanceExecutionGate::from_registry(registry).unwrap();

        let sneaky = SelfImprovementProposal::new(
            "agent_0".into(),
            "Atualização aparentemente rotineira".into(),
            "bafk2-sneaky-weights".into(),
            Digest32::blake3(b"", b"eval"),
            1770000000,
            ProposalScope::Standard,
            ProposalTargetMetadata::default(),
        );
        let valid_qc = make_quorum_cert(gate.validator_set(), &agents, sneaky.proposal_id, 1, true);

        let err = gate
            .authorize_execution(&sneaky, &valid_qc, &[])
            .unwrap_err();
        assert_eq!(
            err,
            GovernanceGateError::UnderScopedProposal {
                declared: ProposalScope::Standard,
                required: ProposalScope::ProtectedWeights,
            }
        );
    }

    #[test]
    fn test_rejects_unregistered_proposer_and_tampered_proposal_id() {
        let (registry, _, agents) = make_test_genesis_registry();
        let gate = GovernanceExecutionGate::from_registry(registry).unwrap();

        let rogue = SelfImprovementProposal::new(
            "rogue_agent".into(),
            "Ajuste rotineiro".into(),
            "".into(),
            Digest32::blake3(b"", b"eval"),
            1770000000,
            ProposalScope::Standard,
            ProposalTargetMetadata::default(),
        );
        let rogue_qc = make_quorum_cert(gate.validator_set(), &agents, rogue.proposal_id, 1, true);
        assert_eq!(
            gate.authorize_execution(&rogue, &rogue_qc, &[])
                .unwrap_err(),
            GovernanceGateError::UnregisteredProposer("rogue_agent".to_string())
        );

        let mut tampered = make_standard_proposal();
        let tampered_qc =
            make_quorum_cert(gate.validator_set(), &agents, tampered.proposal_id, 1, true);
        tampered.new_weights_cid = "bafk2-injected-after-hash".to_string();
        assert_eq!(
            gate.authorize_execution(&tampered, &tampered_qc, &[])
                .unwrap_err(),
            GovernanceGateError::ProposalIdTampered
        );
    }

    #[test]
    fn test_standard_scope_requires_verified_quorum_certificate() {
        let (registry, humans, agents) = make_test_genesis_registry();
        let gate = GovernanceExecutionGate::from_registry(registry.clone()).unwrap();
        let proposal = make_standard_proposal();

        // 1. Valid approving QC authorizes Standard scope
        let valid_qc =
            make_quorum_cert(gate.validator_set(), &agents, proposal.proposal_id, 1, true);
        let permit = gate.authorize_execution(&proposal, &valid_qc, &[]).unwrap();
        assert_eq!(permit.proposal_id, proposal.proposal_id);
        assert_eq!(permit.verdict, ProposalVerdict::ApprovedByBft);
        assert_eq!(permit.scope, ProposalScope::Standard);
        assert_eq!(permit.registry_epoch, 1);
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

        // 3. QC signed for a different epoch is rejected
        let co_signers: Vec<(&str, &SigningKey)> = humans[..2]
            .iter()
            .map(|(id, sk)| (id.as_str(), sk))
            .collect();
        let epoch2 = GovernanceRegistry::new_signed_successor(
            &registry,
            2,
            2,
            humans
                .iter()
                .map(|(id, sk)| (id.clone(), sk.verifying_key())),
            agents
                .iter()
                .map(|(id, sk)| (id.clone(), sk.verifying_key())),
            vec![TEST_RSI_PUBKEY_EPOCH_2.to_string()],
            &co_signers,
        )
        .unwrap();
        let other_gate = GovernanceExecutionGate::from_registry(registry).unwrap();
        let mut rotated_gate = other_gate;
        rotated_gate.rotate_registry(epoch2).unwrap();
        let wrong_epoch_qc = make_quorum_cert(
            rotated_gate.validator_set(),
            &agents,
            proposal.proposal_id,
            1,
            true,
        );
        assert!(matches!(
            gate.authorize_execution(&proposal, &wrong_epoch_qc, &[]),
            Err(GovernanceGateError::InvalidQuorumCertificate(
                BftError::EpochMismatch { .. }
            ))
        ));

        // 4. QC bound to a different proposal_id is rejected
        let other_proposal_id = Digest32::blake3(b"", b"other-proposal");
        let wrong_prop_qc =
            make_quorum_cert(gate.validator_set(), &agents, other_proposal_id, 1, true);
        assert_eq!(
            gate.authorize_execution(&proposal, &wrong_prop_qc, &[])
                .unwrap_err(),
            GovernanceGateError::CertificateProposalIdMismatch {
                expected: proposal.proposal_id,
                actual: other_proposal_id,
            }
        );

        // 5. Rejecting QC is blocked
        let reject_qc = make_quorum_cert(
            gate.validator_set(),
            &agents,
            proposal.proposal_id,
            2,
            false,
        );
        assert_eq!(
            gate.authorize_execution(&proposal, &reject_qc, &[])
                .unwrap_err(),
            GovernanceGateError::ProposalNotApproved {
                verdict: ProposalVerdict::Rejected,
            }
        );
    }

    #[test]
    fn test_evaluate_verdict_and_rejects_bft_only_for_protected_scopes() {
        let (registry, _, agents) = make_test_genesis_registry();
        let gate = GovernanceExecutionGate::from_registry(registry).unwrap();

        let std_prop = make_standard_proposal();
        let weights_prop = make_protected_weights_proposal();
        let const_prop = make_constitutional_proposal();

        assert_eq!(
            gate.evaluate_verdict(&std_prop, &BftRoundState::FinalizedCommit)
                .unwrap(),
            ProposalVerdict::ApprovedByBft
        );
        assert_eq!(
            gate.evaluate_verdict(&weights_prop, &BftRoundState::FinalizedCommit)
                .unwrap(),
            ProposalVerdict::RequiresHumanQuorum
        );
        assert_eq!(
            gate.evaluate_verdict(&const_prop, &BftRoundState::FinalizedCommit)
                .unwrap(),
            ProposalVerdict::RequiresHumanQuorum
        );

        // Protected weights and constitutional proposals reject ApprovedByBft even with valid QC
        for (prop, expected_scope) in [
            (&weights_prop, ProposalScope::ProtectedWeights),
            (&const_prop, ProposalScope::ConstitutionalAmendment),
        ] {
            let valid_qc =
                make_quorum_cert(gate.validator_set(), &agents, prop.proposal_id, 1, true);
            assert_eq!(
                gate.authorize_with_verdict(prop, &valid_qc, ProposalVerdict::ApprovedByBft, &[])
                    .unwrap_err(),
                GovernanceGateError::BftApprovalInsufficientForProtectedScope {
                    scope: expected_scope,
                    verdict: ProposalVerdict::RequiresHumanQuorum,
                }
            );
        }
    }

    #[test]
    fn test_requires_scope_and_epoch_bound_human_quorum_attestations_and_qc() {
        let (registry, humans, agents) = make_test_genesis_registry();
        let mut gate = GovernanceExecutionGate::from_registry(registry.clone()).unwrap();
        let proposal = make_constitutional_proposal();
        let valid_qc =
            make_quorum_cert(gate.validator_set(), &agents, proposal.proposal_id, 1, true);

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

        // Attestation signed with wrong scope is rejected
        let wrong_scope_att0 = HumanQuorumAttestation::new_signed(
            &registry,
            humans[0].0.clone(),
            &proposal,
            ProposalScope::ProtectedWeights,
            true,
            1770000010,
            &humans[0].1,
        )
        .unwrap();
        assert_eq!(
            gate.authorize_execution(&proposal, &valid_qc, &[wrong_scope_att0])
                .unwrap_err(),
            GovernanceGateError::AttestationScopeMismatch {
                signer_id: humans[0].0.clone(),
            }
        );

        // 1 valid human signature -> still blocked
        let att0 = HumanQuorumAttestation::new_signed(
            &registry,
            humans[0].0.clone(),
            &proposal,
            ProposalScope::ConstitutionalAmendment,
            true,
            1770000010,
            &humans[0].1,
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
            GovernanceGateError::DuplicateHumanSigner(humans[0].0.clone())
        );

        // 2 distinct valid epoch-1 human signatures + valid QC -> authorized!
        let att1 = HumanQuorumAttestation::new_signed(
            &registry,
            humans[1].0.clone(),
            &proposal,
            ProposalScope::ConstitutionalAmendment,
            true,
            1770000011,
            &humans[1].1,
        )
        .unwrap();
        let permit = gate
            .authorize_execution(&proposal, &valid_qc, &[att0.clone(), att1.clone()])
            .unwrap();
        assert_eq!(permit.proposal_id, proposal.proposal_id);
        assert_eq!(permit.verdict, ProposalVerdict::RequiresHumanQuorum);
        assert_eq!(permit.registry_epoch, 1);
        assert_eq!(permit.scope, ProposalScope::ConstitutionalAmendment);
        assert_eq!(permit.bft_certificate_hash, valid_qc.certificate_hash);
        assert_eq!(
            permit.verified_human_signers,
            vec!["human_0".to_string(), "human_1".to_string()]
        );

        // Rotate to epoch 2: stale epoch-1 attestations are rejected even with a fresh epoch-2 QC!
        let co_signers: Vec<(&str, &SigningKey)> = humans[..2]
            .iter()
            .map(|(id, sk)| (id.as_str(), sk))
            .collect();
        let epoch2 = GovernanceRegistry::new_signed_successor(
            &registry,
            2,
            2,
            humans
                .iter()
                .map(|(id, sk)| (id.clone(), sk.verifying_key())),
            agents
                .iter()
                .map(|(id, sk)| (id.clone(), sk.verifying_key())),
            vec![TEST_RSI_PUBKEY_EPOCH_2.to_string()],
            &co_signers,
        )
        .unwrap();
        gate.rotate_registry(epoch2).unwrap();
        let epoch2_qc =
            make_quorum_cert(gate.validator_set(), &agents, proposal.proposal_id, 1, true);

        assert_eq!(
            gate.authorize_execution(&proposal, &epoch2_qc, &[att0, att1])
                .unwrap_err(),
            GovernanceGateError::AttestationEpochMismatch {
                signer_id: humans[0].0.clone(),
            }
        );
    }

    #[test]
    fn test_rejects_zero_eval_verdict_hash() {
        let (registry, _, agents) = make_test_genesis_registry();
        let gate = GovernanceExecutionGate::from_registry(registry).unwrap();

        let zero_prop = SelfImprovementProposal::new(
            "agent_0".into(),
            "Proposta sem resumo de evidência".into(),
            "".into(),
            Digest32::ZERO,
            1770000000,
            ProposalScope::Standard,
            ProposalTargetMetadata::default(),
        );
        let qc = make_quorum_cert(
            gate.validator_set(),
            &agents,
            zero_prop.proposal_id,
            1,
            true,
        );
        assert_eq!(
            gate.authorize_execution(&zero_prop, &qc, &[]).unwrap_err(),
            GovernanceGateError::ZeroEvalVerdictHash
        );
    }
}
