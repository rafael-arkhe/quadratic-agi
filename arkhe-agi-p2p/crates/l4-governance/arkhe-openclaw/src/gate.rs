use crate::bft::{BftConsensusSimulator, BftRoundState};
use crate::canonical_hash_domain;
pub use crate::proposal::{
    ProposalScope, ProposalTargetMetadata, ProposalVerdict, ScopeClassificationError,
    ScopeClassifier, SelfImprovementProposal,
};
use crate::registry::{GovernanceRegistry, GovernanceRegistryStore, RegistryError};
use arkhe_core::Digest32;
use ed25519_dalek::{Signature, Signer, SigningKey};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

pub const HUMAN_QUORUM_DOMAIN: &str = "ARKHE:OPENCLAW:HUMAN_QUORUM_ATTESTATION:v2";

#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum GovernanceGateError {
    #[error("Erro no registro de governança: {0}")]
    Registry(#[from] RegistryError),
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

/// Verified authorization receipt emitted only when all BFT, policy-derived scope,
/// active `GovernanceRegistry`, and human-quorum invariants pass.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernanceExecutionPermit {
    pub proposal_id: Digest32,
    pub eval_verdict_hash: Digest32,
    pub registry_epoch: u64,
    pub registry_hash: Digest32,
    pub verdict: ProposalVerdict,
    pub scope: ProposalScope,
    pub verified_human_signers: Vec<String>,
}

/// Fail-closed L4 governance execution gate enforcing signed `GovernanceRegistry` trust roots,
/// policy-derived `ScopeClassifier` validation, BFT consensus, and Ed25519 human quorum
/// canonification for protected proposals (Invariant I-07).
#[derive(Clone, Debug)]
pub struct GovernanceExecutionGate {
    registry_store: GovernanceRegistryStore,
}

impl GovernanceExecutionGate {
    /// Constructs a fail-closed `GovernanceExecutionGate` anchored to a verified genesis
    /// `GovernanceRegistry` snapshot.
    pub fn from_registry(registry: GovernanceRegistry) -> Result<Self, GovernanceGateError> {
        let registry_store = GovernanceRegistryStore::from_genesis(registry)?;
        Ok(Self { registry_store })
    }

    /// Rotates the active `GovernanceRegistry` to a strictly monotonic successor epoch
    /// co-signed by the currently active human committee.
    pub fn rotate_registry(
        &mut self,
        next_registry: GovernanceRegistry,
    ) -> Result<(), GovernanceGateError> {
        self.registry_store.activate(next_registry)?;
        Ok(())
    }

    pub fn active_registry(&self) -> &GovernanceRegistry {
        self.registry_store.active()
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

    /// Authorizes execution directly from a `BftRoundState` and human attestations,
    /// deriving the required scope deterministically via `ScopeClassifier`.
    pub fn authorize_execution(
        &self,
        proposal: &SelfImprovementProposal,
        bft_state: &BftRoundState,
        attestations: &[HumanQuorumAttestation],
    ) -> Result<GovernanceExecutionPermit, GovernanceGateError> {
        let scope = self.validate_proposal(proposal)?;
        let verdict = Self::verdict_for_scope(bft_state, scope);
        self.authorize_with_validated_scope(proposal, verdict, scope, attestations)
    }

    /// Authorizes execution given an explicit `ProposalVerdict`, deriving and validating
    /// proposal scope via `ScopeClassifier`, rejecting `ApprovedByBft` for protected scopes,
    /// and enforcing Ed25519 human quorum verification for `RequiresHumanQuorum`.
    pub fn authorize_with_verdict(
        &self,
        proposal: &SelfImprovementProposal,
        verdict: ProposalVerdict,
        attestations: &[HumanQuorumAttestation],
    ) -> Result<GovernanceExecutionPermit, GovernanceGateError> {
        let scope = self.validate_proposal(proposal)?;
        self.authorize_with_validated_scope(proposal, verdict, scope, attestations)
    }

    fn authorize_with_validated_scope(
        &self,
        proposal: &SelfImprovementProposal,
        verdict: ProposalVerdict,
        scope: ProposalScope,
        attestations: &[HumanQuorumAttestation],
    ) -> Result<GovernanceExecutionPermit, GovernanceGateError> {
        if proposal.eval_verdict_hash == Digest32::ZERO {
            return Err(GovernanceGateError::ZeroEvalVerdictHash);
        }

        let registry = self.active_registry();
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
    use crate::registry::test_helpers::*;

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
        let (registry, _, _) = make_test_genesis_registry();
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

        let err = gate
            .authorize_execution(&sneaky, &BftRoundState::FinalizedCommit, &[])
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
        let (registry, _, _) = make_test_genesis_registry();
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
        assert_eq!(
            gate.authorize_execution(&rogue, &BftRoundState::FinalizedCommit, &[])
                .unwrap_err(),
            GovernanceGateError::UnregisteredProposer("rogue_agent".to_string())
        );

        let mut tampered = make_standard_proposal();
        tampered.new_weights_cid = "bafk2-injected-after-hash".to_string();
        assert_eq!(
            gate.authorize_execution(&tampered, &BftRoundState::FinalizedCommit, &[])
                .unwrap_err(),
            GovernanceGateError::ProposalIdTampered
        );
    }

    #[test]
    fn test_evaluate_verdict_and_rejects_bft_only_for_protected_scopes() {
        let (registry, _, _) = make_test_genesis_registry();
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

        // Standard proposal succeeds on BFT commit without human signatures
        let permit = gate
            .authorize_execution(&std_prop, &BftRoundState::FinalizedCommit, &[])
            .unwrap();
        assert_eq!(permit.scope, ProposalScope::Standard);
        assert_eq!(permit.registry_epoch, 1);

        // Protected weights and constitutional proposals reject ApprovedByBft
        for (prop, expected_scope) in [
            (&weights_prop, ProposalScope::ProtectedWeights),
            (&const_prop, ProposalScope::ConstitutionalAmendment),
        ] {
            assert_eq!(
                gate.authorize_with_verdict(prop, ProposalVerdict::ApprovedByBft, &[])
                    .unwrap_err(),
                GovernanceGateError::BftApprovalInsufficientForProtectedScope {
                    scope: expected_scope,
                    verdict: ProposalVerdict::RequiresHumanQuorum,
                }
            );
        }
    }

    #[test]
    fn test_requires_scope_and_epoch_bound_human_quorum_attestations() {
        let (registry, humans, agents) = make_test_genesis_registry();
        let mut gate = GovernanceExecutionGate::from_registry(registry.clone()).unwrap();
        let proposal = make_constitutional_proposal();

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
            gate.authorize_execution(
                &proposal,
                &BftRoundState::FinalizedCommit,
                &[wrong_scope_att0],
            )
            .unwrap_err(),
            GovernanceGateError::AttestationScopeMismatch {
                signer_id: humans[0].0.clone(),
            }
        );

        // Valid epoch-1 attestations succeed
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
            .authorize_execution(
                &proposal,
                &BftRoundState::FinalizedCommit,
                &[att0.clone(), att1.clone()],
            )
            .unwrap();
        assert_eq!(permit.registry_epoch, 1);
        assert_eq!(permit.scope, ProposalScope::ConstitutionalAmendment);
        assert_eq!(
            permit.verified_human_signers,
            vec!["human_0".to_string(), "human_1".to_string()]
        );

        // Rotate to epoch 2: stale epoch-1 attestations are rejected!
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

        assert_eq!(
            gate.authorize_execution(&proposal, &BftRoundState::FinalizedCommit, &[att0, att1])
                .unwrap_err(),
            GovernanceGateError::AttestationEpochMismatch {
                signer_id: humans[0].0.clone(),
            }
        );
    }
}
