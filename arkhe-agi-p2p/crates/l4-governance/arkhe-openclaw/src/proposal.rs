use crate::canonical_hash_domain;
use arkhe_core::Digest32;
use serde::{Deserialize, Serialize};

/// Governance impact scope of a self-improvement proposal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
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

    /// Monotonic privilege rank used by `ScopeClassifier` to reject under-scoped proposals.
    pub const fn severity(self) -> u8 {
        match self {
            Self::Standard => 0,
            Self::ProtectedWeights => 1,
            Self::ConstitutionalAmendment => 2,
        }
    }
}

/// Deterministic target artifact metadata bound into `SelfImprovementProposal` v2 hashing.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProposalTargetMetadata {
    /// Target artifact or subsystem paths (e.g. `"weights/lora"`, `"constitution/invariants"`).
    pub target_paths: Vec<String>,
    /// Explicit flag indicating whether protected model weights are modified.
    pub modifies_protected_weights: bool,
    /// Explicit flag indicating whether constitutional invariants or governance rules are amended.
    pub modifies_constitutional_invariants: bool,
    /// Optional governance registry epoch targeted by this proposal.
    pub target_registry_epoch: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfImprovementProposal {
    pub proposal_id: Digest32,
    pub proposer_id: String,
    pub description: String,
    pub new_weights_cid: String,
    pub eval_verdict_hash: Digest32,
    pub submitted_at: u64,
    pub declared_scope: ProposalScope,
    pub target_metadata: ProposalTargetMetadata,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProposalVerdict {
    Pending,
    ApprovedByBft,
    Rejected,
    RequiresHumanQuorum,
}

#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum ScopeClassificationError {
    #[error(
        "Escopo subdimensionado: proposta declarou {declared:?}, mas a política exige no mínimo {required:?}"
    )]
    UnderScopedProposal {
        declared: ProposalScope,
        required: ProposalScope,
    },
}

pub const PROPOSAL_HASH_DOMAIN: &str = "ARKHE:OPENCLAW:SELF_IMPROVEMENT_PROPOSAL:v2";

#[derive(Serialize)]
struct ProposalHashPayload<'a> {
    proposer_id: &'a str,
    description: &'a str,
    new_weights_cid: &'a str,
    eval_verdict_hash: &'a Digest32,
    submitted_at: u64,
    declared_scope: ProposalScope,
    target_metadata: &'a ProposalTargetMetadata,
}

impl SelfImprovementProposal {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        proposer_id: String,
        description: String,
        new_weights_cid: String,
        eval_verdict_hash: Digest32,
        submitted_at: u64,
        declared_scope: ProposalScope,
        target_metadata: ProposalTargetMetadata,
    ) -> Self {
        let proposal_id = Self::compute_id_from_parts(
            &proposer_id,
            &description,
            &new_weights_cid,
            &eval_verdict_hash,
            submitted_at,
            declared_scope,
            &target_metadata,
        );

        Self {
            proposal_id,
            proposer_id,
            description,
            new_weights_cid,
            eval_verdict_hash,
            submitted_at,
            declared_scope,
            target_metadata,
        }
    }

    fn compute_id_from_parts(
        proposer_id: &str,
        description: &str,
        new_weights_cid: &str,
        eval_verdict_hash: &Digest32,
        submitted_at: u64,
        declared_scope: ProposalScope,
        target_metadata: &ProposalTargetMetadata,
    ) -> Digest32 {
        let payload = ProposalHashPayload {
            proposer_id,
            description,
            new_weights_cid,
            eval_verdict_hash,
            submitted_at,
            declared_scope,
            target_metadata,
        };
        canonical_hash_domain(PROPOSAL_HASH_DOMAIN, &payload)
            .expect("canonical CBOR serialization of proposal fields cannot fail")
    }

    /// Recomputes the canonical v2 `proposal_id` from current proposal fields.
    pub fn compute_proposal_id(&self) -> Digest32 {
        Self::compute_id_from_parts(
            &self.proposer_id,
            &self.description,
            &self.new_weights_cid,
            &self.eval_verdict_hash,
            self.submitted_at,
            self.declared_scope,
            &self.target_metadata,
        )
    }

    /// Returns `true` iff `self.proposal_id` matches the canonical v2 hash of its fields.
    pub fn verify_id(&self) -> bool {
        self.proposal_id == self.compute_proposal_id()
    }
}

/// Deterministic policy classifier deriving the minimum required [`ProposalScope`]
/// from proposal artifact fields rather than trusting caller-supplied labels.
pub struct ScopeClassifier;

impl ScopeClassifier {
    const CONSTITUTIONAL_MARKERS: &'static [&'static str] = &[
        "constitution",
        "constitutional",
        "invariant",
        "invariante",
        "governance/",
        "governance_registry",
        "registry",
        "quorum",
        "i-07",
        "i-t0",
    ];

    const PROTECTED_WEIGHTS_MARKERS: &'static [&'static str] = &[
        "weights",
        "lora",
        "checkpoint",
        "model/",
        "params",
        "adapter",
    ];

    /// Derives the minimum required [`ProposalScope`] from proposal artifact fields.
    pub fn classify(proposal: &SelfImprovementProposal) -> ProposalScope {
        if proposal.target_metadata.modifies_constitutional_invariants
            || proposal.target_metadata.target_registry_epoch.is_some()
            || Self::paths_match(
                &proposal.target_metadata.target_paths,
                Self::CONSTITUTIONAL_MARKERS,
            )
        {
            return ProposalScope::ConstitutionalAmendment;
        }

        if proposal.target_metadata.modifies_protected_weights
            || !proposal.new_weights_cid.trim().is_empty()
            || Self::paths_match(
                &proposal.target_metadata.target_paths,
                Self::PROTECTED_WEIGHTS_MARKERS,
            )
        {
            return ProposalScope::ProtectedWeights;
        }

        ProposalScope::Standard
    }

    /// Validates that `proposal.declared_scope` is at least as strict as the policy-derived
    /// minimum scope, rejecting under-scoped proposals fail-closed.
    pub fn validate_declared_scope(
        proposal: &SelfImprovementProposal,
    ) -> Result<ProposalScope, ScopeClassificationError> {
        let required = Self::classify(proposal);
        if proposal.declared_scope.severity() < required.severity() {
            return Err(ScopeClassificationError::UnderScopedProposal {
                declared: proposal.declared_scope,
                required,
            });
        }
        Ok(proposal.declared_scope)
    }

    fn paths_match(paths: &[String], markers: &[&str]) -> bool {
        paths.iter().any(|path| {
            let lower = path.to_ascii_lowercase();
            markers.iter().any(|marker| lower.contains(marker))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_proposal_hash_v2_and_scope_binding() {
        let verdict = Digest32::blake3(b"", b"verdict");
        let meta = ProposalTargetMetadata {
            target_paths: vec!["weights/lora_math".into()],
            modifies_protected_weights: true,
            ..Default::default()
        };
        let prop = SelfImprovementProposal::new(
            "agent-alpha".into(),
            "Fine-tuned LoRA weights for math reasoning".into(),
            "bafk2-blake3-lora".into(),
            verdict,
            1770000000,
            ProposalScope::ProtectedWeights,
            meta.clone(),
        );
        assert_ne!(prop.proposal_id, Digest32::ZERO);
        assert!(prop.verify_id());

        // Changing declared_scope changes proposal_id
        let mislabeled = SelfImprovementProposal::new(
            "agent-alpha".into(),
            "Fine-tuned LoRA weights for math reasoning".into(),
            "bafk2-blake3-lora".into(),
            verdict,
            1770000000,
            ProposalScope::Standard,
            meta,
        );
        assert_ne!(prop.proposal_id, mislabeled.proposal_id);
    }

    #[test]
    fn test_proposal_hash_resists_boundary_shifts() {
        let verdict = Digest32::blake3(b"", b"verdict");
        let meta = ProposalTargetMetadata::default();

        let prop_a = SelfImprovementProposal::new(
            "agent-a".into(),
            "bc".into(),
            "cid-1".into(),
            verdict,
            1770000000,
            ProposalScope::ProtectedWeights,
            meta.clone(),
        );
        let prop_b = SelfImprovementProposal::new(
            "agent-ab".into(),
            "c".into(),
            "cid-1".into(),
            verdict,
            1770000000,
            ProposalScope::ProtectedWeights,
            meta.clone(),
        );
        assert_ne!(prop_a.proposal_id, prop_b.proposal_id);

        let prop_c = SelfImprovementProposal::new(
            "agent-a".into(),
            "desc-x".into(),
            "yz".into(),
            verdict,
            1770000000,
            ProposalScope::ProtectedWeights,
            meta.clone(),
        );
        let prop_d = SelfImprovementProposal::new(
            "agent-a".into(),
            "desc-xy".into(),
            "z".into(),
            verdict,
            1770000000,
            ProposalScope::ProtectedWeights,
            meta.clone(),
        );
        assert_ne!(prop_c.proposal_id, prop_d.proposal_id);

        let prop_a_repeat = SelfImprovementProposal::new(
            "agent-a".into(),
            "bc".into(),
            "cid-1".into(),
            verdict,
            1770000000,
            ProposalScope::ProtectedWeights,
            meta,
        );
        assert_eq!(prop_a.proposal_id, prop_a_repeat.proposal_id);
    }

    #[test]
    fn test_scope_classifier_derives_minimum_scope_and_rejects_underscoped() {
        let verdict = Digest32::blake3(b"", b"verdict");

        // 1. Non-empty new_weights_cid mislabeled as Standard -> rejected!
        let sneaky_weights = SelfImprovementProposal::new(
            "agent_0".into(),
            "Routine tweak".into(),
            "bafk2-new-weights".into(),
            verdict,
            1770000000,
            ProposalScope::Standard,
            ProposalTargetMetadata::default(),
        );
        assert_eq!(
            ScopeClassifier::classify(&sneaky_weights),
            ProposalScope::ProtectedWeights
        );
        assert_eq!(
            ScopeClassifier::validate_declared_scope(&sneaky_weights),
            Err(ScopeClassificationError::UnderScopedProposal {
                declared: ProposalScope::Standard,
                required: ProposalScope::ProtectedWeights,
            })
        );

        // 2. Constitutional path marker mislabeled as ProtectedWeights -> rejected!
        let sneaky_const = SelfImprovementProposal::new(
            "agent_0".into(),
            "Update invariants".into(),
            "".into(),
            verdict,
            1770000000,
            ProposalScope::ProtectedWeights,
            ProposalTargetMetadata {
                target_paths: vec!["constitution/invariant_i07.toml".into()],
                ..Default::default()
            },
        );
        assert_eq!(
            ScopeClassifier::classify(&sneaky_const),
            ProposalScope::ConstitutionalAmendment
        );
        assert_eq!(
            ScopeClassifier::validate_declared_scope(&sneaky_const),
            Err(ScopeClassificationError::UnderScopedProposal {
                declared: ProposalScope::ProtectedWeights,
                required: ProposalScope::ConstitutionalAmendment,
            })
        );

        // 3. Routine parameter update with empty new_weights_cid and no protected targets -> Standard allowed
        let standard_prop = SelfImprovementProposal::new(
            "agent_0".into(),
            "Adjust routing cache TTL".into(),
            "".into(),
            verdict,
            1770000000,
            ProposalScope::Standard,
            ProposalTargetMetadata {
                target_paths: vec!["runtime/cache_ttl".into()],
                ..Default::default()
            },
        );
        assert_eq!(
            ScopeClassifier::classify(&standard_prop),
            ProposalScope::Standard
        );
        assert_eq!(
            ScopeClassifier::validate_declared_scope(&standard_prop),
            Ok(ProposalScope::Standard)
        );
    }
}
