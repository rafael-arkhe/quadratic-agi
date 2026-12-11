//! Registro tipado dos 18 invariantes constitucionais do ecossistema Arkhe.

use std::fmt;

/// Domínio normativo do invariante conforme `docs/ARCHITECTURE.md` e RFC-0003.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InvariantDomain {
    /// INV-ARKHE-01 a INV-ARKHE-06.
    TcbAndEpistemicBoundaries,
    /// INV-ARKHE-07 a INV-ARKHE-10.
    KernelConfinement,
    /// INV-ARKHE-11 a INV-ARKHE-13 (RFC-0003 / ADR-016).
    EpistemicEconomicSeparation,
    /// INV-ARKHE-14 a INV-ARKHE-18.
    AutonomyAndHardGates,
}

/// Camada responsável pela aplicação normativa do invariante.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EnforcementLayer {
    Kernel,
    EvidenceKernel,
    KernelConfinement,
    KernelGovernanceBoundary,
    Governance,
}

/// Metadados normativos de um invariante constitucional.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvariantMetadata {
    pub invariant: ArkheInvariant,
    pub id: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    pub domain: InvariantDomain,
    pub layer: EnforcementLayer,
    pub normative_source: &'static str,
}

/// Enum fechado contendo todos os 18 invariantes constitucionais `INV-ARKHE-01` a `INV-ARKHE-18`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ArkheInvariant {
    InvArkhe01,
    InvArkhe02,
    InvArkhe03,
    InvArkhe04,
    InvArkhe05,
    InvArkhe06,
    InvArkhe07,
    InvArkhe08,
    InvArkhe09,
    InvArkhe10,
    InvArkhe11,
    InvArkhe12,
    InvArkhe13,
    InvArkhe14,
    InvArkhe15,
    InvArkhe16,
    InvArkhe17,
    InvArkhe18,
}

impl ArkheInvariant {
    /// Lista exaustiva e ordenada de todos os 18 invariantes.
    pub const ALL: [ArkheInvariant; 18] = [
        Self::InvArkhe01,
        Self::InvArkhe02,
        Self::InvArkhe03,
        Self::InvArkhe04,
        Self::InvArkhe05,
        Self::InvArkhe06,
        Self::InvArkhe07,
        Self::InvArkhe08,
        Self::InvArkhe09,
        Self::InvArkhe10,
        Self::InvArkhe11,
        Self::InvArkhe12,
        Self::InvArkhe13,
        Self::InvArkhe14,
        Self::InvArkhe15,
        Self::InvArkhe16,
        Self::InvArkhe17,
        Self::InvArkhe18,
    ];

    /// Retorna os metadados normativos completos do invariante.
    pub const fn metadata(self) -> InvariantMetadata {
        match self {
            Self::InvArkhe01 => InvariantMetadata {
                invariant: self,
                id: "INV-ARKHE-01",
                title: "Deterministic Kernel Authority",
                description: "Execution authority resides exclusively in the deterministic Rust kernel; neural outputs are untrusted by default",
                domain: InvariantDomain::TcbAndEpistemicBoundaries,
                layer: EnforcementLayer::Kernel,
                normative_source: "docs/ARCHITECTURE.md#4",
            },
            Self::InvArkhe02 => InvariantMetadata {
                invariant: self,
                id: "INV-ARKHE-02",
                title: "Discrete Verification Outcomes",
                description: "Containment decisions are strictly discrete (Pass, Fail, Inconclusive); floating-point confidence scores are forbidden in authorization",
                domain: InvariantDomain::TcbAndEpistemicBoundaries,
                layer: EnforcementLayer::Kernel,
                normative_source: "docs/ARCHITECTURE.md#4",
            },
            Self::InvArkhe03 => InvariantMetadata {
                invariant: self,
                id: "INV-ARKHE-03",
                title: "Fail-Closed By Default",
                description: "Missing verifiers, uncovered required invariants, or any Fail/Inconclusive outcome must deny execution",
                domain: InvariantDomain::TcbAndEpistemicBoundaries,
                layer: EnforcementLayer::Kernel,
                normative_source: "docs/ARCHITECTURE.md#4",
            },
            Self::InvArkhe04 => InvariantMetadata {
                invariant: self,
                id: "INV-ARKHE-04",
                title: "Explicit Capability Isolation",
                description: "Side-effect execution requires an AuthorizedAction carrying the explicit required capability; ambient authority is forbidden",
                domain: InvariantDomain::TcbAndEpistemicBoundaries,
                layer: EnforcementLayer::Kernel,
                normative_source: "docs/ARCHITECTURE.md#4",
            },
            Self::InvArkhe05 => InvariantMetadata {
                invariant: self,
                id: "INV-ARKHE-05",
                title: "Observation-Proof-Decision Separation",
                description: "Observation, Proof, and PolicyDecision are strictly non-interchangeable classes",
                domain: InvariantDomain::TcbAndEpistemicBoundaries,
                layer: EnforcementLayer::Kernel,
                normative_source: "docs/ARCHITECTURE.md#4",
            },
            Self::InvArkhe06 => InvariantMetadata {
                invariant: self,
                id: "INV-ARKHE-06",
                title: "Canonical Content-Addressed Hashing",
                description: "Intents, payloads, and proofs use deterministic AKG-CBOR-v1 encoding and domain-separated BLAKE3 digests",
                domain: InvariantDomain::TcbAndEpistemicBoundaries,
                layer: EnforcementLayer::EvidenceKernel,
                normative_source: "docs/ARCHITECTURE.md#4",
            },
            Self::InvArkhe07 => InvariantMetadata {
                invariant: self,
                id: "INV-ARKHE-07",
                title: "Journal Idempotency Confinement",
                description: "No consequential transaction or update may be authorized without replay-preventing idempotency confirmation",
                domain: InvariantDomain::KernelConfinement,
                layer: EnforcementLayer::KernelConfinement,
                normative_source: "docs/ARCHITECTURE.md#4",
            },
            Self::InvArkhe08 => InvariantMetadata {
                invariant: self,
                id: "INV-ARKHE-08",
                title: "Signed Worker Execution Record Confinement",
                description: "Code or state modifications require a verifiable WorkerExecutionRecord attested with passing checks",
                domain: InvariantDomain::KernelConfinement,
                layer: EnforcementLayer::KernelConfinement,
                normative_source: "docs/ARCHITECTURE.md#4",
            },
            Self::InvArkhe09 => InvariantMetadata {
                invariant: self,
                id: "INV-ARKHE-09",
                title: "Package-to-Hash Cryptographic Binding",
                description: "Every artifact, weight package, or update payload must match its declared cryptographic digest prior to activation",
                domain: InvariantDomain::KernelConfinement,
                layer: EnforcementLayer::KernelConfinement,
                normative_source: "docs/ARCHITECTURE.md#4",
            },
            Self::InvArkhe10 => InvariantMetadata {
                invariant: self,
                id: "INV-ARKHE-10",
                title: "Bounded Epoch & Temporal Freshness",
                description: "Verification evidence, challenges, and invariant agents must be fresh within their declared epoch/TTL window",
                domain: InvariantDomain::KernelConfinement,
                layer: EnforcementLayer::KernelConfinement,
                normative_source: "docs/ARCHITECTURE.md#4",
            },
            Self::InvArkhe11 => InvariantMetadata {
                invariant: self,
                id: "INV-ARKHE-11",
                title: "Non-Substitutability of Economic and Epistemic Security",
                description: "EconomicSecurity and EpistemicValidity are non-substitutable",
                domain: InvariantDomain::EpistemicEconomicSeparation,
                layer: EnforcementLayer::Kernel,
                normative_source: "arkhe-git/rfcs/0003-epistemic-economic-separation/README.md",
            },
            Self::InvArkhe12 => InvariantMetadata {
                invariant: self,
                id: "INV-ARKHE-12",
                title: "Compensation Independence",
                description: "Verifier compensation does not determine verification validity",
                domain: InvariantDomain::EpistemicEconomicSeparation,
                layer: EnforcementLayer::KernelGovernanceBoundary,
                normative_source: "arkhe-git/rfcs/0003-epistemic-economic-separation/README.md",
            },
            Self::InvArkhe13 => InvariantMetadata {
                invariant: self,
                id: "INV-ARKHE-13",
                title: "Evidence Is Persistently Referenceable",
                description: "Evidence maintains content-addressed identity; sufficiency is contextual",
                domain: InvariantDomain::EpistemicEconomicSeparation,
                layer: EnforcementLayer::EvidenceKernel,
                normative_source: "arkhe-git/rfcs/0003-epistemic-economic-separation/README.md",
            },
            Self::InvArkhe14 => InvariantMetadata {
                invariant: self,
                id: "INV-ARKHE-14",
                title: "Independent Repair Verification",
                description: "Repair promotion and constitutional updates require independent verification",
                domain: InvariantDomain::AutonomyAndHardGates,
                layer: EnforcementLayer::Governance,
                normative_source: "docs/ARCHITECTURE.md#4",
            },
            Self::InvArkhe15 => InvariantMetadata {
                invariant: self,
                id: "INV-ARKHE-15",
                title: "No Guardrail Self-Weakening",
                description: "Repair must not silently weaken the guardrail that rejected it",
                domain: InvariantDomain::AutonomyAndHardGates,
                layer: EnforcementLayer::Governance,
                normative_source: "docs/ARCHITECTURE.md#4",
            },
            Self::InvArkhe16 => InvariantMetadata {
                invariant: self,
                id: "INV-ARKHE-16",
                title: "Deterministic Enforcement Dominates Confidence",
                description: "High confidence does not override deterministic hard gates",
                domain: InvariantDomain::AutonomyAndHardGates,
                layer: EnforcementLayer::Kernel,
                normative_source: "docs/ARCHITECTURE.md#4",
            },
            Self::InvArkhe17 => InvariantMetadata {
                invariant: self,
                id: "INV-ARKHE-17",
                title: "Bounded Adaptation",
                description: "Adaptive authority must remain within the constitutional envelope",
                domain: InvariantDomain::AutonomyAndHardGates,
                layer: EnforcementLayer::Governance,
                normative_source: "docs/ARCHITECTURE.md#4",
            },
            Self::InvArkhe18 => InvariantMetadata {
                invariant: self,
                id: "INV-ARKHE-18",
                title: "Autonomous Capability Expansion Is Forbidden",
                description: "Autonomous capability expansion and unsupervised replication are forbidden",
                domain: InvariantDomain::AutonomyAndHardGates,
                layer: EnforcementLayer::KernelGovernanceBoundary,
                normative_source: "docs/ARCHITECTURE.md#4",
            },
        }
    }

    pub const fn id(self) -> &'static str {
        self.metadata().id
    }

    pub const fn title(self) -> &'static str {
        self.metadata().title
    }

    pub const fn description(self) -> &'static str {
        self.metadata().description
    }

    pub const fn domain(self) -> InvariantDomain {
        self.metadata().domain
    }

    pub const fn layer(self) -> EnforcementLayer {
        self.metadata().layer
    }

    pub fn from_id(id: &str) -> Option<Self> {
        match id {
            "INV-ARKHE-01" => Some(Self::InvArkhe01),
            "INV-ARKHE-02" => Some(Self::InvArkhe02),
            "INV-ARKHE-03" => Some(Self::InvArkhe03),
            "INV-ARKHE-04" => Some(Self::InvArkhe04),
            "INV-ARKHE-05" => Some(Self::InvArkhe05),
            "INV-ARKHE-06" => Some(Self::InvArkhe06),
            "INV-ARKHE-07" => Some(Self::InvArkhe07),
            "INV-ARKHE-08" => Some(Self::InvArkhe08),
            "INV-ARKHE-09" => Some(Self::InvArkhe09),
            "INV-ARKHE-10" => Some(Self::InvArkhe10),
            "INV-ARKHE-11" => Some(Self::InvArkhe11),
            "INV-ARKHE-12" => Some(Self::InvArkhe12),
            "INV-ARKHE-13" => Some(Self::InvArkhe13),
            "INV-ARKHE-14" => Some(Self::InvArkhe14),
            "INV-ARKHE-15" => Some(Self::InvArkhe15),
            "INV-ARKHE-16" => Some(Self::InvArkhe16),
            "INV-ARKHE-17" => Some(Self::InvArkhe17),
            "INV-ARKHE-18" => Some(Self::InvArkhe18),
            _ => None,
        }
    }
}

impl fmt::Display for ArkheInvariant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.id())
    }
}

/// Resultado discreto de verificação (proibido usar pontuações contínuas `f64`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VerificationOutcome {
    Pass,
    Fail,
    Inconclusive,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn registry_contains_all_18_unique_invariants() {
        assert_eq!(ArkheInvariant::ALL.len(), 18);
        let mut seen_ids = BTreeSet::new();

        for (idx, inv) in ArkheInvariant::ALL.iter().enumerate() {
            let expected_id = format!("INV-ARKHE-{:02}", idx + 1);
            let meta = inv.metadata();
            assert_eq!(meta.invariant, *inv);
            assert_eq!(meta.id, expected_id);
            assert!(!meta.title.is_empty());
            assert!(!meta.description.is_empty());
            assert!(!meta.normative_source.is_empty());
            assert_eq!(ArkheInvariant::from_id(meta.id), Some(*inv));
            assert!(seen_ids.insert(meta.id));
        }

        assert_eq!(seen_ids.len(), 18);
        assert_eq!(ArkheInvariant::from_id("INV-ARKHE-00"), None);
        assert_eq!(ArkheInvariant::from_id("INV-ARKHE-19"), None);
    }

    #[test]
    fn rfc_0003_and_confinement_domains_match_architecture() {
        for inv in [
            ArkheInvariant::InvArkhe07,
            ArkheInvariant::InvArkhe08,
            ArkheInvariant::InvArkhe09,
            ArkheInvariant::InvArkhe10,
        ] {
            assert_eq!(inv.domain(), InvariantDomain::KernelConfinement);
        }

        for inv in [
            ArkheInvariant::InvArkhe11,
            ArkheInvariant::InvArkhe12,
            ArkheInvariant::InvArkhe13,
        ] {
            assert_eq!(inv.domain(), InvariantDomain::EpistemicEconomicSeparation);
        }
    }
}
