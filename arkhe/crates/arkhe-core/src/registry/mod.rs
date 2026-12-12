//! Registro tipado dos 18 invariantes constitucionais do ecossistema Arkhe.

use std::fmt;

use serde::{Deserialize, Serialize};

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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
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

    /// Chave de catálogo para o título do invariante.
    pub const fn title_key(self) -> &'static str {
        match self {
            Self::InvArkhe01 => "invariant.INV-ARKHE-01.title",
            Self::InvArkhe02 => "invariant.INV-ARKHE-02.title",
            Self::InvArkhe03 => "invariant.INV-ARKHE-03.title",
            Self::InvArkhe04 => "invariant.INV-ARKHE-04.title",
            Self::InvArkhe05 => "invariant.INV-ARKHE-05.title",
            Self::InvArkhe06 => "invariant.INV-ARKHE-06.title",
            Self::InvArkhe07 => "invariant.INV-ARKHE-07.title",
            Self::InvArkhe08 => "invariant.INV-ARKHE-08.title",
            Self::InvArkhe09 => "invariant.INV-ARKHE-09.title",
            Self::InvArkhe10 => "invariant.INV-ARKHE-10.title",
            Self::InvArkhe11 => "invariant.INV-ARKHE-11.title",
            Self::InvArkhe12 => "invariant.INV-ARKHE-12.title",
            Self::InvArkhe13 => "invariant.INV-ARKHE-13.title",
            Self::InvArkhe14 => "invariant.INV-ARKHE-14.title",
            Self::InvArkhe15 => "invariant.INV-ARKHE-15.title",
            Self::InvArkhe16 => "invariant.INV-ARKHE-16.title",
            Self::InvArkhe17 => "invariant.INV-ARKHE-17.title",
            Self::InvArkhe18 => "invariant.INV-ARKHE-18.title",
        }
    }

    /// Chave de catálogo para a descrição do invariante.
    pub const fn description_key(self) -> &'static str {
        match self {
            Self::InvArkhe01 => "invariant.INV-ARKHE-01.description",
            Self::InvArkhe02 => "invariant.INV-ARKHE-02.description",
            Self::InvArkhe03 => "invariant.INV-ARKHE-03.description",
            Self::InvArkhe04 => "invariant.INV-ARKHE-04.description",
            Self::InvArkhe05 => "invariant.INV-ARKHE-05.description",
            Self::InvArkhe06 => "invariant.INV-ARKHE-06.description",
            Self::InvArkhe07 => "invariant.INV-ARKHE-07.description",
            Self::InvArkhe08 => "invariant.INV-ARKHE-08.description",
            Self::InvArkhe09 => "invariant.INV-ARKHE-09.description",
            Self::InvArkhe10 => "invariant.INV-ARKHE-10.description",
            Self::InvArkhe11 => "invariant.INV-ARKHE-11.description",
            Self::InvArkhe12 => "invariant.INV-ARKHE-12.description",
            Self::InvArkhe13 => "invariant.INV-ARKHE-13.description",
            Self::InvArkhe14 => "invariant.INV-ARKHE-14.description",
            Self::InvArkhe15 => "invariant.INV-ARKHE-15.description",
            Self::InvArkhe16 => "invariant.INV-ARKHE-16.description",
            Self::InvArkhe17 => "invariant.INV-ARKHE-17.description",
            Self::InvArkhe18 => "invariant.INV-ARKHE-18.description",
        }
    }

    /// Retorna o título do invariante no idioma especificado.
    pub fn localized_title(self, locale: arkhe_l10n::Locale) -> &'static str {
        arkhe_l10n::t_for(locale, self.title_key())
    }

    /// Retorna a descrição do invariante no idioma especificado.
    pub fn localized_description(self, locale: arkhe_l10n::Locale) -> &'static str {
        arkhe_l10n::t_for(locale, self.description_key())
    }

    /// Retorna os metadados normativos completos do invariante no idioma especificado.
    pub fn metadata_for(self, locale: arkhe_l10n::Locale) -> InvariantMetadata {
        let (id, domain, layer, normative_source) = match self {
            Self::InvArkhe01 => (
                "INV-ARKHE-01",
                InvariantDomain::TcbAndEpistemicBoundaries,
                EnforcementLayer::Kernel,
                "docs/ARCHITECTURE.md#4",
            ),
            Self::InvArkhe02 => (
                "INV-ARKHE-02",
                InvariantDomain::TcbAndEpistemicBoundaries,
                EnforcementLayer::Kernel,
                "docs/ARCHITECTURE.md#4",
            ),
            Self::InvArkhe03 => (
                "INV-ARKHE-03",
                InvariantDomain::TcbAndEpistemicBoundaries,
                EnforcementLayer::Kernel,
                "docs/ARCHITECTURE.md#4",
            ),
            Self::InvArkhe04 => (
                "INV-ARKHE-04",
                InvariantDomain::TcbAndEpistemicBoundaries,
                EnforcementLayer::Kernel,
                "docs/ARCHITECTURE.md#4",
            ),
            Self::InvArkhe05 => (
                "INV-ARKHE-05",
                InvariantDomain::TcbAndEpistemicBoundaries,
                EnforcementLayer::Kernel,
                "docs/ARCHITECTURE.md#4",
            ),
            Self::InvArkhe06 => (
                "INV-ARKHE-06",
                InvariantDomain::TcbAndEpistemicBoundaries,
                EnforcementLayer::EvidenceKernel,
                "docs/ARCHITECTURE.md#4",
            ),
            Self::InvArkhe07 => (
                "INV-ARKHE-07",
                InvariantDomain::KernelConfinement,
                EnforcementLayer::KernelConfinement,
                "docs/ARCHITECTURE.md#4",
            ),
            Self::InvArkhe08 => (
                "INV-ARKHE-08",
                InvariantDomain::KernelConfinement,
                EnforcementLayer::KernelConfinement,
                "docs/ARCHITECTURE.md#4",
            ),
            Self::InvArkhe09 => (
                "INV-ARKHE-09",
                InvariantDomain::KernelConfinement,
                EnforcementLayer::KernelConfinement,
                "docs/ARCHITECTURE.md#4",
            ),
            Self::InvArkhe10 => (
                "INV-ARKHE-10",
                InvariantDomain::KernelConfinement,
                EnforcementLayer::KernelConfinement,
                "docs/ARCHITECTURE.md#4",
            ),
            Self::InvArkhe11 => (
                "INV-ARKHE-11",
                InvariantDomain::EpistemicEconomicSeparation,
                EnforcementLayer::Kernel,
                "arkhe-git/rfcs/0003-epistemic-economic-separation/README.md",
            ),
            Self::InvArkhe12 => (
                "INV-ARKHE-12",
                InvariantDomain::EpistemicEconomicSeparation,
                EnforcementLayer::KernelGovernanceBoundary,
                "arkhe-git/rfcs/0003-epistemic-economic-separation/README.md",
            ),
            Self::InvArkhe13 => (
                "INV-ARKHE-13",
                InvariantDomain::EpistemicEconomicSeparation,
                EnforcementLayer::EvidenceKernel,
                "arkhe-git/rfcs/0003-epistemic-economic-separation/README.md",
            ),
            Self::InvArkhe14 => (
                "INV-ARKHE-14",
                InvariantDomain::AutonomyAndHardGates,
                EnforcementLayer::Governance,
                "docs/ARCHITECTURE.md#4",
            ),
            Self::InvArkhe15 => (
                "INV-ARKHE-15",
                InvariantDomain::AutonomyAndHardGates,
                EnforcementLayer::Governance,
                "docs/ARCHITECTURE.md#4",
            ),
            Self::InvArkhe16 => (
                "INV-ARKHE-16",
                InvariantDomain::AutonomyAndHardGates,
                EnforcementLayer::Kernel,
                "docs/ARCHITECTURE.md#4",
            ),
            Self::InvArkhe17 => (
                "INV-ARKHE-17",
                InvariantDomain::AutonomyAndHardGates,
                EnforcementLayer::Governance,
                "docs/ARCHITECTURE.md#4",
            ),
            Self::InvArkhe18 => (
                "INV-ARKHE-18",
                InvariantDomain::AutonomyAndHardGates,
                EnforcementLayer::KernelGovernanceBoundary,
                "docs/ARCHITECTURE.md#4",
            ),
        };
        InvariantMetadata {
            invariant: self,
            id,
            title: self.localized_title(locale),
            description: self.localized_description(locale),
            domain,
            layer,
            normative_source,
        }
    }

    /// Retorna os metadados normativos completos do invariante no idioma ativo (`pt-BR` por padrão).
    pub fn metadata(self) -> InvariantMetadata {
        self.metadata_for(arkhe_l10n::Locale::active())
    }

    pub fn id(self) -> &'static str {
        self.metadata().id
    }

    pub fn title(self) -> &'static str {
        self.metadata().title
    }

    pub fn description(self) -> &'static str {
        self.metadata().description
    }

    pub fn domain(self) -> InvariantDomain {
        self.metadata().domain
    }

    pub fn layer(self) -> EnforcementLayer {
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

    #[test]
    fn title_key_and_description_key_have_parity_across_all_18_invariants() {
        for (idx, inv) in ArkheInvariant::ALL.iter().enumerate() {
            let expected_id = format!("INV-ARKHE-{:02}", idx + 1);
            let expected_title_key = format!("invariant.{expected_id}.title");
            let expected_description_key = format!("invariant.{expected_id}.description");

            assert_eq!(inv.title_key(), expected_title_key);
            assert_eq!(inv.description_key(), expected_description_key);
            assert_eq!(
                inv.title_key().strip_suffix(".title"),
                inv.description_key().strip_suffix(".description")
            );
            assert!(arkhe_l10n::contains_key(inv.title_key()));
            assert!(arkhe_l10n::contains_key(inv.description_key()));

            for locale in [arkhe_l10n::Locale::PtBr, arkhe_l10n::Locale::EnUs] {
                let title = inv.localized_title(locale);
                let desc = inv.localized_description(locale);
                assert!(!title.is_empty());
                assert!(!desc.is_empty());
                assert_ne!(title, inv.title_key());
                assert_ne!(desc, inv.description_key());
            }
        }
    }
}
