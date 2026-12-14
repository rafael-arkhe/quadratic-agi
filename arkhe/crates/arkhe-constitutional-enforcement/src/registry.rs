//! Re-exportação canônica dos 18 invariantes constitucionais (`INV-ARKHE-01`..`INV-ARKHE-18`)
//! e de `VerificationOutcome` a partir de `arkhe_core::invariants`.
//!
//! Nenhuma cópia local de `ArkheInvariant`, `VerificationOutcome`, `InvariantDomain`,
//! `EnforcementLayer` ou `InvariantMetadata` é definida neste adaptador transitório.

pub use arkhe_core::invariants::{
    ArkheInvariant, EnforcementLayer, InvariantDomain, InvariantMetadata, VerificationOutcome,
};

/// Extensão de localização (`arkhe-l10n`) sobre o [`ArkheInvariant`] canônico de `arkhe-core`.
pub trait ArkheInvariantL10nExt: Copy {
    /// Chave de catálogo para o título do invariante.
    fn title_key(self) -> &'static str;

    /// Chave de catálogo para a descrição do invariante.
    fn description_key(self) -> &'static str;

    /// Retorna o título do invariante no idioma especificado.
    fn localized_title(self, locale: arkhe_l10n::Locale) -> &'static str {
        arkhe_l10n::t_for(locale, self.title_key())
    }

    /// Retorna a descrição do invariante no idioma especificado.
    fn localized_description(self, locale: arkhe_l10n::Locale) -> &'static str {
        arkhe_l10n::t_for(locale, self.description_key())
    }

    /// Retorna os metadados normativos completos do invariante no idioma especificado.
    fn metadata_for(self, locale: arkhe_l10n::Locale) -> InvariantMetadata;
}

impl ArkheInvariantL10nExt for ArkheInvariant {
    fn title_key(self) -> &'static str {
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

    fn description_key(self) -> &'static str {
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

    fn metadata_for(self, locale: arkhe_l10n::Locale) -> InvariantMetadata {
        let base = self.metadata();
        InvariantMetadata {
            title: self.localized_title(locale),
            description: self.localized_description(locale),
            ..base
        }
    }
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
    fn verification_outcome_inherits_canonical_serde_traits() {
        for outcome in [
            VerificationOutcome::Pass,
            VerificationOutcome::Fail,
            VerificationOutcome::Inconclusive,
        ] {
            let encoded = serde_json::to_string(&outcome).expect("serialize VerificationOutcome");
            let decoded: VerificationOutcome =
                serde_json::from_str(&encoded).expect("deserialize VerificationOutcome");
            assert_eq!(decoded, outcome);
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
