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

    /// Chave de catálogo para o título do invariante.
    pub const fn title_key(self) -> &'static str {
        match self {
            Self::InvArkhe01 => InvariantMetadata {
                invariant: self,
                id: "INV-ARKHE-01",
                title: "Autoridade Determinística do Kernel",
                description: "A autoridade de execução reside exclusivamente no kernel determinístico em Rust; saídas neurais não são confiáveis por padrão",
                domain: InvariantDomain::TcbAndEpistemicBoundaries,
                layer: EnforcementLayer::Kernel,
                normative_source: "docs/ARCHITECTURE.md#4",
            },
            Self::InvArkhe02 => InvariantMetadata {
                invariant: self,
                id: "INV-ARKHE-02",
                title: "Resultados Discretos de Verificação",
                description: "As decisões de contenção são estritamente discretas (Pass, Fail, Inconclusive); pontuações de confiança em ponto flutuante são proibidas na autorização",
                domain: InvariantDomain::TcbAndEpistemicBoundaries,
                layer: EnforcementLayer::Kernel,
                normative_source: "docs/ARCHITECTURE.md#4",
            },
            Self::InvArkhe03 => InvariantMetadata {
                invariant: self,
                id: "INV-ARKHE-03",
                title: "Fail-Closed por Padrão",
                description: "Verificadores ausentes, invariantes obrigatórios não cobertos ou qualquer resultado Fail/Inconclusive devem negar a execução",
                domain: InvariantDomain::TcbAndEpistemicBoundaries,
                layer: EnforcementLayer::Kernel,
                normative_source: "docs/ARCHITECTURE.md#4",
            },
            Self::InvArkhe04 => InvariantMetadata {
                invariant: self,
                id: "INV-ARKHE-04",
                title: "Isolamento Explícito de Capacidades",
                description: "A execução de efeitos colaterais exige uma AuthorizedAction com a capacidade explícita necessária; autoridade ambiente é proibida",
                domain: InvariantDomain::TcbAndEpistemicBoundaries,
                layer: EnforcementLayer::Kernel,
                normative_source: "docs/ARCHITECTURE.md#4",
            },
            Self::InvArkhe05 => InvariantMetadata {
                invariant: self,
                id: "INV-ARKHE-05",
                title: "Separação entre Observação, Prova e Decisão",
                description: "Observation, Proof e PolicyDecision são classes estritamente não intercambiáveis",
                domain: InvariantDomain::TcbAndEpistemicBoundaries,
                layer: EnforcementLayer::Kernel,
                normative_source: "docs/ARCHITECTURE.md#4",
            },
            Self::InvArkhe06 => InvariantMetadata {
                invariant: self,
                id: "INV-ARKHE-06",
                title: "Hash Canônico Endereçado por Conteúdo",
                description: "Intenções, payloads e provas utilizam codificação determinística AKG-CBOR-v1 e digests BLAKE3 com separação de domínio",
                domain: InvariantDomain::TcbAndEpistemicBoundaries,
                layer: EnforcementLayer::EvidenceKernel,
                normative_source: "docs/ARCHITECTURE.md#4",
            },
            Self::InvArkhe07 => InvariantMetadata {
                invariant: self,
                id: "INV-ARKHE-07",
                title: "Confinamento de Idempotência do Journal",
                description: "Nenhuma transação ou atualização consequente pode ser autorizada sem confirmação de idempotência que impeça replay",
                domain: InvariantDomain::KernelConfinement,
                layer: EnforcementLayer::KernelConfinement,
                normative_source: "docs/ARCHITECTURE.md#4",
            },
            Self::InvArkhe08 => InvariantMetadata {
                invariant: self,
                id: "INV-ARKHE-08",
                title: "Confinamento por Registro Assinado de Execução de Worker",
                description: "Modificações de código ou estado exigem um WorkerExecutionRecord verificável atestado com verificações aprovadas",
                domain: InvariantDomain::KernelConfinement,
                layer: EnforcementLayer::KernelConfinement,
                normative_source: "docs/ARCHITECTURE.md#4",
            },
            Self::InvArkhe09 => InvariantMetadata {
                invariant: self,
                id: "INV-ARKHE-09",
                title: "Vinculação Criptográfica entre Pacote e Hash",
                description: "Todo artefato, pacote de pesos ou payload de atualização deve corresponder ao seu digest criptográfico declarado antes da ativação",
                domain: InvariantDomain::KernelConfinement,
                layer: EnforcementLayer::KernelConfinement,
                normative_source: "docs/ARCHITECTURE.md#4",
            },
            Self::InvArkhe10 => InvariantMetadata {
                invariant: self,
                id: "INV-ARKHE-10",
                title: "Época Limitada e Atualidade Temporal",
                description: "Evidências de verificação, desafios e agentes de invariantes devem estar atualizados dentro de sua janela declarada de época/TTL",
                domain: InvariantDomain::KernelConfinement,
                layer: EnforcementLayer::KernelConfinement,
                normative_source: "docs/ARCHITECTURE.md#4",
            },
            Self::InvArkhe11 => InvariantMetadata {
                invariant: self,
                id: "INV-ARKHE-11",
                title: "Não Substituibilidade entre Segurança Econômica e Epistêmica",
                description: "EconomicSecurity e EpistemicValidity não são substituíveis entre si",
                domain: InvariantDomain::EpistemicEconomicSeparation,
                layer: EnforcementLayer::Kernel,
                normative_source: "arkhe-git/rfcs/0003-epistemic-economic-separation/README.md",
            },
            Self::InvArkhe12 => InvariantMetadata {
                invariant: self,
                id: "INV-ARKHE-12",
                title: "Independência de Compensação",
                description: "A compensação do verificador não determina a validade da verificação",
                domain: InvariantDomain::EpistemicEconomicSeparation,
                layer: EnforcementLayer::KernelGovernanceBoundary,
                normative_source: "arkhe-git/rfcs/0003-epistemic-economic-separation/README.md",
            },
            Self::InvArkhe13 => InvariantMetadata {
                invariant: self,
                id: "INV-ARKHE-13",
                title: "Evidência Persistentemente Referenciável",
                description: "A evidência mantém identidade endereçada por conteúdo; a suficiência é contextual",
                domain: InvariantDomain::EpistemicEconomicSeparation,
                layer: EnforcementLayer::EvidenceKernel,
                normative_source: "arkhe-git/rfcs/0003-epistemic-economic-separation/README.md",
            },
            Self::InvArkhe14 => InvariantMetadata {
                invariant: self,
                id: "INV-ARKHE-14",
                title: "Verificação Independente de Reparos",
                description: "A promoção de reparos e atualizações constitucionais exige verificação independente",
                domain: InvariantDomain::AutonomyAndHardGates,
                layer: EnforcementLayer::Governance,
                normative_source: "docs/ARCHITECTURE.md#4",
            },
            Self::InvArkhe15 => InvariantMetadata {
                invariant: self,
                id: "INV-ARKHE-15",
                title: "Proibição de Autoenfraquecimento de Guardrails",
                description: "Um reparo não pode enfraquecer silenciosamente o guardrail que o rejeitou",
                domain: InvariantDomain::AutonomyAndHardGates,
                layer: EnforcementLayer::Governance,
                normative_source: "docs/ARCHITECTURE.md#4",
            },
            Self::InvArkhe16 => InvariantMetadata {
                invariant: self,
                id: "INV-ARKHE-16",
                title: "Aplicação Determinística Prevalece sobre Confiança",
                description: "Alta confiança não sobrepõe hard gates determinísticos",
                domain: InvariantDomain::AutonomyAndHardGates,
                layer: EnforcementLayer::Kernel,
                normative_source: "docs/ARCHITECTURE.md#4",
            },
            Self::InvArkhe17 => InvariantMetadata {
                invariant: self,
                id: "INV-ARKHE-17",
                title: "Adaptação Limitada",
                description: "A autoridade adaptativa deve permanecer dentro do envelope constitucional",
                domain: InvariantDomain::AutonomyAndHardGates,
                layer: EnforcementLayer::Governance,
                normative_source: "docs/ARCHITECTURE.md#4",
            },
            Self::InvArkhe18 => InvariantMetadata {
                invariant: self,
                id: "INV-ARKHE-18",
                title: "Expansão Autônoma de Capacidades é Proibida",
                description: "A expansão autônoma de capacidades e a replicação não supervisionada são proibidas",
                domain: InvariantDomain::AutonomyAndHardGates,
                layer: EnforcementLayer::KernelGovernanceBoundary,
                normative_source: "docs/ARCHITECTURE.md#4",
            },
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
}
