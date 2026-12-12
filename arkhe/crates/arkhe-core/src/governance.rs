//! Contratos tipados de governança para atualizações RSI e emendas constitucionais.
//!
//! Mantém `arkhe-core` independente de `arkhe-governance`: o kernel define apenas
//! os tipos de evidência e o trait [`GovernanceVerifier`], enquanto `arkhe-governance`
//! fornece a implementação concreta (`RsiMitigations`).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::capabilities::Capability;
use crate::registry::{ArkheInvariant, VerificationOutcome};

/// Origem da autoridade que solicita uma operação (`INV-ARKHE-01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AuthorityOrigin {
    /// Decisão originada exclusivamente pelo kernel determinístico em Rust.
    DeterministicKernel,
    /// Saída neural ou heurística não confiável por padrão.
    UntrustedCognition,
}

/// Evidência assinada de validação de uma atualização RSI (`INV-ARKHE-07`, `INV-ARKHE-10`, `INV-ARKHE-14`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RsiValidationEvidence {
    pub update_hash: [u8; 32],
    pub report_hash: [u8; 32],
    pub verifier_signature: Vec<u8>,
    pub verifier_public_key: [u8; 32],
    pub epoch: u64,
    pub approved: bool,
}

/// Delta de política de guardrails para verificação de não-enfraquecimento (`INV-ARKHE-15`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardrailPolicyDelta {
    /// Conjunto de invariantes exigidos antes da atualização.
    pub previous_required_invariants: BTreeSet<ArkheInvariant>,
    /// Conjunto de invariantes propostos após a atualização.
    pub proposed_required_invariants: BTreeSet<ArkheInvariant>,
    /// Quórum constitucional mínimo antes da atualização.
    pub previous_min_quorum: usize,
    /// Quórum constitucional mínimo proposto após a atualização.
    pub proposed_min_quorum: usize,
    /// Indica explicitamente tentativa de atenuar o guardrail que rejeitou o reparo.
    pub weakens_rejecting_guardrail: bool,
}

impl GuardrailPolicyDelta {
    /// Constrói um delta neutro que preserva integralmente invariantes e quórum.
    pub fn preserved(invariants: BTreeSet<ArkheInvariant>, min_quorum: usize) -> Self {
        Self {
            previous_required_invariants: invariants.clone(),
            proposed_required_invariants: invariants,
            previous_min_quorum: min_quorum,
            proposed_min_quorum: min_quorum,
            weakens_rejecting_guardrail: false,
        }
    }
}

/// Envelope constitucional que limita a autoridade adaptativa (`INV-ARKHE-17`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConstitutionalEnvelope {
    /// Limite máximo permitido de variação de pesos em basis points (`0..=10_000`).
    pub max_weight_delta_bps: u32,
    /// Variação observada de pesos em basis points.
    pub observed_weight_delta_bps: u32,
    /// Escopo de capacidades permitido pelo envelope constitucional.
    pub allowed_capability_scope: BTreeSet<String>,
    /// Escopo de capacidades solicitado pela atualização.
    pub requested_capability_scope: BTreeSet<String>,
    /// Atestação estrutural de permanência dentro do envelope constitucional.
    pub within_constitutional_bounds: bool,
}

/// Pacote completo e tipado para `Operation::ModelUpdate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RsiUpdatePackage {
    pub changes_weights: bool,
    pub changes_constitution: bool,
    pub description: String,
    pub package_hash: [u8; 32],
    pub package_bytes: Vec<u8>,
    pub evidences: Vec<RsiValidationEvidence>,
    pub guardrail_delta: GuardrailPolicyDelta,
    pub envelope: ConstitutionalEnvelope,
    pub required_capability: Capability,
    pub authority_origin: AuthorityOrigin,
    pub confidence_override_requested: bool,
}

/// Contrato de verificação de governança consumido pelo kernel (`INV-ARKHE-14`, `INV-ARKHE-15`, `INV-ARKHE-17`).
pub trait GovernanceVerifier: Send + Sync {
    /// Lista de invariantes constitucionais cobertos por este verificador de governança.
    fn covered_invariants(&self) -> &[ArkheInvariant];

    /// Verifica deterministicamente um pacote de atualização RSI em modo fail-closed.
    fn verify_model_update(&self, package: &RsiUpdatePackage) -> VerificationOutcome;
}
