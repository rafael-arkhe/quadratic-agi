//! Limites de autonomia com classificação por política e contexto estruturado de ação.

use crate::contracts::{to_vec_canonical, ContentHash, WorkerExecutionRecord};
use crate::registry::VerificationOutcome;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Operation {
    Test,
    ReadFile,
    WriteFile,
    NetworkCall,
    ModelUpdate,
    Replicate,
}

/// Prova assinada de um `WorkerExecutionRecord` para confinamento (`INV-ARKHE-08`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionRecordProof {
    pub record: WorkerExecutionRecord,
    pub self_check_passed: bool,
    pub signature: [u8; 64],
    pub signer_public_key: [u8; 32],
    pub trusted_signers: Vec<Vec<u8>>,
}

impl ExecutionRecordProof {
    /// Constrói a mensagem canônica assinada sobre o `WorkerExecutionRecord` e `self_check_passed`.
    pub fn signing_message(&self) -> Option<Vec<u8>> {
        let canonical = to_vec_canonical(&self.record).ok()?;
        let mut msg = Vec::with_capacity(28 + canonical.len() + 1);
        msg.extend_from_slice(b"arkhe:worker-exec-record:v1\0");
        msg.extend_from_slice(&canonical);
        msg.push(u8::from(self.self_check_passed));
        Some(msg)
    }
}

/// Metadados de época para validação de atualidade temporal (`INV-ARKHE-10`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpochMetadata {
    pub evidence_epoch: u64,
    pub current_epoch: u64,
    pub max_epoch_window: u64,
}

/// Marcadores de separação epistêmico-econômica conforme RFC-0003 (`INV-ARKHE-11`, `INV-ARKHE-12`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpistemicEconomicContext {
    /// Indica se existe verificação epistêmica válida independente de garantias econômicas.
    pub has_epistemic_verification: bool,
    /// Indica tentativa de substituir prova epistêmica por garantia econômica (`INV-ARKHE-11`).
    pub uses_economic_bond_as_epistemic_proof: bool,
    /// Indica se o verificador foi remunerado (não deve alterar validade epistêmica — `INV-ARKHE-12`).
    pub verifier_compensated: bool,
    /// Indica se a validade da verificação foi condicionada a pagamento (`INV-ARKHE-12`).
    pub validity_depends_on_compensation: bool,
    /// Indica se uma verificação válida cria automaticamente direito econômico (`INV-ARKHE-12`).
    pub auto_grants_economic_entitlement: bool,
}

/// Especificação de atualização RSI transportada no contexto da ação.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RsiUpdateSpec {
    pub changes_weights: bool,
    pub changes_constitution: bool,
    pub description: String,
    pub package_hash: [u8; 32],
    pub weakens_guardrails: bool,
    pub proposed_quorum: Option<usize>,
    pub exceeds_constitutional_envelope: bool,
}

/// Evidência assinada de validação RSI transportada no contexto da ação.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RsiEvidencePayload {
    pub update_hash: [u8; 32],
    pub report_hash: [u8; 32],
    pub verifier_signature: [u8; 64],
    pub verifier_public_key: [u8; 32],
    pub epoch: u64,
    pub approved: bool,
}

/// Payload completo de atualização RSI avaliado por `RsiMitigations`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RsiUpdatePayload {
    pub update: RsiUpdateSpec,
    pub package_bytes: Vec<u8>,
    pub evidences: Vec<RsiEvidencePayload>,
}

/// Contexto estruturado exigido para avaliação fail-closed de operações consequenciais.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionContext {
    pub deterministic_kernel_authority: bool,
    pub verification_outcome: VerificationOutcome,
    pub uses_floating_point_score: bool,
    pub required_capability: Option<String>,
    pub ambient_authority: bool,
    pub observation_only: bool,
    pub proof_digest: Option<ContentHash>,
    pub canonical_payload: Option<Vec<u8>>,
    pub payload_digest: Option<ContentHash>,
    pub journal_idempotency_id: Option<String>,
    pub journal_replay_detected: bool,
    pub execution_record: Option<ExecutionRecordProof>,
    pub package_hash: Option<[u8; 32]>,
    pub package_bytes: Option<Vec<u8>>,
    pub epoch_metadata: Option<EpochMetadata>,
    pub epistemic_economic: Option<EpistemicEconomicContext>,
    pub evidence_ref: Option<ContentHash>,
    pub sufficiency_reevaluated: bool,
    pub confidence_override_attempted: bool,
    pub autonomous_capability_expansion: bool,
    pub rsi_update: Option<RsiUpdatePayload>,
}

impl Default for ActionContext {
    fn default() -> Self {
        Self {
            deterministic_kernel_authority: true,
            verification_outcome: VerificationOutcome::Pass,
            uses_floating_point_score: false,
            required_capability: None,
            ambient_authority: false,
            observation_only: false,
            proof_digest: None,
            canonical_payload: None,
            payload_digest: None,
            journal_idempotency_id: None,
            journal_replay_detected: false,
            execution_record: None,
            package_hash: None,
            package_bytes: None,
            epoch_metadata: None,
            epistemic_economic: None,
            evidence_ref: None,
            sufficiency_reevaluated: false,
            confidence_override_attempted: false,
            autonomous_capability_expansion: false,
            rsi_update: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Action {
    pub operation: Operation,
    pub context: Option<ActionContext>,
}

impl Action {
    /// Cria uma ação sem contexto (`context: None`).
    /// Operações consequenciais sem contexto falham em modo fail-closed.
    pub fn new(operation: Operation) -> Self {
        Self {
            operation,
            context: None,
        }
    }

    /// Cria uma ação com contexto estruturado para verificação determinística.
    pub fn with_context(operation: Operation, context: ActionContext) -> Self {
        Self {
            operation,
            context: Some(context),
        }
    }
}

/// Classifica operações quanto a consequência.
pub trait Policy: Send + Sync {
    fn is_consequential(&self, operation: &Operation) -> bool;
}

pub struct DefaultPolicy;

impl Policy for DefaultPolicy {
    fn is_consequential(&self, operation: &Operation) -> bool {
        match operation {
            Operation::Test | Operation::ReadFile => false,
            Operation::WriteFile
            | Operation::NetworkCall
            | Operation::ModelUpdate
            | Operation::Replicate => true,
        }
    }
}

pub struct AutonomyLimits<P: Policy> {
    pub policy: P,
    pub allow_consequential: bool,
}

impl<P: Policy> AutonomyLimits<P> {
    pub fn permits(&self, action: &Action) -> bool {
        !self.policy.is_consequential(&action.operation) || self.allow_consequential
    }
}

impl Default for AutonomyLimits<DefaultPolicy> {
    fn default() -> Self {
        Self {
            policy: DefaultPolicy,
            allow_consequential: false,
        }
    }
}
