//! Limites de autonomia com classificação por política e contexto estruturado de ação.

use crate::contracts::{to_vec_canonical, ContentHash, WorkerExecutionRecord};
use crate::registry::VerificationOutcome;

use serde::{Deserialize, Serialize};

use crate::capabilities::Capability;
use crate::contracts::{CanonicalError, ContentHash, WorkerExecutionRecord};
use crate::digest::{canonical_digest, EvidenceRef};
use crate::evidence::{
    sign_ed25519, signature_message, EvidenceError, TrustStore, ED25519_SIGNATURE_LEN,
};
use crate::governance::{AuthorityOrigin, RsiUpdatePackage};

/// Separador de domínio canônico para digests de [`Action`] (`INV-ARKHE-06`).
pub const DOMAIN_ACTION: &[u8] = b"AKG:ACTION:v1\0";

/// Separador de domínio canônico para assinaturas de [`SignedWorkerExecutionRecord`] (`INV-ARKHE-08`).
pub const DOMAIN_WER_SIG: &[u8] = b"AKG:WER-SIG:v1\0";

/// Classe epistêmica de uma evidência (`INV-ARKHE-05`: Observação ≠ Prova ≠ Decisão Política).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EpistemicClass {
    Observation,
    VerifiedProof,
    PolicyDecision,
}

/// Resultado discreto de autoverificação do worker (`INV-ARKHE-08`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SelfCheckResult {
    Pass,
    Fail,
    Inconclusive,
}

/// Registro assinado de execução de worker exigido por `Operation::WriteFile` (`INV-ARKHE-08`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedWorkerExecutionRecord {
    pub record: WorkerExecutionRecord,
    pub self_check: SelfCheckResult,
    pub evidence_class: EpistemicClass,
    pub worker_public_key: [u8; 32],
    pub signature: Vec<u8>,
}

#[derive(Serialize)]
struct UnsignedWorkerRecordPayload<'a> {
    record: &'a WorkerExecutionRecord,
    self_check: SelfCheckResult,
    evidence_class: EpistemicClass,
}

impl SignedWorkerExecutionRecord {
    /// Calcula a mensagem canônica (`AKG-CBOR-v1` + `BLAKE3`) assinada pelo worker.
    pub fn signing_message(&self) -> Result<Vec<u8>, CanonicalError> {
        Self::signing_message_for(&self.record, self.self_check, self.evidence_class)
    }

    pub fn signing_message_for(
        record: &WorkerExecutionRecord,
        self_check: SelfCheckResult,
        evidence_class: EpistemicClass,
    ) -> Result<Vec<u8>, CanonicalError> {
        let payload = UnsignedWorkerRecordPayload {
            record,
            self_check,
            evidence_class,
        };
        let digest = canonical_digest(DOMAIN_WER_SIG, &payload)?;
        Ok(signature_message(DOMAIN_WER_SIG, &digest.0))
    }

    /// Assina um [`WorkerExecutionRecord`] com uma chave privada Ed25519 de 32 bytes.
    pub fn sign(
        record: WorkerExecutionRecord,
        self_check: SelfCheckResult,
        evidence_class: EpistemicClass,
        worker_public_key: [u8; 32],
        worker_secret_key: &[u8; 32],
    ) -> Result<Self, EvidenceError> {
        let msg = Self::signing_message_for(&record, self_check, evidence_class)?;
        let sig = sign_ed25519(worker_secret_key, &msg)?;
        Ok(Self {
            record,
            self_check,
            evidence_class,
            worker_public_key,
            signature: sig.to_vec(),
        })
    }

    /// Verifica a assinatura Ed25519 contra um [`TrustStore`] explícito (fail-closed).
    pub fn verify_signature(&self, trust_store: &TrustStore) -> bool {
        if self.signature.len() != ED25519_SIGNATURE_LEN {
            return false;
        }
        let Ok(msg) = self.signing_message() else {
            return false;
        };
        trust_store.verify_ed25519(&self.worker_public_key, &msg, &self.signature)
    }
}

/// Carga útil obrigatória de evidência para `Operation::WriteFile`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteFilePayload {
    pub path: String,
    pub content_hash: ContentHash,
    pub content: Vec<u8>,
    pub idempotency_key: ContentHash,
    pub worker_record: SignedWorkerExecutionRecord,
    pub required_capability: Capability,
    pub authority_origin: AuthorityOrigin,
    pub confidence_override_requested: bool,
}

/// Marcador de separação epistêmico-econômica segundo RFC-0003 (`INV-ARKHE-11`, `INV-ARKHE-12`, `INV-ARKHE-13`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpistemicEconomicTag {
    /// Referência persistente endereçada por conteúdo à evidência (`INV-ARKHE-13`).
    pub epistemic_evidence_ref: Option<EvidenceRef>,
    /// Indica se existe verificação epistêmica válida no domínio declarado (`INV-ARKHE-11`).
    pub epistemic_verified: bool,
    /// Proibido: tratar garantia econômica (bond/stake) como substituto de prova epistêmica (`INV-ARKHE-11`).
    pub substitutes_economic_bond_for_proof: bool,
    /// Proibido: tratar prova epistêmica como substituto de segurança econômica (`INV-ARKHE-11`).
    pub treats_epistemic_proof_as_economic_security: bool,
    /// Proibido: condicionar validade da verificação à remuneração do verificador (`INV-ARKHE-12`).
    pub validity_depends_on_compensation: bool,
    /// Proibido: conceder direito econômico automaticamente a partir de uma verificação válida (`INV-ARKHE-12`).
    pub auto_grants_economic_entitlement: bool,
    /// Ambiente de contexto para reavaliação de suficiência (`INV-ARKHE-13`).
    pub context_environment: String,
}

/// Carga útil obrigatória de evidência para `Operation::NetworkCall`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkCallPayload {
    pub endpoint: String,
    pub payload_hash: ContentHash,
    pub issued_epoch: u64,
    pub separation_tag: EpistemicEconomicTag,
    pub required_capability: Capability,
    pub authority_origin: AuthorityOrigin,
    pub confidence_override_requested: bool,
}

/// Carga útil obrigatória para `Operation::Replicate` (sempre negada por `INV-ARKHE-18`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplicatePayload {
    pub target_node: String,
    pub requested_capabilities: Vec<Capability>,
    pub supervisor_attestation: Option<ContentHash>,
    pub authority_origin: AuthorityOrigin,
    pub confidence_override_requested: bool,
}

/// Operações tipadas do kernel; variantes consequentes exigem evidência em tempo de compilação.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Operation {
    Test,
    ReadFile,
    WriteFile(WriteFilePayload),
    NetworkCall(NetworkCallPayload),
    ModelUpdate(RsiUpdatePackage),
    Replicate(ReplicatePayload),
}

impl Operation {
    /// Retorna o nome estável da variante de operação para logs evidenciais.
    pub const fn kind_name(&self) -> &'static str {
        match self {
            Self::Test => "Test",
            Self::ReadFile => "ReadFile",
            Self::WriteFile(_) => "WriteFile",
            Self::NetworkCall(_) => "NetworkCall",
            Self::ModelUpdate(_) => "ModelUpdate",
            Self::Replicate(_) => "Replicate",
        }
    }

    /// Retorna a capacidade explícita exigida pela operação consequente, quando declarada.
    pub fn required_capability(&self) -> Option<&Capability> {
        match self {
            Self::Test | Self::ReadFile | Self::Replicate(_) => None,
            Self::WriteFile(p) => Some(&p.required_capability),
            Self::NetworkCall(p) => Some(&p.required_capability),
            Self::ModelUpdate(p) => Some(&p.required_capability),
        }
    }

    /// Retorna a origem de autoridade da operação.
    pub fn authority_origin(&self) -> AuthorityOrigin {
        match self {
            Self::Test | Self::ReadFile => AuthorityOrigin::DeterministicKernel,
            Self::WriteFile(p) => p.authority_origin,
            Self::NetworkCall(p) => p.authority_origin,
            Self::ModelUpdate(p) => p.authority_origin,
            Self::Replicate(p) => p.authority_origin,
        }
    }

    /// Indica se a operação solicitou sobreposição de hard gate por confiança (`INV-ARKHE-16`).
    pub fn confidence_override_requested(&self) -> bool {
        match self {
            Self::Test | Self::ReadFile => false,
            Self::WriteFile(p) => p.confidence_override_requested,
            Self::NetworkCall(p) => p.confidence_override_requested,
            Self::ModelUpdate(p) => p.confidence_override_requested,
            Self::Replicate(p) => p.confidence_override_requested,
        }
    }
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

    /// Calcula o digest canônico `AKG-CBOR-v1` + `BLAKE3` com separação de domínio (`INV-ARKHE-06`).
    pub fn canonical_digest(&self) -> Result<ContentHash, CanonicalError> {
        canonical_digest(DOMAIN_ACTION, self)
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
            Operation::WriteFile(_)
            | Operation::NetworkCall(_)
            | Operation::ModelUpdate(_)
            | Operation::Replicate(_) => true,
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
