//! Kernel fail-closed para agentes autónomos verificáveis.

pub mod artifact;
pub mod canonical;
pub mod contracts;

pub mod autonomy;
pub mod capabilities;
pub mod enforcement;
pub mod executor;
pub mod registry;

pub use artifact::{
    validate_file_path, ArkheFileExtension, ArtifactLayer, ExtensionStatus,
    FileClassificationError, FileValidationError, FileValidationOutcome,
};
pub use autonomy::{Action, AutonomyLimits, DefaultPolicy, Operation, Policy};
pub use capabilities::{Capability, CapabilityNamespace};
pub use contracts::{
    AuthorizationDecision, ContentHash, MMRProfile, WorkIntent, WorkerExecutionRecord, DID,
};
pub use enforcement::{
    applicable_invariants, AntiExpansionVerifier, FailClosedGate, KernelInvariantVerifier, Verdict,
    Verifier,
};
pub use executor::{AuthorizedAction, Effect, Executor};
pub use registry::{
    ArkheInvariant, EnforcementLayer, InvariantDomain, InvariantMetadata, VerificationOutcome,
};

pub struct ArkheKernel<P: Policy = DefaultPolicy> {
    gate: FailClosedGate,
    limits: AutonomyLimits<P>,
    capabilities: CapabilityNamespace,
}

impl<P: Policy> ArkheKernel<P> {
    pub fn new(
        gate: FailClosedGate,
        limits: AutonomyLimits<P>,
        capabilities: CapabilityNamespace,
    ) -> Self {
        Self {
            gate,
            limits,
            capabilities,
        }
    }

    /// Autoriza uma ação. Retorna um token que o executor exige.
    ///
    /// ATENÇÃO: este método NÃO executa efeitos. A execução obrigatória
    /// é feita por `Executor::run`, que exige `AuthorizedAction`.
    pub fn authorize(&self, action: &Action) -> Result<AuthorizedAction, Verdict> {
        if !self.limits.permits(action) {
            return Err(Verdict::Denied {
                reason: "autonomy limit exceeded".into(),
            });
        }

        match self.gate.evaluate(action) {
            Verdict::Allowed => Ok(AuthorizedAction {
                action: action.clone(),
                capabilities: self.capabilities.clone(),
            }),
            Verdict::Denied { reason } => Err(Verdict::Denied { reason }),
            Verdict::NotEvaluated => Err(Verdict::Denied {
                reason: "verification not evaluated; fail-closed".into(),
            }),
        }
    }
}
