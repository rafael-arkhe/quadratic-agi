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
pub use enforcement::{FailClosedGate, Verdict, Verifier};
pub use executor::{AuthorizedAction, Effect, Executor};
pub use registry::{invariants, VerificationOutcome};

use std::sync::Arc;

use arkhe_wormgraph::{
    current_unix_timestamp, spawn_ephemeral_isolated_client, EvidentialLogClient,
    FailClosedErrorClient,
};

pub struct ArkheKernel<P: Policy = DefaultPolicy> {
    gate: FailClosedGate,
    limits: AutonomyLimits<P>,
    capabilities: CapabilityNamespace,
    evidential_client: Arc<dyn EvidentialLogClient>,
}

impl<P: Policy> ArkheKernel<P> {
    pub fn new(
        gate: FailClosedGate,
        limits: AutonomyLimits<P>,
        capabilities: CapabilityNamespace,
    ) -> Self {
        let evidential_client = spawn_ephemeral_isolated_client()
            .unwrap_or_else(|e| Arc::new(FailClosedErrorClient::new(e.to_string())));
        Self::with_evidential_client(gate, limits, capabilities, evidential_client)
    }

    pub fn with_evidential_client(
        gate: FailClosedGate,
        limits: AutonomyLimits<P>,
        capabilities: CapabilityNamespace,
        evidential_client: Arc<dyn EvidentialLogClient>,
    ) -> Self {
        Self {
            gate,
            limits,
            capabilities,
            evidential_client,
        }
    }

    pub fn evidential_client(&self) -> &Arc<dyn EvidentialLogClient> {
        &self.evidential_client
    }

    /// Autoriza uma ação. Retorna um token que o executor exige.
    ///
    /// Regista cada decisão de autorização no daemon evidencial isolado em modo
    /// fail-closed: se o registo falhar, a autorização é negada.
    ///
    /// ATENÇÃO: este método NÃO executa efeitos. A execução obrigatória
    /// é feita por `Executor::run`, que exige `AuthorizedAction`.
    pub fn authorize(&self, action: &Action) -> Result<AuthorizedAction, Verdict> {
        let decision = if !self.limits.permits(action) {
            Err(Verdict::Denied {
                reason: "autonomy limit exceeded".into(),
            })
        } else {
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
        };

        let event = serde_json::json!({
            "kind": "kernel.authorize",
            "operation": format!("{:?}", action.operation),
            "outcome": match &decision {
                Ok(_) => "allowed".to_string(),
                Err(Verdict::Denied { reason }) => format!("denied:{reason}"),
                Err(Verdict::NotEvaluated) => "not_evaluated".to_string(),
                Err(Verdict::Allowed) => "allowed".to_string(),
            },
        });
        let payload = serde_json::to_vec(&event).map_err(|e| Verdict::Denied {
            reason: format!("evidential serialization failed closed: {e}"),
        })?;
        self.evidential_client
            .append(payload, current_unix_timestamp())
            .map_err(|e| Verdict::Denied {
                reason: format!("evidential log failed closed: {e}"),
            })?;

        decision
    }
}
