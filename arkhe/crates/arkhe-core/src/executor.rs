//! Executor obrigatório com capacidades vinculadas à ação autorizada.

use std::sync::Arc;

use arkhe_wormgraph::{
    current_unix_timestamp, spawn_ephemeral_isolated_client, EvidentialLogClient,
    FailClosedErrorClient,
};

use crate::autonomy::{Action, Operation};
use crate::capabilities::{Capability, CapabilityNamespace};

/// Token de autorização emitido exclusivamente por [`crate::ArkheKernel::authorize`].
///
/// Os campos são selados com `pub(crate)` para impedir construção externa:
///
/// ```compile_fail
/// use arkhe_core::{Action, AuthorizedAction, CapabilityNamespace, Operation};
///
/// let _forged = AuthorizedAction {
///     action: Action::new(Operation::WriteFile),
///     capabilities: CapabilityNamespace::new(),
/// };
/// ```
#[derive(Debug)]
pub struct AuthorizedAction {
    pub(crate) action: Action,
    pub(crate) capabilities: CapabilityNamespace,
}

impl AuthorizedAction {
    pub fn action(&self) -> &Action {
        &self.action
    }

    pub fn capabilities(&self) -> &CapabilityNamespace {
        &self.capabilities
    }
}

/// Efeito real de uma ação. Implementações concretas fazem I/O.
pub trait Effect: Send + Sync {
    fn apply(&self, action: &Action) -> Result<(), String>;
}

/// Gancho de aprovação de governança pré-execução para ações sensíveis (ex.: `Operation::ModelUpdate`).
pub type GovernanceApprovalHook = Arc<dyn Fn(&Action) -> bool + Send + Sync>;

pub struct Executor<E: Effect> {
    effect: E,
    evidential_client: Arc<dyn EvidentialLogClient>,
    governance_hook: Option<GovernanceApprovalHook>,
}

impl<E: Effect> Executor<E> {
    pub fn new(effect: E) -> Self {
        let evidential_client = spawn_ephemeral_isolated_client()
            .unwrap_or_else(|e| Arc::new(FailClosedErrorClient::new(e.to_string())));
        Self::with_evidential_client(effect, evidential_client)
    }

    pub fn with_evidential_client(
        effect: E,
        evidential_client: Arc<dyn EvidentialLogClient>,
    ) -> Self {
        Self {
            effect,
            evidential_client,
            governance_hook: None,
        }
    }

    /// Configura o predicado de governança pré-execução exigido para aprovar `Operation::ModelUpdate`.
    pub fn with_governance_hook<F>(mut self, hook: F) -> Self
    where
        F: Fn(&Action) -> bool + Send + Sync + 'static,
    {
        self.governance_hook = Some(Arc::new(hook));
        self
    }

    pub fn evidential_client(&self) -> &Arc<dyn EvidentialLogClient> {
        &self.evidential_client
    }

    /// Executa uma ação autorizada. Exige o token `AuthorizedAction` e registra
    /// intenção + resultado no daemon evidencial isolado em modo fail-closed
    /// (nenhum efeito é aplicado se o registro evidencial ou a aprovação de governança falhar).
    pub fn run(&self, auth: AuthorizedAction, required: &Capability) -> Result<(), String> {
        if !auth.capabilities.has(required) {
            return Err(format!("capability {} not granted", required.0));
        }

        if auth.action.operation == Operation::ModelUpdate {
            let approved = self
                .governance_hook
                .as_ref()
                .map(|hook| hook(&auth.action))
                .unwrap_or(false);
            if !approved {
                return Err(
                    "model update denied: governance approval hook required and must approve"
                        .into(),
                );
            }
        }

        let intent_payload = serde_json::to_vec(&serde_json::json!({
            "kind": "executor.intent",
            "operation": format!("{:?}", auth.action.operation),
            "required_capability": required.0,
        }))
        .map_err(|e| format!("evidential serialization failed closed: {e}"))?;

        self.evidential_client
            .append(intent_payload, current_unix_timestamp())
            .map_err(|e| format!("evidential log failed closed before execution: {e}"))?;

        let result = self.effect.apply(&auth.action);

        let completion_payload = serde_json::to_vec(&serde_json::json!({
            "kind": "executor.completed",
            "operation": format!("{:?}", auth.action.operation),
            "ok": result.is_ok(),
        }))
        .map_err(|e| format!("evidential serialization failed closed: {e}"))?;

        self.evidential_client
            .append(completion_payload, current_unix_timestamp())
            .map_err(|e| format!("evidential log failed closed after execution: {e}"))?;

        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::autonomy::{Action, Operation};
    use std::sync::Mutex;

    struct RecordingEffect {
        calls: Mutex<Vec<Operation>>,
    }

    impl Effect for RecordingEffect {
        fn apply(&self, action: &Action) -> Result<(), String> {
            self.calls.lock().unwrap().push(action.operation.clone());
            Ok(())
        }
    }

    #[test]
    fn executor_requires_capability() {
        let effect = RecordingEffect {
            calls: Mutex::new(Vec::new()),
        };
        let executor = Executor::new(effect);
        let auth = AuthorizedAction {
            action: Action::new(Operation::WriteFile),
            capabilities: CapabilityNamespace::new(),
        };
        let required = Capability("write".into());
        assert!(executor.run(auth, &required).is_err());
    }

    #[test]
    fn executor_runs_with_capability() {
        let effect = RecordingEffect {
            calls: Mutex::new(Vec::new()),
        };
        let executor = Executor::new(effect);
        let mut caps = CapabilityNamespace::new();
        caps.grant(Capability("write".into()));
        let auth = AuthorizedAction {
            action: Action::new(Operation::WriteFile),
            capabilities: caps,
        };
        assert!(executor.run(auth, &Capability("write".into())).is_ok());
    }

    #[test]
    fn executor_denies_model_update_without_governance_approval() {
        let effect = RecordingEffect {
            calls: Mutex::new(Vec::new()),
        };
        let executor = Executor::new(effect);
        let mut caps = CapabilityNamespace::new();
        caps.grant(Capability("model_update".into()));
        let auth = AuthorizedAction {
            action: Action::new(Operation::ModelUpdate),
            capabilities: caps,
        };
        let err = executor
            .run(auth, &Capability("model_update".into()))
            .expect_err("ModelUpdate must be denied without governance approval hook");
        assert!(err.contains("governance approval"));
    }

    #[test]
    fn executor_denies_model_update_when_governance_hook_rejects() {
        let effect = RecordingEffect {
            calls: Mutex::new(Vec::new()),
        };
        let executor = Executor::new(effect).with_governance_hook(|_| false);
        let mut caps = CapabilityNamespace::new();
        caps.grant(Capability("model_update".into()));
        let auth = AuthorizedAction {
            action: Action::new(Operation::ModelUpdate),
            capabilities: caps,
        };
        assert!(executor
            .run(auth, &Capability("model_update".into()))
            .is_err());
    }

    #[test]
    fn executor_allows_model_update_when_governance_hook_approves() {
        let effect = RecordingEffect {
            calls: Mutex::new(Vec::new()),
        };
        let executor =
            Executor::new(effect).with_governance_hook(|a| a.operation == Operation::ModelUpdate);
        let mut caps = CapabilityNamespace::new();
        caps.grant(Capability("model_update".into()));
        let auth = AuthorizedAction {
            action: Action::new(Operation::ModelUpdate),
            capabilities: caps,
        };
        assert!(executor
            .run(auth, &Capability("model_update".into()))
            .is_ok());
    }
}
