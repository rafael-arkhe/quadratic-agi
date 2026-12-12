//! Executor obrigatório com capacidades vinculadas à ação autorizada.

use std::sync::Arc;

use arkhe_wormgraph::{current_unix_timestamp, EvidentialLogClient, UnixEvidentialClient};

use crate::autonomy::Action;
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

pub struct Executor<E: Effect> {
    effect: E,
    evidential_client: Arc<dyn EvidentialLogClient>,
}

impl<E: Effect> Executor<E> {
    pub fn new(effect: E) -> Self {
        Self::with_evidential_client(effect, UnixEvidentialClient::from_env())
    }

    pub fn with_evidential_client(
        effect: E,
        evidential_client: Arc<dyn EvidentialLogClient>,
    ) -> Self {
        Self {
            effect,
            evidential_client,
        }
    }

    pub fn evidential_client(&self) -> &Arc<dyn EvidentialLogClient> {
        &self.evidential_client
    }

    /// Executa uma ação autorizada. Exige o token `AuthorizedAction` e regista
    /// intenção + resultado no daemon evidencial isolado em modo fail-closed
    /// (nenhum efeito é aplicado se o registo evidencial falhar).
    pub fn run(&self, auth: AuthorizedAction, required: &Capability) -> Result<(), String> {
        if !auth.capabilities.has(required) {
            let denial_payload = serde_json::to_vec(&serde_json::json!({
                "kind": "executor.capability_denied",
                "operation": format!("{:?}", auth.action.operation),
                "required_capability": required.0,
            }))
            .map_err(|e| format!("evidential serialization failed closed: {e}"))?;
            let ts = current_unix_timestamp()
                .map_err(|e| format!("evidential clock failed closed: {e}"))?;
            self.evidential_client
                .append(denial_payload, ts)
                .map_err(|e| format!("evidential log failed closed on capability denial: {e}"))?;
            return Err(format!("capability {} not granted", required.0));
        }

        let intent_payload = serde_json::to_vec(&serde_json::json!({
            "kind": "executor.intent",
            "operation": format!("{:?}", auth.action.operation),
            "required_capability": required.0,
        }))
        .map_err(|e| format!("evidential serialization failed closed: {e}"))?;

        let intent_ts =
            current_unix_timestamp().map_err(|e| format!("evidential clock failed closed: {e}"))?;
        self.evidential_client
            .append(intent_payload, intent_ts)
            .map_err(|e| format!("evidential log failed closed before execution: {e}"))?;

        let result = self.effect.apply(&auth.action);

        let completion_payload = serde_json::to_vec(&serde_json::json!({
            "kind": "executor.completed",
            "operation": format!("{:?}", auth.action.operation),
            "ok": result.is_ok(),
        }))
        .map_err(|e| format!("evidential serialization failed closed: {e}"))?;

        let completion_ts =
            current_unix_timestamp().map_err(|e| format!("evidential clock failed closed: {e}"))?;
        self.evidential_client
            .append(completion_payload, completion_ts)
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
        let client =
            arkhe_wormgraph::spawn_ephemeral_isolated_client().expect("ephemeral test daemon");
        let executor = Executor::with_evidential_client(effect, Arc::clone(&client));
        let auth = AuthorizedAction {
            action: Action::new(Operation::WriteFile),
            capabilities: CapabilityNamespace::new(),
        };
        let required = Capability("write".into());
        assert!(executor.run(auth, &required).is_err());

        let records = client.all_records().expect("all_records");
        assert_eq!(records.len(), 1);
        let event: serde_json::Value =
            serde_json::from_slice(&records[0].payload).expect("valid json payload");
        assert_eq!(event["kind"], "executor.capability_denied");
        assert_eq!(event["required_capability"], "write");
    }

    #[test]
    fn executor_runs_with_capability() {
        let effect = RecordingEffect {
            calls: Mutex::new(Vec::new()),
        };
        let client =
            arkhe_wormgraph::spawn_ephemeral_isolated_client().expect("ephemeral test daemon");
        let executor = Executor::with_evidential_client(effect, client);
        let mut caps = CapabilityNamespace::new();
        caps.grant(Capability("write".into()));
        let auth = AuthorizedAction {
            action: Action::new(Operation::WriteFile),
            capabilities: caps,
        };
        assert!(executor.run(auth, &Capability("write".into())).is_ok());
    }
}
