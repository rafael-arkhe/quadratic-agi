//! Executor obrigatório com capacidades vinculadas à ação autorizada.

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
}

impl<E: Effect> Executor<E> {
    pub fn new(effect: E) -> Self {
        Self { effect }
    }

    /// Executa uma ação autorizada. Exige o token `AuthorizedAction`.
    pub fn run(&self, auth: AuthorizedAction, required: &Capability) -> Result<(), String> {
        if !auth.capabilities.has(required) {
            return Err(format!("capability {} not granted", required.0));
        }
        self.effect.apply(&auth.action)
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
}
