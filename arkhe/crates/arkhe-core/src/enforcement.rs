//! Gate fail-closed.

use crate::autonomy::Action;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Allowed,
    Denied { reason: String },
    NotEvaluated,
}

pub trait Verifier: Send + Sync {
    fn name(&self) -> &str;
    fn verify(&self, action: &Action) -> Verdict;
}

pub struct FailClosedGate {
    verifiers: Vec<Box<dyn Verifier>>,
}

impl FailClosedGate {
    pub fn new() -> Self {
        Self {
            verifiers: Vec::new(),
        }
    }

    pub fn register(&mut self, verifier: Box<dyn Verifier>) {
        self.verifiers.push(verifier);
    }

    /// Fail-closed:
    /// - Lista vazia → `Denied`.
    /// - Qualquer `NotEvaluated` ou `Denied` → `Denied`.
    /// - Todos devem retornar `Allowed`.
    pub fn evaluate(&self, action: &Action) -> Verdict {
        if self.verifiers.is_empty() {
            return Verdict::Denied {
                reason: "no verifiers configured; fail-closed".into(),
            };
        }

        for v in &self.verifiers {
            match v.verify(action) {
                Verdict::Allowed => continue,
                Verdict::Denied { reason } => {
                    return Verdict::Denied { reason };
                }
                Verdict::NotEvaluated => {
                    return Verdict::Denied {
                        reason: format!("verifier {} not evaluated", v.name()),
                    };
                }
            }
        }
        Verdict::Allowed
    }
}

impl Default for FailClosedGate {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::autonomy::{Action, Operation};

    struct AlwaysAllowed;
    impl Verifier for AlwaysAllowed {
        fn name(&self) -> &str {
            "always-allowed"
        }
        fn verify(&self, _: &Action) -> Verdict {
            Verdict::Allowed
        }
    }

    struct AlwaysDenied;
    impl Verifier for AlwaysDenied {
        fn name(&self) -> &str {
            "always-denied"
        }
        fn verify(&self, _: &Action) -> Verdict {
            Verdict::Denied {
                reason: "policy".into(),
            }
        }
    }

    struct NeverEvaluated;
    impl Verifier for NeverEvaluated {
        fn name(&self) -> &str {
            "never-evaluated"
        }
        fn verify(&self, _: &Action) -> Verdict {
            Verdict::NotEvaluated
        }
    }

    #[test]
    fn empty_gate_denies() {
        let gate = FailClosedGate::new();
        let action = Action::new(Operation::Test);
        assert!(matches!(gate.evaluate(&action), Verdict::Denied { .. }));
    }

    #[test]
    fn all_allowed_passes() {
        let mut gate = FailClosedGate::new();
        gate.register(Box::new(AlwaysAllowed));
        let action = Action::new(Operation::Test);
        assert_eq!(gate.evaluate(&action), Verdict::Allowed);
    }

    #[test]
    fn any_denied_denies() {
        let mut gate = FailClosedGate::new();
        gate.register(Box::new(AlwaysAllowed));
        gate.register(Box::new(AlwaysDenied));
        let action = Action::new(Operation::Test);
        assert!(matches!(gate.evaluate(&action), Verdict::Denied { .. }));
    }

    #[test]
    fn not_evaluated_denies() {
        let mut gate = FailClosedGate::new();
        gate.register(Box::new(NeverEvaluated));
        let action = Action::new(Operation::Test);
        assert!(matches!(gate.evaluate(&action), Verdict::Denied { .. }));
    }
}
