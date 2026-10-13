//! Limites de autonomia com classificação por política.

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Operation {
    Test,
    ReadFile,
    WriteFile,
    NetworkCall,
    ModelUpdate,
    Replicate,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Action {
    pub operation: Operation,
}

impl Action {
    pub fn new(operation: Operation) -> Self {
        Self { operation }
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
        if self.policy.is_consequential(&action.operation) && !self.allow_consequential {
            return false;
        }
        true
    }
}

impl Default for AutonomyLimits<DefaultPolicy> {
    fn default() -> Self {
        Self {
            policy: DefaultPolicy,
            allow_consequential: true,
        }
    }
}
