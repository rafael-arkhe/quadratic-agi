//! Namespaces de capacidade explícita (`INV-ARKHE-04`).

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

/// Capacidade explícita exigida para autorizar efeitos colaterais.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Capability(pub String);

/// Conjunto de capacidades explicitamente concedidas a um contexto de execução.
#[derive(Debug, Clone, Default)]
pub struct CapabilityNamespace {
    granted: HashSet<Capability>,
}

impl CapabilityNamespace {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn grant(&mut self, cap: Capability) {
        self.granted.insert(cap);
    }

    pub fn has(&self, cap: &Capability) -> bool {
        self.granted.contains(cap)
    }
}
