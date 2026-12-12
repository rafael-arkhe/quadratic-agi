//! Namespaces de capacidade.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Capability(pub String);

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
