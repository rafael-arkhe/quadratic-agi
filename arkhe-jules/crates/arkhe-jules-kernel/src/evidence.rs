use arkhe_jules_core::{ContentHash, WorkerExecutionRecord};

#[derive(Debug, Clone)]
pub enum Evidence {
    WorkerExecution(WorkerExecutionRecord),
    Verification { record_hash: ContentHash, verified: bool },
    Approval { record_hash: ContentHash, signers: usize },
}

pub trait EvidenceStore: Send + Sync {
    fn get(&self, hash: &ContentHash) -> Option<Evidence>;
}

pub struct InMemoryEvidenceStore {
    inner: std::sync::Mutex<std::collections::HashMap<ContentHash, Evidence>>,
}

impl InMemoryEvidenceStore {
    pub fn new() -> Self {
        Self { inner: std::sync::Mutex::new(std::collections::HashMap::new()) }
    }

    pub fn insert(&self, hash: ContentHash, ev: Evidence) {
        self.inner.lock().unwrap().insert(hash, ev);
    }
}

impl Default for InMemoryEvidenceStore {
    fn default() -> Self { Self::new() }
}

impl EvidenceStore for InMemoryEvidenceStore {
    fn get(&self, hash: &ContentHash) -> Option<Evidence> {
        self.inner.lock().unwrap().get(hash).cloned()
    }
}
