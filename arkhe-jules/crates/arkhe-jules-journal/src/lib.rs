use arkhe_jules_core::ContentHash;
use std::collections::HashMap;
use std::sync::Mutex;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Pending,
    Completed,
    Failed,
    ManualReconciliationRequired,
}

#[derive(Debug, Clone)]
pub enum AdmissionResult {
    New,
    RetryIdempotent {
        operation_id: ContentHash,
        parameters_digest: ContentHash,
    },
    Conflict {
        operation_id: ContentHash,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalEntry {
    pub operation_id: ContentHash,
    pub parameters_digest: ContentHash,
    pub status: Status,
    pub conflicted: bool,
}

#[derive(Debug, Clone)]
struct Entry {
    parameters_digest: ContentHash,
    status: Status,
    conflicted: bool,
    response: Option<Vec<u8>>,
}

pub struct InMemoryJournal {
    inner: Mutex<HashMap<ContentHash, Entry>>,
}

impl InMemoryJournal {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
        }
    }

    pub fn admit_operation(
        &self,
        operation_id: ContentHash,
        parameters_digest: ContentHash,
    ) -> AdmissionResult {
        let mut g = self.inner.lock().unwrap();
        match g.get_mut(&operation_id) {
            None => {
                g.insert(
                    operation_id,
                    Entry {
                        parameters_digest,
                        status: Status::Pending,
                        conflicted: false,
                        response: None,
                    },
                );
                AdmissionResult::New
            }
            Some(e) if e.conflicted => AdmissionResult::Conflict { operation_id },
            Some(e) if e.parameters_digest == parameters_digest => {
                AdmissionResult::RetryIdempotent {
                    operation_id,
                    parameters_digest,
                }
            }
            Some(e) => {
                e.conflicted = true;
                AdmissionResult::Conflict { operation_id }
            }
        }
    }

    pub fn get_entry(&self, operation_id: &ContentHash) -> Option<JournalEntry> {
        self.inner
            .lock()
            .unwrap()
            .get(operation_id)
            .map(|e| JournalEntry {
                operation_id: *operation_id,
                parameters_digest: e.parameters_digest,
                status: e.status,
                conflicted: e.conflicted,
            })
    }

    pub fn get_status(&self, operation_id: &ContentHash) -> Option<Status> {
        self.inner
            .lock()
            .unwrap()
            .get(operation_id)
            .map(|e| e.status)
    }

    pub fn get_response(&self, operation_id: &ContentHash) -> Option<Vec<u8>> {
        self.inner
            .lock()
            .unwrap()
            .get(operation_id)
            .and_then(|e| e.response.clone())
    }

    pub fn mark_completed(&self, operation_id: ContentHash, response: Vec<u8>) {
        let mut g = self.inner.lock().unwrap();
        if let Some(e) = g.get_mut(&operation_id) {
            e.status = Status::Completed;
            e.response = Some(response);
        }
    }

    pub fn mark_failed(&self, operation_id: ContentHash) {
        let mut g = self.inner.lock().unwrap();
        if let Some(e) = g.get_mut(&operation_id) {
            e.status = Status::Failed;
        }
    }
}

impl Default for InMemoryJournal {
    fn default() -> Self {
        Self::new()
    }
}
