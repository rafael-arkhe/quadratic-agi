use crate::{state_machine, EffectReversibility, Status};
use arkhe_jules_core::ContentHash;
use serde::{Deserialize, Serialize};
#[cfg(any(test, feature = "test-utils"))]
use std::collections::HashMap;
#[cfg(any(test, feature = "test-utils"))]
use std::sync::Mutex;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Entry {
    pub(crate) parameters_digest: ContentHash,
    pub(crate) status: Status,
    #[serde(default)]
    pub(crate) conflicted: bool,
    #[serde(default)]
    pub(crate) response: Option<Vec<u8>>,
    #[serde(default)]
    pub(crate) lease_id: Option<String>,
    #[serde(default)]
    pub(crate) lease_expires_at: Option<i64>,
    #[serde(default)]
    pub(crate) policy_digest: Option<ContentHash>,
    #[serde(default)]
    pub(crate) safety_clearance_hash: Option<ContentHash>,
    #[serde(default)]
    pub(crate) pre_dispatch_evidence_digest: Option<ContentHash>,
    #[serde(default)]
    pub(crate) session_name: Option<String>,
    #[serde(default)]
    pub(crate) session_url: Option<String>,
    #[serde(default)]
    pub(crate) failure_reason: Option<String>,
    #[serde(default)]
    pub(crate) request_payload: Option<Vec<u8>>,
    #[serde(default)]
    pub(crate) admitted_expires_at: Option<i64>,
    #[serde(default)]
    pub(crate) reconcile_owner_id: Option<String>,
    #[serde(default)]
    pub(crate) reconcile_lease_expires_at: Option<i64>,
    #[serde(default)]
    pub(crate) fencing_epoch: u64,
    #[serde(default)]
    pub(crate) effect_reversibility: EffectReversibility,
}

impl Entry {
    pub(crate) fn as_snapshot(
        &self,
        operation_id: ContentHash,
    ) -> state_machine::EntrySnapshot<'_> {
        state_machine::EntrySnapshot {
            operation_id,
            parameters_digest: self.parameters_digest,
            status: self.status,
            conflicted: self.conflicted,
            lease_id: self.lease_id.as_deref(),
            lease_expires_at: self.lease_expires_at,
            policy_digest: self.policy_digest,
            safety_clearance_hash: self.safety_clearance_hash,
            pre_dispatch_evidence_digest: self.pre_dispatch_evidence_digest,
            session_name: self.session_name.as_deref(),
            effect_reversibility: self.effect_reversibility,
        }
    }
}

#[cfg(any(test, feature = "test-utils"))]
pub struct InMemoryJournal {
    pub(crate) inner: Mutex<HashMap<ContentHash, Entry>>,
}
