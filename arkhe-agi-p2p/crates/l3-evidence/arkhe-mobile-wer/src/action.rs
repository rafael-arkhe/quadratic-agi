use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MobileAction {
    /// Neural inference executed or routed locally
    InferenceExecution {
        model_name: String,
        token_count: u32,
    },
    /// Model layer/block fetched from P2P
    WeightChunkFetched {
        cid: String,
    },
    /// Agent policy state transition or autonomous deliberation
    AgentDecision {
        policy_id: String,
        decision_code: u32,
    },
    /// Checkpoint bagging event
    MmrCheckpointSealed,
}
