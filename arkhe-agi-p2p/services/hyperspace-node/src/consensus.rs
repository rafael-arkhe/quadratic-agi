use arkhe_hyperspace_sdk::{ConsensusError, MysticetiDagState};
use std::collections::HashMap;

pub struct MysticetiConsensusEngine {
    pub node_id: String,
    pub dag: MysticetiDagState,
}

impl MysticetiConsensusEngine {
    pub fn new(node_id: String) -> Self {
        Self {
            node_id,
            dag: MysticetiDagState::new(),
        }
    }

    pub fn with_validators(
        node_id: String,
        validators: HashMap<String, [u8; 32]>,
    ) -> Result<Self, ConsensusError> {
        Ok(Self {
            node_id,
            dag: MysticetiDagState::with_validators(validators)?,
        })
    }

    pub async fn start(&self) {
        println!("Node {} advancing DAG consensus rounds...", self.node_id);
    }
}
