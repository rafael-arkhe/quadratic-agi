use arkhe_hyperspace_sdk::MysticetiDagState;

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

    pub async fn start(&self) {
        println!("Node {} advancing DAG consensus rounds...", self.node_id);
    }
}
