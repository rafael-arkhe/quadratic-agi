pub mod consensus;

use consensus::MysticetiConsensusEngine;

#[tokio::main]
async fn main() {
    println!("Starting Arkhe Hyperspace Node Service...");
    let engine = MysticetiConsensusEngine::new("node_hyperspace_1".into());
    println!("Hyperspace Mysticeti DAG consensus engine initialized");
    engine.start().await;
}
