use hyperspace_node_service::consensus::MysticetiConsensusEngine;
use std::net::SocketAddr;

#[tokio::main]
async fn main() {
    println!("Starting Arkhe Hyperspace Node Service...");
    let node_id =
        std::env::var("HYPERSPACE_NODE_ID").unwrap_or_else(|_| "node_hyperspace_1".into());
    let bind_addr: SocketAddr = std::env::var("HYPERSPACE_BIND_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:9100".into())
        .parse()
        .expect("HYPERSPACE_BIND_ADDR must be a valid SocketAddr");

    let engine = MysticetiConsensusEngine::new(node_id);
    println!("Hyperspace Mysticeti DAG consensus engine initialized");
    if let Err(err) = engine.start(bind_addr).await {
        eprintln!("Hyperspace node error: {err}");
        std::process::exit(1);
    }
}
