use omninode_service::server::OmniNodeServer;
use omninode_service::storage::ChunkStorage;

#[tokio::main]
async fn main() {
    println!("Starting Arkhe OmniNode Service...");
    let port: u16 = std::env::var("OMNINODE_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(9001);
    let storage = ChunkStorage::new();
    let server = OmniNodeServer::new(storage, port);
    println!("OmniNode P2P server initialized on port {port}");
    if let Err(err) = server.run().await {
        eprintln!("OmniNode server error: {err}");
        std::process::exit(1);
    }
}
