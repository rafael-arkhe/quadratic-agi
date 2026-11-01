pub mod storage;
pub mod server;

use server::OmniNodeServer;
use storage::ChunkStorage;

#[tokio::main]
async fn main() {
    println!("Starting Arkhe OmniNode Service...");
    let storage = ChunkStorage::new();
    let server = OmniNodeServer::new(storage, 9001);
    println!("OmniNode P2P server initialized on port 9001");
    server.run().await;
}
