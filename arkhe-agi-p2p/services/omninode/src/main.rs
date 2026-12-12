use omninode_service::server::OmniNodeServer;
use omninode_service::storage::ChunkStorage;

#[tokio::main]
async fn main() {
    println!("Iniciando serviço Arkhe OmniNode...");
    let storage = ChunkStorage::new();
    let server = OmniNodeServer::new(storage, 9001);
    println!("Servidor OmniNode inicializado na porta 9001");
    if let Err(err) = server.run().await {
        eprintln!("Erro ao executar servidor OmniNode: {err}");
        std::process::exit(1);
    }
}
