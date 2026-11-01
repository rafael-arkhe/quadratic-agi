use crate::storage::ChunkStorage;

pub struct OmniNodeServer {
    pub storage: ChunkStorage,
    pub port: u16,
}

impl OmniNodeServer {
    pub fn new(storage: ChunkStorage, port: u16) -> Self {
        Self { storage, port }
    }

    pub async fn run(&self) {
        println!("OmniNode server listening on 0.0.0.0:{}", self.port);
    }
}
