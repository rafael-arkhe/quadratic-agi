use arkhe_omninode_client::CidV1;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

#[derive(Clone, Default)]
pub struct ChunkStorage {
    chunks: Arc<Mutex<HashMap<String, Vec<u8>>>>,
}

impl ChunkStorage {
    pub fn new() -> Self {
        Self {
            chunks: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn put(&self, cid: CidV1, data: Vec<u8>) {
        let mut map = self.chunks.lock().unwrap();
        map.insert(cid.to_string_repr(), data);
    }

    pub fn get(&self, cid: &CidV1) -> Option<Vec<u8>> {
        let map = self.chunks.lock().unwrap();
        map.get(&cid.to_string_repr()).cloned()
    }

    pub fn get_by_cid_str(&self, cid: &str) -> Option<Vec<u8>> {
        let map = self.chunks.lock().unwrap();
        map.get(cid).cloned()
    }
}
