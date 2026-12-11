use crate::cid::CidV1;
use std::collections::HashMap;

pub trait ContentAddressedFetcher {
    fn fetch(&self, cid: &CidV1) -> Result<Vec<u8>, FetchError>;
    fn verify_chunk(&self, cid: &CidV1, data: &[u8]) -> bool {
        let computed = CidV1::from_bytes(data);
        computed == *cid
    }
}

pub struct MockLibp2pFetcher {
    storage: HashMap<String, Vec<u8>>,
}

impl MockLibp2pFetcher {
    pub fn new() -> Self {
        Self {
            storage: HashMap::new(),
        }
    }

    pub fn insert(&mut self, cid: &CidV1, data: Vec<u8>) {
        self.storage.insert(cid.to_string_repr(), data);
    }
}

impl Default for MockLibp2pFetcher {
    fn default() -> Self {
        Self::new()
    }
}

impl ContentAddressedFetcher for MockLibp2pFetcher {
    fn fetch(&self, cid: &CidV1) -> Result<Vec<u8>, FetchError> {
        self.storage
            .get(&cid.to_string_repr())
            .cloned()
            .ok_or_else(|| FetchError::NotFound(cid.to_string_repr()))
    }
}

#[derive(thiserror::Error, Debug)]
pub enum FetchError {
    #[error("Chunk não encontrado na DHT P2P: {0}")]
    NotFound(String),
    #[error("Falha de integridade do chunk: esperado {0}")]
    IntegrityMismatch(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fetch_and_verify() {
        let mut fetcher = MockLibp2pFetcher::new();
        let chunk_data = b"llama3-block-0-tensor";
        let cid = CidV1::from_bytes(chunk_data);
        fetcher.insert(&cid, chunk_data.to_vec());

        let retrieved = fetcher.fetch(&cid).unwrap();
        assert!(fetcher.verify_chunk(&cid, &retrieved));
        assert!(!fetcher.verify_chunk(&cid, b"corrupted-data"));
    }
}
