use crate::cid::CidV1;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelWeightChunk {
    pub layer_index: usize,
    pub block_name: String,
    pub raw_data: Vec<u8>,
    pub cid: CidV1,
}

pub struct TransformerBlockChunker;

impl TransformerBlockChunker {
    pub fn chunk_model_layers(layers: Vec<(usize, String, Vec<u8>)>) -> Vec<ModelWeightChunk> {
        layers
            .into_iter()
            .map(|(layer_index, block_name, raw_data)| {
                let cid = CidV1::from_bytes(&raw_data);
                ModelWeightChunk {
                    layer_index,
                    block_name,
                    raw_data,
                    cid,
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_chunker() {
        let fake_layers = vec![
            (0, "blk.0.attn_q".to_string(), vec![1, 2, 3, 4]),
            (1, "blk.1.attn_q".to_string(), vec![5, 6, 7, 8]),
        ];
        let chunks = TransformerBlockChunker::chunk_model_layers(fake_layers);
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].layer_index, 0);
        assert_eq!(chunks[0].cid, CidV1::from_bytes(&[1, 2, 3, 4]));
    }
}
