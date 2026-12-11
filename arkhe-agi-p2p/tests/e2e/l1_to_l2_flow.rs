use arkhe_afir::{AfirReceipt, AfirSigner, AfirVerifier};
use arkhe_crypto::MlDsa65KeyPair;
use arkhe_omninode_client::{ContentAddressedFetcher, MockLibp2pFetcher, TransformerBlockChunker};
use arkhe_spice::InferenceChain;

#[test]
fn test_l1_to_l2_flow() {
    // 1. L1: Chunker creates model chunks and CidV1 from raw weights
    let weight_bytes = b"llama3-block-layer-0-qkv-projection";
    let layers = vec![(0, "blk.0.attn".to_string(), weight_bytes.to_vec())];
    let chunks = TransformerBlockChunker::chunk_model_layers(layers);
    let chunk = &chunks[0];

    // Store in P2P mock fetcher
    let mut fetcher = MockLibp2pFetcher::new();
    fetcher.insert(&chunk.cid, chunk.raw_data.clone());

    // Retrieve chunk and verify integrity
    let fetched = fetcher.fetch(&chunk.cid).expect("Fetch chunk from P2P");
    assert!(fetcher.verify_chunk(&chunk.cid, &fetched));

    // 2. L2: Run inference step, compute inference_root via SPICE Merkle tree
    let mut chain = InferenceChain::new();
    let prompt_tokens = b"Why is P2P AGI resilient?";
    let input_digest = arkhe_core::hash_blake3(prompt_tokens);
    let output_digest = arkhe_core::hash_blake3(b"Decentralized trust and verifiable proofs.");

    let inference_root = chain.append_step(input_digest, output_digest);

    // 3. Issue AFiR post-quantum receipt (ML-DSA-65, TEE-free)
    let afir_key = MlDsa65KeyPair::generate();
    let trusted_keys = vec![afir_key.public.clone()];
    let signer = AfirSigner::new(afir_key);
    let receipt: AfirReceipt = signer
        .issue_receipt(
            "sess-e2e-001",
            1,
            1770000000,
            [0x21; 16],
            &chunk.cid.to_string_repr(),
            input_digest,
            output_digest,
            inference_root,
        )
        .unwrap();

    // 4. Verify receipt offline against inference_root without contacting node
    assert!(AfirVerifier::verify_offline(&receipt, &trusted_keys).is_ok());
    assert_eq!(receipt.inference_root, inference_root);
    assert_eq!(receipt.model_weights_cid, chunk.cid.to_string_repr());
}
