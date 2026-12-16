use arkhe_omninode_client::{
    CidV1, ContentAddressedFetcher, FetchError, Libp2pChunkServer, Libp2pContentFetcher,
};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_libp2p_fetcher_retrieves_and_verifies_chunks_over_real_transport() {
    let server = Libp2pChunkServer::start("/ip4/127.0.0.1/tcp/0".parse().unwrap())
        .await
        .expect("start libp2p chunk server");

    let chunk_data = b"arkhe-llama3-layer-0-attention-weights-verified".to_vec();
    let cid = CidV1::from_bytes(&chunk_data);
    server.insert(&cid, chunk_data.clone());

    let tampered_cid = CidV1::from_bytes(b"expected-honest-weights");
    server.insert_raw(
        tampered_cid.to_string_repr(),
        b"maliciously-substituted-weights".to_vec(),
    );

    let fetcher = Libp2pContentFetcher::new(vec![(server.peer_id(), server.listen_addr().clone())]);

    // 1. Async fetch retrieves verified chunk over real libp2p transport
    let retrieved = fetcher
        .fetch_async(&cid)
        .await
        .expect("fetch valid chunk over libp2p");
    assert_eq!(retrieved, chunk_data);
    assert!(fetcher.verify_chunk(&cid, &retrieved));

    // 2. Sync ContentAddressedFetcher trait method works cleanly too
    let sync_retrieved = fetcher
        .fetch(&cid)
        .expect("sync ContentAddressedFetcher::fetch over libp2p");
    assert_eq!(sync_retrieved, chunk_data);

    // 3. Missing chunk returns FetchError::NotFound
    let missing_cid = CidV1::from_bytes(b"nonexistent-chunk");
    assert!(matches!(
        fetcher.fetch_async(&missing_cid).await,
        Err(FetchError::NotFound(_))
    ));

    // 4. Tampered chunk returned by peer fails CID verification with IntegrityMismatch
    assert!(matches!(
        fetcher.fetch_async(&tampered_cid).await,
        Err(FetchError::IntegrityMismatch(_))
    ));

    server.shutdown().await;
}
