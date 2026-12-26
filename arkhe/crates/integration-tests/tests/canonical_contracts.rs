use arkhe_core::{
    evidence::{EvidenceCommitter, EvidenceEnvelope, EvidenceReader},
    Digest32,
};
use arkhe_mmr::Mmr;
use arkhe_wormgraph::WormGraph;

#[test]
fn test_canonical_arkhe_mmr_and_core_digest_alignment() {
    let mut mmr = Mmr::new();
    let d1 = Digest32::blake3(b"quadratic-agi:research:v1\0", b"folha-1");
    let d2 = Digest32::blake3(b"quadratic-agi:research:v1\0", b"folha-2");
    mmr.append(d1.0);
    mmr.append(d2.0);

    let root = mmr.root();
    assert_ne!(root, [0u8; 32]);
    assert_ne!(root, [0x42; 32]);
    assert_eq!(mmr.leaf_count(), 2);
}

#[tokio::test]
async fn test_canonical_wormgraph_commit_and_read() {
    let graph = WormGraph::new();
    let subject = Digest32::blake3(b"quadratic-agi:subject:v1\0", b"pesquisa-mmr");
    let payload_digest = Digest32::blake3(b"quadratic-agi:payload:v1\0", b"dados-canonicos");

    let mut envelope = EvidenceEnvelope {
        record_hash: Digest32::ZERO,
        kind: "quadratic-agi:research-proof".to_string(),
        subject,
        payload_digest,
        policy_digest: None,
        causal_parents: vec![],
    };
    let record_hash = WormGraph::compute_record_hash(&envelope);
    envelope.record_hash = record_hash;

    let committed = graph.append_verified(envelope.clone()).await.unwrap();
    assert_eq!(committed, record_hash);

    let loaded = graph
        .get(record_hash)
        .await
        .unwrap()
        .expect("envelope recuperado do arkhe-wormgraph canonico");
    assert_eq!(loaded, envelope);
}
