//! Canonical `WormGraph` evidence append, read integrity, and isolation tests.
//!
//! ## Scope & Architecture Boundary
//!
//! This test target exercises the canonical in-process `arkhe_wormgraph::WormGraph`
//! contract (`EvidenceCommitter` + `EvidenceReader`) imported from
//! `rafael-arkhe/arkhe-chain` per `architecture-registry.toml`:
//! - Append-and-read roundtrip integrity with causal parents and policy digests.
//! - Idempotent re-commit of an identical `EvidenceEnvelope`.
//! - Fail-closed WORM immutability: rejecting conflicting envelopes that reuse
//!   an existing `record_hash`, while preserving the original committed record.
//! - Instance isolation: distinct `WormGraph` instances never share or leak records.
//!
//! Out-of-process daemon isolation tests (`arkhe-evidential-daemon`, `0o600` Unix
//! socket, `SO_PEERCRED` UID/PID enforcement, pinned `ML-DSA-65` daemon keys, and
//! anchor-before-WAL atomic rollback) are owned and executed in
//! `rafael-arkhe/arkhe-chain` at crate `evidence/arkhe-evidential-daemon`
//! (test target: `cargo test --locked -p arkhe-evidential-daemon --test evidential_daemon_e2e`),
//! registered under `[reserved_crates.arkhe-evidential-daemon]` in `architecture-registry.toml`
//! (with complementary attestation-daemon isolation coverage in
//! `orchestration/arkhe-attestation-daemon/tests/evidential_isolation.rs`).

use arkhe_core::evidence::{EvidenceCommitter, EvidenceEnvelope, EvidenceReader};
use arkhe_core::Digest32;
use arkhe_wormgraph::WormGraph;

fn sample_envelope(tag: &[u8], payload: &[u8], parents: Vec<Digest32>) -> EvidenceEnvelope {
    let mut envelope = EvidenceEnvelope {
        record_hash: Digest32::ZERO,
        kind: "quadratic-agi:evidence-isolation".to_string(),
        subject: Digest32::blake3(b"quadratic-agi:evidence-isolation:subject:v1\0", tag),
        payload_digest: Digest32::blake3(b"quadratic-agi:evidence-isolation:payload:v1\0", payload),
        policy_digest: Some(Digest32::blake3(
            b"quadratic-agi:evidence-isolation:policy:v1\0",
            b"strict-worm-v1",
        )),
        causal_parents: parents,
    };
    envelope.record_hash = WormGraph::compute_record_hash(&envelope);
    envelope
}

#[tokio::test]
async fn wormgraph_append_read_and_causal_chain_integrity() {
    let graph = WormGraph::new();

    let root_env = sample_envelope(b"rec-root", b"payload-root", vec![]);
    let missing_before = graph.get(root_env.record_hash).await.unwrap();
    assert!(missing_before.is_none());

    let root_id = graph.append_verified(root_env.clone()).await.unwrap();
    assert_eq!(root_id, root_env.record_hash);

    let child_env = sample_envelope(b"rec-child", b"payload-child", vec![root_id]);
    let child_id = graph.append_verified(child_env.clone()).await.unwrap();
    assert_eq!(child_id, child_env.record_hash);

    let loaded_root = graph
        .get(root_id)
        .await
        .unwrap()
        .expect("root envelope must exist");
    let loaded_child = graph
        .get(child_id)
        .await
        .unwrap()
        .expect("child envelope must exist");

    assert_eq!(loaded_root, root_env);
    assert_eq!(loaded_child, child_env);
    assert_eq!(loaded_child.causal_parents, vec![root_id]);
}

#[tokio::test]
async fn wormgraph_enforces_idempotent_append_and_rejects_conflicting_overwrite() {
    let graph = WormGraph::new();

    let original = sample_envelope(b"rec-immutable", b"original-payload", vec![]);
    let committed_id = graph.append_verified(original.clone()).await.unwrap();
    assert_eq!(committed_id, original.record_hash);

    // Re-committing the exact same envelope is idempotent.
    let replayed_id = graph.append_verified(original.clone()).await.unwrap();
    assert_eq!(replayed_id, original.record_hash);

    // Attempting to overwrite the same record_hash with a different payload must fail closed.
    let mut tampered = original.clone();
    tampered.payload_digest = Digest32::blake3(
        b"quadratic-agi:evidence-isolation:payload:v1\0",
        b"tampered-payload",
    );
    let err = graph
        .append_verified(tampered)
        .await
        .expect_err("WORM graph must reject conflicting overwrite of an existing record_hash");
    assert!(
        err.contains("canonical digest") || err.contains("different envelope"),
        "unexpected error message: {err}"
    );

    // Original record remains intact after rejected tamper attempt.
    let persisted = graph
        .get(original.record_hash)
        .await
        .unwrap()
        .expect("original envelope must remain readable");
    assert_eq!(persisted, original);
}

#[tokio::test]
async fn wormgraph_instances_are_isolated_from_each_other() {
    let graph_a = WormGraph::new();
    let graph_b = WormGraph::new();

    let env_a = sample_envelope(b"tenant-a", b"secret-a", vec![]);
    let env_b = sample_envelope(b"tenant-b", b"secret-b", vec![]);

    graph_a.append_verified(env_a.clone()).await.unwrap();
    graph_b.append_verified(env_b.clone()).await.unwrap();

    assert_eq!(
        graph_a.get(env_a.record_hash).await.unwrap(),
        Some(env_a.clone())
    );
    assert_eq!(graph_a.get(env_b.record_hash).await.unwrap(), None);

    assert_eq!(graph_b.get(env_b.record_hash).await.unwrap(), Some(env_b));
    assert_eq!(graph_b.get(env_a.record_hash).await.unwrap(), None);
}
