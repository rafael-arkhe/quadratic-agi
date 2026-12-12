use std::net::SocketAddr;
use std::sync::Arc;

use arkhe_core::Digest32;
use arkhe_inference_router::{AttestationProof, RoutedInferenceEnvelope, SemanticInferenceRouter};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, Mutex};

use crate::storage::ChunkStorage;
use arkhe_afir::{AfirReceipt, AfirSigner};
use arkhe_core::Digest32;
use arkhe_crypto::{MlDsa65KeyPair, MlDsa65PublicKey};
use arkhe_inference_router::{AttestationProof, RoutedInferenceEnvelope, SemanticInferenceRouter};
use arkhe_omninode_client::CidV1;
use arkhe_spice::TeeQuoteVerifier;
use ed25519_dalek::SigningKey;
use hyperspace_node_service::p2p::{
    read_frame, send_authenticated_request, sign_frame, write_frame, HyperspaceMessage,
    HyperspaceResponse, MmrAnchorCommitment, P2pError,
};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::net::{TcpListener, TcpStream};

/// Limite máximo de bytes por requisição JSON-line recebida via TCP.
const MAX_REQUEST_BYTES: usize = 4 * 1024 * 1024;

/// Requisições suportadas pelo servidor TCP assíncrono do `omninode`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum OmniNodeRequest {
    /// Consulta a próxima raiz candidata `inference_root` sem mutar a `InferenceChain`.
    PreviewNextRoot {
        input_digest: Digest32,
        output_digest: Digest32,
    },
    /// Submete uma inferência autenticada para roteamento via `SemanticInferenceRouter::route_inference_async`.
    RouteInference {
        session_id: String,
        input_digest: Digest32,
        output_digest: Digest32,
        proof: AttestationProof,
    },
    /// Consulta o estado atual da `InferenceChain`.
    ChainStatus,
}

/// Respostas retornadas pelo servidor TCP assíncrono do `omninode`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum OmniNodeResponse {
    NextRoot {
        inference_root: Digest32,
        chain_len: usize,
    },
    Routed {
        envelope: RoutedInferenceEnvelope,
    },
    ChainStatus {
        inference_root: Digest32,
        chain_len: usize,
    },
    Error {
        message: String,
    },
}

#[derive(Clone)]
pub struct OmniNodeServer {
    pub node_id: String,
    pub storage: ChunkStorage,
    pub port: u16,
    router: Arc<Mutex<SemanticInferenceRouter>>,
}

impl OmniNodeServer {
    /// Initializes the OmniNode server with an empty (fail-closed) gateway trust policy.
    pub fn new(storage: ChunkStorage, port: u16) -> Self {
        Self::with_router(storage, port, SemanticInferenceRouter::new())
    }

    pub fn with_router(storage: ChunkStorage, port: u16, router: SemanticInferenceRouter) -> Self {
        Self {
            storage,
            port,
            router: Arc::new(Mutex::new(router)),
        }
    }

    pub async fn router_snapshot(&self) -> (Digest32, usize) {
        let router = self.router.lock().await;
        (router.current_inference_root(), router.chain_len())
    }

    pub async fn handle_request(&self, request: OmniNodeRequest) -> OmniNodeResponse {
        let mut router = self.router.lock().await;
        match request {
            OmniNodeRequest::PreviewNextRoot {
                input_digest,
                output_digest,
            } => OmniNodeResponse::NextRoot {
                inference_root: router.preview_next_root(input_digest, output_digest),
                chain_len: router.chain_len(),
            },
            OmniNodeRequest::RouteInference {
                session_id,
                input_digest,
                output_digest,
                proof,
            } => match router
                .route_inference_async(&session_id, input_digest, output_digest, proof)
                .await
            {
                Ok(envelope) => OmniNodeResponse::Routed { envelope },
                Err(err) => OmniNodeResponse::Error {
                    message: err.to_string(),
                },
            },
            OmniNodeRequest::ChainStatus => OmniNodeResponse::ChainStatus {
                inference_root: router.current_inference_root(),
                chain_len: router.chain_len(),
            },
        }
    }

    /// Abre o `TcpListener` no endereço configurado (`0.0.0.0:{port}`).
    pub async fn bind(&self) -> std::io::Result<TcpListener> {
        TcpListener::bind(("0.0.0.0", self.port)).await
    }

    /// Abre o `TcpListener` em `127.0.0.1:{port}` (ideal para testes locais com porta efêmera `0`).
    pub async fn bind_loopback(&self) -> std::io::Result<TcpListener> {
        TcpListener::bind(("127.0.0.1", self.port)).await
    }

    async fn handle_connection(server: OmniNodeServer, stream: TcpStream) {
        let (reader, mut writer) = stream.into_split();
        let mut buf_reader = BufReader::new(reader);
        let mut line = String::new();

        loop {
            line.clear();
            let read_bytes = match buf_reader.read_line(&mut line).await {
                Ok(0) => break,
                Ok(n) => n,
                Err(_) => break,
            };
            if read_bytes > MAX_REQUEST_BYTES {
                let resp = OmniNodeResponse::Error {
                    message: "Requisição excede o tamanho máximo permitido".to_string(),
                };
                if let Ok(encoded) = serde_json::to_string(&resp) {
                    let _ = writer.write_all(encoded.as_bytes()).await;
                    let _ = writer.write_all(b"\n").await;
                    let _ = writer.flush().await;
                }
                break;
            }

            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }

            let response = match serde_json::from_str::<OmniNodeRequest>(trimmed) {
                Ok(req) => server.handle_request(req).await,
                Err(err) => OmniNodeResponse::Error {
                    message: format!("Requisição JSON inválida: {err}"),
                },
            };

            match serde_json::to_string(&response) {
                Ok(encoded) => {
                    if writer.write_all(encoded.as_bytes()).await.is_err()
                        || writer.write_all(b"\n").await.is_err()
                        || writer.flush().await.is_err()
                    {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_inference_router::ProvenanceRoute;
    use arkhe_spice::{
        Halo2KzgZkmlProver, TeeQuote, TeeVerificationError, TeeVerifierBackend,
        VerifiedTeeAttestation, INTEL_TDX_VENDOR,
    };
    use async_trait::async_trait;
    use hyperspace_node_service::consensus::{MysticetiConsensusEngine, PeerEndpoint};

    struct TestTdxBackend;

    #[async_trait]
    impl TeeVerifierBackend for TestTdxBackend {
        fn verify_quote(
            &self,
            quote: &TeeQuote,
            expected_inference_root: &Digest32,
        ) -> Result<VerifiedTeeAttestation, TeeVerificationError> {
            if quote.vendor != INTEL_TDX_VENDOR {
                return Err(TeeVerificationError::UnsupportedVendor {
                    vendor: quote.vendor.clone(),
                });
            }
            if quote.report_data != *expected_inference_root {
                return Err(TeeVerificationError::ClaimedReportDataMismatch {
                    expected: *expected_inference_root,
                    claimed: quote.report_data,
                });
            }
            Ok(VerifiedTeeAttestation {
                vendor: INTEL_TDX_VENDOR.to_string(),
                quote_version: 4,
                report_kind: arkhe_tee::TdReportKind::Td10,
                mr_td: arkhe_tee::Digest48::from([0xaa; 48]),
                rtmrs: [arkhe_tee::Digest48::from([0x11; 48]); 4],
                report_data: arkhe_tee::ReportData64::from(arkhe_tee::derive_report_data(
                    expected_inference_root.as_bytes(),
                )),
                tcb_status: "UpToDate".into(),
                advisory_ids: vec![],
                collateral_source: arkhe_tee::CollateralSource::LocalCache {
                    path: "test-cache".into(),
                },
                collateral_validity: arkhe_tee::CollateralValidity::Fresh,
                degraded: false,
                verified_at_unix_us: 1_770_000_000_000_000,
                quote_digest: arkhe_core::hash_blake3(&quote.raw_quote),
            })
        }
    }

    #[tokio::test]
    async fn omninode_dual_tee_zkml_inference_anchors_across_mysticeti_cluster() {
        // 1. Start a 2-node Mysticeti DAG cluster
        let hs1 = MysticetiConsensusEngine::new("hyperspace-1".into());
        let hs2 = MysticetiConsensusEngine::new("hyperspace-2".into());

        let (hs1_addr, hs1_h) = hs1.bind_and_serve("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let (hs2_addr, hs2_h) = hs2.bind_and_serve("127.0.0.1:0".parse().unwrap()).await.unwrap();

        hs1.add_peer(PeerEndpoint {
            node_id: "hyperspace-2".into(),
            addr: hs2_addr,
            pubkey: hs2.public_key_bytes(),
        });
        hs2.add_peer(PeerEndpoint {
            node_id: "hyperspace-1".into(),
            addr: hs1_addr,
            pubkey: hs1.public_key_bytes(),
        });

        // 2. Start OmniNode configured with DualTeeZkml (TestTdxBackend + real Halo2-KZG)
        let router = SemanticInferenceRouter::with_halo2_kzg(TestTdxBackend);
        let omninode = OmniNodeServer::with_components(
            "omninode-1".into(),
            ChunkStorage::new(),
            0,
            SigningKey::generate(&mut OsRng),
            AfirSigner::new(MlDsa65KeyPair::generate()),
            router,
            Some(HyperspaceAnchorTarget {
                addr: hs1_addr,
                pubkey: hs1.public_key_bytes(),
            }),
        );

        // Authorize OmniNode on both Mysticeti nodes
        for node in [&hs1, &hs2] {
            node.allow_client(omninode.public_key_bytes());
            node.add_trusted_afir_key(omninode.afir_public_key());
        }

        let (omni_addr, omni_h) = omninode
            .bind_and_serve("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();

        let client_key = SigningKey::generate(&mut OsRng);

        // 3. Verify authenticated PutChunk / GetChunk over P2P
        let chunk_data = b"model-weight-shard-0".to_vec();
        let cid = CidV1::from_bytes(&chunk_data).to_string_repr();
        let put_resp: OmniNodeResponse = send_authenticated_request(
            omni_addr,
            Some(omninode.public_key_bytes()),
            "sdk-client",
            &client_key,
            &OmniNodeRequest::PutChunk {
                cid: cid.clone(),
                data: chunk_data.clone(),
            },
        )
        .await
        .expect("put chunk");
        assert!(matches!(put_resp, OmniNodeResponse::ChunkStored { .. }));

        let get_resp: OmniNodeResponse = send_authenticated_request(
            omni_addr,
            Some(omninode.public_key_bytes()),
            "sdk-client",
            &client_key,
            &OmniNodeRequest::GetChunk { cid: cid.clone() },
        )
        .await
        .expect("get chunk");
        match get_resp {
            OmniNodeResponse::ChunkData { data, .. } => assert_eq!(data, chunk_data),
            other => panic!("expected ChunkData, got {other:?}"),
        }

        // 4. Execute critical inference with BOTH Intel TDX quote AND real Halo2-KZG SNARK
        let input_digest = arkhe_core::hash_blake3(b"critical-clinical-input");
        let output_digest = arkhe_core::hash_blake3(b"critical-clinical-output");
        let model_commitment = arkhe_core::hash_blake3(b"arkhe-med-70b-v1");
        let expected_root = omninode
            .preview_next_inference_root(input_digest, output_digest)
            .await;

        let tee_quote = TeeQuote {
            vendor: INTEL_TDX_VENDOR.into(),
            enclave_measurement: arkhe_core::hash_blake3(b"tdx-enclave-01"),
            report_data: expected_root,
            raw_quote: vec![0xAB; 128],
        };
        let zkml_proof =
            Halo2KzgZkmlProver::prove(&model_commitment, &input_digest, &output_digest)
                .expect("real Halo2-KZG proof generation");

        // 4a. Single-layer proof must be rejected on critical route
        let single_layer_resp: OmniNodeResponse = send_authenticated_request(
            omni_addr,
            Some(omninode.public_key_bytes()),
            "sdk-client",
            &client_key,
            &OmniNodeRequest::ExecuteCriticalInference {
                session_id: "sess-critical-1".into(),
                sequence_number: 1,
                nonce: [0xA1; 16],
                model_weights_cid: cid.clone(),
                input_digest,
                output_digest,
                proof: Box::new(AttestationProof::Zkml(zkml_proof.clone())),
            },
        )
        .await
        .expect("single-layer request");
        assert!(matches!(single_layer_resp, OmniNodeResponse::Error { .. }));

        // 4b. Composite DualTeeZkml proof succeeds and anchors AFiR across BOTH Mysticeti nodes
        let dual_resp: OmniNodeResponse = send_authenticated_request(
            omni_addr,
            Some(omninode.public_key_bytes()),
            "sdk-client",
            &client_key,
            &OmniNodeRequest::ExecuteCriticalInference {
                session_id: "sess-critical-1".into(),
                sequence_number: 1,
                nonce: [0xA1; 16],
                model_weights_cid: cid.clone(),
                input_digest,
                output_digest,
                proof: Box::new(AttestationProof::DualTeeZkml {
                    tee_quote,
                    zkml_proof,
                }),
            },
        )
        .await
        .expect("dual inference request");

        match dual_resp {
            OmniNodeResponse::InferenceAnchored {
                envelope,
                afir_receipt,
                dag_block_hash,
                peer_acks,
                ..
            } => {
                assert_eq!(envelope.route, ProvenanceRoute::DualTeeZkml);
                assert_eq!(envelope.inference_root, expected_root);
                assert_eq!(afir_receipt.inference_root, expected_root);
                assert_eq!(peer_acks, 1);
                assert!(hs1.is_block_finalized(&dag_block_hash));
                assert!(hs2.is_block_finalized(&dag_block_hash));
                assert!(hs1.is_afir_root_anchored(&expected_root));
                assert!(hs2.is_afir_root_anchored(&expected_root));
            }
            other => panic!("expected InferenceAnchored, got {other:?}"),
        }

        // 5. Anchor L3 mobile MMR root via OmniNode -> replicated across both Mysticeti nodes
        let mmr_root = arkhe_core::hash_blake3(b"mobile-mmr-checkpoint-root");
        let mmr_resp: OmniNodeResponse = send_authenticated_request(
            omni_addr,
            Some(omninode.public_key_bytes()),
            "sdk-client",
            &client_key,
            &OmniNodeRequest::AnchorMmrCheckpoint {
                commitment: MmrAnchorCommitment {
                    device_id: "pixel-9-pro".into(),
                    checkpoint_seq: 1,
                    bagged_peak_hash: mmr_root,
                    total_leaves: 16,
                },
            },
        )
        .await
        .expect("mmr anchor request");
        match mmr_resp {
            OmniNodeResponse::MmrAnchored {
                dag_block_hash,
                peer_acks,
                ..
            } => {
                assert_eq!(peer_acks, 1);
                assert!(hs1.is_block_finalized(&dag_block_hash));
                assert!(hs2.is_block_finalized(&dag_block_hash));
                assert!(hs1.is_mmr_root_anchored(&mmr_root));
                assert!(hs2.is_mmr_root_anchored(&mmr_root));
            }
            other => panic!("expected MmrAnchored, got {other:?}"),
        }

    /// Aceita conexões até receber o sinal de encerramento `shutdown`.
    pub async fn serve_until(
        &self,
        listener: TcpListener,
        mut shutdown: oneshot::Receiver<()>,
    ) -> std::io::Result<()> {
        loop {
            tokio::select! {
                _ = &mut shutdown => {
                    break;
                }
                accepted = listener.accept() => {
                    let (stream, _addr) = accepted?;
                    let server = self.clone();
                    tokio::spawn(async move {
                        Self::handle_connection(server, stream).await;
                    });
                }
            }
        }
        Ok(())
    }

    pub async fn run(&self) -> std::io::Result<()> {
        let listener = self.bind().await?;
        let local_addr = listener.local_addr()?;
        println!("Servidor OmniNode escutando em {local_addr}");
        loop {
            let (stream, _addr) = listener.accept().await?;
            let server = self.clone();
            tokio::spawn(async move {
                Self::handle_connection(server, stream).await;
            });
        }
    }
}

/// Cliente TCP auxiliar para enviar uma requisição JSON-line ao `OmniNodeServer`.
pub async fn send_request(
    addr: SocketAddr,
    request: &OmniNodeRequest,
) -> std::io::Result<OmniNodeResponse> {
    let mut stream = TcpStream::connect(addr).await?;
    let payload = serde_json::to_string(request)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    stream.write_all(payload.as_bytes()).await?;
    stream.write_all(b"\n").await?;
    stream.flush().await?;

    let mut reader = BufReader::new(stream);
    let mut response_line = String::new();
    reader.read_line(&mut response_line).await?;
    serde_json::from_str(response_line.trim())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_afir::{AfirSigner, ReplayPolicy};
    use arkhe_crypto::MlDsa65KeyPair;
    use arkhe_inference_router::{ProvenanceRoute, VerifiedProofArtifact};
    use arkhe_spice::{TeeQuote, INTEL_TDX_VENDOR};

    const TEST_NOW: u64 = 1_770_000_000;

    #[tokio::test]
    async fn tcp_server_routes_authenticated_afir_and_rejects_invalid_proofs_without_mutating_chain(
    ) {
        let signer = AfirSigner::new(MlDsa65KeyPair::generate());
        let router = SemanticInferenceRouter::new()
            .with_trusted_afir_keys(vec![signer.public_key().clone()])
            .with_replay_policy_and_clock(ReplayPolicy::new(16, 16, 60, 10), || TEST_NOW);

        let server = OmniNodeServer::with_router(ChunkStorage::new(), 0, router);
        let listener = server.bind_loopback().await.expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");

        let (tx, rx) = oneshot::channel();
        let server_task = tokio::spawn({
            let server = server.clone();
            async move { server.serve_until(listener, rx).await }
        });

        let in_d = arkhe_core::hash_blake3(b"prompt-omninode");
        let out_d = arkhe_core::hash_blake3(b"completion-omninode");

        // 1. Preview next root over TCP
        let preview = send_request(
            addr,
            &OmniNodeRequest::PreviewNextRoot {
                input_digest: in_d,
                output_digest: out_d,
            },
        )
        .await
        .expect("preview request");
        let candidate_root = match preview {
            OmniNodeResponse::NextRoot {
                inference_root,
                chain_len,
            } => {
                assert_eq!(chain_len, 0);
                inference_root
            }
            other => panic!("expected NextRoot, got {other:?}"),
        };

        // 2. Valid AFiR receipt succeeds and mutates chain
        let receipt = signer
            .issue_receipt(
                "sess-omni-1",
                1,
                TEST_NOW,
                [0x55; 16],
                "bafk2-llama3",
                in_d,
                out_d,
                candidate_root,
            )
            .expect("valid receipt");

        let routed = send_request(
            addr,
            &OmniNodeRequest::RouteInference {
                session_id: "sess-omni-1".to_string(),
                input_digest: in_d,
                output_digest: out_d,
                proof: AttestationProof::Afir(receipt.clone()),
            },
        )
        .await
        .expect("route request");

        match routed {
            OmniNodeResponse::Routed { envelope } => {
                assert_eq!(envelope.route, ProvenanceRoute::AfirDefault);
                assert_eq!(envelope.inference_root, candidate_root);
                assert_eq!(envelope.proof, VerifiedProofArtifact::Afir(receipt.clone()));
            }
            other => panic!("expected Routed, got {other:?}"),
        }

        // 3. Replaying the same AFiR receipt must fail without mutating the chain
        let replayed = send_request(
            addr,
            &OmniNodeRequest::RouteInference {
                session_id: "sess-omni-1".to_string(),
                input_digest: in_d,
                output_digest: out_d,
                proof: AttestationProof::Afir(receipt),
            },
        )
        .await
        .expect("replay request");
        assert!(matches!(replayed, OmniNodeResponse::Error { .. }));

        // 4. Forged TEE quote must fail without mutating the chain
        let next_root = match send_request(
            addr,
            &OmniNodeRequest::PreviewNextRoot {
                input_digest: in_d,
                output_digest: out_d,
            },
        )
        .await
        .expect("preview 2")
        {
            OmniNodeResponse::NextRoot {
                inference_root,
                chain_len,
            } => {
                assert_eq!(chain_len, 1);
                inference_root
            }
            other => panic!("expected NextRoot, got {other:?}"),
        };

        let forged_tee = TeeQuote {
            vendor: INTEL_TDX_VENDOR.to_string(),
            enclave_measurement: Digest32::ZERO,
            report_data: next_root,
            raw_quote: b"forged-tdx-bytes".to_vec(),
        };
        let tee_resp = send_request(
            addr,
            &OmniNodeRequest::RouteInference {
                session_id: "sess-omni-2".to_string(),
                input_digest: in_d,
                output_digest: out_d,
                proof: AttestationProof::Tee(forged_tee),
            },
        )
        .await
        .expect("forged tee request");
        assert!(matches!(tee_resp, OmniNodeResponse::Error { .. }));

        // Chain length must still be 1 and root unchanged
        let status = send_request(addr, &OmniNodeRequest::ChainStatus)
            .await
            .expect("chain status");
        match status {
            OmniNodeResponse::ChainStatus {
                inference_root,
                chain_len,
            } => {
                assert_eq!(chain_len, 1);
                assert_eq!(inference_root, candidate_root);
            }
            other => panic!("expected ChainStatus, got {other:?}"),
        }

        let _ = tx.send(());
        server_task.await.expect("server join").expect("clean exit");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_crypto::{GatewayTrustRoot, MlDsa65KeyPair};
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;

    fn make_gateway() -> (MlDsa65KeyPair, SigningKey, GatewayTrustRoot) {
        let pqc = MlDsa65KeyPair::generate();
        let mut rng = OsRng;
        let ed = SigningKey::generate(&mut rng);
        let root = GatewayTrustRoot {
            gateway_id: "gw-omni-1".into(),
            pqc_pubkey: pqc.public.clone(),
            ed25519_pubkey: ed.verifying_key().to_bytes(),
        };
        (pqc, ed, root)
    }

    #[test]
    fn test_omninode_fails_closed_without_valid_gateway_certificate() {
        let (pqc, ed, root) = make_gateway();
        let weights = b"rsi-v3.3-verified-weight-tensor-chunk".to_vec();
        let cid = CidV1::from_bytes(&weights);
        let prop_id = arkhe_core::hash_blake3(b"proposal-1");
        let acc_hash = arkhe_core::hash_blake3(b"acc-final");
        let delta_digest = arkhe_core::hash_blake3(b"delta-bundle");
        let event_id = arkhe_core::hash_blake3(b"nostr-event-id");
        let cert = RsiAdmissionCertificate::issue(
            prop_id,
            acc_hash,
            delta_digest,
            event_id,
            1770000105,
            "gw-omni-1".into(),
            &pqc,
            &ed,
        )
        .unwrap();

        // 1. Default server (unconfigured trust policy) fails closed
        let unconfigured = OmniNodeServer::new(ChunkStorage::new(), 9001);
        assert_eq!(
            unconfigured.admit_weight_chunk(
                cid.clone(),
                weights.clone(),
                std::slice::from_ref(&cert),
                &prop_id,
                &acc_hash,
                &delta_digest,
            ),
            Err(OmniNodeAdmissionError::GatewayTrustUnconfigured)
        );
        assert!(unconfigured.storage.get(&cid).is_none());

        // 2. Configured server rejects missing certificate and leaves storage empty
        let server = OmniNodeServer::new(ChunkStorage::new(), 9001)
            .with_gateway_policy(GatewayTrustPolicy::single(root));
        assert_eq!(
            server.admit_weight_chunk(
                cid.clone(),
                weights.clone(),
                &[],
                &prop_id,
                &acc_hash,
                &delta_digest,
            ),
            Err(OmniNodeAdmissionError::MissingAdmissionCertificate)
        );
        assert!(server.storage.get(&cid).is_none());

        // 3. Corrupted weight chunk fails CID check
        let mut corrupted = weights.clone();
        corrupted[0] ^= 0xFF;
        assert_eq!(
            server.admit_weight_chunk(
                cid.clone(),
                corrupted,
                std::slice::from_ref(&cert),
                &prop_id,
                &acc_hash,
                &delta_digest,
            ),
            Err(OmniNodeAdmissionError::CidDigestMismatch)
        );
        assert!(server.storage.get(&cid).is_none());

        // 4. Valid certificate admits weight chunk into storage
        assert_eq!(
            server.admit_weight_chunk(
                cid.clone(),
                weights.clone(),
                &[cert],
                &prop_id,
                &acc_hash,
                &delta_digest,
            ),
            Ok(())
        );
        assert_eq!(server.storage.get(&cid), Some(weights));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_ann_spec::{
        compute_nostr_state_digest,
        rsi_evidence::{RsiNostrContent, RsiNostrEvent, RsiStepDeltaPayload, RsiStepDeltaRecord},
        ConvergenceBounds, RsiEvidenceBundle, RsiEvidenceError, RsiTrustRoots,
        SignedRsiEvidenceEnvelope, StepMetrics, RSI_STEP_DELTA_SCHEMA_VERSION,
    };
    use std::collections::HashMap;

    fn sample_bundle() -> RsiEvidenceBundle {
        let mut acc =
            WindingAccumulatorState::try_new(1000, 2, ConvergenceBounds::default()).unwrap();
        let mut payload = RsiStepDeltaPayload {
            effective_rank_e6: 1_000_500,
            entropy_e6: 5_000,
            grad_norm_e6: 10_000,
            loss_e6: 1_000_000,
            metric_delta_hash: String::new(),
            mode: "sharp".into(),
            optimizer: "adam".into(),
            param_delta_hash: arkhe_core::hash_blake3(b"p1").to_hex(),
            purity_e6: 999_500,
            schema_version: RSI_STEP_DELTA_SCHEMA_VERSION.into(),
            script_version: "RSI-v3.3".into(),
            step_index: 1,
            visibility_e6: 750_000,
        };
        payload.metric_delta_hash = payload.compute_metric_delta_hash().unwrap().to_hex();
        let delta = payload.to_canonical_json_bytes().unwrap();
        let delta_digest = arkhe_core::hash_blake3(&delta);
        let prev = acc.accumulator_hash;
        let next = acc
            .wind_step(&delta, &StepMetrics::new(1_000_500, 0, 5_000))
            .unwrap();
        let final_hash = next.to_hex();
        let delta_bundle_digest = arkhe_core::hash_blake3(delta_digest.as_bytes()).to_hex();
        let mut content = RsiNostrContent {
            accumulator_hash: Some(final_hash.clone()),
            delta_bundle_digest: Some(delta_bundle_digest),
            dim: 16,
            effective_rank: 1.0005,
            lambda_ratio: None,
            mode: "sharp".into(),
            purity: 0.9995,
            s_measure: 0.005,
            schema_version: Some(RSI_STEP_DELTA_SCHEMA_VERSION.into()),
            state_digest: None,
            timestamp: "2026-12-12T00:00:00Z".into(),
            version: "RSI-v3.3".into(),
            visibility: 0.75,
        };
        content.state_digest = Some(compute_nostr_state_digest(&content).unwrap().to_hex());

        RsiEvidenceBundle {
            dim: 16,
            final_accumulator_hash: final_hash,
            mode: "sharp".into(),
            n_samples: 8,
            nostr_event: RsiNostrEvent {
                content,
                kind: 39000,
            },
            optimizer: "adam".into(),
            quasi_periodic_modulus: 1000,
            schema_version: RSI_STEP_DELTA_SCHEMA_VERSION.into(),
            script_version: "RSI-v3.3".into(),
            seed: 42,
            steps: vec![RsiStepDeltaRecord {
                accumulator_hash: next.to_hex(),
                delta_digest: delta_digest.to_hex(),
                payload,
                previous_accumulator_hash: prev.to_hex(),
                winding_index: 1,
            }],
        }
    }

    #[test]
    fn test_omninode_enforces_signed_rsi_proposal_admission() {
        let producer_key = SigningKey::from_bytes(&[31u8; 32]);
        let rogue_key = SigningKey::from_bytes(&[32u8; 32]);
        let validator_key = SigningKey::from_bytes(&[33u8; 32]);
        let mut validators = HashMap::new();
        validators.insert("omni-val-1".to_string(), validator_key.verifying_key());

        let validator_set = arkhe_openclaw::ValidatorSet::new(
            "arkhe-mainnet".into(),
            1,
            validators,
            0,
        )
        .unwrap();
        let roots = RsiTrustRoots::ed25519_only(vec![producer_key.verifying_key().to_bytes()]);
        let gov = BftConsensusSimulator::new_with_rsi_governance(
            validator_set.clone(),
            roots,
            ConvergenceBounds::default(),
        )
        .unwrap();
        let mut server = OmniNodeServer::with_governance(ChunkStorage::new(), 9001, gov);

        // Envelope signed by untrusted key fails closed
        let rogue_env =
            SignedRsiEvidenceEnvelope::sign_ed25519(sample_bundle(), &rogue_key).unwrap();
        let rogue_prop = SelfImprovementProposal::from_rsi_envelope(
            "rogue".into(),
            "forged".into(),
            "cid-rogue".into(),
            1770000000,
            rogue_env,
        )
        .unwrap();
        assert_eq!(
            server.admit_rsi_proposal(&rogue_prop),
            Err(BftError::InvalidRsiEvidence(RsiEvidenceError::UntrustedKey))
        );

        // Trusted signed envelope succeeds and reaches commit
        let valid_env =
            SignedRsiEvidenceEnvelope::sign_ed25519(sample_bundle(), &producer_key).unwrap();
        let valid_prop = SelfImprovementProposal::from_rsi_envelope(
            "agent-omni".into(),
            "valid update".into(),
            "cid-valid".into(),
            1770000001,
            valid_env,
        )
        .unwrap();
        assert!(server.admit_rsi_proposal(&valid_prop).is_ok());

        let vote = BftVote::new_signed(
            &validator_set,
            "omni-val-1".into(),
            valid_prop.proposal_id,
            true,
            1,
            &validator_key,
        )
        .unwrap();
        server.cast_governance_vote(vote).unwrap();
        assert_eq!(
            server.evaluate_governance_proposal(&valid_prop.proposal_id, 1),
            Ok(BftRoundState::FinalizedCommit)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_ann_spec::RsiEvidenceError;

    const SIGNED_FIXTURE: &str =
        include_str!("../../../tests/fixtures/rsi_step_delta_v3_3_sharp.json");

    fn load_fixture() -> RsiEvidenceBundle {
        serde_json::from_str(SIGNED_FIXTURE).expect("valid v2 signed RSI fixture")
    }

    #[test]
    fn test_omninode_verifies_rsi_bundle_before_committing_weights() {
        let bundle = load_fixture();
        let pubkey = bundle
            .nostr_event
            .pubkey
            .clone()
            .expect("fixture has pubkey");
        let policy = RsiVerificationPolicy::new([pubkey]);
        let (proposal, _) = SelfImprovementProposal::new_with_rsi_evidence(
            "rsi-trainer-1".into(),
            "RSI-v3.3 sharp weight update".into(),
            "bafk2-weights-v3-3".into(),
            arkhe_core::hash_blake3(b"eval-pass"),
            1770000000,
            &bundle,
            &policy,
        )
        .expect("valid signed bundle builds proposal");

        let weights = b"quantized-rsi-v3.3-weights".to_vec();
        let expected_cid = CidV1::from_bytes(&weights);

        // 1. Default fail-closed server rejects commit and leaves storage untouched
        let mut fail_closed = OmniNodeServer::new(ChunkStorage::new(), 9001);
        assert_eq!(
            fail_closed.commit_weight_update(&proposal, &bundle, weights.clone()),
            Err(BftError::RsiEvidenceRejected(
                RsiEvidenceError::EmptyTrustedPubkeys
            ))
        );
        assert!(fail_closed.storage.get(&expected_cid).is_none());
        assert!(fail_closed.committed_weight_cids.is_empty());

        // 2. Forged signature is rejected without touching storage
        let mut server = OmniNodeServer::with_rsi_policy(ChunkStorage::new(), 9001, policy);
        let mut forged = bundle.clone();
        forged.nostr_event.sig = Some("00".repeat(64));
        assert!(matches!(
            server.commit_weight_update(&proposal, &forged, weights.clone()),
            Err(BftError::RsiEvidenceRejected(
                RsiEvidenceError::UnsignedOrUnboundTelemetry(_)
            ))
        ));
        assert!(server.storage.get(&expected_cid).is_none());

        // 3. Valid signed bundle commits weights cleanly
        let (cid, acc) = server
            .commit_weight_update(&proposal, &bundle, weights.clone())
            .expect("verified RSI bundle must commit weights");
        assert_eq!(cid, expected_cid);
        assert_eq!(acc.accumulator_hash.to_hex(), bundle.final_accumulator_hash);
        assert_eq!(server.storage.get(&cid), Some(weights));
        assert_eq!(server.committed_weight_cids.len(), 1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_core::hash_blake3;
    use arkhe_openclaw::BftVote;
    use ed25519_dalek::SigningKey;
    use governance_sidecar::{GovernanceConfig, GovernanceEngine, HumanQuorumSignature};
    use std::collections::HashMap;

    fn key(seed: u64) -> SigningKey {
        let mut b = [0u8; 32];
        b[..8].copy_from_slice(&seed.to_le_bytes());
        SigningKey::from_bytes(&b)
    }

    type KeyList = Vec<(String, SigningKey)>;

    fn setup_governance() -> (GovernanceEngine, KeyList, KeyList) {
        let mut validators = HashMap::new();
        let mut val_keys = Vec::new();
        for i in 0..4u64 {
            let sk = key(20 + i);
            let id = format!("v{i}");
            validators.insert(id.clone(), sk.verifying_key());
            val_keys.push((id, sk));
        }
        let mut human_ops = HashMap::new();
        let mut op_keys = Vec::new();
        for i in 0..2u64 {
            let sk = key(200 + i);
            let id = format!("op{i}");
            human_ops.insert(id.clone(), sk.verifying_key());
            op_keys.push((id, sk));
        }
        let engine = GovernanceEngine::new(GovernanceConfig {
            sidecar_signing_key: key(888),
            validators,
            byzantine_nodes: 1,
            human_operators: human_ops,
            human_quorum_threshold: 2,
            lease_ttl_secs: 120,
            ledger_path: None,
            trusted_telemetry_pubkeys: Vec::new(),
        })
        .unwrap();
        (engine, val_keys, op_keys)
    }

    #[test]
    fn test_omninode_rejects_unverified_weight_cid_and_accepts_certified() {
        let (mut gov, val_keys, op_keys) = setup_governance();
        let storage = ChunkStorage::new();
        let server =
            OmniNodeServer::with_governance_verifier(storage.clone(), 9001, gov.verifier());

        let weight_bytes = b"lora-weight-tensor-v2".to_vec();
        let cid = CidV1::from_bytes(&weight_bytes);

        let proposal = SelfImprovementProposal::new(
            "quadratic-agi".into(),
            "Store new weights".into(),
            cid.to_string_repr(),
            hash_blake3(b"eval-verdict"),
            current_unix_timestamp(),
        );
        let votes: Vec<BftVote> = val_keys[0..3]
            .iter()
            .map(|(id, sk)| {
                BftVote::new_signed(
                    gov.bft_validator_set(),
                    id.clone(),
                    proposal.proposal_id,
                    true,
                    1,
                    sk,
                )
                .unwrap()
            })
            .collect();

        let sub = gov
            .submit_proposal("omninode", proposal.clone(), 1, true, None, votes, None)
            .unwrap();
        let sigs: Vec<HumanQuorumSignature> = op_keys
            .iter()
            .map(|(id, sk)| {
                HumanQuorumSignature::new_signed(
                    id.clone(),
                    &proposal,
                    &proposal.eval_verdict_hash.to_hex(),
                    sk,
                )
                .unwrap()
            })
            .collect();
        let certified = gov
            .submit_human_quorum_signatures("omninode", &sub.proposal_id, sigs)
            .unwrap();
        let cert = certified.human_quorum_certificate.unwrap();
        let lease = certified.lease.unwrap();

        // Missing human quorum cert -> rejected and NOT stored
        let err = server.accept_weight_cid(
            cid.clone(),
            weight_bytes.clone(),
            &proposal,
            &ProposalVerdict::RequiresHumanQuorum,
            true,
            &lease,
            None,
        );
        assert_eq!(
            err,
            Err(OmniNodeGovernanceError::Lease(
                LeaseError::MissingHumanQuorumCertificate
            ))
        );
        assert!(storage.get(&cid).is_none());

        // Valid lease + human quorum cert -> accepted and stored
        server
            .accept_weight_cid(
                cid.clone(),
                weight_bytes.clone(),
                &proposal,
                &ProposalVerdict::RequiresHumanQuorum,
                true,
                &lease,
                Some(&cert),
            )
            .unwrap();
        assert_eq!(storage.get(&cid), Some(weight_bytes));
    }
}
