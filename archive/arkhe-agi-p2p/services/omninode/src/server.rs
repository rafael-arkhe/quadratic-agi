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

/// Remote Mysticeti `hyperspace-node` endpoint used by OmniNode for DAG anchoring.
#[derive(Clone, Debug)]
pub struct HyperspaceAnchorTarget {
    pub addr: SocketAddr,
    pub pubkey: [u8; 32],
}

/// Authenticated P2P request messages accepted by [`OmniNodeServer`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum OmniNodeRequest {
    PutChunk {
        cid: String,
        data: Vec<u8>,
    },
    GetChunk {
        cid: String,
    },
    ExecuteCriticalInference {
        session_id: String,
        sequence_number: u64,
        nonce: [u8; 16],
        model_weights_cid: String,
        input_digest: Digest32,
        output_digest: Digest32,
        proof: Box<AttestationProof>,
    },
    AnchorMmrCheckpoint {
        commitment: MmrAnchorCommitment,
    },
}

/// Authenticated P2P response messages returned by [`OmniNodeServer`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum OmniNodeResponse {
    ChunkStored {
        cid: String,
    },
    ChunkData {
        cid: String,
        data: Vec<u8>,
    },
    InferenceAnchored {
        envelope: Box<RoutedInferenceEnvelope>,
        afir_receipt: Box<AfirReceipt>,
        dag_block_hash: Digest32,
        dag_round: u64,
        peer_acks: usize,
    },
    MmrAnchored {
        dag_block_hash: Digest32,
        dag_round: u64,
        peer_acks: usize,
    },
    Error {
        reason: String,
    },
}

/// Real authenticated P2P OmniNode server enforcing mandatory `DualTeeZkml`
/// routing for critical inferences and anchoring AFiR receipts & MMR roots
/// into the Mysticeti DAG (`hyperspace-node`).
#[derive(Clone)]
pub struct OmniNodeServer {
    pub node_id: String,
    pub storage: ChunkStorage,
    pub port: u16,
    signing_key: Arc<SigningKey>,
    afir_signer: Arc<AfirSigner>,
    router: Arc<tokio::sync::Mutex<SemanticInferenceRouter>>,
    hyperspace_target: Arc<Mutex<Option<HyperspaceAnchorTarget>>>,
}

impl OmniNodeServer {
    pub fn new(storage: ChunkStorage, port: u16) -> Self {
        let router = SemanticInferenceRouter::with_halo2_kzg(TeeQuoteVerifier::strict_default());
        Self::with_router(storage, port, router)
    }

    pub fn with_router(storage: ChunkStorage, port: u16, router: SemanticInferenceRouter) -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        let afir_signer = AfirSigner::new(MlDsa65KeyPair::generate());
        Self::with_components(
            format!("omninode-{port}"),
            storage,
            port,
            signing_key,
            afir_signer,
            router,
            None,
        )
    }

    pub fn with_components(
        node_id: String,
        storage: ChunkStorage,
        port: u16,
        signing_key: SigningKey,
        afir_signer: AfirSigner,
        router: SemanticInferenceRouter,
        hyperspace_target: Option<HyperspaceAnchorTarget>,
    ) -> Self {
        Self {
            node_id,
            storage,
            port,
            signing_key: Arc::new(signing_key),
            afir_signer: Arc::new(afir_signer),
            router: Arc::new(tokio::sync::Mutex::new(router)),
            hyperspace_target: Arc::new(Mutex::new(hyperspace_target)),
        }
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    pub fn afir_public_key(&self) -> MlDsa65PublicKey {
        self.afir_signer.public_key().clone()
    }

    pub fn set_hyperspace_target(&self, target: HyperspaceAnchorTarget) {
        *self.hyperspace_target.lock().unwrap() = Some(target);
    }

    /// Previews the next `inference_root` that will be committed by the internal
    /// [`SemanticInferenceRouter`] without mutating chain state.
    pub async fn preview_next_inference_root(
        &self,
        input_digest: Digest32,
        output_digest: Digest32,
    ) -> Digest32 {
        self.router
            .lock()
            .await
            .preview_next_root(input_digest, output_digest)
    }

    fn now_unix_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    /// Binds a real TCP listener and spawns the authenticated P2P server loop.
    pub async fn bind_and_serve(
        &self,
        bind_addr: SocketAddr,
    ) -> Result<(SocketAddr, tokio::task::JoinHandle<()>), P2pError> {
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let server = self.clone();

        let handle = tokio::spawn(async move {
            while let Ok((stream, _remote)) = listener.accept().await {
                let conn_server = server.clone();
                tokio::spawn(async move {
                    let _ = conn_server.handle_connection(stream).await;
                });
            }
        });

        Ok((local_addr, handle))
    }

    /// Runs the OmniNode P2P server on `0.0.0.0:<port>`.
    pub async fn run(&self) -> Result<(), P2pError> {
        let bind_addr: SocketAddr = format!("0.0.0.0:{}", self.port)
            .parse()
            .expect("valid bind address");
        let (addr, handle) = self.bind_and_serve(bind_addr).await?;
        println!(
            "OmniNode server {} listening on {} (pubkey={})",
            self.node_id,
            addr,
            hex::encode(self.public_key_bytes())
        );
        let _ = handle.await;
        Ok(())
    }

    async fn handle_connection(&self, mut stream: TcpStream) -> Result<(), P2pError> {
        let frame = match read_frame(&mut stream).await {
            Ok(f) => f,
            Err(err) => {
                let resp = OmniNodeResponse::Error {
                    reason: format!("Autenticação P2P falhou: {err}"),
                };
                let payload = serde_json::to_vec(&resp)?;
                let signed = sign_frame(&self.node_id, &self.signing_key, payload);
                let _ = write_frame(&mut stream, &signed).await;
                return Err(err);
            }
        };

        let request: OmniNodeRequest = match serde_json::from_slice(&frame.payload) {
            Ok(r) => r,
            Err(err) => {
                let resp = OmniNodeResponse::Error {
                    reason: format!("Requisição JSON inválida: {err}"),
                };
                let payload = serde_json::to_vec(&resp)?;
                let signed = sign_frame(&self.node_id, &self.signing_key, payload);
                write_frame(&mut stream, &signed).await?;
                return Ok(());
            }
        };

        let response = self.handle_request(request).await;
        let payload = serde_json::to_vec(&response)?;
        let signed = sign_frame(&self.node_id, &self.signing_key, payload);
        write_frame(&mut stream, &signed).await?;
        Ok(())
    }

    async fn handle_request(&self, request: OmniNodeRequest) -> OmniNodeResponse {
        match request {
            OmniNodeRequest::PutChunk { cid, data } => {
                let cid_v1 = CidV1::from_bytes(&data);
                let canonical = cid_v1.to_string_repr();
                if !cid.is_empty() && cid != canonical {
                    return OmniNodeResponse::Error {
                        reason: format!(
                            "CID divergente: esperado {canonical}, recebido {cid}"
                        ),
                    };
                }
                self.storage.put(cid_v1, data);
                OmniNodeResponse::ChunkStored { cid: canonical }
            }
            OmniNodeRequest::GetChunk { cid } => match self.storage.get_by_cid_str(&cid) {
                Some(data) => OmniNodeResponse::ChunkData { cid, data },
                None => OmniNodeResponse::Error {
                    reason: format!("Chunk `{cid}` não encontrado"),
                },
            },
            OmniNodeRequest::ExecuteCriticalInference {
                session_id,
                sequence_number,
                nonce,
                model_weights_cid,
                input_digest,
                output_digest,
                proof,
            } => {
                // 1. Mandatory composite DualTeeZkml route (Intel TDX + real Halo2-KZG SNARK)
                let envelope = {
                    let mut router = self.router.lock().await;
                    match router
                        .route_critical_inference_async(
                            &session_id,
                            input_digest,
                            output_digest,
                            *proof,
                        )
                        .await
                    {
                        Ok(env) => env,
                        Err(err) => {
                            return OmniNodeResponse::Error {
                                reason: format!("Roteamento crítico DualTeeZkml falhou: {err}"),
                            };
                        }
                    }
                };

                // 2. Sign ML-DSA-65 AFiR receipt bound to committed inference_root
                let receipt = match self.afir_signer.issue_receipt(
                    &session_id,
                    sequence_number,
                    Self::now_unix_secs(),
                    nonce,
                    &model_weights_cid,
                    input_digest,
                    output_digest,
                    envelope.inference_root,
                ) {
                    Ok(r) => r,
                    Err(err) => {
                        return OmniNodeResponse::Error {
                            reason: format!("Falha ao assinar recibo AFiR: {err}"),
                        };
                    }
                };

                // 3. Anchor AFiR receipt in Mysticeti DAG over authenticated P2P transport
                let target = match self.hyperspace_target.lock().unwrap().clone() {
                    Some(t) => t,
                    None => {
                        return OmniNodeResponse::Error {
                            reason: "Nenhum nó hyperspace-node configurado para ancoragem DAG"
                                .to_string(),
                        };
                    }
                };

                match send_authenticated_request::<HyperspaceMessage, HyperspaceResponse>(
                    target.addr,
                    Some(target.pubkey),
                    &self.node_id,
                    &self.signing_key,
                    &HyperspaceMessage::SubmitAfirAnchor {
                        receipt: Box::new(receipt.clone()),
                    },
                )
                .await
                {
                    Ok(HyperspaceResponse::Anchored {
                        block_hash,
                        round,
                        peer_acks,
                    }) => OmniNodeResponse::InferenceAnchored {
                        envelope: Box::new(envelope),
                        afir_receipt: Box::new(receipt),
                        dag_block_hash: block_hash,
                        dag_round: round,
                        peer_acks,
                    },
                    Ok(HyperspaceResponse::Rejected { reason }) => OmniNodeResponse::Error {
                        reason: format!("Ancoragem Mysticeti rejeitada: {reason}"),
                    },
                    Ok(other) => OmniNodeResponse::Error {
                        reason: format!("Resposta inesperada do hyperspace-node: {other:?}"),
                    },
                    Err(err) => OmniNodeResponse::Error {
                        reason: format!("Erro P2P ao ancorar no hyperspace-node: {err}"),
                    },
                }
            }
            OmniNodeRequest::AnchorMmrCheckpoint { commitment } => {
                let target = match self.hyperspace_target.lock().unwrap().clone() {
                    Some(t) => t,
                    None => {
                        return OmniNodeResponse::Error {
                            reason: "Nenhum nó hyperspace-node configurado para ancoragem MMR"
                                .to_string(),
                        };
                    }
                };

                match send_authenticated_request::<HyperspaceMessage, HyperspaceResponse>(
                    target.addr,
                    Some(target.pubkey),
                    &self.node_id,
                    &self.signing_key,
                    &HyperspaceMessage::SubmitMmrAnchor { commitment },
                )
                .await
                {
                    Ok(HyperspaceResponse::Anchored {
                        block_hash,
                        round,
                        peer_acks,
                    }) => OmniNodeResponse::MmrAnchored {
                        dag_block_hash: block_hash,
                        dag_round: round,
                        peer_acks,
                    },
                    Ok(HyperspaceResponse::Rejected { reason }) => OmniNodeResponse::Error {
                        reason: format!("Ancoragem MMR rejeitada: {reason}"),
                    },
                    Ok(other) => OmniNodeResponse::Error {
                        reason: format!("Resposta inesperada do hyperspace-node: {other:?}"),
                    },
                    Err(err) => OmniNodeResponse::Error {
                        reason: format!("Erro P2P ao ancorar MMR no hyperspace-node: {err}"),
                    },
                }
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

        omni_h.abort();
        hs1_h.abort();
        hs2_h.abort();
    }
}
