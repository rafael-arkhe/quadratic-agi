use std::net::SocketAddr;
use std::sync::Arc;

use arkhe_core::Digest32;
use arkhe_crypto::{CryptoError, GatewayTrustPolicy, RsiAdmissionCertificate};
use arkhe_inference_router::{AttestationProof, RoutedInferenceEnvelope, SemanticInferenceRouter};
use arkhe_omninode_client::CidV1;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, Mutex};

use crate::storage::ChunkStorage;

/// Limite máximo de bytes por requisição JSON-line recebida via TCP.
const MAX_REQUEST_BYTES: usize = 4 * 1024 * 1024;

#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum OmniNodeAdmissionError {
    #[error("política de confiança do gateway L4 não configurada (falha fechada)")]
    GatewayTrustUnconfigured,
    #[error("certificado de admissão do gateway ausente (falha fechada)")]
    MissingAdmissionCertificate,
    #[error("digest CID do chunk de pesos não corresponde ao conteúdo recebido")]
    CidDigestMismatch,
    #[error("falha na verificação do certificado do gateway L4: {0}")]
    InvalidCertificate(#[from] CryptoError),
}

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
    pub gateway_policy: GatewayTrustPolicy,
}

impl OmniNodeServer {
    /// Initializes the OmniNode server with an empty (fail-closed) gateway trust policy.
    pub fn new(storage: ChunkStorage, port: u16) -> Self {
        Self::with_router(storage, port, SemanticInferenceRouter::new())
    }

    pub fn with_router(storage: ChunkStorage, port: u16, router: SemanticInferenceRouter) -> Self {
        Self {
            node_id: format!("omninode-{port}"),
            storage,
            port,
            router: Arc::new(Mutex::new(router)),
            gateway_policy: GatewayTrustPolicy::default(),
        }
    }

    /// Configures pinned L4 Governance Gateway trust roots and quorum threshold.
    pub fn with_gateway_policy(mut self, gateway_policy: GatewayTrustPolicy) -> Self {
        self.gateway_policy = gateway_policy;
        self
    }

    /// Admits a weight chunk into local storage ONLY if accompanied by valid
    /// hybrid-signed admission certificate(s) from pinned L4 Governance Gateway(s)
    /// and matching the content-addressed CID digest.
    pub fn admit_weight_chunk(
        &self,
        cid: CidV1,
        data: Vec<u8>,
        certificates: &[RsiAdmissionCertificate],
        expected_proposal_id: &Digest32,
        expected_accumulator_hash: &Digest32,
        expected_delta_bundle_digest: &Digest32,
    ) -> Result<(), OmniNodeAdmissionError> {
        if self.gateway_policy.trusted_gateways.is_empty()
            || self.gateway_policy.required_quorum == 0
        {
            return Err(OmniNodeAdmissionError::GatewayTrustUnconfigured);
        }
        if certificates.is_empty() {
            return Err(OmniNodeAdmissionError::MissingAdmissionCertificate);
        }
        if CidV1::from_bytes(&data) != cid {
            return Err(OmniNodeAdmissionError::CidDigestMismatch);
        }
        self.gateway_policy.verify_certificates(
            certificates,
            expected_proposal_id,
            expected_accumulator_hash,
            expected_delta_bundle_digest,
        )?;
        self.storage.put(cid, data);
        Ok(())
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
    use arkhe_afir::AfirSigner;
    use arkhe_crypto::{GatewayTrustRoot, MlDsa65KeyPair};
    use arkhe_inference_router::{ProvenanceRoute, VerifiedProofArtifact};
    use arkhe_spice::{TeeQuote, INTEL_TDX_VENDOR};
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;

    const TEST_NOW: u64 = 1_770_000_000;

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

    #[tokio::test]
    async fn tcp_server_routes_authenticated_afir_and_rejects_invalid_proofs_without_mutating_chain(
    ) {
        let signer = AfirSigner::new(MlDsa65KeyPair::generate());
        let router = SemanticInferenceRouter::new()
            .with_trusted_afir_keys(vec![signer.public_key().clone()]);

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
