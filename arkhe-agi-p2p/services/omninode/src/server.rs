use crate::storage::ChunkStorage;
use arkhe_afir::{AfirReceipt, AfirSigner};
use arkhe_ann_spec::WindingAccumulatorState;
use arkhe_core::Digest32;
use arkhe_crypto::{
    CryptoError, GatewayTrustPolicy, MlDsa65KeyPair, MlDsa65PublicKey, RsiAdmissionCertificate,
};
use arkhe_inference_router::{AttestationProof, RoutedInferenceEnvelope, SemanticInferenceRouter};
use arkhe_omninode_client::CidV1;
use arkhe_openclaw::{
    BftApprovalReceipt, BftConsensusSimulator, BftError, BftRoundState, BftVote,
    SelfImprovementProposal,
};
use arkhe_spice::TeeQuoteVerifier;
use ed25519_dalek::SigningKey;
use hyperspace_node_service::p2p::{
    read_frame, send_authenticated_request, sign_frame, write_frame, HyperspaceMessage,
    HyperspaceResponse, MmrAnchorCommitment, P2pError,
};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, Mutex};

/// Limite máximo de bytes por requisição JSON-line recebida via TCP.
const MAX_REQUEST_BYTES: usize = 4 * 1024 * 1024;

#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum OmniNodeAdmissionError {
    #[error("política de confiança do gateway L4 não configurada (falha fechada)")]
    GatewayTrustUnconfigured,
    #[error("certificado de admissão do gateway ausente (falha fechada)")]
    MissingAdmissionCertificate,
    #[error("CID do bloco de pesos não corresponde ao resumo BLAKE3 dos dados")]
    CidDigestMismatch,
    #[error("falha na verificação do certificado do gateway L4: {0}")]
    InvalidCertificate(#[from] CryptoError),
}

/// Remote Mysticeti `hyperspace-node` endpoint used by OmniNode for DAG anchoring.
#[derive(Clone, Debug)]
pub struct HyperspaceAnchorTarget {
    pub addr: SocketAddr,
    pub pubkey: [u8; 32],
}

/// Requisições suportadas pelo servidor TCP e P2P autenticado do `omninode`.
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
    /// Armazena um chunk endereçado por conteúdo (CIDv1 BLAKE3).
    PutChunk { cid: String, data: Vec<u8> },
    /// Recupera um chunk endereçado por conteúdo.
    GetChunk { cid: String },
    /// Executa inferência crítica DualTeeZkml e ancora recibo AFiR no Mysticeti DAG.
    ExecuteCriticalInference {
        session_id: String,
        sequence_number: u64,
        nonce: [u8; 16],
        model_weights_cid: String,
        input_digest: Digest32,
        output_digest: Digest32,
        proof: Box<AttestationProof>,
    },
    /// Ancora um checkpoint MMR no Mysticeti DAG.
    AnchorMmrCheckpoint { commitment: MmrAnchorCommitment },
}

/// Respostas retornadas pelo servidor TCP e P2P autenticado do `omninode`.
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
        message: String,
    },
}

/// Authenticated P2P & JSON-line TCP OmniNode server enforcing mandatory `DualTeeZkml`
/// routing for critical inferences, L4 governance proposal admission, fail-closed
/// gateway weight-chunk certification, and Mysticeti DAG anchoring.
#[derive(Clone)]
pub struct OmniNodeServer {
    pub node_id: String,
    pub storage: ChunkStorage,
    pub port: u16,
    pub gateway_policy: GatewayTrustPolicy,
    signing_key: Arc<SigningKey>,
    afir_signer: Arc<AfirSigner>,
    router: Arc<Mutex<SemanticInferenceRouter>>,
    hyperspace_target: Arc<StdMutex<Option<HyperspaceAnchorTarget>>>,
    governance: Arc<StdMutex<Option<BftConsensusSimulator>>>,
}

impl OmniNodeServer {
    /// Initializes the OmniNode server with an empty (fail-closed) gateway trust policy.
    pub fn new(storage: ChunkStorage, port: u16) -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        let afir_signer = AfirSigner::new(MlDsa65KeyPair::generate());
        let router = SemanticInferenceRouter::with_halo2_kzg(TeeQuoteVerifier::strict_default());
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

    pub fn with_governance(
        storage: ChunkStorage,
        port: u16,
        governance: BftConsensusSimulator,
    ) -> Self {
        let server = Self::new(storage, port);
        *server.governance.lock().unwrap() = Some(governance);
        server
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
            gateway_policy: GatewayTrustPolicy::default(),
            signing_key: Arc::new(signing_key),
            afir_signer: Arc::new(afir_signer),
            router: Arc::new(Mutex::new(router)),
            hyperspace_target: Arc::new(StdMutex::new(hyperspace_target)),
            governance: Arc::new(StdMutex::new(None)),
        }
    }

    /// Configures pinned L4 Governance Gateway trust roots and quorum threshold.
    pub fn with_gateway_policy(mut self, gateway_policy: GatewayTrustPolicy) -> Self {
        self.gateway_policy = gateway_policy;
        self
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

    pub async fn router_snapshot(&self) -> (Digest32, usize) {
        let router = self.router.lock().await;
        (router.current_inference_root(), router.chain_len())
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

    /// Enforces L4 `arkhe-ann-spec` signed RSI evidence verification before admitting
    /// a self-improvement proposal on OmniNode.
    pub fn admit_rsi_proposal(
        &mut self,
        proposal: &SelfImprovementProposal,
    ) -> Result<WindingAccumulatorState, BftError> {
        let mut guard = self.governance.lock().unwrap();
        let gov = guard.as_mut().ok_or(BftError::GovernanceNotConfigured)?;
        gov.admit_proposal(proposal)
    }

    pub fn cast_governance_vote(&mut self, vote: BftVote) -> Result<(), BftError> {
        let mut guard = self.governance.lock().unwrap();
        let gov = guard.as_mut().ok_or(BftError::GovernanceNotConfigured)?;
        gov.cast_vote(vote)
    }

    pub fn evaluate_governance_proposal(
        &self,
        proposal_id: &Digest32,
        round: u64,
    ) -> Result<BftRoundState, BftError> {
        let guard = self.governance.lock().unwrap();
        let gov = guard.as_ref().ok_or(BftError::GovernanceNotConfigured)?;
        Ok(gov.evaluate_proposal(proposal_id, round))
    }

    pub fn issue_governance_approval_receipt(
        &self,
        proposal_id: &Digest32,
        round: u64,
        pqc_key: &MlDsa65KeyPair,
        ed_key: &SigningKey,
    ) -> Result<BftApprovalReceipt, BftError> {
        let guard = self.governance.lock().unwrap();
        let gov = guard.as_ref().ok_or(BftError::GovernanceNotConfigured)?;
        gov.issue_approval_receipt(proposal_id, round, pqc_key, ed_key)
    }

    /// Admits a model weight chunk into `ChunkStorage` ONLY if accompanied by valid
    /// hybrid-signed admission certificate(s) from pinned L4 Governance Gateway(s) and
    /// if `cid` matches the BLAKE3 digest of `data`.
    pub fn admit_weight_chunk(
        &self,
        cid: CidV1,
        data: Vec<u8>,
        certificates: &[RsiAdmissionCertificate],
        expected_proposal_id: &Digest32,
        expected_final_accumulator_hash: &Digest32,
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

        let computed_cid = CidV1::from_bytes(&data);
        if computed_cid != cid {
            return Err(OmniNodeAdmissionError::CidDigestMismatch);
        }

        self.gateway_policy.verify_certificates(
            certificates,
            expected_proposal_id,
            expected_final_accumulator_hash,
            expected_delta_bundle_digest,
        )?;

        self.storage.put(cid, data);
        Ok(())
    }

    fn now_unix_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    /// Abre o `TcpListener` no endereço configurado (`0.0.0.0:{port}`).
    pub async fn bind(&self) -> std::io::Result<TcpListener> {
        TcpListener::bind(("0.0.0.0", self.port)).await
    }

    /// Abre o `TcpListener` em `127.0.0.1:{port}` (ideal para testes locais com porta efêmera `0`).
    pub async fn bind_loopback(&self) -> std::io::Result<TcpListener> {
        TcpListener::bind(("127.0.0.1", self.port)).await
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
                    let _ = conn_server.handle_p2p_connection(stream).await;
                });
            }
        });

        Ok((local_addr, handle))
    }

    /// Aceita conexões JSON-line até receber o sinal de encerramento `shutdown`.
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
                        Self::handle_jsonline_connection(server, stream).await;
                    });
                }
            }
        }
        Ok(())
    }

    pub async fn run(&self) -> std::io::Result<()> {
        let listener = self.bind().await?;
        let local_addr = listener.local_addr()?;
        println!(
            "Servidor OmniNode {} escutando em {local_addr} (pubkey={})",
            self.node_id,
            hex::encode(self.public_key_bytes())
        );
        loop {
            let (stream, _addr) = listener.accept().await?;
            let server = self.clone();
            tokio::spawn(async move {
                Self::handle_jsonline_connection(server, stream).await;
            });
        }
    }

    async fn handle_p2p_connection(&self, mut stream: TcpStream) -> Result<(), P2pError> {
        let frame = match read_frame(&mut stream).await {
            Ok(f) => f,
            Err(err) => {
                let resp = OmniNodeResponse::Error {
                    message: format!("Autenticação P2P falhou: {err}"),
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
                    message: format!("Requisição JSON inválida: {err}"),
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

    async fn handle_jsonline_connection(server: OmniNodeServer, stream: TcpStream) {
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

    pub async fn handle_request(&self, request: OmniNodeRequest) -> OmniNodeResponse {
        match request {
            OmniNodeRequest::PreviewNextRoot {
                input_digest,
                output_digest,
            } => {
                let router = self.router.lock().await;
                OmniNodeResponse::NextRoot {
                    inference_root: router.preview_next_root(input_digest, output_digest),
                    chain_len: router.chain_len(),
                }
            }
            OmniNodeRequest::RouteInference {
                session_id,
                input_digest,
                output_digest,
                proof,
            } => {
                let mut router = self.router.lock().await;
                match router
                    .route_inference_async(&session_id, input_digest, output_digest, proof)
                    .await
                {
                    Ok(envelope) => OmniNodeResponse::Routed { envelope },
                    Err(err) => OmniNodeResponse::Error {
                        message: err.to_string(),
                    },
                }
            }
            OmniNodeRequest::ChainStatus => {
                let router = self.router.lock().await;
                OmniNodeResponse::ChainStatus {
                    inference_root: router.current_inference_root(),
                    chain_len: router.chain_len(),
                }
            }
            OmniNodeRequest::PutChunk { cid, data } => {
                let cid_v1 = CidV1::from_bytes(&data);
                let canonical = cid_v1.to_string_repr();
                if !cid.is_empty() && cid != canonical {
                    return OmniNodeResponse::Error {
                        message: format!("CID divergente: esperado {canonical}, recebido {cid}"),
                    };
                }
                self.storage.put(cid_v1, data);
                OmniNodeResponse::ChunkStored { cid: canonical }
            }
            OmniNodeRequest::GetChunk { cid } => match self.storage.get_by_cid_str(&cid) {
                Some(data) => OmniNodeResponse::ChunkData { cid, data },
                None => OmniNodeResponse::Error {
                    message: format!("Chunk `{cid}` não encontrado"),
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
                                message: format!("Roteamento crítico DualTeeZkml falhou: {err}"),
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
                            message: format!("Falha ao assinar recibo AFiR: {err}"),
                        };
                    }
                };

                // 3. Anchor AFiR receipt in Mysticeti DAG over authenticated P2P transport
                let target = match self.hyperspace_target.lock().unwrap().clone() {
                    Some(t) => t,
                    None => {
                        return OmniNodeResponse::Error {
                            message: "Nenhum nó hyperspace-node configurado para ancoragem DAG"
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
                        message: format!("Ancoragem Mysticeti rejeitada: {reason}"),
                    },
                    Ok(other) => OmniNodeResponse::Error {
                        message: format!("Resposta inesperada do hyperspace-node: {other:?}"),
                    },
                    Err(err) => OmniNodeResponse::Error {
                        message: format!("Erro P2P ao ancorar no hyperspace-node: {err}"),
                    },
                }
            }
            OmniNodeRequest::AnchorMmrCheckpoint { commitment } => {
                let target = match self.hyperspace_target.lock().unwrap().clone() {
                    Some(t) => t,
                    None => {
                        return OmniNodeResponse::Error {
                            message: "Nenhum nó hyperspace-node configurado para ancoragem MMR"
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
                        message: format!("Ancoragem MMR rejeitada: {reason}"),
                    },
                    Ok(other) => OmniNodeResponse::Error {
                        message: format!("Resposta inesperada do hyperspace-node: {other:?}"),
                    },
                    Err(err) => OmniNodeResponse::Error {
                        message: format!("Erro P2P ao ancorar MMR no hyperspace-node: {err}"),
                    },
                }
            }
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
    use arkhe_afir::ReplayPolicy;
    use arkhe_ann_spec::{
        compute_nostr_state_digest,
        rsi_evidence::{
            RsiNostrContent, RsiNostrEvent, RsiNostrEventContent, RsiStepDeltaPayload,
            RsiStepDeltaRecord,
        },
        ConvergenceBounds, RsiEvidenceBundle, RsiEvidenceError, RsiTrustRoots,
        SignedRsiEvidenceEnvelope, StepMetrics, RSI_STEP_DELTA_SCHEMA_VERSION,
    };
    use arkhe_crypto::GatewayTrustRoot;
    use arkhe_inference_router::{ProvenanceRoute, VerifiedProofArtifact};
    use arkhe_spice::{
        Halo2KzgZkmlProver, TeeQuote, TeeVerificationError, TeeVerifierBackend,
        VerifiedTeeAttestation, INTEL_TDX_VENDOR,
    };
    use async_trait::async_trait;
    use hyperspace_node_service::consensus::{MysticetiConsensusEngine, PeerEndpoint};
    use std::collections::HashMap;

    const TEST_NOW: u64 = 1_770_000_000;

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
        let hs1 = MysticetiConsensusEngine::new("hyperspace-1".into());
        let hs2 = MysticetiConsensusEngine::new("hyperspace-2".into());

        let (hs1_addr, hs1_h) = hs1
            .bind_and_serve("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let (hs2_addr, hs2_h) = hs2
            .bind_and_serve("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();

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

        for node in [&hs1, &hs2] {
            node.allow_client(omninode.public_key_bytes());
            node.add_trusted_afir_key(omninode.afir_public_key());
        }

        let (omni_addr, omni_h) = omninode
            .bind_and_serve("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();

        let client_key = SigningKey::generate(&mut OsRng);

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

    fn sample_bundle() -> RsiEvidenceBundle {
        let mut acc =
            WindingAccumulatorState::try_new(1000, 2, ConvergenceBounds::default()).unwrap();
        let mut payload = RsiStepDeltaPayload {
            effective_rank_e6: 1_000_500,
            entropy_e6: 5_000,
            grad_norm_e6: 10_000,
            loss_delta_e6: None,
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
            weight_norm_e6: None,
        };
        payload.metric_delta_hash = payload.compute_metric_delta_hash().unwrap().to_hex();
        let delta = payload.to_canonical_json_bytes().unwrap();
        let delta_digest = arkhe_core::hash_blake3(&delta);
        let prev = acc.accumulator_hash();
        let next = acc
            .wind_step(&delta, &StepMetrics::new(1_000_500, 0, 5_000))
            .unwrap();
        let final_hash = next.to_hex();
        let delta_bundle_digest = arkhe_core::hash_blake3(delta_digest.as_bytes()).to_hex();
        let mut content = RsiNostrContent {
            accumulator_hash: Some(final_hash.clone()),
            bundle_header_digest: None,
            delta_bundle_digest: Some(delta_bundle_digest),
            dim: 16,
            effective_rank: 1.0005,
            lambda_ratio: None,
            mode: "sharp".into(),
            policy_digest: None,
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
            convergence_bounds: None,
            dim: 16,
            final_accumulator_hash: final_hash,
            mode: "sharp".into(),
            n_samples: 8,
            nostr_event: RsiNostrEvent {
                id: String::new(),
                pubkey: String::new(),
                created_at: 0,
                kind: 39000,
                tags: Vec::new(),
                content: RsiNostrEventContent::Structured(Box::new(content)),
                sig: String::new(),
                signature: None,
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

        let roots = RsiTrustRoots::ed25519_only(vec![producer_key.verifying_key().to_bytes()]);
        let gov = BftConsensusSimulator::new_with_rsi_governance(
            validators,
            0,
            roots,
            ConvergenceBounds::default(),
        )
        .unwrap();
        let mut server = OmniNodeServer::with_governance(ChunkStorage::new(), 9001, gov);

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
