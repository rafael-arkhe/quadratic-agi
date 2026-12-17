use crate::p2p::{
    read_frame, send_signed_frame_with_timeout, sign_frame, write_frame, AnchorPayload,
    HyperspaceMessage, HyperspaceResponse, MmrAnchorCommitment, P2pError, P2pTimeouts,
};
use arkhe_afir::{
    AfirReceipt, AfirReplayGuard, AfirReplayPolicy, AfirReplaySnapshot, AfirVerifier,
};
use arkhe_core::Digest32;
use arkhe_crypto::{
    CryptoError, GatewayTrustPolicy, MlDsa65KeyPair, MlDsa65PublicKey, RsiAdmissionCertificate,
};
use arkhe_hyperspace_sdk::{ConsensusError, DagBlock, DagConsensusReader, MysticetiDagState};
use arkhe_openclaw::SelfImprovementProposal;
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum ConsensusAdmissionError {
    #[error("política de confiança do gateway L4 não configurada (falha fechada)")]
    GatewayTrustUnconfigured,
    #[error("certificado de admissão do gateway ausente (falha fechada)")]
    MissingAdmissionCertificate,
    #[error("identificador da proposta não corresponde ao hash canônico dos campos")]
    InvalidProposalId,
    #[error("falha na verificação do certificado do gateway L4: {0}")]
    InvalidCertificate(#[from] CryptoError),
}

/// Authenticated peer endpoint in the Mysticeti DAG cluster.
#[derive(Clone, Debug)]
pub struct PeerEndpoint {
    pub node_id: String,
    pub addr: SocketAddr,
    pub pubkey: [u8; 32],
}

/// Configuração de broadcast P2P para replicação paralela limitada e timeouts por peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BroadcastConfig {
    pub timeouts: P2pTimeouts,
    pub max_in_flight_peers: usize,
}

impl Default for BroadcastConfig {
    fn default() -> Self {
        Self {
            timeouts: P2pTimeouts::default(),
            max_in_flight_peers: 16,
        }
    }
}

/// Real Mysticeti DAG consensus engine with authenticated P2P transport,
/// cluster-synchronized AFiR replay protection, and fail-closed L4 gateway
/// admission control.
#[derive(Clone)]
pub struct MysticetiConsensusEngine {
    pub node_id: String,
    signing_key: Arc<SigningKey>,
    pqc_keypair: Arc<MlDsa65KeyPair>,
    peers: Arc<Mutex<Vec<PeerEndpoint>>>,
    allowed_clients: Arc<Mutex<Vec<[u8; 32]>>>,
    trusted_afir_keys: Arc<Mutex<Vec<MlDsa65PublicKey>>>,
    pub dag: Arc<Mutex<MysticetiDagState>>,
    replay_guard: Arc<Mutex<AfirReplayGuard>>,
    anchored_afir_roots: Arc<Mutex<HashMap<Digest32, Digest32>>>,
    anchored_mmr_roots: Arc<Mutex<HashMap<Digest32, Digest32>>>,
    pub gateway_policy: GatewayTrustPolicy,
    pub broadcast_config: BroadcastConfig,
    admitted_proposals: Arc<Mutex<HashMap<Digest32, SelfImprovementProposal>>>,
}

impl MysticetiConsensusEngine {
    /// Initializes the consensus engine with an empty (fail-closed) gateway trust policy.
    pub fn new(node_id: String) -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        Self::with_signing_key(node_id, signing_key, AfirReplayPolicy::default())
    }

    pub fn with_signing_key(
        node_id: String,
        signing_key: SigningKey,
        replay_policy: AfirReplayPolicy,
    ) -> Self {
        Self {
            node_id,
            signing_key: Arc::new(signing_key),
            pqc_keypair: Arc::new(MlDsa65KeyPair::generate()),
            peers: Arc::new(Mutex::new(Vec::new())),
            allowed_clients: Arc::new(Mutex::new(Vec::new())),
            trusted_afir_keys: Arc::new(Mutex::new(Vec::new())),
            dag: Arc::new(Mutex::new(MysticetiDagState::new())),
            replay_guard: Arc::new(Mutex::new(AfirReplayGuard::new(replay_policy))),
            anchored_afir_roots: Arc::new(Mutex::new(HashMap::new())),
            anchored_mmr_roots: Arc::new(Mutex::new(HashMap::new())),
            gateway_policy: GatewayTrustPolicy::default(),
            broadcast_config: BroadcastConfig::default(),
            admitted_proposals: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Initializes the consensus engine with pinned L1 validators and an empty (fail-closed)
    /// L4 gateway trust policy.
    pub fn with_validators(
        node_id: String,
        validators: BTreeMap<String, MlDsa65PublicKey>,
    ) -> Result<Self, ConsensusError> {
        let signing_key = SigningKey::generate(&mut OsRng);
        let dag = MysticetiDagState::from_committee(validators)?;
        Ok(Self {
            node_id,
            signing_key: Arc::new(signing_key),
            pqc_keypair: Arc::new(MlDsa65KeyPair::generate()),
            peers: Arc::new(Mutex::new(Vec::new())),
            allowed_clients: Arc::new(Mutex::new(Vec::new())),
            trusted_afir_keys: Arc::new(Mutex::new(Vec::new())),
            dag: Arc::new(Mutex::new(dag)),
            replay_guard: Arc::new(Mutex::new(
                AfirReplayGuard::new(AfirReplayPolicy::default()),
            )),
            anchored_afir_roots: Arc::new(Mutex::new(HashMap::new())),
            anchored_mmr_roots: Arc::new(Mutex::new(HashMap::new())),
            gateway_policy: GatewayTrustPolicy::default(),
            broadcast_config: BroadcastConfig::default(),
            admitted_proposals: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    /// Initializes the consensus engine with a specific ML-DSA-65 identity and pinned L1 validators.
    pub fn with_keypair_and_validators(
        node_id: String,
        pqc_keypair: MlDsa65KeyPair,
        validators: BTreeMap<String, MlDsa65PublicKey>,
    ) -> Result<Self, ConsensusError> {
        let signing_key = SigningKey::generate(&mut OsRng);
        let dag = MysticetiDagState::from_committee(validators)?;
        Ok(Self {
            node_id,
            signing_key: Arc::new(signing_key),
            pqc_keypair: Arc::new(pqc_keypair),
            peers: Arc::new(Mutex::new(Vec::new())),
            allowed_clients: Arc::new(Mutex::new(Vec::new())),
            trusted_afir_keys: Arc::new(Mutex::new(Vec::new())),
            dag: Arc::new(Mutex::new(dag)),
            replay_guard: Arc::new(Mutex::new(
                AfirReplayGuard::new(AfirReplayPolicy::default()),
            )),
            anchored_afir_roots: Arc::new(Mutex::new(HashMap::new())),
            anchored_mmr_roots: Arc::new(Mutex::new(HashMap::new())),
            gateway_policy: GatewayTrustPolicy::default(),
            broadcast_config: BroadcastConfig::default(),
            admitted_proposals: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    /// Configures pinned L4 Governance Gateway trust roots and quorum threshold.
    pub fn with_gateway_policy(mut self, gateway_policy: GatewayTrustPolicy) -> Self {
        self.gateway_policy = gateway_policy;
        self
    }

    /// Configura timeouts por peer e limite de concorrência para broadcasts DAG.
    pub fn with_broadcast_config(mut self, broadcast_config: BroadcastConfig) -> Self {
        self.broadcast_config = broadcast_config;
        self
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    pub fn add_peer(&self, peer: PeerEndpoint) {
        let mut peers = self.peers.lock().unwrap();
        if !peers.iter().any(|p| p.pubkey == peer.pubkey) {
            peers.push(peer);
        }
    }

    pub fn allow_client(&self, pubkey: [u8; 32]) {
        let mut clients = self.allowed_clients.lock().unwrap();
        if !clients.contains(&pubkey) {
            clients.push(pubkey);
        }
    }

    pub fn add_trusted_afir_key(&self, key: MlDsa65PublicKey) {
        let mut keys = self.trusted_afir_keys.lock().unwrap();
        if !keys.contains(&key) {
            keys.push(key);
        }
    }

    pub fn has_block(&self, block_hash: &Digest32) -> bool {
        self.dag.lock().unwrap().blocks.contains_key(block_hash)
    }

    pub fn is_block_finalized(&self, block_hash: &Digest32) -> bool {
        self.dag.lock().unwrap().is_finalized(block_hash)
    }

    pub fn is_afir_root_anchored(&self, inference_root: &Digest32) -> bool {
        self.anchored_afir_roots
            .lock()
            .unwrap()
            .contains_key(inference_root)
    }

    pub fn is_mmr_root_anchored(&self, bagged_peak_hash: &Digest32) -> bool {
        self.anchored_mmr_roots
            .lock()
            .unwrap()
            .contains_key(bagged_peak_hash)
    }

    pub fn current_round(&self) -> u64 {
        self.dag.lock().unwrap().get_round()
    }

    pub fn replay_snapshot(&self) -> AfirReplaySnapshot {
        self.replay_guard.lock().unwrap().snapshot()
    }

    /// Returns whether `proposal_id` has been admitted into consensus.
    pub fn is_proposal_admitted(&self, proposal_id: &Digest32) -> bool {
        self.admitted_proposals
            .lock()
            .unwrap()
            .contains_key(proposal_id)
    }

    /// Admits an RSI `SelfImprovementProposal` into Mysticeti consensus ONLY if accompanied
    /// by valid hybrid-signed admission certificate(s) from pinned L4 Governance Gateway(s).
    ///
    /// Fails closed whenever the gateway trust policy is empty, certificates are missing,
    /// signatures are invalid, or bindings (`proposal_id`, `final_accumulator_hash`,
    /// `delta_bundle_digest`) do not match.
    pub fn admit_rsi_proposal(
        &mut self,
        proposal: SelfImprovementProposal,
        certificates: &[RsiAdmissionCertificate],
        expected_delta_bundle_digest: &Digest32,
    ) -> Result<Digest32, ConsensusAdmissionError> {
        if self.gateway_policy.trusted_gateways.is_empty()
            || self.gateway_policy.required_quorum == 0
        {
            return Err(ConsensusAdmissionError::GatewayTrustUnconfigured);
        }
        if certificates.is_empty() {
            return Err(ConsensusAdmissionError::MissingAdmissionCertificate);
        }
        if !proposal.verify_id() {
            return Err(ConsensusAdmissionError::InvalidProposalId);
        }

        self.gateway_policy.verify_certificates(
            certificates,
            &proposal.proposal_id,
            &proposal.eval_verdict_hash,
            expected_delta_bundle_digest,
        )?;

        let proposal_id = proposal.proposal_id;
        self.admitted_proposals
            .lock()
            .unwrap()
            .insert(proposal_id, proposal);
        Ok(proposal_id)
    }

    fn now_unix_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    fn is_authorized_peer(&self, pubkey: &[u8; 32]) -> bool {
        self.peers
            .lock()
            .unwrap()
            .iter()
            .any(|p| &p.pubkey == pubkey)
    }

    fn is_authorized_submitter(&self, pubkey: &[u8; 32]) -> bool {
        let clients = self.allowed_clients.lock().unwrap();
        let peers = self.peers.lock().unwrap();
        if clients.is_empty() && peers.is_empty() {
            // Standalone mode with no explicit ACL configured
            return true;
        }
        clients.contains(pubkey) || peers.iter().any(|p| &p.pubkey == pubkey)
    }

    /// Binds a real TCP listener and spawns the authenticated P2P accept loop.
    pub async fn bind_and_serve(
        &self,
        bind_addr: SocketAddr,
    ) -> Result<(SocketAddr, tokio::task::JoinHandle<()>), P2pError> {
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let engine = self.clone();

        let handle = tokio::spawn(async move {
            while let Ok((stream, _remote)) = listener.accept().await {
                let conn_engine = engine.clone();
                tokio::spawn(async move {
                    let _ = conn_engine.handle_connection(stream).await;
                });
            }
        });

        Ok((local_addr, handle))
    }

    /// Runs the consensus server in the foreground until terminated.
    pub async fn start(&self, bind_addr: SocketAddr) -> Result<(), P2pError> {
        let (addr, handle) = self.bind_and_serve(bind_addr).await?;
        println!(
            "Hyperspace Mysticeti node {} listening on {} (pubkey={})",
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
                let resp = HyperspaceResponse::Rejected {
                    reason: format!("Autenticação P2P falhou: {err}"),
                };
                let payload = serde_json::to_vec(&resp)?;
                let signed = sign_frame(&self.node_id, &self.signing_key, payload);
                let _ = write_frame(&mut stream, &signed).await;
                return Err(err);
            }
        };

        let msg: HyperspaceMessage = match serde_json::from_slice(&frame.payload) {
            Ok(m) => m,
            Err(err) => {
                let resp = HyperspaceResponse::Rejected {
                    reason: format!("Payload JSON inválido: {err}"),
                };
                let payload = serde_json::to_vec(&resp)?;
                let signed = sign_frame(&self.node_id, &self.signing_key, payload);
                write_frame(&mut stream, &signed).await?;
                return Ok(());
            }
        };

        let response = self.handle_message(&frame.sender_pubkey, msg).await;
        let payload = serde_json::to_vec(&response)?;
        let signed = sign_frame(&self.node_id, &self.signing_key, payload);
        write_frame(&mut stream, &signed).await?;
        Ok(())
    }

    async fn handle_message(
        &self,
        sender_pubkey: &[u8; 32],
        msg: HyperspaceMessage,
    ) -> HyperspaceResponse {
        match msg {
            HyperspaceMessage::SubmitAfirAnchor { receipt } => {
                if !self.is_authorized_submitter(sender_pubkey) {
                    return HyperspaceResponse::Rejected {
                        reason: "Cliente não autorizado para ancoragem AFiR".to_string(),
                    };
                }
                self.anchor_afir_receipt(*receipt).await
            }
            HyperspaceMessage::SubmitMmrAnchor { commitment } => {
                if !self.is_authorized_submitter(sender_pubkey) {
                    return HyperspaceResponse::Rejected {
                        reason: "Cliente não autorizado para ancoragem MMR".to_string(),
                    };
                }
                self.anchor_mmr_commitment(commitment).await
            }
            HyperspaceMessage::DagBlockBroadcast {
                block,
                anchor,
                replay_snapshot,
            } => {
                if !self.is_authorized_peer(sender_pubkey) {
                    return HyperspaceResponse::Rejected {
                        reason: "Peer não autorizado para broadcast de bloco DAG".to_string(),
                    };
                }
                self.receive_peer_block(block, anchor, replay_snapshot)
            }
            HyperspaceMessage::QueryStatus => {
                let dag = self.dag.lock().unwrap();
                let afir_count = self.anchored_afir_roots.lock().unwrap().len();
                let mmr_count = self.anchored_mmr_roots.lock().unwrap().len();
                HyperspaceResponse::Status {
                    node_id: self.node_id.clone(),
                    current_round: dag.current_round,
                    finalized_blocks: dag.blocks.len(),
                    anchored_afir_roots: afir_count,
                    anchored_mmr_roots: mmr_count,
                }
            }
        }
    }

    fn build_next_dag_block(&self, anchor: &AnchorPayload) -> Result<DagBlock, String> {
        let payload_bytes = serde_json::to_vec(anchor).map_err(|e| e.to_string())?;
        let dag = self.dag.lock().unwrap();
        let next_round = dag.current_round + 1;
        let parents: Vec<Digest32> = dag.blocks.keys().take(4).copied().collect();
        Ok(DagBlock::new_signed(
            next_round,
            self.node_id.clone(),
            parents,
            &payload_bytes,
            &self.pqc_keypair,
        ))
    }

    async fn broadcast_to_peers(
        &self,
        block: &DagBlock,
        anchor: &AnchorPayload,
        replay_snapshot: &AfirReplaySnapshot,
    ) -> Result<usize, String> {
        let peers = self.peers.lock().unwrap().clone();
        if peers.is_empty() {
            return Ok(0);
        }

        let total_peers = peers.len();
        let required_acks = total_peers.div_ceil(2);
        let msg = HyperspaceMessage::DagBlockBroadcast {
            block: block.clone(),
            anchor: anchor.clone(),
            replay_snapshot: replay_snapshot.clone(),
        };
        let payload = serde_json::to_vec(&msg)
            .map_err(|err| format!("Falha ao serializar broadcast DAG: {err}"))?;
        let signed_frame = Arc::new(sign_frame(&self.node_id, &self.signing_key, payload));
        let expected_block_hash = block.block_hash;
        let timeouts = self.broadcast_config.timeouts;
        let max_in_flight = self.broadcast_config.max_in_flight_peers.max(1);
        let semaphore = Arc::new(Semaphore::new(max_in_flight));

        let mut join_set = JoinSet::new();
        for peer in peers {
            let frame = Arc::clone(&signed_frame);
            let sem = Arc::clone(&semaphore);
            join_set.spawn(async move {
                let _permit = sem.acquire_owned().await.ok();
                let result = send_signed_frame_with_timeout::<HyperspaceResponse>(
                    peer.addr,
                    Some(peer.pubkey),
                    &frame,
                    timeouts,
                )
                .await;
                (peer.node_id, result)
            });
        }

        let mut acks = 0usize;
        let mut remaining = total_peers;
        let mut last_error = String::new();

        while let Some(joined) = join_set.join_next().await {
            remaining = remaining.saturating_sub(1);
            match joined {
                Ok((_peer_id, Ok(HyperspaceResponse::Ack { block_hash, .. })))
                    if block_hash == expected_block_hash =>
                {
                    acks += 1;
                    if acks >= required_acks {
                        join_set.detach_all();
                        return Ok(acks);
                    }
                }
                Ok((peer_id, Ok(HyperspaceResponse::Rejected { reason }))) => {
                    last_error = format!("peer {peer_id} rejeitou bloco: {reason}");
                }
                Ok((peer_id, Ok(other))) => {
                    last_error = format!("resposta inesperada de {peer_id}: {other:?}");
                }
                Ok((peer_id, Err(err))) => {
                    last_error = format!("falha P2P com {peer_id}: {err}");
                }
                Err(join_err) => {
                    last_error = format!("falha na task de broadcast P2P: {join_err}");
                }
            }

            if acks + remaining < required_acks {
                return Err(format!(
                    "Quórum Mysticeti não atingido ({acks}/{required_acks} acks): {last_error}"
                ));
            }
        }

        if acks < required_acks {
            return Err(format!(
                "Quórum Mysticeti não atingido ({acks}/{required_acks} acks): {last_error}"
            ));
        }

        Ok(acks)
    }

    /// Validates an AFiR receipt with replay protection, proposes a Mysticeti DAG block,
    /// replicates it across authenticated peers, and finalizes locally.
    pub async fn anchor_afir_receipt(&self, receipt: AfirReceipt) -> HyperspaceResponse {
        let now = Self::now_unix_secs();
        let trusted_keys = self.trusted_afir_keys.lock().unwrap().clone();

        // Pre-validate cryptographically and against replay guard without committing yet
        let tentative_snapshot = {
            let guard = self.replay_guard.lock().unwrap();
            if let Err(err) = AfirVerifier::verify_offline(&receipt, &trusted_keys) {
                return HyperspaceResponse::Rejected {
                    reason: format!("Falha na verificação criptográfica AFiR: {err}"),
                };
            }
            if let Err(err) = guard.check_receipt(&receipt, now) {
                return HyperspaceResponse::Rejected {
                    reason: format!("Proteção contra replay AFiR violada: {err}"),
                };
            }
            let mut preview = guard.clone();
            preview.record_accepted(&receipt);
            preview.snapshot()
        };

        let inference_root = receipt.inference_root;
        let anchor = AnchorPayload::AfirReceipt(Box::new(receipt.clone()));
        let block = match self.build_next_dag_block(&anchor) {
            Ok(b) => b,
            Err(reason) => return HyperspaceResponse::Rejected { reason },
        };

        let peer_acks = match self
            .broadcast_to_peers(&block, &anchor, &tentative_snapshot)
            .await
        {
            Ok(acks) => acks,
            Err(reason) => return HyperspaceResponse::Rejected { reason },
        };

        // Commit atomically after peer quorum succeeds
        {
            let mut guard = self.replay_guard.lock().unwrap();
            if let Err(err) = guard.check_receipt(&receipt, now) {
                return HyperspaceResponse::Rejected {
                    reason: format!("Conflito concorrente de replay AFiR: {err}"),
                };
            }
            guard.record_accepted(&receipt);
        }
        {
            let mut dag = self.dag.lock().unwrap();
            if let Err(err) = dag.insert_block(block.clone()) {
                return HyperspaceResponse::Rejected {
                    reason: format!("Falha ao inserir bloco AFiR no DAG: {err:?}"),
                };
            }
        }
        self.anchored_afir_roots
            .lock()
            .unwrap()
            .insert(inference_root, block.block_hash);

        HyperspaceResponse::Anchored {
            block_hash: block.block_hash,
            round: block.round,
            peer_acks,
        }
    }

    /// Anchors an L3 mobile MMR root commitment into the Mysticeti DAG and replicates to peers.
    pub async fn anchor_mmr_commitment(
        &self,
        commitment: MmrAnchorCommitment,
    ) -> HyperspaceResponse {
        let bagged_peak = commitment.bagged_peak_hash;
        let anchor = AnchorPayload::MmrRoot(commitment);
        let block = match self.build_next_dag_block(&anchor) {
            Ok(b) => b,
            Err(reason) => return HyperspaceResponse::Rejected { reason },
        };
        let snapshot = self.replay_guard.lock().unwrap().snapshot();

        let peer_acks = match self.broadcast_to_peers(&block, &anchor, &snapshot).await {
            Ok(acks) => acks,
            Err(reason) => return HyperspaceResponse::Rejected { reason },
        };

        {
            let mut dag = self.dag.lock().unwrap();
            if let Err(err) = dag.insert_block(block.clone()) {
                return HyperspaceResponse::Rejected {
                    reason: format!("Falha ao inserir bloco MMR no DAG: {err:?}"),
                };
            }
        }
        self.anchored_mmr_roots
            .lock()
            .unwrap()
            .insert(bagged_peak, block.block_hash);

        HyperspaceResponse::Anchored {
            block_hash: block.block_hash,
            round: block.round,
            peer_acks,
        }
    }

    fn receive_peer_block(
        &self,
        block: DagBlock,
        anchor: AnchorPayload,
        replay_snapshot: AfirReplaySnapshot,
    ) -> HyperspaceResponse {
        let payload_bytes = match serde_json::to_vec(&anchor) {
            Ok(b) => b,
            Err(err) => {
                return HyperspaceResponse::Rejected {
                    reason: format!("Falha ao serializar âncora do peer: {err}"),
                };
            }
        };
        let expected_digest = arkhe_core::hash_blake3(&payload_bytes);
        if block.payload_digest != expected_digest {
            return HyperspaceResponse::Rejected {
                reason: "Digest de payload do DagBlock não corresponde à âncora recebida"
                    .to_string(),
            };
        }

        match &anchor {
            AnchorPayload::AfirReceipt(receipt) => {
                let trusted_keys = self.trusted_afir_keys.lock().unwrap().clone();
                let mut guard = self.replay_guard.lock().unwrap();
                let now = Self::now_unix_secs();
                if let Err(err) = AfirVerifier::verify_with_replay_protection(
                    receipt,
                    &trusted_keys,
                    &mut guard,
                    now,
                ) {
                    return HyperspaceResponse::Rejected {
                        reason: format!("Peer rejeitou recibo AFiR: {err}"),
                    };
                }
                guard.merge_snapshot(&replay_snapshot);
                self.anchored_afir_roots
                    .lock()
                    .unwrap()
                    .insert(receipt.inference_root, block.block_hash);
            }
            AnchorPayload::MmrRoot(commitment) => {
                self.replay_guard
                    .lock()
                    .unwrap()
                    .merge_snapshot(&replay_snapshot);
                self.anchored_mmr_roots
                    .lock()
                    .unwrap()
                    .insert(commitment.bagged_peak_hash, block.block_hash);
            }
        }

        let block_hash = block.block_hash;
        let round = block.round;
        if let Err(err) = self.dag.lock().unwrap().insert_block(block) {
            return HyperspaceResponse::Rejected {
                reason: format!("Falha ao inserir bloco do peer no DAG Mysticeti: {err}"),
            };
        }

        HyperspaceResponse::Ack { block_hash, round }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::p2p::send_authenticated_request;
    use arkhe_afir::AfirSigner;
    use arkhe_crypto::{GatewayTrustRoot, MlDsa65KeyPair};
    use std::time::{Duration, Instant};

    async fn wait_for_condition<F: Fn() -> bool>(timeout: Duration, condition: F) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if condition() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        condition()
    }

    fn make_gateway() -> (MlDsa65KeyPair, SigningKey, GatewayTrustRoot) {
        let pqc = MlDsa65KeyPair::generate();
        let mut rng = OsRng;
        let ed = SigningKey::generate(&mut rng);
        let root = GatewayTrustRoot {
            gateway_id: "gw-1".into(),
            pqc_pubkey: pqc.public.clone(),
            ed25519_pubkey: ed.verifying_key().to_bytes(),
        };
        (pqc, ed, root)
    }

    fn make_receipt(
        signer: &AfirSigner,
        session_id: &str,
        seq: u64,
        nonce: [u8; 16],
        root_seed: &[u8],
    ) -> AfirReceipt {
        let now = MysticetiConsensusEngine::now_unix_secs();
        signer
            .issue_receipt(
                session_id,
                seq,
                now,
                nonce,
                "bafybei-model-v1",
                arkhe_core::hash_blake3(b"prompt"),
                arkhe_core::hash_blake3(b"response"),
                arkhe_core::hash_blake3(root_seed),
            )
            .expect("sign receipt")
    }

    #[test]
    fn test_hyperspace_fails_closed_without_valid_gateway_certificate() {
        let (pqc, ed, root) = make_gateway();
        let acc_hash = arkhe_core::hash_blake3(b"acc-final");
        let delta_digest = arkhe_core::hash_blake3(b"delta-bundle");
        let event_id = arkhe_core::hash_blake3(b"nostr-event-id");
        let proposal = SelfImprovementProposal::new(
            "trainer-1".into(),
            "RSI v3.3 update".into(),
            "bafk2-blake3-weights".into(),
            acc_hash,
            1770000100,
        );
        let cert = RsiAdmissionCertificate::issue(
            proposal.proposal_id,
            acc_hash,
            delta_digest,
            event_id,
            1770000105,
            "gw-1".into(),
            &pqc,
            &ed,
        )
        .unwrap();

        // 1. Default engine (no pinned gateway) fails closed
        let mut unconfigured = MysticetiConsensusEngine::new("node-1".into());
        assert_eq!(
            unconfigured.admit_rsi_proposal(
                proposal.clone(),
                std::slice::from_ref(&cert),
                &delta_digest
            ),
            Err(ConsensusAdmissionError::GatewayTrustUnconfigured)
        );

        // 2. Configured engine rejects missing certificate
        let mut engine = MysticetiConsensusEngine::new("node-1".into())
            .with_gateway_policy(GatewayTrustPolicy::single(root));
        assert_eq!(
            engine.admit_rsi_proposal(proposal.clone(), &[], &delta_digest),
            Err(ConsensusAdmissionError::MissingAdmissionCertificate)
        );

        // 3. Configured engine rejects untrusted gateway certificate
        let (rogue_pqc, rogue_ed, _) = make_gateway();
        let rogue_cert = RsiAdmissionCertificate::issue(
            proposal.proposal_id,
            acc_hash,
            delta_digest,
            event_id,
            1770000105,
            "gw-1".into(),
            &rogue_pqc,
            &rogue_ed,
        )
        .unwrap();
        assert!(matches!(
            engine.admit_rsi_proposal(proposal.clone(), &[rogue_cert], &delta_digest),
            Err(ConsensusAdmissionError::InvalidCertificate(
                CryptoError::UntrustedKey
            ))
        ));

        // 4. Valid pinned gateway certificate is admitted
        assert_eq!(
            engine.admit_rsi_proposal(proposal.clone(), &[cert], &delta_digest),
            Ok(proposal.proposal_id)
        );
        assert!(engine.is_proposal_admitted(&proposal.proposal_id));
    }

    #[tokio::test]
    async fn three_node_mysticeti_cluster_anchors_afir_mmr_and_enforces_distributed_replay() {
        let afir_kp = MlDsa65KeyPair::generate();
        let afir_pk = afir_kp.public.clone();
        let afir_signer = AfirSigner::new(afir_kp);

        let client_key = SigningKey::generate(&mut OsRng);
        let client_pk = client_key.verifying_key().to_bytes();

        let kp1 = MlDsa65KeyPair::generate();
        let kp2 = MlDsa65KeyPair::generate();
        let kp3 = MlDsa65KeyPair::generate();
        let mut validators = BTreeMap::new();
        validators.insert("hyperspace-1".to_string(), kp1.public.clone());
        validators.insert("hyperspace-2".to_string(), kp2.public.clone());
        validators.insert("hyperspace-3".to_string(), kp3.public.clone());

        let n1 = MysticetiConsensusEngine::with_keypair_and_validators(
            "hyperspace-1".into(),
            kp1,
            validators.clone(),
        )
        .unwrap();
        let n2 = MysticetiConsensusEngine::with_keypair_and_validators(
            "hyperspace-2".into(),
            kp2,
            validators.clone(),
        )
        .unwrap();
        let n3 = MysticetiConsensusEngine::with_keypair_and_validators(
            "hyperspace-3".into(),
            kp3,
            validators,
        )
        .unwrap();

        for node in [&n1, &n2, &n3] {
            node.add_trusted_afir_key(afir_pk.clone());
            node.allow_client(client_pk);
        }

        let (addr1, h1) = n1
            .bind_and_serve("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let (addr2, h2) = n2
            .bind_and_serve("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let (addr3, h3) = n3
            .bind_and_serve("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();

        let ep1 = PeerEndpoint {
            node_id: "hyperspace-1".into(),
            addr: addr1,
            pubkey: n1.public_key_bytes(),
        };
        let ep2 = PeerEndpoint {
            node_id: "hyperspace-2".into(),
            addr: addr2,
            pubkey: n2.public_key_bytes(),
        };
        let ep3 = PeerEndpoint {
            node_id: "hyperspace-3".into(),
            addr: addr3,
            pubkey: n3.public_key_bytes(),
        };

        n1.add_peer(ep2.clone());
        n1.add_peer(ep3.clone());
        n2.add_peer(ep1.clone());
        n2.add_peer(ep3.clone());
        n3.add_peer(ep1.clone());
        n3.add_peer(ep2.clone());

        // 1. Submit AFiR receipt to node 1 -> replicated and finalized across all 3 nodes
        let r1 = make_receipt(&afir_signer, "sess-cluster", 1, [0x11; 16], b"root-1");
        let resp = send_authenticated_request::<HyperspaceMessage, HyperspaceResponse>(
            addr1,
            Some(n1.public_key_bytes()),
            "omninode-client",
            &client_key,
            &HyperspaceMessage::SubmitAfirAnchor {
                receipt: Box::new(r1.clone()),
            },
        )
        .await
        .expect("submit afir");

        let (block_hash, peer_acks) = match resp {
            HyperspaceResponse::Anchored {
                block_hash,
                peer_acks,
                ..
            } => (block_hash, peer_acks),
            other => panic!("expected Anchored, got {other:?}"),
        };
        assert!(peer_acks >= 1);
        assert!(
            wait_for_condition(Duration::from_secs(1), || {
                n2.has_block(&block_hash) && n3.has_block(&block_hash)
            })
            .await,
            "detached peer replication should converge across all 3 nodes"
        );
        assert!(n1.has_block(&block_hash));
        assert!(n2.has_block(&block_hash));
        assert!(n3.has_block(&block_hash));
        assert!(n1.is_afir_root_anchored(&r1.inference_root));
        assert!(n2.is_afir_root_anchored(&r1.inference_root));
        assert!(n3.is_afir_root_anchored(&r1.inference_root));

        // 2. Distributed replay protection: submitting the SAME receipt to node 2 must fail!
        let replay_resp = send_authenticated_request::<HyperspaceMessage, HyperspaceResponse>(
            addr2,
            Some(n2.public_key_bytes()),
            "omninode-client",
            &client_key,
            &HyperspaceMessage::SubmitAfirAnchor {
                receipt: Box::new(r1),
            },
        )
        .await
        .expect("replay request transport");
        assert!(
            matches!(replay_resp, HyperspaceResponse::Rejected { .. }),
            "replayed nonce on peer node 2 must be rejected"
        );

        // 3. Sequence regression on node 3 (fresh nonce, seq=1 <= last_accepted=1) must fail!
        let regressed = make_receipt(&afir_signer, "sess-cluster", 1, [0x22; 16], b"root-reg");
        let reg_resp = send_authenticated_request::<HyperspaceMessage, HyperspaceResponse>(
            addr3,
            Some(n3.public_key_bytes()),
            "omninode-client",
            &client_key,
            &HyperspaceMessage::SubmitAfirAnchor {
                receipt: Box::new(regressed),
            },
        )
        .await
        .expect("regression request transport");
        assert!(
            matches!(reg_resp, HyperspaceResponse::Rejected { .. }),
            "sequence regression on peer node 3 must be rejected"
        );

        // 4. Anchor an L3 mobile MMR root on node 2 -> replicated to node 1 & 3
        let mmr_commitment = MmrAnchorCommitment {
            device_id: "pixel-9-titan-m2".into(),
            checkpoint_seq: 7,
            bagged_peak_hash: arkhe_core::hash_blake3(b"mmr-peak-7"),
            total_leaves: 42,
        };
        let mmr_resp = send_authenticated_request::<HyperspaceMessage, HyperspaceResponse>(
            addr2,
            Some(n2.public_key_bytes()),
            "omninode-client",
            &client_key,
            &HyperspaceMessage::SubmitMmrAnchor {
                commitment: mmr_commitment.clone(),
            },
        )
        .await
        .expect("submit mmr");
        assert!(matches!(
            mmr_resp,
            HyperspaceResponse::Anchored { peer_acks, .. } if peer_acks >= 1
        ));
        assert!(
            wait_for_condition(Duration::from_secs(1), || {
                n1.is_mmr_root_anchored(&mmr_commitment.bagged_peak_hash)
                    && n3.is_mmr_root_anchored(&mmr_commitment.bagged_peak_hash)
            })
            .await,
            "detached MMR replication should converge across all 3 nodes"
        );
        assert!(n1.is_mmr_root_anchored(&mmr_commitment.bagged_peak_hash));
        assert!(n3.is_mmr_root_anchored(&mmr_commitment.bagged_peak_hash));

        // 5. Unauthorized client key must be rejected
        let rogue_key = SigningKey::generate(&mut OsRng);
        let r2 = make_receipt(&afir_signer, "sess-cluster", 2, [0x33; 16], b"root-2");
        let rogue_resp = send_authenticated_request::<HyperspaceMessage, HyperspaceResponse>(
            addr1,
            Some(n1.public_key_bytes()),
            "rogue-client",
            &rogue_key,
            &HyperspaceMessage::SubmitAfirAnchor {
                receipt: Box::new(r2),
            },
        )
        .await
        .expect("rogue request transport");
        assert!(matches!(rogue_resp, HyperspaceResponse::Rejected { .. }));

        h1.abort();
        h2.abort();
        h3.abort();
    }

    async fn spawn_blackhole_peer() -> (SocketAddr, [u8; 32], tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let pubkey = SigningKey::generate(&mut OsRng).verifying_key().to_bytes();
        let handle = tokio::spawn(async move {
            let mut held_streams = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held_streams.push(stream);
            }
        });
        (addr, pubkey, handle)
    }

    async fn spawn_delayed_peer_proxy(
        target_addr: SocketAddr,
        delay: Duration,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            while let Ok((mut inbound, _)) = listener.accept().await {
                tokio::spawn(async move {
                    tokio::time::sleep(delay).await;
                    if let Ok(mut outbound) = TcpStream::connect(target_addr).await {
                        let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                    }
                });
            }
        });
        (proxy_addr, handle)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn quorum_anchor_completes_under_blackholed_peer_and_parallel_rtt() {
        let afir_kp = MlDsa65KeyPair::generate();
        let afir_pk = afir_kp.public.clone();
        let afir_signer = AfirSigner::new(afir_kp);

        let client_key = SigningKey::generate(&mut OsRng);
        let client_pk = client_key.verifying_key().to_bytes();

        let kp1 = MlDsa65KeyPair::generate();
        let kp2 = MlDsa65KeyPair::generate();
        let kp3 = MlDsa65KeyPair::generate();
        let kp4 = MlDsa65KeyPair::generate();
        let mut validators = BTreeMap::new();
        validators.insert("hyperspace-1".to_string(), kp1.public.clone());
        validators.insert("hyperspace-2".to_string(), kp2.public.clone());
        validators.insert("hyperspace-3".to_string(), kp3.public.clone());
        validators.insert("hyperspace-4".to_string(), kp4.public.clone());

        let broadcast_config = BroadcastConfig {
            timeouts: P2pTimeouts {
                connect_timeout: Duration::from_millis(200),
                write_timeout: Duration::from_millis(200),
                read_timeout: Duration::from_millis(600),
            },
            max_in_flight_peers: 4,
        };

        let n1 = MysticetiConsensusEngine::with_keypair_and_validators(
            "hyperspace-1".into(),
            kp1,
            validators.clone(),
        )
        .unwrap()
        .with_broadcast_config(broadcast_config);
        let n2 = MysticetiConsensusEngine::with_keypair_and_validators(
            "hyperspace-2".into(),
            kp2,
            validators.clone(),
        )
        .unwrap();
        let n3 = MysticetiConsensusEngine::with_keypair_and_validators(
            "hyperspace-3".into(),
            kp3,
            validators,
        )
        .unwrap();

        for node in [&n1, &n2, &n3] {
            node.add_trusted_afir_key(afir_pk.clone());
            node.allow_client(client_pk);
        }

        let (addr1, h1) = n1
            .bind_and_serve("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let (addr2, h2) = n2
            .bind_and_serve("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let (addr3, h3) = n3
            .bind_and_serve("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();

        let (proxy_addr2, p2) = spawn_delayed_peer_proxy(addr2, Duration::from_millis(80)).await;
        let (proxy_addr3, p3) = spawn_delayed_peer_proxy(addr3, Duration::from_millis(80)).await;
        let (blackhole_addr, blackhole_pk, h_blackhole) = spawn_blackhole_peer().await;

        let ep1 = PeerEndpoint {
            node_id: "hyperspace-1".into(),
            addr: addr1,
            pubkey: n1.public_key_bytes(),
        };
        n2.add_peer(ep1.clone());
        n3.add_peer(ep1);

        // Register the blackholed peer first so sequential broadcast would stall immediately.
        n1.add_peer(PeerEndpoint {
            node_id: "hyperspace-blackhole".into(),
            addr: blackhole_addr,
            pubkey: blackhole_pk,
        });
        n1.add_peer(PeerEndpoint {
            node_id: "hyperspace-2".into(),
            addr: proxy_addr2,
            pubkey: n2.public_key_bytes(),
        });
        n1.add_peer(PeerEndpoint {
            node_id: "hyperspace-3".into(),
            addr: proxy_addr3,
            pubkey: n3.public_key_bytes(),
        });

        // 1. AFiR anchor must succeed in parallel under 250ms despite 1 blackholed peer + 2x80ms peers
        let r1 = make_receipt(&afir_signer, "sess-parallel", 1, [0x44; 16], b"root-par-1");
        let afir_start = Instant::now();
        let afir_resp = send_authenticated_request::<HyperspaceMessage, HyperspaceResponse>(
            addr1,
            Some(n1.public_key_bytes()),
            "omninode-client",
            &client_key,
            &HyperspaceMessage::SubmitAfirAnchor {
                receipt: Box::new(r1.clone()),
            },
        )
        .await
        .expect("submit afir under blackholed peer");
        let afir_elapsed = afir_start.elapsed();
        assert!(
            matches!(afir_resp, HyperspaceResponse::Anchored { peer_acks, .. } if peer_acks >= 2),
            "expected Anchored with quorum acks, got {afir_resp:?}"
        );
        // Unoptimized debug builds spend ~170ms in pure-Rust ML-DSA-65 sign/verify;
        // release builds complete well under 250ms. Either way, sequential execution
        // hits the blackholed peer (600ms timeout) + 2x80ms > 760ms and fails.
        let afir_deadline = if cfg!(debug_assertions) {
            Duration::from_millis(450)
        } else {
            Duration::from_millis(250)
        };
        assert!(
            afir_elapsed < afir_deadline,
            "AFiR anchor took {afir_elapsed:?}, expected < {afir_deadline:?} under parallel fan-out"
        );
        assert!(n2.is_afir_root_anchored(&r1.inference_root));
        assert!(n3.is_afir_root_anchored(&r1.inference_root));

        // 2. MMR anchor must also succeed in parallel well below sequential latency
        let mmr_commitment = MmrAnchorCommitment {
            device_id: "pixel-9-parallel".into(),
            checkpoint_seq: 11,
            bagged_peak_hash: arkhe_core::hash_blake3(b"mmr-parallel-11"),
            total_leaves: 64,
        };
        let mmr_start = Instant::now();
        let mmr_resp = send_authenticated_request::<HyperspaceMessage, HyperspaceResponse>(
            addr1,
            Some(n1.public_key_bytes()),
            "omninode-client",
            &client_key,
            &HyperspaceMessage::SubmitMmrAnchor {
                commitment: mmr_commitment.clone(),
            },
        )
        .await
        .expect("submit mmr under blackholed peer");
        let mmr_elapsed = mmr_start.elapsed();
        assert!(
            matches!(mmr_resp, HyperspaceResponse::Anchored { peer_acks, .. } if peer_acks >= 2),
            "expected Anchored with quorum acks, got {mmr_resp:?}"
        );
        let mmr_deadline = if cfg!(debug_assertions) {
            Duration::from_millis(350)
        } else {
            Duration::from_millis(250)
        };
        assert!(
            mmr_elapsed < mmr_deadline,
            "MMR anchor took {mmr_elapsed:?}, expected < {mmr_deadline:?} under parallel fan-out"
        );
        assert!(n2.is_mmr_root_anchored(&mmr_commitment.bagged_peak_hash));
        assert!(n3.is_mmr_root_anchored(&mmr_commitment.bagged_peak_hash));

        h1.abort();
        h2.abort();
        h3.abort();
        p2.abort();
        p3.abort();
        h_blackhole.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn quorum_anchor_fails_fast_when_quorum_unreachable() {
        let afir_kp = MlDsa65KeyPair::generate();
        let afir_pk = afir_kp.public.clone();
        let afir_signer = AfirSigner::new(afir_kp);

        let client_key = SigningKey::generate(&mut OsRng);
        let client_pk = client_key.verifying_key().to_bytes();

        let kp1 = MlDsa65KeyPair::generate();
        let kp2 = MlDsa65KeyPair::generate();
        let mut validators = BTreeMap::new();
        validators.insert("hyperspace-1".to_string(), kp1.public.clone());
        validators.insert("hyperspace-2".to_string(), kp2.public.clone());

        let broadcast_config = BroadcastConfig {
            timeouts: P2pTimeouts {
                connect_timeout: Duration::from_millis(100),
                write_timeout: Duration::from_millis(100),
                read_timeout: Duration::from_millis(150),
            },
            max_in_flight_peers: 4,
        };

        let leader = MysticetiConsensusEngine::with_keypair_and_validators(
            "hyperspace-1".into(),
            kp1,
            validators.clone(),
        )
        .unwrap()
        .with_broadcast_config(broadcast_config);
        let healthy = MysticetiConsensusEngine::with_keypair_and_validators(
            "hyperspace-2".into(),
            kp2,
            validators,
        )
        .unwrap();

        for node in [&leader, &healthy] {
            node.add_trusted_afir_key(afir_pk.clone());
            node.allow_client(client_pk);
        }

        let (leader_addr, h_leader) = leader
            .bind_and_serve("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let (healthy_addr, h_healthy) = healthy
            .bind_and_serve("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let (bh1_addr, bh1_pk, h_bh1) = spawn_blackhole_peer().await;
        let (bh2_addr, bh2_pk, h_bh2) = spawn_blackhole_peer().await;

        healthy.add_peer(PeerEndpoint {
            node_id: "hyperspace-1".into(),
            addr: leader_addr,
            pubkey: leader.public_key_bytes(),
        });

        // 3 peers total (required_acks = 2), 2 of them blackholed -> quorum impossible.
        leader.add_peer(PeerEndpoint {
            node_id: "hyperspace-bh-1".into(),
            addr: bh1_addr,
            pubkey: bh1_pk,
        });
        leader.add_peer(PeerEndpoint {
            node_id: "hyperspace-bh-2".into(),
            addr: bh2_addr,
            pubkey: bh2_pk,
        });
        leader.add_peer(PeerEndpoint {
            node_id: "hyperspace-2".into(),
            addr: healthy_addr,
            pubkey: healthy.public_key_bytes(),
        });

        let receipt = make_receipt(&afir_signer, "sess-unreach", 1, [0x55; 16], b"root-unreach");
        let start = Instant::now();
        let resp = send_authenticated_request::<HyperspaceMessage, HyperspaceResponse>(
            leader_addr,
            Some(leader.public_key_bytes()),
            "omninode-client",
            &client_key,
            &HyperspaceMessage::SubmitAfirAnchor {
                receipt: Box::new(receipt.clone()),
            },
        )
        .await
        .expect("leader should respond with Rejected within timeout budget");
        let elapsed = start.elapsed();

        assert!(
            matches!(resp, HyperspaceResponse::Rejected { .. }),
            "expected Rejected when quorum is unreachable, got {resp:?}"
        );
        assert!(
            elapsed < Duration::from_millis(500),
            "quorum failure took {elapsed:?}, expected fast failure within timeout budget"
        );
        assert!(!leader.is_afir_root_anchored(&receipt.inference_root));

        h_leader.abort();
        h_healthy.abort();
        h_bh1.abort();
        h_bh2.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 6)]
    async fn five_peer_parallel_broadcast_benchmark_with_blackholed_peer() {
        let leader_kp = MlDsa65KeyPair::generate();
        let peer_kps: Vec<MlDsa65KeyPair> = (0..4).map(|_| MlDsa65KeyPair::generate()).collect();
        let mut validators = BTreeMap::new();
        validators.insert("leader".to_string(), leader_kp.public.clone());
        for (idx, kp) in peer_kps.iter().enumerate() {
            validators.insert(format!("peer-{}", idx + 1), kp.public.clone());
        }

        let broadcast_config = BroadcastConfig {
            timeouts: P2pTimeouts {
                connect_timeout: Duration::from_millis(150),
                write_timeout: Duration::from_millis(150),
                read_timeout: Duration::from_millis(500),
            },
            max_in_flight_peers: 8,
        };

        let leader = MysticetiConsensusEngine::with_keypair_and_validators(
            "leader".into(),
            leader_kp,
            validators.clone(),
        )
        .unwrap()
        .with_broadcast_config(broadcast_config);
        let (leader_addr, h_leader) = leader
            .bind_and_serve("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let leader_ep = PeerEndpoint {
            node_id: "leader".into(),
            addr: leader_addr,
            pubkey: leader.public_key_bytes(),
        };

        // 1 blackholed peer + 4 healthy peers with 50ms simulated RTT each (5 peers, required_acks = 3).
        let (bh_addr, bh_pk, h_bh) = spawn_blackhole_peer().await;
        leader.add_peer(PeerEndpoint {
            node_id: "peer-blackhole".into(),
            addr: bh_addr,
            pubkey: bh_pk,
        });

        let mut peer_handles = Vec::new();
        let mut proxy_handles = Vec::new();
        let mut healthy_peers = Vec::new();
        for (idx, kp) in peer_kps.into_iter().enumerate() {
            let peer = MysticetiConsensusEngine::with_keypair_and_validators(
                format!("peer-{}", idx + 1),
                kp,
                validators.clone(),
            )
            .unwrap();
            peer.add_peer(leader_ep.clone());
            let (peer_addr, h_peer) = peer
                .bind_and_serve("127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let (proxy_addr, h_proxy) =
                spawn_delayed_peer_proxy(peer_addr, Duration::from_millis(50)).await;
            leader.add_peer(PeerEndpoint {
                node_id: format!("peer-{}", idx + 1),
                addr: proxy_addr,
                pubkey: peer.public_key_bytes(),
            });
            peer_handles.push(h_peer);
            proxy_handles.push(h_proxy);
            healthy_peers.push(peer);
        }

        let commitment = MmrAnchorCommitment {
            device_id: "bench-5peer".into(),
            checkpoint_seq: 1,
            bagged_peak_hash: arkhe_core::hash_blake3(b"bench-mmr-peak"),
            total_leaves: 128,
        };
        let anchor = AnchorPayload::MmrRoot(commitment.clone());
        let block = leader.build_next_dag_block(&anchor).expect("build block");
        let snapshot = leader.replay_snapshot();

        let start = Instant::now();
        let acks = leader
            .broadcast_to_peers(&block, &anchor, &snapshot)
            .await
            .expect("5-peer parallel broadcast should reach quorum");
        let elapsed = start.elapsed();
        println!(
            "[bench] 5-peer parallel broadcast (4x50ms RTT + 1 blackhole) quorum commit latency: {:?}",
            elapsed
        );

        assert!(acks >= 3, "expected >= 3 acks, got {acks}");
        // Sequential would take >= 4 * 50ms = 200ms (plus 500ms blackhole timeout = 700ms+).
        assert!(
            elapsed < Duration::from_millis(190),
            "5-peer parallel broadcast took {elapsed:?}, expected ~50ms (< 190ms)"
        );
        assert!(
            wait_for_condition(Duration::from_secs(1), || {
                healthy_peers
                    .iter()
                    .all(|p| p.is_mmr_root_anchored(&commitment.bagged_peak_hash))
            })
            .await,
            "all 4 healthy peers should converge after detached quorum commit"
        );

        h_leader.abort();
        h_bh.abort();
        for h in peer_handles {
            h.abort();
        }
        for h in proxy_handles {
            h.abort();
        }
    }
}
