use crate::p2p::{
    read_frame, send_authenticated_request, sign_frame, write_frame, AnchorPayload,
    HyperspaceMessage, HyperspaceResponse, MmrAnchorCommitment, P2pError,
};
use arkhe_afir::{AfirReceipt, AfirReplayGuard, AfirReplaySnapshot, AfirVerifier, ReplayPolicy};
use arkhe_ann_spec::WindingAccumulatorState;
use arkhe_core::Digest32;
use arkhe_crypto::{
    CryptoError, GatewayTrustPolicy, MlDsa65KeyPair, MlDsa65PublicKey, RsiAdmissionCertificate,
};
use arkhe_hyperspace_sdk::{DagBlock, DagConsensusReader, MysticetiDagState};
use arkhe_openclaw::{
    BftApprovalReceipt, BftConsensusSimulator, BftError, BftRoundState, BftVote,
    SelfImprovementProposal,
};
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::net::{TcpListener, TcpStream};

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

/// Real Mysticeti DAG consensus engine with authenticated P2P transport,
/// cluster-synchronized AFiR replay protection, L4 gateway admission certificates,
/// and OpenCLAW BFT RSI evidence envelope governance.
#[derive(Clone)]
pub struct MysticetiConsensusEngine {
    pub node_id: String,
    signing_key: Arc<SigningKey>,
    dag_pqc_keypair: Arc<MlDsa65KeyPair>,
    peers: Arc<Mutex<Vec<PeerEndpoint>>>,
    allowed_clients: Arc<Mutex<Vec<[u8; 32]>>>,
    trusted_afir_keys: Arc<Mutex<Vec<MlDsa65PublicKey>>>,
    pub dag: Arc<Mutex<MysticetiDagState>>,
    replay_guard: Arc<Mutex<AfirReplayGuard>>,
    anchored_afir_roots: Arc<Mutex<HashMap<Digest32, Digest32>>>,
    anchored_mmr_roots: Arc<Mutex<HashMap<Digest32, Digest32>>>,
    pub gateway_policy: GatewayTrustPolicy,
    admitted_proposals: Arc<Mutex<HashMap<Digest32, SelfImprovementProposal>>>,
    governance: Arc<Mutex<Option<BftConsensusSimulator>>>,
}

impl MysticetiConsensusEngine {
    /// Initializes the consensus engine with an empty (fail-closed) gateway trust policy.
    pub fn new(node_id: String) -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        Self::with_signing_key(node_id, signing_key, ReplayPolicy::default())
    }

    pub fn with_signing_key(
        node_id: String,
        signing_key: SigningKey,
        replay_policy: ReplayPolicy,
    ) -> Self {
        let dag_pqc_keypair = MlDsa65KeyPair::generate();
        let mut dag = MysticetiDagState::new();
        let _ = dag.register_validator(node_id.clone(), dag_pqc_keypair.public.clone());
        Self {
            node_id,
            signing_key: Arc::new(signing_key),
            dag_pqc_keypair: Arc::new(dag_pqc_keypair),
            peers: Arc::new(Mutex::new(Vec::new())),
            allowed_clients: Arc::new(Mutex::new(Vec::new())),
            trusted_afir_keys: Arc::new(Mutex::new(Vec::new())),
            dag: Arc::new(Mutex::new(dag)),
            replay_guard: Arc::new(Mutex::new(AfirReplayGuard::new(replay_policy))),
            anchored_afir_roots: Arc::new(Mutex::new(HashMap::new())),
            anchored_mmr_roots: Arc::new(Mutex::new(HashMap::new())),
            gateway_policy: GatewayTrustPolicy::default(),
            admitted_proposals: Arc::new(Mutex::new(HashMap::new())),
            governance: Arc::new(Mutex::new(None)),
        }
    }

    /// Initializes the consensus engine with an OpenCLAW BFT RSI governance simulator.
    pub fn with_governance(node_id: String, governance: BftConsensusSimulator) -> Self {
        let engine = Self::new(node_id);
        *engine.governance.lock().unwrap() = Some(governance);
        engine
    }

    /// Configures pinned L4 Governance Gateway trust roots and quorum threshold.
    pub fn with_gateway_policy(mut self, gateway_policy: GatewayTrustPolicy) -> Self {
        self.gateway_policy = gateway_policy;
        self
    }

    /// Returns whether `proposal_id` has been admitted into consensus via either
    /// gateway admission certificates or OpenCLAW RSI envelope governance.
    pub fn is_proposal_admitted(&self, proposal_id: &Digest32) -> bool {
        if self
            .admitted_proposals
            .lock()
            .unwrap()
            .contains_key(proposal_id)
        {
            return true;
        }
        self.governance
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|gov| gov.is_proposal_admitted(proposal_id))
    }

    /// Enforces L4 `arkhe-ann-spec` signed RSI evidence verification before admitting
    /// a self-improvement proposal into BFT consensus voting.
    pub fn admit_rsi_proposal(
        &mut self,
        proposal: &SelfImprovementProposal,
    ) -> Result<WindingAccumulatorState, BftError> {
        let mut guard = self.governance.lock().unwrap();
        let gov = guard.as_mut().ok_or(BftError::GovernanceNotConfigured)?;
        gov.admit_proposal(proposal)
    }

    /// Admits an RSI `SelfImprovementProposal` into Mysticeti consensus ONLY if accompanied
    /// by valid hybrid-signed admission certificate(s) from pinned L4 Governance Gateway(s).
    pub fn admit_gateway_rsi_proposal(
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

    pub fn is_block_finalized(&self, block_hash: &Digest32) -> bool {
        let dag = self.dag.lock().unwrap();
        dag.is_finalized(block_hash) || dag.blocks.contains_key(block_hash)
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
        let parents: Vec<Digest32> = if dag.current_round == 0 {
            Vec::new()
        } else {
            dag.blocks
                .iter()
                .filter(|(_, b)| b.round == dag.current_round)
                .map(|(h, _)| *h)
                .take(4)
                .collect()
        };
        Ok(DagBlock::new_signed(
            next_round,
            self.node_id.clone(),
            parents,
            &payload_bytes,
            &self.dag_pqc_keypair,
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

        let required_acks = peers.len().div_ceil(2);
        let msg = HyperspaceMessage::DagBlockBroadcast {
            block: block.clone(),
            anchor: anchor.clone(),
            replay_snapshot: replay_snapshot.clone(),
        };

        let mut acks = 0usize;
        let mut last_error = String::new();
        for peer in &peers {
            match send_authenticated_request::<HyperspaceMessage, HyperspaceResponse>(
                peer.addr,
                Some(peer.pubkey),
                &self.node_id,
                &self.signing_key,
                &msg,
            )
            .await
            {
                Ok(HyperspaceResponse::Ack { block_hash, .. })
                    if block_hash == block.block_hash =>
                {
                    acks += 1;
                }
                Ok(HyperspaceResponse::Rejected { reason }) => {
                    last_error = format!("peer {} rejeitou bloco: {reason}", peer.node_id);
                }
                Ok(other) => {
                    last_error = format!("resposta inesperada de {}: {other:?}", peer.node_id);
                }
                Err(err) => {
                    last_error = format!("falha P2P com {}: {err}", peer.node_id);
                }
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
                    reason: format!("Falha ao inserir bloco AFiR no DAG Mysticeti: {err}"),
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
                    reason: format!("Falha ao inserir bloco MMR no DAG Mysticeti: {err}"),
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
        let mut dag = self.dag.lock().unwrap();
        if let Err(err) = dag.register_validator(block.author.clone(), block.author_pubkey.clone())
        {
            return HyperspaceResponse::Rejected {
                reason: format!("Peer rejeitou identidade do validador no DAG Mysticeti: {err}"),
            };
        }
        if let Err(err) = dag.insert_block(block) {
            return HyperspaceResponse::Rejected {
                reason: format!("Peer rejeitou bloco no DAG Mysticeti: {err}"),
            };
        }

        HyperspaceResponse::Ack { block_hash, round }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_afir::AfirSigner;
    use arkhe_ann_spec::{
        compute_nostr_state_digest,
        rsi_evidence::{RsiNostrContent, RsiNostrEvent, RsiStepDeltaPayload, RsiStepDeltaRecord},
        ConvergenceBounds, RsiEvidenceBundle, RsiTrustRoots, SignedRsiEvidenceEnvelope,
        StepMetrics, RSI_STEP_DELTA_SCHEMA_VERSION,
    };
    use arkhe_crypto::{GatewayTrustRoot, MlDsa65KeyPair};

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
            nostr_event: RsiNostrEvent::structured(39000, content),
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
    fn test_hyperspace_enforces_signed_rsi_proposal_admission() {
        let producer_key = SigningKey::from_bytes(&[21u8; 32]);
        let validator_key = SigningKey::from_bytes(&[22u8; 32]);
        let mut validators = HashMap::new();
        validators.insert("val-1".to_string(), validator_key.verifying_key());

        let roots = RsiTrustRoots::ed25519_only(vec![producer_key.verifying_key().to_bytes()]);
        let gov = BftConsensusSimulator::new_with_rsi_governance(
            validators,
            0,
            roots,
            ConvergenceBounds::default(),
        )
        .unwrap();
        let mut engine = MysticetiConsensusEngine::with_governance("hyperspace-1".into(), gov);

        let unsigned = SelfImprovementProposal::new(
            "agent-1".into(),
            "unsigned".into(),
            "cid-1".into(),
            arkhe_core::hash_blake3(b"fake"),
            1770000000,
        );
        assert_eq!(
            engine.admit_rsi_proposal(&unsigned),
            Err(BftError::MissingRsiEvidence)
        );
        let vote_unadmitted = BftVote::new_signed(
            "val-1".into(),
            unsigned.proposal_id,
            true,
            1,
            &validator_key,
        )
        .unwrap();
        assert_eq!(
            engine.cast_governance_vote(vote_unadmitted),
            Err(BftError::ProposalNotAdmitted(unsigned.proposal_id))
        );

        let envelope =
            SignedRsiEvidenceEnvelope::sign_ed25519(sample_bundle(), &producer_key).unwrap();
        let proposal = SelfImprovementProposal::from_rsi_envelope(
            "agent-1".into(),
            "verified rsi update".into(),
            "cid-verified".into(),
            1770000001,
            envelope,
        )
        .unwrap();
        assert!(engine.admit_rsi_proposal(&proposal).is_ok());

        let vote = BftVote::new_signed(
            "val-1".into(),
            proposal.proposal_id,
            true,
            1,
            &validator_key,
        )
        .unwrap();
        engine.cast_governance_vote(vote).unwrap();
        assert_eq!(
            engine.evaluate_governance_proposal(&proposal.proposal_id, 1),
            Ok(BftRoundState::FinalizedCommit)
        );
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

        let mut unconfigured = MysticetiConsensusEngine::new("node-1".into());
        assert_eq!(
            unconfigured.admit_gateway_rsi_proposal(
                proposal.clone(),
                std::slice::from_ref(&cert),
                &delta_digest
            ),
            Err(ConsensusAdmissionError::GatewayTrustUnconfigured)
        );

        let mut engine = MysticetiConsensusEngine::new("node-1".into())
            .with_gateway_policy(GatewayTrustPolicy::single(root));
        assert_eq!(
            engine.admit_gateway_rsi_proposal(proposal.clone(), &[], &delta_digest),
            Err(ConsensusAdmissionError::MissingAdmissionCertificate)
        );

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
            engine.admit_gateway_rsi_proposal(proposal.clone(), &[rogue_cert], &delta_digest),
            Err(ConsensusAdmissionError::InvalidCertificate(
                CryptoError::UntrustedKey
            ))
        ));

        assert_eq!(
            engine.admit_gateway_rsi_proposal(proposal.clone(), &[cert], &delta_digest),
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

        let n1 = MysticetiConsensusEngine::new("hyperspace-1".into());
        let n2 = MysticetiConsensusEngine::new("hyperspace-2".into());
        let n3 = MysticetiConsensusEngine::new("hyperspace-3".into());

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
        assert_eq!(peer_acks, 2);
        assert!(n1.is_block_finalized(&block_hash));
        assert!(n2.is_block_finalized(&block_hash));
        assert!(n3.is_block_finalized(&block_hash));
        assert!(n2.is_afir_root_anchored(&r1.inference_root));
        assert!(n3.is_afir_root_anchored(&r1.inference_root));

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
        assert!(matches!(replay_resp, HyperspaceResponse::Rejected { .. }));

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
        assert!(matches!(reg_resp, HyperspaceResponse::Rejected { .. }));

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
            HyperspaceResponse::Anchored { peer_acks: 2, .. }
        ));
        assert!(n1.is_mmr_root_anchored(&mmr_commitment.bagged_peak_hash));
        assert!(n3.is_mmr_root_anchored(&mmr_commitment.bagged_peak_hash));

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
}
