use crate::p2p::{
    read_frame, send_authenticated_request, sign_frame, write_frame, AnchorPayload,
    HyperspaceMessage, HyperspaceResponse, MmrAnchorCommitment, P2pError,
};
use arkhe_afir::{AfirReceipt, AfirReplayGuard, AfirReplayPolicy, AfirReplaySnapshot, AfirVerifier};
use arkhe_core::Digest32;
use arkhe_crypto::{MlDsa65KeyPair, MlDsa65PublicKey};
use arkhe_hyperspace_sdk::{DagBlock, DagConsensusReader, MysticetiDagState};
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::net::{TcpListener, TcpStream};

/// Authenticated peer endpoint in the Mysticeti DAG cluster.
#[derive(Clone, Debug)]
pub struct PeerEndpoint {
    pub node_id: String,
    pub addr: SocketAddr,
    pub pubkey: [u8; 32],
}

/// Real Mysticeti DAG consensus engine with authenticated P2P transport and
/// cluster-synchronized AFiR replay protection.
#[derive(Clone)]
pub struct MysticetiConsensusEngine {
    pub node_id: String,
    signing_key: Arc<SigningKey>,
    mldsa_keypair: Arc<MlDsa65KeyPair>,
    peers: Arc<Mutex<Vec<PeerEndpoint>>>,
    allowed_clients: Arc<Mutex<Vec<[u8; 32]>>>,
    trusted_afir_keys: Arc<Mutex<Vec<MlDsa65PublicKey>>>,
    pub dag: Arc<Mutex<MysticetiDagState>>,
    replay_guard: Arc<Mutex<AfirReplayGuard>>,
    anchored_afir_roots: Arc<Mutex<HashMap<Digest32, Digest32>>>,
    anchored_mmr_roots: Arc<Mutex<HashMap<Digest32, Digest32>>>,
}

impl MysticetiConsensusEngine {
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
            mldsa_keypair: Arc::new(MlDsa65KeyPair::generate()),
            peers: Arc::new(Mutex::new(Vec::new())),
            allowed_clients: Arc::new(Mutex::new(Vec::new())),
            trusted_afir_keys: Arc::new(Mutex::new(Vec::new())),
            dag: Arc::new(Mutex::new(MysticetiDagState::new())),
            replay_guard: Arc::new(Mutex::new(AfirReplayGuard::new(replay_policy))),
            anchored_afir_roots: Arc::new(Mutex::new(HashMap::new())),
            anchored_mmr_roots: Arc::new(Mutex::new(HashMap::new())),
        }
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
            &self.mldsa_keypair,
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
                Ok(HyperspaceResponse::Ack { block_hash, .. }) if block_hash == block.block_hash => {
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
            dag.insert_block(block.clone());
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
            dag.insert_block(block.clone());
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
                if let Err(err) =
                    AfirVerifier::verify_with_replay_protection(receipt, &trusted_keys, &mut guard, now)
                {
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
        self.dag.lock().unwrap().insert_block(block);

        HyperspaceResponse::Ack { block_hash, round }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_afir::AfirSigner;
    use arkhe_crypto::MlDsa65KeyPair;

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

        let (addr1, h1) = n1.bind_and_serve("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let (addr2, h2) = n2.bind_and_serve("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let (addr3, h3) = n3.bind_and_serve("127.0.0.1:0".parse().unwrap()).await.unwrap();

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
        assert_eq!(peer_acks, 2);
        assert!(n1.is_block_finalized(&block_hash));
        assert!(n2.is_block_finalized(&block_hash));
        assert!(n3.is_block_finalized(&block_hash));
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
            HyperspaceResponse::Anchored { peer_acks: 2, .. }
        ));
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
}
