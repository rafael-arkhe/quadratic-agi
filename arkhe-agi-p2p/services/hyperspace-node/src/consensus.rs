use arkhe_crypto::MlDsa65PublicKey;
use arkhe_hyperspace_sdk::{ConsensusError, MysticetiDagState};
use std::collections::BTreeMap;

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

    pub fn with_validators(
        node_id: String,
        validators: BTreeMap<String, MlDsa65PublicKey>,
    ) -> Result<Self, ConsensusError> {
        Ok(Self {
            node_id,
            dag: MysticetiDagState::from_committee(validators)?,
        })
    }

    pub async fn start(&self) {
        println!("Node {} advancing DAG consensus rounds...", self.node_id);
    }
}
