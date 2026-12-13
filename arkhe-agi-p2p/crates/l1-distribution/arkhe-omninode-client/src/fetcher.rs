use crate::cid::CidV1;
use futures::StreamExt;
use libp2p::request_response::{self, ProtocolSupport};
use libp2p::swarm::SwarmEvent;
use libp2p::{noise, tcp, yamux, Multiaddr, PeerId, StreamProtocol, SwarmBuilder};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::sync::oneshot;

/// Protocolo libp2p request-response para recuperação de chunks endereçados por conteúdo.
pub const CHUNK_FETCH_PROTOCOL: &str = "/arkhe/omninode/chunk/1.0.0";

const DEFAULT_FETCH_TIMEOUT: Duration = Duration::from_secs(10);

pub trait ContentAddressedFetcher {
    fn fetch(&self, cid: &CidV1) -> Result<Vec<u8>, FetchError>;
    fn verify_chunk(&self, cid: &CidV1, data: &[u8]) -> bool {
        let computed = CidV1::from_bytes(data);
        computed == *cid
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ChunkRequest {
    cid: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ChunkResponse {
    data: Option<Vec<u8>>,
}

/// Servidor leve sobre `libp2p` (TCP + Noise + Yamux + request-response CBOR)
/// que serve chunks endereçados por `CidV1`.
pub struct Libp2pChunkServer {
    peer_id: PeerId,
    listen_addr: Multiaddr,
    storage: Arc<RwLock<HashMap<String, Vec<u8>>>>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl Libp2pChunkServer {
    /// Inicia um nó provedor `libp2p` escutando em `listen_addr` (ex.: `/ip4/127.0.0.1/tcp/0`).
    pub async fn start(listen_addr: Multiaddr) -> Result<Self, FetchError> {
        let mut swarm = SwarmBuilder::with_new_identity()
            .with_tokio()
            .with_tcp(
                tcp::Config::default(),
                noise::Config::new,
                yamux::Config::default,
            )
            .map_err(|e| FetchError::Transport(e.to_string()))?
            .with_behaviour(|_| {
                request_response::cbor::Behaviour::<ChunkRequest, ChunkResponse>::new(
                    [(
                        StreamProtocol::new(CHUNK_FETCH_PROTOCOL),
                        ProtocolSupport::Full,
                    )],
                    request_response::Config::default(),
                )
            })
            .expect("infallible behaviour")
            .with_swarm_config(|cfg| cfg.with_idle_connection_timeout(Duration::from_secs(30)))
            .build();

        let peer_id = *swarm.local_peer_id();
        swarm
            .listen_on(listen_addr)
            .map_err(|e| FetchError::Transport(e.to_string()))?;

        let bound_addr = loop {
            if let Some(SwarmEvent::NewListenAddr { address, .. }) = swarm.next().await {
                break address;
            }
        };

        let storage = Arc::new(RwLock::new(HashMap::<String, Vec<u8>>::new()));
        let task_storage = Arc::clone(&storage);
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel();

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    event = swarm.select_next_some() => {
                        if let SwarmEvent::Behaviour(request_response::Event::Message {
                            message: request_response::Message::Request {
                                request,
                                channel,
                                ..
                            },
                            ..
                        }) = event
                        {
                            let data = task_storage
                                .read()
                                .ok()
                                .and_then(|map| map.get(&request.cid).cloned());
                            let _ = swarm
                                .behaviour_mut()
                                .send_response(channel, ChunkResponse { data });
                        }
                    }
                }
            }
        });

        Ok(Self {
            peer_id,
            listen_addr: bound_addr,
            storage,
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        })
    }

    pub fn peer_id(&self) -> PeerId {
        self.peer_id
    }

    pub fn listen_addr(&self) -> &Multiaddr {
        &self.listen_addr
    }

    /// Armazena um chunk indexado pelo seu `CidV1`.
    pub fn insert(&self, cid: &CidV1, data: Vec<u8>) {
        if let Ok(mut map) = self.storage.write() {
            map.insert(cid.to_string_repr(), data);
        }
    }

    /// Armazena bytes arbitrários sob uma chave CID específica (útil para testes de adulteração).
    pub fn insert_raw(&self, cid_str: impl Into<String>, data: Vec<u8>) {
        if let Ok(mut map) = self.storage.write() {
            map.insert(cid_str.into(), data);
        }
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for Libp2pChunkServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// Cliente real `ContentAddressedFetcher` baseado em `libp2p` (TCP + Noise + Yamux + CBOR).
#[derive(Clone, Debug)]
pub struct Libp2pContentFetcher {
    peers: Vec<(PeerId, Multiaddr)>,
    timeout: Duration,
}

impl Libp2pContentFetcher {
    pub fn new(peers: Vec<(PeerId, Multiaddr)>) -> Self {
        Self {
            peers,
            timeout: DEFAULT_FETCH_TIMEOUT,
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn add_peer(&mut self, peer_id: PeerId, addr: Multiaddr) {
        self.peers.push((peer_id, addr));
    }

    /// Busca e verifica criptograficamente um chunk sobre transporte `libp2p`.
    pub async fn fetch_async(&self, cid: &CidV1) -> Result<Vec<u8>, FetchError> {
        if self.peers.is_empty() {
            return Err(FetchError::Transport(
                "nenhum peer libp2p configurado para busca de chunks".to_string(),
            ));
        }

        let mut last_transport_err: Option<String> = None;
        for (peer_id, addr) in &self.peers {
            match self.fetch_from_peer(*peer_id, addr.clone(), cid).await {
                Ok(data) => return Ok(data),
                Err(FetchError::IntegrityMismatch(expected)) => {
                    return Err(FetchError::IntegrityMismatch(expected));
                }
                Err(FetchError::NotFound(_)) => continue,
                Err(FetchError::Transport(msg)) => {
                    last_transport_err = Some(msg);
                }
            }
        }

        if let Some(msg) = last_transport_err {
            Err(FetchError::Transport(msg))
        } else {
            Err(FetchError::NotFound(cid.to_string_repr()))
        }
    }

    async fn fetch_from_peer(
        &self,
        peer_id: PeerId,
        addr: Multiaddr,
        cid: &CidV1,
    ) -> Result<Vec<u8>, FetchError> {
        let mut swarm = SwarmBuilder::with_new_identity()
            .with_tokio()
            .with_tcp(
                tcp::Config::default(),
                noise::Config::new,
                yamux::Config::default,
            )
            .map_err(|e| FetchError::Transport(e.to_string()))?
            .with_behaviour(|_| {
                request_response::cbor::Behaviour::<ChunkRequest, ChunkResponse>::new(
                    [(
                        StreamProtocol::new(CHUNK_FETCH_PROTOCOL),
                        ProtocolSupport::Outbound,
                    )],
                    request_response::Config::default().with_request_timeout(self.timeout),
                )
            })
            .expect("infallible behaviour")
            .with_swarm_config(|cfg| cfg.with_idle_connection_timeout(self.timeout))
            .build();

        swarm.add_peer_address(peer_id, addr.clone());
        swarm
            .dial(addr)
            .map_err(|e| FetchError::Transport(e.to_string()))?;

        let cid_str = cid.to_string_repr();
        let mut request_sent = false;

        let fetch_future = async {
            loop {
                match swarm.select_next_some().await {
                    SwarmEvent::ConnectionEstablished {
                        peer_id: connected, ..
                    } if connected == peer_id && !request_sent => {
                        request_sent = true;
                        swarm.behaviour_mut().send_request(
                            &peer_id,
                            ChunkRequest {
                                cid: cid_str.clone(),
                            },
                        );
                    }
                    SwarmEvent::OutgoingConnectionError { error, .. } => {
                        return Err(FetchError::Transport(format!("falha ao conectar: {error}")));
                    }
                    SwarmEvent::Behaviour(request_response::Event::Message {
                        message: request_response::Message::Response { response, .. },
                        ..
                    }) => {
                        let data = response
                            .data
                            .ok_or_else(|| FetchError::NotFound(cid_str.clone()))?;
                        if !self.verify_chunk(cid, &data) {
                            return Err(FetchError::IntegrityMismatch(cid_str.clone()));
                        }
                        return Ok(data);
                    }
                    SwarmEvent::Behaviour(request_response::Event::OutboundFailure {
                        error,
                        ..
                    }) => {
                        return Err(FetchError::Transport(format!(
                            "falha na requisição libp2p: {error}"
                        )));
                    }
                    _ => {}
                }
            }
        };

        tokio::time::timeout(self.timeout, fetch_future)
            .await
            .map_err(|_| {
                FetchError::Transport("tempo limite excedido na busca libp2p".to_string())
            })?
    }
}

impl ContentAddressedFetcher for Libp2pContentFetcher {
    fn fetch(&self, cid: &CidV1) -> Result<Vec<u8>, FetchError> {
        let fetcher = self.clone();
        let cid = cid.clone();

        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread {
                return tokio::task::block_in_place(|| handle.block_on(fetcher.fetch_async(&cid)));
            }
            return std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| FetchError::Transport(e.to_string()))?;
                rt.block_on(fetcher.fetch_async(&cid))
            })
            .join()
            .map_err(|_| {
                FetchError::Transport("thread auxiliar de busca libp2p falhou".to_string())
            })?;
        }

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| FetchError::Transport(e.to_string()))?;
        rt.block_on(fetcher.fetch_async(&cid))
    }
}

#[cfg(any(test, feature = "mock"))]
pub struct MockLibp2pFetcher {
    storage: HashMap<String, Vec<u8>>,
}

#[cfg(any(test, feature = "mock"))]
impl MockLibp2pFetcher {
    pub fn new() -> Self {
        Self {
            storage: HashMap::new(),
        }
    }

    pub fn insert(&mut self, cid: &CidV1, data: Vec<u8>) {
        self.storage.insert(cid.to_string_repr(), data);
    }
}

#[cfg(any(test, feature = "mock"))]
impl Default for MockLibp2pFetcher {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(any(test, feature = "mock"))]
impl ContentAddressedFetcher for MockLibp2pFetcher {
    fn fetch(&self, cid: &CidV1) -> Result<Vec<u8>, FetchError> {
        self.storage
            .get(&cid.to_string_repr())
            .cloned()
            .ok_or_else(|| FetchError::NotFound(cid.to_string_repr()))
    }
}

#[derive(thiserror::Error, Debug)]
pub enum FetchError {
    #[error("Chunk não encontrado na DHT P2P: {0}")]
    NotFound(String),
    #[error("Falha de integridade do chunk: esperado {0}")]
    IntegrityMismatch(String),
    #[error("Erro de transporte libp2p: {0}")]
    Transport(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fetch_and_verify() {
        let mut fetcher = MockLibp2pFetcher::new();
        let chunk_data = b"llama3-block-0-tensor";
        let cid = CidV1::from_bytes(chunk_data);
        fetcher.insert(&cid, chunk_data.to_vec());

        let retrieved = fetcher.fetch(&cid).unwrap();
        assert!(fetcher.verify_chunk(&cid, &retrieved));
        assert!(!fetcher.verify_chunk(&cid, b"corrupted-data"));
    }
}
