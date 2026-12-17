use arkhe_afir::{AfirReceipt, AfirReplaySnapshot};
use arkhe_core::Digest32;
use arkhe_hyperspace_sdk::DagBlock;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

/// Maximum serialized P2P frame size (4 MiB) to prevent unbounded allocation DoS.
pub const MAX_P2P_FRAME_BYTES: usize = 4 * 1024 * 1024;

const FRAME_DOMAIN_SEPARATOR: &[u8] = b"ARKHE-P2P-FRAME-V1:";

/// Tempos limite de transporte P2P para conexão, escrita, leitura e ociosidade.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct P2pTimeouts {
    pub connect: Duration,
    pub write: Duration,
    pub read: Duration,
    pub idle: Duration,
}

impl Default for P2pTimeouts {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(3),
            write: Duration::from_secs(3),
            read: Duration::from_secs(5),
            idle: Duration::from_secs(30),
        }
    }
}

impl P2pTimeouts {
    /// Orçamento total para entrega em cauda destacada após atingimento do quórum.
    pub fn tail_budget(&self) -> Duration {
        self.connect
            .saturating_add(self.write)
            .saturating_add(self.read)
    }
}

#[derive(Debug, Error)]
pub enum P2pError {
    #[error("Erro de I/O na camada P2P: {0}")]
    Io(#[from] std::io::Error),
    #[error("Erro de serialização na camada P2P: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("Frame P2P excede o limite máximo permitido ({size} > {max} bytes)")]
    FrameTooLarge { size: usize, max: usize },
    #[error("Chave pública Ed25519 inválida no frame P2P")]
    InvalidPublicKey,
    #[error("Assinatura Ed25519 inválida no frame P2P")]
    InvalidSignature,
    #[error("Identidade do peer não corresponde à chave pública esperada")]
    PeerIdentityMismatch,
    #[error("Peer ou cliente não autorizado: {0}")]
    UnauthorizedSender(String),
    #[error("Requisição rejeitada pelo nó remoto: {0}")]
    RemoteRejected(String),
    #[error("Tempo limite excedido na operação P2P ({operation}) após {elapsed:?}")]
    Timeout {
        operation: &'static str,
        elapsed: Duration,
    },
}

/// Authenticated transport envelope signed with the sender's Ed25519 identity key.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignedP2pFrame {
    pub sender_id: String,
    pub sender_pubkey: [u8; 32],
    pub payload: Vec<u8>,
    pub signature: Vec<u8>,
}

fn frame_signing_bytes(sender_id: &str, sender_pubkey: &[u8; 32], payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(
        FRAME_DOMAIN_SEPARATOR.len() + 4 + sender_id.len() + 32 + 4 + payload.len(),
    );
    buf.extend_from_slice(FRAME_DOMAIN_SEPARATOR);
    buf.extend_from_slice(&(sender_id.len() as u32).to_be_bytes());
    buf.extend_from_slice(sender_id.as_bytes());
    buf.extend_from_slice(sender_pubkey);
    buf.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    buf.extend_from_slice(payload);
    buf
}

/// Creates an Ed25519-signed P2P frame.
pub fn sign_frame(sender_id: &str, signing_key: &SigningKey, payload: Vec<u8>) -> SignedP2pFrame {
    let sender_pubkey = signing_key.verifying_key().to_bytes();
    let msg = frame_signing_bytes(sender_id, &sender_pubkey, &payload);
    let sig = signing_key.sign(&msg);
    SignedP2pFrame {
        sender_id: sender_id.to_string(),
        sender_pubkey,
        payload,
        signature: sig.to_bytes().to_vec(),
    }
}

/// Verifies the Ed25519 signature over a [`SignedP2pFrame`].
pub fn verify_frame(frame: &SignedP2pFrame) -> Result<(), P2pError> {
    let verifying_key =
        VerifyingKey::from_bytes(&frame.sender_pubkey).map_err(|_| P2pError::InvalidPublicKey)?;
    let sig_bytes: [u8; 64] = frame
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| P2pError::InvalidSignature)?;
    let signature = Signature::from_bytes(&sig_bytes);
    let msg = frame_signing_bytes(&frame.sender_id, &frame.sender_pubkey, &frame.payload);
    verifying_key
        .verify(&msg, &signature)
        .map_err(|_| P2pError::InvalidSignature)
}

/// Writes a length-prefixed signed frame to an async stream.
pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &SignedP2pFrame,
) -> Result<(), P2pError> {
    let encoded = serde_json::to_vec(frame)?;
    if encoded.len() > MAX_P2P_FRAME_BYTES {
        return Err(P2pError::FrameTooLarge {
            size: encoded.len(),
            max: MAX_P2P_FRAME_BYTES,
        });
    }
    let len = (encoded.len() as u32).to_be_bytes();
    writer.write_all(&len).await?;
    writer.write_all(&encoded).await?;
    writer.flush().await?;
    Ok(())
}

/// Reads and verifies a length-prefixed signed frame from an async stream.
pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<SignedP2pFrame, P2pError> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_P2P_FRAME_BYTES {
        return Err(P2pError::FrameTooLarge {
            size: len,
            max: MAX_P2P_FRAME_BYTES,
        });
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    let frame: SignedP2pFrame = serde_json::from_slice(&buf)?;
    verify_frame(&frame)?;
    Ok(frame)
}

/// Envia um [`SignedP2pFrame`] já assinado sobre um stream aberto com timeouts de escrita e leitura,
/// verificando a assinatura Ed25519 e a chave pública esperada na resposta.
pub async fn send_signed_frame_on_stream<S, Resp>(
    stream: &mut S,
    frame: &SignedP2pFrame,
    expected_peer_pubkey: Option<[u8; 32]>,
    timeouts: P2pTimeouts,
) -> Result<Resp, P2pError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    Resp: DeserializeOwned,
{
    tokio::time::timeout(timeouts.write, write_frame(stream, frame))
        .await
        .map_err(|_| P2pError::Timeout {
            operation: "write",
            elapsed: timeouts.write,
        })??;

    let resp_frame = tokio::time::timeout(timeouts.read, read_frame(stream))
        .await
        .map_err(|_| P2pError::Timeout {
            operation: "read",
            elapsed: timeouts.read,
        })??;

    if let Some(expected_key) = expected_peer_pubkey {
        if resp_frame.sender_pubkey != expected_key {
            return Err(P2pError::PeerIdentityMismatch);
        }
    }
    let resp: Resp = serde_json::from_slice(&resp_frame.payload)?;
    Ok(resp)
}

/// Envia um [`SignedP2pFrame`] já assinado sobre uma conexão TCP dedicada respeitando [`P2pTimeouts`].
pub async fn send_signed_frame_with_timeout<Resp>(
    addr: SocketAddr,
    expected_peer_pubkey: Option<[u8; 32]>,
    frame: &SignedP2pFrame,
    timeouts: P2pTimeouts,
) -> Result<Resp, P2pError>
where
    Resp: DeserializeOwned,
{
    let mut stream = tokio::time::timeout(timeouts.connect, TcpStream::connect(addr))
        .await
        .map_err(|_| P2pError::Timeout {
            operation: "connect",
            elapsed: timeouts.connect,
        })??;
    let _ = stream.set_nodelay(true);
    send_signed_frame_on_stream(&mut stream, frame, expected_peer_pubkey, timeouts).await
}

/// Sends an authenticated request over TCP and verifies the authenticated response.
pub async fn send_authenticated_request<Req, Resp>(
    addr: SocketAddr,
    expected_peer_pubkey: Option<[u8; 32]>,
    sender_id: &str,
    signing_key: &SigningKey,
    request: &Req,
) -> Result<Resp, P2pError>
where
    Req: Serialize,
    Resp: DeserializeOwned,
{
    send_authenticated_request_with_timeouts(
        addr,
        expected_peer_pubkey,
        sender_id,
        signing_key,
        request,
        P2pTimeouts::default(),
    )
    .await
}

/// Envia uma requisição autenticada sobre uma conexão TCP dedicada respeitando [`P2pTimeouts`].
pub async fn send_authenticated_request_with_timeouts<Req, Resp>(
    addr: SocketAddr,
    expected_peer_pubkey: Option<[u8; 32]>,
    sender_id: &str,
    signing_key: &SigningKey,
    request: &Req,
    timeouts: P2pTimeouts,
) -> Result<Resp, P2pError>
where
    Req: Serialize,
    Resp: DeserializeOwned,
{
    let payload = serde_json::to_vec(request)?;
    let frame = sign_frame(sender_id, signing_key, payload);
    send_signed_frame_with_timeout(addr, expected_peer_pubkey, &frame, timeouts).await
}

/// Chave de indexação do pool de conexões persistentes por identidade Ed25519 e endereço TCP.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PeerPoolKey {
    pub pubkey: [u8; 32],
    pub addr: SocketAddr,
}

struct PooledStream {
    stream: TcpStream,
    last_used: Instant,
}

type PeerPoolEntry = Arc<tokio::sync::Mutex<Option<PooledStream>>>;

fn is_retryable_stale_socket_error(err: &P2pError) -> bool {
    matches!(
        err,
        P2pError::Io(io_err)
            if matches!(
                io_err.kind(),
                std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::ConnectionAborted
            )
    )
}

/// Pool persistente de conexões TCP por peer com conexão sob demanda, TTL de ociosidade
/// e descarte seguro em falhas ou timeouts.
#[derive(Clone)]
pub struct PeerConnectionPool {
    timeouts: P2pTimeouts,
    entries: Arc<std::sync::Mutex<HashMap<PeerPoolKey, PeerPoolEntry>>>,
}

impl PeerConnectionPool {
    /// Cria um novo pool com os tempos limite configurados.
    pub fn new(timeouts: P2pTimeouts) -> Self {
        Self {
            timeouts,
            entries: Arc::new(std::sync::Mutex::new(HashMap::new())),
        }
    }

    /// Retorna os tempos limite ativos do pool.
    pub fn timeouts(&self) -> P2pTimeouts {
        self.timeouts
    }

    fn entry_for(&self, key: PeerPoolKey) -> PeerPoolEntry {
        let mut entries = self.entries.lock().unwrap();
        entries
            .entry(key)
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(None)))
            .clone()
    }

    async fn connect(&self, addr: SocketAddr) -> Result<PooledStream, P2pError> {
        let stream = tokio::time::timeout(self.timeouts.connect, TcpStream::connect(addr))
            .await
            .map_err(|_| P2pError::Timeout {
                operation: "connect",
                elapsed: self.timeouts.connect,
            })??;
        let _ = stream.set_nodelay(true);
        Ok(PooledStream {
            stream,
            last_used: Instant::now(),
        })
    }

    /// Envia um [`SignedP2pFrame`] reutilizando a conexão persistente do peer quando disponível.
    ///
    /// Restringe a reconexão automática exclusivamente a falhas de pré-escrita ou EOF/reset imediato
    /// em sockets reutilizados obsoletos. Nunca repete automaticamente após `P2pError::Timeout` em
    /// leitura para evitar falsos replays em `SubmitAfirAnchor`.
    pub async fn send_signed_frame<Resp>(
        &self,
        key: PeerPoolKey,
        frame: &SignedP2pFrame,
    ) -> Result<Resp, P2pError>
    where
        Resp: DeserializeOwned,
    {
        let entry = self.entry_for(key);
        let mut guard = entry.lock().await;

        // Retira o stream do slot antes de qualquer `.await` para garantir segurança contra
        // cancelamento: se a tarefa for abortada em meio a I/O, o socket é fechado e o slot fica vazio.
        let mut maybe_pooled = guard.take();
        if let Some(ref pooled) = maybe_pooled {
            if pooled.last_used.elapsed() >= self.timeouts.idle {
                maybe_pooled = None;
            }
        }

        let (mut pooled, reused) = match maybe_pooled {
            Some(existing) => (existing, true),
            None => (self.connect(key.addr).await?, false),
        };

        match send_signed_frame_on_stream(
            &mut pooled.stream,
            frame,
            Some(key.pubkey),
            self.timeouts,
        )
        .await
        {
            Ok(resp) => {
                pooled.last_used = Instant::now();
                *guard = Some(pooled);
                Ok(resp)
            }
            Err(err) if reused && is_retryable_stale_socket_error(&err) => {
                drop(pooled);
                let mut fresh = self.connect(key.addr).await?;
                let resp = send_signed_frame_on_stream(
                    &mut fresh.stream,
                    frame,
                    Some(key.pubkey),
                    self.timeouts,
                )
                .await?;
                fresh.last_used = Instant::now();
                *guard = Some(fresh);
                Ok(resp)
            }
            Err(err) => {
                drop(pooled);
                Err(err)
            }
        }
    }

    /// Remove e fecha imediatamente qualquer conexão em cache para o peer informado.
    pub async fn evict(&self, key: &PeerPoolKey) {
        let entry = {
            let entries = self.entries.lock().unwrap();
            entries.get(key).cloned()
        };
        if let Some(entry) = entry {
            let mut guard = entry.lock().await;
            *guard = None;
        }
    }

    /// Descarta conexões ociosas que já ultrapassaram `P2pTimeouts::idle`.
    pub async fn evict_idle(&self) {
        let entries: Vec<PeerPoolEntry> = {
            let map = self.entries.lock().unwrap();
            map.values().cloned().collect()
        };
        for entry in entries {
            let mut guard = entry.lock().await;
            if let Some(ref pooled) = *guard {
                if pooled.last_used.elapsed() >= self.timeouts.idle {
                    *guard = None;
                }
            }
        }
    }

    /// Indica se existe uma conexão TCP aberta em cache para o peer especificado.
    pub async fn has_cached_stream(&self, key: &PeerPoolKey) -> bool {
        let entry = {
            let entries = self.entries.lock().unwrap();
            entries.get(key).cloned()
        };
        match entry {
            Some(entry) => entry.lock().await.is_some(),
            None => false,
        }
    }
}

/// L3 mobile MMR root commitment anchored on the Mysticeti DAG.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MmrAnchorCommitment {
    pub device_id: String,
    pub checkpoint_seq: u64,
    pub bagged_peak_hash: Digest32,
    pub total_leaves: u64,
}

/// Payload committed inside a Mysticeti [`DagBlock`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum AnchorPayload {
    AfirReceipt(Box<AfirReceipt>),
    MmrRoot(MmrAnchorCommitment),
}

/// Wire messages handled by [`crate::consensus::MysticetiConsensusEngine`].
#[derive(Clone, Debug, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum HyperspaceMessage {
    SubmitAfirAnchor {
        receipt: Box<AfirReceipt>,
    },
    SubmitMmrAnchor {
        commitment: MmrAnchorCommitment,
    },
    DagBlockBroadcast {
        block: DagBlock,
        anchor: AnchorPayload,
        replay_snapshot: AfirReplaySnapshot,
    },
    QueryStatus,
}

/// Responses returned by [`crate::consensus::MysticetiConsensusEngine`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum HyperspaceResponse {
    Anchored {
        block_hash: Digest32,
        round: u64,
        peer_acks: usize,
    },
    Ack {
        block_hash: Digest32,
        round: u64,
    },
    Status {
        node_id: String,
        current_round: u64,
        finalized_blocks: usize,
        anchored_afir_roots: usize,
        anchored_mmr_roots: usize,
    },
    Rejected {
        reason: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn send_authenticated_request_with_timeout_returns_timeout_on_stalled_read() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = read_frame(&mut stream).await;
            std::future::pending::<()>().await;
        });

        let client_key = SigningKey::generate(&mut OsRng);
        let timeouts = P2pTimeouts {
            connect: Duration::from_millis(100),
            write: Duration::from_millis(100),
            read: Duration::from_millis(60),
            idle: Duration::from_secs(5),
        };

        let start = std::time::Instant::now();
        let err =
            send_authenticated_request_with_timeouts::<HyperspaceMessage, HyperspaceResponse>(
                addr,
                None,
                "timeout-test-client",
                &client_key,
                &HyperspaceMessage::QueryStatus,
                timeouts,
            )
            .await
            .expect_err("stalled peer must time out on read");

        assert!(
            matches!(
                err,
                P2pError::Timeout {
                    operation: "read",
                    ..
                }
            ),
            "expected Timeout(read), got {err:?}"
        );
        assert!(
            start.elapsed() < Duration::from_millis(400),
            "read timeout should fail fast, took {:?}",
            start.elapsed()
        );

        server.abort();
    }

    #[tokio::test]
    async fn send_authenticated_request_with_timeout_returns_timeout_on_zero_write_or_connect() {
        let client_key = SigningKey::generate(&mut OsRng);

        // Duplex stream with a tiny 64-byte buffer whose peer never reads, so writing a signed
        // frame deterministically blocks and triggers the write timeout.
        let (mut client_stream, _stalled_peer) = tokio::io::duplex(64);
        let frame = sign_frame("timeout-test-client", &client_key, vec![0xABu8; 4096]);
        let write_timeouts = P2pTimeouts {
            connect: Duration::from_millis(100),
            write: Duration::from_millis(40),
            read: Duration::from_millis(100),
            idle: Duration::from_secs(5),
        };
        let err = send_signed_frame_on_stream::<_, HyperspaceResponse>(
            &mut client_stream,
            &frame,
            None,
            write_timeouts,
        )
        .await
        .expect_err("stalled write must time out");
        assert!(
            matches!(
                err,
                P2pError::Timeout {
                    operation: "write",
                    ..
                }
            ),
            "expected Timeout(write), got {err:?}"
        );
    }
}
