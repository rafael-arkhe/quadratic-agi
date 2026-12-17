use arkhe_afir::{AfirReceipt, AfirReplaySnapshot};
use arkhe_core::Digest32;
use arkhe_hyperspace_sdk::DagBlock;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

/// Maximum serialized P2P frame size (4 MiB) to prevent unbounded allocation DoS.
pub const MAX_P2P_FRAME_BYTES: usize = 4 * 1024 * 1024;

const FRAME_DOMAIN_SEPARATOR: &[u8] = b"ARKHE-P2P-FRAME-V1:";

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
    #[error("Tempo limite excedido na operação P2P")]
    Timeout,
}

/// Limites de tempo (timeouts) por operação TCP na camada P2P.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct P2pTimeouts {
    pub connect_timeout: Duration,
    pub write_timeout: Duration,
    pub read_timeout: Duration,
}

impl Default for P2pTimeouts {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(3),
            write_timeout: Duration::from_secs(5),
            read_timeout: Duration::from_secs(5),
        }
    }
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

/// Envia um frame P2P já assinado via TCP com limites de tempo de conexão, escrita e leitura,
/// verificando a assinatura e a chave pública esperada do peer remoto.
pub async fn send_signed_frame_with_timeout<Resp>(
    addr: SocketAddr,
    expected_peer_pubkey: Option<[u8; 32]>,
    frame: &SignedP2pFrame,
    timeouts: P2pTimeouts,
) -> Result<Resp, P2pError>
where
    Resp: DeserializeOwned,
{
    let mut stream = timeout(timeouts.connect_timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| P2pError::Timeout)??;
    timeout(timeouts.write_timeout, write_frame(&mut stream, frame))
        .await
        .map_err(|_| P2pError::Timeout)??;

    let resp_frame = timeout(timeouts.read_timeout, read_frame(&mut stream))
        .await
        .map_err(|_| P2pError::Timeout)??;
    if let Some(expected_key) = expected_peer_pubkey {
        if resp_frame.sender_pubkey != expected_key {
            return Err(P2pError::PeerIdentityMismatch);
        }
    }
    let resp: Resp = serde_json::from_slice(&resp_frame.payload)?;
    Ok(resp)
}

/// Serializa, assina e envia uma requisição autenticada via TCP respeitando [`P2pTimeouts`].
pub async fn send_authenticated_request_with_timeout<Req, Resp>(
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

/// Sends an authenticated request over TCP and verifies the authenticated response
/// using [`P2pTimeouts::default`].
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
    send_authenticated_request_with_timeout(
        addr,
        expected_peer_pubkey,
        sender_id,
        signing_key,
        request,
        P2pTimeouts::default(),
    )
    .await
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
            connect_timeout: Duration::from_millis(100),
            write_timeout: Duration::from_millis(100),
            read_timeout: Duration::from_millis(60),
        };

        let start = std::time::Instant::now();
        let err = send_authenticated_request_with_timeout::<HyperspaceMessage, HyperspaceResponse>(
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
            matches!(err, P2pError::Timeout),
            "expected Timeout, got {err:?}"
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
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });

        let client_key = SigningKey::generate(&mut OsRng);

        // Large payload (~512 KiB -> ~2 MiB JSON, below MAX_P2P_FRAME_BYTES) with a minimal
        // write timeout and a peer that never drains its receive buffer.
        let large_payload = vec![0xABu8; 512 * 1024];
        let frame = sign_frame("timeout-test-client", &client_key, large_payload);
        let write_timeouts = P2pTimeouts {
            connect_timeout: Duration::from_millis(100),
            write_timeout: Duration::from_nanos(1),
            read_timeout: Duration::from_millis(100),
        };
        let err = send_signed_frame_with_timeout::<HyperspaceResponse>(
            addr,
            None,
            &frame,
            write_timeouts,
        )
        .await
        .expect_err("stalled write must time out");
        assert!(
            matches!(err, P2pError::Timeout),
            "expected Timeout on write, got {err:?}"
        );

        server.abort();
    }
}
