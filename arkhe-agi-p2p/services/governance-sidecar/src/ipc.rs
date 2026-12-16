use crate::gate::{MetacognitiveProfile, VerificationOutcome};
use crate::lease::{GateDecisionLease, HumanQuorumSignature};
use crate::ledger::AuditLedgerEntry;
use crate::quorum::{GovernanceEngine, ProposalEvaluationResult};
use arkhe_ann_spec::RsiEvidenceBundle;
use arkhe_openclaw::{BftVote, ProposalVerdict, SelfImprovementProposal};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Mutex;

/// Maximum single IPC NDJSON frame size (4 MiB).
pub const MAX_IPC_FRAME_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum IpcRequest {
    Health,
    EvaluateGate {
        runtime_id: String,
        checkpoint_digest: String,
        profile: MetacognitiveProfile,
        constraint_outcomes: BTreeMap<String, VerificationOutcome>,
        #[serde(default)]
        evidence_bundle: Option<RsiEvidenceBundle>,
    },
    RecordRollback {
        runtime_id: String,
        checkpoint_id: String,
        checkpoint_digest: String,
        reason: String,
    },
    SubmitProposal {
        runtime_id: String,
        proposal: SelfImprovementProposal,
        round: u64,
        is_protected: bool,
        #[serde(default)]
        evidence_bundle: Option<RsiEvidenceBundle>,
        #[serde(default)]
        bft_votes: Vec<BftVote>,
        #[serde(default)]
        requested_verdict: Option<ProposalVerdict>,
    },
    SubmitHumanQuorumSignatures {
        runtime_id: String,
        proposal_id: String,
        signatures: Vec<HumanQuorumSignature>,
    },
    GetAuditLedger,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum IpcResponse {
    Health {
        sidecar_pubkey_hex: String,
        validator_count: usize,
        human_operator_count: usize,
        human_quorum_threshold: usize,
        ledger_len: usize,
        ledger_head_hash: String,
    },
    GateLease {
        lease: GateDecisionLease,
    },
    RollbackRecorded {
        ledger_entry_hash: String,
    },
    ProposalEvaluated {
        result: ProposalEvaluationResult,
    },
    AuditLedger {
        chain_valid: bool,
        head_hash: String,
        entries: Vec<AuditLedgerEntry>,
    },
    Error {
        message: String,
    },
}

/// Processes a single `IpcRequest` against the shared `GovernanceEngine`.
pub async fn dispatch_request(
    engine: &Arc<Mutex<GovernanceEngine>>,
    request: IpcRequest,
) -> IpcResponse {
    let mut guard = engine.lock().await;
    match request {
        IpcRequest::Health => IpcResponse::Health {
            sidecar_pubkey_hex: guard.sidecar_pubkey_hex(),
            validator_count: guard.validator_count(),
            human_operator_count: guard.human_operator_count(),
            human_quorum_threshold: guard.human_quorum_threshold(),
            ledger_len: guard.ledger().len(),
            ledger_head_hash: guard.ledger().head_hash().to_hex(),
        },
        IpcRequest::EvaluateGate {
            runtime_id,
            checkpoint_digest,
            profile,
            constraint_outcomes,
            evidence_bundle,
        } => match guard.evaluate_gate(
            &runtime_id,
            &checkpoint_digest,
            &profile,
            &constraint_outcomes,
            evidence_bundle.as_ref(),
        ) {
            Ok(lease) => IpcResponse::GateLease { lease },
            Err(err) => IpcResponse::Error {
                message: err.to_string(),
            },
        },
        IpcRequest::RecordRollback {
            runtime_id,
            checkpoint_id,
            checkpoint_digest,
            reason,
        } => {
            match guard.record_rollback(&runtime_id, &checkpoint_id, &checkpoint_digest, &reason) {
                Ok(ledger_entry_hash) => IpcResponse::RollbackRecorded { ledger_entry_hash },
                Err(err) => IpcResponse::Error {
                    message: err.to_string(),
                },
            }
        }
        IpcRequest::SubmitProposal {
            runtime_id,
            proposal,
            round,
            is_protected,
            evidence_bundle,
            bft_votes,
            requested_verdict,
        } => match guard.submit_proposal(
            &runtime_id,
            proposal,
            round,
            is_protected,
            evidence_bundle.as_ref(),
            bft_votes,
            requested_verdict,
        ) {
            Ok(result) => IpcResponse::ProposalEvaluated { result },
            Err(err) => IpcResponse::Error {
                message: err.to_string(),
            },
        },
        IpcRequest::SubmitHumanQuorumSignatures {
            runtime_id,
            proposal_id,
            signatures,
        } => match guard.submit_human_quorum_signatures(&runtime_id, &proposal_id, signatures) {
            Ok(result) => IpcResponse::ProposalEvaluated { result },
            Err(err) => IpcResponse::Error {
                message: err.to_string(),
            },
        },
        IpcRequest::GetAuditLedger => {
            let chain_valid = guard.ledger().verify_chain().is_ok();
            IpcResponse::AuditLedger {
                chain_valid,
                head_hash: guard.ledger().head_hash().to_hex(),
                entries: guard.ledger().entries().to_vec(),
            }
        }
    }
}

/// Unix domain socket IPC server for the governance sidecar.
pub struct SidecarServer {
    socket_path: PathBuf,
    listener: UnixListener,
    engine: Arc<Mutex<GovernanceEngine>>,
}

impl SidecarServer {
    /// Binds a Unix domain socket at `socket_path` (removing any stale socket file first).
    pub fn bind<P: AsRef<Path>>(socket_path: P, engine: GovernanceEngine) -> std::io::Result<Self> {
        let socket_path = socket_path.as_ref().to_path_buf();
        if let Some(parent) = socket_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        if socket_path.exists() {
            let _ = std::fs::remove_file(&socket_path);
        }
        let listener = UnixListener::bind(&socket_path)?;
        Ok(Self {
            socket_path,
            listener,
            engine: Arc::new(Mutex::new(engine)),
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn engine(&self) -> Arc<Mutex<GovernanceEngine>> {
        Arc::clone(&self.engine)
    }

    /// Runs the accept loop until cancelled.
    pub async fn serve(self) -> std::io::Result<()> {
        loop {
            let (stream, _) = self.listener.accept().await?;
            let engine = Arc::clone(&self.engine);
            tokio::spawn(async move {
                let _ = handle_connection(stream, engine).await;
            });
        }
    }
}

async fn handle_connection(
    stream: UnixStream,
    engine: Arc<Mutex<GovernanceEngine>>,
) -> std::io::Result<()> {
    let (reader, mut writer) = stream.into_split();
    let mut buf_reader = BufReader::new(reader);
    let mut line = String::new();

    loop {
        line.clear();
        let n = buf_reader.read_line(&mut line).await?;
        if n == 0 {
            break;
        }
        if line.len() > MAX_IPC_FRAME_BYTES {
            let err_resp = IpcResponse::Error {
                message: "Quadro IPC excede o limite máximo permitido.".to_string(),
            };
            let encoded = serde_json::to_string(&err_resp).unwrap_or_default();
            writer.write_all(encoded.as_bytes()).await?;
            writer.write_all(b"\n").await?;
            writer.flush().await?;
            break;
        }

        let response = match serde_json::from_str::<IpcRequest>(line.trim()) {
            Ok(req) => dispatch_request(&engine, req).await,
            Err(err) => IpcResponse::Error {
                message: format!("Requisição IPC malformada: {err}"),
            },
        };

        let encoded = serde_json::to_string(&response)
            .unwrap_or_else(|e| format!("{{\"status\":\"error\",\"message\":\"{e}\"}}"));
        writer.write_all(encoded.as_bytes()).await?;
        writer.write_all(b"\n").await?;
        writer.flush().await?;
    }

    Ok(())
}

/// Async Rust IPC client for talking to the local governance sidecar over Unix domain socket.
#[derive(Clone, Debug)]
pub struct SidecarIpcClient {
    socket_path: PathBuf,
}

impl SidecarIpcClient {
    pub fn new<P: AsRef<Path>>(socket_path: P) -> Self {
        Self {
            socket_path: socket_path.as_ref().to_path_buf(),
        }
    }

    pub async fn send(&self, request: &IpcRequest) -> std::io::Result<IpcResponse> {
        let stream = UnixStream::connect(&self.socket_path).await?;
        let (reader, mut writer) = stream.into_split();
        let encoded = serde_json::to_string(request)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        writer.write_all(encoded.as_bytes()).await?;
        writer.write_all(b"\n").await?;
        writer.flush().await?;

        let mut buf_reader = BufReader::new(reader);
        let mut response_line = String::new();
        let n = buf_reader.read_line(&mut response_line).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "Sidecar encerrou a conexão sem resposta",
            ));
        }

        serde_json::from_str(response_line.trim())
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    }
}
