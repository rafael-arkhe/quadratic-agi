//! Isolated Evidential Daemon (Constitutional Invariant `I-WG-01`) for `quadratic-agi`.
//!
//! Uses synchronous Unix domain socket IPC (`std::os::unix::net`) so operational
//! runtimes (`ArkheKernel::authorize`, `Executor::run`, `AgentOrchestrator::run`)
//! communicate with an isolated evidential daemon in fail-closed mode without
//! ever holding the `ML-DSA-65` signing key or direct write access to the WAL/MMR.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, ErrorKind, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
#[cfg(any(test, feature = "ephemeral-dev"))]
use std::sync::atomic::AtomicU64;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arkhe_mmr::{
    verify_consistency_proof_checked, verify_inclusion_proof_checked, ConsistencyProof,
    InclusionProof, Mmr, PROFILE_ID,
};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Signer, Verifier};
use serde::{Deserialize, Serialize};

pub const GENESIS_HASH: [u8; 32] = [0u8; 32];
pub const ARKHE_EVIDENTIAL_SOCKET_ENV: &str = "ARKHE_EVIDENTIAL_SOCKET";
const RECORD_HASH_DOMAIN: &[u8] = b"arkhe-evidence/record-hash/v1";
/// Identificador de perfil legado anterior à migração para `AKG-MMR-v2`.
pub const LEGACY_MMR_PROFILE_V1: &str = "arkhe-mmr/root/v1";
/// Domínio de assinatura legado para checkpoints `v2-pqc` (`arkhe-mmr/root/v1`).
pub const LEGACY_CHECKPOINT_DOMAIN_V2: &[u8] = b"arkhe-evidential/checkpoint/v2-pqc";
/// Domínio de assinatura versionado para checkpoints `AKG-MMR-v2`.
pub const CHECKPOINT_DOMAIN_V3: &[u8] = b"arkhe-evidential/checkpoint/v3-akg-mmr-v2";
const ML_DSA_65_CTX: &[u8] = b"arkhe-evidential-v2";
const KEY_FILE_ALGORITHM: &str = "ML-DSA-65";
const KEY_PROBE_MSG: &[u8] = b"arkhe-evidential/key-self-check/v1";

/// Política de ancoragem externa de checkpoints para o daemon evidencial.
///
/// O padrão (`AnchorPolicy::PER_RECORD`, `anchor_every = 1`) preserva
/// durabilidade estrita fail-closed por registro. Intervalos em lote
/// (`anchor_every > 1`) reduzem operações de fsync e realizam flush explícito
/// do último checkpoint não ancorado em [`IsolatedDaemonHandle::shutdown`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorPolicy {
    pub anchor_every: u64,
}

impl AnchorPolicy {
    /// Ancoragem estrita por registro (`anchor_every = 1`).
    pub const PER_RECORD: Self = Self { anchor_every: 1 };

    /// Ancoragem em lote a cada `interval` registros (limitado a no mínimo 1).
    pub fn every(interval: u64) -> Self {
        Self {
            anchor_every: interval.max(1),
        }
    }

    /// Retorna o intervalo efetivo de ancoragem (>= 1).
    pub fn anchor_every(&self) -> u64 {
        self.anchor_every.max(1)
    }
}

impl Default for AnchorPolicy {
    fn default() -> Self {
        Self::PER_RECORD
    }
}

/// Derives the canonical 32-byte leaf digest for an evidential record before
/// committing it to `AKG-MMR-v2` (`LeafHash = BLAKE3(0x00 || digest)`).
pub fn record_leaf_digest(leaf_bytes: &[u8]) -> [u8; 32] {
    *blake3::hash(leaf_bytes).as_bytes()
}

/// Bagging legado `arkhe-mmr/root/v1` (`BLAKE3("arkhe-mmr/root/v1" || leaf_count_be || peaks...)`),
/// preservado exclusivamente como fallback depreciado para auditoria de checkpoints legados `v2-pqc`.
#[deprecated(
    note = "Legacy arkhe-mmr/root/v1 bagging is retained only as a fallback for verifying existing v2-pqc archives"
)]
fn legacy_v1_bag_peaks(leaf_count: u64, peaks: &[[u8; 32]]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(LEGACY_MMR_PROFILE_V1.as_bytes());
    hasher.update(&leaf_count.to_be_bytes());
    for peak in peaks {
        hasher.update(peak);
    }
    *hasher.finalize().as_bytes()
}

#[derive(Debug, thiserror::Error)]
pub enum EvidentialError {
    #[error("evidential daemon unavailable: {0}")]
    Unavailable(String),
    #[error("evidential daemon rejected write: {0}")]
    Rejected(String),
    #[error("evidential I/O error: {0}")]
    Io(String),
    #[error("serialization error: {0}")]
    Serialization(String),
    #[error("cryptographic error: {0}")]
    Crypto(String),
    #[error("chain integrity failure: {0}")]
    ChainIntegrity(String),
    #[error("anchor verification failed: {0}")]
    AnchorMismatch(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidentialRecord {
    pub index: u64,
    pub payload: Vec<u8>,
    pub timestamp: u64,
    pub prev_hash: [u8; 32],
    pub hash: [u8; 32],
    pub record_hash: [u8; 32],
}

impl EvidentialRecord {
    pub fn build(index: u64, payload: Vec<u8>, timestamp: u64, prev_hash: [u8; 32]) -> Self {
        let hash = Self::compute_hash(&prev_hash, &payload);
        let record_hash = Self::compute_record_hash(index, timestamp, &prev_hash, &payload);
        Self {
            index,
            payload,
            timestamp,
            prev_hash,
            hash,
            record_hash,
        }
    }

    pub fn compute_hash(prev_hash: &[u8; 32], payload: &[u8]) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(prev_hash);
        hasher.update(&(payload.len() as u64).to_be_bytes());
        hasher.update(payload);
        *hasher.finalize().as_bytes()
    }

    pub fn compute_record_hash(
        index: u64,
        timestamp: u64,
        prev_hash: &[u8; 32],
        payload: &[u8],
    ) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(RECORD_HASH_DOMAIN);
        hasher.update(&index.to_be_bytes());
        hasher.update(&timestamp.to_be_bytes());
        hasher.update(prev_hash);
        hasher.update(&(payload.len() as u64).to_be_bytes());
        hasher.update(payload);
        *hasher.finalize().as_bytes()
    }

    pub fn mmr_leaf_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(8 + 8 + 32 + 32 + 32 + 8 + self.payload.len());
        buf.extend_from_slice(&self.index.to_be_bytes());
        buf.extend_from_slice(&self.timestamp.to_be_bytes());
        buf.extend_from_slice(&self.prev_hash);
        buf.extend_from_slice(&self.hash);
        buf.extend_from_slice(&self.record_hash);
        buf.extend_from_slice(&(self.payload.len() as u64).to_be_bytes());
        buf.extend_from_slice(&self.payload);
        buf
    }

    pub fn verify_slice(records: &[EvidentialRecord]) -> Result<(), EvidentialError> {
        let mut expected_prev = GENESIS_HASH;
        for (pos, rec) in records.iter().enumerate() {
            if rec.index != pos as u64 {
                return Err(EvidentialError::ChainIntegrity(format!(
                    "index mismatch at position {pos}: found {}",
                    rec.index
                )));
            }
            if rec.prev_hash != expected_prev {
                return Err(EvidentialError::ChainIntegrity(format!(
                    "broken prev_hash link at position {pos}"
                )));
            }
            if Self::compute_hash(&rec.prev_hash, &rec.payload) != rec.hash {
                return Err(EvidentialError::ChainIntegrity(format!(
                    "payload hash mismatch at position {pos}"
                )));
            }
            if Self::compute_record_hash(rec.index, rec.timestamp, &rec.prev_hash, &rec.payload)
                != rec.record_hash
            {
                return Err(EvidentialError::ChainIntegrity(format!(
                    "record_hash mismatch at position {pos}"
                )));
            }
            expected_prev = rec.hash;
        }
        Ok(())
    }
}

fn default_legacy_mmr_profile() -> String {
    LEGACY_MMR_PROFILE_V1.to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedCheckpoint {
    #[serde(default = "default_legacy_mmr_profile")]
    pub mmr_profile: String,
    pub tree_size: u64,
    pub mmr_root_hex: String,
    pub latest_record_hash_hex: String,
    pub timestamp: u64,
    pub public_key_hex: String,
    pub signature_hex: String,
}

impl SignedCheckpoint {
    /// Constrói os bytes de assinatura versionados para o perfil `AKG-MMR-v2`.
    pub fn signing_bytes(
        tree_size: u64,
        mmr_root: &[u8; 32],
        latest_record_hash: &[u8; 32],
        timestamp: u64,
    ) -> Vec<u8> {
        Self::signing_bytes_with_domain(
            CHECKPOINT_DOMAIN_V3,
            tree_size,
            mmr_root,
            latest_record_hash,
            timestamp,
        )
    }

    /// Constrói os bytes de assinatura para o perfil de MMR informado, garantindo
    /// separação criptográfica de domínio entre `AKG-MMR-v2` e `arkhe-mmr/root/v1`.
    pub fn signing_bytes_for_profile(
        mmr_profile: &str,
        tree_size: u64,
        mmr_root: &[u8; 32],
        latest_record_hash: &[u8; 32],
        timestamp: u64,
    ) -> Result<Vec<u8>, EvidentialError> {
        let domain = match mmr_profile {
            PROFILE_ID => CHECKPOINT_DOMAIN_V3,
            LEGACY_MMR_PROFILE_V1 => LEGACY_CHECKPOINT_DOMAIN_V2,
            other => {
                return Err(EvidentialError::Crypto(format!(
                    "unsupported checkpoint mmr_profile: {other}"
                )));
            }
        };
        Ok(Self::signing_bytes_with_domain(
            domain,
            tree_size,
            mmr_root,
            latest_record_hash,
            timestamp,
        ))
    }

    fn signing_bytes_with_domain(
        domain: &[u8],
        tree_size: u64,
        mmr_root: &[u8; 32],
        latest_record_hash: &[u8; 32],
        timestamp: u64,
    ) -> Vec<u8> {
        let mut buf = Vec::with_capacity(domain.len() + 8 + 32 + 32 + 8);
        buf.extend_from_slice(domain);
        buf.extend_from_slice(&tree_size.to_be_bytes());
        buf.extend_from_slice(mmr_root);
        buf.extend_from_slice(latest_record_hash);
        buf.extend_from_slice(&timestamp.to_be_bytes());
        buf
    }

    pub fn verify_signature(&self, pinned_public_key_hex: &str) -> Result<(), EvidentialError> {
        if pinned_public_key_hex.trim().is_empty() {
            return Err(EvidentialError::Crypto(
                "pinned ML-DSA-65 public key is required".to_string(),
            ));
        }

        let pinned_bytes = hex::decode(pinned_public_key_hex.trim())
            .map_err(|e| EvidentialError::Crypto(format!("invalid pinned public key hex: {e}")))?;
        let pinned_arr: [u8; ml_dsa_65::PK_LEN] = pinned_bytes.try_into().map_err(|_| {
            EvidentialError::Crypto("invalid pinned ML-DSA-65 public key len".to_string())
        })?;

        let pk_bytes = hex::decode(&self.public_key_hex)
            .map_err(|e| EvidentialError::Crypto(format!("invalid public key hex: {e}")))?;
        let pk_arr: [u8; ml_dsa_65::PK_LEN] = pk_bytes
            .try_into()
            .map_err(|_| EvidentialError::Crypto("invalid ML-DSA-65 public key len".to_string()))?;

        if pk_arr != pinned_arr {
            return Err(EvidentialError::Crypto(
                "checkpoint public key does not match pinned ML-DSA-65 public key".to_string(),
            ));
        }

        let pk = ml_dsa_65::PublicKey::try_from_bytes(pinned_arr)
            .map_err(|e| EvidentialError::Crypto(format!("invalid ML-DSA-65 public key: {e}")))?;

        let sig_bytes = hex::decode(&self.signature_hex)
            .map_err(|e| EvidentialError::Crypto(format!("invalid signature hex: {e}")))?;
        let sig_arr: [u8; ml_dsa_65::SIG_LEN] = sig_bytes
            .try_into()
            .map_err(|_| EvidentialError::Crypto("invalid ML-DSA-65 signature len".to_string()))?;

        let mmr_root = decode_32(&self.mmr_root_hex)?;
        let latest_hash = decode_32(&self.latest_record_hash_hex)?;
        let msg = Self::signing_bytes_for_profile(
            &self.mmr_profile,
            self.tree_size,
            &mmr_root,
            &latest_hash,
            self.timestamp,
        )?;

        if pk.verify(&msg, &sig_arr, ML_DSA_65_CTX) {
            Ok(())
        } else {
            Err(EvidentialError::Crypto(
                "ML-DSA-65 checkpoint signature verification failed".to_string(),
            ))
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidentialReceipt {
    pub record: EvidentialRecord,
    pub tree_size: u64,
    pub mmr_profile: String,
    pub mmr_root_hex: String,
    pub leaf_digest_hex: String,
    pub inclusion_proof: InclusionProof,
    pub checkpoint: SignedCheckpoint,
}

impl EvidentialReceipt {
    pub fn verify_inclusion(&self) -> Result<(), EvidentialError> {
        if self.mmr_profile != PROFILE_ID {
            return Err(EvidentialError::ChainIntegrity(format!(
                "unexpected MMR profile: expected {PROFILE_ID}, got {}",
                self.mmr_profile
            )));
        }
        let expected_leaf = record_leaf_digest(&self.record.mmr_leaf_bytes());
        let receipt_leaf = decode_32(&self.leaf_digest_hex)?;
        if receipt_leaf != expected_leaf {
            return Err(EvidentialError::ChainIntegrity(
                "receipt leaf_digest_hex disagrees with record".to_string(),
            ));
        }
        let root = decode_32(&self.mmr_root_hex)?;
        verify_inclusion_proof_checked(&receipt_leaf, &self.inclusion_proof, &root).map_err(|e| {
            EvidentialError::ChainIntegrity(format!("AKG-MMR-v2 inclusion proof failed: {e}"))
        })
    }
}

pub trait ExternalCheckpointAnchor: Send + Sync {
    fn anchor_checkpoint(&self, checkpoint: &SignedCheckpoint) -> Result<(), EvidentialError>;
    fn latest_checkpoint(&self) -> Result<Option<SignedCheckpoint>, EvidentialError>;
}

pub struct MemoryCheckpointAnchor {
    pinned_public_key_hex: String,
    checkpoints: Mutex<Vec<SignedCheckpoint>>,
}

impl MemoryCheckpointAnchor {
    pub fn new(pinned_public_key_hex: impl Into<String>) -> Self {
        Self {
            pinned_public_key_hex: pinned_public_key_hex.into(),
            checkpoints: Mutex::new(Vec::new()),
        }
    }
}

impl ExternalCheckpointAnchor for MemoryCheckpointAnchor {
    fn anchor_checkpoint(&self, checkpoint: &SignedCheckpoint) -> Result<(), EvidentialError> {
        checkpoint.verify_signature(&self.pinned_public_key_hex)?;
        let mut guard = self.checkpoints.lock().unwrap();
        if let Some(prev) = guard.last() {
            if checkpoint.tree_size < prev.tree_size {
                return Err(EvidentialError::AnchorMismatch(format!(
                    "checkpoint tree_size regressed ({} < {})",
                    checkpoint.tree_size, prev.tree_size
                )));
            }
            if checkpoint.tree_size == prev.tree_size
                && checkpoint.mmr_root_hex != prev.mmr_root_hex
            {
                return Err(EvidentialError::AnchorMismatch(
                    "equivocation detected".to_string(),
                ));
            }
        }
        guard.push(checkpoint.clone());
        Ok(())
    }

    fn latest_checkpoint(&self) -> Result<Option<SignedCheckpoint>, EvidentialError> {
        Ok(self.checkpoints.lock().unwrap().last().cloned())
    }
}

const TAIL_SCAN_CHUNK_SIZE: usize = 16 * 1024;

#[derive(Default)]
struct FileAnchorState {
    loaded: bool,
    last_checkpoint: Option<SignedCheckpoint>,
}

pub struct FileCheckpointAnchor {
    path: PathBuf,
    pinned_public_key_hex: String,
    state: Mutex<FileAnchorState>,
}

impl FileCheckpointAnchor {
    pub fn new(path: impl Into<PathBuf>, pinned_public_key_hex: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            pinned_public_key_hex: pinned_public_key_hex.into(),
            state: Mutex::new(FileAnchorState::default()),
        }
    }

    fn read_last_checkpoint_with_chunk_size(
        path: &Path,
        chunk_size: usize,
    ) -> Result<Option<SignedCheckpoint>, EvidentialError> {
        let mut file = match File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(EvidentialError::Io(e.to_string())),
        };

        let file_len = file
            .metadata()
            .map_err(|e| EvidentialError::Io(e.to_string()))?
            .len();
        if file_len == 0 {
            return Ok(None);
        }

        let step = chunk_size.max(1);
        let mut buf = vec![0u8; step];
        let mut pos = file_len;
        let mut line_end: Option<u64> = None;
        let mut line_start: u64 = 0;

        'scan: while pos > 0 {
            let read_len = usize::try_from(pos.min(step as u64)).unwrap_or(step);
            let chunk_start = pos - read_len as u64;
            file.seek(SeekFrom::Start(chunk_start))
                .map_err(|e| EvidentialError::Io(e.to_string()))?;
            file.read_exact(&mut buf[..read_len])
                .map_err(|e| EvidentialError::Io(e.to_string()))?;

            for (i, &b) in buf[..read_len].iter().enumerate().rev() {
                if line_end.is_none() {
                    if !b.is_ascii_whitespace() {
                        line_end = Some(chunk_start + i as u64 + 1);
                    }
                } else if b == b'\n' {
                    line_start = chunk_start + i as u64 + 1;
                    break 'scan;
                }
            }
            pos = chunk_start;
        }

        let Some(end) = line_end else {
            return Ok(None);
        };

        let line_len = usize::try_from(end - line_start).map_err(|_| {
            EvidentialError::Io("checkpoint line exceeds addressable memory".into())
        })?;
        let mut line_bytes = vec![0u8; line_len];
        file.seek(SeekFrom::Start(line_start))
            .map_err(|e| EvidentialError::Io(e.to_string()))?;
        file.read_exact(&mut line_bytes)
            .map_err(|e| EvidentialError::Io(e.to_string()))?;

        let line = String::from_utf8(line_bytes)
            .map_err(|e| EvidentialError::Serialization(e.to_string()))?;
        let cp: SignedCheckpoint = serde_json::from_str(line.trim())
            .map_err(|e| EvidentialError::Serialization(e.to_string()))?;
        Ok(Some(cp))
    }

    fn ensure_loaded(&self, state: &mut FileAnchorState) -> Result<(), EvidentialError> {
        if !state.loaded {
            state.last_checkpoint =
                Self::read_last_checkpoint_with_chunk_size(&self.path, TAIL_SCAN_CHUNK_SIZE)?;
            state.loaded = true;
        }
        Ok(())
    }
}

impl ExternalCheckpointAnchor for FileCheckpointAnchor {
    fn anchor_checkpoint(&self, checkpoint: &SignedCheckpoint) -> Result<(), EvidentialError> {
        checkpoint.verify_signature(&self.pinned_public_key_hex)?;
        let mut state = self.state.lock().unwrap();
        self.ensure_loaded(&mut state)?;
        if let Some(prev) = state.last_checkpoint.as_ref() {
            if checkpoint.tree_size < prev.tree_size {
                return Err(EvidentialError::AnchorMismatch(format!(
                    "checkpoint tree_size regressed ({} < {})",
                    checkpoint.tree_size, prev.tree_size
                )));
            }
            if checkpoint.tree_size == prev.tree_size
                && checkpoint.mmr_root_hex != prev.mmr_root_hex
            {
                return Err(EvidentialError::AnchorMismatch(
                    "equivocation detected".to_string(),
                ));
            }
        }
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&self.path)
            .map_err(|e| EvidentialError::Io(e.to_string()))?;
        let line = serde_json::to_string(checkpoint)
            .map_err(|e| EvidentialError::Serialization(e.to_string()))?;
        writeln!(file, "{line}").map_err(|e| EvidentialError::Io(e.to_string()))?;
        file.sync_all()
            .map_err(|e| EvidentialError::Io(e.to_string()))?;
        state.last_checkpoint = Some(checkpoint.clone());
        Ok(())
    }

    fn latest_checkpoint(&self) -> Result<Option<SignedCheckpoint>, EvidentialError> {
        let mut state = self.state.lock().unwrap();
        self.ensure_loaded(&mut state)?;
        Ok(state.last_checkpoint.clone())
    }
}

#[allow(clippy::len_without_is_empty)]
pub trait EvidentialLogClient: Send + Sync {
    fn append(
        &self,
        payload: Vec<u8>,
        timestamp: u64,
    ) -> Result<EvidentialReceipt, EvidentialError>;
    fn len(&self) -> Result<usize, EvidentialError>;
    fn is_empty(&self) -> Result<bool, EvidentialError> {
        Ok(self.len()? == 0)
    }
    fn all_records(&self) -> Result<Vec<EvidentialRecord>, EvidentialError>;
    fn latest_checkpoint(&self) -> Result<Option<SignedCheckpoint>, EvidentialError>;
    fn consistency_proof(
        &self,
        first_size: u64,
        second_size: u64,
    ) -> Result<ConsistencyProof, EvidentialError>;
    fn public_key_hex(&self) -> Result<String, EvidentialError>;
}

#[derive(Debug, Clone)]
pub struct FailClosedErrorClient {
    reason: String,
}

impl FailClosedErrorClient {
    pub fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
        }
    }
}

impl EvidentialLogClient for FailClosedErrorClient {
    fn append(
        &self,
        _payload: Vec<u8>,
        _timestamp: u64,
    ) -> Result<EvidentialReceipt, EvidentialError> {
        Err(EvidentialError::Unavailable(self.reason.clone()))
    }
    fn len(&self) -> Result<usize, EvidentialError> {
        Err(EvidentialError::Unavailable(self.reason.clone()))
    }
    fn all_records(&self) -> Result<Vec<EvidentialRecord>, EvidentialError> {
        Err(EvidentialError::Unavailable(self.reason.clone()))
    }
    fn latest_checkpoint(&self) -> Result<Option<SignedCheckpoint>, EvidentialError> {
        Err(EvidentialError::Unavailable(self.reason.clone()))
    }
    fn consistency_proof(
        &self,
        _first_size: u64,
        _second_size: u64,
    ) -> Result<ConsistencyProof, EvidentialError> {
        Err(EvidentialError::Unavailable(self.reason.clone()))
    }
    fn public_key_hex(&self) -> Result<String, EvidentialError> {
        Err(EvidentialError::Unavailable(self.reason.clone()))
    }
}

#[derive(Debug, Clone)]
pub struct PeerCredPolicy {
    allowed_uids: Vec<u32>,
}

impl PeerCredPolicy {
    pub fn allow_uids(uids: impl IntoIterator<Item = u32>) -> Self {
        Self {
            allowed_uids: uids.into_iter().collect(),
        }
    }

    pub fn current_uid() -> Self {
        let uid = unsafe { libc::geteuid() };
        Self::allow_uids([uid])
    }

    pub fn allows(&self, uid: u32) -> bool {
        self.allowed_uids.contains(&uid)
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistentSigningKey {
    algorithm: String,
    public_key_hex: String,
    private_key_hex: String,
}

/// Generates a persistent `ML-DSA-65` keypair at `key_path` with `0600` POSIX
/// permissions and returns the pinned public key in hex.
pub fn generate_and_save_keypair(key_path: &Path) -> Result<String, EvidentialError> {
    if let Some(parent) = key_path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            std::fs::create_dir_all(parent)
                .map_err(|e| EvidentialError::Io(format!("create key dir: {e}")))?;
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
                .map_err(|e| EvidentialError::Io(format!("chmod key dir 0700: {e}")))?;
        }
    }

    let (pk, sk) = ml_dsa_65::try_keygen()
        .map_err(|e| EvidentialError::Crypto(format!("ML-DSA-65 keygen failed: {e}")))?;
    let public_key_hex = hex::encode(pk.into_bytes());
    let private_key_hex = hex::encode(sk.into_bytes());

    let encoded = serde_json::to_string_pretty(&PersistentSigningKey {
        algorithm: KEY_FILE_ALGORITHM.to_string(),
        public_key_hex: public_key_hex.clone(),
        private_key_hex,
    })
    .map_err(|e| EvidentialError::Serialization(e.to_string()))?;

    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(key_path)
        .map_err(|e| EvidentialError::Io(format!("create key {}: {e}", key_path.display())))?;
    file.write_all(encoded.as_bytes())
        .map_err(|e| EvidentialError::Io(e.to_string()))?;
    file.sync_all()
        .map_err(|e| EvidentialError::Io(e.to_string()))?;
    std::fs::set_permissions(key_path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| EvidentialError::Io(format!("chmod key 0600: {e}")))?;

    Ok(public_key_hex)
}

/// Loads a persistent `ML-DSA-65` keypair from `key_path`, enforcing `0600`
/// POSIX permissions in fail-closed mode.
pub fn load_signing_keypair(
    key_path: &Path,
) -> Result<(String, ml_dsa_65::PrivateKey), EvidentialError> {
    let meta = std::fs::metadata(key_path)
        .map_err(|e| EvidentialError::Io(format!("stat key {}: {e}", key_path.display())))?;
    let mode = meta.permissions().mode() & 0o777;
    if mode != 0o600 {
        return Err(EvidentialError::Crypto(format!(
            "signing key {} must have mode 0600, found {:04o}",
            key_path.display(),
            mode
        )));
    }

    let raw = std::fs::read_to_string(key_path)
        .map_err(|e| EvidentialError::Io(format!("read key {}: {e}", key_path.display())))?;
    let parsed: PersistentSigningKey = serde_json::from_str(&raw)
        .map_err(|e| EvidentialError::Serialization(format!("parse key file: {e}")))?;
    if parsed.algorithm != KEY_FILE_ALGORITHM {
        return Err(EvidentialError::Crypto(format!(
            "unsupported signing key algorithm: {}",
            parsed.algorithm
        )));
    }

    let pk_bytes = hex::decode(&parsed.public_key_hex)
        .map_err(|e| EvidentialError::Crypto(format!("invalid public key hex: {e}")))?;
    let pk_arr: [u8; ml_dsa_65::PK_LEN] = pk_bytes
        .try_into()
        .map_err(|_| EvidentialError::Crypto("invalid ML-DSA-65 public key len".to_string()))?;
    let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
        .map_err(|e| EvidentialError::Crypto(format!("invalid ML-DSA-65 public key: {e}")))?;

    let sk_bytes = hex::decode(&parsed.private_key_hex)
        .map_err(|e| EvidentialError::Crypto(format!("invalid private key hex: {e}")))?;
    let sk_arr: [u8; ml_dsa_65::SK_LEN] = sk_bytes
        .try_into()
        .map_err(|_| EvidentialError::Crypto("invalid ML-DSA-65 private key len".to_string()))?;
    let sk = ml_dsa_65::PrivateKey::try_from_bytes(sk_arr)
        .map_err(|e| EvidentialError::Crypto(format!("invalid ML-DSA-65 private key: {e}")))?;

    let probe_sig = sk
        .try_sign(KEY_PROBE_MSG, ML_DSA_65_CTX)
        .map_err(|e| EvidentialError::Crypto(format!("key self-check sign failed: {e}")))?;
    if !pk.verify(KEY_PROBE_MSG, &probe_sig, ML_DSA_65_CTX) {
        return Err(EvidentialError::Crypto(
            "ML-DSA-65 keypair mismatch between public and private keys".to_string(),
        ));
    }

    Ok((parsed.public_key_hex, sk))
}

fn prepare_socket_dir(socket_path: &Path) -> Result<(), EvidentialError> {
    let parent = socket_path.parent().ok_or_else(|| {
        EvidentialError::Io(format!(
            "socket path {} must have a parent directory",
            socket_path.display()
        ))
    })?;
    if !parent.as_os_str().is_empty() {
        std::fs::create_dir_all(parent).map_err(|e| {
            EvidentialError::Io(format!("create socket dir {}: {e}", parent.display()))
        })?;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o750)).map_err(|e| {
            EvidentialError::Io(format!("chmod socket dir {} 0750: {e}", parent.display()))
        })?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn peer_uid(stream: &UnixStream) -> Result<u32, EvidentialError> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast::<libc::c_void>(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(EvidentialError::Io(format!(
            "SO_PEERCRED failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    if len as usize != std::mem::size_of::<libc::ucred>() {
        return Err(EvidentialError::Io(
            "SO_PEERCRED returned unexpected credential size".to_string(),
        ));
    }
    Ok(cred.uid)
}

struct DaemonState {
    wal_path: PathBuf,
    records: Vec<EvidentialRecord>,
    mmr: Mmr,
    public_key_hex: String,
    signing_key: ml_dsa_65::PrivateKey,
    latest_checkpoint: Option<SignedCheckpoint>,
    last_anchored_tree_size: u64,
    anchor_every: u64,
}

pub struct IsolatedEvidentialDaemon {
    state: Mutex<DaemonState>,
    anchor: Arc<dyn ExternalCheckpointAnchor>,
}

impl IsolatedEvidentialDaemon {
    pub fn open(
        wal_path: impl Into<PathBuf>,
        key_path: impl AsRef<Path>,
        anchor: Arc<dyn ExternalCheckpointAnchor>,
        anchor_every: u64,
    ) -> Result<Self, EvidentialError> {
        let wal_path = wal_path.into();
        let mut records = Vec::new();
        let mut mmr = Mmr::new();

        if wal_path.exists() {
            let file = File::open(&wal_path).map_err(|e| EvidentialError::Io(e.to_string()))?;
            for line in BufReader::new(file).lines() {
                let line = line.map_err(|e| EvidentialError::Io(e.to_string()))?;
                if line.trim().is_empty() {
                    continue;
                }
                let rec: EvidentialRecord = serde_json::from_str(&line)
                    .map_err(|e| EvidentialError::Serialization(e.to_string()))?;
                mmr.append(record_leaf_digest(&rec.mmr_leaf_bytes()));
                records.push(rec);
            }
            EvidentialRecord::verify_slice(&records)?;
        }

        let (public_key_hex, sk) = load_signing_keypair(key_path.as_ref())?;
        let latest_checkpoint = anchor.latest_checkpoint()?;
        if let Some(ref cp) = latest_checkpoint {
            cp.verify_signature(&public_key_hex)?;
        }
        let last_anchored_tree_size = latest_checkpoint
            .as_ref()
            .map(|cp| cp.tree_size)
            .unwrap_or(0);

        Ok(Self {
            state: Mutex::new(DaemonState {
                wal_path,
                records,
                mmr,
                public_key_hex,
                signing_key: sk,
                latest_checkpoint,
                last_anchored_tree_size,
                anchor_every: anchor_every.max(1),
            }),
            anchor,
        })
    }

    /// Ancora imediatamente o checkpoint mais recente caso ainda haja registros
    /// pendentes não ancorados (usado em modo de ancoragem em lote no desligamento).
    pub fn flush_checkpoint(&self) -> Result<(), EvidentialError> {
        let pending = {
            let state = self.state.lock().unwrap();
            match state.latest_checkpoint.as_ref() {
                Some(cp) if cp.tree_size > state.last_anchored_tree_size => Some(cp.clone()),
                _ => None,
            }
        };
        if let Some(cp) = pending {
            self.anchor.anchor_checkpoint(&cp)?;
            let mut state = self.state.lock().unwrap();
            state.last_anchored_tree_size = state.last_anchored_tree_size.max(cp.tree_size);
        }
        Ok(())
    }

    pub fn public_key_hex(&self) -> String {
        self.state.lock().unwrap().public_key_hex.clone()
    }

    pub fn serve_unix(
        self: &Arc<Self>,
        socket_path: &Path,
        policy: PeerCredPolicy,
        stop: Arc<AtomicBool>,
    ) -> Result<(), EvidentialError> {
        prepare_socket_dir(socket_path)?;
        if socket_path.exists() {
            let _ = std::fs::remove_file(socket_path);
        }
        let listener = UnixListener::bind(socket_path)
            .map_err(|e| EvidentialError::Io(format!("bind {}: {e}", socket_path.display())))?;
        std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o660)).map_err(
            |e| EvidentialError::Io(format!("chmod socket {} 0660: {e}", socket_path.display())),
        )?;
        listener
            .set_nonblocking(true)
            .map_err(|e| EvidentialError::Io(e.to_string()))?;

        while !stop.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let uid = match peer_uid(&stream) {
                        Ok(u) => u,
                        Err(_) => continue,
                    };
                    if !policy.allows(uid) {
                        continue;
                    }
                    let _ = stream.set_nonblocking(false);
                    let mut reader = BufReader::new(match stream.try_clone() {
                        Ok(s) => s,
                        Err(_) => continue,
                    });
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) > 0 {
                        let resp = match serde_json::from_str::<RpcRequest>(line.trim()) {
                            Ok(req) => self.handle_request(req),
                            Err(e) => RpcResponse::Err(format!("invalid request: {e}")),
                        };
                        if let Ok(mut out) = serde_json::to_string(&resp) {
                            out.push('\n');
                            let _ = stream.write_all(out.as_bytes());
                            let _ = stream.flush();
                        }
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(_) => break,
            }
        }
        let _ = self.flush_checkpoint();
        let _ = std::fs::remove_file(socket_path);
        Ok(())
    }

    fn handle_request(&self, req: RpcRequest) -> RpcResponse {
        match req {
            RpcRequest::Append { payload, timestamp } => {
                let mut state = self.state.lock().unwrap();
                let index = state.records.len() as u64;
                let prev_hash = state.records.last().map(|r| r.hash).unwrap_or(GENESIS_HASH);
                let record = EvidentialRecord::build(index, payload, timestamp, prev_hash);

                let line = match serde_json::to_string(&record) {
                    Ok(l) => l,
                    Err(e) => return RpcResponse::Err(format!("serialize error: {e}")),
                };

                // Stage leaf in MMR so we can compute root, proof, and signed checkpoint
                // BEFORE anchoring and BEFORE consolidating to WAL. Any failure restores
                // the MMR from committed `state.records` so WAL and in-memory state remain
                // strictly consistent.
                let leaf_digest = record_leaf_digest(&record.mmr_leaf_bytes());
                state.mmr.append(leaf_digest);

                let tree_size = state.mmr.leaf_count();
                let mmr_root = state.mmr.root();
                let inclusion_proof = match state.mmr.generate_proof(index as usize) {
                    Ok(p) => p,
                    Err(e) => {
                        state.mmr = rebuild_mmr(&state.records);
                        return RpcResponse::Err(format!("inclusion proof error: {e}"));
                    }
                };

                let msg =
                    SignedCheckpoint::signing_bytes(tree_size, &mmr_root, &record.hash, timestamp);
                let sig = match state.signing_key.try_sign(&msg, ML_DSA_65_CTX) {
                    Ok(s) => s,
                    Err(e) => {
                        state.mmr = rebuild_mmr(&state.records);
                        return RpcResponse::Err(format!("ML-DSA-65 sign failed: {e}"));
                    }
                };

                let checkpoint = SignedCheckpoint {
                    mmr_profile: PROFILE_ID.to_string(),
                    tree_size,
                    mmr_root_hex: hex::encode(mmr_root),
                    latest_record_hash_hex: hex::encode(record.hash),
                    timestamp,
                    public_key_hex: state.public_key_hex.clone(),
                    signature_hex: hex::encode(sig),
                };

                let should_anchor = tree_size.is_multiple_of(state.anchor_every);
                if should_anchor {
                    if let Err(e) = self.anchor.anchor_checkpoint(&checkpoint) {
                        state.mmr = rebuild_mmr(&state.records);
                        return RpcResponse::Err(format!("anchor failed: {e}"));
                    }
                    state.last_anchored_tree_size =
                        state.last_anchored_tree_size.max(checkpoint.tree_size);
                }

                if let Err(e) = append_wal_line(&state.wal_path, &line) {
                    state.mmr = rebuild_mmr(&state.records);
                    return RpcResponse::Err(format!("wal write failed: {e}"));
                }

                state.records.push(record.clone());
                state.latest_checkpoint = Some(checkpoint.clone());

                RpcResponse::Receipt(Box::new(EvidentialReceipt {
                    record,
                    tree_size,
                    mmr_profile: PROFILE_ID.to_string(),
                    mmr_root_hex: hex::encode(mmr_root),
                    leaf_digest_hex: hex::encode(leaf_digest),
                    inclusion_proof,
                    checkpoint,
                }))
            }
            RpcRequest::Len => RpcResponse::Len(self.state.lock().unwrap().records.len()),
            RpcRequest::AllRecords => {
                RpcResponse::Records(self.state.lock().unwrap().records.clone())
            }
            RpcRequest::LatestCheckpoint => {
                RpcResponse::Checkpoint(self.state.lock().unwrap().latest_checkpoint.clone())
            }
            RpcRequest::ConsistencyProof {
                first_size,
                second_size,
            } => {
                let state = self.state.lock().unwrap();
                match state
                    .mmr
                    .generate_consistency_proof_between(first_size, second_size)
                {
                    Ok(p) => RpcResponse::ConsistencyProof(p),
                    Err(e) => RpcResponse::Err(format!(
                        "cannot prove consistency {first_size} -> {second_size}: {e}"
                    )),
                }
            }
            RpcRequest::PublicKeyHex => {
                RpcResponse::PublicKeyHex(self.state.lock().unwrap().public_key_hex.clone())
            }
        }
    }
}

fn append_wal_line(path: &Path, line: &str) -> Result<(), std::io::Error> {
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)?;
    writeln!(file, "{line}")?;
    file.sync_all()?;
    Ok(())
}

#[derive(Debug, Serialize, Deserialize)]
enum RpcRequest {
    Append { payload: Vec<u8>, timestamp: u64 },
    Len,
    AllRecords,
    LatestCheckpoint,
    ConsistencyProof { first_size: u64, second_size: u64 },
    PublicKeyHex,
}

#[derive(Debug, Serialize, Deserialize)]
enum RpcResponse {
    Receipt(Box<EvidentialReceipt>),
    Len(usize),
    Records(Vec<EvidentialRecord>),
    Checkpoint(Option<SignedCheckpoint>),
    ConsistencyProof(ConsistencyProof),
    PublicKeyHex(String),
    Err(String),
}

#[derive(Debug, Clone)]
pub struct UnixEvidentialClient {
    socket_path: PathBuf,
}

impl UnixEvidentialClient {
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
        }
    }

    /// Connects to the out-of-process `arkhe-evidential-daemon` configured via
    /// `ARKHE_EVIDENTIAL_SOCKET`, returning a fail-closed client if unset.
    pub fn from_env() -> Arc<dyn EvidentialLogClient> {
        match std::env::var(ARKHE_EVIDENTIAL_SOCKET_ENV) {
            Ok(path) if !path.trim().is_empty() => Arc::new(Self::new(path)),
            _ => Arc::new(FailClosedErrorClient::new(format!(
                "{ARKHE_EVIDENTIAL_SOCKET_ENV} not set; configure out-of-process arkhe-evidential-daemon or use ::with_evidential_client"
            ))),
        }
    }

    fn rpc(&self, req: RpcRequest) -> Result<RpcResponse, EvidentialError> {
        let mut stream = UnixStream::connect(&self.socket_path).map_err(|e| {
            EvidentialError::Unavailable(format!(
                "cannot connect to evidential daemon at {}: {e}",
                self.socket_path.display()
            ))
        })?;
        let mut encoded = serde_json::to_string(&req)
            .map_err(|e| EvidentialError::Serialization(e.to_string()))?;
        encoded.push('\n');
        stream
            .write_all(encoded.as_bytes())
            .map_err(|e| EvidentialError::Unavailable(e.to_string()))?;
        stream
            .flush()
            .map_err(|e| EvidentialError::Unavailable(e.to_string()))?;

        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| EvidentialError::Unavailable(e.to_string()))?;
        if n == 0 {
            return Err(EvidentialError::Unavailable(
                "daemon closed connection".to_string(),
            ));
        }
        serde_json::from_str(line.trim()).map_err(|e| EvidentialError::Serialization(e.to_string()))
    }
}

impl EvidentialLogClient for UnixEvidentialClient {
    fn append(
        &self,
        payload: Vec<u8>,
        timestamp: u64,
    ) -> Result<EvidentialReceipt, EvidentialError> {
        match self.rpc(RpcRequest::Append { payload, timestamp })? {
            RpcResponse::Receipt(r) => Ok(*r),
            RpcResponse::Err(e) => Err(EvidentialError::Rejected(e)),
            _ => Err(EvidentialError::Rejected("unexpected response".to_string())),
        }
    }

    fn len(&self) -> Result<usize, EvidentialError> {
        match self.rpc(RpcRequest::Len)? {
            RpcResponse::Len(n) => Ok(n),
            RpcResponse::Err(e) => Err(EvidentialError::Rejected(e)),
            _ => Err(EvidentialError::Rejected("unexpected response".to_string())),
        }
    }

    fn all_records(&self) -> Result<Vec<EvidentialRecord>, EvidentialError> {
        match self.rpc(RpcRequest::AllRecords)? {
            RpcResponse::Records(r) => Ok(r),
            RpcResponse::Err(e) => Err(EvidentialError::Rejected(e)),
            _ => Err(EvidentialError::Rejected("unexpected response".to_string())),
        }
    }

    fn latest_checkpoint(&self) -> Result<Option<SignedCheckpoint>, EvidentialError> {
        match self.rpc(RpcRequest::LatestCheckpoint)? {
            RpcResponse::Checkpoint(c) => Ok(c),
            RpcResponse::Err(e) => Err(EvidentialError::Rejected(e)),
            _ => Err(EvidentialError::Rejected("unexpected response".to_string())),
        }
    }

    fn consistency_proof(
        &self,
        first_size: u64,
        second_size: u64,
    ) -> Result<ConsistencyProof, EvidentialError> {
        match self.rpc(RpcRequest::ConsistencyProof {
            first_size,
            second_size,
        })? {
            RpcResponse::ConsistencyProof(p) => Ok(p),
            RpcResponse::Err(e) => Err(EvidentialError::Rejected(e)),
            _ => Err(EvidentialError::Rejected("unexpected response".to_string())),
        }
    }

    fn public_key_hex(&self) -> Result<String, EvidentialError> {
        match self.rpc(RpcRequest::PublicKeyHex)? {
            RpcResponse::PublicKeyHex(pk) => Ok(pk),
            RpcResponse::Err(e) => Err(EvidentialError::Rejected(e)),
            _ => Err(EvidentialError::Rejected("unexpected response".to_string())),
        }
    }
}

#[cfg(any(test, feature = "ephemeral-dev"))]
static EPHEMERAL_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

#[cfg(any(test, feature = "ephemeral-dev"))]
struct EphemeralDir {
    path: PathBuf,
}

#[cfg(any(test, feature = "ephemeral-dev"))]
impl EphemeralDir {
    fn create() -> Result<Self, EvidentialError> {
        let seq = EPHEMERAL_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("arkhe-evidential-{pid}-{nanos}-{seq}"));
        std::fs::create_dir_all(&path).map_err(|e| EvidentialError::Io(e.to_string()))?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(any(test, feature = "ephemeral-dev"))]
impl Drop for EphemeralDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

pub struct IsolatedDaemonHandle {
    socket_path: PathBuf,
    stop: Arc<AtomicBool>,
    daemon: Arc<IsolatedEvidentialDaemon>,
    join_handle: Mutex<Option<JoinHandle<()>>>,
    #[cfg(any(test, feature = "ephemeral-dev"))]
    _temp_dir: Option<EphemeralDir>,
}

impl IsolatedDaemonHandle {
    pub fn client(&self) -> UnixEvidentialClient {
        UnixEvidentialClient::new(self.socket_path.clone())
    }

    /// Ancora imediatamente qualquer checkpoint pendente ainda não persistido na âncora externa.
    pub fn flush_checkpoint(&self) -> Result<(), EvidentialError> {
        self.daemon.flush_checkpoint()
    }

    /// Encerra o daemon isolado, aguarda a conclusão de requisições em voo e ancora
    /// o checkpoint mais recente antes de sair (garantindo flush em `anchor_every > 1`).
    pub fn shutdown(&self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = UnixStream::connect(&self.socket_path);
        if let Some(jh) = self.join_handle.lock().unwrap().take() {
            let _ = jh.join();
        }
        let _ = self.daemon.flush_checkpoint();
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

impl Drop for IsolatedDaemonHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

pub fn spawn_isolated_daemon(
    wal_path: PathBuf,
    key_path: PathBuf,
    socket_path: PathBuf,
    anchor: Arc<dyn ExternalCheckpointAnchor>,
    anchor_every: u64,
    policy: PeerCredPolicy,
) -> Result<IsolatedDaemonHandle, EvidentialError> {
    let daemon = Arc::new(IsolatedEvidentialDaemon::open(
        wal_path,
        &key_path,
        anchor,
        anchor_every,
    )?);
    prepare_socket_dir(&socket_path)?;
    if socket_path.exists() {
        let _ = std::fs::remove_file(&socket_path);
    }
    let listener = UnixListener::bind(&socket_path)
        .map_err(|e| EvidentialError::Io(format!("bind {}: {e}", socket_path.display())))?;
    std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o660)).map_err(
        |e| EvidentialError::Io(format!("chmod socket {} 0660: {e}", socket_path.display())),
    )?;
    listener
        .set_nonblocking(true)
        .map_err(|e| EvidentialError::Io(e.to_string()))?;

    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let sock_bg = socket_path.clone();
    let daemon_bg = Arc::clone(&daemon);

    let join_handle = std::thread::Builder::new()
        .name("arkhe-qagi-evidential-daemon".to_string())
        .spawn(move || {
            while !stop_bg.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let uid = match peer_uid(&stream) {
                            Ok(u) => u,
                            Err(_) => continue,
                        };
                        if !policy.allows(uid) {
                            continue;
                        }
                        let _ = stream.set_nonblocking(false);
                        let mut reader = BufReader::new(match stream.try_clone() {
                            Ok(s) => s,
                            Err(_) => continue,
                        });
                        let mut line = String::new();
                        if reader.read_line(&mut line).unwrap_or(0) > 0 {
                            let resp = match serde_json::from_str::<RpcRequest>(line.trim()) {
                                Ok(req) => daemon_bg.handle_request(req),
                                Err(e) => RpcResponse::Err(format!("invalid request: {e}")),
                            };
                            if let Ok(mut out) = serde_json::to_string(&resp) {
                                out.push('\n');
                                let _ = stream.write_all(out.as_bytes());
                                let _ = stream.flush();
                            }
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
            let _ = std::fs::remove_file(&sock_bg);
        })
        .map_err(|e| EvidentialError::Io(format!("spawn daemon thread: {e}")))?;

    Ok(IsolatedDaemonHandle {
        socket_path,
        stop,
        daemon,
        join_handle: Mutex::new(Some(join_handle)),
        #[cfg(any(test, feature = "ephemeral-dev"))]
        _temp_dir: None,
    })
}

#[cfg(any(test, feature = "ephemeral-dev"))]
pub fn spawn_ephemeral_isolated_client() -> Result<Arc<dyn EvidentialLogClient>, EvidentialError> {
    spawn_ephemeral_isolated_client_with_policy(AnchorPolicy::default())
}

#[cfg(any(test, feature = "ephemeral-dev"))]
pub fn spawn_ephemeral_isolated_client_with_policy(
    policy: AnchorPolicy,
) -> Result<Arc<dyn EvidentialLogClient>, EvidentialError> {
    let dir = EphemeralDir::create()?;
    let wal_path = dir.path().join("evidential.wal.jsonl");
    let key_path = dir.path().join("ml-dsa-65.key.json");
    let anchor_path = dir.path().join("anchor.jsonl");
    let socket_path = dir.path().join("run").join("evidential.sock");
    let pinned_pk = generate_and_save_keypair(&key_path)?;
    let anchor: Arc<dyn ExternalCheckpointAnchor> =
        Arc::new(FileCheckpointAnchor::new(anchor_path, pinned_pk));
    let mut handle = spawn_isolated_daemon(
        wal_path,
        key_path,
        socket_path,
        anchor,
        policy.anchor_every(),
        PeerCredPolicy::current_uid(),
    )?;
    handle._temp_dir = Some(dir);
    let inner = handle.client();
    Ok(Arc::new(ManagedUnixClient {
        inner,
        _handle: handle,
    }))
}

#[cfg(any(test, feature = "ephemeral-dev"))]
struct ManagedUnixClient {
    inner: UnixEvidentialClient,
    _handle: IsolatedDaemonHandle,
}

#[cfg(any(test, feature = "ephemeral-dev"))]
impl EvidentialLogClient for ManagedUnixClient {
    fn append(
        &self,
        payload: Vec<u8>,
        timestamp: u64,
    ) -> Result<EvidentialReceipt, EvidentialError> {
        self.inner.append(payload, timestamp)
    }
    fn len(&self) -> Result<usize, EvidentialError> {
        self.inner.len()
    }
    fn all_records(&self) -> Result<Vec<EvidentialRecord>, EvidentialError> {
        self.inner.all_records()
    }
    fn latest_checkpoint(&self) -> Result<Option<SignedCheckpoint>, EvidentialError> {
        self.inner.latest_checkpoint()
    }
    fn consistency_proof(
        &self,
        first_size: u64,
        second_size: u64,
    ) -> Result<ConsistencyProof, EvidentialError> {
        self.inner.consistency_proof(first_size, second_size)
    }
    fn public_key_hex(&self) -> Result<String, EvidentialError> {
        self.inner.public_key_hex()
    }
}

pub fn current_unix_timestamp() -> Result<u64, EvidentialError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|e| EvidentialError::Io(format!("system clock before UNIX_EPOCH: {e}")))
}

fn rebuild_mmr(records: &[EvidentialRecord]) -> Mmr {
    let mut mmr = Mmr::new();
    for rec in records {
        mmr.append(record_leaf_digest(&rec.mmr_leaf_bytes()));
    }
    mmr
}

pub fn verify_records_against_anchor(
    records: &[EvidentialRecord],
    anchored: &SignedCheckpoint,
    consistency_proof: Option<&ConsistencyProof>,
    pinned_public_key_hex: &str,
) -> Result<(), EvidentialError> {
    anchored.verify_signature(pinned_public_key_hex)?;
    EvidentialRecord::verify_slice(records)?;

    let current_size = records.len() as u64;
    if current_size < anchored.tree_size {
        return Err(EvidentialError::AnchorMismatch(format!(
            "log truncated/dropped records: {} < {}",
            current_size, anchored.tree_size
        )));
    }

    let mut mmr = Mmr::new();
    for rec in records {
        mmr.append(record_leaf_digest(&rec.mmr_leaf_bytes()));
    }

    let anchored_root = decode_32(&anchored.mmr_root_hex)?;
    match anchored.mmr_profile.as_str() {
        PROFILE_ID => {
            let prefix_root = mmr.root_at(anchored.tree_size).map_err(|e| {
                EvidentialError::AnchorMismatch(format!("MMR prefix root error: {e}"))
            })?;
            if prefix_root != anchored_root {
                return Err(EvidentialError::AnchorMismatch(
                    "prefix MMR root disagrees with externally anchored checkpoint".to_string(),
                ));
            }
        }
        LEGACY_MMR_PROFILE_V1 => {
            let peaks = mmr.peaks_at(anchored.tree_size).map_err(|e| {
                EvidentialError::AnchorMismatch(format!("MMR prefix peaks error: {e}"))
            })?;
            #[allow(deprecated)]
            let legacy_root = legacy_v1_bag_peaks(anchored.tree_size, &peaks);
            if legacy_root != anchored_root {
                return Err(EvidentialError::AnchorMismatch(
                    "legacy arkhe-mmr/root/v1 prefix root disagrees with externally anchored checkpoint"
                        .to_string(),
                ));
            }
            if consistency_proof.is_some() {
                return Err(EvidentialError::AnchorMismatch(
                    "AKG-MMR-v2 consistency proof cannot be applied to legacy arkhe-mmr/root/v1 checkpoint"
                        .to_string(),
                ));
            }
        }
        other => {
            return Err(EvidentialError::AnchorMismatch(format!(
                "unsupported checkpoint mmr_profile: {other}"
            )));
        }
    }

    if anchored.tree_size > 0 {
        let anchored_record = &records[(anchored.tree_size - 1) as usize];
        let expected_hash = decode_32(&anchored.latest_record_hash_hex)?;
        if anchored_record.hash != expected_hash {
            return Err(EvidentialError::AnchorMismatch(
                "record hash at anchored tree_size disagrees with checkpoint".to_string(),
            ));
        }
    }

    if let Some(proof) = consistency_proof {
        if proof.old_size != anchored.tree_size || proof.new_size != current_size {
            return Err(EvidentialError::AnchorMismatch(format!(
                "MMR consistency proof range mismatch: expected {} -> {}, got {} -> {}",
                anchored.tree_size, current_size, proof.old_size, proof.new_size
            )));
        }
        let current_root = mmr.root();
        verify_consistency_proof_checked(&anchored_root, &current_root, proof).map_err(|e| {
            EvidentialError::AnchorMismatch(format!("MMR consistency proof failed: {e}"))
        })?;
    }

    Ok(())
}

fn decode_32(hex_str: &str) -> Result<[u8; 32], EvidentialError> {
    let bytes =
        hex::decode(hex_str).map_err(|e| EvidentialError::Crypto(format!("invalid hex: {e}")))?;
    bytes
        .try_into()
        .map_err(|_| EvidentialError::Crypto("expected 32-byte digest".to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn sign_legacy_v2_checkpoint(
        sk: &ml_dsa_65::PrivateKey,
        pk_hex: &str,
        records: &[EvidentialRecord],
        timestamp: u64,
    ) -> SignedCheckpoint {
        let mut mmr = Mmr::new();
        for rec in records {
            mmr.append(record_leaf_digest(&rec.mmr_leaf_bytes()));
        }
        let tree_size = records.len() as u64;
        let peaks = mmr.peaks();
        #[allow(deprecated)]
        let legacy_root = legacy_v1_bag_peaks(tree_size, &peaks);
        let latest_hash = records.last().map(|r| r.hash).unwrap_or(GENESIS_HASH);
        let msg = SignedCheckpoint::signing_bytes_for_profile(
            LEGACY_MMR_PROFILE_V1,
            tree_size,
            &legacy_root,
            &latest_hash,
            timestamp,
        )
        .expect("legacy signing bytes");
        let sig = sk.try_sign(&msg, ML_DSA_65_CTX).expect("sign legacy");
        SignedCheckpoint {
            mmr_profile: LEGACY_MMR_PROFILE_V1.to_string(),
            tree_size,
            mmr_root_hex: hex::encode(legacy_root),
            latest_record_hash_hex: hex::encode(latest_hash),
            timestamp,
            public_key_hex: pk_hex.to_string(),
            signature_hex: hex::encode(sig),
        }
    }

    fn sign_v3_checkpoint(
        sk: &ml_dsa_65::PrivateKey,
        pk_hex: &str,
        records: &[EvidentialRecord],
        timestamp: u64,
    ) -> SignedCheckpoint {
        let mut mmr = Mmr::new();
        for rec in records {
            mmr.append(record_leaf_digest(&rec.mmr_leaf_bytes()));
        }
        let tree_size = records.len() as u64;
        let root = mmr.root();
        let latest_hash = records.last().map(|r| r.hash).unwrap_or(GENESIS_HASH);
        let msg = SignedCheckpoint::signing_bytes(tree_size, &root, &latest_hash, timestamp);
        let sig = sk.try_sign(&msg, ML_DSA_65_CTX).expect("sign v3");
        SignedCheckpoint {
            mmr_profile: PROFILE_ID.to_string(),
            tree_size,
            mmr_root_hex: hex::encode(root),
            latest_record_hash_hex: hex::encode(latest_hash),
            timestamp,
            public_key_hex: pk_hex.to_string(),
            signature_hex: hex::encode(sig),
        }
    }

    fn make_signed_checkpoint(
        pk: &ml_dsa_65::PublicKey,
        sk: &ml_dsa_65::PrivateKey,
        tree_size: u64,
        root_byte: u8,
        timestamp: u64,
    ) -> SignedCheckpoint {
        let mmr_root = [root_byte; 32];
        let latest_hash = [root_byte.wrapping_add(1); 32];
        let msg = SignedCheckpoint::signing_bytes(tree_size, &mmr_root, &latest_hash, timestamp);
        let sig = sk.try_sign(&msg, ML_DSA_65_CTX).expect("sign checkpoint");
        SignedCheckpoint {
            mmr_profile: PROFILE_ID.to_string(),
            tree_size,
            mmr_root_hex: hex::encode(mmr_root),
            latest_record_hash_hex: hex::encode(latest_hash),
            timestamp,
            public_key_hex: hex::encode(pk.clone().into_bytes()),
            signature_hex: hex::encode(sig),
        }
    }

    #[test]
    fn migration_validates_legacy_v2_and_akg_mmr_v2_and_rejects_cross_profile_substitution() {
        let mut records = Vec::new();
        let mut prev = GENESIS_HASH;
        for i in 0..5u64 {
            let rec =
                EvidentialRecord::build(i, format!("audit-event-{i}").into_bytes(), 100 + i, prev);
            prev = rec.hash;
            records.push(rec);
        }

        let (pk, sk) = ml_dsa_65::try_keygen().expect("keygen");
        let pk_hex = hex::encode(pk.into_bytes());

        // Legacy v2-pqc checkpoint at prefix size 3
        let legacy_cp = sign_legacy_v2_checkpoint(&sk, &pk_hex, &records[..3], 102);
        // Simulate deserialization of a legacy JSONL line without the `mmr_profile` field
        let mut legacy_json: serde_json::Value = serde_json::to_value(&legacy_cp).unwrap();
        legacy_json.as_object_mut().unwrap().remove("mmr_profile");
        let deserialized_legacy: SignedCheckpoint = serde_json::from_value(legacy_json).unwrap();
        assert_eq!(deserialized_legacy.mmr_profile, LEGACY_MMR_PROFILE_V1);

        // New AKG-MMR-v2 checkpoint at prefix size 3
        let v3_cp = sign_v3_checkpoint(&sk, &pk_hex, &records[..3], 102);
        assert_eq!(v3_cp.mmr_profile, PROFILE_ID);
        assert_ne!(
            deserialized_legacy.mmr_root_hex, v3_cp.mmr_root_hex,
            "legacy v1 and AKG-MMR-v2 must produce distinct roots for multi-peak trees"
        );

        // Both valid checkpoints verify against the 5-record log
        verify_records_against_anchor(&records, &deserialized_legacy, None, &pk_hex)
            .expect("legacy v2-pqc checkpoint must verify");
        let mut mmr = Mmr::new();
        for rec in &records {
            mmr.append(record_leaf_digest(&rec.mmr_leaf_bytes()));
        }
        let cons = mmr.generate_consistency_proof_between(3, 5).unwrap();
        verify_records_against_anchor(&records, &v3_cp, Some(&cons), &pk_hex)
            .expect("AKG-MMR-v2 checkpoint with consistency proof must verify");

        // Cross-profile substitution 1: relabeling legacy checkpoint as AKG-MMR-v2 must fail
        let mut forged_v3 = deserialized_legacy.clone();
        forged_v3.mmr_profile = PROFILE_ID.to_string();
        assert!(
            verify_records_against_anchor(&records, &forged_v3, None, &pk_hex).is_err(),
            "relabeled legacy checkpoint must fail domain-separated signature check"
        );

        // Cross-profile substitution 2: relabeling AKG-MMR-v2 checkpoint as legacy must fail
        let mut forged_legacy = v3_cp.clone();
        forged_legacy.mmr_profile = LEGACY_MMR_PROFILE_V1.to_string();
        assert!(
            verify_records_against_anchor(&records, &forged_legacy, None, &pk_hex).is_err(),
            "relabeled AKG-MMR-v2 checkpoint must fail domain-separated signature check"
        );

        // Cross-profile substitution 3: attaching AKG-MMR-v2 consistency proof to legacy checkpoint must fail
        assert!(
            verify_records_against_anchor(&records, &deserialized_legacy, Some(&cons), &pk_hex)
                .is_err(),
            "AKG-MMR-v2 consistency proof must be rejected on legacy v1 checkpoint"
        );
    }

    #[test]
    fn file_checkpoint_anchor_cold_start_handles_missing_empty_and_whitespace_files() {
        let dir = EphemeralDir::create().unwrap();
        let (pk, _) = ml_dsa_65::try_keygen().unwrap();
        let pk_hex = hex::encode(pk.into_bytes());

        // Missing file
        let missing = dir.path().join("missing.jsonl");
        let anchor_missing = FileCheckpointAnchor::new(&missing, &pk_hex);
        assert_eq!(anchor_missing.latest_checkpoint().unwrap(), None);

        // Empty file
        let empty = dir.path().join("empty.jsonl");
        File::create(&empty).unwrap();
        let anchor_empty = FileCheckpointAnchor::new(&empty, &pk_hex);
        assert_eq!(anchor_empty.latest_checkpoint().unwrap(), None);

        // Whitespace-only file
        let ws = dir.path().join("ws.jsonl");
        std::fs::write(&ws, "\n  \r\n\t\n").unwrap();
        let anchor_ws = FileCheckpointAnchor::new(&ws, &pk_hex);
        assert_eq!(anchor_ws.latest_checkpoint().unwrap(), None);
    }

    #[test]
    fn file_checkpoint_anchor_cold_start_handles_single_multi_blank_and_small_chunks() {
        let (pk, sk) = ml_dsa_65::try_keygen().unwrap();
        let pk_hex = hex::encode(pk.clone().into_bytes());
        let cp1 = make_signed_checkpoint(&pk, &sk, 1, 0x11, 100);
        let cp2 = make_signed_checkpoint(&pk, &sk, 2, 0x22, 200);
        let cp3 = make_signed_checkpoint(&pk, &sk, 3, 0x33, 300);
        let line1 = serde_json::to_string(&cp1).unwrap();
        let line2 = serde_json::to_string(&cp2).unwrap();
        let line3 = serde_json::to_string(&cp3).unwrap();

        let dir = EphemeralDir::create().unwrap();

        // Single-record file without leading or trailing newline
        let single_no_nl = dir.path().join("single_no_nl.jsonl");
        std::fs::write(&single_no_nl, &line1).unwrap();
        let anchor = FileCheckpointAnchor::new(&single_no_nl, &pk_hex);
        assert_eq!(anchor.latest_checkpoint().unwrap().as_ref(), Some(&cp1));
        // Force multi-chunk backward scan on a line much longer than the chunk size (64 bytes)
        assert_eq!(
            FileCheckpointAnchor::read_last_checkpoint_with_chunk_size(&single_no_nl, 64)
                .unwrap()
                .as_ref(),
            Some(&cp1)
        );

        // Multi-record file with trailing blank lines
        let multi = dir.path().join("multi.jsonl");
        std::fs::write(&multi, format!("{line1}\n{line2}\n{line3}\n\n   \r\n")).unwrap();
        let anchor_multi = FileCheckpointAnchor::new(&multi, &pk_hex);
        assert_eq!(
            anchor_multi.latest_checkpoint().unwrap().as_ref(),
            Some(&cp3)
        );
        assert_eq!(
            FileCheckpointAnchor::read_last_checkpoint_with_chunk_size(&multi, 64)
                .unwrap()
                .as_ref(),
            Some(&cp3)
        );
    }

    #[test]
    fn file_checkpoint_anchor_rejects_regression_and_equivocation_warm_and_cold() {
        let (pk, sk) = ml_dsa_65::try_keygen().unwrap();
        let pk_hex = hex::encode(pk.clone().into_bytes());
        let dir = EphemeralDir::create().unwrap();
        let path = dir.path().join("anchor.jsonl");

        let cp1 = make_signed_checkpoint(&pk, &sk, 1, 0x10, 100);
        let cp2 = make_signed_checkpoint(&pk, &sk, 2, 0x20, 200);
        let cp2_equiv = make_signed_checkpoint(&pk, &sk, 2, 0x21, 201);
        let cp1_regress = make_signed_checkpoint(&pk, &sk, 1, 0x10, 202);

        let anchor = FileCheckpointAnchor::new(&path, &pk_hex);
        anchor.anchor_checkpoint(&cp1).unwrap();
        anchor.anchor_checkpoint(&cp2).unwrap();

        // Warm checks
        assert!(matches!(
            anchor.anchor_checkpoint(&cp1_regress),
            Err(EvidentialError::AnchorMismatch(_))
        ));
        assert!(matches!(
            anchor.anchor_checkpoint(&cp2_equiv),
            Err(EvidentialError::AnchorMismatch(_))
        ));
        assert_eq!(anchor.latest_checkpoint().unwrap().as_ref(), Some(&cp2));

        // Cold-start restart on the same file
        let restarted = FileCheckpointAnchor::new(&path, &pk_hex);
        assert!(matches!(
            restarted.anchor_checkpoint(&cp1_regress),
            Err(EvidentialError::AnchorMismatch(_))
        ));
        assert!(matches!(
            restarted.anchor_checkpoint(&cp2_equiv),
            Err(EvidentialError::AnchorMismatch(_))
        ));
        let cp3 = make_signed_checkpoint(&pk, &sk, 3, 0x30, 300);
        restarted.anchor_checkpoint(&cp3).unwrap();
        assert_eq!(restarted.latest_checkpoint().unwrap().as_ref(), Some(&cp3));
    }

    #[test]
    fn file_checkpoint_anchor_does_not_scan_historical_lines_on_cold_start_or_append() {
        let (pk, sk) = ml_dsa_65::try_keygen().unwrap();
        let pk_hex = hex::encode(pk.clone().into_bytes());
        let dir = EphemeralDir::create().unwrap();
        let path = dir.path().join("anchor_corrupt_prefix.jsonl");

        let cp5 = make_signed_checkpoint(&pk, &sk, 5, 0x55, 500);
        let cp6 = make_signed_checkpoint(&pk, &sk, 6, 0x66, 600);
        let valid_tail = serde_json::to_string(&cp5).unwrap();

        // Prefix contains deliberately unparseable historical lines; an implementation that
        // scans from line 1 would fail with a serialization error.
        let padding = "NOT_VALID_JSON_HISTORICAL_LINE\n".repeat(1024);
        std::fs::write(&path, format!("{padding}{valid_tail}\n")).unwrap();

        let anchor = FileCheckpointAnchor::new(&path, &pk_hex);
        assert_eq!(anchor.latest_checkpoint().unwrap().as_ref(), Some(&cp5));
        anchor.anchor_checkpoint(&cp6).unwrap();
        assert_eq!(anchor.latest_checkpoint().unwrap().as_ref(), Some(&cp6));
    }

    #[test]
    fn file_checkpoint_anchor_keeps_cache_consistent_when_write_fails() {
        let (pk, sk) = ml_dsa_65::try_keygen().unwrap();
        let pk_hex = hex::encode(pk.clone().into_bytes());
        let dir = EphemeralDir::create().unwrap();
        let path = dir.path().join("anchor.jsonl");

        let cp1 = make_signed_checkpoint(&pk, &sk, 1, 0x01, 100);
        let cp2 = make_signed_checkpoint(&pk, &sk, 2, 0x02, 200);

        let anchor = FileCheckpointAnchor::new(&path, &pk_hex);
        anchor.anchor_checkpoint(&cp1).unwrap();
        assert_eq!(anchor.latest_checkpoint().unwrap().as_ref(), Some(&cp1));

        // Replace the file with a directory so OpenOptions::open fails deterministically
        // even when running as root.
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();

        let err = anchor.anchor_checkpoint(&cp2);
        assert!(matches!(err, Err(EvidentialError::Io(_))));
        // Cache must still hold cp1, not cp2.
        assert_eq!(anchor.latest_checkpoint().unwrap().as_ref(), Some(&cp1));
    }

    #[test]
    fn isolated_daemon_akg_mmr_v2_receipts_and_tamper_truncation_genesis_detection() {
        let dir = EphemeralDir::create().expect("ephemeral dir");
        let wal_path = dir.path().join("evidential.wal.jsonl");
        let key_path = dir.path().join("ml-dsa-65.key.json");
        let anchor_path = dir.path().join("anchor.jsonl");
        let socket_path = dir.path().join("run").join("evidential.sock");
        let pinned_pk = generate_and_save_keypair(&key_path).expect("generate keypair");

        let anchor: Arc<dyn ExternalCheckpointAnchor> =
            Arc::new(FileCheckpointAnchor::new(&anchor_path, &pinned_pk));
        let handle = spawn_isolated_daemon(
            wal_path,
            key_path,
            socket_path,
            Arc::clone(&anchor),
            1,
            PeerCredPolicy::current_uid(),
        )
        .expect("spawn daemon");
        let client = handle.client();

        let mut receipts = Vec::new();
        for i in 0..5u64 {
            let receipt = client
                .append(format!("event-{i}").into_bytes(), 1_000 + i)
                .expect("append");
            assert_eq!(receipt.mmr_profile, PROFILE_ID);
            assert_eq!(receipt.checkpoint.mmr_profile, PROFILE_ID);
            assert_eq!(receipt.inclusion_proof.profile, PROFILE_ID);
            receipt
                .verify_inclusion()
                .expect("AKG-MMR-v2 inclusion proof must verify");
            receipts.push(receipt);
        }

        let records = client.all_records().expect("all_records");
        assert_eq!(records.len(), 5);
        let anchored = anchor
            .latest_checkpoint()
            .expect("latest")
            .expect("checkpoint exists");
        assert_eq!(anchored.tree_size, 5);
        assert_eq!(anchored.mmr_profile, PROFILE_ID);

        let proof = client.consistency_proof(3, 5).expect("consistency 3->5");
        verify_records_against_anchor(&records, &receipts[2].checkpoint, Some(&proof), &pinned_pk)
            .expect("historical prefix checkpoint + consistency proof must verify");
        verify_records_against_anchor(&records, &anchored, None, &pinned_pk)
            .expect("latest anchored checkpoint must verify");

        // 1. Tamper detection
        let mut tampered = records.clone();
        tampered[2].payload.push(0xAA);
        assert!(verify_records_against_anchor(&tampered, &anchored, None, &pinned_pk).is_err());

        // 2. Truncation detection
        assert!(verify_records_against_anchor(&records[..4], &anchored, None, &pinned_pk).is_err());

        // 3. Genesis rewrite detection
        let mut forged = Vec::new();
        let mut prev = GENESIS_HASH;
        for i in 0..5u64 {
            let rec =
                EvidentialRecord::build(i, format!("forged-{i}").into_bytes(), 2_000 + i, prev);
            prev = rec.hash;
            forged.push(rec);
        }
        EvidentialRecord::verify_slice(&forged).expect("forged chain internally consistent");
        assert!(verify_records_against_anchor(&forged, &anchored, None, &pinned_pk).is_err());

        handle.shutdown();
    }

    #[test]
    fn batched_anchoring_flushes_final_checkpoint_on_shutdown() {
        let dir = EphemeralDir::create().expect("ephemeral dir");
        let wal_path = dir.path().join("evidential.wal.jsonl");
        let key_path = dir.path().join("ml-dsa-65.key.json");
        let anchor_path = dir.path().join("anchor.jsonl");
        let socket_path = dir.path().join("run").join("evidential.sock");
        let pinned_pk = generate_and_save_keypair(&key_path).expect("generate keypair");

        let anchor: Arc<dyn ExternalCheckpointAnchor> =
            Arc::new(FileCheckpointAnchor::new(&anchor_path, &pinned_pk));
        let policy = AnchorPolicy::every(5);
        let handle = spawn_isolated_daemon(
            wal_path,
            key_path,
            socket_path,
            Arc::clone(&anchor),
            policy.anchor_every(),
            PeerCredPolicy::current_uid(),
        )
        .expect("spawn batched daemon");
        let client = handle.client();

        // Append 7 records with anchor_every = 5 -> tree_size=5 anchored inline, 6..7 pending
        for i in 0..7u64 {
            client
                .append(format!("batched-event-{i}").into_bytes(), 500 + i)
                .expect("append");
        }

        let before_shutdown = anchor
            .latest_checkpoint()
            .expect("read anchor")
            .expect("checkpoint at 5 must exist");
        assert_eq!(before_shutdown.tree_size, 5);

        let records = client.all_records().expect("all_records");
        assert_eq!(records.len(), 7);

        // Shutdown must flush the unanchored checkpoint at tree_size = 7
        handle.shutdown();

        let after_shutdown = anchor
            .latest_checkpoint()
            .expect("read anchor after shutdown")
            .expect("flushed checkpoint must exist");
        assert_eq!(after_shutdown.tree_size, 7);
        assert_eq!(after_shutdown.mmr_profile, PROFILE_ID);

        // Verify a fresh FileCheckpointAnchor reads the flushed tail via backward tail-seek
        let fresh_anchor = FileCheckpointAnchor::new(&anchor_path, &pinned_pk);
        let reloaded = fresh_anchor
            .latest_checkpoint()
            .expect("reload tail")
            .expect("reloaded checkpoint");
        assert_eq!(reloaded, after_shutdown);
        verify_records_against_anchor(&records, &reloaded, None, &pinned_pk)
            .expect("flushed checkpoint must verify all 7 records");
    }

    #[test]
    fn file_checkpoint_anchor_tail_seek_handles_multichunk_trailing_blank_lines_and_equivocation() {
        let dir = EphemeralDir::create().expect("ephemeral dir");
        let anchor_path = dir.path().join("anchor.jsonl");
        let (pk, sk) = ml_dsa_65::try_keygen().expect("keygen");
        let pk_hex = hex::encode(pk.into_bytes());

        let anchor = FileCheckpointAnchor::new(&anchor_path, &pk_hex);
        let mut records = Vec::new();
        let mut prev = GENESIS_HASH;
        let mut cps = Vec::new();
        // 4 checkpoints * ~11 KiB = ~44 KiB (> 2x 16 KiB tail chunk)
        for i in 0..4u64 {
            let rec = EvidentialRecord::build(i, format!("rec-{i}").into_bytes(), 10 + i, prev);
            prev = rec.hash;
            records.push(rec);
            let cp = sign_v3_checkpoint(&sk, &pk_hex, &records, 10 + i);
            anchor.anchor_checkpoint(&cp).expect("anchor");
            cps.push(cp);
        }

        // Append trailing blank lines to ensure tail-seek skips whitespace
        {
            let mut f = OpenOptions::new().append(true).open(&anchor_path).unwrap();
            writeln!(f, "\n   \n").unwrap();
            f.sync_all().unwrap();
        }

        let fresh = FileCheckpointAnchor::new(&anchor_path, &pk_hex);
        assert_eq!(fresh.latest_checkpoint().unwrap(), Some(cps[3].clone()));

        // Regression must be rejected
        assert!(fresh.anchor_checkpoint(&cps[1]).is_err());

        // Equivocation at same tree_size with different root must be rejected
        let mut alt_records = records.clone();
        alt_records[3] = EvidentialRecord::build(3, b"equivocated".to_vec(), 99, records[2].hash);
        let equivocated = sign_v3_checkpoint(&sk, &pk_hex, &alt_records, 99);
        assert!(fresh.anchor_checkpoint(&equivocated).is_err());
    }

    #[test]
    fn isolated_daemon_restart_and_offline_verification_succeed() {
        let dir = EphemeralDir::create().unwrap();
        let wal_path = dir.path().join("evidential.wal.jsonl");
        let key_path = dir.path().join("ml-dsa-65.key.json");
        let anchor_path = dir.path().join("anchor.jsonl");
        let socket_path = dir.path().join("run").join("evidential.sock");
        let pinned_pk = generate_and_save_keypair(&key_path).expect("generate keypair");

        let anchor: Arc<dyn ExternalCheckpointAnchor> =
            Arc::new(FileCheckpointAnchor::new(&anchor_path, &pinned_pk));
        let handle = spawn_isolated_daemon(
            wal_path.clone(),
            key_path.clone(),
            socket_path.clone(),
            anchor.clone(),
            1,
            PeerCredPolicy::current_uid(),
        )
        .unwrap();
        let client = handle.client();

        for i in 0u64..8 {
            let receipt = client
                .append(format!("event-{i}").into_bytes(), 1_000 + i)
                .unwrap();
            assert_eq!(receipt.tree_size, i + 1);
            assert_eq!(receipt.mmr_profile, PROFILE_ID);
            let leaf_digest = decode_32(&receipt.leaf_digest_hex).unwrap();
            let root = decode_32(&receipt.mmr_root_hex).unwrap();
            assert!(
                verify_inclusion_proof_checked(&leaf_digest, &receipt.inclusion_proof, &root,)
                    .is_ok()
            );
        }
        let anchored_at_8 = anchor.latest_checkpoint().unwrap().unwrap();
        handle.shutdown();

        // Restart daemon on the same WAL, key, and anchor file
        let socket_path_2 = dir.path().join("run").join("evidential-restarted.sock");
        let restarted_anchor: Arc<dyn ExternalCheckpointAnchor> =
            Arc::new(FileCheckpointAnchor::new(&anchor_path, &pinned_pk));
        let handle2 = spawn_isolated_daemon(
            wal_path,
            key_path,
            socket_path_2,
            restarted_anchor.clone(),
            1,
            PeerCredPolicy::current_uid(),
        )
        .unwrap();
        let client2 = handle2.client();

        for i in 8u64..12 {
            let receipt = client2
                .append(format!("event-{i}").into_bytes(), 1_000 + i)
                .unwrap();
            assert_eq!(receipt.tree_size, i + 1);
        }

        let records = client2.all_records().unwrap();
        let proof = client2.consistency_proof(8, 12).unwrap();
        verify_records_against_anchor(&records, &anchored_at_8, Some(&proof), &pinned_pk).unwrap();
        handle2.shutdown();
    }

    #[test]
    fn repeatable_benchmark_o_log_n_mmr_and_o_1_tail_anchor_scaling() {
        // 1. Measure N = 100, 1_000, 4_000 sequential AKG-MMR-v2 appends + root + inclusion proof
        let mut per_append_ns = Vec::new();
        for &n in &[100usize, 1_000usize, 4_000usize] {
            let mut mmr = Mmr::new();
            let start = Instant::now();
            for i in 0..n {
                let payload = format!("bench-record-{i}");
                mmr.append(record_leaf_digest(payload.as_bytes()));
                let _root = mmr.root();
                let _proof = mmr.generate_proof(i).expect("proof");
            }
            let elapsed = start.elapsed();
            let avg_ns = elapsed.as_nanos() as f64 / n as f64;
            per_append_ns.push((n, elapsed, avg_ns));
        }

        // Under O(N^2), N=4000 would be ~40x slower per append than N=100.
        // Under O(log N), per-append latency at N=4000 stays within a small factor of N=100.
        let avg_100 = per_append_ns[0].2;
        let avg_4000 = per_append_ns[2].2;
        assert!(
            avg_4000 < avg_100 * 10.0 + 50_000.0,
            "expected sublinear per-append scaling; got N=100: {avg_100:.0}ns/op, N=4000: {avg_4000:.0}ns/op"
        );

        // 2. Verify O(1) tail-seek read scaling on FileCheckpointAnchor (10 vs 200 checkpoints)
        let dir = EphemeralDir::create().expect("ephemeral dir");
        let small_path = dir.path().join("small_anchor.jsonl");
        let large_path = dir.path().join("large_anchor.jsonl");
        let (pk, sk) = ml_dsa_65::try_keygen().expect("keygen");
        let pk_hex = hex::encode(pk.into_bytes());

        let rec = EvidentialRecord::build(0, b"seed".to_vec(), 1, GENESIS_HASH);
        let cp = sign_v3_checkpoint(&sk, &pk_hex, &[rec], 1);
        let line = serde_json::to_string(&cp).unwrap();

        {
            let mut f = File::create(&small_path).unwrap();
            for _ in 0..10 {
                writeln!(f, "{line}").unwrap();
            }
        }
        {
            let mut f = File::create(&large_path).unwrap();
            for _ in 0..200 {
                writeln!(f, "{line}").unwrap();
            }
        }

        let t_small_start = Instant::now();
        let small_anchor = FileCheckpointAnchor::new(&small_path, &pk_hex);
        assert_eq!(small_anchor.latest_checkpoint().unwrap(), Some(cp.clone()));
        let t_small = t_small_start.elapsed();

        let t_large_start = Instant::now();
        let large_anchor = FileCheckpointAnchor::new(&large_path, &pk_hex);
        assert_eq!(large_anchor.latest_checkpoint().unwrap(), Some(cp));
        let t_large = t_large_start.elapsed();

        // Both tail reads only inspect the final 16 KiB chunk (< 50ms even on slow CI disks)
        assert!(
            t_large < Duration::from_millis(200),
            "tail-seek read should be O(1); small={t_small:?}, large={t_large:?}"
        );
    }

    #[test]
    fn file_checkpoint_anchor_append_scales_sublinearly() {
        let (pk, sk) = ml_dsa_65::try_keygen().unwrap();
        let pk_hex = hex::encode(pk.clone().into_bytes());
        let cp = make_signed_checkpoint(&pk, &sk, 1, 0x42, 1_000);

        fn bench_anchor(cp: &SignedCheckpoint, pk_hex: &str, n: usize) -> f64 {
            let dir = EphemeralDir::create().unwrap();
            let path = dir.path().join("bench_anchor.jsonl");
            let anchor = FileCheckpointAnchor::new(&path, pk_hex);

            let start = Instant::now();
            for _ in 0..n {
                anchor.anchor_checkpoint(cp).unwrap();
            }
            let elapsed_us = start.elapsed().as_micros() as f64;
            elapsed_us / (n as f64)
        }

        let us_100 = bench_anchor(&cp, &pk_hex, 100);
        let us_1000 = bench_anchor(&cp, &pk_hex, 1_000);
        let us_4000 = bench_anchor(&cp, &pk_hex, 4_000);

        eprintln!(
            "FileCheckpointAnchor per-append latency: N=100 -> {us_100:.1}us, N=1000 -> {us_1000:.1}us, N=4000 -> {us_4000:.1}us"
        );

        // Linear scaling from 100 to 4000 would be ~40x; O(1) tail-cached append stays near 1x.
        assert!(
            us_4000 <= us_100 * 6.0,
            "expected O(1) anchor append scaling, got N=100: {us_100:.1}us vs N=4000: {us_4000:.1}us"
        );
    }

    #[test]
    fn isolated_daemon_emits_verifiable_akg_mmr_v2_inclusion_and_consistency_proofs() {
        let dir = EphemeralDir::create().expect("ephemeral dir");
        let wal_path = dir.path().join("evidential.wal.jsonl");
        let key_path = dir.path().join("ml-dsa-65.key.json");
        let socket_path = dir.path().join("run").join("evidential.sock");
        let pinned_pk = generate_and_save_keypair(&key_path).expect("generate keypair");
        let anchor = Arc::new(MemoryCheckpointAnchor::new(pinned_pk.clone()));

        let handle = spawn_isolated_daemon(
            wal_path,
            key_path,
            socket_path,
            Arc::clone(&anchor) as _,
            2,
            PeerCredPolicy::current_uid(),
        )
        .expect("spawn daemon");
        let client = handle.client();

        let r1 = client.append(b"event-1".to_vec(), 10).expect("append 1");
        let r2 = client.append(b"event-2".to_vec(), 20).expect("append 2");
        let r3 = client.append(b"event-3".to_vec(), 30).expect("append 3");
        let r4 = client.append(b"event-4".to_vec(), 40).expect("append 4");

        for receipt in [&r1, &r2, &r3, &r4] {
            receipt
                .checkpoint
                .verify_signature(&pinned_pk)
                .expect("valid ML-DSA-65 sig");
            assert_eq!(receipt.mmr_profile, PROFILE_ID);
            assert_eq!(receipt.inclusion_proof.profile, PROFILE_ID);
            receipt
                .verify_inclusion()
                .expect("AKG-MMR-v2 inclusion proof must pass");
        }

        let records = client.all_records().expect("all_records");
        assert_eq!(records.len(), 4);

        let anchored_at_2 = r2.checkpoint.clone();
        let cons_2_to_4 = client.consistency_proof(2, 4).expect("consistency 2->4");
        assert_eq!(cons_2_to_4.profile, PROFILE_ID);
        verify_records_against_anchor(&records, &anchored_at_2, Some(&cons_2_to_4), &pinned_pk)
            .expect("2->4 consistency proof against anchor must pass");

        let cons_1_to_3 = client.consistency_proof(1, 3).expect("consistency 1->3");
        assert_eq!(cons_1_to_3.old_size, 1);
        assert_eq!(cons_1_to_3.new_size, 3);
        verify_records_against_anchor(
            &records[..3],
            &r1.checkpoint,
            Some(&cons_1_to_3),
            &pinned_pk,
        )
        .expect("1->3 prefix consistency proof must pass");

        let mut tampered = records.clone();
        tampered[0].payload.push(0xAA);
        assert!(verify_records_against_anchor(
            &tampered,
            &anchored_at_2,
            Some(&cons_2_to_4),
            &pinned_pk
        )
        .is_err());
    }
}
