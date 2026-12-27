//! Armazenamento durável de auditoria correlacionada L10 (`CorrelatedAuditRecord`)
//! e persistência atômica de ordens de quarentena (`NetworkQuarantineOrder`) para o
//! `arkhe-jules-daemon`.

use crate::l10_quarantine::L10BlockError;
use arkhe_federation_proto::{
    ensure_protocol_version, sign_correlated_audit_record, verify_quarantine_order_any_trusted,
    CorrelatedAuditRecord, CrossValidationAttestation, NetworkQuarantineOrder,
    WorkloadIdentityBinding, PROTOCOL_VERSION,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs::{File, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::{mpsc, oneshot};

/// Estado interno encadeado (`logical_clock`, `prev_hash`) do log NDJSON durável.
#[derive(Debug)]
pub(crate) struct AuditChainState {
    pub(crate) logical_clock: u64,
    pub(crate) prev_hash: Vec<u8>,
}

/// Descritor de arquivo aberto e identidade de inode para reutilização segura no ator de escrita.
pub(crate) struct OpenAuditFile {
    file: File,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

impl OpenAuditFile {
    pub(crate) fn open(path: &Path) -> Result<Self, L10BlockError> {
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|e| {
                L10BlockError::AuditSinkFailed(format!("failed to open '{}': {e}", path.display()))
            })?;
        #[cfg(unix)]
        let (dev, ino) = {
            let meta = file.metadata().map_err(|e| {
                L10BlockError::AuditSinkFailed(format!(
                    "failed to stat opened '{}': {e}",
                    path.display()
                ))
            })?;
            (meta.dev(), meta.ino())
        };
        Ok(Self {
            file,
            #[cfg(unix)]
            dev,
            #[cfg(unix)]
            ino,
        })
    }

    fn matches_path(&self, path: &Path) -> Result<bool, L10BlockError> {
        match std::fs::metadata(path) {
            Ok(meta) => {
                if !meta.is_file() {
                    return Ok(false);
                }
                #[cfg(unix)]
                {
                    Ok(meta.dev() == self.dev && meta.ino() == self.ino)
                }
                #[cfg(not(unix))]
                {
                    Ok(true)
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(L10BlockError::AuditSinkFailed(format!(
                "failed to stat '{}': {e}",
                path.display()
            ))),
        }
    }
}

/// Canal de confirmação de durabilidade retornado pelo ator de escrita ao chamador.
pub(crate) enum AuditReplyChannel {
    Async(oneshot::Sender<Result<CorrelatedAuditRecord, L10BlockError>>),
    Sync(std::sync::mpsc::SyncSender<Result<CorrelatedAuditRecord, L10BlockError>>),
}

impl std::fmt::Debug for AuditReplyChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Async(_) => f.write_str("AuditReplyChannel::Async"),
            Self::Sync(_) => f.write_str("AuditReplyChannel::Sync"),
        }
    }
}

impl AuditReplyChannel {
    fn send(self, result: Result<CorrelatedAuditRecord, L10BlockError>) {
        match self {
            Self::Async(tx) => {
                let _ = tx.send(result);
            }
            Self::Sync(tx) => {
                let _ = tx.send(result);
            }
        }
    }
}

#[derive(Debug)]
pub(crate) struct AuditWriteCommand {
    pub(crate) stage: String,
    pub(crate) correlation_id: String,
    pub(crate) intent_digest: Vec<u8>,
    pub(crate) error_code: String,
    pub(crate) detail: String,
    pub(crate) reply: AuditReplyChannel,
}

/// Ator dedicado de escrita em thread OS que reutiliza o descritor NDJSON e garante `sync_data`
/// antes de confirmar cada registro encadeado ao chamador.
pub(crate) struct AuditWriterActor {
    pub(crate) instance_id: String,
    pub(crate) region_id: String,
    pub(crate) signing_key: SigningKey,
    pub(crate) audit_path: PathBuf,
    pub(crate) audit_state: AuditChainState,
    pub(crate) open_file: Option<OpenAuditFile>,
}

impl AuditWriterActor {
    fn ensure_open_file(&mut self) -> Result<&mut File, L10BlockError> {
        let needs_reopen = match self.open_file.as_ref() {
            Some(open) => match open.matches_path(&self.audit_path) {
                Ok(true) => false,
                Ok(false) => {
                    self.open_file = None;
                    true
                }
                Err(err) => {
                    self.open_file = None;
                    return Err(err);
                }
            },
            None => true,
        };
        if needs_reopen {
            self.open_file = Some(OpenAuditFile::open(&self.audit_path)?);
        }
        self.open_file
            .as_mut()
            .map(|open| &mut open.file)
            .ok_or_else(|| L10BlockError::AuditSinkFailed("audit file handle unavailable".into()))
    }

    fn write_record(
        &mut self,
        stage: &str,
        correlation_id: &str,
        intent_digest: &[u8],
        error_code: &str,
        detail: &str,
    ) -> Result<CorrelatedAuditRecord, L10BlockError> {
        let next_clock = self.audit_state.logical_clock.saturating_add(1);
        let payload_digest = blake3::hash(detail.as_bytes()).as_bytes().to_vec();

        let mut record = CorrelatedAuditRecord {
            protocol_version: PROTOCOL_VERSION.to_string(),
            instance_id: self.instance_id.clone(),
            region_id: self.region_id.clone(),
            correlation_id: correlation_id.to_string(),
            logical_clock: next_clock,
            source_component: "arkhe-jules-daemon".to_string(),
            stage: stage.to_string(),
            intent_digest: intent_digest.to_vec(),
            error_code: error_code.to_string(),
            payload_digest,
            prev_hash: self.audit_state.prev_hash.clone(),
            canonical_digest: Vec::new(),
            signer_public_key: Vec::new(),
            signature: Vec::new(),
            acal_attestation: None,
        };
        let digest = sign_correlated_audit_record(&mut record, &self.signing_key);

        let line = json!({
            "protocol_version": record.protocol_version,
            "instance_id": record.instance_id,
            "region_id": record.region_id,
            "correlation_id": record.correlation_id,
            "logical_clock": record.logical_clock,
            "source_component": record.source_component,
            "stage": record.stage,
            "intent_digest_hex": hex::encode(&record.intent_digest),
            "error_code": record.error_code,
            "payload_digest_hex": hex::encode(&record.payload_digest),
            "prev_hash_hex": hex::encode(&record.prev_hash),
            "canonical_digest_hex": hex::encode(&record.canonical_digest),
            "signer_public_key_hex": hex::encode(&record.signer_public_key),
            "signature_hex": hex::encode(&record.signature),
        });
        let mut serialized = serde_json::to_string(&line)
            .map_err(|e| L10BlockError::AuditSinkFailed(e.to_string()))?;
        serialized.push('\n');

        let audit_path_display = self.audit_path.display().to_string();
        let file = self.ensure_open_file()?;
        if let Err(e) = file.write_all(serialized.as_bytes()) {
            self.open_file = None;
            return Err(L10BlockError::AuditSinkFailed(format!(
                "failed to write '{audit_path_display}': {e}"
            )));
        }
        if let Err(e) = file.sync_data() {
            self.open_file = None;
            return Err(L10BlockError::AuditSinkFailed(format!(
                "failed to fsync '{audit_path_display}': {e}"
            )));
        }

        self.audit_state.logical_clock = next_clock;
        self.audit_state.prev_hash = digest.to_vec();
        Ok(record)
    }

    pub(crate) fn run(mut self, mut rx: mpsc::Receiver<AuditWriteCommand>) {
        while let Some(cmd) = rx.blocking_recv() {
            let AuditWriteCommand {
                stage,
                correlation_id,
                intent_digest,
                error_code,
                detail,
                reply,
            } = cmd;
            let result = self.write_record(
                &stage,
                &correlation_id,
                &intent_digest,
                &error_code,
                &detail,
            );
            reply.send(result);
        }
    }
}

/// Registro NDJSON persistido de auditoria correlacionada L10 sob semântica fechada F0.1.
#[allow(dead_code)]
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PersistedCorrelatedAuditRecord {
    protocol_version: String,
    instance_id: String,
    region_id: String,
    correlation_id: String,
    logical_clock: u64,
    source_component: String,
    stage: String,
    intent_digest_hex: String,
    error_code: String,
    payload_digest_hex: String,
    prev_hash_hex: String,
    canonical_digest_hex: String,
    signer_public_key_hex: String,
    signature_hex: String,
}

impl From<&CorrelatedAuditRecord> for PersistedCorrelatedAuditRecord {
    fn from(record: &CorrelatedAuditRecord) -> Self {
        Self {
            protocol_version: record.protocol_version.clone(),
            instance_id: record.instance_id.clone(),
            region_id: record.region_id.clone(),
            correlation_id: record.correlation_id.clone(),
            logical_clock: record.logical_clock,
            source_component: record.source_component.clone(),
            stage: record.stage.clone(),
            intent_digest_hex: hex::encode(&record.intent_digest),
            error_code: record.error_code.clone(),
            payload_digest_hex: hex::encode(&record.payload_digest),
            prev_hash_hex: hex::encode(&record.prev_hash),
            canonical_digest_hex: hex::encode(&record.canonical_digest),
            signer_public_key_hex: hex::encode(&record.signer_public_key),
            signature_hex: hex::encode(&record.signature),
        }
    }
}

/// Lê todos os registros [`CorrelatedAuditRecord`] de um arquivo NDJSON L10.
pub fn read_correlated_audit_log(path: &Path) -> Result<Vec<CorrelatedAuditRecord>, String> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let content = std::fs::read_to_string(path).map_err(|e| {
        format!(
            "FAIL_CLOSED: failed to read correlated audit log '{}': {e}",
            path.display()
        )
    })?;
    let mut records = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let val: Value = serde_json::from_str(trimmed).map_err(|e| {
            format!(
                "FAIL_CLOSED: invalid JSON in correlated audit log line {}: {e}",
                idx + 1
            )
        })?;
        let get_str = |k: &str| -> Result<String, String> {
            val.get(k)
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .ok_or_else(|| {
                    format!(
                        "FAIL_CLOSED: missing string field '{k}' in audit log line {}",
                        idx + 1
                    )
                })
        };
        let get_hex = |k: &str| -> Result<Vec<u8>, String> {
            let s = get_str(k)?;
            hex::decode(&s).map_err(|e| {
                format!(
                    "FAIL_CLOSED: invalid hex field '{k}' in audit log line {}: {e}",
                    idx + 1
                )
            })
        };
        let logical_clock = val
            .get("logical_clock")
            .and_then(Value::as_u64)
            .ok_or_else(|| {
                format!(
                    "FAIL_CLOSED: missing u64 'logical_clock' in audit log line {}",
                    idx + 1
                )
            })?;
        records.push(CorrelatedAuditRecord {
            protocol_version: get_str("protocol_version")?,
            instance_id: get_str("instance_id")?,
            region_id: get_str("region_id")?,
            correlation_id: get_str("correlation_id")?,
            logical_clock,
            source_component: get_str("source_component")?,
            stage: get_str("stage")?,
            intent_digest: get_hex("intent_digest_hex")?,
            error_code: get_str("error_code")?,
            payload_digest: get_hex("payload_digest_hex")?,
            prev_hash: get_hex("prev_hash_hex")?,
            canonical_digest: get_hex("canonical_digest_hex")?,
            signer_public_key: get_hex("signer_public_key_hex")?,
            signature: get_hex("signature_hex")?,
            acal_attestation: None,
        });
    }
    Ok(records)
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedWorkloadIdentityBinding {
    workload_id: String,
    binary_sha256_hex: String,
    trusted_base_manifest_digest_hex: String,
    compiler_version: String,
}

impl From<&WorkloadIdentityBinding> for PersistedWorkloadIdentityBinding {
    fn from(binding: &WorkloadIdentityBinding) -> Self {
        Self {
            workload_id: binding.workload_id.clone(),
            binary_sha256_hex: hex::encode(&binding.binary_sha256),
            trusted_base_manifest_digest_hex: hex::encode(&binding.trusted_base_manifest_digest),
            compiler_version: binding.compiler_version.clone(),
        }
    }
}

impl TryFrom<PersistedWorkloadIdentityBinding> for WorkloadIdentityBinding {
    type Error = String;

    fn try_from(binding: PersistedWorkloadIdentityBinding) -> Result<Self, Self::Error> {
        let decode = |field: &str, raw: &str| {
            hex::decode(raw).map_err(|e| {
                format!(
                    "FAIL_CLOSED: invalid hex field '{field}' in persisted workload_identity: {e}"
                )
            })
        };
        Ok(Self {
            workload_id: binding.workload_id,
            binary_sha256: decode("binary_sha256_hex", &binding.binary_sha256_hex)?,
            trusted_base_manifest_digest: decode(
                "trusted_base_manifest_digest_hex",
                &binding.trusted_base_manifest_digest_hex,
            )?,
            compiler_version: binding.compiler_version,
        })
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PersistedCrossValidationAttestation {
    protocol_version: String,
    hub_id: String,
    region_id: String,
    subject_digest_hex: String,
    approved: bool,
    verdict_code: i32,
    attested_at_unix: i64,
    canonical_digest_hex: String,
    signer_public_key_hex: String,
    signature_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    workload_identity: Option<PersistedWorkloadIdentityBinding>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedQuarantineOrder {
    protocol_version: String,
    order_id: String,
    issuer_hub_id: String,
    region_id: String,
    reason: String,
    coherence_score_e6: u64,
    threshold_e6: u64,
    issued_at_unix: i64,
    expires_at_unix: i64,
    attestations: Vec<PersistedCrossValidationAttestation>,
    canonical_digest_hex: String,
    signer_public_key_hex: String,
    signature_hex: String,
    #[serde(default)]
    ood_hold_state: i32,
}

impl From<&CrossValidationAttestation> for PersistedCrossValidationAttestation {
    fn from(att: &CrossValidationAttestation) -> Self {
        Self {
            protocol_version: att.protocol_version.clone(),
            hub_id: att.hub_id.clone(),
            region_id: att.region_id.clone(),
            subject_digest_hex: hex::encode(&att.subject_digest),
            approved: att.approved,
            verdict_code: att.verdict_code,
            attested_at_unix: att.attested_at_unix,
            canonical_digest_hex: hex::encode(&att.canonical_digest),
            signer_public_key_hex: hex::encode(&att.signer_public_key),
            signature_hex: hex::encode(&att.signature),
            workload_identity: att
                .workload_identity
                .as_ref()
                .map(PersistedWorkloadIdentityBinding::from),
        }
    }
}

impl TryFrom<PersistedCrossValidationAttestation> for CrossValidationAttestation {
    type Error = String;

    fn try_from(att: PersistedCrossValidationAttestation) -> Result<Self, Self::Error> {
        let decode = |field: &str, raw: &str| {
            hex::decode(raw).map_err(|e| {
                format!("FAIL_CLOSED: invalid hex field '{field}' in persisted attestation: {e}")
            })
        };
        Ok(Self {
            protocol_version: att.protocol_version,
            hub_id: att.hub_id,
            region_id: att.region_id,
            subject_digest: decode("subject_digest_hex", &att.subject_digest_hex)?,
            approved: att.approved,
            verdict_code: att.verdict_code,
            attested_at_unix: att.attested_at_unix,
            canonical_digest: decode("canonical_digest_hex", &att.canonical_digest_hex)?,
            signer_public_key: decode("signer_public_key_hex", &att.signer_public_key_hex)?,
            signature: decode("signature_hex", &att.signature_hex)?,
            workload_identity: att
                .workload_identity
                .map(WorkloadIdentityBinding::try_from)
                .transpose()?,
        })
    }
}

impl From<&NetworkQuarantineOrder> for PersistedQuarantineOrder {
    fn from(order: &NetworkQuarantineOrder) -> Self {
        Self {
            protocol_version: order.protocol_version.clone(),
            order_id: order.order_id.clone(),
            issuer_hub_id: order.issuer_hub_id.clone(),
            region_id: order.region_id.clone(),
            reason: order.reason.clone(),
            coherence_score_e6: order.coherence_score_e6,
            threshold_e6: order.threshold_e6,
            issued_at_unix: order.issued_at_unix,
            expires_at_unix: order.expires_at_unix,
            attestations: order
                .attestations
                .iter()
                .map(PersistedCrossValidationAttestation::from)
                .collect(),
            canonical_digest_hex: hex::encode(&order.canonical_digest),
            signer_public_key_hex: hex::encode(&order.signer_public_key),
            signature_hex: hex::encode(&order.signature),
            ood_hold_state: order.ood_hold_state,
        }
    }
}

impl TryFrom<PersistedQuarantineOrder> for NetworkQuarantineOrder {
    type Error = String;

    fn try_from(persisted: PersistedQuarantineOrder) -> Result<Self, Self::Error> {
        let decode = |field: &str, raw: &str| {
            hex::decode(raw).map_err(|e| {
                format!(
                    "FAIL_CLOSED: invalid hex field '{field}' in persisted quarantine order: {e}"
                )
            })
        };
        let mut attestations = Vec::with_capacity(persisted.attestations.len());
        for att in persisted.attestations {
            attestations.push(CrossValidationAttestation::try_from(att)?);
        }
        Ok(Self {
            protocol_version: persisted.protocol_version,
            order_id: persisted.order_id,
            issuer_hub_id: persisted.issuer_hub_id,
            region_id: persisted.region_id,
            reason: persisted.reason,
            coherence_score_e6: persisted.coherence_score_e6,
            threshold_e6: persisted.threshold_e6,
            issued_at_unix: persisted.issued_at_unix,
            expires_at_unix: persisted.expires_at_unix,
            attestations,
            canonical_digest: decode("canonical_digest_hex", &persisted.canonical_digest_hex)?,
            signer_public_key: decode("signer_public_key_hex", &persisted.signer_public_key_hex)?,
            signature: decode("signature_hex", &persisted.signature_hex)?,
            ood_hold_state: persisted.ood_hold_state,
        })
    }
}

/// Deriva o caminho do arquivo de estado durável adjacente ao `audit_path`.
#[must_use]
pub(crate) fn quarantine_state_path(audit_path: &Path) -> PathBuf {
    let mut os = audit_path.as_os_str().to_os_string();
    os.push(".quarantine.json");
    PathBuf::from(os)
}

/// Persiste atomicamente a [`NetworkQuarantineOrder`] assinada em disco (write + `sync_all` + rename).
pub(crate) fn persist_quarantine_order_atomic(
    state_path: &Path,
    order: &NetworkQuarantineOrder,
) -> Result<(), String> {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);

    let persisted = PersistedQuarantineOrder::from(order);
    let bytes = serde_json::to_vec(&persisted).map_err(|e| {
        format!("FAIL_CLOSED: failed to serialize NetworkQuarantineOrder for persistence: {e}")
    })?;

    let tmp_path = {
        let mut os = state_path.as_os_str().to_os_string();
        os.push(format!(".tmp.{}.{seq}", std::process::id()));
        PathBuf::from(os)
    };

    let write_result = (|| -> Result<(), String> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| {
                format!(
                    "FAIL_CLOSED: failed to create temp quarantine state '{}': {e}",
                    tmp_path.display()
                )
            })?;
        file.write_all(&bytes).map_err(|e| {
            format!(
                "FAIL_CLOSED: failed to write temp quarantine state '{}': {e}",
                tmp_path.display()
            )
        })?;
        file.sync_all().map_err(|e| {
            format!(
                "FAIL_CLOSED: failed to fsync temp quarantine state '{}': {e}",
                tmp_path.display()
            )
        })?;
        drop(file);

        std::fs::rename(&tmp_path, state_path).map_err(|e| {
            format!(
                "FAIL_CLOSED: failed to atomically rename '{}' to '{}': {e}",
                tmp_path.display(),
                state_path.display()
            )
        })?;

        let parent_dir = state_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if let Ok(dir) = File::open(parent_dir) {
            dir.sync_all().map_err(|e| {
                format!(
                    "FAIL_CLOSED: failed to fsync quarantine state dir '{}': {e}",
                    parent_dir.display()
                )
            })?;
        }
        Ok(())
    })();

    if write_result.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_result
}

/// Carrega e revalida a assinatura Ed25519 da ordem de quarentena persistida em disco.
pub(crate) fn load_and_verify_persisted_order(
    state_path: &Path,
    trusted_keys: &[VerifyingKey],
) -> Result<Option<NetworkQuarantineOrder>, String> {
    let exists = state_path.try_exists().map_err(|e| {
        format!(
            "FAIL_CLOSED: failed to inspect quarantine state file '{}': {e}",
            state_path.display()
        )
    })?;
    if !exists {
        return Ok(None);
    }

    let raw = std::fs::read_to_string(state_path).map_err(|e| {
        format!(
            "FAIL_CLOSED: failed to read persisted quarantine state '{}': {e}",
            state_path.display()
        )
    })?;
    let persisted: PersistedQuarantineOrder = serde_json::from_str(&raw).map_err(|e| {
        format!(
            "FAIL_CLOSED: corrupted persisted quarantine state '{}': {e}",
            state_path.display()
        )
    })?;
    let order = NetworkQuarantineOrder::try_from(persisted)?;

    ensure_protocol_version(&order.protocol_version).map_err(|err| {
        format!("FAIL_CLOSED: persisted quarantine order protocol invalid: {err}")
    })?;
    verify_quarantine_order_any_trusted(&order, trusted_keys).map_err(|err| {
        format!("FAIL_CLOSED: persisted quarantine order signature invalid: {err}")
    })?;
    Ok(Some(order))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_audit_line() -> String {
        r#"{"protocol_version":"arkhe.federation.v1","instance_id":"inst-1","region_id":"br-sp","correlation_id":"corr-1","logical_clock":1,"source_component":"arkhe-jules-daemon","stage":"pre_dispatch","intent_digest_hex":"00112233","error_code":"NONE","payload_digest_hex":"44556677","prev_hash_hex":"8899aabb","canonical_digest_hex":"ccddeeff","signer_public_key_hex":"01020304","signature_hex":"05060708"}"#.to_string()
    }

    #[test]
    fn read_correlated_audit_log_rejects_duplicate_keys_and_unknown_fields() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "arkhe-l10-audit-strict-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&tmp_dir).unwrap();

        // 1. Linha válida deve ser lida com sucesso.
        let valid_path = tmp_dir.join("valid.ndjson");
        std::fs::write(&valid_path, format!("{}\n", valid_audit_line())).unwrap();
        let records =
            read_correlated_audit_log(&valid_path).expect("linha válida deve decodificar");
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].correlation_id, "corr-1");

        // 2. Chave JSON duplicada deve ser rejeitada fail-closed.
        let dup_path = tmp_dir.join("duplicate.ndjson");
        let dup_line = valid_audit_line().replacen(
            "\"error_code\":\"NONE\"",
            "\"error_code\":\"NONE\",\"error_code\":\"FORGED\"",
            1,
        );
        std::fs::write(&dup_path, format!("{dup_line}\n")).unwrap();
        let dup_err = read_correlated_audit_log(&dup_path)
            .expect_err("chave duplicada no log L10 deve falhar fechado");
        assert!(
            dup_err.contains("FAIL_CLOSED"),
            "erro deve conter FAIL_CLOSED: {dup_err}"
        );

        // 3. Campo desconhecido extra deve ser rejeitado fail-closed.
        let unknown_path = tmp_dir.join("unknown.ndjson");
        let unknown_line = format!(
            "{},\"unexpected_audit_field\":\"smuggled\"}}",
            valid_audit_line().trim_end_matches('}')
        );
        std::fs::write(&unknown_path, format!("{unknown_line}\n")).unwrap();
        let unknown_err = read_correlated_audit_log(&unknown_path)
            .expect_err("campo desconhecido no log L10 deve falhar fechado");
        assert!(
            unknown_err.contains("FAIL_CLOSED"),
            "erro deve conter FAIL_CLOSED: {unknown_err}"
        );

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
