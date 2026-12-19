//! Guarda L10 de quarentena em rede e trilha durável correlacionada (`CorrelatedAuditRecord`)
//! para o `arkhe-jules-daemon`.

use arkhe_federation_proto::{
    ensure_protocol_version, sign_correlated_audit_record, sign_quarantine_ack,
    verify_quarantine_order_any_trusted, CorrelatedAuditRecord, NetworkQuarantineOrder,
    QuarantineAck, PROTOCOL_VERSION,
};
use chrono::Utc;
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde_json::{json, Value};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use thiserror::Error;

/// Erros fail-closed emitidos pela guarda L10 antes ou durante o despacho de sessões.
#[derive(Debug, Error)]
pub enum L10BlockError {
    /// O nó/daemon recebeu uma `NetworkQuarantineOrder` assinada e bloqueia novos despachos.
    #[error("FAIL_CLOSED: NETWORK_QUARANTINED: order_id={order_id} reason={reason}")]
    NetworkQuarantined { order_id: String, reason: String },
    /// Falha ao persistir o `CorrelatedAuditRecord` durável em disco.
    #[error("FAIL_CLOSED: AUDIT_SINK_FAILED: {0}")]
    AuditSinkFailed(String),
}

/// Estado interno encadeado (`logical_clock`, `prev_hash`) do log NDJSON durável.
#[derive(Debug)]
pub(crate) struct AuditChainState {
    pub(crate) logical_clock: u64,
    pub(crate) prev_hash: Vec<u8>,
}

/// Guarda de quarentena L10 e trilha de auditoria correlacionada do `arkhe-jules-daemon`.
#[derive(Debug)]
pub struct L10QuarantineGuard {
    pub(crate) instance_id: String,
    pub(crate) region_id: String,
    pub(crate) signing_key: SigningKey,
    pub(crate) trusted_quarantine_keys: Vec<VerifyingKey>,
    pub(crate) active_order: RwLock<Option<NetworkQuarantineOrder>>,
    pub(crate) audit_path: PathBuf,
    pub(crate) audit_state: Mutex<AuditChainState>,
    pub(crate) audit_sink_healthy: AtomicBool,
}

impl L10QuarantineGuard {
    /// Cria a guarda L10 com chaves confiáveis para `NetworkQuarantineOrder` e caminho NDJSON durável,
    /// retomando `logical_clock` e `prev_hash` do arquivo existente quando presente.
    pub fn try_new(
        instance_id: String,
        region_id: String,
        signing_key: SigningKey,
        trusted_quarantine_keys: Vec<VerifyingKey>,
        audit_path: PathBuf,
    ) -> Result<Self, String> {
        if trusted_quarantine_keys.is_empty() {
            return Err(
                "FAIL_CLOSED: trusted_quarantine_keys must contain at least one verifying key"
                    .into(),
            );
        }
        if let Some(parent) = audit_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    format!(
                        "FAIL_CLOSED: failed to create correlated audit dir '{}': {e}",
                        parent.display()
                    )
                })?;
            }
        }
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(&audit_path)
            .map_err(|e| {
                format!(
                    "FAIL_CLOSED: failed to open correlated audit log '{}': {e}",
                    audit_path.display()
                )
            })?;

        let existing = read_correlated_audit_log(&audit_path)?;
        let mut logical_clock = 0u64;
        let mut prev_hash = vec![0u8; 32];
        for rec in existing {
            if rec.instance_id == instance_id {
                logical_clock = logical_clock.max(rec.logical_clock);
                if rec.canonical_digest.len() == 32 {
                    prev_hash = rec.canonical_digest;
                }
            }
        }

        Ok(Self {
            instance_id,
            region_id,
            signing_key,
            trusted_quarantine_keys,
            active_order: RwLock::new(None),
            audit_path,
            audit_state: Mutex::new(AuditChainState {
                logical_clock,
                prev_hash,
            }),
            audit_sink_healthy: AtomicBool::new(true),
        })
    }

    /// Carrega a guarda L10 opcional a partir de variáveis de ambiente / flags CLI em modo fail-closed.
    ///
    /// Retorna `Ok(None)` se nenhum parâmetro L10 estiver definido; falha fechado se configurado parcialmente.
    pub fn from_env(
        audit_path_override: Option<PathBuf>,
        trusted_keys_hex_override: Option<String>,
        signing_key_hex_override: Option<String>,
    ) -> Result<Option<Arc<Self>>, String> {
        let audit_path = audit_path_override.or_else(|| {
            std::env::var("ARKHE_CORRELATED_AUDIT_PATH")
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        });
        let trusted_raw = trusted_keys_hex_override.or_else(|| {
            std::env::var("ARKHE_TRUSTED_QUARANTINE_KEYS_HEX")
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        });
        let signing_raw = signing_key_hex_override.or_else(|| {
            std::env::var("ARKHE_L10_SIGNING_KEY_HEX")
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        });

        if audit_path.is_none() && trusted_raw.is_none() && signing_raw.is_none() {
            return Ok(None);
        }

        let audit_path = audit_path.ok_or_else(|| {
            "FAIL_CLOSED: ARKHE_CORRELATED_AUDIT_PATH is required when L10 quarantine is enabled"
                .to_string()
        })?;
        let trusted_csv = trusted_raw.ok_or_else(|| {
            "FAIL_CLOSED: ARKHE_TRUSTED_QUARANTINE_KEYS_HEX is required when L10 quarantine is enabled"
                .to_string()
        })?;
        let signing_hex = signing_raw.ok_or_else(|| {
            "FAIL_CLOSED: ARKHE_L10_SIGNING_KEY_HEX is required when L10 quarantine is enabled"
                .to_string()
        })?;

        let signing_bytes = hex::decode(signing_hex.trim())
            .map_err(|e| format!("FAIL_CLOSED: invalid ARKHE_L10_SIGNING_KEY_HEX: {e}"))?;
        let signing_arr: [u8; 32] = signing_bytes.try_into().map_err(|_| {
            "FAIL_CLOSED: ARKHE_L10_SIGNING_KEY_HEX must be exactly 32 bytes".to_string()
        })?;
        let signing_key = SigningKey::from_bytes(&signing_arr);

        let mut trusted = Vec::new();
        for entry in trusted_csv
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let bytes = hex::decode(entry).map_err(|e| {
                format!("FAIL_CLOSED: invalid hex in ARKHE_TRUSTED_QUARANTINE_KEYS_HEX: {e}")
            })?;
            let arr: [u8; 32] = bytes.try_into().map_err(|_| {
                "FAIL_CLOSED: ARKHE_TRUSTED_QUARANTINE_KEYS_HEX entries must be 32-byte Ed25519 keys"
                    .to_string()
            })?;
            let vk = VerifyingKey::from_bytes(&arr).map_err(|e| {
                format!(
                    "FAIL_CLOSED: invalid Ed25519 key in ARKHE_TRUSTED_QUARANTINE_KEYS_HEX: {e}"
                )
            })?;
            trusted.push(vk);
        }

        let instance_id = std::env::var("ARKHE_NODE_ID")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "arkhe-jules-daemon".to_string());
        let region_id = std::env::var("ARKHE_REGION_ID")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "default".to_string());

        let guard = Self::try_new(instance_id, region_id, signing_key, trusted, audit_path)?;
        Ok(Some(Arc::new(guard)))
    }

    /// Retorna a chave pública Ed25519 usada para assinar `QuarantineAck` e `CorrelatedAuditRecord`.
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    /// Caminho do arquivo NDJSON durável de auditoria correlacionada.
    #[must_use]
    pub fn audit_path(&self) -> &Path {
        &self.audit_path
    }

    /// Retorna `true` se o sink NDJSON de auditoria correlacionada estiver saudável,
    /// ou `false` caso alguma persistência tenha falhado.
    #[must_use]
    pub fn audit_sink_healthy(&self) -> bool {
        self.audit_sink_healthy.load(Ordering::SeqCst)
    }

    /// Retorna `true` se o daemon estiver em quarentena L10 ativa.
    #[must_use]
    pub fn is_quarantined(&self) -> bool {
        self.active_order
            .read()
            .map(|guard| guard.is_some())
            .unwrap_or(true)
    }

    /// Retorna cópia da ordem de quarentena ativa, se houver.
    #[must_use]
    pub fn active_order(&self) -> Option<NetworkQuarantineOrder> {
        self.active_order
            .read()
            .ok()
            .and_then(|guard| guard.clone())
    }

    /// Valida e aplica uma `NetworkQuarantineOrder` assinada por uma chave confiável,
    /// registrando o evento na trilha durável e retornando um `QuarantineAck` assinado.
    pub fn apply_quarantine_order(
        &self,
        order: NetworkQuarantineOrder,
    ) -> Result<QuarantineAck, String> {
        ensure_protocol_version(&order.protocol_version)
            .map_err(|err| format!("FAIL_CLOSED: {err}"))?;

        let (order_digest, _signer) =
            verify_quarantine_order_any_trusted(&order, &self.trusted_quarantine_keys)
                .map_err(|err| format!("FAIL_CLOSED: {err}"))?;

        let order_id = order.order_id.clone();
        let reason = order.reason.clone();
        {
            let mut guard = self
                .active_order
                .write()
                .map_err(|_| "FAIL_CLOSED: quarantine state lock poisoned".to_string())?;
            *guard = Some(order);
        }

        self.record_dispatch_audit(
            "quarantine_applied",
            &order_id,
            &order_digest,
            "NETWORK_QUARANTINED",
            &reason,
        )
        .map_err(|err| err.to_string())?;

        let mut ack = QuarantineAck {
            protocol_version: PROTOCOL_VERSION.to_string(),
            hub_id: self.instance_id.clone(),
            region_id: self.region_id.clone(),
            order_id,
            quarantine_active: true,
            acked_at_unix: Utc::now().timestamp(),
            signer_public_key: Vec::new(),
            signature: Vec::new(),
        };
        sign_quarantine_ack(&mut ack, &self.signing_key);
        Ok(ack)
    }

    /// Verifica se novos despachos estão permitidos; falha fechado sob quarentena L10
    /// registrando a recusa na trilha durável correlacionada.
    pub fn check_dispatch_allowed(
        &self,
        stage: &str,
        correlation_id: &str,
        intent_digest: &[u8],
    ) -> Result<(), L10BlockError> {
        let guard = self
            .active_order
            .read()
            .map_err(|_| L10BlockError::AuditSinkFailed("quarantine state lock poisoned".into()))?;
        if let Some(order) = guard.as_ref() {
            let order_id = order.order_id.clone();
            let reason = order.reason.clone();
            drop(guard);
            if let Err(err) = self.record_dispatch_audit(
                &format!("{stage}_rejected_quarantined"),
                correlation_id,
                intent_digest,
                "FAIL_CLOSED: NETWORK_QUARANTINED",
                &format!("order_id={order_id} reason={reason}"),
            ) {
                self.audit_sink_healthy.store(false, Ordering::SeqCst);
                tracing::error!(
                    stage,
                    correlation_id,
                    order_id = %order_id,
                    audit_path = %self.audit_path.display(),
                    error = %err,
                    "falha no sink NDJSON de auditoria L10 durante recusa sob quarentena; mantendo bloqueio fail-closed"
                );
            }
            return Err(L10BlockError::NetworkQuarantined { order_id, reason });
        }
        Ok(())
    }

    /// Registra um evento correlacionado assinado e encadeado em NDJSON durável (`sync_data`).
    pub fn record_dispatch_audit(
        &self,
        stage: &str,
        correlation_id: &str,
        intent_digest: &[u8],
        error_code: &str,
        detail: &str,
    ) -> Result<CorrelatedAuditRecord, L10BlockError> {
        let result = self.record_dispatch_audit_inner(
            stage,
            correlation_id,
            intent_digest,
            error_code,
            detail,
        );
        if let Err(ref err) = result {
            self.audit_sink_healthy.store(false, Ordering::SeqCst);
            tracing::error!(
                stage,
                correlation_id,
                audit_path = %self.audit_path.display(),
                error = %err,
                "falha ao persistir registro correlacionado no sink NDJSON L10; marcando sink como degradado"
            );
        }
        result
    }

    fn record_dispatch_audit_inner(
        &self,
        stage: &str,
        correlation_id: &str,
        intent_digest: &[u8],
        error_code: &str,
        detail: &str,
    ) -> Result<CorrelatedAuditRecord, L10BlockError> {
        let mut st = self
            .audit_state
            .lock()
            .map_err(|_| L10BlockError::AuditSinkFailed("audit state lock poisoned".into()))?;
        let next_clock = st.logical_clock.saturating_add(1);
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
            prev_hash: st.prev_hash.clone(),
            canonical_digest: Vec::new(),
            signer_public_key: Vec::new(),
            signature: Vec::new(),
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

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.audit_path)
            .map_err(|e| {
                L10BlockError::AuditSinkFailed(format!(
                    "failed to open '{}': {e}",
                    self.audit_path.display()
                ))
            })?;
        file.write_all(serialized.as_bytes()).map_err(|e| {
            L10BlockError::AuditSinkFailed(format!(
                "failed to write '{}': {e}",
                self.audit_path.display()
            ))
        })?;
        file.sync_data().map_err(|e| {
            L10BlockError::AuditSinkFailed(format!(
                "failed to fsync '{}': {e}",
                self.audit_path.display()
            ))
        })?;

        st.logical_clock = next_clock;
        st.prev_hash = digest.to_vec();
        Ok(record)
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
        });
    }
    Ok(records)
}
