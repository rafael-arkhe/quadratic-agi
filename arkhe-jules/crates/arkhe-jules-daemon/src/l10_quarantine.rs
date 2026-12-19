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
use std::sync::atomic::{AtomicU64, Ordering};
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
    pub(crate) audit_sink_failures: AtomicU64,
    pub(crate) last_audit_sink_error: Mutex<Option<String>>,
    pub(crate) fail_strict_audit_sink: bool,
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
            audit_sink_failures: AtomicU64::new(0),
            last_audit_sink_error: Mutex::new(None),
            fail_strict_audit_sink: false,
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

    /// Configura o modo fail-strict para falhas do sink de auditoria durante recusa em quarentena.
    ///
    /// Quando `true`, falhas ao persistir o registro NDJSON em `check_dispatch_allowed` retornam
    /// `Err(L10BlockError::AuditSinkFailed(..))` em vez de `Err(L10BlockError::NetworkQuarantined { .. })`.
    #[must_use]
    pub fn with_fail_strict_audit_sink(mut self, strict: bool) -> Self {
        self.fail_strict_audit_sink = strict;
        self
    }

    /// Retorna o total acumulado de falhas ao gravar no sink de auditoria L10.
    #[must_use]
    pub fn audit_sink_failure_count(&self) -> u64 {
        self.audit_sink_failures.load(Ordering::SeqCst)
    }

    /// Retorna a última mensagem de erro registrada pelo sink de auditoria L10, se houver.
    #[must_use]
    pub fn last_audit_sink_error(&self) -> Option<String> {
        self.last_audit_sink_error
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_else(|_| Some("audit sink error state lock poisoned".to_string()))
    }

    /// Indica se o sink de auditoria L10 registrou ao menos uma falha de persistência (estado degradado).
    #[must_use]
    pub fn is_audit_sink_degraded(&self) -> bool {
        self.audit_sink_failure_count() > 0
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
            if let Err(audit_err) = self.record_dispatch_audit(
                &format!("{stage}_rejected_quarantined"),
                correlation_id,
                intent_digest,
                "FAIL_CLOSED: NETWORK_QUARANTINED",
                &format!("order_id={order_id} reason={reason}"),
            ) {
                let failure_count = self
                    .audit_sink_failures
                    .fetch_add(1, Ordering::SeqCst)
                    .saturating_add(1);
                if let Ok(mut last_err) = self.last_audit_sink_error.lock() {
                    *last_err = Some(audit_err.to_string());
                }
                tracing::error!(
                    order_id = %order_id,
                    stage = %stage,
                    correlation_id = %correlation_id,
                    audit_sink_failures = failure_count,
                    error = %audit_err,
                    "falha ao persistir registro de auditoria correlacionada L10 durante recusa em quarentena"
                );
                if self.fail_strict_audit_sink {
                    return Err(audit_err);
                }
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

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_federation_proto::sign_quarantine_order;
    use std::io::Write as IoWrite;
    use std::sync::atomic::AtomicUsize;

    static TEST_SEQ: AtomicUsize = AtomicUsize::new(0);

    #[derive(Clone, Default)]
    struct SharedLogBuffer(Arc<Mutex<Vec<u8>>>);

    impl IoWrite for SharedLogBuffer {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn signed_quarantine_order(hub_key: &SigningKey, order_id: &str) -> NetworkQuarantineOrder {
        let mut order = NetworkQuarantineOrder {
            protocol_version: PROTOCOL_VERSION.to_string(),
            order_id: order_id.to_string(),
            issuer_hub_id: "hub-test-l10".to_string(),
            region_id: "us-east-1".to_string(),
            reason: "fleet_budget_breach".to_string(),
            coherence_score_e6: 960_000,
            threshold_e6: 850_000,
            issued_at_unix: 1_700_000_200,
            expires_at_unix: 1_700_003_800,
            ..Default::default()
        };
        sign_quarantine_order(&mut order, hub_key);
        order
    }

    #[test]
    fn check_dispatch_allowed_surfaces_audit_sink_failure() {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let temp_root = std::env::temp_dir().join(format!(
            "arkhe-jules-l10-audit-sink-fail-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&temp_root);
        std::fs::create_dir_all(&temp_root).unwrap();

        let hub_key = SigningKey::from_bytes(&[0x41u8; 32]);
        let daemon_key = SigningKey::from_bytes(&[0x42u8; 32]);

        // 1. Modo padrão: registra tracing::error!, incrementa contador/estado degradado e mantém NetworkQuarantined.
        let audit_path = temp_root.join("audit-default.ndjson");
        let guard = L10QuarantineGuard::try_new(
            "jules-daemon-test".to_string(),
            "us-east-1".to_string(),
            daemon_key.clone(),
            vec![hub_key.verifying_key()],
            audit_path.clone(),
        )
        .unwrap();
        guard
            .apply_quarantine_order(signed_quarantine_order(&hub_key, "q-audit-fail-001"))
            .unwrap();
        assert_eq!(guard.audit_sink_failure_count(), 0);
        assert!(!guard.is_audit_sink_degraded());
        assert!(guard.last_audit_sink_error().is_none());

        // Substitui o arquivo NDJSON por um diretório para forçar erro de I/O (EISDIR) independente de UID.
        std::fs::remove_file(&audit_path).unwrap();
        std::fs::create_dir(&audit_path).unwrap();

        let log_buf = SharedLogBuffer::default();
        let make_buf = log_buf.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::ERROR)
            .with_writer(move || make_buf.clone())
            .finish();

        let err = tracing::subscriber::with_default(subscriber, || {
            guard
                .check_dispatch_allowed("run_session", "corr-audit-fail-1", b"intent-1")
                .expect_err("despacho sob quarentena deve falhar fechado")
        });

        match err {
            L10BlockError::NetworkQuarantined { order_id, .. } => {
                assert_eq!(order_id, "q-audit-fail-001");
            }
            other => panic!("esperado NetworkQuarantined no modo padrão, obtido: {other:?}"),
        }
        assert_eq!(guard.audit_sink_failure_count(), 1);
        assert!(guard.is_audit_sink_degraded());
        let recorded_err = guard
            .last_audit_sink_error()
            .expect("erro do sink de auditoria deve ficar registrado");
        assert!(
            recorded_err.contains("FAIL_CLOSED: AUDIT_SINK_FAILED"),
            "erro inesperado: {recorded_err}"
        );

        let logs = String::from_utf8(log_buf.0.lock().unwrap().clone()).unwrap();
        assert!(
            logs.contains("order_id=q-audit-fail-001"),
            "log estruturado deve conter order_id: {logs}"
        );
        assert!(
            logs.contains("stage=run_session"),
            "log estruturado deve conter stage: {logs}"
        );
        assert!(
            logs.contains("correlation_id=corr-audit-fail-1"),
            "log estruturado deve conter correlation_id: {logs}"
        );
        assert!(
            logs.contains("audit_sink_failures=1"),
            "log estruturado deve conter audit_sink_failures: {logs}"
        );

        // 2. Modo fail-strict: retorna AuditSinkFailed mantendo contabilização e estado degradado.
        let strict_audit_path = temp_root.join("audit-strict.ndjson");
        let strict_guard = L10QuarantineGuard::try_new(
            "jules-daemon-test-strict".to_string(),
            "us-east-1".to_string(),
            daemon_key,
            vec![hub_key.verifying_key()],
            strict_audit_path.clone(),
        )
        .unwrap()
        .with_fail_strict_audit_sink(true);
        strict_guard
            .apply_quarantine_order(signed_quarantine_order(&hub_key, "q-audit-fail-strict-002"))
            .unwrap();
        std::fs::remove_file(&strict_audit_path).unwrap();
        std::fs::create_dir(&strict_audit_path).unwrap();

        let strict_err = strict_guard
            .check_dispatch_allowed("promote", "corr-audit-fail-strict-2", b"intent-2")
            .expect_err("modo fail-strict deve propagar erro do sink de auditoria");
        assert!(
            matches!(strict_err, L10BlockError::AuditSinkFailed(_)),
            "esperado AuditSinkFailed no modo fail-strict, obtido: {strict_err:?}"
        );
        assert_eq!(strict_guard.audit_sink_failure_count(), 1);
        assert!(strict_guard.is_audit_sink_degraded());
        assert!(strict_guard.last_audit_sink_error().is_some());

        let _ = std::fs::remove_dir_all(&temp_root);
    }
}
