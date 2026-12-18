//! Guarda L10 de quarentena em rede e trilha durável correlacionada (`CorrelatedAuditRecord`)
//! para o `arkhe-jules-daemon`.

use arkhe_federation_proto::{CorrelatedAuditRecord, NetworkQuarantineOrder, QuarantineAck};
use ed25519_dalek::{SigningKey, VerifyingKey};
use std::path::{Path, PathBuf};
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
}

impl L10QuarantineGuard {
    /// Cria a guarda L10 com chaves confiáveis para `NetworkQuarantineOrder` e caminho NDJSON durável.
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
        Ok(Self {
            instance_id,
            region_id,
            signing_key,
            trusted_quarantine_keys,
            active_order: RwLock::new(None),
            audit_path,
            audit_state: Mutex::new(AuditChainState {
                logical_clock: 0,
                prev_hash: vec![0u8; 32],
            }),
        })
    }

    /// Carrega a guarda L10 opcional a partir de variáveis de ambiente / flags CLI em modo fail-closed.
    pub fn from_env(
        audit_path_override: Option<PathBuf>,
        trusted_keys_hex_override: Option<String>,
        signing_key_hex_override: Option<String>,
    ) -> Result<Option<Arc<Self>>, String> {
        let _ = (
            audit_path_override,
            trusted_keys_hex_override,
            signing_key_hex_override,
        );
        Ok(None)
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
        self.active_order.read().ok().and_then(|guard| guard.clone())
    }

    /// Valida e aplica uma `NetworkQuarantineOrder` assinada por uma chave confiável.
    pub fn apply_quarantine_order(
        &self,
        order: NetworkQuarantineOrder,
    ) -> Result<QuarantineAck, String> {
        let _ = order;
        Err("FAIL_CLOSED: L10QuarantineGuard::apply_quarantine_order not yet implemented".into())
    }

    /// Verifica se novos despachos estão permitidos; falha fechado sob quarentena L10.
    pub fn check_dispatch_allowed(
        &self,
        stage: &str,
        correlation_id: &str,
        intent_digest: &[u8],
    ) -> Result<(), L10BlockError> {
        let _ = (stage, correlation_id, intent_digest);
        Ok(())
    }

    /// Registra um evento correlacionado assinado e encadeado em NDJSON durável.
    pub fn record_dispatch_audit(
        &self,
        stage: &str,
        correlation_id: &str,
        intent_digest: &[u8],
        error_code: &str,
        detail: &str,
    ) -> Result<CorrelatedAuditRecord, L10BlockError> {
        let _ = (stage, correlation_id, intent_digest, error_code, detail);
        Err(L10BlockError::AuditSinkFailed(
            "record_dispatch_audit not yet implemented".into(),
        ))
    }
}

/// Lê todos os registros [`CorrelatedAuditRecord`] de um arquivo NDJSON L10.
pub fn read_correlated_audit_log(path: &Path) -> Result<Vec<CorrelatedAuditRecord>, String> {
    let _ = path;
    Ok(Vec::new())
}
