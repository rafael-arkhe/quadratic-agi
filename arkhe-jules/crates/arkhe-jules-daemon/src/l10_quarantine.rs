//! Guarda L10 de quarentena em rede e trilha durável correlacionada (`CorrelatedAuditRecord`)
//! para o `arkhe-jules-daemon`.

pub use crate::l10_audit_store::read_correlated_audit_log;
use crate::l10_audit_store::{
    load_and_verify_persisted_order, persist_quarantine_order_atomic, quarantine_state_path,
    AuditChainState, AuditReplyChannel, AuditWriteCommand, AuditWriterActor, OpenAuditFile,
};
use arkhe_federation_proto::{
    canonical_quarantine_order_digest, ensure_protocol_version, sign_quarantine_ack,
    CorrelatedAuditRecord, NetworkQuarantineOrder, OodHoldState, QuarantineAck,
    DOMAIN_NETWORK_QUARANTINE, PROTOCOL_VERSION,
};
use arkhe_jules_core::{
    PqcSignaturePolicy, PqcSigningKeyMaterial, PqcVerifyingKeyMaterial,
    JULES_L10_QUARANTINE_FIPS204_CONTEXT,
};
use chrono::Utc;
use ed25519_dalek::{SigningKey, VerifyingKey};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::JoinHandle;
use thiserror::Error;
use tokio::sync::{mpsc, oneshot, Mutex as AsyncMutex};

/// Capacidade padrão da fila limitada do ator de escrita de auditoria correlacionada L10.
pub const DEFAULT_AUDIT_QUEUE_CAPACITY: usize = 256;

fn quarantine_order_preimage(order: &NetworkQuarantineOrder) -> ([u8; 32], Vec<u8>) {
    let digest = canonical_quarantine_order_digest(order);
    let mut preimage = Vec::with_capacity(DOMAIN_NETWORK_QUARANTINE.len() + digest.len());
    preimage.extend_from_slice(DOMAIN_NETWORK_QUARANTINE);
    preimage.extend_from_slice(&digest);
    (digest, preimage)
}

/// Assina uma `NetworkQuarantineOrder` usando o material de chave PQC (`Ed25519Legacy`,
/// `HybridEd25519MlDsa65` ou `MlDsa65`) com o domínio canônico da federação e contexto FIPS 204
/// não vazio (`JULES_L10_QUARANTINE_FIPS204_CONTEXT`).
pub fn sign_quarantine_order_pqc(
    order: &mut NetworkQuarantineOrder,
    key: &PqcSigningKeyMaterial,
) -> Result<[u8; 32], String> {
    let (digest, preimage) = quarantine_order_preimage(order);
    let sig = key
        .sign_envelope(&preimage, JULES_L10_QUARANTINE_FIPS204_CONTEXT)
        .map_err(|err| {
            format!("FAIL_CLOSED: falha ao assinar NetworkQuarantineOrder PQC: {err}")
        })?;
    let sig_bytes = sig.to_bytes().map_err(|err| {
        format!("FAIL_CLOSED: falha ao serializar envelope de assinatura PQC: {err}")
    })?;
    let vk_bytes = key
        .verifying_key()
        .and_then(|vk| vk.to_bytes())
        .map_err(|err| {
            format!("FAIL_CLOSED: falha ao serializar chave pública PQC da quarentena: {err}")
        })?;
    order.canonical_digest = digest.to_vec();
    order.signer_public_key = vk_bytes;
    order.signature = sig_bytes;
    Ok(digest)
}

/// Verifica uma `NetworkQuarantineOrder` contra o conjunto de chaves confiáveis PQC sob
/// `pqc_policy` em modo fail-closed.
///
/// - Sob `PqcSignaturePolicy::PqcStrict`, ordens assinadas apenas com `Ed25519` são rejeitadas.
/// - Em modo híbrido (`HybridEd25519MlDsa65`), ambas as assinaturas (`Ed25519` e `ML-DSA-65`) são
///   obrigatórias e verificadas contra `DOMAIN_NETWORK_QUARANTINE || canonical_digest`.
pub fn verify_quarantine_order_pqc_any_trusted(
    order: &NetworkQuarantineOrder,
    trusted_keys: &[PqcVerifyingKeyMaterial],
    pqc_policy: PqcSignaturePolicy,
) -> Result<[u8; 32], String> {
    ensure_protocol_version(&order.protocol_version)
        .map_err(|err| format!("FAIL_CLOSED: {err}"))?;

    if trusted_keys.is_empty() {
        return Err(
            "FAIL_CLOSED: trusted_pqc_quarantine_keys deve conter ao menos uma chave confiável"
                .into(),
        );
    }

    let (digest, preimage) = quarantine_order_preimage(order);
    if order.canonical_digest != digest.as_slice() {
        return Err("FAIL_CLOSED: canonical_digest divergente na NetworkQuarantineOrder".into());
    }

    let claimed_key = PqcVerifyingKeyMaterial::from_bytes(&order.signer_public_key)
        .map_err(|err| format!("FAIL_CLOSED: signer_public_key PQC inválido: {err}"))?;
    if !pqc_policy.allows(claimed_key.profile) {
        return Err(format!(
            "FAIL_CLOSED: downgrade clássico rejeitado: perfil {:?} proibido pela política {:?}",
            claimed_key.profile, pqc_policy
        ));
    }

    let matched = trusted_keys
        .iter()
        .find(|candidate| *candidate == &claimed_key)
        .ok_or_else(|| {
            "FAIL_CLOSED: signer_public_key da NetworkQuarantineOrder não é confiável".to_string()
        })?;

    matched
        .verify_bytes(
            &preimage,
            &order.signature,
            JULES_L10_QUARANTINE_FIPS204_CONTEXT,
            pqc_policy,
        )
        .map_err(|err| {
            format!("FAIL_CLOSED: assinatura PQC inválida na NetworkQuarantineOrder: {err}")
        })?;

    Ok(digest)
}

/// Erros fail-closed emitidos pela guarda L10 antes ou durante o despacho de sessões.
#[derive(Debug, Error)]
pub enum L10BlockError {
    /// O nó/daemon recebeu uma `NetworkQuarantineOrder` assinada e bloqueia novos despachos.
    #[error("FAIL_CLOSED: NETWORK_QUARANTINED: order_id={order_id} reason={reason}")]
    NetworkQuarantined { order_id: String, reason: String },
    /// Falha ao persistir o `CorrelatedAuditRecord` durável em disco, incluindo backpressure ou canal fechado.
    #[error("FAIL_CLOSED: AUDIT_SINK_FAILED: {0}")]
    AuditSinkFailed(String),
}

/// Guarda de quarentena L10 e trilha de auditoria correlacionada do `arkhe-jules-daemon`.
#[derive(Debug)]
pub struct L10QuarantineGuard {
    pub(crate) instance_id: String,
    pub(crate) region_id: String,
    pub(crate) signing_key: SigningKey,
    pub(crate) trusted_pqc_quarantine_keys: Vec<PqcVerifyingKeyMaterial>,
    pub(crate) pqc_policy: PqcSignaturePolicy,
    pub(crate) active_order: RwLock<Option<NetworkQuarantineOrder>>,
    pub(crate) quarantine_persist_lock: AsyncMutex<()>,
    pub(crate) audit_path: PathBuf,
    audit_writer_tx: Option<mpsc::Sender<AuditWriteCommand>>,
    audit_writer_handle: Mutex<Option<JoinHandle<()>>>,
    pub(crate) audit_sink_healthy: AtomicBool,
    pub(crate) audit_sink_failures: AtomicU64,
    pub(crate) last_audit_sink_error: Mutex<Option<String>>,
    pub(crate) fail_strict_audit_sink: bool,
    pub(crate) audit_queue_capacity: usize,
}

impl Drop for L10QuarantineGuard {
    fn drop(&mut self) {
        self.audit_writer_tx.take();
        if let Ok(mut guard) = self.audit_writer_handle.lock() {
            if let Some(handle) = guard.take() {
                let _ = handle.join();
            }
        }
    }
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
        Self::try_new_with_queue_capacity(
            instance_id,
            region_id,
            signing_key,
            trusted_quarantine_keys,
            audit_path,
            DEFAULT_AUDIT_QUEUE_CAPACITY,
        )
    }

    /// Cria a guarda L10 configurando explicitamente a capacidade limitada da fila de escrita de auditoria.
    pub fn try_new_with_queue_capacity(
        instance_id: String,
        region_id: String,
        signing_key: SigningKey,
        trusted_quarantine_keys: Vec<VerifyingKey>,
        audit_path: PathBuf,
        audit_queue_capacity: usize,
    ) -> Result<Self, String> {
        let trusted_pqc_keys: Vec<PqcVerifyingKeyMaterial> = trusted_quarantine_keys
            .iter()
            .copied()
            .map(PqcVerifyingKeyMaterial::ed25519_legacy)
            .collect();
        Self::try_new_pqc_with_queue_capacity(
            instance_id,
            region_id,
            signing_key,
            trusted_pqc_keys,
            PqcSignaturePolicy::Transitional,
            audit_path,
            audit_queue_capacity,
        )
    }

    /// Cria a guarda L10 com chaves confiáveis PQC (`HybridEd25519MlDsa65`, `MlDsa65` ou legado)
    /// e política explícita (`HybridTransitional` ou `PqcStrict`).
    pub fn try_new_pqc(
        instance_id: String,
        region_id: String,
        signing_key: SigningKey,
        trusted_pqc_quarantine_keys: Vec<PqcVerifyingKeyMaterial>,
        pqc_policy: PqcSignaturePolicy,
        audit_path: PathBuf,
    ) -> Result<Self, String> {
        Self::try_new_pqc_with_queue_capacity(
            instance_id,
            region_id,
            signing_key,
            trusted_pqc_quarantine_keys,
            pqc_policy,
            audit_path,
            DEFAULT_AUDIT_QUEUE_CAPACITY,
        )
    }

    /// Cria a guarda L10 PQC configurando explicitamente a capacidade limitada da fila de auditoria.
    pub fn try_new_pqc_with_queue_capacity(
        instance_id: String,
        region_id: String,
        signing_key: SigningKey,
        trusted_pqc_quarantine_keys: Vec<PqcVerifyingKeyMaterial>,
        pqc_policy: PqcSignaturePolicy,
        audit_path: PathBuf,
        audit_queue_capacity: usize,
    ) -> Result<Self, String> {
        if audit_queue_capacity == 0 {
            return Err("FAIL_CLOSED: audit_queue_capacity must be at least 1".into());
        }
        if trusted_pqc_quarantine_keys.is_empty() {
            return Err(
                "FAIL_CLOSED: trusted_quarantine_keys must contain at least one verifying key"
                    .into(),
            );
        }
        if !trusted_pqc_quarantine_keys
            .iter()
            .any(|k| pqc_policy.allows(k.profile))
        {
            return Err(format!(
                "FAIL_CLOSED: nenhuma chave confiável de quarentena L10 atende à política {:?}",
                pqc_policy
            ));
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
        let initial_open_file = OpenAuditFile::open(&audit_path).map_err(|err| err.to_string())?;

        let existing = read_correlated_audit_log(&audit_path)?;
        let mut logical_clock = 0u64;
        let mut prev_hash = vec![0u8; 32];
        let mut last_quarantine_applied: Option<String> = None;
        for rec in existing {
            if rec.instance_id == instance_id {
                logical_clock = logical_clock.max(rec.logical_clock);
                if rec.canonical_digest.len() == 32 {
                    prev_hash = rec.canonical_digest;
                }
                if rec.stage == "quarantine_applied" {
                    last_quarantine_applied = Some(rec.correlation_id);
                }
            }
        }

        let state_path = quarantine_state_path(&audit_path);
        let restored_order =
            load_and_verify_persisted_order(&state_path, &trusted_pqc_quarantine_keys, pqc_policy)?;
        if restored_order.is_none() {
            if let Some(order_id) = last_quarantine_applied {
                return Err(format!(
                    "FAIL_CLOSED: correlated audit log records quarantine_applied (order_id={order_id}) without persisted quarantine state '{}' or signed release",
                    state_path.display()
                ));
            }
        }

        let (audit_writer_tx, audit_writer_rx) = mpsc::channel(audit_queue_capacity);
        let actor = AuditWriterActor {
            instance_id: instance_id.clone(),
            region_id: region_id.clone(),
            signing_key: signing_key.clone(),
            audit_path: audit_path.clone(),
            audit_state: AuditChainState {
                logical_clock,
                prev_hash,
            },
            open_file: Some(initial_open_file),
        };
        let audit_writer_handle = std::thread::Builder::new()
            .name("l10-audit-writer".to_string())
            .spawn(move || actor.run(audit_writer_rx))
            .map_err(|e| format!("FAIL_CLOSED: failed to spawn L10 audit writer thread: {e}"))?;

        Ok(Self {
            instance_id,
            region_id,
            signing_key,
            trusted_pqc_quarantine_keys,
            pqc_policy,
            active_order: RwLock::new(restored_order),
            quarantine_persist_lock: AsyncMutex::new(()),
            audit_path,
            audit_writer_tx: Some(audit_writer_tx),
            audit_writer_handle: Mutex::new(Some(audit_writer_handle)),
            audit_sink_healthy: AtomicBool::new(true),
            audit_sink_failures: AtomicU64::new(0),
            last_audit_sink_error: Mutex::new(None),
            fail_strict_audit_sink: false,
            audit_queue_capacity,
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
            let vk = PqcVerifyingKeyMaterial::from_bytes(&bytes).map_err(|e| {
                format!(
                    "FAIL_CLOSED: invalid key in ARKHE_TRUSTED_QUARANTINE_KEYS_HEX (esperado Ed25519 32B ou envelope ARKPKV1): {e}"
                )
            })?;
            trusted.push(vk);
        }

        let pqc_policy = match std::env::var("ARKHE_PQC_POLICY")
            .ok()
            .map(|v| v.trim().to_ascii_lowercase())
            .filter(|v| !v.is_empty())
            .as_deref()
        {
            None | Some("transitional") | Some("hybrid_transitional") => {
                PqcSignaturePolicy::Transitional
            }
            Some("pqc_strict") => PqcSignaturePolicy::PqcStrict,
            Some(other) => {
                return Err(format!(
                    "FAIL_CLOSED: valor desconhecido em ARKHE_PQC_POLICY='{other}' (use transitional ou pqc_strict)"
                ));
            }
        };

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

        let guard = Self::try_new_pqc(
            instance_id,
            region_id,
            signing_key,
            trusted,
            pqc_policy,
            audit_path,
        )?;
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

    /// Capacidade máxima configurada para a fila limitada de gravação de auditoria L10.
    #[must_use]
    pub fn audit_queue_capacity(&self) -> usize {
        self.audit_queue_capacity
    }

    /// Retorna `true` se o sink NDJSON de auditoria correlacionada estiver saudável,
    /// ou `false` caso alguma persistência tenha falhado.
    #[must_use]
    pub fn audit_sink_healthy(&self) -> bool {
        self.audit_sink_healthy.load(Ordering::SeqCst) && !self.is_audit_sink_degraded()
    }

    /// Retorna a política PQC ativa nesta guarda de quarentena L10.
    #[must_use]
    pub fn pqc_policy(&self) -> PqcSignaturePolicy {
        self.pqc_policy
    }

    /// Atualiza a política PQC aplicada à verificação de novas ordens de quarentena L10.
    #[must_use]
    pub fn with_pqc_policy(mut self, policy: PqcSignaturePolicy) -> Self {
        self.pqc_policy = policy;
        self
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

    fn build_signed_quarantine_ack(&self, order_id: String) -> QuarantineAck {
        let mut ack = QuarantineAck {
            protocol_version: PROTOCOL_VERSION.to_string(),
            hub_id: self.instance_id.clone(),
            region_id: self.region_id.clone(),
            order_id,
            quarantine_active: true,
            acked_at_unix: Utc::now().timestamp(),
            signer_public_key: Vec::new(),
            signature: Vec::new(),
            ood_hold_state: OodHoldState::Quarantined as i32,
        };
        sign_quarantine_ack(&mut ack, &self.signing_key);
        ack
    }

    fn handle_quarantine_rejection_audit_error(
        &self,
        order_id: &str,
        stage: &str,
        correlation_id: &str,
        audit_err: &L10BlockError,
    ) {
        self.audit_sink_healthy.store(false, Ordering::SeqCst);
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
            audit_path = %self.audit_path.display(),
            audit_sink_failures = failure_count,
            error = %audit_err,
            "falha ao persistir registro de auditoria correlacionada L10 durante recusa em quarentena"
        );
    }

    fn observe_audit_write_result(
        &self,
        stage: &str,
        correlation_id: &str,
        result: &Result<CorrelatedAuditRecord, L10BlockError>,
    ) {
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
    }

    fn enqueue_audit_command(&self, cmd: AuditWriteCommand) -> Result<(), L10BlockError> {
        let tx = self.audit_writer_tx.as_ref().ok_or_else(|| {
            L10BlockError::AuditSinkFailed("audit writer actor channel closed".into())
        })?;
        tx.try_send(cmd).map_err(|err| match err {
            mpsc::error::TrySendError::Full(_) => L10BlockError::AuditSinkFailed(format!(
                "audit writer queue full (capacity={}): backpressure fail-closed",
                self.audit_queue_capacity
            )),
            mpsc::error::TrySendError::Closed(_) => {
                L10BlockError::AuditSinkFailed("audit writer actor channel closed".into())
            }
        })
    }

    /// Valida e aplica uma `NetworkQuarantineOrder` assinada por uma chave confiável,
    /// registrando o evento na trilha durável e retornando um `QuarantineAck` assinado.
    pub fn apply_quarantine_order(
        &self,
        order: NetworkQuarantineOrder,
    ) -> Result<QuarantineAck, String> {
        ensure_protocol_version(&order.protocol_version)
            .map_err(|err| format!("FAIL_CLOSED: {err}"))?;

        let order_digest = verify_quarantine_order_pqc_any_trusted(
            &order,
            &self.trusted_pqc_quarantine_keys,
            self.pqc_policy,
        )?;

        let order_id = order.order_id.clone();
        let reason = order.reason.clone();
        let state_path = quarantine_state_path(&self.audit_path);
        persist_quarantine_order_atomic(&state_path, &order)?;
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

        Ok(self.build_signed_quarantine_ack(order_id))
    }

    /// Versão assíncrona de [`Self::apply_quarantine_order`] que persiste a ordem de quarentena
    /// fora do lock de leitura de `active_order` e fora das worker threads do Tokio,
    /// registrando o evento na trilha durável antes de retornar o `QuarantineAck` assinado.
    pub async fn apply_quarantine_order_async(
        &self,
        order: NetworkQuarantineOrder,
    ) -> Result<QuarantineAck, String> {
        ensure_protocol_version(&order.protocol_version)
            .map_err(|err| format!("FAIL_CLOSED: {err}"))?;

        let order_digest = verify_quarantine_order_pqc_any_trusted(
            &order,
            &self.trusted_pqc_quarantine_keys,
            self.pqc_policy,
        )?;

        let order_id = order.order_id.clone();
        let reason = order.reason.clone();
        let state_path = quarantine_state_path(&self.audit_path);
        {
            let _persist_guard = self.quarantine_persist_lock.lock().await;
            let order_for_disk = order.clone();
            tokio::task::spawn_blocking(move || {
                persist_quarantine_order_atomic(&state_path, &order_for_disk)
            })
            .await
            .map_err(|err| format!("FAIL_CLOSED: quarantine persistence task failed: {err}"))??;

            let mut guard = self
                .active_order
                .write()
                .map_err(|_| "FAIL_CLOSED: quarantine state lock poisoned".to_string())?;
            *guard = Some(order);
        }

        self.record_dispatch_audit_async(
            "quarantine_applied",
            &order_id,
            &order_digest,
            "NETWORK_QUARANTINED",
            &reason,
        )
        .await
        .map_err(|err| err.to_string())?;

        Ok(self.build_signed_quarantine_ack(order_id))
    }

    /// Verifica se novos despachos estão permitidos; falha fechado sob quarentena L10
    /// registrando a recusa na trilha durável correlacionada.
    pub fn check_dispatch_allowed(
        &self,
        stage: &str,
        correlation_id: &str,
        intent_digest: &[u8],
    ) -> Result<(), L10BlockError> {
        let active = {
            let guard = self.active_order.read().map_err(|_| {
                L10BlockError::AuditSinkFailed("quarantine state lock poisoned".into())
            })?;
            guard
                .as_ref()
                .map(|order| (order.order_id.clone(), order.reason.clone()))
        };
        if let Some((order_id, reason)) = active {
            if let Err(audit_err) = self.record_dispatch_audit(
                &format!("{stage}_rejected_quarantined"),
                correlation_id,
                intent_digest,
                "FAIL_CLOSED: NETWORK_QUARANTINED",
                &format!("order_id={order_id} reason={reason}"),
            ) {
                self.handle_quarantine_rejection_audit_error(
                    &order_id,
                    stage,
                    correlation_id,
                    &audit_err,
                );
                if self.fail_strict_audit_sink {
                    return Err(audit_err);
                }
            }
            return Err(L10BlockError::NetworkQuarantined { order_id, reason });
        }
        Ok(())
    }

    /// Versão assíncrona de [`Self::check_dispatch_allowed`] que não bloqueia worker threads
    /// do Tokio ao persistir recusas na trilha durável correlacionada.
    ///
    /// Sob backpressure ou canal fechado do ator de escrita, sinaliza falha explícita
    /// [`L10BlockError::AuditSinkFailed`] (retornada diretamente quando `fail_strict_audit_sink`
    /// está ativo ou registrada no estado degradado do sink antes de retornar `NetworkQuarantined`).
    pub async fn check_dispatch_allowed_async(
        &self,
        stage: &str,
        correlation_id: &str,
        intent_digest: &[u8],
    ) -> Result<(), L10BlockError> {
        let active = {
            let guard = self.active_order.read().map_err(|_| {
                L10BlockError::AuditSinkFailed("quarantine state lock poisoned".into())
            })?;
            guard
                .as_ref()
                .map(|order| (order.order_id.clone(), order.reason.clone()))
        };
        if let Some((order_id, reason)) = active {
            if let Err(audit_err) = self
                .record_dispatch_audit_async(
                    &format!("{stage}_rejected_quarantined"),
                    correlation_id,
                    intent_digest,
                    "FAIL_CLOSED: NETWORK_QUARANTINED",
                    &format!("order_id={order_id} reason={reason}"),
                )
                .await
            {
                self.handle_quarantine_rejection_audit_error(
                    &order_id,
                    stage,
                    correlation_id,
                    &audit_err,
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
        let (reply_tx, reply_rx) = std::sync::mpsc::sync_channel(1);
        let cmd = AuditWriteCommand {
            stage: stage.to_string(),
            correlation_id: correlation_id.to_string(),
            intent_digest: intent_digest.to_vec(),
            error_code: error_code.to_string(),
            detail: detail.to_string(),
            reply: AuditReplyChannel::Sync(reply_tx),
        };
        let result = match self.enqueue_audit_command(cmd) {
            Ok(()) => match reply_rx.recv() {
                Ok(res) => res,
                Err(_) => Err(L10BlockError::AuditSinkFailed(
                    "audit writer actor dropped reply channel".into(),
                )),
            },
            Err(err) => Err(err),
        };
        self.observe_audit_write_result(stage, correlation_id, &result);
        result
    }

    /// Versão assíncrona de [`Self::record_dispatch_audit`] com fila limitada e confirmação
    /// durável antes de retornar ao chamador.
    ///
    /// Retorna `Err(L10BlockError::AuditSinkFailed(..))` em caso de backpressure, canal fechado
    /// ou falha de I/O/fsync.
    pub async fn record_dispatch_audit_async(
        &self,
        stage: &str,
        correlation_id: &str,
        intent_digest: &[u8],
        error_code: &str,
        detail: &str,
    ) -> Result<CorrelatedAuditRecord, L10BlockError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        let cmd = AuditWriteCommand {
            stage: stage.to_string(),
            correlation_id: correlation_id.to_string(),
            intent_digest: intent_digest.to_vec(),
            error_code: error_code.to_string(),
            detail: detail.to_string(),
            reply: AuditReplyChannel::Async(reply_tx),
        };
        let result = match self.enqueue_audit_command(cmd) {
            Ok(()) => match reply_rx.await {
                Ok(res) => res,
                Err(_) => Err(L10BlockError::AuditSinkFailed(
                    "audit writer actor dropped reply channel".into(),
                )),
            },
            Err(err) => Err(err),
        };
        self.observe_audit_write_result(stage, correlation_id, &result);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::l10_audit_store::PersistedCrossValidationAttestation;
    use arkhe_federation_proto::{
        sign_quarantine_order, verify_quarantine_ack, CrossValidationAttestation,
        WorkloadIdentityBinding,
    };
    use std::io::Write as IoWrite;
    use std::sync::atomic::{AtomicU64, Ordering};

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

    fn unique_test_dir(label: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "arkhe-jules-l10-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn signed_order(hub_key: &SigningKey, order_id: &str, reason: &str) -> NetworkQuarantineOrder {
        let mut order = NetworkQuarantineOrder {
            protocol_version: PROTOCOL_VERSION.into(),
            order_id: order_id.into(),
            issuer_hub_id: "hub-coord-a".into(),
            region_id: "us-east-1".into(),
            reason: reason.into(),
            coherence_score_e6: 960_000,
            threshold_e6: 850_000,
            issued_at_unix: 1_700_000_200,
            expires_at_unix: 1_700_003_800,
            attestations: vec![CrossValidationAttestation {
                protocol_version: PROTOCOL_VERSION.into(),
                hub_id: "hub-coord-b".into(),
                region_id: "eu-west-1".into(),
                subject_digest: vec![0x11; 32],
                approved: false,
                verdict_code: 2,
                attested_at_unix: 1_700_000_190,
                canonical_digest: vec![0x22; 32],
                signer_public_key: vec![0x33; 32],
                signature: vec![0x44; 64],
                workload_identity: Some(WorkloadIdentityBinding {
                    workload_id: "arkhe-verifier:hub-coord-b".into(),
                    binary_sha256: vec![0x55; 32],
                    trusted_base_manifest_digest: vec![0x66; 32],
                    compiler_version: "rustc-1.100.1".into(),
                }),
            }],
            ood_hold_state: OodHoldState::Quarantined as i32,
            ..Default::default()
        };
        sign_quarantine_order(&mut order, hub_key);
        order
    }

    #[test]
    fn check_dispatch_allowed_surfaces_audit_sink_failure() {
        let temp_root = unique_test_dir("audit-sink-fail");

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
            .apply_quarantine_order(signed_order(
                &hub_key,
                "q-audit-fail-001",
                "fleet_budget_breach",
            ))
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
            .apply_quarantine_order(signed_order(
                &hub_key,
                "q-audit-fail-strict-002",
                "fleet_budget_breach",
            ))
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

    #[test]
    fn quarantine_order_survives_daemon_restart_fail_closed() {
        let dir = unique_test_dir("restart-survives");
        let audit_path = dir.join("correlated_audit.ndjson");
        let daemon_key = SigningKey::from_bytes(&[71u8; 32]);
        let hub_key = SigningKey::from_bytes(&[72u8; 32]);

        let guard = L10QuarantineGuard::try_new(
            "jules-daemon-restart-test".into(),
            "us-east-1".into(),
            daemon_key.clone(),
            vec![hub_key.verifying_key()],
            audit_path.clone(),
        )
        .unwrap();

        assert!(!guard.is_quarantined());
        guard
            .check_dispatch_allowed("run_session", "corr-pre", &[0x01; 32])
            .unwrap();

        let order = signed_order(&hub_key, "q-restart-001", "fleet_coherence_breach");
        let ack = guard.apply_quarantine_order(order.clone()).unwrap();
        assert!(ack.quarantine_active);
        assert_eq!(ack.order_id, "q-restart-001");
        verify_quarantine_ack(&ack, &daemon_key.verifying_key()).unwrap();
        assert!(guard.is_quarantined());

        // Simula restart completo do daemon descartando a instância em memória.
        drop(guard);

        let restarted = L10QuarantineGuard::try_new(
            "jules-daemon-restart-test".into(),
            "us-east-1".into(),
            daemon_key,
            vec![hub_key.verifying_key()],
            audit_path.clone(),
        )
        .expect("reabertura com ordem persistida válida deve suceder em modo quarentenado");

        assert!(
            restarted.is_quarantined(),
            "ordem de quarentena L10 deve permanecer ativa após restart do daemon"
        );
        let restored = restarted
            .active_order()
            .expect("active_order deve ser restaurada no boot");
        assert_eq!(restored.order_id, order.order_id);
        assert_eq!(restored.reason, order.reason);
        assert_eq!(restored.canonical_digest, order.canonical_digest);
        assert_eq!(restored.signature, order.signature);
        assert_eq!(restored.attestations.len(), 1);
        assert_eq!(
            restored.attestations[0].workload_identity,
            order.attestations[0].workload_identity
        );
        assert!(arkhe_federation_proto::validate_workload_identity_binding(
            "CrossValidationAttestation",
            restored.attestations[0].workload_identity.as_ref(),
        )
        .is_ok());
        assert!(arkhe_federation_proto::validate_workload_identity_binding(
            "CrossValidationAttestation",
            None,
        )
        .is_err());

        let err = restarted
            .check_dispatch_allowed("run_session", "corr-post-restart", &[0x02; 32])
            .expect_err("despacho deve permanecer bloqueado fail-closed após restart");
        match err {
            L10BlockError::NetworkQuarantined { order_id, reason } => {
                assert_eq!(order_id, "q-restart-001");
                assert_eq!(reason, "fleet_coherence_breach");
            }
            other => panic!("erro inesperado após restart: {other:?}"),
        }

        let records = read_correlated_audit_log(&audit_path).unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].stage, "quarantine_applied");
        assert_eq!(records[1].stage, "run_session_rejected_quarantined");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn try_new_fails_closed_on_corrupted_quarantine_state_file() {
        let dir = unique_test_dir("corrupted-state");
        let audit_path = dir.join("correlated_audit.ndjson");
        let daemon_key = SigningKey::from_bytes(&[73u8; 32]);
        let hub_key = SigningKey::from_bytes(&[74u8; 32]);

        let guard = L10QuarantineGuard::try_new(
            "jules-daemon-corrupt".into(),
            "us-east-1".into(),
            daemon_key.clone(),
            vec![hub_key.verifying_key()],
            audit_path.clone(),
        )
        .unwrap();
        let order = signed_order(&hub_key, "q-corrupt-001", "budget_breach");
        guard.apply_quarantine_order(order).unwrap();
        drop(guard);

        let state_path = quarantine_state_path(&audit_path);
        std::fs::write(&state_path, b"{corrupted-json").unwrap();

        let err = L10QuarantineGuard::try_new(
            "jules-daemon-corrupt".into(),
            "us-east-1".into(),
            daemon_key,
            vec![hub_key.verifying_key()],
            audit_path,
        )
        .expect_err("arquivo de estado corrompido deve falhar fechado no boot");
        assert!(
            err.contains("FAIL_CLOSED"),
            "erro esperado com FAIL_CLOSED, obtido: {err}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn try_new_fails_closed_when_persisted_order_untrusted_or_tampered() {
        let dir = unique_test_dir("untrusted-state");
        let audit_path = dir.join("correlated_audit.ndjson");
        let daemon_key = SigningKey::from_bytes(&[75u8; 32]);
        let hub_key = SigningKey::from_bytes(&[76u8; 32]);
        let other_hub_key = SigningKey::from_bytes(&[77u8; 32]);

        let guard = L10QuarantineGuard::try_new(
            "jules-daemon-untrusted".into(),
            "us-east-1".into(),
            daemon_key.clone(),
            vec![hub_key.verifying_key()],
            audit_path.clone(),
        )
        .unwrap();
        let order = signed_order(&hub_key, "q-trust-001", "budget_breach");
        guard.apply_quarantine_order(order).unwrap();
        drop(guard);

        // Chave confiável diferente no boot deve rejeitar a ordem persistida fail-closed.
        let untrusted_err = L10QuarantineGuard::try_new(
            "jules-daemon-untrusted".into(),
            "us-east-1".into(),
            daemon_key.clone(),
            vec![other_hub_key.verifying_key()],
            audit_path.clone(),
        )
        .expect_err(
            "ordem assinada por chave não presente em trusted_quarantine_keys deve falhar fechado",
        );
        assert!(
            untrusted_err.contains("FAIL_CLOSED"),
            "erro esperado com FAIL_CLOSED, obtido: {untrusted_err}"
        );

        // Adulteração do campo reason no arquivo persistido deve invalidar digest/assinatura.
        let state_path = quarantine_state_path(&audit_path);
        let raw = std::fs::read_to_string(&state_path).unwrap();
        let tampered = raw.replace("budget_breach", "tampered_reason");
        std::fs::write(&state_path, tampered).unwrap();

        let tampered_err = L10QuarantineGuard::try_new(
            "jules-daemon-untrusted".into(),
            "us-east-1".into(),
            daemon_key,
            vec![hub_key.verifying_key()],
            audit_path,
        )
        .expect_err("ordem adulterada em disco deve falhar fechado no boot");
        assert!(
            tampered_err.contains("FAIL_CLOSED"),
            "erro esperado com FAIL_CLOSED, obtido: {tampered_err}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn try_new_fails_closed_when_audit_log_has_quarantine_applied_without_state_file() {
        let dir = unique_test_dir("missing-state");
        let audit_path = dir.join("correlated_audit.ndjson");
        let daemon_key = SigningKey::from_bytes(&[78u8; 32]);
        let hub_key = SigningKey::from_bytes(&[79u8; 32]);

        let guard = L10QuarantineGuard::try_new(
            "jules-daemon-missing".into(),
            "us-east-1".into(),
            daemon_key.clone(),
            vec![hub_key.verifying_key()],
            audit_path.clone(),
        )
        .unwrap();
        let order = signed_order(&hub_key, "q-missing-001", "budget_breach");
        guard.apply_quarantine_order(order).unwrap();
        drop(guard);

        // Remove manualmente o arquivo de estado para simular tentativa de bypass de quarentena.
        let state_path = quarantine_state_path(&audit_path);
        assert!(state_path.exists());
        std::fs::remove_file(&state_path).unwrap();

        let err = L10QuarantineGuard::try_new(
            "jules-daemon-missing".into(),
            "us-east-1".into(),
            daemon_key,
            vec![hub_key.verifying_key()],
            audit_path,
        )
        .expect_err("log com quarantine_applied sem estado persistido deve falhar fechado");
        assert!(
            err.contains("FAIL_CLOSED"),
            "erro esperado com FAIL_CLOSED, obtido: {err}"
        );
        assert!(
            err.contains("quarantine_applied"),
            "mensagem deve mencionar quarantine_applied, obtido: {err}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn async_methods_report_backpressure_and_closed_channel_fail_closed() {
        let dir = unique_test_dir("async-backpressure");
        let audit_path = dir.join("correlated_audit.ndjson");
        let daemon_key = SigningKey::from_bytes(&[81u8; 32]);
        let hub_key = SigningKey::from_bytes(&[82u8; 32]);

        assert!(
            L10QuarantineGuard::try_new_with_queue_capacity(
                "jules-daemon-cap0".into(),
                "us-east-1".into(),
                daemon_key.clone(),
                vec![hub_key.verifying_key()],
                audit_path.clone(),
                0,
            )
            .is_err(),
            "capacidade zero deve falhar fechado"
        );

        let mut guard = L10QuarantineGuard::try_new_with_queue_capacity(
            "jules-daemon-bp".into(),
            "us-east-1".into(),
            daemon_key.clone(),
            vec![hub_key.verifying_key()],
            audit_path.clone(),
            1,
        )
        .unwrap();
        assert_eq!(guard.audit_queue_capacity(), 1);

        // Exercita apply_quarantine_order_async e check_dispatch_allowed_async no caminho saudável.
        let order = signed_order(&hub_key, "q-async-bp-001", "fleet_coherence_breach");
        let ack = guard
            .apply_quarantine_order_async(order)
            .await
            .expect("apply_quarantine_order_async deve persistir e assinar ack");
        verify_quarantine_ack(&ack, &daemon_key.verifying_key()).unwrap();
        assert!(guard.is_quarantined());

        // Encerra o ator original e substitui o canal por um canal limitado (cap=1) sem consumidor
        // para exercitar backpressure determinístico (TrySendError::Full).
        guard.audit_writer_tx.take();
        if let Some(handle) = guard.audit_writer_handle.lock().unwrap().take() {
            handle.join().unwrap();
        }
        let (stalled_tx, stalled_rx) = mpsc::channel(1);
        let (dummy_reply_tx, _dummy_reply_rx) = oneshot::channel();
        stalled_tx
            .try_send(AuditWriteCommand {
                stage: "occupy_slot".into(),
                correlation_id: "slot-1".into(),
                intent_digest: vec![0u8; 32],
                error_code: String::new(),
                detail: String::new(),
                reply: AuditReplyChannel::Async(dummy_reply_tx),
            })
            .unwrap();
        guard.audit_writer_tx = Some(stalled_tx);

        let bp_err = guard
            .record_dispatch_audit_async("run_session_admitted", "corr-bp", &[0xaa; 32], "", "bp")
            .await
            .expect_err("fila cheia deve retornar AuditSinkFailed por backpressure");
        match bp_err {
            L10BlockError::AuditSinkFailed(msg) => {
                assert!(
                    msg.contains("backpressure"),
                    "mensagem deve indicar backpressure, obtido: {msg}"
                );
            }
            other => panic!("esperado AuditSinkFailed sob backpressure, obtido: {other:?}"),
        }
        assert!(!guard.audit_sink_healthy());

        // Fecha o receptor para exercitar erro explícito de canal fechado.
        drop(stalled_rx);
        let closed_err = guard
            .record_dispatch_audit_async(
                "run_session_admitted",
                "corr-closed",
                &[0xbb; 32],
                "",
                "closed",
            )
            .await
            .expect_err("canal fechado deve retornar AuditSinkFailed");
        match closed_err {
            L10BlockError::AuditSinkFailed(msg) => {
                assert!(
                    msg.contains("closed"),
                    "mensagem deve indicar canal fechado, obtido: {msg}"
                );
            }
            other => panic!("esperado AuditSinkFailed com canal fechado, obtido: {other:?}"),
        }

        drop(guard);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn writer_actor_reopens_audit_file_after_rotation() {
        let dir = unique_test_dir("writer-rotation");
        let audit_path = dir.join("correlated_audit.ndjson");
        let rotated_path = dir.join("correlated_audit.ndjson.1");
        let daemon_key = SigningKey::from_bytes(&[83u8; 32]);
        let hub_key = SigningKey::from_bytes(&[84u8; 32]);

        let guard = L10QuarantineGuard::try_new(
            "jules-daemon-rot".into(),
            "us-east-1".into(),
            daemon_key,
            vec![hub_key.verifying_key()],
            audit_path.clone(),
        )
        .unwrap();

        let rec1 = guard
            .record_dispatch_audit_async("pre_rotate", "corr-1", &[0x01; 32], "", "before")
            .await
            .unwrap();
        assert_eq!(rec1.logical_clock, 1);

        // Simula rotação externa do arquivo NDJSON; o ator deve reabrir o novo arquivo automaticamente.
        std::fs::rename(&audit_path, &rotated_path).unwrap();

        let rec2 = guard
            .record_dispatch_audit_async("post_rotate", "corr-2", &[0x02; 32], "", "after")
            .await
            .unwrap();
        assert_eq!(rec2.logical_clock, 2);
        assert_eq!(rec2.prev_hash, rec1.canonical_digest);

        let rotated_records = read_correlated_audit_log(&rotated_path).unwrap();
        assert_eq!(rotated_records.len(), 1);
        assert_eq!(rotated_records[0].stage, "pre_rotate");

        let current_records = read_correlated_audit_log(&audit_path).unwrap();
        assert_eq!(current_records.len(), 1);
        assert_eq!(current_records[0].stage, "post_rotate");

        drop(guard);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn persisted_attestation_preserves_and_enforces_workload_identity_binding() {
        use arkhe_federation_proto::{sign_attestation, verify_attestation, ContractError};

        let hub_key = SigningKey::from_bytes(&[91u8; 32]);
        let mut att = CrossValidationAttestation {
            protocol_version: PROTOCOL_VERSION.into(),
            hub_id: "hub-coord-b".into(),
            region_id: "eu-west-1".into(),
            subject_digest: vec![0x11; 32],
            approved: false,
            verdict_code: 2,
            attested_at_unix: 1_700_000_190,
            canonical_digest: vec![],
            signer_public_key: vec![],
            signature: vec![],
            workload_identity: Some(WorkloadIdentityBinding {
                workload_id: "arkhe-hub:hub-coord-b".into(),
                binary_sha256: vec![0x55; 32],
                trusted_base_manifest_digest: vec![0x66; 32],
                compiler_version: "rustc-1.100.1".into(),
            }),
        };
        sign_attestation(&mut att, &hub_key);

        let persisted = PersistedCrossValidationAttestation::from(&att);
        let json = serde_json::to_string(&persisted).unwrap();
        let parsed: PersistedCrossValidationAttestation = serde_json::from_str(&json).unwrap();
        let restored = CrossValidationAttestation::try_from(parsed).unwrap();
        verify_attestation(&restored, &hub_key.verifying_key()).expect(
            "CrossValidationAttestation restaurada com WorkloadIdentityBinding válido deve passar",
        );

        // Fail-closed: ausência de WorkloadIdentityBinding deve ser rejeitada.
        let mut missing_wl = restored.clone();
        missing_wl.workload_identity = None;
        sign_attestation(&mut missing_wl, &hub_key);
        assert!(matches!(
            verify_attestation(&missing_wl, &hub_key.verifying_key()),
            Err(ContractError::InvalidWorkloadIdentityBinding {
                kind: "CrossValidationAttestation",
                ..
            })
        ));
    }

    #[test]
    fn quarantine_fanout_retry_policy_contract_enforces_fail_closed_bounds() {
        use arkhe_federation_proto::{
            ContractError, MtlsServerResilienceConfig, QuarantineFanoutRetryPolicy,
        };
        use std::time::Duration;

        let resilience = MtlsServerResilienceConfig::default();
        assert!(resilience.validate().is_ok());
        assert!(matches!(
            MtlsServerResilienceConfig {
                concurrency_limit_per_connection: 0,
                ..resilience
            }
            .validate(),
            Err(ContractError::Transport(_))
        ));

        let policy = QuarantineFanoutRetryPolicy::default();
        assert_eq!(policy.max_retries, 2);
        assert_eq!(policy.backoff_for_retry(0), Duration::from_millis(20));
        assert_eq!(policy.backoff_for_retry(1), Duration::from_millis(40));
        assert!(policy.validate().is_ok());
        assert!(matches!(
            QuarantineFanoutRetryPolicy {
                max_retries: 2,
                base_backoff: Duration::ZERO,
            }
            .validate(),
            Err(ContractError::Transport(_))
        ));
    }

    #[test]
    fn public_l10_contract_reexports_are_frozen() {
        assert_eq!(
            crate::DEFAULT_AUDIT_QUEUE_CAPACITY,
            crate::l10_quarantine::DEFAULT_AUDIT_QUEUE_CAPACITY
        );
        let root_reader: fn(&Path) -> Result<Vec<CorrelatedAuditRecord>, String> =
            crate::read_correlated_audit_log;
        let mod_reader: fn(&Path) -> Result<Vec<CorrelatedAuditRecord>, String> =
            crate::l10_quarantine::read_correlated_audit_log;
        let missing = unique_test_dir("contract-reexport").join("absent.ndjson");
        assert!(root_reader(&missing).unwrap().is_empty());
        assert!(mod_reader(&missing).unwrap().is_empty());
        let _ = std::fs::remove_dir_all(missing.parent().unwrap());
        let _: std::marker::PhantomData<(
            crate::L10QuarantineGuard,
            crate::l10_quarantine::L10QuarantineGuard,
            crate::L10BlockError,
            crate::l10_quarantine::L10BlockError,
        )> = std::marker::PhantomData;
    }

    #[test]
    fn pqc_hybrid_and_mldsa65_quarantine_orders_enforce_pqc_strict_and_fail_closed() {
        use arkhe_pqc_core::keygen_ml_dsa_65_from_seed;

        let temp_root = unique_test_dir("pqc-quarantine-strict");
        let daemon_key = SigningKey::from_bytes(&[0x51u8; 32]);
        let legacy_ed = SigningKey::from_bytes(&[0x52u8; 32]);
        let hybrid_ed = SigningKey::from_bytes(&[0x53u8; 32]);
        let (_pk_h, hybrid_ml) = keygen_ml_dsa_65_from_seed(&[0x54u8; 32]);
        let (_pk_m, pure_ml) = keygen_ml_dsa_65_from_seed(&[0x55u8; 32]);

        let hybrid_key = PqcSigningKeyMaterial::hybrid(hybrid_ed, hybrid_ml);
        let pure_ml_key = PqcSigningKeyMaterial::ml_dsa_65(pure_ml);

        let trusted_pqc_keys = vec![
            PqcVerifyingKeyMaterial::ed25519_legacy(legacy_ed.verifying_key()),
            hybrid_key.verifying_key().unwrap(),
            pure_ml_key.verifying_key().unwrap(),
        ];

        // 1. Sob PqcStrict, ordem híbrida (Ed25519 + ML-DSA-65) é aceita, persiste em disco e bloqueia despachos.
        let hybrid_audit = temp_root.join("hybrid-audit.ndjson");
        let guard = L10QuarantineGuard::try_new_pqc(
            "jules-pqc-node".into(),
            "sa-east-1".into(),
            daemon_key.clone(),
            trusted_pqc_keys.clone(),
            PqcSignaturePolicy::PqcStrict,
            hybrid_audit.clone(),
        )
        .expect("guarda L10 PQC estrita deve inicializar com chaves híbridas e ML-DSA-65");
        assert_eq!(guard.pqc_policy(), PqcSignaturePolicy::PqcStrict);

        // 2. Downgrade clássico (Ed25519Legacy puro) deve ser rejeitado fail-closed sob PqcStrict.
        let legacy_order = signed_order(&legacy_ed, "q-legacy-downgrade", "downgrade_attempt");
        let legacy_err = guard
            .apply_quarantine_order(legacy_order)
            .expect_err("ordem apenas Ed25519 deve falhar sob PqcStrict");
        assert!(
            legacy_err.contains("downgrade clássico rejeitado")
                || legacy_err.contains("ClassicDowngradeRejected"),
            "erro inesperado para downgrade clássico: {legacy_err}"
        );
        assert!(
            !guard.is_quarantined(),
            "ordem clássica rejeitada não pode ativar quarentena"
        );

        // 3. Assinatura híbrida parcial/adulterada (metade Ed25519 ou metade ML-DSA-65 corrompida) deve falhar fechado.
        let mut hybrid_order = signed_order(&legacy_ed, "q-pqc-hybrid-001", "pqc_breach");
        sign_quarantine_order_pqc(&mut hybrid_order, &hybrid_key)
            .expect("assinatura híbrida deve suceder");

        let mut tampered_ed = hybrid_order.clone();
        // Corrompe byte na região da assinatura Ed25519 dentro do envelope ARKPQC1.
        tampered_ed.signature[12] ^= 0xFF;
        assert!(
            guard.apply_quarantine_order(tampered_ed).is_err(),
            "assinatura híbrida com metade Ed25519 corrompida deve falhar fechado"
        );

        let mut tampered_ml = hybrid_order.clone();
        // Corrompe byte no final da assinatura ML-DSA-65 dentro do envelope ARKPQC1.
        let last_idx = tampered_ml.signature.len() - 1;
        tampered_ml.signature[last_idx] ^= 0xFF;
        assert!(
            guard.apply_quarantine_order(tampered_ml).is_err(),
            "assinatura híbrida com metade ML-DSA-65 corrompida deve falhar fechado"
        );

        // 4. Ordem híbrida íntegra é aceita, persiste em disco e bloqueia despachos fail-closed.
        let ack = guard
            .apply_quarantine_order(hybrid_order)
            .expect("ordem híbrida íntegra deve ativar quarentena L10");
        assert_eq!(ack.order_id, "q-pqc-hybrid-001");
        assert!(guard.is_quarantined());
        assert!(matches!(
            guard.check_dispatch_allowed("run_session", "corr-pqc-1", b"digest-1"),
            Err(L10BlockError::NetworkQuarantined { ref order_id, .. })
                if order_id == "q-pqc-hybrid-001"
        ));
        drop(guard);

        // Recarrega do disco sob PqcStrict e garante que a quarentena híbrida permanece ativa.
        let reloaded = L10QuarantineGuard::try_new_pqc(
            "jules-pqc-node".into(),
            "sa-east-1".into(),
            daemon_key.clone(),
            trusted_pqc_keys.clone(),
            PqcSignaturePolicy::PqcStrict,
            hybrid_audit,
        )
        .expect("recarregamento de quarentena híbrida persistida deve suceder sob PqcStrict");
        assert!(reloaded.is_quarantined());
        assert_eq!(
            reloaded.active_order().unwrap().order_id,
            "q-pqc-hybrid-001"
        );

        // 5. Ordem ML-DSA-65 puro também funciona sob PqcStrict.
        let mldsa_audit = temp_root.join("mldsa-audit.ndjson");
        let guard_ml = L10QuarantineGuard::try_new_pqc(
            "jules-pqc-node-ml".into(),
            "sa-east-1".into(),
            daemon_key,
            trusted_pqc_keys,
            PqcSignaturePolicy::PqcStrict,
            mldsa_audit,
        )
        .expect("guarda L10 PQC estrita deve inicializar para ML-DSA-65");
        let mut ml_order = signed_order(&legacy_ed, "q-pqc-mldsa65-001", "pqc_mldsa65_breach");
        sign_quarantine_order_pqc(&mut ml_order, &pure_ml_key)
            .expect("assinatura ML-DSA-65 deve suceder");
        let ack_ml = guard_ml
            .apply_quarantine_order(ml_order)
            .expect("ordem ML-DSA-65 íntegra deve ativar quarentena L10");
        assert_eq!(ack_ml.order_id, "q-pqc-mldsa65-001");
        assert!(guard_ml.is_quarantined());

        let _ = std::fs::remove_dir_all(&temp_root);
    }
}
