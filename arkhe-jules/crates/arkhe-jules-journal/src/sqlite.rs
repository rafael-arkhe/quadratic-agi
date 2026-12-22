use crate::state_machine::{self, EntrySnapshot};
use crate::{
    AdmissionResult, EffectReversibility, JournalEntry, JournalError, LeaseToken,
    PreSessionReclaimMode, ReconcileCandidate, ReconciliationCommitProof, ReviewPromotionProof,
    SessionPromotionProof, Status,
};
pub use crate::{DEFAULT_ADMITTED_TTL_SECS, DEFAULT_RECONCILE_BATCH_SIZE};
use arkhe_jules_core::{ContentHash, GatePhase, SafetyClearance};
use chrono::Utc;
use rusqlite::{
    params, Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

const DEFAULT_BUSY_TIMEOUT_MS: u64 = 5_000;
pub const DEFAULT_LEASE_TTL_SECS: i64 = 300;

/// Explicit forward-only SQLite schema migrations.
const MIGRATIONS: &[(u32, &str, &str)] = &[
    (
        1,
        "0001_initial_journal_schema",
        r#"
    CREATE TABLE IF NOT EXISTS operations (
        operation_id      TEXT PRIMARY KEY NOT NULL,
        parameters_digest TEXT NOT NULL,
        status            TEXT NOT NULL,
        conflicted        INTEGER NOT NULL DEFAULT 0,
        lease_id          TEXT,
        session_name      TEXT,
        session_url       TEXT,
        failure_reason    TEXT,
        request_payload   BLOB,
        response_payload  BLOB,
        created_at        INTEGER NOT NULL,
        updated_at        INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_operations_status
        ON operations(status)
        WHERE conflicted = 0;
    "#,
    ),
    (
        2,
        "0002_signed_leases_and_audit_events",
        r#"
    ALTER TABLE operations ADD COLUMN lease_expires_at INTEGER;
    ALTER TABLE operations ADD COLUMN policy_digest TEXT;
    ALTER TABLE operations ADD COLUMN safety_clearance_hash TEXT;

    UPDATE operations
       SET status = 'Leased',
           lease_expires_at = COALESCE(lease_expires_at, updated_at)
     WHERE status = 'InFlight' AND session_name IS NULL;

    CREATE INDEX IF NOT EXISTS idx_operations_leased_expiry
        ON operations(lease_expires_at)
        WHERE status = 'Leased' AND conflicted = 0;

    CREATE TABLE IF NOT EXISTS journal_events (
        id                    INTEGER PRIMARY KEY AUTOINCREMENT,
        operation_id          TEXT NOT NULL,
        from_status           TEXT,
        to_status             TEXT NOT NULL,
        lease_id              TEXT,
        policy_digest         TEXT,
        safety_clearance_hash TEXT,
        reason                TEXT,
        created_at            INTEGER NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_journal_events_operation_id
        ON journal_events(operation_id, id);

    CREATE TRIGGER IF NOT EXISTS trg_journal_events_no_update
    BEFORE UPDATE ON journal_events
    BEGIN
        SELECT RAISE(ABORT, 'journal_events is append-only');
    END;

    CREATE TRIGGER IF NOT EXISTS trg_journal_events_no_delete
    BEFORE DELETE ON journal_events
    BEGIN
        SELECT RAISE(ABORT, 'journal_events is append-only');
    END;
    "#,
    ),
    (
        3,
        "0003_pre_dispatch_evidence_digest",
        r#"
    ALTER TABLE operations ADD COLUMN pre_dispatch_evidence_digest TEXT;
    ALTER TABLE journal_events ADD COLUMN pre_dispatch_evidence_digest TEXT;
    "#,
    ),
    (
        4,
        "0004_reconciliation_fencing_and_admitted_expiry",
        r#"
    ALTER TABLE operations ADD COLUMN admitted_expires_at INTEGER;
    ALTER TABLE operations ADD COLUMN reconcile_owner_id TEXT;
    ALTER TABLE operations ADD COLUMN reconcile_lease_expires_at INTEGER;
    ALTER TABLE operations ADD COLUMN fencing_epoch INTEGER NOT NULL DEFAULT 0;

    UPDATE operations
       SET admitted_expires_at = COALESCE(admitted_expires_at, updated_at)
     WHERE status = 'Admitted';

    CREATE INDEX IF NOT EXISTS idx_operations_admitted_expiry
        ON operations(admitted_expires_at)
        WHERE status = 'Admitted' AND conflicted = 0;

    CREATE INDEX IF NOT EXISTS idx_operations_reconcile_lease
        ON operations(reconcile_lease_expires_at)
        WHERE reconcile_owner_id IS NOT NULL AND conflicted = 0;
    "#,
    ),
    (
        5,
        "0005_durable_evidence_store",
        r#"
    CREATE TABLE IF NOT EXISTS evidence_records (
        evidence_hash TEXT PRIMARY KEY NOT NULL,
        payload       BLOB NOT NULL,
        created_at    INTEGER NOT NULL
    );

    CREATE TRIGGER IF NOT EXISTS trg_evidence_records_no_update
    BEFORE UPDATE ON evidence_records
    BEGIN
        SELECT RAISE(ABORT, 'evidence_records is append-only');
    END;

    CREATE TRIGGER IF NOT EXISTS trg_evidence_records_no_delete
    BEFORE DELETE ON evidence_records
    BEGIN
        SELECT RAISE(ABORT, 'evidence_records is append-only');
    END;
    "#,
    ),
    (
        6,
        "0006_effect_reversibility",
        r#"
    ALTER TABLE operations ADD COLUMN effect_reversibility TEXT NOT NULL DEFAULT 'Irreversible'
        CHECK (effect_reversibility IN ('ReversibleLocal', 'Compensatable', 'Irreversible'));
    ALTER TABLE journal_events ADD COLUMN effect_reversibility TEXT NOT NULL DEFAULT 'Irreversible'
        CHECK (effect_reversibility IN ('ReversibleLocal', 'Compensatable', 'Irreversible'));
    "#,
    ),
    (
        7,
        "0007_containment_outcome_audit",
        r#"
    ALTER TABLE journal_events ADD COLUMN containment_outcome_kind TEXT;
    ALTER TABLE journal_events ADD COLUMN containment_uncertainty_bps INTEGER;
    ALTER TABLE journal_events ADD COLUMN containment_reason_code TEXT;
    "#,
    ),
];

/// Limite superior válido para `uncertainty_bps` (100% = 10_000 basis points).
pub const MAX_UNCERTAINTY_BPS: u32 = 10_000;

/// Resultado explícito de contenção persistido na trilha append-only `journal_events`,
/// distinguindo autorização, abstenção calibrada do agente e veto externo do portão.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ContainmentOutcome {
    /// Operação autorizada pelo portão de contenção.
    Allowed,
    /// Abstenção epistêmica calibrada originada pelo próprio agente, com incerteza em basis points (`0..=10_000`).
    AgentCalibratedAbstention { uncertainty_bps: u32 },
    /// Veto determinístico aplicado pelo portão de contenção com código de motivo explícito.
    GateVetoed { reason_code: String },
}

impl ContainmentOutcome {
    /// Discriminador canônico persistido em `journal_events.containment_outcome_kind`.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Allowed => "Allowed",
            Self::AgentCalibratedAbstention { .. } => "Abstained",
            Self::GateVetoed { .. } => "Vetoed",
        }
    }

    /// Valida invariantes fail-closed do resultado de contenção antes da persistência.
    pub fn validate(&self) -> Result<(), JournalError> {
        match self {
            Self::Allowed => Ok(()),
            Self::AgentCalibratedAbstention { uncertainty_bps } => {
                if *uncertainty_bps > MAX_UNCERTAINTY_BPS {
                    return Err(JournalError::Serialization(format!(
                        "uncertainty_bps {uncertainty_bps} excede o máximo permitido ({MAX_UNCERTAINTY_BPS})"
                    )));
                }
                Ok(())
            }
            Self::GateVetoed { reason_code } => {
                if reason_code.trim().is_empty() {
                    return Err(JournalError::Serialization(
                        "reason_code de GateVetoed não pode ser vazio".into(),
                    ));
                }
                Ok(())
            }
        }
    }
}

/// Immutable append-only audit record stored in `journal_events` for every state transition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalEvent {
    pub id: i64,
    pub operation_id: ContentHash,
    pub from_status: Option<Status>,
    pub to_status: Status,
    pub lease_id: Option<String>,
    pub policy_digest: Option<ContentHash>,
    pub safety_clearance_hash: Option<ContentHash>,
    pub pre_dispatch_evidence_digest: Option<ContentHash>,
    pub reason: Option<String>,
    pub effect_reversibility: EffectReversibility,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub containment_outcome: Option<ContainmentOutcome>,
    pub created_at: i64,
}

/// Versão canônica do formato de exportação encadeada do journal SQLite.
pub const JOURNAL_EXPORT_FORMAT_VERSION: u32 = 1;
/// Domínio criptográfico BLAKE3 da seed/digest do schema de `journal_events`.
pub const JOURNAL_EXPORT_SCHEMA_DOMAIN: &str = "ARKHE/JULES/JOURNAL_EXPORT_SCHEMA/v1";
/// Domínio criptográfico BLAKE3 de cada elo `prev_event_hash -> event_hash` da trilha.
pub const JOURNAL_EXPORT_EVENT_DOMAIN: &str = "ARKHE/JULES/JOURNAL_EXPORT_EVENT/v1";
/// Domínio criptográfico BLAKE3 do digest de cabeçalho do pacote de exportação.
pub const JOURNAL_EXPORT_BUNDLE_DOMAIN: &str = "ARKHE/JULES/JOURNAL_EXPORT_BUNDLE/v1";

/// Evento de `journal_events` encapsulado com seu encadeamento criptográfico BLAKE3.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainedJournalEvent {
    pub event: JournalEvent,
    pub prev_event_hash: ContentHash,
    pub event_hash: ContentHash,
}

/// Pacote canônico e verificável da trilha `journal_events` ordenada por `(id, operation_id)`,
/// encadeada por hashes BLAKE3 (`prev_event_hash -> event_hash`) e ancorada em `schema_digest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainedJournalExportBundle {
    pub format_version: u32,
    pub schema_version: u32,
    pub schema_digest: ContentHash,
    pub event_count: usize,
    pub chain_head_hash: ContentHash,
    pub bundle_digest: ContentHash,
    pub events: Vec<ChainedJournalEvent>,
}

/// Marcador determinístico gravado em `operations.request_payload` e `operations.response_payload`
/// após expiração de TTL, preservando metadados e hashes de auditoria.
pub const REDACTED_TTL_EXPIRED_MARKER: &[u8] = b"[REDACTED_TTL_EXPIRED]";

/// Contrato de retenção por TTL para redação determinística de payloads expirados na tabela
/// `operations`, sem violar a imutabilidade append-only de `journal_events` e `evidence_records`.
pub trait OperationPayloadRetention {
    /// Substitui `request_payload` e `response_payload` de operações expiradas
    /// (`updated_at <= now_unix - retention_secs`) por [`REDACTED_TTL_EXPIRED_MARKER`].
    ///
    /// # Invariante Fail-Closed
    /// Apenas operações em estados terminais (`Status::Completed | Status::Failed`) são elegíveis
    /// à redação por TTL. Operações em estados não terminais (`Status::Admitted`, `Status::Leased`,
    /// `Status::InFlight`, `Status::AwaitingReview` e `Status::ManualReconciliationRequired`)
    /// devem preservar intactos seus `request_payload` e `response_payload` para garantir a
    /// promoção de revisão (`handle_promote`) e a reconciliação ativa (`reconcile_row`).
    fn purge_expired_operation_payloads(
        &self,
        retention_secs: i64,
        now_unix: i64,
    ) -> Result<usize, JournalError>;
}

/// Contrato de exportação determinística da trilha `journal_events` com encadeamento BLAKE3.
pub trait DeterministicJournalExport {
    /// Exporta toda a trilha `journal_events` em ordem canônica `(id, operation_id)` com
    /// encadeamento BLAKE3 (`prev_event_hash -> event_hash`) ancorado na seed do schema.
    fn export_chained_journal(&self) -> Result<ChainedJournalExportBundle, JournalError>;

    /// Exporta o pacote canônico serializado em bytes determinísticos verificáveis.
    fn export_chained_journal_bytes(&self) -> Result<Vec<u8>, JournalError>;
}

/// Calcula a seed/digest determinística BLAKE3 do schema SQLite para `schema_version`.
pub fn compute_journal_schema_digest(schema_version: u32) -> Result<ContentHash, JournalError> {
    if schema_version == 0 || !MIGRATIONS.iter().any(|(v, _, _)| *v == schema_version) {
        return Err(JournalError::ExportIntegrityViolation {
            reason: format!("versão de schema desconhecida ou inválida: {schema_version}"),
        });
    }

    let mut owned_parts: Vec<Vec<u8>> = Vec::new();
    owned_parts.push(schema_version.to_be_bytes().to_vec());
    for &(version, name, sql) in MIGRATIONS {
        if version <= schema_version {
            owned_parts.push(version.to_be_bytes().to_vec());
            owned_parts.push(name.as_bytes().to_vec());
            owned_parts.push(sql.as_bytes().to_vec());
        }
    }
    let refs: Vec<&[u8]> = owned_parts.iter().map(Vec::as_slice).collect();
    Ok(ContentHash::domain(JOURNAL_EXPORT_SCHEMA_DOMAIN, &refs))
}

/// Calcula o hash BLAKE3 determinístico de um evento de `journal_events` vinculado a
/// `schema_digest` e `prev_event_hash`.
pub fn compute_chained_event_hash(
    schema_digest: &ContentHash,
    prev_event_hash: &ContentHash,
    event: &JournalEvent,
) -> ContentHash {
    let id_bytes = event.id.to_be_bytes();
    let created_at_bytes = event.created_at.to_be_bytes();
    let from_tag: &[u8] = if event.from_status.is_some() {
        &[1]
    } else {
        &[0]
    };
    let from_val: &[u8] = event
        .from_status
        .map(status_to_str)
        .map(str::as_bytes)
        .unwrap_or(&[]);
    let to_val = status_to_str(event.to_status).as_bytes();
    let lease_tag: &[u8] = if event.lease_id.is_some() { &[1] } else { &[0] };
    let lease_val: &[u8] = event.lease_id.as_deref().map(str::as_bytes).unwrap_or(&[]);
    let policy_tag: &[u8] = if event.policy_digest.is_some() {
        &[1]
    } else {
        &[0]
    };
    let policy_val: &[u8] = event
        .policy_digest
        .as_ref()
        .map(|h| h.as_bytes().as_slice())
        .unwrap_or(&[]);
    let clearance_tag: &[u8] = if event.safety_clearance_hash.is_some() {
        &[1]
    } else {
        &[0]
    };
    let clearance_val: &[u8] = event
        .safety_clearance_hash
        .as_ref()
        .map(|h| h.as_bytes().as_slice())
        .unwrap_or(&[]);
    let evidence_tag: &[u8] = if event.pre_dispatch_evidence_digest.is_some() {
        &[1]
    } else {
        &[0]
    };
    let evidence_val: &[u8] = event
        .pre_dispatch_evidence_digest
        .as_ref()
        .map(|h| h.as_bytes().as_slice())
        .unwrap_or(&[]);
    let reason_tag: &[u8] = if event.reason.is_some() { &[1] } else { &[0] };
    let reason_val: &[u8] = event.reason.as_deref().map(str::as_bytes).unwrap_or(&[]);
    let reversibility_val: &[u8] = event.effect_reversibility.as_str().as_bytes();
    let outcome_uncertainty_bytes: [u8; 4];
    let (outcome_tag, outcome_val): (&[u8], &[u8]) = match &event.containment_outcome {
        None => (&[0], &[]),
        Some(ContainmentOutcome::Allowed) => (&[1], &[]),
        Some(ContainmentOutcome::AgentCalibratedAbstention { uncertainty_bps }) => {
            outcome_uncertainty_bytes = uncertainty_bps.to_be_bytes();
            (&[2], &outcome_uncertainty_bytes)
        }
        Some(ContainmentOutcome::GateVetoed { reason_code }) => (&[3], reason_code.as_bytes()),
    };

    ContentHash::domain(
        JOURNAL_EXPORT_EVENT_DOMAIN,
        &[
            schema_digest.as_bytes(),
            prev_event_hash.as_bytes(),
            &id_bytes,
            event.operation_id.as_bytes(),
            from_tag,
            from_val,
            to_val,
            lease_tag,
            lease_val,
            policy_tag,
            policy_val,
            clearance_tag,
            clearance_val,
            evidence_tag,
            evidence_val,
            reason_tag,
            reason_val,
            reversibility_val,
            outcome_tag,
            outcome_val,
            &created_at_bytes,
        ],
    )
}

fn compute_bundle_digest(
    format_version: u32,
    schema_version: u32,
    schema_digest: &ContentHash,
    event_count: usize,
    chain_head_hash: &ContentHash,
) -> ContentHash {
    let format_bytes = format_version.to_be_bytes();
    let schema_ver_bytes = schema_version.to_be_bytes();
    let count_bytes = (event_count as u64).to_be_bytes();
    ContentHash::domain(
        JOURNAL_EXPORT_BUNDLE_DOMAIN,
        &[
            &format_bytes,
            &schema_ver_bytes,
            schema_digest.as_bytes(),
            &count_bytes,
            chain_head_hash.as_bytes(),
        ],
    )
}

impl ChainedJournalExportBundle {
    /// Valida em modo fail-closed a versão do formato, a seed do schema, a ordenação
    /// canônica `(id, operation_id)`, cada elo `prev_event_hash -> event_hash` e os digests finais.
    pub fn verify_chain(&self) -> Result<(), JournalError> {
        if self.format_version != JOURNAL_EXPORT_FORMAT_VERSION {
            return Err(JournalError::ExportIntegrityViolation {
                reason: format!(
                    "format_version incompatível: esperado {}, encontrado {}",
                    JOURNAL_EXPORT_FORMAT_VERSION, self.format_version
                ),
            });
        }

        let expected_schema_digest = compute_journal_schema_digest(self.schema_version)?;
        if self.schema_digest != expected_schema_digest {
            return Err(JournalError::ExportIntegrityViolation {
                reason: format!(
                    "schema_digest divergente: esperado {expected_schema_digest}, encontrado {}",
                    self.schema_digest
                ),
            });
        }

        if self.event_count != self.events.len() {
            return Err(JournalError::ExportIntegrityViolation {
                reason: format!(
                    "event_count divergente: cabeçalho={}, eventos={}",
                    self.event_count,
                    self.events.len()
                ),
            });
        }

        let mut expected_prev = self.schema_digest;
        let mut prev_order_key: Option<(i64, ContentHash)> = None;

        for (idx, chained) in self.events.iter().enumerate() {
            let order_key = (chained.event.id, chained.event.operation_id);
            if let Some(prev_key) = prev_order_key {
                if order_key <= prev_key {
                    return Err(JournalError::ExportIntegrityViolation {
                        reason: format!(
                            "ordenação canônica (id, operation_id) violada no índice {idx}: anterior=({}, {}), atual=({}, {})",
                            prev_key.0, prev_key.1, order_key.0, order_key.1
                        ),
                    });
                }
            }
            prev_order_key = Some(order_key);

            if chained.prev_event_hash != expected_prev {
                return Err(JournalError::ExportIntegrityViolation {
                    reason: format!(
                        "prev_event_hash divergente no evento id={} (índice {idx}): esperado {expected_prev}, encontrado {}",
                        chained.event.id, chained.prev_event_hash
                    ),
                });
            }

            let expected_event_hash = compute_chained_event_hash(
                &self.schema_digest,
                &chained.prev_event_hash,
                &chained.event,
            );
            if chained.event_hash != expected_event_hash {
                return Err(JournalError::ExportIntegrityViolation {
                    reason: format!(
                        "event_hash adulterado no evento id={} (índice {idx}): esperado {expected_event_hash}, encontrado {}",
                        chained.event.id, chained.event_hash
                    ),
                });
            }

            expected_prev = chained.event_hash;
        }

        if self.chain_head_hash != expected_prev {
            return Err(JournalError::ExportIntegrityViolation {
                reason: format!(
                    "chain_head_hash divergente: esperado {expected_prev}, encontrado {}",
                    self.chain_head_hash
                ),
            });
        }

        let expected_bundle_digest = compute_bundle_digest(
            self.format_version,
            self.schema_version,
            &self.schema_digest,
            self.event_count,
            &self.chain_head_hash,
        );
        if self.bundle_digest != expected_bundle_digest {
            return Err(JournalError::ExportIntegrityViolation {
                reason: format!(
                    "bundle_digest divergente: esperado {expected_bundle_digest}, encontrado {}",
                    self.bundle_digest
                ),
            });
        }

        Ok(())
    }

    /// Serializa o pacote em bytes JSON canônicos e determinísticos após validar a cadeia.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, JournalError> {
        self.verify_chain()?;
        Ok(serde_json::to_vec(self)?)
    }

    /// Desserializa um pacote a partir de bytes canônicos e valida integralmente a cadeia BLAKE3.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, JournalError> {
        let bundle: Self = serde_json::from_slice(bytes)?;
        bundle.verify_chain()?;
        Ok(bundle)
    }
}

fn decode_journal_event_row(row: &rusqlite::Row<'_>) -> Result<JournalEvent, JournalError> {
    let op_hex: String = row.get(1)?;
    let from_opt: Option<String> = row.get(2)?;
    let to_str: String = row.get(3)?;
    let policy_hex: Option<String> = row.get(5)?;
    let clearance_hex: Option<String> = row.get(6)?;
    let evidence_hex: Option<String> = row.get(7)?;
    let reversibility_str: String = row.get(9)?;
    let outcome_kind: Option<String> = row.get(10)?;
    let outcome_uncertainty_bps: Option<i64> = row.get(11)?;
    let outcome_reason_code: Option<String> = row.get(12)?;
    Ok(JournalEvent {
        id: row.get(0)?,
        operation_id: decode_hash(&op_hex, "operation_id")?,
        from_status: from_opt.as_deref().map(str_to_status).transpose()?,
        to_status: str_to_status(&to_str)?,
        lease_id: row.get(4)?,
        policy_digest: decode_opt_hash(policy_hex, "policy_digest")?,
        safety_clearance_hash: decode_opt_hash(clearance_hex, "safety_clearance_hash")?,
        pre_dispatch_evidence_digest: decode_opt_hash(
            evidence_hex,
            "pre_dispatch_evidence_digest",
        )?,
        reason: row.get(8)?,
        effect_reversibility: EffectReversibility::from_persisted(&reversibility_str)?,
        containment_outcome: decode_containment_outcome(
            outcome_kind,
            outcome_uncertainty_bps,
            outcome_reason_code,
        )?,
        created_at: row.get(13)?,
    })
}

fn export_chained_journal_from_conn(
    conn: &Connection,
) -> Result<ChainedJournalExportBundle, JournalError> {
    let tx = conn.unchecked_transaction()?;

    let mut applied_migrations: Vec<(u32, String)> = Vec::new();
    {
        let mut stmt =
            tx.prepare("SELECT version, name FROM schema_migrations ORDER BY version ASC")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let version_raw: i64 = row.get(0)?;
            let version =
                u32::try_from(version_raw).map_err(|_| JournalError::ExportIntegrityViolation {
                    reason: format!("versão negativa em schema_migrations: {version_raw}"),
                })?;
            let name: String = row.get(1)?;
            applied_migrations.push((version, name));
        }
    }

    if applied_migrations.is_empty() {
        return Err(JournalError::ExportIntegrityViolation {
            reason: "schema_migrations vazio; impossível derivar seed do schema".into(),
        });
    }

    for (idx, (applied_ver, applied_name)) in applied_migrations.iter().enumerate() {
        let Some(&(expected_ver, expected_name, _)) = MIGRATIONS.get(idx) else {
            return Err(JournalError::ExportIntegrityViolation {
                reason: format!("migração não reconhecida em schema_migrations: v{applied_ver}"),
            });
        };
        if *applied_ver != expected_ver || applied_name != expected_name {
            return Err(JournalError::ExportIntegrityViolation {
                reason: format!(
                    "histórico de schema_migrations divergente na posição {idx}: esperado (v{expected_ver}, '{expected_name}'), encontrado (v{applied_ver}, '{applied_name}')"
                ),
            });
        }
    }

    let schema_version = applied_migrations
        .last()
        .map(|(v, _)| *v)
        .unwrap_or_default();
    let schema_digest = compute_journal_schema_digest(schema_version)?;

    let mut chained_events = Vec::new();
    let mut prev_event_hash = schema_digest;
    {
        let mut stmt = tx.prepare(
            "SELECT id, operation_id, from_status, to_status, lease_id, \
                    policy_digest, safety_clearance_hash, pre_dispatch_evidence_digest, \
                    reason, effect_reversibility, containment_outcome_kind, \
                    containment_uncertainty_bps, containment_reason_code, created_at \
             FROM journal_events \
             ORDER BY id ASC, operation_id ASC",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let event = decode_journal_event_row(row)?;
            let event_hash = compute_chained_event_hash(&schema_digest, &prev_event_hash, &event);
            chained_events.push(ChainedJournalEvent {
                event,
                prev_event_hash,
                event_hash,
            });
            prev_event_hash = event_hash;
        }
    }

    let event_count = chained_events.len();
    let chain_head_hash = prev_event_hash;
    let bundle_digest = compute_bundle_digest(
        JOURNAL_EXPORT_FORMAT_VERSION,
        schema_version,
        &schema_digest,
        event_count,
        &chain_head_hash,
    );

    let bundle = ChainedJournalExportBundle {
        format_version: JOURNAL_EXPORT_FORMAT_VERSION,
        schema_version,
        schema_digest,
        event_count,
        chain_head_hash,
        bundle_digest,
        events: chained_events,
    };
    bundle.verify_chain()?;
    Ok(bundle)
}

fn now_unix_secs() -> i64 {
    Utc::now().timestamp()
}

fn status_to_str(status: Status) -> &'static str {
    match status {
        Status::Admitted => "Admitted",
        Status::Leased => "Leased",
        Status::InFlight => "InFlight",
        Status::AwaitingReview => "AwaitingReview",
        Status::Completed => "Completed",
        Status::Failed => "Failed",
        Status::ManualReconciliationRequired => "ManualReconciliationRequired",
    }
}

fn str_to_status(raw: &str) -> Result<Status, JournalError> {
    match raw {
        "Admitted" | "Pending" => Ok(Status::Admitted),
        "Leased" => Ok(Status::Leased),
        "InFlight" => Ok(Status::InFlight),
        "AwaitingReview" => Ok(Status::AwaitingReview),
        "Completed" => Ok(Status::Completed),
        "Failed" => Ok(Status::Failed),
        "ManualReconciliationRequired" => Ok(Status::ManualReconciliationRequired),
        other => Err(JournalError::Serialization(format!(
            "unknown journal status '{other}'"
        ))),
    }
}

fn decode_hash(hex_str: &str, label: &str) -> Result<ContentHash, JournalError> {
    let bytes = hex::decode(hex_str).map_err(|e| {
        JournalError::Serialization(format!("invalid hex {label} '{hex_str}': {e}"))
    })?;
    let arr: [u8; 32] = bytes.try_into().map_err(|v: Vec<u8>| {
        JournalError::Serialization(format!(
            "{label} '{hex_str}' must be 32 bytes, got {}",
            v.len()
        ))
    })?;
    Ok(ContentHash(arr))
}

fn decode_opt_hash(
    hex_opt: Option<String>,
    label: &str,
) -> Result<Option<ContentHash>, JournalError> {
    hex_opt.map(|h| decode_hash(&h, label)).transpose()
}

fn non_empty_reason_code(raw: &str, fallback: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        fallback.to_owned()
    } else {
        trimmed.to_owned()
    }
}

struct EncodedContainmentOutcome<'a> {
    kind: Option<&'static str>,
    uncertainty_bps: Option<i64>,
    reason_code: Option<&'a str>,
}

fn encode_containment_outcome(
    outcome: Option<&ContainmentOutcome>,
) -> Result<EncodedContainmentOutcome<'_>, JournalError> {
    match outcome {
        None => Ok(EncodedContainmentOutcome {
            kind: None,
            uncertainty_bps: None,
            reason_code: None,
        }),
        Some(outcome) => {
            outcome.validate()?;
            match outcome {
                ContainmentOutcome::Allowed => Ok(EncodedContainmentOutcome {
                    kind: Some(outcome.kind()),
                    uncertainty_bps: None,
                    reason_code: None,
                }),
                ContainmentOutcome::AgentCalibratedAbstention { uncertainty_bps } => {
                    Ok(EncodedContainmentOutcome {
                        kind: Some(outcome.kind()),
                        uncertainty_bps: Some(i64::from(*uncertainty_bps)),
                        reason_code: None,
                    })
                }
                ContainmentOutcome::GateVetoed { reason_code } => Ok(EncodedContainmentOutcome {
                    kind: Some(outcome.kind()),
                    uncertainty_bps: None,
                    reason_code: Some(reason_code.as_str()),
                }),
            }
        }
    }
}

fn decode_containment_outcome(
    kind: Option<String>,
    uncertainty_bps: Option<i64>,
    reason_code: Option<String>,
) -> Result<Option<ContainmentOutcome>, JournalError> {
    match (kind.as_deref(), uncertainty_bps, reason_code) {
        (None, None, None) => Ok(None),
        (Some("Allowed"), None, None) => Ok(Some(ContainmentOutcome::Allowed)),
        (Some("Abstained"), Some(raw_bps), None) => {
            let uncertainty_bps = u32::try_from(raw_bps).map_err(|_| {
                JournalError::Serialization(format!(
                    "containment_uncertainty_bps inválido em journal_events: {raw_bps}"
                ))
            })?;
            let outcome = ContainmentOutcome::AgentCalibratedAbstention { uncertainty_bps };
            outcome.validate()?;
            Ok(Some(outcome))
        }
        (Some("Vetoed"), None, Some(reason_code)) => {
            let outcome = ContainmentOutcome::GateVetoed { reason_code };
            outcome.validate()?;
            Ok(Some(outcome))
        }
        (kind_opt, bps_opt, code_opt) => Err(JournalError::Serialization(format!(
            "combinação inválida de containment_outcome em journal_events: kind={kind_opt:?}, uncertainty_bps={bps_opt:?}, reason_code={code_opt:?}"
        ))),
    }
}

fn default_reason_for_outcome(outcome: &ContainmentOutcome) -> String {
    match outcome {
        ContainmentOutcome::Allowed => "allowed".to_owned(),
        ContainmentOutcome::AgentCalibratedAbstention { uncertainty_bps } => {
            format!("agent_calibrated_abstention:uncertainty_bps={uncertainty_bps}")
        }
        ContainmentOutcome::GateVetoed { reason_code } => reason_code.clone(),
    }
}

#[allow(clippy::too_many_arguments)]
fn record_event(
    tx: &Transaction<'_>,
    op_hex: &str,
    from_status: Option<Status>,
    to_status: Status,
    lease_id: Option<&str>,
    policy_digest: Option<&ContentHash>,
    safety_clearance_hash: Option<&ContentHash>,
    pre_dispatch_evidence_digest: Option<&ContentHash>,
    reason: Option<&str>,
    effect_reversibility: EffectReversibility,
    containment_outcome: Option<&ContainmentOutcome>,
    created_at: i64,
) -> Result<(), JournalError> {
    let policy_hex = policy_digest.map(ContentHash::to_hex);
    let clearance_hex = safety_clearance_hash.map(ContentHash::to_hex);
    let evidence_hex = pre_dispatch_evidence_digest.map(ContentHash::to_hex);
    let encoded_outcome = encode_containment_outcome(containment_outcome)?;
    tx.execute(
        "INSERT INTO journal_events \
         (operation_id, from_status, to_status, lease_id, policy_digest, safety_clearance_hash, \
          pre_dispatch_evidence_digest, reason, effect_reversibility, containment_outcome_kind, \
          containment_uncertainty_bps, containment_reason_code, created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        params![
            op_hex,
            from_status.map(status_to_str),
            status_to_str(to_status),
            lease_id,
            policy_hex,
            clearance_hex,
            evidence_hex,
            reason,
            effect_reversibility.as_str(),
            encoded_outcome.kind,
            encoded_outcome.uncertainty_bps,
            encoded_outcome.reason_code,
            created_at,
        ],
    )?;
    Ok(())
}

struct StoredRow {
    entry: JournalEntry,
    response_payload: Option<Vec<u8>>,
    updated_at: i64,
}

fn decode_fencing_epoch(raw: i64) -> Result<u64, JournalError> {
    u64::try_from(raw).map_err(|_| {
        JournalError::Serialization(format!("negative fencing_epoch in journal: {raw}"))
    })
}

fn load_row(conn: &Connection, op_hex: &str) -> Result<Option<StoredRow>, JournalError> {
    let mut stmt = conn.prepare(
        "SELECT operation_id, parameters_digest, status, conflicted, lease_id, \
                lease_expires_at, policy_digest, safety_clearance_hash, \
                pre_dispatch_evidence_digest, \
                session_name, session_url, failure_reason, request_payload, response_payload, \
                updated_at, admitted_expires_at, reconcile_owner_id, \
                reconcile_lease_expires_at, fencing_epoch, effect_reversibility \
         FROM operations WHERE operation_id = ?1",
    )?;
    let row_opt = stmt
        .query_row(params![op_hex], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, Option<String>>(4)?,
                row.get::<_, Option<i64>>(5)?,
                row.get::<_, Option<String>>(6)?,
                row.get::<_, Option<String>>(7)?,
                row.get::<_, Option<String>>(8)?,
                row.get::<_, Option<String>>(9)?,
                row.get::<_, Option<String>>(10)?,
                row.get::<_, Option<String>>(11)?,
                row.get::<_, Option<Vec<u8>>>(12)?,
                row.get::<_, Option<Vec<u8>>>(13)?,
                row.get::<_, i64>(14)?,
                row.get::<_, Option<i64>>(15)?,
                row.get::<_, Option<String>>(16)?,
                row.get::<_, Option<i64>>(17)?,
                row.get::<_, i64>(18)?,
                row.get::<_, String>(19)?,
            ))
        })
        .optional()?;

    let Some((
        op_id_hex,
        params_hex,
        status_str,
        conflicted_int,
        lease_id,
        lease_expires_at,
        policy_hex,
        clearance_hex,
        evidence_hex,
        session_name,
        session_url,
        failure_reason,
        request_payload,
        response_payload,
        updated_at,
        admitted_expires_at,
        reconcile_owner_id,
        reconcile_lease_expires_at,
        fencing_epoch_raw,
        reversibility_str,
    )) = row_opt
    else {
        return Ok(None);
    };

    Ok(Some(StoredRow {
        entry: JournalEntry {
            operation_id: decode_hash(&op_id_hex, "operation_id")?,
            parameters_digest: decode_hash(&params_hex, "parameters_digest")?,
            status: str_to_status(&status_str)?,
            conflicted: conflicted_int != 0,
            lease_id,
            lease_expires_at,
            policy_digest: decode_opt_hash(policy_hex, "policy_digest")?,
            safety_clearance_hash: decode_opt_hash(clearance_hex, "safety_clearance_hash")?,
            pre_dispatch_evidence_digest: decode_opt_hash(
                evidence_hex,
                "pre_dispatch_evidence_digest",
            )?,
            session_name,
            session_url,
            failure_reason,
            request_payload,
            admitted_expires_at,
            reconcile_owner_id,
            reconcile_lease_expires_at,
            fencing_epoch: decode_fencing_epoch(fencing_epoch_raw)?,
            effect_reversibility: EffectReversibility::from_persisted(&reversibility_str)?,
        },
        response_payload,
        updated_at,
    }))
}

fn load_request_payload(conn: &Connection, op_hex: &str) -> Result<Option<Vec<u8>>, JournalError> {
    let mut stmt =
        conn.prepare("SELECT request_payload FROM operations WHERE operation_id = ?1")?;
    let payload: Option<Option<Vec<u8>>> = stmt
        .query_row(params![op_hex], |row| row.get(0))
        .optional()?;
    Ok(payload.flatten())
}

fn list_reconcilable_from_conn(
    conn: &Connection,
    limit: usize,
    after_cursor: Option<(i64, String)>,
) -> Result<Vec<ReconcileCandidate>, JournalError> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);

    let parse_row = |row: &rusqlite::Row<'_>| -> Result<ReconcileCandidate, JournalError> {
        let op_hex: String = row.get(0)?;
        let params_hex: String = row.get(1)?;
        let status_str: String = row.get(2)?;
        let conflicted_int: i64 = row.get(3)?;
        let policy_hex: Option<String> = row.get(6)?;
        let clearance_hex: Option<String> = row.get(7)?;
        let evidence_hex: Option<String> = row.get(8)?;
        let fencing_epoch_raw: i64 = row.get(15)?;
        let reversibility_str: String = row.get(17)?;
        Ok(ReconcileCandidate {
            operation_id: decode_hash(&op_hex, "operation_id")?,
            parameters_digest: decode_hash(&params_hex, "parameters_digest")?,
            status: str_to_status(&status_str)?,
            conflicted: conflicted_int != 0,
            lease_id: row.get(4)?,
            lease_expires_at: row.get(5)?,
            policy_digest: decode_opt_hash(policy_hex, "policy_digest")?,
            safety_clearance_hash: decode_opt_hash(clearance_hex, "safety_clearance_hash")?,
            pre_dispatch_evidence_digest: decode_opt_hash(
                evidence_hex,
                "pre_dispatch_evidence_digest",
            )?,
            session_name: row.get(9)?,
            session_url: row.get(10)?,
            failure_reason: row.get(11)?,
            admitted_expires_at: row.get(12)?,
            reconcile_owner_id: row.get(13)?,
            reconcile_lease_expires_at: row.get(14)?,
            fencing_epoch: decode_fencing_epoch(fencing_epoch_raw)?,
            effect_reversibility: EffectReversibility::from_persisted(&reversibility_str)?,
            updated_at: row.get(16)?,
        })
    };

    let mut entries = Vec::with_capacity(limit.min(1024));
    match after_cursor {
        None => {
            let mut stmt = conn.prepare(
                "SELECT operation_id, parameters_digest, status, conflicted, lease_id, \
                        lease_expires_at, policy_digest, safety_clearance_hash, \
                        pre_dispatch_evidence_digest, \
                        session_name, session_url, failure_reason, \
                        admitted_expires_at, reconcile_owner_id, reconcile_lease_expires_at, \
                        fencing_epoch, updated_at, effect_reversibility \
                 FROM operations \
                 WHERE conflicted = 0 AND status IN ('InFlight', 'ManualReconciliationRequired') \
                 ORDER BY updated_at ASC, operation_id ASC \
                 LIMIT ?1",
            )?;
            let mut rows = stmt.query(params![limit_i64])?;
            while let Some(row) = rows.next()? {
                entries.push(parse_row(row)?);
            }
        }
        Some((after_updated_at, after_op_id)) => {
            let mut stmt = conn.prepare(
                "SELECT operation_id, parameters_digest, status, conflicted, lease_id, \
                        lease_expires_at, policy_digest, safety_clearance_hash, \
                        pre_dispatch_evidence_digest, \
                        session_name, session_url, failure_reason, \
                        admitted_expires_at, reconcile_owner_id, reconcile_lease_expires_at, \
                        fencing_epoch, updated_at, effect_reversibility \
                 FROM operations \
                 WHERE conflicted = 0 \
                   AND status IN ('InFlight', 'ManualReconciliationRequired') \
                   AND (updated_at > ?2 OR (updated_at = ?2 AND operation_id > ?3)) \
                 ORDER BY updated_at ASC, operation_id ASC \
                 LIMIT ?1",
            )?;
            let mut rows = stmt.query(params![limit_i64, after_updated_at, after_op_id])?;
            while let Some(row) = rows.next()? {
                entries.push(parse_row(row)?);
            }
        }
    }
    Ok(entries)
}

fn pending_reconciliation_count_from_conn(conn: &Connection) -> Result<usize, JournalError> {
    let count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM operations \
         WHERE conflicted = 0 AND status = 'ManualReconciliationRequired'",
        [],
        |row| row.get(0),
    )?;
    usize::try_from(count)
        .map_err(|e| JournalError::Serialization(format!("invalid reconciliation count: {e}")))
}

/// Read-only WAL-mode SQLite reader connection that observes committed snapshots
/// without contending with or interfering with writer transactions.
pub struct SqliteJournalReader {
    path: PathBuf,
    conn: Connection,
}

impl SqliteJournalReader {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, JournalError> {
        Self::open_with_busy_timeout(path, DEFAULT_BUSY_TIMEOUT_MS)
    }

    pub fn open_with_busy_timeout(
        path: impl Into<PathBuf>,
        busy_timeout_ms: u64,
    ) -> Result<Self, JournalError> {
        let path = path.into();
        let conn = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.pragma_update(None, "busy_timeout", busy_timeout_ms)?;
        conn.pragma_update(None, "query_only", "ON")?;
        Ok(Self { path, conn })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn journal_mode(&self) -> Result<String, JournalError> {
        let mode: String = self
            .conn
            .pragma_query_value(None, "journal_mode", |row| row.get(0))?;
        Ok(mode)
    }

    pub fn get_entry(
        &self,
        operation_id: &ContentHash,
    ) -> Result<Option<JournalEntry>, JournalError> {
        let row = load_row(&self.conn, &operation_id.to_hex())?;
        Ok(row.map(|r| r.entry))
    }

    pub fn get_status(&self, operation_id: &ContentHash) -> Result<Option<Status>, JournalError> {
        Ok(self.get_entry(operation_id)?.map(|e| e.status))
    }

    pub fn get_response(
        &self,
        operation_id: &ContentHash,
    ) -> Result<Option<Vec<u8>>, JournalError> {
        let row = load_row(&self.conn, &operation_id.to_hex())?;
        Ok(row.and_then(|r| r.response_payload))
    }

    pub fn get_request_payload(
        &self,
        operation_id: &ContentHash,
    ) -> Result<Option<Vec<u8>>, JournalError> {
        load_request_payload(&self.conn, &operation_id.to_hex())
    }

    pub fn list_reconcilable(
        &self,
        limit: usize,
        after_cursor: Option<(i64, String)>,
    ) -> Result<Vec<ReconcileCandidate>, JournalError> {
        list_reconcilable_from_conn(&self.conn, limit, after_cursor)
    }

    pub fn pending_reconciliation_count(&self) -> Result<usize, JournalError> {
        pending_reconciliation_count_from_conn(&self.conn)
    }
}

impl DeterministicJournalExport for SqliteJournalReader {
    fn export_chained_journal(&self) -> Result<ChainedJournalExportBundle, JournalError> {
        export_chained_journal_from_conn(&self.conn)
    }

    fn export_chained_journal_bytes(&self) -> Result<Vec<u8>, JournalError> {
        self.export_chained_journal()?.to_canonical_bytes()
    }
}

/// Transactional SQLite journal running in WAL mode with `BEGIN IMMEDIATE` serialization
/// and forward-only schema migrations.
pub struct SqliteJournal {
    path: PathBuf,
    conn: Mutex<Connection>,
}

impl SqliteJournal {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, JournalError> {
        Self::open_with_busy_timeout(path, DEFAULT_BUSY_TIMEOUT_MS)
    }

    pub fn open_with_busy_timeout(
        path: impl Into<PathBuf>,
        busy_timeout_ms: u64,
    ) -> Result<Self, JournalError> {
        let path = path.into();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let mut conn = Connection::open(&path)?;
        conn.pragma_update(None, "busy_timeout", busy_timeout_ms)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;

        Self::run_migrations(&mut conn)?;

        Ok(Self {
            path,
            conn: Mutex::new(conn),
        })
    }

    fn run_migrations(conn: &mut Connection) -> Result<(), JournalError> {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_migrations (
                version    INTEGER PRIMARY KEY NOT NULL,
                name       TEXT NOT NULL,
                applied_at INTEGER NOT NULL
            );",
        )?;

        for &(version, name, sql) in MIGRATIONS {
            let applied: Option<i64> = tx
                .query_row(
                    "SELECT version FROM schema_migrations WHERE version = ?1",
                    params![version],
                    |row| row.get(0),
                )
                .optional()?;
            if applied.is_none() {
                tx.execute_batch(sql)?;
                tx.execute(
                    "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?1, ?2, ?3)",
                    params![version, name, now_unix_secs()],
                )?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn open_read_only(&self) -> Result<SqliteJournalReader, JournalError> {
        SqliteJournalReader::open(&self.path)
    }

    pub fn open_read_only_with_busy_timeout(
        &self,
        busy_timeout_ms: u64,
    ) -> Result<SqliteJournalReader, JournalError> {
        SqliteJournalReader::open_with_busy_timeout(&self.path, busy_timeout_ms)
    }

    pub fn journal_mode(&self) -> Result<String, JournalError> {
        let conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let mode: String = conn.pragma_query_value(None, "journal_mode", |row| row.get(0))?;
        Ok(mode)
    }

    pub fn synchronous_mode(&self) -> Result<i64, JournalError> {
        let conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let mode: i64 = conn.pragma_query_value(None, "synchronous", |row| row.get(0))?;
        Ok(mode)
    }

    pub fn schema_version(&self) -> Result<u32, JournalError> {
        let conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let ver: Option<u32> = conn
            .query_row("SELECT MAX(version) FROM schema_migrations", [], |row| {
                row.get(0)
            })
            .optional()?
            .flatten();
        Ok(ver.unwrap_or(0))
    }

    pub fn admit_operation(
        &self,
        operation_id: ContentHash,
        parameters_digest: ContentHash,
    ) -> Result<AdmissionResult, JournalError> {
        self.admit_operation_with_reversibility(
            operation_id,
            parameters_digest,
            EffectReversibility::Irreversible,
        )
    }

    /// Admite uma operação declarando explicitamente o contrato [`EffectReversibility`].
    pub fn admit_operation_with_reversibility(
        &self,
        operation_id: ContentHash,
        parameters_digest: ContentHash,
        effect_reversibility: EffectReversibility,
    ) -> Result<AdmissionResult, JournalError> {
        let admitted_expires_at = now_unix_secs().saturating_add(DEFAULT_ADMITTED_TTL_SECS);
        self.admit_operation_inner(
            operation_id,
            parameters_digest,
            None,
            admitted_expires_at,
            None,
            None,
            effect_reversibility,
        )
    }

    /// Atomically persists a new `Status::Admitted` row, its immutable `request_payload`,
    /// a bounded `admitted_expires_at` timestamp, and an optional active owner lease in a
    /// single `BEGIN IMMEDIATE` transaction.
    pub fn admit_operation_with_payload(
        &self,
        operation_id: ContentHash,
        parameters_digest: ContentHash,
        request_payload: Vec<u8>,
        admitted_expires_at: i64,
        owner_id: Option<&str>,
        owner_lease_expires_at: Option<i64>,
    ) -> Result<AdmissionResult, JournalError> {
        self.admit_operation_with_payload_and_reversibility(
            operation_id,
            parameters_digest,
            request_payload,
            admitted_expires_at,
            owner_id,
            owner_lease_expires_at,
            EffectReversibility::Irreversible,
        )
    }

    /// Persiste atomicamente uma nova linha `Status::Admitted` com `request_payload`,
    /// TTL limitado, lease opcional e contrato explícito [`EffectReversibility`].
    #[allow(clippy::too_many_arguments)]
    pub fn admit_operation_with_payload_and_reversibility(
        &self,
        operation_id: ContentHash,
        parameters_digest: ContentHash,
        request_payload: Vec<u8>,
        admitted_expires_at: i64,
        owner_id: Option<&str>,
        owner_lease_expires_at: Option<i64>,
        effect_reversibility: EffectReversibility,
    ) -> Result<AdmissionResult, JournalError> {
        self.admit_operation_inner(
            operation_id,
            parameters_digest,
            Some(request_payload),
            admitted_expires_at,
            owner_id,
            owner_lease_expires_at,
            effect_reversibility,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn admit_operation_inner(
        &self,
        operation_id: ContentHash,
        parameters_digest: ContentHash,
        request_payload: Option<Vec<u8>>,
        admitted_expires_at: i64,
        owner_id: Option<&str>,
        owner_lease_expires_at: Option<i64>,
        effect_reversibility: EffectReversibility,
    ) -> Result<AdmissionResult, JournalError> {
        let mut conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let op_hex = operation_id.to_hex();
        let params_hex = parameters_digest.to_hex();
        let now = now_unix_secs();

        let outcome = match load_row(&tx, &op_hex)? {
            None => {
                tx.execute(
                    "INSERT INTO operations \
                     (operation_id, parameters_digest, status, conflicted, request_payload, \
                      admitted_expires_at, reconcile_owner_id, reconcile_lease_expires_at, \
                      fencing_epoch, effect_reversibility, created_at, updated_at) \
                     VALUES (?1, ?2, ?3, 0, ?4, ?5, ?6, ?7, 0, ?8, ?9, ?9)",
                    params![
                        op_hex,
                        params_hex,
                        status_to_str(Status::Admitted),
                        request_payload,
                        admitted_expires_at,
                        owner_id,
                        owner_lease_expires_at,
                        effect_reversibility.as_str(),
                        now,
                    ],
                )?;
                record_event(
                    &tx,
                    &op_hex,
                    None,
                    Status::Admitted,
                    None,
                    None,
                    None,
                    None,
                    Some("admitted"),
                    effect_reversibility,
                    None,
                    now,
                )?;
                AdmissionResult::New
            }
            Some(row) if row.entry.conflicted => AdmissionResult::Conflict { operation_id },
            Some(row) if row.entry.parameters_digest != parameters_digest => {
                tx.execute(
                    "UPDATE operations SET conflicted = 1, updated_at = ?2 WHERE operation_id = ?1",
                    params![op_hex, now],
                )?;
                let conflict_outcome = ContainmentOutcome::GateVetoed {
                    reason_code: "parameters_digest_conflict".to_owned(),
                };
                record_event(
                    &tx,
                    &op_hex,
                    Some(row.entry.status),
                    row.entry.status,
                    row.entry.lease_id.as_deref(),
                    row.entry.policy_digest.as_ref(),
                    row.entry.safety_clearance_hash.as_ref(),
                    row.entry.pre_dispatch_evidence_digest.as_ref(),
                    Some("parameters_digest_conflict"),
                    row.entry.effect_reversibility,
                    Some(&conflict_outcome),
                    now,
                )?;
                AdmissionResult::Conflict { operation_id }
            }
            Some(row) => match row.entry.status {
                Status::Admitted | Status::Leased | Status::InFlight => AdmissionResult::InFlight {
                    operation_id,
                    parameters_digest,
                },
                Status::AwaitingReview => AdmissionResult::AwaitingReview {
                    operation_id,
                    parameters_digest,
                    response: row.response_payload.unwrap_or_default(),
                },
                Status::Completed => AdmissionResult::AlreadyCompleted {
                    operation_id,
                    parameters_digest,
                    response: row.response_payload.unwrap_or_default(),
                },
                Status::Failed => AdmissionResult::PriorFailure {
                    operation_id,
                    parameters_digest,
                },
                Status::ManualReconciliationRequired => {
                    AdmissionResult::ManualReconciliationRequired {
                        operation_id,
                        parameters_digest,
                    }
                }
            },
        };

        tx.commit()?;
        Ok(outcome)
    }

    /// Sets `request_payload` once during `Admitted` state; immutable thereafter.
    pub fn set_request_payload(
        &self,
        operation_id: ContentHash,
        payload: Vec<u8>,
    ) -> Result<(), JournalError> {
        let mut conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let op_hex = operation_id.to_hex();
        let row =
            load_row(&tx, &op_hex)?.ok_or(JournalError::OperationNotFound { operation_id })?;
        if row.entry.conflicted
            || row.entry.status != Status::Admitted
            || row.entry.request_payload.is_some()
        {
            return Err(JournalError::RequestPayloadImmutable { operation_id });
        }
        tx.execute(
            "UPDATE operations SET request_payload = ?2, updated_at = ?3 \
             WHERE operation_id = ?1 AND status = 'Admitted' AND request_payload IS NULL AND conflicted = 0",
            params![op_hex, payload, now_unix_secs()],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Falha uma operação `Admitted` antes da aquisição de lease, registrando explicitamente
    /// um `ContainmentOutcome` não-`Allowed` (`AgentCalibratedAbstention` ou `GateVetoed`)
    /// na trilha append-only `journal_events`.
    pub fn fail_admitted_with_outcome(
        &self,
        operation_id: ContentHash,
        outcome: ContainmentOutcome,
        reason: Option<&str>,
    ) -> Result<(), JournalError> {
        if matches!(outcome, ContainmentOutcome::Allowed) {
            return Err(JournalError::Serialization(
                "fail_admitted_with_outcome exige variante não-Allowed (Abstained ou Vetoed)"
                    .into(),
            ));
        }
        outcome.validate()?;
        let effective_reason = reason
            .map(str::trim)
            .filter(|r| !r.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| default_reason_for_outcome(&outcome));

        let mut conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let op_hex = operation_id.to_hex();
        let now = now_unix_secs();

        let row =
            load_row(&tx, &op_hex)?.ok_or(JournalError::OperationNotFound { operation_id })?;
        if row.entry.conflicted || row.entry.status != Status::Admitted {
            return Err(JournalError::InvalidTransition {
                operation_id,
                from: row.entry.status,
                to: Status::Failed,
            });
        }

        tx.execute(
            "UPDATE operations \
             SET status = ?2, failure_reason = ?3, admitted_expires_at = NULL, \
                 reconcile_owner_id = NULL, reconcile_lease_expires_at = NULL, updated_at = ?4 \
             WHERE operation_id = ?1 AND status = 'Admitted' AND conflicted = 0",
            params![
                op_hex,
                status_to_str(Status::Failed),
                effective_reason.as_str(),
                now
            ],
        )?;
        record_event(
            &tx,
            &op_hex,
            Some(Status::Admitted),
            Status::Failed,
            None,
            None,
            None,
            None,
            Some(effective_reason.as_str()),
            row.entry.effect_reversibility,
            Some(&outcome),
            now,
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Fails an `Admitted` operation before any dispatch lease has been acquired,
    /// recording an explicit `ContainmentOutcome::GateVetoed` audit outcome.
    pub fn fail_admitted(
        &self,
        operation_id: ContentHash,
        reason: &str,
    ) -> Result<(), JournalError> {
        let outcome = ContainmentOutcome::GateVetoed {
            reason_code: non_empty_reason_code(reason, "gate_vetoed"),
        };
        self.fail_admitted_with_outcome(operation_id, outcome, Some(reason))
    }

    /// Atomically transitions `Admitted -> Leased` with a typed `LeaseToken`, `policy_digest`,
    /// `safety_clearance_hash`, `pre_dispatch_evidence_digest`, and `lease_expires_at` TTL
    /// inside `BEGIN IMMEDIATE`.
    #[allow(clippy::too_many_arguments)]
    pub fn acquire_lease(
        &self,
        operation_id: ContentHash,
        parameters_digest: ContentHash,
        lease: &LeaseToken,
        policy_digest: ContentHash,
        safety_clearance_hash: ContentHash,
        pre_dispatch_evidence_digest: ContentHash,
        lease_expires_at: i64,
    ) -> Result<(), JournalError> {
        let mut conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let op_hex = operation_id.to_hex();
        let now = now_unix_secs();

        let row =
            load_row(&tx, &op_hex)?.ok_or(JournalError::OperationNotFound { operation_id })?;
        if row.entry.conflicted || row.entry.parameters_digest != parameters_digest {
            return Err(JournalError::Conflict { operation_id });
        }
        if row.entry.status != Status::Admitted {
            return Err(JournalError::InvalidTransition {
                operation_id,
                from: row.entry.status,
                to: Status::Leased,
            });
        }
        if row.entry.admitted_expires_at.is_some_and(|exp| now >= exp) {
            return Err(JournalError::LeaseExpired { operation_id });
        }

        let policy_hex = policy_digest.to_hex();
        let clearance_hex = safety_clearance_hash.to_hex();
        let evidence_hex = pre_dispatch_evidence_digest.to_hex();

        tx.execute(
            "UPDATE operations \
             SET status = ?2, lease_id = ?3, lease_expires_at = ?4, admitted_expires_at = NULL, \
                 policy_digest = ?5, safety_clearance_hash = ?6, \
                 pre_dispatch_evidence_digest = ?7, updated_at = ?8 \
             WHERE operation_id = ?1 AND status = ?9 AND conflicted = 0",
            params![
                op_hex,
                status_to_str(Status::Leased),
                lease.as_str(),
                lease_expires_at,
                policy_hex,
                clearance_hex,
                evidence_hex,
                now,
                status_to_str(Status::Admitted)
            ],
        )?;
        record_event(
            &tx,
            &op_hex,
            Some(Status::Admitted),
            Status::Leased,
            Some(lease.as_str()),
            Some(&policy_digest),
            Some(&safety_clearance_hash),
            Some(&pre_dispatch_evidence_digest),
            Some("lease_acquired"),
            row.entry.effect_reversibility,
            Some(&ContainmentOutcome::Allowed),
            now,
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Transactionally promotes `Leased -> InFlight` and persists `session_name` and optional
    /// `session_url` for an operation whose `SessionPromotionProof` matches the active lease and
    /// has not expired.
    pub fn record_session(
        &self,
        operation_id: ContentHash,
        proof: &SessionPromotionProof,
        session_name: &str,
        session_url: Option<&str>,
    ) -> Result<(), JournalError> {
        self.record_session_at(
            operation_id,
            proof,
            session_name,
            session_url,
            now_unix_secs(),
        )
    }

    /// Deterministic timestamp-aware variant of [`Self::record_session`] for tests.
    pub fn record_session_at(
        &self,
        operation_id: ContentHash,
        proof: &SessionPromotionProof,
        session_name: &str,
        session_url: Option<&str>,
        now_unix_secs: i64,
    ) -> Result<(), JournalError> {
        if proof.operation_id() != operation_id {
            return Err(JournalError::LeaseMismatch { operation_id });
        }
        let mut conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let op_hex = operation_id.to_hex();

        let row =
            load_row(&tx, &op_hex)?.ok_or(JournalError::OperationNotFound { operation_id })?;
        let mutation = state_machine::validate_record_session(
            EntrySnapshot::from(&row.entry),
            proof.lease_token(),
            session_name.to_owned(),
            session_url.map(ToOwned::to_owned),
            now_unix_secs,
        )?;

        let changed = tx.execute(
            "UPDATE operations \
             SET status = ?2, lease_expires_at = NULL, session_name = ?3, session_url = ?4, updated_at = ?5 \
             WHERE operation_id = ?1 AND conflicted = 0 AND status = 'Leased' \
               AND lease_id = ?6 AND lease_expires_at IS NOT NULL AND lease_expires_at > ?5",
            params![
                op_hex,
                status_to_str(mutation.to_status),
                mutation.session_name,
                mutation.session_url,
                now_unix_secs,
                proof.lease_token().as_str()
            ],
        )?;
        if changed != 1 {
            return Err(JournalError::LeaseExpired { operation_id });
        }
        record_event(
            &tx,
            &op_hex,
            Some(mutation.from_status),
            mutation.to_status,
            Some(proof.lease_token().as_str()),
            row.entry.policy_digest.as_ref(),
            row.entry.safety_clearance_hash.as_ref(),
            row.entry.pre_dispatch_evidence_digest.as_ref(),
            Some("session_recorded"),
            row.entry.effect_reversibility,
            Some(&ContainmentOutcome::Allowed),
            now_unix_secs,
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn get_entry(
        &self,
        operation_id: &ContentHash,
    ) -> Result<Option<JournalEntry>, JournalError> {
        let mut conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let tx = conn.transaction()?;
        let row = load_row(&tx, &operation_id.to_hex())?;
        Ok(row.map(|r| r.entry))
    }

    pub fn get_status(&self, operation_id: &ContentHash) -> Result<Option<Status>, JournalError> {
        Ok(self.get_entry(operation_id)?.map(|e| e.status))
    }

    pub fn get_response(
        &self,
        operation_id: &ContentHash,
    ) -> Result<Option<Vec<u8>>, JournalError> {
        let mut conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let tx = conn.transaction()?;
        let row = load_row(&tx, &operation_id.to_hex())?;
        Ok(row.and_then(|r| r.response_payload))
    }

    pub fn get_request_payload(
        &self,
        operation_id: &ContentHash,
    ) -> Result<Option<Vec<u8>>, JournalError> {
        let conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        load_request_payload(&conn, &operation_id.to_hex())
    }

    pub fn list_reconcilable(
        &self,
        limit: usize,
        after_cursor: Option<(i64, String)>,
    ) -> Result<Vec<ReconcileCandidate>, JournalError> {
        let conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        list_reconcilable_from_conn(&conn, limit, after_cursor)
    }

    pub fn pending_reconciliation_count(&self) -> Result<usize, JournalError> {
        let conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        pending_reconciliation_count_from_conn(&conn)
    }

    /// Atomically claims exclusive reconciliation ownership of an `InFlight` or
    /// `ManualReconciliationRequired` row in SQLite using `BEGIN IMMEDIATE`.
    ///
    /// Succeeds only when no active owner lease holds the row (`reconcile_owner_id IS NULL`
    /// or `reconcile_lease_expires_at <= now_unix_secs`), increments `fencing_epoch`, and
    /// returns `Ok(Some(new_fencing_epoch))`. Returns `Ok(None)` if already claimed or not
    /// in a reconcilable state.
    pub fn claim_reconciliation_owner(
        &self,
        operation_id: ContentHash,
        owner_id: &str,
        now_unix_secs: i64,
        lease_expires_at: i64,
    ) -> Result<Option<u64>, JournalError> {
        let mut conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let op_hex = operation_id.to_hex();

        let Some(row) = load_row(&tx, &op_hex)? else {
            return Ok(None);
        };
        if row.entry.conflicted
            || !matches!(
                row.entry.status,
                Status::InFlight | Status::ManualReconciliationRequired
            )
        {
            return Ok(None);
        }
        if row.entry.reconcile_owner_id.is_some()
            && row
                .entry
                .reconcile_lease_expires_at
                .is_none_or(|exp| exp > now_unix_secs)
        {
            return Ok(None);
        }

        let next_epoch = row.entry.fencing_epoch.saturating_add(1);
        let next_epoch_i64 = i64::try_from(next_epoch).map_err(|_| {
            JournalError::Serialization(format!("fencing_epoch overflow: {next_epoch}"))
        })?;
        let current_epoch_i64 = i64::try_from(row.entry.fencing_epoch).map_err(|_| {
            JournalError::Serialization(format!(
                "fencing_epoch overflow: {}",
                row.entry.fencing_epoch
            ))
        })?;

        let changed = tx.execute(
            "UPDATE operations \
             SET reconcile_owner_id = ?2, reconcile_lease_expires_at = ?3, \
                 fencing_epoch = ?4, updated_at = ?5 \
             WHERE operation_id = ?1 AND conflicted = 0 \
               AND status IN ('InFlight', 'ManualReconciliationRequired') \
               AND fencing_epoch = ?6 \
               AND (reconcile_owner_id IS NULL OR reconcile_lease_expires_at <= ?5)",
            params![
                op_hex,
                owner_id,
                lease_expires_at,
                next_epoch_i64,
                now_unix_secs,
                current_epoch_i64,
            ],
        )?;
        if changed == 0 {
            return Ok(None);
        }

        record_event(
            &tx,
            &op_hex,
            Some(row.entry.status),
            row.entry.status,
            row.entry.lease_id.as_deref(),
            row.entry.policy_digest.as_ref(),
            row.entry.safety_clearance_hash.as_ref(),
            row.entry.pre_dispatch_evidence_digest.as_ref(),
            Some("reconciliation_owner_claimed"),
            row.entry.effect_reversibility,
            None,
            now_unix_secs,
        )?;
        tx.commit()?;
        Ok(Some(next_epoch))
    }

    /// Renova atomicamente os leases de ownership (`reconcile_lease_expires_at`) e, quando em
    /// `Status::Leased`, também o dispatch lease (`lease_expires_at`), sem incrementar
    /// `fencing_epoch`. Retorna `Ok(true)` somente se `operation_id`, `reconcile_owner_id`,
    /// `fencing_epoch` e `conflicted = 0` corresponderem a uma linha ativa.
    pub fn renew_operation_leases(
        &self,
        operation_id: ContentHash,
        owner_id: &str,
        expected_fencing_epoch: u64,
        now_unix_secs: i64,
        new_owner_lease_expires_at: i64,
        new_dispatch_lease_expires_at: i64,
    ) -> Result<bool, JournalError> {
        let mut conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let op_hex = operation_id.to_hex();
        let epoch_i64 = i64::try_from(expected_fencing_epoch).map_err(|_| {
            JournalError::Serialization(format!("fencing_epoch overflow: {expected_fencing_epoch}"))
        })?;

        let changed = tx.execute(
            "UPDATE operations \
             SET reconcile_lease_expires_at = ?4, \
                 lease_expires_at = CASE WHEN status = 'Leased' THEN ?5 ELSE lease_expires_at END, \
                 updated_at = ?6 \
             WHERE operation_id = ?1 \
               AND reconcile_owner_id = ?2 \
               AND fencing_epoch = ?3 \
               AND conflicted = 0 \
               AND status IN ('Admitted', 'Leased', 'InFlight', 'ManualReconciliationRequired')",
            params![
                op_hex,
                owner_id,
                epoch_i64,
                new_owner_lease_expires_at,
                new_dispatch_lease_expires_at,
                now_unix_secs,
            ],
        )?;
        tx.commit()?;
        Ok(changed > 0)
    }

    /// Atomically releases an active SQLite ownership claim only if both `owner_id` and
    /// `expected_fencing_epoch` still match the persisted row.
    pub fn release_operation_owner(
        &self,
        operation_id: ContentHash,
        owner_id: &str,
        expected_fencing_epoch: u64,
    ) -> Result<bool, JournalError> {
        let mut conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let op_hex = operation_id.to_hex();
        let now = now_unix_secs();
        let epoch_i64 = i64::try_from(expected_fencing_epoch).map_err(|_| {
            JournalError::Serialization(format!("fencing_epoch overflow: {expected_fencing_epoch}"))
        })?;

        let changed = tx.execute(
            "UPDATE operations \
             SET reconcile_owner_id = NULL, reconcile_lease_expires_at = NULL, updated_at = ?4 \
             WHERE operation_id = ?1 AND reconcile_owner_id = ?2 AND fencing_epoch = ?3",
            params![op_hex, owner_id, epoch_i64, now],
        )?;
        tx.commit()?;
        Ok(changed > 0)
    }

    /// Quarantines a stranded `Status::InFlight` operation into `ManualReconciliationRequired`
    /// during daemon startup recovery regardless of whether `lease_id` is populated, clearing
    /// any stale owner lease and incrementing `fencing_epoch`.
    pub fn quarantine_inflight_on_startup(
        &self,
        operation_id: ContentHash,
        reason: &str,
    ) -> Result<bool, JournalError> {
        let mut conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let op_hex = operation_id.to_hex();
        let now = now_unix_secs();

        let row =
            load_row(&tx, &op_hex)?.ok_or(JournalError::OperationNotFound { operation_id })?;
        if row.entry.conflicted || row.entry.status != Status::InFlight {
            return Ok(false);
        }

        let changed = tx.execute(
            "UPDATE operations \
             SET status = ?2, failure_reason = ?3, \
                 reconcile_owner_id = NULL, reconcile_lease_expires_at = NULL, \
                 fencing_epoch = fencing_epoch + 1, updated_at = ?4 \
             WHERE operation_id = ?1 AND status = 'InFlight' AND conflicted = 0",
            params![
                op_hex,
                status_to_str(Status::ManualReconciliationRequired),
                reason,
                now,
            ],
        )?;
        if changed == 0 {
            return Ok(false);
        }

        record_event(
            &tx,
            &op_hex,
            Some(Status::InFlight),
            Status::ManualReconciliationRequired,
            row.entry.lease_id.as_deref(),
            row.entry.policy_digest.as_ref(),
            row.entry.safety_clearance_hash.as_ref(),
            row.entry.pre_dispatch_evidence_digest.as_ref(),
            Some(reason),
            row.entry.effect_reversibility,
            None,
            now,
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// Expires stale `Leased` rows (`lease_expires_at <= now_unix_secs`) cleanly to `Failed`, and
    /// reclaims expired reconciliation owner leases (`reconcile_lease_expires_at <= now_unix_secs`)
    /// by clearing ownership and incrementing `fencing_epoch`, recording an audit row in
    /// `journal_events` for each transition. `Admitted` rows are intentionally preserved for
    /// `expire_stale_admitted_excluding` so active operations and configured TTLs are honored.
    pub fn expire_stale_leases(
        &self,
        now_unix_secs: i64,
    ) -> Result<Vec<ContentHash>, JournalError> {
        self.expire_stale_leases_excluding(now_unix_secs, &HashSet::new())
    }

    /// Expira linhas `Leased` vencidas e reclama owner leases vencidos, ignorando qualquer
    /// `operation_id` presente em `exclude`.
    pub fn expire_stale_leases_excluding(
        &self,
        now_unix_secs: i64,
        exclude: &HashSet<ContentHash>,
    ) -> Result<Vec<ContentHash>, JournalError> {
        let mut conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let leased_reason = "pre-session lease expired before session creation";
        let owner_reason = "reconciliation owner lease expired";

        struct StaleLeaseRow {
            op_hex: String,
            lease_id: Option<String>,
            policy_hex: Option<String>,
            clearance_hex: Option<String>,
            evidence_hex: Option<String>,
            reversibility_str: String,
        }

        let stale_leased_rows: Vec<StaleLeaseRow> = {
            let mut stmt = tx.prepare(
                "SELECT operation_id, lease_id, policy_digest, safety_clearance_hash, pre_dispatch_evidence_digest, effect_reversibility \
                 FROM operations \
                 WHERE conflicted = 0 AND status = 'Leased' \
                   AND lease_expires_at IS NOT NULL AND lease_expires_at <= ?1 \
                 ORDER BY created_at ASC",
            )?;
            let mapped = stmt.query_map(params![now_unix_secs], |row| {
                Ok(StaleLeaseRow {
                    op_hex: row.get::<_, String>(0)?,
                    lease_id: row.get::<_, Option<String>>(1)?,
                    policy_hex: row.get::<_, Option<String>>(2)?,
                    clearance_hex: row.get::<_, Option<String>>(3)?,
                    evidence_hex: row.get::<_, Option<String>>(4)?,
                    reversibility_str: row.get::<_, String>(5)?,
                })
            })?;
            mapped.collect::<Result<Vec<_>, _>>()?
        };

        let mut expired = Vec::with_capacity(stale_leased_rows.len());
        for StaleLeaseRow {
            op_hex,
            lease_id,
            policy_hex,
            clearance_hex,
            evidence_hex,
            reversibility_str,
        } in stale_leased_rows
        {
            let op_id = decode_hash(&op_hex, "operation_id")?;
            if exclude.contains(&op_id) {
                continue;
            }
            let policy_digest = decode_opt_hash(policy_hex, "policy_digest")?;
            let clearance_hash = decode_opt_hash(clearance_hex, "safety_clearance_hash")?;
            let evidence_digest = decode_opt_hash(evidence_hex, "pre_dispatch_evidence_digest")?;
            let reversibility = EffectReversibility::from_persisted(&reversibility_str)?;
            tx.execute(
                "UPDATE operations \
                 SET status = ?2, lease_expires_at = NULL, failure_reason = ?3, \
                     reconcile_owner_id = NULL, reconcile_lease_expires_at = NULL, \
                     updated_at = ?4 \
                 WHERE operation_id = ?1 AND status = 'Leased' AND conflicted = 0",
                params![
                    op_hex,
                    status_to_str(Status::Failed),
                    leased_reason,
                    now_unix_secs
                ],
            )?;
            record_event(
                &tx,
                &op_hex,
                Some(Status::Leased),
                Status::Failed,
                lease_id.as_deref(),
                policy_digest.as_ref(),
                clearance_hash.as_ref(),
                evidence_digest.as_ref(),
                Some(leased_reason),
                reversibility,
                None,
                now_unix_secs,
            )?;
            expired.push(op_id);
        }

        struct ExpiredOwnerRow {
            op_hex: String,
            status_str: String,
            lease_id: Option<String>,
            policy_hex: Option<String>,
            clearance_hex: Option<String>,
            evidence_hex: Option<String>,
            reversibility_str: String,
        }

        let expired_owner_rows: Vec<ExpiredOwnerRow> = {
            let mut stmt = tx.prepare(
                "SELECT operation_id, status, lease_id, policy_digest, safety_clearance_hash, pre_dispatch_evidence_digest, effect_reversibility \
                 FROM operations \
                 WHERE conflicted = 0 AND reconcile_owner_id IS NOT NULL \
                   AND reconcile_lease_expires_at IS NOT NULL \
                   AND reconcile_lease_expires_at <= ?1 \
                 ORDER BY created_at ASC",
            )?;
            let mapped = stmt.query_map(params![now_unix_secs], |row| {
                Ok(ExpiredOwnerRow {
                    op_hex: row.get::<_, String>(0)?,
                    status_str: row.get::<_, String>(1)?,
                    lease_id: row.get::<_, Option<String>>(2)?,
                    policy_hex: row.get::<_, Option<String>>(3)?,
                    clearance_hex: row.get::<_, Option<String>>(4)?,
                    evidence_hex: row.get::<_, Option<String>>(5)?,
                    reversibility_str: row.get::<_, String>(6)?,
                })
            })?;
            mapped.collect::<Result<Vec<_>, _>>()?
        };

        for ExpiredOwnerRow {
            op_hex,
            status_str,
            lease_id,
            policy_hex,
            clearance_hex,
            evidence_hex,
            reversibility_str,
        } in expired_owner_rows
        {
            let op_id = decode_hash(&op_hex, "operation_id")?;
            if exclude.contains(&op_id) {
                continue;
            }
            let status = str_to_status(&status_str)?;
            let policy_digest = decode_opt_hash(policy_hex, "policy_digest")?;
            let clearance_hash = decode_opt_hash(clearance_hex, "safety_clearance_hash")?;
            let evidence_digest = decode_opt_hash(evidence_hex, "pre_dispatch_evidence_digest")?;
            let reversibility = EffectReversibility::from_persisted(&reversibility_str)?;
            tx.execute(
                "UPDATE operations \
                 SET reconcile_owner_id = NULL, reconcile_lease_expires_at = NULL, \
                     fencing_epoch = fencing_epoch + 1, updated_at = ?2 \
                 WHERE operation_id = ?1 AND conflicted = 0 \
                   AND reconcile_owner_id IS NOT NULL \
                   AND reconcile_lease_expires_at IS NOT NULL \
                   AND reconcile_lease_expires_at <= ?2",
                params![op_hex, now_unix_secs],
            )?;
            record_event(
                &tx,
                &op_hex,
                Some(status),
                status,
                lease_id.as_deref(),
                policy_digest.as_ref(),
                clearance_hash.as_ref(),
                evidence_digest.as_ref(),
                Some(owner_reason),
                reversibility,
                None,
                now_unix_secs,
            )?;
        }

        tx.commit()?;
        Ok(expired)
    }

    pub fn expire_stale_leases_now(&self) -> Result<Vec<ContentHash>, JournalError> {
        self.expire_stale_leases(now_unix_secs())
    }

    #[cfg(any(test, feature = "test-utils"))]
    pub fn execute_test_sql(&self, sql: &str) -> Result<(), JournalError> {
        let conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        conn.execute_batch(sql)?;
        Ok(())
    }

    /// Expires stale `Admitted` rows whose `admitted_expires_at <= now_unix_secs` or
    /// `updated_at <= now_unix_secs - max_age_secs` cleanly to `Failed` (skipping any
    /// `operation_id` in `exclude`), recording an append-only audit event in `journal_events`
    /// for each expired row.
    pub fn expire_stale_admitted_excluding(
        &self,
        now_unix_secs: i64,
        max_age_secs: i64,
        exclude: &HashSet<ContentHash>,
    ) -> Result<Vec<ContentHash>, JournalError> {
        let mut conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let reason = "pre-lease Admitted operation expired before lease acquisition";
        let cutoff = now_unix_secs.saturating_sub(max_age_secs.max(0));

        struct StaleAdmittedRow {
            op_hex: String,
            policy_hex: Option<String>,
            clearance_hex: Option<String>,
            reversibility_str: String,
        }

        let stale_rows: Vec<StaleAdmittedRow> = {
            let mut stmt = tx.prepare(
                "SELECT operation_id, policy_digest, safety_clearance_hash, effect_reversibility \
                 FROM operations \
                 WHERE conflicted = 0 AND status = 'Admitted' \
                   AND ((admitted_expires_at IS NOT NULL AND admitted_expires_at <= ?1) \
                        OR updated_at <= ?2) \
                 ORDER BY created_at ASC",
            )?;
            let mapped = stmt.query_map(params![now_unix_secs, cutoff], |row| {
                Ok(StaleAdmittedRow {
                    op_hex: row.get::<_, String>(0)?,
                    policy_hex: row.get::<_, Option<String>>(1)?,
                    clearance_hex: row.get::<_, Option<String>>(2)?,
                    reversibility_str: row.get::<_, String>(3)?,
                })
            })?;
            mapped.collect::<Result<Vec<_>, _>>()?
        };

        let mut expired = Vec::with_capacity(stale_rows.len());
        for StaleAdmittedRow {
            op_hex,
            policy_hex,
            clearance_hex,
            reversibility_str,
        } in stale_rows
        {
            let op_id = decode_hash(&op_hex, "operation_id")?;
            if exclude.contains(&op_id) {
                continue;
            }
            let policy_digest = decode_opt_hash(policy_hex, "policy_digest")?;
            let clearance_hash = decode_opt_hash(clearance_hex, "safety_clearance_hash")?;
            let reversibility = EffectReversibility::from_persisted(&reversibility_str)?;
            let changed = tx.execute(
                "UPDATE operations \
                 SET status = ?2, failure_reason = ?3, admitted_expires_at = NULL, \
                     reconcile_owner_id = NULL, reconcile_lease_expires_at = NULL, updated_at = ?4 \
                 WHERE operation_id = ?1 AND status = 'Admitted' AND conflicted = 0",
                params![op_hex, status_to_str(Status::Failed), reason, now_unix_secs],
            )?;
            if changed > 0 {
                record_event(
                    &tx,
                    &op_hex,
                    Some(Status::Admitted),
                    Status::Failed,
                    None,
                    policy_digest.as_ref(),
                    clearance_hash.as_ref(),
                    None,
                    Some(reason),
                    reversibility,
                    None,
                    now_unix_secs,
                )?;
                expired.push(op_id);
            }
        }

        tx.commit()?;
        Ok(expired)
    }

    /// Expires stale `Admitted` rows whose `updated_at <= now_unix_secs - max_age_secs`
    /// cleanly to `Failed`, recording an audit event in `journal_events` for each row.
    pub fn expire_stale_admitted(
        &self,
        now_unix_secs: i64,
        max_age_secs: i64,
    ) -> Result<Vec<ContentHash>, JournalError> {
        self.expire_stale_admitted_excluding(now_unix_secs, max_age_secs, &HashSet::new())
    }

    pub fn expire_stale_admitted_now(
        &self,
        max_age_secs: i64,
    ) -> Result<Vec<ContentHash>, JournalError> {
        self.expire_stale_admitted(now_unix_secs(), max_age_secs)
    }

    /// Quarantines a stranded `InFlight` row during daemon startup into
    /// `ManualReconciliationRequired`, even when `lease_id` is absent (`NULL`),
    /// clearing any stale owner lease, bumping `fencing_epoch`, and recording
    /// an append-only audit event in `journal_events`.
    pub fn quarantine_in_flight_for_startup(
        &self,
        operation_id: ContentHash,
        reason: &str,
    ) -> Result<bool, JournalError> {
        let mut conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let op_hex = operation_id.to_hex();
        let now = now_unix_secs();

        let Some(row) = load_row(&tx, &op_hex)? else {
            return Ok(false);
        };
        if row.entry.conflicted || row.entry.status != Status::InFlight {
            return Ok(false);
        }

        let changed = tx.execute(
            "UPDATE operations \
             SET status = ?2, failure_reason = ?3, \
                 reconcile_owner_id = NULL, reconcile_lease_expires_at = NULL, \
                 fencing_epoch = fencing_epoch + 1, updated_at = ?4 \
             WHERE operation_id = ?1 AND status = 'InFlight' AND conflicted = 0",
            params![
                op_hex,
                status_to_str(Status::ManualReconciliationRequired),
                reason,
                now
            ],
        )?;
        if changed > 0 {
            record_event(
                &tx,
                &op_hex,
                Some(Status::InFlight),
                Status::ManualReconciliationRequired,
                row.entry.lease_id.as_deref(),
                row.entry.policy_digest.as_ref(),
                row.entry.safety_clearance_hash.as_ref(),
                row.entry.pre_dispatch_evidence_digest.as_ref(),
                Some(reason),
                row.entry.effect_reversibility,
                None,
                now,
            )?;
        }
        tx.commit()?;
        Ok(changed > 0)
    }

    /// Valida se a operação admite rollback em memória conforme o contrato [`EffectReversibility`].
    pub fn validate_in_memory_rollback(
        &self,
        operation_id: &ContentHash,
    ) -> Result<EffectReversibility, JournalError> {
        let conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let row =
            load_row(&conn, &operation_id.to_hex())?.ok_or(JournalError::OperationNotFound {
                operation_id: *operation_id,
            })?;
        state_machine::validate_in_memory_rollback(EntrySnapshot::from(&row.entry))?;
        Ok(row.entry.effect_reversibility)
    }

    /// Executa rollback em memória para `Status::Admitted`, bloqueando fail-closed qualquer
    /// operação cujo [`EffectReversibility`] não seja [`EffectReversibility::ReversibleLocal`].
    pub fn rollback_in_memory(
        &self,
        operation_id: ContentHash,
        reason: &str,
    ) -> Result<(), JournalError> {
        let mut conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let op_hex = operation_id.to_hex();
        let now = now_unix_secs();

        let row =
            load_row(&tx, &op_hex)?.ok_or(JournalError::OperationNotFound { operation_id })?;
        let mutation = state_machine::validate_in_memory_rollback(EntrySnapshot::from(&row.entry))?;

        let next_admitted_expiry = now.saturating_add(DEFAULT_ADMITTED_TTL_SECS);
        tx.execute(
            "UPDATE operations \
             SET status = ?2, lease_id = NULL, lease_expires_at = NULL, \
                 admitted_expires_at = ?6, \
                 reconcile_owner_id = NULL, reconcile_lease_expires_at = NULL, \
                 failure_reason = ?3, updated_at = ?4 \
             WHERE operation_id = ?1 AND status = ?5 AND session_name IS NULL AND conflicted = 0",
            params![
                op_hex,
                status_to_str(mutation.to_status),
                reason,
                now,
                status_to_str(mutation.from_status),
                next_admitted_expiry,
            ],
        )?;
        record_event(
            &tx,
            &op_hex,
            Some(mutation.from_status),
            mutation.to_status,
            None,
            row.entry.policy_digest.as_ref(),
            row.entry.safety_clearance_hash.as_ref(),
            row.entry.pre_dispatch_evidence_digest.as_ref(),
            Some(reason),
            row.entry.effect_reversibility,
            None,
            now,
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Reclaims an expired `Admitted` row, an expired pre-session lease (`Leased` or legacy
    /// `InFlight` with `session_name IS NULL`), or an expired reconciliation owner lease.
    pub fn reclaim_expired_pre_session_lease(
        &self,
        operation_id: ContentHash,
        now_unix: i64,
        reclaim_mode: PreSessionReclaimMode,
        reason: &str,
    ) -> Result<bool, JournalError> {
        let mut conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let op_hex = operation_id.to_hex();

        let row =
            load_row(&tx, &op_hex)?.ok_or(JournalError::OperationNotFound { operation_id })?;
        if row.entry.conflicted {
            return Err(JournalError::Conflict { operation_id });
        }

        if row.entry.status == Status::Admitted {
            let effective_expiry = row
                .entry
                .admitted_expires_at
                .unwrap_or_else(|| row.updated_at.saturating_add(DEFAULT_ADMITTED_TTL_SECS));
            if now_unix < effective_expiry {
                return Ok(false);
            }
            tx.execute(
                "UPDATE operations \
                 SET status = ?2, admitted_expires_at = NULL, \
                     reconcile_owner_id = NULL, reconcile_lease_expires_at = NULL, \
                     failure_reason = ?3, updated_at = ?4 \
                 WHERE operation_id = ?1 AND status = 'Admitted' AND conflicted = 0",
                params![op_hex, status_to_str(Status::Failed), reason, now_unix],
            )?;
            record_event(
                &tx,
                &op_hex,
                Some(Status::Admitted),
                Status::Failed,
                None,
                row.entry.policy_digest.as_ref(),
                row.entry.safety_clearance_hash.as_ref(),
                row.entry.pre_dispatch_evidence_digest.as_ref(),
                Some(reason),
                row.entry.effect_reversibility,
                None,
                now_unix,
            )?;
            tx.commit()?;
            return Ok(true);
        }

        if matches!(row.entry.status, Status::Leased | Status::InFlight)
            && row.entry.session_name.is_none()
        {
            let effective_expiry = row
                .entry
                .lease_expires_at
                .unwrap_or_else(|| row.updated_at.saturating_add(DEFAULT_LEASE_TTL_SECS));
            if now_unix < effective_expiry {
                return Ok(false);
            }

            let prev_status = row.entry.status;
            if reclaim_mode == PreSessionReclaimMode::RollbackToAdmitted {
                state_machine::validate_in_memory_rollback(EntrySnapshot::from(&row.entry))?;
                let next_admitted_expiry = now_unix
                    .max(now_unix_secs())
                    .saturating_add(DEFAULT_ADMITTED_TTL_SECS);
                tx.execute(
                    "UPDATE operations \
                     SET status = ?2, lease_id = NULL, lease_expires_at = NULL, \
                         admitted_expires_at = ?6, \
                         reconcile_owner_id = NULL, reconcile_lease_expires_at = NULL, \
                         failure_reason = ?3, updated_at = ?4 \
                     WHERE operation_id = ?1 AND status = ?5 AND session_name IS NULL AND conflicted = 0",
                    params![
                        op_hex,
                        status_to_str(Status::Admitted),
                        reason,
                        now_unix,
                        status_to_str(prev_status),
                        next_admitted_expiry,
                    ],
                )?;
                record_event(
                    &tx,
                    &op_hex,
                    Some(prev_status),
                    Status::Admitted,
                    None,
                    row.entry.policy_digest.as_ref(),
                    row.entry.safety_clearance_hash.as_ref(),
                    row.entry.pre_dispatch_evidence_digest.as_ref(),
                    Some(reason),
                    row.entry.effect_reversibility,
                    None,
                    now_unix,
                )?;
            } else {
                tx.execute(
                    "UPDATE operations \
                     SET status = ?2, lease_expires_at = NULL, \
                         reconcile_owner_id = NULL, reconcile_lease_expires_at = NULL, \
                         failure_reason = ?3, updated_at = ?4 \
                     WHERE operation_id = ?1 AND status = ?5 AND session_name IS NULL AND conflicted = 0",
                    params![
                        op_hex,
                        status_to_str(Status::Failed),
                        reason,
                        now_unix,
                        status_to_str(prev_status),
                    ],
                )?;
                record_event(
                    &tx,
                    &op_hex,
                    Some(prev_status),
                    Status::Failed,
                    row.entry.lease_id.as_deref(),
                    row.entry.policy_digest.as_ref(),
                    row.entry.safety_clearance_hash.as_ref(),
                    row.entry.pre_dispatch_evidence_digest.as_ref(),
                    Some(reason),
                    row.entry.effect_reversibility,
                    None,
                    now_unix,
                )?;
            }
            tx.commit()?;
            return Ok(true);
        }

        if matches!(
            row.entry.status,
            Status::InFlight | Status::ManualReconciliationRequired
        ) && row.entry.reconcile_owner_id.is_some()
            && row
                .entry
                .reconcile_lease_expires_at
                .is_some_and(|exp| now_unix >= exp)
        {
            tx.execute(
                "UPDATE operations \
                 SET reconcile_owner_id = NULL, reconcile_lease_expires_at = NULL, \
                     fencing_epoch = fencing_epoch + 1, updated_at = ?2 \
                 WHERE operation_id = ?1 AND conflicted = 0 \
                   AND reconcile_owner_id IS NOT NULL \
                   AND reconcile_lease_expires_at <= ?2",
                params![op_hex, now_unix],
            )?;
            record_event(
                &tx,
                &op_hex,
                Some(row.entry.status),
                row.entry.status,
                row.entry.lease_id.as_deref(),
                row.entry.policy_digest.as_ref(),
                row.entry.safety_clearance_hash.as_ref(),
                row.entry.pre_dispatch_evidence_digest.as_ref(),
                Some(reason),
                row.entry.effect_reversibility,
                None,
                now_unix,
            )?;
            tx.commit()?;
            return Ok(true);
        }

        Ok(false)
    }

    /// Returns the append-only audit trail for `operation_id` ordered by insertion sequence.
    pub fn list_events(
        &self,
        operation_id: &ContentHash,
    ) -> Result<Vec<JournalEvent>, JournalError> {
        let conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let mut stmt = conn.prepare(
            "SELECT id, operation_id, from_status, to_status, lease_id, \
                    policy_digest, safety_clearance_hash, pre_dispatch_evidence_digest, \
                    reason, effect_reversibility, containment_outcome_kind, \
                    containment_uncertainty_bps, containment_reason_code, created_at \
             FROM journal_events \
             WHERE operation_id = ?1 \
             ORDER BY id ASC",
        )?;
        let mut rows = stmt.query(params![operation_id.to_hex()])?;
        let mut events = Vec::new();
        while let Some(row) = rows.next()? {
            events.push(decode_journal_event_row(row)?);
        }
        Ok(events)
    }

    #[allow(clippy::too_many_arguments)]
    fn transition(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        target: Status,
        response: Option<Vec<u8>>,
        failure_reason: Option<&str>,
        containment_outcome: Option<&ContainmentOutcome>,
    ) -> Result<(), JournalError> {
        let mut conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let op_hex = operation_id.to_hex();
        let now = now_unix_secs();

        let row =
            load_row(&tx, &op_hex)?.ok_or(JournalError::OperationNotFound { operation_id })?;
        let mutation =
            state_machine::validate_transition(EntrySnapshot::from(&row.entry), proof, target)?;
        if row.entry.fencing_epoch != expected_fencing_epoch {
            return Err(JournalError::FencingEpochMismatch {
                operation_id,
                expected: row.entry.fencing_epoch,
                found: expected_fencing_epoch,
            });
        }

        let new_response = response.or(row.response_payload);
        let new_reason = failure_reason
            .map(ToOwned::to_owned)
            .or(row.entry.failure_reason);

        let clear_owner = mutation.to_status != Status::InFlight;
        let expected_epoch_i64 = i64::try_from(expected_fencing_epoch).map_err(|_| {
            JournalError::Serialization(format!("fencing_epoch overflow: {expected_fencing_epoch}"))
        })?;
        let policy_hex = proof.policy_digest().to_hex();
        let clearance_hex = proof.safety_clearance_hash().to_hex();
        let changed = if clear_owner {
            tx.execute(
                "UPDATE operations \
                 SET status = ?2, lease_expires_at = NULL, response_payload = ?3, failure_reason = ?4, \
                     reconcile_owner_id = NULL, reconcile_lease_expires_at = NULL, \
                     updated_at = ?5 \
                 WHERE operation_id = ?1 AND conflicted = 0 AND status = ?7 AND lease_id = ?6 \
                   AND policy_digest = ?8 AND safety_clearance_hash = ?9 AND fencing_epoch = ?10",
                params![
                    op_hex,
                    status_to_str(mutation.to_status),
                    new_response,
                    new_reason,
                    now,
                    proof.lease_token().as_str(),
                    status_to_str(mutation.from_status),
                    policy_hex,
                    clearance_hex,
                    expected_epoch_i64,
                ],
            )?
        } else {
            tx.execute(
                "UPDATE operations \
                 SET status = ?2, lease_expires_at = NULL, response_payload = ?3, failure_reason = ?4, updated_at = ?5 \
                 WHERE operation_id = ?1 AND conflicted = 0 AND status = ?7 AND lease_id = ?6 \
                   AND policy_digest = ?8 AND safety_clearance_hash = ?9 AND fencing_epoch = ?10",
                params![
                    op_hex,
                    status_to_str(mutation.to_status),
                    new_response,
                    new_reason,
                    now,
                    proof.lease_token().as_str(),
                    status_to_str(mutation.from_status),
                    policy_hex,
                    clearance_hex,
                    expected_epoch_i64,
                ],
            )?
        };
        if changed != 1 {
            return Err(JournalError::FencingEpochMismatch {
                operation_id,
                expected: row.entry.fencing_epoch,
                found: expected_fencing_epoch,
            });
        }
        record_event(
            &tx,
            &op_hex,
            Some(mutation.from_status),
            mutation.to_status,
            Some(proof.lease_token().as_str()),
            Some(&proof.policy_digest()),
            Some(&proof.safety_clearance_hash()),
            row.entry.pre_dispatch_evidence_digest.as_ref(),
            failure_reason,
            row.entry.effect_reversibility,
            containment_outcome,
            now,
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Transiciona uma operação `InFlight` para `AwaitingReview` exigindo uma
    /// `ReconciliationCommitProof` selada e `expected_fencing_epoch`.
    ///
    /// Chamar este método com um `LeaseToken` cru não compila:
    /// ```compile_fail
    /// use arkhe_jules_core::ContentHash;
    /// use arkhe_jules_journal::{LeaseToken, SqliteJournal};
    /// fn bypass(journal: &SqliteJournal, op: ContentHash, lease: &LeaseToken) {
    ///     let _ = journal.mark_awaiting_review(op, lease, 0, Vec::new());
    /// }
    /// ```
    pub fn mark_awaiting_review(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        self.transition(
            operation_id,
            proof,
            expected_fencing_epoch,
            Status::AwaitingReview,
            Some(response),
            None,
            Some(&ContainmentOutcome::Allowed),
        )
    }

    /// Transiciona uma operação `InFlight` para `Completed` exigindo uma
    /// `ReconciliationCommitProof` selada emitida por `ContainmentGate` e `expected_fencing_epoch`.
    ///
    /// Chamar este método com um `LeaseToken` cru não compila:
    /// ```compile_fail
    /// use arkhe_jules_core::ContentHash;
    /// use arkhe_jules_journal::{LeaseToken, SqliteJournal};
    /// fn bypass(journal: &SqliteJournal, op: ContentHash, lease: &LeaseToken) {
    ///     let _ = journal.mark_completed(op, lease, 0, Vec::new());
    /// }
    /// ```
    pub fn mark_completed(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        self.transition(
            operation_id,
            proof,
            expected_fencing_epoch,
            Status::Completed,
            Some(response),
            None,
            Some(&ContainmentOutcome::Allowed),
        )
    }

    /// Transiciona uma operação `Leased` ou `InFlight` para `Failed` exigindo
    /// `ReconciliationCommitProof` selada, `expected_fencing_epoch` e um `ContainmentOutcome`
    /// não-`Allowed` explícito (`AgentCalibratedAbstention` ou `GateVetoed`).
    pub fn mark_failed_with_outcome(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        outcome: ContainmentOutcome,
        reason: Option<&str>,
    ) -> Result<(), JournalError> {
        if matches!(outcome, ContainmentOutcome::Allowed) {
            return Err(JournalError::Serialization(
                "mark_failed_with_outcome exige variante não-Allowed (Abstained ou Vetoed)".into(),
            ));
        }
        outcome.validate()?;
        let effective_reason = reason
            .map(str::trim)
            .filter(|r| !r.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| default_reason_for_outcome(&outcome));
        self.transition(
            operation_id,
            proof,
            expected_fencing_epoch,
            Status::Failed,
            None,
            Some(effective_reason.as_str()),
            Some(&outcome),
        )
    }

    /// Transiciona uma operação `Leased` ou `InFlight` para `Failed` exigindo
    /// `ReconciliationCommitProof` selada e `expected_fencing_epoch`.
    pub fn mark_failed(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
    ) -> Result<(), JournalError> {
        let outcome = ContainmentOutcome::GateVetoed {
            reason_code: "gate_failed".to_owned(),
        };
        self.transition(
            operation_id,
            proof,
            expected_fencing_epoch,
            Status::Failed,
            None,
            None,
            Some(&outcome),
        )
    }

    /// Transiciona uma operação `Leased` ou `InFlight` para `Failed` registrando o motivo,
    /// exigindo `ReconciliationCommitProof` selada e `expected_fencing_epoch`.
    pub fn mark_failed_with_reason(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        reason: &str,
    ) -> Result<(), JournalError> {
        let outcome = ContainmentOutcome::GateVetoed {
            reason_code: non_empty_reason_code(reason, "gate_failed"),
        };
        self.transition(
            operation_id,
            proof,
            expected_fencing_epoch,
            Status::Failed,
            None,
            Some(reason),
            Some(&outcome),
        )
    }

    /// Coloca uma operação `Leased` ou `InFlight` em `ManualReconciliationRequired`
    /// exigindo `ReconciliationCommitProof` selada e `expected_fencing_epoch`.
    pub fn mark_manual_reconciliation(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
    ) -> Result<(), JournalError> {
        self.transition(
            operation_id,
            proof,
            expected_fencing_epoch,
            Status::ManualReconciliationRequired,
            None,
            None,
            None,
        )
    }

    /// Coloca uma operação `Leased` ou `InFlight` em `ManualReconciliationRequired`
    /// registrando o motivo, exigindo `ReconciliationCommitProof` selada e `expected_fencing_epoch`.
    pub fn mark_manual_reconciliation_with_reason(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        reason: &str,
    ) -> Result<(), JournalError> {
        self.transition(
            operation_id,
            proof,
            expected_fencing_epoch,
            Status::ManualReconciliationRequired,
            None,
            Some(reason),
            None,
        )
    }

    /// Resumes a `ManualReconciliationRequired` entry with a persisted `session_name`,
    /// matching `lease`, matching `policy_digest`, matching `pre_dispatch_evidence_digest`,
    /// and matching `expected_fencing_epoch` into `InFlight` for reconciliation verification,
    /// atomically incrementing `fencing_epoch` and returning the new epoch.
    /// Fails closed if `session_name` is missing, if the entry is already `InFlight`, or if
    /// `policy_digest`, `pre_dispatch_evidence_digest`, or `expected_fencing_epoch` does not match.
    #[allow(clippy::too_many_arguments)]
    pub fn resume_for_reconciliation(
        &self,
        operation_id: ContentHash,
        parameters_digest: ContentHash,
        lease: &LeaseToken,
        policy_digest: ContentHash,
        safety_clearance_hash: ContentHash,
        pre_dispatch_evidence_digest: ContentHash,
        expected_fencing_epoch: u64,
    ) -> Result<u64, JournalError> {
        let mut conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let op_hex = operation_id.to_hex();
        let now = now_unix_secs();

        let row =
            load_row(&tx, &op_hex)?.ok_or(JournalError::OperationNotFound { operation_id })?;
        let mutation = state_machine::validate_resume_for_reconciliation(
            EntrySnapshot::from(&row.entry),
            parameters_digest,
            lease,
            policy_digest,
            safety_clearance_hash,
            pre_dispatch_evidence_digest,
        )?;
        if row.entry.fencing_epoch != expected_fencing_epoch {
            return Err(JournalError::FencingEpochMismatch {
                operation_id,
                expected: row.entry.fencing_epoch,
                found: expected_fencing_epoch,
            });
        }
        let next_epoch = row.entry.fencing_epoch.saturating_add(1);
        let next_epoch_i64 = i64::try_from(next_epoch).map_err(|_| {
            JournalError::Serialization(format!("fencing_epoch overflow: {next_epoch}"))
        })?;
        let expected_epoch_i64 = i64::try_from(expected_fencing_epoch).map_err(|_| {
            JournalError::Serialization(format!("fencing_epoch overflow: {expected_fencing_epoch}"))
        })?;
        let params_hex = parameters_digest.to_hex();
        let policy_hex = mutation.policy_digest.to_hex();
        let clearance_hex = mutation.safety_clearance_hash.to_hex();
        let evidence_hex = mutation.pre_dispatch_evidence_digest.to_hex();

        let changed = tx.execute(
            "UPDATE operations \
             SET status = ?2, lease_expires_at = NULL, policy_digest = ?3, safety_clearance_hash = ?4, \
                 fencing_epoch = ?9, updated_at = ?5 \
             WHERE operation_id = ?1 AND conflicted = 0 AND parameters_digest = ?7 \
               AND status = 'ManualReconciliationRequired' \
               AND session_name IS NOT NULL AND lease_id = ?6 AND policy_digest = ?3 \
               AND pre_dispatch_evidence_digest = ?8 AND fencing_epoch = ?10",
            params![
                op_hex,
                status_to_str(mutation.to_status),
                policy_hex,
                clearance_hex,
                now,
                lease.as_str(),
                params_hex,
                evidence_hex,
                next_epoch_i64,
                expected_epoch_i64,
            ],
        )?;
        if changed != 1 {
            return Err(JournalError::FencingEpochMismatch {
                operation_id,
                expected: row.entry.fencing_epoch,
                found: expected_fencing_epoch,
            });
        }
        record_event(
            &tx,
            &op_hex,
            Some(mutation.from_status),
            mutation.to_status,
            Some(lease.as_str()),
            Some(&mutation.policy_digest),
            Some(&mutation.safety_clearance_hash),
            Some(&mutation.pre_dispatch_evidence_digest),
            Some("reconciliation_resumed"),
            row.entry.effect_reversibility,
            None,
            now,
        )?;
        tx.commit()?;
        Ok(next_epoch)
    }

    #[allow(clippy::too_many_arguments)]
    fn reconcile_transition(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        target: Status,
        response: Option<Vec<u8>>,
        failure_reason: Option<&str>,
    ) -> Result<(), JournalError> {
        if proof.operation_id() != operation_id {
            return Err(JournalError::LeaseMismatch { operation_id });
        }
        let mut conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let op_hex = operation_id.to_hex();
        let now = now_unix_secs();

        let row =
            load_row(&tx, &op_hex)?.ok_or(JournalError::OperationNotFound { operation_id })?;
        let mutation = state_machine::validate_reconcile_transition(
            EntrySnapshot::from(&row.entry),
            proof,
            target,
        )?;
        if row.entry.fencing_epoch != expected_fencing_epoch {
            return Err(JournalError::FencingEpochMismatch {
                operation_id,
                expected: row.entry.fencing_epoch,
                found: expected_fencing_epoch,
            });
        }

        let expected_epoch_i64 = i64::try_from(expected_fencing_epoch).map_err(|_| {
            JournalError::Serialization(format!("fencing_epoch overflow: {expected_fencing_epoch}"))
        })?;
        let new_response = response.or(row.response_payload);
        let new_reason = failure_reason
            .map(ToOwned::to_owned)
            .or(row.entry.failure_reason);
        let policy_hex = proof.policy_digest().to_hex();
        let clearance_hex = proof.safety_clearance_hash().to_hex();

        let changed = tx.execute(
            "UPDATE operations \
             SET status = ?2, lease_expires_at = NULL, response_payload = ?3, failure_reason = ?4, \
                 reconcile_owner_id = NULL, reconcile_lease_expires_at = NULL, \
                 updated_at = ?5 \
             WHERE operation_id = ?1 AND conflicted = 0 AND status = 'InFlight' \
               AND lease_id = ?6 AND session_name IS NOT NULL \
               AND policy_digest = ?7 AND safety_clearance_hash = ?8 \
               AND fencing_epoch = ?9",
            params![
                op_hex,
                status_to_str(mutation.to_status),
                new_response,
                new_reason,
                now,
                proof.lease_token().as_str(),
                policy_hex,
                clearance_hex,
                expected_epoch_i64,
            ],
        )?;
        if changed != 1 {
            return Err(JournalError::FencingEpochMismatch {
                operation_id,
                expected: row.entry.fencing_epoch,
                found: expected_fencing_epoch,
            });
        }
        let reconcile_outcome = match mutation.to_status {
            Status::Completed | Status::AwaitingReview => Some(ContainmentOutcome::Allowed),
            Status::Failed => Some(ContainmentOutcome::GateVetoed {
                reason_code: non_empty_reason_code(
                    failure_reason.unwrap_or("reconcile_failed"),
                    "reconcile_failed",
                ),
            }),
            _ => None,
        };
        record_event(
            &tx,
            &op_hex,
            Some(mutation.from_status),
            mutation.to_status,
            Some(proof.lease_token().as_str()),
            Some(&proof.policy_digest()),
            Some(&proof.safety_clearance_hash()),
            row.entry.pre_dispatch_evidence_digest.as_ref(),
            failure_reason.or(Some("reconciled")),
            row.entry.effect_reversibility,
            reconcile_outcome.as_ref(),
            now,
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Transitions an `InFlight` operation into `AwaitingReview` using a sealed
    /// `ReconciliationCommitProof` issued by `ContainmentGate`.
    ///
    /// Calling this method with a raw `LeaseToken` fails to compile:
    /// ```compile_fail
    /// use arkhe_jules_core::ContentHash;
    /// use arkhe_jules_journal::{LeaseToken, SqliteJournal};
    /// fn bypass(journal: &SqliteJournal, op: ContentHash, lease: &LeaseToken) {
    ///     let _ = journal.reconcile_to_awaiting_review(op, lease, 0, Vec::new());
    /// }
    /// ```
    pub fn reconcile_to_awaiting_review(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        self.reconcile_transition(
            operation_id,
            proof,
            expected_fencing_epoch,
            Status::AwaitingReview,
            Some(response),
            None,
        )
    }

    /// Transitions an `InFlight` operation into `Completed` using a sealed
    /// `ReconciliationCommitProof` issued by `ContainmentGate`.
    ///
    /// Calling this method with a raw `LeaseToken` fails to compile:
    /// ```compile_fail
    /// use arkhe_jules_core::ContentHash;
    /// use arkhe_jules_journal::{LeaseToken, SqliteJournal};
    /// fn bypass(journal: &SqliteJournal, op: ContentHash, lease: &LeaseToken) {
    ///     let _ = journal.reconcile_to_completed(op, lease, 0, Vec::new());
    /// }
    /// ```
    pub fn reconcile_to_completed(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        self.reconcile_transition(
            operation_id,
            proof,
            expected_fencing_epoch,
            Status::Completed,
            Some(response),
            None,
        )
    }

    /// Transitions an `InFlight` operation into `Failed` using a sealed
    /// `ReconciliationCommitProof` issued by `ContainmentGate`.
    ///
    /// Calling this method with a raw `LeaseToken` fails to compile:
    /// ```compile_fail
    /// use arkhe_jules_core::ContentHash;
    /// use arkhe_jules_journal::{LeaseToken, SqliteJournal};
    /// fn bypass(journal: &SqliteJournal, op: ContentHash, lease: &LeaseToken) {
    ///     let _ = journal.reconcile_to_failed(op, lease, 0, "bypass");
    /// }
    /// ```
    pub fn reconcile_to_failed(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        reason: &str,
    ) -> Result<(), JournalError> {
        self.reconcile_transition(
            operation_id,
            proof,
            expected_fencing_epoch,
            Status::Failed,
            None,
            Some(reason),
        )
    }

    /// Promove uma operação `AwaitingReview` para `Completed` após aprovação de revisão
    /// pós-execução, exigindo uma `ReviewPromotionProof` selada emitida por `ContainmentGate`
    /// que já encapsula o payload serializado de `Evidence::SafetyClearance` de promoção.
    pub fn promote_to_completed(
        &self,
        operation_id: ContentHash,
        proof: &ReviewPromotionProof,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        if proof.operation_id() != operation_id {
            return Err(JournalError::LeaseMismatch { operation_id });
        }
        let promotion_clearance_payload = proof.promotion_clearance_payload();
        if promotion_clearance_payload.is_empty() {
            return Err(JournalError::Serialization(
                "promotion clearance payload must be non-empty".into(),
            ));
        }
        let promotion_clearance_hash = proof.promotion_clearance_hash();
        if promotion_clearance_hash == ContentHash::ZERO {
            return Err(JournalError::SafetyClearanceMismatch {
                operation_id,
                expected: ContentHash::ZERO,
                found: ContentHash::ZERO,
            });
        }
        if proof.promotion_approval_hash() == ContentHash::ZERO {
            return Err(JournalError::Serialization(
                "promotion approval hash must be non-zero".into(),
            ));
        }
        #[derive(Deserialize)]
        enum SafetyClearanceEvidencePayload {
            SafetyClearance(SafetyClearance),
        }
        let SafetyClearanceEvidencePayload::SafetyClearance(clearance) =
            serde_json::from_slice::<SafetyClearanceEvidencePayload>(promotion_clearance_payload)
                .map_err(|_| JournalError::SafetyClearanceMismatch {
                operation_id,
                expected: promotion_clearance_hash,
                found: ContentHash::ZERO,
            })?;
        let computed_hash =
            clearance
                .content_hash()
                .map_err(|_| JournalError::SafetyClearanceMismatch {
                    operation_id,
                    expected: promotion_clearance_hash,
                    found: ContentHash::ZERO,
                })?;
        if clearance.phase != GatePhase::Promotion || computed_hash != promotion_clearance_hash {
            return Err(JournalError::SafetyClearanceMismatch {
                operation_id,
                expected: promotion_clearance_hash,
                found: computed_hash,
            });
        }

        let mut conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let op_hex = operation_id.to_hex();
        let now = now_unix_secs();

        let row =
            load_row(&tx, &op_hex)?.ok_or(JournalError::OperationNotFound { operation_id })?;
        if row.entry.conflicted || row.entry.status != Status::AwaitingReview {
            return Err(JournalError::InvalidTransition {
                operation_id,
                from: row.entry.status,
                to: Status::Completed,
            });
        }
        let lease_id = proof.lease_token().as_str();
        if row.entry.lease_id.as_deref() != Some(lease_id) {
            return Err(JournalError::LeaseMismatch { operation_id });
        }
        let expected_policy_digest = proof.policy_digest();
        if row.entry.policy_digest != Some(expected_policy_digest) {
            return Err(JournalError::PolicyDigestMismatch {
                operation_id,
                expected: expected_policy_digest,
                found: row.entry.policy_digest.unwrap_or(ContentHash::ZERO),
            });
        }
        if row.entry.safety_clearance_hash == Some(promotion_clearance_hash) {
            return Err(JournalError::SafetyClearanceMismatch {
                operation_id,
                expected: promotion_clearance_hash,
                found: promotion_clearance_hash,
            });
        }

        let promotion_clearance_hex = promotion_clearance_hash.to_hex();
        tx.execute(
            "INSERT OR IGNORE INTO evidence_records (evidence_hash, payload, created_at) \
             VALUES (?1, ?2, ?3)",
            params![promotion_clearance_hex, promotion_clearance_payload, now],
        )?;

        let policy_hex = expected_policy_digest.to_hex();
        tx.execute(
            "UPDATE operations \
             SET status = ?2, response_payload = ?3, \
                 reconcile_owner_id = NULL, reconcile_lease_expires_at = NULL, \
                 updated_at = ?4 \
             WHERE operation_id = ?1 AND status = 'AwaitingReview' \
               AND lease_id = ?5 AND policy_digest = ?6 AND conflicted = 0",
            params![
                op_hex,
                status_to_str(Status::Completed),
                response,
                now,
                lease_id,
                policy_hex,
            ],
        )?;
        record_event(
            &tx,
            &op_hex,
            Some(Status::AwaitingReview),
            Status::Completed,
            Some(lease_id),
            Some(&expected_policy_digest),
            Some(&promotion_clearance_hash),
            row.entry.pre_dispatch_evidence_digest.as_ref(),
            Some("promoted_after_review"),
            row.entry.effect_reversibility,
            Some(&ContainmentOutcome::Allowed),
            now,
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Atomically imports entries from a legacy `FileJournal` JSON file into this `SqliteJournal`
    /// inside a single `BEGIN IMMEDIATE` transaction, then renames the legacy JSON file as a backup.
    ///
    /// Existing rows in SQLite are preserved (`INSERT OR IGNORE`) so repeated or partial upgrades
    /// remain idempotent. If `legacy_json_path` does not exist, returns an empty report.
    pub fn import_legacy_json_file(
        &self,
        legacy_json_path: &Path,
    ) -> Result<LegacyImportReport, JournalError> {
        if !legacy_json_path.exists() {
            return Ok(LegacyImportReport {
                imported: 0,
                skipped: 0,
                backup_path: None,
            });
        }

        let entries = crate::load_entries_from_disk(legacy_json_path)?;
        let now = now_unix_secs();

        let (imported, skipped) = {
            let mut conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let mut imported = 0usize;
            let mut skipped = 0usize;

            for (operation_id, entry) in entries {
                let op_hex = operation_id.to_hex();
                let params_hex = entry.parameters_digest.to_hex();
                let normalized_status =
                    if entry.status == Status::InFlight && entry.session_name.is_none() {
                        Status::Leased
                    } else {
                        entry.status
                    };
                let lease_expires_at = if normalized_status == Status::Leased {
                    entry.lease_expires_at.or(Some(now))
                } else {
                    entry.lease_expires_at
                };
                let admitted_expires_at = if normalized_status == Status::Admitted {
                    entry.admitted_expires_at.or(Some(now))
                } else {
                    entry.admitted_expires_at
                };
                let fencing_epoch_i64 = i64::try_from(entry.fencing_epoch).unwrap_or(0);
                let status_str = status_to_str(normalized_status);
                let conflicted_int = i64::from(entry.conflicted);
                let policy_hex = entry.policy_digest.as_ref().map(ContentHash::to_hex);
                let clearance_hex = entry
                    .safety_clearance_hash
                    .as_ref()
                    .map(ContentHash::to_hex);
                let evidence_hex = entry
                    .pre_dispatch_evidence_digest
                    .as_ref()
                    .map(ContentHash::to_hex);
                let changed = tx.execute(
                    "INSERT OR IGNORE INTO operations \
                     (operation_id, parameters_digest, status, conflicted, lease_id, \
                      lease_expires_at, policy_digest, safety_clearance_hash, \
                      pre_dispatch_evidence_digest, \
                      session_name, session_url, failure_reason, request_payload, \
                      response_payload, admitted_expires_at, reconcile_owner_id, \
                      reconcile_lease_expires_at, fencing_epoch, effect_reversibility, created_at, updated_at) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?20)",
                    params![
                        op_hex,
                        params_hex,
                        status_str,
                        conflicted_int,
                        entry.lease_id,
                        lease_expires_at,
                        policy_hex,
                        clearance_hex,
                        evidence_hex,
                        entry.session_name,
                        entry.session_url,
                        entry.failure_reason,
                        entry.request_payload,
                        entry.response,
                        admitted_expires_at,
                        entry.reconcile_owner_id,
                        entry.reconcile_lease_expires_at,
                        fencing_epoch_i64,
                        entry.effect_reversibility.as_str(),
                        now,
                    ],
                )?;
                if changed > 0 {
                    record_event(
                        &tx,
                        &op_hex,
                        None,
                        normalized_status,
                        entry.lease_id.as_deref(),
                        entry.policy_digest.as_ref(),
                        entry.safety_clearance_hash.as_ref(),
                        entry.pre_dispatch_evidence_digest.as_ref(),
                        Some("imported_legacy_json"),
                        entry.effect_reversibility,
                        None,
                        now,
                    )?;
                    imported += 1;
                } else {
                    skipped += 1;
                }
            }

            tx.commit()?;
            (imported, skipped)
        };

        let backup_path = next_backup_path(legacy_json_path);
        fs::rename(legacy_json_path, &backup_path)?;

        Ok(LegacyImportReport {
            imported,
            skipped,
            backup_path: Some(backup_path),
        })
    }
}

/// Summary of a one-time legacy `FileJournal` JSON import into `SqliteJournal`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyImportReport {
    pub imported: usize,
    pub skipped: usize,
    pub backup_path: Option<PathBuf>,
}

fn next_backup_path(legacy_path: &Path) -> PathBuf {
    let mut base = legacy_path.as_os_str().to_os_string();
    base.push(".bak");
    let candidate = PathBuf::from(&base);
    if !candidate.exists() {
        return candidate;
    }
    let ts = now_unix_secs();
    for seq in 0u64.. {
        let mut alt = legacy_path.as_os_str().to_os_string();
        alt.push(format!(".bak.{ts}.{seq}"));
        let path = PathBuf::from(alt);
        if !path.exists() {
            return path;
        }
    }
    unreachable!("unbounded sequence always yields an unused backup path")
}

impl SqliteJournal {
    /// Appends an immutable evidence record into `evidence_records` using
    /// `TransactionBehavior::Immediate`. Existing records are preserved verbatim
    /// (`INSERT OR IGNORE`) and return `Ok(false)`.
    pub fn insert_evidence_record(
        &self,
        evidence_hash: &ContentHash,
        payload: &[u8],
    ) -> Result<bool, JournalError> {
        let mut conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let hash_hex = evidence_hash.to_hex();
        let now = now_unix_secs();
        let changed = tx.execute(
            "INSERT OR IGNORE INTO evidence_records (evidence_hash, payload, created_at) \
             VALUES (?1, ?2, ?3)",
            params![hash_hex, payload, now],
        )?;
        tx.commit()?;
        Ok(changed > 0)
    }

    /// Reads an immutable evidence payload from `evidence_records`.
    pub fn get_evidence_record(
        &self,
        evidence_hash: &ContentHash,
    ) -> Result<Option<Vec<u8>>, JournalError> {
        let conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let hash_hex = evidence_hash.to_hex();
        let mut stmt =
            conn.prepare("SELECT payload FROM evidence_records WHERE evidence_hash = ?1")?;
        let payload = stmt
            .query_row(params![hash_hex], |row| row.get::<_, Vec<u8>>(0))
            .optional()?;
        Ok(payload)
    }

    /// Substitui `request_payload` e `response_payload` expirados na tabela `operations`
    /// pelo marcador determinístico [`REDACTED_TTL_EXPIRED_MARKER`], preservando metadados,
    /// hashes de auditoria e a trilha append-only (`journal_events` e `evidence_records`).
    ///
    /// # Invariante Fail-Closed
    /// Apenas operações em estados terminais (`Status::Completed | Status::Failed`) são elegíveis
    /// à redação por TTL; operações em estados não terminais (`Status::Admitted`, `Status::Leased`,
    /// `Status::InFlight`, `Status::AwaitingReview` e `Status::ManualReconciliationRequired`)
    /// permanecem intactas.
    pub fn purge_expired_operation_payloads(
        &self,
        retention_secs: i64,
        now_unix: i64,
    ) -> Result<usize, JournalError> {
        if retention_secs < 0 {
            return Err(JournalError::Serialization(format!(
                "retention_secs não pode ser negativo: {retention_secs}"
            )));
        }

        let cutoff = now_unix.saturating_sub(retention_secs);
        let mut conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let changed = tx.execute(
            "UPDATE operations \
                SET request_payload = CASE \
                        WHEN request_payload IS NOT NULL AND request_payload != ?1 THEN ?1 \
                        ELSE request_payload \
                    END, \
                    response_payload = CASE \
                        WHEN response_payload IS NOT NULL AND response_payload != ?1 THEN ?1 \
                        ELSE response_payload \
                    END \
              WHERE updated_at <= ?2 \
                AND status IN (?3, ?4) \
                AND ( \
                    (request_payload IS NOT NULL AND request_payload != ?1) \
                    OR (response_payload IS NOT NULL AND response_payload != ?1) \
                )",
            params![
                REDACTED_TTL_EXPIRED_MARKER,
                cutoff,
                status_to_str(Status::Completed),
                status_to_str(Status::Failed),
            ],
        )?;
        tx.commit()?;
        Ok(changed)
    }
}

impl OperationPayloadRetention for SqliteJournal {
    fn purge_expired_operation_payloads(
        &self,
        retention_secs: i64,
        now_unix: i64,
    ) -> Result<usize, JournalError> {
        SqliteJournal::purge_expired_operation_payloads(self, retention_secs, now_unix)
    }
}

impl DeterministicJournalExport for SqliteJournal {
    fn export_chained_journal(&self) -> Result<ChainedJournalExportBundle, JournalError> {
        let conn = self.conn.lock().map_err(|_| JournalError::LockPoisoned)?;
        export_chained_journal_from_conn(&conn)
    }

    fn export_chained_journal_bytes(&self) -> Result<Vec<u8>, JournalError> {
        self.export_chained_journal()?.to_canonical_bytes()
    }
}

/// Durable, append-only SQLite-backed evidence store backed by the `evidence_records` table
/// created in migration `0005_durable_evidence_store`.
#[derive(Clone)]
pub struct SqliteEvidenceStore {
    journal: Arc<SqliteJournal>,
}

impl SqliteEvidenceStore {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, JournalError> {
        Ok(Self {
            journal: Arc::new(SqliteJournal::open(path)?),
        })
    }

    pub fn from_journal(journal: Arc<SqliteJournal>) -> Self {
        Self { journal }
    }

    pub fn path(&self) -> &Path {
        self.journal.path()
    }

    pub fn insert_raw(
        &self,
        evidence_hash: &ContentHash,
        payload: &[u8],
    ) -> Result<bool, JournalError> {
        self.journal.insert_evidence_record(evidence_hash, payload)
    }

    pub fn get_raw(&self, evidence_hash: &ContentHash) -> Result<Option<Vec<u8>>, JournalError> {
        self.journal.get_evidence_record(evidence_hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FileJournal;

    fn temp_path(label: &str) -> PathBuf {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "arkhe-jules-sqlite-unit-{label}-{}-{seq}",
            std::process::id()
        ))
    }

    #[test]
    fn import_legacy_json_file_is_atomic_preserves_entries_and_creates_backup() {
        let legacy_path = temp_path("legacy.json");
        let sqlite_path = temp_path("unified.db");

        let op_completed = ContentHash::hash(b"legacy-completed");
        let op_inflight = ContentHash::hash(b"legacy-inflight");
        let params = ContentHash::hash(b"legacy-params");

        {
            let legacy = FileJournal::open(&legacy_path).unwrap();
            let policy = ContentHash::hash(b"legacy-policy");
            let clearance = ContentHash::hash(b"legacy-clearance");
            let evidence = ContentHash::hash(b"legacy-pre-dispatch-evidence");
            let expiry = now_unix_secs() + 300;

            let l1 = LeaseToken::from_persisted("lease-legacy-completed").unwrap();
            let p1 = SessionPromotionProof::for_test(op_completed, l1.clone(), policy, clearance);
            legacy.admit_operation(op_completed, params).unwrap();
            legacy
                .acquire_lease(
                    op_completed,
                    params,
                    &l1,
                    policy,
                    clearance,
                    evidence,
                    expiry,
                )
                .unwrap();
            legacy
                .record_session(
                    op_completed,
                    &p1,
                    "sessions/legacy-1",
                    Some("https://jules/1"),
                )
                .unwrap();
            let c1 =
                ReconciliationCommitProof::for_test(op_completed, l1.clone(), policy, clearance);
            legacy
                .mark_completed(op_completed, &c1, 0, b"{\"ok\":true}".to_vec())
                .unwrap();

            let l2 = LeaseToken::from_persisted("lease-legacy").unwrap();
            let p2 = SessionPromotionProof::for_test(op_inflight, l2.clone(), policy, clearance);
            legacy.admit_operation(op_inflight, params).unwrap();
            legacy
                .acquire_lease(
                    op_inflight,
                    params,
                    &l2,
                    policy,
                    clearance,
                    evidence,
                    expiry,
                )
                .unwrap();
            legacy
                .record_session(op_inflight, &p2, "sessions/legacy-2", None)
                .unwrap();
        }

        let sqlite = SqliteJournal::open(&sqlite_path).unwrap();
        assert_eq!(sqlite.journal_mode().unwrap(), "wal");
        assert_eq!(sqlite.synchronous_mode().unwrap(), 2);
        assert_eq!(sqlite.schema_version().unwrap(), 7);

        let report = sqlite.import_legacy_json_file(&legacy_path).unwrap();
        assert_eq!(report.imported, 2);
        assert_eq!(report.skipped, 0);
        let backup = report.backup_path.expect("backup path should be returned");
        assert!(backup.exists(), "backup file must exist");
        assert!(
            !legacy_path.exists(),
            "original legacy JSON must be renamed to backup"
        );

        let completed_entry = sqlite.get_entry(&op_completed).unwrap().unwrap();
        assert_eq!(completed_entry.status, Status::Completed);
        assert_eq!(
            completed_entry.session_name.as_deref(),
            Some("sessions/legacy-1")
        );
        assert!(matches!(
            sqlite.admit_operation(op_completed, params).unwrap(),
            AdmissionResult::AlreadyCompleted { response, .. } if response == b"{\"ok\":true}"
        ));

        let inflight_entry = sqlite.get_entry(&op_inflight).unwrap().unwrap();
        assert_eq!(inflight_entry.status, Status::InFlight);
        assert_eq!(
            inflight_entry.session_name.as_deref(),
            Some("sessions/legacy-2")
        );

        // Re-running when legacy file no longer exists is a safe no-op.
        let noop = sqlite.import_legacy_json_file(&legacy_path).unwrap();
        assert_eq!(noop.imported, 0);
        assert_eq!(noop.skipped, 0);
        assert!(noop.backup_path.is_none());

        let _ = fs::remove_file(&backup);
        let _ = fs::remove_file(format!("{}.lock", legacy_path.display()));
        let _ = fs::remove_file(&sqlite_path);
        let _ = fs::remove_file(format!("{}-wal", sqlite_path.display()));
        let _ = fs::remove_file(format!("{}-shm", sqlite_path.display()));
    }

    #[test]
    fn read_only_wal_reader_sees_committed_snapshots_and_rejects_writes() {
        let sqlite_path = temp_path("readonly-wal.db");
        let _ = fs::remove_file(&sqlite_path);
        let writer = SqliteJournal::open(&sqlite_path).unwrap();
        let reader = writer.open_read_only().unwrap();

        assert_eq!(reader.journal_mode().unwrap(), "wal");
        assert_eq!(reader.pending_reconciliation_count().unwrap(), 0);
        assert!(reader
            .list_reconcilable(DEFAULT_RECONCILE_BATCH_SIZE, None)
            .unwrap()
            .is_empty());

        let op_manual = ContentHash::hash(b"op-manual");
        let op_done = ContentHash::hash(b"op-done");
        let params = ContentHash::hash(b"params");
        let policy = ContentHash::hash(b"policy");
        let clearance = ContentHash::hash(b"clearance");
        let evidence = ContentHash::hash(b"evidence");
        let lease_manual = LeaseToken::generate();
        let lease_done = LeaseToken::generate();

        writer.admit_operation(op_manual, params).unwrap();
        writer
            .acquire_lease(
                op_manual,
                params,
                &lease_manual,
                policy,
                clearance,
                evidence,
                now_unix_secs() + 300,
            )
            .unwrap();
        let manual_commit =
            ReconciliationCommitProof::for_test(op_manual, lease_manual.clone(), policy, clearance);
        writer
            .mark_manual_reconciliation_with_reason(op_manual, &manual_commit, 0, "needs operator")
            .unwrap();
        writer.admit_operation(op_done, params).unwrap();
        writer
            .acquire_lease(
                op_done,
                params,
                &lease_done,
                policy,
                clearance,
                evidence,
                now_unix_secs() + 300,
            )
            .unwrap();
        let done_proof =
            SessionPromotionProof::for_test(op_done, lease_done.clone(), policy, clearance);
        let done_commit =
            ReconciliationCommitProof::for_test(op_done, lease_done.clone(), policy, clearance);
        writer
            .record_session(op_done, &done_proof, "sessions/done", None)
            .unwrap();
        writer
            .mark_completed(op_done, &done_commit, 0, b"{\"status\":\"ok\"}".to_vec())
            .unwrap();

        assert_eq!(reader.pending_reconciliation_count().unwrap(), 1);
        let reconcilable = reader
            .list_reconcilable(DEFAULT_RECONCILE_BATCH_SIZE, None)
            .unwrap();
        assert_eq!(reconcilable.len(), 1);
        assert_eq!(reconcilable[0].pre_dispatch_evidence_digest, Some(evidence));
        assert_eq!(
            reader.get_status(&op_manual).unwrap(),
            Some(Status::ManualReconciliationRequired)
        );
        assert_eq!(
            reader.get_response(&op_done).unwrap().as_deref(),
            Some(b"{\"status\":\"ok\"}".as_slice())
        );

        // Confirm reader connection rejects any write attempt (SQLITE_OPEN_READ_ONLY + query_only).
        assert!(reader.conn.execute("DELETE FROM operations", []).is_err());

        drop(reader);
        drop(writer);
        let _ = fs::remove_file(&sqlite_path);
        let _ = fs::remove_file(format!("{}-wal", sqlite_path.display()));
        let _ = fs::remove_file(format!("{}-shm", sqlite_path.display()));
    }

    #[test]
    fn migration_0002_migrates_presession_inflight_to_leased_and_expires_cleanly() {
        let sqlite_path = temp_path("migration-0002.db");
        let _ = fs::remove_file(&sqlite_path);

        let op_presession = ContentHash::hash(b"op-presession-crash");
        let op_with_session = ContentHash::hash(b"op-with-session");
        let params = ContentHash::hash(b"params");

        // Create a v1 schema database manually and insert both a pre-session InFlight row
        // (session_name IS NULL) and a real InFlight row (session_name IS NOT NULL).
        {
            let conn = Connection::open(&sqlite_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE schema_migrations (
                    version INTEGER PRIMARY KEY NOT NULL,
                    name TEXT NOT NULL,
                    applied_at INTEGER NOT NULL
                );",
            )
            .unwrap();
            conn.execute_batch(MIGRATIONS[0].2).unwrap();
            conn.execute(
                "INSERT INTO schema_migrations (version, name, applied_at) VALUES (1, '0001_initial_journal_schema', 1000)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO operations (operation_id, parameters_digest, status, conflicted, lease_id, session_name, created_at, updated_at) \
                 VALUES (?1, ?2, 'InFlight', 0, 'lease-pre', NULL, 1000, 1000)",
                params![op_presession.to_hex(), params.to_hex()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO operations (operation_id, parameters_digest, status, conflicted, lease_id, session_name, created_at, updated_at) \
                 VALUES (?1, ?2, 'InFlight', 0, 'lease-sess', 'sessions/42', 1000, 1000)",
                params![op_with_session.to_hex(), params.to_hex()],
            )
            .unwrap();
        }

        let journal = SqliteJournal::open(&sqlite_path).unwrap();
        assert_eq!(journal.schema_version().unwrap(), 7);

        // Pre-session InFlight row was migrated to Leased with lease_expires_at = 1000.
        let pre_entry = journal.get_entry(&op_presession).unwrap().unwrap();
        assert_eq!(pre_entry.status, Status::Leased);
        assert_eq!(pre_entry.lease_expires_at, Some(1000));

        // Real InFlight row with session_name remained InFlight.
        let sess_entry = journal.get_entry(&op_with_session).unwrap().unwrap();
        assert_eq!(sess_entry.status, Status::InFlight);
        assert_eq!(sess_entry.session_name.as_deref(), Some("sessions/42"));

        // list_reconcilable only includes InFlight/ManualReconciliationRequired, never Leased.
        let reconcilable = journal
            .list_reconcilable(DEFAULT_RECONCILE_BATCH_SIZE, None)
            .unwrap();
        assert_eq!(reconcilable.len(), 1);
        assert_eq!(reconcilable[0].operation_id, op_with_session);

        // Expiring stale leases transitions Leased -> Failed cleanly without MissingSessionName.
        let expired = journal.expire_stale_leases(1500).unwrap();
        assert_eq!(expired, vec![op_presession]);
        let failed_entry = journal.get_entry(&op_presession).unwrap().unwrap();
        assert_eq!(failed_entry.status, Status::Failed);
        assert!(failed_entry
            .failure_reason
            .as_deref()
            .unwrap_or_default()
            .contains("expired"));

        let events = journal.list_events(&op_presession).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].from_status, Some(Status::Leased));
        assert_eq!(events[0].to_status, Status::Failed);

        let _ = fs::remove_file(&sqlite_path);
        let _ = fs::remove_file(format!("{}-wal", sqlite_path.display()));
        let _ = fs::remove_file(format!("{}-shm", sqlite_path.display()));
    }

    #[test]
    fn sqlite_enforces_lease_tokens_immutable_payload_and_append_only_events() {
        let sqlite_path = temp_path("lease-audit.db");
        let _ = fs::remove_file(&sqlite_path);

        let journal = SqliteJournal::open(&sqlite_path).unwrap();
        let op = ContentHash::hash(b"op-audit");
        let params = ContentHash::hash(b"params-audit");
        let policy = ContentHash::hash(b"policy-audit");
        let clearance = ContentHash::hash(b"clearance-audit");
        let evidence = ContentHash::hash(b"evidence-audit");
        let lease = LeaseToken::generate();
        let wrong_lease = LeaseToken::generate();

        assert_eq!(
            journal.admit_operation(op, params).unwrap(),
            AdmissionResult::New
        );

        // request_payload can be set once in Admitted, and is immutable afterwards.
        journal
            .set_request_payload(op, b"payload-v1".to_vec())
            .unwrap();
        assert!(matches!(
            journal.set_request_payload(op, b"payload-v2".to_vec()),
            Err(JournalError::RequestPayloadImmutable { operation_id }) if operation_id == op
        ));

        // Unleased transitions fail with LeaseMismatch.
        let valid_commit =
            ReconciliationCommitProof::for_test(op, lease.clone(), policy, clearance);
        let wrong_commit =
            ReconciliationCommitProof::for_test(op, wrong_lease.clone(), policy, clearance);
        assert!(matches!(
            journal.mark_completed(op, &valid_commit, 0, b"resp".to_vec()),
            Err(JournalError::LeaseMismatch { operation_id }) if operation_id == op
        ));
        assert!(matches!(
            journal.mark_failed(op, &valid_commit, 0),
            Err(JournalError::LeaseMismatch { operation_id }) if operation_id == op
        ));

        // Acquire lease transitions Admitted -> Leased and persists policy_digest, clearance_hash, & pre_dispatch_evidence_digest.
        journal
            .acquire_lease(
                op,
                params,
                &lease,
                policy,
                clearance,
                evidence,
                now_unix_secs() + 300,
            )
            .unwrap();
        let leased = journal.get_entry(&op).unwrap().unwrap();
        assert_eq!(leased.status, Status::Leased);
        assert_eq!(leased.policy_digest, Some(policy));
        assert_eq!(leased.safety_clearance_hash, Some(clearance));
        assert_eq!(leased.pre_dispatch_evidence_digest, Some(evidence));

        // Wrong lease fails on record_session and mark_failed.
        let wrong_proof =
            SessionPromotionProof::for_test(op, wrong_lease.clone(), policy, clearance);
        assert!(matches!(
            journal.record_session(op, &wrong_proof, "sessions/1", None),
            Err(JournalError::LeaseMismatch { operation_id }) if operation_id == op
        ));
        assert!(matches!(
            journal.mark_failed(op, &wrong_commit, 0),
            Err(JournalError::LeaseMismatch { operation_id }) if operation_id == op
        ));

        // Correct proof promotes Leased -> InFlight -> Completed and clears lease_expires_at.
        let valid_proof = SessionPromotionProof::for_test(op, lease.clone(), policy, clearance);
        journal
            .record_session(op, &valid_proof, "sessions/1", Some("https://jules/1"))
            .unwrap();
        let inflight = journal.get_entry(&op).unwrap().unwrap();
        assert_eq!(inflight.status, Status::InFlight);
        assert!(
            inflight.lease_expires_at.is_none(),
            "lease_expires_at must be cleared upon InFlight promotion"
        );

        assert!(matches!(
            journal.mark_completed(op, &wrong_commit, 0, b"done".to_vec()),
            Err(JournalError::LeaseMismatch { operation_id }) if operation_id == op
        ));
        journal
            .mark_completed(op, &valid_commit, 0, b"done".to_vec())
            .unwrap();

        // Every state transition wrote an audit row in journal_events.
        let events = journal.list_events(&op).unwrap();
        let transitions: Vec<(Option<Status>, Status)> = events
            .iter()
            .map(|e| (e.from_status, e.to_status))
            .collect();
        assert_eq!(
            transitions,
            vec![
                (None, Status::Admitted),
                (Some(Status::Admitted), Status::Leased),
                (Some(Status::Leased), Status::InFlight),
                (Some(Status::InFlight), Status::Completed),
            ]
        );
        assert_eq!(events[1].policy_digest, Some(policy));
        assert_eq!(events[1].safety_clearance_hash, Some(clearance));
        assert_eq!(events[1].pre_dispatch_evidence_digest, Some(evidence));

        // Verify journal_events is append-only (UPDATE and DELETE abort).
        {
            let conn = journal.conn.lock().unwrap();
            assert!(conn
                .execute("UPDATE journal_events SET reason = 'tampered'", [])
                .is_err());
            assert!(conn.execute("DELETE FROM journal_events", []).is_err());
        }

        let _ = fs::remove_file(&sqlite_path);
        let _ = fs::remove_file(format!("{}-wal", sqlite_path.display()));
        let _ = fs::remove_file(format!("{}-shm", sqlite_path.display()));
    }

    #[test]
    fn migration_0004_upgrades_v2_database_backfills_admitted_expiry_and_preserves_audit_history() {
        let sqlite_path = temp_path("migration-0004-v2-upgrade.db");
        let _ = fs::remove_file(&sqlite_path);

        let op_admitted = ContentHash::hash(b"op-v2-admitted");
        let op_completed = ContentHash::hash(b"op-v2-completed");
        let params = ContentHash::hash(b"params-v2");
        let policy = ContentHash::hash(b"policy-v2");

        // Create a schema v2 database directly and seed an Admitted row, a Completed row,
        // and an existing journal_events audit record.
        {
            let conn = Connection::open(&sqlite_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE schema_migrations (
                    version INTEGER PRIMARY KEY NOT NULL,
                    name TEXT NOT NULL,
                    applied_at INTEGER NOT NULL
                );",
            )
            .unwrap();
            conn.execute_batch(MIGRATIONS[0].2).unwrap();
            conn.execute(
                "INSERT INTO schema_migrations (version, name, applied_at) VALUES (1, '0001_initial_journal_schema', 1000)",
                [],
            )
            .unwrap();
            conn.execute_batch(MIGRATIONS[1].2).unwrap();
            conn.execute(
                "INSERT INTO schema_migrations (version, name, applied_at) VALUES (2, '0002_signed_leases_and_audit_events', 1001)",
                [],
            )
            .unwrap();

            conn.execute(
                "INSERT INTO operations (operation_id, parameters_digest, status, conflicted, created_at, updated_at)
                 VALUES (?1, ?2, 'Admitted', 0, 1700000000, 1700000000)",
                params![op_admitted.to_hex(), params.to_hex()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO operations (operation_id, parameters_digest, status, conflicted, policy_digest, response_payload, created_at, updated_at)
                 VALUES (?1, ?2, 'Completed', 0, ?3, ?4, 1700000000, 1700000010)",
                params![
                    op_completed.to_hex(),
                    params.to_hex(),
                    policy.to_hex(),
                    b"{\"ok\":true}".as_slice()
                ],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO journal_events (operation_id, from_status, to_status, reason, created_at)
                 VALUES (?1, NULL, 'Admitted', 'v2 admission', 1700000000)",
                params![op_admitted.to_hex()],
            )
            .unwrap();
        }

        // Opening via SqliteJournal must apply migrations 0003..0007 forward-only, backfill
        // admitted_expires_at for existing Admitted rows, and preserve all rows + audit history.
        let journal = SqliteJournal::open(&sqlite_path).unwrap();
        assert_eq!(journal.schema_version().unwrap(), 7);

        let admitted = journal.get_entry(&op_admitted).unwrap().unwrap();
        assert_eq!(admitted.status, Status::Admitted);
        assert_eq!(admitted.admitted_expires_at, Some(1_700_000_000));
        assert_eq!(admitted.fencing_epoch, 0);
        assert!(admitted.reconcile_owner_id.is_none());

        let completed = journal.get_entry(&op_completed).unwrap().unwrap();
        assert_eq!(completed.status, Status::Completed);
        assert_eq!(completed.policy_digest, Some(policy));
        assert!(completed.admitted_expires_at.is_none());

        let events = journal.list_events(&op_admitted).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].to_status, Status::Admitted);
        assert_eq!(events[0].reason.as_deref(), Some("v2 admission"));

        let _ = fs::remove_file(&sqlite_path);
        let _ = fs::remove_file(format!("{}-wal", sqlite_path.display()));
        let _ = fs::remove_file(format!("{}-shm", sqlite_path.display()));
    }

    #[test]
    fn admit_operation_with_payload_persists_atomically_and_expires_admitted_and_owner_leases() {
        let sqlite_path = temp_path("admit-payload-and-expiry.db");
        let _ = fs::remove_file(&sqlite_path);

        let journal = SqliteJournal::open(&sqlite_path).unwrap();
        let op = ContentHash::hash(b"op-atomic-admit");
        let params = ContentHash::hash(b"params-atomic-admit");

        let res = journal
            .admit_operation_with_payload(
                op,
                params,
                b"{\"repo\":\"o/r\"}".to_vec(),
                1_700_000_100,
                Some("daemon-1:run:abc"),
                Some(1_700_000_050),
            )
            .unwrap();
        assert_eq!(res, AdmissionResult::New);

        let entry = journal.get_entry(&op).unwrap().unwrap();
        assert_eq!(entry.status, Status::Admitted);
        assert_eq!(
            entry.request_payload.as_deref(),
            Some(b"{\"repo\":\"o/r\"}".as_slice())
        );
        assert_eq!(entry.admitted_expires_at, Some(1_700_000_100));
        assert_eq!(
            entry.reconcile_owner_id.as_deref(),
            Some("daemon-1:run:abc")
        );
        assert_eq!(entry.reconcile_lease_expires_at, Some(1_700_000_050));

        // Before expiry, expire_stale_leases does nothing.
        assert!(journal
            .expire_stale_leases(1_700_000_049)
            .unwrap()
            .is_empty());

        // At owner lease expiry (1_700_000_050), owner lease is reclaimed and fencing_epoch bumps,
        // while Admitted row itself is not yet expired.
        assert!(journal
            .expire_stale_leases(1_700_000_050)
            .unwrap()
            .is_empty());
        let after_owner_reclaim = journal.get_entry(&op).unwrap().unwrap();
        assert_eq!(after_owner_reclaim.status, Status::Admitted);
        assert!(after_owner_reclaim.reconcile_owner_id.is_none());
        assert_eq!(after_owner_reclaim.fencing_epoch, 1);

        // At admitted_expires_at (1_700_000_100), expire_stale_leases preserves Admitted rows
        // (leaving them for expire_stale_admitted_excluding / reclaim_expired_pre_session_lease).
        let expired = journal.expire_stale_leases(1_700_000_100).unwrap();
        assert!(expired.is_empty());
        assert_eq!(journal.get_status(&op).unwrap(), Some(Status::Admitted));

        // Reclaiming the expired Admitted row transitions it to Failed with an audit row.
        assert!(journal
            .reclaim_expired_pre_session_lease(
                op,
                1_700_000_100,
                PreSessionReclaimMode::MarkFailed,
                "admitted operation expired before lease acquisition",
            )
            .unwrap());
        assert_eq!(journal.get_status(&op).unwrap(), Some(Status::Failed));
        let events = journal.list_events(&op).unwrap();
        assert_eq!(events.last().unwrap().from_status, Some(Status::Admitted));
        assert_eq!(events.last().unwrap().to_status, Status::Failed);

        let _ = fs::remove_file(&sqlite_path);
        let _ = fs::remove_file(format!("{}-wal", sqlite_path.display()));
        let _ = fs::remove_file(format!("{}-shm", sqlite_path.display()));
    }

    #[test]
    fn sqlite_reconciliation_owner_fencing_epoch_policy_and_startup_quarantine() {
        let sqlite_path = temp_path("fencing-epoch-and-quarantine.db");
        let _ = fs::remove_file(&sqlite_path);

        let journal = SqliteJournal::open(&sqlite_path).unwrap();
        let op = ContentHash::hash(b"op-fenced");
        let params = ContentHash::hash(b"params-fenced");
        let policy_v1 = ContentHash::hash(b"policy-v1");
        let policy_v2 = ContentHash::hash(b"policy-v2");
        let clearance = ContentHash::hash(b"clearance-fenced");
        let evidence = ContentHash::hash(b"evidence-fenced");
        let lease = LeaseToken::generate();

        journal.admit_operation(op, params).unwrap();
        journal
            .acquire_lease(
                op,
                params,
                &lease,
                policy_v1,
                clearance,
                evidence,
                now_unix_secs() + 600,
            )
            .unwrap();
        let promo = SessionPromotionProof::for_test(op, lease.clone(), policy_v1, clearance);
        journal
            .record_session(op, &promo, "sessions/fenced-1", None)
            .unwrap();
        let manual_commit =
            ReconciliationCommitProof::for_test(op, lease.clone(), policy_v1, clearance);
        journal
            .mark_manual_reconciliation(op, &manual_commit, 0)
            .unwrap();

        // Owner 1 claims reconciliation ownership (bumping epoch 0 -> 1); Owner 2 is blocked while lease is active.
        let epoch1 = journal
            .claim_reconciliation_owner(op, "daemon-1:rec", 1000, 1120)
            .unwrap()
            .expect("owner 1 must claim");
        assert_eq!(epoch1, 1);
        assert_eq!(
            journal
                .claim_reconciliation_owner(op, "daemon-2:rec", 1050, 1170)
                .unwrap(),
            None
        );

        // Policy mismatch fails closed on resume_for_reconciliation.
        assert!(matches!(
            journal.resume_for_reconciliation(
                op, params, &lease, policy_v2, clearance, evidence, epoch1
            ),
            Err(JournalError::PolicyDigestMismatch { .. })
        ));

        // Valid resume bumps fencing_epoch from 1 -> 2.
        let resumed_epoch = journal
            .resume_for_reconciliation(op, params, &lease, policy_v1, clearance, evidence, epoch1)
            .unwrap();
        assert_eq!(resumed_epoch, 2);

        let rec_proof_v1 =
            ReconciliationCommitProof::for_test(op, lease.clone(), policy_v1, clearance);
        let rec_proof_v2 =
            ReconciliationCommitProof::for_test(op, lease.clone(), policy_v2, clearance);

        // Stale epoch 1 commit is rejected with FencingEpochMismatch; mismatched policy is rejected with PolicyDigestMismatch.
        assert!(matches!(
            journal.reconcile_to_awaiting_review(op, &rec_proof_v1, epoch1, b"{}".to_vec()),
            Err(JournalError::FencingEpochMismatch {
                expected: 2,
                found: 1,
                ..
            })
        ));
        assert!(matches!(
            journal.reconcile_to_awaiting_review(op, &rec_proof_v2, resumed_epoch, b"{}".to_vec()),
            Err(JournalError::PolicyDigestMismatch { .. })
        ));

        // Matching epoch and policy commits to AwaitingReview and clears owner lease.
        journal
            .reconcile_to_awaiting_review(op, &rec_proof_v1, resumed_epoch, b"{}".to_vec())
            .unwrap();
        let awaiting = journal.get_entry(&op).unwrap().unwrap();
        assert_eq!(awaiting.status, Status::AwaitingReview);
        assert!(awaiting.reconcile_owner_id.is_none());

        // promote_to_completed enforces policy_digest equality.
        let promo_clearance_obj = SafetyClearance {
            operation_id: op,
            parameters_digest: params,
            policy_digest: policy_v1,
            model_weights_hash: ContentHash::hash(b"weights-v1"),
            workload_id: ContentHash::hash(b"workload-v1"),
            phase: GatePhase::Promotion,
            issued_at: arkhe_jules_core::Timestamp::from_secs(now_unix_secs()),
            expires_at: arkhe_jules_core::Timestamp::from_secs(now_unix_secs() + 120),
            signer_key_id: "safety-plane-1".into(),
            signature: vec![0x44; 64],
        };
        let promo_clearance = promo_clearance_obj.content_hash().unwrap();
        let promo_payload =
            serde_json::to_vec(&serde_json::json!({ "SafetyClearance": promo_clearance_obj }))
                .unwrap();
        let promo_approval = ContentHash::hash(b"promo-approval-v1");
        let promo_proof_v2 = ReviewPromotionProof::for_test(
            op,
            lease.clone(),
            policy_v2,
            promo_clearance,
            promo_payload.clone(),
            promo_approval,
        );
        let promo_proof_v1 = ReviewPromotionProof::for_test(
            op,
            lease.clone(),
            policy_v1,
            promo_clearance,
            promo_payload,
            promo_approval,
        );
        assert!(matches!(
            journal.promote_to_completed(op, &promo_proof_v2, b"{\"p\":true}".to_vec()),
            Err(JournalError::PolicyDigestMismatch { .. })
        ));
        journal
            .promote_to_completed(op, &promo_proof_v1, b"{\"p\":true}".to_vec())
            .unwrap();
        assert_eq!(journal.get_status(&op).unwrap(), Some(Status::Completed));

        // Startup quarantine transitions InFlight rows with NULL or empty lease_id.
        let op_null = ContentHash::hash(b"op-null-lease");
        let op_empty = ContentHash::hash(b"op-empty-lease");
        {
            let conn = journal.conn.lock().unwrap();
            conn.execute(
                "INSERT INTO operations (operation_id, parameters_digest, status, conflicted, lease_id, created_at, updated_at)
                 VALUES (?1, ?2, 'InFlight', 0, NULL, 1000, 1000)",
                params![op_null.to_hex(), params.to_hex()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO operations (operation_id, parameters_digest, status, conflicted, lease_id, created_at, updated_at)
                 VALUES (?1, ?2, 'InFlight', 0, '', 1000, 1000)",
                params![op_empty.to_hex(), params.to_hex()],
            )
            .unwrap();
        }
        assert!(journal
            .quarantine_inflight_on_startup(op_null, "startup quarantine")
            .unwrap());
        assert!(journal
            .quarantine_inflight_on_startup(op_empty, "startup quarantine")
            .unwrap());
        assert_eq!(
            journal.get_status(&op_null).unwrap(),
            Some(Status::ManualReconciliationRequired)
        );
        assert_eq!(
            journal.get_status(&op_empty).unwrap(),
            Some(Status::ManualReconciliationRequired)
        );

        let _ = fs::remove_file(&sqlite_path);
        let _ = fs::remove_file(format!("{}-wal", sqlite_path.display()));
        let _ = fs::remove_file(format!("{}-shm", sqlite_path.display()));
    }

    #[test]
    fn sqlite_rejects_expired_record_session_clears_expiry_and_blocks_reconcile_bypasses() {
        let sqlite_path = temp_path("fail-closed-sm.db");
        let legacy_path = temp_path("legacy-no-policy.json");
        let _ = fs::remove_file(&sqlite_path);
        let _ = fs::remove_file(&legacy_path);

        let journal = SqliteJournal::open(&sqlite_path).unwrap();
        let params = ContentHash::hash(b"sm-params");
        let policy = ContentHash::hash(b"sm-policy");
        let clearance_1 = ContentHash::hash(b"sm-clearance-1");
        let clearance_2 = ContentHash::hash(b"sm-clearance-2");
        let evidence = ContentHash::hash(b"sm-evidence");

        // 1. Expired and NULL lease_expires_at rejected on record_session_at.
        let op_exp = ContentHash::hash(b"sqlite-op-exp");
        let lease_exp = LeaseToken::from_persisted("sqlite-lease-exp").unwrap();
        let promo_exp =
            SessionPromotionProof::for_test(op_exp, lease_exp.clone(), policy, clearance_1);
        journal.admit_operation(op_exp, params).unwrap();
        journal
            .acquire_lease(
                op_exp,
                params,
                &lease_exp,
                policy,
                clearance_1,
                evidence,
                2_000,
            )
            .unwrap();
        assert!(matches!(
            journal.record_session_at(op_exp, &promo_exp, "sessions/exp", None, 2_000),
            Err(JournalError::LeaseExpired { operation_id }) if operation_id == op_exp
        ));
        assert!(matches!(
            journal.record_session_at(op_exp, &promo_exp, "sessions/exp", None, 2_500),
            Err(JournalError::LeaseExpired { operation_id }) if operation_id == op_exp
        ));

        // Active lease succeeds and clears lease_expires_at to NULL.
        journal
            .record_session_at(op_exp, &promo_exp, "sessions/active", None, 1_999)
            .unwrap();
        let active_entry = journal.get_entry(&op_exp).unwrap().unwrap();
        assert_eq!(active_entry.status, Status::InFlight);
        assert_eq!(active_entry.lease_expires_at, None);

        // NULL lease_expires_at fails closed with LeaseExpired.
        let op_null_exp = ContentHash::hash(b"sqlite-op-null-exp");
        let lease_null_exp = LeaseToken::from_persisted("sqlite-lease-null-exp").unwrap();
        let promo_null_exp = SessionPromotionProof::for_test(
            op_null_exp,
            lease_null_exp.clone(),
            policy,
            clearance_1,
        );
        journal.admit_operation(op_null_exp, params).unwrap();
        journal
            .acquire_lease(
                op_null_exp,
                params,
                &lease_null_exp,
                policy,
                clearance_1,
                evidence,
                3_000,
            )
            .unwrap();
        {
            let conn = journal.conn.lock().unwrap();
            conn.execute(
                "UPDATE operations SET lease_expires_at = NULL WHERE operation_id = ?1",
                params![op_null_exp.to_hex()],
            )
            .unwrap();
        }
        assert!(matches!(
            journal.record_session_at(op_null_exp, &promo_null_exp, "sessions/null", None, 1_000),
            Err(JournalError::LeaseExpired { operation_id }) if operation_id == op_null_exp
        ));

        // 2. transition() out of Leased clears lease_expires_at to NULL.
        let op_fail_leased = ContentHash::hash(b"sqlite-op-fail-leased");
        let lease_fail_leased = LeaseToken::from_persisted("sqlite-lease-fail").unwrap();
        journal.admit_operation(op_fail_leased, params).unwrap();
        journal
            .acquire_lease(
                op_fail_leased,
                params,
                &lease_fail_leased,
                policy,
                clearance_1,
                evidence,
                9_000,
            )
            .unwrap();
        let fail_leased_commit = ReconciliationCommitProof::for_test(
            op_fail_leased,
            lease_fail_leased.clone(),
            policy,
            clearance_1,
        );
        journal
            .mark_failed_with_reason(op_fail_leased, &fail_leased_commit, 0, "aborted")
            .unwrap();
        let failed_leased = journal.get_entry(&op_fail_leased).unwrap().unwrap();
        assert_eq!(failed_leased.status, Status::Failed);
        assert_eq!(failed_leased.lease_expires_at, None);

        // 3. Legacy imported row with policy_digest: None fails closed on resume_for_reconciliation
        //    AND cannot be finalized directly via reconcile_to_*.
        let op_legacy = ContentHash::hash(b"sqlite-op-legacy-no-policy");
        let lease_legacy = LeaseToken::from_persisted("sqlite-lease-legacy").unwrap();
        let legacy_json = serde_json::json!({
            op_legacy.to_hex(): {
                "parameters_digest": params,
                "status": "ManualReconciliationRequired",
                "conflicted": false,
                "response": null,
                "lease_id": lease_legacy.as_str(),
                "lease_expires_at": null,
                "policy_digest": null,
                "safety_clearance_hash": null,
                "pre_dispatch_evidence_digest": evidence,
                "session_name": "sessions/legacy-1",
                "session_url": null,
                "failure_reason": "legacy"
            }
        });
        fs::write(&legacy_path, serde_json::to_vec(&legacy_json).unwrap()).unwrap();
        let report = journal.import_legacy_json_file(&legacy_path).unwrap();
        assert_eq!(report.imported, 1);

        assert!(matches!(
            journal.resume_for_reconciliation(
                op_legacy,
                params,
                &lease_legacy,
                policy,
                clearance_2,
                evidence,
                0,
            ),
            Err(JournalError::PolicyDigestMismatch {
                operation_id,
                expected,
                found,
            }) if operation_id == op_legacy && expected == policy && found == ContentHash::ZERO
        ));
        assert_eq!(
            journal
                .get_entry(&op_legacy)
                .unwrap()
                .unwrap()
                .policy_digest,
            None
        );

        // 4. reconcile_to_* rejects ManualReconciliationRequired directly.
        let op_manual = ContentHash::hash(b"sqlite-op-manual");
        let lease_manual = LeaseToken::from_persisted("sqlite-lease-manual").unwrap();
        let promo_manual =
            SessionPromotionProof::for_test(op_manual, lease_manual.clone(), policy, clearance_1);
        let rec_proof_manual = ReconciliationCommitProof::for_test(
            op_manual,
            lease_manual.clone(),
            policy,
            clearance_2,
        );
        journal.admit_operation(op_manual, params).unwrap();
        journal
            .acquire_lease(
                op_manual,
                params,
                &lease_manual,
                policy,
                clearance_1,
                evidence,
                now_unix_secs() + 300,
            )
            .unwrap();
        journal
            .record_session(op_manual, &promo_manual, "sessions/manual-1", None)
            .unwrap();
        let manual_quarantine_proof = ReconciliationCommitProof::for_test(
            op_manual,
            lease_manual.clone(),
            policy,
            clearance_1,
        );
        journal
            .mark_manual_reconciliation_with_reason(
                op_manual,
                &manual_quarantine_proof,
                0,
                "quarantined",
            )
            .unwrap();

        assert!(matches!(
            journal.reconcile_to_awaiting_review(op_manual, &rec_proof_manual, 0, b"rev".to_vec()),
            Err(JournalError::InvalidTransition {
                from: Status::ManualReconciliationRequired,
                to: Status::AwaitingReview,
                ..
            })
        ));
        assert!(matches!(
            journal.reconcile_to_completed(op_manual, &rec_proof_manual, 0, b"done".to_vec()),
            Err(JournalError::InvalidTransition {
                from: Status::ManualReconciliationRequired,
                to: Status::Completed,
                ..
            })
        ));
        assert!(matches!(
            journal.reconcile_to_failed(op_manual, &rec_proof_manual, 0, "failed"),
            Err(JournalError::InvalidTransition {
                from: Status::ManualReconciliationRequired,
                to: Status::Failed,
                ..
            })
        ));

        // After resume_for_reconciliation, reconcile_to_completed succeeds and clears lease_expires_at.
        let manual_resumed_epoch = journal
            .resume_for_reconciliation(
                op_manual,
                params,
                &lease_manual,
                policy,
                clearance_2,
                evidence,
                0,
            )
            .unwrap();
        journal
            .reconcile_to_completed(
                op_manual,
                &rec_proof_manual,
                manual_resumed_epoch,
                b"done".to_vec(),
            )
            .unwrap();
        let finalized = journal.get_entry(&op_manual).unwrap().unwrap();
        assert_eq!(finalized.status, Status::Completed);
        assert_eq!(finalized.lease_expires_at, None);

        // 5. InFlight rows missing policy_digest or safety_clearance_hash are rejected by reconcile_to_*.
        let op_missing_hashes = ContentHash::hash(b"sqlite-op-missing-hashes");
        let lease_mh = LeaseToken::from_persisted("sqlite-lease-mh").unwrap();
        let promo_mh = SessionPromotionProof::for_test(
            op_missing_hashes,
            lease_mh.clone(),
            policy,
            clearance_1,
        );
        let rec_proof_mh = ReconciliationCommitProof::for_test(
            op_missing_hashes,
            lease_mh.clone(),
            policy,
            clearance_1,
        );
        journal.admit_operation(op_missing_hashes, params).unwrap();
        journal
            .acquire_lease(
                op_missing_hashes,
                params,
                &lease_mh,
                policy,
                clearance_1,
                evidence,
                now_unix_secs() + 300,
            )
            .unwrap();
        journal
            .record_session(op_missing_hashes, &promo_mh, "sessions/mh", None)
            .unwrap();
        {
            let conn = journal.conn.lock().unwrap();
            conn.execute(
                "UPDATE operations SET policy_digest = NULL WHERE operation_id = ?1",
                params![op_missing_hashes.to_hex()],
            )
            .unwrap();
        }
        assert!(matches!(
            journal.reconcile_to_failed(op_missing_hashes, &rec_proof_mh, 0, "fail"),
            Err(JournalError::PolicyDigestMismatch {
                expected,
                found,
                ..
            }) if expected == policy && found == ContentHash::ZERO
        ));
        {
            let conn = journal.conn.lock().unwrap();
            conn.execute(
                "UPDATE operations SET policy_digest = ?2, safety_clearance_hash = NULL WHERE operation_id = ?1",
                params![op_missing_hashes.to_hex(), policy.to_hex()],
            )
            .unwrap();
        }
        assert!(matches!(
            journal.reconcile_to_completed(op_missing_hashes, &rec_proof_mh, 0, b"done".to_vec()),
            Err(JournalError::SafetyClearanceMismatch {
                expected,
                found,
                ..
            }) if expected == clearance_1 && found == ContentHash::ZERO
        ));

        if let Some(backup) = report.backup_path {
            let _ = fs::remove_file(backup);
        }
        let _ = fs::remove_file(&legacy_path);
        let _ = fs::remove_file(&sqlite_path);
        let _ = fs::remove_file(format!("{}-wal", sqlite_path.display()));
        let _ = fs::remove_file(format!("{}-shm", sqlite_path.display()));
    }

    #[test]
    fn expire_stale_admitted_transitions_expired_rows_and_records_audit_events() {
        let sqlite_path = temp_path("admitted-expire.db");
        let _ = fs::remove_file(&sqlite_path);

        let journal = SqliteJournal::open(&sqlite_path).unwrap();
        let op_stale = ContentHash::hash(b"op-admitted-stale");
        let op_active = ContentHash::hash(b"op-admitted-active");
        let op_fresh = ContentHash::hash(b"op-admitted-fresh");
        let params = ContentHash::hash(b"params-admitted");

        journal.admit_operation(op_stale, params).unwrap();
        journal.admit_operation(op_active, params).unwrap();
        journal.admit_operation(op_fresh, params).unwrap();

        // Backdate op_stale and op_active to t=1000, keep op_fresh at t=2000.
        {
            let conn = journal.conn.lock().unwrap();
            conn.execute(
                "UPDATE operations SET created_at = 1000, updated_at = 1000 WHERE operation_id IN (?1, ?2)",
                params![op_stale.to_hex(), op_active.to_hex()],
            )
            .unwrap();
            conn.execute(
                "UPDATE operations SET created_at = 2000, updated_at = 2000 WHERE operation_id = ?1",
                params![op_fresh.to_hex()],
            )
            .unwrap();
        }

        let mut exclude = HashSet::new();
        exclude.insert(op_active);

        let expired = journal
            .expire_stale_admitted_excluding(1500, 300, &exclude)
            .unwrap();
        assert_eq!(expired, vec![op_stale]);

        let stale_entry = journal.get_entry(&op_stale).unwrap().unwrap();
        assert_eq!(stale_entry.status, Status::Failed);
        assert!(stale_entry
            .failure_reason
            .as_deref()
            .unwrap_or_default()
            .contains("Admitted"));
        assert_eq!(
            journal.get_status(&op_active).unwrap(),
            Some(Status::Admitted)
        );
        assert_eq!(
            journal.get_status(&op_fresh).unwrap(),
            Some(Status::Admitted)
        );

        let events = journal.list_events(&op_stale).unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[1].from_status, Some(Status::Admitted));
        assert_eq!(events[1].to_status, Status::Failed);

        let _ = fs::remove_file(&sqlite_path);
        let _ = fs::remove_file(format!("{}-wal", sqlite_path.display()));
        let _ = fs::remove_file(format!("{}-shm", sqlite_path.display()));
    }

    #[test]
    fn expire_stale_leases_leaves_admitted_rows_for_excluding_sweep() {
        let sqlite_path = temp_path("lease-sweep-preserves-admitted.db");
        let _ = fs::remove_file(&sqlite_path);

        let journal = SqliteJournal::open(&sqlite_path).unwrap();
        let op_leased = ContentHash::hash(b"op-leased-expired");
        let op_admitted_active = ContentHash::hash(b"op-admitted-active-gt300");
        let op_admitted_custom = ContentHash::hash(b"op-admitted-custom-ttl");
        let params = ContentHash::hash(b"params-sweep-scope");
        let policy = ContentHash::hash(b"policy-sweep-scope");
        let clearance = ContentHash::hash(b"clearance-sweep-scope");
        let evidence = ContentHash::hash(b"evidence-sweep-scope");
        let lease = LeaseToken::generate();

        journal.admit_operation(op_leased, params).unwrap();
        journal
            .acquire_lease(
                op_leased, params, &lease, policy, clearance, evidence, 1_400,
            )
            .unwrap();
        journal.admit_operation(op_admitted_active, params).unwrap();
        journal.admit_operation(op_admitted_custom, params).unwrap();

        // Backdate both Admitted rows to t=1000 (> DEFAULT_ADMITTED_TTL_SECS=300s before now=1500)
        // with admitted_expires_at=NULL (legacy rows) so only max_age_secs + exclude govern expiry.
        {
            let conn = journal.conn.lock().unwrap();
            conn.execute(
                "UPDATE operations \
                 SET created_at = 1000, updated_at = 1000, admitted_expires_at = NULL \
                 WHERE operation_id IN (?1, ?2)",
                params![op_admitted_active.to_hex(), op_admitted_custom.to_hex()],
            )
            .unwrap();
        }

        // expire_stale_leases must expire ONLY the Leased row and preserve both Admitted rows.
        let expired_leases = journal.expire_stale_leases(1_500).unwrap();
        assert_eq!(expired_leases, vec![op_leased]);
        assert_eq!(
            journal.get_status(&op_leased).unwrap(),
            Some(Status::Failed)
        );
        assert_eq!(
            journal.get_status(&op_admitted_active).unwrap(),
            Some(Status::Admitted)
        );
        assert_eq!(
            journal.get_status(&op_admitted_custom).unwrap(),
            Some(Status::Admitted)
        );

        let mut exclude = HashSet::new();
        exclude.insert(op_admitted_active);

        // Custom max_age_secs=600 (age is 500s) preserves both Admitted rows.
        let expired_custom = journal
            .expire_stale_admitted_excluding(1_500, 600, &exclude)
            .unwrap();
        assert!(expired_custom.is_empty());
        assert_eq!(
            journal.get_status(&op_admitted_active).unwrap(),
            Some(Status::Admitted)
        );
        assert_eq!(
            journal.get_status(&op_admitted_custom).unwrap(),
            Some(Status::Admitted)
        );

        // With max_age_secs=400 (age is 500s), only the non-excluded Admitted row expires.
        let expired_admitted = journal
            .expire_stale_admitted_excluding(1_500, 400, &exclude)
            .unwrap();
        assert_eq!(expired_admitted, vec![op_admitted_custom]);
        assert_eq!(
            journal.get_status(&op_admitted_active).unwrap(),
            Some(Status::Admitted)
        );
        assert_eq!(
            journal.get_status(&op_admitted_custom).unwrap(),
            Some(Status::Failed)
        );

        let _ = fs::remove_file(&sqlite_path);
        let _ = fs::remove_file(format!("{}-wal", sqlite_path.display()));
        let _ = fs::remove_file(format!("{}-shm", sqlite_path.display()));
    }

    #[test]
    fn quarantine_in_flight_for_startup_handles_leaseless_rows_and_resume_rejects_inflight() {
        let sqlite_path = temp_path("quarantine-leaseless.db");
        let _ = fs::remove_file(&sqlite_path);

        let journal = SqliteJournal::open(&sqlite_path).unwrap();
        let op_leaseless = ContentHash::hash(b"op-inflight-no-lease");
        let op_leased = ContentHash::hash(b"op-inflight-leased");
        let params = ContentHash::hash(b"params-quarantine");
        let policy = ContentHash::hash(b"policy-quarantine");
        let clearance = ContentHash::hash(b"clearance-quarantine");
        let evidence = ContentHash::hash(b"evidence-quarantine");
        let lease = LeaseToken::generate();
        let promo_leased =
            SessionPromotionProof::for_test(op_leased, lease.clone(), policy, clearance);

        // Insert a lease-less InFlight row directly to simulate legacy/corrupt pre-crash state.
        {
            let conn = journal.conn.lock().unwrap();
            conn.execute(
                "INSERT INTO operations (operation_id, parameters_digest, status, conflicted, lease_id, session_name, created_at, updated_at) \
                 VALUES (?1, ?2, 'InFlight', 0, NULL, 'sessions/no-lease', 1000, 1000)",
                params![op_leaseless.to_hex(), params.to_hex()],
            )
            .unwrap();
        }

        journal.admit_operation(op_leased, params).unwrap();
        journal
            .acquire_lease(
                op_leased,
                params,
                &lease,
                policy,
                clearance,
                evidence,
                now_unix_secs() + 300,
            )
            .unwrap();
        journal
            .record_session(op_leased, &promo_leased, "sessions/leased-1", None)
            .unwrap();

        // Duplicate resume on already InFlight row must fail closed.
        assert!(matches!(
            journal.resume_for_reconciliation(
                op_leased, params, &lease, policy, clearance, evidence, 0,
            ),
            Err(JournalError::InvalidTransition {
                operation_id,
                from: Status::InFlight,
                to: Status::InFlight,
            }) if operation_id == op_leased
        ));

        // Startup quarantine transitions both leased and lease-less InFlight rows.
        assert!(journal
            .quarantine_in_flight_for_startup(op_leaseless, "startup quarantine")
            .unwrap());
        assert!(journal
            .quarantine_in_flight_for_startup(op_leased, "startup quarantine")
            .unwrap());

        assert_eq!(
            journal.get_status(&op_leaseless).unwrap(),
            Some(Status::ManualReconciliationRequired)
        );
        assert_eq!(
            journal.get_status(&op_leased).unwrap(),
            Some(Status::ManualReconciliationRequired)
        );

        let leaseless_events = journal.list_events(&op_leaseless).unwrap();
        assert_eq!(leaseless_events.len(), 1);
        assert_eq!(leaseless_events[0].from_status, Some(Status::InFlight));
        assert_eq!(
            leaseless_events[0].to_status,
            Status::ManualReconciliationRequired
        );

        // Once quarantined, first resume succeeds and second resume is rejected.
        let quarantined_epoch = journal
            .get_entry(&op_leased)
            .unwrap()
            .unwrap()
            .fencing_epoch;
        let resumed_epoch = journal
            .resume_for_reconciliation(
                op_leased,
                params,
                &lease,
                policy,
                clearance,
                evidence,
                quarantined_epoch,
            )
            .unwrap();
        assert!(matches!(
            journal.resume_for_reconciliation(
                op_leased,
                params,
                &lease,
                policy,
                clearance,
                evidence,
                resumed_epoch,
            ),
            Err(JournalError::InvalidTransition {
                operation_id,
                from: Status::InFlight,
                to: Status::InFlight,
            }) if operation_id == op_leased
        ));
        let _ = fs::remove_file(&sqlite_path);
        let _ = fs::remove_file(format!("{}-wal", sqlite_path.display()));
        let _ = fs::remove_file(format!("{}-shm", sqlite_path.display()));
    }

    #[test]
    fn migration_0003_preserves_inflight_rows_and_fails_closed_on_null_evidence_digest() {
        let sqlite_path = temp_path("migration-0003.db");
        let _ = fs::remove_file(&sqlite_path);

        let op = ContentHash::hash(b"op-v2-inflight");
        let params = ContentHash::hash(b"params-v2");
        let policy = ContentHash::hash(b"policy-v2");
        let clearance = ContentHash::hash(b"clearance-v2");
        let evidence = ContentHash::hash(b"evidence-v3");
        let lease = LeaseToken::from_persisted("lease-v2").unwrap();

        // Create a v2 schema database manually with an existing InFlight operation (no pre_dispatch_evidence_digest column).
        {
            let conn = Connection::open(&sqlite_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE schema_migrations (
                    version INTEGER PRIMARY KEY NOT NULL,
                    name TEXT NOT NULL,
                    applied_at INTEGER NOT NULL
                );",
            )
            .unwrap();
            conn.execute_batch(MIGRATIONS[0].2).unwrap();
            conn.execute(
                "INSERT INTO schema_migrations (version, name, applied_at) VALUES (1, '0001_initial_journal_schema', 1000)",
                [],
            )
            .unwrap();
            conn.execute_batch(MIGRATIONS[1].2).unwrap();
            conn.execute(
                "INSERT INTO schema_migrations (version, name, applied_at) VALUES (2, '0002_signed_leases_and_audit_events', 1000)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO operations (operation_id, parameters_digest, status, conflicted, lease_id, policy_digest, safety_clearance_hash, session_name, created_at, updated_at) \
                 VALUES (?1, ?2, 'InFlight', 0, ?3, ?4, ?5, 'sessions/v2-1', 1000, 1000)",
                params![
                    op.to_hex(),
                    params.to_hex(),
                    lease.as_str(),
                    policy.to_hex(),
                    clearance.to_hex(),
                ],
            )
            .unwrap();
        }

        let journal = SqliteJournal::open(&sqlite_path).unwrap();
        assert_eq!(journal.schema_version().unwrap(), 7);

        // Existing in-flight row survives migration with NULL pre_dispatch_evidence_digest.
        let entry = journal.get_entry(&op).unwrap().unwrap();
        assert_eq!(entry.status, Status::InFlight);
        assert_eq!(entry.session_name.as_deref(), Some("sessions/v2-1"));
        assert_eq!(entry.pre_dispatch_evidence_digest, None);

        // Pre-migration NULL row must fail closed during reconciliation.
        assert!(matches!(
            journal.resume_for_reconciliation(op, params, &lease, policy, clearance, evidence, 0),
            Err(JournalError::PreDispatchEvidenceDigestMismatch {
                operation_id,
                expected,
                found,
            }) if operation_id == op && expected == ContentHash::ZERO && found == evidence
        ));

        let _ = fs::remove_file(&sqlite_path);
        let _ = fs::remove_file(format!("{}-wal", sqlite_path.display()));
        let _ = fs::remove_file(format!("{}-shm", sqlite_path.display()));
    }

    #[test]
    fn evidence_records_are_durable_and_append_only_via_triggers() {
        let sqlite_path = temp_path("evidence-append-only");
        let h = ContentHash::hash(b"evidence-trigger-key");
        let payload = b"{\"kind\":\"approval\",\"ok\":true}";

        {
            let store = SqliteEvidenceStore::open(&sqlite_path).unwrap();
            assert!(store.insert_raw(&h, payload).unwrap());
            assert!(!store.insert_raw(&h, b"{\"tampered\":true}").unwrap());
            assert_eq!(
                store.get_raw(&h).unwrap().as_deref(),
                Some(payload.as_slice())
            );
        }

        // Reopen and verify persistence + append-only triggers abort UPDATE and DELETE
        {
            let store = SqliteEvidenceStore::open(&sqlite_path).unwrap();
            assert_eq!(
                store.get_raw(&h).unwrap().as_deref(),
                Some(payload.as_slice())
            );

            let conn = Connection::open(&sqlite_path).unwrap();
            let update_err = conn
                .execute(
                    "UPDATE evidence_records SET payload = ?1 WHERE evidence_hash = ?2",
                    params![b"mutated".as_slice(), h.to_hex()],
                )
                .unwrap_err();
            assert!(
                update_err
                    .to_string()
                    .contains("evidence_records is append-only"),
                "expected append-only update abort, got: {update_err}"
            );

            let delete_err = conn
                .execute(
                    "DELETE FROM evidence_records WHERE evidence_hash = ?1",
                    params![h.to_hex()],
                )
                .unwrap_err();
            assert!(
                delete_err
                    .to_string()
                    .contains("evidence_records is append-only"),
                "expected append-only delete abort, got: {delete_err}"
            );
        }

        let _ = fs::remove_file(&sqlite_path);
        let _ = fs::remove_file(format!("{}-wal", sqlite_path.display()));
        let _ = fs::remove_file(format!("{}-shm", sqlite_path.display()));
    }

    #[test]
    fn expire_stale_leases_excluding_preserves_active_rows() {
        let sqlite_path = temp_path("expire-stale-leases-excluding");
        let _ = fs::remove_file(&sqlite_path);
        let journal = SqliteJournal::open(&sqlite_path).unwrap();

        let params = ContentHash::hash(b"params-exclude-leases");
        let policy = ContentHash::hash(b"policy-exclude-leases");
        let clearance = ContentHash::hash(b"clearance-exclude-leases");
        let evidence = ContentHash::hash(b"evidence-exclude-leases");

        let op_active_leased = ContentHash::hash(b"op-active-leased");
        let op_stale_leased = ContentHash::hash(b"op-stale-leased");
        let op_active_inflight = ContentHash::hash(b"op-active-inflight");
        let op_stale_inflight = ContentHash::hash(b"op-stale-inflight");

        let lease_active_l = LeaseToken::from_persisted("lease-active-l").unwrap();
        let lease_stale_l = LeaseToken::from_persisted("lease-stale-l").unwrap();
        let lease_active_i = LeaseToken::from_persisted("lease-active-i").unwrap();
        let lease_stale_i = LeaseToken::from_persisted("lease-stale-i").unwrap();

        let now = now_unix_secs();

        for (op, lease) in [
            (op_active_leased, &lease_active_l),
            (op_stale_leased, &lease_stale_l),
            (op_active_inflight, &lease_active_i),
            (op_stale_inflight, &lease_stale_i),
        ] {
            journal
                .admit_operation_with_payload(
                    op,
                    params,
                    b"{}".to_vec(),
                    now + 300,
                    Some("daemon-a"),
                    Some(now + 100),
                )
                .unwrap();
            journal
                .acquire_lease(op, params, lease, policy, clearance, evidence, now + 150)
                .unwrap();
        }

        // Promove as duas operações InFlight antes do vencimento do dispatch lease.
        let promo_active_i =
            SessionPromotionProof::for_test(op_active_inflight, lease_active_i, policy, clearance);
        let promo_stale_i =
            SessionPromotionProof::for_test(op_stale_inflight, lease_stale_i, policy, clearance);
        journal
            .record_session_at(
                op_active_inflight,
                &promo_active_i,
                "sessions/active-i",
                None,
                now + 10,
            )
            .unwrap();
        journal
            .record_session_at(
                op_stale_inflight,
                &promo_stale_i,
                "sessions/stale-i",
                None,
                now + 10,
            )
            .unwrap();

        let mut exclude = HashSet::new();
        exclude.insert(op_active_leased);
        exclude.insert(op_active_inflight);

        // Executa sweep após vencimento dos dispatch leases (+150) e owner leases (+100).
        let expired = journal
            .expire_stale_leases_excluding(now + 200, &exclude)
            .unwrap();
        assert_eq!(expired, vec![op_stale_leased]);

        // Linhas excluídas devem permanecer intactas (sem expirar Leased nem incrementar fencing_epoch).
        let active_l = journal.get_entry(&op_active_leased).unwrap().unwrap();
        assert_eq!(active_l.status, Status::Leased);
        assert_eq!(active_l.reconcile_owner_id.as_deref(), Some("daemon-a"));
        assert_eq!(active_l.fencing_epoch, 0);

        let active_i = journal.get_entry(&op_active_inflight).unwrap().unwrap();
        assert_eq!(active_i.status, Status::InFlight);
        assert_eq!(active_i.reconcile_owner_id.as_deref(), Some("daemon-a"));
        assert_eq!(active_i.fencing_epoch, 0);

        // Linhas fora de exclude devem expirar / perder ownership com bump de fencing_epoch.
        let stale_l = journal.get_entry(&op_stale_leased).unwrap().unwrap();
        assert_eq!(stale_l.status, Status::Failed);
        assert_eq!(stale_l.reconcile_owner_id, None);

        let stale_i = journal.get_entry(&op_stale_inflight).unwrap().unwrap();
        assert_eq!(stale_i.status, Status::InFlight);
        assert_eq!(stale_i.reconcile_owner_id, None);
        assert_eq!(stale_i.reconcile_lease_expires_at, None);
        assert_eq!(stale_i.fencing_epoch, 1);

        let _ = fs::remove_file(&sqlite_path);
        let _ = fs::remove_file(format!("{}-wal", sqlite_path.display()));
        let _ = fs::remove_file(format!("{}-shm", sqlite_path.display()));
    }

    #[test]
    fn renew_operation_leases_extends_owner_and_dispatch_ttls_without_fencing_bump() {
        let sqlite_path = temp_path("renew-operation-leases");
        let _ = fs::remove_file(&sqlite_path);
        let journal = SqliteJournal::open(&sqlite_path).unwrap();

        let params = ContentHash::hash(b"params-renew");
        let policy = ContentHash::hash(b"policy-renew");
        let clearance = ContentHash::hash(b"clearance-renew");
        let evidence = ContentHash::hash(b"evidence-renew");

        let op_leased = ContentHash::hash(b"op-renew-leased");
        let op_inflight = ContentHash::hash(b"op-renew-inflight");
        let lease_l = LeaseToken::from_persisted("lease-renew-l").unwrap();
        let lease_i = LeaseToken::from_persisted("lease-renew-i").unwrap();

        let t0 = now_unix_secs();
        journal
            .admit_operation_with_payload(
                op_leased,
                params,
                b"{}".to_vec(),
                t0 + 300,
                Some("owner-1"),
                Some(t0 + 120),
            )
            .unwrap();
        journal
            .acquire_lease(
                op_leased,
                params,
                &lease_l,
                policy,
                clearance,
                evidence,
                t0 + 300,
            )
            .unwrap();

        journal
            .admit_operation_with_payload(
                op_inflight,
                params,
                b"{}".to_vec(),
                t0 + 300,
                Some("owner-1"),
                Some(t0 + 120),
            )
            .unwrap();
        journal
            .acquire_lease(
                op_inflight,
                params,
                &lease_i,
                policy,
                clearance,
                evidence,
                t0 + 300,
            )
            .unwrap();
        let promo_i = SessionPromotionProof::for_test(op_inflight, lease_i, policy, clearance);
        journal
            .record_session_at(op_inflight, &promo_i, "sessions/renew-i", None, t0 + 10)
            .unwrap();

        // Renovação em Leased estende owner lease e dispatch lease sem incrementar fencing_epoch.
        let renewed_leased = journal
            .renew_operation_leases(op_leased, "owner-1", 0, t0 + 40, t0 + 160, t0 + 340)
            .unwrap();
        assert!(renewed_leased);
        let entry_l = journal.get_entry(&op_leased).unwrap().unwrap();
        assert_eq!(entry_l.reconcile_lease_expires_at, Some(t0 + 160));
        assert_eq!(entry_l.lease_expires_at, Some(t0 + 340));
        assert_eq!(entry_l.fencing_epoch, 0);

        // Renovação em InFlight estende apenas reconcile_lease_expires_at (mantendo lease_expires_at = None).
        let renewed_inflight = journal
            .renew_operation_leases(op_inflight, "owner-1", 0, t0 + 40, t0 + 160, t0 + 340)
            .unwrap();
        assert!(renewed_inflight);
        let entry_i = journal.get_entry(&op_inflight).unwrap().unwrap();
        assert_eq!(entry_i.reconcile_lease_expires_at, Some(t0 + 160));
        assert_eq!(entry_i.lease_expires_at, None);
        assert_eq!(entry_i.fencing_epoch, 0);

        // Guardas de ownership: owner incorreto ou fencing_epoch incorreto devem retornar false sem mutar.
        assert!(!journal
            .renew_operation_leases(op_leased, "owner-other", 0, t0 + 50, t0 + 200, t0 + 400)
            .unwrap());
        assert!(!journal
            .renew_operation_leases(op_leased, "owner-1", 1, t0 + 50, t0 + 200, t0 + 400)
            .unwrap());
        let unchanged = journal.get_entry(&op_leased).unwrap().unwrap();
        assert_eq!(unchanged.reconcile_lease_expires_at, Some(t0 + 160));
        assert_eq!(unchanged.lease_expires_at, Some(t0 + 340));

        // Linha em conflito não deve ser renovada.
        journal
            .execute_test_sql(&format!(
                "UPDATE operations SET conflicted = 1 WHERE operation_id = '{}';",
                op_leased.to_hex()
            ))
            .unwrap();
        assert!(!journal
            .renew_operation_leases(op_leased, "owner-1", 0, t0 + 60, t0 + 220, t0 + 420)
            .unwrap());

        let _ = fs::remove_file(&sqlite_path);
        let _ = fs::remove_file(format!("{}-wal", sqlite_path.display()));
        let _ = fs::remove_file(format!("{}-shm", sqlite_path.display()));
    }

    #[test]
    fn sqlite_promote_records_promotion_clearance_hash_and_evidence() {
        let sqlite_path = temp_path("promote-clearance-evidence");
        let journal = SqliteJournal::open(&sqlite_path).unwrap();

        let op = ContentHash::hash(b"op-promote-evidence");
        let params = ContentHash::hash(b"params-promote-evidence");
        let policy = ContentHash::hash(b"policy-promote-evidence");
        let weights = ContentHash::hash(b"weights-promote-evidence");
        let pre_dispatch_clearance_obj = SafetyClearance {
            operation_id: op,
            parameters_digest: params,
            policy_digest: policy,
            model_weights_hash: weights,
            workload_id: ContentHash::hash(b"workload-promote-evidence"),
            phase: GatePhase::PreDispatch,
            issued_at: arkhe_jules_core::Timestamp::from_secs(now_unix_secs()),
            expires_at: arkhe_jules_core::Timestamp::from_secs(now_unix_secs() + 120),
            signer_key_id: "safety-plane-1".into(),
            signature: vec![0x11; 64],
        };
        let promotion_clearance_obj = SafetyClearance {
            phase: GatePhase::Promotion,
            signature: vec![0x22; 64],
            ..pre_dispatch_clearance_obj.clone()
        };
        let pre_dispatch_clearance = pre_dispatch_clearance_obj.content_hash().unwrap();
        let promotion_clearance = promotion_clearance_obj.content_hash().unwrap();
        let evidence = ContentHash::hash(b"pre-dispatch-evidence");
        let lease = LeaseToken::from_persisted("lease-promote-evidence").unwrap();
        let pre_dispatch_payload = serde_json::to_vec(
            &serde_json::json!({ "SafetyClearance": pre_dispatch_clearance_obj }),
        )
        .unwrap();
        let promotion_payload =
            serde_json::to_vec(&serde_json::json!({ "SafetyClearance": promotion_clearance_obj }))
                .unwrap();

        journal.admit_operation(op, params).unwrap();
        journal
            .insert_evidence_record(&pre_dispatch_clearance, &pre_dispatch_payload)
            .unwrap();
        journal
            .acquire_lease(
                op,
                params,
                &lease,
                policy,
                pre_dispatch_clearance,
                evidence,
                now_unix_secs() + 120,
            )
            .unwrap();
        let session_proof =
            SessionPromotionProof::for_test(op, lease.clone(), policy, pre_dispatch_clearance);
        journal
            .record_session(op, &session_proof, "sessions/promote-ev-1", None)
            .unwrap();
        let awaiting_commit =
            ReconciliationCommitProof::for_test(op, lease.clone(), policy, pre_dispatch_clearance);
        journal
            .mark_awaiting_review(op, &awaiting_commit, 0, b"{\"awaiting\":true}".to_vec())
            .unwrap();

        let promo_approval = ContentHash::hash(b"promotion-approval");
        let wrong_op_proof = ReviewPromotionProof::for_test(
            ContentHash::hash(b"other-op"),
            lease.clone(),
            policy,
            promotion_clearance,
            promotion_payload.to_vec(),
            promo_approval,
        );
        assert!(matches!(
            journal.promote_to_completed(op, &wrong_op_proof, b"{\"promoted\":true}".to_vec()),
            Err(JournalError::LeaseMismatch { .. })
        ));

        // Payload corrompido ou incompatível com proof.promotion_clearance_hash() deve falhar antes de tocar em evidence_records.
        let tampered_proof = ReviewPromotionProof::for_test(
            op,
            lease.clone(),
            policy,
            promotion_clearance,
            br#"{"SafetyClearance":{"tampered":true}}"#.to_vec(),
            promo_approval,
        );
        assert!(matches!(
            journal.promote_to_completed(op, &tampered_proof, b"{\"promoted\":true}".to_vec()),
            Err(JournalError::SafetyClearanceMismatch { .. })
        ));
        let mismatched_payload_proof = ReviewPromotionProof::for_test(
            op,
            lease.clone(),
            policy,
            promotion_clearance,
            pre_dispatch_payload.to_vec(),
            promo_approval,
        );
        assert!(matches!(
            journal.promote_to_completed(
                op,
                &mismatched_payload_proof,
                b"{\"promoted\":true}".to_vec()
            ),
            Err(JournalError::SafetyClearanceMismatch { .. })
        ));

        // Rejeita reuso do hash/payload de clearance pré-despacho na promoção (fase PreDispatch e anti-replay).
        let replay_proof = ReviewPromotionProof::for_test(
            op,
            lease.clone(),
            policy,
            pre_dispatch_clearance,
            pre_dispatch_payload.to_vec(),
            promo_approval,
        );
        assert!(matches!(
            journal.promote_to_completed(op, &replay_proof, b"{\"promoted\":true}".to_vec()),
            Err(JournalError::SafetyClearanceMismatch { .. })
        ));
        assert_eq!(
            journal.get_status(&op).unwrap(),
            Some(Status::AwaitingReview)
        );
        assert!(journal
            .get_evidence_record(&promotion_clearance)
            .unwrap()
            .is_none());

        let proof = ReviewPromotionProof::for_test(
            op,
            lease.clone(),
            policy,
            promotion_clearance,
            promotion_payload.to_vec(),
            promo_approval,
        );
        journal
            .promote_to_completed(op, &proof, b"{\"promoted\":true}".to_vec())
            .unwrap();

        // operations.safety_clearance_hash preserva o hash pré-dispatch.
        let entry = journal.get_entry(&op).unwrap().unwrap();
        assert_eq!(entry.status, Status::Completed);
        assert_eq!(entry.safety_clearance_hash, Some(pre_dispatch_clearance));

        // evidence_records contém ambos os clearances sem colisão.
        assert_eq!(
            journal
                .get_evidence_record(&pre_dispatch_clearance)
                .unwrap()
                .as_deref(),
            Some(pre_dispatch_payload.as_slice())
        );
        assert_eq!(
            journal
                .get_evidence_record(&promotion_clearance)
                .unwrap()
                .as_deref(),
            Some(promotion_payload.as_slice())
        );

        // Evento promoted_after_review registra o hash do clearance de promoção, não o pré-dispatch.
        let events = journal.list_events(&op).unwrap();
        let promo_event = events
            .iter()
            .find(|ev| ev.reason.as_deref() == Some("promoted_after_review"))
            .expect("promoted_after_review event must exist");
        assert_eq!(promo_event.to_status, Status::Completed);
        assert_eq!(promo_event.safety_clearance_hash, Some(promotion_clearance));
        assert_ne!(
            promo_event.safety_clearance_hash,
            Some(pre_dispatch_clearance)
        );

        drop(journal);
        let _ = fs::remove_file(&sqlite_path);
        let _ = fs::remove_file(format!("{}-wal", sqlite_path.display()));
        let _ = fs::remove_file(format!("{}-shm", sqlite_path.display()));
    }

    #[test]
    fn sqlite_list_reconcilable_orders_by_updated_at_asc_and_respects_limit() {
        let sqlite_path = temp_path("list-reconcilable-limit.db");
        let _ = fs::remove_file(&sqlite_path);
        let journal = SqliteJournal::open(&sqlite_path).unwrap();

        let params = ContentHash::hash(b"params");
        let op_oldest_updated = ContentHash::hash(b"op-oldest-updated");
        let op_middle_updated = ContentHash::hash(b"op-middle-updated");
        let op_newest_updated = ContentHash::hash(b"op-newest-updated");

        {
            let conn = journal.conn.lock().unwrap();
            for (op, created_at, updated_at) in [
                (op_newest_updated, 100i64, 300i64),
                (op_oldest_updated, 300i64, 100i64),
                (op_middle_updated, 200i64, 200i64),
            ] {
                conn.execute(
                    "INSERT INTO operations (operation_id, parameters_digest, status, conflicted, session_name, created_at, updated_at) \
                     VALUES (?1, ?2, 'ManualReconciliationRequired', 0, 'sessions/s', ?3, ?4)",
                    params![op.to_hex(), params.to_hex(), created_at, updated_at],
                )
                .unwrap();
            }
        }

        assert!(journal.list_reconcilable(0, None).unwrap().is_empty());

        let page = journal.list_reconcilable(2, None).unwrap();
        assert_eq!(page.len(), 2);
        assert_eq!(page[0].operation_id, op_oldest_updated);
        assert_eq!(page[1].operation_id, op_middle_updated);

        let all = journal.list_reconcilable(usize::MAX, None).unwrap();
        assert_eq!(all.len(), 3);
        assert_eq!(all[2].operation_id, op_newest_updated);

        drop(journal);
        let _ = fs::remove_file(&sqlite_path);
        let _ = fs::remove_file(format!("{}-wal", sqlite_path.display()));
        let _ = fs::remove_file(format!("{}-shm", sqlite_path.display()));
    }

    #[test]
    fn test_purge_expired_operation_payloads_preserves_append_only_audit() {
        let sqlite_path = temp_path("purge-expired-payloads.db");
        let _ = fs::remove_file(&sqlite_path);
        let journal = SqliteJournal::open(&sqlite_path).unwrap();

        let op_expired = ContentHash::hash(b"op-expired-pii");
        let op_fresh = ContentHash::hash(b"op-fresh-pii");
        let params_expired = ContentHash::hash(b"params-expired");
        let params_fresh = ContentHash::hash(b"params-fresh");
        let policy = ContentHash::hash(b"policy-ttl-test");
        let clearance = ContentHash::hash(b"clearance-ttl-test");
        let evidence_digest = ContentHash::hash(b"evidence-ttl-test");

        let raw_request_expired = b"{\"cpf\":\"123.456.789-00\",\"prompt\":\"expired\"}".to_vec();
        let raw_response_expired = b"{\"output\":\"sensitive-expired-response\"}".to_vec();
        let raw_request_fresh = b"{\"cpf\":\"999.888.777-66\",\"prompt\":\"fresh\"}".to_vec();
        let raw_response_fresh = b"{\"output\":\"sensitive-fresh-response\"}".to_vec();

        // Seed an append-only evidence record.
        assert!(journal
            .insert_evidence_record(&evidence_digest, b"immutable-evidence-payload")
            .unwrap());

        // Complete both operations so both request_payload and response_payload are populated.
        let expiry = now_unix_secs() + 300;
        for (op, params_hash, req, resp, lease_label, session) in [
            (
                op_expired,
                params_expired,
                raw_request_expired.clone(),
                raw_response_expired.clone(),
                "lease-expired",
                "sessions/expired",
            ),
            (
                op_fresh,
                params_fresh,
                raw_request_fresh.clone(),
                raw_response_fresh.clone(),
                "lease-fresh",
                "sessions/fresh",
            ),
        ] {
            let lease = LeaseToken::from_persisted(lease_label).unwrap();
            let promo = SessionPromotionProof::for_test(op, lease.clone(), policy, clearance);
            let commit = ReconciliationCommitProof::for_test(op, lease.clone(), policy, clearance);

            assert_eq!(
                journal
                    .admit_operation_with_payload(op, params_hash, req, expiry, None, None)
                    .unwrap(),
                AdmissionResult::New
            );
            journal
                .acquire_lease(
                    op,
                    params_hash,
                    &lease,
                    policy,
                    clearance,
                    evidence_digest,
                    expiry,
                )
                .unwrap();
            journal
                .record_session(op, &promo, session, Some("https://jules/session"))
                .unwrap();
            journal.mark_completed(op, &commit, 0, resp).unwrap();
        }

        // Backdate op_expired to timestamp 1_000 and set op_fresh to 10_000.
        journal
            .execute_test_sql(&format!(
                "UPDATE operations SET updated_at = 1000 WHERE operation_id = '{}'; \
                 UPDATE operations SET updated_at = 10000 WHERE operation_id = '{}';",
                op_expired.to_hex(),
                op_fresh.to_hex()
            ))
            .unwrap();

        let export_before = journal.export_chained_journal().unwrap();
        export_before.verify_chain().unwrap();

        // Negative retention must fail closed.
        assert!(journal
            .purge_expired_operation_payloads(-1, 10_500)
            .is_err());

        // Retention of 3_600s at now = 10_500 -> cutoff = 6_900:
        // op_expired (1_000 <= 6_900) is redacted; op_fresh (10_000 > 6_900) is untouched.
        let redacted_count = journal
            .purge_expired_operation_payloads(3_600, 10_500)
            .unwrap();
        assert_eq!(redacted_count, 1);

        // Idempotent second invocation returns 0.
        assert_eq!(
            journal
                .purge_expired_operation_payloads(3_600, 10_500)
                .unwrap(),
            0
        );

        // Expired operation payloads are replaced by deterministic marker.
        assert_eq!(
            journal.get_request_payload(&op_expired).unwrap().as_deref(),
            Some(REDACTED_TTL_EXPIRED_MARKER)
        );
        assert_eq!(
            journal.get_response(&op_expired).unwrap().as_deref(),
            Some(REDACTED_TTL_EXPIRED_MARKER)
        );

        // Fresh operation payloads remain intact.
        assert_eq!(
            journal.get_request_payload(&op_fresh).unwrap(),
            Some(raw_request_fresh)
        );
        assert_eq!(
            journal.get_response(&op_fresh).unwrap(),
            Some(raw_response_fresh)
        );

        // Metadata and audit hashes on the expired operation are preserved verbatim.
        let expired_entry = journal.get_entry(&op_expired).unwrap().unwrap();
        assert_eq!(expired_entry.parameters_digest, params_expired);
        assert_eq!(expired_entry.status, Status::Completed);
        assert_eq!(expired_entry.policy_digest, Some(policy));
        assert_eq!(expired_entry.safety_clearance_hash, Some(clearance));
        assert_eq!(
            expired_entry.pre_dispatch_evidence_digest,
            Some(evidence_digest)
        );
        assert_eq!(
            expired_entry.session_name.as_deref(),
            Some("sessions/expired")
        );

        // Append-only audit trail (journal_events + evidence_records) and BLAKE3 chain are intact.
        let export_after = journal.export_chained_journal().unwrap();
        export_after.verify_chain().unwrap();
        assert_eq!(export_before.bundle_digest, export_after.bundle_digest);
        assert_eq!(
            journal
                .get_evidence_record(&evidence_digest)
                .unwrap()
                .as_deref(),
            Some(b"immutable-evidence-payload".as_slice())
        );

        // Append-only BEFORE DELETE triggers remain enforced on journal_events and evidence_records.
        assert!(journal
            .execute_test_sql("DELETE FROM journal_events;")
            .is_err());
        assert!(journal
            .execute_test_sql("DELETE FROM evidence_records;")
            .is_err());

        drop(journal);
        let _ = fs::remove_file(&sqlite_path);
        let _ = fs::remove_file(format!("{}-wal", sqlite_path.display()));
        let _ = fs::remove_file(format!("{}-shm", sqlite_path.display()));
    }

    #[test]
    fn test_purge_expired_operation_payloads_skips_non_terminal_statuses() {
        let sqlite_path = temp_path("purge-skips-non-terminal.db");
        let _ = fs::remove_file(&sqlite_path);
        let journal = SqliteJournal::open(&sqlite_path).unwrap();

        let policy = ContentHash::hash(b"policy-non-terminal-ttl");
        let clearance = ContentHash::hash(b"clearance-non-terminal-ttl");
        let evidence_digest = ContentHash::hash(b"evidence-non-terminal-ttl");
        let expiry = now_unix_secs() + 300;

        let op_admitted = ContentHash::hash(b"op-ttl-admitted");
        let op_leased = ContentHash::hash(b"op-ttl-leased");
        let op_inflight = ContentHash::hash(b"op-ttl-inflight");
        let op_awaiting = ContentHash::hash(b"op-ttl-awaiting");
        let op_manual = ContentHash::hash(b"op-ttl-manual");
        let op_completed = ContentHash::hash(b"op-ttl-completed");
        let op_failed = ContentHash::hash(b"op-ttl-failed");

        let req_admitted = b"{\"state\":\"admitted\"}".to_vec();
        let req_leased = b"{\"state\":\"leased\"}".to_vec();
        let req_inflight = b"{\"state\":\"inflight\"}".to_vec();
        let req_awaiting = b"{\"state\":\"awaiting\"}".to_vec();
        let resp_awaiting = b"{\"review\":\"pending\"}".to_vec();
        let req_manual = b"{\"state\":\"manual\"}".to_vec();
        let req_completed = b"{\"state\":\"completed\"}".to_vec();
        let resp_completed = b"{\"result\":\"done\"}".to_vec();
        let req_failed = b"{\"state\":\"failed\"}".to_vec();

        // 1. Admitted
        journal
            .admit_operation_with_payload(
                op_admitted,
                ContentHash::hash(b"params-admitted"),
                req_admitted.clone(),
                expiry,
                None,
                None,
            )
            .unwrap();

        // 2. Leased
        let lease_leased = LeaseToken::from_persisted("lease-ttl-leased").unwrap();
        let params_leased = ContentHash::hash(b"params-leased");
        journal
            .admit_operation_with_payload(
                op_leased,
                params_leased,
                req_leased.clone(),
                expiry,
                None,
                None,
            )
            .unwrap();
        journal
            .acquire_lease(
                op_leased,
                params_leased,
                &lease_leased,
                policy,
                clearance,
                evidence_digest,
                expiry,
            )
            .unwrap();

        // 3. InFlight
        let lease_inflight = LeaseToken::from_persisted("lease-ttl-inflight").unwrap();
        let params_inflight = ContentHash::hash(b"params-inflight");
        let promo_inflight =
            SessionPromotionProof::for_test(op_inflight, lease_inflight.clone(), policy, clearance);
        journal
            .admit_operation_with_payload(
                op_inflight,
                params_inflight,
                req_inflight.clone(),
                expiry,
                None,
                None,
            )
            .unwrap();
        journal
            .acquire_lease(
                op_inflight,
                params_inflight,
                &lease_inflight,
                policy,
                clearance,
                evidence_digest,
                expiry,
            )
            .unwrap();
        journal
            .record_session(op_inflight, &promo_inflight, "sessions/ttl-inflight", None)
            .unwrap();

        // 4. AwaitingReview
        let lease_awaiting = LeaseToken::from_persisted("lease-ttl-awaiting").unwrap();
        let params_awaiting = ContentHash::hash(b"params-awaiting");
        let promo_awaiting =
            SessionPromotionProof::for_test(op_awaiting, lease_awaiting.clone(), policy, clearance);
        let commit_awaiting = ReconciliationCommitProof::for_test(
            op_awaiting,
            lease_awaiting.clone(),
            policy,
            clearance,
        );
        journal
            .admit_operation_with_payload(
                op_awaiting,
                params_awaiting,
                req_awaiting.clone(),
                expiry,
                None,
                None,
            )
            .unwrap();
        journal
            .acquire_lease(
                op_awaiting,
                params_awaiting,
                &lease_awaiting,
                policy,
                clearance,
                evidence_digest,
                expiry,
            )
            .unwrap();
        journal
            .record_session(op_awaiting, &promo_awaiting, "sessions/ttl-awaiting", None)
            .unwrap();
        journal
            .mark_awaiting_review(op_awaiting, &commit_awaiting, 0, resp_awaiting.clone())
            .unwrap();

        // 5. ManualReconciliationRequired
        let lease_manual = LeaseToken::from_persisted("lease-ttl-manual").unwrap();
        let params_manual = ContentHash::hash(b"params-manual");
        let promo_manual =
            SessionPromotionProof::for_test(op_manual, lease_manual.clone(), policy, clearance);
        let commit_manual =
            ReconciliationCommitProof::for_test(op_manual, lease_manual.clone(), policy, clearance);
        journal
            .admit_operation_with_payload(
                op_manual,
                params_manual,
                req_manual.clone(),
                expiry,
                None,
                None,
            )
            .unwrap();
        journal
            .acquire_lease(
                op_manual,
                params_manual,
                &lease_manual,
                policy,
                clearance,
                evidence_digest,
                expiry,
            )
            .unwrap();
        journal
            .record_session(op_manual, &promo_manual, "sessions/ttl-manual", None)
            .unwrap();
        journal
            .mark_manual_reconciliation(op_manual, &commit_manual, 0)
            .unwrap();

        // 6. Completed (terminal)
        let lease_completed = LeaseToken::from_persisted("lease-ttl-completed").unwrap();
        let params_completed = ContentHash::hash(b"params-completed");
        let promo_completed = SessionPromotionProof::for_test(
            op_completed,
            lease_completed.clone(),
            policy,
            clearance,
        );
        let commit_completed = ReconciliationCommitProof::for_test(
            op_completed,
            lease_completed.clone(),
            policy,
            clearance,
        );
        journal
            .admit_operation_with_payload(
                op_completed,
                params_completed,
                req_completed,
                expiry,
                None,
                None,
            )
            .unwrap();
        journal
            .acquire_lease(
                op_completed,
                params_completed,
                &lease_completed,
                policy,
                clearance,
                evidence_digest,
                expiry,
            )
            .unwrap();
        journal
            .record_session(
                op_completed,
                &promo_completed,
                "sessions/ttl-completed",
                None,
            )
            .unwrap();
        journal
            .mark_completed(op_completed, &commit_completed, 0, resp_completed)
            .unwrap();

        // 7. Failed (terminal)
        let lease_failed = LeaseToken::from_persisted("lease-ttl-failed").unwrap();
        let params_failed = ContentHash::hash(b"params-failed");
        let promo_failed =
            SessionPromotionProof::for_test(op_failed, lease_failed.clone(), policy, clearance);
        let commit_failed =
            ReconciliationCommitProof::for_test(op_failed, lease_failed.clone(), policy, clearance);
        journal
            .admit_operation_with_payload(op_failed, params_failed, req_failed, expiry, None, None)
            .unwrap();
        journal
            .acquire_lease(
                op_failed,
                params_failed,
                &lease_failed,
                policy,
                clearance,
                evidence_digest,
                expiry,
            )
            .unwrap();
        journal
            .record_session(op_failed, &promo_failed, "sessions/ttl-failed", None)
            .unwrap();
        journal.mark_failed(op_failed, &commit_failed, 0).unwrap();

        // Expire all 7 operations.
        journal
            .execute_test_sql("UPDATE operations SET updated_at = 1000;")
            .unwrap();

        // Only the 2 terminal operations (Completed and Failed) may be redacted.
        let redacted = journal.purge_expired_operation_payloads(0, 10_000).unwrap();
        assert_eq!(redacted, 2);

        // Idempotent second invocation returns 0.
        assert_eq!(
            journal.purge_expired_operation_payloads(0, 10_000).unwrap(),
            0
        );

        // Terminal statuses are redacted.
        assert_eq!(
            journal
                .get_request_payload(&op_completed)
                .unwrap()
                .as_deref(),
            Some(REDACTED_TTL_EXPIRED_MARKER)
        );
        assert_eq!(
            journal.get_response(&op_completed).unwrap().as_deref(),
            Some(REDACTED_TTL_EXPIRED_MARKER)
        );
        assert_eq!(
            journal.get_request_payload(&op_failed).unwrap().as_deref(),
            Some(REDACTED_TTL_EXPIRED_MARKER)
        );

        // All 5 non-terminal statuses preserve their payloads intact.
        assert_eq!(
            journal.get_request_payload(&op_admitted).unwrap(),
            Some(req_admitted)
        );
        assert_eq!(
            journal.get_request_payload(&op_leased).unwrap(),
            Some(req_leased)
        );
        assert_eq!(
            journal.get_request_payload(&op_inflight).unwrap(),
            Some(req_inflight)
        );
        assert_eq!(
            journal.get_request_payload(&op_awaiting).unwrap(),
            Some(req_awaiting)
        );
        assert_eq!(
            journal.get_response(&op_awaiting).unwrap(),
            Some(resp_awaiting)
        );
        assert_eq!(
            journal.get_request_payload(&op_manual).unwrap(),
            Some(req_manual)
        );

        drop(journal);
        let _ = fs::remove_file(&sqlite_path);
        let _ = fs::remove_file(format!("{}-wal", sqlite_path.display()));
        let _ = fs::remove_file(format!("{}-shm", sqlite_path.display()));
    }
}
