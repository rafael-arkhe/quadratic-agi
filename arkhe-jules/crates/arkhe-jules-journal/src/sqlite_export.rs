//! Contratos e verificação determinística da exportação hash-chained do journal SQLite.

use crate::sqlite::{decode_hash, decode_opt_hash, status_to_str, str_to_status, MIGRATIONS};
use crate::{EffectReversibility, JournalError, Status};
use arkhe_jules_core::ContentHash;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};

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

pub(crate) fn decode_journal_event_row(
    row: &rusqlite::Row<'_>,
) -> Result<JournalEvent, JournalError> {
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

pub(crate) fn export_chained_journal_from_conn(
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
