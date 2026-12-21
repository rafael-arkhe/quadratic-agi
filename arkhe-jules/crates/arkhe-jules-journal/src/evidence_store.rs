use arkhe_jules_core::ContentHash;
use arkhe_jules_wormgraph::{InclusionProof, Mmr};
use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use thiserror::Error;

pub const EVIDENCE_CONTENT_DOMAIN: &str = "ARKHE/JULES/EVIDENCE_CONTENT/v1";
pub const EVIDENCE_CHAIN_DOMAIN: &str = "ARKHE/JULES/EVIDENCE_CHAIN/v1";

#[derive(Debug, Error)]
pub enum EvidenceStoreError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid hex digest in column `{column}`: {message}")]
    InvalidDigest {
        column: &'static str,
        message: String,
    },
    #[error(
        "evidence content conflict for key {lookup_key}: existing {existing_content_hash}, new {new_content_hash}"
    )]
    ContentConflict {
        lookup_key: ContentHash,
        existing_content_hash: ContentHash,
        new_content_hash: ContentHash,
    },
    #[error("evidence store integrity violation at seq {seq}: {reason}")]
    IntegrityViolation { seq: i64, reason: String },
    #[error("wormgraph mmr error: {0}")]
    Mmr(String),
    #[error("serialization error: {0}")]
    Serialization(String),
    #[error("evidence store connection lock poisoned")]
    LockPoisoned,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceReceipt {
    pub seq: i64,
    pub lookup_key: ContentHash,
    pub content_hash: ContentHash,
    pub prev_chain_hash: ContentHash,
    pub chain_hash: ContentHash,
    pub mmr_root: ContentHash,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceChainHead {
    pub count: usize,
    pub chain_hash: ContentHash,
    pub mmr_root: ContentHash,
}

/// Modo de verificação de integridade aplicado às operações do `ContentAddressedEvidenceStore`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceVerificationMode {
    /// Varredura completa O(N) com recálculo de `content_hash`, encadeamento `chain_hash` e
    /// reconstrução integral do `Mmr`. Aplicada na inicialização (`open`) e em `verify_integrity`.
    FullChainScan,
    /// Caminho quente O(1)/O(log N) sustentado pelo estado incremental validado em memória
    /// sob o mesmo lock da conexão SQLite, combinado com verificação pontual fail-closed do
    /// `content_hash` lido em `get_raw`.
    IncrementalValidated,
}

/// Política de verificação aplicada às operações de leitura, escrita e auditoria
/// do [`ContentAddressedEvidenceStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceVerificationPolicy {
    /// Varredura completa de todos os registros (`open` e `verify_integrity`):
    /// carrega e recalcula `content_hash` de cada `payload`, valida o encadeamento
    /// `prev_chain_hash -> chain_hash` e reconstrói integralmente a raiz MMR.
    FullScan,
    /// Validação pontual `O(1)` em consulta indexada `WHERE lookup_key = ?1` (`get_raw`):
    /// verifica `content_hash` e `chain_hash` apenas da linha consultada, sem varrer
    /// nem re-hashar os demais blobs `payload` da tabela.
    PointLookupContentHash,
    /// Caminho quente sem recarregar nem re-hashar blobs `payload` históricos
    /// (`put_raw` e `generate_inclusion_proof`), sustentado pelo estado incremental validado
    /// em memória (`EvidenceVerificationMode::IncrementalValidated`).
    LightweightMetadataMmr,
}

/// Entrada indexada em O(1) para um registro validado no `EvidenceIncrementalState`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct IndexedEvidenceLeaf {
    pub(crate) leaf_index: usize,
    pub(crate) content_hash: ContentHash,
    pub(crate) chain_hash: ContentHash,
}

/// Resultado de um append incremental preparado sobre `EvidenceIncrementalState`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StagedEvidenceAppend {
    pub(crate) prev_chain_hash: ContentHash,
    pub(crate) chain_hash: ContentHash,
    pub(crate) mmr_root: ContentHash,
}

/// Estado incremental validado do `ContentAddressedEvidenceStore`, mantido sob o mesmo
/// `Mutex` da conexão SQLite (`LockedEvidenceStore`).
///
/// # Invariantes de rollback seguro em caso de falha SQLite
///
/// 1. O estado incremental é mantido como `Option<EvidenceIncrementalState>` dentro do lock.
/// 2. Antes de mutar `mmr`, `head` ou `leaf_index_by_key` em `put_raw`, o chamador DEVE
///    retirar o estado do lock com `Option::take()` (operação O(1), sem clonar o `Mmr`).
/// 3. O estado mutado só é restaurado (`locked.state = Some(state)`) DEPOIS que `INSERT` e
///    `tx.commit()?` concluem com sucesso no SQLite.
/// 4. Se qualquer operação SQLite falhar (ou retornar erro antes do `commit`), a transação
///    SQLite sofre rollback automático ao ser descartada e `locked.state` permanece `None`,
///    impedindo qualquer divergência silenciosa entre a memória e o banco.
/// 5. A operação seguinte ao erro detecta `locked.state.is_none()` e reconstrói o estado
///    incremental de forma fail-closed via `verify_chain_and_build_mmr`.
#[derive(Debug)]
pub(crate) struct EvidenceIncrementalState {
    head: EvidenceChainHead,
    mmr: Mmr,
    leaf_index_by_key: HashMap<ContentHash, IndexedEvidenceLeaf>,
}

impl EvidenceIncrementalState {
    pub(crate) fn from_verified_parts(
        head: EvidenceChainHead,
        mmr: Mmr,
        leaf_index_by_key: HashMap<ContentHash, IndexedEvidenceLeaf>,
    ) -> Self {
        Self {
            head,
            mmr,
            leaf_index_by_key,
        }
    }

    pub(crate) fn head(&self) -> &EvidenceChainHead {
        &self.head
    }

    pub(crate) fn mmr(&self) -> &Mmr {
        &self.mmr
    }

    pub(crate) fn lookup_leaf(&self, lookup_key: &ContentHash) -> Option<IndexedEvidenceLeaf> {
        self.leaf_index_by_key.get(lookup_key).copied()
    }

    /// Aplica um novo registro ao estado incremental já retirado do lock (`Option::take()`).
    ///
    /// Só pode ser restaurado no `LockedEvidenceStore` após `tx.commit()?` no SQLite.
    pub(crate) fn apply_append(
        &mut self,
        lookup_key: ContentHash,
        content_hash: ContentHash,
    ) -> StagedEvidenceAppend {
        let prev_chain_hash = self.head.chain_hash;
        let chain_hash = compute_evidence_chain_hash(&prev_chain_hash, &lookup_key, &content_hash);
        let leaf_index = self.head.count;
        let mmr_root = self.mmr.append(chain_hash);
        self.head = EvidenceChainHead {
            count: leaf_index + 1,
            chain_hash,
            mmr_root,
        };
        self.leaf_index_by_key.insert(
            lookup_key,
            IndexedEvidenceLeaf {
                leaf_index,
                content_hash,
                chain_hash,
            },
        );
        StagedEvidenceAppend {
            prev_chain_hash,
            chain_hash,
            mmr_root,
        }
    }
}

/// Conexão SQLite e estado incremental validado protegidos pelo mesmo `Mutex`.
pub(crate) struct LockedEvidenceStore {
    pub(crate) conn: Connection,
    pub(crate) state: Option<EvidenceIncrementalState>,
    pub(crate) cached_data_version: Option<i64>,
}

impl LockedEvidenceStore {
    pub(crate) fn new(
        conn: Connection,
        state: EvidenceIncrementalState,
        data_version: i64,
    ) -> Self {
        Self {
            conn,
            state: Some(state),
            cached_data_version: Some(data_version),
        }
    }

    pub(crate) fn invalidate_state(&mut self) {
        self.state = None;
        self.cached_data_version = None;
    }

    pub(crate) fn record_full_scan_counter(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// Garante que o estado incremental em memória está sincronizado com a versão atual do
    /// banco SQLite (`PRAGMA data_version`).
    ///
    /// # Invariante
    ///
    /// Toda operação quente (`put_raw`, `get_raw`, `generate_inclusion_proof`) deve consultar
    /// `PRAGMA data_version` dentro da conexão/transação ativa e invalidar/reconstruir `state`
    /// via `verify_chain_and_build_mmr` quando `data_version` divergir do último valor válido
    /// em cache ou após erro SQLite (`state.is_none()`).
    fn ensure_fresh_state(
        &mut self,
        full_scan_count: &AtomicU64,
    ) -> Result<&EvidenceIncrementalState, EvidenceStoreError> {
        Self::ensure_fresh_state_on_conn(
            &self.conn,
            &mut self.state,
            &mut self.cached_data_version,
            full_scan_count,
        )
    }

    fn ensure_fresh_state_on_conn<'a>(
        conn: &Connection,
        state: &'a mut Option<EvidenceIncrementalState>,
        cached_data_version: &mut Option<i64>,
        full_scan_count: &AtomicU64,
    ) -> Result<&'a EvidenceIncrementalState, EvidenceStoreError> {
        let current_version = ContentAddressedEvidenceStore::query_data_version(conn)?;
        if state.is_none() || *cached_data_version != Some(current_version) {
            *state = None;
            *cached_data_version = None;
            let rebuilt =
                ContentAddressedEvidenceStore::verify_chain_and_build_mmr(conn, full_scan_count)?;
            *state = Some(rebuilt);
            *cached_data_version = Some(current_version);
        }
        Ok(state
            .as_ref()
            .expect("incremental state initialized after ensure_fresh_state"))
    }
}

/// Computes the domain-separated content hash over canonical evidence bytes.
pub fn compute_evidence_content_hash(payload: &[u8]) -> ContentHash {
    ContentHash::domain(EVIDENCE_CONTENT_DOMAIN, &[payload])
}

/// Computes the cryptographic hash-chain link binding `(prev_chain_hash, lookup_key, content_hash)`.
pub fn compute_evidence_chain_hash(
    prev_chain_hash: &ContentHash,
    lookup_key: &ContentHash,
    content_hash: &ContentHash,
) -> ContentHash {
    ContentHash::domain(
        EVIDENCE_CHAIN_DOMAIN,
        &[
            prev_chain_hash.as_bytes(),
            lookup_key.as_bytes(),
            content_hash.as_bytes(),
        ],
    )
}

fn parse_hash(hex_str: &str, column: &'static str) -> Result<ContentHash, EvidenceStoreError> {
    let bytes = hex::decode(hex_str).map_err(|err| EvidenceStoreError::InvalidDigest {
        column,
        message: err.to_string(),
    })?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| EvidenceStoreError::InvalidDigest {
            column,
            message: "expected 32-byte digest".into(),
        })?;
    Ok(ContentHash(arr))
}

/// Persistent, content-addressed, append-only SQLite evidence store with cryptographic
/// hash chaining and `arkhe-jules-wormgraph` MMR root anchoring.
pub struct ContentAddressedEvidenceStore {
    path: PathBuf,
    inner: Mutex<LockedEvidenceStore>,
    full_scan_count: AtomicU64,
}

impl ContentAddressedEvidenceStore {
    /// Política de verificação pontual `O(1)` aplicada às leituras em [`Self::get_raw`].
    pub const GET_RAW_VERIFICATION_POLICY: EvidenceVerificationPolicy =
        EvidenceVerificationPolicy::PointLookupContentHash;

    /// Política de reconstrução leve sem `payload` aplicada a [`Self::put_raw`] e
    /// [`Self::generate_inclusion_proof`].
    pub const HOT_PATH_MMR_VERIFICATION_POLICY: EvidenceVerificationPolicy =
        EvidenceVerificationPolicy::LightweightMetadataMmr;

    /// Opens (or initializes) a SQLite-backed `ContentAddressedEvidenceStore` and fails closed
    /// if any stored row violates content addressing, hash-chain linkage, or MMR root integrity.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, EvidenceStoreError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(&path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        conn.pragma_update(None, "busy_timeout", 5_000i64)?;
        conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS evidence_records (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                lookup_key TEXT NOT NULL UNIQUE,
                content_hash TEXT NOT NULL,
                prev_chain_hash TEXT NOT NULL,
                chain_hash TEXT NOT NULL UNIQUE,
                mmr_root TEXT NOT NULL,
                payload BLOB NOT NULL,
                recorded_at INTEGER NOT NULL
            );
            CREATE TRIGGER IF NOT EXISTS evidence_records_no_update
            BEFORE UPDATE ON evidence_records
            BEGIN
                SELECT RAISE(ABORT, 'evidence_records is append-only');
            END;
            CREATE TRIGGER IF NOT EXISTS evidence_records_no_delete
            BEFORE DELETE ON evidence_records
            BEGIN
                SELECT RAISE(ABORT, 'evidence_records is append-only');
            END;
            ",
        )?;

        let full_scan_count = AtomicU64::new(0);
        let data_version = Self::query_data_version(&conn)?;
        let state = Self::verify_chain_and_build_mmr(&conn, &full_scan_count)?;
        Ok(Self {
            path,
            inner: Mutex::new(LockedEvidenceStore::new(conn, state, data_version)),
            full_scan_count,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Retorna o modo de verificação ativo no caminho quente deste repositório de evidências.
    pub fn verification_mode(&self) -> EvidenceVerificationMode {
        EvidenceVerificationMode::IncrementalValidated
    }

    /// Retorna o total de varreduras completas O(N) (`verify_chain_and_build_mmr`) executadas
    /// desde a abertura desta instância (esperado: 1 na abertura + chamadas explícitas a
    /// `verify_integrity` ou recuperação após falha SQLite).
    pub fn full_scan_count(&self) -> u64 {
        self.full_scan_count.load(Ordering::Relaxed)
    }

    /// Retorna o modo numérico `PRAGMA synchronous` configurado na conexão SQLite
    /// (`0` = OFF, `1` = NORMAL, `2` = FULL, `3` = EXTRA).
    pub fn synchronous_mode(&self) -> Result<i64, EvidenceStoreError> {
        let locked = self
            .inner
            .lock()
            .map_err(|_| EvidenceStoreError::LockPoisoned)?;
        let mode: i64 = locked
            .conn
            .pragma_query_value(None, "synchronous", |row| row.get(0))?;
        Ok(mode)
    }

    /// Recomputes and verifies content hashes, hash-chain links, and `arkhe-jules-wormgraph::Mmr`
    /// roots across all persisted records. Fails closed on any mismatch.
    pub fn verify_integrity(&self) -> Result<EvidenceChainHead, EvidenceStoreError> {
        let mut locked = self
            .inner
            .lock()
            .map_err(|_| EvidenceStoreError::LockPoisoned)?;
        locked.invalidate_state();
        let state = locked.ensure_fresh_state(&self.full_scan_count)?;
        Ok(state.head().clone())
    }

    /// Persiste bytes canônicos de evidência endereçados por `lookup_key`, estendendo a cadeia
    /// criptográfica de hashes e o `arkhe-jules-wormgraph::Mmr` atomicamente em uma transação
    /// `IMMEDIATE` usando metadados leves (`seq, lookup_key, chain_hash`) sem recarregar nem
    /// re-hashar blobs `payload` existentes.
    ///
    /// Reinserir o mesmo `(lookup_key, payload)` é idempotente em `O(1)` e retorna o recibo
    /// existente após validar `payload`/`chain_hash` contra o índice incremental; reinserir
    /// payload distinto sob uma `lookup_key` existente falha fechado com
    /// `EvidenceStoreError::ContentConflict`.
    pub fn put_raw(
        &self,
        lookup_key: ContentHash,
        payload: &[u8],
    ) -> Result<EvidenceReceipt, EvidenceStoreError> {
        let content_hash = compute_evidence_content_hash(payload);
        let lookup_key_hex = lookup_key.to_hex();
        let mut locked = self
            .inner
            .lock()
            .map_err(|_| EvidenceStoreError::LockPoisoned)?;
        let LockedEvidenceStore {
            conn,
            state,
            cached_data_version,
        } = &mut *locked;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        LockedEvidenceStore::ensure_fresh_state_on_conn(
            &tx,
            state,
            cached_data_version,
            &self.full_scan_count,
        )?;
        if let Some((seq, stored_content_hex, prev_hex, chain_hex, mmr_hex, stored_payload)) = tx
            .query_row(
                "SELECT seq, content_hash, prev_chain_hash, chain_hash, mmr_root, payload \
                 FROM evidence_records WHERE lookup_key = ?1",
                params![&lookup_key_hex],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, Vec<u8>>(5)?,
                    ))
                },
            )
            .optional()?
        {
            let (recomputed_content_hash, recomputed_chain_hash) = Self::verify_row_content_hash(
                seq,
                &lookup_key,
                &stored_content_hex,
                &prev_hex,
                &chain_hex,
                &stored_payload,
            )?;
            let Some(indexed) = state.as_ref().and_then(|s| s.lookup_leaf(&lookup_key)) else {
                return Err(EvidenceStoreError::IntegrityViolation {
                    seq,
                    reason: format!(
                        "record {lookup_key} present in sqlite but missing from refreshed incremental index"
                    ),
                });
            };
            Self::verify_indexed_leaf(
                seq,
                indexed,
                recomputed_content_hash,
                recomputed_chain_hash,
            )?;
            if recomputed_content_hash != content_hash {
                return Err(EvidenceStoreError::ContentConflict {
                    lookup_key,
                    existing_content_hash: recomputed_content_hash,
                    new_content_hash: content_hash,
                });
            }
            let receipt = EvidenceReceipt {
                seq,
                lookup_key,
                content_hash: recomputed_content_hash,
                prev_chain_hash: parse_hash(&prev_hex, "prev_chain_hash")?,
                chain_hash: recomputed_chain_hash,
                mmr_root: parse_hash(&mmr_hex, "mmr_root")?,
            };
            tx.commit()?;
            *cached_data_version = Some(Self::query_data_version(conn)?);
            return Ok(receipt);
        }

        // Retira o estado incremental antes de mutar o MMR em O(1): se o INSERT ou commit
        // falhar no SQLite, `*state` e `*cached_data_version` permanecem `None` e a próxima
        // operação reconstrói a partir do banco de forma fail-closed.
        let mut incremental = state
            .take()
            .expect("incremental state initialized before append");
        *cached_data_version = None;
        let staged = incremental.apply_append(lookup_key, content_hash);
        let recorded_at = Utc::now().timestamp();

        tx.execute(
            "INSERT INTO evidence_records \
             (lookup_key, content_hash, prev_chain_hash, chain_hash, mmr_root, payload, recorded_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                lookup_key_hex,
                content_hash.to_hex(),
                staged.prev_chain_hash.to_hex(),
                staged.chain_hash.to_hex(),
                staged.mmr_root.to_hex(),
                payload,
                recorded_at,
            ],
        )?;
        let seq = tx.last_insert_rowid();
        tx.commit()?;
        *state = Some(incremental);
        *cached_data_version = Some(Self::query_data_version(conn)?);

        Ok(EvidenceReceipt {
            seq,
            lookup_key,
            content_hash,
            prev_chain_hash: staged.prev_chain_hash,
            chain_hash: staged.chain_hash,
            mmr_root: staged.mmr_root,
        })
    }

    /// Lê bytes canônicos de evidência para `lookup_key` via consulta indexada `O(1)`
    /// (`WHERE lookup_key = ?1`), validando pontualmente `content_hash`, `chain_hash` e o
    /// índice incremental validado em memória, sem varrer os demais payloads.
    ///
    /// Para verificação completa de todos os payloads históricos, utilize
    /// [`Self::verify_integrity`] (executado automaticamente em [`Self::open`]).
    pub fn get_raw(&self, lookup_key: &ContentHash) -> Result<Option<Vec<u8>>, EvidenceStoreError> {
        let mut locked = self
            .inner
            .lock()
            .map_err(|_| EvidenceStoreError::LockPoisoned)?;
        let indexed = locked
            .ensure_fresh_state(&self.full_scan_count)?
            .lookup_leaf(lookup_key);
        let record: Option<(i64, String, String, String, Vec<u8>)> = locked
            .conn
            .query_row(
                "SELECT seq, content_hash, prev_chain_hash, chain_hash, payload \
                 FROM evidence_records WHERE lookup_key = ?1",
                params![lookup_key.to_hex()],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, Vec<u8>>(4)?,
                    ))
                },
            )
            .optional()?;
        let Some((seq, content_hex, prev_hex, chain_hex, payload)) = record else {
            return Ok(None);
        };
        let (recomputed_content_hash, recomputed_chain_hash) = Self::verify_row_content_hash(
            seq,
            lookup_key,
            &content_hex,
            &prev_hex,
            &chain_hex,
            &payload,
        )?;
        let indexed = match indexed {
            Some(indexed) => indexed,
            None => {
                // Caso outro handle tenha inserido o registro entre `ensure_fresh_state` e
                // `query_row`, revalida via `PRAGMA data_version`; se ainda não constar no
                // índice após refresh, falha fechado com `IntegrityViolation`.
                locked
                    .ensure_fresh_state(&self.full_scan_count)?
                    .lookup_leaf(lookup_key)
                    .ok_or_else(|| EvidenceStoreError::IntegrityViolation {
                        seq,
                        reason: format!(
                            "record {lookup_key} present in sqlite but missing from refreshed incremental index"
                        ),
                    })?
            }
        };
        Self::verify_indexed_leaf(seq, indexed, recomputed_content_hash, recomputed_chain_hash)?;
        Ok(Some(payload))
    }

    /// Gera uma prova de inclusão `AKG-MMR-v2` (de `arkhe-jules-wormgraph`) em `O(log N)`
    /// para o registro endereçado por `lookup_key` usando o estado incremental validado em
    /// memória, sem varredura de tabela nem recálculo de payloads.
    pub fn generate_inclusion_proof(
        &self,
        lookup_key: &ContentHash,
    ) -> Result<Option<(ContentHash, InclusionProof, ContentHash)>, EvidenceStoreError> {
        let mut locked = self
            .inner
            .lock()
            .map_err(|_| EvidenceStoreError::LockPoisoned)?;
        let incremental = locked.ensure_fresh_state(&self.full_scan_count)?;
        let Some(indexed) = incremental.lookup_leaf(lookup_key) else {
            return Ok(None);
        };
        let proof = incremental
            .mmr()
            .generate_proof(indexed.leaf_index)
            .map_err(|err| EvidenceStoreError::Mmr(err.to_string()))?;
        Ok(Some((
            indexed.chain_hash,
            proof,
            incremental.head().mmr_root,
        )))
    }

    fn query_data_version(conn: &Connection) -> Result<i64, EvidenceStoreError> {
        Ok(conn.pragma_query_value(None, "data_version", |row| row.get(0))?)
    }

    fn verify_indexed_leaf(
        seq: i64,
        indexed: IndexedEvidenceLeaf,
        recomputed_content_hash: ContentHash,
        recomputed_chain_hash: ContentHash,
    ) -> Result<(), EvidenceStoreError> {
        if indexed.content_hash != recomputed_content_hash {
            return Err(EvidenceStoreError::IntegrityViolation {
                seq,
                reason: format!(
                    "incremental content_hash mismatch: expected {}, recomputed {recomputed_content_hash}",
                    indexed.content_hash
                ),
            });
        }
        if indexed.chain_hash != recomputed_chain_hash {
            return Err(EvidenceStoreError::IntegrityViolation {
                seq,
                reason: format!(
                    "incremental chain_hash mismatch: expected {}, recomputed {recomputed_chain_hash}",
                    indexed.chain_hash
                ),
            });
        }
        Ok(())
    }

    fn verify_row_content_hash(
        seq: i64,
        lookup_key: &ContentHash,
        stored_content_hex: &str,
        stored_prev_hex: &str,
        stored_chain_hex: &str,
        payload: &[u8],
    ) -> Result<(ContentHash, ContentHash), EvidenceStoreError> {
        let stored_content_hash = parse_hash(stored_content_hex, "content_hash")?;
        let stored_prev_chain = parse_hash(stored_prev_hex, "prev_chain_hash")?;
        let stored_chain_hash = parse_hash(stored_chain_hex, "chain_hash")?;

        let recomputed_content_hash = compute_evidence_content_hash(payload);
        if recomputed_content_hash != stored_content_hash {
            return Err(EvidenceStoreError::IntegrityViolation {
                seq,
                reason: format!(
                    "content_hash mismatch: expected {recomputed_content_hash}, stored {stored_content_hash}"
                ),
            });
        }

        let recomputed_chain_hash =
            compute_evidence_chain_hash(&stored_prev_chain, lookup_key, &recomputed_content_hash);
        if recomputed_chain_hash != stored_chain_hash {
            return Err(EvidenceStoreError::IntegrityViolation {
                seq,
                reason: format!(
                    "chain_hash mismatch: expected {recomputed_chain_hash}, stored {stored_chain_hash}"
                ),
            });
        }

        Ok((recomputed_content_hash, recomputed_chain_hash))
    }

    fn verify_chain_and_build_mmr(
        conn: &Connection,
        full_scan_count: &AtomicU64,
    ) -> Result<EvidenceIncrementalState, EvidenceStoreError> {
        LockedEvidenceStore::record_full_scan_counter(full_scan_count);
        let mut stmt = conn.prepare(
            "SELECT seq, lookup_key, content_hash, prev_chain_hash, chain_hash, mmr_root, payload \
             FROM evidence_records ORDER BY seq ASC",
        )?;
        let mut rows = stmt.query([])?;
        let mut mmr = Mmr::new();
        let mut leaf_index_by_key = HashMap::new();
        let mut prev_chain = ContentHash::ZERO;
        let mut count = 0usize;

        while let Some(row) = rows.next()? {
            let seq: i64 = row.get(0)?;
            let lookup_key = parse_hash(&row.get::<_, String>(1)?, "lookup_key")?;
            let stored_content_hash = parse_hash(&row.get::<_, String>(2)?, "content_hash")?;
            let stored_prev_chain = parse_hash(&row.get::<_, String>(3)?, "prev_chain_hash")?;
            let stored_chain_hash = parse_hash(&row.get::<_, String>(4)?, "chain_hash")?;
            let stored_mmr_root = parse_hash(&row.get::<_, String>(5)?, "mmr_root")?;
            let payload: Vec<u8> = row.get(6)?;

            let recomputed_content_hash = compute_evidence_content_hash(&payload);
            if recomputed_content_hash != stored_content_hash {
                return Err(EvidenceStoreError::IntegrityViolation {
                    seq,
                    reason: format!(
                        "content_hash mismatch: expected {recomputed_content_hash}, stored {stored_content_hash}"
                    ),
                });
            }
            if stored_prev_chain != prev_chain {
                return Err(EvidenceStoreError::IntegrityViolation {
                    seq,
                    reason: format!(
                        "prev_chain_hash mismatch: expected {prev_chain}, stored {stored_prev_chain}"
                    ),
                });
            }
            let recomputed_chain_hash =
                compute_evidence_chain_hash(&prev_chain, &lookup_key, &recomputed_content_hash);
            if recomputed_chain_hash != stored_chain_hash {
                return Err(EvidenceStoreError::IntegrityViolation {
                    seq,
                    reason: format!(
                        "chain_hash mismatch: expected {recomputed_chain_hash}, stored {stored_chain_hash}"
                    ),
                });
            }
            let recomputed_mmr_root = mmr.append(recomputed_chain_hash);
            if recomputed_mmr_root != stored_mmr_root {
                return Err(EvidenceStoreError::IntegrityViolation {
                    seq,
                    reason: format!(
                        "mmr_root mismatch: expected {recomputed_mmr_root}, stored {stored_mmr_root}"
                    ),
                });
            }

            leaf_index_by_key.insert(
                lookup_key,
                IndexedEvidenceLeaf {
                    leaf_index: count,
                    content_hash: recomputed_content_hash,
                    chain_hash: recomputed_chain_hash,
                },
            );
            prev_chain = recomputed_chain_hash;
            count += 1;
        }

        let head = EvidenceChainHead {
            count,
            chain_hash: prev_chain,
            mmr_root: mmr.root(),
        };
        Ok(EvidenceIncrementalState::from_verified_parts(
            head,
            mmr,
            leaf_index_by_key,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_db(label: &str) -> PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "arkhe-jules-evidence-{label}-{}-{id}.db",
            std::process::id()
        ))
    }

    fn cleanup(path: &Path) {
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(format!("{}-wal", path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", path.display()));
    }

    #[test]
    fn content_addressed_store_persists_hash_chain_and_wormgraph_mmr_across_reopen() {
        let path = temp_db("persist-mmr");
        cleanup(&path);

        let key1 = ContentHash::hash(b"ev-key-1");
        let key2 = ContentHash::hash(b"ev-key-2");
        let payload1 = br#"{"kind":"approval","op":"1"}"#;
        let payload2 = br#"{"kind":"verification","op":"1"}"#;

        let (r1, r2) = {
            let store = ContentAddressedEvidenceStore::open(&path).unwrap();
            let r1 = store.put_raw(key1, payload1).unwrap();
            assert_eq!(r1.prev_chain_hash, ContentHash::ZERO);
            // Idempotent re-insert returns the same receipt.
            let r1_again = store.put_raw(key1, payload1).unwrap();
            assert_eq!(r1_again, r1);
            // Conflicting payload under same key fails closed.
            assert!(matches!(
                store.put_raw(key1, b"conflicting-payload"),
                Err(EvidenceStoreError::ContentConflict { .. })
            ));
            let r2 = store.put_raw(key2, payload2).unwrap();
            assert_eq!(r2.prev_chain_hash, r1.chain_hash);
            assert_ne!(r2.mmr_root, r1.mmr_root);
            (r1, r2)
        };

        // Reopen and verify persistence + wormgraph MMR inclusion proof.
        let reopened = ContentAddressedEvidenceStore::open(&path).unwrap();
        let head = reopened.verify_integrity().unwrap();
        assert_eq!(head.count, 2);
        assert_eq!(head.chain_hash, r2.chain_hash);
        assert_eq!(head.mmr_root, r2.mmr_root);
        assert_eq!(
            reopened.get_raw(&key1).unwrap().as_deref(),
            Some(&payload1[..])
        );
        assert_eq!(
            reopened.get_raw(&key2).unwrap().as_deref(),
            Some(&payload2[..])
        );

        let (leaf, proof, root) = reopened.generate_inclusion_proof(&key1).unwrap().unwrap();
        assert_eq!(leaf, r1.chain_hash);
        assert_eq!(root, r2.mmr_root);
        assert!(Mmr::verify_proof(&leaf, &proof, &root));

        cleanup(&path);
    }

    #[test]
    fn content_addressed_store_fails_closed_on_tampered_sqlite_payload() {
        let path = temp_db("tamper");
        cleanup(&path);

        let key1 = ContentHash::hash(b"tamper-key-1");
        let store = ContentAddressedEvidenceStore::open(&path).unwrap();
        store.put_raw(key1, b"authentic-evidence").unwrap();

        // Direct SQLite UPDATE is blocked by append-only trigger.
        let raw_conn = Connection::open(&path).unwrap();
        assert!(raw_conn
            .execute(
                "UPDATE evidence_records SET payload = ?1 WHERE lookup_key = ?2",
                params![b"tampered".as_slice(), key1.to_hex()],
            )
            .is_err());

        // Even if an attacker drops the trigger and mutates the row, both live reads and reopen fail closed.
        raw_conn
            .execute_batch("DROP TRIGGER evidence_records_no_update;")
            .unwrap();
        raw_conn
            .execute(
                "UPDATE evidence_records SET payload = ?1 WHERE lookup_key = ?2",
                params![b"tampered".as_slice(), key1.to_hex()],
            )
            .unwrap();
        drop(raw_conn);

        assert!(matches!(
            store.get_raw(&key1),
            Err(EvidenceStoreError::IntegrityViolation { .. })
        ));
        assert!(matches!(
            ContentAddressedEvidenceStore::open(&path),
            Err(EvidenceStoreError::IntegrityViolation { .. })
        ));

        cleanup(&path);
    }

    #[test]
    fn content_addressed_store_rolls_back_incremental_state_safely_on_sqlite_failure() {
        let path = temp_db("sqlite-rollback");
        cleanup(&path);

        let key1 = ContentHash::hash(b"rollback-key-1");
        let key2 = ContentHash::hash(b"rollback-key-2");
        let key3 = ContentHash::hash(b"rollback-key-3-abort");
        let key4 = ContentHash::hash(b"rollback-key-4-recover");

        let store = ContentAddressedEvidenceStore::open(&path).unwrap();
        assert_eq!(store.full_scan_count(), 1);
        assert_eq!(
            store.verification_mode(),
            EvidenceVerificationMode::IncrementalValidated
        );

        let _r1 = store.put_raw(key1, b"payload-1").unwrap();
        let r2 = store.put_raw(key2, b"payload-2").unwrap();
        assert_eq!(store.full_scan_count(), 1);

        // Injeta um trigger temporário para forçar erro SQLite durante o INSERT de `key3`.
        let raw_conn = Connection::open(&path).unwrap();
        raw_conn
            .execute_batch(&format!(
                "CREATE TRIGGER inject_abort_key3 BEFORE INSERT ON evidence_records \
                 WHEN NEW.lookup_key = '{}' \
                 BEGIN SELECT RAISE(ABORT, 'injected sqlite failure'); END;",
                key3.to_hex()
            ))
            .unwrap();

        assert!(matches!(
            store.put_raw(key3, b"payload-3-aborted"),
            Err(EvidenceStoreError::Sqlite(_))
        ));

        // Remove o trigger e valida que o estado incremental foi invalidado e reconstruído
        // sem incorporar a folha abortada `key3`.
        raw_conn
            .execute_batch("DROP TRIGGER inject_abort_key3;")
            .unwrap();
        drop(raw_conn);

        let r4 = store.put_raw(key4, b"payload-4-recovered").unwrap();
        // 1 (open) + 1 (refresh após CREATE TRIGGER externo em put_raw(key3)) +
        // 1 (reconstrução após rollback SQLite/DROP TRIGGER em put_raw(key4)).
        assert_eq!(store.full_scan_count(), 3);
        assert_eq!(r4.prev_chain_hash, r2.chain_hash);
        assert_eq!(store.get_raw(&key3).unwrap(), None);
        assert_eq!(
            store.get_raw(&key4).unwrap().as_deref(),
            Some(b"payload-4-recovered".as_slice())
        );

        let (leaf4, proof4, root4) = store.generate_inclusion_proof(&key4).unwrap().unwrap();
        assert_eq!(leaf4, r4.chain_hash);
        assert_eq!(root4, r4.mmr_root);
        assert!(Mmr::verify_proof(&leaf4, &proof4, &root4));
        assert_eq!(store.full_scan_count(), 3);

        // Reabertura independente confirma integridade completa da cadeia e do MMR.
        let reopened = ContentAddressedEvidenceStore::open(&path).unwrap();
        let head = reopened.verify_integrity().unwrap();
        assert_eq!(head.count, 3);
        assert_eq!(head.chain_hash, r4.chain_hash);
        assert_eq!(head.mmr_root, r4.mmr_root);

        cleanup(&path);
    }

    #[test]
    fn hot_paths_decouple_full_payload_scan_while_preserving_point_and_full_verification() {
        let path = temp_db("decouple-hot-paths");
        cleanup(&path);

        assert_eq!(
            ContentAddressedEvidenceStore::GET_RAW_VERIFICATION_POLICY,
            EvidenceVerificationPolicy::PointLookupContentHash
        );
        assert_eq!(
            ContentAddressedEvidenceStore::HOT_PATH_MMR_VERIFICATION_POLICY,
            EvidenceVerificationPolicy::LightweightMetadataMmr
        );

        let key1 = ContentHash::hash(b"hot-path-key-1");
        let key2 = ContentHash::hash(b"hot-path-key-2");
        let key3 = ContentHash::hash(b"hot-path-key-3");
        let payload1 = b"payload-1-original";
        let payload2 = b"payload-2-intact";
        let payload3 = b"payload-3-appended";

        let store = ContentAddressedEvidenceStore::open(&path).unwrap();
        assert_eq!(store.full_scan_count(), 1);
        let r1 = store.put_raw(key1, payload1).unwrap();
        let r2 = store.put_raw(key2, payload2).unwrap();
        assert_eq!(r2.prev_chain_hash, r1.chain_hash);

        // No caminho quente single-handle, `get_raw`, `put_raw` e `generate_inclusion_proof`
        // operam em O(1)/O(log N) sem reexecutar varredura completa.
        assert_eq!(
            store.get_raw(&key2).unwrap().as_deref(),
            Some(&payload2[..])
        );
        let r3 = store.put_raw(key3, payload3).unwrap();
        assert_eq!(r3.prev_chain_hash, r2.chain_hash);
        let (leaf, proof, root) = store.generate_inclusion_proof(&key3).unwrap().unwrap();
        assert_eq!(leaf, r3.chain_hash);
        assert_eq!(root, r3.mmr_root);
        assert!(Mmr::verify_proof(&leaf, &proof, &root));
        assert_eq!(store.full_scan_count(), 1);

        // Corrompe o blob `payload` da linha 1 diretamente no SQLite por outra conexão:
        // `PRAGMA data_version` sinaliza o commit externo e toda operação falha fechado.
        let raw_conn = Connection::open(&path).unwrap();
        raw_conn
            .execute_batch("DROP TRIGGER evidence_records_no_update;")
            .unwrap();
        raw_conn
            .execute(
                "UPDATE evidence_records SET payload = ?1 WHERE lookup_key = ?2",
                params![b"payload-1-tampered".as_slice(), key1.to_hex()],
            )
            .unwrap();
        drop(raw_conn);

        assert!(matches!(
            store.get_raw(&key1),
            Err(EvidenceStoreError::IntegrityViolation { seq, .. }) if seq == r1.seq
        ));
        assert!(matches!(
            store.get_raw(&key2),
            Err(EvidenceStoreError::IntegrityViolation { seq, .. }) if seq == r1.seq
        ));
        assert!(matches!(
            store.put_raw(key1, payload1),
            Err(EvidenceStoreError::IntegrityViolation { seq, .. }) if seq == r1.seq
        ));
        assert!(matches!(
            store.generate_inclusion_proof(&key3),
            Err(EvidenceStoreError::IntegrityViolation { seq, .. }) if seq == r1.seq
        ));

        // Auditoria completa (`verify_integrity` e `open`) continua falhando fechado.
        assert!(matches!(
            store.verify_integrity(),
            Err(EvidenceStoreError::IntegrityViolation { seq, .. }) if seq == r1.seq
        ));
        assert!(matches!(
            ContentAddressedEvidenceStore::open(&path),
            Err(EvidenceStoreError::IntegrityViolation { seq, .. }) if seq == r1.seq
        ));

        cleanup(&path);
    }

    #[test]
    fn idempotent_put_raw_fails_closed_even_when_payload_tampered_without_data_version_change() {
        let path = temp_db("idempotent-same-conn-tamper");
        cleanup(&path);

        let key1 = ContentHash::hash(b"same-conn-tamper-key-1");
        let payload1 = b"authentic-idempotent-payload";
        let store = ContentAddressedEvidenceStore::open(&path).unwrap();
        let r1 = store.put_raw(key1, payload1).unwrap();
        assert_eq!(store.full_scan_count(), 1);

        // Adultera o payload na mesma conexão do store (PRAGMA data_version não muda) para
        // exercitar diretamente a validação fail-closed no ramo idempotente de `put_raw`.
        {
            let locked = store.inner.lock().unwrap();
            locked
                .conn
                .execute_batch("DROP TRIGGER evidence_records_no_update;")
                .unwrap();
            locked
                .conn
                .execute(
                    "UPDATE evidence_records SET payload = ?1 WHERE lookup_key = ?2",
                    params![b"tampered-same-conn".as_slice(), key1.to_hex()],
                )
                .unwrap();
        }

        assert!(matches!(
            store.put_raw(key1, payload1),
            Err(EvidenceStoreError::IntegrityViolation { seq, .. }) if seq == r1.seq
        ));
        assert_eq!(store.full_scan_count(), 1);

        cleanup(&path);
    }
}
