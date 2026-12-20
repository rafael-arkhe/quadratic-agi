use arkhe_jules_core::ContentHash;
use arkhe_jules_wormgraph::{InclusionProof, Mmr};
use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use std::path::{Path, PathBuf};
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
    /// Reconstrução leve de metadados (`put_raw` e `generate_inclusion_proof`):
    /// consulta apenas `(seq, lookup_key, chain_hash)` ordenados por `seq ASC`,
    /// sem carregar nem re-hashar blobs `payload` de todas as linhas.
    LightweightMetadataMmr,
}

struct LightweightMmrIndex {
    head: EvidenceChainHead,
    mmr: Mmr,
    target_leaf: Option<(usize, ContentHash)>,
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
    conn: Mutex<Connection>,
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

        let store = Self {
            path,
            conn: Mutex::new(conn),
        };
        store.verify_integrity()?;
        Ok(store)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Retorna o modo numérico `PRAGMA synchronous` configurado na conexão SQLite
    /// (`0` = OFF, `1` = NORMAL, `2` = FULL, `3` = EXTRA).
    pub fn synchronous_mode(&self) -> Result<i64, EvidenceStoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| EvidenceStoreError::LockPoisoned)?;
        let mode: i64 = conn.pragma_query_value(None, "synchronous", |row| row.get(0))?;
        Ok(mode)
    }

    /// Recomputes and verifies content hashes, hash-chain links, and `arkhe-jules-wormgraph::Mmr`
    /// roots across all persisted records. Fails closed on any mismatch.
    pub fn verify_integrity(&self) -> Result<EvidenceChainHead, EvidenceStoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| EvidenceStoreError::LockPoisoned)?;
        let (head, _) = Self::verify_chain_and_build_mmr(&conn)?;
        Ok(head)
    }

    /// Persiste bytes canônicos de evidência endereçados por `lookup_key`, estendendo a cadeia
    /// criptográfica de hashes e o `arkhe-jules-wormgraph::Mmr` atomicamente em uma transação
    /// `IMMEDIATE` usando metadados leves (`seq, lookup_key, chain_hash`) sem recarregar nem
    /// re-hashar blobs `payload` existentes.
    ///
    /// Reinserir o mesmo `(lookup_key, payload)` é idempotente em `O(1)` e retorna o recibo
    /// existente; reinserir payload distinto sob uma `lookup_key` existente falha fechado com
    /// `EvidenceStoreError::ContentConflict`.
    pub fn put_raw(
        &self,
        lookup_key: ContentHash,
        payload: &[u8],
    ) -> Result<EvidenceReceipt, EvidenceStoreError> {
        let content_hash = compute_evidence_content_hash(payload);
        let lookup_key_hex = lookup_key.to_hex();
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| EvidenceStoreError::LockPoisoned)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        if let Some((seq, stored_content_hex, prev_hex, chain_hex, mmr_hex)) = tx
            .query_row(
                "SELECT seq, content_hash, prev_chain_hash, chain_hash, mmr_root \
                 FROM evidence_records WHERE lookup_key = ?1",
                params![&lookup_key_hex],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                    ))
                },
            )
            .optional()?
        {
            let existing_content_hash = parse_hash(&stored_content_hex, "content_hash")?;
            if existing_content_hash != content_hash {
                return Err(EvidenceStoreError::ContentConflict {
                    lookup_key,
                    existing_content_hash,
                    new_content_hash: content_hash,
                });
            }
            let receipt = EvidenceReceipt {
                seq,
                lookup_key,
                content_hash: existing_content_hash,
                prev_chain_hash: parse_hash(&prev_hex, "prev_chain_hash")?,
                chain_hash: parse_hash(&chain_hex, "chain_hash")?,
                mmr_root: parse_hash(&mmr_hex, "mmr_root")?,
            };
            tx.commit()?;
            return Ok(receipt);
        }

        let LightweightMmrIndex { head, mut mmr, .. } = Self::rebuild_mmr_from_metadata(&tx, None)?;

        let prev_chain_hash = head.chain_hash;
        let chain_hash = compute_evidence_chain_hash(&prev_chain_hash, &lookup_key, &content_hash);
        let mmr_root = mmr.append(chain_hash);
        let recorded_at = Utc::now().timestamp();

        tx.execute(
            "INSERT INTO evidence_records \
             (lookup_key, content_hash, prev_chain_hash, chain_hash, mmr_root, payload, recorded_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                lookup_key_hex,
                content_hash.to_hex(),
                prev_chain_hash.to_hex(),
                chain_hash.to_hex(),
                mmr_root.to_hex(),
                payload,
                recorded_at,
            ],
        )?;
        let seq = tx.last_insert_rowid();
        tx.commit()?;

        Ok(EvidenceReceipt {
            seq,
            lookup_key,
            content_hash,
            prev_chain_hash,
            chain_hash,
            mmr_root,
        })
    }

    /// Lê bytes canônicos de evidência para `lookup_key` via consulta indexada `O(1)`
    /// (`WHERE lookup_key = ?1`), validando pontualmente `content_hash` e `chain_hash` da
    /// linha retornada sem varrer os demais payloads.
    ///
    /// Para verificação completa de todos os payloads históricos, utilize
    /// [`Self::verify_integrity`] (executado automaticamente em [`Self::open`]).
    pub fn get_raw(&self, lookup_key: &ContentHash) -> Result<Option<Vec<u8>>, EvidenceStoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| EvidenceStoreError::LockPoisoned)?;
        let record: Option<(i64, String, String, String, Vec<u8>)> = conn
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
        match record {
            Some((seq, content_hex, prev_hex, chain_hex, payload)) => {
                Self::verify_row_content_hash(
                    seq,
                    lookup_key,
                    &content_hex,
                    &prev_hex,
                    &chain_hex,
                    &payload,
                )?;
                Ok(Some(payload))
            }
            None => Ok(None),
        }
    }

    /// Gera uma prova de inclusão `AKG-MMR-v2` (de `arkhe-jules-wormgraph`) para o registro
    /// endereçado por `lookup_key`, em passagem única sobre metadados leves
    /// (`seq, lookup_key, chain_hash`) sem carregar nem re-hashar blobs `payload`.
    pub fn generate_inclusion_proof(
        &self,
        lookup_key: &ContentHash,
    ) -> Result<Option<(ContentHash, InclusionProof, ContentHash)>, EvidenceStoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| EvidenceStoreError::LockPoisoned)?;
        let LightweightMmrIndex {
            head,
            mmr,
            target_leaf,
        } = Self::rebuild_mmr_from_metadata(&conn, Some(lookup_key))?;
        let Some((idx, chain_hash)) = target_leaf else {
            return Ok(None);
        };
        let proof = mmr
            .generate_proof(idx)
            .map_err(|err| EvidenceStoreError::Mmr(err.to_string()))?;
        Ok(Some((chain_hash, proof, head.mmr_root)))
    }

    fn verify_row_content_hash(
        seq: i64,
        lookup_key: &ContentHash,
        stored_content_hex: &str,
        stored_prev_hex: &str,
        stored_chain_hex: &str,
        payload: &[u8],
    ) -> Result<(), EvidenceStoreError> {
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

        Ok(())
    }

    fn rebuild_mmr_from_metadata(
        conn: &Connection,
        target_lookup_key: Option<&ContentHash>,
    ) -> Result<LightweightMmrIndex, EvidenceStoreError> {
        let target_hex = target_lookup_key.map(ContentHash::to_hex);
        let mut stmt = conn
            .prepare("SELECT seq, lookup_key, chain_hash FROM evidence_records ORDER BY seq ASC")?;
        let mut rows = stmt.query([])?;
        let mut mmr = Mmr::new();
        let mut last_chain_hash = ContentHash::ZERO;
        let mut count = 0usize;
        let mut target_leaf = None;

        while let Some(row) = rows.next()? {
            let _seq: i64 = row.get(0)?;
            let row_key: String = row.get(1)?;
            let chain_hash = parse_hash(&row.get::<_, String>(2)?, "chain_hash")?;

            let _ = mmr.append(chain_hash);
            if target_leaf.is_none() && target_hex.as_deref() == Some(row_key.as_str()) {
                target_leaf = Some((count, chain_hash));
            }

            last_chain_hash = chain_hash;
            count += 1;
        }

        let head = EvidenceChainHead {
            count,
            chain_hash: last_chain_hash,
            mmr_root: mmr.root(),
        };
        Ok(LightweightMmrIndex {
            head,
            mmr,
            target_leaf,
        })
    }

    fn verify_chain_and_build_mmr(
        conn: &Connection,
    ) -> Result<(EvidenceChainHead, Mmr), EvidenceStoreError> {
        let mut stmt = conn.prepare(
            "SELECT seq, lookup_key, content_hash, prev_chain_hash, chain_hash, mmr_root, payload \
             FROM evidence_records ORDER BY seq ASC",
        )?;
        let mut rows = stmt.query([])?;
        let mut mmr = Mmr::new();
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

            prev_chain = recomputed_chain_hash;
            count += 1;
        }

        let head = EvidenceChainHead {
            count,
            chain_hash: prev_chain,
            mmr_root: mmr.root(),
        };
        Ok((head, mmr))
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
        let r1 = store.put_raw(key1, payload1).unwrap();
        let r2 = store.put_raw(key2, payload2).unwrap();
        assert_eq!(r2.prev_chain_hash, r1.chain_hash);

        // Corrompe apenas o blob `payload` da linha 1 diretamente no SQLite.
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

        // `get_raw` faz validação pontual O(1): lê `key2` intacta sem varrer `key1`,
        // mas falha fechado ao consultar `key1`.
        assert_eq!(
            store.get_raw(&key2).unwrap().as_deref(),
            Some(&payload2[..])
        );
        assert!(matches!(
            store.get_raw(&key1),
            Err(EvidenceStoreError::IntegrityViolation { seq, .. }) if seq == r1.seq
        ));

        // `put_raw` e `generate_inclusion_proof` usam metadados leves (sem re-hashar payloads).
        let r3 = store.put_raw(key3, payload3).unwrap();
        assert_eq!(r3.prev_chain_hash, r2.chain_hash);
        let (leaf, proof, root) = store.generate_inclusion_proof(&key3).unwrap().unwrap();
        assert_eq!(leaf, r3.chain_hash);
        assert_eq!(root, r3.mmr_root);
        assert!(Mmr::verify_proof(&leaf, &proof, &root));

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
}
