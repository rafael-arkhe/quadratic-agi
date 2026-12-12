use arkhe_core::{hash_blake3, hash_domain, Digest32};
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use thiserror::Error;

const AUDIT_LEDGER_DOMAIN: &str = "ARKHE:GOVERNANCE:AUDIT_LEDGER:v1";

#[derive(Error, Debug)]
pub enum LedgerError {
    #[error("Erro de E/S no ledger de auditoria: {0}")]
    Io(#[from] std::io::Error),
    #[error("Erro de serialização no ledger de auditoria: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("Integridade da cadeia de hashes violada na entrada {sequence}: {reason}")]
    ChainIntegrityViolation { sequence: u64, reason: String },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditEventType {
    GateDecision,
    Rollback,
    ProposalSubmitted,
    BftVoteCast,
    HumanQuorumSignature,
    HumanQuorumCertified,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLedgerEntry {
    pub sequence: u64,
    pub timestamp_unix: u64,
    pub event_type: AuditEventType,
    pub runtime_id: String,
    pub payload_hash: String,
    pub payload: serde_json::Value,
    pub previous_hash: String,
    pub entry_hash: String,
}

/// Canonical lexicographically-ordered payload hashed for each ledger entry.
#[derive(Serialize)]
struct CanonicalEntryHashPayload<'a> {
    event_type: &'a AuditEventType,
    payload_hash: &'a str,
    previous_hash: &'a str,
    runtime_id: &'a str,
    sequence: u64,
    timestamp_unix: u64,
}

impl AuditLedgerEntry {
    pub fn compute_entry_hash(&self) -> Result<Digest32, LedgerError> {
        let canonical = CanonicalEntryHashPayload {
            event_type: &self.event_type,
            payload_hash: &self.payload_hash,
            previous_hash: &self.previous_hash,
            runtime_id: &self.runtime_id,
            sequence: self.sequence,
            timestamp_unix: self.timestamp_unix,
        };
        let bytes = serde_json::to_vec(&canonical)?;
        Ok(hash_domain(AUDIT_LEDGER_DOMAIN, &bytes))
    }
}

/// Append-only hash-chained audit ledger with optional durable NDJSON file backing.
pub struct AuditLedger {
    entries: Vec<AuditLedgerEntry>,
    head_hash: Digest32,
    path: Option<PathBuf>,
}

impl Default for AuditLedger {
    fn default() -> Self {
        Self::in_memory()
    }
}

impl AuditLedger {
    pub fn in_memory() -> Self {
        Self {
            entries: Vec::new(),
            head_hash: Digest32::ZERO,
            path: None,
        }
    }

    /// Opens or creates a persistent append-only NDJSON audit ledger file and
    /// verifies the hash chain of any existing entries on startup.
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self, LedgerError> {
        let path_buf = path.as_ref().to_path_buf();
        let mut ledger = Self {
            entries: Vec::new(),
            head_hash: Digest32::ZERO,
            path: Some(path_buf.clone()),
        };

        if path_buf.exists() {
            let file = File::open(&path_buf)?;
            let reader = BufReader::new(file);
            for line in reader.lines() {
                let line = line?;
                if line.trim().is_empty() {
                    continue;
                }
                let entry: AuditLedgerEntry = serde_json::from_str(&line)?;
                ledger.entries.push(entry);
            }
            ledger.verify_chain()?;
            if let Some(last) = ledger.entries.last() {
                ledger.head_hash = Digest32::from_hex(&last.entry_hash).map_err(|e| {
                    LedgerError::ChainIntegrityViolation {
                        sequence: last.sequence,
                        reason: e.to_string(),
                    }
                })?;
            }
        }

        Ok(ledger)
    }

    pub fn head_hash(&self) -> Digest32 {
        self.head_hash
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn entries(&self) -> &[AuditLedgerEntry] {
        &self.entries
    }

    /// Appends a new event to the hash-chained ledger and flushes to disk if persistent.
    pub fn append(
        &mut self,
        event_type: AuditEventType,
        runtime_id: impl Into<String>,
        payload: serde_json::Value,
        timestamp_unix: u64,
    ) -> Result<AuditLedgerEntry, LedgerError> {
        let sequence = (self.entries.len() as u64) + 1;
        let runtime_id = runtime_id.into();
        let payload_bytes = serde_json::to_vec(&payload)?;
        let payload_hash = hash_blake3(&payload_bytes).to_hex();
        let previous_hash = self.head_hash.to_hex();

        let mut entry = AuditLedgerEntry {
            sequence,
            timestamp_unix,
            event_type,
            runtime_id,
            payload_hash,
            payload,
            previous_hash,
            entry_hash: String::new(),
        };
        let entry_digest = entry.compute_entry_hash()?;
        entry.entry_hash = entry_digest.to_hex();

        if let Some(path) = &self.path {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            let mut file = OpenOptions::new().create(true).append(true).open(path)?;
            let serialized = serde_json::to_string(&entry)?;
            writeln!(file, "{serialized}")?;
            file.sync_data()?;
        }

        self.head_hash = entry_digest;
        self.entries.push(entry.clone());
        Ok(entry)
    }

    /// Recomputes and verifies every entry's payload hash, previous_hash link, and entry_hash.
    pub fn verify_chain(&self) -> Result<(), LedgerError> {
        let mut expected_prev = Digest32::ZERO.to_hex();
        for (idx, entry) in self.entries.iter().enumerate() {
            let expected_seq = (idx as u64) + 1;
            if entry.sequence != expected_seq {
                return Err(LedgerError::ChainIntegrityViolation {
                    sequence: entry.sequence,
                    reason: format!(
                        "sequência esperada {expected_seq}, obtida {}",
                        entry.sequence
                    ),
                });
            }
            if entry.previous_hash != expected_prev {
                return Err(LedgerError::ChainIntegrityViolation {
                    sequence: entry.sequence,
                    reason: "divergência em previous_hash".to_string(),
                });
            }
            let computed_payload_hash = hash_blake3(&serde_json::to_vec(&entry.payload)?).to_hex();
            if entry.payload_hash != computed_payload_hash {
                return Err(LedgerError::ChainIntegrityViolation {
                    sequence: entry.sequence,
                    reason: "divergência em payload_hash".to_string(),
                });
            }
            let computed_entry_hash = entry.compute_entry_hash()?.to_hex();
            if entry.entry_hash != computed_entry_hash {
                return Err(LedgerError::ChainIntegrityViolation {
                    sequence: entry.sequence,
                    reason: "divergência em entry_hash".to_string(),
                });
            }
            expected_prev = entry.entry_hash.clone();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_ledger_append_and_verify_chain() {
        let mut ledger = AuditLedger::in_memory();
        let e1 = ledger
            .append(
                AuditEventType::GateDecision,
                "quadratic-agi",
                json!({"allowed": true}),
                1_770_000_001,
            )
            .unwrap();
        let e2 = ledger
            .append(
                AuditEventType::Rollback,
                "quadratic-agi",
                json!({"checkpoint_id": "cp_0"}),
                1_770_000_002,
            )
            .unwrap();

        assert_eq!(e1.sequence, 1);
        assert_eq!(e1.previous_hash, Digest32::ZERO.to_hex());
        assert_eq!(e2.sequence, 2);
        assert_eq!(e2.previous_hash, e1.entry_hash);
        assert!(ledger.verify_chain().is_ok());

        // Tampering must be detected
        ledger.entries[0].payload = json!({"allowed": false});
        assert!(ledger.verify_chain().is_err());
    }

    #[test]
    fn test_ledger_persistence_roundtrip() {
        let tmp_path = std::env::temp_dir().join(format!(
            "arkhe_governance_ledger_test_{}.ndjson",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&tmp_path);

        {
            let mut ledger = AuditLedger::open(&tmp_path).unwrap();
            ledger
                .append(
                    AuditEventType::GateDecision,
                    "hyperspace-node",
                    json!({"action": "continue"}),
                    1_770_000_010,
                )
                .unwrap();
            ledger
                .append(
                    AuditEventType::HumanQuorumSignature,
                    "operator-1",
                    json!({"approved": true}),
                    1_770_000_011,
                )
                .unwrap();
        }

        let reloaded = AuditLedger::open(&tmp_path).unwrap();
        assert_eq!(reloaded.len(), 2);
        assert!(reloaded.verify_chain().is_ok());

        let _ = std::fs::remove_file(&tmp_path);
    }
}
