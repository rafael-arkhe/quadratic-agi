use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Error, Debug, PartialEq, Eq)]
pub enum ReplayError {
    #[error("ataque de repetição detectado: event_id já verificado ({0})")]
    DuplicateEventId(String),
    #[error("ataque de repetição detectado: final_accumulator_hash já registrado ({0})")]
    DuplicateAccumulatorCheckpoint(String),
    #[error(
        "marca d'água temporal não monotônica para publicador {publisher}: created_at ({created_at}) <= watermark ({watermark})"
    )]
    StaleTimestampWatermark {
        publisher: String,
        created_at: u64,
        watermark: u64,
    },
    #[error("falha de persistência do cache de repetição: {0}")]
    Persistence(String),
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct PersistedReplayState {
    verified_event_ids: BTreeSet<String>,
    final_accumulator_hashes: BTreeSet<String>,
    publisher_watermarks: BTreeMap<String, u64>,
}

/// Crash-safe persistent replay protection store backed by atomic temp-file + rename.
///
/// Tracks verified NIP-01 event IDs, `final_accumulator_hash` checkpoints, and strictly
/// monotonic `created_at` watermarks per publisher pubkey across gateway restarts.
pub struct PersistentReplayStore {
    path: PathBuf,
    state: PersistedReplayState,
}

impl PersistentReplayStore {
    /// Opens an existing replay store from `path`, or initializes an empty store if absent.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ReplayError> {
        let path = path.as_ref().to_path_buf();
        if path.exists() {
            let raw =
                fs::read_to_string(&path).map_err(|e| ReplayError::Persistence(e.to_string()))?;
            let state: PersistedReplayState =
                serde_json::from_str(&raw).map_err(|e| ReplayError::Persistence(e.to_string()))?;
            Ok(Self { path, state })
        } else {
            Ok(Self {
                path,
                state: PersistedReplayState::default(),
            })
        }
    }

    pub fn verified_event_count(&self) -> usize {
        self.state.verified_event_ids.len()
    }

    pub fn has_event_id(&self, event_id: &str) -> bool {
        self.state.verified_event_ids.contains(event_id)
    }

    pub fn has_accumulator_hash(&self, final_accumulator_hash: &str) -> bool {
        self.state
            .final_accumulator_hashes
            .contains(final_accumulator_hash)
    }

    pub fn publisher_watermark(&self, publisher_pubkey: &str) -> Option<u64> {
        self.state
            .publisher_watermarks
            .get(publisher_pubkey)
            .copied()
    }

    /// Atomically verifies replay invariants and persists the newly accepted checkpoint.
    pub fn check_and_record(
        &mut self,
        event_id: &str,
        final_accumulator_hash: &str,
        publisher_pubkey: &str,
        created_at: u64,
    ) -> Result<(), ReplayError> {
        if self.state.verified_event_ids.contains(event_id) {
            return Err(ReplayError::DuplicateEventId(event_id.to_string()));
        }
        if self
            .state
            .final_accumulator_hashes
            .contains(final_accumulator_hash)
        {
            return Err(ReplayError::DuplicateAccumulatorCheckpoint(
                final_accumulator_hash.to_string(),
            ));
        }
        if let Some(&watermark) = self.state.publisher_watermarks.get(publisher_pubkey) {
            if created_at <= watermark {
                return Err(ReplayError::StaleTimestampWatermark {
                    publisher: publisher_pubkey.to_string(),
                    created_at,
                    watermark,
                });
            }
        }

        // Prepare next state and persist atomically before committing in memory.
        let mut next = self.state.clone();
        next.verified_event_ids.insert(event_id.to_string());
        next.final_accumulator_hashes
            .insert(final_accumulator_hash.to_string());
        next.publisher_watermarks
            .insert(publisher_pubkey.to_string(), created_at);

        self.persist_atomic(&next)?;
        self.state = next;
        Ok(())
    }

    fn persist_atomic(&self, state: &PersistedReplayState) -> Result<(), ReplayError> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| ReplayError::Persistence(e.to_string()))?;
            }
        }
        let encoded = serde_json::to_vec_pretty(state)
            .map_err(|e| ReplayError::Persistence(e.to_string()))?;
        let tmp_path = self.path.with_extension("json.tmp");
        let mut file =
            File::create(&tmp_path).map_err(|e| ReplayError::Persistence(e.to_string()))?;
        file.write_all(&encoded)
            .map_err(|e| ReplayError::Persistence(e.to_string()))?;
        file.sync_all()
            .map_err(|e| ReplayError::Persistence(e.to_string()))?;
        fs::rename(&tmp_path, &self.path).map_err(|e| ReplayError::Persistence(e.to_string()))?;
        Ok(())
    }
}
