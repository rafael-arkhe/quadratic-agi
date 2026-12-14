//! Nonce store com persistência em ficheiro para bloquear replay
//! após reinício. Para múltiplas réplicas, usar um armazenamento
//! partilhado (base de dados, Redis) com transação.

use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::sync::Mutex;

pub trait NonceStore: Send + Sync {
    /// Consome um nonce. Retorna `true` se é novo.
    fn consume(&self, nonce: &[u8; 32]) -> bool;
    fn is_consumed(&self, nonce: &[u8; 32]) -> bool;
}

#[cfg(any(test, feature = "test-utils"))]
pub struct InMemoryNonceStore {
    consumed: Mutex<HashSet<[u8; 32]>>,
}

#[cfg(any(test, feature = "test-utils"))]
impl InMemoryNonceStore {
    pub fn new() -> Self {
        Self {
            consumed: Mutex::new(HashSet::new()),
        }
    }
}

#[cfg(any(test, feature = "test-utils"))]
impl Default for InMemoryNonceStore {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(any(test, feature = "test-utils"))]
impl NonceStore for InMemoryNonceStore {
    fn consume(&self, nonce: &[u8; 32]) -> bool {
        self.consumed.lock().unwrap().insert(*nonce)
    }

    fn is_consumed(&self, nonce: &[u8; 32]) -> bool {
        self.consumed.lock().unwrap().contains(nonce)
    }
}

/// Persiste os nonces consumidos num ficheiro de texto (hex por linha).
/// No arranque, lê o ficheiro para reconstruir o conjunto.
pub struct FileNonceStore {
    consumed: Mutex<HashSet<[u8; 32]>>,
    path: std::path::PathBuf,
}

impl FileNonceStore {
    pub fn new<P: AsRef<Path>>(path: P) -> std::io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        let mut consumed = HashSet::new();
        if path.exists() {
            let file = File::open(&path)?;
            let reader = BufReader::new(file);
            for line in reader.lines() {
                let line = line?;
                if line.len() == 64 {
                    if let Ok(bytes) = hex::decode(&line) {
                        if bytes.len() == 32 {
                            let mut arr = [0u8; 32];
                            arr.copy_from_slice(&bytes);
                            consumed.insert(arr);
                        }
                    }
                }
            }
        }
        Ok(Self {
            consumed: Mutex::new(consumed),
            path,
        })
    }

    fn persist(&self, nonce: &[u8; 32]) -> std::io::Result<()> {
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        writeln!(file, "{}", hex::encode(nonce))?;
        file.flush()?;
        Ok(())
    }
}

impl NonceStore for FileNonceStore {
    fn consume(&self, nonce: &[u8; 32]) -> bool {
        let mut set = self.consumed.lock().unwrap();
        if set.contains(nonce) {
            return false;
        }
        if let Err(e) = self.persist(nonce) {
            eprintln!("[FileNonceStore] persist failed: {e}");
            return false;
        }
        set.insert(*nonce);
        true
    }

    fn is_consumed(&self, nonce: &[u8; 32]) -> bool {
        self.consumed.lock().unwrap().contains(nonce)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_memory_replay_rejected() {
        let store = InMemoryNonceStore::new();
        let nonce = [1u8; 32];
        assert!(store.consume(&nonce));
        assert!(!store.consume(&nonce));
    }

    #[test]
    fn file_store_persists_across_restart() {
        let dir = std::env::temp_dir().join("arkhe_nonce_test");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("nonces.txt");
        let _ = std::fs::remove_file(&path);

        let nonce = [2u8; 32];
        {
            let store = FileNonceStore::new(&path).unwrap();
            assert!(store.consume(&nonce));
        }
        // Reabrir
        let store = FileNonceStore::new(&path).unwrap();
        assert!(store.is_consumed(&nonce));
        assert!(!store.consume(&nonce));
    }
}
