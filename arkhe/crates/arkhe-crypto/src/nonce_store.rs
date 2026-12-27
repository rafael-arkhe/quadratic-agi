//! Nonce store com persistência em arquivo para bloquear replay
//! após reinício. Para múltiplas réplicas, usar um armazenamento
//! compartilhado (banco de dados, Redis) com transação.

use std::collections::HashSet;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Error, ErrorKind, Read, Write};
use std::path::Path;
use std::sync::Mutex;

/// Limite máximo de bytes por linha ao carregar o arquivo de nonces.
/// Nonces hex/UUID/base64 têm <= 128 bytes; 256 bytes fornece folga sem permitir linhas arbitrárias.
pub const MAX_NONCE_LINE_BYTES: usize = 256;

/// Erros operacionais fail-closed retornados por [`FileNonceStore`].
#[derive(Debug)]
pub enum NonceStoreError {
    /// Erro de E/S ao ler, persistir ou sincronizar o arquivo de nonces.
    Io(std::io::Error),
    /// Mutex interno envenenado após panic em outra thread.
    LockPoisoned,
}

impl fmt::Display for NonceStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "erro de E/S no FileNonceStore: {err}"),
            Self::LockPoisoned => write!(f, "mutex interno do FileNonceStore envenenado"),
        }
    }
}

impl std::error::Error for NonceStoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::LockPoisoned => None,
        }
    }
}

impl From<std::io::Error> for NonceStoreError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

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
        match self.consumed.lock() {
            Ok(mut set) => set.insert(*nonce),
            Err(_) => false,
        }
    }

    fn is_consumed(&self, nonce: &[u8; 32]) -> bool {
        match self.consumed.lock() {
            Ok(set) => set.contains(nonce),
            Err(_) => true,
        }
    }
}

/// Persiste os nonces consumidos em um arquivo de texto (hex por linha).
/// Na inicialização, lê o arquivo com limite estrito de bytes por linha para reconstruir o conjunto.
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
            let mut reader = BufReader::new(file);
            let mut buf = Vec::with_capacity(MAX_NONCE_LINE_BYTES + 1);
            loop {
                buf.clear();
                let bytes_read = reader
                    .by_ref()
                    .take((MAX_NONCE_LINE_BYTES + 1) as u64)
                    .read_until(b'\n', &mut buf)?;
                if bytes_read == 0 {
                    break;
                }
                if buf.len() > MAX_NONCE_LINE_BYTES && !buf.ends_with(b"\n") {
                    return Err(Error::new(
                        ErrorKind::InvalidData,
                        format!(
                            "linha no arquivo de nonces excede o limite de {MAX_NONCE_LINE_BYTES} bytes"
                        ),
                    ));
                }
                let line_bytes = buf.strip_suffix(b"\n").unwrap_or(&buf);
                let line_bytes = line_bytes.strip_suffix(b"\r").unwrap_or(line_bytes);
                if line_bytes.len() > MAX_NONCE_LINE_BYTES {
                    return Err(Error::new(
                        ErrorKind::InvalidData,
                        format!(
                            "linha no arquivo de nonces excede o limite de {MAX_NONCE_LINE_BYTES} bytes"
                        ),
                    ));
                }
                let line = std::str::from_utf8(line_bytes).map_err(|err| {
                    Error::new(
                        ErrorKind::InvalidData,
                        format!("UTF-8 inválido no arquivo de nonces: {err}"),
                    )
                })?;
                if line.len() == 64 {
                    if let Ok(bytes) = hex::decode(line) {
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
        file.sync_data()?;
        Ok(())
    }

    /// Consome um nonce retornando erro explícito em falha de E/S ou mutex envenenado.
    pub fn try_consume(&self, nonce: &[u8; 32]) -> Result<bool, NonceStoreError> {
        let mut set = self
            .consumed
            .lock()
            .map_err(|_| NonceStoreError::LockPoisoned)?;
        if set.contains(nonce) {
            return Ok(false);
        }
        self.persist(nonce)?;
        set.insert(*nonce);
        Ok(true)
    }

    /// Consulta se um nonce já foi consumido retornando erro explícito em mutex envenenado.
    pub fn try_is_consumed(&self, nonce: &[u8; 32]) -> Result<bool, NonceStoreError> {
        let set = self
            .consumed
            .lock()
            .map_err(|_| NonceStoreError::LockPoisoned)?;
        Ok(set.contains(nonce))
    }
}

impl NonceStore for FileNonceStore {
    fn consume(&self, nonce: &[u8; 32]) -> bool {
        match self.try_consume(nonce) {
            Ok(consumed) => consumed,
            Err(e) => {
                eprintln!("[FileNonceStore] falha fail-closed ao consumir nonce: {e}");
                false
            }
        }
    }

    fn is_consumed(&self, nonce: &[u8; 32]) -> bool {
        match self.try_is_consumed(nonce) {
            Ok(consumed) => consumed,
            Err(e) => {
                eprintln!("[FileNonceStore] falha fail-closed ao consultar nonce: {e}");
                true
            }
        }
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

    #[test]
    fn file_nonce_store_open_rejects_oversized_line_without_oom() {
        let dir = tempfile::tempdir().expect("criar diretório temporário");
        let oversized_path = dir.path().join("oversized_nonces.txt");
        let oversized_line = vec![b'a'; MAX_NONCE_LINE_BYTES + 1];
        std::fs::write(&oversized_path, &oversized_line)
            .expect("escrever arquivo com linha acima do limite");

        let err = FileNonceStore::new(&oversized_path).err().expect(
            "linha sem newline acima de MAX_NONCE_LINE_BYTES deve ser rejeitada fail-closed",
        );
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

        let invalid_utf8_path = dir.path().join("invalid_utf8_nonces.txt");
        std::fs::write(&invalid_utf8_path, [0xffu8, 0xfe, b'\n'])
            .expect("escrever arquivo com UTF-8 inválido");
        let utf8_err = FileNonceStore::new(&invalid_utf8_path)
            .err()
            .expect("linha com UTF-8 inválido deve ser rejeitada fail-closed");
        assert_eq!(utf8_err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn file_nonce_store_persists_nonce_across_reopen_for_key_release_gate() {
        use crate::attestation::RemoteAttestation;
        use crate::key_release::KeyReleaseGate;
        use ed25519_dalek::{Signer, SigningKey};
        use rand::rngs::OsRng;

        let dir = tempfile::tempdir().expect("criar diretório temporário");
        let path = dir.path().join("gate_nonces.txt");

        let sk = SigningKey::generate(&mut OsRng);
        let trusted = vec![sk.verifying_key()];
        let measurement = [0x42u8; 32];
        let recipient = [0x99u8; 32];
        let sealed_key = vec![7, 8, 9, 10];

        let (nonce, attestation) = {
            let store = FileNonceStore::new(&path).expect("abrir FileNonceStore");
            let mut gate = KeyReleaseGate::new(sealed_key.clone(), measurement, store);
            let ch = gate.issue_challenge(recipient, 5, 10);
            let msg = RemoteAttestation::signed_message(&ch.nonce, &measurement, 10);
            let sig = sk.sign(&msg);
            let att = RemoteAttestation {
                nonce: ch.nonce,
                measurement,
                epoch: 10,
                vendor_signature: sig.to_bytes(),
                vendor_public_key: sk.verifying_key().to_bytes(),
            };

            assert_eq!(
                gate.release(&att, &ch.nonce, &recipient, 10, &trusted),
                Some(sealed_key.clone())
            );
            (ch.nonce, att)
        };

        // Simula queda/reabertura do processo: o nonce sincronizado em disco bloqueia replay no gate.
        let persisted = std::fs::read_to_string(&path).expect("ler arquivo de nonces sincronizado");
        assert!(persisted.contains(&hex::encode(nonce)));

        let reopened = FileNonceStore::new(&path).expect("reabrir FileNonceStore");
        assert!(reopened.is_consumed(&nonce));
        assert!(!reopened.consume(&nonce));

        let mut reopened_gate = KeyReleaseGate::new(sealed_key, measurement, reopened);
        assert!(reopened_gate
            .release(&attestation, &nonce, &recipient, 10, &trusted)
            .is_none());
    }

    #[test]
    fn file_nonce_store_returns_error_on_poisoned_mutex_instead_of_panic() {
        let dir = tempfile::tempdir().expect("criar diretório temporário");
        let path = dir.path().join("poisoned_nonces.txt");
        let store = std::sync::Arc::new(FileNonceStore::new(&path).expect("abrir FileNonceStore"));

        let poisoned_ref = std::sync::Arc::clone(&store);
        let handle = std::thread::spawn(move || {
            let _guard = poisoned_ref.consumed.lock().unwrap();
            panic!("envenenamento controlado do mutex para validação fail-closed");
        });
        assert!(handle.join().is_err());

        let nonce = [0x5Au8; 32];
        assert!(matches!(
            store.try_consume(&nonce),
            Err(NonceStoreError::LockPoisoned)
        ));
        assert!(matches!(
            store.try_is_consumed(&nonce),
            Err(NonceStoreError::LockPoisoned)
        ));
        assert!(!store.consume(&nonce));
        assert!(store.is_consumed(&nonce));
    }
}
