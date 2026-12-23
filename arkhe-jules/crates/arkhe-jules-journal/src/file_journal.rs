use crate::in_memory::Entry;
use arkhe_jules_core::ContentHash;
use std::collections::HashMap;
use std::fs::File;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

pub(crate) struct FileLockGuard {
    pub(crate) file: File,
}

impl Drop for FileLockGuard {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

pub struct FileJournal {
    pub(crate) path: PathBuf,
    pub(crate) lock_path: PathBuf,
    pub(crate) lock_timeout: Duration,
    pub(crate) inner: Mutex<HashMap<ContentHash, Entry>>,
}
