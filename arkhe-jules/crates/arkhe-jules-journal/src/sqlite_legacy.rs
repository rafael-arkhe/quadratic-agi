//! Ponte de importação legada de `FileJournal` JSON e armazenamento durável `SqliteEvidenceStore`.
//!
//! Fronteira pública congelada antes da migração da implementação a partir de `crate::sqlite`.

pub use crate::sqlite::{LegacyImportReport, SqliteEvidenceStore};
