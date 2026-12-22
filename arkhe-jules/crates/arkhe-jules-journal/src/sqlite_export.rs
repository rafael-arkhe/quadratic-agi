//! Contratos e verificação determinística da exportação hash-chained do journal SQLite.
//!
//! Fronteira pública congelada antes da migração da implementação a partir de `crate::sqlite`.

pub use crate::sqlite::{
    compute_chained_event_hash, compute_journal_schema_digest, ChainedJournalEvent,
    ChainedJournalExportBundle, ContainmentOutcome, DeterministicJournalExport, JournalEvent,
    OperationPayloadRetention, JOURNAL_EXPORT_BUNDLE_DOMAIN, JOURNAL_EXPORT_EVENT_DOMAIN,
    JOURNAL_EXPORT_FORMAT_VERSION, JOURNAL_EXPORT_SCHEMA_DOMAIN, MAX_UNCERTAINTY_BPS,
    REDACTED_TTL_EXPIRED_MARKER,
};
