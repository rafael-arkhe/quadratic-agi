//! Protocolo de comandos e máquina de estados de falhas/HOLD do ator de journal SQLite.
//!
//! Este módulo concentra os tipos de configuração, estado de recuperação (`JournalRecoveryState`),
//! classificação determinística de falhas (`classify_fault`, `enter_hold`, `observe_fault_result`)
//! e envelopes de comando (`WriteCommand`, `ReadCommand`) consumidos por `journal_actor` e
//! `journal_actor_workers`.
