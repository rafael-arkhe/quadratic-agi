//! Loops bloqueantes das threads dedicadas de escrita e leitura do ator de journal SQLite.
//!
//! Este módulo isola a execução síncrona sobre `SqliteJournal` e `SqliteJournalReader` em threads
//! OS dedicadas, preservando isolamento de `HOLD` fail-closed, captura de panics e reconciliação
//! verificada sem bloquear o runtime Tokio.
