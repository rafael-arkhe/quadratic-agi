//! Protocolo de reconciliação de `HOLD` e quarentena OOD do ator de journal SQLite.
//!
//! Este módulo isola `AsyncSqliteJournal::reconcile_from_hold` e os auxiliares de
//! reinstalação verificada do writer e dos leitores WAL, preservando a atomicidade
//! da quarentena L10 de linhas `Status::InFlight` e a disciplina fail-closed.
