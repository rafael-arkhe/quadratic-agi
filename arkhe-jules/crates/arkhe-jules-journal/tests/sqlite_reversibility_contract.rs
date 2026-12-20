use arkhe_jules_core::ContentHash;
use arkhe_jules_journal::{
    AdmissionResult, EffectReversibility, FileJournal, InMemoryJournal, JournalError, LeaseToken,
    PreSessionReclaimMode, ReconciliationCommitProof, SessionPromotionProof, SqliteJournal, Status,
    DEFAULT_RECONCILE_BATCH_SIZE,
};
use rusqlite::{params, Connection};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempPathGuard {
    path: PathBuf,
}

impl TempPathGuard {
    fn new(label: &str, ext: &str) -> Self {
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "arkhe-jules-reversibility-{label}-{}-{seq}.{ext}",
            std::process::id()
        ));
        Self::cleanup(&path);
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn cleanup(path: &Path) {
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(format!("{}-wal", path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", path.display()));
        let _ = std::fs::remove_file(format!("{}.lock", path.display()));
    }
}

impl Drop for TempPathGuard {
    fn drop(&mut self) {
        Self::cleanup(&self.path);
    }
}

#[test]
fn rejects_in_memory_rollback_for_irreversible_effects() {
    let db = TempPathGuard::new("contract", "db");
    let journal = SqliteJournal::open(db.path()).unwrap();
    assert_eq!(journal.schema_version().unwrap(), 6);

    let params = ContentHash::hash(b"reversibility-params");
    let policy = ContentHash::hash(b"reversibility-policy");
    let clearance = ContentHash::hash(b"reversibility-clearance");
    let evidence = ContentHash::hash(b"reversibility-evidence");

    // 1. Irreversible (default conservador e explícito): bloqueia fail-closed qualquer rollback em memória
    //    e exige ManualReconciliationRequired.
    let op_irreversible = ContentHash::hash(b"op-irreversible");
    let lease_irr = LeaseToken::from_persisted("lease-irr-1").unwrap();
    assert_eq!(
        journal
            .admit_operation_with_reversibility(
                op_irreversible,
                params,
                EffectReversibility::Irreversible,
            )
            .unwrap(),
        AdmissionResult::New
    );
    journal
        .acquire_lease(
            op_irreversible,
            params,
            &lease_irr,
            policy,
            clearance,
            evidence,
            10_000,
        )
        .unwrap();

    // Validação explícita falha de modo fail-closed exigindo ManualReconciliationRequired.
    assert!(matches!(
        journal.validate_in_memory_rollback(&op_irreversible),
        Err(JournalError::IrreversibleRollbackForbidden {
            operation_id,
            reversibility: EffectReversibility::Irreversible,
            required_status: Status::ManualReconciliationRequired,
        }) if operation_id == op_irreversible
    ));

    // Tentativa direta de rollback_in_memory falha de modo fail-closed e preserva o estado Leased.
    assert!(matches!(
        journal.rollback_in_memory(op_irreversible, "attempted local rollback"),
        Err(JournalError::IrreversibleRollbackForbidden {
            operation_id,
            reversibility: EffectReversibility::Irreversible,
            required_status: Status::ManualReconciliationRequired,
        }) if operation_id == op_irreversible
    ));
    let entry_after_reject = journal.get_entry(&op_irreversible).unwrap().unwrap();
    assert_eq!(entry_after_reject.status, Status::Leased);
    assert_eq!(
        entry_after_reject.effect_reversibility,
        EffectReversibility::Irreversible
    );
    assert_eq!(entry_after_reject.lease_id.as_deref(), Some("lease-irr-1"));

    // Tentativa via reclaim_expired_pre_session_lease(RollbackToAdmitted) mesmo após expiração falha fail-closed.
    assert!(matches!(
        journal.reclaim_expired_pre_session_lease(
            op_irreversible,
            10_500,
            PreSessionReclaimMode::RollbackToAdmitted,
            "expired lease rollback attempt",
        ),
        Err(JournalError::IrreversibleRollbackForbidden {
            operation_id,
            reversibility: EffectReversibility::Irreversible,
            required_status: Status::ManualReconciliationRequired,
        }) if operation_id == op_irreversible
    ));
    assert_eq!(
        journal.get_status(&op_irreversible).unwrap(),
        Some(Status::Leased)
    );

    // Transição exigida para ManualReconciliationRequired funciona e preserva effect_reversibility
    // em operations, ReconcileCandidate e journal_events.
    let commit_irr =
        ReconciliationCommitProof::for_test(op_irreversible, lease_irr.clone(), policy, clearance);
    journal
        .mark_manual_reconciliation_with_reason(
            op_irreversible,
            &commit_irr,
            0,
            "irreversible effect requires manual reconciliation",
        )
        .unwrap();
    let quarantined = journal.get_entry(&op_irreversible).unwrap().unwrap();
    assert_eq!(quarantined.status, Status::ManualReconciliationRequired);
    assert_eq!(
        quarantined.effect_reversibility,
        EffectReversibility::Irreversible
    );

    let candidates = journal
        .list_reconcilable(DEFAULT_RECONCILE_BATCH_SIZE, None)
        .unwrap();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].operation_id, op_irreversible);
    assert_eq!(
        candidates[0].effect_reversibility,
        EffectReversibility::Irreversible
    );

    let irr_events = journal.list_events(&op_irreversible).unwrap();
    assert_eq!(irr_events.len(), 3);
    assert!(irr_events
        .iter()
        .all(|ev| ev.effect_reversibility == EffectReversibility::Irreversible));

    // 2. Compensatable: também bloqueia rollback silencioso em memória para Admitted.
    let op_comp = ContentHash::hash(b"op-compensatable");
    let lease_comp = LeaseToken::from_persisted("lease-comp-1").unwrap();
    assert_eq!(
        journal
            .admit_operation_with_reversibility(op_comp, params, EffectReversibility::Compensatable)
            .unwrap(),
        AdmissionResult::New
    );
    journal
        .acquire_lease(
            op_comp,
            params,
            &lease_comp,
            policy,
            clearance,
            evidence,
            10_000,
        )
        .unwrap();
    assert!(matches!(
        journal.rollback_in_memory(op_comp, "silent rollback forbidden"),
        Err(JournalError::IrreversibleRollbackForbidden {
            operation_id,
            reversibility: EffectReversibility::Compensatable,
            required_status: Status::ManualReconciliationRequired,
        }) if operation_id == op_comp
    ));
    assert_eq!(journal.get_status(&op_comp).unwrap(), Some(Status::Leased));
    let comp_events = journal.list_events(&op_comp).unwrap();
    assert!(comp_events
        .iter()
        .all(|ev| ev.effect_reversibility == EffectReversibility::Compensatable));

    // 3. ReversibleLocal: permite rollback em memória antes de criação de sessão remota,
    //    mas bloqueia após record_session (InFlight com session_name).
    let op_rev = ContentHash::hash(b"op-reversible-local");
    let lease_rev_1 = LeaseToken::from_persisted("lease-rev-1").unwrap();
    let lease_rev_2 = LeaseToken::from_persisted("lease-rev-2").unwrap();
    assert_eq!(
        journal
            .admit_operation_with_reversibility(
                op_rev,
                params,
                EffectReversibility::ReversibleLocal,
            )
            .unwrap(),
        AdmissionResult::New
    );
    journal
        .acquire_lease(
            op_rev,
            params,
            &lease_rev_1,
            policy,
            clearance,
            evidence,
            20_000,
        )
        .unwrap();
    assert_eq!(
        journal.validate_in_memory_rollback(&op_rev).unwrap(),
        EffectReversibility::ReversibleLocal
    );
    journal
        .rollback_in_memory(op_rev, "local reversible pre-session rollback")
        .unwrap();
    let rolled_back = journal.get_entry(&op_rev).unwrap().unwrap();
    assert_eq!(rolled_back.status, Status::Admitted);
    assert!(rolled_back.lease_id.is_none());
    assert!(rolled_back.lease_expires_at.is_none());
    assert_eq!(
        rolled_back.effect_reversibility,
        EffectReversibility::ReversibleLocal
    );

    // Após novo lease + record_session (efeito externo despachado), nem ReversibleLocal pode
    // sofrer rollback em memória para Admitted.
    journal
        .acquire_lease(
            op_rev,
            params,
            &lease_rev_2,
            policy,
            clearance,
            evidence,
            chrono::Utc::now().timestamp() + 300,
        )
        .unwrap();
    let promo_rev = SessionPromotionProof::for_test(op_rev, lease_rev_2, policy, clearance);
    journal
        .record_session(op_rev, &promo_rev, "sessions/rev-1", None)
        .unwrap();
    assert!(matches!(
        journal.rollback_in_memory(op_rev, "post-session rollback forbidden"),
        Err(JournalError::InvalidTransition {
            operation_id,
            from: Status::InFlight,
            to: Status::Admitted,
        }) if operation_id == op_rev
    ));

    let rev_events = journal.list_events(&op_rev).unwrap();
    assert_eq!(rev_events.len(), 5);
    assert!(rev_events
        .iter()
        .all(|ev| ev.effect_reversibility == EffectReversibility::ReversibleLocal));
}

#[test]
fn migration_0006_defaults_legacy_v1_rows_to_irreversible_and_blocks_rollback() {
    let db = TempPathGuard::new("migration-v1-to-v6", "db");
    let op_legacy = ContentHash::hash(b"op-legacy-v1");
    let params = ContentHash::hash(b"params-legacy-v1");

    // Cria manualmente um banco no schema v1 com uma linha pré-sessão legada.
    {
        let conn = Connection::open(db.path()).unwrap();
        conn.execute_batch(
            "CREATE TABLE schema_migrations (
                version INTEGER PRIMARY KEY NOT NULL,
                name TEXT NOT NULL,
                applied_at INTEGER NOT NULL
            );
            CREATE TABLE operations (
                operation_id      TEXT PRIMARY KEY NOT NULL,
                parameters_digest TEXT NOT NULL,
                status            TEXT NOT NULL,
                conflicted        INTEGER NOT NULL DEFAULT 0,
                lease_id          TEXT,
                session_name      TEXT,
                session_url       TEXT,
                failure_reason    TEXT,
                request_payload   BLOB,
                response_payload  BLOB,
                created_at        INTEGER NOT NULL,
                updated_at        INTEGER NOT NULL
            );
            INSERT INTO schema_migrations (version, name, applied_at)
            VALUES (1, '0001_initial_journal_schema', 1000);",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO operations (operation_id, parameters_digest, status, conflicted, lease_id, session_name, created_at, updated_at) \
             VALUES (?1, ?2, 'InFlight', 0, 'lease-legacy-v1', NULL, 1000, 1000)",
            params![op_legacy.to_hex(), params.to_hex()],
        )
        .unwrap();
    }

    // Abrir via SqliteJournal aplica migrações v2..v6 forward-only e atribui Irreversible por padrão.
    let journal = SqliteJournal::open(db.path()).unwrap();
    assert_eq!(journal.schema_version().unwrap(), 6);

    let migrated = journal.get_entry(&op_legacy).unwrap().unwrap();
    assert_eq!(migrated.status, Status::Leased);
    assert_eq!(
        migrated.effect_reversibility,
        EffectReversibility::Irreversible
    );

    // Qualquer tentativa de rollback em memória sobre a linha legada deve falhar fail-closed.
    assert!(matches!(
        journal.rollback_in_memory(op_legacy, "legacy rollback attempt"),
        Err(JournalError::IrreversibleRollbackForbidden {
            operation_id,
            reversibility: EffectReversibility::Irreversible,
            required_status: Status::ManualReconciliationRequired,
        }) if operation_id == op_legacy
    ));
    assert!(matches!(
        journal.reclaim_expired_pre_session_lease(
            op_legacy,
            2000,
            PreSessionReclaimMode::RollbackToAdmitted,
            "legacy expired rollback attempt",
        ),
        Err(JournalError::IrreversibleRollbackForbidden {
            operation_id,
            reversibility: EffectReversibility::Irreversible,
            required_status: Status::ManualReconciliationRequired,
        }) if operation_id == op_legacy
    ));
}

#[test]
fn sqlite_check_constraint_rejects_invalid_effect_reversibility() {
    let db = TempPathGuard::new("check-constraint", "db");
    let journal = SqliteJournal::open(db.path()).unwrap();
    drop(journal);

    let conn = Connection::open(db.path()).unwrap();
    let op_hex = ContentHash::hash(b"op-invalid-rev").to_hex();
    let params_hex = ContentHash::hash(b"params-invalid-rev").to_hex();

    let op_err = conn.execute(
        "INSERT INTO operations (operation_id, parameters_digest, status, conflicted, effect_reversibility, created_at, updated_at) \
         VALUES (?1, ?2, 'Admitted', 0, 'UnsafeMagic', 1000, 1000)",
        params![op_hex, params_hex],
    );
    assert!(
        op_err.is_err(),
        "CHECK constraint em operations deve rejeitar effect_reversibility inválido"
    );

    let ev_err = conn.execute(
        "INSERT INTO journal_events (operation_id, from_status, to_status, effect_reversibility, created_at) \
         VALUES (?1, NULL, 'Admitted', 'UnsafeMagic', 1000)",
        params![op_hex],
    );
    assert!(
        ev_err.is_err(),
        "CHECK constraint em journal_events deve rejeitar effect_reversibility inválido"
    );
}

#[test]
fn in_memory_and_file_journal_enforce_effect_reversibility_parity() {
    let params = ContentHash::hash(b"parity-params");
    let policy = ContentHash::hash(b"parity-policy");
    let clearance = ContentHash::hash(b"parity-clearance");
    let evidence = ContentHash::hash(b"parity-evidence");
    let exp = chrono::Utc::now().timestamp() + 300;

    // InMemoryJournal: default Irreversible rejeita rollback; ReversibleLocal permite.
    let mem = InMemoryJournal::new();
    let op_mem_irr = ContentHash::hash(b"mem-irr");
    let lease_mem_irr = LeaseToken::from_persisted("lease-mem-irr").unwrap();
    mem.admit_operation(op_mem_irr, params).unwrap();
    mem.acquire_lease(
        op_mem_irr,
        params,
        &lease_mem_irr,
        policy,
        clearance,
        evidence,
        exp,
    )
    .unwrap();
    assert!(matches!(
        mem.rollback_in_memory(op_mem_irr, "blocked"),
        Err(JournalError::IrreversibleRollbackForbidden {
            operation_id,
            reversibility: EffectReversibility::Irreversible,
            required_status: Status::ManualReconciliationRequired,
        }) if operation_id == op_mem_irr
    ));

    let op_mem_rev = ContentHash::hash(b"mem-rev");
    let lease_mem_rev = LeaseToken::from_persisted("lease-mem-rev").unwrap();
    mem.admit_operation_with_reversibility(
        op_mem_rev,
        params,
        EffectReversibility::ReversibleLocal,
    )
    .unwrap();
    mem.acquire_lease(
        op_mem_rev,
        params,
        &lease_mem_rev,
        policy,
        clearance,
        evidence,
        exp,
    )
    .unwrap();
    mem.rollback_in_memory(op_mem_rev, "local rollback")
        .unwrap();
    assert_eq!(mem.get_status(&op_mem_rev).unwrap(), Some(Status::Admitted));

    // FileJournal: mesma paridade e persistência em disco.
    let file_guard = TempPathGuard::new("file-parity", "json");
    let fj = FileJournal::open(file_guard.path()).unwrap();
    let op_fj_irr = ContentHash::hash(b"fj-irr");
    let lease_fj_irr = LeaseToken::from_persisted("lease-fj-irr").unwrap();
    fj.admit_operation(op_fj_irr, params).unwrap();
    fj.acquire_lease(
        op_fj_irr,
        params,
        &lease_fj_irr,
        policy,
        clearance,
        evidence,
        exp,
    )
    .unwrap();
    assert!(matches!(
        fj.rollback_in_memory(op_fj_irr, "blocked"),
        Err(JournalError::IrreversibleRollbackForbidden {
            operation_id,
            reversibility: EffectReversibility::Irreversible,
            required_status: Status::ManualReconciliationRequired,
        }) if operation_id == op_fj_irr
    ));
}
