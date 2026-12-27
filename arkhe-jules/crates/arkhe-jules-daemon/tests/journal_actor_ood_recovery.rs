use arkhe_jules_core::{ContentHash, Timestamp};
use arkhe_jules_daemon::{
    AsyncSqliteJournal, JournalActorConfig, JournalRecoveryState,
    JOURNAL_HOLD_RECOVERY_QUARANTINE_REASON,
};
use arkhe_jules_journal::{AdmissionResult, JournalError, Status};
use std::fs::Permissions;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

struct TempDbGuard {
    path: PathBuf,
}

impl TempDbGuard {
    fn new(tag: &str) -> Self {
        let unique = format!(
            "arkhe-jules-ood-recovery-{tag}-{}-{}",
            std::process::id(),
            Timestamp::now().0
        );
        Self {
            path: std::env::temp_dir().join(format!("{unique}.db")),
        }
    }
}

impl Drop for TempDbGuard {
    fn drop(&mut self) {
        let _ = std::fs::set_permissions(&self.path, Permissions::from_mode(0o644));
        let _ = std::fs::remove_file(&self.path);
        let _ = std::fs::remove_file(format!("{}-wal", self.path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", self.path.display()));
    }
}

#[tokio::test]
async fn enters_hold_and_recovers_cleanly_after_novel_io_fault() {
    let guard = TempDbGuard::new("novel-io-fault");
    let config = JournalActorConfig {
        busy_timeout_ms: 50,
        reader_threads: 2,
        ..JournalActorConfig::default()
    };
    let journal = AsyncSqliteJournal::open_with_config(&guard.path, config).unwrap();

    // 1. Estado inicial deve ser Healthy e aceitar escritas normalmente.
    assert_eq!(journal.recovery_state(), JournalRecoveryState::Healthy);

    let op1 = ContentHash::hash(b"ood-recovery-op-1");
    let params1 = ContentHash::hash(b"ood-recovery-params-1");
    let admitted1 = journal.admit_operation(op1, params1).await.unwrap();
    assert!(matches!(admitted1, AdmissionResult::New));
    assert_eq!(journal.recovery_state(), JournalRecoveryState::Healthy);

    // 2. Induzir erro inédito de I/O no writer (conexão marcada somente-leitura via SQLite).
    journal
        .run_with_writer(|sqlite| sqlite.execute_test_sql("PRAGMA query_only = ON"))
        .await
        .unwrap()
        .unwrap();

    let op2 = ContentHash::hash(b"ood-recovery-op-2-fault");
    let params2 = ContentHash::hash(b"ood-recovery-params-2");
    let fault_err = journal
        .admit_operation(op2, params2)
        .await
        .expect_err("falha inédita de I/O/readonly deve retornar erro");
    assert!(
        matches!(fault_err, JournalError::Sqlite(_)),
        "esperado JournalError::Sqlite na falha de I/O, obtido: {fault_err:?}"
    );

    // 3. O ator deve ter entrado imediatamente em HoldOnFault com digest determinístico e motivo.
    let hold_state = journal.recovery_state();
    match &hold_state {
        JournalRecoveryState::HoldOnFault {
            fault_digest,
            reason,
        } => {
            assert_ne!(
                *fault_digest,
                ContentHash([0u8; 32]),
                "fault_digest não pode ser nulo"
            );
            assert!(
                !reason.trim().is_empty(),
                "reason em HoldOnFault não pode ser vazio"
            );
        }
        other => panic!("esperado JournalRecoveryState::HoldOnFault, obtido {other:?}"),
    }

    // 4. Novas escritas devem permanecer bloqueadas fail-closed em HOLD sem retry implícito.
    let op3 = ContentHash::hash(b"ood-recovery-op-3-blocked");
    let params3 = ContentHash::hash(b"ood-recovery-params-3");
    let blocked_err = journal
        .admit_operation(op3, params3)
        .await
        .expect_err("novas escritas devem ser bloqueadas fail-closed em HOLD");
    assert!(
        blocked_err.to_string().contains("FAIL_CLOSED"),
        "esperado bloqueio FAIL_CLOSED em HOLD, obtido: {blocked_err}"
    );
    assert_eq!(
        journal.get_status(&op3).await.unwrap(),
        None,
        "escrita bloqueada em HOLD não pode ser persistida"
    );

    // 5. Enquanto o arquivo do banco estiver somente-leitura no filesystem,
    //    reconcile_from_hold() deve falhar e manter o ator em HoldOnFault.
    std::fs::set_permissions(&guard.path, Permissions::from_mode(0o444)).unwrap();
    let reconcile_fail = journal
        .reconcile_from_hold(JOURNAL_HOLD_RECOVERY_QUARANTINE_REASON)
        .await
        .expect_err("reconcile_from_hold deve falhar enquanto o banco estiver somente-leitura");
    assert!(
        matches!(
            reconcile_fail,
            JournalError::Sqlite(_) | JournalError::Io(_)
        ),
        "erro inesperado durante reconciliação falhada: {reconcile_fail:?}"
    );
    assert!(
        matches!(
            journal.recovery_state(),
            JournalRecoveryState::HoldOnFault { .. }
        ),
        "ator deve permanecer em HoldOnFault quando reconciliação falha"
    );

    // 6. Após remediar o erro de I/O no filesystem, reconcile_from_hold() reabre e verifica o journal.
    std::fs::set_permissions(&guard.path, Permissions::from_mode(0o644)).unwrap();
    let quarantined = journal
        .reconcile_from_hold(JOURNAL_HOLD_RECOVERY_QUARANTINE_REASON)
        .await
        .expect("reconcile_from_hold deve recuperar o ator após remediação do I/O");
    assert!(quarantined.is_empty());
    assert_eq!(journal.recovery_state(), JournalRecoveryState::Healthy);

    // 7. Novas escritas voltam a funcionar com durabilidade e leituras íntegras.
    let admitted3 = journal
        .admit_operation(op3, params3)
        .await
        .expect("escrita após reconciliação verificada deve ser aceita");
    assert!(matches!(admitted3, AdmissionResult::New));
    assert_eq!(
        journal.get_status(&op1).await.unwrap(),
        Some(Status::Admitted)
    );
    assert_eq!(
        journal.get_status(&op3).await.unwrap(),
        Some(Status::Admitted)
    );
    assert_eq!(journal.journal_mode().await.unwrap().to_lowercase(), "wal");
}

#[tokio::test]
async fn enters_hold_on_writer_panic_and_recovers_after_reconcile() {
    let guard = TempDbGuard::new("writer-panic");
    let journal = AsyncSqliteJournal::open(&guard.path).unwrap();
    assert_eq!(journal.recovery_state(), JournalRecoveryState::Healthy);

    let err = journal
        .run_with_writer(|_| -> () {
            panic!("falha parcial simulada no writer");
        })
        .await
        .expect_err("panic no writer deve retornar erro fail-closed");
    assert!(
        err.to_string().contains("FAIL_CLOSED"),
        "esperado erro FAIL_CLOSED após panic do writer, obtido: {err}"
    );

    assert!(
        matches!(
            journal.recovery_state(),
            JournalRecoveryState::HoldOnFault { ref reason, .. }
                if reason.contains("falha parcial simulada no writer")
        ),
        "esperado HoldOnFault com motivo do panic, obtido: {:?}",
        journal.recovery_state()
    );

    let op = ContentHash::hash(b"post-panic-op");
    let params = ContentHash::hash(b"post-panic-params");
    assert!(
        journal.admit_operation(op, params).await.is_err(),
        "escrita deve permanecer bloqueada em HoldOnFault após panic"
    );

    let quarantined = journal
        .reconcile_from_hold(JOURNAL_HOLD_RECOVERY_QUARANTINE_REASON)
        .await
        .expect("reconcile_from_hold deve restaurar ator após panic contido");
    assert!(quarantined.is_empty());
    assert_eq!(journal.recovery_state(), JournalRecoveryState::Healthy);

    let admitted = journal.admit_operation(op, params).await.unwrap();
    assert!(matches!(admitted, AdmissionResult::New));
}

#[tokio::test]
async fn domain_errors_do_not_trigger_hold() {
    let guard = TempDbGuard::new("domain-errors");
    let journal = AsyncSqliteJournal::open(&guard.path).unwrap();

    let missing_op = ContentHash::hash(b"missing-domain-op");
    let err = journal
        .fail_admitted(missing_op, "não existe")
        .await
        .expect_err("operação inexistente deve retornar OperationNotFound");
    assert!(
        matches!(err, JournalError::OperationNotFound { .. }),
        "esperado OperationNotFound, obtido: {err:?}"
    );
    assert_eq!(
        journal.recovery_state(),
        JournalRecoveryState::Healthy,
        "erros esperados de domínio não devem colocar o ator em HoldOnFault"
    );
}
