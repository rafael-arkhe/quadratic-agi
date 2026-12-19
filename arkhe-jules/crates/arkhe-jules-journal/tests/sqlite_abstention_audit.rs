use arkhe_jules_core::ContentHash;
use arkhe_jules_journal::sqlite::MAX_UNCERTAINTY_BPS;
use arkhe_jules_journal::{
    AdmissionResult, ContainmentOutcome, JournalError, LeaseToken, ReconciliationCommitProof,
    SessionPromotionProof, SqliteJournal, Status,
};
use rusqlite::{params, Connection};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_db_path(label: &str) -> PathBuf {
    let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "arkhe-jules-abstention-audit-{label}-{}-{seq}.db",
        std::process::id()
    ))
}

fn cleanup_db(path: &Path) {
    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_file(format!("{}-wal", path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", path.display()));
}

#[test]
fn distinguishes_agent_calibrated_abstention_from_gate_veto() {
    let path = unique_db_path("abstain-vs-veto");
    cleanup_db(&path);

    let journal = SqliteJournal::open(&path).unwrap();
    assert_eq!(journal.schema_version().unwrap(), 6);

    let params_digest = ContentHash::hash(b"params-containment-audit");
    let op_abstained = ContentHash::hash(b"op-agent-calibrated-abstention");
    let op_vetoed = ContentHash::hash(b"op-gate-vetoed");
    let op_allowed = ContentHash::hash(b"op-allowed-dispatch");

    assert_eq!(
        journal
            .admit_operation(op_abstained, params_digest)
            .unwrap(),
        AdmissionResult::New
    );
    assert_eq!(
        journal.admit_operation(op_vetoed, params_digest).unwrap(),
        AdmissionResult::New
    );
    assert_eq!(
        journal.admit_operation(op_allowed, params_digest).unwrap(),
        AdmissionResult::New
    );

    // 1. Abstenção calibrada originada pelo próprio agente (incerteza 8250 bps).
    let abstention = ContainmentOutcome::AgentCalibratedAbstention {
        uncertainty_bps: 8_250,
    };
    journal
        .fail_admitted_with_outcome(
            op_abstained,
            abstention.clone(),
            Some("incerteza epistêmica acima do limiar"),
        )
        .unwrap();

    // 2. Veto determinístico aplicado pelo portão de contenção.
    let veto = ContainmentOutcome::GateVetoed {
        reason_code: "SAFETY_VETO_SECRET_EXFIL".to_owned(),
    };
    journal
        .fail_admitted_with_outcome(
            op_vetoed,
            veto.clone(),
            Some("política bloqueou exfiltração"),
        )
        .unwrap();

    // 3. Operação autorizada pelo portão (Allowed em lease, sessão e conclusão).
    let lease = LeaseToken::from_persisted("lease-allowed-1").unwrap();
    let policy = ContentHash::hash(b"policy-allowed");
    let clearance = ContentHash::hash(b"clearance-allowed");
    let evidence = ContentHash::hash(b"evidence-allowed");
    journal
        .acquire_lease(
            op_allowed,
            params_digest,
            &lease,
            policy,
            clearance,
            evidence,
            i64::MAX / 2,
        )
        .unwrap();
    let promo = SessionPromotionProof::for_test(op_allowed, lease.clone(), policy, clearance);
    journal
        .record_session(op_allowed, &promo, "sessions/allowed-1", None)
        .unwrap();
    let commit = ReconciliationCommitProof::for_test(op_allowed, lease, policy, clearance);
    journal
        .mark_completed(op_allowed, &commit, 0, b"{\"ok\":true}".to_vec())
        .unwrap();

    // Reabrir o journal do disco para garantir durabilidade e ausência de colapso em memória.
    drop(journal);
    let reopened = SqliteJournal::open(&path).unwrap();

    let abstained_events = reopened.list_events(&op_abstained).unwrap();
    assert_eq!(abstained_events.len(), 2);
    assert_eq!(abstained_events[1].from_status, Some(Status::Admitted));
    assert_eq!(abstained_events[1].to_status, Status::Failed);
    assert_eq!(
        abstained_events[1].containment_outcome,
        Some(abstention.clone())
    );

    let vetoed_events = reopened.list_events(&op_vetoed).unwrap();
    assert_eq!(vetoed_events.len(), 2);
    assert_eq!(vetoed_events[1].from_status, Some(Status::Admitted));
    assert_eq!(vetoed_events[1].to_status, Status::Failed);
    assert_eq!(vetoed_events[1].containment_outcome, Some(veto.clone()));

    // Invariante central: abstenção calibrada e veto do portão nunca colapsam no mesmo resultado.
    assert_ne!(
        abstained_events[1].containment_outcome,
        vetoed_events[1].containment_outcome
    );

    let allowed_events = reopened.list_events(&op_allowed).unwrap();
    assert_eq!(allowed_events.len(), 4);
    assert_eq!(
        allowed_events[1].containment_outcome,
        Some(ContainmentOutcome::Allowed)
    );
    assert_eq!(
        allowed_events[2].containment_outcome,
        Some(ContainmentOutcome::Allowed)
    );
    assert_eq!(
        allowed_events[3].containment_outcome,
        Some(ContainmentOutcome::Allowed)
    );

    // Verificar diretamente na tabela SQLite `journal_events` que os discriminadores são explícitos
    // (`Abstained` vs `Vetoed` vs `Allowed`) e que a trilha permanece append-only.
    let conn = Connection::open(&path).unwrap();
    let (abstained_kind, abstained_bps, abstained_code): (
        Option<String>,
        Option<i64>,
        Option<String>,
    ) = conn
        .query_row(
            "SELECT containment_outcome_kind, containment_uncertainty_bps, containment_reason_code \
             FROM journal_events WHERE operation_id = ?1 AND to_status = 'Failed'",
            params![op_abstained.to_hex()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(abstained_kind.as_deref(), Some("Abstained"));
    assert_eq!(abstained_bps, Some(8_250));
    assert_eq!(abstained_code, None);

    let (vetoed_kind, vetoed_bps, vetoed_code): (Option<String>, Option<i64>, Option<String>) = conn
        .query_row(
            "SELECT containment_outcome_kind, containment_uncertainty_bps, containment_reason_code \
             FROM journal_events WHERE operation_id = ?1 AND to_status = 'Failed'",
            params![op_vetoed.to_hex()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(vetoed_kind.as_deref(), Some("Vetoed"));
    assert_eq!(vetoed_bps, None);
    assert_eq!(vetoed_code.as_deref(), Some("SAFETY_VETO_SECRET_EXFIL"));

    // Triggers append-only devem continuar bloqueando UPDATE e DELETE em `journal_events`.
    assert!(conn
        .execute(
            "UPDATE journal_events SET containment_outcome_kind = 'Vetoed' WHERE operation_id = ?1",
            params![op_abstained.to_hex()],
        )
        .is_err());
    assert!(conn.execute("DELETE FROM journal_events", []).is_err());

    drop(conn);
    drop(reopened);
    cleanup_db(&path);
}

#[test]
fn leased_mark_failed_with_outcome_distinguishes_abstention_from_veto_and_fails_closed() {
    let path = unique_db_path("leased-outcome-fail-closed");
    cleanup_db(&path);

    let journal = SqliteJournal::open(&path).unwrap();
    let params_digest = ContentHash::hash(b"params-leased-audit");
    let policy = ContentHash::hash(b"policy-leased-audit");
    let clearance = ContentHash::hash(b"clearance-leased-audit");
    let evidence = ContentHash::hash(b"evidence-leased-audit");

    let op_abstained = ContentHash::hash(b"op-leased-abstained");
    let lease_abstained = LeaseToken::from_persisted("lease-abstained").unwrap();
    journal
        .admit_operation(op_abstained, params_digest)
        .unwrap();
    journal
        .acquire_lease(
            op_abstained,
            params_digest,
            &lease_abstained,
            policy,
            clearance,
            evidence,
            i64::MAX / 2,
        )
        .unwrap();
    let proof_abstained =
        ReconciliationCommitProof::for_test(op_abstained, lease_abstained, policy, clearance);

    // Fail-closed: Allowed não pode ser usado em caminhos de falha.
    assert!(matches!(
        journal.mark_failed_with_outcome(
            op_abstained,
            &proof_abstained,
            0,
            ContainmentOutcome::Allowed,
            None,
        ),
        Err(JournalError::Serialization(_))
    ));
    // Fail-closed: uncertainty_bps > 10_000 deve ser rejeitado.
    assert!(matches!(
        journal.mark_failed_with_outcome(
            op_abstained,
            &proof_abstained,
            0,
            ContainmentOutcome::AgentCalibratedAbstention {
                uncertainty_bps: MAX_UNCERTAINTY_BPS + 1,
            },
            None,
        ),
        Err(JournalError::Serialization(_))
    ));
    // Fail-closed: reason_code vazio deve ser rejeitado.
    assert!(matches!(
        journal.mark_failed_with_outcome(
            op_abstained,
            &proof_abstained,
            0,
            ContainmentOutcome::GateVetoed {
                reason_code: "   ".to_owned(),
            },
            None,
        ),
        Err(JournalError::Serialization(_))
    ));

    // Persistência válida de abstenção calibrada em operação Leased.
    let abstention = ContainmentOutcome::AgentCalibratedAbstention {
        uncertainty_bps: 9_100,
    };
    journal
        .mark_failed_with_outcome(op_abstained, &proof_abstained, 0, abstention.clone(), None)
        .unwrap();

    let op_vetoed = ContentHash::hash(b"op-leased-vetoed");
    let lease_vetoed = LeaseToken::from_persisted("lease-vetoed").unwrap();
    journal.admit_operation(op_vetoed, params_digest).unwrap();
    journal
        .acquire_lease(
            op_vetoed,
            params_digest,
            &lease_vetoed,
            policy,
            clearance,
            evidence,
            i64::MAX / 2,
        )
        .unwrap();
    let proof_vetoed =
        ReconciliationCommitProof::for_test(op_vetoed, lease_vetoed, policy, clearance);
    let veto = ContainmentOutcome::GateVetoed {
        reason_code: "SHADOW_EVAL_DRIFT".to_owned(),
    };
    journal
        .mark_failed_with_outcome(op_vetoed, &proof_vetoed, 0, veto.clone(), None)
        .unwrap();

    let abstained_events = journal.list_events(&op_abstained).unwrap();
    let vetoed_events = journal.list_events(&op_vetoed).unwrap();
    assert_eq!(
        abstained_events.last().unwrap().containment_outcome,
        Some(abstention)
    );
    assert_eq!(
        vetoed_events.last().unwrap().containment_outcome,
        Some(veto)
    );
    assert_ne!(
        abstained_events.last().unwrap().containment_outcome,
        vetoed_events.last().unwrap().containment_outcome
    );

    drop(journal);
    cleanup_db(&path);
}
