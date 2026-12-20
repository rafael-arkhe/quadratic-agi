use arkhe_jules_core::ContentHash;
use arkhe_jules_journal::{
    compute_chained_event_hash, compute_journal_schema_digest, AdmissionResult,
    ChainedJournalExportBundle, DeterministicJournalExport, JournalError, LeaseToken,
    ReconciliationCommitProof, SessionPromotionProof, SqliteJournal, Status,
    JOURNAL_EXPORT_FORMAT_VERSION,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_db_path(label: &str) -> PathBuf {
    let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "arkhe-jules-replication-export-{label}-{}-{seq}.db",
        std::process::id()
    ))
}

fn cleanup_db(path: &Path) {
    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_file(format!("{}-wal", path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", path.display()));
}

/// Popula um banco SQLite com uma trilha de contenção reproduzível (múltiplas operações
/// e transições de estado) usando carimbos de tempo determinísticos para comparação byte-a-byte.
fn populate_containment_log(path: &Path) -> SqliteJournal {
    let journal = SqliteJournal::open(path).expect("abrir journal SQLite");

    let op_a = ContentHash::hash(b"containment-op-alpha");
    let params_a = ContentHash::hash(b"containment-params-alpha");
    let policy_a = ContentHash::hash(b"containment-policy-v1");
    let clearance_a = ContentHash::hash(b"containment-clearance-alpha");
    let evidence_a = ContentHash::hash(b"containment-evidence-alpha");
    let lease_a = LeaseToken::from_persisted("lease-containment-alpha").unwrap();

    let op_b = ContentHash::hash(b"containment-op-beta");
    let params_b = ContentHash::hash(b"containment-params-beta");
    let policy_b = ContentHash::hash(b"containment-policy-v2");
    let clearance_b = ContentHash::hash(b"containment-clearance-beta");
    let evidence_b = ContentHash::hash(b"containment-evidence-beta");
    let lease_b = LeaseToken::from_persisted("lease-containment-beta").unwrap();

    let expiry = i64::MAX / 2;

    assert_eq!(
        journal.admit_operation(op_a, params_a).unwrap(),
        AdmissionResult::New
    );
    journal
        .acquire_lease(
            op_a,
            params_a,
            &lease_a,
            policy_a,
            clearance_a,
            evidence_a,
            expiry,
        )
        .unwrap();
    let promo_a = SessionPromotionProof::for_test(op_a, lease_a.clone(), policy_a, clearance_a);
    journal
        .record_session_at(
            op_a,
            &promo_a,
            "sessions/containment-alpha",
            Some("https://jules.example/sessions/containment-alpha"),
            1_700_000_100,
        )
        .unwrap();
    let commit_a =
        ReconciliationCommitProof::for_test(op_a, lease_a.clone(), policy_a, clearance_a);
    journal
        .mark_awaiting_review(op_a, &commit_a, 0, b"{\"verdict\":\"review\"}".to_vec())
        .unwrap();

    assert_eq!(
        journal.admit_operation(op_b, params_b).unwrap(),
        AdmissionResult::New
    );
    journal
        .acquire_lease(
            op_b,
            params_b,
            &lease_b,
            policy_b,
            clearance_b,
            evidence_b,
            expiry,
        )
        .unwrap();
    let promo_b = SessionPromotionProof::for_test(op_b, lease_b.clone(), policy_b, clearance_b);
    journal
        .record_session_at(
            op_b,
            &promo_b,
            "sessions/containment-beta",
            None,
            1_700_000_200,
        )
        .unwrap();
    let commit_b =
        ReconciliationCommitProof::for_test(op_b, lease_b.clone(), policy_b, clearance_b);
    journal
        .mark_manual_reconciliation_with_reason(op_b, &commit_b, 0, "divergencia_de_contencao")
        .unwrap();

    // Fixa `created_at` deterministicamente para provar equivalência byte-a-byte entre
    // duas execuções completamente independentes com tempos de parede diferentes.
    journal
        .execute_test_sql(
            "DROP TRIGGER trg_journal_events_no_update; \
             UPDATE journal_events SET created_at = 1700000000 + id * 10; \
             CREATE TRIGGER trg_journal_events_no_update \
             BEFORE UPDATE ON journal_events \
             BEGIN \
                 SELECT RAISE(ABORT, 'journal_events is append-only'); \
             END;",
        )
        .unwrap();

    journal
}

#[test]
fn exports_deterministic_hash_chained_containment_log() {
    let path_run_1 = unique_db_path("run-1");
    let path_run_2 = unique_db_path("run-2");
    let path_empty = unique_db_path("empty");
    cleanup_db(&path_run_1);
    cleanup_db(&path_run_2);
    cleanup_db(&path_empty);

    // 1. Journal vazio: cadeia ancorada em schema_digest com 0 eventos.
    let empty_journal = SqliteJournal::open(&path_empty).unwrap();
    let empty_bundle = empty_journal.export_chained_journal().unwrap();
    assert_eq!(empty_bundle.format_version, JOURNAL_EXPORT_FORMAT_VERSION);
    assert_eq!(empty_bundle.schema_version, 7);
    assert_eq!(
        empty_bundle.schema_digest,
        compute_journal_schema_digest(7).unwrap()
    );
    assert_eq!(empty_bundle.event_count, 0);
    assert!(empty_bundle.events.is_empty());
    assert_eq!(empty_bundle.chain_head_hash, empty_bundle.schema_digest);
    empty_bundle.verify_chain().unwrap();
    let empty_bytes = empty_journal.export_chained_journal_bytes().unwrap();
    assert_eq!(
        ChainedJournalExportBundle::from_canonical_bytes(&empty_bytes).unwrap(),
        empty_bundle
    );

    // 2. Duas execuções independentes da mesma trilha de contenção devem gerar bytes idênticos.
    let journal_1 = populate_containment_log(&path_run_1);
    let journal_2 = populate_containment_log(&path_run_2);

    let bundle_1 = journal_1.export_chained_journal().unwrap();
    let bytes_1 = journal_1.export_chained_journal_bytes().unwrap();

    let reader_1 = journal_1.open_read_only().unwrap();
    let reader_bundle_1 = reader_1.export_chained_journal().unwrap();
    let reader_bytes_1 = reader_1.export_chained_journal_bytes().unwrap();

    let bundle_2 = journal_2.export_chained_journal().unwrap();
    let bytes_2 = journal_2.export_chained_journal_bytes().unwrap();

    assert_eq!(bundle_1, reader_bundle_1);
    assert_eq!(bytes_1, reader_bytes_1);
    assert_eq!(bundle_1, bundle_2);
    assert_eq!(
        bytes_1, bytes_2,
        "exportação determinística deve produzir saída byte-a-byte idêntica entre execuções independentes"
    );

    // 3. Verifica estrutura, ordenação canônica (id, operation_id) e encadeamento BLAKE3.
    assert_eq!(bundle_1.event_count, 8);
    assert_eq!(bundle_1.events.len(), 8);
    assert_eq!(
        bundle_1.schema_digest,
        compute_journal_schema_digest(bundle_1.schema_version).unwrap()
    );

    let mut expected_prev = bundle_1.schema_digest;
    for window in bundle_1.events.windows(2) {
        let left = (window[0].event.id, window[0].event.operation_id);
        let right = (window[1].event.id, window[1].event.operation_id);
        assert!(
            left < right,
            "eventos exportados devem estar estritamente ordenados por (id, operation_id)"
        );
    }
    for chained in &bundle_1.events {
        assert_eq!(chained.prev_event_hash, expected_prev);
        let recomputed = compute_chained_event_hash(
            &bundle_1.schema_digest,
            &chained.prev_event_hash,
            &chained.event,
        );
        assert_eq!(chained.event_hash, recomputed);
        expected_prev = chained.event_hash;
    }
    assert_eq!(bundle_1.chain_head_hash, expected_prev);
    assert_eq!(
        ChainedJournalExportBundle::from_canonical_bytes(&bytes_1).unwrap(),
        bundle_1
    );

    // 4. Detecção fail-closed de adulteração de cadeia.
    // 4a. Adulteração de campo de evento (`reason`).
    let mut tampered_reason = bundle_1.clone();
    tampered_reason.events[3].event.reason = Some("adulterado".into());
    assert!(matches!(
        tampered_reason.verify_chain(),
        Err(JournalError::ExportIntegrityViolation { .. })
    ));

    // 4b. Adulteração de `to_status` de um evento intermediário.
    let mut tampered_status = bundle_1.clone();
    tampered_status.events[2].event.to_status = Status::Completed;
    assert!(matches!(
        tampered_status.verify_chain(),
        Err(JournalError::ExportIntegrityViolation { .. })
    ));

    // 4c. Quebra do elo `prev_event_hash -> event_hash`.
    let mut tampered_prev = bundle_1.clone();
    tampered_prev.events[4].prev_event_hash = ContentHash::hash(b"forged-prev");
    assert!(matches!(
        tampered_prev.verify_chain(),
        Err(JournalError::ExportIntegrityViolation { .. })
    ));

    // 4d. Troca de ordem entre dois eventos.
    let mut reordered = bundle_1.clone();
    reordered.events.swap(1, 2);
    assert!(matches!(
        reordered.verify_chain(),
        Err(JournalError::ExportIntegrityViolation { .. })
    ));

    // 4e. Remoção silenciosa de um evento mantendo event_count antigo ou atualizado.
    let mut dropped = bundle_1.clone();
    dropped.events.remove(2);
    assert!(matches!(
        dropped.verify_chain(),
        Err(JournalError::ExportIntegrityViolation { .. })
    ));
    dropped.event_count = dropped.events.len();
    assert!(matches!(
        dropped.verify_chain(),
        Err(JournalError::ExportIntegrityViolation { .. })
    ));

    // 4f. Adulteração da seed do schema ou do digest do pacote.
    let mut tampered_schema = bundle_1.clone();
    tampered_schema.schema_digest = ContentHash::hash(b"forged-schema-seed");
    assert!(matches!(
        tampered_schema.verify_chain(),
        Err(JournalError::ExportIntegrityViolation { .. })
    ));

    let mut tampered_bundle_digest = bundle_1.clone();
    tampered_bundle_digest.bundle_digest = ContentHash::hash(b"forged-bundle-digest");
    assert!(matches!(
        tampered_bundle_digest.verify_chain(),
        Err(JournalError::ExportIntegrityViolation { .. })
    ));

    // 4g. Adulteração direta nos bytes canônicos serializados.
    let mut tampered_json = String::from_utf8(bytes_1.clone()).unwrap();
    tampered_json = tampered_json.replacen("divergencia_de_contencao", "divergencia_forjada", 1);
    assert!(matches!(
        ChainedJournalExportBundle::from_canonical_bytes(tampered_json.as_bytes()),
        Err(JournalError::ExportIntegrityViolation { .. })
    ));

    drop(reader_1);
    drop(journal_1);
    drop(journal_2);
    drop(empty_journal);
    cleanup_db(&path_run_1);
    cleanup_db(&path_run_2);
    cleanup_db(&path_empty);
}
