//! Testes de integração para ordenação WAL-antes-de-testemunhas, rollback em falha
//! de quórum e rejeição de equivocação em `arkhe-evidence-service`.

use std::sync::Arc;

use arkhe_evidence_client::{
    PinnedEnclaveTrust, RpcRequest, RpcResponse, SignedCheckpoint, TeePlatform,
};
use arkhe_evidence_service::enclave::{EnclaveSigner, SealedEnclaveSigner};
use arkhe_evidence_service::service::TeeEvidentialService;
use arkhe_evidence_service::witness::{InMemoryWitness, RemoteWitness, WitnessQuorumAnchor};
use ed25519_dalek::SigningKey as Ed25519SigningKey;
use tempfile::tempdir;

#[test]
fn unwritable_wal_path_preserves_witness_state_and_allows_clean_recovery() {
    let dir = tempdir().expect("tempdir");
    // Aponta o WAL para um diretório existente, fazendo com que a abertura/escrita falhe.
    let bad_wal_path = dir.path().join("wal-is-directory");
    std::fs::create_dir(&bad_wal_path).expect("create dir at wal path");

    let root_sk = Ed25519SigningKey::from_bytes(&[0x44u8; 32]);
    let measurement = "cc".repeat(32);
    let signer = Arc::new(
        SealedEnclaveSigner::provision(TeePlatform::HsmKms, measurement.clone(), &root_sk)
            .expect("provision signer"),
    );
    let w1 = Arc::new(InMemoryWitness::new("w-alpha", [1u8; 32]));
    let w2 = Arc::new(InMemoryWitness::new("w-beta", [2u8; 32]));
    let w3 = Arc::new(InMemoryWitness::new("w-gamma", [3u8; 32]));
    let trust = PinnedEnclaveTrust {
        expected_platform: TeePlatform::HsmKms,
        expected_measurement_hex: measurement,
        attestation_root_public_key_hex: hex::encode(root_sk.verifying_key().to_bytes()),
        pinned_public_key_hex: signer.public_key_hex(),
        trusted_witnesses: vec![
            w1.trusted_descriptor(),
            w2.trusted_descriptor(),
            w3.trusted_descriptor(),
        ],
        witness_quorum_threshold: 2,
        expected_rtmr_hex: None,
        tdx_pccs_url: None,
        tdx_collateral_cache_dir: None,
        tdx_collateral_ttl_secs: None,
        tdx_offline_cache_only: false,
        require_hardware_tdx_quote: false,
    };
    let quorum = Arc::new(
        WitnessQuorumAnchor::new(
            vec![
                Arc::clone(&w1) as _,
                Arc::clone(&w2) as _,
                Arc::clone(&w3) as _,
            ],
            2,
            trust.clone(),
        )
        .expect("quorum"),
    );

    // `open` lê o WAL apenas se `wal_path` for arquivo; para simular falha real de escrita
    // no caminho WAL, criamos primeiro o serviço sobre um caminho válido e substituímos
    // o destino por um diretório antes do append.
    let wal_path = dir.path().join("live.wal");
    let svc = TeeEvidentialService::open(
        wal_path.clone(),
        Arc::clone(&signer) as _,
        Arc::clone(&quorum),
    )
    .expect("open service");
    std::fs::create_dir(&wal_path).expect("replace wal path with directory");

    let resp = svc.handle_request(RpcRequest::Append {
        payload: b"falha-disco-real".to_vec(),
    });
    assert!(
        matches!(resp, RpcResponse::Err(ref msg) if msg.contains("wal write failed")),
        "esperado erro de WAL ao escrever sobre diretório: {resp:?}"
    );
    assert_eq!(w1.last_seen(), None);
    assert_eq!(w2.last_seen(), None);
    assert_eq!(w3.last_seen(), None);

    // Remove o diretório para restaurar o caminho WAL e confirma recuperação limpa.
    std::fs::remove_dir(&wal_path).expect("remove blocking directory");
    let recovered = svc.handle_request(RpcRequest::Append {
        payload: b"recuperado-apos-falha-disco".to_vec(),
    });
    let receipt = match recovered {
        RpcResponse::Receipt(r) => r,
        other => panic!("esperado Receipt após recuperação: {other:?}"),
    };
    assert_eq!(receipt.tree_size, 1);
    receipt
        .checkpoint
        .verify_pinned(&trust)
        .expect("checkpoint válido");
    assert_eq!(w1.last_seen(), Some((1, receipt.mmr_root_hex.clone())));
}

#[test]
fn quorum_rejects_equivocating_checkpoint_across_all_witnesses() {
    let root_sk = Ed25519SigningKey::from_bytes(&[0x55u8; 32]);
    let measurement = "dd".repeat(32);
    let signer = Arc::new(
        SealedEnclaveSigner::provision(TeePlatform::HsmKms, measurement.clone(), &root_sk)
            .expect("provision signer"),
    );
    let w1 = Arc::new(InMemoryWitness::new("w1", [21u8; 32]));
    let w2 = Arc::new(InMemoryWitness::new("w2", [22u8; 32]));
    let w3 = Arc::new(InMemoryWitness::new("w3", [23u8; 32]));
    let trust = PinnedEnclaveTrust {
        expected_platform: TeePlatform::HsmKms,
        expected_measurement_hex: measurement,
        attestation_root_public_key_hex: hex::encode(root_sk.verifying_key().to_bytes()),
        pinned_public_key_hex: signer.public_key_hex(),
        trusted_witnesses: vec![
            w1.trusted_descriptor(),
            w2.trusted_descriptor(),
            w3.trusted_descriptor(),
        ],
        witness_quorum_threshold: 2,
        expected_rtmr_hex: None,
        tdx_pccs_url: None,
        tdx_collateral_cache_dir: None,
        tdx_collateral_ttl_secs: None,
        tdx_offline_cache_only: false,
        require_hardware_tdx_quote: false,
    };
    let quorum = WitnessQuorumAnchor::new(
        vec![
            Arc::clone(&w1) as Arc<dyn RemoteWitness>,
            Arc::clone(&w2) as _,
            Arc::clone(&w3) as _,
        ],
        2,
        trust,
    )
    .expect("quorum");

    let build_cp = |tree_size: u64, root_byte: u8, ts: u64| {
        let root = [root_byte; 32];
        let hash = [0x99u8; 32];
        let msg = SignedCheckpoint::signing_bytes(tree_size, &root, &hash, ts);
        let sig = signer.sign_checkpoint(&msg).expect("sign");
        SignedCheckpoint {
            tree_size,
            mmr_root_hex: hex::encode(root),
            latest_record_hash_hex: hex::encode(hash),
            timestamp: ts,
            public_key_hex: signer.public_key_hex(),
            signature_hex: hex::encode(sig),
            attestation: signer.attestation(),
            witness_cosignatures: Vec::new(),
        }
    };

    quorum
        .anchor_and_cosign(build_cp(1, 0xAA, 1_700_000_010))
        .expect("checkpoint 1 válido");

    // Equivocação no mesmo tree_size=1 com outra raiz MMR deve falhar no quórum.
    let err = quorum
        .anchor_and_cosign(build_cp(1, 0xBB, 1_700_000_011))
        .expect_err("quórum deve rejeitar equivocação");
    assert!(
        err.to_string().contains("equivocation") || err.to_string().contains("quorum"),
        "erro inesperado: {err}"
    );
}
