//! Testes de costura (seam) para `KeyReleaseGate<FileNonceStore>`.

use arkhe_crypto::{ChallengeError, FileNonceStore, KeyReleaseGate, NonceStore, RemoteAttestation};
use ed25519_dalek::{Signer, SigningKey};
use rand::rngs::OsRng;

fn make_attestation(
    nonce: [u8; 32],
    measurement: [u8; 32],
    epoch: u64,
    sk: &SigningKey,
) -> RemoteAttestation {
    let mut msg = Vec::with_capacity(32 + 32 + 8);
    msg.extend_from_slice(&nonce);
    msg.extend_from_slice(&measurement);
    msg.extend_from_slice(&epoch.to_le_bytes());
    let sig = sk.sign(&msg);
    RemoteAttestation {
        nonce,
        measurement,
        epoch,
        vendor_signature: sig.to_bytes(),
        vendor_public_key: sk.verifying_key().to_bytes(),
    }
}

#[test]
fn key_release_gate_with_file_nonce_store_rejects_replay_across_restart() {
    let dir = tempfile::tempdir().expect("criar diretório temporário");
    let store_path = dir.path().join("key_release_nonces.txt");

    let sk = SigningKey::generate(&mut OsRng);
    let trusted = vec![sk.verifying_key()];
    let measurement = [0x42u8; 32];
    let recipient = [0x99u8; 32];
    let sealed_key = vec![10, 20, 30, 40];

    let (first_nonce, first_att) = {
        let store = FileNonceStore::new(&store_path).expect("abrir FileNonceStore");
        let mut gate = KeyReleaseGate::new(sealed_key.clone(), measurement, store);

        let ch = gate.issue_challenge(recipient, 5, 10);
        let att = make_attestation(ch.nonce, measurement, 10, &sk);

        // Primeira liberação legítima deve retornar a chave selada.
        let released = gate.release(&att, &ch.nonce, &recipient, 10, &trusted);
        assert_eq!(released, Some(sealed_key.clone()));

        // Replay no mesmo processo deve ser rejeitado.
        assert!(gate
            .release(&att, &ch.nonce, &recipient, 10, &trusted)
            .is_none());

        (ch.nonce, att)
    };

    // Reabertura simulando reinício do processo: nonce já consumido continua persistido.
    let reopened_store = FileNonceStore::new(&store_path).expect("reabrir FileNonceStore");
    assert!(reopened_store.is_consumed(&first_nonce));
    assert!(!reopened_store.consume(&first_nonce));

    let mut reopened_gate = KeyReleaseGate::new(sealed_key.clone(), measurement, reopened_store);

    // Replay da atestação anterior após reinício deve ser rejeitado.
    assert!(reopened_gate
        .release(&first_att, &first_nonce, &recipient, 10, &trusted)
        .is_none());

    // Novo desafio emitido após reinício deve ser liberado uma única vez.
    let ch2 = reopened_gate.issue_challenge(recipient, 5, 10);
    let att2 = make_attestation(ch2.nonce, measurement, 10, &sk);
    assert_eq!(
        reopened_gate.release(&att2, &ch2.nonce, &recipient, 10, &trusted),
        Some(sealed_key)
    );
    assert!(reopened_gate
        .release(&att2, &ch2.nonce, &recipient, 10, &trusted)
        .is_none());
}

#[test]
fn key_release_gate_with_file_nonce_store_rejects_unissued_challenge() {
    let dir = tempfile::tempdir().expect("criar diretório temporário");
    let store_path = dir.path().join("unissued_nonces.txt");

    let sk = SigningKey::generate(&mut OsRng);
    let trusted = vec![sk.verifying_key()];
    let measurement = [0x24u8; 32];
    let recipient = [0x88u8; 32];
    let unissued_nonce = [0x77u8; 32];

    {
        let store = FileNonceStore::new(&store_path).expect("abrir FileNonceStore");
        let mut gate = KeyReleaseGate::new(vec![1, 2, 3], measurement, store);
        let att = make_attestation(unissued_nonce, measurement, 10, &sk);
        assert!(gate
            .release(&att, &unissued_nonce, &recipient, 10, &trusted)
            .is_none());
    }

    let reopened = FileNonceStore::new(&store_path).expect("reabrir FileNonceStore");
    assert!(!reopened.is_consumed(&unissued_nonce));
}

#[test]
fn key_release_gate_bounds_pending_challenges_and_handles_epoch_saturation() {
    let dir = tempfile::tempdir().expect("criar diretório temporário");
    let store_path = dir.path().join("bounded_challenges_nonces.txt");
    let store = FileNonceStore::new(&store_path).expect("abrir FileNonceStore");

    let sk = SigningKey::generate(&mut OsRng);
    let trusted = vec![sk.verifying_key()];
    let measurement = [0x33u8; 32];
    let recipient = [0x55u8; 32];
    let sealed_key = vec![7, 8, 9, 10];

    let mut gate =
        KeyReleaseGate::with_max_pending_challenges(sealed_key.clone(), measurement, store, 2);

    // Preenche a capacidade máxima com 2 desafios ativos (expiram na época 15).
    let ch1 = gate
        .try_issue_challenge(recipient, 5, 10)
        .expect("primeiro desafio deve ser emitido");
    let ch2 = gate
        .try_issue_challenge(recipient, 5, 10)
        .expect("segundo desafio deve ser emitido");
    assert_ne!(ch1.nonce, ch2.nonce);

    // Enquanto ambos estiverem ativos, uma 3ª emissão deve falhar fechado por capacidade.
    let err = gate
        .try_issue_challenge(recipient, 5, 12)
        .expect_err("emissão acima de max_pending com desafios ativos deve falhar fechado");
    assert_eq!(err, ChallengeError::CapacityExceeded { max_pending: 2 });

    // Após a expiração dos anteriores (época 16 > 15), a poda via `retain` sob saturação libera espaço.
    let ch3 = gate
        .try_issue_challenge(recipient, 5, 16)
        .expect("poda de expirados sob saturação deve permitir nova emissão");
    let att3 = make_attestation(ch3.nonce, measurement, 16, &sk);
    assert_eq!(
        gate.release(&att3, &ch3.nonce, &recipient, 16, &trusted),
        Some(sealed_key.clone())
    );

    // Saturação aritmética em `u64::MAX`: não pode causar overflow/panic e permanece válido em `u64::MAX`.
    let ch_sat = gate
        .try_issue_challenge(recipient, 10, u64::MAX - 2)
        .expect("emissão próxima a u64::MAX deve saturar sem overflow");
    assert_eq!(ch_sat.expires_at, u64::MAX);
    let att_sat = make_attestation(ch_sat.nonce, measurement, u64::MAX, &sk);
    assert_eq!(
        gate.release(&att_sat, &ch_sat.nonce, &recipient, u64::MAX, &trusted),
        Some(sealed_key)
    );
}
