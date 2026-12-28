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
    let store_path = dir.path().join("bounded_nonces.txt");
    let store = FileNonceStore::new(&store_path).expect("abrir FileNonceStore");

    let sk = SigningKey::generate(&mut OsRng);
    let trusted = vec![sk.verifying_key()];
    let measurement = [0x33u8; 32];
    let recipient = [0x66u8; 32];
    let sealed_key = vec![7, 8, 9];

    let mut gate =
        KeyReleaseGate::with_max_pending_challenges(sealed_key.clone(), measurement, store, 2);

    // Emite desafios até o teto configurado (2).
    let ch1 = gate
        .try_issue_challenge(recipient, 2, 10)
        .expect("primeiro desafio deve caber no teto");
    let ch2 = gate
        .try_issue_challenge(recipient, 5, 10)
        .expect("segundo desafio deve caber no teto");

    // Terceiro desafio na mesma época deve falhar fechado por capacidade excedida.
    assert_eq!(
        gate.try_issue_challenge(recipient, 5, 10).unwrap_err(),
        ChallengeError::CapacityExceeded
    );

    // Avançando a época para além da expiração de ch1 (expires_at = 12), a poda automática libera espaço.
    let ch3 = gate
        .try_issue_challenge(recipient, 5, 13)
        .expect("poda de expirados deve liberar capacidade para novo desafio");

    // ch1 expirado/podado não libera a chave; ch2 ainda válido na época 13 libera a chave.
    let att1 = make_attestation(ch1.nonce, measurement, 13, &sk);
    assert!(gate
        .release(&att1, &ch1.nonce, &recipient, 13, &trusted)
        .is_none());

    let att2 = make_attestation(ch2.nonce, measurement, 13, &sk);
    assert_eq!(
        gate.release(&att2, &ch2.nonce, &recipient, 13, &trusted),
        Some(sealed_key.clone())
    );

    // Saturação aritmética em u64::MAX não deve entrar em panic nem sofrer wrap-around.
    let ch_max = gate
        .try_issue_challenge(recipient, 10, u64::MAX)
        .expect("u64::MAX + ttl deve saturar sem panic");
    assert_eq!(ch_max.expires_at, u64::MAX);

    let att_max = make_attestation(ch_max.nonce, measurement, u64::MAX, &sk);
    assert_eq!(
        gate.release(&att_max, &ch_max.nonce, &recipient, u64::MAX, &trusted),
        Some(sealed_key)
    );

    // Comportamento fail-closed sob PoisonError: desafio ativo e novas emissões falham fechado sem panic.
    let ch_active = gate
        .try_issue_challenge(recipient, 5, 20)
        .expect("emissão antes do envenenamento deve suceder");
    let att_active = make_attestation(ch_active.nonce, measurement, 20, &sk);

    gate.poison_issuer_for_test();
    assert_eq!(
        gate.try_issue_challenge(recipient, 5, 20).unwrap_err(),
        ChallengeError::LockPoisoned
    );
    assert!(gate
        .release(&att_active, &ch_active.nonce, &recipient, 20, &trusted)
        .is_none());
    let _ = ch3;
}
