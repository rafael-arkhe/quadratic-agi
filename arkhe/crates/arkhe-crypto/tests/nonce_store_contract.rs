//! Testes de contrato parametrizados para implementações de `NonceStore`.

use arkhe_crypto::{FileNonceStore, InMemoryNonceStore, NonceStore};

fn assert_nonce_store_contract<S: NonceStore>(store: &S) {
    let nonce_a = [0x11u8; 32];
    let nonce_b = [0x22u8; 32];

    // Antes do consumo, nenhum nonce deve constar como consumido.
    assert!(!store.is_consumed(&nonce_a));
    assert!(!store.is_consumed(&nonce_b));

    // O primeiro consumo deve retornar true e marcar apenas o nonce consumido.
    assert!(store.consume(&nonce_a));
    assert!(store.is_consumed(&nonce_a));
    assert!(!store.is_consumed(&nonce_b));

    // Rejeição de replay duplicado: segunda chamada retorna false.
    assert!(!store.consume(&nonce_a));
    assert!(store.is_consumed(&nonce_a));

    // Um nonce independente deve ser aceito uma vez e rejeitado no replay.
    assert!(store.consume(&nonce_b));
    assert!(store.is_consumed(&nonce_b));
    assert!(!store.consume(&nonce_b));
}

#[test]
fn contract_in_memory() {
    let store = InMemoryNonceStore::new();
    assert_nonce_store_contract(&store);
}

#[test]
fn contract_file() {
    let dir = tempfile::tempdir().expect("criar diretório temporário para FileNonceStore");
    let path = dir.path().join("nonces.txt");

    {
        let store = FileNonceStore::new(&path).expect("abrir FileNonceStore");
        assert_nonce_store_contract(&store);
    }

    // Persistência após drop + reabertura: nonces consumidos permanecem bloqueados.
    let reopened = FileNonceStore::new(&path).expect("reabrir FileNonceStore");
    let nonce_a = [0x11u8; 32];
    let nonce_b = [0x22u8; 32];
    let nonce_c = [0x33u8; 32];

    assert!(reopened.is_consumed(&nonce_a));
    assert!(!reopened.consume(&nonce_a));
    assert!(reopened.is_consumed(&nonce_b));
    assert!(!reopened.consume(&nonce_b));

    // Novo nonce após reabertura é aceito uma vez e bloqueado em seguida.
    assert!(!reopened.is_consumed(&nonce_c));
    assert!(reopened.consume(&nonce_c));
    assert!(reopened.is_consumed(&nonce_c));
    assert!(!reopened.consume(&nonce_c));
}
