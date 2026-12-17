# arkhe-jules-kernel

Kernel criptográfico de contenção em duas fases (`ContainmentGate`), registro de chaves por papel (`TrustedKeyRegistry`) e manifesto de raiz de confiança (`TrustRootManifest`) para o `arkhe-jules`.

## Rotação de `pinned_model_weights_hash` (`arkhe-semantic-safety-v2` -> `arkhe-semantic-safety-v3`)

A partir da versão `arkhe-semantic-safety-v3`, o classificador semântico do sidecar (`arkhe-jules-safety-sidecar`) substitui os mapas lexicais planos por uma AST de política bilíngue (`EN` e `pt-BR`) em `SemanticModelWeights::policy_ast` — cobrindo predicados de ação de mutação/curto-circuito e invariantes de segurança protegidos (manipulador de admissão, verificação `Ed25519`, quórum de assinantes, expiração de `permit` e `safety lease`) — combinada à normalização Unicode em passagem única (`NormalizedStream`) e vinculada criptograficamente ao digest `BLAKE3` calculado por `arkhe_jules_safety_sidecar::default_model_weights_hash()`.

Como `ContainmentGate::verify_safety_clearance` falha de forma fechada (`ModelWeightsHashMismatch`) sempre que `SafetyClearance::model_weights_hash` diverge de `TrustedKeyRegistry::pinned_model_weights_hash()`, a atualização do sidecar exige rotação coordenada do `TrustRootManifest`:

1. **Obter o novo digest `BLAKE3` dos pesos v3:** compile ou inspecione o binário `arkhe-jules-safety-sidecar` atualizado e registre o valor de `default_model_weights_hash()` (ou o hash do arquivo somente leitura passado em `--weights-path`).
2. **Emitir e assinar novo `TrustRootManifest`:** incremente `version` e assine o manifesto com a chave raiz chamando `TrustRootManifest::sign_with_model_weights_hash(..., v3_weights_hash, &root_signing_key)`.
3. **Atualizar a inicialização do sidecar:** configure `--expected-weights-hash <v3_weights_hash>` no processo `arkhe-jules-safety-sidecar` para impedir inicialização com pesos divergentes.
4. **Publicar o manifesto no daemon/kernel:** ao carregar o novo `TrustRootManifest` via `TrustRootManifest::verify_and_build_registry`, o `TrustedKeyRegistry` passa a aceitar apenas `SafetyClearance` assinados sob `arkhe-semantic-safety-v3` e rejeita deterministicamente tokens antigos emitidos sob `arkhe-semantic-safety-v2` ou `arkhe-semantic-safety-v1`.

## Verificação local

```bash
cargo test --manifest-path Cargo.toml -p arkhe-jules-safety-sidecar -p arkhe-jules-kernel -p arkhe-jules-daemon
```
