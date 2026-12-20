# Contextos FIPS 204 (ML-DSA-65) — Especificação Normativa v1

Este documento especifica todos os contextos normativos **não vazios** de separação de domínio `ctx` do padrão **FIPS 204 (ML-DSA-65)** ativos na pilha Arkhe e exigidos nos vetores federados de conformidade.

## Regra Normativa

Todo vetor de teste ML-DSA-65 nos manifestos federados em `tests/vectors/` **DEVE** declarar explicitamente o campo `fips204_context_hex` (string hexadecimal minúscula **não vazia** sem prefixo `0x`). O contexto legado vazio (`b""` / `""`) foi removido da verificação ativa e **DEVE** ser rejeitado em modo fail-closed.

Verificadores cross-stack (Rust, WASM, MCP, C2PA e CLI) **DEVEM** passar os bytes decodificados de `fips204_context_hex` como o parâmetro `ctx` na primitiva `ML-DSA.Verify(pk, M, σ, ctx)` da FIPS 204. Um vetor válido sob um contexto **DEVE** ser rejeitado quando verificado sob qualquer outro contexto.

## Contextos Ativos (`Fips204Context::ALL`)

| Identificador | Constante Canônica (`arkhe-verify-primitives`) | Representação ASCII | `fips204_context_hex` | Comprimento (bytes) |
| :--- | :--- | :--- | :--- | ---: |
| `wormgraph-v1` | `arkhe-verify-primitives/src/signature.rs` (`b"arkhe-wormgraph-v1"`) | `"arkhe-wormgraph-v1"` | `"61726b68652d776f726d67726170682d7631"` | `18` |
| `evidential-v2` | `arkhe-verify-primitives/src/signature.rs` (`b"arkhe-evidential-v2"`) | `"arkhe-evidential-v2"` | `"61726b68652d65766964656e7469616c2d7632"` | `19` |
| `evidential-v3` | `arkhe-evidence-client/src/types.rs` (`b"arkhe-evidential-v3"`) | `"arkhe-evidential-v3"` | `"61726b68652d65766964656e7469616c2d7633"` | `19` |
| `afir-v2` | `arkhe-afir/src/signer.rs` (`b"arkhe-afir-v2"`) | `"arkhe-afir-v2"` | `"61726b68652d616669722d7632"` | `13` |
| `rfc0002-v1` | `arkhe-verify-primitives/src/signature.rs` (`b"arkhe-rfc0002-v1"`) | `"arkhe-rfc0002-v1"` | `"61726b68652d726663303030322d7631"` | `16` |
| `c2pa-claim-v1` | `arkhe-verify-primitives/src/signature.rs` (`b"arkhe-c2pa-claim-v1"`) | `"arkhe-c2pa-claim-v1"` | `"61726b68652d633270612d636c61696d2d7631"` | `19` |
| `rbb-evidence-v3` | `arkhe-verify-primitives/src/signature.rs` (`b"ARKHE_RBB_EVIDENCE_V3"`) | `"ARKHE_RBB_EVIDENCE_V3"` | `"41524b48455f5242425f45564944454e43455f5633"` | `21` |
| `rbb-attest-v1` | `arkhe-verify-primitives/src/signature.rs` (`b"ARKHE_RBB_ATTEST_V1"`) | `"ARKHE_RBB_ATTEST_V1"` | `"41524b48455f5242425f4154544553545f5631"` | `19` |
| `chain-mldsa65-v1` | `arkhe-verify-primitives/src/signature.rs` (`b"AKG:CHAIN:MLDSA65:v1"`) | `"AKG:CHAIN:MLDSA65:v1"` | `"414b473a434841494e3a4d4c44534136353a7631"` | `20` |
| `receipt-envelope-v1` | `arkhe-verify-primitives/src/signature.rs` (`b"arkhe-receipt-envelope-v1"`) | `"arkhe-receipt-envelope-v1"` | `"61726b68652d726563656970742d656e76656c6f70652d7631"` | `25` |
| `hybrid-pqc-v1` | `arkhe-crypto-pqc/src/signature.rs` (`b"arkhe-hybrid-pqc-v1"`) | `"arkhe-hybrid-pqc-v1"` | `"61726b68652d6879627269642d7071632d7631"` | `19` |
| `pqc-mldsa87-v1` | `arkhe-verify-primitives/src/signature.rs` (`b"arkhe-pqc-mldsa87-v1"`) | `"arkhe-pqc-mldsa87-v1"` | `"61726b68652d7071632d6d6c64736138372d7631"` | `20` |
| `arkhe-pqc-v1` | `arkhe-verify-primitives/src/signature.rs` (`b"arkhe-pqc-v1"`) | `"arkhe-pqc-v1"` | `"61726b68652d7071632d7631"` | `12` |
| `identity-v1` | `arkhe-verify-primitives/src/signature.rs` (`b"arkhe-identity-v1"`) | `"arkhe-identity-v1"` | `"61726b68652d6964656e746974792d7631"` | `17` |
| `aid-v1` | `arkhe-verify-primitives/src/signature.rs` (`b"arkhe-aid-v1"`) | `"arkhe-aid-v1"` | `"61726b68652d6169642d7631"` | `12` |

## Notas de Implementação

1. **Limite FIPS 204**: O comprimento do contexto `ctx` deve estar entre 1 e 255 bytes conforme a seção 5.2 da FIPS 204 e o registro canônico `Fips204Context::ALL`.
2. **Determinismo dos Vetores**: O gerador canônico de vetores ML-DSA-65 (`arkhe/crates/arkhe-crypto/src/bin/generate_fips204_vectors.rs`, invocado via `cargo run --locked -p arkhe-crypto --bin generate_fips204_vectors -- --check all`) utiliza o núcleo auditado `arkhe-pqc-core` em modo determinístico (`keygen_ml_dsa_65_from_seed` e `sign_deterministic`), garantindo saída reproduzível bit a bit entre execuções de CI.
3. **Alinhamento entre Repositórios**: Esta especificação espelha `docs/FIPS-204-CONTEXTOS.md` no repositório `rafael-arkhe/arkhe`.

## Contexto ML-DSA-87 (`pqc-mldsa87-v1`) e Política de Auditoria Legada

Além dos 13 contextos ML-DSA-65 acima, o registro canônico em `arkhe-verify-primitives` (`rafael-arkhe/arkhe`) inclui o contexto dedicado para assinaturas **ML-DSA-87** do pacote `arkhe-pqc`:

- **Identificador**: `pqc-mldsa87-v1`
- **Constante canônica**: `FIPS204_CTX_PQC_MLDSA87_V1` (`Fips204Context::PqcMldsa87V1`)
- **Representação ASCII**: `"arkhe-pqc-mldsa87-v1"`
- **`fips204_context_hex`**: `"61726b68652d7071632d6d6c64736138372d7631"` (`20` bytes)

### Janela de Depreciação para Auditoria Legada (`legacy-fips204-context-audit`)

- **Assinatura estrita imediata**: Todos os assinadores ativos ML-DSA-65 e ML-DSA-87 emitem exclusivamente contextos não vazios registrados em `Fips204Context`. Não existe flag para gerar assinaturas com contexto vazio (`&[]`) ou divergente.
- **Verificação estrita por padrão**: Toda verificação padrão opera sob `ContextPolicy::Strict` e rejeita contextos vazios ou não registrados em modo fail-closed.
- **Modo de auditoria legado opt-in**: Para auditar artefatos anteriores à migração sem afrouxar a verificação de produção, as crates `arkhe-verify-wasm`, `arkhe-verify`, `arkhe-verify-core`, `arkhe-core`, `arkhe-rfc0002-attestation` e `arkhe-pqc` expõem a feature Cargo não padrão `legacy-fips204-context-audit` e a política explícita `ContextPolicy::LegacyAudit`.
- **Alertas estruturados obrigatórios**: Quando o fallback legado valida uma assinatura pré-migração, o verificador emite um aviso estruturado (`OVB_LEGACY_CONTEXT_USED` para recibos AFiR em `.ovb` assinados com `arkhe-hybrid-pqc-v1`; `RFC0002_LEGACY_EMPTY_CONTEXT_USED` para assinaturas RFC-0002 com `&[]`; `PQC_MLDSA87_LEGACY_EMPTY_CONTEXT_USED` para assinaturas ML-DSA-87 com `&[]`).
- **Remoção programada**: Data de encerramento (`sunset_date`) em `2027-06-30`, rastreada pelo ticket `ARKHE-FIPS204-LEGACY-SUNSET`. Manifestos de produção e bundles WASM nunca devem habilitar `legacy-fips204-context-audit` por padrão.

