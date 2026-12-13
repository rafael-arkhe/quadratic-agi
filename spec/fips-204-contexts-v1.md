# Contextos FIPS 204 (ML-DSA-65) — Especificação Normativa v1

Este documento especifica os contextos normativos de separação de domínio `ctx` do padrão **FIPS 204 (ML-DSA-65)** ativos na pilha Arkhe e exigidos nos vetores federados de conformidade.

## Regra Normativa

Todo vetor de teste ML-DSA-65 nos manifestos federados em `tests/vectors/` **DEVE** declarar explicitamente o campo `fips204_context_hex` (string hexadecimal minúscula sem prefixo `0x`, ou `""` para o contexto vazio `&[]`).

Verificadores cross-stack (Rust, WASM, MCP, C2PA e CLI) **DEVEM** passar os bytes decodificados de `fips204_context_hex` como o parâmetro `ctx` na primitiva `ML-DSA.Verify(pk, M, σ, ctx)` da FIPS 204. Um vetor válido sob um contexto **DEVE** ser rejeitado quando verificado sob qualquer outro contexto.

## Contextos Ativos (`Fips204Context::ALL`)

| Identificador | Constante Canônica (`arkhe-verify-primitives`) | Representação ASCII | `fips204_context_hex` | Comprimento (bytes) |
| :--- | :--- | :--- | :--- | ---: |
| `legacy-empty` | `FIPS204_CTX_LEGACY_EMPTY` | `""` (vazio) | `""` | `0` |
| `arkhe-wormgraph-v1` | `FIPS204_CTX_WORMGRAPH_V1` | `"arkhe-wormgraph-v1"` | `"61726b68652d776f726d67726170682d7631"` | `18` |
| `arkhe-evidential-v2` | `FIPS204_CTX_EVIDENTIAL_V2` | `"arkhe-evidential-v2"` | `"61726b68652d65766964656e7469616c2d7632"` | `19` |
| `arkhe-evidential-v3` | `FIPS204_CTX_EVIDENTIAL_V3` | `"arkhe-evidential-v3"` | `"61726b68652d65766964656e7469616c2d7633"` | `19` |
| `arkhe-afir-v2` | `FIPS204_CTX_AFIR_V2` | `"arkhe-afir-v2"` | `"61726b68652d616669722d7632"` | `13` |
| `arkhe-rfc0002-v1` | `FIPS204_CTX_RFC0002_V1` | `"arkhe-rfc0002-v1"` | `"61726b68652d726663303030322d7631"` | `16` |
| `arkhe-c2pa-claim-v1` | `FIPS204_CTX_C2PA_CLAIM_V1` | `"arkhe-c2pa-claim-v1"` | `"61726b68652d633270612d636c61696d2d7631"` | `19` |
| `ARKHE_RBB_EVIDENCE_V3` | `FIPS204_CTX_RBB_EVIDENCE_V3` | `"ARKHE_RBB_EVIDENCE_V3"` | `"41524b48455f5242425f45564944454e43455f5633"` | `21` |
| `ARKHE_RBB_ATTEST_V1` | `FIPS204_CTX_RBB_ATTEST_V1` | `"ARKHE_RBB_ATTEST_V1"` | `"41524b48455f5242425f4154544553545f5631"` | `19` |
| `AKG:CHAIN:MLDSA65:v1` | `FIPS204_CTX_CHAIN_MLDSA65_V1` | `"AKG:CHAIN:MLDSA65:v1"` | `"414b473a434841494e3a4d4c44534136353a7631"` | `20` |
| `arkhe-receipt-envelope-v1` | `FIPS204_CTX_RECEIPT_ENVELOPE_V1` | `"arkhe-receipt-envelope-v1"` | `"61726b68652d726563656970742d656e76656c6f70652d7631"` | `25` |
| `arkhe-hybrid-pqc-v1` | `FIPS204_CTX_HYBRID_PQC_V1` | `"arkhe-hybrid-pqc-v1"` | `"61726b68652d6879627269642d7071632d7631"` | `19` |

## Notas de Implementação

1. **Limite FIPS 204**: O comprimento do contexto `ctx` não pode exceder 255 bytes conforme a seção 5.2 da FIPS 204.
2. **Determinismo dos Vetores**: Os geradores de vetores ML-DSA-65 (`scripts/generate_afir_vectors.py` e `scripts/generate_rfc0002_vectors.py`) utilizam a implementação de referência `fips204` em modo determinístico (`keygen_from_seed` e `try_sign_with_seed([0u8; 32], message, ctx)`), garantindo saída reproduzível bit a bit entre execuções de CI.
3. **Alinhamento entre Repositórios**: Esta especificação espelha `docs/FIPS-204-CONTEXTOS.md` no repositório `rafael-arkhe/arkhe`.
