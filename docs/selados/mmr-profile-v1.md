# Guia Complementar (pt-BR) — Perfil Normativo Arkhe MMR v1 (`spec/mmr-profile-v1.md`)

> **Aviso de imutabilidade:** este documento é um **guia complementar não normativo** em português do Brasil (`pt-BR`). O artefato normativo original [`spec/mmr-profile-v1.md`](../../spec/mmr-profile-v1.md) está selado criptograficamente em [`arkhe-t0/T0.json`](../../arkhe-t0/T0.json) e não deve ser alterado.

## Resumo do artefato selado

- **Artefato normativo:** `spec/mmr-profile-v1.md` (Perfil `AKG-MMR-v1`)
- **Manifesto de integridade:** `arkhe-t0/T0.json` (`schema_version`: `arkhe-t0-v1`)
- **SHA-256 selado:** `726cbbc3fcc83f119e4da52510622ffa2d5511d232100c8db200eb37388f6f8a`
- **ProfileRef Digest:** `3b40ead9d6cc0d6bee7aa16bd690e504b0b468672c2e8f388238a40de6a79223`
- **Classificação de maturidade:** `THEOREM` (normativo)

## Escopo técnico em pt-BR

O perfil normativo `AKG-MMR-v1` define os parâmetros determinísticos da implementação de Merkle Mountain Range (MMR) do Arkhe para eliminar ambiguidades em árvores cujo número de folhas não é potência de dois:

1. **Separação de domínio:**
   - Folha: `LeafHash = BLAKE3(0x00 || leaf)`
   - Nó interno: `NodeHash = BLAKE3(0x01 || left || right)`
   - Agrupamento de picos (*bagging*): `BagHash = BLAKE3(0x02 || size_prefix || right_peak || acc_left_peaks)`
2. **Ordem de agrupamento:** da direita para a esquerda, combinando picos iterativamente a partir do pico mais à direita.
3. **Pico único:** quando a árvore contém apenas um pico (potência de dois), a raiz é o próprio pico, sem aplicar `BagHash`.
4. **Árvore vazia:** quando `total_leaves == 0`, a raiz determinística é `BLAKE3("")` (`af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262`).
5. **Prefixo de tamanho:** o total de folhas (inteiro `u64` de 8 bytes em *little-endian*) é incluído no `BagHash` para impedir confusão entre tamanhos distintos.
6. **Convenção de índice:** a folha mais à esquerda tem índice `0`, com inserção estritamente *append-only* à direita.

## Verificação criptográfica

Para confirmar localmente que o artefato selado permanece íntegro:

```bash
sha256sum spec/mmr-profile-v1.md
# Esperado: 726cbbc3fcc83f119e4da52510622ffa2d5511d232100c8db200eb37388f6f8a
```
