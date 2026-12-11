# Perfil MMR Arkhe v1 (AKG-MMR-v1) — SUBSTITUÍDO

Idioma: Português (canônico) | [English](../docs/en/spec/mmr-profile-v1.md)

> **Status: SUBSTITUÍDO.** Este documento foi substituído por [`spec/mmr-profile-v2.md`](./mmr-profile-v2.md) (**`AKG-MMR-v2`**), que congela a especificação canônica única para folhas, nós internos, empacotamento de picos da direita para a esquerda (*right-to-left peak bagging*), provas de inclusão O(log N), provas de consistência M-para-N O(log N) e validação estrita de entrada sem pânico (*no-panic*) em todas as pilhas nativa, móvel e WASM.
>
> Todos os verificadores DEVEM exigir `profile == "AKG-MMR-v2"` e rejeitar provas legadas `AKG-MMR-v1` ou sem versão.

## Referência Histórica (`AKG-MMR-v1`)

| Parâmetro | Valor |
| :--- | :--- |
| **Separação de Domínio** | `LeafHash = BLAKE3(0x00 \|\| leaf)`<br>`NodeHash = BLAKE3(0x01 \|\| left \|\| right)`<br>`BagHash = BLAKE3(0x02 \|\| size_prefix \|\| right_peak \|\| acc_left_peaks)` |
| **Ordem de Empacotamento (Bagging)** | Direita para a esquerda |
| **Pico Único** | Retornado diretamente |
| **Árvore Vazia** | `BLAKE3("")` = `af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262` |
| **Prefixo de Tamanho** | Incluído (`u64` little-endian) |
| **Convenção de Índice** | A folha mais à esquerda é 0 |
| **Digest Histórico de ProfileRef** | `3b40ead9d6cc0d6bee7aa16bd690e504b0b468672c2e8f388238a40de6a79223` |
