# Perfil MMR Arkhe v1 (`AKG-MMR-v1`) — SUBSTITUÍDO

Idioma: Português (referência não selada) | [English](../../en/spec/mmr-profile-v1.md)

> **Status: SUBSTITUÍDO.** Este documento é uma referência informativa em português do Brasil (`pt-BR`) fora do escopo congelado do marco **T0**. O artefato normativo histórico original (selado e imutável em inglês, conforme `arkhe-t0/T0.json`) permanece preservado bit a bit em [`spec/mmr-profile-v1.md`](../../../spec/mmr-profile-v1.md).
>
> Este perfil foi substituído por [`spec/mmr-profile-v2.md`](../../../spec/mmr-profile-v2.md) (**`AKG-MMR-v2`**), que congela a especificação canônica única para folhas, nós internos, empacotamento (bagging) de picos da direita para a esquerda, provas de inclusão O(log N), provas de consistência M-para-N O(log N) e validação estrita de entrada sem pânico em todas as pilhas nativa, móvel e WASM.
>
> Todos os verificadores DEVEM exigir `profile == "AKG-MMR-v2"` e rejeitar provas legadas `AKG-MMR-v1` ou sem versão.

Este documento preserva em português os parâmetros normativos históricos da implementação Merkle Mountain Range (MMR) do Arkhe v1, originalmente projetados para eliminar ambiguidades em árvores cujo número de folhas não é potência de dois.

## Parâmetros do Perfil (`AKG-MMR-v1`)

| Parâmetro | Valor | Justificativa |
| :--- | :--- | :--- |
| **Separação de Domínio** | `LeafHash = BLAKE3(0x00 \|\| leaf)`<br>`NodeHash = BLAKE3(0x01 \|\| left \|\| right)`<br>`BagHash = BLAKE3(0x02 \|\| size_prefix \|\| right_peak \|\| acc_left_peaks)` | Separação estrita de domínio entre folhas, nós internos e hashes de empacotamento (bagging). |
| **Ordem de Bagging** | **Direita para a esquerda** | Os picos são combinados iterativamente começando pelo pico mais à direita. |
| **Pico Único** | **Retornado diretamente** | Quando a árvore contém um único pico (contagem de folhas potência de dois), o hash raiz é esse pico diretamente, sem aplicar `BagHash`. |
| **Árvore Vazia** | `BLAKE3("")` = `af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262` | Quando `total_leaves == 0`, o hash raiz determinístico é o digest `BLAKE3` de 32 bytes da fatia de bytes vazia. |
| **Prefixo de Tamanho** | **Incluído** | A contagem total de folhas (como um `u64` little-endian de 8 bytes) é incluída no hash de empacotamento para evitar confusão entre tamanhos distintos. |
| **Convenção de Índice** | **Folha mais à esquerda é 0** | Convenção append-only, adicionando folhas à direita. |

## Digest `ProfileRef`
3b40ead9d6cc0d6bee7aa16bd690e504b0b468672c2e8f388238a40de6a79223
