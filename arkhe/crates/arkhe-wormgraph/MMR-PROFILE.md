# MMR-PROFILE: Estrutura da Merkle Mountain Range (WormGraph)

Este componente segue integralmente a especificação normativa **`AKG-MMR-v2`** definida em [`spec/mmr-profile-v2.md`](../../../spec/mmr-profile-v2.md) e implementada pela crate compartilhada `no_std` `arkhe-mmr` (`crates/arkhe-mmr/`).

Em caso de qualquer divergência, [`spec/mmr-profile-v2.md`](../../../spec/mmr-profile-v2.md) e os vetores de teste em `tests/golden_vectors.json` são a fonte normativa única. (`spec/mmr-profile-v1.md` foi substituída por `AKG-MMR-v2`.)

## Resumo dos Parâmetros Normativos (`AKG-MMR-v2`)

1. **Domain Separation (`BLAKE3`, 32 bytes)**:
   * **Folhas (Leaf Nodes)**: `LeafHash = BLAKE3(0x00 || leaf)`
   * **Nós Internos (Parent Nodes)**: `NodeHash = BLAKE3(0x01 || left || right)`
   * **Bagging de Picos (Bag Hash)**: `BagHash = BLAKE3(0x02 || total_leaves_u64_le || right_acc || left_peak)`
2. **Peak Ordering**:
   * Os picos da floresta (peaks) são ordenados da **esquerda para a direita** (do maior para o menor em altura).
3. **Bagging Direction & Single Peak**:
   * O agrupamento dos picos (bagging) ocorre estritamente da **direita para a esquerda**, prefixando o total de folhas como `u64` little-endian (8 bytes).
   * Quando há exatamente um pico (número de folhas potência de dois), a raiz é o próprio pico diretamente, sem aplicar `BagHash`.
4. **Empty Tree**:
   * Para uma árvore vazia (`total_leaves == 0`), a raiz determinística é `BLAKE3("")` = `af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262`.
5. **Inclusion & Consistency Proof Formats**:
   * Provas de inclusão são O(log N), versionadas com `profile: "AKG-MMR-v2"`, contendo `leaf_index`, `total_leaves`, vetor de hashes (`hashes` / `siblings`) e vetor de direções (`"right"`, `"left"`, `"bag_peak_<i>"`).
   * Provas de consistência M-para-N são O(log N), versionadas com `profile: "AKG-MMR-v2"`, contendo `old_size`, `new_size`, `old_peaks`, `right_siblings` e `new_peaks`.
   * Todas as funções de verificação validam limites antes do hashing e retornam erros tipados sem nunca entrar em pânico.
6. **ProfileRef Digest**:
   * `BLAKE3("AKG-MMR-v2")` = `bc41aa7e27ef8ae51274f5c7ace829c5635e58ddcfcc02d9f7939ad88991143d`.
