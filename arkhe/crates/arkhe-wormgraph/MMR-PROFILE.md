# MMR-PROFILE: Estrutura da Merkle Mountain Range (WormGraph)

Este componente segue integralmente a especificação normativa **`AKG-MMR-v1`** definida em [`spec/mmr-profile-v1.md`](../../../spec/mmr-profile-v1.md) e implementada pela crate compartilhada `arkhe-mmr` (`crates/arkhe-mmr/`).

Em caso de qualquer divergência, `spec/mmr-profile-v1.md` e os vetores de teste em `tests/golden_vectors.json` são a fonte normativa única.

## Resumo dos Parâmetros Normativos (`AKG-MMR-v1`)

1. **Domain Separation (`BLAKE3`, 32 bytes)**:
   * **Folhas (Leaf Nodes)**: `LeafHash = BLAKE3(0x00 || leaf)`
   * **Nós Internos (Parent Nodes)**: `NodeHash = BLAKE3(0x01 || left || right)`
   * **Bagging de Picos (Bag Hash)**: `BagHash = BLAKE3(0x02 || total_leaves_u64_le || right_peak || left_peak)`
2. **Peak Ordering**:
   * Os picos da floresta (peaks) são ordenados da **esquerda para a direita** (do maior para o menor em altura).
3. **Bagging Direction & Single Peak**:
   * O agrupamento dos picos (bagging) ocorre estritamente da **direita para a esquerda**, prefixando o total de folhas como `u64` little-endian (8 bytes).
   * Quando há exatamente um pico (número de folhas potência de dois), a raiz é o próprio pico diretamente, sem aplicar `BagHash`.
4. **Empty Tree**:
   * Para uma árvore vazia (`total_leaves == 0`), a raiz determinística é `BLAKE3("")` = `af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262`.
5. **Inclusion Proof Format**:
   * Provas de inclusão são O(log N), versionadas com `profile: "AKG-MMR-v1"`, contendo `leaf_index`, `total_leaves`, vetor de hashes (`hashes` / `siblings`) e vetor de direções (`"right"`, `"left"`, `"bag_peak_<i>"`), verificáveis offline tanto em código nativo quanto em WASM.
