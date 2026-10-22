# MMR-PROFILE: Estrutura da Merkle Mountain Range (WormGraph)

O projeto Arkhe utiliza uma Merkle Mountain Range (MMR) no componente `arkhe-wormgraph`. Para garantir paridade determinística absoluta, determinamos e fixamos os seguintes 7 pontos estruturais:

## 1. Domain Separation
* **Folhas (Leaf Nodes)**: O cálculo do hash de um nó folha é prefixado com o byte de domínio `0x00`.
  * Estrutura: `BLAKE3(0x00 || index_u64_le || data)`
* **Nós Internos (Parent Nodes)**: O cálculo do hash de um nó interno é prefixado com o byte de domínio `0x01`.
  * Estrutura: `BLAKE3(0x01 || left_hash || right_hash)`
* **Nó Raiz Acumulado (Bagged Root)**: A operação de bagging é identificada pelo contexto `arkhe:mmr:bagged_root:v1`.

## 2. Peak Ordering
* Os picos da floresta (peaks) da MMR são mantidos em ordem, listados sempre da **esquerda para a direita** (do maior para o menor em termos de altura da sub-árvore que representam).

## 3. Bagging Direction
* O agrupamento dos picos (bagging) para formar a raiz (root hash) efetua-se rigorosamente da **direita para a esquerda** (right-to-left bagging).
* Este método acumula pares repetidamente combinando o pico atual à direita com o acumulador corrente.

## 4. Accumulator Initialization (Acc Init)
* Na operação de hash_bag (bagging), para se distinguir de forma segura o caso em que o acumulador (`acc`) inicia vazio (None) e evitar ambiguidades em árvores com extensões predeterminadas, a inicialização/marcação obedece a uma flag de ausência (podendo-se utilizar os bytes de marcação `0x00` ou `0x01` a nível de stream para prevenir falsificações por ambiguidade de tamanho).
* Além disso, a raiz ensacada recebe como prefixo o tamanho total de folhas (`leaf_count` codificado em 8 bytes little-endian).

## 5. Empty Tree
* Quando a MMR não contém elementos (Empty Tree, zero folhas), a root hash deve ser computada deterministicamente ou assumida formalmente como `[0u8; 32]`. Qualquer verificação de submissão na árvore vazia emite esse exato hash de 32 zeros.

## 6. Inclusion Proof Format
* A Portable Inclusion Proof consiste num índice folha (`u64`), um vetor contendo um caminho de hashs necessários para reconstruir até um pico (`Vec<ContentHash>`), e um subconjunto de picos (`peaks`) necessários para validar a integração desse pico ao `bagged_root`. Deve incluir todo o proof data e nenhuma referência implícita do estado para ser verificado offline em WASM.

## 7. Consistency Proof Format
* As provas de consistência (Append-Only / Extension proofs) demonstram que um estado da árvore com M folhas é um prefixo exato de um novo estado com N folhas (onde N > M). Deve incluir as hash nodes marginais que reestruturaram a árvore na fase final dos picos originais.
