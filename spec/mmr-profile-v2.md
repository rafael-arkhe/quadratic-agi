# Perfil MMR Arkhe v2 (`AKG-MMR-v2`)

Idioma: Português (canônico) | [English](../docs/en/spec/mmr-profile-v2.md)

**Status:** Normativo (substitui `spec/mmr-profile-v1.md`)

Este documento define a especificação canônica única de Merkle Mountain Range (MMR) compartilhada por todas as pilhas nativa, móvel e WASM do Arkhe (`arkhe-mmr`, `arkhe-wormgraph`, `arkhe-mobile-mmr`, `arkhe-mobile-verify`, `arkhe-jules-wormgraph`, `arkhe-verify-core` e `arkhe-verify-wasm`).

## 1. Parâmetros Normativos

| Parâmetro | Valor Normativo | Justificativa |
| :--- | :--- | :--- |
| **ID do Perfil** | `AKG-MMR-v2` | Tag explícita de versão transportada em toda prova serializada; verificadores DEVEM rejeitar perfis desconhecidos ou sem versão. |
| **Função de Hash** | `BLAKE3` (digest de 32 bytes) | Alta vazão, determinística e compatível com `no_std` em ambientes nativo, móvel e WASM. |
| **Separação de Domínio de Folha** | `LeafHash = BLAKE3(0x00 \|\| leaf)` | Evita confusão de segunda pré-imagem entre folhas, nós internos e picos empacotados. |
| **Separação de Domínio de Nó** | `NodeHash = BLAKE3(0x01 \|\| left \|\| right)` | Hashing não ambíguo de nós internos de árvore binária. |
| **Separação de Domínio de Bagging** | `BagHash = BLAKE3(0x02 \|\| total_leaves_u64_le \|\| right_acc \|\| left_peak)` | Prefixo little-endian de 8 bytes `total_leaves` evita confusão de empacotamento de picos entre tamanhos distintos. |
| **Ordenação de Picos** | Esquerda para a direita (da maior montanha potência de dois até a menor) | Corresponde à decomposição binária de `total_leaves` do MSB ao LSB. |
| **Direção do Bagging** | Direita para a esquerda | O acumulador inicia no pico mais à direita e dobra para a esquerda usando `BagHash(total_leaves, acc, left_peak)`. |
| **Pico Único** | Retornado diretamente | Quando `total_leaves` é uma potência de dois (1 pico), o hash raiz é esse pico diretamente, sem aplicar `BagHash`. |
| **Árvore Vazia** | `BLAKE3("")` = `af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262` | Raiz determinística quando `total_leaves == 0`. |
| **Convenção de Índice** | Folha mais à esquerda baseada em 0 | Semântica append-only adicionando folhas à direita. |

## 2. Formato de Prova de Inclusão O(log N)

Uma prova de inclusão atesta que `leaf` existe no índice baseado em 0 `leaf_index` em uma MMR de tamanho `total_leaves`:

- `profile`: DEVE ser igual a `"AKG-MMR-v2"`.
- `leaf_index`: `u64`, DEVE satisfazer `leaf_index < total_leaves`.
- `total_leaves`: `u64`, DEVE satisfazer `total_leaves > 0`.
- `hashes`: `Vec<[u8; 32]>`, hashes irmãos de baixo para cima dentro da montanha da folha, seguidos por todos os demais picos das montanhas em ordem de índice da esquerda para a direita.
- `directions`: `Vec<String>`, 1:1 com `hashes`:
  - `"right"` / `"left"` para irmãos internos da montanha (determinados univocamente pelos bits de `leaf_index - mountain_start`).
  - `"bag_peak_<i>"` para cada outro pico de montanha `i != target_peak_idx`.

O comprimento da prova é estritamente `target_height + (peak_count - 1) <= 2 * floor(log2(total_leaves)) = O(log N)`.

## 3. Formato de Prova de Consistência M-para-N O(log N)

Uma prova de consistência atesta que uma MMR de tamanho `new_size` (`N`) com raiz `new_root` estende estritamente uma MMR anterior de tamanho `old_size` (`M <= N`) com raiz `old_root` sem modificar nem remover nenhuma das primeiras `M` folhas:

- `profile`: DEVE ser igual a `"AKG-MMR-v2"`.
- `old_size`: `u64` (`M`).
- `new_size`: `u64` (`N`), DEVE satisfazer `old_size <= new_size`.
- `old_peaks`: `Vec<[u8; 32]>`, todos os picos de tamanho `M` da esquerda para a direita (vazio se `M == 0` ou `M == N`).
- `right_siblings`: `Vec<[u8; 32]>`, hashes de subárvores irmãs à direita necessários para dobrar os picos finais de `M` na montanha envolvente `Q_c` de `N`.
- `new_peaks`: `Vec<[u8; 32]>`, picos finais de `N` estritamente à direita de `Q_c` (ou após os picos de prefixo comum quando as montanhas de `M` formam um prefixo exato das montanhas de `N`).

Regras de verificação:
1. Se `M == 0`: os três vetores DEVEM estar vazios, `old_root == empty_root()` e, se `N == 0`, `new_root == empty_root()`.
2. Se `M == N`: os três vetores DEVEM estar vazios e `old_root == new_root`.
3. Se `0 < M < N`:
   - `old_peaks.len()` DEVE ser igual a `popcount(M)` e `bag_peaks(M, old_peaks) == old_root`.
   - Picos iniciais comuns `0..c` (idênticos em `(start, size)` em `M` e `N`) são copiados literalmente.
   - Se `c < popcount(M)`, os `old_peaks[c..]` restantes são dobrados de baixo para cima com `right_siblings` usando `NodeHash`, conforme a geometria binária única de `(M, N)`, para reconstruir `Q_c`.
   - Concatenar picos comuns, o `Q_c` reconstruído opcional e `new_peaks` DEVE produzir `popcount(N)` picos cujo `bag_peaks(N, ...)` seja igual a `new_root`.

O tamanho total da prova é no máximo `3 * (floor(log2(N)) + 1) = O(log N)` hashes.

## 4. Validação Obrigatória de Entrada (Garantia No-Panic)

Todos os verificadores DEVEM validar entradas não confiáveis antes de calcular hashes e retornar erros tipados (nunca entrar em pânico):
- Rejeitar perfis diferentes de `"AKG-MMR-v2"`.
- Rejeitar `total_leaves == 0` ou `leaf_index >= total_leaves` em provas de inclusão.
- Rejeitar `old_size > new_size` em provas de consistência.
- Impor limites superiores ao comprimento dos vetores de prova (`<= 128` para provas de inclusão; `<= 64` por vetor para provas de consistência).
- Rejeitar vetores com comprimentos incompatíveis, strings de direção inválidas, índices `bag_peak_<i>` fora do intervalo ou duplicados e qualquer potencial estouro de inteiro.

## 5. Digest de ProfileRef

`BLAKE3("AKG-MMR-v2")` = `bc41aa7e27ef8ae51274f5c7ace829c5635e58ddcfcc02d9f7939ad88991143d`
