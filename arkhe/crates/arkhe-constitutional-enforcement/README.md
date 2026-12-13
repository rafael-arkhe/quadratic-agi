# `arkhe-constitutional-enforcement`

Crate adaptador de domínio (não reservado) dedicado à aplicação local fail-closed dos 18 invariantes constitucionais (`INV-ARKHE-01` a `INV-ARKHE-18`) no workspace `quadratic-agi/arkhe`.

## Contexto

O commit `29c7800` removeu as cópias locais de `arkhe-core` e `arkhe-governance` em `quadratic-agi` para cumprir o registro arquitetural canônico (`architecture-registry.toml`) e passou a fixar `arkhe-core` na revisão `df9ca646` de `rafael-arkhe/arkhe-chain`, que ainda não inclui `invariants.rs` nem o motor de aplicação constitucional (`enforcement.rs`).

Este crate isola o registro tipado dos 18 invariantes e os cinco verificadores de domínio em um módulo dedicado que:

- Alinha todos os 18 identificadores (`INV-ARKHE-01` a `INV-ARKHE-18`) a `docs/ARCHITECTURE.md` (seção 4) e ao catálogo `locales/pt-BR.json` via `arkhe-l10n`.
- Restaura a validação discreta (`VerificationOutcome::{Pass, Fail, Inconclusive}`) sem pontuações contínuas flutuantes (`f64`).
- Restaura os cinco verificadores de domínio e o mapeamento `applicable_invariants`:
  - `TcbEpistemicVerifier` (`INV-ARKHE-01`..`06`, `INV-ARKHE-16`)
  - `ConfinementVerifier` (`INV-ARKHE-07`..`10`)
  - `EpistemicEconomicVerifier` (`INV-ARKHE-11`..`13`)
  - `GovernanceGateVerifier` + `RsiMitigations` (`INV-ARKHE-07`, `09`, `10`, `14`, `15`, `17`)
  - `AntiExpansionVerifier` (`INV-ARKHE-18`)
- Mantém conformidade integral com `scripts/check_architecture_registry.py`, sem declarar nenhum crate listado em `[reserved_crates]`.

## Escopo e Limitações Conhecidas

- Esta é uma **mitigação transitória** restrita ao workspace local `quadratic-agi/arkhe`.
- Este adaptador **não corrige** a deriva semântica em `arkhe-chain/kernel/arkhe-core/src/invariants.rs:L93-L255` nem adiciona aplicação em tempo de execução ao `ContainmentGate` de produção em `arkhe-chain/kernel/arkhe-kernel`.

## Plano Explícito de Depreciação e Remoção

Este crate deve ser depreciado e removido assim que a aplicação constitucional canônica for consolidada em `rafael-arkhe/arkhe-chain`, seguindo exatamente os marcos abaixo:

1. **Correção canônica em `arkhe-chain/kernel/arkhe-core/src/invariants.rs:L93-L255`**:
   - Corrigir a deriva semântica das definições dos 18 invariantes `INV-ARKHE-01`..`INV-ARKHE-18` em `arkhe-chain/kernel/arkhe-core/src/invariants.rs:L93-L255`, alinhando-as à especificação canônica de `docs/ARCHITECTURE.md` (seção 4) e à RFC-0003 / ADR-016.
   - Expor `VerificationOutcome` discreto (`Pass`, `Fail`, `Inconclusive`) e contratos de verificação em `arkhe-chain/kernel/arkhe-core`.
2. **Aplicação em produção no `ContainmentGate` (`arkhe-chain/kernel/arkhe-kernel`)**:
   - Integrar os verificadores constitucionais diretamente no `ContainmentGate` canônico em `arkhe-chain/kernel/arkhe-kernel`, garantindo aplicação fail-closed em tempo de execução com cobertura dos 18 invariantes.
3. **Atualização da revisão fixada em `quadratic-agi/arkhe/Cargo.toml`**:
   - Atualizar a revisão git de `arkhe-core` e `arkhe-governance` (e adicionar `arkhe-kernel` quando aplicável) em `quadratic-agi/arkhe/Cargo.toml` para o commit de `arkhe-chain` que contém os marcos 1 e 2.
4. **Migração dos consumidores e testes em `quadratic-agi`**:
   - Reconectar `quadratic-agi/arkhe/crates/integration-tests/tests/security_properties.rs` diretamente aos tipos e verificadores canônicos de `arkhe-chain`.
5. **Remoção do adaptador transitório**:
   - Marcar `arkhe-constitutional-enforcement` como `#[deprecated]` durante a janela de transição, remover `"crates/arkhe-constitutional-enforcement"` de `quadratic-agi/arkhe/Cargo.toml` e excluir o diretório `quadratic-agi/arkhe/crates/arkhe-constitutional-enforcement/`.
