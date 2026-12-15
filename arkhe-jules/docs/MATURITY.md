# Maturidade do `arkhe-jules`

Data: 2026-10-21. Estado: CANDIDATO A IMPLEMENTAÇÃO — NÃO CONGELADO.

Critérios:
- `THEOREM`: `cargo build --locked --workspace` + `cargo nextest run` + `cargo clippy -D warnings` aprovados no CI.
- `LEMMA`: compilado localmente, testes aprovados localmente, sem CI.
- `INSPECTED`: código escrito e revisado por humano, NÃO compilado.
- `CONJECTURE`: código escrito, não revisado.
- `PENDING`: especificado, não implementado.

| Componente | Estado | Observação |
|:---|:---:|:---|
| `core` | `LEMMA` | Compila e passa no clippy no CI; 0 testes unitários |
| `kernel` | `THEOREM` | Aprovado em build/testes/clippy no CI (9 testes) |
| `journal` | `LEMMA` | Compila e passa no clippy no CI; 0 testes unitários |
| `wormgraph` | `THEOREM` | Aprovado em build/testes/clippy no CI (2 testes) |
| `worker` | `LEMMA` | Compila e passa no clippy no CI; 0 testes unitários |
| `client` | `LEMMA` | Compila e passa no clippy no CI; 0 testes unitários |
| `router` | `THEOREM` | Aprovado em build/testes/clippy no CI (8 testes) |
| `cli` | `THEOREM` | Aprovado em build/testes/clippy no CI (2 testes) |
| `cost` | `LEMMA` | Compila e passa no clippy no CI; 0 testes unitários |
| Journal Durável (PostgreSQL) | `PENDING` | Migração existe; implementação PG ainda não |
| E2E contra Jules real | `PENDING` | Requer `JULES_API_KEY` |
| Reconciliador automático | `PENDING` | `ManualReconciliationRequired` definido, sem processo ativo |
| Vetor dourado MMR independente | `PENDING` | `MMR-PROFILE.md` ainda não escrito |
| Testes Jules vinculados ao diff | `PENDING` | Sem vínculo criptográfico entre testes e diff |
| Atestado TEE | `N/A` | Jules não expõe TEE (ADR-004) |

| Item | Estado |
|:---|:---:|
| Valor de vinculação desconhecido antes do despacho | `PENDING` |
| Caminhos de erro permanecem pendentes | `PENDING` |
| Identificador de sessão não registrado no journal antes do retorno da chamada | `PENDING` |
| `JournalConfirmation` com status fixo `New` | `PENDING` |
| Vetor dourado MMR independente | `PENDING` |
| Testes Jules vinculados ao diff | `PENDING` |
| Reconciliador automático | `PENDING` |
