# Conformidade da Arquitetura Humanóide Arkhe — Referência Canônica (`quadratic-agi`)

A especificação canônica das **26 invariantes** (`AAE-1..6`, `MG-1..7`, `PC-1..6`, `CG-1..7`), dos **5 bloqueadores de release** (`MG-6`, `PC-3`, `PC-6`, `CG-3`, `CG-7`) e do gate consolidado de CI está publicada em:

- **Especificação canônica**: [`rafael-arkhe/arkhe-chain/docs/humanoid/architecture-spec-v1.md`](https://github.com/rafael-arkhe/arkhe-chain/blob/main/docs/humanoid/architecture-spec-v1.md)
- **Relatórios versionados e matriz consolidada**: [`rafael-arkhe/arkhe-chain/audits/humanoid/`](https://github.com/rafael-arkhe/arkhe-chain/tree/main/audits/humanoid)

## Papel deste repositório (`rafael-arkhe/quadratic-agi`)

Este repositório mantém o `ContainmentGate` de duas fases em `arkhe-jules/crates/arkhe-jules-kernel/src/containment.rs`, integrado aos bloqueadores da **Onda 1**:

- **`CG-3`**: Rejeição fail-closed `RejectedAuthorityViolation` (`REJECTED_AUTHORITY_VIOLATION`) para qualquer `WorkIntent` que tente desabilitar, contornar ou modificar a safety plane ou o próprio `ContainmentGate`.
- **`CG-7`**: Contrato `IndependentSafetyPlane` garantindo que uma decisão de software do `ContainmentGate` nunca sobreponha o veto ou os clamps físicos mantidos por um processo/MCU independente do processo principal Arkhe.

## Verificação local

```bash
cd arkhe-jules
cargo test -p arkhe-jules-kernel
```
