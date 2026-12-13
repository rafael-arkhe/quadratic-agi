# `agi-core` (Escopo Restrito ao Copiloto AGI-N1)

Os módulos cognitivos legados deste pacote foram consolidados e migrados para o runtime cognitivo canônico em **`rafael-arkhe/arkhe-chain`** e **não devem ser restaurados aqui**:

- **Novo local**: [`cognition/arkhe-runtime/arkhe_runtime/`](https://github.com/rafael-arkhe/arkhe-chain/tree/main/cognition/arkhe-runtime/arkhe_runtime)
- **Módulos migrados**:
  - `agi_core.core.registry` → `arkhe_runtime.registry`
  - `agi_core.orchestration.cost_model` → `arkhe_runtime.cost_model`
  - `agi_core.eval.harness.*` → `arkhe_runtime.eval_harness.*`
  - `agi_core.teleology.*` → `arkhe_runtime.teleology.*`
  - `agi_core.metacognition.*` → `arkhe_runtime.metacognition.*`
- **Testes migrados**: `cognition/arkhe-runtime/tests/` em `rafael-arkhe/arkhe-chain`, executados continuamente em `scripts/cognition_conformance.py` e no workflow de CI.

## Escopo Restaurado (`agi_core.copilot`)

Este pacote foi reintegrado ao workspace `uv` de `quadratic-agi` **exclusivamente** para o submódulo `agi_core.copilot` do Estágio 0 da AGI-N1 (marcos M2, M3 e M5), mantendo separação estrita entre proposta e verificação:

- `agi_core.copilot.schemas`: esquemas tipados para proposta N1 (`N1Proposal`), decisão de segurança (`SafetyDecision`), recibo on-chain (`OnChainReceipt`) e decisão humana (`HumanDecision`), com salvaguardas LGPD e Decreto 13.135/2026.
- `agi_core.copilot.mock_backend`: gerador determinístico de propostas N1 para cenários aprovados, rejeitados e indeterminados.
- `agi_core.copilot.propose`: cliente JSON-RPC para `ActionGate` em Anvil consumindo exclusivamente o ABI JSON determinístico (`abi/ActionGate.json`), sem cópias locais de contratos Solidity (`.sol`), com bloqueio fail-closed antes da entrega ao atendente.
- Verificação independente: realizada externamente por `scripts/verify_proposal_receipt.py` sem importar `agi_core.copilot`.
