# `agi-core` (Consolidado)

Este pacote foi consolidado e migrado para o runtime cognitivo canônico em **`rafael-arkhe/arkhe-chain`**:

- **Novo local**: [`cognition/arkhe-runtime/arkhe_runtime/`](https://github.com/rafael-arkhe/arkhe-chain/tree/main/cognition/arkhe-runtime/arkhe_runtime)
- **Módulos migrados**:
  - `agi_core.core.registry` → `arkhe_runtime.registry`
  - `agi_core.orchestration.cost_model` → `arkhe_runtime.cost_model`
  - `agi_core.eval.harness.*` → `arkhe_runtime.eval_harness.*`
  - `agi_core.teleology.*` → `arkhe_runtime.teleology.*`
  - `agi_core.metacognition.*` → `arkhe_runtime.metacognition.*`
- **Testes migrados**: `cognition/arkhe-runtime/tests/` em `rafael-arkhe/arkhe-chain`, executados continuamente em `scripts/cognition_conformance.py` e no workflow de CI.

A duplicata neste repositório foi removida para eliminar divergência arquitetural entre os runtimes cognitivos.
