# `agi-core` — Cliente e Copiloto AGI-N1 (Estágios 1 a 3 e Marco M6)

Os módulos HTN robóticos originais permanecem consolidados no runtime cognitivo canônico em `rafael-arkhe/arkhe-chain/cognition/arkhe-runtime/arkhe_runtime/`.

Este pacote (`packages/agi-core/agi_core/`) implementa exclusivamente a camada do copiloto **AGI-N1** (Estágios 1 a 3), conformidade **M6** (LGPD + Decreto nº 13.135/2026) e verificação independente, consumindo **apenas ABIs publicados** de `rafael-arkhe/arkhe-chain/contracts/agi-n1/` (sem duplicação de contratos Solidity):

- `agi_core.abi_client`: carregamento e validação de integridade SHA-256 dos ABIs publicados do `arkhe-chain`.
- `agi_core.episodic`: leitor episódico N1 compatível com `arkhe_runtime.wormgraph_client` (finalização on-chain obrigatória e falha fechada `REJECTED_INDETERMINATE`).
- `agi_core.safety`: guarda de PII bruto e validação obrigatória de `consent_scope` (ausente, expirado, revogado ou incompatível) em modo fail-closed (`SAFETY_VETO` / `REJECTED_INDETERMINATE`).
- `agi_core.model_registry`: cliente compatível com `ModelVersionRegistry` suportando `register_model`, `pin`, `promote` e `resolve` com integridade de replay histórico.
- `agi_core.compliance`: verificação 100% da matriz M6 (LGPD + Decreto 13.135/2026) e exportação de trilha de auditoria independente vinculada aos recibos do Estágio 0.
- `agi_core.telemetry`: telemetria verificável de taxa de escalonamento (15%–30%) e redução de AHT (>= 30%).
- `agi_core.copilot`: orquestração adaptativa N1 com 4 modos operacionais (sem autoridade sobre o efeito final da ação) e simulador do Estágio 2.
- `agi_core.verifier`: verificador externo independente que re-deriva decisões dos Estágios 0 a 3 garantindo `assert "agi_core.copilot" not in sys.modules`.
