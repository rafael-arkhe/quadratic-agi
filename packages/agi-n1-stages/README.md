# `agi-n1-stages` (Estágios 1–3 e Conformidade Marco M6)

Pacote Python dedicado às extensões dos Estágios 1 a 3 e à conformidade regulatória do Marco M6 (LGPD + Decreto nº 13.135/2026) da arquitetura AGI-N1, fisicamente isolado do copiloto de Estágio 0 (`packages/agi-core`).

## Fronteira de Isolamento

- Não possui dependência direta de `agi-core` e não reutiliza o namespace `agi_core.copilot`.
- Consome exclusivamente os ABIs JSON publicados de `rafael-arkhe/arkhe-chain`, sem duplicar arquivos `.sol`.
- O verificador independente (`agi_n1_stages.verifier`) preserva a invariante `assert "agi_core.copilot" not in sys.modules`.

## Submódulos

- `agi_n1_stages.abi_client`: registro e verificação SHA-256 dos ABIs publicados de `arkhe-chain`.
- `agi_n1_stages.episodic`: leitor episódico fail-closed do WormGraph (Estágio 1).
- `agi_n1_stages.safety`: plano de segurança fail-closed com guarda de PII e validação de `consent_scope` (Estágio 3).
- `agi_n1_stages.model_registry`: cliente append-only `register_model` / `pin` / `promote` / `resolve` (Estágio 3).
- `agi_n1_stages.compliance`: validador de cobertura M6 (LGPD + Decreto nº 13.135/2026) e exportador de trilha de auditoria.
- `agi_n1_stages.telemetry`: telemetria verificável de escalonamento humano (15%–30%) e redução de AHT (>= 30%).
- `agi_n1_stages.verifier`: verificador externo independente dos Estágios 0 a 3 e Marco M6.
- `agi_n1_stages.orchestrator`: orquestração adaptativa de 4 modos e simulação determinística do Estágio 2.
- `agi_n1_stages.governance`: orquestrador adaptativo M6, esquema de recibos N1 e guarda de PII/consentimento fail-closed.
