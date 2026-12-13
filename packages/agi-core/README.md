# `agi-core` — Orquestrador Adaptativo e Conformidade M6 da AGI-N1

Este pacote implementa a camada off-chain da **AGI-N1 (Estágios 1–3 + Conformidade M6)** em `rafael-arkhe/quadratic-agi`, enquanto os contratos Solidity canônicos permanecem centralizados em `rafael-arkhe/arkhe-chain/contracts/agi-n1/` (sem duplicação) e o runtime cognitivo HTN permanece em `rafael-arkhe/arkhe-chain/cognition/arkhe-runtime/`.

## Módulos

- **`agi_core.schema`**: Schema único de recibo N1 (`N1Receipt`), `ConsentScopeRecord`, `Decree13135ComplianceTrail` (LGPD + Decreto 13.135/2026), `WormGraphAnchorProof` e `HumanDecisionRecord`.
- **`agi_core.pii_guard`**: Detector e sanitizador de PII em modo *fail-closed* com validação estrita de `consent_scope` e emissão de `REJECTED_SAFETY_VETO` (`SAFETY_VETO`) antes de atingir o atendente humano. A flag `lgpd_anonymization_opinion` nunca constitui aprovação legal automática.
- **`agi_core.copilot`**: Orquestrador dos **4 modos adaptativos** (`OBSERVE_ONLY`, `DRAFT_ASSIST`, `GUIDED_WORKFLOW`, `ESCALATE_HUMAN`), ciclo de governança `pin`/`promote`/`resolve`, ancoragem WormGraph N1 e registro de `HumanDecision` sob autoridade exclusiva do atendente humano (copiloto sem autoridade sobre o efeito final).

## Isolamento do Verificador Externo

O módulo `agi_core/__init__.py` não importa `agi_core.copilot`. O verificador independente em `scripts/verify_agi_n1_compliance.py` valida assinaturas, `consent_scope`, versão fixada, ancoragem WormGraph e decisões humanas em pipeline único garantindo `assert 'agi_core.copilot' not in sys.modules`.
