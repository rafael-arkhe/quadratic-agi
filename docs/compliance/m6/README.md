# Marco M6 — Conformidade Regulatória (LGPD e Decreto 13.135/2026)

Este diretório concentra os artefatos verificáveis do **Marco M6** para o copiloto **AGI-N1**, vinculando os controles da **Lei Geral de Proteção de Dados Pessoais (LGPD — Lei nº 13.709/2018)** e do **Decreto nº 13.135/2026** (governança, transparência, supervisão humana e auditoria de sistemas de inteligência artificial) aos recibos selados do **Estágio 0** e dos estágios subsequentes (Estágios 1 a 3).

## Artefatos Canônicos

- **`matriz-rastreabilidade-m6.json`**: matriz de rastreabilidade cobrindo 100% dos controles mapeados da LGPD e do Decreto 13.135/2026, com vínculo explícito a contratos em `rafael-arkhe/arkhe-chain/contracts/agi-n1/`, campos de `SealedReceipt`, módulos em `packages/agi-core/` e verificações automatizadas.
- **`registro-base-legal-finalidade.json`**: registro de bases legais, finalidades de tratamento, política de retenção e garantias técnicas de minimização (dados pessoais brutos nunca entram on-chain; apenas hashes criptográficos e metadados de `consent_scope` são ancorados).

## Verificação Automatizada e Trilha de Auditoria Independente

```bash
python3 scripts/verify_m6_compliance.py --export-audit-trail /tmp/m6-audit-trail.json
python3 scripts/verify_agi_n1_receipts.py
```

A exportação da trilha de auditoria vincula o pacote M6 aos hashes de recibos do Estágio 0 (`SealedReceipt.receipt_hash`) e permite re-derivação independente sem importar `agi_core.copilot`.
