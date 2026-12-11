# Contribuindo com o Quadratic AGI

Obrigado pelo interesse em contribuir com `rafael-arkhe/quadratic-agi`!

## Política Linguística `pt-BR` e Glossário Canônico

Interfaces HTML (`<html lang="pt-BR">`), catálogos de tradução i18n e documentação em português seguem o glossário canônico centralizado em `rafael-arkhe/arkhe`:

- **Glossário versionado:** [`governance/ptbr-glossary.v1.json`](https://github.com/rafael-arkhe/arkhe/blob/main/governance/ptbr-glossary.v1.json)
- **Referência legível:** [`docs/GLOSSARIO-PT-BR.md`](https://github.com/rafael-arkhe/arkhe/blob/main/docs/GLOSSARIO-PT-BR.md)
- **Validação em CI:** `.github/workflows/ptbr-governance.yml`

### Validação Local e Atualização da Linha de Base

Execute o validador centralizado (com `rafael-arkhe/arkhe` clonado em `../arkhe`):

```bash
python3 ../arkhe/tools/scripts/ptbr_guard.py \
  --repo-root . \
  --glossary ../arkhe/governance/ptbr-glossary.v1.json \
  --baseline .github/ptbr-baseline.json
```

Quando você quitar uma dívida legada listada em `.github/ptbr-baseline.json`, regenere a linha de base com `--update-baseline` e inclua o arquivo atualizado no mesmo pull request:

```bash
python3 ../arkhe/tools/scripts/ptbr_guard.py \
  --repo-root . \
  --glossary ../arkhe/governance/ptbr-glossary.v1.json \
  --baseline .github/ptbr-baseline.json \
  --update-baseline
```
