# AGENTS.md

Diretrizes operacionais e política de idioma (`pt-BR`) para pessoas desenvolvedoras e agentes de código que contribuem neste repositório (`rafael-arkhe/quadratic-agi`).

## Política de Idioma (`pt-BR`)

Todo novo texto de interface, documentação (`README.md`, `docs/**`), comentários públicos e guias operacionais deve ser redigido em **português do Brasil (`pt-BR`)**, seguindo o glossário canônico publicado em [`rafael-arkhe/arkhe/docs/GLOSSARIO-PT-BR.md`](https://github.com/rafael-arkhe/arkhe/blob/main/docs/GLOSSARIO-PT-BR.md):

- Documentos `.html` devem declarar `<html lang="pt-BR">`.
- Termos e arquivos em português europeu (`pt-PT`, como `ficheiro`, `registo`, `artefacto`, `controlo`, `utilizador`) são bloqueados fora do baseline de dívida conhecida.
- Termos técnicos preservados em inglês (`SHA-256`, `WASM`, `MMR`, `trust root`, nomes de crates Rust, comandos CLI e identificadores de API) são mantidos no original conforme o glossário canônico.
- A dívida histórica conhecida é registrada em `.github/ptbr-hygiene-expected.txt`. Ao corrigir um arquivo listado, remova a linha correspondente do baseline.

## Verificação Local de Higiene `pt-BR`

Antes de abrir um pull request, execute na raiz do repositório:

```bash
python3 tools/scripts/check_ptbr_hygiene.py
```

Workflow de CI: job `ptbr-hygiene` em `.github/workflows/ci.yml`.

## Validação Local de Workflows (`.github/workflows/**`)

Workflow de CI: `.github/workflows/workflow-lint.yml` (fixado por SHA em `rafael-arkhe/arkhe/.github/workflows/reusable-workflow-guard.yml`).

Com um clone local de `rafael-arkhe/arkhe` ao lado deste repositório (por exemplo em `../arkhe`) e `actionlint`, `shellcheck` e `pyyaml` instalados, execute na raiz do repositório antes de abrir um pull request que altere `.github/workflows/**`:

```bash
python3 ../arkhe/tools/scripts/validate_workflows.py \
  --repo-root . \
  --require-actionlint \
  --strict-files .github/workflows/<arquivo-modificado>.yml
```

## Guardrails de `pre-commit` e Auditoria Centralizada

Este repositório consome o hub centralizado de guardrails em `rafael-arkhe/arkhe` por meio do workflow `.github/workflows/guardrail-audit.yml` (job `guardrail-audit`), que valida `.pre-commit-config.yaml`, a fixação por commit SHA de 40 caracteres e as referências de jobs em `AGENTS.md`.

```bash
pip install pre-commit
pre-commit install
pre-commit run --all-files
```

## Verificações Locais de Rust e Python

### Rust (`build_and_test`)

Workflow de CI: job `build_and_test` em `.github/workflows/ci.yml` (executado nos workspaces `arkhe`, `arkhe-agi-p2p`, `arkhe-jules` e `arkhe-linux/verify/arkhe-verify-host`).

```bash
for ws in arkhe arkhe-agi-p2p arkhe-jules arkhe-linux/verify/arkhe-verify-host; do
  (
    cd "$ws"
    cargo fmt --check
    cargo clippy --workspace -- -D warnings
    cargo build --locked --workspace
    cargo test --locked --workspace
  ) || exit 1
done
```

### Python (`verify_golden_vectors` e subsistemas Python)

Workflows de CI: job `verify_golden_vectors` em `.github/workflows/ci.yml` e job `test` em `.github/workflows/ci-python.yml`.

```bash
uv lock --check
uv sync --frozen --only-group dev --no-install-workspace
uv run --offline --no-sync python scripts/generate_vectors.py --check
python3 scripts/check_pt_br_locale.py
pytest packages/agi-core/tests/ -v
pytest causal-topological-blockchain/tests/ -v
```
