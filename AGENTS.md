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

Workflow de CI: jobs `ptbr-hygiene` e `verify_golden_vectors` em `.github/workflows/ci.yml`.

## Validação Local de Workflows (`.github/workflows/**`)

Workflow de CI: `.github/workflows/workflow-lint.yml` (fixado por SHA em `rafael-arkhe/arkhe/.github/workflows/reusable-workflow-guard.yml`).

Com um clone local de `rafael-arkhe/arkhe` ao lado deste repositório (por exemplo em `../arkhe`) e `actionlint`, `shellcheck` e `pyyaml` instalados, execute na raiz do repositório antes de abrir um pull request que altere `.github/workflows/**`:

```bash
python3 ../arkhe/tools/scripts/validate_workflows.py \
  --repo-root . \
  --require-actionlint \
  --strict-files .github/workflows/<arquivo-modificado>.yml
```

## Verificação em Camadas (`p2p-ci`)

Workflow de CI: `.github/workflows/p2p-ci.yml` (`working-directory: arkhe-agi-p2p`).

### Portão Rápido de Pull Request (`rust-check` e `ts-check`, bloqueantes)

Antes de abrir um pull request que altere `arkhe-agi-p2p/**` ou `crates/arkhe-mmr/**`, execute localmente as verificações determinísticas de Rust e TypeScript:

```bash
cd arkhe-agi-p2p

# Verificações Rust (formatação, clippy, compilação e testes)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo check --workspace
cargo test --workspace

# Verificações TypeScript (Turbo lint, build e test)
pnpm install --no-frozen-lockfile
pnpm run lint
pnpm run build
pnpm run test
```

## Guardrails de `pre-commit`

Este repositório utiliza [`pre-commit`](https://pre-commit.com/) configurado em `.pre-commit-config.yaml` e validado pelo job `pre-commit-validate` em `.github/workflows/ci.yml`.

```bash
pip install pre-commit
pre-commit install
pre-commit run --all-files
pre-commit validate-config
```

## Comandos Locais de Lint, Formatação e Testes (Paridade com `.github/workflows/ci.yml` e `.github/workflows/ci-python.yml`)

### Rust (`build_and_test`)

Execute os comandos abaixo em cada um dos quatro workspaces Rust (`arkhe`, `arkhe-agi-p2p`, `arkhe-jules` e `arkhe-linux/verify/arkhe-verify-host`):

```bash
for ws in arkhe arkhe-agi-p2p arkhe-jules arkhe-linux/verify/arkhe-verify-host; do
  (
    cd "$ws"
    cargo fmt --check
    cargo check --workspace --all-targets
    cargo clippy --workspace --all-targets -- -D warnings
    cargo build --locked --workspace
    cargo test --locked --workspace
    cargo test --doc
  )
done
```

Para o workspace `arkhe`, execute também a suíte de vetores dourados:

```bash
(cd arkhe && cargo test -p integration-tests --test golden_vectors)
```

### Python (`verify_golden_vectors`, `verify-maturity` e `.github/workflows/ci-python.yml`)

```bash
uv lock --check
uv sync --frozen --only-group dev --no-install-workspace
uv run --offline --no-sync python scripts/generate_vectors.py --check
python3 scripts/check_pt_br_locale.py
python3 scripts/verify_maturity.py
```

Suítes Python de subsistemas (`.github/workflows/ci-python.yml`):

```bash
pip install pytest
pip install -e packages/agi-core
pytest packages/agi-core/tests/ -v
pip install -e causal-topological-blockchain
pytest causal-topological-blockchain/tests/ -v
```
