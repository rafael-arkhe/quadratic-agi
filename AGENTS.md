# AGENTS.md

Diretrizes operacionais e política de idioma (`pt-BR`) para pessoas desenvolvedoras e agentes de código que contribuem neste repositório (`rafael-arkhe/quadratic-agi`).

## Política de Idioma (`pt-BR`)

Todo novo texto de interface, documentação (`README.md`, `docs/**`), comentários públicos e guias operacionais deve ser redigido em **português do Brasil (`pt-BR`)**, seguindo o glossário canônico publicado em [`rafael-arkhe/arkhe/docs/GLOSSARIO-PT-BR.md`](https://github.com/rafael-arkhe/arkhe/blob/main/docs/GLOSSARIO-PT-BR.md):

- Documentos `.html` devem declarar `<html lang="pt-BR">`.
- Termos e arquivos em português europeu (`pt-PT`, como `ficheiro`, `registo`, `artefacto`, `controlo`, `utilizador`) são bloqueados fora do baseline de dívida conhecida.
- Termos técnicos preservados em inglês (`SHA-256`, `WASM`, `MMR`, `trust root`, nomes de crates Rust, comandos CLI e identificadores de API) são mantidos no original conforme o glossário canônico.
- A dívida histórica conhecida é registrada em `.github/ptbr-baseline.json`. Ao corrigir um arquivo listado, remova a linha correspondente do baseline.

## Verificação Local de Governança `pt-BR`

Workflows de CI: job `ptbr-guard` em `.github/workflows/ptbr-governance.yml` (fixado em `ptbr-guard-v1.3.0`) e jobs `telemetry-deps` e `verify_golden_vectors` em `.github/workflows/ci.yml`.

## Auditoria de Cadeia de Suprimentos de CI (`.github/workflows/**` e `.github/actions/**`)

Todas as referências externas `uses:` em `.github/workflows/**` e `.github/actions/**` devem estar fixadas em SHAs de commit de 40 caracteres hexadecimais, sem pipes remotos não verificados (`curl | sh`) nem `git clone` não fixado em etapas shell.

Workflow de CI: `.github/workflows/ci-supply-chain-guard.yml` (job `CI Supply Chain Audit`, fixado por SHA em `rafael-arkhe/arkhe/.github/workflows/reusable-ci-supply-chain-guard.yml`).

Com um clone local de `rafael-arkhe/arkhe` ao lado deste repositório (por exemplo em `../arkhe`), execute na raiz do repositório:

```bash
python3 ../arkhe/tools/scripts/ci_supply_chain_guard.py --repo-root .
zizmor --offline .github/workflows
```

## Validação Local de Workflows e Filtros de Caminhos Cargo (`.github/workflows/**`)

Workflow de CI: `.github/workflows/workflow-lint.yml` (job `workflow-lint`, fixado por SHA em `rafael-arkhe/arkhe/.github/workflows/reusable-workflow-guard.yml`).

Com um clone local de `rafael-arkhe/arkhe` ao lado deste repositório (por exemplo em `../arkhe`) e `actionlint`, `shellcheck` e `pyyaml` instalados, execute na raiz do repositório antes de abrir um pull request que altere `.github/workflows/**` ou `**/Cargo.toml`:

```bash
python3 ../arkhe/tools/scripts/validate_workflows.py \
  --repo-root . \
  --baseline .github/workflow-lint-baseline.json \
  --require-actionlint \
  --strict-files .github/workflows/<arquivo-modificado>.yml
```

## Guarda de Permissões Mínimas em Workflows (`.github/workflows/`)

Todos os workflows do GitHub Actions devem declarar `permissions: { contents: read }` no nível superior e restringir escopos de escrita apenas a jobs dedicados que não executam em `pull_request`.

Execute a auditoria determinística de permissões diretamente na raiz do repositório antes de abrir um pull request (requer apenas Python 3 e PyYAML):

```bash
python3 scripts/check_workflow_permissions.py
python3 -m unittest tests/test_check_workflow_permissions.py -v
```

Com um clone local de `rafael-arkhe/arkhe` ao lado deste repositório (por exemplo em `../arkhe`), você também pode executar o guarda centralizado:

```bash
python3 ../arkhe/tools/scripts/workflow_permissions_guard.py --repo-root .
```

Workflows de CI: job `actionlint` em `.github/workflows/ci.yml` e `.github/workflows/workflow-permissions-guard.yml` (fixado por SHA em `rafael-arkhe/arkhe/.github/workflows/reusable-workflow-permissions-guard.yml`).

## Guardrails de Python (Ruff em toda a árvore)

Workflow de CI: jobs `lint` e `test` em `.github/workflows/ci-python.yml` (configuração na raiz em `pyproject.toml`, seções `[tool.ruff]` e `[tool.ruff.lint]`, mirando Python 3.10).

```bash
pip install ruff==0.17.6
ruff check .
ruff format --check .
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

## Segurança da Cadeia de Suprimentos em Workflows (`.github/workflows/`)

Toda edição ou criação de workflows do GitHub Actions neste repositório deve seguir as regras obrigatórias abaixo:

- **Fixação por SHA em `uses:`:** Todas as ações externas (`uses:`) devem ser fixadas em um commit SHA completo de 40 caracteres hexadecimais com comentário de versão ao final (por exemplo, `uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4`). Nunca utilize tags mutáveis (`@v4`, `@latest`) ou nomes de branch (`@main`, `@stable`).
- **Verificação de integridade SHA-256 para instaladores e binários:** Não execute scripts remotos via pipe não verificado (`curl ... | sh`) nem compile dependências a partir de `git clone` sem commit SHA fixado. Todo artefato baixado em etapas de shell deve apontar para uma versão ou commit fixado e ter seu resumo `SHA-256` validado com `sha256sum -c -` antes da execução.
- **Privilégio mínimo:** Preserve os blocos `permissions:` restritos e `persist-credentials: false` em etapas de checkout; instale binários auxiliares em `$HOME/.local/bin` (adicionando ao `$GITHUB_PATH`) sem `sudo`.
- **Atualizações automatizadas:** Mantenha `.github/dependabot.yml` configurado para o ecossistema `github-actions` para manter os SHAs atualizados com segurança.

## Detecção Dinâmica de Crates Cargo Afetados (`cargo-affected-changes`)

O workflow `.github/workflows/integration.yml` (jobs `changes` e `integration-gate`) utiliza a ação composta compartilhada `rafael-arkhe/arkhe/.github/actions/cargo-affected-changes` fixada por SHA de commit de 40 caracteres para resolver automaticamente dependências locais de `packages/arkhe-attestation/Cargo.toml` juntamente com os pacotes Python e testes de verificação cruzada.

Com um clone local de `rafael-arkhe/arkhe` ao lado deste repositório (por exemplo em `../arkhe`), execute localmente na raiz do repositório antes de enviar alterações:

```bash
python3 ../arkhe/.github/actions/cargo-affected-changes/cargo_affected_changes.py \
  --manifest packages/arkhe-attestation/Cargo.toml \
  --extra-path 'packages/quadratic-agi/**' \
  --extra-path 'packages/q-agi/**' \
  --extra-path 'packages/arkhe-attestation/**' \
  --extra-path 'tools/cross_verification/**' \
  --extra-path 'uv.lock' \
  --extra-path '.github/workflows/integration.yml' \
  --base-ref origin/HEAD \
  --head-ref HEAD
```
