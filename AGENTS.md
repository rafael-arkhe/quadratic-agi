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

## Validação Local de Workspaces Cargo (`Cargo.toml`)

Antes de abrir um pull request que altere `Cargo.toml`, `Cargo.lock` ou qualquer manifesto `**/Cargo.toml`, valide a resolução do workspace raiz, a declaração de membros/exclusões e a cobertura de CI localmente a partir da raiz do repositório:

```bash
cargo metadata --no-deps --manifest-path Cargo.toml --format-version 1
python3 scripts/check_arkhe_workspace_members.py
python3 scripts/check_cargo_workspace_ci_coverage.py --repo-root .
```

Com um clone local de `rafael-arkhe/arkhe` ao lado deste repositório (por exemplo em `../arkhe`), execute também o validador centralizado de workspaces Cargo:

```bash
python3 ../arkhe/tools/scripts/validate_cargo_workspaces.py --repo-root .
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

## Verificação Local de Contenção Secundária (`ContainmentGateSecondary`)

Workflow de CI: `.github/workflows/humanoid-containment-secondary.yml` (jobs `containment-secondary-check` e `containment-secondary-attest`).

Para validar localmente os testes unitários do gerador de relatório e a suíte de contenção de `arkhe-jules-kernel` usando o manifesto raiz `Cargo.toml`, execute na raiz do repositório:

```bash
python3 -B -m unittest discover -s tests -p "test_containment_secondary_audit.py" -v
cargo test --manifest-path Cargo.toml -p arkhe-jules-kernel --test containment_tests -- --nocapture
```

## Guardrails de Python (Ruff em toda a árvore)

Workflows de CI: gate único do Ruff em `.github/workflows/python-ruff.yml` (fixado em `ruff_version: "0.17.6"`) e checagem estática de tipos (`mypy`) em `.github/workflows/ci-python.yml` (configuração na raiz em `pyproject.toml`, seções `[tool.ruff]`, `[tool.ruff.lint]` e `[tool.mypy]`, mirando Python 3.10).

```bash
pip install ruff==0.17.6 mypy==2.4.1
ruff check .
ruff format --check .
mypy packages/quadratic-agi/src
```

### Guardrails Python Locais e `pre-commit`

Execute os verificadores rápidos de CI localmente (ou via `pre-commit run --all-files`) antes de abrir um pull request:

```bash
python3 scripts/check_architecture_registry.py --repo rafael-arkhe/quadratic-agi
python3 scripts/check_arkhe_workspace_members.py
python3 scripts/check_cargo_manifests.py
python3 scripts/check_cargo_workspace_ci_coverage.py --repo-root .
python3 scripts/check_docs_i18n_parity.py --mode strict
python3 scripts/check_pt_br_locale.py
python3 scripts/check_telemetry_deps.py
```

## Workspace P2P Ativo (`arkhe-agi-p2p/`)

Os 14 crates Rust P2P (L1–L4) e os 5 serviços P2P (`omninode`, `hyperspace-node`, `governance-sidecar`, `l4-governance-gateway`, `petals-relay`) são mantidos de forma canônica em `arkhe-agi-p2p/` neste repositório (`rafael-arkhe/quadratic-agi:arkhe-agi-p2p`, licença `MIT`), conforme `architecture-registry.toml`, com CI ativo em `.github/workflows/p2p-ci.yml`, `.github/workflows/l1-consensus.yml` e `.github/workflows/l4-governance.yml`. A propriedade dos contratos Solidity P2P permanece exclusivamente em `rafael-arkhe/arkhe-chain:contracts/p2p`.

## Verificação em Camadas (`p2p-ci`)

Workflow de CI: `.github/workflows/p2p-ci.yml` (`working-directory: arkhe-agi-p2p`).

### Portão Rápido de Pull Request (`rust-check` e `ts-check`, bloqueantes)

Antes de abrir um pull request que altere `arkhe-agi-p2p/**`, execute localmente as verificações determinísticas de Rust e TypeScript:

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

<!-- BEGIN: guardrail-ci-parity -->
## Guardrails Python de CI (Paridade Local)

Comandos gerenciados automaticamente por `sync_guardrail_parity.py` para manter paridade local com `.github/workflows/*.yml`:

```bash
python3 scripts/check_architecture_registry.py --repo rafael-arkhe/quadratic-agi
python3 scripts/check_arkhe_workspace_members.py
python3 scripts/check_cargo_manifests.py
python3 scripts/check_cargo_workspace_ci_coverage.py --repo-root .
python3 scripts/check_docs_i18n_parity.py --mode strict
python3 scripts/check_pt_br_locale.py
python3 scripts/check_telemetry_deps.py
```
<!-- END: guardrail-ci-parity -->
