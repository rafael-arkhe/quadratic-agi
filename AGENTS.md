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

## Verificação Local do Arkhe AGI P2P (`.github/workflows/p2p-ci.yml`)

Os jobs `rust-check` e `ts-check` em `.github/workflows/p2p-ci.yml` executam em modo estrito (*fail-closed*) dentro do diretório `arkhe-agi-p2p/`.

### Workspace Rust (`rust-check`)

```bash
cd arkhe-agi-p2p
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo check --workspace
cargo test --workspace
```

### Workspace TypeScript (`ts-check`)

```bash
cd arkhe-agi-p2p
pnpm install --no-frozen-lockfile
pnpm run lint
pnpm run build
pnpm run test
```
