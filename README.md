# Quadratic AGI

**Pesquisa, auditoria formal, verificação independente e clientes de governança *fail-closed* para o ecossistema Arkhe.**

[![Rust](https://img.shields.io/badge/Rust-1.100.1-orange?logo=rust)](rust-toolchain.toml)
[![Python](https://img.shields.io/badge/Python-3.11--3.13%20(uv)-3776AB?logo=python&logoColor=white)](pyproject.toml)
[![Licença](https://img.shields.io/badge/Licen%C3%A7a-MIT-blue)](Cargo.toml)
[![Idioma](https://img.shields.io/badge/Idioma-pt--BR-009C3B)](AGENTS.md)

**Navegação rápida:** [O que é](#o-que-é-este-projeto) · [Por que importa](#qual-problema-resolve-e-por-que-importa) · [Como funciona](#como-funciona-na-prática) · [Escopo e limites](#transparência-epistêmica-e-escopo) · [Mapa do repositório](#mapa-do-repositório) · [Como executar](#guia-rápido-de-execução-e-verificação) · [DevContainer](#devcontainer-unificado-multi-toolchain) · [Contribuição](#contribuição-e-referências)

---

## O que é este projeto?

O **Quadratic AGI** (`rafael-arkhe/quadratic-agi`) é o repositório de **pesquisa, auditoria formal e verificação independente** do ecossistema **Arkhe**.

Em termos simples, ele reúne ferramentas para **conferir, travar e auditar o que sistemas de inteligência artificial propõem fazer antes que uma ação aconteça** — e para gerar comprovantes digitais (recibos criptográficos) que qualquer pessoa ou auditor externo consegue verificar depois, mesmo sem acesso ao sistema original.

---

## Qual problema resolve e por que importa?

Hoje, muitos sistemas baseados em IA operam como uma **"caixa-preta"**: tomam decisões ou executam tarefas sem deixar provas técnicas confiáveis de *por que* agiram, *sob quais regras* passaram ou *se tinham autorização* para agir.

Isso cria três riscos práticos:

1. **Ações sem trava de segurança**: quando algo falha ou fica ambíguo, sistemas comuns tendem a "seguir em frente" (*fail-open*) em vez de parar.
2. **Falta de comprovante auditável**: logs comuns podem ser alterados e não provam, de forma independente, o que de fato ocorreu.
3. **Mistura entre relato e prova**: o fato de uma IA *dizer* que verificou uma regra não prova que a regra foi realmente cumprida.

O ecossistema Arkhe responde a esse problema com um princípio central de separação de responsabilidades:

> **Observação $\neq$ Prova $\neq$ Decisão Política**

Na prática, isso significa adotar travas ***fail-closed*** (em caso de dúvida, dado ausente ou assinatura inválida, a ação é bloqueada por padrão) e **verificação independente** (quem audita o recibo não precisa confiar no código que gerou a proposta).

---

## Como funciona na prática?

De forma simplificada, uma ação proposta por um copiloto ou agente autônomo passa por quatro etapas verificáveis:

```text
┌────────────────────┐     ┌─────────────────────────┐     ┌────────────────────┐     ┌──────────────────────────┐
│ 1. Proposta de Ação│ ──▶ │ 2. Portão Fail-Closed   │ ──▶ │ 3. Recibo Selado   │ ──▶ │ 4. Verificação Offline   │
│ (agi-core /        │     │ (ActionGate, SafetyPlane│     │ (assinatura /      │     │ (agievm-verify /         │
│  agievm-client)    │     │  e ContainmentGate)     │     │  prova AKG-MMR-v2) │     │  arkhe-verify)           │
└────────────────────┘     └─────────────────────────┘     └────────────────────┘     └──────────────────────────┘
                                       │
                                       ▼ (se algo falhar ou ficar indeterminado)
                              Bloqueio seguro (nenhuma ação é executada)
```

1. **Proposta**: um copiloto (`agi-core`) ou cliente (`agievm-client`) formula uma intenção ou solicitação estruturada, sem poder executar efeitos diretamente por conta própria.
2. **Portão de segurança (*fail-closed*)**: contratos e componentes de contenção (`ActionGate`, `SafetyPlane`, `ContainmentGate`) validam políticas, limites e conformidade antes de autorizar qualquer passo. Em caso de falha ou incerteza, o sistema bloqueia a execução.
3. **Recibo criptográfico**: execuções e marcos normativos geram recibos assinados e estruturas de prova (como `AKG-MMR-v2`) que podem ser ancorados on-chain (por exemplo, via `arkhe-juno-relayer`).
4. **Verificação independente**: auditores podem conferir os recibos e marcos selados offline com verificadores isolados (`tools/agievm_verifier` — sem dependência de `web3` nem de `arkhe` — e os scripts de verificação de `arkhe-t0/` a `arkhe-t4/`).

---

## Transparência epistêmica e escopo

Para evitar interpretações exageradas sobre o estágio e o papel deste repositório:

- **O que este repositório concentra**:
  - **Clientes e verificadores AGIEVM / AGI-N1** em Python (`packages/agi-core`, `packages/agi-n1-stages`, `packages/agievm-client`, `packages/arkhe-juno-relayer`, `tools/agievm_verifier`);
  - **Workspace Rust raiz** (`Cargo.toml`, 17 crates) focado em verificação, criptografia, atestação, contenção de agentes (`arkhe-jules`) e verificação de host Linux (`arkhe-verify-host`);
  - **Marcos criptograficamente selados (`arkhe-t0/` a `arkhe-t4/`)**, especificações formais (`spec/`, `formal/`, `arkhe-git/`) e documentação arquitetural (`docs/`).
- **O que NÃO reside aqui (fonte canônica externa)**:
  - O **runtime cognitivo Python** e os pacotes algébricos/de pesquisa consolidados (`quadratic-agi`, `q-agi`, `cross-verification`, `causal-topological-blockchain`) residem exclusivamente em **[`rafael-arkhe/arkhe-chain`](https://github.com/rafael-arkhe/arkhe-chain)** ([`cognition/arkhe-runtime/`](https://github.com/rafael-arkhe/arkhe-chain/tree/main/cognition/arkhe-runtime) e [`python/packages/`](https://github.com/rafael-arkhe/arkhe-chain/tree/main/python/packages)).
  - A **pilha P2P L1–L4** (`arkhe-p2p-core`, `arkhe-afir`, `arkhe-spice`, `arkhe-mobile-mmr`, `arkhe-openclaw`, `arkhe-ann-spec`, `arkhe-ann-py` e contratos Solidity P2P) reside exclusivamente em **[`rafael-arkhe/arkhe-chain/p2p/`](https://github.com/rafael-arkhe/arkhe-chain/tree/main/p2p)**.
  - Bibliotecas centrais como `arkhe-mmr`, `arkhe-pqc-core` e `arkhe-verify-primitives` são consumidas por commit fixado de **[`rafael-arkhe/arkhe`](https://github.com/rafael-arkhe/arkhe)**.
- **Limites epistêmicos**: este projeto **não** reivindica consciência fenomenal, senciência ou garantias irrestritas de segurança de IA. Todas as garantias técnicas restringem-se a contratos verificáveis, travas *fail-closed*, testes reproduzíveis e recibos criptográficos falsificáveis.

---

## Mapa do repositório

### 1. Pacotes Python e Verificador Independente (`packages/`, `tools/`)

Workspace Python gerenciado com `uv` (`pyproject.toml`, consumindo `arkhe-ecosystem` de `rafael-arkhe/arkhe-chain`):

| Caminho | Pacote / CLI | Versão | Papel real no repositório |
| --- | --- | --- | --- |
| [`packages/agi-core`](packages/agi-core) | `agi-core` (`usf-p7-studio`) | `0.2.0` | Núcleo canônico AGI-N1 (`agi_core.copilot`), grafo resumível (`stateful_graph`), manifesto de release (`release_manifest`) e núcleo normativo **USF P7 · Unified Studio** (`agi_core.usf_p7_studio`, `Freeze Gate: NOT_AUTHORIZED`, `Sem autoridade de segurança`, `USF-FND-003`). |
| [`packages/agi-n1-stages`](packages/agi-n1-stages) | `agi-n1-stages` | `0.1.0` | Extensões AGI-N1 (Estágios 1–3) e conformidade regulatória do Marco M6 (LGPD + Decreto nº 13.135/2026), fisicamente isolado do copiloto de Estágio 0. |
| [`packages/agievm-client`](packages/agievm-client) | `agievm-client` (`agievm`, `agievm-client`) | `0.2.0` | Adaptador Python S1 (`web3.py`) para submissão aos contratos canônicos AGIEVM Stage 3 (`ActionGate`, `SafetyPlane`, `ModelRegistry`, `IChatModel`) sem dependência Rust/arkhe. |
| [`packages/arkhe-juno-relayer`](packages/arkhe-juno-relayer) | `arkhe-juno-relayer` (`arkhe-anchor-relayer`) | `0.1.0` | Relayer off-chain canônico de ancoragem de recibos EVM `ActionGate` para `ReceiptAnchor` em CosmWasm/Juno (`x/feepay` e Axelar GMP). |
| [`tools/agievm_verifier`](tools/agievm_verifier) | `agievm-verifier` (`agievm-verify`) | `0.2.0` | Verificador independente S3 (**zero `web3` e zero `arkhe`**) para recibos AGIEVM Stage 0, Stage 1, Stage 3 e provas offline `AKG-MMR-v2`. |

> Os pacotes `quadratic-agi`, `q-agi`, `cross-verification` e `causal-topological-blockchain` foram consolidados em [`rafael-arkhe/arkhe-chain/python/packages/`](https://github.com/rafael-arkhe/arkhe-chain/tree/main/python/packages).

---

### 2. Workspace Rust Raiz (`Cargo.toml`)

O workspace raiz declara **17 crates** ativos (edição Rust `2021`, toolchain `1.100.1` fixada em [`rust-toolchain.toml`](rust-toolchain.toml)):

| Grupo | Diretório | Crates membros | Papel |
| --- | --- | --- | --- |
| **Verificação e Criptografia** | [`arkhe/crates/`](arkhe/crates) | `arkhe-verify`, `arkhe-crypto`, `arkhe-rfc0002-attestation`, `integration-tests` | Verificação criptográfica, atestação RFC-0002 e testes de integração do workspace. |
| **Runtime e Contenção de Agentes (`arkhe-jules`)** | [`arkhe-jules/crates/`](arkhe-jules/crates) | `arkhe-jules-core`, `arkhe-jules-client`, `arkhe-jules-worker`, `arkhe-jules-kernel`, `arkhe-jules-journal`, `arkhe-jules-router`, `arkhe-jules-cost`, `arkhe-jules-wormgraph`, `arkhe-jules-daemon`, `arkhe-jules-cli`, `arkhe-jules-safety-sidecar`, `arkhe-jules-verifier` | Kernel de confinamento, `ContainmentGate`, journal durável, roteamento, custos, WormGraph, sidecar de segurança e verificador para sessões de agentes autônomos. |
| **Verificador Host Linux** | [`arkhe-linux/verify/arkhe-verify-host`](arkhe-linux/verify/arkhe-verify-host) | `arkhe-verify-host` | Verificador *fail-closed* de integridade do host Linux (Trusted Computing Base). |

Dependências canônicas como `arkhe-core`, `arkhe-kernel`, `arkhe-governance`, `arkhe-wormgraph`, `arkhe-verify-core`, `arkhe-l10n` e `arkhe-telemetry` são consumidas por commit fixado de `rafael-arkhe/arkhe-chain`, e `arkhe-mmr`, `arkhe-pqc-core`, `arkhe-verify-primitives` e `arkhe-tee` de `rafael-arkhe/arkhe` (conforme [`Cargo.toml`](Cargo.toml)).

---

### 3. Marcos Criptograficamente Selados (`arkhe-t0/` a `arkhe-t4/`)

Cada marco preserva a cadeia imutável de predecessores por hash SHA-256, assinatura Cosign (`*.json.bundle`) e commit Git assinado:

| Marco | Diretório | Script de verificação | Escopo selado |
| --- | --- | --- | --- |
| **T0** | [`arkhe-t0/`](arkhe-t0) | [`verify_t0.sh`](arkhe-t0/verify_t0.sh) · [`test_verify_t0.sh`](arkhe-t0/test_verify_t0.sh) | Congelamento público assinado do método Arkhe (`T0.json` e `T0.json.bundle`), incluindo `non-claims.md` e suíte de regressão do verificador. |
| **T1** | [`arkhe-t1/`](arkhe-t1) | [`verify_t0.sh`](arkhe-t1/verify_t0.sh) | Emenda normativa `T1.json` vinculando `T0.json` e promovendo `spec/mmr-profile-v2.md` (`AKG-MMR-v2`) como perfil ativo de MMR. |
| **T2** | [`arkhe-t2/`](arkhe-t2) | [`verify_t0.sh`](arkhe-t2/verify_t0.sh) | Manifesto normativo `T2.json` do verificador WebAssembly determinístico `arkhe_verify_invariants.wasm` (validado contra Lean 4, Z3, Kani e TLA+). |
| **T3** | [`arkhe-t3/`](arkhe-t3) | [`verify_t0.sh`](arkhe-t3/verify_t0.sh) | Emenda normativa `T3.json` selando a tradução `pt-BR` de `spec/mmr-profile-v1.md` em cadeia com `T2.json`. |
| **T4** | [`arkhe-t4/`](arkhe-t4) | [`verify_t0.sh`](arkhe-t4/verify_t0.sh) | Emenda normativa `T4.json` formalizando o selo do estado em inglês de `spec/mmr-profile-v1.md` no `HEAD`, sem alterar os manifestos históricos. |

---

### 4. Especificações, Documentação e Arquivo Histórico

- **Arquitetura e guias**: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md), [`docs/adr/`](docs/adr), [`docs/compliance/`](docs/compliance), [`docs/humanoid/`](docs/humanoid), [`docs/observabilidade-otel-sidecar.md`](docs/observabilidade-otel-sidecar.md) e [`docs/tor-arkhe.md`](docs/tor-arkhe.md).
- **Especificações normativas (`spec/`)**: [`spec/mmr-profile-v2.md`](spec/mmr-profile-v2.md), [`spec/mmr-profile-v1.md`](spec/mmr-profile-v1.md), [`spec/arkhe-file-extensions-v1.md`](spec/arkhe-file-extensions-v1.md) e [`spec/fips-204-contexts-v1.md`](spec/fips-204-contexts-v1.md).
- **RFCs e artefatos formais**: [`arkhe-git/rfcs/`](arkhe-git/rfcs) e [`formal/bundle.lock.json`](formal/bundle.lock.json).
- **Arquivo histórico (`archive/`)**: protótipos legados de treino RLVR/self-play (`self_play.py`, `env/environment.py`) e artefatos P2P/MCP descontinuados, preservados apenas para referência histórica e fora dos workspaces ativos. Veja [`archive/README.md`](archive/README.md).

---

## Guia rápido de execução e verificação

### Pré-requisitos

- **Rust**: `1.100.1` fixado via [`rust-toolchain.toml`](rust-toolchain.toml) (com `rustfmt` e `clippy`).
- **Python**: `>=3.11,<3.14` com gerenciador [`uv`](https://docs.astral.sh/uv/) (`pyproject.toml` e `uv.lock`).
- **Contêiner / Foundry (opcional)**: `docker` ou `podman`, e `forge`/`anvil` caso deseje executar testes marcados com `@pytest.mark.anvil_integration` (validável com `python3 scripts/dev_doctor.py --require-foundry`).

### Comandos rápidos (Golden Path)

```bash
# 1. Diagnóstico fail-closed de toolchain e sincronização travada de dependências
make doctor
make bootstrap

# 2. Verificar paridade de ABIs AGIEVM/AGI-N1, formatação e lint
make check-abi
make lint

# 3. Rodar guardrails de documentação, idioma pt-BR e workspace
python3 scripts/check_pt_br_locale.py
python3 scripts/check_docs_i18n_parity.py --mode strict
python3 scripts/check_single_workspace.py --repo-root .

# 4. Rodar suítes de testes Python ativas (incluindo núcleo e consumidores USF P7)
uv run --frozen --no-sync pytest packages/agievm-client/tests/
uv run --frozen --no-sync pytest tools/agievm_verifier/tests/
uv run --frozen --no-sync pytest packages/agi-core/tests/test_usf_p7_studio.py tests/test_usf_p7_integration_consumers.py
uv run --frozen --no-sync pytest tests/unit/test_copilot_unit.py tests/test_agi_n1_stages_and_m6.py
python3 -m unittest discover -s scripts/tests -v

# 4b. Exportar snapshot determinístico fail-closed do núcleo USF P7 (Freeze Gate: NOT_AUTHORIZED)
make usf-p7-snapshot

# 5. Compilar e testar todo o workspace Rust raiz
cargo test --workspace --locked

# 6. Verificar marcos criptograficamente selados (T0 a T4)
bash arkhe-t0/test_verify_t0.sh
bash arkhe-t1/verify_t0.sh
bash arkhe-t2/verify_t0.sh
bash arkhe-t3/verify_t0.sh
bash arkhe-t4/verify_t0.sh
```

### Pipeline local canônico (*fail-closed*)

O [`Makefile`](Makefile) disponibiliza o pipeline sequencial de validação local (`validate -> compile -> test -> package -> verify -> install`):

```bash
# Validação rápida (lint, ABI, pt-BR, workspace e manifestos Cargo)
make validate

# Pipeline local completo (estágios 1 a 6)
make pipeline-local
```

---

## DevContainer Unificado Multi-Toolchain

Para isolamento completo e paridade Linux com os runners de CI, abra o repositório com [`.devcontainer/devcontainer.json`](.devcontainer/devcontainer.json). A imagem definida em [`.devcontainer/Dockerfile`](.devcontainer/Dockerfile) inclui:

- **Rust `1.100.1`** (`rustfmt`, `clippy` e target `wasm32-unknown-unknown`);
- **`uv 0.13.10`** + **Python `3.12`**;
- **Node.js `24.x`** + **`pnpm 11.25.0`**;
- **Foundry `v1.10.1`** (`forge`, `cast`, `anvil`, `chisel`) instalado com verificação obrigatória de integridade `SHA-256` (*fail-closed*).

Ao criar o contêiner, o `postCreateCommand` executa [`.devcontainer/post-create.sh`](.devcontainer/post-create.sh) para validar os toolchains, sincronizar o ambiente Python travado via `uv.lock` e verificar o manifesto Cargo. O uso do DevContainer é complementar ao fluxo local nativo.

---

## Contribuição e referências

- **Como contribuir e política `pt-BR`**: consulte [`CONTRIBUTING.md`](CONTRIBUTING.md) e [`AGENTS.md`](AGENTS.md). Toda nova documentação e texto voltado a pessoas usuárias segue português do Brasil (`pt-BR`) e o glossário canônico em [`rafael-arkhe/arkhe/docs/GLOSSARIO-PT-BR.md`](https://github.com/rafael-arkhe/arkhe/blob/main/docs/GLOSSARIO-PT-BR.md).
- **Arquitetura detalhada**: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).
- **Paridade Dev–Prod e reprodução local de CI**: [Matriz Dev-Prod Parity (`arkhe-chain/docs/LIVE-RUNTIME.md`)](https://github.com/rafael-arkhe/arkhe-chain/blob/main/docs/LIVE-RUNTIME.md#matriz-dev-prod-parity).
