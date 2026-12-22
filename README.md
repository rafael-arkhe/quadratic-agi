# Quadratic AGI — Repositório de Pesquisa, Auditoria Formal e Protocolo

> **Escopo Exclusivo de Pesquisa, Verificação e Consumidor AGIEVM/AGI-N1**
>
> Este repositório (`rafael-arkhe/quadratic-agi`) concentra ativos de **verificação e clientes AGIEVM/AGI-N1** (`packages/agi-core`, `packages/agi-n1-stages`, `packages/agievm-client`, `tools/agievm_verifier`), **artefatos criptograficamente selados (`arkhe-t0`, `arkhe-t1`)** e **crates Rust do workspace raiz** (`arkhe/crates/`, `arkhe-jules/crates/`, `arkhe-linux/verify/arkhe-verify-host`), consumindo o ecossistema canônico `arkhe-ecosystem` de `rafael-arkhe/arkhe-chain`.
>
> **Runtime Cognitivo e P2P Canônico**: Qualquer integração de runtime cognitivo Python, pesquisa algébrica CP-SAT (`quadratic-agi`, `q-agi`, `cross-verification`) ou pilha P2P L1–L4 de produção deve utilizar exclusivamente **`rafael-arkhe/arkhe-chain`** como fonte canônica única:
> - Runtime cognitivo Python: [`rafael-arkhe/arkhe-chain/cognition/arkhe-runtime/`](https://github.com/rafael-arkhe/arkhe-chain/tree/main/cognition/arkhe-runtime)
> - Pilha P2P L1–L4, `arkhe-ann-{spec,py}` e contratos Solidity P2P: [`rafael-arkhe/arkhe-chain/p2p/`](https://github.com/rafael-arkhe/arkhe-chain/tree/main/p2p)

Para a documentação técnica arquitetural detalhada, consulte [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).
Para a matriz de serviços em contêiner vs host e reprodução local de CI, consulte a [Matriz Dev-Prod Parity (`arkhe-chain/docs/LIVE-RUNTIME.md`)](https://github.com/rafael-arkhe/arkhe-chain/blob/main/docs/LIVE-RUNTIME.md#matriz-dev-prod-parity).

---

## Ativos Ativos de Pesquisa e Protocolo

### 1. Pacotes Python Ativos (`packages/`, `tools/`)
- **`packages/agi-core`**: Copiloto do Estágio 0 da AGI-N1 (`agi_core.copilot`), consumindo exclusivamente ABIs JSON publicados por `arkhe-chain` com bloqueio fail-closed.
- **`packages/agi-n1-stages`**: Extensões dos Estágios 1–3 e conformidade regulatória do Marco M6 (LGPD + Decreto nº 13.135/2026), fisicamente isolado de `agi-core`.
- **`packages/agievm-client`**: Cliente Python puro e CLI `agievm` para interação com contratos canônicos AGIEVM Stage 3 (`ActionGate`, `SafetyPlane`, `ModelRegistry`, `IChatModel`).
- **`tools/agievm_verifier`**: Verificador independente S3 (`agievm-verify`, zero `web3` e zero `arkhe`) para recibos Stage 0, Stage 1, Stage 3 e provas offline AKG-MMR-v2.
- **`packages/arkhe-juno-relayer`**: Relayer e cliente de ancoragem de recibos para `ReceiptAnchor` (CosmWasm/Juno).
- **Pacotes consolidados no monorepo canônico (`rafael-arkhe/arkhe-chain`)**: `quadratic-agi`, `q-agi`, `cross-verification` e `causal-topological-blockchain` residem exclusivamente em [`rafael-arkhe/arkhe-chain:python/packages/`](https://github.com/rafael-arkhe/arkhe-chain/tree/main/python/packages).

### 2. Workspace Rust Raiz (`Cargo.toml`, `rust-toolchain.toml`)
- **`arkhe/crates/`**: Crates de verificação, criptografia, atestação RFC-0002 e localização (`arkhe-verify`, `arkhe-crypto`, `arkhe-rfc0002-attestation`, `arkhe-l10n`).
- **`arkhe-jules/crates/`**: Crates do runtime de agentes e contenção (`arkhe-jules-core`, `arkhe-jules-kernel`, `arkhe-jules-verifier`, `arkhe-jules-safety-sidecar`, entre outros).
- **`arkhe-linux/verify/arkhe-verify-host`**: Verificador host Linux.
- **Pilha P2P L1–L4 e `arkhe-mmr` (fontes canônicas externas)**: `arkhe-p2p-core`, `arkhe-crypto`, `arkhe-afir`, `arkhe-spice`, `arkhe-mobile-mmr`, `arkhe-openclaw`, `arkhe-ann-spec`, `arkhe-ann-py` residem em [`rafael-arkhe/arkhe-chain:p2p/`](https://github.com/rafael-arkhe/arkhe-chain/tree/main/p2p); `arkhe-mmr` é consumido por commit fixado de `rafael-arkhe/arkhe`.

### 3. Artefatos Selados (`arkhe-t0/`, `arkhe-t1/`)
- **`arkhe-t0/`**: Congelamento público assinado do método Arkhe (`T0.json` e `T0.json.bundle`), com scripts de verificação (`verify_t0.sh` e `test_verify_t0.sh`).
- **`arkhe-t1/`**: Marco selado `T1.json` / `T1.json.bundle` vinculando `T0.json` e a especificação `spec/mmr-profile-v2.md`.

### 4. Componentes Arquivados (`archive/`)
Os protótipos históricos de treino RLVR/self-play (`self_play.py`, `env/environment.py`; com `rlvr.py` aposentado e migrado para [`rafael-arkhe/arkhe-chain/cognition/arkhe-learning/src/dream_rsi.rs`](https://github.com/rafael-arkhe/arkhe-chain/blob/main/cognition/arkhe-learning/src/dream_rsi.rs)) e os serviços P2P/MCP descontinuados (`omninode`, `hyperspace-node`, `governance-sidecar`, `l4-governance-gateway`, `mcp-server`) foram arquivados e substituídos por [`rafael-arkhe/arkhe-chain/cognition/arkhe-runtime/`](https://github.com/rafael-arkhe/arkhe-chain/tree/main/cognition/arkhe-runtime). Consulte [`archive/README.md`](archive/README.md) para detalhes.

---

## Guia de Execução e Verificação

### Dependências
- **Rust**: `1.100.1` fixado via `rust-toolchain.toml` (alinhado a `arkhe-chain`)
- **Python**: `>=3.11,<3.14` com gerenciador `uv`
- **Contêiner**: `docker` ou `podman` (opcionalmente `forge`/`anvil` para testes `@pytest.mark.anvil_integration`, validado com `python3 scripts/dev_doctor.py --require-foundry`)

### Comandos Rápidos (Golden Path)

```bash
# 1. Diagnóstico fail-closed de toolchain e bootstrap travado
make doctor
make bootstrap

# 2. Verificar paridade de ABIs AGIEVM/AGI-N1 e lint
make check-abi
make lint

# 3. Rodar suítes de teste Python ativas
uv run --frozen --no-sync pytest packages/agievm-client/tests/
uv run --frozen --no-sync pytest tools/agievm_verifier/tests/
uv run --frozen --no-sync pytest tests/unit/test_copilot_unit.py tests/test_agi_n1_stages_and_m6.py
python3 -m unittest discover -s scripts/tests -v

# 4. Compilar e testar o workspace Rust raiz
cargo test --workspace --locked

# 5. Verificar artefatos selados T0 e T1
cd arkhe-t0 && ./test_verify_t0.sh
cd arkhe-t1 && ./verify_t0.sh
```

### DevContainer Unificado Multi-Toolchain

Para isolamento completo e paridade de sistema operacional Linux com os runners de CI, abra o repositório com `.devcontainer/devcontainer.json`. A imagem unificada (compartilhada em especificação com `rafael-arkhe/arkhe-chain`) inclui `rustc 1.100.1` (`rustfmt`, `clippy`, `wasm32-unknown-unknown`), `uv 0.13.10` + Python `3.12`, `Node.js 24.x` + `pnpm 11.25.0` e `Foundry v1.10.1` (com verificação `SHA-256`). O `postCreateCommand` executa `.devcontainer/post-create.sh` para validar os toolchains, verificar `uv.lock`, sincronizar o ambiente Python travado e validar o manifesto Cargo. O uso do DevContainer é complementar ao fluxo local nativo.
