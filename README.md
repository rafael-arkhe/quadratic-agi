# Quadratic AGI — Repositório de Pesquisa, Auditoria Formal e Protocolo

> **Escopo Exclusivo de Pesquisa e Protocolo**
>
> Este repositório (`rafael-arkhe/quadratic-agi`) concentra exclusivamente ativos de **pesquisa matemática**, **auditoria formal CP-SAT**, **artefatos criptograficamente selados (`arkhe-t0`, `arkhe-t1`)** e **crates de especificação e protocolo** (`crates/arkhe-mmr`).
>
> **Runtime Cognitivo e P2P Canônico**: Qualquer integração de runtime cognitivo Python ou pilha P2P L1–L4 de produção deve utilizar exclusivamente **`rafael-arkhe/arkhe-chain`** como fonte canônica única:
> - Runtime cognitivo Python: [`rafael-arkhe/arkhe-chain/cognition/arkhe-runtime/`](https://github.com/rafael-arkhe/arkhe-chain/tree/main/cognition/arkhe-runtime)
> - Pilha P2P L1–L4, `arkhe-ann-{spec,py}` e contratos Solidity P2P: [`rafael-arkhe/arkhe-chain/p2p/`](https://github.com/rafael-arkhe/arkhe-chain/tree/main/p2p)

Para a documentação técnica arquitetural detalhada, consulte [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

---

## Ativos Ativos de Pesquisa e Protocolo

### 1. Pacotes Python de Pesquisa e Auditoria (`packages/`, `tools/`)
- **`packages/quadratic-agi`**: Núcleo de auditoria algébrica CP-SAT (`quadratic_audit_v7.py`), CLI `quadratic-agi` e verificadores puros sem acoplamento a `agi-core` ou sidecars Unix.
- **`packages/q-agi`**: Modelagem de cenários e avaliação verificável de risco quântico (Q-Day).
- **`tools/cross_verification`**: Validação cruzada entre `q-agi` e `quadratic-agi`.
- **`causal-topological-blockchain` (fonte canônica externa)**: Protótipo de pesquisa de camada física quântica (QKD-ICO, Wegman-Carter MACs e consenso DAG), consolidado exclusivamente em [`rafael-arkhe/arkhe-chain:python/packages/causal-topological-blockchain/`](https://github.com/rafael-arkhe/arkhe-chain/tree/main/python/packages/causal-topological-blockchain).

### 2. Crates de Especificação e Protocolo (`crates/`)
- **`crates/arkhe-mmr`**: Implementação canônica e independente de Merkle Mountain Range (MMR) determinística com provas de inclusão e consistência (AKG-MMR-v2).
- **Pilha P2P L1–L4 e A.N.N. (fonte canônica externa)**: `arkhe-p2p-core`, `arkhe-crypto`, `arkhe-afir`, `arkhe-spice`, `arkhe-mobile-mmr`, `arkhe-openclaw`, `arkhe-ann-spec`, `arkhe-ann-py` e serviços/contratos P2P residem exclusivamente em [`rafael-arkhe/arkhe-chain:p2p/`](https://github.com/rafael-arkhe/arkhe-chain/tree/main/p2p).

### 3. Artefatos Selados (`arkhe-t0/`, `arkhe-t1/`)
- **`arkhe-t0/`**: Congelamento público assinado do método Arkhe (`T0.json` e `T0.json.bundle`), com scripts de verificação (`verify_t0.sh` e `test_verify_t0.sh`).
- **`arkhe-t1/`**: Marco selado `T1.json` / `T1.json.bundle` vinculando `T0.json` e a especificação `spec/mmr-profile-v2.md`.

### 4. Componentes Arquivados (`archive/`, `packages/agi-core/`)
Os protótipos históricos de treino RLVR/self-play (`rlvr.py`, `self_play.py`, `env/environment.py`), os serviços P2P/MCP descontinuados (`omninode`, `hyperspace-node`, `governance-sidecar`, `l4-governance-gateway`, `mcp-server`) e o pacote `packages/agi-core` foram removidos dos workspaces ativos e substituídos por [`rafael-arkhe/arkhe-chain/cognition/arkhe-runtime/`](https://github.com/rafael-arkhe/arkhe-chain/tree/main/cognition/arkhe-runtime). Consulte [`archive/README.md`](archive/README.md) para detalhes.

---

## Guia de Execução e Verificação

### Dependências
- **Rust**: 1.80+ (edição 2021)
- **Python**: 3.10+ com gerenciador `uv`

### Comandos Rápidos

```bash
# 1. Sincronizar o workspace Python ativo (sem agi-core)
uv sync

# 2. Executar auditoria quadrática CP-SAT via CLI
uv run quadratic-agi gl
uv run quadratic-agi audit --k 3 4

# 3. Rodar suítes de teste Python ativas
uv run pytest packages/quadratic-agi/tests/ -m "not very_slow"
uv run pytest packages/q-agi/tests/
uv run pytest tools/cross_verification/tests/

# 4. Compilar e testar o crate independente arkhe-mmr
cd crates/arkhe-mmr && cargo test

# 5. Verificar artefatos selados T0 e T1
cd arkhe-t0 && ./test_verify_t0.sh
cd arkhe-t1 && ./verify_t0.sh
```

### DevContainer Unificado Multi-Toolchain

Para isolamento completo e paridade de sistema operacional Linux com os runners de CI, abra o repositório com `.devcontainer/devcontainer.json`. A imagem unificada (compartilhada em especificação com `rafael-arkhe/arkhe-chain`) inclui `rustc 1.100.1` (`rustfmt`, `clippy`, `wasm32-unknown-unknown`), `uv 0.13.10` + Python `3.12`, `Node.js 24.x` + `pnpm 11.25.0` e `Foundry v1.10.1` (com verificação `SHA-256`). O `postCreateCommand` executa `.devcontainer/post-create.sh` para validar os toolchains, verificar `uv.lock`, sincronizar o ambiente Python travado e validar o manifesto Cargo. O uso do DevContainer é complementar ao fluxo local nativo.
