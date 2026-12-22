# Arquivo Histórico (`archive/`)

> **Status: ARQUIVADO / DESCONTINUADO — Substituído por `rafael-arkhe/arkhe-chain`**
>
> Os módulos Python de treino RLVR/self-play e os serviços P2P/MCP contidos neste diretório foram preservados exclusivamente para referência histórica e **não** fazem parte dos workspaces ativos Python ou Rust de `quadratic-agi`.
>
> Para o único runtime cognitivo Python e a pilha P2P canônicos, mantidos e integrados em produção, utilize:
> - Runtime cognitivo Python: **[`rafael-arkhe/arkhe-chain/cognition/arkhe-runtime/`](https://github.com/rafael-arkhe/arkhe-chain/tree/main/cognition/arkhe-runtime)**
> - Repositório canônico da cadeia e serviços P2P: **[`rafael-arkhe/arkhe-chain`](https://github.com/rafael-arkhe/arkhe-chain)** (`p2p/`)

## Conteúdo Arquivado

### `archive/quadratic-agi/`
Protótipos históricos de ambiente acoplado a sidecar Unix, políticas RLVR e self-play que dependiam do pacote arquivado `agi-core` (`GovernanceSidecarClient` e `RollbackManager`):
- `env/environment.py`
- `train/self_play.py`, `train/policy.py` (`train/rlvr.py` aposentado e substituído por `packages/agi-core/src/agi_core/rlvr_env.py` em Python e por `VerifiableRewardEnvironment` + GRPO fail-closed em `rafael-arkhe/arkhe-chain/cognition/arkhe-learning/src/dream_rsi.rs`)
- `tests/test_containment.py`, `tests/test_governance_wiring.py`, `tests/test_rlvr.py` (`tests/test_rlvr_grpo.py` promovido e substituído por `tests/unit/test_rlvr_grpo_consumer.py`)
- `archive/tests/test_governance_sidecar_integration.py`

### `archive/arkhe-agi-p2p/`
Artefatos históricos de contratos e scripts legados preservados apenas para referência. A pilha P2P L1–L4 canônica (`omninode`, `hyperspace-node`, `governance-sidecar`, `l4-governance-gateway`, `petals-relay`, crates `arkhe-ann-spec`/`arkhe-ann-py` e contratos Solidity P2P) foi consolidada em `rafael-arkhe/arkhe-chain:p2p/` conforme `architecture-registry.toml`.
