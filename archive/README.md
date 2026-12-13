# Arquivo Histórico (`archive/`)

> **Status: ARQUIVADO / DESCONTINUADO — Substituído por `rafael-arkhe/arkhe-chain`**
>
> Os módulos Python de treino RLVR/self-play e os serviços P2P/MCP contidos neste diretório foram preservados exclusivamente para referência histórica e **não** fazem parte dos workspaces ativos Python ou Rust de `quadratic-agi`.
>
> Para o único runtime cognitivo Python e a pilha P2P canônicos, mantidos e integrados em produção, utilize:
> - Runtime cognitivo Python: **[`rafael-arkhe/arkhe-chain/cognition/arkhe-runtime/`](https://github.com/rafael-arkhe/arkhe-chain/tree/main/cognition/arkhe-runtime)**
> - Repositório canônico da cadeia e serviços P2P: **[`rafael-arkhe/arkhe-chain`](https://github.com/rafael-arkhe/arkhe-chain)**

## Conteúdo Arquivado

### `archive/quadratic-agi/`
Protótipos históricos de ambiente acoplado a sidecar Unix, políticas RLVR e self-play que dependiam do pacote arquivado `agi-core` (`GovernanceSidecarClient` e `RollbackManager`):
- `env/environment.py`
- `train/rlvr.py`, `train/self_play.py`, `train/policy.py`
- `tests/test_containment.py`, `tests/test_governance_wiring.py`, `tests/test_rlvr.py`, `tests/test_rlvr_grpo.py`
- `archive/tests/test_governance_sidecar_integration.py`

### `archive/arkhe-agi-p2p/`
Workspace P2P arquivado (sem o manifesto virtual `Cargo.toml` removido) cuja implementação canônica das camadas L1–L4, crates Rust e serviços de runtime foi consolidada em `rafael-arkhe/arkhe-chain/p2p/` conforme `architecture-registry.toml`:
- `services/omninode`, `services/hyperspace-node`, `services/governance-sidecar`, `services/l4-governance-gateway`, `services/petals-relay`
- `packages/mcp-server`, `packages/omninode-client-js`, `packages/sdk-ts`
- `contracts/`, `docs/`, `mobile/`, `arkhe-test/`, `tests/`, `scripts/`
- Consulte [`archive/arkhe-agi-p2p/README.md`](arkhe-agi-p2p/README.md) para detalhes do arquivamento.
