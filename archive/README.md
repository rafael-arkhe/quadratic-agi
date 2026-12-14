# Arquivo Histórico (`archive/`)

> **Status: ARQUIVADO / DESCONTINUADO — Substituído por `rafael-arkhe/arkhe-chain`**
>
> Os módulos Python de treino RLVR/self-play contidos neste diretório foram preservados exclusivamente para referência histórica e **não** fazem parte dos workspaces ativos Python ou Rust de `quadratic-agi`.
>
> Para os componentes canônicos mantidos e integrados em produção, utilize:
> - Runtime cognitivo Python e contratos on-chain: **[`rafael-arkhe/arkhe-chain`](https://github.com/rafael-arkhe/arkhe-chain)** ([`cognition/arkhe-runtime/`](https://github.com/rafael-arkhe/arkhe-chain/tree/main/cognition/arkhe-runtime))
> - Workspace P2P ativo (crates Rust L1–L4 e serviços P2P): **[`arkhe-agi-p2p/`](../arkhe-agi-p2p)** neste repositório (`rafael-arkhe/quadratic-agi:arkhe-agi-p2p`)

## Conteúdo Arquivado

### `archive/quadratic-agi/`
Protótipos históricos de ambiente acoplado a sidecar Unix, políticas RLVR e self-play que dependiam do pacote arquivado `agi-core` (`GovernanceSidecarClient` e `RollbackManager`):
- `env/environment.py`
- `train/rlvr.py`, `train/self_play.py`, `train/policy.py`
- `tests/test_containment.py`, `tests/test_governance_wiring.py`, `tests/test_rlvr.py`, `tests/test_rlvr_grpo.py`
- `archive/tests/test_governance_sidecar_integration.py`

## Componentes Restaurados (Ativos)

### `arkhe-agi-p2p/` (restaurado na raiz do repositório)
O workspace P2P L1–L4 (`rafael-arkhe/quadratic-agi:arkhe-agi-p2p`, licença `MIT`) foi restaurado como proprietário canônico ativo dos 14 crates Rust L1–L4 e dos 5 serviços P2P (`services/omninode`, `services/hyperspace-node`, `services/governance-sidecar`, `services/l4-governance-gateway`, `services/petals-relay`), com CI dedicado em `.github/workflows/p2p-ci.yml`, `.github/workflows/l1-consensus.yml` e `.github/workflows/l4-governance.yml`. A propriedade dos contratos Solidity P2P permanece exclusivamente em `rafael-arkhe/arkhe-chain:contracts/p2p`.
