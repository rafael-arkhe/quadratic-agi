# Arkhe AGI-P2P (Arquivado — Consolidado em `rafael-arkhe/arkhe-chain/p2p/`)

> **Status: ARQUIVADO — Somente para auditoria e referência histórica**
>
> Este diretório foi consolidado em `rafael-arkhe/arkhe-chain/p2p/` conforme a decisão arquitetural registrada em [`../../architecture-registry.toml`](../../architecture-registry.toml). Os 109 arquivos históricos anteriores foram preservados na tag git anotada `archive/arkhe-agi-p2p-pre-prune` e removidos da árvore ativa, mantendo este `README.md` como ponteiro canônico.
>
> - Os serviços P2P legados (`omninode`, `hyperspace-node`, `governance-sidecar`, `l4-governance-gateway`) e os crates históricos de rede P2P deste diretório permanecem arquivados somente para referência. Em contraste, a suspensão anterior de `arkhe-ann-spec` e `arkhe-ann-py` foi **explicitamente revogada**: ambos os crates foram restaurados como ativos canônicos sob licença `MIT` em [`../../crates/arkhe-ann-spec/`](../../crates/arkhe-ann-spec/) e [`../../crates/arkhe-ann-py/`](../../crates/arkhe-ann-py/) com build `maturin` e CI dedicado.
> - A fonte canônica única e verificada de todos os crates e serviços da camada P2P (`L1–L4`) reside em [`rafael-arkhe/arkhe-chain/p2p/`](https://github.com/rafael-arkhe/arkhe-chain/tree/main/p2p) sob licença `Apache-2.0 OR MIT`.
> - Este repositório (`rafael-arkhe/quadratic-agi`) preserva sua fronteira de licença `MIT` e permanece como fonte canônica para pesquisa, especificações de protocolo e `crates/arkhe-mmr`.
> - Os arquivos históricos de código-fonte foram removidos da árvore ativa e preservados integralmente na tag git anotada `archive/arkhe-agi-p2p-2026-12-13`.

## Arquitetura de Referência (Camadas L1–L4)

O framework AGI-P2P integrado materializa uma **pilha de verificação em profundidade**, organizando os principais ecossistemas P2P (Petals, Hyperspace, OmniNode, A.N.N., OpenCLAW-P2P, SPICE, AFiR) e adicionando a camada de evidência local (L3) auditável offline: o **ArkheOS Mobile**.

```text
┌─────────────────────────────────────────────────────────────────────┐
│ L4 — GOVERNANÇA E INCENTIVOS                                        │
│ OpenCLAW-P2P (BFT + reputação) · A.N.N. (sem autoridade central)   │
├─────────────────────────────────────────────────────────────────────┤
│ L3 — EVIDÊNCIA LOCAL E CONSISTÊNCIA HISTÓRICA                       │
│ ArkheOS Mobile: MobileWER · MMR selado pelo StrongBox               │
│ Binding: attestation_blob ↔ MobileWER · OfflineVerificationBundle   │
├─────────────────────────────────────────────────────────────────────┤
│ L2 — PROVENIÊNCIA DA INFERÊNCIA                                     │
│ IETF SPICE (inference_root) · AFiR (ML-DSA-65, TEE-free)           │
│ ZKML (opcional, verificação forte) · TEE (aceleração)              │
├─────────────────────────────────────────────────────────────────────┤
│ L1 — DISTRIBUIÇÃO E CONSENSO                                        │
│ Petals (camadas) · Hyperspace (Mysticeti DAG)                       │
│ OmniNode (BLAKE3 → CIDv1, SUM Chain)                                │
└─────────────────────────────────────────────────────────────────────┘
```

## Onde Encontrar o Código Canônico

- **Crates P2P (`L1–L4` e comuns):** `rafael-arkhe/arkhe-chain/p2p/crates/`
- **Serviços P2P (`hyperspace-node`, `omninode`, `governance-sidecar`, `l4-governance-gateway`):** `rafael-arkhe/arkhe-chain/p2p/services/`
- **Testes de integração e E2E P2P:** `rafael-arkhe/arkhe-chain/p2p/arkhe-p2p-test/` e `rafael-arkhe/arkhe-chain/p2p/tests/`
- **CI canônico:** job `rust-p2p` em `rafael-arkhe/arkhe-chain/.github/workflows/monorepo-ci.yml`
- **Registro de propriedade:** `rafael-arkhe/arkhe-chain/architecture-registry.toml`

