# Arkhe AGI-P2P: Pilha de Verificação em Profundidade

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

## Estrutura do Workspace

- `crates/l1-distribution/`: `arkhe-omninode-client`, `arkhe-hyperspace-sdk`, `arkhe-petals-adapter`
- `crates/l2-provenance/`: `arkhe-spice`, `arkhe-afir`, `arkhe-inference-router`
- `crates/l3-evidence/`: `arkhe-mobile-wer`, `arkhe-mobile-mmr`, `arkhe-mobile-verify`
- `crates/l4-governance/`: `arkhe-openclaw`, `arkhe-ann-spec`
- `crates/common/`: `arkhe-core`, `arkhe-crypto`, `arkhe-test-utils`
- `services/`: nós autônomos OmniNode e Hyperspace, relay Petals
- `contracts/`: contratos Solidity para atestação e liquidação
- `mobile/`: ArkheOS Mobile (Android app Kotlin + bridge Rust JNI)
- `packages/`: `mcp-server`, `sdk-ts`, `omninode-client-js`
- `docs/`: documentação arquitetural e ADRs
- `tests/`: testes e2e e fixtures
