# Arkhe AGI-P2P: Arquitetura Integrada

## Pilha de Verificação em Profundidade

```text
┌─────────────────────────────────────────────────────────────────────┐
│ L4 — GOVERNANÇA E INCENTIVOS                                        │
│ OpenCLAW-P2P (BFT + reputação) · A.N.N. (sem autoridade central)   │
│ Risco residual: Sybil, colusão tácita, escala do BFT                │
├─────────────────────────────────────────────────────────────────────┤
│ L3 — EVIDÊNCIA LOCAL E CONSISTÊNCIA HISTÓRICA                       │
│ ArkheOS Mobile: MobileWER · MMR selado pelo StrongBox               │
│ Binding: attestation_blob ↔ MobileWER · OfflineVerificationBundle   │
│ Risco residual: comprometimento do Titan M2                         │
├─────────────────────────────────────────────────────────────────────┤
│ L2 — PROVENIÊNCIA DA INFERÊNCIA                                     │
│ IETF SPICE (inference_root) · AFiR (ML-DSA-65, TEE-free)            │
│ ZKML (opcional, para verificação forte) · TEE (aceleração)          │
│ Risco residual: AFiR não prova correção; ZKML é caro; TEE é do      │
│ fabricante                                                          │
├─────────────────────────────────────────────────────────────────────┤
│ L1 — DISTRIBUIÇÃO E CONSENSO                                        │
│ Petals (camadas) · Hyperspace (Mysticeti DAG)                       │
│ OmniNode (BLAKE3 → CIDv1, SUM Chain)                                │
│ Risco residual: nó malicioso devolve output adulterado (Petals);    │
│ atestação off-chain conluiável (OmniNode)                           │
└─────────────────────────────────────────────────────────────────────┘
```

A arquitetura organiza os projetos onde cada um é forte e adiciona a camada de evidência local auditável offline que nenhum deles oferece isoladamente.
