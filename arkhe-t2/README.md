# Arkhe T2 — Manifesto Normativo do Verificador WASM de Invariantes Formais

Esta emenda (`T2`) preserva os marcos imutáveis `T0` e `T1` e registra o hash SHA-256 canônico do artefato WebAssembly determinístico `arkhe_verify_invariants.wasm` (`arkhe-chain/verification/artifacts/arkhe_verify_invariants.wasm`), compilado a partir de `arkhe-verify-core` e `arkhe-verify-wasm` sem imports de host e validado por:

- **Lean 4**: paridade diferencial bit a bit contra os vetores extraídos de `arkhe/lean-llm-agi/AGIKernel.lean` e `agi_params.json`;
- **Z3 SMT**: teoremas de solidez e ausência de overflow em `arkhe-chain/formal/proof/kill_switch/verify_kill_switch_z3.py`;
- **Kani**: harnesses simbólicos em `arkhe-kernel` e `arkhe-gate`;
- **TLA+**: testes de conformidade de traços contra `formal/spec/{admit,decide,resume}.tla`.
