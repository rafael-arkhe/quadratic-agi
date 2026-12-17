# `agievm-client`

Adaptador Python **S1** (`web3.py`, `setuptools`) para submissão e assinatura de ações contra os contratos canônicos do **AGIEVM Stage 3** (`ActionGate`, `SafetyPlane`, `IChatModel`, `ModelRegistry`, `AegisPolicyRegistry`, `AgiN1GateFacade` e `WavsSgxTeeVerifier`), sem dependência de compilador Rust, `maturin`, PyO3 ou importação de módulos `arkhe`.

> **Fronteira de responsabilidade**: `packages/agievm-client` é exclusivamente o adaptador **S1** (assinatura e submissão via `web3.py`). A verificação independente de recibos **S3** (zero-`web3`, zero-`arkhe`) vive exclusivamente em `tools/agievm_verifier`.

## Instalação

```bash
pip install -e packages/agievm-client[dev]
```

## Artefatos de ABI Fixados (`agievm-abi-v1`)

Os 15 arquivos JSON em `src/agievm_client/abi/` e `src/agievm_client/abi/manifest.json` são sincronizados a partir de `rafael-arkhe/arkhe-chain/contracts/agievm/abi/` (`solc 0.8.28`, `evm_version: cancun`, schema `agievm-abi-v1`). A integridade e a paridade com `tools/agievm_verifier` e `packages/agi-core` são validadas continuamente por:

```bash
python3 scripts/check_agievm_abi_drift.py
```

A interface `IChatModel` preserva integralmente o whitepaper ChatEVM:

- `Answer(bytes read, bytes reply, bytes32 seed)`
- `chat(bytes)`
- `replay(bytes, bytes32)`
- `card()`

## Recursos S1 Stage 3

- **`SafetyPlaneClient`**: chama `SafetyPlane.evaluateAction(bytes32,bytes32,bytes32)` em modo fail-closed (`REJECTED_INDETERMINATE` se indisponível).
- **`ActionGateClient`**:
  - Assinatura ECDSA secp256k1 normalizada em `low-s` com `v ∈ {27, 28}`.
  - `executeAction` (8 campos legado e 10 campos skill-bound com `skillId` + `skillHash`).
  - `executeTypedAction` (11 campos com `ActionType`, `dappName` e `skillHash`).

## Execução dos Testes

```bash
pytest packages/agievm-client/tests/test_gate_path.py -v
```
