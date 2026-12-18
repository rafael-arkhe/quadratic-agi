# `agievm-client`

Adaptador Python **S1** (`web3.py`, `setuptools`) para submissão e assinatura de ações contra os contratos canônicos do **AGIEVM Stage 3** (`ActionGate`, `SafetyPlane`, `IChatModel`, `ModelRegistry`, `AegisPolicyRegistry`, `AgiN1GateFacade` e `WavsSgxTeeVerifier`), sem dependência de compilador Rust, `maturin`, PyO3 ou importação de módulos `arkhe`.

> **Fronteira de responsabilidade**: `packages/agievm-client` é exclusivamente o adaptador **S1** (assinatura e submissão via `web3.py`). A verificação independente de recibos **S3** (zero-`web3`, zero-`arkhe`) vive exclusivamente em `tools/agievm_verifier`.

## Instalação

```bash
pip install -e packages/agievm-client[dev]
# Com suporte ao subcomando `agievm verify` (instala agievm-verifier):
pip install -e "packages/agievm-client[verify]"
```

## CLI Unificada (`agievm`)

Após a instalação, o comando `agievm` fica disponível no `PATH` com três subcomandos e taxonomia de erros padronizada (`0` sucesso, `2` uso/entrada inválida ou extra ausente, `3` rejeição/divergência de verificação, `4` falha de transporte ou protocolo RPC):

```bash
# Verificar recibo offline AKG-MMR-v2 (requer extra `verify`)
agievm verify --mode offline-mmr --bundle bundle_mmr.json

# Avaliar ação via SafetyPlane.evaluateAction
agievm evaluate --rpc-url http://127.0.0.1:8545 --safety-plane 0x... \
  --proposal-hash 0x... --model-id 0x... --signer-key 0x...

# Decodificar bytes32 de ReasonCodes
agievm decode-reason 0x...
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
