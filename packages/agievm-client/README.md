# `agievm-client`

Pacote Python puro (`setuptools`) para interação com os contratos canônicos **AGIEVM Stage 3** (`ActionGate`, `AegisPolicyRegistry`, `AgiN1GateFacade`, `IChatModel`, `ModelRegistry`, `SafetyPlane` e `WavsSgxTeeVerifier`), sem necessidade de compilador Rust, `maturin`, PyO3 ou importação de módulos `arkhe`.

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

Os 15 arquivos JSON em `src/agievm_client/abi/` e `src/agievm_client/abi/manifest.json` são sincronizados a partir de `rafael-arkhe/arkhe-chain/contracts/agievm/abi/` (`solc 0.8.28`, `evm_version: cancun`, schema `agievm-abi-v1`). O manifesto fixa `abi_sha256` e `file_sha256` de cada contrato e tem integridade e paridade com `packages/agi-core` validadas continuamente por `python3 scripts/check_agievm_abi_drift.py`.

A assinatura da interface `IChatModel` preserva integralmente o whitepaper ChatEVM:

- `Answer(bytes read, bytes reply, bytes32 seed)`
- `chat(bytes)`
- `replay(bytes, bytes32)`
- `card()`

## Assinatura S1 e Verificação S2/S3

- **S1**: O adaptador `agievm_client.crypto` normaliza assinaturas ECDSA secp256k1 para `s` na metade inferior da ordem da curva (`low-s`) e `v ∈ {27, 28}`, suportando ações de 8 campos, ações vinculadas a skill (10 campos), ações tipadas `executeTypedAction` (11 campos) e `SafetyPlane.recordSignedSafetyVeto`.
- **S2**: Rejeições (`SAFETY_VETO`, `REJECTED_INDETERMINATE`, `REJECTED_SAFETY_PLANE`, `REJECTED_UNSUPPORTED_SIGNATURE_SCHEME`, `REJECTED_INVALID_SIGNATURE`, `REJECTED_REPLAY_NONCE`, `REJECTED_UNKNOWN_MODEL`) respeitam a ordem fail-closed `G1 (SafetyPlane.evaluateAction) -> G2 (assinatura) -> G3 (nonce) -> G4 (ModelRegistry)` e nunca invocam `IChatModel.chat()`.
- **S3**: O script unificado `scripts/verify_receipt.py` na raiz do repositório utiliza apenas a biblioteca padrão Python (zero importações `arkhe` ou `web3`) e suporta os modos `--mode stage0`, `--mode stage1`, `--mode stage3` e `--mode offline-mmr`.

## Execução dos Testes e Verificador

```bash
pytest packages/agievm-client/tests/ -v
python3 scripts/verify_receipt.py --mode stage0 --receipt <caminho-recibo.json> --rpc-url <url-rpc>
```
