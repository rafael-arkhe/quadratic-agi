# `agievm-client`

Pacote Python puro (`setuptools`) para interação com os contratos do **AGIEVM Stage 0** (`ActionGate`, `IChatModel`, `ECDSAVerifier`, `ModelRegistry` e `SafetyPlaneStub`) e verificação independente de recibos Stage 0, sem necessidade de compilador Rust, `maturin`, PyO3 ou importação de módulos `arkhe`.

## Instalação

```bash
pip install -e packages/agievm-client[dev]
```

## Artefatos de ABI Fixados

Os arquivos JSON em `src/agievm_client/abi/` são sincronizados a partir dos contratos canônicos em `rafael-arkhe/arkhe-chain` (`contracts/agievm/`, `solc 0.8.28`). O manifesto `src/agievm_client/abi/manifest.json` fixa o commit de origem e os hashes `keccak256` e `SHA-256` canônicos de cada ABI.

A assinatura da interface `IChatModel` preserva integralmente o whitepaper ChatEVM:

- `Answer(bytes read, bytes reply, bytes32 seed)`
- `chat(bytes)`
- `replay(bytes, bytes32)`
- `card()`

## Assinatura S1 e Verificação S2/S3

- **S1**: O adaptador `agievm_client.crypto` normaliza assinaturas ECDSA secp256k1 para `s` na metade inferior da ordem da curva (`low-s`) e `v ∈ {27, 28}`, em conformidade com `ECDSAVerifier.sol`.
- **S2**: Rejeições (`REJECTED_SAFETY_PLANE`, `REJECTED_UNSUPPORTED_SIGNATURE_SCHEME`, `REJECTED_INVALID_SIGNATURE`, `REJECTED_REPLAY_NONCE`, `REJECTED_UNKNOWN_MODEL`) respeitam a ordem estrita `plano de segurança -> portão -> execução` e nunca invocam `IChatModel.chat()`.
- **S3**: O script autônomo `scripts/verify_receipt.py` rederiva `model_id`, `chat_seed`, `reply_hash` e `receipt_hash`, executa `IChatModel.replay(bytes, bytes32)` contra um RPC (por exemplo, Arbitrum Sepolia ou RPC local/simulado) e não importa nenhum módulo `arkhe`.

## Execução dos Testes e Verificador

```bash
pytest packages/agievm-client/tests/test_gate_path.py -v
python3 packages/agievm-client/scripts/verify_receipt.py --receipt <caminho-recibo.json> --rpc-url <url-rpc>
```
