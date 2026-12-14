# AGIEVM Verifier (Stage 0)

Cliente Python leve (S1/S3) e verificador independente de recibos do **AGIEVM Stage 0** usando JSON-RPC puro (`urllib.request`) e apenas duas dependências criptográficas mínimas (`eth-hash[pycryptodome]` e `eth-keys`), sem `web3`, sem Rust e sem `maturin`.

Os contratos Solidity canônicos (`IChatModel`, `ActionGate`, `ModelRegistry`, `ECDSAVerifier`, `SafetyPlaneStub`) permanecem exclusivamente em `rafael-arkhe/arkhe-chain/contracts/agievm/`.

## Instalação

```bash
pip install -e tools/agievm_verifier[dev]
```

## Execução dos Testes do Caminho de Portão (S1/S2/S3)

```bash
pytest tools/agievm_verifier/tests/test_gate_path.py -v
```

## Verificação Independente de Recibos (`verify_receipt.py`)

O script `tools/agievm_verifier/verify_receipt.py` é autocontido e não importa nenhum módulo `arkhe`. Ele consulta `eth_getTransactionReceipt` e `eth_call` diretamente via JSON-RPC, rederiva `chat_seed` e `model_id` do evento `ReceiptAnchored`, resolve o endereço do modelo no `ModelRegistry` e valida `IChatModel.replay(bytes, bytes32)`:

```bash
python3 tools/agievm_verifier/verify_receipt.py \
  --rpc-url http://127.0.0.1:8545 \
  --receipt /caminho/para/recibo.json
```
