# AGIEVM Verifier (S3 — Zero-`web3`, Zero-`arkhe`)

Verificador independente **S3** de recibos do **AGIEVM** usando JSON-RPC puro (`urllib.request`) e apenas duas dependências criptográficas mínimas (`eth-hash[pycryptodome]` e `eth-keys`), sem `web3`, sem `arkhe`, sem Rust e sem `maturin`.

Os contratos Solidity canônicos permanecem exclusivamente em `rafael-arkhe/arkhe-chain/contracts/agievm/`. Os 15 artefatos ABI `agievm-abi-v1` sincronizados em `src/agievm_verifier/abi/` derivam automaticamente todos os seletores e tópicos de eventos e são validados contra drift por `scripts/check_agievm_abi_drift.py`.

## Instalação

```bash
pip install -e tools/agievm_verifier[dev]
```

## Execução dos Testes

```bash
pytest tools/agievm_verifier/tests/test_gate_path.py -v
```

## Verificador Unificado S3 (`agievm_verifier.cli` e `verify_receipt.py`)

A lógica de CLI S3 vive em `agievm_verifier.cli` (com wrapper fino de compatibilidade em `tools/agievm_verifier/verify_receipt.py`) e também pode ser acionada via `agievm verify` quando instalado junto a `agievm-client[verify]`. Suporta 4 modos via `--mode`:

1. **`stage0` (padrão)**: `ActionGate` Stage 0 (`ReceiptAnchored` 8 campos + `ModelRegistry.resolve` + `IChatModel.replay`).
2. **`stage1`**: `WormGraphReceiptAnchor` (`ReceiptAnchored` 6 campos via `eth_getLogs` + cadeia `parentHash` + MMR Keccak-256 + `IChatModel.replay`).
3. **`stage3`**: `ActionGate` Stage 3 (`executeAction` skill-bound 10 campos ou `executeTypedAction` 11 campos via `ActionReceiptAnchored` + `IChatModel.replay`).
4. **`offline-mmr`**: verificação offline de bundle de recibo `ActionGate` + prova de inclusão AKG-MMR-v2 (BLAKE3-256 em Python puro).

### Códigos de Saída e Taxonomia de Erros

Em caso de falha, a CLI emite um envelope JSON estruturado em `stderr` (`{"ok": false, "command": "verify", "verified": false, "error_code": "...", "error": "..."}`) com códigos de saída determinísticos:

- `0`: verificação aprovada.
- `2`: erro de uso ou entrada inválida (`CLI_USAGE_ERROR`, `INVALID_RECEIPT_JSON`).
- `3`: falha de verificação criptográfica ou divergência de recibo (`VERIFICATION_MISMATCH`).
- `4`: erro de transporte ou protocolo JSON-RPC (`RPC_TRANSPORT_ERROR`, `RPC_PROTOCOL_ERROR`).

Exemplos de uso:

```bash
# Via módulo instalado (sem web3)
python3 -m agievm_verifier.cli --mode offline-mmr --bundle bundle_mmr.json

# Stage 0 (padrão)
python3 tools/agievm_verifier/verify_receipt.py --mode stage0 --rpc-url http://127.0.0.1:8545 --receipt recibo.json

# Stage 1 (WormGraphReceiptAnchor)
python3 tools/agievm_verifier/verify_receipt.py --mode stage1 --rpc-url http://127.0.0.1:8545 --anchor-address 0x...

# Stage 3 (skill-bound 10 campos ou typed 11 campos)
python3 tools/agievm_verifier/verify_receipt.py --mode stage3 --rpc-url http://127.0.0.1:8545 --receipt recibo_stage3.json

# Offline AKG-MMR-v2 (sem RPC)
python3 tools/agievm_verifier/verify_receipt.py --mode offline-mmr --bundle bundle_mmr.json
```
