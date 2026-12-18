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

## Verificador Unificado S3 (`agievm-verify`, `agievm_verifier.cli` e `agievm verify`)

Após instalar o pacote (`pip install tools/agievm_verifier`), o comando `agievm-verify` fica disponível no `PATH` sem necessidade de clonar o repositório. A lógica de CLI S3 vive em `agievm_verifier.cli`, pode ser acionada via `agievm verify` quando instalado junto a `agievm-client[verify]`, e `python3 tools/agievm_verifier/verify_receipt.py` permanece como wrapper fino de compatibilidade.

O verificador suporta 4 modos via `--mode`:

1. **`stage0` (padrão)**: `ActionGate` Stage 0 (`ReceiptAnchored` 8 campos + `ModelRegistry.resolve` + `IChatModel.replay`).
2. **`stage1`**: `WormGraphReceiptAnchor` (`ReceiptAnchored` 6 campos via `eth_getLogs` + cadeia `parentHash` + MMR Keccak-256 + `IChatModel.replay`).
3. **`stage3`**: `ActionGate` Stage 3 (`executeAction` skill-bound 10 campos, `executeTypedAction` 11 campos ou `ActionReceiptV2Anchored` 15 campos + `IChatModel.replay`).
4. **`offline-mmr`**: verificação offline de bundle de recibo `ActionGate` + prova de inclusão AKG-MMR-v2 (BLAKE3-256 em Python puro).

Exemplos de uso:

```bash
# Via módulo instalado (sem web3)
python3 -m agievm_verifier.cli --mode offline-mmr --bundle bundle_mmr.json

# Stage 0 (padrão)
agievm-verify --mode stage0 --rpc-url http://127.0.0.1:8545 --receipt recibo.json

# Stage 1 (WormGraphReceiptAnchor)
agievm-verify --mode stage1 --rpc-url http://127.0.0.1:8545 --anchor-address 0x...

# Stage 3 (skill-bound 10 campos, typed 11 campos ou V2 15 campos)
agievm-verify --mode stage3 --rpc-url http://127.0.0.1:8545 --receipt recibo_stage3.json

# Offline AKG-MMR-v2 (sem RPC)
agievm-verify --mode offline-mmr --bundle bundle_mmr.json
```

### Códigos de Saída e Taxonomia de Erros (`stderr`)

Em qualquer falha, `agievm-verify` / `agievm verify` emite um objeto JSON estruturado em `stderr` com as chaves `ok`, `command`, `verified`, `mode`, `error_code` e `error`:

```json
{"ok": false, "command": "verify", "verified": false, "mode": "stage3", "error_code": "RPC_TRANSPORT_ERROR", "error": "..."}
```

| Código de saída | Classe de falha | Valores de `error_code` |
| --- | --- | --- |
| `0` | Verificação aprovada | — |
| `2` | Erro de uso da CLI ou JSON de entrada inválido | `CLI_USAGE_ERROR`, `INVALID_RECEIPT_JSON` |
| `3` | Falha criptográfica ou de verificação on-chain/MMR | `VERIFICATION_MISMATCH`, `RECEIPT_NOT_FOUND`, `TX_REVERTED`, `MMR_PROOF_INVALID` |
| `4` | Falha de transporte ou protocolo JSON-RPC | `RPC_TRANSPORT_ERROR`, `RPC_PROTOCOL_ERROR` |
