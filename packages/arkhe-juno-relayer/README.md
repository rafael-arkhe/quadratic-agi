# arkhe-juno-relayer

Pacote Python leve e isolado para o relayer off-chain canônico de ancoragem de recibos
EVM (`ActionGate` / `WormGraphReceiptAnchor`) no contrato CosmWasm `ReceiptAnchor` da rede
Juno (`uni-7` em testnet e `juno-1` em mainnet).

## Características

- **Dependência mínima em runtime**: requer apenas `cryptography`, sem `ortools`, `torch` ou crates Rust (`arkhe-attestation`).
- **Transportes unificados**: suporta submissão direta (`ExecuteMsg::AnchorReceipt`) e modo preparado para Axelar GMP (`ExecuteMsg::ExecuteAxelarGmp`) compatíveis com `contracts/cosmwasm/receipt-anchor/src/msg.rs` em `rafael-arkhe/arkhe-chain`.
- **Segurança fail-closed**:
  - Validação e normalização explícita `low-s` (`1 <= r < SECP256K1_N` e `1 <= s <= SECP256K1_HALF_N`) antes de qualquer envio RPC.
  - Alinhamento com todos os códigos `REJECTED_*` de `contracts/cosmwasm/receipt-anchor/src/error.rs`, tratando `REJECTED_DUPLICATE_RECEIPT` e `REJECTED_AXELAR_NOT_CONFIGURED` como rejeições terminais sem retry.
  - Suporte a patrocínio `x/feepay` com `--fees 0ujuno` e `wallet_limit = 100`.
  - Validação da declaração de confiança `axelar-trust-declaration.v1.json` (50 validadores, `quadratic_voting`, quórum 2/3, `feepay_wallet_limit == 100`).

## Uso rápido

```bash
pip install -e packages/arkhe-juno-relayer
arkhe-anchor-relayer --help
```
