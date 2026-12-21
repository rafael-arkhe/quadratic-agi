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

## Blueprint E2E de Reconciliação (`arkhe-chain` ↔ `relayer/client` ↔ `Arbitrum/Juno`)

```text
+-----------------------------------------------------------------------------+
| rafael-arkhe/arkhe-chain (Fonte Canônica)                                   |
|  - Solidity: ActionGate / SafetyPlane / WormGraphReceiptAnchor (`agievm`)   |
|  - CosmWasm: `contracts/cosmwasm/receipt-anchor` + `axelar-trust-declaration`|
+------------------------------------+----------------------------------------+
                                     | contratos, ABIs e declaração de confiança
                   +-----------------+------------------+
                   v                                    v
+--------------------------------------+  +-----------------------------------+
| agievm-client (Arbitrum S1/S3)       |  | arkhe-juno-relayer                |
| - RpcResiliencePolicy (multi-RPC)    |  | - EvmActionGateWatcher            |
| - Assinatura low-s + G1->G2->G3->G4  |  | - SqliteEffectLedger (WAL FULL)   |
| - 0 retries em REJECTED_*            |  |   PREPARED -> BROADCASTED ->      |
+------------------+-------------------+  |   CONFIRMED | RECONCILIATION_REQ  |
                   |                      +--------+-----------------+--------+
                   v                               | QueryMsg        | ExecuteMsg
+--------------------------------------+           | GetReceipt /    | AnchorReceipt (x/feepay)
| Arbitrum (`ActionGate` / `WormGraph`)|           | GetAnchorState  | ou ExecuteAxelarGmp
| - Emite `ReceiptAnchored`            +---------->+                 v
+--------------------------------------+  +-----------------------------------+
                                          | Juno (`uni-7` / `juno-1`)         |
                                          | - CosmWasm `ReceiptAnchor`        |
                                          | - MMR canônico + verificação S3   |
                                          +-----------------------------------+
```

## Tabela de SLA/SLO, RPO/RTO e Orçamento de Retries

| Dimensão | Alvo / Parâmetro Canônico | Comportamento Fail-Closed |
| --- | --- | --- |
| **Latência de confirmação (Juno)** | Finalidade CometBFT `~6s` por bloco; timeout de execução `DEFAULT_TIMEOUT_SECONDS = 10.0s` (`JunoRelayerConfig`, alinhado a `arkhe-chain/docs/architecture/connectors-blueprints.json`: `timeout_ms = 10000`, `p95 = 1500ms`, `p99 = 3000ms`) | Em timeout pós-broadcast, o efeito transita para `RECONCILIATION_REQUIRED` e só avança após confirmação em `QueryMsg::GetReceipt` |
| **Latência de leitura EVM (Arbitrum)** | `RpcResiliencePolicy.timeout_seconds = 5.0s` no `agievm-client` (`timeout_ms = 5000`, `p95 = 80ms`, `p99 = 100ms`); inclusão L2 típica `< 2s` | Falha persistente bloqueia sem forjar recibo (`REJECTED_INDETERMINATE` / `REJECTED_RPC_UNAVAILABLE`) |
| **RPO / RTO do ledger SQLite WAL** | **RPO = `0`** transições confirmadas perdidas (`PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000`); **RTO = imediato** no boot do relayer | Na inicialização, `SqliteEffectLedger.mark_incomplete_for_reconciliation` promove registros `PREPARED` e `BROADCASTED` para `RECONCILIATION_REQUIRED` antes de qualquer novo envio, garantindo idempotência por `sha256(receipt_digest \|\| chain_id \|\| contract_addr)` |
| **Orçamento de retries (relayer)** | `DEFAULT_MAX_RETRIES = 3`, `DEFAULT_RETRY_BACKOFF_SECONDS = 1.0`, `DEFAULT_TIMEOUT_SECONDS = 10.0` (backoff exponencial `1s -> 2s -> 4s` + rotação automática em `fallback_nodes` apenas em falhas transitórias de transporte/RPC) | **0 retries** e **0 failover** para qualquer código terminal `REJECTED_*` (`REJECTED_DUPLICATE_RECEIPT`, `REJECTED_AXELAR_NOT_CONFIGURED`, `REJECTED_HIGH_S_SIGNATURE`, `REJECTED_INVALID_SIGNATURE`, `REJECTED_INVALID_TRUST_DECLARATION`) |
| **Orçamento de retries (`agievm-client`)** | `max_retries = 3`, `backoff_seconds = 1.0`, rotação automática em `fallback_rpc_urls` apenas para `ConnectionError`, `TimeoutError` e HTTP `429`/`5xx` | **0 retries** em `REJECTED_*`, `SAFETY_VETO`, `WARDEN_HOLD` ou reversões de contrato |

## Critério Explícito de Fallback: `x/feepay` vs `Axelar GMP`

| Critério | `x/feepay` (Modo `direct`: `ExecuteMsg::AnchorReceipt`) | `Axelar GMP` (Modo `axelar_gmp`: `ExecuteMsg::ExecuteAxelarGmp`) |
| --- | --- | --- |
| **Quando utilizar** | Caminho padrão para ancoragem direta pelo relayer autorizado na Juno com taxa zero (`--fees 0ujuno`) | Quando exige-se comprovação cross-chain mediada pela ponte Axelar ou quando o patrocínio direto `x/feepay` atinge o teto de carteira |
| **Pré-condições obrigatórias** | Contrato registrado no módulo `x/feepay` e contador `feepay_tx_count < feepay_wallet_limit` (`100`) | Declaração `axelar-trust-declaration.v1.json` válida (50 validadores, `quadratic_voting`, quórum `2/3`, `feepay_wallet_limit == 100`) e gateway configurado no contrato `ReceiptAnchor` |
| **Gatilho de fallback / transição** | Esgotamento de cota (`REJECTED_SPONSOR_EXHAUSTED` / `PENDING_SPONSOR`) ou requisito explícito de política `transport_mode="axelar_gmp"` | Sem downgrade automático para modo inseguro: se o gateway Axelar não estiver configurado, o contrato retorna `REJECTED_AXELAR_NOT_CONFIGURED` e o relayer encerra em modo **fail-closed** (0 retries) |

## Uso rápido e testes

```bash
pip install -e packages/arkhe-juno-relayer
arkhe-anchor-relayer --help
pytest packages/arkhe-juno-relayer/tests/ -v
```
