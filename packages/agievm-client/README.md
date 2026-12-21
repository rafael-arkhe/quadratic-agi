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

## Resiliência RPC (`RpcResiliencePolicy`)

O `agievm-client` centraliza timeout, backoff exponencial e failover multi-RPC na política imutável `RpcResiliencePolicy(timeout_seconds=5.0, max_retries=3, backoff_seconds=1.0, fallback_rpc_urls=())`, alinhada ao SLA canônico (`timeout_ms = 5000`) de `arkhe-chain/docs/architecture/connectors-blueprints.json`, utilizada tanto pelo SDK (`ActionGateClient`, `SafetyPlaneClient`, `ChatModelClient`, `SeamS6Client`, `SeamS7Client`) quanto pela CLI (`agievm evaluate` e `agievm evaluate-safety`):

- **Falhas transitórias com retry + failover**: apenas `ConnectionError`, `TimeoutError` e respostas HTTP `429` ou `5xx` (como `503 Service Unavailable`) acionam retry com backoff exponencial (`backoff_seconds * 2**tentativa`) e alternância para os endpoints de `fallback_rpc_urls`.
- **Fail-closed estrito em `REJECTED_*`**: rejeições determinísticas do protocolo (`REJECTED_*`, `SAFETY_VETO`, `WARDEN_HOLD`, `G_FAIL`) e reversões de contrato (`AgievmContractError`) **nunca** sofrem retry, preservando a semântica fail-closed.

## Blueprint E2E de Reconciliação (`arkhe-chain` ↔ `relayer/client` ↔ `Arbitrum/Juno`)

```text
+-----------------------------------------------------------------------------+
| rafael-arkhe/arkhe-chain (Fonte Canônica)                                   |
|  - ABIs fixadas `agievm-abi-v1` (ActionGate, SafetyPlane, IChatModel, S6/S7)|
|  - CosmWasm `ReceiptAnchor` + `axelar-trust-declaration.v1.json`            |
+------------------------------------+----------------------------------------+
                                     | sincronia de ABI / schema / trust root
                   +-----------------+------------------+
                   v                                    v
+--------------------------------------+  +-----------------------------------+
| agievm-client (S1/S3 + CLI)          |  | arkhe-juno-relayer                |
| - Assinatura ECDSA low-s (v=27|28)   |  | - EvmActionGateWatcher            |
| - RpcResiliencePolicy (multi-RPC)    |  | - SqliteEffectLedger (WAL FULL)   |
| - Fail-closed G1->G2->G3->G4         |  |   PREPARED -> BROADCASTED ->      |
|   (0 retries em REJECTED_*)          |  |   CONFIRMED | RECONCILIATION_REQ  |
+------------------+-------------------+  +--------+-----------------+--------+
                   | eth_call / tx                 | GetReceipt      | x/feepay (0ujuno)
                   | (failover 429/5xx)            | reconciliação   | ou Axelar GMP
                   v                               v                 v
+--------------------------------------+  +-----------------------------------+
| Arbitrum (Sepolia / L2)              |  | Juno (`uni-7` / `juno-1`)         |
| - SafetyPlane -> ActionGate ->       |  | - CosmWasm `ReceiptAnchor`        |
|   IChatModel -> ReceiptAnchored      +->+ - MMR canônico + GetAnchorState   |
+--------------------------------------+  +-----------------------------------+
```

### Tabela de SLA/SLO e Orçamento de Resiliência

| Dimensão | Alvo / Contrato Canônico | Comportamento Fail-Closed |
| --- | --- | --- |
| **Latência de confirmação (Arbitrum / AGIEVM)** | `eth_call` / `SafetyPlane.evaluateAction` com timeout padrão `5.0s` (`RpcResiliencePolicy.timeout_seconds`, alinhado a `connectors-blueprints.json`: `timeout_ms = 5000`, `p95 = 80ms`, `p99 = 100ms`); confirmação L2 Arbitrum típica `< 2s` | Timeout/5xx esgotados retornam `REJECTED_INDETERMINATE` (ou `AgievmRpcError`, código de saída `4`) |
| **Latência de confirmação (Juno / `ReceiptAnchor`)** | Finalidade Tendermint/CometBFT `~6s` por bloco; timeout de transporte `10.0s` (`DEFAULT_TIMEOUT_SECONDS`, alinhado a `connectors-blueprints.json`: `timeout_ms = 10000`, `p95 = 1500ms`, `p99 = 3000ms`) | Falha transitória após broadcast marca `RECONCILIATION_REQUIRED` para checagem via `QueryMsg::GetReceipt` |
| **RPO / RTO do ledger SQLite WAL** | **RPO = `0`** transições confirmadas perdidas (`PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000`); **RTO = imediato** na inicialização do processo | Em crash entre `PREPARED`/`BROADCASTED` e confirmação, o reinício promove pendentes para `RECONCILIATION_REQUIRED` antes de qualquer novo envio |
| **Orçamento de retries (`agievm-client`)** | `max_retries = 3`, `backoff_seconds = 1.0` (backoff exponencial `1s -> 2s -> 4s`, total `7s` de espera) + rotação sobre `fallback_rpc_urls` | **0 retries** para qualquer rejeição `REJECTED_*`, `SAFETY_VETO`, `WARDEN_HOLD`, `G_FAIL` ou reversão de contrato |
| **Orçamento de retries (`arkhe-juno-relayer`)** | `DEFAULT_MAX_RETRIES = 3`, `DEFAULT_RETRY_BACKOFF_SECONDS = 1.0`, `DEFAULT_TIMEOUT_SECONDS = 10.0` + rotação automática sobre `fallback_nodes` em falhas transitórias | **0 retries** para rejeições terminais (`REJECTED_DUPLICATE_RECEIPT`, `REJECTED_AXELAR_NOT_CONFIGURED`, `REJECTED_HIGH_S_SIGNATURE`, etc.) |

### Critério Explícito de Fallback: `x/feepay` vs `Axelar GMP`

- **Caminho primário (`x/feepay` — `ExecuteMsg::AnchorReceipt`)**: usado por padrão para ancoragem direta na Juno com patrocínio de taxa (`--fees 0ujuno`) dentro do limite `feepay_wallet_limit = 100`, oferecendo menor latência e sem dependência de quórum de ponte externa.
- **Critério de transição/fallback (`Axelar GMP` — `ExecuteMsg::ExecuteAxelarGmp`)**: ativado explicitamente quando (1) a política de auditoria exige mediação cross-chain via ponte com validação obrigatória de `axelar-trust-declaration.v1.json` (50 validadores, `quadratic_voting`, quórum `2/3`, `feepay_wallet_limit == 100`) ou (2) a cota de patrocínio `x/feepay` é exaurida (`REJECTED_SPONSOR_EXHAUSTED` / `PENDING_SPONSOR`) e o contrato de destino possui gateway Axelar configurado. Se o gateway não estiver habilitado (`REJECTED_AXELAR_NOT_CONFIGURED`), o fluxo interrompe em modo **fail-closed**, sem retry silencioso nem downgrade implícito.

## Execução dos Testes e Verificador

```bash
pytest packages/agievm-client/tests/ -v
pytest packages/agievm-client/tests/test_rpc_resilience.py -v
python3 scripts/verify_receipt.py --mode stage0 --receipt <caminho-recibo.json> --rpc-url <url-rpc>
```
