> [!WARNING]
> **Repositório consolidado e em processo de arquivamento (somente leitura):**
> Este repositório foi consolidado no monorepo Cargo unificado [**`rafael-arkhe/arkhe-chain`**](https://github.com/rafael-arkhe/arkhe-chain) preservando o histórico Git. Todo desenvolvimento ativo continua lá:
> - Pilha multicamada AGI-P2P (`arkhe-agi-p2p/`) → [`p2p/`](https://github.com/rafael-arkhe/arkhe-chain/tree/main/p2p)
> - Acumulador `AKG-MMR-v2` (`crates/arkhe-mmr/`) → [`evidence/arkhe-mmr/`](https://github.com/rafael-arkhe/arkhe-chain/tree/main/evidence/arkhe-mmr) e integrado em [`evidence/arkhe-wormgraph/`](https://github.com/rafael-arkhe/arkhe-chain/tree/main/evidence/arkhe-wormgraph)
> - 18 invariantes constitucionais (`INV-ARKHE-01..18`) → [`kernel/arkhe-core/src/invariants.rs`](https://github.com/rafael-arkhe/arkhe-chain/blob/main/kernel/arkhe-core/src/invariants.rs)
>
> Após o merge da consolidação, este repositório deve ser arquivado em modo somente leitura.

# Arkhe Monorepo

O **Arkhe** é um ecossistema holístico para computação verificável, governança descentralizada, enlace criptográfico pós-quântico e kernels de confinamento fail-closed para inteligência artificial autônoma.

Para a documentação técnica arquitetural detalhada e completa, consulte [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

---

## Estrutura do Monorepo

### 1. Pilha Multicamada AGI-P2P (`arkhe-agi-p2p/`)
Implementação completa dos quatro níveis de distribuição e verificação P2P:
- **L1 Distribuição**: `arkhe-omninode-client` (CIDv1 via BLAKE3 para pesos neurais), `arkhe-hyperspace-sdk` (DAG Causal estilo Mysticeti), `arkhe-petals-adapter`.
- **L2 Proveniência**: `arkhe-afir` (recibos pós-quânticos ML-DSA-65), `arkhe-spice` (verificação TEE / ZKML), `arkhe-inference-router`.
- **L3 Evidência Local**: `arkhe-mobile-wer` (registros de execução em dispositivos), `arkhe-mobile-mmr` (Merkle Mountain Range), `arkhe-mobile-verify` (verificador offline).
- **L4 Governança**: `arkhe-openclaw` (consenso BFT com penalidades), `arkhe-ann-spec` (acumuladores de convergência).

### 2. Kernel Criptográfico & Agentes (`arkhe/`)
O núcleo do Trusted Computing Base (TCB):
- `arkhe-core`: Contratos canônicos (`WorkIntent`, `ContentHash`, `WorkerExecutionRecord`, invariantes `INV-ARKHE-*`).
- `arkhe-verify`: Avaliação de evidências e verificação de contratos.
- `arkhe-wormgraph`: Árvores Merkle Mountain Range (MMR) determinísticas com separação estrita de domínio.
- `arkhe-boot`: Adaptador de boot imutável (composefs/ostree).
- `arkhe-governance`: Primitivas de governança e atestação.

### 3. Arkhe Jules (`arkhe-jules/`)
Trust Kernel de contenção para agentes autônomos de desenvolvimento:
- `ContainmentGate`: Validação estrita fail-closed antes da liberação de ações.
- `InMemoryJournal`: Journal de idempotência prevenindo execuções duplicadas e conflitos.
- `arkhe-jules-cli`: Interface de linha de comando para despacho, execução e verificação de sessões.

### 4. Camada Física e Consenso Quântico (`causal-topological-blockchain/`)
- **QKD-ICO**: Protocolo de distribuição de chaves quânticas com verificação de operadores internos e detecção de intrusos.
- **Wegman-Carter MACs**: Autenticação com garantia incondicional na teoria da informação.

### 5. Pacotes Python (`packages/`, `tools/`)
- `packages/agi-core` *(arquivado — código de pesquisa; utilize [`arkhe-chain/cognition/arkhe-runtime/`](https://github.com/rafael-arkhe/arkhe-chain/tree/main/cognition/arkhe-runtime) para o runtime cognitivo Python ativo)*: Protótipos históricos de orquestração, metacognição e avaliação teleológica.
- `packages/arkhe-attestation`: Contrato genérico de atestação pura sem dependências externas.
- `packages/quadratic-agi`: Auditoria de funções booleanas quadráticas com CP-SAT (`ortools`).
- `packages/q-agi`: Modelagem de cenários e avaliação de risco quântico (Q-Day).
- `tools/cross_verification`: Ferramenta para validação cruzada entre subsistemas.

### 6. Sistema Operacional & Verificação Host (`arkhe-linux/`)
- `arkhe-linux/verify/arkhe-verify-host`: Loader seguro com validação de assinatura Rekor/Cosign e integridade criptográfica.

### 7. Arkhe T0 (`arkhe-t0/`)
- Congelamento público assinado do método Arkhe (`T0.json`), garantindo integridade e separação de claims.

---

## Guia de Execução e Verificação

### Dependências
- **Rust**: 1.80+ (edição 2021)
- **Python**: 3.10+ com gerenciador `uv`

### Testes Rápidos

```bash
# 1. Testes de todos os pacotes Python
uv run pytest packages/ tests/ tools/ causal-topological-blockchain/tests/

# 2. Testes do Kernel Arkhe
cd arkhe && cargo test --workspace

# 3. Testes da Stack AGI-P2P (L1-L4)
cd arkhe-agi-p2p && cargo test --workspace

# 4. Testes do Arkhe Jules
cd arkhe-jules && cargo test --workspace

# 5. Verificação do Arkhe T0
cd arkhe-t0 && ./verify_t0.sh
```
