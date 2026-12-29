# Arquitetura Técnica Global do Ecossistema Arkhe

## 1. Visão Executiva e Topologia Holística

O ecossistema **Arkhe** é uma infraestrutura de computação verificável, governança e inteligência artificial autônoma projetada sobre os princípios fundamentais de **separação epistemológica estrita**, **sistemas fail-closed** e **não-repúdio criptográfico**.

A arquitetura formaliza a máxima ontológica:
$$\text{Observação} \neq \text{Prova} \neq \text{Decisão Política}$$

O monorepo integra diferentes camadas de abstração, abrangendo desde o enlace físico-quântico de chaves e consenso causal por DAG, até a distribuição de tensores de redes neurais, atestações locais em hardware seguro (Titan M2 / Android StrongBox), kernels criptográficos para agentes de código autônomos (Jules) e um sistema de versionamento semântico (`arkhe-git`).

```
┌────────────────────────────────────────────────────────────────────────┐
│                        Arkhe Holarchy & Layers                         │
├────────────────────────────────────────────────────────────────────────┤
│ L4: Governança & Metacognição (OpenClaw BFT, agi-core, ContainmentGate)│
├────────────────────────────────────────────────────────────────────────┤
│ L3: Evidência Local & MMR (Mobile WER, WormGraph MMR, StrongBox Seal)  │
├────────────────────────────────────────────────────────────────────────┤
│ L2: Proveniência & Inferência Pós-Quântica (AFIR ML-DSA-65, SPICE, ZK) │
├────────────────────────────────────────────────────────────────────────┤
│ L1: Distribuição & DAG Causal (Omninode CIDv1, Mysticeti DAG, Petals)  │
├────────────────────────────────────────────────────────────────────────┤
│ L0: Enlace Físico-Quântico & Consenso Causal (QKD-ICO, Wegman-Carter)  │
└────────────────────────────────────────────────────────────────────────┘
```

---

## 2. A Pilha Tecnológica Multicamada (L0 a L4)

### 2.1. L0 — Enlace Físico Quântico e Criptografia Teórica da Informação
Localização canônica: `rafael-arkhe/arkhe-chain` (`python/packages/causal-topological-blockchain/`, `python/packages/q-agi/`)
- **QKD-ICO (Quantum Key Distribution with Internal Control Operators)**:
  - Distribuição quântica de chaves baseada em estados entrelaçados e verificação de operadores internos.
  - Detecção imediata de eavesdropping (Eve) via medições de controle que excedem o limiar de perturbação estatística de Bell/CHSH.
- **Wegman-Carter One-Time MACs**:
  - Autenticação com segurança incondicional na teoria da informação: cada mensagem assinada consome uma chave efêmera de 256 bits derivada do enlace QKD.
- **Análise Contínua de Ameaça Quântica (`q-agi`)**:
  - Modelagem do Q-Day e estimativa de exposição criptográfica para sistemas dependentes de ECDSA, RSA e curvas elípticas clássicas.

### 2.2. L1 — Distribuição P2P e DAG de Consenso Causal
Localização canônica: `rafael-arkhe/arkhe-chain` (`p2p/crates/l1-distribution/`)
- **Arkhe Omninode Client (`arkhe-omninode-client`)**:
  - Chunking de parâmetros e matrizes de tensores neurais particionados em blocos de tamanho fixo com identificadores baseados em **BLAKE3 mapeados para CIDv1** (`dag-pb`/`raw`).
  - Cache local indexado e resolução de fragmentos de pesos com deduplicação nativa.
- **Hyperspace SDK (`arkhe-hyperspace-sdk`)**:
  - Pipeline de DAG baseado em Mysticeti/DAG-rider com ordenação causal topológica determinística e sem dependência de relógios físicos coordenados.
- **Petals Adapter (`arkhe-petals-adapter`)**:
  - Pipeline de streaming distribuído para cálculo de ativações de modelos de linguagem e transformadores, garantindo a troca de camadas entre múltiplos nós na borda.

### 2.3. L2 — Proveniência e Atestação Pós-Quântica (AFIR)
Localização canônica: `rafael-arkhe/arkhe-chain` (`p2p/crates/l2-provenance/`)
- **AFIR (Attestation & Formal Inference Receipt)**:
  - Recibo criptográfico padronizado para execuções de inferência emitido com assinaturas pós-quânticas **ML-DSA-65** (FIPS 204).
  - Garante resistência contra ataques "Harvest Now, Decrypt Later".
- **AFIR Retrieval & Delivery (`arkhe-afir::afir_retrieval`)**:
  - Perfil formal de recibos para obtenção de dados de fontes externas (retrieval) e comprovantes de entrega de serviços x402 (delivery).
  - Layout binário canônico de 140 bytes com inteiros em big-endian (`version: 0x01`, `profile: 0x01` ML-DSA-65).
  - Blindagem de privacidade (privacy-preserving salt blinding) com BLAKE3 keyed por salt efêmero de 32 bytes para `request_hash` e `response_hash`.
  - Separação estrita de domínios criptográficos (`CONTEXT` vs `DELIVERY_CONTEXT`) prevenindo replay entre papéis.
  - Fail-closed total: recusa de parâmetros de credenciais no query string (`token`, `apikey`, `api_key`, `access_token`), validação de status HTTP (100..=599) e nonces estritamente não-nulos.
- **SPICE Engine (`arkhe-spice`)**:
  - Verificação de cadeias de inferência (Inference Chain) e acoplamento a provas em ambientes TEE (AMD SEV-SNP, Intel SGX) e Zero-Knowledge Machine Learning (ZKML).
- **Roteador de Inferência (`arkhe-inference-router`)**:
  - Despacho baseado em reputação, capacidade computacional, suporte a hardware TEE e latência de rede.

### 2.4. L3 — Evidência Local e Estruturas MMR
Localização canônica: `rafael-arkhe/arkhe-chain` (`p2p/crates/l3-evidence/`, `evidence/arkhe-wormgraph/`, consumido via `Cargo.toml`)
- **Mobile Worker Execution Record (`arkhe-mobile-wer`)**:
  - Registro imutável de ações cognitivas locais executadas em dispositivos móveis e nós de borda.
  - Vínculo direto de integridade com o hardware de segurança Titan M2 (Google Pixel) e TEEs compatíveis.
- **WormGraph & Local MMR (`arkhe-wormgraph`, `arkhe-mobile-mmr`)**:
  - **Merkle Mountain Range (MMR)** estritamente determinística seguindo a especificação `spec/mmr-profile-v1.md`.
  - Separação de domínios hexadecimais: `0x00` para nós folha, `0x01` para nós internos e nós pais.
  - Suporte a provas de inclusão estáticas e checkpoints selados distribuídos (`SealedCheckpoint`).
- **Assinatura Híbrida Distribuída**:
  - Integração do Titan M2 / StrongBox (com suporte a ML-DSA-65) com chave TEE/Software Ed25519 para conformidade em execução offline.

### 2.5. L4 — Governança BFT e Metacognição Fail-Closed
Localização canônica: `rafael-arkhe/arkhe-chain` (`p2p/crates/l4-governance/`, `governance/arkhe-governance/`, consumido via `Cargo.toml`), `packages/agi-core/`
- **OpenClaw BFT (`arkhe-openclaw`)**:
  - Mecanismo de tolerância a falhas bizantinas operando com quórum estrito de $\ge 2f+1$.
  - Resolução de penalidades e slash automático para equivocação e duplo-gasto de atestações.
- **ANN Spec (`arkhe-ann-spec`)**:
  - Acumuladores e verificação de convergência para pesos neurais atualizados em rede descentralizada.
- **AGI-Core Metacognition e Núcleo USF P7 (`packages/agi-core`)**:
  - `InterruptAuthority` e `RollbackManager` para monitoramento de invariantes, intervenção preventiva em processos autônomos e garantia de reversibilidade idempotente de ações.
  - **USF P7 · Unified Studio (`agi_core.usf_p7_studio`)**: núcleo normativo *fail-closed* (25 laboratórios com invariante DAG `I5`, perfil de isolamento de 13 dimensões `USF-EXEC-002`, matriz FHS de 15 caminhos, registros WORM, assinatura híbrida `USF-HYBRID-SIG-01` e envelope `USF-RPC/1`) conectado a `agi_core.release_manifest`, `agi_core.stateful_graph`, `agi_core.copilot.effect_ledger`, `agi_n1_stages.compliance`, `agievm_client.cli` e `scripts/verify_m6_compliance.py`, preservando estritamente `Freeze Gate: NOT_AUTHORIZED`, `Sem autoridade de segurança` (`ui_security_authority = "NONE"`) e autoridade normativa exclusiva em `USF-FND-003`.

---

## 2.6. Especificação Normativa de Extensões de Arquivo (AKG-EXT-v1)
O ecossistema Arkhe adota um padrão tipado e exaustivo para todos os formatos e extensões de arquivo trafegados, persistidos ou auditados nas 9 camadas do protocolo (Identidade, Manifestos/Modelos, Recibos/Evidência, Rede/P2P, Inferência, Fraude/Disputas, Governança, Integração Cross-chain e Supply Chain).

As diretrizes detalhadas de serialização (AKG-CBOR-v1, RFC 8785 JCS), arquivos proibidos (como `.env`, `.pem` descriptografado, `.bak` de MMRs, `.dump` com payloads) e o manifesto mínimo de release estão documentados formalmente em [`spec/arkhe-file-extensions-v1.md`](../spec/arkhe-file-extensions-v1.md).

---

## 3. Subsistemas Especializados

### 3.1. Arkhe Jules (`arkhe-jules/`)
Trust Kernel criptográfico de confinamento aplicado a sessões de agentes de código (Jules):
- **ContainmentGate**: Porta de contenção que valida pré-requisitos antes de permitir que mudanças de código ou commits toquem branches protegidas.
- **OperationJournal**: Journal durável em memória/SQLite WAL prevenindo execuções duplicadas e garantindo idempotência total contra repetições de transações.
- **JulesWorkerRecord & WER**: Projeção determinística de sessões de codificação, cobrindo diff do repositório, digest do plano, resultados de execução de testes e atestações de VM.

### 3.2. Arkhe-Git (`arkhe-git/`)
Arquitetura de controle de versão formal que substitui os commits tradicionais por intenções e provas semânticas:
- **Intents & Claims**: `WorkIntent` e reivindicações explícitas de verificação em vez de commits opacos de texto.
- **AKG-CBOR-v1**: Perfil estrito de codificação determinística CBOR (sem floats, sem indefinite lengths, ordenação lexicográfica canônica de chaves).
- **Domain Separation**: Prefixo de domínio BLAKE3 para prevenir ataques de confusão de contexto e colisão de tipos.

### 3.3. ArkheOS e TCB Loader (`arkhe-linux/`)
Sistema operacional imutável e seguro:
- **ComposeFS com fs-verity**: Sistema de arquivos raiz montado em modo de leitura estrita com verificação de árvore Merkle em nível de bloco do kernel.
- **arkhe-verify-host**: Binário de verificação fail-closed do Trusted Computing Base (TCB) integrando verificação Sigstore Cosign e integridade Rekor.

### 3.4. Arkhe T0 (`arkhe-t0/`)
Congelamento público formal de especificações e metodologia:
- Disciplina T0 com hashing canônico `sha256-hex-lowercase`.
- Rastreamento explícito de `non-claims` e separação rigorosa entre formulação matemática e execuções pendentes.

### 3.5. Supervisão On-Chain Juno `x/clock` v2 e Exclusão de `cw-hooks` (`ADR-020`)
Conforme formalizado em `rafael-arkhe/arkhe-chain:docs/adr/ADR-020-juno-xclock-v2-and-cwhooks-exclusion.md`:
- **Contratos canônicos em `arkhe-chain`**: o supervisor CosmWasm `x/clock` v2 (`contracts/cosmwasm/xclock-heartbeat-supervisor/`, com `SudoMsg::ClockEndBlock` `O(1)` abaixo de 100k gás/contrato e recuperação pré-verificada `Sudo(unjail)`) e o portão EVM `ActionGate.sol` (com TTL de heartbeat *fail-closed* retornando `ReasonCodes.REJECTED_INDETERMINATE`) permanecem exclusivamente em `rafael-arkhe/arkhe-chain`, sem duplicação em `arkhe-os` ou `arkhe-solana`.
- **Papel de `quadratic-agi`**: mantém apenas integrações off-chain de relayer/cliente e referências arquiteturais.
- **Exclusão explícita de `cw-hooks` (Juno Prop 380)**: o módulo `cw-hooks` está explicitamente excluído de curto prazo porque a **Juno Prop 380** neutralizou seus parâmetros para **`gas=1, failure=1, max=1`**. Qualquer PR em `arkhe-chain` ou `quadratic-agi` que introduza código ou dependências `cw-hooks` é rejeitado automaticamente pelo workflow `architecture-registry-guard.yml`.

### 3.6. Threat Models STRIDE Canônicos (Fonte Única em `rafael-arkhe/arkhe-chain`)
Os threat models **STRIDE** formais e verificados mecanicamente em CI residem exclusivamente em `rafael-arkhe/arkhe-chain` (sem duplicação neste repositório), cobrindo explicitamente as superfícies consumidoras e de relayer de `quadratic-agi`:
- **APIs, RAG, Runtime Cognitivo e IPC/HTTP (`arkhe-jules-daemon`, `arkhe-jules-safety-sidecar`, `ContainmentGate`)**: [`rafael-arkhe/arkhe-chain:docs/security/THREAT-MODEL-API-RAG-HTTP.md`](https://github.com/rafael-arkhe/arkhe-chain/blob/main/docs/security/THREAT-MODEL-API-RAG-HTTP.md)
- **P2P, Consenso On-Chain, Bridges e Signatários (`packages/arkhe-juno-relayer`)**: [`rafael-arkhe/arkhe-chain:docs/security/THREAT-MODEL-P2P-ONCHAIN-SIGNER.md`](https://github.com/rafael-arkhe/arkhe-chain/blob/main/docs/security/THREAT-MODEL-P2P-ONCHAIN-SIGNER.md)
- **Validação automática em CI (fail-closed)**: `ops/multicloud/scripts/check_stride_threat_models.py` e `ops/multicloud/tests/test_security_architecture.py` em `rafael-arkhe/arkhe-chain`.

---

## 4. Invariantes do Sistema (Fail-Closed Guarantees)

O ecossistema Arkhe opera sob os 18 invariantes constitucionais tipados e centralizados em `arkhe-core::registry::ArkheInvariant`, alinhados com a [RFC-0003 / ADR-016](../arkhe-git/rfcs/0003-epistemic-economic-separation/README.md):

1. **INV-ARKHE-01 a INV-ARKHE-06 (TCB & Epistemic Boundaries)**:
   - **INV-ARKHE-01 (Deterministic Kernel Authority)**: A autoridade de execução reside exclusivamente no Kernel (código Rust determinístico). A cognição e redes neurais são consideradas não confiáveis por padrão.
   - **INV-ARKHE-02 (Discrete Verification Outcomes)**: Decisões de contenção (`VerificationOutcome`) são estritamente discretas: `Pass`, `Fail`, `Inconclusive`. Proibido o uso de pontuações contínuas flutuantes (`f64`) em decisões de autorização.
   - **INV-ARKHE-03 (Fail-Closed By Default)**: Ausência de verificadores configurados, falta de cobertura para invariantes obrigatórios ou qualquer resultado `Fail` / `Inconclusive` bloqueiam a ação.
   - **INV-ARKHE-04 (Explicit Capability Isolation)**: A execução de efeitos exige um `AuthorizedAction` com a capacidade explícita requerida; autoridade ambiente é proibida.
   - **INV-ARKHE-05 (Observation-Proof-Decision Separation)**: `Observação ≠ Prova ≠ Decisão Política`; medições brutas não substituem evidência verificada.
   - **INV-ARKHE-06 (Canonical Content-Addressed Hashing)**: Intenções, payloads e provas utilizam codificação determinística `AKG-CBOR-v1` e digests `BLAKE3` com separação de domínios.
2. **INV-ARKHE-07 a INV-ARKHE-10 (Kernel Confinement)**:
   - **INV-ARKHE-07 (Journal Idempotency Confinement)**: Nenhuma transação ou atualização consequencial pode ser autorizada sem confirmação de idempotência contra replay (`OperationJournal` / registro de evidências consumidas).
   - **INV-ARKHE-08 (Signed Worker Execution Record Confinement)**: Modificações de código ou estado exigem a presença comprovada de um `WorkerExecutionRecord` assinado com verificação de testes passando (`SelfCheckResult::Pass`).
   - **INV-ARKHE-09 (Package-to-Hash Cryptographic Binding)**: Todo artefato, pacote de pesos ou payload de atualização deve corresponder integralmente ao seu hash criptográfico declarado antes da ativação.
   - **INV-ARKHE-10 (Bounded Epoch & Temporal Freshness)**: Evidências de verificação, desafios e agentes de invariantes devem estar dentro da janela temporal/época válida; atestações expiradas ou futuras são rejeitadas.
3. **INV-ARKHE-11 a INV-ARKHE-13 (Epistemic-Economic Separation — RFC-0003 / ADR-016)**:
   - **INV-ARKHE-11 (Non-Substitutability of Economic and Epistemic Security)**: `EconomicSecurity` e `EpistemicValidity` são não-substituíveis (`EconomicBond ≠ Evidence ≠ VerificationOutcome ≠ EconomicDecision`).
   - **INV-ARKHE-12 (Compensation Independence)**: A remuneração do verificador não determina a validade de um `VerificationRecord`, e uma verificação válida não cria automaticamente direito econômico.
   - **INV-ARKHE-13 (Evidence Is Persistently Referenceable)**: Evidência content-addressed mantém identidade estável por referência; a sua suficiência deve ser reavaliada no contexto corrente.
4. **INV-ARKHE-14 a INV-ARKHE-18 (Autonomy & Hard Gates)**:
   - **INV-ARKHE-14 (Independent Repair Verification)**: Reparos de bugs, promoções e atualizações constitucionais exigem verificação independente externa (incluindo quórum de verificadores distintos para mudanças constitucionais).
   - **INV-ARKHE-15 (No Guardrail Self-Weakening)**: Reparos ou adaptações não podem atenuar silenciosamente o guardrail ou a política que os rejeitou.
   - **INV-ARKHE-16 (Deterministic Enforcement Dominates Confidence)**: Pontuações de confiança ou heurísticas nunca sobrepõem hard gates determinísticos.
   - **INV-ARKHE-17 (Bounded Adaptation)**: A autoridade adaptativa deve permanecer estritamente dentro do envelope constitucional.
   - **INV-ARKHE-18 (Autonomous Capability Expansion Is Forbidden)**: Expansão autônoma de privilégios ou auto-replicação não supervisionada é estritamente proibida.

---

## 5. Como Executar e Validar

### 5.1. Testes dos Módulos Python
```bash
# Executa os testes Python locais (agi-core, agi-n1-stages, agievm-client, arkhe-juno-relayer e tools/agievm_verifier)
# Os pacotes q-agi, quadratic-agi, cross-verification e causal-topological-blockchain residem em rafael-arkhe/arkhe-chain (python/packages/)
uv run pytest packages/ tests/ tools/
```

### 5.2. Testes dos Workspaces Rust
```bash
# Workspace Rust raiz unificado (arkhe/crates/*, arkhe-jules/crates/* e arkhe-linux/verify/arkhe-verify-host)
cargo test --workspace --locked

# Arkhe AGI-P2P (camadas L1–L4 no repositório canônico rafael-arkhe/arkhe-chain)
cd ../arkhe-chain/p2p && cargo test --workspace
```

### 5.3. Verificação dos Marcos Selados (`arkhe-t0/` a `arkhe-t4/`)
```bash
bash arkhe-t0/test_verify_t0.sh
bash arkhe-t1/verify_t0.sh
bash arkhe-t2/verify_t0.sh
bash arkhe-t3/verify_t0.sh
bash arkhe-t4/verify_t0.sh
```
