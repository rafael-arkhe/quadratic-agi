# Arkhe-Test: Testar Antes de Revisar

> **Princípio Central:** *Nenhuma funcionalidade entra em produção sem um teste que possa reprová-la.*

O `arkhe-test` materializa a disciplina operacional de verificação em profundidade do Arkhe. Para o Arkhe, teste não é etapa final ou burocrática — é o mecanismo matemático e criptográfico que transforma o whitepaper em evidência falsificável contínua.

---

## 1. Invariantes do Pipeline (I-T01 a I-T08)

1. **I-T01 — Teste antes de merge:** Nenhum PR entra na branch principal sem testes de invariante relevantes.
2. **I-T02 — Fail-closed:** Qualquer teste de segurança que falhe bloqueia o deploy; não existe "warning aceitável".
3. **I-T03 — Rastreabilidade:** Todo teste referencia explicitamente um invariante Arkhe (I-01 a I-10) e um requisito do roadmap (F1 a F5).
4. **I-T04 — Reprodutibilidade:** O mesmo commit, mesmas dependências e mesmos vetores produzem rigorosamente o mesmo resultado (hermeticidade).
5. **I-T05 — Rollback seguro:** Qualquer release pode reverter para a versão anterior sem corromper MMR, recibos ou checkpoints (`RollbackSimulator`).
6. **I-T06 — Feature flag não enfraquece segurança:** Feature flags podem ativar funcionalidades experimentais, mas NUNCA desativar portões de segurança obrigatórios (`FeatureFlagPolicyChecker`).
7. **I-T07 — Evidência auditável:** Cada execução de teste gera artefato assinado/content-addressed.
8. **I-T08 — Teste adversarial contínuo:** O pipeline ataca ativamente o sistema (corrupção de 1 byte, replay de nonce, remoção de MobileWER, mutações e partições de rede via `AdversarialMutator` e `ChaosHarness`).

---

## 2. Estrutura do Módulo

```text
arkhe-test/
  Cargo.toml
  policies/
    flags.toml        # Configuração de flags com regras fail-closed
    release.toml      # Critérios de release e tolerância a falhas
    rollback.toml     # Diretrizes de rollback sem mutação de evidência
  vectors/
    afir/             # Vetores canônicos de recibos AFiR
    mmr/              # Provas de inclusão e bagged peaks
    checkpoint/       # Checkpoints híbridos selados
    fraud/            # Amostras adversariais e payloads corrompidos
  src/
    flags.rs          # Validador de conformidade de feature flags (I-T06)
    rollback.rs       # Validador de consistência de rollback (I-T05)
    chaos.rs          # Harness de injeção de falhas e mutações adversariais (I-T08)
    lib.rs
  tests/
    invariants_test.rs    # Os 10 testes adversariais obrigatórios (I-01 a I-10)
    roadmap_f1_f5_test.rs # Critérios de falsificação das fases F1 a F5
  reports/
    coverage/
    security/
    testnet/
  suites/
    unit/
    property/
    integration/
    adversarial/
    network/
    mobile/
    wasm/
  harness/
    chaos/
    fuzz/
    replay/
    rollback/
```

---

## 3. Matriz de Invariantes Verificados (I-01 a I-10)

| Invariante | Descrição | Teste Implementado | Critério de Reprovação |
|---|---|---|---|
| **I-01** | Integridade de Chunk | `test_invariant_i01_corrupted_chunk_rejected` | Mutação de 1 bit/byte aceita |
| **I-02** | Manifesto Verificável | `test_invariant_i02_verifiable_manifest_chunk_swap_rejected` | Shard list com CID divergente aceita |
| **I-03** | Recibo AFiR e Anti-Replay | `test_invariant_i03_invalid_signature_rejected`, `test_invariant_i03_nonce_replay_rejected` | Assinatura inválida ou nonce repetido aceito |
| **I-04** | MMR Append-Only | `test_invariant_i04_mmr_append_only_removal_detected` | Remoção/reordenação de MobileWER preserva raiz |
| **I-05** | Auditoria Offline | `test_invariant_i05_offline_audit_detects_corrupted_bundle` | Bundle com histórico alterado validado offline |
| **I-06** | Vínculo ao Dispositivo | `test_invariant_i06_hardware_binding_attestation_rejected` | Attestation blob alterado ou APK trocado aceito |
| **I-07** | Governança Humana | `test_invariant_i07_human_governance_constitution_protected` | Proposta autônoma altera constituição sem quórum |
| **I-08** | Reward por Prova | `test_invariant_i08_reward_requires_verified_proof` | Pagamento/streaming liberado sem recibo AFiR válido |
| **I-09** | Evidência Chain-Agnostic | `test_invariant_i09_chain_agnostic_offline_verification` | Validação de provas falha por ausência de blockchain |
| **I-10** | Papéis Disjuntos | `test_invariant_i10_disjoint_worker_validator_roles` | Mesmo nó atua como worker e validador no mesmo epoch |

---

## 4. Critérios Falsificáveis do Roadmap (F1 a F5)

- **F1 (Bootstrap & Descoberta):** Um nó descobre 10 peers e faz download de chunk por CIDv1 em menos de 5 segundos (`test_roadmap_f1_discovery_and_chunk_download_within_deadline`).
- **F2 (Distribuição de Pesos):** 100 nós distribuem fatias de modelo obedecendo a reciprocidade Tit-for-Tat (`test_roadmap_f2_weight_distribution_tit_for_tat_reciprocity`).
- **F3 (Recibos Locais & MMR):** Dispositivo registra 1.000 inferências e valida inclusão e consistência histórica na MMR offline (`test_roadmap_f3_thousand_inferences_mmr_offline_consistency`).
- **F4 (Bundle de Verificação Offline):** Terceiro verifica bundle offline e detecta tentativa de reescrita de histórico por remoção de MobileWER (`test_roadmap_f4_offline_bundle_detects_history_rewrite`).
- **F5 (Consenso BFT & Tolerância):** Rede de 20 nós com 20% de nós bizantinos atinge supermajority commit de forma determinística (`test_roadmap_f5_bft_consensus_with_20_percent_byzantine`).

---

## 5. Como Executar os Testes

Para executar toda a suíte do `arkhe-test`:
```bash
cd arkhe-agi-p2p
cargo test -p arkhe-test
```
Ou individualmente:
```bash
cargo test -p arkhe-test --test invariants_test
cargo test -p arkhe-test --test roadmap_f1_f5_test
cargo test -p arkhe-test --lib
```
