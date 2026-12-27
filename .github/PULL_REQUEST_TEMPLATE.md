## Resumo

<!-- Descreva de forma objetiva o que mudou e por que a mudança é necessária. -->

## Escopo e Evidências de Verificação

<!-- Liste os comandos de build, lint e testes executados localmente e seus resultados. -->

- [ ] Testes unitários / de integração relevantes executados e aprovados localmente
- [ ] Lint, formatação e guardrails (`ruff`, `mypy`, `cargo fmt`/`clippy`, `scripts/check_*.py`) verificados

## Guardrails de Entrega

- [ ] **Teste consumidor que falha:** se esta mudança for removida ou revertida, qual teste consumidor/negativo falha imediatamente? (Informe o caminho e o nome do teste: `...`)
- [ ] **Orçamento de arquivos:** o diff está restrito ao escopo mínimo necessário (sem arquivos órfãos, código duplicado ou alterações fora do domínio da tarefa).
- [ ] **Impacto em contratos ABI/Protobuf e ADRs:** verifiquei se há impacto em contratos ABI Solidity, schemas Protobuf, `architecture-registry.toml` (fonte canônica em `arkhe-chain`) ou ADRs canônicos, e atualizei os artefatos/verificadores correspondentes (ou confirmei ausência de impacto).

<!-- BEGIN: arkhe-decision-block -->
## Bloco Decisório (Reversibilidade e Anti-Viés)

> Bloco canônico auditado pelo Guardrail Hub (`rafael-arkhe/arkhe`). Não remova nem esvazie estas seções em repositórios consumidores.

1. **Reversibilidade (Tipo de Decisão — `2-way` vs `1-way`):**
   - [ ] Porta de 2 vias (`2-way`: reversível sem migração destrutiva ou quebra de contrato)
   - [ ] Porta de 1 via (`1-way`: irreversível ou de alto custo de reversão — quebra de ABI/schema, migração destrutiva ou mudança de fronteira de confiança — exige revisão reforçada)
2. **Plano de Rollback / Reversão:**
   - Como reverter esta mudança com segurança caso surja regressão (ex.: `git revert`, feature flag, restauração de pin SHA).
3. **Anti-Viés e Alternativas Consideradas (*Steelman*):**
   - Qual foi a melhor alternativa concreta avaliada e descartada (*steelman*), e qual critério objetivo sustentou a escolha atual (mitigando viés de confirmação e ancoragem)?
4. **Pré-Morte (Pre-mortem), Efeito de 2ª Ordem e Suposição Crítica:**
   - Qual suposição central, se falsa em produção (ou em incidente em 90 dias), faria esta mudança falhar silenciosamente ou degradar o sistema?
5. **Critério de Falha (Fail-Closed / Kill-Switch):**
   - Qual sinal objetivo aciona bloqueio fail-closed ou rollback imediato?
6. **Raio de Impacto (Blast Radius):**
   - Quais módulos, contratos públicos, workflows ou repositórios consumidores são afetados?
7. **Evidência Falsificável / Teste Consumidor:**
   - Qual teste automatizado (ou verificação empírica reproduzível) falha sem esta mudança e passa após a correção?
<!-- END: arkhe-decision-block -->

## Revisão Arquitetural de Segurança

> **Obrigatório para todos os PRs.** Consulte a matriz canônica em [`rafael-arkhe/arkhe-chain/docs/security/ZERO-TRUST-PKI-PQC-MATRIX.md`](https://github.com/rafael-arkhe/arkhe-chain/blob/main/docs/security/ZERO-TRUST-PKI-PQC-MATRIX.md) e os contextos normativos em [`spec/fips-204-contexts-v1.md`](../spec/fips-204-contexts-v1.md). Caso um item não se aplique, marque como verificado e justifique objetivamente (sem deixar em branco).

- [ ] **Superfície afetada e Threat Model STRIDE:** identifiquei a superfície impactada (Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege) e documentei mitigações ou ausência de novo risco.
- [ ] **Fronteiras Zero-Trust, Identidade, PKI/mTLS, KMS/HSM e FIPS 204:** verifiquei se há alteração de fronteira Zero-Trust, identidade de workload (OIDC/IRSA/Workload Identity/SPIFFE/mTLS/PeerId), custódia de segredos/chaves (`ExternalSecret`/KMS/HSM) ou domínios criptográficos PQC (`FIPS 204` / `ContextPolicy::Strict` em `spec/fips-204-contexts-v1.md`) e mantive paridade com a matriz canônica em `arkhe-chain`.
- [ ] **Detecção, Alertas e Resposta a Incidentes (Falco / Prometheus / IR):** avaliei o impacto em regras de runtime **Falco**, alertas **Prometheus** e playbooks de **IR** no plano operacional correspondente (`arkhe-chain/ops/prometheus/` e `ops/runbooks/`).
- [ ] **Teste negativo / consumidor (fail-closed):** confirmei qual teste negativo ou teste de consumidor falha imediatamente caso o controle de segurança introduzido ou alterado seja removido ou enfraquecido (preservando o isolamento de TCB entre `agievm_verifier` e `agi_core`).
