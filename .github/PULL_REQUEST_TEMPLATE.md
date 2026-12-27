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

## Checagem Decisória (Reversibilidade & Anti-Viés)

- [ ] **Classificação de porta (`2-way` vs `1-way`):** se a mudança for reversível (`2-way`), basta marcar; se for irreversível (`1-way`: quebra de ABI/schema, migração destrutiva ou mudança de fronteira de confiança), preencher os 2 itens abaixo.
- [ ] ***Steelman* da alternativa descartada (anti-viés de confirmação):** qual era a melhor alternativa e por que a opção escolhida ainda é superior?
- [ ] **Pre-mortem e efeito de 2ª ordem:** se este PR causar incidente em 90 dias, qual é o modo de falha mais provável e qual gatilho dispara rollback?

## Revisão Arquitetural de Segurança

> **Obrigatório para todos os PRs.** Consulte a matriz canônica em [`rafael-arkhe/arkhe-chain/docs/security/ZERO-TRUST-PKI-PQC-MATRIX.md`](https://github.com/rafael-arkhe/arkhe-chain/blob/main/docs/security/ZERO-TRUST-PKI-PQC-MATRIX.md) e os contextos normativos em [`spec/fips-204-contexts-v1.md`](../spec/fips-204-contexts-v1.md). Caso um item não se aplique, marque como verificado e justifique objetivamente (sem deixar em branco).

- [ ] **Superfície afetada e Threat Model STRIDE:** identifiquei a superfície impactada (Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege) e documentei mitigações ou ausência de novo risco.
- [ ] **Fronteiras Zero-Trust, Identidade, PKI/mTLS, KMS/HSM e FIPS 204:** verifiquei se há alteração de fronteira Zero-Trust, identidade de workload (OIDC/IRSA/Workload Identity/SPIFFE/mTLS/PeerId), custódia de segredos/chaves (`ExternalSecret`/KMS/HSM) ou domínios criptográficos PQC (`FIPS 204` / `ContextPolicy::Strict` em `spec/fips-204-contexts-v1.md`) e mantive paridade com a matriz canônica em `arkhe-chain`.
- [ ] **Detecção, Alertas e Resposta a Incidentes (Falco / Prometheus / IR):** avaliei o impacto em regras de runtime **Falco**, alertas **Prometheus** e playbooks de **IR** no plano operacional correspondente (`arkhe-chain/ops/prometheus/` e `ops/runbooks/`).
- [ ] **Teste negativo / consumidor (fail-closed):** confirmei qual teste negativo ou teste de consumidor falha imediatamente caso o controle de segurança introduzido ou alterado seja removido ou enfraquecido (preservando o isolamento de TCB entre `agievm_verifier` e `agi_core`).

## Checagem Decisória (Reversibilidade & Anti-Viés)

- [ ] **Classificação de porta (`2-way` vs `1-way`):** se a mudança for reversível (`2-way`), basta marcar; se for irreversível (`1-way`: quebra de ABI/schema, migração destrutiva ou mudança de fronteira de confiança), preencher os 2 itens abaixo.
- [ ] ***Steelman* da alternativa descartada (anti-viés de confirmação):** qual era a melhor alternativa e por que a opção escolhida ainda é superior?
- [ ] **Pre-mortem e efeito de 2ª ordem:** se este PR causar incidente em 90 dias, qual é o modo de falha mais provável e qual gatilho dispara rollback?
