# ADR-XXXX — Título Conciso da Decisão Arquitetural

Status: Proposto
Data: AAAA-MM-DD
Escopo: QUADRATIC-AGI
Reversibilidade: 1-way | 2-way

> **Valores válidos de `Status:`:** `Proposto` | `Aceito` | `Depreciado` | `Substituído` (se substituído ou promovido ao catálogo mestre, indicar o ID sucessor, por exemplo `Substituído por ADR-032`).
>
> **Valores válidos de `Reversibilidade:`:**
> - `1-way` (*porta de mão única*): decisão irreversível ou com custo elevado de reversão (por exemplo, alterações de formato criptográfico, quebra de contrato/ABI ou protocolo público). Exige análise rigorosa antes da aprovação.
> - `2-way` (*porta de mão dupla*): decisão reversível com baixo custo operacional (por exemplo, ajuste de heurística de pesquisa, *feature flag*, refatoração interna sem quebra de contrato externo).
>
> **Escopo e promoção:** use `docs/adr/` em `quadratic-agi` para decisões locais de pesquisa, solvers e arquitetura cognitiva; decisões cross-repo devem ser promovidas ao catálogo mestre em `rafael-arkhe/arkhe-chain/docs/adr/` seguindo `rafael-arkhe/arkhe-chain/docs/adr/0000-template.md`. Todo ADR criado neste diretório é validado automaticamente em CI por `check_adr_epistemic.py` (tamanho mínimo `>= 800B` e preenchimento substantivo das 5 cláusulas epistêmicas obrigatórias).

## Contexto

Descreva de forma objetiva o problema arquitetural ou de pesquisa, as restrições técnicas, os invariantes de segurança ou conformidade (por exemplo, *fail-closed*, `INV-ARKHE-*`, `pt-BR`) e o estado atual que motivam esta decisão.

## Decisão

Declare de forma clara, normativa e verificável a decisão adotada, especificando limites de autoridade, contratos de interface, componentes envolvidos e o que permanece explicitamente fora de escopo.

## Alternativas Rejeitadas

- **Alternativa A:** motivo técnico, operacional, empírico ou de segurança pelo qual foi descartada.
- **Alternativa B:** motivo pelo qual não atende aos invariantes do sistema ou aos critérios de falsificabilidade.

## Premissas & Incertezas

- **Premissas verificadas:** fatos, benchmarks ou contratos já comprovados sobre os quais esta decisão se apoia.
- **Incertezas declaradas:** hipóteses não verificadas, lacunas de evidência empírica ou dependências externas cuja variação pode alterar a decisão.

## Tensões / Paradoxos Aceitos

- **Trade-off principal:** declare explicitamente qual propriedade é priorizada sobre qual outra (por exemplo, contenção *fail-closed* vs. latência ou capacidade exploratória) e por que essa tensão é aceita conscientemente.

## Critério de Falsificação / Gatilho de Revisão

- **Critério de falsificação:** condição empírica, resultado de benchmark/ablação, falha de invariante ou evidência que invalida a hipótese central desta decisão.
- **Gatilho de revisão:** métrica mensurável, limite de SLO, evento de segurança ou marco temporal (`AAAA-MM-DD`) que obriga a reavaliar ou substituir este ADR.

## Responsável pela Revisão

- **Papel / Equipe responsável:** indique o papel ou grupo responsável pela reavaliação periódica (por exemplo, `Pesquisa Cognitiva & Contenção — quadratic-agi`) e a cadência mínima de revisão (por exemplo, `semestral` ou `por marco de release`).

## Consequências

- **Positivas:** ganhos concretos em segurança, reprodutibilidade, desempenho ou auditabilidade.
- **Negativas / Riscos:** custos assumidos, dívida técnica controlada ou restrições futuras.
- **Impacto cross-repo:** indicar se exige sincronização ou promoção para `rafael-arkhe/arkhe-chain`.

## Validação e Testes Consumidores

Liste os testes automatizados, guardrails de CI ou comandos determinísticos que falham caso esta decisão seja violada (por exemplo, testes unitários específicos e o portão epistêmico em `.github/workflows/ci-python.yml`).
