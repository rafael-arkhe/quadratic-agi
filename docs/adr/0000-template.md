# ADR-XXXX — Título Conciso da Decisão Arquitetural

Status: Proposto
Data: AAAA-MM-DD
Escopo: QUADRATIC-AGI
strategic_scope: institutional | local
Reversibilidade: 1-way | 2-way

> **Valores válidos de `Status:`:** `Proposto` | `Aceito` | `Depreciado` | `Substituído` (se substituído ou promovido ao catálogo mestre, indicar o ID sucessor, por exemplo `Substituído por ADR-032`).
>
> **Valores válidos de `Reversibilidade:`:**
> - `1-way` (*porta de mão única*): decisão irreversível ou com custo elevado de reversão (por exemplo, alterações de formato criptográfico, quebra de contrato/ABI ou protocolo público). Exige análise rigorosa antes da aprovação.
> - `2-way` (*porta de mão dupla*): decisão reversível com baixo custo operacional (por exemplo, ajuste de heurística de pesquisa, *feature flag*, refatoração interna sem quebra de contrato externo).
>
> **Escopo estratégico (`strategic_scope: institutional | local`):** marque `strategic_scope: institutional` em ADRs institucionais e em qualquer ADR que toque **governança, criptografia, rede, regulação ou custódia** (ou que seja promovido ao catálogo mestre, espelhando `rafael-arkhe/arkhe-chain/docs/adr/0000-template.md`); use `strategic_scope: local` apenas para experimentos locais sem impacto institucional. O validador cross-repo `check_adr_epistemic.py` falha fechado caso um ADR com `strategic_scope: institutional` omita ou deixe sem preenchimento substantivo a seção `## Contexto Geopolítico, Histórico e de Sistemas de Poder` e seus 4 eixos obrigatórios.
>
> **Escopo e promoção:** use `docs/adr/` em `quadratic-agi` para decisões locais de pesquisa, solvers e arquitetura cognitiva; decisões cross-repo devem ser promovidas ao catálogo mestre em `rafael-arkhe/arkhe-chain/docs/adr/` seguindo `rafael-arkhe/arkhe-chain/docs/adr/0000-template.md`. Todo ADR criado neste diretório é validado automaticamente em CI por `check_adr_epistemic.py` (tamanho mínimo `>= 800B` e preenchimento substantivo das 5 cláusulas epistêmicas obrigatórias).

## Contexto

Descreva de forma objetiva o problema arquitetural ou de pesquisa, as restrições técnicas, os invariantes de segurança ou conformidade (por exemplo, *fail-closed*, `INV-ARKHE-*`, `pt-BR`) e o estado atual que motivam esta decisão.

## Contexto Geopolítico, Histórico e de Sistemas de Poder

> **Aplicabilidade e fronteira com `POL-G1..G3`:** obrigatória para ADRs marcados com `strategic_scope: institutional` (governança, criptografia, rede, regulação ou custódia) e para ADRs promovidos ao catálogo mestre (`ADR-032+` em `arkhe-chain`). Esta seção audita o contexto estratégico da decisão arquitetural sem sobrepor os portões empíricos `POL-G1..G3` (economia política específica da AGI validada em bundles de evidência de release). Caso algum subitem não se aplique, justifique explicitamente — nunca omita o eixo.

1. **Exposição geopolítica e conflito de leis:** analise riscos de sanções econômicas, controles de exportação (criptografia, hardware TEE/TPM, pesos ou nuvem soberana) e conflitos normativos entre jurisdições (`BR`/`EU`/`US`), incluindo mitigação de dependência jurisdicional única.
2. **Filosofia política e sistemas de poder:** declare quem detém poder de veto, como opera a separação de poderes, quais são os mecanismos de reversibilidade institucional e quais controles impedem captura regulatória, estatal ou corporativa.
3. **Precedentes históricos:** registre lições aplicáveis da **história militar** (tecnologias de uso dual e degradação sob coerção) e da **história econômica e história mundial** de infraestruturas críticas (liquidação, custódia, estrangulamento de redes e padrões abertos).
4. **Dinâmica sociológica e antropológica:** avalie incentivos organizacionais, riscos de deriva principal-agente, práticas reais de operadores e mantenedores e mecanismos de preservação da confiança institucional sob estresse.

Avalie de forma objetiva e auditável a exposição desta decisão a riscos geopolíticos, restrições institucionais e assimetrias de poder (use `Não aplicável — <justificativa objetiva>` quando uma dimensão não incidir diretamente):

| Dimensão | Exposição e Atores / Jurisdições | Mecanismo de Falha ou Captura | Mitigação Arquitetural / Limite Assumido |
| --- | --- | --- | --- |
| **Jurisdição e Conflito de Leis** | Jurisdições, órgãos reguladores e normas potencialmente conflitantes (ex.: LGPD, GDPR, regimes financeiros/PKI). | Ordens judiciais extraterritoriais, revogação unilateral ou exigência legal incompatível com invariantes técnicos. | Segregação de domínio, *fail-closed*, portabilidade de provas ou limite explicitamente documentado. |
| **Adversários Estatais e Captura Institucional** | Atores estatais, operadores dominantes, validadores ou consórcios capazes de coerção ou captura de governança. | Coerção de mantenedores/relayers, captura de quórum, censura de transações ou comprometimento de raízes de confiança. | Descentralização de verificação, ausência de autoridade unilateral, rotação/revogação auditável. |
| **Sanções, Controles de Exportação e Cadeia de Suprimentos** | Regimes de sanções, controles criptográficos/hardware (ex.: TEE/HSM, PyPI/npm/crates) e pontos de estrangulamento de fornecedores. | Bloqueio de acesso a hardware/SDK proprietário, embargo de criptografia ou comprometimento upstream. | Padrões abertos (ex.: FIPS 204), fixação por digest/lockfile, independência de fabricante (*vendor-neutral*). |
| **Dinâmica Macro-Histórica e Assimetria de Poder** | Dependência de trajetória (*path dependence*), assimetrias centro-periferia e distribuição de poder econômico/institucional. | Aprisionamento (*lock-in*) em infraestruturas hegemônicas, exclusão de participantes periféricos ou erosão de legitimidade. | Interoperabilidade verificável, baixo custo de verificação independente e separação clara de poderes. |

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
