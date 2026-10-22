# Maturity Criteria

O Arkhe Monorepo utiliza uma classificação rigorosa de maturidade para refletir o estado de implementação e verificação formal das features. As classificações seguem a regra epistemológica "Observation != Proof != PolicyDecision". As features recebem um dos seguintes 4 níveis:

## 1. THEOREM

* **Definição**: Uma feature é classificada como **THEOREM** apenas quando sua exatidão e invariantes são garantidos através da execução contínua e sistemática pelo Continuous Integration (CI).
* **Critério de Aceitação**: A feature é coberta por testes automatizados, e o pipeline de CI (`cargo build --locked --workspace`, `cargo test`, `cargo clippy`, etc.) roda e aprova a branch/commit.

## 2. LEMMA

* **Definição**: Uma feature é classificada como **LEMMA** se a sua implementação está testada e aprovada, mas a validação foi realizada apenas através de execução local.
* **Critério de Aceitação**: Testes locais (`cargo test`) passam, porém não foi (ainda) validado globalmente num ambiente de CI neutro e limpo.

## 3. INSPECTED

* **Definição**: Uma feature é classificada como **INSPECTED** se o código ou a especificação não possui testes automatizados que provem sua funcionalidade, mas foi formalmente ou rigorosamente verificado através de inspeção da fonte primária (review humano aprofundado) ou análise estática estrita.
* **Critério de Aceitação**: Auditoria de código explícita, sem regressões visíveis a olho nu ou violações das invariantes do sistema (e.g. Arkhe core invariants).

## 4. CONJECTURE

* **Definição**: Uma feature é classificada como **CONJECTURE** se o comportamento foi apenas inferido ou se trata de uma especificação/documento (ex: ADR, RFC, Roadmaps) que não teve o seu código ou modelo testado na prática.
* **Critério de Aceitação**: Especificações escritas mas não executadas. A arquitetura foi proposta mas não há prova computacional. Nenhuma afirmação `THEOREM` ou `LEMMA` pode ser feita sem execução real.
