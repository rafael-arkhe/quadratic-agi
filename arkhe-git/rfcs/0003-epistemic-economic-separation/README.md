# ADR-016 — Separação entre Evidência, Verificação, Política e Decisão Económica

**Status:** Accepted for architecture; invariant wording frozen below.
**Data:** 2026-10-15
**Substitui:** ADR-016 draft (rascunho inicial sem hardening).

---

## Contexto

O Livepeer 2.0 introduz uma camada de validadores que atribuem `RewardMultiplier` (0–1) a node operators. A mediana dos scores determina a fracção da recompensa elegível. O objectivo é detectar self-dealing, fabricação de fees e resultados incorrectos em workloads heterogéneos de IA.

Este modelo resolve um problema real — como julgar trabalho não determinístico — mas **trata o julgamento como objecto de confiança**. Um score contínuo é adequado para incentivos económicos; é inadequado para invariantes de segurança.

O Arkhe já construiu uma arquitectura epistemológica em que:

```
Evidence → VerificationRecord → PolicyEvaluation → IntegrationAssessment
```

A comparação com o Livepeer expõe a necessidade de formalizar a **não-substituibilidade** entre as quatro classes.

---

## Decisão

Arkhe separa quatro classes que **MUST NOT** ser colapsadas:

| Classe | Definição |
|:---|:---|
| **Evidence** | Observação ou artefacto verificável |
| **VerificationRecord** | Atestação discreta sobre claims, método, evidence e contexto |
| **PolicyDecision** | Interpretação contextual das verificações |
| **EconomicDecision** | Consequência económica derivada |

A cadeia é:

```
Evidence → VerificationRecord → PolicyEvaluation → EconomicDecision
```

**Nenhuma seta significa equivalência.**

---

## Invariantes

### INV-ARKHE-11 — Non-Substitutability of Economic and Epistemic Security

```
EconomicSecurity ⇏ EpistemicValidity
EpistemicValidity ⇏ EconomicSecurity
```

**Formulação normativa:**
> Um mecanismo económico MUST NOT ser tratado como prova de validade de uma proposição.
> Uma verificação epistémica MUST NOT ser tratada como substituto de resistência económica a captura.

**Nuance:** evidence não demonstra que uma proposição é "verdadeira no mundo". Demonstra `ProofWithinDeclaredDomain` sob assumptions, modelo e método explícitos.

**Cadeia não-colidível:**

```
EconomicBond ≠ Evidence ≠ VerificationOutcome ≠ EconomicDecision
```

**Camada:** kernel.

---

### INV-ARKHE-12 — Compensation Independence

```
VerifierCompensation ⇏ VerificationValidity
VerificationValidity ⇏ CompensationEntitlement
```

**Formulação normativa:**
> A validade de um `VerificationRecord` MUST NOT depender de o verifier ter sido pago.
> A existência de uma verificação válida MUST NOT criar automaticamente direito económico.

**Justificação:** existem verificadores legítimos internos, voluntários, públicos, subsidiados, ou executados localmente pelo utilizador. Exigir remuneração como condição de validade colapsaria `Payment ⇒ VerificationValidity`, violando o ADR.

**Consequência:** "verification is economically valuable work" permanece como **princípio económico** no `arkhe-governance`, não como regra do kernel.

**Camada:** kernel/governance boundary.

---

### INV-ARKHE-13 — Evidence Is Persistently Referenceable

```
SameEvidenceBytes ⇒ SameEvidenceIdentity
SameEvidenceIdentity ⇏ SameCurrentSufficiency
```

**Formulação normativa:**
> Evidência content-addressed MUST ser reutilizável por referência sem alterar a sua identidade.
> A sua suficiência MUST ser reavaliada no contexto corrente.

**Justificação:** um `EvidenceRef` pode continuar a existir como artefacto, mas não necessariamente como prova suficiente noutro contexto — frontier, environment, policy, property version, domain, dependency closure.

**Relação com RFC-0002:** a regra `HistoricalEvidence ≠ CurrentSufficiency` já está estabelecida. INV-ARKHE-13 formaliza-a como invariante do kernel de evidência.

**Camada:** evidence kernel.

---

## VerificationOutcome permanece discreto

```rust
enum VerificationOutcome {
    Pass,
    Fail,
    Inconclusive,
}
```

**Mas valores contínuos são válidos como Evidence:**

| Medição | Tipo |
|:---|:---|
| `latency = 43 ms` | Evidence |
| `confidence = 0.91` | Evidence |
| `similarity = 0.82` | Evidence |
| `validator_anomaly_score = 0.73` | Evidence |

**Separação:**

```
NumericMeasurement ∈ Evidence
NumericMeasurement ≢ VerificationOutcome
```

Uma policy pode dizer `score < threshold ⇒ FAIL`, desde que threshold, método e versão estejam explícitos.

**`RewardMultiplier` NÃO é tipo de retorno do kernel.** É uma `EconomicDecision`, derivada de `VerificationRecord` + `PolicyEvaluation`.

---

## Agregação

O Arkhe **não está limitado a conjunção pura**. RFC-0002 admite:

- quorum
- independence rules
- conflito `DISPUTED`
- policy versionada
- fail-closed

| Dimensão | Livepeer 2.0 | Arkhe |
|:---|:---|:---|
| Agregação | mediana de scores | **policy sobre atestações independentes** |
| Semântica | score contínuo (0–1) | outcome discreto (PASS/FAIL/INCONCLUSIVE) |
| Objecto de confiança | julgamento do validador | atestação verificável |
| Relação com verdade | proxy económica | proposição verificável |
| Independência | identidade distinta | autoridade independente |
| Contestação | retroativa (7 rounds) | pré-integração (fail-closed) |

---

## Janela de contestação

Regra arquitectural derivada do ADR:

```
Para consequências reversíveis:
    Execute → ChallengeWindow → Settlement

Para promoção de estado cuja violação pode produzir
consequências inseguras:
    Verify → Integrate   (fail-closed)
```

**Princípio:**
> Challenge windows are settlement mechanisms, not substitutes for pre-integration safety gates.

---

## WorkAttestation (use-case class)

Mantido como **classe de caso de uso**, não como objecto do kernel.

```
WorkAttestation → Evidence → VerificationRecord → PolicyDecision
```

A aplicação pode então derivar:

```
PolicyDecision → Reward
PolicyDecision → Slash
PolicyDecision → Integration
```

**O kernel não precisa de conhecer nenhum desses destinos.**

---

## Registry

| ID | Invariante | Camada |
|:---|:---|:---|
| **INV-ARKHE-11** | `EconomicSecurity` e `EpistemicValidity` são não-substituíveis | kernel |
| **INV-ARKHE-12** | Remuneração do verifier não determina validade da verificação | kernel/governance boundary |
| **INV-ARKHE-13** | Evidence mantém identidade content-addressed; suficiência é contextual | evidence kernel |

**Princípio económico (não invariante):**
> Verification is valuable work and MAY be compensated.

Esta distinção evita contaminar o kernel com tokenomics.

---

## Síntese

```
Evidence informs verification.
Verification informs policy.
Policy may cause economic consequences.
None of these objects are interchangeable.
```

**Quinto princípio da arquitectura epistemológica:**

```
Economic security ≠ Epistemic validity
```

---

## Consequências

| Área | Efeito |
|:---|:---|
| **B.0.2 wire freeze** | Nenhuma alteração |
| **P0** | Nenhuma alteração |
| **MMR** | Nenhuma alteração |
| **C2PA** | Nenhuma alteração |
| **`VerificationRecord`** | Já semanticamente alinhado: outcome discreto, evidence refs, método, contexto, policy |
| **Elegibilidade** | Continua derivada, não herdada |
| **`RewardMultiplier`** | Permanece como `EconomicDecision`, fora do kernel |
| **Stake/tokenomics** | Camada de aplicação, não de kernel |
