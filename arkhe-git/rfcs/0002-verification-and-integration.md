# AKG-RFC-0002: VerificationRecord, IntegrationAssessment, and BranchIntegrationState

**Versão:** 1.0.0
**Status:** PROPOSAL
**Dependências:** AKG-RFC-0001 v0.1.2; `docs/tor-arkhe.md` v1.1
**Autor:** Arkhe Core

---

## 1. Resumo e Princípios Fundamentais

Esta RFC define os três objetos centrais que governam a verificação e integração de intents no Arkhe:

1. `VerificationRecord`: fato histórico imutável.
2. `IntegrationAssessment`: julgamento contextual derivado.
3. `BranchIntegrationState`: projeção operacional efêmera.

A separação ontológica é estrita e obrigatória:

```text
VerificationRecord     ──▶ fato histórico imutável
IntegrationAssessment  ──▶ decisão derivada em escopo
BranchIntegrationState ──▶ estado operacional emergente
```

> **Regra de Ouro:** `Verified` não é propriedade intrínseca de um intent. É o resultado de uma avaliação (`IntegrationAssessment`) sobre fatos atestados (`VerificationRecord`), em uma fronteira (`BranchFrontier`), sob uma política vigente (`PolicyVersion`).
>
> $$ \text{Verified} = f(\text{intent}, \text{frontier}, \text{records}, \text{policy}) $$
>
> Falha de transporte (ex.: Tor) é falha de conectividade, nunca falha de validade evidencial (I-TOR-06).

---

## 2. Mapa de Dependências

```text
VerificationRecord (Imutável)
  │
  ├── referencia: intentDigest (RFC-0001 §12.2, AX-SIG-2)
  ├── nunca é corrigido ou apagado (AX-DEP-2)
  └── 0..n por intent
        │
        ▼
IntegrationAssessment (Derivado)
  │
  ├── consome: VerificationRecords[] × BranchFrontier × PolicyVersion
  ├── produz: derivedDecision (ex.: "Verified" ≢ estado intrínseco)
  ├── encadeia: supersedesAssessmentId (histórico auditável)
  └── é recalculável a qualquer momento
        │
        ▼
BranchIntegrationState (Operacional)
  │
  ├── referencia: IntentDAG + OrderingEdges + Frontier (RFC-0001 §14.1)
  ├── transições: reativas a novo IntegrationAssessment válido
  └── nunca é fonte de verdade histórica
```

---

## 3. Schemas dos Objetos

### 3.1 VerificationRecord (Classe de Evidência A, B ou C)

O `VerificationRecord` é a unidade atômica de evidência imutável. Ele compromete o `intentDigest`, o `canonicalPayloadDigest` e a assinatura do autor.

```json
{
  "verificationRecordVersion": "1",
  "recordId": "cid:v1-blake3-...",
  "intentDigest": "blake3:...",
  "recordType": "EVIDENCE",
  "evidenceClass": "A",
  "subject": {
    "kind": "ARTIFACT",
    "cid": "bafy..."
  },
  "claim": {
    "predicate": "INTEGRITY_VERIFIED",
    "object": "blake3:...",
    "methodologyCid": "cid:..."
  },
  "binding": {
    "canonicalPayloadDigest": "blake3:...",
    "payloadCid": "bafy...",
    "signatureAlgorithm": "ML-DSA-65",
    "signature": "..."
  },
  "provenance": {
    "authorKeyId": "mldsa65:...",
    "entityId": "cid:entity-attestation",
    "environmentId": "cid:sandbox-attestation",
    "networkPathId": "cid:network-path-attestation",
    "independence": {
      "key": true,
      "entity": true,
      "environment": true,
      "networkPath": true,
      "trustLevel": "INDEPENDENT"
    }
  },
  "validity": {
    "observedAt": 1762100000,
    "timeTrust": "ATTESTED",
    "sufficientUntil": null,
    "policyCid": "cid:..."
  },
  "honestyNotice": "A VerificationRecord proves an attested claim at a point in time. It does not prove permanent truth, semantic correctness, safety, or AGI."
}
```

### 3.2 Record de Contestação (`CONTESTATION`)

A contestação é um novo `VerificationRecord` imutável. O record alvo nunca é editado ou apagado.

```json
{
  "verificationRecordVersion": "1",
  "recordId": "cid:contest-001",
  "intentDigest": "blake3:intent",
  "recordType": "CONTESTATION",
  "targetRecordId": "cid:positive-record",
  "claim": {
    "predicate": "EVIDENCE_CONTESTED",
    "object": "cid:positive-record",
    "reason": "INVALID_ENVIRONMENT_ATTESTATION",
    "methodologyCid": "cid:methodology"
  },
  "binding": {
    "canonicalPayloadDigest": "blake3:...",
    "payloadCid": "bafy...",
    "signatureAlgorithm": "ML-DSA-65",
    "signature": "..."
  },
  "provenance": {
    "authorKeyId": "mldsa65:contestant",
    "entityId": "cid:entity-contestant",
    "environmentId": "cid:environment-contestant",
    "networkPathId": "cid:network-path-contestant",
    "independence": {
      "key": true,
      "entity": true,
      "environment": true,
      "networkPath": true,
      "trustLevel": "INDEPENDENT"
    }
  },
  "validity": {
    "observedAt": 1762100500,
    "timeTrust": "ATTESTED",
    "policyCid": "cid:policy"
  }
}
```

### 3.3 IntegrationAssessment

```json
{
  "assessmentId": "cid:assessment-...",
  "intentDigest": "blake3:...",
  "decisionScope": {
    "branchFrontier": "cid:frontier-...",
    "policyVersion": "cid:policy-..."
  },
  "supersedesAssessmentId": "cid:assessment-anterior",
  "verificationRecords": [
    "cid:record1",
    "cid:record2"
  ],
  "derivedDecision": "VERIFIED",
  "decisionRoot": "blake3:...",
  "evaluatedAt": 1762100500
}
```

---

## 4. Binding Byte-Exact e Invariantes

### 4.1 Derivação Criptográfica

```text
canonical_payload =
  deterministic_cbor(record_without_signature)

canonicalPayloadDigest =
  BLAKE3(canonical_payload)

signature =
  ML-DSA-65.sign(signer_key, canonical_payload)

recordId =
  CIDv1(BLAKE3(deterministic_cbor(signed_record)))
```

### 4.2 Invariantes de Binding (I-VR-B)

- **I-VR-B1:** `canonicalPayloadDigest` é BLAKE3 dos bytes canônicos sem assinatura.
- **I-VR-B2:** A assinatura ML-DSA-65 cobre exatamente esses bytes canônicos.
- **I-VR-B3:** `recordId` é CIDv1 do record assinado completo.
- **I-VR-B4:** Qualquer mutação de campo invalida digest, assinatura ou `recordId`.
- **I-VR-B5:** Ordem de chaves em formatos textuais não altera o digest canônico CBOR.
- **I-VR-B6:** Campos ausentes não são serializados como `null`.
- **I-VR-B7:** Verificação é offline, independente de rede e determinística.

---

## 5. Resolução e Verificação de Independência

A independência não é declaração de boa-fé. É calculada via resolução e validação de atestados:

### 5.1 Quatro Dimensões Resolvidas

1. `key`: Chave pública do autor é criptograficamente distinta da chave do proposer.
2. `entity`: Entidade resolvida do autor é distinta da entidade do proposer.
3. `environment`: Sandbox / ambiente de execução atestado é isolado do proposer.
4. `networkPath`: Caminho / perfil de rede atestado é distinto do proposer.

### 5.2 Algoritmo de Independência

```text
FUNCTION verify_independence(record, proposer_resolved_attestations):

    r_atts = resolve_and_verify_attestations(record.provenance)

    IF r_atts == INVALID_OR_UNRESOLVABLE:
        RETURN {
          trustLevel: "UNVERIFIED",
          quorumEligible: false
        }

    IF r_atts.key == proposer_resolved_attestations.key:
        RETURN {
          trustLevel: "SELF_ATTESTED",
          quorumEligible: false
        }

    IF r_atts.entity == proposer_resolved_attestations.entity
       OR r_atts.environment == proposer_resolved_attestations.environment
       OR r_atts.networkPath == proposer_resolved_attestations.networkPath:
        RETURN {
          trustLevel: "PARTIALLY_INDEPENDENT",
          quorumEligible: false
        }

    RETURN {
      trustLevel: "INDEPENDENT",
      quorumEligible: true
    }
```

### 5.3 Invariantes de Independência (I-VR-I)

- **I-VR-I1:** Independência é derivada de atestados resolvidos e verificados.
- **I-VR-I2:** Falha em qualquer dimensão impede `trustLevel: INDEPENDENT`.
- **I-VR-I3:** Records não elegíveis podem ser contexto, mas não contam para quórum Classe A.
- **I-VR-I4:** Independência só é avaliada após validação estrita do binding (I-VR-B1 a B7).
- **I-VR-I5:** Comparação ocorre sobre identidades resolvidas, não CIDs literais. Atestados ausentes ou inválidos resultam em `UNVERIFIED`.

---

## 6. Algoritmo de Agregação Determinística

### 6.1 Política de Quórum (Exemplo de Configuração)

```json
{
  "policyVersion": "cid:policy-v1",
  "requirements": {
    "minClassA": 2,
    "minIndependentClassA": 2,
    "allowClassBSubstitution": true,
    "classBPerClassA": 2,
    "maxClassCContribution": 0,
    "requireContestationFreeWindow": true,
    "quarantineHours": 72
  }
}
```

### 6.2 Regras de Avaliação

- Classe A é evidência primária verificável.
- Classe B é evidência independente derivada (pode substituir Classe A se a política permitir).
- Classe C é contextual (nunca satisfaz Classe A).
- Contestação válida remove o record alvo do pool de suficiência e força `CONTESTED`.

### 6.3 Pseudocódigo de Agregação

```text
FUNCTION assess(intent, frontier, policy, records):

    result = apply_contestations(records, policy)

    positives = result.effective_positives
    contests = result.valid_contests

    IF contests.count > 0:
        RETURN "CONTESTED"

    effectiveA = positives WHERE evidenceClass == "A"
    effectiveB = positives WHERE evidenceClass == "B"

    substitutions = MIN(
      floor(effectiveB.count / policy.classBPerClassA),
      MAX(0, policy.minClassA - effectiveA.count)
    )

    sufficient =
      effectiveA.count + substitutions
      >= policy.minClassA

    quarantine_elapsed =
      now - earliest_record.observedAt
      >= policy.quarantineHours

    IF sufficient AND quarantine_elapsed:
      RETURN "VERIFIED"

    IF sufficient AND NOT quarantine_elapsed:
      RETURN "INSUFFICIENT"

    IF positives.count > 0:
      RETURN "INSUFFICIENT"

    RETURN "UNVERIFIED"
```

---

## 7. Casos de Contestação

### 7.1 Regras Normativas (I-VR-C)

- **I-VR-C1:** Contestação é um novo `VerificationRecord` imutável.
- **I-VR-C2:** Referencia exatamente um `targetRecordId`.
- **I-VR-C3:** Possui binding e assinatura válidos.
- **I-VR-C4:** Contestador deve ser independente do autor do alvo.
- **I-VR-C5:** Não apaga, altera ou reclassifica o alvo.
- **I-VR-C6:** Contestação válida remove o alvo do pool de suficiência.
- **I-VR-C7:** Contestação válida força `derivedDecision = CONTESTED`.
- **I-VR-C8:** Múltiplas contestações não acumulam peso numérico; operam de forma booleana.
- **I-VR-C9:** Contestação inválida, expirada ou de não-independente não altera a decisão derivada.

### 7.2 Algoritmo de Aplicação de Contestações

```text
FUNCTION apply_contestations(records, policy):

    positives = records WHERE recordType == "EVIDENCE"
    contests = records WHERE recordType == "CONTESTATION"

    valid_contests = []
    contested_ids = set()

    FOR c IN contests:
      IF NOT verify_binding(c):
        CONTINUE
      IF NOT verify_signature(c):
        CONTINUE
      IF verify_independence(c).trustLevel != "INDEPENDENT":
        CONTINUE
      IF c.targetRecordId NOT IN ids(positives):
        CONTINUE

      valid_contests.APPEND(c)
      contested_ids.ADD(c.targetRecordId)

    effective_positives =
      positives WHERE recordId NOT IN contested_ids

    RETURN {
      effective_positives,
      valid_contests,
      contested_ids
    }
```

---

## 8. Casos de Expiração sem Mutação

### 8.1 Três Gatilhos de Expiração

| Gatilho | Condição | Efeito |
|---|---|---|
| Tempo | `now > sufficientUntil` | Record sai do pool de suficiência |
| Política | `policyVersion` mudou | Assessment anterior é tornado obsoleto |
| Frontier | `branchFrontier` avançou | Assessment anterior é tornado obsoleto |

### 8.2 Invariantes de Expiração (I-VR-E)

- **I-VR-E1:** `sufficientUntil` não altera o `VerificationRecord`.
- **I-VR-E2:** Expiração é derivada no `IntegrationAssessment`.
- **I-VR-E3:** Mudança de política invalida decisão anterior.
- **I-VR-E4:** Avanço de frontier invalida decisão anterior.
- **I-VR-E5:** `EXPIRED` é estado derivado do assessment, não propriedade do record.

---

## 9. BranchIntegrationState e Máquina de Estados

### 9.1 Schema

```json
{
  "branchId": "cid:branch-...",
  "intentDigest": "blake3:...",
  "currentState": "VERIFIED",
  "currentAssessmentId": "cid:assessment-latest",
  "assessmentHistory": [
    "cid:assessment-1",
    "cid:assessment-2"
  ],
  "updatedAt": 1762186401,
  "nextReevaluationTrigger": "EVENT_BASED_OR_TIME_BASED"
}
```

### 9.2 Tabela de Transições de Estado

| Estado Atual | Gatilho / Evento | Novo Estado | Regra Normativa |
|---|---|---|---|
| `UNVERIFIED` | Evidência insuficiente | `INSUFFICIENT` | Há records, mas quórum não atingido |
| `UNVERIFIED` | Evidência suficiente | `VERIFIED` | Quórum satisfeito e quarentena cumprida |
| `INSUFFICIENT` | Quórum atingido | `VERIFIED` | Suficiência atingida |
| `INSUFFICIENT` | Contestação válida | `CONTESTED` | Evidência existente contestada |
| `VERIFIED` | Contestação válida | `CONTESTED` | Veredito anterior quebrado por fato novo |
| `VERIFIED` | Expiração | `EXPIRED` | Tempo, frontier ou política expirou suficiência |
| `EXPIRED` | Nova suficiência | `VERIFIED` | Novos records restauram quórum |
| `CONTESTED` | Contestação expira e pool restante satisfaz | `VERIFIED` | Pool restante atinge quórum após expiração do contest |
| `CONTESTED` | Contestação expira e pool restante não satisfaz | `INSUFFICIENT` | Pool remanescente é insuficiente |
| `REJECTED` | Nova política ou novo intent | Reavaliação permitida | Terminal apenas no escopo do par (I-BIS-05) |

### 9.3 Invariantes do BranchIntegrationState (I-BIS)

- **I-BIS-01:** `currentState` é a projeção direta do assessment mais recente válido no escopo.
- **I-BIS-02:** Histórico de assessments é append-only.
- **I-BIS-03:** Estados negativos não impedem a chegada ou processamento de novos records.
- **I-BIS-04:** O estado operacional é deterministicamente recalculável *on-demand*.
- **I-BIS-05:** `REJECTED` é terminal apenas no escopo atual `(intentDigest, branchFrontier, policyVersion)`.
- **I-BIS-06:** `assessmentHistory` é índice de conveniência; a cadeia canônica de custódia é dada por `supersedesAssessmentId`.
- **I-BIS-07:** Indisponibilidade ou falha de transporte (ex.: Tor) NÃO é evento de transição de estado. O estado permanece no último assessment válido.

---

## 10. Matriz e Ordem de Precedência de Decisão

```text
1. Contestação válida ativa           ──▶ CONTESTED
2. Falha crítica declarada em policy   ──▶ REJECTED
3. Suficiência de quórum atual         ──▶ VERIFIED
4. Evidência presente, mas incompleta  ──▶ INSUFFICIENT
5. Suficiência anterior perdida        ──▶ EXPIRED
6. Sem evidência válida                ──▶ UNVERIFIED
```

---

## 11. Honestidade Epistêmica

Esta RFC **não** declara que verificação criptográfica prova verdade semântica, segurança permanente ou AGI. Ela prova apenas:
1. O record existe e é imutável.
2. Seu binding é íntegro e assinado.
3. Seus atestados de proveniência são resolúveis e independentes.
4. Uma política explícita considera o conjunto suficiente na fronteira avaliada.

---

## 12. Próxima RFC

A **AKG-RFC-0003 — Transport and Anonymity Profiles** operacionaliza:
- Perfis de `networkPathId`, `environmentId` e `entityId`.
- Atestados de provisionamento sem desanonimização.
- Isolamento de circuitos por papel e políticas de minimização temporal.
- Descoberta peer-to-peer e protocolos de sessão sob perfis anônimos.
