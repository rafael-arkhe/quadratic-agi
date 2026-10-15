# AKG-RFC-0002 — Verification Records and Integration Protocol

**Versão:** 0.1.2 (Definition Hardening)
**Data:** 2026-10-15
**Status:** NORMATIVELY COMPLETE FOR GOLDEN-VECTOR PHASE
**Depende de:** AKG-RFC-0001 v0.1.2 — FROZEN FOR PoC

---

## 0. Premissa normativa

Um intent não possui estado intrínseco VERIFIED. A elegibilidade é contextual:

```
IntegrationEligible = f(Intent, BranchFrontier, VerificationRecords, PolicyVersion)
```

Tese: **Autor declara. Verificador atesta. Integrador decide. Policy executa.**

---

## 1. Objetos normativos

1. VerificationRecord
2. IntegrationAssessment
3. BranchIntegrationState

---

## 2. VerificationRecord

Atestação imutável emitida por um verificador. (Campo `expires_at` REMOVIDO).

```
verification_record = {
  record_version        : uint,
  intent_digest         : digest,
  claim_refs            : [+ claim_id],
  verifier              : verifier_identity,
  verification_method   : verification_method,
  evidence              : [+ evidence_ref],
  result                : verification_result,
  evaluation_context    : evaluation_context,
  issued_at             : timestamp,
  policy_ref            : policy_ref,
  signature             : signature
}
```

**VR-TIME-1:** Validide histórica nunca expira; suficiência é avaliada dinamicamente no assessment baseada na freshness policy contextual.

---

## 3. EvaluationContext e Freshness

```
evaluation_context = {
  branch_ref, base_frontier_digest,
  composed_intents, dependency_closure,
  property_refs, scopes,
  policy_version, freshness_policy_ref?,
  environment, verifier_inputs_digest
}
```

A freshness policy nunca depende de um `LocalWallClock` implícito, garantindo determinismo. Se faltar frescura suficiente = `RecordCurrentlyInsufficient` (não mutação do record).

---

## 4. AssessmentDimension e Findings

```
assessment_dimension = {
  verdict       : PASS | FAIL | INCONCLUSIVE,
  findings      : [* finding],
  evidence_refs : [* evidence_ref]
}
```

`INCONCLUSIVE` NUNCA satisfaz condição de PASS e falha fechado. Findings com `severity=BLOCKING` impedem `ELIGIBLE`.

---

## 5. CompositionEvidence

Payload de `evidence` referenciado dentro de um VerificationRecord.

```
composition_evidence = {
  evidence_version, kind, strength,
  subject_a, subject_b,
  property_refs, semantic_scopes,
  domain_ref, footprint_ref,
  verification_method, evidence_refs, result, policy_ref
}
```

`kind` e `strength`:
- `STRUCTURAL_INDEPENDENCE` → `PROOF_WITHIN_DOMAIN`
- `SEMANTIC_COMMUTATION` → `PROOF_WITHIN_DOMAIN`
- `OBSERVED_PAIRWISE_AGREEMENT` → `OBSERVATION`
- `EXPLICIT_ORDERING` → `CONSTRAINT`

`CE-4a`: Divergência entre FALSIFIED e CERTIFIED → DISPUTED.

---

## 6. FootprintEvidence

Footprint de `read_set` / `write_set` avaliado em VerificationRecord.

- `DECLARED_BY_AUTHOR` não satisfaz produção.
- Precisa de `COMPLETE` ou superconjunto `CONSERVATIVE` seguro.
- Footprints determinam independência, não apenas a disjunção semântica de `scope`.

---

## 7. Integração e Eligibility

`IntegrationAssessment` gera `ELIGIBLE` sse todas dimensões `PASS` e nenhum finding for `BLOCKING`.

```
decision = ELIGIBLE | POC_ELIGIBLE | NEEDS_VERIFICATION | NEEDS_TARGETED_REVERIFICATION | NEEDS_EXPLICIT_ORDER | DISPUTED | REJECTED
```

---

## 8. Tratamento de Múltiplos Ancestrais

Se `CommonAncestorFrontier` resulta em múltiplos ancestrais maximais incomparáveis, cai em `NEEDS_EXPLICIT_ORDER` ou `REQUIRE_EXPLICIT_BASE`. O integrador NUNCA escolhe implicitamente.

---

## 9. Composition Coverage (§25)

Para cada par incomparável no `InterferenceClosure`, é exigida:
1. StructuralIndependenceCertificate, OU
2. SemanticCommutationCertificate, OU
3. ExplicitOrdering.

Caso contrário = `NEEDS_EXPLICIT_ORDER`. `OBSERVED_PAIRWISE_AGREEMENT` é apenas diagnóstico na produção (aceite apenas no bootstrap explicitly).

Epigrama: **Observed agreement is evidence. Certified commutation is proof.**

---

## 10. Assinaturas e Digest Boundaries

O objeto unsigned exclui a própria assinatura da serialização, bem como o digest do objeto raiz se ele o contém no seu payload.

**Domain Separators (bytes exatos / informativos contagem = 14 e 18 bytes)**
- `DomainVerify` = "AKG:VERIFY:v1\0" / `DomainVerifySig` = "AKG:VERIFY-SIG:v1\0"
- `DomainAssess` = "AKG:ASSESS:v1\0" / `DomainAssessSig` = "AKG:ASSESS-SIG:v1\0"
- `DomainBranch` = "AKG:BRANCH:v1\0" / `DomainBranchSig` = "AKG:BRANCH-SIG:v1\0"
