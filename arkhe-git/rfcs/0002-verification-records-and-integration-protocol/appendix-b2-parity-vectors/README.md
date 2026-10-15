# AKG-RFC-0002 Appendix B.2 — Parity Vectors

**Status:** Normativo, Draft

Estes vetores garantem que o WireMapping e o CanonicalCBOR do arkhe-git são estritamente reprodutíveis entre implementações independentes (`Implementation_A(input) == Implementation_B(input)`).

## Parity Cases (P01 - P03)

**P01 — VerificationRecord canonicalization**
- Testa `SameCanonicalCBOR`, `SameVRDigest`, e `SameSignatureMessage`.
- Garante tratamento correto de fields ausentes e subsets semânticos.

**P02 — IntegrationAssessment**
- Testa assessment com interference TARGETED, certificate e finding.
- Garante a serialização e a canonical sort dos `findings`.
- Testa as chaves `SameAssessmentCanonicalBytes`, `SameAssessmentDigest`, `SameDecision`, e `SameFindingsOrder`.

**P03 — BranchIntegrationState**
- DAG pequeno com intents incomparáveis, ordering_edge, e frontier (>1).
- Testa o handling CBOR de Semantic Sets (ex. arrays convertidos num determinado sort order e verificações de duplicates).
- Garante as chaves `SameBranchCanonicalBytes` e `SameBranchStateDigest`.
