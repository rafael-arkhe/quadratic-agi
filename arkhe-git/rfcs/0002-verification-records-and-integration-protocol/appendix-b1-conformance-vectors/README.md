# AKG-RFC-0002 Appendix B.1 — Conformance Vectors

**Status:** Normativo, Draft

**Nota sobre separação (VEC-META-1..3):** Conformance Vectors (B.1) e Parity Vectors (B.2) são artefatos estritamente separados. Conformance visa validar a semântica de uma implementação isolada (`Spec → ExpectedDecision`). Parity valida a estabilidade da representação wire através de instâncias não-correlatas (`Impl_A → Impl_B byte-identical`).

## Domain Separators Exatos (Hex Normativo)

| Objeto / Sign | Contagem Informativa | Valor Hex Normativo | Ascii / Representation |
| :--- | :--- | :--- | :--- |
| `DomainIntent` | 14 bytes | `41 4B 47 3A 49 4E 54 45 4E 54 3A 76 31 00` | `"AKG:INTENT:v1\0"` |
| `DomainIntentSig`| 18 bytes | `41 4B 47 3A 49 4E 54 45 4E 54 2D 53 49 47 3A 76 31 00` | `"AKG:INTENT-SIG:v1\0"` |
| `DomainVerify` | 14 bytes | `41 4B 47 3A 56 45 52 49 46 59 3A 76 31 00` | `"AKG:VERIFY:v1\0"` |
| `DomainVerifySig`| 18 bytes | `41 4B 47 3A 56 45 52 49 46 59 2D 53 49 47 3A 76 31 00` | `"AKG:VERIFY-SIG:v1\0"` |
| `DomainAssess` | 14 bytes | `41 4B 47 3A 41 53 53 45 53 53 3A 76 31 00` | `"AKG:ASSESS:v1\0"` |
| `DomainAssessSig`| 18 bytes | `41 4B 47 3A 41 53 53 45 53 53 2D 53 49 47 3A 76 31 00` | `"AKG:ASSESS-SIG:v1\0"` |
| `DomainBranch` | 14 bytes | `41 4B 47 3A 42 52 41 4E 43 48 3A 76 31 00` | `"AKG:BRANCH:v1\0"` |
| `DomainBranchSig`| 18 bytes | `41 4B 47 3A 42 52 41 4E 43 48 2D 53 49 47 3A 76 31 00` | `"AKG:BRANCH-SIG:v1\0"` |

*(A contagem é derivativa; o Hex é autoridade).*

## Sort Keys Notáveis

- `findings` ou `interference_findings` sort key: `CanonicalCBOR(finding)` — sem herança implícita.

## Conformance Cases (C01 - C21)

*(Estrutura abstrata testando a semântica `Spec -> ExpectedDecision`)*

- **C01:** VerificationRecord válido → digest/signature válidos
- **C02:** claim_ref alterado após assinatura → signature invalid
- **C03:** mesmo patch, intent_digest diferente → evidence invalid
- **C04:** author/verifier mesmo principal → REJECTED
- **C05:** environment materialmente diferente → record insufficient
- **C06:** freshness satisfeita → evidence sufficient
- **C07:** freshness falha → record insufficient
- **C08:** footprint COMPLETE/conservative suficiente → composition PASS
- **C09:** footprint PARTIAL → INCONCLUSIVE
- **C10:** observed agreement em production → NEEDS_EXPLICIT_ORDER
- **C11:** observed disagreement → BLOCKING finding
- **C12:** semantic commutation certificate válido → composition PASS
- **C13:** explicit ordering válido → apenas ordem permitida
- **C14:** múltiplos ancestrais maximais → NEEDS_EXPLICIT_ORDER
- **C15:** bootstrap observed agreement → POC_ELIGIBLE + assumption
- **C16:** bootstrap evidence em production → REJECTED
- **C17:** frontier alterado → prior eligibility not inherited
- **C18:** higher-order closure com todos os pares cobertos → composition PASS
- **C19:** par incomparável sem certificado → NEEDS_EXPLICIT_ORDER
- **C20:** CERTIFIED + FALSIFIED independentes, sem regra → DISPUTED (CE-4a)
- **C21:** FALSIFIED com assinatura inválida → descartar evidence inválida; reavaliar.
