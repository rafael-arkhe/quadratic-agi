# AKG-RFC-0002 v0.1.3 — Wire Prerequisite Clarifications

**Status:** Proposed Normative Amendment
**Applies to:** AKG-RFC-0002 v0.1.3
**Purpose:** close semantic prerequisites that MUST be fixed before Appendix B.0.2 may define wire projections.
**Non-goal:** this amendment does not define serialization, canonical bytes, field ordering, map representation, golden vectors, or cross-implementation parity.

The following principle is normative:

\[
SemanticDefinition \prec WireProjection
\]

Appendix B.0.2 MUST encode the types defined here and MUST NOT alter, infer, broaden, or narrow their semantics.

---

## 1. PolicyRef and cryptographic policy binding

**Resolves:** B02-01
**Decision:** Option A — preserve RFC-0001 semantics.

RFC-0001 `PolicyRef` remains:

\[
PolicyRef = \{ policy\_id,\ version \}
\]

The meaning and equality of `PolicyRef` MUST NOT be changed by RFC-0002.

Therefore:

\[
PolicyRef_A = PolicyRef_B \iff policy\_id_A = policy\_id_B \land version_A = version_B
\]

RFC-0002 introduces a distinct concept:

\[
PolicyDigest = CryptographicIdentity(ResolvedPolicyDocument)
\]

`PolicyDigest` does **not** replace `PolicyRef`.

For every security-relevant verification, assessment, or protected state transition in which a policy is evaluated:

\[
PolicyEvaluation \Rightarrow PolicyRefBound \land PolicyDigestBound
\]

A conforming implementation MUST resolve the referenced policy and bind the exact resolved policy artifact by `PolicyDigest`.

If the policy obtained through `PolicyRef` does not match the bound `PolicyDigest`:

\[
ResolvedPolicyDigest \neq BoundPolicyDigest \Rightarrow REJECT
\]

No implementation may infer that equal `PolicyRef` values imply equal policy bytes.

Thus:

\[
PolicyRef \neq PolicyDigest
\]

and:

\[
HumanVersionIdentity \neq CryptographicContentIdentity
\]

**PoC rule:** both are required wherever policy sufficiency affects integration eligibility.

This preserves RFC-0001 compatibility while eliminating mutable-policy ambiguity.

**Status:** `NORMATIVELY RESOLVED`.

---

## 2. IdentityRef semantic type

**Resolves:** B02-02

`IdentityRef` is an opaque, scheme-qualified identifier:

\[
IdentityRef = ( scheme,\ value )
\]

Both components are normative.

Two identities are equal iff:

\[
IdentityRef_A = IdentityRef_B \iff scheme_A = scheme_B \land value_A = value_B
\]

The `scheme` determines the interpretation domain of `value`.

The `scheme` MUST NOT be inferred from the lexical form of `value`.

Therefore:

\[
InferScheme(value) \quad\text{is forbidden}
\]

and two identical `value` strings associated with different schemes represent different identities.

RFC-0002 does not define a universal registry of acceptable identity schemes. Applicable policy determines which schemes are permitted in a given authority domain.

Normalization rules belong to B.0.x and MUST NOT change semantic identity defined by the scheme itself.

**Status:** `NORMATIVELY RESOLVED`.

---

## 3. Finding and FindingDisposition

**Resolves:** B02-05

A `Finding` represents a factual assertion produced by a verifier.

It contains the semantic elements:

\[
Finding = \{ code, category, subject, evidence, details? \}
\]

A `Finding` MUST NOT contain authoritative policy severity or integration disposition.

In particular:

\[
severity \notin Finding
\]

A `FindingDisposition` represents the result of evaluating a finding under a specific policy:

\[
FindingDisposition = \{ finding\_ref, disposition, policy\_binding, rationale? \}
\]

where:

\[
policy\_binding = (PolicyRef, PolicyDigest)
\]

A disposition may include classifications such as:

\[
INFO,\ WARNING,\ BLOCKING
\]

but these classifications are policy outputs, not verifier-authored facts.

Therefore:

\[
Finding \neq FindingDisposition
\]

and:

\[
Observation \neq PolicyDecision
\]

Changing policy MAY yield a different `FindingDisposition` for the same immutable `Finding`.

It MUST NOT mutate the original finding.

**Status:** `NORMATIVELY RESOLVED`.

---

## 4. EnvironmentDescriptor

**Resolves:** B02-06

`EnvironmentDescriptor` is defined semantically as:

\[
EnvironmentDescriptor = \{ EnvironmentProfile, Components \}
\]

`EnvironmentProfile` identifies the interpretation rules applicable to the descriptor.

`Components` is a finite set of environment components capable of affecting the verification result.

Each component semantically contains:

\[
EnvironmentComponent = \{ kind, identity, artifact\_digest?, configuration\_digest? \}
\]

Examples of component kinds MAY include runtime, toolchain, operating system, architecture, container image, verifier binary, trusted execution environment, or dependency set.

These examples are not privileged fields in the core semantic model.

The rule is instead:

\[
ResultRelevantComponent \Rightarrow ComponentBound
\]

An implementation MUST NOT omit an environmental dependency known to be capable of changing the verification outcome.

If the verifier cannot establish that the environment description is sufficient for the applicable verification method:

\[
EnvironmentSufficiencyUnknown \Rightarrow INCONCLUSIVE
\]

A verification method may explicitly declare itself environment-independent only if that independence is justified by a method/profile recognized by the applicable policy.

Therefore:

\[
EnvironmentIndependent \neq EnvironmentUnspecified
\]

and:

\[
UnknownEnvironment \neq IndependentEnvironment
\]

No named `tee_type`, OS field, runtime field, or other implementation-specific field is made universally mandatory by this amendment.

**Status:** `NORMATIVELY RESOLVED`.

---

## 5. StrongStateCommutationEvidence — PoC profile

**Resolves:** B02-08

For the PoC, `StrongStateCommutationEvidence` represents exactly one proposition:

\[
ExactCanonicalStateEquality
\]

for two intents over the applicable admissible prefix-state domain.

Semantically:

\[
StrongStateCommutes(A,B,D) \iff \forall s\in D: B(A(s)) = A(B(s))
\]

where equality is equality under the applicable `CanonicalExecutionStateProfile`.

The evidence object binds:

\[
StrongStateCommutationEvidence = \{ subject_a, subject_b, state\_profile, preconditions?, proof \}
\]

The verifier identity, verification method, policy binding, evaluation context, and result classification belong to the enclosing `VerificationRecord`; they MUST NOT be duplicated as authoritative fields inside this evidence payload.

Therefore:

\[
Evidence.verifier \quad\text{is undefined}
\]

and authority is inherited only through the containing verification record.

For PoC:

\[
equivalence = ExactCanonicalStateEquality
\]

Alternative equivalence relations, observational equivalence, `Obs_p`-based congruence, or user-defined equivalence references are outside the PoC profile and require a later protocol version.

If no valid canonical execution-state profile exists:

\[
NoCanonicalStateProfile \Rightarrow StrongStateCommutationUnavailable
\]

**Status:** `NORMATIVELY RESOLVED`.

---

## 6. AKG-SIG-ED25519-v1

**Resolves:** B02-11

The sole production signature profile permitted by the PoC is:

\[
\boxed{ AKG\text{-}SIG\text{-}ED25519\text{-}v1 }
\]

The signed message is exactly:

\[
Message = SignatureDomain \parallel ObjectDigest
\]

There is no additional application-level prehash.

The profile uses Ed25519 with:

\[
PublicKeyLength = 32\ bytes
\]

and:

\[
SignatureLength = 64\ bytes
\]

The signature operation is:

\[
signature = Ed25519.Sign( privateKey, SignatureDomain \parallel ObjectDigest )
\]

Verification is:

\[
Ed25519.Verify( publicKey, SignatureDomain \parallel ObjectDigest, signature )
\]

Any unknown signature profile in the PoC:

\[
UnknownSignatureProfile \Rightarrow REJECT
\]

Malformed public-key or signature length:

\[
MalformedSignatureMaterial \Rightarrow REJECT
\]

ML-DSA, hybrid signatures, COSE-based signing profiles, prehashed variants, or alternate cryptographic profiles are outside the PoC and require explicit versioned profiles.

This amendment MUST NOT modify any already frozen signature-domain byte string.

In particular:

\[
DomainAssess \neq DomainAssessment
\]

and editorial normalization of domain separators is forbidden.

**Status:** `NORMATIVELY RESOLVED`.

---

## 7. BranchAttestation is external and optional

**Resolves:** B02-12

`BranchIntegrationState` has an unsigned semantic core:

\[
BranchCore
\]

Its cryptographic identity is:

\[
BranchDigest = Digest(BranchCore)
\]

A branch attestation, when used, is a distinct object:

\[
BranchAttestation = \{ branch\_digest, signer, signature \}
\]

The signature authenticates the already-derived `BranchDigest` according to the applicable signature profile.

The presence, absence, replacement, or multiplicity of attestations MUST NOT change:

\[
BranchDigest
\]

Therefore:

\[
Digest(BranchCore) = Digest(BranchCore + 0\ attestations) = Digest(BranchCore + n\ attestations)
\]

conceptually: attestations are external to the digest preimage.

`BranchAttestation` is optional unless the applicable policy requires one.

If policy requires branch attestation and none satisfying the policy exists:

\[
RequiredBranchAttestationMissing \Rightarrow NotEligible
\]

The signer of a branch attestation MUST NOT acquire additional integration authority merely by signing the branch state.

Thus:

\[
AttestationAuthority \neq IntegrationAuthority
\]

unless policy explicitly grants both roles.

**Status:** `NORMATIVELY RESOLVED`.
