# RFC-ARKHE-E5-IFOLD-0002
## Interfold E3 Evidence Producer — Research Specification v0.2

**Status:** Research Note
**Maturity:** Experimental
**Implementation status:** NOT SCHEDULED
**Arkhe roadmap:** E5 — Compute Evidence
**Normative language:** MUST, MUST NOT, SHOULD, SHOULD NOT, MAY
**Supersedes:** research draft v0.1

---

## 1. Purpose

`InterfoldE3EvidenceProducer` defines how Arkhe could, in a future E5 implementation, ingest evidence from an Interfold E3 without making Interfold part of P0 or treating the network as an authoritative trust root.

The producer converts:

\[
ExternalInterfoldEvidence
\rightarrow
EvidenceBundle
\]

while preserving exact protocol evidence and separating:

\[
ObservedFact
\neq
TrustDecision
\]

The producer MUST NOT modify the Arkhe P0 kernel.

---

## 2. Non-goals

The producer MUST NOT claim that:

- an Interfold E3 is inherently trustworthy;
- mainnet deployment implies security maturity;
- a registered program is automatically trusted;
- an on-chain accepted proof has also been independently verified off-chain;
- distinct Ethereum addresses represent distinct economic actors;
- the current Interfold implementation or governance is immutable;
- RISC Zero and OpenVM evidence have interchangeable identity fields;
- a failed E3 represents a successful execution.

Interfold evidence SHOULD initially carry:

`TrustTier::Experimental`.

---

# 3. Core acceptance rule

An execution MAY be classified as successful evidence only if all policy-required checks succeed.

### IF-E3-001 — E3 identity

The producer MUST bind evidence to a unique tuple containing at least:

`chain_id + interfold_contract + e3_id`.

Mutation of any component MUST invalidate the binding.

### IF-E3-002 — Raw-first preservation

The producer MUST preserve exact externally obtained evidence before semantic normalization.

For every security-relevant raw object:

\[
RawEvidenceDigest = H(ExactBytes)
\]

Re-serialized or normalized representations MUST NOT replace raw evidence.

### IF-E3-003 — Unknown security-critical identity

An unknown verifier, implementation, proof system, program identity, or crypto configuration MUST fail closed whenever the active policy requires that identity to be known.

---

# 4. Chain evidence provenance

This is a new first-class requirement in v0.2.

### IF-CHAIN-001 — RPC provenance

Every chain-derived fact MUST record how it was obtained.

Minimum metadata:

| Field | Type | Purpose |
|---|---|---|
| `rpc_evidence_mode` | enum | trust model used for chain reads |
| `observed_block_number` | u64 | block queried |
| `observed_block_hash` | bytes32 | canonical block reference |
| `finality_status` | enum | observed/finalized/etc. |
| `rpc_sources` | list | providers consulted, if applicable |

### IF-CHAIN-002 — Evidence modes

A policy MUST explicitly choose one chain verification profile, such as:

`SingleRPC`
`RPCQuorum`
`StateProofAnchored`
`LightClientVerified`

The RFC does **not** mandate one today.

### IF-CHAIN-003 — Historical state

If verification requires contract state at an historical block, the producer MUST either obtain an authenticated historical state result or declare that the evidence depends on an archive-capable RPC provider.

It MUST NOT silently substitute current state for historical state.

### IF-CHAIN-004 — State proof profile

If the selected policy uses Ethereum state proofs, security-relevant state MUST be checked against the corresponding authenticated block state root.

A forged RPC response inconsistent with the trusted finalized header MUST fail.

---

# 5. Ethereum finality

### IF-FIN-001

The producer MUST distinguish:

`Observed`

from:

`Finalized`.

### IF-FIN-002

Insufficient finality SHOULD normally produce:

`PendingFinality`

rather than evidence invalidity.

### IF-FIN-003

The applied finality rule MUST be recorded through `PolicyRef`.

No fixed number of confirmations is normative in this research RFC.

---

# 6. Dual verifier model

This is the largest correction from v0.1.

There are two distinct verification identities.

## 6.1 Protocol verifier

The protocol-level ciphertext verifier associated with the E3.

### IF-VER-001

The producer MUST record the protocol verifier identity bound to the E3 at request time.

Required data SHOULD include:

- verifier address;
- code hash or implementation identity;
- proof-system discriminator;
- configuration block;
- verifier-specific identity fields.

### IF-VER-002

A later global protocol-verifier change MUST NOT by itself invalidate an existing E3 whose historical binding remains valid.

Formally:

\[
GlobalVerifierChanged
\land
E3HistoricalBindingPreserved
\Rightarrow
NotInvalidByChangeAlone
\]

---

## 6.2 Program receipt verifier

The E3 program can have its own receipt/proof verifier.

### IF-VER-003

The producer MUST independently record the program-level verifier identity.

### IF-VER-004

For an accepted ciphertext output, the relevant identity is the program verifier effective **at the block at which that output was accepted**, not merely its current identity.

### IF-VER-005

A program verifier changed after successful acceptance MUST NOT retroactively invalidate that accepted output.

### IF-VER-006

If the evidence claims a verifier identity different from the identity actually effective for that program at acceptance time, verification MUST fail.

---

# 7. Proof-system discrimination

### IF-PROOF-001

`ProofSystem` MUST be an explicitly discriminated union.

Conceptually:

```text
ProofSystem =
    RiscZero {
        verifier,
        image_id,
        receipt_or_seal_ref
    }
  | OpenVM {
        verifier,
        image_id,
        exe_commit,
        vm_commit,
        receipt_or_seal_ref
    }
  | Unknown {
        identifier
    }
```

### IF-PROOF-002

OpenVM-only fields MUST NOT be required from RISC Zero evidence.

### IF-PROOF-003

RISC Zero evidence MUST NOT be interpreted through the OpenVM verification profile.

### IF-PROOF-004

Unknown proof systems MUST fail under policies requiring independently recognized execution evidence.

---

# 8. Verification strength

On-chain acceptance and independent proof verification are different facts.

### IF-PROOF-005

The producer MUST report a verification mode.

At minimum:

`ChainAccepted`

or

`IndependentlyVerified`.

### IF-PROOF-006

`ChainAccepted` means only that the relevant on-chain path accepted the proof/output under its then-current implementation and state.

It MUST NOT be represented as independently cryptographically re-verified.

### IF-PROOF-007

`IndependentlyVerified` MAY only be emitted when Arkhe or an approved verifier has actually re-run the corresponding proof verification independently.

The policy MUST declare which mode is sufficient.

---

# 9. Program identity and adapters

A generic Interfold adapter is insufficient for program semantics.

### IF-PROG-001

The producer MUST identify the exact E3 program contract.

### IF-PROG-002

Program registration and Arkhe trust approval MUST be separate facts:

\[
RegisteredProgram
\nRightarrow
ArkheTrustedProgram
\]

### IF-PROG-003

Every program whose semantic state is interpreted by Arkhe SHOULD have a versioned Arkhe program adapter.

Example concept:

`InterfoldProgramAdapter::CRISP_vX`

### IF-PROG-004

A program adapter MUST be bound to an allowlisted combination such as:

`chain + program address + code hash + adapter version`.

Ad-hoc runtime inspection MUST NOT substitute for that binding in a production trust profile.

---

# 10. Input-root binding

This becomes a mandatory program-semantic invariant.

### IF-ROOT-001

Where an execution claim depends upon specific submitted inputs, the producer MUST bind:

- the input root committed in execution/proof evidence;
- the canonical input-tree root maintained by the program.

### IF-ROOT-002

The generic Interfold protocol verifier's acceptance MUST NOT be interpreted as proof that this program-level root comparison occurred.

### IF-ROOT-003

A program MAY satisfy input-root binding only if its Arkhe program adapter is allowlisted as enforcing the required comparison.

### IF-ROOT-004

If the relevant program does not objectively enforce the required root binding:

`VerificationDecision = Reject`

for profiles asserting provenance of the computation.

### IF-ROOT-005

Because generic Interfold events may not reconstruct all submitted inputs, the producer MUST NOT claim input reconstruction unless the program-specific adapter has evidence sufficient to do so.

---

# 11. Committee, roster and aggregator

These are separate concepts.

### IF-COM-001

The producer MUST preserve the committee size and identities.

### IF-COM-002

The producer MUST separately preserve the DKG roster size and identities.

### IF-COM-003

Threshold MUST be interpreted relative to the roster defined by that deployment/profile, not automatically against total committee size.

### IF-COM-004

The producer MUST NOT state “10 of 19” when the relevant decryption structure is a roster of 14 requiring 10 shares.

Observed profile metadata may be represented as:

`committee_n = 19`
`roster_h = 14`
`threshold_required = 10`

but these values MUST be versioned observations, not timeless Arkhe constants.

### IF-COM-005

The active aggregator responsible for forming/selecting the roster MUST be recorded when recoverable.

### IF-COM-006

Signed readiness reports used in roster formation SHOULD be preserved or referenced as raw evidence where available.

### IF-COM-007

The resulting roster MUST be bound to the E3.

Mutation of roster membership MUST invalidate corresponding evidence.

---

# 12. Sortition and randomness

### IF-SORT-001

The producer MUST record the actual randomness-provider identity for the relevant deployment.

### IF-SORT-002

Arkhe MUST NOT globally infer:

`InterfoldRandomness = ChainlinkVRF`.

### IF-SORT-003

If a deployment is proven to use Chainlink VRF, that fact MAY be normalized as:

`RandomnessProvider::ChainlinkVRF`.

### IF-SORT-004

For deployments where the provider cannot be established, the fact MUST remain `Unknown`.

Policy determines acceptance.

---

# 13. Raw protocol state machine

Arkhe must preserve protocol state, not invent one.

### IF-STATE-001

The raw Interfold E3 state MUST preserve the protocol enum numeric value.

The currently observed vocabulary may include:

`None`
`Requested`
`CommitteeFinalized`
`KeyPublished`
`CiphertextReady`
`Complete`
`Failed`

but the numeric mapping MUST be bound to the implementation ABI/version from which it was interpreted.

### IF-STATE-002

The producer MUST preserve raw `FailureReason` numeric values.

### IF-STATE-003

Human-readable Arkhe lifecycle labels MAY be derived separately.

For example:

```text
ArkheDerivedPhase::WaitingForInputs
ArkheDerivedPhase::Computing
```

but MUST NOT be presented as native Interfold states.

### IF-STATE-004

Unknown enum values MUST remain representable as unknown raw values and MUST NOT be silently assigned known semantics.

---

# 14. Failure evidence

### IF-FAIL-001

`Failed` E3s MUST NOT produce successful execution evidence.

### IF-FAIL-002

Failed E3s MAY produce `FailureEvidence`.

### IF-FAIL-003

Failure evidence MUST retain:

- raw failure code;
- protocol version/ABI;
- failure block;
- relevant transaction/event;
- derived human-readable interpretation, if known.

---

# 15. Proxy and implementation identity

### IF-IMPL-001

The producer SHOULD record implementation identity at:

1. request;
2. ciphertext acceptance;
3. plaintext/decryption publication.

### IF-IMPL-002

Implementation changes MUST be recorded as findings.

### IF-IMPL-003

If an implementation observed at a security-critical phase is outside the active allowlist:

`PolicyDecision = Reject`.

### IF-IMPL-004

A mere implementation change MUST NOT have universally hard-coded semantics; the active policy decides whether that transition is accepted.

---

# 16. Mock-verifier policy

Allowlisting is primary.

### IF-MOCK-001

Production-like policies MUST maintain explicit accepted verifier identities.

These MAY bind:

`address + code hash + proof-system identity + image ID`.

### IF-MOCK-002

Known mock identities MUST also be denied as defense-in-depth.

### IF-MOCK-003

A release manifest claiming `mocks=false` MUST NOT override contradictory on-chain verifier identity.

### IF-MOCK-004

A verifier with unknown code/identity MUST NOT become trusted merely because it is not on the mock denylist.

Therefore:

\[
Allowlist
>
Denylist
\]

for trust establishment.

---

# 17. Verification result model

v0.1's single enum is replaced with orthogonal dimensions.

Conceptually:

```text
VerificationAssessment {
    protocol_validity,
    finality,
    policy_status,
    independent_verification,
    findings[]
}
```

Possible dimensions:

### Protocol validity

`Valid`
`Invalid`
`Unknown`

### Finality

`Finalized`
`Pending`
`Reorged`
`Unknown`

### Policy

`Allowed`
`Rejected`
`Unsupported`

### Proof verification

`ChainAccepted`
`IndependentlyVerified`
`NotPerformed`

### Findings

Multiple findings MAY coexist:

- `MockVerifier`
- `InputRootMismatch`
- `ProgramNotAllowed`
- `InsufficientFinality`
- `UnknownProofSystem`
- `ImplementationChanged`
- `VerifierIdentityMismatch`
- etc.

### IF-RESULT-001

The final decision MUST be deterministically derived from these dimensions under a versioned `PolicyRef`.

---

# 18. Field model

A future implementation SHOULD use a schema broadly equivalent to:

| Group | Representative fields | Source |
|---|---|---|
| E3 identity | chain ID, contract, E3 ID | chain |
| block context | request/accept/final blocks | chain |
| implementation | proxy + implementation identity | historical state |
| protocol verifier | address, code hash, config | E3 state |
| program verifier | effective verifier at acceptance | program historical state |
| proof system | RISC0/OpenVM/... | verifier/program |
| program | address, code hash, registration | chain/program registry |
| input binding | proof input root, program tree root | proof + program state |
| committee | identities/hash | protocol |
| roster | identities/hash | protocol |
| aggregator | identity/readiness evidence | roster formation |
| randomness | provider + seed/reference | sortition |
| DKG | proofs/anchors/config IDs | protocol |
| compute | ciphertext output/proof | compute publication |
| decryption | plaintext output/proof | protocol |
| DA | availability reference/result | DA subsystem |
| economics | bond/fee/collateral parameters | deployment state |
| state | raw E3 enum + failure reason | protocol |
| RPC provenance | source/profile/proofs | verifier infrastructure |

---

# 19. Test environments

The corpus MUST distinguish three categories.

### A. Real-chain fixtures

Captured from actual deployments.

These MAY establish real historical evidence.

### B. Deterministic local fork fixtures

Required for mutations involving historical contract state, verifier changes, implementation upgrades and forged chain observations.

### C. Synthetic byte-level fixtures

Suitable for parser/hash/proof-envelope mutation tests only.

### IF-TEST-001

Synthetic or mock-verifier fixtures MUST NOT be labeled `VerifiedProductionEvidence`.

---

# 20. Required negative vectors

The following become normative minimum cases:

| ID | Mutation | Required result |
|---|---|---|
| TV-001 | wrong `chain_id` | Reject |
| TV-002 | wrong E3 ID | Reject |
| TV-003 | wrong Interfold contract | Reject |
| TV-004 | protocol verifier mismatch | Reject |
| TV-005 | known mock protocol verifier | Reject |
| TV-006 | unknown protocol verifier under strict policy | Reject |
| TV-007 | program verifier mismatch at acceptance block | Reject |
| TV-008 | program verifier changed **after** acceptance | Accept if historical binding valid |
| TV-009 | protocol global verifier changed after request | Accept if E3 binding valid |
| TV-010 | wrong proof-system discriminator | Reject |
| TV-011 | wrong RISC0 image ID | Reject |
| TV-012 | wrong OpenVM identity commitments | Reject |
| TV-013 | proof input root mismatch | Reject |
| TV-014 | on-chain program input root mismatch | Reject |
| TV-015 | program lacks allowlisted root-binding behavior | Reject |
| TV-016 | wrong committee | Reject |
| TV-017 | wrong DKG roster | Reject |
| TV-018 | wrong threshold metadata | Reject |
| TV-019 | wrong aggregator/roster evidence | Reject/PolicyFailure |
| TV-020 | E3 Failed presented as success | Reject |
| TV-021 | failed E3 represented as FailureEvidence | Accept as failure evidence |
| TV-022 | insufficient finality | PendingFinality |
| TV-023 | finalized-chain RPC response forged | Reject under authenticated-chain profile |
| TV-024 | implementation outside allowlist | Reject |
| TV-025 | manifest says non-mock while chain shows mock | Reject |
| TV-026 | historical state replaced with current state | Reject |
| TV-027 | raw evidence changed after normalization | Reject |
| TV-028 | proof accepted on-chain but not independently reverified | `ChainAccepted`, never `IndependentlyVerified` |

---

# 21. Positive vectors

Minimum positive corpus:

`PV-001` — historically valid E3 under recognized RISC Zero deployment.

`PV-002` — future recognized OpenVM E3.

`PV-003` — protocol verifier globally changed after request while E3-bound verifier remained valid.

`PV-004` — program verifier changed after already accepted output.

`PV-005` — otherwise valid evidence awaiting finality.

`PV-006` — failed E3 represented correctly as failure evidence.

`PV-007` — same evidence independently reverified, promoting only its proof-verification dimension from `ChainAccepted` to `IndependentlyVerified`.

---

# 22. Requirements-to-vector traceability

A normative RFC should eventually ship a machine-readable matrix, for example:

| Requirement | Positive | Negative |
|---|---|---|
| IF-VER-001 | PV-001 | TV-004 |
| IF-VER-004 | PV-004 | TV-007 |
| IF-PROOF-005 | PV-001 | TV-028 |
| IF-ROOT-001 | PV-001 | TV-013, TV-014 |
| IF-COM-002 | PV-001 | TV-017 |
| IF-FIN-002 | PV-005 | TV-022 |
| IF-MOCK-001 | PV-001 | TV-005 |
| IF-CHAIN-004 | — | TV-023 |
| IF-FAIL-002 | PV-006 | TV-020 |

A future implementation SHOULD fail CI if a normative MUST lacks corresponding coverage.

---

# 23. Producer identity

The adapter itself MUST be version-bound.

Conceptually:

```text
ProducerContract {
    producer_kind,
    producer_version,
    supported_deployments,
    supported_program_adapters,
    supported_proof_systems,
    chain_evidence_profile,
    trust_policy_version
}
```

### IF-PRODUCER-001

Historical evidence MUST be evaluated under an explicit producer and policy version.

A later Arkhe release MUST NOT silently reinterpret old evidence.

---

# 24. Mainnet observations are not protocol constants

Any observed values such as:

- committee minimum;
- roster size;
- threshold;
- FOLD bond;
- sUSDS collateral;
- fee token;
- verifier implementation;
- registered program set;

MUST carry observational context such as:

`network + block_number/hash + deployment/version`.

They MUST NOT become permanent constants of the generic producer.

---

# 25. Trust classification

Initial proposed classification:

```text
ProducerKind: InterfoldE3
ProducerMaturity: Research
SourceTrustTier: Experimental
ImplementationStatus: NotImplemented
ProductDependency: None
```

Promotion MUST be a separate policy decision.

---

# 26. Security gate for a future implementation

A future implementation would need at least:

\[
RawEvidenceBinding
\]

\[
ChainEvidenceAuthentication
\]

\[
HistoricalStateVerification
\]

\[
DualVerifierBinding
\]

\[
ProofSystemDiscrimination
\]

\[
ProgramAdapterBinding
\]

\[
InputRootBinding
\]

\[
CommitteeAndRosterBinding
\]

\[
FinalityVerification
\]

\[
FailureStateHandling
\]

\[
NegativeVectorsPass
\]

\[
CrossImplementationParity
\]

before the producer itself could be considered ready.

Even then:

\[
ProducerReady
\nRightarrow
SourceProductionTrusted
\]

---

# 27. Disposition

I agree with the strongest recommendation in your audit:

> **Archive this RFC; do not implement it now.**

Its value today is to prevent future rediscovery and to ensure that if Interfold becomes commercially or technically relevant, Arkhe already has a precise map of the trust boundary.

It should not enter the critical path of:

\[
P0
\rightarrow
MMR
\rightarrow
AuthorizationProof
\rightarrow
EvidenceBundle
\rightarrow
C2PA
\]

Nor should the Arkhe marketing proposition expand today to “prove how it was processed.”

The immediate product story should remain:

\[
\boxed{
Origin
\rightarrow
Evidence
\rightarrow
PortableProof
}
\]

while Interfold remains an **E5 research candidate**, not a dependency or headline capability.

This v0.2 is substantially stronger than v0.1 because it no longer treats “Interfold verification” as one monolithic truth. It explicitly models the trust chain:

\[
ChainObservation
\rightarrow
HistoricalImplementation
\rightarrow
ProtocolVerifier
\rightarrow
ProgramVerifier
\rightarrow
ProgramSemantics
\rightarrow
InputBinding
\rightarrow
ExecutionProof
\rightarrow
Finality
\rightarrow
ArkhePolicyDecision
\]

That is the level at which an Arkhe evidence producer should eventually operate.
