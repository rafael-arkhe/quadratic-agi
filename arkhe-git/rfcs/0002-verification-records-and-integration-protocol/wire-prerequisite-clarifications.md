# AKG-RFC-0002 v0.1.3 — Esclarecimentos de Pré-Requisitos de Formato de Rede (Wire)

**Status:** Emenda Normativa Proposta
**Aplica-se a:** AKG-RFC-0002 v0.1.3
**Finalidade:** fechar pré-requisitos semânticos que DEVEM ser fixados antes que o Apêndice B.0.2 defina projeções de formato de rede (*wire projections*).
**Não objetivo:** esta emenda não define serialização, bytes canônicos, ordenação de campos, representação de mapas, vetores dourados nem paridade entre implementações.

O seguinte princípio é normativo:

\[
SemanticDefinition \prec WireProjection
\]

O Apêndice B.0.2 MUST codificar os tipos definidos aqui e MUST NOT alterar, inferir, ampliar ou restringir sua semântica.

---

## 1. `PolicyRef` e vinculação criptográfica de política

**Resolve:** B02-01
**Decisão:** Opção A — preservar a semântica da RFC-0001.

Na RFC-0001, `PolicyRef` permanece:

\[
PolicyRef = \{ policy\_id,\ version \}
\]

O significado e a igualdade de `PolicyRef` MUST NOT ser alterados pela RFC-0002.

Portanto:

\[
PolicyRef_A = PolicyRef_B \iff policy\_id_A = policy\_id_B \land version_A = version_B
\]

A RFC-0002 introduz um conceito distinto:

\[
PolicyDigest = CryptographicIdentity(ResolvedPolicyDocument)
\]

`PolicyDigest` **não** substitui `PolicyRef`.

Para toda verificação, avaliação ou transição de estado protegida relevante para segurança em que uma política é avaliada:

\[
PolicyEvaluation \Rightarrow PolicyRefBound \land PolicyDigestBound
\]

Uma implementação conforme MUST resolver a política referenciada e vincular o artefato exato de política resolvido por meio de `PolicyDigest`.

Se a política obtida por `PolicyRef` não corresponder ao `PolicyDigest` vinculado:

\[
ResolvedPolicyDigest \neq BoundPolicyDigest \Rightarrow REJECT
\]

Nenhuma implementação pode inferir que valores iguais de `PolicyRef` impliquem bytes idênticos de política.

Assim:

\[
PolicyRef \neq PolicyDigest
\]

e:

\[
HumanVersionIdentity \neq CryptographicContentIdentity
\]

**Regra de PoC:** ambos são obrigatórios sempre que a suficiência da política afetar a elegibilidade de integração.

Isso preserva a compatibilidade com a RFC-0001 enquanto elimina a ambiguidade de políticas mutáveis.

**Status:** `NORMATIVELY RESOLVED`.

---

## 2. Tipo semântico `IdentityRef`

**Resolve:** B02-02

`IdentityRef` é um identificador opaco qualificado por esquema:

\[
IdentityRef = ( scheme,\ value )
\]

Ambos os componentes são normativos.

Duas identidades são iguais se, e somente se:

\[
IdentityRef_A = IdentityRef_B \iff scheme_A = scheme_B \land value_A = value_B
\]

O campo `scheme` determina o domínio de interpretação de `value`.

O campo `scheme` MUST NOT ser inferido da forma léxica de `value`.

Portanto:

\[
InferScheme(value) \quad\text{é proibido}
\]

e duas strings `value` idênticas associadas a esquemas distintos representam identidades distintas.

A RFC-0002 não define um registro universal de esquemas de identidade aceitáveis. A política aplicável determina quais esquemas são permitidos em um domínio de autoridade específico.

Regras de normalização pertencem à série B.0.x e MUST NOT alterar a identidade semântica definida pelo próprio esquema.

**Status:** `NORMATIVELY RESOLVED`.

---

## 3. `Finding` e `FindingDisposition`

**Resolve:** B02-05

Um `Finding` representa uma asserção factual produzida por um verificador.

Ele contém os elementos semânticos:

\[
Finding = \{ code, category, subject, evidence, details? \}
\]

Um `Finding` MUST NOT conter severidade autoritativa de política nem disposição de integração.

Em particular:

\[
severity \notin Finding
\]

Um `FindingDisposition` representa o resultado da avaliação de um achado sob uma política específica:

\[
FindingDisposition = \{ finding\_ref, disposition, policy\_binding, rationale? \}
\]

onde:

\[
policy\_binding = (PolicyRef, PolicyDigest)
\]

Uma disposição pode incluir classificações como:

\[
INFO,\ WARNING,\ BLOCKING
\]

mas essas classificações são saídas da política, não fatos emitidos pelo verificador.

Portanto:

\[
Finding \neq FindingDisposition
\]

e:

\[
Observation \neq PolicyDecision
\]

Alterar a política MAY produzir um `FindingDisposition` diferente para o mesmo `Finding` imutável, mas MUST NOT mutar o achado original.

**Status:** `NORMATIVELY RESOLVED`.

---

## 4. `EnvironmentDescriptor`

**Resolve:** B02-06

`EnvironmentDescriptor` é definido semanticamente como:

\[
EnvironmentDescriptor = \{ EnvironmentProfile, Components \}
\]

`EnvironmentProfile` identifica as regras de interpretação aplicáveis ao descritor.

`Components` é um conjunto finito de componentes de ambiente capazes de afetar o resultado da verificação.

Cada componente contém semanticamente:

\[
EnvironmentComponent = \{ kind, identity, artifact\_digest?, configuration\_digest? \}
\]

Exemplos de tipos de componentes MAY incluir runtime, toolchain, sistema operacional, arquitetura, imagem de contêiner, binário do verificador, ambiente de execução confiável (TEE) ou conjunto de dependências.

Esses exemplos não são campos privilegiados no modelo semântico central. A regra é:

\[
ResultRelevantComponent \Rightarrow ComponentBound
\]

Uma implementação MUST NOT omitir uma dependência ambiental conhecida por poder alterar o resultado da verificação.

Se o verificador não puder estabelecer que a descrição do ambiente é suficiente para o método de verificação aplicável:

\[
EnvironmentSufficiencyUnknown \Rightarrow INCONCLUSIVE
\]

Um método de verificação pode declarar-se explicitamente independente de ambiente apenas se essa independência for justificada por um método/perfil reconhecido pela política aplicável.

Portanto:

\[
EnvironmentIndependent \neq EnvironmentUnspecified
\]

e:

\[
UnknownEnvironment \neq IndependentEnvironment
\]

Nenhum campo específico de implementação (`tee_type`, SO, runtime ou equivalente) torna-se universalmente obrigatório por esta emenda.

**Status:** `NORMATIVELY RESOLVED`.

---

## 5. `StrongStateCommutationEvidence` — Perfil PoC

**Resolve:** B02-08

Para a PoC, `StrongStateCommutationEvidence` representa exatamente uma proposição:

\[
ExactCanonicalStateEquality
\]

para duas intenções sobre o domínio admissível de estados-prefixo aplicável.

Semanticamente:

\[
StrongStateCommutes(A,B,D) \iff \forall s\in D: B(A(s)) = A(B(s))
\]

onde a igualdade é avaliada sob o `CanonicalExecutionStateProfile` aplicável.

O objeto de evidência vincula:

\[
StrongStateCommutationEvidence = \{ subject_a, subject_b, state\_profile, preconditions?, proof \}
\]

A identidade do verificador, método de verificação, vinculação de política, contexto de avaliação e classificação de resultado pertencem ao `VerificationRecord` envolvente; eles MUST NOT ser duplicados como campos autoritativos dentro deste payload de evidência.

Portanto:

\[
Evidence.verifier \quad\text{é indefinido}
\]

e a autoridade é herdada exclusivamente pelo registro de verificação envolvente.

Para a PoC:

\[
equivalence = ExactCanonicalStateEquality
\]

Relações de equivalência alternativas, equivalência observacional, congruência baseada em `Obs_p` ou equivalências definidas pelo usuário ficam fora do perfil PoC e exigem versão futura do protocolo.

Se não existir um perfil válido de estado canônico de execução:

\[
NoCanonicalStateProfile \Rightarrow StrongStateCommutationUnavailable
\]

**Status:** `NORMATIVELY RESOLVED`.

---

## 6. `AKG-SIG-ED25519-v1`

**Resolve:** B02-11

O único perfil de assinatura em produção permitido pela PoC é:

\[
\boxed{ AKG\text{-}SIG\text{-}ED25519\text{-}v1 }
\]

A mensagem assinada é exatamente:

\[
Message = SignatureDomain \parallel ObjectDigest
\]

Não há pré-hash adicional na camada de aplicação.

O perfil utiliza Ed25519 com:

\[
PublicKeyLength = 32\ bytes
\]

e:

\[
SignatureLength = 64\ bytes
\]

A operação de assinatura é:

\[
signature = Ed25519.Sign( privateKey, SignatureDomain \parallel ObjectDigest )
\]

A verificação é:

\[
Ed25519.Verify( publicKey, SignatureDomain \parallel ObjectDigest, signature )
\]

Qualquer perfil de assinatura desconhecido na PoC:

\[
UnknownSignatureProfile \Rightarrow REJECT
\]

Chave pública ou assinatura com comprimento malformado:

\[
MalformedSignatureMaterial \Rightarrow REJECT
\]

ML-DSA, assinaturas híbridas, perfis baseados em COSE, variantes com pré-hash ou perfis criptográficos alternativos ficam fora da PoC e exigem perfis versionados explícitos.

Esta emenda MUST NOT modificar nenhuma sequência de bytes de domínio de assinatura já congelada. Em particular:

\[
DomainAssess \neq DomainAssessment
\]

e a normalização editorial de separadores de domínio é proibida.

**Status:** `NORMATIVELY RESOLVED`.

---

## 7. `BranchAttestation` é externo e opcional

**Resolve:** B02-12

`BranchIntegrationState` possui um núcleo semântico não assinado:

\[
BranchCore
\]

Sua identidade criptográfica é:

\[
BranchDigest = Digest(BranchCore)
\]

Um atestado de branch, quando utilizado, é um objeto distinto:

\[
BranchAttestation = \{ branch\_digest, signer, signature \}
\]

A assinatura autentica o `BranchDigest` já derivado de acordo com o perfil de assinatura aplicável.

A presença, ausência, substituição ou multiplicidade de atestados MUST NOT alterar:

\[
BranchDigest
\]

Portanto:

\[
Digest(BranchCore) = Digest(BranchCore + 0\ attestations) = Digest(BranchCore + n\ attestations)
\]

Conceitualmente, atestados são externos à pré-imagem do digest.

`BranchAttestation` é opcional, a menos que a política aplicável exija um.

Se a política exigir atestado de branch e nenhum atestado satisfatório existir:

\[
RequiredBranchAttestationMissing \Rightarrow NotEligible
\]

O signatário de um atestado de branch MUST NOT adquirir autoridade adicional de integração apenas por assinar o estado do branch. Assim:

\[
AttestationAuthority \neq IntegrationAuthority
\]

salvo quando a política conceder explicitamente ambos os papéis.

**Status:** `NORMATIVELY RESOLVED`.
