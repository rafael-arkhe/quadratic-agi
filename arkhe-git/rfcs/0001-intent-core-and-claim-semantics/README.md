# AKG-RFC-0001 — Intent Core and Claim Semantics

**Versão:** 0.1.2 (Hardening Normativo)
**Data:** 2026-10-15
**Status:** FROZEN FOR PoC
**Substitui:** AKG-RFC-0001 v0.1.1 (integralmente)
**Obsoletada por:** versão futura
**Bloqueia:** AKG-RFC-0002 (Verification Records e Protocolo de Integração)

---

## 0. Resumo e posicionamento

Esta RFC congela o objeto fundamental do arkhe-git: o IntentContract, seu núcleo imutável (IntentCore), o modelo comum de Obligations, a gramática de Claims, a álgebra de efeitos, o modelo de interferência e o algoritmo operacional de re-verificação dirigida.

Posicionamento (normativo): sistemas anteriores e contemporâneos já exploraram integração condicionada a evidência e mudanças que carregam evidência. A contribuição do arkhe-git não é o portão de evidência — é a composicionalidade semântica explícita: intents carregam obligations e claims com efeito declarado e classe de interferência, de modo que o integrador decide quando re-verificar, contra qual composição e em que ordem — e falha fechado na ausência dessa informação. Afirmativas comparativas específicas sobre sistemas externos são não normativas e mantidas fora desta RFC.

Tese central:

> Autor declara. Verificador atesta. Integrador decide (política executa).

---

## 1. Terminologia

DEVE (MUST), NÃO DEVE (MUST NOT), DEVERIA (SHOULD), NÃO DEVERIA (SHOULD NOT) e PODE (MAY) são interpretadas como no BCP 14 (RFC 2119/8174).

---

## 2. Papéis e separação de deveres

| Papel | Ação | Produz | NUNCA faz |
| :--- | :--- | :--- | :--- |
| Autor | declara | IntentCore assinado | verificar o próprio intent |
| Verificador | atesta | VerificationRecord (RFC-0002) | alterar o IntentCore |
| Integrador | decide | decisão derivada de política | ser principal autoral ou verificador dos intents sob avaliação |

*   **AX-ROLE-1:** o `principal` de um VerificationRecord DEVE ser distinto do `principal` do IntentCore que ele referencia.
*   **AX-ROLE-2:** o Integrador DEVERIA ser política executável (código), não identidade autoral. Se for agente, seu `principal` DEVE ser distinto de todo autor e verificador envolvido.
*   **AX-ROLE-3 (MUST):** para a aplicação de AX-ROLE-1, duas identidades com o mesmo `principal` DEVEM ser tratadas como pertencentes à mesma autoridade, independentemente de `agent`. Uma policy PODE impor requisitos adicionais de independência, mas NÃO DEVE relaxar a distinção mínima de principal.

---

## 3. Conceitos

**3.1 Propriedade (property)** — objeto nomeado e versionado no registro, definindo conjunto de estados admitidos `S_p` sobre um escopo. Referenciada por `(name, version)` exato. Governança do registro: fora de escopo.

**3.2 Obligation** — condição que precisa ser verdadeira ou demonstrada, com predicado avaliável por máquina (§7).

**3.3 Claim** — declaração do autor sobre o efeito do patch sobre uma propriedade, com estrutura suficiente para o integrador decidir re-verificação sem inspecionar texto (§8).

**3.4 Intent** — `(IntentCore imutável, 0..n VerificationRecords externos)`. O IntentCore NUNCA é modificado pós-assinatura; correções são novos intentes com novos digests.

**3.5 Estado de verificação.** "Verificado" NÃO é propriedade intrínseca do intent. É uma decisão derivada:

```
IntegrationEligible(I, BranchFrontier, VerificationRecords, PolicyVersion)
```

a ser definida operacionalmente na RFC-0002.

---

## 4. Schema do IntentCore

```
intent_core = {
  intent_version  : uint,            ; DEVE iniciar em 1
  objective       : objective,       ; DEVE
  patch           : patch_ref,       ; DEVE — por digest, nunca conteúdo
  claims          : [+ claim],       ; DEVE: ≥ 1 claim
  dependencies    : [* dependency],  ; PODE ser vazio
  context         : context_ref,     ; DEVE — ver 4.1
  author          : authorship,      ; DEVE
  policy_ref      : policy_ref       ; DEVE
}

authorship = {
  principal        : identity,   ; DEVE
  agent            : identity,   ; DEVERIA; nulo para humano sem agente
  authority_domain : name,       ; DEVE
  signature        : signature   ; DEVE cobrir intent_digest (§12.2)
}

patch_ref   = { content_digest : digest, encoding : name }
context_ref = { context_digest : digest }   ; conteúdo fora de banda
policy_ref  = { policy_id : name, version : uint }
```

**4.1 Context (MUST).** Todo IntentCore DEVE possuir `context_ref`. Isso não exige publicidade do conteúdo da sessão: o conteúdo PODE permanecer privado, cifrado, com controle de acesso ou retido fora de banda. O que é normativo é a ligação imutável `intent → context_digest`: a sessão não pode ser substituída depois.

*   **AX-CORE-1:** intent sem claim é malformado — rejeitado na validação local.
*   **AX-CORE-2:** o intent referencia o patch por digest; a evidência referencia o `intent_digest`, nunca o conteúdo do patch diretamente.

---

## 5. Semântica do objective e relação com claims

```
objective = {
  human_description   : text,            ; DEVERIA: ergonomia
  acceptance_contract : [+ obligation]   ; DEVE: obrigações verificáveis por máquina
}
```

Linguagem natural NUNCA é semântica normativa.

**5.1 AX-OBJ-1 (cobertura).** Toda obligation do `acceptance_contract` DEVE ser coberta por ao menos uma claim:

```
∀ o ∈ objective.acceptance_contract, ∃ c ∈ claims : Covers(c, o)
UncoveredAcceptanceObligation ⇒ MalformedIntent
```

**5.2 Relação Covers.** `Covers(c, o)` vale se e somente se:

1.  `c.property_ref` é compatível com `o.property_ref` (igualdade de nome e versão nesta RFC);
2.  `c.scope` cobre `o.scope`;
3.  `c.verification_profile` pode produzir a evidence class exigida por `o.verification_profile`;
4.  `c.effect` é semanticamente compatível com o kind de `o`.

**5.3 Cobertura ≠ verificação.** `AcceptanceSatisfied(I)` (AX-OBJ-1) significa apenas que o intent é verificável em princípio. Não significa que foi verificado.

**5.4 Não-duplicidade.** `objective` declara o que precisa ser verdadeiro; `claims` declaram como o patch afirma satisfazer ou preservar essas obrigações. São objetos distintos.

---

## 6. Dependências

```
dependency = { kind : enum, target : intent_digest, rationale : text? }
kind ∈ { structural, semantic, verification }
```

| Tipo | Significado |
| :--- | :--- |
| `structural` | meu patch pressupõe este intent presente no estado de integração |
| `semantic` | minha prova/contrato assume propriedade introduzida por este intent |
| `verification` | minha evidência reutiliza um VerificationRecord deste intent |

*   **AX-DEP-1:** dependências `semantic` NÃO DEVEM formar ciclos. Ciclo ⇒ intent malformado.
*   **AX-DEP-2 (suficiência ≠ validade histórica).** VerificationRecords NUNCA são apagados nem "invalidados" historicamente: continuam verdadeiros sobre o que verificaram no momento. O que muda é sua suficiência atual para integração. Se uma dependência `semantic` desaparece, intents dependentes entram em `RequiresReverification`.

---

## 7. Obligations — modelo comum e os sete kinds

**7.1 Cabeçalho comum**

```
obligation = {
  obligation_id        : id,            ; DEVE: estável dentro do intent/property
  kind                 : kind,          ; DEVE
  property_ref         : {name,version}; DEVE
  scope                : scope_expr,    ; DEVE
  subject              : entity,        ; DEVE: entidade observada
  predicate            : expr,          ; DEVE: machine-evaluable
  parameters           : any,           ; PODE: específicos do kind
  severity             : enum,          ; DEVE: informational | required | critical
  verification_profile : profile        ; DEVE
}
```

**AX-OBL-1:** uma obligation cujo `predicate` não possa ser avaliado pelo `verification_profile` declarado é malformada. Regra fundamental: `Obligation ⇒ MachineEvaluablePredicate`.

**7.2 kind = precondition**
Condição verdadeira na entrada ANTES da aplicação. `PreconditionFalse ⇒ PatchNotApplicable`. Parâmetros: `state_selector`, `predicate`, `required_before`.

**7.3 kind = postcondition**
Condição verdadeira APÓS aplicação em estados válidos. Parâmetros: `predicate`, `result_selector`, `quantification`, `expected_relation`.

**7.4 kind = invariant_preservation**
Conformidade preservada. O patch não quebra a propriedade. Parâmetros: `invariant_ref`, `state_domain`, `preservation_mode`, `assumptions?`.
`preservation_mode ∈ { total }`. `total := ∀ execução e admitida pelas preconditions de P, se s ∈ S_p antes de e, então s' ∈ S_p depois de e.`

**7.5 kind = resource_bound**
Recurso não excede limite. NUNCA significa apenas "não piorou".
**AX-OBL-3:** Omitir `workload_ref` torna malformado. Parâmetros: `resource`, `metric`, `limit`, `unit`, `workload_ref`, `aggregation`, `comparison`.

**7.6 kind = api_shape**
Preservação de interface observável. Parâmetros: `interface_kind`, `interface_id`, `shape_digest`, `compatibility_mode`.

**7.7 kind = type_constraint**
Valores pertencem a um tipo/conjunto. Parâmetros: `target`, `type_ref`, `constraint`, `representation_profile`.

**7.8 kind = security_policy**
Decisão executável de policy.
`Projection := { projection_id, version, inputs, transform }`.
**AX-OBL-4:** DEVE referenciar `Projection` explícita; `inputs` não podem ser implícitos. DEVE ter identidade criptográfica.

---

## 8. Claims — gramática e relação com obligations

**8.1 Schema**

```
claim = {
  claim_id             : id,                 ; DEVE
  property_ref         : {name, version},    ; DEVE: versão exata registrada
  scope                : scope_expr,         ; DEVE
  effect               : effect,             ; DEVE: §9
  preconditions        : [* obligation],     ; PODE
  postconditions       : [* obligation],     ; DEVE se effect ∈ {strengthens, introduces}
  verification_profile : profile,            ; DEVE
  interference_class   : iclass,             ; DEVE: declarada (hint)
  evidence_requirements: evreq,              ; DEVE
  policy_ref           : policy_ref          ; DEVE
}
iclass := SAFE | TARGETED | REJECT | UNKNOWN
```

**8.4 Obligations × effects — compatibilidade semântica**

| effect | kinds compatíveis |
| :--- | :--- |
| `preserves` | `invariant_preservation`, `resource_bound`, `api_shape`, `security_policy` |
| `strengthens`| `postcondition`, `security_policy`, `resource_bound`, `type_constraint` |
| `weakens` | (nenhum acceptance kind) |
| `introduces` | `postcondition`, `api_shape`, `type_constraint` |
| `removes` | qualquer kind cuja property_ref seja compatível com a propriedade removida, com compatibility_mode declarado |

---

## 9. Álgebra de efeitos

| Efeito | Definição |
| :--- | :--- |
| `preserves` | antes ⊆ S_p ⇒ depois ⊆ S_p |
| `strengthens` | depois ⊆ S_p′, S_p′ ⊂ S_p |
| `weakens` | permite estado antes proibido |
| `introduces` | cria propriedade nova no escopo |
| `removes` | elimina/depreca a propriedade |

Comutação sintática ≠ comutação semântica.

---

## 10. Interferência e matriz de conflitos

**10.1 Interferência e Algoritmo Congelado**

```
ComputedInterferenceLevel(A, B):
  if ScopeOverlap(A.scope, B.scope) = ∅:
      return SAFE
  if A.property_ref = B.property_ref:          ; igualdade nome ∧ versão
      return Matrix(A.effect, B.effect)
  return TARGETED
```

**10.2 Matriz (mesmo scope overlap e property)**

| A ↓ · B → | `preserves` | `strengthens` | `weakens` | `introduces` | `removes` |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `preserves` | SAFE | TARGETED | REJECT | TARGETED | REJECT |
| `strengthens` | TARGETED | TARGETED | REJECT | TARGETED | REJECT |
| `weakens` | REJECT | REJECT | REJECT | REJECT | REJECT |
| `introduces`| TARGETED | TARGETED | REJECT | REJECT | TARGETED |
| `removes` | REJECT | REJECT | REJECT | TARGETED | REJECT |

**10.3 Níveis de Ação**
SAFE = sem re-verificação adicional. TARGETED = re-verificação dirigida. REJECT/UNKNOWN = disputa.

**10.5 Consistência**
`DeclaredInterferenceHint` é o declarado pelo autor (conservador). `ComputedInterferenceLevel` é o efetivo.
**AX-IC-1 (v0.1.2):** O nível efetivo é SEMPRE o computado. O hint não é decisão.
**AX-IC-2:** Autor NÃO PODE declarar hint mais permissivo que a matriz.

---

## 11. TARGETED — algoritmo operacional

**11.1 Ancestry**
`CommonAncestorFrontier(I, B, S)` := o maior frontier F ⊆ S que satisfaz dependências estruturais e semânticas de ambos.

**11.2 TargetedSet**
`TargetedSet(I, B, p) := SemanticClosure( {I.patch, B.patch} ∪ CommonAncestorFrontier(I, B, S), property = p, scope = Intersect(I.scope, B.scope) )`
Não é a união dos dois, é o fecho transitivo restrito.

**11.3 Equivalência**
`SemanticCommutes_p(I, B) := Obs_p(Apply(B, Apply(I, S_base))) = Obs_p(Apply(I, Apply(B, S_base)))`
Apenas quando Obs_p (observáveis definidos) existe na policy.

---

## 12. Canonicalização, digest e assinatura

**12.1 AKG-CBOR-v1**
Status: **DEFINED**. Profile determinístico com mapas ordenados (RFC 8949), sem strings indefinite-length, sem floats (em regras normativas).

**12.2 Digest e Domain Separators**

Os bytes exatos são normativos; a contagem é informativa (14 e 18 bytes):
```
DomainIntent = "AKG:INTENT:v1\0"       (hex 41 4B 47 3A 49 4E 54 45 4E 54 3A 76 31 00)
DomainSign   = "AKG:INTENT-SIG:v1\0"   (hex 41 4B 47 3A 49 4E 54 45 4E 54 2D 53 49 47 3A 76 31 00)
```

`intent_digest = BLAKE3-256( DomainIntent || canonical_cbor(intent_core) )`
`signature     = Sign(author_key, DomainSign || intent_digest )`

---

## 13. Axiomas do sistema

1. Integração ⇒ evidência presente
2. Independência falha ⇒ rejeição
3. TARGETED sem re-verificação ⇒ sem promoção
4. Evidência não vinculada ao digest exato ⇒ rejeição

---

## 14. Estado de branch e rollback

**14.1** O branch é `IntentDAG + ExplicitOrderingEdges + IntegrationFrontier`.
**14.2** Rollback NUNCA é deleção; é `NewCompensatingIntent`.

---

## 15. Política

`PolicyRef → BuiltInPolicyProfile` (ex. akg-baseline-v1) na Fase 1.
