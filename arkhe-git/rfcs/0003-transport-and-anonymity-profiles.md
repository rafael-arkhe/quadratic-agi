# AKG-RFC-0003: Transport and Anonymity Profiles

**Versão:** 0.2.0
**Status:** PROPOSAL
**Dependências:** AKG-RFC-0001 v0.1.2; AKG-RFC-0002 v1.0.0; `docs/tor-arkhe.md` v1.1
**Autor:** Arkhe Core

---

## 1. Resumo e Objetivo

Esta RFC formaliza a arquitetura de **perfis de transporte e anonimato** para o ecossistema Arkhe. Em conformidade com a tese fundamental estabelecida em `docs/tor-arkhe.md`:

```text
Tor protege o caminho.
Arkhe prova o evento.
```

O transporte anônimo (como a rede Tor) é tratado como uma camada opcional de mitigação de tráfego e proteção de participantes, e **nunca** como uma raiz de confiança ou substituto de evidência criptográfica.

Esta RFC operacionaliza:
1. Os identificadores de proveniência de provisão: `networkPathId`, `environmentId` e `entityId`.
2. Os schemas canônicos e o binding determinístico byte-exact dos três atestados.
3. A **Matriz de Elegibilidade** (Opção A) aplicada pelo `IntegrationAssessment` para admissão ou rebaixamento de evidência Classe A.
4. Os protocolos de **Descoberta P2P, GossipSub e Gestão de Sessões sob Tor** (Opção B), garantindo conformidade com I-TOR-10 (`dhtParticipant: false`).

---

## 2. Princípios Fundamentais e Invariantes Gerais (I-TAP)

- **I-TAP-01:** Perfis descrevem restrições verificáveis de provisionamento e sandbox, nunca identidade pessoal ou endpoints físicos.
- **I-TAP-02:** O `networkPathId` nunca identifica um circuito individual, relay, endereço IP, hostname ou sessão efêmera.
- **I-TAP-03:** O `environmentId` descreve medições e configurações verificáveis, permitindo conjuntos de anonimato (*anonymity sets*) onde múltiplos nós compartilham a mesma medição.
- **I-TAP-04:** O `entityId` descreve uma autoridade governada ou pool de verificação, preservando a privacidade de operadores individuais.
- **I-TAP-05:** Indisponibilidade de transporte (queda de circuito, timeout SOCKS) não altera o estado lógico de verificação nem degrada o assessment para erro (espelho de I-BIS-07 e I-TOR-06).
- **I-TAP-06:** Metadados temporais estão sujeitos a políticas de domínio (batching, jitter, atraso intencional) e não são anonimizados pelo transporte Tor por si só (I-TOR-07).
- **I-TAP-07:** Nenhuma auditoria governada ou verificação de quórum pode exigir desanonimização de participantes sensíveis.

---

## 3. Taxonomia dos Perfis de Transporte

| Perfil | Descrição | Regras de Conexão | DNS Policy | Elegibilidade Classe A |
|---|---|---|---|---|
| `TOR_ONLY` | Máximo anonimato; comunicação estritamente via Onion Services | Conexão direta PROIBIDA; nós de saída (exit) NEGADOS | `TOR_RESOLVED_ONLY` / Desabilitado | Padrão Ouro |
| `TOR_OPTIONAL` | Tor preferencial com fallback direto regulado | Conexões diretas permitidas conforme política | Resolvido via Tor durante sessão Tor | Condicional (Classe A apenas se operado sob Tor) |
| `DIRECT` | Rede aberta tradicional (TCP/QUIC) | Acesso direto sem anonimização | Padrão do sistema host | Condicional (Exige TEE atestado e firewall estrito) |
| `EXIT_PERMITTED` | Tor com permissão de saída para a internet pública | Conexão de saída via exit nodes autorizada para APIs | Resolvido via Tor | Rebaixado para Classe B por padrão (risco de exit) |
| `AIR_GAPPED` | Sem enlace de rede; dados via sneakernet controlada | Sem conectividade de rede IP | N/A | Exclusivo para operações de raiz/chaves mestras |

---

## 4. Schemas Canônicos e Binding Byte-Exact dos Atestados

Todos os atestados empregam o perfil de serialização determinística **CBOR canônico** (ordenamento lexicográfico estrito de chaves em todos os níveis de profundidade, inteiros para timestamps, ausência de floats, omissão estrita de campos nulos). O identificador do atestado (`attestationId`) é derivado como `CIDv1(BLAKE3(deterministic_cbor(signed_attestation)))`.

### 4.1 NetworkPathAttestation

Atesta as restrições arquiteturais da pilha de rede sob a qual a operação ocorre.

```json
{
  "attestationVersion": 1,
  "attestationId": "cid:network-path-tor-only-v1",
  "profile": "TOR_ONLY",
  "constraints": {
    "allowDirectConnection": false,
    "allowExitNodes": false,
    "dnsResolution": "DISABLED",
    "circuitIsolation": "PER_ROLE",
    "circuitReuse": false,
    "metadataMinimization": true
  },
  "provisioning": {
    "provisionerEntityId": "cid:provisioner-entity-...",
    "provisioningHash": "blake3:iac-script-hash-...",
    "configurationCid": "cid:torrc-firewall-config-...",
    "issuedAt": 1762100000,
    "validUntil": 1764788400
  },
  "binding": {
    "canonicalPayloadDigest": "blake3:payload-digest-sem-signature",
    "signatureAlgorithm": "ML-DSA-65",
    "signature": "mldsa65:signature-bytes..."
  }
}
```

#### Campos Expressamente Proibidos (I-TAP-NB):
Sob pena de rejeição automática (`REJECT("PROHIBITED_METADATA_PRESENT")`), o payload não deve conter:
- Endereços IP (IPv4 ou IPv6)
- Endereços onion específicos (`.onion`)
- Fingerprints de relays ou bridges
- Identificadores de circuitos Tor ou túneis SOCKS
- Nomes de domínio / hostnames arbitrários
- Coordenadas geográficas ou geolocalização de nós

### 4.2 EnvironmentAttestation

Atesta o ambiente computacional, limites de namespace e estado de isolamento da sandbox.

```json
{
  "attestationVersion": 1,
  "attestationId": "cid:env-arkhe-sandbox-v2.1",
  "environmentClass": "SANDBOX",
  "measurement": {
    "kind": "IMAGE_OR_ENCLAVE_MEASUREMENT",
    "digest": "blake3:container-or-enclave-measurement...",
    "measurementAlgorithm": "BLAKE3"
  },
  "isolation": {
    "filesystem": "READ_ONLY",
    "network": "TOR_ONLY",
    "processIsolation": "NAMESPACE",
    "secretAccess": "DENIED"
  },
  "provisioning": {
    "provisionerEntityId": "cid:provisioner-entity-...",
    "configurationCid": "cid:sandbox-specification-...",
    "issuedAt": 1762100000,
    "validUntil": 1764788400
  },
  "binding": {
    "canonicalPayloadDigest": "blake3:payload-digest-sem-signature",
    "signatureAlgorithm": "ML-DSA-65",
    "signature": "mldsa65:signature-bytes..."
  }
}
```

### 4.3 EntityAttestation

Atesta a entidade governada ou pool de validação responsável pelas assinaturas de verificação.

```json
{
  "attestationVersion": 1,
  "attestationId": "cid:entity-verifier-pool-alpha",
  "entityClass": "VERIFIER_POOL",
  "governance": {
    "policyCid": "cid:entity-governance-policy-...",
    "keyRotationPolicyCid": "cid:key-rotation-policy-...",
    "membershipProofCid": "cid:membership-proof-...",
    "validUntil": 1764788400
  },
  "binding": {
    "canonicalPayloadDigest": "blake3:payload-digest-sem-signature",
    "signatureAlgorithm": "ML-DSA-65",
    "signature": "mldsa65:signature-bytes..."
  }
}
```

---

## 5. Matriz de Elegibilidade e Regras de Assessment (Opção A)

A elegibilidade de uma evidência para computar no quórum mínimo de Classe A (`minClassA`, `minIndependentClassA`) é derivada deterministicamente pelo `IntegrationAssessment`.

### 5.1 Regras de Decisão por Perfil

```text
FUNCTION evaluate_evidence_eligibility(R, N, E, X, P, F):
    // 1. Verificação estrita de binding e assinaturas
    IF NOT verify_attestation_binding(N) OR NOT verify_attestation_binding(E) OR NOT verify_attestation_binding(X):
        RETURN REJECT("ATTESTATION_BINDING_INVALID")

    // 2. Verificação de janelas temporais de provisão
    IF now > N.provisioning.validUntil OR now > E.provisioning.validUntil OR now > X.governance.validUntil:
        RETURN DOWNGRADE("ATTESTATION_EXPIRED")

    // 3. Verificação de isolamento crítico (Hard Gate)
    IF E.isolation.secretAccess != "DENIED":
        RETURN REJECT("SECRET_ACCESS_NOT_DENIED")

    // 4. Avaliação por perfil declarado
    MATCH N.profile:
        CASE "TOR_ONLY":
            IF N.constraints.allowDirectConnection == false
               AND N.constraints.allowExitNodes == false
               AND N.constraints.dnsResolution == "DISABLED"
               AND N.constraints.circuitIsolation == "PER_ROLE":
                RETURN "CLASS_A_ELIGIBLE"
            ELSE:
                RETURN DOWNGRADE("TOR_ONLY_CONSTRAINTS_VIOLATED")

        CASE "TOR_OPTIONAL":
            IF R.provenance.networkMode == "EFFECTIVE_TOR":
                RETURN "CLASS_A_ELIGIBLE"
            ELSE:
                RETURN "CLASS_B_ELIGIBLE"

        CASE "DIRECT":
            IF P.allowDirectClassA == true AND E.measurement.kind == "TEE_ENCLAVE":
                RETURN "CLASS_A_ELIGIBLE"
            ELSE:
                RETURN "CLASS_B_ELIGIBLE"

        CASE "EXIT_PERMITTED":
            IF P.allowExitClassB == true:
                RETURN "CLASS_B_ELIGIBLE"
            ELSE:
                RETURN REJECT("EXIT_NODE_UNAUTHORIZED")

        CASE "AIR_GAPPED":
            IF R.claim.predicate IN P.airGappedAllowedPredicates:
                RETURN "CLASS_A_ELIGIBLE"
            ELSE:
                RETURN "CLASS_C_ONLY"
```

### 5.2 Tabela de Elegibilidade

| Perfil de Rede | Isolamento de Circuito | Acesso a Segredos | Resultado da Elegibilidade | Motivo Normativo |
|---|---|---|---|---|
| `TOR_ONLY` | `PER_ROLE` | `DENIED` | **CLASS_A_ELIGIBLE** | Cumpre todos os requisitos do Padrão Ouro |
| `TOR_ONLY` | Compartilhado / Global | `DENIED` | **DOWNGRADE** (Classe B) | Violação de I-TOR-08 (fingerprint correlacionável) |
| `TOR_ONLY` | Qualquer | `ALLOWED` | **REJECT** | Violação crítica de segurança epistemológica |
| `TOR_OPTIONAL` | Tor ativo na sessão | `DENIED` | **CLASS_A_ELIGIBLE** | Execução atestada sobre Tor |
| `TOR_OPTIONAL` | Fallback direto ativo | `DENIED` | **CLASS_B_ELIGIBLE** | Redução de garantias de independência de rede |
| `DIRECT` | N/A (Sem Tor) | `DENIED` (TEE) | **CLASS_A_ELIGIBLE** (Condicional) | Apenas se explicitamente autorizado pela policy |
| `DIRECT` | N/A | `DENIED` (Software) | **CLASS_B_ELIGIBLE** | Não satisfaz quórum primário de Classe A |
| `EXIT_PERMITTED` | Qualquer | `DENIED` | **CLASS_B_ELIGIBLE** | Risco de observação em nós de saída Tor |
| `AIR_GAPPED` | Físico | `DENIED` | **CLASS_A_ELIGIBLE** (Específico) | Restrito a rituais de chaves e genesis roots |

---

## 6. Descoberta P2P, GossipSub e Gestão de Sessões sob Tor (Opção B)

A integração do transporte anônimo com a pilha P2P (libp2p) exige neutralizar vetores onde a topologia da rede vaze identidades ou crie oráculos de observação.

### 6.1 Desativação de DHT Público (I-TOR-10)

Em nós com perfil `TOR_ONLY`:
- `dhtParticipant` é estritamente fixado como `false`.
- A escuta em portas DHT públicas e a resposta a consultas Kademlia são bloqueadas.
- **Justificativa:** Consultas DHT sobre Tor são lentas, instáveis e atuam como oráculos de vigilância comportamental (consultar a chave de um modelo/verificador vaza interesse e intenção).

### 6.2 Descoberta Híbrida: Bootstrap Onions e Gossip em Tópicos Fechados

A descoberta opera em duas fases determinísticas:

#### Fase 1: Sementes de Bootstrap Out-of-Band
O nó inicializa sua visão de rede consumindo um manifesto de bootstrap assinado e estático (distribuído via repositório Git, IPFS sobre Tor ou ancoragem em ledger):

```json
{
  "bootstrapDirectoryVersion": 1,
  "nodes": [
    {
      "nodeId": "mldsa65:bootstrap-node-pubkey-...",
      "onionAddress": "arkhe23456789abcdef...onion",
      "roles": ["INFERENCE_ROUTER", "RECEIPT_RELAY"],
      "supportedModels": ["cid:model-manifest-v1..."],
      "networkPathAttestationId": "cid:network-path-tor-only-v1",
      "signature": "mldsa65:signature..."
    }
  ]
}
```

#### Fase 2: Anúncios Dinâmicos via GossipSub com Tópicos Fechados
Após a conexão com pelo menos 2 nós de bootstrap, o nó junta-se a tópicos GossipSub protegidos.
- **Chaves de Tópico Rotativas:** O identificador do tópico deriva de `topic_id = BLAKE3("ARKHE:PEER-DISCOVERY:" || epoch_id || policy_digest)`.
- **Mensagem `PEER_ANNOUNCE`:**

```json
{
  "type": "PEER_ANNOUNCE",
  "nodeId": "mldsa65:node-signing-key...",
  "onionAddress": "arkhexample777...onion",
  "roles": ["VERIFIER_NODE", "MANIFEST_CACHE"],
  "attestations": {
    "networkPathId": "cid:network-path-tor-only-v1",
    "environmentId": "cid:env-arkhe-sandbox-v2.1",
    "entityId": "cid:entity-verifier-pool-alpha"
  },
  "expiresAt": 1762186400,
  "signature": "mldsa65:signature..."
}
```

O anúncio contém apenas o endereço `.onion` efêmero, chaves de atestado e roles, sem qualquer referência a endereços IPv4/IPv6 ou multiaddrs de relays diretos.

---

## 7. Isolamento de Circuitos por Papel (I-TOR-08 / I-TAP-C)

Para prevenir a correlação de tráfego por nós de guarda (*guards*) ou relays adversariais, o nó Arkhe deve segmentar suas conexões SOCKS5 utilizando autenticação diferenciada (`IsolateSOCKSAuth` no Tor daemon):

```text
┌────────────────────────────────────────────────────────────────┐
│                   Isolamento de Circuitos Tor                  │
├─────────────────┬─────────────────────┬────────────────────────┤
│ Papel / Canal   │ Destino / Função    │ Política de Circuito   │
├─────────────────┼─────────────────────┼────────────────────────┤
│ RECEIVE_ROLE    │ Onion Service Local │ Circuito de Rendezvous │
│ RESOLVE_ROLE    │ Busca de Atestados  │ Circuito Efêmero Novo  │
│ PUBLISH_ROLE    │ Emissão de Records  │ Circuito Dedicado      │
│ INFERENCE_ROLE  │ Envio de Chunks     │ Circuito por Sessão    │
│ GOSSIP_ROLE     │ GossipSub Peering   │ Circuito Longo/Rotativo│
└─────────────────┴─────────────────────┴────────────────────────┘
```

- **I-TAP-C1:** Nenhum circuito Tor pode ser reutilizado entre a publicação de um `VerificationRecord` (`PUBLISH_ROLE`) e a requisição de inferência original (`INFERENCE_ROLE`).
- **I-TAP-C2:** A busca de atestados (`RESOLVE_ROLE`) deve usar canais isolados para evitar que terceiros correlacionem quais evidências estão sendo validadas por um mesmo operador.

---

## 8. Gestão de Metadados Temporais e Indisponibilidade

### 8.1 Mitigação de Fingerprint Temporal (I-TOR-07 / I-TAP-M)

Para mitigar a análise de fluxo onde timestamps precisos de inferência coincidam com a chegada de dados na rede onion:
1. `observedAt` no `VerificationRecord` registra o timestamp canônico da prova local (fato histórico imutável).
2. O subsistema de transporte aplica **Batching e Jitter** configurados pela `evidenceMetadataPolicy`:
   - Agrupamento de records em lotes a cada 15 minutos.
   - Adição de ruído aleatório gaussiano (jitter de 1 a 5 minutos) antes da transmissão ao tópico Gossip.
3. O `IntegrationAssessment` não penaliza atrasos de transmissão se `observedAt` estiver dentro da tolerância da política vigente.

### 8.2 Protocolo de Indisponibilidade (I-TAP-U)

Em caso de quebra temporária do daemon Tor ou esgotamento de circuitos:
1. O nó armazena localmente os `VerificationRecord`s gerados no journal imutável (`OperationJournal`).
2. O motor de assessment local mantém o estado do intent no último assessment derivado válido.
3. Nenhuma transição para `UNVERIFIED` ou `EXPIRED` é disparada por erro de rede (I-BIS-07).
4. Assim que a conectividade for restabelecida, os records enfileirados são transmitidos sem qualquer alteração em seus bytes, hashes ou assinaturas.

---

## 9. Vetores de Teste Conformativos (TAP)

| ID | Cenário de Teste | Condição de Entrada | Resultado Esperado |
|---|---|---|---|
| **TAP-01** | Validação `TOR_ONLY` padrão ouro | Atestados de rede e ambiente válidos, sem DNS, `PER_ROLE` ativo | `CLASS_A_ELIGIBLE` |
| **TAP-02** | Vazamento de IP em atestado | `NetworkPathAttestation` contendo chave `ipAddress` | Rejeitado em verificação sintática (`REJECT`) |
| **TAP-03** | Falha de isolamento de circuito | `circuitIsolation` declarado como `GLOBAL_SHARED` | Rebaixado para `CLASS_B_ELIGIBLE` |
| **TAP-04** | Acesso indevido a segredos | `EnvironmentAttestation` com `secretAccess: "ALLOWED"` | Falha de segurança dura (`REJECT`) |
| **TAP-05** | Expiração temporal de provisionamento | `now > validUntil` no `NetworkPathAttestation` | `DOWNGRADE` (Não elegível para quórum atual) |
| **TAP-06** | Gossip com participação em DHT | Nó `TOR_ONLY` tenta registrar Kademlia provider | Violação de perfil bloqueada pelo kernel local |
| **TAP-07** | Tolerância a indisponibilidade | Circuito Tor derrubado durante transmissão | Record preservado localmente; estado do branch inalterado |
| **TAP-08** | Verificação de Anonymity Set | Dois nós verificadores distintos usam o mesmo `environmentId` | Ambos aceitos como independentes se `key` e `entity` divergirem |

---

## 10. Resumo Normativo

> Os perfis de transporte e anonimato garantem a proteção da infraestrutura física sem corromper a rigidez epistemológica do Arkhe. O `networkPathId`, o `environmentId` e o `entityId` comprovam conformidade arquitetural por compromisso determinístico byte-exact, permitindo que nós sensíveis participem da governança e da validação sem renunciarem à sua soberania de rede.
