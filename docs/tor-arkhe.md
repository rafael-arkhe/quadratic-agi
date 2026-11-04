# Tor e Arkhe

**Versão:** v1.1
**Data:** 2026-11-03
**Status:** PROPOSAL
**Changelog v1.1:** Perfis de transporte (`DIRECT / TOR_OPTIONAL / TOR_ONLY / EXIT_PERMITTED`); I-TOR-07 (metadados evidenciais), I-TOR-08 (isolamento de circuito), I-TOR-09 (DNS sob Tor), I-TOR-10 (DHT sob Tor); correção onion-only vs. exit na tabela de riscos; `dhtParticipant: false` como default em `TOR_ONLY`; política explícita de metadados de evidência.

---

## Princípio

```text
Tor protege o caminho.
Arkhe prova o evento.
```

A rede Tor integra o Arkhe como **camada de transporte anônimo opcional**, não como raiz de confiança. Ela protege quem acessa, publica ou observa a rede; não substitui receipts, MMR, governança nem validação de capacidade.

Tor pode ocultar endereço IP, localização aproximada e padrão de conexão. Ele não prova que uma inferência ocorreu, que um modelo foi executado ou que uma decisão de governança é legítima. Essas propriedades pertencem ao plano de evidência do Arkhe.

---

## Papel do Tor

| Função | Tor no Arkhe |
|---|---|
| Transporte anônimo | Sim |
| Acesso a onion services | Sim |
| Publicação de manifesto/receipt | Sim, com cautela |
| Descoberta de peers | Parcial |
| Raiz de confiança | Não |
| Substituto de AFiR | Não |
| Substituto de MMR | Não |
| Prova de identidade | Não |
| Proteção contra payload vazado | Não |
| Proteção de metadados do plano de evidência | Não (I-TOR-07) |

---

## Arquitetura

```text
Aplicação / Agente
        ↓
Arkhe SDK
        ↓
Tor SOCKS / Onion Service
        ↓
libp2p / HTTP / gRPC / WSS
        ↓
TCP
        ↓
Tor network
        ↓
Internet
```

O Arkhe trata Tor como um **transport profile** (§Perfis de transporte).

---

## Perfis de transporte

| Perfil | Uso | Padrão |
|---|---|---|
| `DIRECT` | Rede aberta, sem Tor | Não recomendado para participantes sensíveis |
| `TOR_OPTIONAL` | Tor quando disponível; conexão direta permitida | Padrão para nós públicos |
| `TOR_ONLY` | Nenhuma conexão direta; apenas onion services | Padrão para participantes sensíveis |
| `EXIT_PERMITTED` | Tor com saída para internet comum | Exceção auditável |

### Regras

- `TOR_ONLY` não usa exit nodes para tráfego Arkhe nó-a-nó.
- `EXIT_PERMITTED` exige E2EE ponta a ponta.
- `TOR_ONLY` desabilita DNS externo (I-TOR-09).
- `TOR_ONLY` desabilita participação direta no DHT por padrão (I-TOR-10).
- Perfis são declarados no manifesto do nó e são auditáveis.

### Configuração de referência (`TOR_ONLY`)

```json
{
  "transportProfile": "TOR_ONLY",
  "onionService": true,
  "socks5": "127.0.0.1:9050",
  "directConnections": "DISABLED",
  "exitConnections": "DENIED",
  "dns": "TOR_RESOLVED_ONLY",
  "dhtParticipant": false,
  "circuitIsolation": {
    "inference": true,
    "receiptPublication": true,
    "checkpointWatching": true,
    "gossip": true
  },
  "evidencePlane": "UNCHANGED",
  "evidenceMetadataPolicy": {
    "batchReceipts": true,
    "delayPublications": "OPTIONAL",
    "timestampGranularity": "DOMAIN_POLICY"
  }
}
```

---

## O que pode passar pelo Tor

| Tráfego | Pode usar Tor? |
|---|---|
| Requisição de inferência | Sim |
| Resposta de inferência | Sim, com ressalva de fingerprint de tamanho (§Riscos) |
| Download de chunks | Sim, com custo alto |
| Publicação de receipt | Sim, com política de metadados (I-TOR-07) |
| Anúncio de manifest | Sim |
| GossipSub | Sim, com limitações |
| Checkpoint anchor | Sim |
| Settlement on-chain | Depende da wallet/rede |

## O que não deve passar pelo Tor

| Tráfego | Motivo |
|---|---|
| Chave privada | Nunca |
| Payload não criptografado | Tor não cifra ponta a ponta por si |
| Dados sensíveis sem E2EE | Exit node pode observar tráfego não criptografado |
| Assinatura de governança sem política | Pode expor padrão de decisão |

Tor protege o transporte, mas não substitui criptografia ponta a ponta. O Arkhe já separa evidência de payload: receipts carregam hashes e assinaturas, não prompts nem outputs.

---

## Onion Services no Arkhe

Um nó Arkhe pode expor:

```text
arkhe-node.onion
├── HTTP/gRPC inference endpoint
├── Receipt announcement endpoint
├── Manifest/chunk endpoint
└── Checkpoint watcher endpoint
```

### Vantagens:
- Nó recebe inferência sem revelar IP.
- Cliente acessa sem revelar localização.
- Watchers observam checkpoints com menor exposição.
- Publicadores distribuem manifests com menor correlação de identidade.

### Limitações:
- Latência maior; throughput menor.
- Descoberta P2P fica mais difícil (mitigação: I-TOR-10).
- Alguns relays podem ser hostis.
- Onion address não é identidade persistente verificável por si só (I-TOR-02).

---

## Integração com libp2p

Tor é um transporte sob libp2p, não uma substituição do DHT.

```text
libp2p transport:
├── TCP direto
├── QUIC direto
├── WebSocket
└── Tor SOCKS / Onion
```

A descoberta continua podendo usar DHT e GossipSub, mas o nó precisa evitar vazar seu endereço real em anúncios. Em `TOR_ONLY`, o default é não participar do DHT (I-TOR-10): descoberta via GossipSub de onion addresses em tópicos fechados, com chaves de tópico rotativas.

```json
{
  "peerAnnouncement": {
    "onionAddress": "abcdef...onion",
    "announceDirectIp": false,
    "announceRelay": false,
    "dhtParticipant": false
  }
}
```

*Nota de implementação:* o libp2p define multiaddrs `/onion3`, mas o transporte nativo sobre Tor é experimental. A abordagem pragmática é onion service local terminando em listener local, com anúncio do endereço onion via gossip.

---

## Evidência permanece intacta

Mesmo sobre Tor, o fluxo Arkhe não muda:

```text
input_hash
  → inference
  → output_hash
  → AFiR receipt
  → MobileWER
  → MMR append
  → checkpoint
  → WormGraph Evidential
```

O Tor pode ocultar quem enviou ou recebeu; o Arkhe continua provando o que aconteceu e qual artefato/versionamento está envolvido.

---

## Metadados evidenciais — fora do escopo de Tor

Esta é a limitação central do perfil, declarada explicitamente:

Receipts, MMR appends e checkpoints carregam timestamps e padrão temporal de publicação. Um observador que assiste o fluxo de receipts de um nó obtém um sinal comportamental — quando publica, com que frequência, em que ritmo diverge ou ancora. Esse sinal é gerado acima do transporte e sobrevive inteiro ao Tor.

**Consequência:** transporte anônimo + evidência pública = anonimato de rede com padrão de comportamento exposto. A política de mitigação (batching, atraso, granulação temporal, tamanho) é decisão de domínio, configurada em `evidenceMetadataPolicy` — não propriedade automática do transporte.

---

## Riscos

| Risco | Modo | Declaração / Mitigação |
|---|---|---|
| Guard/relay hostil | Onion-only | Rotação de circuito; múltiplos caminhos |
| Exit node observa tráfego | Exit-permitted | E2EE obrigatório; exceção auditável |
| Circuito global correlacionável | Ambos | Isolamento por papel (I-TOR-08) |
| Resolução DNS fora do Tor | Ambos | `TOR_RESOLVED_ONLY` (I-TOR-09) |
| Onion address vinculada a identidade | Ambos | Separar chaves de rede e identidade |
| Correlação temporal | Ambos | Batching; tráfego ainda pode ser analisado |
| DHT como oráculo de observação | Ambos | `dhtParticipant: false` em `TOR_ONLY` (I-TOR-10); descoberta por gossip fechado |
| DHT vaza endereço real | Ambos | Não anunciar IP direto (I-TOR-05) |
| Fingerprint de tamanho | Ambos | E2EE esconde conteúdo, não volume; tamanho e timing podem identificar modelo/tarefa |
| Metadados evidenciais | Ambos | Política de domínio, não do transporte (I-TOR-07) |
| Latência inviabiliza inferência | Ambos | Tor para controle/manifests; chunks grandes por canal direto |
| Falsa sensação de anonimato | Ambos | Tor não protege metadados de aplicação nem de evidência |

**Distinção de modos:** Onion-only (cliente → Tor → onion do nó) não usa exit node nenhum — sua superfície é guard/relay + correlação temporal. Exit (cliente → Tor → internet comum) introduz o exit node como observador e exige E2EE ponta a ponta. `EXIT_PERMITTED` é exceção explícita e auditável, nunca default.

---

## Invariantes

```text
I-TOR-01: Tor é transporte opcional, não raiz de confiança.
I-TOR-02: Onion address não é identidade Arkhe.
I-TOR-03: Evidência Arkhe permanece válida com ou sem Tor.
I-TOR-04: Payload sensível exige E2EE independente.
I-TOR-05: Nenhum anúncio deve vazar IP direto quando o perfil é TOR_ONLY.
I-TOR-06: Falha de Tor é falha de conectividade, não de validade evidencial.
```

- **I-TOR-07 — Metadados evidenciais não são anonimizados por Tor:** Timestamps, ritmo de publicação, tamanho de receipts e padrão de checkpoint estão fora do escopo de proteção do Tor. A política de publicação de evidência — batching, atraso, granulação temporal e tamanho — é decisão de domínio, não propriedade automática do transporte.
- **I-TOR-08 — Isolamento de circuito:** Quando o perfil é `TOR_ONLY` ou `TOR_OPTIONAL`, tráfego de papéis distintos — inferência, publicação de receipt, checkpoint watching e gossip — deve usar circuitos isolados. Um único circuito global cria fingerprint correlacionável.
- **I-TOR-09 — DNS sob Tor:** Quando o perfil é `TOR_ONLY`, nenhuma resolução DNS de peers pode ocorrer fora do Tor. Endereços `.onion` são isentos por construção.
- **I-TOR-10 — DHT sob Tor:** Em `TOR_ONLY`, `dhtParticipant` deve ser `false` por padrão. A descoberta deve ocorrer por GossipSub de onion addresses em tópicos fechados, com chaves de tópico rotativas. Participação no DHT pode revelar interesses, padrões de consulta e correlacionar identidade de rede.

---

## Casos de uso

### 1. Usuário em rede hostil
```text
Usuário → Tor → Arkhe onion node → inferência
```
Protege localização e acesso. Não protege o padrão temporal de publicação de receipts do nó (I-TOR-07).

### 2. Publicador de modelo
```text
Publisher → Tor onion → Manifest/chunks
```
Reduz correlação entre identidade pública e infraestrutura. Chunks grandes: canal direto ou tolerância de latência declarada.

### 3. Watcher de checkpoints
```text
Watcher → Tor → Checkpoint topic
```
Permite observar divergência sem revelar observador. Circuito isolado do papel de inferência (I-TOR-08).

### 4. Governança sensível
```text
Governance participant → Tor → Arkhe
```
Reduz exposição de rede, mas não substitui identidade governada nem quórum.

---

## Estabelecimento de Rede de Inferência sobre Tor

Uma rede de inferência se estabelece tratando a rede onion como transporte de acesso e publicação:

### Fases de estabelecimento:
1. **Fase 1 — Diretório de onion services:** Bootstrap onions fora de banda (site claro, Git, IPFS, Bitcoin OP_RETURN, Radicle) contendo `{ nodeId, onionAddress, role, manifests, policyCid, signature }`.
2. **Fase 2 — Gossip de endereços onion:** Nós trocam anúncios assinados por GossipSub em tópicos fechados com chaves rotativas (`PEER_ANNOUNCE`).
3. **Fase 3 — Sessões de inferência:** Cliente conecta via entry onion, roteador distribui entre expert nodes via circuitos isolados, gerando receipt tree e client MMR.
4. **Fase 4 — Evidência:** Cada execução gera receipt AFiR, agregado no MobileWER, inserido na MMR local e ancorado em checkpoints.

### Invariantes de Inferência sobre Tor:
- **I-TOR-INF-01:** Tor é transporte, não raiz de confiança.
- **I-TOR-INF-02:** Onion address não é identidade persistente.
- **I-TOR-INF-03:** Receipts e MMR permanecem válidos com ou sem Tor.
- **I-TOR-INF-04:** Em `TOR_ONLY`, não há exit nem DNS externo.
- **I-TOR-INF-05:** Circuitos são isolados por papel.
- **I-TOR-INF-06:** DHT direto é desabilitado por padrão em `TOR_ONLY`.
- **I-TOR-INF-07:** Falha de Tor é falha de conectividade, não de validade.

---

## Regra final

> Tor protege o caminho; Arkhe prova o evento.

Tor não anonimiza metadados gerados pelo plano de evidência. Em `TOR_ONLY`, o nó não usa exit, não resolve DNS externo, não participa do DHT por padrão e isola circuitos por papel.

A falha de transporte nunca é falha de validade: a evidência permanece válida com ou sem Tor.

A divisão de camadas:
```text
Tor = privacidade de rede
Arkhe = provenance, integridade e governança
Bitcoin/CAL = ancoragem externa
Quórum humano = decisão
```

---

## Referência para AKG-RFC-0002

A RFC-0002 (VerificationRecord, IntegrationAssessment, BranchIntegrationState) cita este documento sem reabrir a discussão de anonimato:
```text
Transport independence: see tor-arkhe.md v1.1, I-TOR-01, I-TOR-03, I-TOR-06.
```
