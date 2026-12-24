# Especificação de Extensões de Arquivo no Arkhe (AKG-EXT-v1)

Esta especificação define o padrão normativo de extensões e convenções de arquivo em todas as camadas do ecossistema Arkhe (L0 a L4, runtime mobile, trust kernel de contenção e auditoria offline).

---

## 1. Regra Geral de Formatos e Serialização

1. **Dados de protocolo e binários canônicos:** `.cbor` (perfil determinístico AKG-CBOR-v1) — compacto, determinístico (sem floats, sem indefinite lengths, chaves ordenadas) e compatível com MobileWER, recibos e checkpoints.
2. **Documentação, metadados e configuração de nós:** `.json` canônico (RFC 8785 / JCS) quando interoperabilidade web/humana for mandatória; `.toml` para configurações de build, workspace e nós.
3. **Modelos e pesos neurais:** `.gguf` como formato de referência para modelos locais, particionados em chunks endereçados por CIDv1 (BLAKE3).
4. **Auditoria e verificabilidade offline:** `.arkbundle` como formato de encapsulamento seguro do `OfflineVerificationBundle`.
5. **Código-fonte suportado:** `.rs` (Rust para TCB e nós), `.ts` (TypeScript para SDK), `.sol` (Solidity para adaptadores EVM) ou `.move` (Move para redes Sui/Aptos).
6. **Binários executáveis nativos:** Proibido o uso de `.dll`, `.exe` ou binários não assinados como parte dos dados de protocolo. Quando existirem em distribuições, devem ser restritos e acompanhados de `.sha256`, `.provenance` e `.sigstore`.

---

## 2. Taxonomia de Extensões por Camada

### 2.1. Identidade e Conteúdo

| Extensão | Arquivo de Referência | Função Normativa | Obrigatoriedade |
|---|---|---|---|
| `.cid` | `model.cid`, `chunk.cid` | Representação textual de CIDv1/BLAKE3 | Obrigatória |
| `.multihash` | `digest.multihash` | Hash autodescritivo de conteúdo | Opcional |
| `.pub` | `publisher.pub`, `device.pub` | Chave pública ML-DSA-65 ou Ed25519 | Obrigatória |
| `.sig` | `manifest.sig`, `checkpoint.sig` | Assinatura criptográfica destacada | Obrigatória |
| `.cert` | `device.cert` | Certificado ou atestação de identidade do nó | Opcional |
| `.crl` | `revocation.crl` | Lista de revogação de chaves e identidades | Recomendada |
| `.keystore` | `node.keystore` | Contêiner criptografado de chaves privadas locais | Obrigatória em nós |
| `.seed` | `node.seed` | Material de semente criptografado (nunca plaintext) | Opcional; restrito |

O Arkhe utiliza CIDv1 com multihash BLAKE3 para endereçar chunks e manifestos. A assinatura destacada (`.sig`) deve cobrir os bytes canônicos integrais da estrutura original.

### 2.2. Manifestos e Modelos

| Extensão | Arquivo de Referência | Função Normativa | Obrigatoriedade |
|---|---|---|---|
| `.arkmanifest` | `model.arkmanifest` | Manifesto canônico em CBOR do modelo neural | Obrigatória |
| `.arkmanifest.sig` | `model.arkmanifest.sig` | Assinatura ML-DSA-65 do publicador do modelo | Obrigatória |
| `.gguf` | `model.gguf` | Modelo neural de referência para inferência local | Obrigatória para inferência |
| `.gguf.part` | `model.gguf.part0001` | Chunk particionado de peso neural | Obrigatória na distribuição |
| `.gguf.index` | `model.gguf.index` | Índice de chunks ordenados e mapeamento de CIDs | Recomendada |
| `.quant` | `nvfp4.quant` | Perfil e calibração de quantização do modelo | Obrigatória se quantizado |
| `.lineage` | `training.lineage` | Cadeia de proveniência de checkpoints de treino | Obrigatória para payment-grade |
| `.eval` | `evaluation.eval` | Registro formal de avaliação por checkpoint | Obrigatória no lineage |
| `.dataset` | `cohort.dataset` | Descritor content-addressed da coorte de treino | Obrigatória no lineage |
| `.tokenizer` | `tokenizer.json` | Definição canônica do tokenizador para LLMs | Obrigatória para LLMs |
| `.vocab` | `vocab.txt` | Vocabulário legado em texto plano | Opcional |

O manifesto do modelo contém identificador único, arquitetura, lista estritamente ordenada de chunks com CIDv1, perfil de quantização e árvore de digest. Qualquer alteração gera um novo manifesto e novo CIDv1, sendo vedada mutação no arquivo existente.

### 2.3. Recibos e Evidência Criptográfica

| Extensão | Arquivo de Referência | Função Normativa | Obrigatoriedade |
|---|---|---|---|
| `.afir` | `fragment.afir` | Recibo AFiR binário canônico de 384 bytes | Obrigatória |
| `.afir.json` | `fragment.afir.json` | Representação canônica JCS (RFC 8785) para debug | Opcional |
| `.afirtree` | `session.afirtree` | Árvore Merkle agregadora de recibos para MoE | Obrigatória para MoE |
| `.wer` | `session.wer` | MobileWER / Registro testemunhal de execução | Obrigatória |
| `.mmr` | `device.mmr` | Estado e picos da Merkle Mountain Range | Obrigatória |
| `.mmrproof` | `inclusion.mmrproof` | Prova criptográfica de inclusão na MMR | Obrigatória |
| `.consistency` | `history.consistency` | Prova de consistência entre raízes históricas | Obrigatória |
| `.checkpoint` | `device.checkpoint` | Checkpoint híbrido assinado (ML-DSA + Ed25519) | Obrigatória |
| `.attest` | `boot.attest` | Blob de Verified Boot / KeyMint / Titan M2 | Obrigatória em mobile |
| `.arkbundle` | `audit.arkbundle` | Bundle offline integral para auditoria e verificação | Obrigatória para auditoria |
| `.wasm` | `arkverify.wasm` | Verificador offline portável compilado em WASM | Obrigatória |

O recibo AFiR possui perfil binário determinístico de 384 bytes com assinatura pós-quântica ML-DSA-65. Serializações em texto devem obedecer estritamente à RFC 8785 (JCS).

### 2.4. Rede e Descoberta P2P

| Extensão | Arquivo de Referência | Função Normativa | Obrigatoriedade |
|---|---|---|---|
| `.peers` | `peers.dat` | PeerBook serializado (buckets tried/new) | Obrigatória |
| `.peerledger` | `service.peerledger` | Ledger local de serviço, latência e confiabilidade | Obrigatória |
| `.seeds` | `seeds.toml` | Lista canônica de sementes e rotação de bootstrap | Obrigatória |
| `.dhtcache` | `dht.cache` | Cache transitório de lookups e anúncios DHT | Opcional |
| `.announce` | `chunk.announce` | Declaração assinada de provisão de chunk com token | Opcional |
| `.gossip` | `topic.gossip` | Parâmetros e topologia de tópicos GossipSub | Obrigatória |
| `.netpolicy` | `network.netpolicy` | Regras de rate-limiting, classes e banda | Obrigatória |
| `.pcap` | `debug.pcap` | Captura de tráfego de rede para diagnóstico | Opcional; restrito a debug |

O parsing de `peers.dat` é operado sob política fail-closed: se o arquivo estiver corrompido ou apresentar divergência de formato, deve ser descartado e reconstruído a partir de `seeds.toml`.

### 2.5. Inferência e Execução de Agentes

| Extensão | Arquivo de Referência | Função Normativa | Obrigatoriedade |
|---|---|---|---|
| `.policy` | `inference.policy` | Declaração de restrições e orçamentos de inferência | Obrigatória |
| `.policy.sig` | `inference.policy.sig` | Assinatura criptográfica da política de inferência | Obrigatória |
| `.request` | `inference.request` | Pedido canônico vinculado à política | Obrigatória |
| `.response` | `inference.response` | Resposta computacional com referência ao AFiR | Obrigatória |
| `.session` | `inference.session` | Estado da sessão com nonces, recibos e árvore | Obrigatória |
| `.router` | `moe.router` | Registro de roteamento e despacho MoE | Obrigatória para MoE |
| `.expertmap` | `moe.expertmap` | Mapeamento de experts entre nós de processamento | Obrigatória para MoE |
| `.kv` | `kvcache.bin` | Cache de chave-valor e atenção local | Opcional; efêmero |
| `.gpu` | `gpu.profile` | Capacidade e limites do backend de aceleração | Obrigatória para GPU worker |
| `.onnx` | `model.onnx` | Formato alternativo de modelo para interoperabilidade | Opcional |
| `.safetensors` | `model.safetensors` | Formato seguro alternativo para carregamento rápido | Opcional |

Recibos e logs de execução jamais contêm prompts ou ativações em claro, armazenando apenas compromissos BLAKE3.

### 2.6. Verificação de Fraude e Disputas

| Extensão | Arquivo de Referência | Função Normativa | Obrigatoriedade |
|---|---|---|---|
| `.fraudproof` | `receipt.fraudproof` | Prova criptográfica de recibo fraudulento | Obrigatória |
| `.reexec` | `reexecution.reexec` | Relatório de re-execução amostral divergente | Obrigatória no tier 1 |
| `.zkproof` | `fragment.zkproof` | Prova sucinta ZKML para lotes de alto valor | Opcional / tier 2 |
| `.teequote` | `attestation.teequote` | Relatório atestado de hardware TEE | Opcional |
| `.verdict` | `adjudication.verdict` | Decisão colegiada assinada de adjudicação | Obrigatória |
| `.slash` | `slashing.slash` | Ordem irrevogável de penalização econômica | Obrigatória |
| `.golden` | `vectors.golden` | Vetores canônicos de teste para conformidade | Obrigatória em CI |

### 2.7. Economia, Governança e Consenso

| Extensão | Arquivo de Referência | Função Normativa | Obrigatoriedade |
|---|---|---|---|
| `.constitution` | `arkhe.constitution` | Constituição canônica content-addressed | Obrigatória |
| `.constitution.sig` | `arkhe.constitution.sig` | Conjunto de assinaturas de quórum constitucional | Obrigatória |
| `.proposal` | `upgrade.proposal` | Proposta formal de mudança parametrizada | Obrigatória |
| `.vote` | `quorum.vote` | Voto assinado individual de validador | Obrigatória |
| `.canon` | `canonification.canon` | Ata ratificada de canonificação humana | Obrigatória |
| `.emission` | `emission.schedule` | Cronograma matemático de emissão e queima | Obrigatória |
| `.reward` | `poi.reward` | Alocação de recompensa vinculada a receipt roots | Obrigatória |
| `.stake` | `validator.stake` | Estado do depósito de segurança do validador | Obrigatória |
| `.epoch` | `roles.epoch` | Definição formal dos papéis por época | Obrigatória |
| `.gini` | `emission.gini` | Relatório público do coeficiente de dispersão Gini | Recomendada |

### 2.8. Integração entre Redes (Chain Abstraction Layer - CAL)

| Extensão | Arquivo de Referência | Função Normativa | Obrigatoriedade |
|---|---|---|---|
| `.anchor` | `checkpoint.anchor` | Registro de ancoragem de raiz em ledger externo | Opcional |
| `.ibc` | `cal.ibc` | Configuração de canais e adaptadores IBC | Opcional |
| `.ccip` | `cal.ccip` | Mapeamento de rotas Chainlink CCIP | Opcional |
| `.layerzero` | `cal.layerzero` | Parâmetros de endpoints LayerZero | Opcional |
| `.abi` | `ISettlement.abi` | Interface de contrato para compiladores EVM | Obrigatória se EVM |
| `.sol` | `ArkheSettlement.sol` | Contrato inteligente de liquidação em Solidity | Opcional |
| `.move` | `arkhe.move` | Módulo de liquidação em linguagem Move | Opcional |
| `.tx` | `anchor.tx` | Payload de transação assinado para submissão | Opcional |
| `.receiptroot` | `settlement.receiptroot` | Raiz de recibos autorizada para liquidação PoI | Obrigatória para PoI |

### 2.9. Construção, Testes e Cadeia de Suprimentos (Supply Chain)

| Extensão | Arquivo de Referência | Função Normativa | Obrigatoriedade |
|---|---|---|---|
| `.toml` | `Cargo.toml`, `arkhe.toml` | Configuração de pacotes Rust e parâmetros de nós | Obrigatória |
| `.rs` | `*.rs` | Código-fonte Rust do Trusted Computing Base | Obrigatória |
| `.ts` | `*.ts` | Código-fonte TypeScript dos clientes e SDKs | Obrigatória para SDK |
| `.cs` | `*.cs` | Implementação C# (se adotada em clientes Unity) | Opcional |
| `.csproj` | `Arkhe.csproj` | Descritor de projeto C# | Opcional |
| `.wasm` | `arkverify.wasm` | Módulo de verificação compilado em WebAssembly | Obrigatória |
| `.wat` | `arkverify.wat` | Representação textual legível de módulo WASM | Opcional |
| `.json` | `package.json`, `tsconfig.json` | Configuração de pacotes JavaScript/TypeScript | Obrigatória para SDK |
| `.lock` | `Cargo.lock`, `package-lock.json` | Bloqueio estrito de versões de dependências | Obrigatória |
| `.sbom` | `release.sbom` | Software Bill of Materials formal | Obrigatória |
| `.provenance` | `build.provenance` | Atestado SLSA de proveniência de build | Obrigatória |
| `.sha256` | `artifact.sha256` | Digest de integridade SHA256 para releases | Obrigatória |
| `.sigstore` | `artifact.sigstore` | Assinatura e bundle Rekor/Cosign | Recomendada |
| `.log` | `node.log` | Registro operacional do nó em execução | Opcional |
| `.trace` | `consensus.trace` | Rastro determinístico de execução do consenso | Obrigatória em F5 |

---

## 3. Extensões Proibidas e Restritas (Fail-Closed)

Para garantir segurança rigorosa, mitigar vazamento de dados confidenciais e preservar propriedades append-only, as seguintes extensões e padrões são expressamente restritos ou proibidos:

| Extensão | Status | Motivo e Ação do Sistema |
|---|---|---|
| `.dll` | Restrita | Binário compilado de plataforma; permitido apenas com assinatura Sigstore e proveniência atestada. |
| `.exe` | Restrita | Binário de distribuição de plataforma; não pode ser trafegado como formato interno do protocolo. |
| `.so` / `.dylib` | Restritas | Bibliotecas compartilhadas nativas; mesma restrição de `.dll`. |
| `.pem` sem criptografia | Proibida | Chaves privadas jamais devem trafegar ou ser salvas em texto simples. Rejeição imediata. |
| `.env` em produção | Proibida | Segredos e chaves de nós não devem residir em arquivos de variáveis simples. |
| `.bak` de MMR/checkpoint | Proibida | A criação de cópias manuais pode induzir histórico divergente ou violar a semântica append-only. |
| `.tmp` de recibos | Restrita | Recibos intermediários devem ser renomeados atomicamente ou sumariamente descartados. |
| `.dump` com payload | Proibida | Risco de vazamento de contexto, prompts ou tensores não anonimizados. |
| `.pkl` / `.pickle` | Proibida | Desserialização insegura com execução arbitrária de código (protocolos 0–5, inclusive disfarçados com outra extensão ou embutidos em ZIP). Rejeição determinística fail-closed sem fallback. |

Formatos portáteis adicionais validados pela guarda central fail-closed (`agi_core.artifact_guard`): templates `.jinja`/`.j2` (com bloqueio anti-SSTI), prompts/regras `.prompt`/`.mdc`, artefatos de tokenizador `.mtok`/`merges.txt`/`vocab.json` e modelos portáteis `.tflite`/`.keras`/`.mlmodel`.

---

## 4. Manifesto Mínimo de Release

Toda versão estável distribuída do nó Arkhe deve incluir o seguinte conjunto content-addressed:

```text
arkhe-node
arkhe-node.sha256
arkhe-node.provenance
arkhe-node.sbom
arkhe-node.sigstore
arkhe.toml
seeds.toml
network.netpolicy
arkhe.constitution
arkhe.constitution.sig
arkverify.wasm
vectors.golden
```

---

## 5. Diretrizes de Auditoria e Garantia Fail-Closed

1. **Formato Normativo:** Recibos, checkpoints e manifestos devem validar estritamente o perfil AKG-CBOR-v1 (binário) e RFC 8785 / JCS (JSON).
2. **Integridade End-to-End:** Todo `.gguf.part`, `.afir`, `.checkpoint` e `.arkbundle` deve ser verificado contra seu identificador CIDv1 / multihash BLAKE3 antes de qualquer processamento.
3. **Privacidade Causal:** Inspetores de conformidade devem auditar que `.afir`, `.wer`, `.mmr` e logs não contenham dados brutos de entrada/saída em texto claro.
4. **Governança Imutável:** `.constitution`, `.proposal`, `.vote` e `.canon` devem formar uma cadeia estritamente assinada, imutável e reproduzível.
5. **Comportamento Fail-Closed:** Qualquer arquivo com formato não reconhecido em diretório protegido de protocolo, assinatura ausente ou divergência de hash deve resultar no encerramento preventivo imediato da operação.
