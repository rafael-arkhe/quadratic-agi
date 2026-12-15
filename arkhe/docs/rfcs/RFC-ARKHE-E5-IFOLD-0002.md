# RFC-ARKHE-E5-IFOLD-0002

Idioma: Português (canônico — sincronizado a partir de `rafael-arkhe/arkhe-os/docs/rfcs/RFC-ARKHE-E5-IFOLD-0002.md`)

## Produtor de Evidência Interfold E3 — Especificação de Pesquisa v0.2

**Status:** Nota de Pesquisa
**Maturidade:** Experimental
**Status de implementação:** NÃO AGENDADO
**Roadmap Arkhe:** E5 — Evidência de Computação
**Linguagem normativa:** MUST, MUST NOT, SHOULD, SHOULD NOT, MAY
**Substitui:** rascunho de pesquisa v0.1

---

## 1. Finalidade

`InterfoldE3EvidenceProducer` define como o Arkhe poderia, em uma futura implementação E5, ingerir evidências de um Interfold E3 sem tornar o Interfold parte do P0 nem tratar a rede como uma raiz de confiança autoritativa.

O produtor converte:

\[
ExternalInterfoldEvidence
\rightarrow
EvidenceBundle
\]

preservando a evidência exata do protocolo e separando:

\[
ObservedFact
\neq
TrustDecision
\]

O produtor MUST NOT modificar o kernel P0 do Arkhe.

---

## 2. Não-objetivos

O produtor MUST NOT afirmar que:

- um Interfold E3 é inerentemente confiável;
- a implantação em mainnet implica maturidade de segurança;
- um programa registrado é automaticamente confiável;
- uma prova aceita on-chain também foi verificada de forma independente off-chain;
- endereços Ethereum distintos representam atores econômicos distintos;
- a implementação ou governança atual do Interfold é imutável;
- evidências RISC Zero e OpenVM possuem campos de identidade intercambiáveis;
- um E3 com falha representa uma execução bem-sucedida.

Evidências Interfold SHOULD inicialmente carregar:

`TrustTier::Experimental`.

---

# 3. Regra central de aceitação

Uma execução MAY ser classificada como evidência bem-sucedida apenas se todas as verificações exigidas pela política forem bem-sucedidas.

### IF-E3-001 — Identidade E3

O produtor MUST vincular a evidência a uma tupla única contendo ao menos:

`chain_id + interfold_contract + e3_id`.

A mutação de qualquer componente MUST invalidar o vínculo.

### IF-E3-002 — Preservação raw-first

O produtor MUST preservar a evidência exata obtida externamente antes da normalização semântica.

Para cada objeto bruto relevante para segurança:

\[
RawEvidenceDigest = H(ExactBytes)
\]

Representações resserializadas ou normalizadas MUST NOT substituir a evidência bruta.

### IF-E3-003 — Identidade crítica de segurança desconhecida

Um verificador, implementação, sistema de provas, identidade de programa ou configuração criptográfica desconhecida MUST falhar de forma fechada (*fail closed*) sempre que a política ativa exigir que essa identidade seja conhecida.

---

# 4. Proveniência de evidência on-chain

Este é um novo requisito de primeira classe na v0.2.

### IF-CHAIN-001 — Proveniência de RPC

Todo fato derivado de cadeia MUST registrar como foi obtido.

Metadados mínimos:

| Campo | Tipo | Finalidade |
|---|---|---|
| `rpc_evidence_mode` | enum | modelo de confiança usado para leituras da cadeia |
| `observed_block_number` | u64 | bloco consultado |
| `observed_block_hash` | bytes32 | referência canônica do bloco |
| `finality_status` | enum | observed/finalized/etc. |
| `rpc_sources` | list | provedores consultados, se aplicável |

### IF-CHAIN-002 — Modos de evidência

Uma política MUST escolher explicitamente um perfil de verificação de cadeia, como:

`SingleRPC`
`RPCQuorum`
`StateProofAnchored`
`LightClientVerified`

Esta RFC **não** impõe um único perfil hoje.

### IF-CHAIN-003 — Estado histórico

Se a verificação exigir o estado do contrato em um bloco histórico, o produtor MUST obter um resultado de estado histórico autenticado ou declarar que a evidência depende de um provedor RPC com suporte a arquivo (*archive*).

Ele MUST NOT substituir silenciosamente o estado histórico pelo estado atual.

### IF-CHAIN-004 — Perfil de prova de estado

Se a política selecionada utilizar provas de estado Ethereum, o estado relevante para segurança MUST ser verificado contra a raiz de estado autenticada do bloco correspondente.

Uma resposta RPC forjada inconsistente com o cabeçalho finalizado confiável MUST falhar.

---

# 5. Finalidade Ethereum

### IF-FIN-001

O produtor MUST distinguir:

`Observed`

de:

`Finalized`.

### IF-FIN-002

Finalidade insuficiente SHOULD normalmente produzir:

`PendingFinality`

em vez de invalidade de evidência.

### IF-FIN-003

A regra de finalidade aplicada MUST ser registrada por meio de `PolicyRef`.

Nenhum número fixo de confirmações é normativo nesta RFC de pesquisa.

---

# 6. Modelo de verificador duplo

Esta é a maior correção em relação à v0.1.

Existem duas identidades de verificação distintas.

## 6.1 Verificador de protocolo

O verificador de texto cifrado em nível de protocolo associado ao E3.

### IF-VER-001

O produtor MUST registrar a identidade do verificador de protocolo vinculada ao E3 no momento da requisição.

Os dados exigidos SHOULD incluir:

- endereço do verificador;
- hash de código ou identidade da implementação;
- discriminador do sistema de provas;
- bloco de configuração;
- campos de identidade específicos do verificador.

### IF-VER-002

Uma alteração posterior do verificador global de protocolo MUST NOT, por si só, invalidar um E3 existente cujo vínculo histórico permaneça válido.

Formalmente:

\[
GlobalVerifierChanged
\land
E3HistoricalBindingPreserved
\Rightarrow
NotInvalidByChangeAlone
\]

---

## 6.2 Verificador de recibo do programa

O programa E3 pode ter seu próprio verificador de recibo/prova.

### IF-VER-003

O produtor MUST registrar de forma independente a identidade do verificador em nível de programa.

### IF-VER-004

Para uma saída cifrada aceita, a identidade relevante é o verificador de programa efetivo **no bloco em que essa saída foi aceita**, e não apenas sua identidade atual.

### IF-VER-005

Um verificador de programa alterado após uma aceitação bem-sucedida MUST NOT invalidar retroativamente essa saída aceita.

### IF-VER-006

Se a evidência alegar uma identidade de verificador diferente da identidade efetivamente vigente para aquele programa no momento da aceitação, a verificação MUST falhar.

---

# 7. Discriminação de sistemas de provas

### IF-PROOF-001

`ProofSystem` MUST ser uma união explicitamente discriminada.

Conceitualmente:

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

Campos exclusivos de OpenVM MUST NOT ser exigidos de evidências RISC Zero.

### IF-PROOF-003

Evidências RISC Zero MUST NOT ser interpretadas por meio do perfil de verificação OpenVM.

### IF-PROOF-004

Sistemas de provas desconhecidos MUST falhar sob políticas que exijam evidência de execução reconhecida de forma independente.

---

# 8. Força da verificação

Aceitação on-chain e verificação independente da prova são fatos distintos.

### IF-PROOF-005

O produtor MUST reportar um modo de verificação.

No mínimo:

`ChainAccepted`

ou

`IndependentlyVerified`.

### IF-PROOF-006

`ChainAccepted` significa apenas que o caminho on-chain relevante aceitou a prova/saída sob sua implementação e estado então vigentes.

Isso MUST NOT ser apresentado como reverificado criptograficamente de forma independente.

### IF-PROOF-007

`IndependentlyVerified` MAY ser emitido apenas quando o Arkhe ou um verificador aprovado tiver efetivamente reexecutado a verificação da prova correspondente de forma independente.

A política MUST declarar qual modo é suficiente.

---

# 9. Identidade de programa e adaptadores

Um adaptador Interfold genérico é insuficiente para a semântica do programa.

### IF-PROG-001

O produtor MUST identificar o contrato exato do programa E3.

### IF-PROG-002

O registro do programa e a aprovação de confiança do Arkhe MUST ser fatos separados:

\[
RegisteredProgram
\nRightarrow
ArkheTrustedProgram
\]

### IF-PROG-003

Todo programa cujo estado semântico seja interpretado pelo Arkhe SHOULD possuir um adaptador de programa Arkhe versionado.

Exemplo conceitual:

`InterfoldProgramAdapter::CRISP_vX`

### IF-PROG-004

Um adaptador de programa MUST estar vinculado a uma combinação em lista de permissão (*allowlist*) como:

`chain + program address + code hash + adapter version`.

Inspeção ad-hoc em tempo de execução MUST NOT substituir esse vínculo em um perfil de confiança de produção.

---

# 10. Vínculo de raiz de entrada (Input-root binding)

Isto se torna um invariante obrigatório de semântica de programa.

### IF-ROOT-001

Quando uma alegação de execução depender de entradas submetidas específicas, o produtor MUST vincular:

- a raiz de entrada comprometida na evidência de execução/prova;
- a raiz canônica da árvore de entradas mantida pelo programa.

### IF-ROOT-002

A aceitação pelo verificador genérico do protocolo Interfold MUST NOT ser interpretada como prova de que essa comparação de raiz em nível de programa ocorreu.

### IF-ROOT-003

Um programa MAY satisfazer o vínculo de raiz de entrada apenas se seu adaptador de programa Arkhe estiver na lista de permissão como aplicador da comparação exigida.

### IF-ROOT-004

Se o programa relevante não aplicar objetivamente o vínculo de raiz exigido:

`VerificationDecision = Reject`

para perfis que afirmam proveniência da computação.

### IF-ROOT-005

Como eventos genéricos do Interfold podem não reconstruir todas as entradas submetidas, o produtor MUST NOT alegar reconstrução de entradas a menos que o adaptador específico do programa possua evidência suficiente para fazê-lo.

---

# 11. Comitê, roster e agregador

Estes são conceitos separados.

### IF-COM-001

O produtor MUST preservar o tamanho e as identidades do comitê.

### IF-COM-002

O produtor MUST preservar separadamente o tamanho e as identidades do roster DKG.

### IF-COM-003

O limiar (*threshold*) MUST ser interpretado em relação ao roster definido por aquela implantação/perfil, e não automaticamente em relação ao tamanho total do comitê.

### IF-COM-004

O produtor MUST NOT afirmar “10 de 19” quando a estrutura de decifragem relevante for um roster de 14 exigindo 10 parcelas (*shares*).

Metadados de perfil observados podem ser representados como:

`committee_n = 19`
`roster_h = 14`
`threshold_required = 10`

mas esses valores MUST ser observações versionadas, e não constantes atemporais do Arkhe.

### IF-COM-005

O agregador ativo responsável por formar/selecionar o roster MUST ser registrado quando recuperável.

### IF-COM-006

Relatórios assinados de prontidão (*readiness reports*) usados na formação do roster SHOULD ser preservados ou referenciados como evidência bruta quando disponíveis.

### IF-COM-007

O roster resultante MUST estar vinculado ao E3.

A mutação dos membros do roster MUST invalidar a evidência correspondente.

---

# 12. Sorteio e aleatoriedade

### IF-SORT-001

O produtor MUST registrar a identidade real do provedor de aleatoriedade para a implantação relevante.

### IF-SORT-002

O Arkhe MUST NOT inferir globalmente:

`InterfoldRandomness = ChainlinkVRF`.

### IF-SORT-003

Se for comprovado que uma implantação utiliza Chainlink VRF, esse fato MAY ser normalizado como:

`RandomnessProvider::ChainlinkVRF`.

### IF-SORT-004

Para implantações em que o provedor não possa ser estabelecido, o fato MUST permanecer `Unknown`.

A política determina a aceitação.

---

# 13. Máquina de estados bruta do protocolo

O Arkhe deve preservar o estado do protocolo, não inventar um.

### IF-STATE-001

O estado bruto do Interfold E3 MUST preservar o valor numérico do enum do protocolo.

O vocabulário observado atualmente pode incluir:

`None`
`Requested`
`CommitteeFinalized`
`KeyPublished`
`CiphertextReady`
`Complete`
`Failed`

mas o mapeamento numérico MUST estar vinculado à ABI/versão de implementação a partir da qual foi interpretado.

### IF-STATE-002

O produtor MUST preservar os valores numéricos brutos de `FailureReason`.

### IF-STATE-003

Rótulos legíveis de ciclo de vida do Arkhe MAY ser derivados separadamente.

Por exemplo:

```text
ArkheDerivedPhase::WaitingForInputs
ArkheDerivedPhase::Computing
```

mas MUST NOT ser apresentados como estados nativos do Interfold.

### IF-STATE-004

Valores desconhecidos de enum MUST permanecer representáveis como valores brutos desconhecidos e MUST NOT receber silenciosamente semântica conhecida.

---

# 14. Evidência de falha

### IF-FAIL-001

E3s em estado `Failed` MUST NOT produzir evidência de execução bem-sucedida.

### IF-FAIL-002

E3s que falharam MAY produzir `FailureEvidence`.

### IF-FAIL-003

A evidência de falha MUST reter:

- código bruto de falha;
- versão/ABI do protocolo;
- bloco da falha;
- transação/evento relevante;
- interpretação legível derivada, se conhecida.

---

# 15. Identidade de proxy e implementação

### IF-IMPL-001

O produtor SHOULD registrar a identidade da implementação em:

1. requisição;
2. aceitação do texto cifrado;
3. publicação do texto plano/decifragem.

### IF-IMPL-002

Alterações de implementação MUST ser registradas como achados (*findings*).

### IF-IMPL-003

Se uma implementação observada em uma fase crítica de segurança estiver fora da lista de permissão ativa:

`PolicyDecision = Reject`.

### IF-IMPL-004

Uma simples mudança de implementação MUST NOT possuir semântica fixa universal; a política ativa decide se essa transição é aceita.

---

# 16. Política para verificadores mock

A lista de permissão (*allowlist*) é primária.

### IF-MOCK-001

Políticas semelhantes à produção MUST manter identidades explícitas de verificadores aceitos.

Estas MAY vincular:

`address + code hash + proof-system identity + image ID`.

### IF-MOCK-002

Identidades mock conhecidas MUST também ser negadas como defesa em profundidade.

### IF-MOCK-003

Um manifesto de release alegando `mocks=false` MUST NOT sobrescrever uma identidade contraditória de verificador on-chain.

### IF-MOCK-004

Um verificador com código/identidade desconhecida MUST NOT se tornar confiável apenas por não estar na lista de negação (*denylist*) de mocks.

Portanto:

\[
Allowlist
>
Denylist
\]

para o estabelecimento de confiança.

---

# 17. Modelo de resultado de verificação

O enum único da v0.1 é substituído por dimensões ortogonais.

Conceitualmente:

```text
VerificationAssessment {
    protocol_validity,
    finality,
    policy_status,
    independent_verification,
    findings[]
}
```

Dimensões possíveis:

### Validade de protocolo

`Valid`
`Invalid`
`Unknown`

### Finalidade

`Finalized`
`Pending`
`Reorged`
`Unknown`

### Política

`Allowed`
`Rejected`
`Unsupported`

### Verificação de prova

`ChainAccepted`
`IndependentlyVerified`
`NotPerformed`

### Achados (Findings)

Múltiplos achados MAY coexistir:

- `MockVerifier`
- `InputRootMismatch`
- `ProgramNotAllowed`
- `InsufficientFinality`
- `UnknownProofSystem`
- `ImplementationChanged`
- `VerifierIdentityMismatch`
- etc.

### IF-RESULT-001

A decisão final MUST ser derivada deterministicamente a partir dessas dimensões sob um `PolicyRef` versionado.

---

# 18. Modelo de campos

Uma implementação futura SHOULD utilizar um esquema amplamente equivalente a:

| Grupo | Campos representativos | Origem |
|---|---|---|
| Identidade E3 | chain ID, contrato, E3 ID | cadeia |
| Contexto de bloco | blocos de requisição/aceitação/finalização | cadeia |
| Implementação | proxy + identidade da implementação | estado histórico |
| Verificador de protocolo | endereço, hash de código, configuração | estado E3 |
| Verificador de programa | verificador efetivo na aceitação | estado histórico do programa |
| Sistema de provas | RISC0/OpenVM/... | verificador/programa |
| Programa | endereço, hash de código, registro | cadeia/registro de programas |
| Vínculo de entrada | raiz de entrada da prova, raiz da árvore do programa | prova + estado do programa |
| Comitê | identidades/hash | protocolo |
| Roster | identidades/hash | protocolo |
| Agregador | identidade/evidência de prontidão | formação do roster |
| Aleatoriedade | provedor + semente/referência | sorteio |
| DKG | provas/âncoras/IDs de configuração | protocolo |
| Computação | saída cifrada/prova | publicação da computação |
| Decifragem | saída em texto plano/prova | protocolo |
| DA | referência/resultado de disponibilidade | subsistema de DA |
| Economia | parâmetros de caução/taxa/colateral | estado da implantação |
| Estado | enum E3 bruto + motivo de falha | protocolo |
| Proveniência RPC | origem/perfil/provas | infraestrutura do verificador |

---

# 19. Ambientes de teste

O corpus MUST distinguir três categorias.

### A. Fixtures de cadeia real

Capturadas de implantações reais.

Estas MAY estabelecer evidência histórica real.

### B. Fixtures determinísticas de fork local

Necessárias para mutações envolvendo estado histórico de contrato, trocas de verificador, atualizações de implementação e observações de cadeia forjadas.

### C. Fixtures sintéticas em nível de bytes

Adequadas apenas para testes de mutação de parser/hash/envelope de prova.

### IF-TEST-001

Fixtures sintéticas ou de verificador mock MUST NOT ser rotuladas como `VerifiedProductionEvidence`.

---

# 20. Vetores negativos obrigatórios

Os casos a seguir tornam-se mínimos normativos:

| ID | Mutação | Resultado exigido |
|---|---|---|
| TV-001 | `chain_id` incorreto | Reject |
| TV-002 | E3 ID incorreto | Reject |
| TV-003 | contrato Interfold incorreto | Reject |
| TV-004 | divergência no verificador de protocolo | Reject |
| TV-005 | verificador de protocolo mock conhecido | Reject |
| TV-006 | verificador de protocolo desconhecido sob política estrita | Reject |
| TV-007 | divergência no verificador de programa no bloco de aceitação | Reject |
| TV-008 | verificador de programa alterado **após** a aceitação | Aceitar se o vínculo histórico for válido |
| TV-009 | verificador global de protocolo alterado após a requisição | Aceitar se o vínculo do E3 for válido |
| TV-010 | discriminador de sistema de provas incorreto | Reject |
| TV-011 | image ID RISC0 incorreto | Reject |
| TV-012 | compromissos de identidade OpenVM incorretos | Reject |
| TV-013 | divergência na raiz de entrada da prova | Reject |
| TV-014 | divergência na raiz de entrada do programa on-chain | Reject |
| TV-015 | programa sem comportamento de vínculo de raiz em lista de permissão | Reject |
| TV-016 | comitê incorreto | Reject |
| TV-017 | roster DKG incorreto | Reject |
| TV-018 | metadados de threshold incorretos | Reject |
| TV-019 | evidência incorreta de agregador/roster | Reject/PolicyFailure |
| TV-020 | E3 Failed apresentado como sucesso | Reject |
| TV-021 | E3 com falha representado como FailureEvidence | Aceitar como evidência de falha |
| TV-022 | finalidade insuficiente | PendingFinality |
| TV-023 | resposta RPC de cadeia finalizada forjada | Rejeitar sob perfil de cadeia autenticada |
| TV-024 | implementação fora da lista de permissão | Reject |
| TV-025 | manifesto indica não-mock enquanto a cadeia mostra mock | Reject |
| TV-026 | estado histórico substituído pelo estado atual | Reject |
| TV-027 | evidência bruta alterada após normalização | Reject |
| TV-028 | prova aceita on-chain mas não reverificada de forma independente | `ChainAccepted`, nunca `IndependentlyVerified` |

---

# 21. Vetores positivos

Corpus positivo mínimo:

`PV-001` — E3 historicamente válido sob implantação RISC Zero reconhecida.

`PV-002` — futuro E3 OpenVM reconhecido.

`PV-003` — verificador de protocolo alterado globalmente após a requisição enquanto o verificador vinculado ao E3 permaneceu válido.

`PV-004` — verificador de programa alterado após saída já aceita.

`PV-005` — evidência válida sob os demais aspectos aguardando finalidade.

`PV-006` — E3 com falha representado corretamente como evidência de falha.

`PV-007` — mesma evidência reverificada de forma independente, promovendo apenas sua dimensão de verificação de prova de `ChainAccepted` para `IndependentlyVerified`.

---

# 22. Rastreabilidade de requisitos para vetores

Uma RFC normativa deve eventualmente fornecer uma matriz legível por máquina, por exemplo:

| Requisito | Positivo | Negativo |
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

Uma implementação futura SHOULD falhar no CI caso um MUST normativo não possua cobertura correspondente.

---

# 23. Identidade do produtor

O próprio adaptador MUST ser vinculado à versão.

Conceitualmente:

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

Evidências históricas MUST ser avaliadas sob uma versão explícita de produtor e de política.

Uma versão posterior do Arkhe MUST NOT reinterpretar silenciosamente evidências antigas.

---

# 24. Observações de mainnet não são constantes de protocolo

Quaisquer valores observados como:

- mínimo do comitê;
- tamanho do roster;
- threshold;
- caução FOLD;
- colateral sUSDS;
- token de taxa;
- implementação do verificador;
- conjunto de programas registrados;

MUST carregar contexto observacional como:

`network + block_number/hash + deployment/version`.

Eles MUST NOT se tornar constantes permanentes do produtor genérico.

---

# 25. Classificação de confiança

Classificação inicial proposta:

```text
ProducerKind: InterfoldE3
ProducerMaturity: Research
SourceTrustTier: Experimental
ImplementationStatus: NotImplemented
ProductDependency: None
```

A promoção MUST ser uma decisão de política separada.

---

# 26. Gate de segurança para uma implementação futura

Uma implementação futura precisaria de ao menos:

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

antes que o próprio produtor pudesse ser considerado pronto.

Mesmo assim:

\[
ProducerReady
\nRightarrow
SourceProductionTrusted
\]

---

# 27. Disposição

Concordo com a recomendação mais forte da sua auditoria:

> **Arquive esta RFC; não a implemente agora.**

Seu valor hoje é evitar redescobertas futuras e garantir que, caso o Interfold se torne comercial ou tecnicamente relevante, o Arkhe já disponha de um mapa preciso da fronteira de confiança.

Ela não deve entrar no caminho crítico de:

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

Tampouco a proposição de marketing do Arkhe deve expandir-se hoje para “provar como foi processado”.

A narrativa imediata de produto deve permanecer:

\[
\boxed{
Origin
\rightarrow
Evidence
\rightarrow
PortableProof
}
\]

enquanto o Interfold permanece um **candidato de pesquisa E5**, e não uma dependência ou capacidade principal.

Esta v0.2 é substancialmente mais forte do que a v0.1 porque deixa de tratar a “verificação Interfold” como uma verdade monolítica única. Ela modela explicitamente a cadeia de confiança:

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

Esse é o nível em que um produtor de evidências do Arkhe deverá eventualmente operar.
