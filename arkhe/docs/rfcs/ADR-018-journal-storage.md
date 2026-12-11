# ADR-018: Decisão de Storage Engine para o Journal Durável

## Status
Aceito

## Contexto
O Arkhe precisa de um mecanismo de journal durável (`arkhe-journal`) para persistir o estado (`Pending`, `Completed`, `Failed`, `ManualReconciliationRequired`), garantir idempotência antes de aplicar side effects, e manter uma base de dados recuperável de operações.
As duas abordagens primárias consideradas são o uso de `rusqlite` (uma library em C/Rust baseada no SQLite) ou `redb` (uma database nativa e pure-Rust).

## Decisão
Decidimos usar o **`rusqlite`** (utilizando o modo WAL do SQLite) como o armazenamento padrão para o journal, mantendo o `redb` como uma alternativa/fallback secundário.

## Critérios Analisados

A decisão de adotar `rusqlite` como default no lugar de `redb` baseou-se nos seguintes critérios:

### 1. Durabilidade e ACID (Atomicity, Consistency, Isolation, Durability)
SQLite via `rusqlite` (especialmente usando Write-Ahead Logging / WAL) possui um longo histórico comprovado em termos de fiabilidade no tratamento de cenários de crash do sistema e power loss. Para o journal, onde a segurança da integridade e durabilidade de um registro é essencial *antes* de desencadear os side-effects, isto oferece o maior nível de garantias e estabilidade.

### 2. Maturidade
O SQLite é amplamente maduro, exaustivamente testado (com centenas de milhões de casos de teste no nível do software original), o que o torna a fundação sólida. O `redb` embora promissor, sendo pure-Rust, encontra-se numa fase de adoção e testes com menor histórico industrial a longo prazo, não sendo por enquanto recomendável adotar como base primária caso precisemos da robustez máxima em storage.

### 3. Supply Chain (no Journal não-TCB)
Como o journal durável encontra-se fora do escopo estrito da TCB (Trusted Computing Base) do Kernel (onde não haveria espaço para bibliotecas complexas em C), aceita-se o sacrifício de incluir dependências C (`libsqlite3-sys`) sem comprometer as regras vitais do Kernel de Verificabilidade (o Fail-Closed Gate). Não há quebra dos Invariantes Core (INV-ARKHE-*).

### 4. Cross-Compile
Uma desvantagem de usar o `rusqlite` reside nas necessidades de cross-compilação (por depender de C), exigindo toolchains mais complexos dependendo da plataforma-alvo. Contudo, em ambientes Docker/WASM (onde isto possa ser restritivo) usaremos mocks in-memory (`InMemoryJournal`) ou fallback para `redb` conforme a infraestrutura suportar, minimizando os entraves da compilação. O caso de uso nativo standard pode suportar facilmente C dependencies.

### 5. Tamanho do Binário e Overhead
`rusqlite` insere `libsqlite3` num binário final adicionando megabytes e maior consumo inicial, ao contrário de soluções mais minimalistas, mas, dadas as necessidades de indexação relacional complexa (ex: chaves primárias nos operation ids, estado) em vez de simples Key-Value store de `redb`, compensa a troca entre tamanho e funcionalidade.

## Consequências
- A integração principal da trait `EvidenceStore` usará SQLite (via `rusqlite`).
- Pipeline de build requererá `cc` (compilador de C).
- Em situações puramente WebAssembly (WASM) utilizaremos soluções alternativas.
