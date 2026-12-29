# Governança de ADRs em `quadratic-agi` (Referência Cross-Repo)

Este repositório (`rafael-arkhe/quadratic-agi`) participa da governança federada de Architecture Decision Records (ADRs) ancorada no **Índice Mestre** de `rafael-arkhe/arkhe-chain`:

- **Catálogo Mestre Federado:** [`rafael-arkhe/arkhe-chain/docs/adr/README.md`](https://github.com/rafael-arkhe/arkhe-chain/blob/main/docs/adr/README.md)
- **Template Local (MADR enxuto em `pt-BR`):** [`docs/adr/0000-template.md`](0000-template.md) (espelhando o padrão epistêmico de [`rafael-arkhe/arkhe-chain/docs/adr/0000-template.md`](https://github.com/rafael-arkhe/arkhe-chain/blob/main/docs/adr/0000-template.md))

## Quando Abrir ADR Local de Pesquisa vs. ADR Global

| Critério | ADR / RFC Local em `quadratic-agi` | ADR Global em `arkhe-chain/docs/adr/` |
| --- | --- | --- |
| **Escopo da decisão** | Pesquisa algorítmica, experimentos de solvers, arquiteturas cognitivas exploratórias ou RFCs restritos a pacotes de `quadratic-agi` | Contratos cross-repo, invariantes do kernel/contenção, armazenamento, verificação, governança, P2P canônico ou políticas do ecossistema |
| **Impacto em outros repositórios** | Nenhum impacto normativo direto fora de `quadratic-agi` | Altera interfaces, ABIs, protocolos, invariantes ou garantias consumidas por dois ou mais repositórios |
| **Ciclo de vida** | Pode permanecer experimental, ser arquivado ou evoluir até promoção | Governado pelo catálogo mestre e validado automaticamente por `arkhe-chain/scripts/check_architecture.py` |
| **Localização sugerida** | `docs/adr/` ou `arkhe/docs/rfcs/` neste repositório | `docs/adr/ADR-XXX-<slug>.md` (numeração sequencial global única) em `arkhe-chain` |

## Política de Idioma e Padrão Estrutural

Todo novo ADR ou RFC criado em `quadratic-agi` deve:

1. Nascer redigido em **português do Brasil (`pt-BR`) canônico**, em conformidade com `AGENTS.md` e `ADR-021`.
2. Adotar a estrutura enxuta do template padrão (`Status:`, `Data:`, `Escopo:`, `Contexto`, `Decisão`, `Alternativas Rejeitadas`, `Consequências` e `Validação e Testes Consumidores`).
3. Referenciar o identificador sequencial global `ADR-XXX` (por exemplo, `ADR-018`, `ADR-030`, `ADR-014`) sempre que citar um ADR do catálogo mestre de `arkhe-chain`, evitando ambiguidade entre repositórios.

## Promoção de ADR Local para ADR Global

Quando uma decisão originalmente registrada localmente em `quadratic-agi` se torna contrato canônico do ecossistema:

1. Abra o ADR canônico correspondente em `rafael-arkhe/arkhe-chain` seguindo `docs/adr/0000-template.md` e registre-o em `arkhe-chain/docs/adr/README.md`.
2. Atualize o documento local em `quadratic-agi` com `Status: Substituído por ADR-<NÚMERO>` apontando para o ADR canônico em `arkhe-chain`, preservando a rastreabilidade histórica.

## Registros Históricos Locais Conhecidos

- [`arkhe/docs/rfcs/ADR-018-journal-storage.md`](../../arkhe/docs/rfcs/ADR-018-journal-storage.md) — RFC histórico local sobre motor de armazenamento do journal (`rusqlite` vs. `redb`); ver decisão canônica consolidada em `ADR-018` (`arkhe-chain/docs/adr/ADR-018-journal-persistence.md`).
