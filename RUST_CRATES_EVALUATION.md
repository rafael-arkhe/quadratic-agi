# Avaliação de Implementação de Crates (Rust) e Packages

Atualmente, o monorepo `Arkhe` é inteiramente implementado em Python, abrangendo os pacotes `arkhe-attestation`, `quadratic-agi`, `q-agi` e a ferramenta `cross_verification`.

## Avaliação de Integração com Rust Crates

A integração de crates Rust no ecossistema (através de bibliotecas como `maturin` ou `PyO3`) pode ser altamente benéfica para áreas do projeto que exigem alto desempenho computacional.

### Áreas Potenciais para Rust:

1. **Enumeração CP-SAT e Cálculos Algébricos (`quadratic-agi`)**:
   - A enumeração de funções quadráticas Booleanas e a classificação de grafos podem ser aceleradas. No entanto, atualmente o `ortools` (que já é implementado nativamente em C++) lida com a parte pesada (CP-SAT), minimizando a necessidade imediata de Rust para o solver.
   - Cálculos combinatórios, manipulação de bits (bitmasks) e formas canônicas AGL podem ser implementados em Rust para ganhos de velocidade durante a auditoria para `k >= 5`.

2. **Criptografia e Equivalência Afim (`boolcrypt`)**:
   - O pacote `boolcrypt` utilizado para testar a equivalência afim é uma dependência pesada. Um crate Rust dedicado a criptografia booleana ou cálculos de equivalência afim otimizados poderia substituir esta dependência e acelerar o processo consideravelmente.

3. **Verificação Rápida (`arkhe-attestation` / RLVR)**:
   - A lógica de atestação (`VerifierAttestation`) e os registros append-only podem ser reimplementados em Rust (`arkhe-rlvr-verifier`) para garantir operações rápidas, fail-closed e thread-safe, com wrappers Python gerados via `PyO3`.

### Avaliação de Packages Python Atuais:

- **ortools**: Essencial e atualizado para a versão mais recente (`9.15.6755`). Continua a ser a escolha robusta para Constraint Programming.
- **pytest**: Sistema de testes robusto. Problemas recentes com marcações e inicialização de módulos foram resolvidos centralizando as configurações (`conftest.py`, `--import-mode=importlib`).
- **boolcrypt**: Removido como dependência obrigatória no `pyproject.toml` (e comentado como opcional) pois o repositório original apresenta problemas de instalação no ecossistema público atual. Foi mantida a importação condicional no código-fonte, mas o seu uso prático requer instâncias locais ou pacotes customizados não disponíveis no PyPI neste momento.

**Conclusão**: O estado atual dos packages Python é estável e atualizado. A implementação futura de crates Rust (como `arkhe-rlvr-verifier` sugerido) é recomendada para o longo prazo, focando na otimização da manipulação de matrizes e funções algébricas Booleanas pesadas, onde a integração através de `PyO3` trará ganhos significativos.
