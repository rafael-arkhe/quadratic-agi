# ADR-004: Limites de Escala do Consenso BFT em Governança Multi-Agente

## Contexto
O algoritmo BFT (OpenCLAW-P2P) é excelente para quórum em enxames locais (ex: 20 nós finalizam em 60s com até 20% de nós bizantinos), mas degrada quadraticamente em escala global.

## Decisão
Restringir o BFT a propostas críticas e grupos locais de governança. Para tráfego de alta taxa de transferência e liquidação contínua, utilizar o DAG Mysticeti do Hyperspace.

## Consequências
- Separação clara entre liquidação de inferência (DAG) e decisões deliberativas de governança (BFT).
