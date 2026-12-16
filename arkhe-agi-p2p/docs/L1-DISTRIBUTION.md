# Camada 1: Distribuição e Consenso

## OmniNode
- Endereçamento por conteúdo com BLAKE3 mapeado para CIDv1 (raw multicodec 0x55, blake3 code 0x1e).
- Chunking determinístico por bloco transformer de tensores GGUF.
- Fetching descentralizado via DHT libp2p.

## Hyperspace
- Consenso Mysticeti DAG para alta taxa de transferência em liquidação multi-agente.
- Canais de streaming de pagamento para micropagamentos de inferência.

## Petals
- Fallback em camadas para modelos gigantes (ex: 70B+) que excedem a memória de nós individuais.
- Delegação explícita: integridade da computação é responsabilidade de L2 (AFiR/SPICE).
