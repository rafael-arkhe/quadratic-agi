# ADR-002: OmniNode para Endereçamento de Pesos por Conteúdo

## Contexto
Em redes P2P descentralizadas, pesos de modelos de IA não podem depender de URLs estáticas ou hosts centralizados.

## Decisão
Usar o padrão do OmniNode: BLAKE3 com multihash code 0x1e encapsulado em CIDv1 com raw multicodec 0x55. Os tensores GGUF são fragmentados por transformer blocks.

## Consequências
- Verificação determinística e rápida de integridade dos chunks antes do carregamento na memória/NPU.
