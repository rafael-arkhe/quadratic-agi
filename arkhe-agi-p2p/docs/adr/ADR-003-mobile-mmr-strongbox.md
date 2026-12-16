# ADR-003: MMR Local Selado no StrongBox com Assinatura Híbrida Distribuída

## Contexto
O hardware Android StrongBox (como o Titan M2 no Pixel) suporta ML-DSA a partir do Android 17, mas não suporta Ed25519 (TEE/software only).

## Decisão
Implementar o checkpoint do MMR local com uma assinatura híbrida distribuída:
1. Chave privada ML-DSA-65 reside no hardware StrongBox.
2. Chave Ed25519 reside em software / TEE.
3. Ambas assinam independentemente o envelope do checkpoint do MMR.

## Consequências
- Resiliência pós-quântica sem violar as capacidades físicas do elemento seguro de hardware.
